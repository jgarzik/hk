//! IPv4 / generic nexthop objects (`RTM_NEWNEXTHOP`, `RTM_DELNEXTHOP`,
//! `RTM_GETNEXTHOP`; Linux `net/ipv4/nexthop.c`).
//!
//! Per network namespace, nexthop objects live in an RCU-readable list sorted
//! by ascending `id` (`NhTable`), mutated only under RTNL. Each `Nexthop`
//! holds an `SpinRwLock<Arc<NhKind>>` (strict leaf lock, never held across
//! allocations or other locks) so `NLM_F_REPLACE` atomically updates the
//! nexthop definition seen by referencing groups and FIB routes.

use crate::util::kmem::TryReserveExt;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{
    AtomicBool, AtomicU8, AtomicU32,
    Ordering::{Acquire, Relaxed, Release},
};

use crate::net::NetNamespace;
use crate::net::core::device::NetDevice;
use crate::net::core::rtnl::RtnlGuard;
use crate::net::inet::fib;
use crate::net::inet::ipv4::Ipv4Addr;
use crate::net::inet::nexthop_nl;
use crate::net::inet::route::NhExceptions;
use crate::net::netlink::{NlInfo, rtnetlink};
use crate::net::uapi::{NLM_F_CREATE, NLM_F_EXCL, NLM_F_REPLACE, RTNH_F_ONLINK, RouteType};
use crate::net::uapi::{RT_SCOPE_LINK, RT_SCOPE_NOWHERE, RT_SCOPE_UNIVERSE};
use crate::sync::SpinRwLock;
use crate::sync::rcu::{RcuHead, RcuReadGuard};
use crate::util::error::KernelError;
use crate::util::kalloc::try_arc;
use crate::util::list::Link;
use crate::util::rculist::{RcuIter, RcuList};

/// Nexthop group types (Linux `NEXTHOP_GRP_TYPE_*`).
pub const NEXTHOP_GRP_TYPE_MPATH: u16 = 0;

/// Single resolved nexthop entry (device/gateway or blackhole).
pub struct NhEntry {
    pub family: u8,
    pub dev: Option<Arc<NetDevice>>,
    pub gateway: Option<Ipv4Addr>,
    pub blackhole: bool,
    pub scope: u8,
    pub exceptions: Arc<NhExceptions>,
}

/// One member of a multipath nexthop group.
#[derive(Clone)]
pub struct NhGroupMember {
    pub nh: Arc<Nexthop>,
    /// Weight in `1..=65536` (wire `nexthop_grp.weight + (weight_high << 8)
    /// + 1`).
    pub weight: u32,
}

/// A multipath nexthop group.
pub struct NhGroup {
    pub members: Vec<NhGroupMember>,
}

/// Payload of a [`Nexthop`] object (swapped atomically on `NLM_F_REPLACE`).
pub enum NhKind {
    Single(NhEntry),
    Group(NhGroup),
}

impl NhEntry {
    fn selected(&self, oif: u32) -> Result<SelectedNh, KernelError> {
        if self.blackhole {
            return Err(KernelError::InvalidArgument);
        }
        let dev = self.dev.as_ref().ok_or(KernelError::NetworkUnreachable)?;
        if oif != 0 && dev.ifindex() != oif {
            return Err(KernelError::NetworkUnreachable);
        }
        Ok(SelectedNh {
            dev: Arc::clone(dev),
            gateway: self.gateway,
            exceptions: Arc::clone(&self.exceptions),
        })
    }
}

impl NhGroup {
    /// The member for `hash` (Linux nexthop_select_path_hthr): each has
    /// its share of the hashes. One whose neighbour is not good is
    /// passed over, its share going to the next good one, or past the
    /// last to the first; with none good the first member has all.
    fn path(&self, hash: u32) -> Option<&NhGroupMember> {
        // A dying member is about to be taken out (Linux
        // remove_nh_grp_entry rebalances in the same step)
        let live = || self.members.iter().filter(|m| !m.nh.is_dead());
        let mut share = HashShare::new(live().map(|m| m.weight));
        let mut first = None;
        for m in live() {
            let mine = share.takes(m.weight, hash);
            if !m.nh.neigh_good() {
                continue;
            }
            if mine {
                return Some(m);
            }
            first = first.or(Some(m));
        }
        first.or_else(|| live().next())
    }
}

/// The neighbour entry of `gw` on `dev` is usable, or there is none yet
/// (Linux ipv4_good_nh)
fn gw_good(dev: &Arc<NetDevice>, gw: Option<Ipv4Addr>) -> bool {
    let key = crate::net::core::neigh::key4(gw.unwrap_or_default());
    crate::net::inet::arp::arp_tbl_get()
        .and_then(|t| t.lookup(dev, &key))
        .is_none_or(|n| n.state() & crate::net::core::neigh::nud::VALID != 0)
}

/// The 31-bit hashes divided among nexthops by weight (Linux
/// fib_rebalance, nh_hthr_group_rebalance)
pub struct HashShare {
    total: u64,
    sum: u64,
}

impl HashShare {
    pub fn new(weights: impl Iterator<Item = u32>) -> Self {
        Self {
            total: weights.map(u64::from).sum(),
            sum: 0,
        }
    }

    /// Is `hash` in or before the share of the next nexthop, of weight
    /// `weight`?
    pub fn takes(&mut self, weight: u32, hash: u32) -> bool {
        self.sum += u64::from(weight);
        // One above Linux's upper bound: DIV_ROUND_CLOSEST_ULL
        let end = ((self.sum << 31) + self.total / 2) / self.total.max(1);
        u64::from(hash >> 1) < end
    }
}

impl NhKind {
    pub fn is_group(&self) -> bool {
        matches!(self, Self::Group(_))
    }

    pub fn is_blackhole(&self) -> bool {
        match self {
            Self::Single(e) => e.blackhole,
            Self::Group(g) => g.members.len() == 1 && g.members[0].nh.is_blackhole(),
        }
    }
}

/// Resolved concrete nexthop chosen for a flow lookup.
pub struct SelectedNh {
    pub dev: Arc<NetDevice>,
    pub gateway: Option<Ipv4Addr>,
    pub exceptions: Arc<NhExceptions>,
}

/// One nexthop object (Linux `struct nexthop`).
pub struct Nexthop {
    pub id: u32,
    protocol: AtomicU8,
    flags: AtomicU32,
    dead: AtomicBool,
    /// Current definition; leaf lock (only held to clone or swap the `Arc`).
    inner: SpinRwLock<Arc<NhKind>>,
    link: Link,
    rcu: RcuHead,
}

crate::adapter!(pub NhLink, Nexthop, link);
crate::rcu_head!(Nexthop, rcu);

impl Nexthop {
    pub fn protocol(&self) -> u8 {
        self.protocol.load(Relaxed)
    }

    pub fn flags(&self) -> u32 {
        self.flags.load(Relaxed)
    }

    pub fn is_dead(&self) -> bool {
        self.dead.load(Relaxed)
    }

    /// Snapshot the current [`NhKind`] handle (lock-free after `Arc::clone`).
    pub fn kind(&self) -> Arc<NhKind> {
        Arc::clone(&self.inner.read())
    }

    /// It, or a member of the group it is, goes out of device `oif`
    /// (Linux nexthop_uses_dev)
    pub fn uses_oif(&self, oif: u32) -> bool {
        match self.kind().as_ref() {
            NhKind::Single(e) => e.dev.as_ref().is_some_and(|d| d.ifindex() == oif),
            NhKind::Group(g) => g.members.iter().any(|m| m.nh.uses_oif(oif)),
        }
    }

    /// The scope of it, or of the first member of the group, that may
    /// be used for `key`
    pub fn good_scope(&self, key: &fib::FlowKey) -> Option<u8> {
        match self.kind().as_ref() {
            NhKind::Single(e) => self.any_good(key).then_some(e.scope),
            NhKind::Group(g) => g.members.iter().find_map(|m| m.nh.good_scope(key)),
        }
    }

    pub fn is_group(&self) -> bool {
        self.kind().is_group()
    }

    pub fn is_blackhole(&self) -> bool {
        self.kind().is_blackhole()
    }

    /// Number of underlying paths (1 for single, `members.len()` for group).
    pub fn nh_count(&self) -> usize {
        match self.kind().as_ref() {
            NhKind::Single(_) => 1,
            NhKind::Group(g) => g.members.len(),
        }
    }

    /// Invoke `f` on every underlying exceptions (Linux
    /// `__ip_rt_update_pmtu` multipath fan-out across nexthop groups).
    pub fn for_each_exceptions(&self, mut f: impl FnMut(&NhExceptions)) {
        let kind = self.kind();
        match kind.as_ref() {
            NhKind::Single(e) => {
                f(&e.exceptions);
            }
            NhKind::Group(g) => {
                for m in &g.members {
                    if let NhKind::Single(e) = m.nh.kind().as_ref() {
                        f(&e.exceptions);
                    }
                }
            }
        }
    }

    /// The nexthop for a flow with `hash` (Linux nexthop_select_path; with
    /// a device asked for, the first member out of it, as
    /// nexthop_get_nhc_lookup finds). `Err(InvalidArgument)` for a
    /// blackhole, `Err(NetworkUnreachable)` if there is none.
    pub fn select(&self, hash: u32, key: &fib::FlowKey) -> Result<SelectedNh, KernelError> {
        if self.is_dead() {
            return Err(KernelError::NetworkUnreachable);
        }
        match self.kind().as_ref() {
            NhKind::Single(e) => e.selected(key.oif),
            NhKind::Group(g) => {
                let m = if key.oif != 0 {
                    g.members.iter().find(|m| m.nh.any_good(key))
                } else {
                    g.path(hash)
                };
                m.ok_or(KernelError::NetworkUnreachable)?
                    .nh
                    .select(hash, key)
            }
        }
    }

    /// Its gateway's neighbour entry is not a failed or an unfinished
    /// one (Linux nexthop_is_good_nh)
    fn neigh_good(&self) -> bool {
        match self.kind().as_ref() {
            NhKind::Single(e) => e.dev.as_ref().is_none_or(|d| gw_good(d, e.gateway)),
            NhKind::Group(_) => false,
        }
    }

    /// Return the first live output device (for `/proc/net/route`, `oif()`,
    /// and FIB rule device-group suppression).
    pub fn first_dev(&self) -> Option<Arc<NetDevice>> {
        let kind = self.kind();
        match kind.as_ref() {
            NhKind::Single(e) => e.dev.clone(),
            NhKind::Group(g) => g.members.iter().find_map(|m| m.nh.first_dev()),
        }
    }

    /// Return the first live gateway (for `/proc/net/route`).
    pub fn first_gateway(&self) -> Option<Ipv4Addr> {
        let kind = self.kind();
        match kind.as_ref() {
            NhKind::Single(e) => e.gateway,
            NhKind::Group(g) => g.members.iter().find_map(|m| m.nh.first_gateway()),
        }
    }

    /// Whether any member may be used for `key` (Linux
    /// nexthop_get_nhc_lookup)
    pub fn any_good(&self, key: &fib::FlowKey) -> bool {
        let kind = self.kind();
        match kind.as_ref() {
            NhKind::Single(e) => e.dev.as_ref().is_some_and(|d| {
                (key.ignore_linkstate || d.carrier_ok() || !fib::ignore_linkdown(d))
                    && (key.oif == 0 || d.ifindex() == key.oif)
            }),
            NhKind::Group(g) => g.members.iter().any(|m| m.nh.any_good(key)),
        }
    }

    /// The first member's device, gateway and scope, if it has a gateway
    pub fn first_gw(&self) -> Option<(Arc<NetDevice>, Ipv4Addr, u8)> {
        let kind = self.kind();
        match kind.as_ref() {
            NhKind::Single(e) => Some((e.dev.clone()?, e.gateway?, e.scope)),
            NhKind::Group(g) => g.members.first()?.nh.first_gw(),
        }
    }
}

/// Per-namespace nexthop table (sorted by ascending `id`).
pub struct NhTable {
    /// By ascending id
    entries: RcuList<NhLink>,
    /// Counts its changes, never 0 (Linux net->nexthop.seq): written
    /// under RTNL, read by dumps
    seq: AtomicU32,
}

impl Default for NhTable {
    fn default() -> Self {
        Self::new()
    }
}

impl NhTable {
    pub fn new() -> Self {
        Self {
            entries: RcuList::new(),
            seq: AtomicU32::new(1),
        }
    }

    /// Linux nh_base_seq_inc
    fn base_seq_inc(&self) {
        let v = self.seq.load(Relaxed).wrapping_add(1);
        self.seq.store(v.max(1), Release);
    }

    pub fn base_seq(&self) -> u32 {
        self.seq.load(Acquire)
    }

    /// Iterate all live nexthops under an RCU read guard.
    pub fn iter<'a>(&'a self, g: &'a RcuReadGuard) -> RcuIter<'a, NhLink> {
        self.entries.iter(g)
    }

    /// Find a nexthop by `id`.
    pub fn find(&self, id: u32) -> Option<Arc<Nexthop>> {
        if id == 0 {
            return None;
        }
        self.entries.find(|n| n.id == id)
    }

    /// Find lowest unused id >= 1 (RTNL held; list is sorted ascending).
    fn find_unused_id(&self) -> Option<u32> {
        let g = crate::sync::rcu::read_lock();
        let mut candidate: u32 = 1;
        for n in self.entries.iter(&g) {
            if n.id == candidate {
                candidate = candidate.checked_add(1)?;
            } else if n.id > candidate {
                break;
            }
        }
        Some(candidate)
    }
}

/// Configuration for `RTM_NEWNEXTHOP`.
pub struct NhConfig {
    pub id: u32,
    pub family: u8,
    pub protocol: u8,
    pub flags: u32,
    pub nlflags: u16,
    pub oif: Option<u32>,
    pub gateway: Option<Ipv4Addr>,
    pub blackhole: bool,
    /// Group members `(member_id, weight)` (`weight` in `1..=65536`).
    pub group: Option<Vec<(u32, u32)>>,
    pub nl: NlInfo,
}

/// Validate and build an [`NhKind`] from `cfg` (RTNL held).
fn build_nh_kind(net: &NetNamespace, cfg: &NhConfig) -> Result<NhKind, KernelError> {
    if let Some(ref specs) = cfg.group {
        if specs.is_empty() {
            return Err(KernelError::InvalidArgument);
        }
        let mut members = Vec::new();
        members
            .ktry_reserve_exact(specs.len())
            .map_err(|_| KernelError::OutOfMemory)?;
        for (idx, &(mid, weight)) in specs.iter().enumerate() {
            if mid == 0 || weight == 0 {
                return Err(KernelError::InvalidArgument);
            }
            // Reject duplicate member IDs.
            if specs[..idx].iter().any(|&(prev, _)| prev == mid) {
                return Err(KernelError::InvalidArgument);
            }
            let member = net.nexthops.find(mid).ok_or(KernelError::InvalidArgument)?;
            if member.is_group() {
                return Err(KernelError::InvalidArgument);
            }
            if member.is_blackhole() && specs.len() > 1 {
                return Err(KernelError::InvalidArgument);
            }
            members.push(NhGroupMember { nh: member, weight });
        }
        return Ok(NhKind::Group(NhGroup { members }));
    }

    if cfg.blackhole {
        // Linux nexthop_create: blackhole binds to net->loopback_dev,
        // requiring lo to be UP (-ENETDOWN otherwise).
        let lo = net.loopback().ok_or(KernelError::NetworkDown)?;
        if !lo.is_up() {
            return Err(KernelError::NetworkDown);
        }
        return Ok(NhKind::Single(NhEntry {
            family: cfg.family,
            dev: Some(lo),
            gateway: None,
            blackhole: true,
            scope: RT_SCOPE_NOWHERE,
            exceptions: try_arc(NhExceptions::default())?,
        }));
    }

    // Single IPv4 unicast nexthop.
    let oif = cfg.oif.ok_or(KernelError::InvalidArgument)?;
    let dev = net
        .dev_get_by_index(oif)
        .ok_or(KernelError::InvalidArgument)?;
    if !dev.is_up() || !dev.carrier_ok() {
        return Err(KernelError::NetworkDown);
    }
    let scope = if let Some(gw) = cfg.gateway {
        if gw.is_unspecified() {
            return Err(KernelError::InvalidArgument);
        }
        if cfg.flags & RTNH_F_ONLINK != 0 {
            if net.fib.addr_type(gw) != RouteType::Unicast {
                return Err(KernelError::InvalidArgument);
            }
            RT_SCOPE_LINK
        } else {
            let main = crate::net::uapi::RT_TABLE_MAIN;
            fib::fib_check_nh_gw_for_dev(net, oif, gw, main, RT_SCOPE_UNIVERSE, cfg.flags)?.1
        }
    } else {
        if cfg.flags & RTNH_F_ONLINK != 0 {
            return Err(KernelError::InvalidArgument);
        }
        RT_SCOPE_LINK
    };

    Ok(NhKind::Single(NhEntry {
        family: cfg.family,
        dev: Some(dev),
        gateway: cfg.gateway,
        blackhole: false,
        scope,
        exceptions: try_arc(NhExceptions::default())?,
    }))
}

/// `dev`'s MTU changed from `orig`: so do the path MTUs learned on the
/// nexthop objects through it (Linux nexthop_sync_mtu)
fn nexthop_sync_mtu(_rtnl: &RtnlGuard, net: &NetNamespace, dev: &NetDevice, orig: u32) {
    let g = crate::sync::rcu::read_lock();
    for n in net.nexthops.iter(&g) {
        if let NhKind::Single(e) = n.kind().as_ref()
            && e.dev
                .as_ref()
                .is_some_and(|d| core::ptr::eq(Arc::as_ptr(d), dev))
        {
            e.exceptions.update_mtu(dev.mtu(), orig);
        }
    }
}

/// Add or replace a nexthop object (RTNL held; Linux `nexthop_add` /
/// `insert_nexthop`).
pub fn nexthop_add(
    _rtnl: &RtnlGuard,
    net: &NetNamespace,
    cfg: &NhConfig,
) -> Result<Arc<Nexthop>, KernelError> {
    let replace = cfg.nlflags & NLM_F_REPLACE != 0;
    let create = cfg.nlflags & NLM_F_CREATE != 0;
    let excl = cfg.nlflags & NLM_F_EXCL != 0;

    if replace && cfg.id == 0 {
        return Err(KernelError::InvalidArgument);
    }

    let id = if cfg.id != 0 {
        cfg.id
    } else {
        net.nexthops
            .find_unused_id()
            .ok_or(KernelError::InvalidArgument)?
    };

    let new_kind = try_arc(build_nh_kind(net, cfg)?)?;
    if let Some(existing) = net.nexthops.find(id) {
        if excl || !replace {
            return Err(KernelError::AlreadyExists);
        }
        // Linux replace_nexthop: group must replace group, single must replace
        // single.
        let old_is_group = existing.is_group();
        if old_is_group != new_kind.is_group() {
            return Err(KernelError::InvalidArgument);
        }
        // If replacing a single nexthop with a blackhole, reject if it belongs
        // to any group with > 1 path (Linux replace_nexthop).
        if new_kind.is_blackhole() {
            let g = crate::sync::rcu::read_lock();
            for other in net.nexthops.iter(&g) {
                if let NhKind::Group(ref grp) = *other.kind()
                    && grp.members.len() > 1
                    && grp.members.iter().any(|m| m.nh.id == id)
                {
                    return Err(KernelError::InvalidArgument);
                }
            }
        }
        existing.protocol.store(cfg.protocol, Relaxed);
        existing.flags.store(cfg.flags, Relaxed);
        // Drop the previous Arc<NhKind> outside the leaf spinlock.
        let old = core::mem::replace(&mut *existing.inner.write(), new_kind);
        drop(old);
        nexthop_nl::notify_nexthop(net, &existing, rtnetlink::RTM_NEWNEXTHOP, cfg.nl);
        return Ok(existing);
    }

    if replace && !create {
        return Err(KernelError::NotFound);
    }

    let nh = try_arc(Nexthop {
        id,
        protocol: AtomicU8::new(cfg.protocol),
        flags: AtomicU32::new(cfg.flags),
        dead: AtomicBool::new(false),
        inner: SpinRwLock::new(new_kind),
        link: Link::new(),
        rcu: RcuHead::new(),
    })?;
    net.nexthops
        .entries
        .insert_before(Arc::clone(&nh), |x| x.id > id);
    net.nexthops.base_seq_inc();
    nexthop_nl::notify_nexthop(net, &nh, rtnetlink::RTM_NEWNEXTHOP, cfg.nl);
    Ok(nh)
}

/// Delete a nexthop by `id`, cascading to referencing groups and FIB routes
/// (RTNL held; Linux `rtm_del_nexthop` / `remove_one_nexthop`).
pub fn nexthop_del(
    rtnl: &RtnlGuard,
    net: &NetNamespace,
    id: u32,
    nl: NlInfo,
) -> Result<(), KernelError> {
    let nh = net.nexthops.find(id).ok_or(KernelError::NotFound)?;
    remove_nexthop(rtnl, net, &nh, nl);
    Ok(())
}

/// Remove `nh`, update/remove any groups referencing it, and flush all FIB
/// routes pointing to it (RTNL held).
fn remove_nexthop(rtnl: &RtnlGuard, net: &NetNamespace, nh: &Arc<Nexthop>, nl: NlInfo) {
    if nh.dead.swap(true, Relaxed) {
        return;
    }
    let id = nh.id;

    // 1. Collect groups referencing `nh` without allocating under RCU
    // (RTNL is held, so the table cannot change between the count and collect).
    let count = {
        let g = crate::sync::rcu::read_lock();
        net.nexthops
            .iter(&g)
            .filter(|other| {
                other.id != id
                    && !other.is_dead()
                    && matches!(
                        *other.kind(),
                        NhKind::Group(ref grp) if grp.members.iter().any(|m| m.nh.id == id)
                    )
            })
            .count()
    };
    let mut affected_groups: Vec<Arc<Nexthop>> = Vec::new();
    if count > 0 && affected_groups.ktry_reserve_exact(count).is_ok() {
        let g = crate::sync::rcu::read_lock();
        for other in net.nexthops.iter(&g) {
            if affected_groups.len() >= affected_groups.capacity() {
                break;
            }
            if other.id == id || other.is_dead() {
                continue;
            }
            if let NhKind::Group(ref grp) = *other.kind()
                && grp.members.iter().any(|m| m.nh.id == id)
                && let Some(a) = net.nexthops.find(other.id)
            {
                affected_groups.push(a);
            }
        }
    }

    // 2. Remove `nh` from each affected group; delete any group left empty.
    for grp_nh in affected_groups {
        let old_kind = grp_nh.kind();
        let NhKind::Group(ref grp) = *old_kind else {
            continue;
        };
        let mut remaining: Vec<NhGroupMember> = Vec::new();
        for m in &grp.members {
            if m.nh.id != id && remaining.ktry_reserve(1).is_ok() {
                remaining.push(m.clone());
            }
        }
        if remaining.is_empty() {
            remove_nexthop(rtnl, net, &grp_nh, NlInfo::default());
        } else if let Ok(updated) = try_arc(NhKind::Group(NhGroup { members: remaining })) {
            // Drop the previous Arc<NhKind> outside the leaf spinlock.
            let old = core::mem::replace(&mut *grp_nh.inner.write(), updated);
            drop(old);
            nexthop_nl::notify_nexthop(net, &grp_nh, rtnetlink::RTM_NEWNEXTHOP, NlInfo::default());
        }
    }

    // 3. Flush all FIB routes referencing `id`.
    fib::fib_flush_nexthop(rtnl, net, id);

    // 4. Unlink `nh` from the table, notify `RTM_DELNEXTHOP`, defer RCU free.
    if let Some(unlinked) = net.nexthops.entries.remove_first(|x| x.id == id) {
        net.nexthops.base_seq_inc();
        nexthop_nl::notify_nexthop(net, unlinked.item(), rtnetlink::RTM_DELNEXTHOP, nl);
        unlinked.defer();
    }
}

/// Flush all nexthop objects bound to `dev` (Linux `nexthop_flush_dev` on
/// `NETDEV_DOWN`, `NETDEV_CHANGE` carrier loss, or `NETDEV_UNREGISTER`).
/// Blackhole nexthops are bound to `lo` and survive `NETDEV_DOWN` / carrier
/// loss; they are flushed only when `unregister` is true (`NETDEV_UNREGISTER`).
pub fn nexthop_flush_dev(rtnl: &RtnlGuard, net: &NetNamespace, dev: &NetDevice, unregister: bool) {
    let idx = dev.ifindex();
    let matches_nh = |nh: &Nexthop| -> bool {
        !nh.is_dead()
            && matches!(
                *nh.kind(),
                NhKind::Single(ref e)
                    if (unregister || !e.blackhole)
                        && e.dev.as_ref().is_some_and(|d| d.ifindex() == idx)
            )
    };
    let count = {
        let g = crate::sync::rcu::read_lock();
        net.nexthops.iter(&g).filter(|nh| matches_nh(nh)).count()
    };
    let mut doomed: Vec<Arc<Nexthop>> = Vec::new();
    if count > 0 && doomed.ktry_reserve_exact(count).is_ok() {
        let g = crate::sync::rcu::read_lock();
        for nh in net.nexthops.iter(&g) {
            if doomed.len() >= doomed.capacity() {
                break;
            }
            if matches_nh(nh)
                && let Some(a) = net.nexthops.find(nh.id)
            {
                doomed.push(a);
            }
        }
    }
    for nh in doomed {
        remove_nexthop(rtnl, net, &nh, NlInfo::default());
    }
}

/// Netdev lifecycle subscriber for nexthop objects (Linux `nh_netdev_event`).
pub fn nh_netdev_event(
    rtnl: &RtnlGuard,
    net: &NetNamespace,
    dev: &Arc<NetDevice>,
    event: crate::net::core::dev::NetdevEvent,
) {
    use crate::net::core::dev::NetdevEvent;
    use crate::net::core::device::flags;
    match event {
        NetdevEvent::ChangeMtu { old_mtu } => nexthop_sync_mtu(rtnl, net, dev, old_mtu),
        NetdevEvent::ChangeCarrier => {
            if dev.get_flags() & (flags::IFF_RUNNING | flags::IFF_LOWER_UP) == 0 {
                nexthop_flush_dev(rtnl, net, dev, false);
            }
        }
        // Down and Unregister flush nexthops in `inetdev_event` together with
        // IPv4 route teardown.
        NetdevEvent::Register
        | NetdevEvent::Up
        | NetdevEvent::Down
        | NetdevEvent::Unregister
        | NetdevEvent::ChangeAddr
        | NetdevEvent::ChangeName
        | NetdevEvent::ChangeFlags { .. }
        | NetdevEvent::ChangeFeatures => {}
    }
}
