//! IPv4 forwarding information base (Linux net/ipv4/fib_frontend.c,
//! fib_semantics.c, fib_trie.c semantics)
//!
//! Per network namespace: routing tables by id (local = 255, main = 254;
//! others are created on demand). Lookups walk the routing rules
//! (`fib_rules`, Linux __fib_lookup), each table longest prefix first,
//! and within a prefix the first entry whose TOS, scope and output
//! device fit.
//! Route types follow Linux: unicast, local, broadcast, and the error
//! types unreachable (EHOSTUNREACH), prohibit (EACCES), blackhole (EINVAL).
//!
//! Address-derived routes (`fib_add_ifaddr`) have protocol `kernel`.
//! Devices going down lose their routes except host-scope (local) ones;
//! a device losing its last address loses all; routes preferring a
//! source address nobody owns any more go too. Like Linux, those routes
//! are first marked dead (fib_sync_down_dev, fib_sync_down_addr), then
//! unlinked in one walk per table (fib_flush, fib_table_flush).
//!
//! ## Locking
//!
//! Linux fib_table_insert/delete under RTNL, lookups under RCU: the
//! tables and each table's entries are RCU lists. Writers hold RTNL
//! (every mutating function takes the `RtnlGuard`) and the lists' leaf
//! writer locks; readers (input/output routing in softnet and socket
//! calls, possibly under a socket lock; dumps filling an `NlBuf`;
//! /proc/net/route into a `SeqBuf`) walk under `rcu::read_lock` with no
//! lock and no copy, and a lookup takes a reference to the entry it
//! returns. An entry removed or replaced is freed after a grace period
//! (`RcuUnlinked::defer`, Linux alias_free_mem_rcu); notifications are
//! sent outside the RCU guard. An entry's dead mark (`fib_flags`,
//! `pfsrc_removed`) is set under RTNL and read by lookups without a
//! lock (Linux fi->fib_flags, read locklessly by fib_table_lookup).
//! Order: RTNL -> device address lists -> FIB lists' writer locks
//! (leaves).

use crate::util::kalloc::try_arc;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, Ordering::Relaxed};

use crate::sync::rcu::{RcuHead, RcuReadGuard};
use crate::util::list::Link;
use crate::util::rculist::{RcuIter, RcuList, RcuRef, RcuUnlinked};

use crate::net::NetNamespace;
use crate::net::device::NetDevice;
use crate::net::inet::ifaddr::{
    IFA_F_NOPREFIXROUTE, InIfaddr, RT_SCOPE_HOST, RT_SCOPE_LINK, RT_SCOPE_NOWHERE,
    RT_SCOPE_UNIVERSE, inet_make_mask,
};
use crate::net::inet::nexthop::{Nexthop, SelectedNh};
use crate::net::inet::route::NhExceptions;
use crate::net::ipv4::Ipv4Addr;
use crate::net::netlink::NlInfo;
use crate::net::netlink::rtnetlink;
use crate::net::rtnl::RtnlGuard;
use crate::util::error::KernelError;

/// Routing table ids (Linux RT_TABLE_*)
pub const RT_TABLE_UNSPEC: u32 = 0;
pub const RT_TABLE_DEFAULT: u32 = 253;
pub const RT_TABLE_MAIN: u32 = 254;
pub const RT_TABLE_LOCAL: u32 = 255;

/// Route origin (Linux RTPROT_*)
pub const RTPROT_KERNEL: u8 = 2;
pub const RTPROT_BOOT: u8 = 3;

/// Nexthop flags (Linux RTNH_F_*)
pub const RTNH_F_DEAD: u32 = 1;
pub const RTNH_F_ONLINK: u32 = 4;
pub const RTNH_F_LINKDOWN: u32 = 16;

/// netlink request flags used by table updates
pub const NLM_F_REPLACE: u16 = 0x100;
pub const NLM_F_EXCL: u16 = 0x200;
pub const NLM_F_CREATE: u16 = 0x400;
pub const NLM_F_APPEND: u16 = 0x800;

/// Route types (Linux RTN_*)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum RouteType {
    Unspec = 0,
    Unicast = 1,
    Local = 2,
    Broadcast = 3,
    Anycast = 4,
    Multicast = 5,
    Blackhole = 6,
    Unreachable = 7,
    Prohibit = 8,
    Throw = 9,
}

/// Largest valid RTN_* value (RTN_XRESOLVE)
pub const RTN_MAX: u8 = 11;

impl RouteType {
    /// Decode RTN_*; NAT/XRESOLVE are accepted by Linux only to be
    /// rejected later, so they map to None here (EINVAL)
    pub fn from_u8(v: u8) -> Option<Self> {
        Some(match v {
            0 => Self::Unspec,
            1 => Self::Unicast,
            2 => Self::Local,
            3 => Self::Broadcast,
            4 => Self::Anycast,
            5 => Self::Multicast,
            6 => Self::Blackhole,
            7 => Self::Unreachable,
            8 => Self::Prohibit,
            9 => Self::Throw,
            _ => return None,
        })
    }

    /// Smallest scope a route of this type may have (Linux fib_props)
    fn min_scope(self) -> u8 {
        match self {
            Self::Local => RT_SCOPE_HOST,
            Self::Broadcast | Self::Anycast => RT_SCOPE_LINK,
            _ => RT_SCOPE_UNIVERSE,
        }
    }

    /// Lookup error of the error types (Linux fib_props[].error)
    fn error(self) -> Option<KernelError> {
        match self {
            Self::Blackhole => Some(KernelError::InvalidArgument),
            Self::Unreachable => Some(KernelError::HostUnreachable),
            Self::Prohibit => Some(KernelError::PermissionDenied),
            Self::Throw => Some(KernelError::WouldBlock),
            _ => None,
        }
    }
}

/// One inline nexthop on a [`FibEntry`] (Linux `struct fib_nh`).
pub struct FibNh {
    pub dev: Arc<NetDevice>,
    pub gateway: Option<Ipv4Addr>,
    /// Weight in `1..=256` (`rtnh_hops + 1`).
    pub weight: u16,
    /// User-supplied `RTNH_F_*` flags (`RTNH_F_ONLINK`).
    pub flags: u32,
    /// Scope of the route its gateway is reached by (Linux
    /// fib_nh_scope; RT_SCOPE_NOWHERE for a local address, HOST without
    /// a gateway)
    pub scope: u8,
    /// Dynamic `RTNH_F_DEAD` mark set under RTNL, read locklessly on lookup.
    nh_flags: AtomicU32,
    /// Learned PMTU exceptions for this nexthop (Linux `nhc_exceptions`).
    pub exceptions: Arc<NhExceptions>,
}

impl FibNh {
    pub fn oif(&self) -> u32 {
        self.dev.ifindex()
    }

    pub fn is_dead(&self) -> bool {
        self.nh_flags.load(Relaxed) & RTNH_F_DEAD != 0
    }

    fn mark_dead(&self) -> bool {
        self.nh_flags.fetch_or(RTNH_F_DEAD, Relaxed) & RTNH_F_DEAD == 0
    }

    fn clear_dead(&self) {
        self.nh_flags.fetch_and(!RTNH_F_DEAD, Relaxed);
    }

    /// It may be used for `key` (Linux fib_lookup_good_nhc)
    fn good(&self, key: &FlowKey) -> bool {
        !self.is_dead()
            && (key.ignore_linkstate || !self.linkdown() || !ignore_linkdown(&self.dev))
            && (key.oif == 0 || self.oif() == key.oif)
    }

    /// Its device has no carrier (Linux RTNH_F_LINKDOWN, here the
    /// carrier itself and not a copy). Never so for a local address,
    /// which stays the host's own: Linux fib_create_info does not set
    /// the flag on a host-scope route's nexthop, and fib_sync_down_dev
    /// passes over RT_SCOPE_NOWHERE.
    fn linkdown(&self) -> bool {
        self.scope != RT_SCOPE_NOWHERE && !self.dev.carrier_ok()
    }

    /// The `RTNH_F_*` flags it is shown with (Linux fib_nexthop_info)
    pub fn shown_flags(&self) -> u32 {
        let dead = if self.is_dead() { RTNH_F_DEAD } else { 0 };
        self.flags | dead | linkdown_flags(&self.dev, self.linkdown())
    }
}

/// Routes through `dev` are to be skipped while it has no carrier
/// (Linux ip_ignore_linkdown: its own or the "all"
/// ignore_routes_with_linkdown)
pub fn ignore_linkdown(dev: &NetDevice) -> bool {
    use crate::net::inet::devconf::{ci, orconf};
    dev.net()
        .is_some_and(|net| orconf(&net, &dev.in_dev().cnf, ci::IGNORE_ROUTES_WITH_LINKDOWN))
}

/// The flags a nexthop through `dev` is shown with for its link:
/// LINKDOWN, and DEAD if lookups skip it then
pub fn linkdown_flags(dev: &NetDevice, linkdown: bool) -> u32 {
    match linkdown {
        false => 0,
        true if ignore_linkdown(dev) => RTNH_F_LINKDOWN | RTNH_F_DEAD,
        true => RTNH_F_LINKDOWN,
    }
}

/// One multipath hop in a [`FibConfig`] request (`RTA_MULTIPATH`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FibNhCfg {
    pub oif: u32,
    pub gateway: Option<Ipv4Addr>,
    /// Weight in `1..=256` (`rtnh_hops + 1`).
    pub weight: u16,
    pub flags: u32,
}

/// Deterministic L3/L4 ECMP hash for multipath path selection (Linux
/// `fib_multipath_hash` spirit).
fn ecmp_hash(key: &FlowKey, mix: u32) -> u32 {
    let mut h = mix ^ 0x9e37_79b9;
    let mix_u32 = |h: &mut u32, v: u32| {
        *h ^= v;
        *h = h.wrapping_mul(0x85eb_ca6b);
        *h ^= *h >> 13;
        *h = h.wrapping_mul(0xc2b2_ae35);
        *h ^= *h >> 16;
    };
    mix_u32(&mut h, key.saddr.0);
    mix_u32(&mut h, key.daddr.0);
    if key.proto != 0 || key.sport != 0 || key.dport != 0 {
        let l4 = (u32::from(key.sport) << 16) | u32::from(key.dport);
        mix_u32(&mut h, l4 ^ u32::from(key.proto));
    }
    h
}

/// One route (Linux fib_alias + fib_info + fib_nh\[0..N\] or nexthop object):
/// fixed once it is in a table
pub struct FibEntry {
    pub table: u32,
    pub dst: Ipv4Addr,
    pub dst_len: u8,
    pub tos: u8,
    pub rtype: RouteType,
    pub scope: u8,
    pub protocol: u8,
    pub priority: u32,
    pub prefsrc: Option<Ipv4Addr>,
    /// External nexthop object when created with `RTA_NH_ID` (Linux `fi->nh`).
    pub nh_obj: Option<Arc<Nexthop>>,
    /// Inline nexthops (0 for error types or `nh_obj`, 1 for single-hop, >=2
    /// for `RTA_MULTIPATH`).
    pub nexthops: Vec<FibNh>,
    /// RTNH_F_* flags (ONLINK)
    pub flags: u32,
    /// RTNH_F_DEAD once its device or preferred source is gone, until
    /// `fib_flush` unlinks it (Linux fi->fib_flags): set under RTNL,
    /// read by lookups without a lock
    fib_flags: AtomicU32,
    /// Dead because its preferred source or nexthop object went: announced
    /// when flushed (Linux fi->pfsrc_removed); under RTNL
    pfsrc_removed: AtomicBool,
    /// Of the first of several default routes: which of them was used
    /// last, -1 = none (Linux fa_default: a plain int, as racy)
    default_idx: AtomicI32,
    /// On its table's entries (Linux fa_list)
    link: Link,
    /// Freed through it a grace period after it leaves its table
    rcu: RcuHead,
}

crate::adapter!(pub FibLink, FibEntry, link);
crate::rcu_head!(FibEntry, rcu);

impl FibEntry {
    /// Referenced nexthop object ID (`RTA_NH_ID`), if any.
    pub fn nh_id(&self) -> Option<u32> {
        self.nh_obj.as_ref().map(|n| n.id)
    }

    /// A nexthop of it goes out of device `oif` (Linux
    /// fib_info_nh_uses_dev)
    pub fn uses_oif(&self, oif: u32) -> bool {
        match &self.nh_obj {
            Some(nh) => nh.uses_oif(oif),
            None => self.nexthops.iter().any(|h| h.oif() == oif),
        }
    }

    /// Scope of the nexthop a lookup of `key` found: RT_SCOPE_HOST or
    /// narrower for a destination on the link itself (Linux
    /// FIB_RES_NHC(res)->nhc_scope)
    pub fn nhc_scope(&self, key: &FlowKey) -> u8 {
        let s = match &self.nh_obj {
            Some(nh) => nh.good_scope(key),
            None => self.nexthops.iter().find(|h| h.good(key)).map(|h| h.scope),
        };
        s.unwrap_or(RT_SCOPE_UNIVERSE)
    }

    /// Number of nexthops on this route (Linux `fib_info_num_path`).
    pub fn nh_count(&self) -> usize {
        if let Some(ref nh) = self.nh_obj {
            return nh.nh_count();
        }
        self.nexthops.len()
    }

    /// Invoke `f` on every nexthop's exceptions (Linux
    /// `__ip_rt_update_pmtu` multipath fan-out).
    pub fn for_each_nh_exceptions(
        &self,
        mut f: impl FnMut(&crate::net::inet::route::NhExceptions),
    ) {
        if let Some(ref nh) = self.nh_obj {
            nh.for_each_exceptions(f);
            return;
        }
        for nh in &self.nexthops {
            f(&nh.exceptions);
        }
    }

    /// First live (or first) output device.
    pub fn first_dev(&self) -> Option<Arc<NetDevice>> {
        if let Some(ref nh) = self.nh_obj {
            return nh.first_dev();
        }
        self.nexthops
            .iter()
            .find(|nh| !nh.is_dead())
            .or_else(|| self.nexthops.first())
            .map(|nh| Arc::clone(&nh.dev))
    }

    /// First live (or first) gateway.
    pub fn first_gateway(&self) -> Option<Ipv4Addr> {
        if let Some(ref nh) = self.nh_obj {
            return nh.first_gateway();
        }
        self.nexthops
            .iter()
            .find(|nh| !nh.is_dead())
            .or_else(|| self.nexthops.first())
            .and_then(|nh| nh.gateway)
    }

    /// Output interface index (0 = none)
    pub fn oif(&self) -> u32 {
        self.first_dev().map_or(0, |d| d.ifindex())
    }

    /// Whether any nexthop may be used for `key` (Linux
    /// fib_table_lookup's loop over fib_lookup_good_nhc).
    fn any_good(&self, key: &FlowKey) -> bool {
        if let Some(ref nh) = self.nh_obj {
            return nh.any_good(key);
        }
        self.nexthops.is_empty() || self.nexthops.iter().any(|nh| nh.good(key))
    }

    /// The first nexthop's device, gateway and scope, if it has a
    /// gateway (Linux fib_info_nhc(fi, 0))
    fn first_gw(&self) -> Option<(Arc<NetDevice>, Ipv4Addr, u8)> {
        if let Some(ref nh) = self.nh_obj {
            return nh.first_gw();
        }
        let nh = self.nexthops.first()?;
        Some((Arc::clone(&nh.dev), nh.gateway?, nh.scope))
    }

    /// Select a concrete nexthop for `key` (single-hop, inline ECMP multipath,
    /// or external nexthop object/group).
    pub fn select_nh(&self, key: &FlowKey, hash_mix: u32) -> Result<SelectedNh, KernelError> {
        let hash = ecmp_hash(key, hash_mix);
        if let Some(ref nh) = self.nh_obj {
            return nh.select(hash, key.oif);
        }
        if self.nexthops.is_empty() {
            return Err(KernelError::NetworkUnreachable);
        }
        if self.nexthops.len() == 1 {
            let nh = &self.nexthops[0];
            if !nh.good(key) {
                return Err(KernelError::NetworkUnreachable);
            }
            return Ok(SelectedNh {
                dev: Arc::clone(&nh.dev),
                gateway: nh.gateway,
                exceptions: Arc::clone(&nh.exceptions),
            });
        }
        // The weights of the usable hops share the hash range (Linux
        // fib_rebalance, fib_select_multipath)
        let usable = || self.nexthops.iter().filter(|nh| nh.good(key));
        let total: u64 = usable().map(|nh| u64::from(nh.weight)).sum();
        if total == 0 {
            return Err(KernelError::NetworkUnreachable);
        }
        let target = u64::from(hash) % total;
        let mut acc: u64 = 0;
        let mut fallback: Option<SelectedNh> = None;
        for nh in usable() {
            let cand = SelectedNh {
                dev: Arc::clone(&nh.dev),
                gateway: nh.gateway,
                exceptions: Arc::clone(&nh.exceptions),
            };
            acc += u64::from(nh.weight);
            if target < acc {
                return Ok(cand);
            }
            fallback = Some(cand);
        }
        fallback.ok_or(KernelError::NetworkUnreachable)
    }

    fn matches(&self, addr: Ipv4Addr) -> bool {
        addr.mask(inet_make_mask(self.dst_len)) == self.dst
    }

    /// Marked dead, waiting for `fib_flush` (RTNH_F_DEAD)
    pub fn dead(&self) -> bool {
        self.fib_flags.load(Relaxed) & RTNH_F_DEAD != 0
    }

    /// Same route identity as Linux's exact-duplicate check (alias with
    /// the same fib_info)
    fn same_route(&self, o: &FibEntry) -> bool {
        if !(self.table == o.table
            && self.dst == o.dst
            && self.dst_len == o.dst_len
            && self.tos == o.tos
            && self.rtype == o.rtype
            && self.scope == o.scope
            && self.protocol == o.protocol
            && self.priority == o.priority
            && self.prefsrc == o.prefsrc)
        {
            return false;
        }
        if self.nh_obj.is_some() || o.nh_obj.is_some() {
            return self.nh_id() == o.nh_id();
        }
        self.nexthops.len() == o.nexthops.len()
            && self.nexthops.iter().zip(&o.nexthops).all(|(a, b)| {
                a.oif() == b.oif()
                    && a.gateway == b.gateway
                    && a.weight == b.weight
                    && a.flags == b.flags
            })
    }

    fn same_key(&self, o: &FibEntry) -> bool {
        self.dst == o.dst && self.dst_len == o.dst_len && self.tos == o.tos
    }
}

/// Route lookup request (subset of Linux flowi4)
#[derive(Clone, Copy, Default)]
pub struct FlowKey {
    pub daddr: Ipv4Addr,
    /// Source (0: any), for rules' source prefixes
    pub saddr: Ipv4Addr,
    /// Output interface constraint (0 = any)
    pub oif: u32,
    /// Input interface (output lookups: lo, Linux LOOPBACK_IFINDEX)
    pub iif: u32,
    /// Smallest acceptable route scope
    pub scope: u8,
    pub tos: u8,
    /// Firewall mark, user id, IP protocol and ports (Linux
    /// flowi4_mark, flowi4_uid, flowi4_proto, fl4_sport/dport)
    pub mark: u32,
    pub uid: u32,
    pub proto: u8,
    pub sport: u16,
    pub dport: u16,
    /// Take routes whose device has no carrier in any case (Linux
    /// FIB_LOOKUP_IGNORE_LINKSTATE)
    pub ignore_linkstate: bool,
}

/// One routing table (Linux struct fib_table)
pub struct FibTable {
    pub id: u32,
    /// Routes, longest prefix first, those of one length by address (a
    /// dump resumes by that key); within a prefix the highest TOS first,
    /// then by priority, then in insertion order (Linux a trie leaf's
    /// fa_list); read under RCU, changed under RTNL
    entries: RcuList<FibLink>,
    /// Default routes (Linux tb_num_default), changed under RTNL
    num_default: AtomicU32,
    /// On `Fib.tables`
    link: Link,
}

crate::adapter!(pub TableLink, FibTable, link);

impl FibTable {
    fn new(id: u32) -> Result<Arc<Self>, KernelError> {
        try_arc(Self {
            id,
            entries: RcuList::new(),
            num_default: AtomicU32::new(0),
            link: Link::new(),
        })
    }

    /// The routes, while `g` is held
    pub fn entries<'a>(&'a self, g: &'a RcuReadGuard) -> RcuIter<'a, FibLink> {
        self.entries.iter(g)
    }

    /// Look up `key` (Ok(None) = no match): the first route, longest
    /// prefix first, whose TOS, scope and device fit
    fn lookup<'a>(
        &'a self,
        g: &'a RcuReadGuard,
        key: &FlowKey,
    ) -> Result<Option<RcuRef<'a, FibEntry>>, KernelError> {
        for e in self.entries.iter_ref(g) {
            if !e.matches(key.daddr) {
                continue;
            }
            if e.tos != 0 && e.tos != key.tos {
                continue;
            }
            if e.scope < key.scope {
                continue;
            }
            if let Some(err) = e.rtype.error() {
                if e.rtype == RouteType::Throw {
                    return Ok(None);
                }
                return Err(err);
            }
            if e.dead() {
                continue;
            }
            if let Some(ref nh) = e.nh_obj
                && nh.is_blackhole()
            {
                return Err(KernelError::InvalidArgument);
            }
            if !e.any_good(key) {
                continue;
            }
            return Ok(Some(e));
        }
        Ok(None)
    }

    /// Of several default routes, one whose gateway is not known to be
    /// dead, the last resort being the one used least long ago (Linux
    /// fib_select_default): what a lookup that found `res` uses in its
    /// place, None to keep it
    fn select_default(
        &self,
        g: &RcuReadGuard,
        res: &FibEntry,
        key: &FlowKey,
    ) -> Option<Arc<FibEntry>> {
        let mut d = DefaultWalk {
            dflt: -1,
            last_idx: -1,
            last_resort: None,
        };
        // The route looked at before, and the first of all, which keeps
        // the choice
        let mut fi: Option<RcuRef<'_, FibEntry>> = None;
        let mut first: Option<RcuRef<'_, FibEntry>> = None;
        let mut order = -1;
        let (mut last_prio, mut last_tos) = (res.priority, 0);
        for fa in self.entries.iter_ref(g).filter(|e| e.dst_len == 0) {
            if fa.tos != 0 && fa.tos != key.tos {
                continue;
            }
            if fa.priority > last_prio && fa.tos == last_tos {
                if last_tos != 0 {
                    continue;
                }
                break;
            }
            if fa.dead() {
                continue;
            }
            (last_tos, last_prio) = (fa.tos, fa.priority);
            if fa.scope != res.scope || fa.rtype != RouteType::Unicast {
                continue;
            }
            if !fa.first_gw().is_some_and(|(_, _, s)| s == RT_SCOPE_LINK) {
                continue;
            }
            if let Some(prev) = fi {
                if !d.dead(prev, order) {
                    first?.default_idx.store(order, Relaxed);
                    return Some(prev.get());
                }
            } else {
                if !core::ptr::eq(fa.item(), res) {
                    break;
                }
                d.dflt = fa.default_idx.load(Relaxed);
                first = Some(fa);
            }
            fi = Some(fa);
            order += 1;
        }
        let (Some(first), Some(prev)) = (first, fi) else {
            return None;
        };
        if order <= 0 {
            first.default_idx.store(-1, Relaxed);
            return None;
        }
        if !d.dead(prev, order) {
            first.default_idx.store(order, Relaxed);
            return Some(prev.get());
        }
        first.default_idx.store(d.last_idx, Relaxed);
        d.last_resort.map(RcuRef::get)
    }

    /// Insert with Linux fib_table_insert's duplicate rules (RTNL held)
    fn insert(&self, new: &Arc<FibEntry>, nlflags: u16) -> Result<(), KernelError> {
        /// Where the route goes
        enum At {
            Replace(*const FibEntry),
            Before(*const FibEntry),
            After(*const FibEntry),
            Sorted,
        }
        let at = {
            let g = crate::sync::rcu::read_lock();
            // The entries with the same key and priority (Linux
            // fib_find_alias), and whether one is the same route
            let (mut first, mut last, mut dup) = (None, None, false);
            for x in self.entries.iter(&g) {
                if x.same_key(new) && x.priority == new.priority {
                    first = first.or(Some(core::ptr::from_ref(x)));
                    last = Some(core::ptr::from_ref(x));
                    dup |= x.same_route(new);
                }
            }
            match (first, last) {
                (Some(_), _) if nlflags & NLM_F_EXCL != 0 => {
                    return Err(KernelError::AlreadyExists);
                }
                (Some(f), _) if nlflags & NLM_F_REPLACE != 0 => At::Replace(f),
                (Some(_), _) if dup => return Err(KernelError::AlreadyExists),
                _ if nlflags & NLM_F_CREATE == 0 => return Err(KernelError::NotFound),
                (Some(_), Some(l)) if nlflags & NLM_F_APPEND != 0 => At::After(l),
                (Some(f), _) => At::Before(f),
                (None, _) => At::Sorted,
            }
        };
        // RTNL keeps the entries as walked: the positions are still there
        if new.dst_len == 0 && !matches!(at, At::Replace(_)) {
            self.num_default.fetch_add(1, Relaxed);
        }
        let new = Arc::clone(new);
        match at {
            At::Replace(f) => {
                if let Ok(old) = self.entries.replace(new, |x| core::ptr::eq(x, f)) {
                    old.defer();
                }
            }
            At::Before(f) => self.entries.insert_before(new, |x| core::ptr::eq(x, f)),
            At::After(l) => self.entries.insert_after(new, |x| core::ptr::eq(x, l)),
            At::Sorted => {
                // Linux fib_find_alias
                let (len, dst, tos, prio) = (new.dst_len, new.dst, new.tos, new.priority);
                self.entries.insert_before(new, |x| {
                    x.dst_len < len
                        || (x.dst_len == len
                            && (x.dst > dst
                                || (x.dst == dst
                                    && (x.tos < tos || (x.tos == tos && x.priority > prio)))))
                });
            }
        }
        Ok(())
    }

    /// A route left the table
    fn removed(&self, e: &FibEntry) {
        if e.dst_len == 0 {
            self.num_default.fetch_sub(1, Relaxed);
        }
    }
}

/// `FibTable::select_default`'s search for a live gateway
struct DefaultWalk<'a> {
    /// The route used last (fa_default)
    dflt: i32,
    last_idx: i32,
    last_resort: Option<RcuRef<'a, FibEntry>>,
}

impl<'a> DefaultWalk<'a> {
    /// The gateway of `e`, the `order`th default route, may be dead by
    /// its neighbour entry (Linux fib_detect_death)
    fn dead(&mut self, e: RcuRef<'a, FibEntry>, order: i32) -> bool {
        use crate::net::neigh::{key4, nud};
        let Some((dev, gw, _)) = e.first_gw() else {
            return false;
        };
        let Some(n) = crate::net::arp::arp_tbl().lookup(&dev, &key4(gw)) else {
            return false;
        };
        let state = n.state();
        let valid = state & nud::VALID != 0;
        if state == nud::REACHABLE || (valid && order != self.dflt) {
            return false;
        }
        if valid || (self.last_idx < 0 && order > self.dflt && state != nud::INCOMPLETE) {
            self.last_resort = Some(e);
            self.last_idx = order;
        }
        true
    }
}

/// Where table `id` comes in a walk of them all: by the low 8 bits, the
/// buckets of Linux's fib_table_hash, then by the others
pub fn table_pos(id: u32) -> u32 {
    id.rotate_right(8)
}

/// Per-namespace IPv4 FIB (Linux netns_ipv4's fib_table_hash and
/// rules_ops)
pub struct Fib {
    /// Tables by `table_pos`: main, local, and those created on demand;
    /// never removed while the namespace lives
    tables: RcuList<TableLink>,
    /// The routing rules (Linux net->ipv4.rules_ops)
    pub rules: crate::net::fib_rules::FibRules,
    /// A local route was added by hand, to any table: the addresses alone
    /// no longer tell what is ours (Linux fib_has_custom_local_routes)
    custom_local: AtomicBool,
}

impl Fib {
    pub fn new() -> Result<Self, KernelError> {
        let tables = RcuList::new();
        tables.push_back(FibTable::new(RT_TABLE_MAIN)?);
        tables.push_back(FibTable::new(RT_TABLE_LOCAL)?);
        let rules = crate::net::inet::fib_rules::fib4_rules_init()?;
        Ok(Self {
            tables,
            rules,
            custom_local: AtomicBool::new(false),
        })
    }

    /// A route goes through gateway `gw` on `dev` (Linux
    /// ip_fib_check_default, whose fib_nh_head hk lacks: it looks
    /// through the tables; redirects on a medium that is not shared
    /// only)
    pub fn is_gateway(&self, gw: Ipv4Addr, dev: &NetDevice) -> bool {
        let g = crate::sync::rcu::read_lock();
        self.entries(&g).any(|e| {
            e.nexthops
                .iter()
                .any(|n| n.gateway == Some(gw) && n.oif() == dev.ifindex() && !n.is_dead())
        })
    }

    /// A route of type `rtype` was added by request (Linux
    /// inet_rtm_newroute): its type counts, not its table
    pub fn user_route(&self, rtype: u8) {
        if rtype == RouteType::Local as u8 {
            self.custom_local.store(true, Relaxed);
        }
    }

    /// Rules or local routes other than the kernel's own were ever made
    /// (Linux fib_has_custom_local_routes, fib4_has_custom_rules)
    pub fn custom(&self) -> bool {
        self.custom_local.load(Relaxed) || self.rules.custom.load(Relaxed)
    }

    /// Table `id` exists (Linux fib_get_table != NULL)
    pub fn has_table(&self, id: u32) -> bool {
        let g = crate::sync::rcu::read_lock();
        self.get_table(&g, id).is_some()
    }

    /// Table `id`, created if missing (Linux fib_new_table), RTNL held
    pub fn new_table_rtnl(&self, _rtnl: &RtnlGuard, id: u32) -> Result<(), KernelError> {
        self.new_table(id).map(drop)
    }

    /// Table `id`, while `g` is held (Linux fib_get_table)
    pub fn get_table<'a>(&'a self, g: &'a RcuReadGuard, id: u32) -> Option<&'a FibTable> {
        self.tables.iter(g).find(|t| t.id == id)
    }

    /// The tables (by `table_pos`), while `g` is held
    pub fn tables<'a>(&'a self, g: &'a RcuReadGuard) -> RcuIter<'a, TableLink> {
        self.tables.iter(g)
    }

    /// Every route, table by table, while `g` is held
    pub fn entries<'a>(&'a self, g: &'a RcuReadGuard) -> impl Iterator<Item = &'a FibEntry> + 'a {
        self.tables(g).flat_map(move |t| t.entries(g))
    }

    /// Table `id`, created if missing (Linux fib_new_table; RTNL held)
    fn new_table(&self, id: u32) -> Result<Arc<FibTable>, KernelError> {
        if let Some(t) = self.tables.find(|t| t.id == id) {
            return Ok(t);
        }
        let t = FibTable::new(id)?;
        self.tables
            .insert_before(Arc::clone(&t), |x| table_pos(x.id) > table_pos(id));
        Ok(t)
    }

    /// Look up in one table: Ok(None) = no match
    fn lookup_table<'a>(
        &'a self,
        g: &'a RcuReadGuard,
        table: u32,
        key: &FlowKey,
    ) -> Result<Option<RcuRef<'a, FibEntry>>, KernelError> {
        match self.get_table(g, table) {
            Some(t) => t.lookup(g, key),
            None => Ok(None),
        }
    }

    /// Look up in table `id` alone, if it is another than main (Linux
    /// fib_check_nh_v4_gw's first try); None also for an error route
    fn lookup_own(&self, id: u32, key: &FlowKey) -> Option<Arc<FibEntry>> {
        if id == RT_TABLE_UNSPEC || id == RT_TABLE_MAIN {
            return None;
        }
        let g = crate::sync::rcu::read_lock();
        self.lookup_table(&g, id, key).ok()?.map(RcuRef::get)
    }

    /// Full lookup through the rules (Linux fib_lookup ->
    /// __fib_lookup -> fib_rules_lookup with fib4_rule_action and
    /// fib4_rule_suppress); ENETUNREACH when no rule decides. The route
    /// is referenced, nothing copied.
    pub fn lookup(&self, key: &FlowKey) -> Result<Arc<FibEntry>, KernelError> {
        use crate::net::inet::fib_rules as r4;
        let r = self.rules.lookup(
            &r4::rule_flow(key),
            |r| r4::fib4_rule_match(r, key),
            |r| {
                let table = r4::fib4_rule_action(r)?;
                let g = crate::sync::rcu::read_lock();
                Ok(self.lookup_table(&g, table, key)?.map(RcuRef::get))
            },
            |r, e| {
                let dev = e.first_dev();
                r4::fib4_rule_suppress(r, e.dst_len, dev.as_deref())
            },
        );
        r.map_err(|e| match e {
            KernelError::NoProcess => KernelError::NetworkUnreachable,
            e => e,
        })
    }

    /// The route to use where a lookup of `key` found `res`: itself, or
    /// another default route if its gateway looks dead (Linux
    /// fib_select_path's fib_select_default call)
    pub fn select_default(&self, res: Arc<FibEntry>, key: &FlowKey) -> Arc<FibEntry> {
        if res.dst_len != 0 || res.rtype != RouteType::Unicast || res.nh_count() > 1 {
            return res;
        }
        let g = crate::sync::rcu::read_lock();
        match self.get_table(&g, res.table) {
            Some(t) if t.num_default.load(Relaxed) > 1 => {
                t.select_default(&g, &res, key).unwrap_or(res)
            }
            _ => res,
        }
    }

    /// Linux inet_addr_type: classify `addr` by the local table
    pub fn addr_type(&self, addr: Ipv4Addr) -> RouteType {
        self.dev_addr_type(None, addr)
    }

    /// Linux __inet_dev_addr_type on the local table: the type of
    /// `addr` as if only `dev` existed (any device for None)
    pub fn dev_addr_type(&self, dev: Option<&NetDevice>, addr: Ipv4Addr) -> RouteType {
        if addr.is_unspecified() || addr.is_broadcast() {
            return RouteType::Broadcast;
        }
        if addr.is_multicast() {
            return RouteType::Multicast;
        }
        let key = FlowKey {
            daddr: addr,
            ..Default::default()
        };
        let g = crate::sync::rcu::read_lock();
        match self.lookup_table(&g, RT_TABLE_LOCAL, &key) {
            Ok(Some(e)) if dev.is_none_or(|d| e.oif() == d.ifindex()) => e.rtype,
            _ => RouteType::Unicast,
        }
    }

    /// Insert `e` into its table (created if missing), RTNL held
    fn insert(&self, e: FibEntry, nlflags: u16) -> Result<Arc<FibEntry>, KernelError> {
        let t = self.new_table(e.table)?;
        let new = try_arc(e)?;
        t.insert(&new, nlflags)?;
        Ok(new)
    }

    /// Mark dead the live routes `pred` picks, of table `table` or of
    /// all (the marking of Linux fib_sync_down_dev / fib_sync_down_addr;
    /// `pfsrc`: for a preferred source gone, announced when flushed).
    /// RTNL held; returns how many.
    fn mark_dead(
        &self,
        table: Option<u32>,
        pfsrc: bool,
        mut pred: impl FnMut(&FibEntry) -> bool,
    ) -> usize {
        let g = crate::sync::rcu::read_lock();
        let mut n = 0;
        for t in self.tables(&g) {
            if table.is_some_and(|id| id != t.id) {
                continue;
            }
            for e in t.entries(&g).filter(|e| !e.dead() && pred(e)) {
                if pfsrc {
                    e.pfsrc_removed.store(true, Relaxed);
                }
                e.fib_flags.fetch_or(RTNH_F_DEAD, Relaxed);
                n += 1;
            }
        }
        n
    }

    /// Unlink every dead route, one walk per table (Linux fib_flush's
    /// fib_table_flush calls, flush_all false); RTNL held. Those gone
    /// with their preferred source go to `pfsrc` while it has room (to
    /// be announced), the others are freed after a grace period.
    /// Returns how many went.
    fn flush(&self, pfsrc: &mut Vec<RcuUnlinked<FibLink>>) -> usize {
        let g = crate::sync::rcu::read_lock();
        let mut n = 0;
        for t in self.tables(&g) {
            n += t.entries.remove_all(FibEntry::dead, |u| {
                t.removed(u.item());
                // Within the reserved capacity: no allocation under the
                // list's lock
                if u.item().pfsrc_removed.load(Relaxed) && pfsrc.len() < pfsrc.capacity() {
                    pfsrc.push(u);
                } else {
                    u.defer();
                }
            });
        }
        n
    }

    /// Unlink the first route of table `id` that `pred` picks
    fn remove_first(
        &self,
        id: u32,
        pred: impl FnMut(&FibEntry) -> bool,
    ) -> Option<RcuUnlinked<FibLink>> {
        let t = self.tables.find(|t| t.id == id)?;
        let gone = t.entries.remove_first(pred)?;
        t.removed(gone.item());
        Some(gone)
    }
}

/// A route change request (Linux struct fib_config)
#[derive(Clone, Default)]
pub struct FibConfig {
    pub table: u32,
    pub dst: Ipv4Addr,
    pub dst_len: u8,
    pub tos: u8,
    /// RTN_* (0 = unspecified, matches any on delete)
    pub rtype: u8,
    pub scope: u8,
    /// 0 = unspecified (matches any on delete)
    pub protocol: u8,
    pub priority: u32,
    pub prefsrc: Option<Ipv4Addr>,
    pub gateway: Option<Ipv4Addr>,
    pub oif: u32,
    /// Nexthop object id (`RTA_NH_ID`, 0 = none).
    pub nh_id: u32,
    /// Inline multipath hops (`RTA_MULTIPATH`).
    pub multipath: Vec<FibNhCfg>,
    pub flags: u32,
    pub nlflags: u16,
    pub nl: NlInfo,
}

impl FibConfig {
    fn table_id(&self) -> u32 {
        if self.table == RT_TABLE_UNSPEC {
            RT_TABLE_MAIN
        } else {
            self.table
        }
    }
}

/// Resolve and validate a new route (Linux fib_create_info / fib_check_nh)
fn fib_create_info(net: &NetNamespace, cfg: &FibConfig) -> Result<FibEntry, KernelError> {
    if cfg.rtype > RTN_MAX {
        return Err(KernelError::InvalidArgument);
    }
    let rtype = RouteType::from_u8(cfg.rtype).ok_or(KernelError::InvalidArgument)?;
    if rtype.min_scope() > cfg.scope {
        return Err(KernelError::InvalidArgument);
    }
    if cfg.flags & (RTNH_F_DEAD | RTNH_F_LINKDOWN) != 0 {
        return Err(KernelError::InvalidArgument);
    }
    let mut e = FibEntry {
        table: cfg.table_id(),
        dst: cfg.dst,
        dst_len: cfg.dst_len,
        tos: cfg.tos,
        rtype,
        scope: cfg.scope,
        protocol: cfg.protocol,
        priority: cfg.priority,
        prefsrc: cfg.prefsrc,
        nh_obj: None,
        nexthops: Vec::new(),
        flags: cfg.flags,
        fib_flags: AtomicU32::new(0),
        pfsrc_removed: AtomicBool::new(false),
        default_idx: AtomicI32::new(-1),
        link: Link::new(),
        rcu: RcuHead::new(),
    };
    if rtype.error().is_some() {
        if cfg.gateway.is_some() || cfg.oif != 0 || cfg.nh_id != 0 || !cfg.multipath.is_empty() {
            return Err(KernelError::InvalidArgument);
        }
        return Ok(e);
    }
    if !matches!(
        rtype,
        RouteType::Unicast
            | RouteType::Local
            | RouteType::Broadcast
            | RouteType::Anycast
            | RouteType::Multicast
    ) {
        return Err(KernelError::InvalidArgument);
    }
    if cfg.scope > RT_SCOPE_HOST {
        return Err(KernelError::InvalidArgument);
    }
    if cfg.nh_id != 0 {
        // Linux fib_create_info: RTA_NH_ID cannot combine with oif/gw/multipath
        // and only applies to unicast routes.
        if cfg.oif != 0
            || cfg.gateway.is_some()
            || !cfg.multipath.is_empty()
            || rtype != RouteType::Unicast
        {
            return Err(KernelError::InvalidArgument);
        }
        let nh = net
            .nexthops
            .find(cfg.nh_id)
            .ok_or(KernelError::InvalidArgument)?;
        e.nh_obj = Some(nh);
    } else if !cfg.multipath.is_empty() {
        if rtype != RouteType::Unicast {
            return Err(KernelError::InvalidArgument);
        }
        e.nexthops
            .try_reserve_exact(cfg.multipath.len())
            .map_err(|_| KernelError::OutOfMemory)?;
        for hop in &cfg.multipath {
            if hop.flags & (RTNH_F_DEAD | RTNH_F_LINKDOWN) != 0 {
                return Err(KernelError::InvalidArgument);
            }
            let (dev, scope) = if let Some(gw) = hop.gateway {
                fib_check_nh_gw_for_dev(net, hop.oif, gw, cfg.table, cfg.scope, hop.flags)?
            } else {
                if hop.flags & RTNH_F_ONLINK != 0 {
                    return Err(KernelError::InvalidArgument);
                }
                let dev = net.dev_get_by_index(hop.oif).ok_or(KernelError::NoDevice)?;
                if !dev.is_up() {
                    return Err(KernelError::NetworkDown);
                }
                (dev, RT_SCOPE_HOST)
            };
            e.nexthops.push(FibNh {
                dev,
                gateway: hop.gateway,
                weight: hop.weight.max(1),
                flags: hop.flags,
                scope,
                nh_flags: AtomicU32::new(0),
                exceptions: try_arc(NhExceptions::default())?,
            });
        }
    } else if cfg.scope == RT_SCOPE_HOST {
        // A local address is being added: no gateway, device must exist
        if cfg.gateway.is_some() {
            return Err(KernelError::InvalidArgument);
        }
        let dev = net.dev_get_by_index(cfg.oif).ok_or(KernelError::NoDevice)?;
        e.nexthops
            .try_reserve_exact(1)
            .map_err(|_| KernelError::OutOfMemory)?;
        e.nexthops.push(FibNh {
            dev,
            gateway: None,
            weight: 1,
            flags: cfg.flags,
            scope: RT_SCOPE_NOWHERE,
            nh_flags: AtomicU32::new(0),
            exceptions: try_arc(NhExceptions::default())?,
        });
    } else if let Some(gw) = cfg.gateway {
        let (dev, scope) =
            fib_check_nh_gw_for_dev(net, cfg.oif, gw, cfg.table, cfg.scope, cfg.flags)?;
        e.nexthops
            .try_reserve_exact(1)
            .map_err(|_| KernelError::OutOfMemory)?;
        e.nexthops.push(FibNh {
            dev,
            gateway: Some(gw),
            weight: 1,
            flags: cfg.flags,
            scope,
            nh_flags: AtomicU32::new(0),
            exceptions: try_arc(NhExceptions::default())?,
        });
    } else {
        if cfg.flags & RTNH_F_ONLINK != 0 {
            return Err(KernelError::InvalidArgument);
        }
        let dev = net.dev_get_by_index(cfg.oif).ok_or(KernelError::NoDevice)?;
        if !dev.is_up() {
            return Err(KernelError::NetworkDown);
        }
        e.nexthops
            .try_reserve_exact(1)
            .map_err(|_| KernelError::OutOfMemory)?;
        e.nexthops.push(FibNh {
            dev,
            gateway: None,
            weight: 1,
            flags: cfg.flags,
            scope: RT_SCOPE_HOST,
            nh_flags: AtomicU32::new(0),
            exceptions: try_arc(NhExceptions::default())?,
        });
    }
    if let Some(p) = cfg.prefsrc {
        let own = rtype == RouteType::Local && !cfg.dst.is_unspecified() && p == cfg.dst;
        if !own && net.fib.addr_type(p) != RouteType::Local {
            return Err(KernelError::InvalidArgument);
        }
    }
    Ok(e)
}

/// Gateway nexthop check (Linux fib_check_nh_v4_gw): the gateway must be
/// reachable by a link/host-scope route (ENETUNREACH otherwise) of the
/// route's own table `table`, else of any, through an up device
/// (ENETDOWN). The device and the nexthop's scope.
pub(crate) fn fib_check_nh_gw_for_dev(
    net: &NetNamespace,
    oif: u32,
    gw: Ipv4Addr,
    table: u32,
    scope: u8,
    flags: u32,
) -> Result<(Arc<NetDevice>, u8), KernelError> {
    if flags & RTNH_F_ONLINK != 0 {
        if scope >= RT_SCOPE_LINK {
            return Err(KernelError::InvalidArgument);
        }
        let dev = net.dev_get_by_index(oif).ok_or(KernelError::NoDevice)?;
        if !dev.is_up() {
            return Err(KernelError::NetworkDown);
        }
        if net.fib.addr_type(gw) != RouteType::Unicast {
            return Err(KernelError::InvalidArgument);
        }
        return Ok((dev, RT_SCOPE_LINK));
    }
    let key = FlowKey {
        daddr: gw,
        oif,
        scope: scope.saturating_add(1).max(RT_SCOPE_LINK),
        iif: crate::net::inet::route::LOOPBACK_IFINDEX,
        ignore_linkstate: true,
        ..Default::default()
    };
    let res = match net.fib.lookup_own(table, &key) {
        Some(r) => r,
        None => net.fib.lookup(&key)?,
    };
    if res.rtype != RouteType::Unicast && res.rtype != RouteType::Local {
        return Err(KernelError::InvalidArgument);
    }
    let dev = res
        .select_nh(&key, net.hash_mix)
        .map_err(|_| KernelError::InvalidArgument)?
        .dev;
    if !dev.is_up() {
        return Err(KernelError::NetworkDown);
    }
    Ok((dev, res.scope))
}

/// Add a route (Linux fib_table_insert); notifies RTNLGRP_IPV4_ROUTE
pub fn fib_table_insert(
    _rtnl: &RtnlGuard,
    net: &NetNamespace,
    cfg: &FibConfig,
) -> Result<(), KernelError> {
    if cfg.dst_len > 32 {
        return Err(KernelError::InvalidArgument);
    }
    if cfg.dst.0 & !inet_make_mask(cfg.dst_len).0 != 0 {
        return Err(KernelError::InvalidArgument);
    }
    let e = fib_create_info(net, cfg)?;
    let e = net.fib.insert(e, cfg.nlflags)?;
    rtnetlink::notify_route(net, &e, rtnetlink::RTM_NEWROUTE, cfg.nl);
    Ok(())
}

/// Delete the first route matching `cfg` (Linux fib_table_delete):
/// unspecified type/protocol/prefsrc/priority/gateway/oif and scope
/// RT_SCOPE_NOWHERE match anything; ESRCH if none
pub fn fib_table_delete(
    _rtnl: &RtnlGuard,
    net: &NetNamespace,
    cfg: &FibConfig,
) -> Result<(), KernelError> {
    if cfg.dst_len > 32 {
        return Err(KernelError::InvalidArgument);
    }
    let removed = net.fib.remove_first(cfg.table_id(), |e| {
        if !(e.dst == cfg.dst
            && e.dst_len == cfg.dst_len
            && e.tos == cfg.tos
            && (cfg.rtype == 0 || e.rtype as u8 == cfg.rtype)
            && (cfg.scope == RT_SCOPE_NOWHERE || e.scope == cfg.scope)
            && (cfg.prefsrc.is_none() || e.prefsrc == cfg.prefsrc)
            && (cfg.protocol == 0 || e.protocol == cfg.protocol)
            && (cfg.priority == 0 || e.priority == cfg.priority))
        {
            return false;
        }
        if cfg.nh_id != 0 {
            return e.nh_id() == Some(cfg.nh_id);
        }
        if !cfg.multipath.is_empty() {
            return e.nh_obj.is_none()
                && e.nexthops.len() == cfg.multipath.len()
                && e.nexthops.iter().zip(&cfg.multipath).all(|(nh, h)| {
                    (h.oif == 0 || nh.oif() == h.oif)
                        && (h.gateway.is_none() || nh.gateway == h.gateway)
                });
        }
        if e.nh_obj.is_some() {
            return cfg.oif == 0 && cfg.gateway.is_none();
        }
        (cfg.oif == 0 || e.oif() == cfg.oif)
            && (cfg.gateway.is_none() || e.first_gateway() == cfg.gateway)
    });
    let Some(e) = removed else {
        return Err(KernelError::NoProcess);
    };
    rtnetlink::notify_route(net, e.item(), rtnetlink::RTM_DELROUTE, cfg.nl);
    e.defer();
    Ok(())
}

/// Add or delete a route an address implies (Linux fib_magic): unicast
/// goes to the main table, the other types to local; preferred source
/// `prim` (the local address of the subnet's primary). Failures are
/// ignored, as Linux does.
#[allow(clippy::too_many_arguments)]
fn fib_magic(
    rtnl: &RtnlGuard,
    net: &NetNamespace,
    add: bool,
    rtype: RouteType,
    dst: Ipv4Addr,
    dst_len: u8,
    dev: &NetDevice,
    prim: Ipv4Addr,
    priority: u32,
) {
    let cfg = FibConfig {
        table: if rtype == RouteType::Unicast {
            RT_TABLE_MAIN
        } else {
            RT_TABLE_LOCAL
        },
        dst,
        dst_len,
        rtype: rtype as u8,
        scope: if rtype == RouteType::Local {
            RT_SCOPE_HOST
        } else {
            RT_SCOPE_LINK
        },
        protocol: RTPROT_KERNEL,
        priority,
        prefsrc: Some(prim),
        oif: dev.ifindex(),
        nlflags: if add { NLM_F_CREATE | NLM_F_APPEND } else { 0 },
        ..Default::default()
    };
    let _ = if add {
        fib_table_insert(rtnl, net, &cfg)
    } else {
        fib_table_delete(rtnl, net, &cfg)
    };
}

/// The first address of `dev` in subnet `prefix/prefixlen`, while `g`
/// is held (Linux inet_ifa_byprefix: primaries come first)
fn ifa_byprefix<'a>(
    dev: &'a NetDevice,
    g: &'a RcuReadGuard,
    prefix: Ipv4Addr,
    prefixlen: u8,
) -> Option<&'a InIfaddr> {
    dev.in_dev()
        .addrs(g)
        .find(|i| i.prefixlen == prefixlen && i.matches(prefix))
}

/// Install the routes for `ifa` (Linux fib_add_ifaddr); existing ones are
/// kept
pub fn fib_add_ifaddr(rtnl: &RtnlGuard, net: &NetNamespace, dev: &NetDevice, ifa: &InIfaddr) {
    let mask = ifa.mask();
    let addr = ifa.local;
    let prefix = ifa.prefix();
    let prim = if ifa.is_secondary() {
        let g = crate::sync::rcu::read_lock();
        match ifa_byprefix(dev, &g, prefix, ifa.prefixlen) {
            Some(p) => p.local,
            None => return,
        }
    } else {
        ifa.local
    };
    let magic =
        |rtype, dst, len, prio| fib_magic(rtnl, net, true, rtype, dst, len, dev, prim, prio);
    magic(RouteType::Local, addr, 32, 0);
    if !dev.is_up() {
        return;
    }
    // A broadcast address explicitly assigned
    if !ifa.broadcast.is_unspecified() && !ifa.broadcast.is_broadcast() {
        magic(RouteType::Broadcast, ifa.broadcast, 32, 0);
    }
    if !prefix.is_unspecified() && !ifa.is_secondary() && (prefix != addr || ifa.prefixlen < 32) {
        if ifa.flags() & IFA_F_NOPREFIXROUTE == 0 {
            let t = if dev.is_loopback() {
                RouteType::Local
            } else {
                RouteType::Unicast
            };
            magic(t, prefix, ifa.prefixlen, ifa.rt_priority());
        }
        // The network broadcast address, where it makes sense
        if ifa.prefixlen < 31 {
            magic(RouteType::Broadcast, Ipv4Addr(prefix.0 | !mask.0), 32, 0);
        }
    }
}

/// An address's metric changes (Linux fib_modify_prefix_metric, from
/// inet_rtm_newaddr's NLM_F_REPLACE): its prefix route is added at
/// `new_metric`, then the one at its old metric deleted
pub fn fib_modify_prefix_metric(
    rtnl: &RtnlGuard,
    net: &NetNamespace,
    dev: &NetDevice,
    ifa: &InIfaddr,
    new_metric: u32,
) {
    let prefix = ifa.prefix();
    if !dev.is_up()
        || ifa.is_secondary()
        || ifa.flags() & IFA_F_NOPREFIXROUTE != 0
        || prefix.is_unspecified()
        || (prefix == ifa.local && ifa.prefixlen == 32)
    {
        return;
    }
    let t = if dev.is_loopback() {
        RouteType::Local
    } else {
        RouteType::Unicast
    };
    let (len, prim) = (ifa.prefixlen, ifa.local);
    fib_magic(rtnl, net, true, t, prefix, len, dev, prim, new_metric);
    fib_magic(
        rtnl,
        net,
        false,
        t,
        prefix,
        len,
        dev,
        prim,
        ifa.rt_priority(),
    );
}

/// Which of a deleted address's routes another address of the device
/// still implies (Linux fib_del_ifaddr's `ok` bits)
const LOCAL_OK: u32 = 1;
const BRD_OK: u32 = 2;
const BRD0_OK: u32 = 4;
const BRD1_OK: u32 = 8;

/// What fib_del_ifaddr's scan of the remaining addresses found: the
/// preferred source of the address's routes (its subnet's primary),
/// the routes still implied, and whether the address itself is gone
struct DelScan {
    prim: Ipv4Addr,
    ok: u32,
    gone: bool,
}

/// Linux fib_del_ifaddr's scan of `dev`'s addresses; when promoting a
/// secondary, `iprim` is the outgoing primary whose subnet is ignored so
/// stale broadcast/local routes referencing it are removed. Returns `None`
/// if a secondary `ifa` has no matching primary.
fn del_ifaddr_scan(dev: &NetDevice, ifa: &InIfaddr, iprim: Option<&InIfaddr>) -> Option<DelScan> {
    let g = crate::sync::rcu::read_lock();
    let mask = ifa.mask();
    let brd = Ipv4Addr(ifa.address.0 | !mask.0);
    let any = Ipv4Addr(ifa.address.0 & mask.0);
    let prim: &InIfaddr = if ifa.is_secondary() {
        let p = ifa_byprefix(dev, &g, any, ifa.prefixlen)?;
        if let Some(ip) = iprim
            && !core::ptr::eq(ip, p)
        {
            return None;
        }
        p
    } else {
        ifa
    };
    let (mut ok, mut gone, mut same_prefsrc) = (0, true, false);
    let mut prim1: Option<&InIfaddr> = None;
    for ifa1 in dev.in_dev().addrs(&g) {
        if core::ptr::eq(ifa1, ifa) {
            // Promotion, keep the IP
            gone = false;
            continue;
        }
        // Ignore IFAs from the outgoing primary's subnet (Linux fib_del_ifaddr)
        if let Some(ip) = iprim
            && ifa1.prefixlen == ip.prefixlen
            && ip.matches(ifa1.address)
        {
            continue;
        }
        // Ignore an address using another primary IP (prefsrc)
        if ifa1.is_secondary() {
            if ifa1.prefixlen == prim.prefixlen && prim.matches(ifa1.address) {
                // Another address of our subnet
                prim1 = Some(prim);
            } else {
                // Among the secondaries: same_prefsrc is known now
                if !same_prefsrc {
                    continue;
                }
                if prim1.is_none_or(|p| ifa1.prefixlen != p.prefixlen || !p.matches(ifa1.address)) {
                    prim1 = ifa_byprefix(dev, &g, ifa1.address, ifa1.prefixlen);
                }
                match prim1 {
                    Some(p) if p.local == prim.local => {}
                    _ => continue,
                }
            }
        } else {
            if prim.local != ifa1.local {
                continue;
            }
            prim1 = Some(ifa1);
            if !core::ptr::eq(prim, ifa1) {
                same_prefsrc = true;
            }
        }
        if ifa.local == ifa1.local {
            ok |= LOCAL_OK;
        }
        if ifa.broadcast == ifa1.broadcast {
            ok |= BRD_OK;
        }
        if brd == ifa1.broadcast {
            ok |= BRD1_OK;
        }
        if any == ifa1.broadcast {
            ok |= BRD0_OK;
        }
        // A primary has network specific broadcasts
        if prim1.is_some_and(|p| core::ptr::eq(p, ifa1)) && ifa1.prefixlen < 31 {
            let m1 = ifa1.mask();
            let brd1 = Ipv4Addr(ifa1.address.0 | !m1.0);
            let any1 = Ipv4Addr(ifa1.address.0 & m1.0);
            if !any1.is_unspecified() {
                if ifa.broadcast == brd1 || ifa.broadcast == any1 {
                    ok |= BRD_OK;
                }
                if brd == brd1 || brd == any1 {
                    ok |= BRD1_OK;
                }
                if any == brd1 || any == any1 {
                    ok |= BRD0_OK;
                }
            }
        }
    }
    Some(DelScan {
        prim: prim.local,
        ok,
        gone,
    })
}

/// Remove the routes of `ifa`, already off `dev`'s list (Linux
/// fib_del_ifaddr): those another address of the device still implies
/// stay; once the address is gone from the device, routes preferring
/// it as source are flushed (fib_sync_down_addr) and announced
pub fn fib_del_ifaddr(
    rtnl: &RtnlGuard,
    net: &NetNamespace,
    dev: &NetDevice,
    ifa: &InIfaddr,
    iprim: Option<&InIfaddr>,
) {
    let Some(scan) = del_ifaddr_scan(dev, ifa, iprim) else {
        return;
    };
    let mask = ifa.mask();
    let brd = Ipv4Addr(ifa.address.0 | !mask.0);
    let any = Ipv4Addr(ifa.address.0 & mask.0);
    let del = |rtype, dst, len| fib_magic(rtnl, net, false, rtype, dst, len, dev, scan.prim, 0);
    let mut subnet = false;
    if !ifa.is_secondary() && !any.is_unspecified() && (any != ifa.local || ifa.prefixlen < 32) {
        if ifa.flags() & IFA_F_NOPREFIXROUTE == 0 {
            let t = if dev.is_loopback() {
                RouteType::Local
            } else {
                RouteType::Unicast
            };
            del(t, any, ifa.prefixlen);
        }
        subnet = true;
    }
    if scan.ok & BRD_OK == 0 {
        del(RouteType::Broadcast, ifa.broadcast, 32);
    }
    if subnet && ifa.prefixlen < 31 {
        if scan.ok & BRD1_OK == 0 {
            del(RouteType::Broadcast, brd, 32);
        }
        if scan.ok & BRD0_OK == 0 {
            del(RouteType::Broadcast, any, 32);
        }
    }
    if scan.ok & LOCAL_OK == 0 {
        del(RouteType::Local, ifa.local, 32);
        // The local address finally disappeared: flush stray routes
        // Local on any device keeps its routes (Linux
        // inet_addr_type_dev_table: __inet_dev_addr_type with no device)
        if scan.gone && net.fib.dev_addr_type(None, ifa.local) != RouteType::Local {
            let n = fib_sync_down_addr(rtnl, net, ifa.local);
            if n > 0 {
                fib_flush(rtnl, net, n);
            }
        }
    }
}

/// Mark dead the main-table routes preferring `local` as source (Linux
/// fib_sync_down_addr, no l3mdev); returns how many
fn fib_sync_down_addr(_rtnl: &RtnlGuard, net: &NetNamespace, local: Ipv4Addr) -> usize {
    if local.is_unspecified() {
        return 0;
    }
    net.fib
        .mark_dead(Some(RT_TABLE_MAIN), true, |e| e.prefsrc == Some(local))
}

/// Mark dead the routes through `dev` (Linux fib_sync_down_dev for
/// NETDEV_DOWN / NETDEV_UNREGISTER): all of them when `force`, else all
/// but host-scope ones (local addresses stay reachable on a down
/// device); for multipath routes, marks only matching hops dead and kills
/// the route only when all hops are dead, or when the device leaves
/// (`unregister`: a hop kept would hold it for ever). Returns how many
/// routes went dead.
fn fib_sync_down_dev(
    _rtnl: &RtnlGuard,
    net: &NetNamespace,
    dev: &NetDevice,
    force: bool,
    unregister: bool,
) -> usize {
    net.fib.mark_dead(None, false, |e| {
        if e.nh_obj.is_some() || e.nexthops.is_empty() {
            return false;
        }
        if !force && e.scope == RT_SCOPE_HOST {
            return false;
        }
        let mine = |nh: &&FibNh| core::ptr::eq(Arc::as_ptr(&nh.dev), dev);
        // Every hop of it is marked
        if e.nexthops
            .iter()
            .filter(mine)
            .filter(|nh| nh.mark_dead())
            .count()
            == 0
        {
            return unregister && e.nexthops.iter().any(|nh| mine(&nh));
        }
        unregister || e.nexthops.iter().all(FibNh::is_dead)
    })
}

/// `dev`'s MTU changed from `orig`: so do the path MTUs learned on the
/// nexthops through it (Linux fib_sync_mtu; nexthop objects:
/// `nexthop_sync_mtu`)
pub fn fib_sync_mtu(_rtnl: &RtnlGuard, net: &NetNamespace, dev: &NetDevice, orig: u32) {
    let new = dev.mtu();
    let g = crate::sync::rcu::read_lock();
    for e in net.fib.entries(&g) {
        for nh in &e.nexthops {
            if core::ptr::eq(Arc::as_ptr(&nh.dev), dev) {
                nh.exceptions.update_mtu(new, orig);
            }
        }
    }
}

/// Clear `RTNH_F_DEAD` on surviving multipath hops through `dev` when `dev`
/// comes back up (Linux `fib_sync_up`).
pub fn fib_sync_up(_rtnl: &RtnlGuard, net: &NetNamespace, dev: &NetDevice) {
    let idx = dev.ifindex();
    let g = crate::sync::rcu::read_lock();
    for e in net.fib.entries(&g) {
        if e.dead() || e.nh_obj.is_some() {
            continue;
        }
        for nh in &e.nexthops {
            if nh.oif() == idx && nh.is_dead() {
                nh.clear_dead();
            }
        }
    }
}

/// Flush all routes referencing nexthop object `nh_id`, emitting
/// `RTM_DELROUTE` notifications (Linux `fib_flush_external` /
/// `remove_nexthop_from_fib`).
pub fn fib_flush_nexthop(rtnl: &RtnlGuard, net: &NetNamespace, nh_id: u32) {
    let n = net.fib.mark_dead(None, true, |e| e.nh_id() == Some(nh_id));
    if n > 0 {
        fib_flush(rtnl, net, n);
    }
}

/// Unlink every dead route (Linux fib_flush). The `announce` routes
/// fib_sync_down_addr marked get RTM_DELROUTE (Linux fib_table_flush's
/// pfsrc_removed rtmsg_fib; one the list has no memory for is dropped,
/// as rtmsg_fib drops one); the others go silently. hk has no route
/// cache to flush after (Linux rt_cache_flush).
fn fib_flush(_rtnl: &RtnlGuard, net: &NetNamespace, announce: usize) {
    let mut pfsrc = Vec::new();
    let _ = pfsrc.try_reserve_exact(announce);
    net.fib.flush(&mut pfsrc);
    for u in pfsrc {
        rtnetlink::notify_route(net, u.item(), rtnetlink::RTM_DELROUTE, NlInfo::default());
        u.defer();
    }
}

/// Drop the routes through `dev` (Linux fib_disable_ip): all of them
/// when `force`, else all but host-scope ones; with `unregister` also
/// the multipath routes with other hops (Linux event ==
/// NETDEV_UNREGISTER). Like Linux, no RTM_DELROUTE is sent for these.
/// Its ARP entries go too (arp_ifdown).
pub fn fib_disable_ip(
    rtnl: &RtnlGuard,
    net: &NetNamespace,
    dev: &NetDevice,
    force: bool,
    unregister: bool,
) {
    if fib_sync_down_dev(rtnl, net, dev, force, unregister) > 0 {
        fib_flush(rtnl, net, 0);
    }
    crate::net::arp::arp_tbl().flush_dev(dev);
}

/// An address left `dev` (Linux fib_inetaddr_event NETDEV_DOWN): its
/// routes go, then every route through `dev` once it has no address
pub fn fib_inetaddr_down(rtnl: &RtnlGuard, net: &NetNamespace, dev: &NetDevice, ifa: &InIfaddr) {
    fib_del_ifaddr(rtnl, net, dev, ifa, None);
    if !dev.in_dev().has_addrs() {
        fib_disable_ip(rtnl, net, dev, true, false);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(a: u8, b: u8, c: u8, d: u8) -> Ipv4Addr {
        Ipv4Addr::new(a, b, c, d)
    }

    fn entry(table: u32, dst: Ipv4Addr, len: u8, rtype: RouteType, prio: u32) -> FibEntry {
        FibEntry {
            table,
            dst,
            dst_len: len,
            tos: 0,
            rtype,
            scope: if rtype == RouteType::Local {
                RT_SCOPE_HOST
            } else {
                RT_SCOPE_UNIVERSE
            },
            protocol: RTPROT_BOOT,
            priority: prio,
            prefsrc: None,
            nh_obj: None,
            nexthops: Vec::new(),
            flags: 0,
            fib_flags: AtomicU32::new(0),
            pfsrc_removed: AtomicBool::new(false),
            default_idx: AtomicI32::new(-1),
            link: Link::new(),
            rcu: RcuHead::new(),
        }
    }

    impl FibEntry {
        /// An unlinked copy
        fn dup(&self) -> Self {
            let mut e = entry(
                self.table,
                self.dst,
                self.dst_len,
                self.rtype,
                self.priority,
            );
            e.scope = self.scope;
            e.protocol = self.protocol;
            e
        }
    }

    fn table_len(f: &Fib, id: u32) -> usize {
        let g = crate::sync::rcu::read_lock();
        f.get_table(&g, id).map_or(0, |t| t.entries(&g).count())
    }

    fn key(d: Ipv4Addr) -> FlowKey {
        FlowKey {
            daddr: d,
            ..Default::default()
        }
    }

    #[test]
    fn longest_prefix_and_local_first() {
        let f = Fib::new().unwrap();
        let c = NLM_F_CREATE;
        f.insert(
            entry(RT_TABLE_MAIN, ip(0, 0, 0, 0), 0, RouteType::Unicast, 0),
            c,
        )
        .unwrap();
        f.insert(
            entry(RT_TABLE_MAIN, ip(10, 0, 2, 0), 24, RouteType::Unicast, 0),
            c,
        )
        .unwrap();
        f.insert(
            entry(RT_TABLE_LOCAL, ip(10, 0, 2, 15), 32, RouteType::Local, 0),
            c,
        )
        .unwrap();
        assert_eq!(f.lookup(&key(ip(10, 0, 2, 3))).unwrap().dst_len, 24);
        assert_eq!(f.lookup(&key(ip(8, 8, 8, 8))).unwrap().dst_len, 0);
        assert_eq!(
            f.lookup(&key(ip(10, 0, 2, 15))).unwrap().rtype,
            RouteType::Local
        );
        assert_eq!(f.addr_type(ip(10, 0, 2, 15)), RouteType::Local);
        assert_eq!(f.addr_type(ip(10, 0, 2, 16)), RouteType::Unicast);
    }

    #[test]
    fn no_route_and_error_types() {
        let f = Fib::new().unwrap();
        assert!(matches!(
            f.lookup(&key(ip(1, 2, 3, 4))),
            Err(KernelError::NetworkUnreachable)
        ));
        f.insert(
            entry(RT_TABLE_MAIN, ip(1, 2, 3, 0), 24, RouteType::Unreachable, 0),
            NLM_F_CREATE,
        )
        .unwrap();
        assert!(matches!(
            f.lookup(&key(ip(1, 2, 3, 4))),
            Err(KernelError::HostUnreachable)
        ));
        f.insert(
            entry(RT_TABLE_MAIN, ip(5, 0, 0, 0), 8, RouteType::Prohibit, 0),
            NLM_F_CREATE,
        )
        .unwrap();
        assert!(matches!(
            f.lookup(&key(ip(5, 1, 1, 1))),
            Err(KernelError::PermissionDenied)
        ));
    }

    #[test]
    fn duplicate_rules() {
        let f = Fib::new().unwrap();
        let e = entry(RT_TABLE_MAIN, ip(10, 1, 0, 0), 16, RouteType::Unicast, 5);
        assert!(matches!(f.insert(e.dup(), 0), Err(KernelError::NotFound)));
        f.insert(e.dup(), NLM_F_CREATE | NLM_F_EXCL).unwrap();
        assert!(matches!(
            f.insert(e.dup(), NLM_F_CREATE | NLM_F_EXCL),
            Err(KernelError::AlreadyExists)
        ));
        assert!(matches!(
            f.insert(e.dup(), NLM_F_CREATE),
            Err(KernelError::AlreadyExists)
        ));
        // Same prefix, other metric: a separate route
        let mut e2 = e.dup();
        e2.priority = 10;
        f.insert(e2, NLM_F_CREATE | NLM_F_EXCL).unwrap();
        assert_eq!(table_len(&f, RT_TABLE_MAIN), 2);
        // Lower metric wins
        assert_eq!(f.lookup(&key(ip(10, 1, 2, 3))).unwrap().priority, 5);
        // Same key, other route: before the first (append: after the
        // last) of its key and priority
        let mut e4 = e.dup();
        e4.scope = RT_SCOPE_LINK;
        f.insert(e4, NLM_F_CREATE).unwrap();
        let mut e5 = e.dup();
        e5.protocol = RTPROT_KERNEL;
        f.insert(e5, NLM_F_CREATE | NLM_F_APPEND).unwrap();
        let order = |f: &Fib| {
            let g = crate::sync::rcu::read_lock();
            let t = f.get_table(&g, RT_TABLE_MAIN).unwrap();
            t.entries(&g)
                .map(|x| (x.priority, x.scope, x.protocol))
                .collect::<Vec<_>>()
        };
        let (u, l) = (RT_SCOPE_UNIVERSE, RT_SCOPE_LINK);
        assert_eq!(
            order(&f),
            [
                (5, l, RTPROT_BOOT),
                (5, u, RTPROT_BOOT),
                (5, u, RTPROT_KERNEL),
                (10, u, RTPROT_BOOT)
            ]
        );
        // Replace takes the first's place and keeps the count
        let mut e3 = e.dup();
        e3.protocol = 9;
        f.insert(e3, NLM_F_CREATE | NLM_F_REPLACE).unwrap();
        assert_eq!(table_len(&f, RT_TABLE_MAIN), 4);
        assert_eq!(order(&f)[0], (5, u, 9));
    }

    #[test]
    fn scope_filter() {
        let f = Fib::new().unwrap();
        f.insert(
            entry(RT_TABLE_MAIN, ip(0, 0, 0, 0), 0, RouteType::Unicast, 0),
            NLM_F_CREATE,
        )
        .unwrap();
        let k = FlowKey {
            daddr: ip(10, 0, 2, 2),
            scope: RT_SCOPE_LINK,
            ..Default::default()
        };
        // A gateway reachable only via a universe-scope route is not
        // directly reachable
        assert!(f.lookup(&k).is_err());
    }

    /// Many routes marked dead go in one flush, every table walked once
    /// (Linux fib_sync_down_addr + fib_flush): only main-table routes
    /// with the preferred source are marked, a dead route is no longer
    /// found, the rest stay in order, and the marked ones are handed
    /// back for announcing while there is room
    #[test]
    fn flush_dead() {
        const N: u32 = 600;
        let f = Fib::new().unwrap();
        let src = ip(192, 0, 2, 10);
        let mut add = |table, dst: Ipv4Addr, prefsrc| {
            let rtype = if table == RT_TABLE_LOCAL {
                RouteType::Local
            } else {
                RouteType::Unicast
            };
            let mut e = entry(table, dst, 32, rtype, 0);
            e.prefsrc = prefsrc;
            f.insert(e, NLM_F_CREATE).unwrap();
        };
        for i in 0..N {
            let d = Ipv4Addr(u32::from_be_bytes([198, 51, 0, 0]) + i);
            // Every other main route prefers `src`
            add(RT_TABLE_MAIN, d, (i % 2 == 0).then_some(src));
        }
        add(RT_TABLE_LOCAL, src, Some(src));
        let n = f.mark_dead(Some(RT_TABLE_MAIN), true, |e| e.prefsrc == Some(src));
        assert_eq!(n, N as usize / 2);
        // Marked again: nothing new
        assert_eq!(
            f.mark_dead(Some(RT_TABLE_MAIN), true, |e| e.prefsrc == Some(src)),
            0
        );
        assert!(matches!(
            f.lookup(&key(ip(198, 51, 0, 0))),
            Err(KernelError::NetworkUnreachable)
        ));
        assert_eq!(
            f.lookup(&key(ip(198, 51, 0, 1))).unwrap().dst,
            ip(198, 51, 0, 1)
        );
        // Room for some: the rest are freed unannounced
        let mut pfsrc = Vec::with_capacity(10);
        assert_eq!(f.flush(&mut pfsrc), N as usize / 2);
        assert_eq!(pfsrc.len(), 10);
        assert!(pfsrc.iter().all(|u| u.item().prefsrc == Some(src)));
        pfsrc.into_iter().for_each(RcuUnlinked::defer);
        assert_eq!(table_len(&f, RT_TABLE_MAIN), N as usize / 2);
        assert_eq!(table_len(&f, RT_TABLE_LOCAL), 1);
        let g = crate::sync::rcu::read_lock();
        let left: Vec<u32> = f
            .get_table(&g, RT_TABLE_MAIN)
            .unwrap()
            .entries(&g)
            .map(|e| e.dst.0 - u32::from_be_bytes([198, 51, 0, 0]))
            .collect();
        drop(g);
        assert!(left.iter().all(|i| i % 2 == 1));
        assert!(left.is_sorted());
        // Nothing dead: a flush removes nothing
        assert_eq!(f.flush(&mut Vec::new()), 0);
    }

    #[test]
    fn masks() {
        use crate::net::inet::ifaddr::inet_mask_len;
        assert_eq!(inet_make_mask(24), ip(255, 255, 255, 0));
        assert_eq!(inet_make_mask(0), ip(0, 0, 0, 0));
        assert_eq!(inet_make_mask(32), ip(255, 255, 255, 255));
        assert_eq!(inet_mask_len(ip(255, 255, 255, 0)), Some(24));
        assert_eq!(inet_mask_len(ip(0, 0, 0, 0)), Some(0));
        assert_eq!(inet_mask_len(ip(255, 0, 255, 0)), None);
    }
}
