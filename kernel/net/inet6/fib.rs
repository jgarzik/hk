//! IPv6 Forwarding Information Base (Linux `net/ipv6/ip6_fib.c`, `route.c`).
//!
//! Per network namespace (`NetNamespace.fib6`): routing tables indexed by
//! `u32` table ID (`RT_TABLE_LOCAL = 255`, `RT_TABLE_MAIN = 254`, and
//! on-demand custom tables). Each table stores [`Fib6Entry`] nodes on an
//! RCU-walked list sorted by `(dst_len DESC, metric ASC)` so longest-prefix
//! match with lowest metric wins without locking on the fast path. Routes
//! of one prefix and metric that differ in device or gateway stand side
//! by side (Linux fib6_add_rt2node, rt6_duplicate_nexthop).
//!
//! ## Locking (thread context only; see `doc/LOCKING.md`)
//!
//! Order: `RTNL` -> `Inet6Dev.addr_list` -> `Fib6.tables` / `Fib6Table.entries`
//! (`RcuList` writer leaf locks). Readers walk under `rcu::read_lock` and
//! never allocate or take a sleeping lock. A route's expiry
//! (`Fib6Entry.expires_ms`) is one word written under RTNL and read by
//! the lookups (Linux fib6_info.expires, READ_ONCE in
//! fib6_check_expired). Expired routes are unlinked by `GC_WORK` under
//! RTNL (Linux fib6_run_gc).

use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering::Relaxed};

use crate::net::NetNamespace;
use crate::net::core::device::{NetDevice, flags as dev_flags};
use crate::net::core::fib_rules::FibRules;
use crate::net::core::rtnl::RtnlGuard;
use crate::net::inet::ifaddr::{IFA_F_NOPREFIXROUTE, IFA_F_PERMANENT};
use crate::net::inet6::fib_rules::{Fib6Rule, fib6_rules_init};
use crate::net::inet6::ifaddr::Inet6Ifaddr;
use crate::net::inet6::ipv6::{IPV6_MIN_MTU, Ipv6Addr};
use crate::net::uapi::{
    NLM_F_CREATE, NLM_F_EXCL, NLM_F_REPLACE, RT_TABLE_LOCAL, RT_TABLE_MAIN, RTPROT_KERNEL,
    RouteType,
};
#[cfg(not(test))]
use crate::sync::IrqSpinlock;
use crate::sync::rcu::{RcuHead, RcuReadGuard};
use crate::util::error::KernelError;
use crate::util::kalloc::try_arc;
use crate::util::list::Link;
use crate::util::rculist::{RcuIter, RcuList};

/// Default IPv6 route metrics (Linux `include/net/ip6_route.h`).
pub const IP6_RT_PRIO_USER: u32 = 1024;
pub const IP6_RT_PRIO_ADDRCONF: u32 = 256;

/// Linux `RTF_*` route flags (`include/uapi/linux/route.h`, `ipv6_route.h`).
pub mod rtf {
    pub const UP: u32 = 0x0001;
    pub const GATEWAY: u32 = 0x0002;
    pub const HOST: u32 = 0x0004;
    pub const REJECT: u32 = 0x0200;
    pub const DEFAULT: u32 = 0x0001_0000;
    pub const ADDRCONF: u32 = 0x0004_0000;
    pub const PREFIX_RT: u32 = 0x0008_0000;
    pub const EXPIRES: u32 = 0x0040_0000;
    pub const LOCAL: u32 = 0x8000_0000;
}

/// Configuration for inserting or deleting an IPv6 route.
#[derive(Clone)]
pub struct Fib6Config {
    pub table: u32,
    pub dst: Ipv6Addr,
    pub dst_len: u8,
    pub src: Ipv6Addr,
    pub src_len: u8,
    pub gateway: Option<Ipv6Addr>,
    pub dev: Option<Arc<NetDevice>>,
    pub prefsrc: Option<Ipv6Addr>,
    pub metric: u32,
    pub rtype: RouteType,
    pub proto: u8,
    pub flags: u32,
    pub mtu: u32,
    pub hoplimit: u8,
    pub expires_ms: u64,
}

impl Default for Fib6Config {
    fn default() -> Self {
        Self {
            table: RT_TABLE_MAIN,
            dst: Ipv6Addr::UNSPECIFIED,
            dst_len: 0,
            src: Ipv6Addr::UNSPECIFIED,
            src_len: 0,
            gateway: None,
            dev: None,
            prefsrc: None,
            metric: IP6_RT_PRIO_USER,
            rtype: RouteType::Unicast,
            proto: RTPROT_KERNEL,
            flags: rtf::UP,
            mtu: 0,
            hoplimit: 0,
            expires_ms: 0,
        }
    }
}

/// One IPv6 routing table entry (Linux `struct fib6_info`).
pub struct Fib6Entry {
    pub table: u32,
    pub dst: Ipv6Addr,
    pub dst_len: u8,
    pub src: Ipv6Addr,
    pub src_len: u8,
    pub gateway: Option<Ipv6Addr>,
    pub dev: Option<Arc<NetDevice>>,
    pub prefsrc: Option<Ipv6Addr>,
    pub metric: u32,
    pub rtype: RouteType,
    pub proto: u8,
    /// `rtf` bits but EXPIRES, which `flags()` adds. Written under
    /// RTNL, read by the lookups with no lock (Linux fib6_flags under
    /// tb6_lock)
    flags: AtomicU32,
    /// The route's own MTU, 0 for none; written and read as `flags`
    /// (Linux fib6_metrics' RTAX_MTU)
    mtu: AtomicU32,
    pub hoplimit: u8,
    /// Monotonic expiry timestamp in ms (`0` = never expires).
    expires_ms: AtomicU64,
    /// Per-route learned PMTU exceptions (Linux `fib6_info.fib6_nh->rt6i_exception_bucket`).
    pub exceptions: crate::net::inet6::route::Rt6Exceptions,
    dead: AtomicBool,
    link: Link,
    rcu: RcuHead,
}

crate::adapter!(pub Fib6EntryList, Fib6Entry, link);
crate::rcu_head!(Fib6Entry, rcu);

use crate::time::monotonic_ms;

impl Fib6Entry {
    pub fn from_cfg(cfg: Fib6Config) -> Self {
        let mut flags = cfg.flags | rtf::UP;
        if cfg.gateway.is_some() {
            flags |= rtf::GATEWAY;
        }
        if cfg.dst_len == 128 {
            flags |= rtf::HOST;
        }
        if cfg.dst_len == 0 {
            flags |= rtf::DEFAULT;
        }
        if matches!(
            cfg.rtype,
            RouteType::Unreachable | RouteType::Prohibit | RouteType::Blackhole
        ) {
            flags |= rtf::REJECT;
        }
        if cfg.rtype == RouteType::Local {
            flags |= rtf::LOCAL;
        }
        flags &= !rtf::EXPIRES;
        Self {
            table: cfg.table,
            dst: cfg.dst.prefix(cfg.dst_len),
            dst_len: cfg.dst_len,
            src: cfg.src.prefix(cfg.src_len),
            src_len: cfg.src_len,
            gateway: cfg.gateway,
            dev: cfg.dev,
            prefsrc: cfg.prefsrc,
            metric: cfg.metric,
            rtype: cfg.rtype,
            proto: cfg.proto,
            flags: AtomicU32::new(flags),
            mtu: AtomicU32::new(cfg.mtu),
            hoplimit: cfg.hoplimit,
            expires_ms: AtomicU64::new(cfg.expires_ms),
            exceptions: crate::net::inet6::route::Rt6Exceptions::default(),
            dead: AtomicBool::new(false),
            link: Link::new(),
            rcu: RcuHead::new(),
        }
    }

    pub fn is_dead(&self) -> bool {
        if self.dead.load(Relaxed) {
            return true;
        }
        let at = self.expires();
        at != 0 && monotonic_ms() >= at
    }

    /// When it expires, monotonic ms; 0: never
    pub fn expires(&self) -> u64 {
        self.expires_ms.load(Relaxed)
    }

    /// Linux fib6_set_expires, or fib6_clean_expires for 0
    pub fn set_expires(&self, _rtnl: &RtnlGuard, at: u64) {
        self.expires_ms.store(at, Relaxed);
        if at != 0 {
            gc_kick();
        }
    }

    /// Its `rtf` bits
    pub fn flags(&self) -> u32 {
        match self.expires() {
            0 => self.own_flags(),
            _ => self.own_flags() | rtf::EXPIRES,
        }
    }

    /// Its `rtf` bits but EXPIRES
    fn own_flags(&self) -> u32 {
        self.flags.load(Relaxed)
    }

    /// Take `bits` from its `rtf` bits (RTNL makes it the one writer)
    fn clear_flags(&self, _rtnl: &RtnlGuard, bits: u32) {
        self.flags.fetch_and(!bits, Relaxed);
    }

    /// The route's own MTU, 0 for none
    pub fn mtu(&self) -> u32 {
        self.mtu.load(Relaxed)
    }

    /// Linux fib6_metric_set of RTAX_MTU
    fn set_mtu(&self, _rtnl: &RtnlGuard, mtu: u32) {
        self.mtu.store(mtu, Relaxed);
    }

    pub fn mark_dead(&self) {
        self.dead.store(true, Relaxed);
    }

    /// True if this entry matches a lookup for `(dst, src, oif)`.
    pub fn matches(&self, dst: Ipv6Addr, src: Ipv6Addr, oif: u32) -> bool {
        if self.is_dead() {
            return false;
        }
        if !dst.prefix_eq(self.dst, self.dst_len) {
            return false;
        }
        if self.src_len != 0 && !src.prefix_eq(self.src, self.src_len) {
            return false;
        }
        if oif != 0 {
            match &self.dev {
                Some(d) if d.ifindex() != oif => return false,
                None if !matches!(
                    self.rtype,
                    RouteType::Blackhole | RouteType::Unreachable | RouteType::Prohibit
                ) =>
                {
                    return false;
                }
                _ => {}
            }
        }
        true
    }

    /// A live route of `o`'s prefix, source prefix and metric (Linux
    /// fib6_add_rt2node: the node's routes of one priority level)
    fn same_level(&self, o: &Self) -> bool {
        !self.is_dead()
            && self.dst == o.dst
            && self.dst_len == o.dst_len
            && self.src == o.src
            && self.src_len == o.src_len
            && self.metric == o.metric
    }

    /// Linux rt6_duplicate_nexthop: the same device and gateway
    fn same_nexthop(&self, o: &Self) -> bool {
        let dev = |e: &Self| e.dev.as_ref().map(|d| d.ifindex());
        dev(self) == dev(o) && self.gateway == o.gateway
    }

    /// Linux rt6_qualify_for_ecmp: through a gateway, and not learned
    /// from a router advertisement
    fn can_ecmp(&self) -> bool {
        self.own_flags() & rtf::ADDRCONF == 0 && self.gateway.is_some()
    }

    /// The route of `dev` for this prefix that `cfg` names by gateway
    /// and `rtf` bits (Linux rt6_get_dflt_router,
    /// addrconf_get_prefix_route)
    fn is_ra_route(&self, cfg: &Fib6Config) -> bool {
        !self.is_dead()
            && self.dst == cfg.dst.prefix(cfg.dst_len)
            && self.dst_len == cfg.dst_len
            && self.dev.as_ref().map(|d| d.ifindex()) == cfg.dev.as_ref().map(|d| d.ifindex())
            && self.gateway == cfg.gateway
            && self.own_flags() & RA_KIND == cfg.flags & RA_KIND
    }
}

/// What tells the routes a router advertisement makes from every
/// other, and apart: the default route through the router has
/// `ADDRCONF | DEFAULT`, a prefix's on-link route `ADDRCONF |
/// PREFIX_RT`. The on-link route of an address set by hand has neither
/// (Linux inet6_addr_add), so no advertisement finds it
const RA_KIND: u32 = rtf::ADDRCONF | rtf::DEFAULT | rtf::PREFIX_RT;

/// The marks of a route an advertised prefix made (Linux
/// addrconf_prefix_rcv)
const RA_PREFIX: u32 = rtf::ADDRCONF | rtf::PREFIX_RT;

/// One IPv6 routing table (Linux `struct fib6_table`).
pub struct Fib6Table {
    pub id: u32,
    entries: RcuList<Fib6EntryList>,
    link: Link,
    rcu: RcuHead,
}

crate::adapter!(pub Fib6TableList, Fib6Table, link);
crate::rcu_head!(Fib6Table, rcu);

impl Fib6Table {
    fn new(id: u32) -> Self {
        Self {
            id,
            entries: RcuList::new(),
            link: Link::new(),
            rcu: RcuHead::new(),
        }
    }

    pub fn entries<'a>(&'a self, g: &'a RcuReadGuard) -> RcuIter<'a, Fib6EntryList> {
        self.entries.iter(g)
    }

    /// Lookup longest-prefix match (lowest metric breaks ties) under a single
    /// RCU read lock (taking an `Arc` directly via `RcuRef::get`, no ABA).
    pub fn lookup(&self, dst: Ipv6Addr, src: Ipv6Addr, oif: u32) -> Option<Arc<Fib6Entry>> {
        let g = crate::sync::rcu::read_lock();
        let mut best: Option<(u8, u32, Arc<Fib6Entry>)> = None;
        for r in self.entries.iter_ref(&g) {
            let e = &*r;
            if !e.matches(dst, src, oif) {
                continue;
            }
            let cand = (e.dst_len, core::cmp::Reverse(e.metric));
            let better = match &best {
                None => true,
                Some((plen, met, _)) => cand > (*plen, core::cmp::Reverse(*met)),
            };
            if better {
                best = Some((e.dst_len, e.metric, r.get()));
            }
        }
        best.map(|(_, _, a)| a)
    }

    /// Insert `entry` into this table under RTNL, preserving `(dst_len
    /// DESC, metric ASC)` order (Linux fib6_add_rt2node). Among the live
    /// routes of its prefix and metric: NLM_F_EXCL refuses if there is
    /// one; NLM_F_REPLACE takes the place of the first that is, as the
    /// new one is or is not, a multipath candidate, else of the first,
    /// and a replaced candidate's fellows go with it; otherwise a route
    /// of the same device and gateway refuses the new one, and any
    /// other stands beside it. The route that refuses, if it expires,
    /// takes from the one refused its lifetime, or none, and its MTU,
    /// and is no router advertisement's any more if the one refused
    /// was not and it has no gateway: it stays the route it is in all
    /// else.
    fn insert(
        &self,
        rtnl: &RtnlGuard,
        entry: Fib6Entry,
        nlflags: u16,
    ) -> Result<Arc<Fib6Entry>, KernelError> {
        let replace = nlflags & NLM_F_REPLACE != 0;
        // Before anything is unlinked: a failure leaves the table as it is
        let new = try_arc(entry)?;
        let first =
            |f: &dyn Fn(&Fib6Entry) -> bool| self.entries.find(|e| e.same_level(&new) && f(e));
        if nlflags & NLM_F_EXCL != 0 && first(&|_| true).is_some() {
            return Err(KernelError::AlreadyExists);
        }
        if replace {
            let old = first(&|e| e.can_ecmp() == new.can_ecmp()).or_else(|| first(&|_| true));
            match old {
                Some(old) => return Ok(self.replace(&old, new)),
                None if nlflags & NLM_F_CREATE == 0 => return Err(KernelError::NotFound),
                None => {}
            }
        } else if let Some(dup) = first(&|e| e.same_nexthop(&new)) {
            if dup.expires() == 0 {
                return Err(KernelError::AlreadyExists);
            }
            dup.set_expires(rtnl, new.expires());
            if new.own_flags() & RA_PREFIX == 0 && dup.gateway.is_none() {
                // The kernel or the administrator now has a route a
                // router advertisement made: no advertisement renews
                // or withdraws it any more
                dup.clear_flags(rtnl, RA_PREFIX);
            }
            if new.mtu() != 0 {
                dup.set_mtu(rtnl, new.mtu());
            }
            return Err(KernelError::AlreadyExists);
        }
        let (plen, met) = (new.dst_len, new.metric);
        self.entries.insert_before(Arc::clone(&new), |e| {
            // Longest prefix first, then lowest metric.
            plen > e.dst_len || (plen == e.dst_len && met < e.metric)
        });
        Ok(new)
    }

    /// Put `new` where `old` is, and unlink `old`, with the other
    /// multipath candidates of its level if it is one
    fn replace(&self, old: &Arc<Fib6Entry>, new: Arc<Fib6Entry>) -> Arc<Fib6Entry> {
        let is = |e: &Fib6Entry, x: &Arc<Fib6Entry>| core::ptr::eq(e, Arc::as_ptr(x));
        self.entries.insert_before(Arc::clone(&new), |e| is(e, old));
        let ecmp = old.can_ecmp();
        self.entries.remove_all(
            |e| is(e, old) || (ecmp && !is(e, &new) && e.same_level(&new) && e.can_ecmp()),
            |gone| {
                gone.item().mark_dead();
                gone.defer();
            },
        );
        new
    }

    /// Delete the first entry matching `cfg` under RTNL.
    fn delete(&self, rtnl: &RtnlGuard, cfg: &Fib6Config) -> Result<Arc<Fib6Entry>, KernelError> {
        let dst = cfg.dst.prefix(cfg.dst_len);
        let src = cfg.src.prefix(cfg.src_len);
        let dev_idx = cfg.dev.as_ref().map(|d| d.ifindex());
        let found = self.entries.find(|e| {
            !e.is_dead()
                && e.dst == dst
                && e.dst_len == cfg.dst_len
                && e.src == src
                && e.src_len == cfg.src_len
                && (cfg.gateway.is_none() || e.gateway == cfg.gateway)
                && (dev_idx.is_none() || e.dev.as_ref().map(|d| d.ifindex()) == dev_idx)
                && (cfg.metric == 0 || e.metric == cfg.metric)
                && (cfg.proto == 0 || e.proto == cfg.proto)
        });
        let Some(arc) = found else {
            return Err(KernelError::NotFound);
        };
        self.unlink(rtnl, &arc);
        Ok(arc)
    }

    /// Take `e` out under RTNL (Linux fib6_del)
    fn unlink(&self, _rtnl: &RtnlGuard, e: &Arc<Fib6Entry>) {
        let target = Arc::as_ptr(e);
        if let Some(removed) = self
            .entries
            .remove_first(|x| core::ptr::eq(core::ptr::from_ref(x), target))
        {
            removed.item().mark_dead();
            removed.defer();
        }
    }

    /// Remove all entries matching `pred` under RTNL.
    fn flush_where(&self, _rtnl: &RtnlGuard, mut pred: impl FnMut(&Fib6Entry) -> bool) -> usize {
        self.entries.remove_all(
            |e| e.is_dead() || pred(e),
            |removed| {
                removed.item().mark_dead();
                removed.defer();
            },
        )
    }
}

impl Fib6Table {
    /// Unlink the expired routes; true if a route that expires is left
    /// (Linux fib6_age): `flush_where` takes the dead, as the expired are
    fn run_gc(&self, rtnl: &RtnlGuard) -> bool {
        self.flush_where(rtnl, |_| false);
        self.entries.find(|e| e.expires() != 0).is_some()
    }
}

/// Per-namespace IPv6 FIB + policy routing rules.
pub struct Fib6 {
    tables: RcuList<Fib6TableList>,
    pub rules: FibRules<Fib6Rule>,
}

impl Fib6 {
    pub fn new() -> Result<Self, KernelError> {
        let tables = RcuList::new();
        // Keep tables sorted ascending by `fib::table_pos(id)` (RT_TABLE_MAIN
        // 0xfe00_0000 before RT_TABLE_LOCAL 0xff00_0000) so multi-part
        // RTM_GETROUTE dumps resume monotonically without skipping tables.
        tables.push_back(try_arc(Fib6Table::new(RT_TABLE_MAIN))?);
        tables.push_back(try_arc(Fib6Table::new(RT_TABLE_LOCAL))?);
        let rules = fib6_rules_init()?;
        Ok(Self { tables, rules })
    }

    pub fn tables<'a>(&'a self, g: &'a RcuReadGuard) -> RcuIter<'a, Fib6TableList> {
        self.tables.iter(g)
    }

    /// Propagate a device MTU change to cached PMTU exceptions on every live
    /// route referencing `dev` (Linux `rt6_mtu_change` / `rt6_exceptions_update_pmtu`).
    pub fn sync_mtu(&self, _rtnl: &RtnlGuard, dev: &NetDevice, new: u32, orig: u32) {
        let idx = dev.ifindex();
        let g = crate::sync::rcu::read_lock();
        for tbl in self.tables.iter(&g) {
            for e in tbl.entries.iter(&g) {
                if e.dev.as_ref().is_some_and(|d| d.ifindex() == idx) {
                    e.exceptions.update_mtu(new, orig);
                }
            }
        }
    }

    pub fn get_table(&self, id: u32) -> Option<Arc<Fib6Table>> {
        self.tables.find(|t| t.id == id)
    }

    fn get_or_create_table(
        &self,
        _rtnl: &RtnlGuard,
        id: u32,
    ) -> Result<Arc<Fib6Table>, KernelError> {
        if let Some(t) = self.get_table(id) {
            return Ok(t);
        }
        let t = try_arc(Fib6Table::new(id))?;
        let key = crate::net::inet::fib::table_pos(id);
        self.tables.insert_before(Arc::clone(&t), |existing| {
            key < crate::net::inet::fib::table_pos(existing.id)
        });
        Ok(t)
    }

    /// Insert a route under RTNL.
    pub fn insert(
        &self,
        rtnl: &RtnlGuard,
        mut cfg: Fib6Config,
        nlflags: u16,
    ) -> Result<Arc<Fib6Entry>, KernelError> {
        if cfg.dst_len > 128 || cfg.src_len > 128 {
            return Err(KernelError::InvalidArgument);
        }
        if cfg.mtu != 0 && cfg.mtu < IPV6_MIN_MTU {
            return Err(KernelError::InvalidArgument);
        }
        if cfg.table == 0 {
            cfg.table = if cfg.rtype == RouteType::Local {
                RT_TABLE_LOCAL
            } else {
                RT_TABLE_MAIN
            };
        }
        let expires = cfg.expires_ms != 0;
        let table = self.get_or_create_table(rtnl, cfg.table)?;
        let e = table.insert(rtnl, Fib6Entry::from_cfg(cfg), nlflags)?;
        if expires {
            gc_kick();
        }
        Ok(e)
    }

    /// The route a router advertisement made on `cfg.dev` for
    /// `cfg.dst`: through `cfg.gateway`, with `cfg.flags` (Linux
    /// rt6_get_dflt_router, addrconf_get_prefix_route)
    pub fn ra_route(&self, cfg: &Fib6Config) -> Option<Arc<Fib6Entry>> {
        self.get_table(cfg.table)?
            .entries
            .find(|e| e.is_ra_route(cfg))
    }

    /// Take `e` out of its table (Linux ip6_del_rt)
    pub fn del_route(&self, rtnl: &RtnlGuard, e: &Arc<Fib6Entry>) {
        if let Some(t) = self.get_table(e.table) {
            t.unlink(rtnl, e);
        }
    }

    /// Unlink every table's expired routes; true if a route that
    /// expires is left (Linux fib6_run_gc)
    fn run_gc(&self, rtnl: &RtnlGuard) -> bool {
        let mut more = false;
        for t in self.tables.snapshot() {
            more |= t.run_gc(rtnl);
        }
        more
    }

    /// Delete a route under RTNL.
    pub fn delete(
        &self,
        rtnl: &RtnlGuard,
        mut cfg: Fib6Config,
    ) -> Result<Arc<Fib6Entry>, KernelError> {
        if cfg.table == 0 {
            cfg.table = RT_TABLE_MAIN;
        }
        let Some(table) = self.get_table(cfg.table) else {
            return Err(KernelError::NotFound);
        };
        table.delete(rtnl, &cfg)
    }

    /// Remove all routes pointing to `dev` (on `NETDEV_DOWN` / `NETDEV_UNREGISTER`).
    /// When `lo` goes down, preserve `/128` local routes belonging to other live interfaces.
    pub fn sync_down_dev(&self, rtnl: &RtnlGuard, dev: &NetDevice) -> usize {
        let idx = dev.ifindex();
        let is_lo = dev.admin_flags() & dev_flags::IFF_LOOPBACK != 0;
        let tables = self.tables.snapshot();
        let mut n = 0;
        for t in tables {
            n += t.flush_where(rtnl, |e| {
                if !e.dev.as_ref().is_some_and(|d| d.ifindex() == idx) {
                    return false;
                }
                if is_lo && e.rtype == RouteType::Local && e.dst != Ipv6Addr::LOOPBACK {
                    return false;
                }
                true
            });
        }
        n
    }

    /// Install the local `/128` route of an IPv6 address of `dev`, and
    /// if `prefix` its on-link prefix route unless it asks for none
    /// (IFA_F_NOPREFIXROUTE). Linux ipv6_add_addr adds no prefix route:
    /// inet6_addr_add, addrconf_add_linklocal and fixup_permanent_addr
    /// do, for an address set by hand, a link-local one and one kept
    /// over link down. An address of a device IPv6 is not up on gets
    /// neither: `inet6dev_up` adds them when it is.
    pub fn add_ifaddr(
        &self,
        rtnl: &RtnlGuard,
        net: &NetNamespace,
        dev: &Arc<NetDevice>,
        ifa: &Inet6Ifaddr,
        prefix: bool,
    ) {
        if !crate::net::inet6::ifaddr::dev_ready(dev) {
            return;
        }
        let lo = net.loopback().unwrap_or_else(|| Arc::clone(dev));
        let local_cfg = Fib6Config {
            table: RT_TABLE_LOCAL,
            dst: ifa.addr,
            dst_len: 128,
            dev: Some(lo),
            metric: 0,
            rtype: RouteType::Local,
            proto: RTPROT_KERNEL,
            flags: rtf::UP | rtf::HOST | rtf::LOCAL,
            ..Fib6Config::default()
        };
        // Linux adds its own routes with no netlink flags: one of the
        // same device and gateway is there already (EEXIST), any other
        // stays
        let _ = self.insert(rtnl, local_cfg, NLM_F_CREATE);

        if prefix && ifa.flags() & IFA_F_NOPREFIXROUTE == 0 {
            self.add_prefix_route(rtnl, dev, ifa);
        }
    }

    /// Whether an address of `dev` has an on-link prefix route at all:
    /// not on the loopback device, not a host address
    fn has_prefix_route(dev: &NetDevice, ifa: &Inet6Ifaddr) -> bool {
        let is_lo = dev.admin_flags() & dev_flags::IFF_LOOPBACK != 0;
        !is_lo && ifa.prefixlen > 0 && ifa.prefixlen < 128
    }

    /// Add the on-link route of `ifa`'s prefix on `dev` (Linux
    /// addrconf_prefix_route): with the address's metric, and expiring
    /// with the address's valid lifetime unless that is infinite
    /// (inet6_addr_add: RTF_EXPIRES). None to a device IPv6 is not up
    /// on (Linux fib6_nh_init: ENETDOWN, which the address code
    /// ignores).
    fn add_prefix_route(&self, rtnl: &RtnlGuard, dev: &Arc<NetDevice>, ifa: &Inet6Ifaddr) {
        if !Self::has_prefix_route(dev, ifa) || !crate::net::inet6::ifaddr::dev_ready(dev) {
            return;
        }
        let cfg = Fib6Config {
            table: RT_TABLE_MAIN,
            dst: ifa.addr.prefix(ifa.prefixlen),
            dst_len: ifa.prefixlen,
            dev: Some(Arc::clone(dev)),
            metric: prefix_metric(ifa),
            rtype: RouteType::Unicast,
            proto: RTPROT_KERNEL,
            // Not RTF_ADDRCONF: that is a router's route, which
            // its advertisements renew and withdraw
            flags: rtf::UP,
            expires_ms: ifa.route_expires(),
            ..Fib6Config::default()
        };
        let _ = self.insert(rtnl, cfg, NLM_F_CREATE);
    }

    /// The on-link route of `ifa`'s prefix: the first one of `dev` for
    /// it with no gateway, whoever made it (Linux
    /// addrconf_get_prefix_route as the address code calls it: no flags
    /// asked, RTF_DEFAULT refused)
    fn prefix_route(&self, dev: &NetDevice, ifa: &Inet6Ifaddr) -> Option<Arc<Fib6Entry>> {
        if !Self::has_prefix_route(dev, ifa) {
            return None;
        }
        let pfx = ifa.addr.prefix(ifa.prefixlen);
        self.get_table(RT_TABLE_MAIN)?.entries.find(|e| {
            !e.is_dead()
                && e.dst == pfx
                && e.dst_len == ifa.prefixlen
                && e.src_len == 0
                && e.dev.as_ref().is_some_and(|d| d.ifindex() == dev.ifindex())
                && e.gateway.is_none()
                && e.own_flags() & rtf::DEFAULT == 0
        })
    }

    /// The on-link route of an address whose lifetime, metric or
    /// IFA_F_NOPREFIXROUTE changed (Linux inet6_addr_modify); `had`: it
    /// had one before the change (permanent, and wanted one). The route
    /// takes the new metric and lifetime, and is added if it is gone;
    /// one no longer wanted is cleaned up as on removal.
    pub fn mod_ifaddr(&self, rtnl: &RtnlGuard, dev: &Arc<NetDevice>, ifa: &Inet6Ifaddr, had: bool) {
        if ifa.flags() & IFA_F_NOPREFIXROUTE != 0 {
            if had {
                self.cleanup_prefix_route(rtnl, dev, ifa);
            }
        } else if !(had && self.mod_prefix_route(rtnl, dev, ifa)) {
            self.add_prefix_route(rtnl, dev, ifa);
        }
    }

    /// Linux modify_prefix_route: false if there is none
    fn mod_prefix_route(&self, rtnl: &RtnlGuard, dev: &Arc<NetDevice>, ifa: &Inet6Ifaddr) -> bool {
        let Some(rt) = self.prefix_route(dev, ifa) else {
            return false;
        };
        if rt.metric == prefix_metric(ifa) {
            rt.set_expires(rtnl, ifa.route_expires());
        } else {
            self.del_route(rtnl, &rt);
            self.add_prefix_route(rtnl, dev, ifa);
        }
        true
    }

    /// The on-link route of a permanent address that went, or wants
    /// none any more (Linux check_cleanup_prefix_route,
    /// cleanup_prefix_route): it stays for another address of the
    /// prefix that is permanent, never expires or looks after its own
    /// route; with only addresses that expire left it expires with the
    /// last of them, unless it expires already; else it is deleted.
    /// (An advertised address may never expire and not be permanent.
    /// Linux takes its lifetime for a time all the same, which wraps
    /// to one in the past, and the route expires at once.)
    fn cleanup_prefix_route(&self, rtnl: &RtnlGuard, dev: &Arc<NetDevice>, ifa: &Inet6Ifaddr) {
        let mut left: Option<u64> = None;
        for a in dev.in6_dev().addrs() {
            let same = a.prefixlen == ifa.prefixlen
                && a.addr.prefix(a.prefixlen) == ifa.addr.prefix(ifa.prefixlen);
            if a.addr == ifa.addr || !same {
                continue;
            }
            if a.flags() & (IFA_F_PERMANENT | IFA_F_NOPREFIXROUTE) != 0 || a.route_expires() == 0 {
                return;
            }
            left = Some(left.unwrap_or(0).max(a.valid_until()));
        }
        let Some(rt) = self.prefix_route(dev, ifa) else {
            return;
        };
        match left {
            None => self.del_route(rtnl, &rt),
            Some(at) if rt.expires() == 0 => rt.set_expires(rtnl, at.max(monotonic_ms())),
            Some(_) => {}
        }
    }

    /// Install the `ff00::/8` multicast route on `dev` when IPv6 comes up.
    pub fn add_multicast_route(&self, rtnl: &RtnlGuard, dev: &Arc<NetDevice>) {
        let cfg = Fib6Config {
            table: RT_TABLE_LOCAL,
            dst: Ipv6Addr::from_segments([0xff00, 0, 0, 0, 0, 0, 0, 0]),
            dst_len: 8,
            dev: Some(Arc::clone(dev)),
            metric: IP6_RT_PRIO_ADDRCONF,
            rtype: RouteType::Multicast,
            proto: RTPROT_KERNEL,
            flags: rtf::UP,
            ..Fib6Config::default()
        };
        let _ = self.insert(rtnl, cfg, NLM_F_CREATE);
    }

    /// Delete the local `/128` route of `addr`
    pub fn del_local(&self, rtnl: &RtnlGuard, addr: Ipv6Addr) {
        let _ = self.delete(
            rtnl,
            Fib6Config {
                table: RT_TABLE_LOCAL,
                dst: addr,
                dst_len: 128,
                metric: 0,
                proto: 0,
                ..Fib6Config::default()
            },
        );
    }

    /// The routes of an address taken off `dev` (Linux ipv6_del_addr):
    /// its local `/128` route goes unless a device IPv6 is up on
    /// still has the address; its on-link prefix route is looked at
    /// only for a permanent address that wanted one
    /// ([`Self::cleanup_prefix_route`]). The route of an address that
    /// expires is left to expire.
    pub fn del_ifaddr(
        &self,
        rtnl: &RtnlGuard,
        net: &NetNamespace,
        dev: &Arc<NetDevice>,
        ifa: &Inet6Ifaddr,
    ) {
        if !crate::net::inet6::ifaddr::routed_elsewhere(net, ifa.addr, None) {
            self.del_local(rtnl, ifa.addr);
        }
        let f = ifa.flags();
        if f & IFA_F_PERMANENT != 0 && f & IFA_F_NOPREFIXROUTE == 0 {
            self.cleanup_prefix_route(rtnl, dev, ifa);
        }
    }
}

/// The metric of an address's on-link route: its own, else the kernel's
/// (Linux addrconf_prefix_route)
fn prefix_metric(ifa: &Inet6Ifaddr) -> u32 {
    match ifa.rt_priority() {
        0 => IP6_RT_PRIO_ADDRCONF,
        m => m,
    }
}

/// How often expired routes are looked for, ms (Linux
/// ip6_rt_gc_interval)
#[cfg(not(test))]
const GC_INTERVAL_MS: u64 = 30_000;

#[cfg(not(test))]
static GC_WORK: spin::Once<Arc<IrqSpinlock<crate::task::workqueue::DelayedWork>>> =
    spin::Once::new();

/// Have the expired routes reaped an interval from now, if that is not
/// under way (Linux fib6_start_gc)
#[cfg(not(test))]
fn gc_kick() {
    use crate::task::workqueue::{DelayedWork, SYSTEM_WQ};
    let w = GC_WORK
        .call_once(|| crate::util::kalloc::arc_nofail(IrqSpinlock::new(DelayedWork::new(gc_work))));
    let ticks = crate::task::sched::ms_to_ticks(GC_INTERVAL_MS).max(1);
    SYSTEM_WQ.queue_delayed_work(Arc::clone(w), ticks);
}

#[cfg(test)]
fn gc_kick() {}

/// Linux fib6_gc_timer_cb: every namespace's tables, again while
/// routes that expire are left
#[cfg(not(test))]
fn gc_work() {
    let r = crate::net::core::rtnl::lock();
    let mut more = false;
    for net in crate::net::core::netns::all_net_ns() {
        more |= net.fib6.run_gc(&r);
    }
    drop(r);
    if more {
        gc_kick();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn longest_prefix_and_metric_ordering() {
        let table = Fib6Table::new(RT_TABLE_MAIN);
        let default = Fib6Entry::from_cfg(Fib6Config {
            dst: Ipv6Addr::UNSPECIFIED,
            dst_len: 0,
            metric: 1024,
            ..Fib6Config::default()
        });
        let p32 = Fib6Entry::from_cfg(Fib6Config {
            dst: Ipv6Addr::from_segments([0x2001, 0xdb8, 0, 0, 0, 0, 0, 0]),
            dst_len: 32,
            metric: 512,
            ..Fib6Config::default()
        });
        let p64_hi = Fib6Entry::from_cfg(Fib6Config {
            dst: Ipv6Addr::from_segments([0x2001, 0xdb8, 1, 0, 0, 0, 0, 0]),
            dst_len: 64,
            metric: 256,
            ..Fib6Config::default()
        });
        let p64_lo = Fib6Entry::from_cfg(Fib6Config {
            dst: Ipv6Addr::from_segments([0x2001, 0xdb8, 1, 0, 0, 0, 0, 0]),
            dst_len: 64,
            metric: 100,
            ..Fib6Config::default()
        });

        for e in [default, p64_hi, p32, p64_lo] {
            let arc = try_arc(e).unwrap();
            let (plen, met) = (arc.dst_len, arc.metric);
            table.entries.insert_before(arc, |x| {
                plen > x.dst_len || (plen == x.dst_len && met < x.metric)
            });
        }

        let target = Ipv6Addr::from_segments([0x2001, 0xdb8, 1, 0, 0, 0, 0, 42]);
        let hit = table.lookup(target, Ipv6Addr::UNSPECIFIED, 0).unwrap();
        assert_eq!(hit.dst_len, 64);
        assert_eq!(hit.metric, 100);

        let other = Ipv6Addr::from_segments([0x2001, 0xdb8, 2, 0, 0, 0, 0, 1]);
        let hit2 = table.lookup(other, Ipv6Addr::UNSPECIFIED, 0).unwrap();
        assert_eq!(hit2.dst_len, 32);

        let fallback = Ipv6Addr::from_segments([0x2606, 0x4700, 0, 0, 0, 0, 0, 1]);
        let hit3 = table.lookup(fallback, Ipv6Addr::UNSPECIFIED, 0).unwrap();
        assert_eq!(hit3.dst_len, 0);
    }

    /// A route to 2001:db8:9::/64 at `metric` through gateway fe80::`gw`
    fn via(gw: u16, metric: u32) -> Fib6Config {
        Fib6Config {
            table: RT_TABLE_MAIN,
            dst: Ipv6Addr::from_segments([0x2001, 0xdb8, 9, 0, 0, 0, 0, 0]),
            dst_len: 64,
            gateway: Some(Ipv6Addr::from_segments([0xfe80, 0, 0, 0, 0, 0, 0, gw])),
            metric,
            flags: rtf::UP | rtf::GATEWAY,
            ..Fib6Config::default()
        }
    }

    /// The gateways' last segments of the table's live routes, in order
    fn gateways(fib: &Fib6) -> Vec<u16> {
        let g = crate::sync::rcu::read_lock();
        let t = fib.get_table(RT_TABLE_MAIN).unwrap();
        t.entries(&g)
            .filter(|e| !e.is_dead())
            .map(|e| e.gateway.unwrap().segments()[7])
            .collect()
    }

    #[test]
    fn another_nexthop_stands_beside() {
        let rtnl = crate::net::core::rtnl::lock();
        let fib = Fib6::new().unwrap();
        fib.insert(&rtnl, via(1, 7), NLM_F_CREATE).unwrap();
        fib.insert(&rtnl, via(2, 7), NLM_F_CREATE).unwrap();
        assert_eq!(gateways(&fib), [1, 2]);
        // The same next hop is a duplicate, any route is with NLM_F_EXCL
        let dup = fib.insert(&rtnl, via(2, 7), NLM_F_CREATE);
        assert_eq!(dup.err(), Some(KernelError::AlreadyExists));
        let excl = fib.insert(&rtnl, via(3, 7), NLM_F_CREATE | NLM_F_EXCL);
        assert_eq!(excl.err(), Some(KernelError::AlreadyExists));
        fib.insert(&rtnl, via(3, 8), NLM_F_CREATE | NLM_F_EXCL)
            .unwrap();
        assert_eq!(gateways(&fib), [1, 2, 3]);
    }

    #[test]
    fn replace_takes_a_level_of_gateways() {
        let rtnl = crate::net::core::rtnl::lock();
        let fib = Fib6::new().unwrap();
        let none = fib.insert(&rtnl, via(1, 7), NLM_F_REPLACE);
        assert_eq!(none.err(), Some(KernelError::NotFound));
        for gw in [1, 2] {
            fib.insert(&rtnl, via(gw, 7), NLM_F_CREATE).unwrap();
        }
        fib.insert(&rtnl, via(4, 8), NLM_F_CREATE).unwrap();
        // A route from a router advertisement is no multipath candidate
        let mut ra = via(5, 7);
        ra.flags |= rtf::ADDRCONF;
        fib.insert(&rtnl, ra, NLM_F_CREATE).unwrap();
        assert_eq!(gateways(&fib), [1, 2, 5, 4]);
        fib.insert(&rtnl, via(9, 7), NLM_F_REPLACE).unwrap();
        assert_eq!(gateways(&fib), [9, 5, 4]);
    }

    #[test]
    fn a_duplicate_refreshes_what_expires() {
        let rtnl = crate::net::core::rtnl::lock();
        let fib = Fib6::new().unwrap();
        let mut cfg = via(1, 7);
        cfg.expires_ms = u64::MAX - 1;
        let e = fib.insert(&rtnl, cfg, NLM_F_CREATE).unwrap();
        assert_eq!(e.flags() & rtf::EXPIRES, rtf::EXPIRES);
        let mut again = via(1, 7);
        again.expires_ms = u64::MAX;
        assert!(fib.insert(&rtnl, again, NLM_F_CREATE).is_err());
        assert_eq!(e.expires(), u64::MAX);
        // One that does not expire makes it permanent
        assert!(fib.insert(&rtnl, via(1, 7), NLM_F_CREATE).is_err());
        assert_eq!((e.expires(), e.flags() & rtf::EXPIRES), (0, 0));
        // And a permanent route is left as it is
        let mut later = via(1, 7);
        later.expires_ms = u64::MAX;
        assert!(fib.insert(&rtnl, later, NLM_F_CREATE).is_err());
        assert_eq!(e.expires(), 0);
        assert_eq!(gateways(&fib), [1]);
    }

    /// A prefix's on-link route: a router advertisement's (`ra`), or an
    /// address's
    fn onlink(ra: bool, expires_ms: u64) -> Fib6Config {
        let mine = if ra { RA_PREFIX } else { 0 };
        Fib6Config {
            table: RT_TABLE_MAIN,
            dst: Ipv6Addr::from_segments([0x2001, 0xdb8, 9, 0, 0, 0, 0, 0]),
            dst_len: 64,
            metric: IP6_RT_PRIO_ADDRCONF,
            flags: rtf::UP | mine,
            expires_ms,
            ..Fib6Config::default()
        }
    }

    /// A router advertisement renews and withdraws the on-link routes
    /// advertisements made, and no other: not the route of an address
    /// set by hand, whichever of the two came first (Linux
    /// addrconf_prefix_rcv finds its route by RTF_ADDRCONF |
    /// RTF_PREFIX_RT, which fib6_add_rt2node takes from a route the
    /// kernel adds again without them)
    #[test]
    fn no_advertisement_owns_an_address_route() {
        let rtnl = crate::net::core::rtnl::lock();
        let fib = Fib6::new().unwrap();
        // The address first: the advertisement adds nothing and finds
        // nothing of its own
        let e = fib.insert(&rtnl, onlink(false, 0), NLM_F_CREATE).unwrap();
        assert!(fib.insert(&rtnl, onlink(true, 5), NLM_F_CREATE).is_err());
        assert_eq!((e.expires(), e.is_dead()), (0, false));
        assert!(fib.ra_route(&onlink(true, 0)).is_none());
        fib.del_route(&rtnl, &e);

        // The advertisement first: it finds its route, until an address
        // takes the route over, with the address's lifetime
        let ra = fib.insert(&rtnl, onlink(true, 5), NLM_F_CREATE).unwrap();
        let found = fib.ra_route(&onlink(true, 0)).unwrap();
        assert!(Arc::ptr_eq(&found, &ra));
        assert!(fib.insert(&rtnl, onlink(false, 0), NLM_F_CREATE).is_err());
        assert!(!ra.is_dead());
        assert!(fib.ra_route(&onlink(true, 0)).is_none());
        let g = crate::sync::rcu::read_lock();
        let t = fib.get_table(RT_TABLE_MAIN).unwrap();
        let live: Vec<_> = t.entries(&g).filter(|e| !e.is_dead()).collect();
        assert_eq!(live.len(), 1);
        assert_eq!(live[0].flags() & (RA_PREFIX | rtf::EXPIRES), 0);
    }

    /// A route that refuses its duplicate stays the route it is: of
    /// the one refused it takes the lifetime and the MTU, nothing else
    /// (Linux fib6_add_rt2node)
    #[test]
    fn a_duplicate_changes_no_more_than_lifetime_and_mtu() {
        let rtnl = crate::net::core::rtnl::lock();
        let fib = Fib6::new().unwrap();
        let ra = fib.insert(&rtnl, onlink(true, 5), NLM_F_CREATE).unwrap();
        let other = Fib6Config {
            rtype: RouteType::Blackhole,
            proto: crate::net::uapi::RTPROT_BOOT,
            hoplimit: 9,
            mtu: 1400,
            ..onlink(false, 0)
        };
        let r = fib.insert(&rtnl, other, NLM_F_CREATE);
        assert_eq!(r.err(), Some(KernelError::AlreadyExists));
        assert!(!ra.is_dead());
        assert_eq!((ra.rtype, ra.proto), (RouteType::Unicast, RTPROT_KERNEL));
        assert_eq!((ra.hoplimit, ra.mtu(), ra.expires()), (0, 1400, 0));
        assert_eq!(ra.flags() & (RA_PREFIX | rtf::EXPIRES | rtf::REJECT), 0);
        // Not expiring any more, it takes nothing: not even an MTU
        let later = Fib6Config {
            mtu: 1300,
            ..onlink(false, 7)
        };
        assert!(fib.insert(&rtnl, later, NLM_F_CREATE).is_err());
        assert_eq!((ra.mtu(), ra.expires()), (1400, 0));
    }

    #[test]
    fn insert_keeps_a_metric_of_zero() {
        let rtnl = crate::net::core::rtnl::lock();
        let fib = Fib6::new().unwrap();
        let e = fib.insert(&rtnl, via(1, 0), NLM_F_CREATE).unwrap();
        assert_eq!(e.metric, 0);
    }
}
