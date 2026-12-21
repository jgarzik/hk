//! IPv6 Forwarding Information Base (Linux `net/ipv6/ip6_fib.c`, `route.c`).
//!
//! Per network namespace (`NetNamespace.fib6`): routing tables indexed by
//! `u32` table ID (`RT_TABLE_LOCAL = 255`, `RT_TABLE_MAIN = 254`, and
//! on-demand custom tables). Each table stores [`Fib6Entry`] nodes on an
//! RCU-walked list sorted by `(dst_len DESC, metric ASC)` so longest-prefix
//! match with lowest metric wins without locking on the fast path.
//!
//! ## Locking (thread context only; see `doc/LOCKING.md`)
//!
//! Order: `RTNL` -> `Inet6Dev.addr_list` -> `Fib6.tables` / `Fib6Table.entries`
//! (`RcuList` writer leaf locks). Readers walk under `rcu::read_lock` and
//! never allocate or take a sleeping lock.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering::Relaxed};

use crate::net::NetNamespace;
use crate::net::device::{NetDevice, flags as dev_flags};
use crate::net::inet::fib::{
    NLM_F_CREATE, NLM_F_EXCL, NLM_F_REPLACE, RT_TABLE_LOCAL, RT_TABLE_MAIN, RTPROT_KERNEL,
    RouteType,
};
use crate::net::inet6::fib_rules::Fib6Rules;
use crate::net::inet6::ifaddr::Inet6Ifaddr;
use crate::net::ipv6::{IPV6_MIN_MTU, Ipv6Addr};
use crate::net::rtnl::RtnlGuard;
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
    pub const EXPIRES: u32 = 0x0040_0000;
    pub const LOCAL: u32 = 0x8000_0000;
    pub const NONEXTHOP: u32 = 0x0020_0000;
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
    pub onlink: bool,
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
            onlink: false,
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
    pub flags: u32,
    pub mtu: u32,
    pub hoplimit: u8,
    /// Monotonic expiry timestamp in ms (`0` = never expires).
    pub expires_ms: u64,
    pub onlink: bool,
    dead: AtomicBool,
    link: Link,
    rcu: RcuHead,
}

crate::adapter!(pub Fib6EntryList, Fib6Entry, link);
crate::rcu_head!(Fib6Entry, rcu);

fn now_ms() -> u64 {
    #[cfg(not(test))]
    {
        crate::time::monotonic_ns() / 1_000_000
    }
    #[cfg(test)]
    {
        0
    }
}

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
        if cfg.expires_ms != 0 {
            flags |= rtf::EXPIRES;
        }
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
            flags,
            mtu: cfg.mtu,
            hoplimit: cfg.hoplimit,
            expires_ms: cfg.expires_ms,
            onlink: cfg.onlink,
            dead: AtomicBool::new(false),
            link: Link::new(),
            rcu: RcuHead::new(),
        }
    }

    pub fn is_dead(&self) -> bool {
        if self.dead.load(Relaxed) {
            return true;
        }
        self.expires_ms != 0 && now_ms() >= self.expires_ms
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

    fn same_key(&self, o: &Self) -> bool {
        // Linux fib6_add_rt2node: match prefix, source prefix, and metric so
        // NLM_F_REPLACE updates gateway/device in place rather than duplicating.
        self.dst == o.dst
            && self.dst_len == o.dst_len
            && self.src == o.src
            && self.src_len == o.src_len
            && self.metric == o.metric
    }
}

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

    pub fn snapshot(&self) -> Vec<Arc<Fib6Entry>> {
        self.entries.snapshot()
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

    /// Insert `entry` into this table under RTNL, preserving `(dst_len DESC, metric ASC)` order.
    fn insert(
        &self,
        _rtnl: &RtnlGuard,
        entry: Fib6Entry,
        nlflags: u16,
    ) -> Result<Arc<Fib6Entry>, KernelError> {
        let replace = nlflags & NLM_F_REPLACE != 0;
        let excl = nlflags & NLM_F_EXCL != 0;
        let create = nlflags & NLM_F_CREATE != 0;

        let existing = self.entries.find(|e| !e.is_dead() && e.same_key(&entry));
        if existing.is_some() {
            if excl {
                return Err(KernelError::AlreadyExists);
            }
            if replace {
                if let Some(old) = self
                    .entries
                    .remove_first(|e| !e.is_dead() && e.same_key(&entry))
                {
                    old.item().mark_dead();
                    old.defer();
                }
            } else {
                return Err(KernelError::AlreadyExists);
            }
        } else if replace && !create {
            return Err(KernelError::NotFound);
        }

        let arc = try_arc(entry)?;
        let (plen, met) = (arc.dst_len, arc.metric);
        self.entries.insert_before(Arc::clone(&arc), |e| {
            // Longest prefix first, then lowest metric.
            plen > e.dst_len || (plen == e.dst_len && met < e.metric)
        });
        Ok(arc)
    }

    /// Delete the first entry matching `cfg` under RTNL.
    fn delete(&self, _rtnl: &RtnlGuard, cfg: &Fib6Config) -> Result<Arc<Fib6Entry>, KernelError> {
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
        let target = Arc::as_ptr(&arc);
        if let Some(removed) = self
            .entries
            .remove_first(|e| core::ptr::eq(core::ptr::from_ref(e), target))
        {
            removed.item().mark_dead();
            removed.defer();
        }
        Ok(arc)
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

/// Per-namespace IPv6 FIB + policy routing rules.
pub struct Fib6 {
    tables: RcuList<Fib6TableList>,
    pub rules: Fib6Rules,
}

impl Fib6 {
    pub fn new() -> Result<Self, KernelError> {
        let tables = RcuList::new();
        // Keep tables sorted ascending by `fib::table_pos(id)` (RT_TABLE_MAIN
        // 0xfe00_0000 before RT_TABLE_LOCAL 0xff00_0000) so multi-part
        // RTM_GETROUTE dumps resume monotonically without skipping tables.
        tables.push_back(try_arc(Fib6Table::new(RT_TABLE_MAIN))?);
        tables.push_back(try_arc(Fib6Table::new(RT_TABLE_LOCAL))?);
        let rules = Fib6Rules::new()?;
        Ok(Self { tables, rules })
    }

    pub fn tables<'a>(&'a self, g: &'a RcuReadGuard) -> RcuIter<'a, Fib6TableList> {
        self.tables.iter(g)
    }

    pub fn has_table(&self, id: u32) -> bool {
        self.tables.find(|t| t.id == id).is_some()
    }

    pub fn get_table(&self, id: u32) -> Option<Arc<Fib6Table>> {
        self.tables.find(|t| t.id == id)
    }

    pub fn get_or_create_table(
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
        if cfg.metric == 0 {
            cfg.metric = IP6_RT_PRIO_USER;
        }
        let table = self.get_or_create_table(rtnl, cfg.table)?;
        table.insert(rtnl, Fib6Entry::from_cfg(cfg), nlflags)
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

    /// Install local `/128` and on-link prefix routes for a newly added IPv6 address.
    pub fn add_ifaddr(
        &self,
        rtnl: &RtnlGuard,
        net: &NetNamespace,
        dev: &Arc<NetDevice>,
        ifa: &Inet6Ifaddr,
    ) {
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
        let _ = self.insert(rtnl, local_cfg, NLM_F_CREATE | NLM_F_REPLACE);

        let is_lo = dev.admin_flags() & dev_flags::IFF_LOOPBACK != 0;
        let no_prefix = ifa.flags() & crate::net::inet::ifaddr::IFA_F_NOPREFIXROUTE != 0;
        if !is_lo && !no_prefix && ifa.prefixlen > 0 && ifa.prefixlen < 128 {
            let metric = if ifa.rt_priority() != 0 {
                ifa.rt_priority()
            } else {
                IP6_RT_PRIO_ADDRCONF
            };
            let prefix_cfg = Fib6Config {
                table: RT_TABLE_MAIN,
                dst: ifa.addr.prefix(ifa.prefixlen),
                dst_len: ifa.prefixlen,
                dev: Some(Arc::clone(dev)),
                metric,
                rtype: RouteType::Unicast,
                proto: RTPROT_KERNEL,
                flags: rtf::UP | rtf::ADDRCONF,
                ..Fib6Config::default()
            };
            let _ = self.insert(rtnl, prefix_cfg, NLM_F_CREATE | NLM_F_REPLACE);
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
        let _ = self.insert(rtnl, cfg, NLM_F_CREATE | NLM_F_REPLACE);
    }

    /// Remove local `/128` (only if no other interface in `net` still owns `addr`)
    /// and (if no sibling address remains) prefix route for a deleted address.
    pub fn del_ifaddr(
        &self,
        rtnl: &RtnlGuard,
        net: &NetNamespace,
        dev: &Arc<NetDevice>,
        addr: Ipv6Addr,
        prefixlen: u8,
    ) {
        if !crate::net::inet6::ifaddr::ipv6_chk_addr(net, addr, None, false) {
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
        if prefixlen > 0 && prefixlen < 128 {
            let pfx = addr.prefix(prefixlen);
            let still_has = dev
                .in6_dev()
                .addrs()
                .iter()
                .any(|a| a.prefixlen == prefixlen && a.addr.prefix(prefixlen) == pfx);
            if !still_has {
                let _ = self.delete(
                    rtnl,
                    Fib6Config {
                        table: RT_TABLE_MAIN,
                        dst: pfx,
                        dst_len: prefixlen,
                        dev: Some(Arc::clone(dev)),
                        metric: 0,
                        proto: RTPROT_KERNEL,
                        ..Fib6Config::default()
                    },
                );
            }
        }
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
}
