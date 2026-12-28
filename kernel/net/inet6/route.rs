//! IPv6 route lookup, PMTU exceptions, and input/output routing decisions
//! (Linux `net/ipv6/route.c`).

use alloc::boxed::Box;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering::Relaxed};

use crate::mm::alloc::page_alloc::Gfp;
use crate::net::NetNamespace;
use crate::net::core::device::{NetDevice, flags as dev_flags};
use crate::net::inet6::devconf;
use crate::net::inet6::fib::Fib6Entry;
use crate::net::inet6::ifaddr::{ipv6_chk_addr, ipv6_dev_get_saddr};
use crate::net::inet6::ipv6::{IPV6_MIN_MTU, Ipv6Addr};
use crate::net::uapi::RouteType;
use crate::sync::Spinlock;
use crate::sync::rcu::RcuHead;
use crate::time::monotonic_ms;
use crate::util::error::KernelError;
use crate::util::hash::hash_64;
use crate::util::rcuhlist::{HNode, RcuHList};

/// Flow lookup key for IPv6 routing (Linux `struct flowi6`).
#[derive(Clone, Copy, Debug, Default)]
pub struct Flowi6 {
    pub saddr: Ipv6Addr,
    pub daddr: Ipv6Addr,
    pub oif: u32,
    pub iif: u32,
    pub proto: u8,
    pub sport: u16,
    pub dport: u16,
    pub tclass: u8,
    pub flowlabel: u32,
    pub mark: u32,
    pub uid: u32,
}

impl crate::net::core::sock::OutKey {
    /// Build an IPv6 routing lookup key from this family-neutral socket key.
    pub fn flow6(&self, daddr: Ipv6Addr, saddr: Ipv6Addr, oif: u32) -> Flowi6 {
        Flowi6 {
            saddr,
            daddr,
            oif,
            proto: self.proto,
            sport: self.sport,
            dport: self.dport,
            tclass: self.tos,
            mark: self.mark,
            uid: self.uid,
            ..Flowi6::default()
        }
    }
}

/// Resolved IPv6 route (Linux `struct rt6_info`).
#[derive(Clone)]
pub struct Rt6Info {
    pub dev: Arc<NetDevice>,
    pub gateway: Option<Ipv6Addr>,
    pub saddr: Ipv6Addr,
    pub daddr: Ipv6Addr,
    pub rtype: RouteType,
    pub table: u32,
    pub mtu: u32,
    pub hoplimit: u8,
    /// Matched FIB6 route (holds per-route PMTU exceptions), or `None` for
    /// synthesized link-local/interface-local routes (which use `Inet6Dev.exceptions`).
    pub fi: Option<Arc<Fib6Entry>>,
}

impl Rt6Info {
    /// Next-hop IPv6 address for NDP resolution (gateway if via router, else destination).
    pub fn nexthop(&self) -> Ipv6Addr {
        self.gateway.unwrap_or(self.daddr)
    }
}

/// Forward progress along `rt`: confirm the next hop's neighbour entry,
/// never creating one (Linux `ip6_confirm_neigh` / `dst_confirm_neigh`);
/// nothing for a local or multicast route without a gateway.
pub fn confirm_neigh(rt: &Rt6Info) {
    let key = match rt.gateway {
        Some(gw) => gw,
        None if matches!(rt.rtype, RouteType::Local | RouteType::Multicast) => return,
        None => rt.daddr,
    };
    if let Some(tbl) = crate::net::inet6::ndisc::nd_tbl_get() {
        tbl.confirm_key(&rt.dev, &crate::net::core::neigh::key6(key));
    }
}

/// Default IPv6 PMTU expiry (Linux `ip6_rt_mtu_expires` = 10 minutes).
const PMTU6_EXPIRES_MS: u64 = 600_000;

/// Exception buckets per route and depth past which the oldest is evicted
/// (Linux `FIB6_EXCEPTION_BUCKET_SIZE_SHIFT`, `FIB6_MAX_DEPTH`).
const RT6_EX_HASH_SHIFT: u32 = 10;
const RT6_EX_HASH_SIZE: usize = 1 << RT6_EX_HASH_SHIFT;
const RT6_EX_RECLAIM_DEPTH: usize = 5;

/// Writer token for `RT6_EXCEPTION_LOCK`: every `Rt6Exceptions` hash chain
/// belongs to it (Linux `rt6_exception_lock`).
struct Rt6ExLock(());

// SAFETY: the sole `Rt6ExLock` value lives inside `RT6_EXCEPTION_LOCK`.
unsafe impl crate::sync::UniqueOwner for Rt6ExLock {}

/// Serializes writers of all IPv6 route PMTU exception chains (Linux
/// `rt6_exception_lock`: standalone leaf spinlock, thread context only).
static RT6_EXCEPTION_LOCK: Spinlock<Rt6ExLock> = Spinlock::new(Rt6ExLock(()));

/// A learned IPv6 PMTU exception for one destination (and source prefix key
/// when the route uses `RTA_SRC` subtrees) on a route (Linux `struct rt6_exception`).
struct Rt6Exception {
    daddr: Ipv6Addr,
    /// Source key when `Fib6Entry.src_len != 0` (`CONFIG_IPV6_SUBTREES`),
    /// else `Ipv6Addr::UNSPECIFIED`.
    saddr: Ipv6Addr,
    /// Sequence counter written under `RT6_EXCEPTION_LOCK` so lockless RCU
    /// readers observe a tear-free `(genid, pmtu, expires)` snapshot.
    seq: crate::sync::SeqCount,
    /// Exception generation (Linux `fnhe_genid`), updated under `RT6_EXCEPTION_LOCK`.
    genid: AtomicU32,
    /// Path MTU, `0` = reset/none.
    pmtu: AtomicU32,
    /// Monotonic expiry timestamp in ms (`0` = never).
    expires: AtomicU64,
    /// Last update timestamp in ms for oldest-entry eviction (`RT6_EXCEPTION_LOCK`).
    stamp: crate::sync::LockedBy<u64, Rt6ExLock>,
    link: HNode,
    rcu: RcuHead,
}

crate::hadapter!(Rt6ExLink, Rt6Exception, link);
crate::rcu_head!(Rt6Exception, rcu);

type Rt6ExChain = RcuHList<Rt6ExLink, Rt6ExLock>;

/// Per-route (and per-device link-local) IPv6 PMTU exceptions (Linux
/// `struct rt6_exception_bucket`). Lazily allocated (`Gfp::ATOMIC` under
/// `RT6_EXCEPTION_LOCK`) on first exception; lock-free under RCU on lookup;
/// freed automatically with the owning `Fib6Entry` after its RCU grace period.
#[derive(Default)]
pub struct Rt6Exceptions(spin::Once<Box<[Rt6ExChain]>>);

fn rt6_ex_hash(daddr: Ipv6Addr, saddr: Ipv6Addr) -> usize {
    let d = daddr.0;
    let s = saddr.0;
    let words = [
        u64::from_ne_bytes([d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]]),
        u64::from_ne_bytes([d[8], d[9], d[10], d[11], d[12], d[13], d[14], d[15]]),
        u64::from_ne_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]),
        u64::from_ne_bytes([s[8], s[9], s[10], s[11], s[12], s[13], s[14], s[15]]),
    ];
    let hval = crate::net::inet::port::secure_hash(0x7274_3665, &words);
    hash_64(hval, RT6_EX_HASH_SHIFT) as usize
}

impl Rt6Exceptions {
    fn chain(&self, daddr: Ipv6Addr, saddr: Ipv6Addr) -> Option<&Rt6ExChain> {
        self.0.get().map(|h| &h[rt6_ex_hash(daddr, saddr)])
    }

    fn chains(&self, _o: &Rt6ExLock) -> Option<&[Rt6ExChain]> {
        if let Some(h) = self.0.get() {
            return Some(h);
        }
        let h = crate::util::kalloc::with_gfp(Gfp::ATOMIC, || {
            crate::util::kmem::try_vec_with(RT6_EX_HASH_SIZE, Rt6ExChain::new)
        })
        .ok()?
        .into_boxed_slice();
        // Writers hold `RT6_EXCEPTION_LOCK`: no concurrent `call_once` can race.
        Some(self.0.call_once(|| h))
    }

    /// Look up a learned PMTU for `(daddr, saddr)` in generation `genid`
    /// without taking any spinlock on the fast path. Expired entries are
    /// removed and older-generation entries are reset under `RT6_EXCEPTION_LOCK`.
    pub fn find(&self, daddr: Ipv6Addr, saddr: Ipv6Addr, genid: u32) -> Option<u32> {
        let chain = self.chain(daddr, saddr)?;
        let now = monotonic_ms();
        {
            let g = crate::sync::rcu::read_lock();
            let e = chain
                .iter(&g)
                .find(|e| e.daddr == daddr && e.saddr == saddr)?;
            let (exp, e_genid, mtu) = loop {
                let s = e.seq.read_begin();
                let exp = e.expires.load(Relaxed);
                let e_genid = e.genid.load(Relaxed);
                let mtu = e.pmtu.load(Relaxed);
                if !e.seq.read_retry(s) {
                    break (exp, e_genid, mtu);
                }
            };
            if exp == 0 || exp >= now {
                if e_genid == genid {
                    return (mtu != 0).then_some(mtu);
                }
                drop(g);
                self.reset_stale(daddr, saddr, genid);
                return None;
            }
        }
        self.del_expired(daddr, saddr, now);
        None
    }

    fn reset_stale(&self, daddr: Ipv6Addr, saddr: Ipv6Addr, genid: u32) {
        let Some(chain) = self.chain(daddr, saddr) else {
            return;
        };
        let o = RT6_EXCEPTION_LOCK.lock();
        if let Some(e) = chain
            .iter_locked(&o)
            .find(|e| e.daddr == daddr && e.saddr == saddr)
            && e.genid.load(Relaxed) != genid
        {
            // SAFETY: `RT6_EXCEPTION_LOCK` (`o`) serializes all writers of `e`.
            let _seq = unsafe { e.seq.write() };
            e.pmtu.store(0, Relaxed);
            e.expires.store(0, Relaxed);
            e.genid.store(genid, Relaxed);
        }
    }

    fn del_expired(&self, daddr: Ipv6Addr, saddr: Ipv6Addr, now: u64) {
        let Some(chain) = self.chain(daddr, saddr) else {
            return;
        };
        let mut o = RT6_EXCEPTION_LOCK.lock();
        if let Some(gone) = chain.remove_first(
            |e| {
                if e.daddr != daddr || e.saddr != saddr {
                    return false;
                }
                let exp = e.expires.load(Relaxed);
                exp != 0 && exp < now
            },
            &mut o,
        ) {
            gone.defer();
        }
    }

    #[cfg(test)]
    fn del(&self, daddr: Ipv6Addr, saddr: Ipv6Addr) {
        let Some(chain) = self.chain(daddr, saddr) else {
            return;
        };
        let mut o = RT6_EXCEPTION_LOCK.lock();
        if let Some(gone) = chain.remove_first(|e| e.daddr == daddr && e.saddr == saddr, &mut o) {
            gone.defer();
        }
    }

    /// Remove all cached exceptions (used when an interface goes down).
    pub fn flush(&self) {
        let Some(chains) = self.0.get() else {
            return;
        };
        for chain in chains {
            let mut o = RT6_EXCEPTION_LOCK.lock();
            while let Some(gone) = chain.remove_first(|_| true, &mut o) {
                gone.defer();
            }
        }
    }

    /// Propagate a device MTU change from `orig` to `new` (Linux
    /// `rt6_exceptions_update_pmtu`): lower exceptions above `new`, and raise
    /// exceptions that tracked `orig`.
    pub fn update_mtu(&self, new: u32, orig: u32) {
        let Some(chains) = self.0.get() else {
            return;
        };
        for chain in chains {
            let o = RT6_EXCEPTION_LOCK.lock();
            for e in chain.iter_locked(&o) {
                let pmtu = e.pmtu.load(Relaxed);
                if pmtu != 0 && (new < pmtu || orig == pmtu) {
                    // SAFETY: `RT6_EXCEPTION_LOCK` (`o`) serializes all writers of `e`.
                    let _seq = unsafe { e.seq.write() };
                    e.pmtu.store(new, Relaxed);
                }
            }
        }
    }

    /// Record learned path MTU `mtu` for `(daddr, saddr)` until `expires` in
    /// generation `genid` (Linux `rt6_insert_exception` / `__ip6_rt_update_pmtu`).
    fn update(&self, daddr: Ipv6Addr, saddr: Ipv6Addr, mtu: u32, expires: u64, genid: u32) {
        let now = monotonic_ms();
        let mut o = RT6_EXCEPTION_LOCK.lock();
        let Some(chains) = self.chains(&o) else {
            return;
        };
        let chain = &chains[rt6_ex_hash(daddr, saddr)];
        let mut depth = 0;
        if let Some(e) = chain
            .iter_locked(&o)
            .inspect(|_| depth += 1)
            .find(|e| e.daddr == daddr && e.saddr == saddr)
        {
            let cur_pmtu = e.pmtu.load(Relaxed);
            let cur_genid = e.genid.load(Relaxed);
            let cur_exp = e.expires.load(Relaxed);
            let new_mtu = if cur_genid == genid && cur_pmtu != 0 && (cur_exp == 0 || cur_exp >= now)
            {
                cur_pmtu.min(mtu)
            } else {
                mtu
            };
            // SAFETY: `RT6_EXCEPTION_LOCK` (`o`) serializes all writers of `e`.
            let _seq = unsafe { e.seq.write() };
            e.pmtu.store(new_mtu, Relaxed);
            e.expires.store(expires.max(1), Relaxed);
            e.genid.store(genid, Relaxed);
            drop(_seq);
            // SAFETY: `o` holds `RT6_EXCEPTION_LOCK` exclusively and no other
            // reference to `e.stamp` is live.
            unsafe { *e.stamp.access_mut_unchecked(&o) = now };
            return;
        }
        // Randomized reclaim threshold (Linux `FIB6_MAX_DEPTH`) to avoid side channels.
        let max_depth =
            RT6_EX_RECLAIM_DEPTH + crate::random::get_random_u32() as usize % RT6_EX_RECLAIM_DEPTH;
        while depth > max_depth {
            rt6_ex_remove_oldest(chain, &mut o);
            depth -= 1;
        }
        let e = Rt6Exception {
            daddr,
            saddr,
            seq: crate::sync::SeqCount::new(),
            genid: AtomicU32::new(genid),
            pmtu: AtomicU32::new(mtu),
            expires: AtomicU64::new(expires.max(1)),
            stamp: crate::sync::LockedBy::new(now),
            link: HNode::new(),
            rcu: RcuHead::new(),
        };
        if let Ok(e) = crate::util::kalloc::try_arc_gfp(e, Gfp::ATOMIC) {
            chain.add_head(e, &mut o);
        }
    }
}

fn rt6_ex_remove_oldest(chain: &Rt6ExChain, o: &mut Rt6ExLock) {
    let oldest = chain
        .iter_locked(o)
        .min_by_key(|e| *e.stamp.access(o))
        .map(|e| core::ptr::from_ref(e.item()));
    if let Some(p) = oldest
        && let Some(gone) = chain.remove_first(|e| core::ptr::eq(e, p), o)
    {
        gone.defer();
    }
}

/// Learn the path MTU a packet too big names for the packets of `fl`
/// (Linux `ip6_update_pmtu` with `__ip6_rt_update_pmtu`): the route
/// they take gets it, unless it is below the IPv6 minimum or lowers
/// nothing.
pub fn ip6_update_pmtu(net: &NetNamespace, fl: &Flowi6, mtu: u32) {
    if mtu < IPV6_MIN_MTU {
        return;
    }
    let Ok(rt) = ip6_route_output(net, fl) else {
        return;
    };
    if mtu >= rt.mtu {
        return;
    }
    let expires = monotonic_ms().saturating_add(PMTU6_EXPIRES_MS);
    let genid = net.fnhe_genid.load(Relaxed);
    match &rt.fi {
        Some(fi) => {
            let src_key = if fi.src_len != 0 {
                fl.saddr
            } else {
                Ipv6Addr::UNSPECIFIED
            };
            fi.exceptions.update(fl.daddr, src_key, mtu, expires, genid);
        }
        None => {
            rt.dev.in6_dev().exceptions.update(
                fl.daddr,
                Ipv6Addr::UNSPECIFIED,
                mtu,
                expires,
                genid,
            );
        }
    }
}

/// Resolve an outbound IPv6 route (Linux `ip6_route_output_flags`).
pub fn ip6_route_output(net: &NetNamespace, fl: &Flowi6) -> Result<Rt6Info, KernelError> {
    // Link-local or interface-local destinations with explicit oif route directly on oif.
    if fl.daddr.needs_scope_id()
        && fl.oif != 0
        && let Some(dev) = net.dev_get_by_index(fl.oif)
    {
        if !dev.is_up() {
            return Err(KernelError::NetworkUnreachable);
        }
        let rtype = if ipv6_chk_addr(net, fl.daddr, Some(&dev), false) {
            RouteType::Local
        } else if fl.daddr.is_multicast() {
            RouteType::Multicast
        } else {
            RouteType::Unicast
        };
        let out_dev = if rtype == RouteType::Local {
            net.loopback().unwrap_or(dev)
        } else {
            dev
        };
        let saddr = if !fl.saddr.is_unspecified() {
            fl.saddr
        } else {
            ipv6_dev_get_saddr(net, Some(&out_dev), fl.daddr).unwrap_or(Ipv6Addr::UNSPECIFIED)
        };
        let mtu = effective_mtu(net, &out_dev, fl.daddr, Ipv6Addr::UNSPECIFIED, None);
        let hoplimit = devconf::hop_limit(&out_dev);
        return Ok(Rt6Info {
            dev: out_dev,
            gateway: None,
            saddr,
            daddr: fl.daddr,
            rtype,
            table: if rtype == RouteType::Local {
                crate::net::uapi::RT_TABLE_LOCAL
            } else {
                crate::net::uapi::RT_TABLE_MAIN
            },
            mtu,
            hoplimit,
            fi: None,
        });
    }

    use crate::net::inet6::fib_rules as r6;
    let e = net
        .fib6
        .rules
        .lookup(
            &r6::rule_flow(fl),
            |r| r6::fib6_rule_match(r, fl),
            |r| {
                let table = r6::fib6_rule_action(r)?;
                Ok(net
                    .fib6
                    .get_table(table)
                    .and_then(|tbl| tbl.lookup(fl.daddr, fl.saddr, fl.oif)))
            },
            |r, e| r6::fib6_rule_suppress(r, e.dst_len, e.dev.as_deref()),
        )
        .map_err(|err| match err {
            KernelError::NoProcess => KernelError::NetworkUnreachable,
            err => err,
        })?;

    match e.rtype {
        RouteType::Blackhole => return Err(KernelError::InvalidArgument),
        RouteType::Unreachable => return Err(KernelError::HostUnreachable),
        RouteType::Prohibit => return Err(KernelError::PermissionDenied),
        _ => {}
    }

    let dev = e.dev.clone().ok_or(KernelError::NetworkUnreachable)?;
    if !dev.is_up() {
        return Err(KernelError::NetworkUnreachable);
    }

    let saddr = if !fl.saddr.is_unspecified() {
        fl.saddr
    } else if let Some(ps) = e.prefsrc {
        ps
    } else {
        ipv6_dev_get_saddr(net, Some(&dev), fl.daddr).unwrap_or(Ipv6Addr::UNSPECIFIED)
    };
    let src_key = if e.src_len != 0 {
        fl.saddr
    } else {
        Ipv6Addr::UNSPECIFIED
    };
    let mtu = effective_mtu(net, &dev, fl.daddr, src_key, Some(&e));
    let hoplimit = if e.hoplimit != 0 {
        e.hoplimit
    } else {
        devconf::hop_limit(&dev)
    };

    Ok(Rt6Info {
        dev,
        gateway: e.gateway,
        saddr,
        daddr: fl.daddr,
        rtype: e.rtype,
        table: e.table,
        mtu,
        hoplimit,
        fi: Some(e),
    })
}

/// Input routing verdict (Linux `ip6_route_input`).
pub enum Input6 {
    Local,
    Forward(Rt6Info),
    Drop,
}

/// Classify a received IPv6 packet on `in_dev` as local delivery, forward, or drop.
pub fn ip6_route_input(
    net: &NetNamespace,
    in_dev: &NetDevice,
    saddr: Ipv6Addr,
    daddr: Ipv6Addr,
    tclass: u8,
    flowlabel: u32,
    looped: bool,
) -> Input6 {
    if daddr.is_multicast() {
        let scope = daddr.octets()[1] & 0x0f;
        let local_ok = in_dev.is_loopback() || looped;
        if scope == 0 || (scope == 1 && !local_ok) {
            return Input6::Drop;
        }
        if daddr == Ipv6Addr::ALL_NODES_LINK_LOCAL
            || (daddr == Ipv6Addr::ALL_NODES_IF_LOCAL && local_ok)
            || in_dev.in6_dev().mc_check(daddr)
        {
            return Input6::Local;
        }
        return Input6::Drop;
    }

    // Loopback address `::1` is only valid on loopback.
    if daddr.is_loopback() {
        return if in_dev.admin_flags() & dev_flags::IFF_LOOPBACK != 0 {
            Input6::Local
        } else {
            Input6::Drop
        };
    }

    // Local address on receiving device (or any device for non-link-local).
    let scope_dev = daddr.needs_scope_id().then_some(in_dev);
    if ipv6_chk_addr(net, daddr, scope_dev, false) {
        return Input6::Local;
    }

    // Never forward link-local destinations or packets when forwarding
    // is off. What the source may be is `ip6_forward`'s to say.
    if daddr.is_link_local() || !devconf::forwarding(in_dev) {
        return Input6::Drop;
    }

    let fl = Flowi6 {
        saddr,
        daddr,
        iif: in_dev.ifindex(),
        tclass,
        flowlabel,
        ..Flowi6::default()
    };
    match ip6_route_output(net, &fl) {
        Ok(rt) if rt.rtype == RouteType::Local => Input6::Local,
        Ok(rt) if rt.rtype == RouteType::Unicast => Input6::Forward(rt),
        _ => Input6::Drop,
    }
}

fn effective_mtu(
    net: &NetNamespace,
    dev: &NetDevice,
    daddr: Ipv6Addr,
    saddr: Ipv6Addr,
    fi: Option<&Fib6Entry>,
) -> u32 {
    let mut mtu = devconf::mtu6(dev);
    let (route_mtu, ex) = match fi {
        Some(e) => (e.mtu(), &e.exceptions),
        None => (0, &dev.in6_dev().exceptions),
    };
    if route_mtu >= IPV6_MIN_MTU {
        mtu = mtu.min(route_mtu);
    }
    if let Some(learned) = ex.find(daddr, saddr, net.fnhe_genid.load(Relaxed)) {
        mtu = mtu.min(learned);
    }
    mtu.max(IPV6_MIN_MTU)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v6(last: u16) -> Ipv6Addr {
        Ipv6Addr::from_segments([0x2001, 0xdb8, 0, 0, 0, 0, 0, last])
    }

    #[test]
    fn exceptions_lookup_min_delete_and_reclaim() {
        let ex = Rt6Exceptions::default();
        let d = v6(1);
        let u = Ipv6Addr::UNSPECIFIED;
        assert_eq!(ex.find(d, u, 0), None);
        let later = monotonic_ms() + 60_000;
        ex.update(d, u, 1400, later, 0);
        assert_eq!(ex.find(d, u, 0), Some(1400));
        // Smaller MTU lowers; larger does not raise within the same generation.
        ex.update(d, u, 1300, later, 0);
        assert_eq!(ex.find(d, u, 0), Some(1300));
        ex.update(d, u, 1450, later, 0);
        assert_eq!(ex.find(d, u, 0), Some(1300));
        // del_expired leaves a freshly valid entry intact.
        ex.del_expired(d, u, monotonic_ms());
        assert_eq!(ex.find(d, u, 0), Some(1300));
        ex.del(d, u);
        assert_eq!(ex.find(d, u, 0), None);

        // Many destinations must not let any bucket grow past 2 * RT6_EX_RECLAIM_DEPTH.
        for i in 1u16..=4000 {
            ex.update(v6(i), u, 1350, later, 0);
        }
        let chains = ex.0.get().expect("allocated");
        let o = RT6_EXCEPTION_LOCK.lock();
        for c in chains {
            assert!(c.iter_locked(&o).count() <= RT6_EX_RECLAIM_DEPTH * 2);
        }
    }

    #[test]
    fn exception_generations_and_flush() {
        let ex = Rt6Exceptions::default();
        let d = v6(10);
        let u = Ipv6Addr::UNSPECIFIED;
        let later = monotonic_ms() + 60_000;
        ex.update(d, u, 1350, later, 1);
        assert_eq!(ex.find(d, u, 1), Some(1350));
        // Stale generation resets the entry on lookup.
        assert_eq!(ex.find(d, u, 2), None);
        // Once reset, a new higher MTU in the new generation is accepted.
        ex.update(d, u, 1420, later, 2);
        assert_eq!(ex.find(d, u, 2), Some(1420));
        ex.flush();
        assert_eq!(ex.find(d, u, 2), None);
    }

    #[test]
    fn device_mtu_changes() {
        let ex = Rt6Exceptions::default();
        let (a, b) = (v6(21), v6(22));
        let u = Ipv6Addr::UNSPECIFIED;
        let later = monotonic_ms() + 60_000;
        ex.update(a, u, 1400, later, 0);
        ex.update(b, u, 1280, later, 0);
        // Lowering device MTU clamps exceptions above `new`.
        ex.update_mtu(1300, 1500);
        assert_eq!(ex.find(a, u, 0), Some(1300));
        assert_eq!(ex.find(b, u, 0), Some(1280));
        // Raising device MTU lifts exceptions that matched `orig`, leaving lower ones alone.
        ex.update_mtu(1500, 1300);
        assert_eq!(ex.find(a, u, 0), Some(1500));
        assert_eq!(ex.find(b, u, 0), Some(1280));
    }

    #[test]
    fn subtree_src_key_disambiguates_sources() {
        let ex = Rt6Exceptions::default();
        let dst = v6(100);
        let s1 = Ipv6Addr::from_segments([0x2001, 0xdb8, 1, 0, 0, 0, 0, 1]);
        let s2 = Ipv6Addr::from_segments([0x2001, 0xdb8, 2, 0, 0, 0, 0, 1]);
        let later = monotonic_ms() + 60_000;
        ex.update(dst, s1, 1300, later, 0);
        ex.update(dst, s2, 1400, later, 0);
        assert_eq!(ex.find(dst, s1, 0), Some(1300));
        assert_eq!(ex.find(dst, s2, 0), Some(1400));
        assert_eq!(ex.find(dst, Ipv6Addr::UNSPECIFIED, 0), None);
    }
}
