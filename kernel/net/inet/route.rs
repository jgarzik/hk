//! IPv4 output routing and what routes learn (Linux net/ipv4/route.c, without a route
//! cache: every call consults the FIB)
//!
//! `output()` picks the device, next hop and source address for a locally
//! generated packet (Linux ip_route_output_key_hash_rcu); received ones
//! are routed in `rt_input`.
//! Learned path MTUs are exceptions on the route's nexthop (Linux
//! fib_nh_exception): chains per nexthop read under RCU, written under
//! the leaf spin lock `FNHE_LOCK`. A write to net.ipv4.route.flush
//! starts a new exception generation (Linux fnhe_genid): an exception
//! of an older one counts as reset when next found. With no route
//! cache, there is no cached route to expire (Linux rt_genid).

use alloc::boxed::Box;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering::Relaxed};

use crate::mm::page_alloc::Gfp;
use crate::net::NetNamespace;
use crate::net::device::NetDevice;
use crate::net::inet::fib::{FibEntry, FlowKey, RouteType};
use crate::net::inet::ifaddr::{RT_SCOPE_LINK, inet_select_addr, ip_dev_find};
use crate::net::inet::nexthop::SelectedNh;
use crate::net::ipv4::Ipv4Addr;
use crate::sync::rcu::RcuHead;
use crate::util::error::KernelError;
use crate::util::rcuhlist::{HNode, RcuHList};

/// An output route (Linux struct rtable)
#[derive(Clone)]
pub struct Rtable {
    /// Output device (`lo` for local destinations)
    pub dev: Arc<NetDevice>,
    /// Local, broadcast, multicast or unicast
    pub rtype: RouteType,
    /// Source address to use (may be unspecified if no address exists)
    pub saddr: Ipv4Addr,
    /// Destination
    pub daddr: Ipv4Addr,
    /// Gateway, if not on-link
    pub gateway: Option<Ipv4Addr>,
    /// Table the route came from (RT_TABLE_*; 0 if synthesized)
    pub table: u32,
    /// Path MTU: the device's, or less if learned (ICMP frag needed)
    pub mtu: u32,
    /// That path MTU is ip_rt_min_pmtu, the path's being less still:
    /// packets go without DF, to be fragmented on the way (Linux
    /// ip_mtu_locked)
    pub mtu_locked: bool,
    /// The route it came from (Linux the fib_info its nexthop is in),
    /// for a unicast route out of the FIB
    pub fi: Option<Arc<FibEntry>>,
    /// Exception table of the selected nexthop (PMTU)
    pub nh_exceptions: Option<Arc<NhExceptions>>,
}

impl Rtable {
    /// The route of a packet to `daddr` passing through us by way of
    /// `nh`, a nexthop of `res` (Linux __mkroute_input's rt_set_nexthop)
    pub fn through(res: Arc<FibEntry>, nh: SelectedNh, daddr: Ipv4Addr) -> Self {
        Self {
            mtu: nh.dev.mtu(),
            dev: nh.dev,
            rtype: res.rtype,
            saddr: Ipv4Addr(0),
            daddr,
            gateway: nh.gateway,
            table: res.table,
            mtu_locked: false,
            fi: Some(res),
            nh_exceptions: Some(nh.exceptions),
        }
    }

    /// Next hop to resolve on the link
    pub fn nexthop(&self) -> Ipv4Addr {
        self.gateway.unwrap_or(self.daddr)
    }
}

/// Forward progress towards `daddr` along `rt`: confirm the next
/// hop's neighbour entry, never making one (Linux ipv4_confirm_neigh,
/// dst_confirm_neigh); nothing for a local, broadcast or multicast
/// route without a gateway
pub fn confirm_neigh(rt: &Rtable, daddr: Ipv4Addr) {
    let key = match rt.gateway {
        Some(gw) => gw,
        None if matches!(
            rt.rtype,
            RouteType::Local | RouteType::Broadcast | RouteType::Multicast
        ) =>
        {
            return;
        }
        None => daddr,
    };
    crate::net::arp::arp_tbl().confirm_key(&rt.dev, &crate::net::neigh::key4(key));
}

/// lo's index (Linux LOOPBACK_IFINDEX): the input interface of an
/// output lookup
pub const LOOPBACK_IFINDEX: u32 = 1;

/// What an output lookup knows of its sender besides the addresses
/// (Linux flowi4_init_output's mark, uid, proto and ports): a socket's
/// SO_MARK and owner, its protocol and ports; zeros for packets of no
/// socket (Linux sock_net_uid(net, NULL): the namespace's root, 0 here)
#[derive(Clone, Copy, Default)]
pub struct OutKey {
    pub tos: u8,
    pub mark: u32,
    pub uid: u32,
    pub proto: u8,
    pub sport: u16,
    pub dport: u16,
    /// `saddr` may be an address that is not local (Linux
    /// FLOWI_FLAG_ANYSRC: IP_TRANSPARENT, IP_HDRINCL)
    pub anysrc: bool,
}

/// Route a locally generated packet of no socket (`output_key` with
/// zero mark, uid and ports)
pub fn output(
    net: &NetNamespace,
    daddr: Ipv4Addr,
    saddr: Ipv4Addr,
    oif: u32,
) -> Result<Rtable, KernelError> {
    output_key(net, daddr, saddr, oif, &OutKey::default())
}

/// Route a locally generated packet to `daddr` from `saddr` (0 = pick
/// one) through `oif` (0 = any), the rules seeing `k` (Linux
/// ip_route_output_key_hash with the flow flowi4_init_output built);
/// the MTU reflects a learned path MTU
pub fn output_key(
    net: &NetNamespace,
    daddr: Ipv4Addr,
    saddr: Ipv4Addr,
    oif: u32,
    k: &OutKey,
) -> Result<Rtable, KernelError> {
    let mut rt = output_fib(net, daddr, saddr, oif, k)?;
    if rt.rtype == RouteType::Unicast {
        bind_exception(net, &mut rt);
    }
    Ok(rt)
}

/// Give `rt` what was learned of its destination (Linux find_exception
/// on the nexthop, then rt_bind_exception)
pub fn bind_exception(net: &NetNamespace, rt: &mut Rtable) {
    let Some(ex) = &rt.nh_exceptions else {
        return;
    };
    if let Some(m) = ex.find(rt.daddr, fnhe_genid(net)) {
        rt.mtu = rt.mtu.min(m.mtu);
        rt.mtu_locked = m.locked;
    }
}

/// The source address for the route `key` finds (Linux
/// fib_result_prefsrc of a fib_lookup)
pub fn prefsrc(net: &NetNamespace, key: &FlowKey) -> Option<Ipv4Addr> {
    let res = net.fib.lookup(key).ok()?;
    if res.prefsrc.is_some() {
        return res.prefsrc;
    }
    let nh = res.select_nh(key, net.hash_mix).ok()?;
    inet_select_addr(net, &nh.dev, nh.gateway.unwrap_or_default(), res.scope)
}

fn output_fib(
    net: &NetNamespace,
    mut daddr: Ipv4Addr,
    mut saddr: Ipv4Addr,
    oif: u32,
    k: &OutKey,
) -> Result<Rtable, KernelError> {
    let lo = || net.loopback().ok_or(KernelError::NetworkUnreachable);
    if !saddr.is_unspecified() {
        if saddr.is_multicast() || saddr.is_broadcast() {
            return Err(KernelError::InvalidArgument);
        }
        // Multicast / limited broadcast without oif leave through the
        // source address's device
        if oif == 0 && (daddr.is_multicast() || daddr.is_broadcast()) {
            return make(src_dev(net, saddr)?, daddr, saddr, None, 0);
        }
        // Linux ip_route_output_key_hash_rcu: a source not ours only
        // with FLOWI_FLAG_ANYSRC
        if !k.anysrc {
            src_dev(net, saddr)?;
        }
    }
    let mut odev = None;
    if oif != 0 {
        let dev = net.dev_get_by_index(oif).ok_or(KernelError::NoDevice)?;
        if !dev.is_up() {
            return Err(KernelError::NetworkUnreachable);
        }
        if daddr.is_broadcast() || daddr.is_multicast() {
            if saddr.is_unspecified() {
                saddr = inet_select_addr(net, &dev, Ipv4Addr(0), RT_SCOPE_LINK).unwrap_or_default();
            }
            return make(dev, daddr, saddr, None, 0);
        }
        odev = Some(dev);
    }
    if daddr.is_unspecified() {
        daddr = saddr;
        if daddr.is_unspecified() {
            daddr = Ipv4Addr::new(127, 0, 0, 1);
            saddr = daddr;
        }
        return make(lo()?, daddr, saddr, None, 0);
    }
    let key = FlowKey {
        daddr,
        saddr,
        oif,
        iif: LOOPBACK_IFINDEX,
        tos: k.tos,
        mark: k.mark,
        uid: k.uid,
        proto: k.proto,
        sport: k.sport,
        dport: k.dport,
        ..Default::default()
    };
    let res = match net.fib.lookup(&key) {
        Ok(r) => r,
        Err(e) => {
            // Linux: with an explicit oif, assume the destination is on link
            let Some(dev) = odev else {
                return Err(e);
            };
            if saddr.is_unspecified() {
                saddr = inet_select_addr(net, &dev, Ipv4Addr(0), RT_SCOPE_LINK).unwrap_or_default();
            }
            return make(dev, daddr, saddr, None, 0);
        }
    };
    if res.rtype == RouteType::Local {
        if saddr.is_unspecified() {
            saddr = res.prefsrc.unwrap_or(daddr);
        }
        let mut rt = make(lo()?, daddr, saddr, None, res.table)?;
        rt.rtype = RouteType::Local;
        return Ok(rt);
    }
    // Linux fib_select_path
    let res = if oif == 0 {
        net.fib.select_default(res, &key)
    } else {
        res
    };
    let nh = res.select_nh(&key, net.hash_mix)?;
    if saddr.is_unspecified() {
        saddr = match res.prefsrc {
            Some(p) => p,
            None => inet_select_addr(net, &nh.dev, nh.gateway.unwrap_or_default(), res.scope)
                .unwrap_or_default(),
        };
    }
    let gw = if res.rtype == RouteType::Broadcast {
        None
    } else {
        nh.gateway
    };
    let mut rt = make(nh.dev, daddr, saddr, gw, res.table)?;
    if res.rtype == RouteType::Broadcast {
        rt.rtype = RouteType::Broadcast;
    }
    rt.fi = Some(res);
    rt.nh_exceptions = Some(nh.exceptions);
    Ok(rt)
}

/// Validate a caller-chosen source address (Linux
/// ip_route_output_key_hash_rcu, no FLOWI_FLAG_ANYSRC: there is no
/// IP_TRANSPARENT; raw IP_HDRINCL senders do not route with their
/// header's source). Multicast and limited broadcast are EINVAL; any
/// other address that is not local in this namespace (inet_addr_type !=
/// RTN_LOCAL, so a deleted address too) is ENETUNREACH, which stops
/// source spoofing through IP_PKTINFO or a stale bound address. Returns
/// a device owning it (lo for addresses only covered by a local route).
fn src_dev(net: &NetNamespace, saddr: Ipv4Addr) -> Result<Arc<NetDevice>, KernelError> {
    if saddr.is_multicast() || saddr.is_broadcast() {
        return Err(KernelError::InvalidArgument);
    }
    if net.fib.addr_type(saddr) != RouteType::Local {
        return Err(KernelError::NetworkUnreachable);
    }
    ip_dev_find(net, saddr)
        .or_else(|| net.loopback())
        .ok_or(KernelError::NetworkUnreachable)
}

/// Linux __mkroute_output checks and type
fn make(
    dev: Arc<NetDevice>,
    daddr: Ipv4Addr,
    saddr: Ipv4Addr,
    gateway: Option<Ipv4Addr>,
    table: u32,
) -> Result<Rtable, KernelError> {
    if saddr.is_loopback() && !dev.is_loopback() {
        return Err(KernelError::InvalidArgument);
    }
    let rtype = if daddr.is_broadcast() {
        RouteType::Broadcast
    } else if daddr.is_multicast() {
        RouteType::Multicast
    } else if daddr.is_unspecified() {
        return Err(KernelError::InvalidArgument);
    } else {
        RouteType::Unicast
    };
    let gateway = if rtype == RouteType::Unicast {
        gateway
    } else {
        None
    };
    let mtu = dev.mtu();
    Ok(Rtable {
        dev,
        rtype,
        saddr,
        daddr,
        gateway,
        table,
        mtu,
        mtu_locked: false,
        fi: None,
        nh_exceptions: None,
    })
}

/// ip_rt_min_pmtu / ip_rt_mtu_expires
const MIN_PMTU: u32 = 552;
const PMTU_EXPIRES: u64 = 600_000;

/// Exception chains per nexthop, and the depth past which the oldest
/// is reused (Linux FNHE_HASH_SHIFT, FNHE_RECLAIM_DEPTH)
const FNHE_HASH_SHIFT: u32 = 11;
const FNHE_HASH_SIZE: usize = 1 << FNHE_HASH_SHIFT;
const FNHE_RECLAIM_DEPTH: usize = 5;

/// The data of `FNHE_LOCK`: every nexthop's exception chains belong to
/// it (Linux fnhe_lock)
pub struct FnheLock(());

// SAFETY: the one value is FNHE_LOCK's, made by its initializer only
unsafe impl crate::sync::UniqueOwner for FnheLock {}

/// Serializes the writers of every nexthop's exceptions (Linux
/// fnhe_lock: a spin lock, leaf, thread context: ICMP input in softnet,
/// expiry found by route output)
static FNHE_LOCK: crate::sync::spin::Mutex<FnheLock> = crate::sync::spin::Mutex::new(FnheLock(()));

/// A learned exception for one destination through a nexthop (Linux
/// struct fib_nh_exception, its PMTU part). Peer-driven (ICMP frag
/// needed), so bounded per chain; it expires after 10 minutes.
pub struct FibNhException {
    daddr: Ipv4Addr,
    /// Generation it was learned in (Linux fnhe_genid), under FNHE_LOCK
    genid: AtomicU32,
    /// Path MTU, 0 = none (Linux fnhe_pmtu, READ_ONCE by readers)
    pmtu: AtomicU32,
    /// It is ip_rt_min_pmtu, the path's being less (fnhe_mtu_locked)
    mtu_locked: AtomicBool,
    /// Expiry, ms; 0 = never (fnhe_expires)
    expires: AtomicU64,
    /// Last update, ms, to pick the oldest (fnhe_stamp)
    stamp: AtomicU64,
    /// On its chain (fnhe_next)
    link: HNode,
    rcu: RcuHead,
}

crate::hadapter!(pub FnheLink, FibNhException, link);
crate::rcu_head!(FibNhException, rcu);

type FnheChain = RcuHList<FnheLink, FnheLock>;

/// A learned path MTU (Linux fnhe_pmtu, fnhe_mtu_locked)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pmtu {
    pub mtu: u32,
    pub locked: bool,
}

/// A nexthop's exceptions (Linux nhc_exceptions): the chains, allocated
/// at the first exception (GFP_ATOMIC under FNHE_LOCK, as Linux), read
/// under RCU; freed with the route, a grace period after it left its
/// table (so a replaced route's exceptions go with it)
#[derive(Default)]
pub struct NhExceptions(spin::Once<Box<[FnheChain]>>);

/// Linux fnhe_hashfun: the destination, keyed by a boot secret
fn fnhe_hashfun(daddr: Ipv4Addr) -> usize {
    static KEY: spin::Once<u32> = spin::Once::new();
    let k = *KEY.call_once(crate::random::get_random_u32);
    ((daddr.0 ^ k).wrapping_mul(0x61C8_8647) >> (32 - FNHE_HASH_SHIFT)) as usize
}

impl NhExceptions {
    /// The chain for `daddr`, if any exception exists on the nexthop
    fn chain(&self, daddr: Ipv4Addr) -> Option<&FnheChain> {
        self.0.get().map(|h| &h[fnhe_hashfun(daddr)])
    }

    /// The chains, made now if missing (Linux kzalloc GFP_ATOMIC under
    /// fnhe_lock); None without memory
    fn chains(&self, _o: &FnheLock) -> Option<&[FnheChain]> {
        if let Some(h) = self.0.get() {
            return Some(h);
        }
        let h = crate::util::kalloc::with_gfp(Gfp::ATOMIC, || {
            let mut v = alloc::vec::Vec::new();
            v.try_reserve_exact(FNHE_HASH_SIZE).ok()?;
            v.extend((0..FNHE_HASH_SIZE).map(|_| FnheChain::new()));
            Some(v.into_boxed_slice())
        })?;
        // Writers hold FNHE_LOCK: no other call_once races this one
        Some(self.0.call_once(|| h))
    }

    /// The valid path MTU learned towards `daddr` in generation
    /// `genid`, if any: an expired exception is deleted (Linux
    /// find_exception), one of an older generation reset
    /// (rt_bind_exception)
    pub fn find(&self, daddr: Ipv4Addr, genid: u32) -> Option<Pmtu> {
        let chain = self.chain(daddr)?;
        let now = crate::net::neigh::now_ms();
        {
            let g = crate::sync::rcu::read_lock();
            let e = chain.iter(&g).find(|e| e.daddr == daddr)?;
            let exp = e.expires.load(Relaxed);
            if exp == 0 || exp >= now {
                if e.genid.load(Relaxed) == genid {
                    let mtu = e.pmtu.load(Relaxed);
                    let locked = e.mtu_locked.load(Relaxed);
                    return (mtu != 0).then_some(Pmtu { mtu, locked });
                }
                drop(g);
                self.reset_stale(daddr, genid);
                return None;
            }
        }
        self.del(daddr);
        None
    }

    /// Reset the exception for `daddr` if it is of a generation other
    /// than `genid` (Linux rt_bind_exception under fnhe_lock: no path
    /// MTU, no expiry, the current generation)
    fn reset_stale(&self, daddr: Ipv4Addr, genid: u32) {
        let Some(chain) = self.chain(daddr) else {
            return;
        };
        let o = FNHE_LOCK.lock();
        if let Some(e) = chain.iter_locked(&o).find(|e| e.daddr == daddr)
            && e.genid.load(Relaxed) != genid
        {
            e.genid.store(genid, Relaxed);
            e.pmtu.store(0, Relaxed);
            e.expires.store(0, Relaxed);
            e.mtu_locked.store(false, Relaxed);
        }
    }

    /// Delete the exception for `daddr` (Linux ip_del_fnhe)
    fn del(&self, daddr: Ipv4Addr) {
        let Some(chain) = self.chain(daddr) else {
            return;
        };
        let mut o = FNHE_LOCK.lock();
        if let Some(gone) = chain.remove_first(|e| e.daddr == daddr, &mut o) {
            gone.defer();
        }
    }

    /// The first hop's MTU went from `orig` to `new`: a larger path MTU
    /// is lowered to it, one that was the device's own follows it up
    /// (Linux fib_nhc_update_mtu, fnhe_update_pmtu)
    pub fn update_mtu(&self, new: u32, orig: u32) {
        let Some(chains) = self.0.get() else {
            return;
        };
        for chain in chains {
            let o = FNHE_LOCK.lock();
            for e in chain.iter_locked(&o) {
                let pmtu = e.pmtu.load(Relaxed);
                if e.mtu_locked.load(Relaxed) {
                    if new <= pmtu {
                        e.pmtu.store(new, Relaxed);
                        e.mtu_locked.store(false, Relaxed);
                    }
                } else if new < pmtu || orig == pmtu {
                    e.pmtu.store(new, Relaxed);
                }
            }
        }
    }

    /// Record path MTU `pmtu` towards `daddr` until `expires`, in
    /// generation `genid` (Linux update_or_create_fnhe): an existing
    /// exception is updated in place; a new one is allocated GFP_ATOMIC
    /// under the lock, the oldest of a chain past its (randomized)
    /// depth removed first. No memory: nothing is learned.
    fn update(&self, daddr: Ipv4Addr, pmtu: Pmtu, expires: u64, genid: u32) {
        let now = crate::net::neigh::now_ms();
        let mut o = FNHE_LOCK.lock();
        let Some(chains) = self.chains(&o) else {
            return;
        };
        let chain = &chains[fnhe_hashfun(daddr)];
        let mut depth = 0;
        if let Some(e) = chain
            .iter_locked(&o)
            .inspect(|_| depth += 1)
            .find(|e| e.daddr == daddr)
        {
            e.genid.store(genid, Relaxed);
            e.pmtu.store(pmtu.mtu, Relaxed);
            e.mtu_locked.store(pmtu.locked, Relaxed);
            e.expires.store(expires.max(1), Relaxed);
            e.stamp.store(now, Relaxed);
            return;
        }
        // Randomized to avoid side channels (Linux)
        let max_depth =
            FNHE_RECLAIM_DEPTH + crate::random::get_random_u32() as usize % FNHE_RECLAIM_DEPTH;
        while depth > max_depth {
            fnhe_remove_oldest(chain, &mut o);
            depth -= 1;
        }
        let e = FibNhException {
            daddr,
            genid: AtomicU32::new(genid),
            pmtu: AtomicU32::new(pmtu.mtu),
            mtu_locked: AtomicBool::new(pmtu.locked),
            expires: AtomicU64::new(expires.max(1)),
            stamp: AtomicU64::new(now),
            link: HNode::new(),
            rcu: RcuHead::new(),
        };
        if let Ok(e) = crate::util::kalloc::try_arc_gfp(e, Gfp::ATOMIC) {
            chain.add_head(e, &mut o);
        }
    }
}

/// Remove a chain's least recently updated exception (Linux
/// fnhe_remove_oldest)
fn fnhe_remove_oldest(chain: &FnheChain, o: &mut FnheLock) {
    let oldest = chain
        .iter_locked(o)
        .min_by_key(|e| e.stamp.load(Relaxed))
        .map(|e| core::ptr::from_ref(e.item()));
    if let Some(p) = oldest
        && let Some(gone) = chain.remove_first(|e| core::ptr::eq(e, p), o)
    {
        gone.defer();
    }
}

/// ICMP frag needed said `mtu` on the path of `rt`: lower its path MTU
/// as an exception on its nexthop, every one of a multipath route. A
/// path MTU below ip_rt_min_pmtu is not believed: the minimum is
/// recorded, locked, so that packets go without DF. (Linux
/// __ip_rt_update_pmtu -> update_or_create_fnhe)
pub fn update_pmtu(net: &NetNamespace, rt: &Rtable, mtu: u32) {
    if rt.mtu_locked || rt.mtu < mtu {
        return;
    }
    let locked = mtu < MIN_PMTU;
    let pmtu = Pmtu {
        mtu: if locked { rt.mtu.min(MIN_PMTU) } else { mtu },
        locked,
    };
    let expires = crate::net::neigh::now_ms() + PMTU_EXPIRES;
    let genid = fnhe_genid(net);
    if let Some(fi) = &rt.fi
        && fi.nh_count() > 1
    {
        fi.for_each_nh_exceptions(|ex| ex.update(rt.daddr, pmtu, expires, genid));
    } else if let Some(ex) = &rt.nh_exceptions {
        ex.update(rt.daddr, pmtu, expires, genid);
    }
}

/// The current exception generation (Linux fnhe_genid)
fn fnhe_genid(net: &NetNamespace) -> u32 {
    net.fnhe_genid.load(Relaxed)
}

/// Start a new exception generation (Linux fnhe_genid_bump)
pub fn fnhe_genid_bump(net: &NetNamespace) {
    net.fnhe_genid.fetch_add(1, Relaxed);
}

/// net.ipv4.route.flush: any write flushes the route cache (Linux
/// ipv4_sysctl_rtcache_flush: rt_cache_flush, which has nothing to do
/// without one, then fnhe_genid_bump); write-only
pub fn rtcache_flush(net: &NetNamespace, _: &str) -> Result<(), KernelError> {
    fnhe_genid_bump(net);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(a: u8, b: u8, c: u8, d: u8) -> Ipv4Addr {
        Ipv4Addr::new(a, b, c, d)
    }

    fn m(mtu: u32) -> Pmtu {
        Pmtu { mtu, locked: false }
    }

    /// The device's MTU changed (Linux fnhe_update_pmtu): a path MTU
    /// above it comes down, one equal to the old MTU follows, a smaller
    /// one stays; a locked one is replaced only by a smaller MTU
    #[test]
    fn device_mtu_changes() {
        let nh = NhExceptions::default();
        // No exceptions yet
        nh.update_mtu(1400, 1500);
        let later = crate::net::neigh::now_ms() + 60_000;
        let (a, b, c) = (ip(192, 0, 2, 1), ip(192, 0, 2, 2), ip(192, 0, 2, 3));
        let locked = Pmtu {
            mtu: 552,
            locked: true,
        };
        nh.update(a, m(1400), later, 0);
        nh.update(b, m(1000), later, 0);
        nh.update(c, locked, later, 0);
        nh.update_mtu(1300, 1500);
        assert_eq!(nh.find(a, 0), Some(m(1300)));
        assert_eq!(nh.find(b, 0), Some(m(1000)));
        nh.update_mtu(1500, 1300);
        assert_eq!(nh.find(a, 0), Some(m(1500)));
        assert_eq!(nh.find(b, 0), Some(m(1000)));
        assert_eq!(nh.find(c, 0), Some(locked));
        nh.update_mtu(500, 1500);
        assert_eq!(nh.find(c, 0), Some(m(500)));
    }

    /// An exception is found until deleted, updated in place, and a
    /// chain never grows past twice the reclaim depth
    #[test]
    fn exceptions() {
        let nh = NhExceptions::default();
        let d = ip(192, 0, 2, 1);
        assert_eq!(nh.find(d, 0), None);
        let later = crate::net::neigh::now_ms() + 60_000;
        nh.update(d, m(1400), later, 0);
        assert_eq!(nh.find(d, 0), Some(m(1400)));
        nh.update(d, m(1300), later, 0);
        assert_eq!(nh.find(d, 0), Some(m(1300)));
        // Deleted (as an expired one is)
        nh.del(d);
        assert_eq!(nh.find(d, 0), None);
        // Destinations on one chain (same hash) reuse the oldest
        let h = fnhe_hashfun(d);
        let same: alloc::vec::Vec<Ipv4Addr> = (0..u32::MAX)
            .map(|i| Ipv4Addr(d.0.wrapping_add(i)))
            .filter(|a| fnhe_hashfun(*a) == h)
            .take(3 * FNHE_RECLAIM_DEPTH)
            .collect();
        for a in &same {
            nh.update(*a, m(1000), later, 0);
        }
        let g = crate::sync::rcu::read_lock();
        let depth = nh.chain(d).unwrap().iter(&g).count();
        assert!(depth <= 2 * FNHE_RECLAIM_DEPTH, "depth {depth}");
        drop(g);
        assert_eq!(nh.find(*same.last().unwrap(), 0), Some(m(1000)));
    }

    /// After a flush (a new generation) an exception counts as reset:
    /// no path MTU, also for the old generation, until learned again
    #[test]
    fn exception_generations() {
        let nh = NhExceptions::default();
        let d = ip(198, 51, 100, 9);
        let later = crate::net::neigh::now_ms() + 60_000;
        nh.update(d, m(1280), later, 4);
        assert_eq!(nh.find(d, 4), Some(m(1280)));
        assert_eq!(nh.find(d, 5), None);
        assert_eq!(nh.find(d, 5), None);
        assert_eq!(nh.find(d, 4), None);
        let g = crate::sync::rcu::read_lock();
        assert_eq!(nh.chain(d).unwrap().iter(&g).count(), 1);
        drop(g);
        nh.update(d, m(1300), later, 5);
        assert_eq!(nh.find(d, 5), Some(m(1300)));
    }
}
