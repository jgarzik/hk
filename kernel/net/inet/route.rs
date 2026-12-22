//! IPv4 output routing and what routes learn (Linux net/ipv4/route.c, without
//! a route cache: every call consults the FIB)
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
use alloc::sync::{Arc, Weak};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering::Relaxed};

use crate::mm::alloc::page_alloc::Gfp;
use crate::net::NetNamespace;
use crate::net::device::NetDevice;
use crate::net::inet::devconf::{ci, orconf, rx_redirects};
use crate::net::inet::fib::{FibEntry, FlowKey};
use crate::net::inet::icmp::IcmpErr;
use crate::net::inet::ifaddr::{inet_addr_onlink, inet_select_addr, ip_dev_find};
use crate::net::inet::ipv4::Ipv4Addr;
use crate::net::inet::nexthop::SelectedNh;
use crate::net::uapi::RT_SCOPE_LINK;
use crate::net::uapi::RouteType;
use crate::sync::rcu::RcuHead;
use crate::util::error::KernelError;
use crate::util::rcuhlist::{HNode, RcuHList};

/// An output route (Linux struct rtable), for the call that looked it
/// up: it holds its device, whose unregistration waits for it, so
/// whatever outlives the call keeps a [`HeldRt`] instead
#[derive(Clone)]
pub struct Rtable<D = Arc<NetDevice>, F = Arc<FibEntry>> {
    /// Output device (`lo` for local destinations)
    pub dev: D,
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
    pub fi: Option<F>,
    /// Exception table of the selected nexthop (PMTU)
    pub nh_exceptions: Option<Arc<NhExceptions>>,
}

impl Rtable {
    /// The route of a packet to `daddr` passing through us by way of
    /// `nh`, a nexthop of `res` (Linux __mkroute_input's rt_set_nexthop)
    pub fn through(res: Arc<FibEntry>, nh: SelectedNh, daddr: Ipv4Addr) -> Self {
        Self {
            mtu: dev_mtu(&nh.dev),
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

    /// The route to keep past this call (Linux dst_hold)
    pub fn hold(&self) -> HeldRt {
        let dev = HeldDev {
            dev: Arc::downgrade(&self.dev),
            genid: self.dev.in_dev().genid(),
        };
        // Linux __mkroute_output: no fib_info for a broadcast, nor for
        // a multicast by a route that is not a multicast one
        let cached = |f: &&Arc<FibEntry>| match self.rtype {
            RouteType::Broadcast => false,
            RouteType::Multicast => f.dst_len >= 4,
            _ => true,
        };
        let fi = self.fi.as_ref().filter(cached).map(Arc::downgrade);
        HeldRt(self.with(dev, fi))
    }
}

impl<D, F> Rtable<D, F> {
    /// This route with its references replaced
    fn with<D2, F2>(&self, dev: D2, fi: Option<F2>) -> Rtable<D2, F2> {
        Rtable {
            dev,
            rtype: self.rtype,
            saddr: self.saddr,
            daddr: self.daddr,
            gateway: self.gateway,
            table: self.table,
            mtu: self.mtu,
            mtu_locked: self.mtu_locked,
            fi,
            nh_exceptions: self.nh_exceptions.clone(),
        }
    }
}

/// A held route's device, as it was registered then
struct HeldDev {
    dev: Weak<NetDevice>,
    /// `InDevice::genid` at that time
    genid: u32,
}

/// A route kept for as long as user space or a queue likes (Linux a dst
/// with a reference: inet->cork.base.dst, skb->_skb_refdst). It holds
/// neither its device nor its route (whose nexthops hold theirs), so it
/// keeps no device from going. Linux's dst has its device replaced by
/// blackhole_netdev when that is unregistered or moved away
/// (rt_flush_dev) and when its route is freed (dst_dev_put), each of
/// which visits the routes; here the holder finds out as it uses the
/// route ([`HeldRt::get`]). Linux shares a fib_info between like routes,
/// so there the route lasts until the last of them is gone.
pub struct HeldRt(Rtable<HeldDev, Weak<FibEntry>>);

impl HeldRt {
    /// Destination (or first hop) it was looked up for
    pub fn daddr(&self) -> Ipv4Addr {
        self.0.daddr
    }

    /// The route, to send a packet of `net` by now; None once its device
    /// or route is gone: the packet is dropped, which its sender is not
    /// told (Linux dst_discard_out, blackhole_netdev_xmit)
    pub fn get(&self, net: &NetNamespace) -> Option<Rtable> {
        let h = &self.0.dev;
        let dev = h.dev.upgrade()?;
        let i = dev.in_dev();
        if !i.is_on() || i.genid() != h.genid || !dev.net_is(net) {
            return None;
        }
        let fi = match &self.0.fi {
            Some(f) => Some(f.upgrade()?),
            None => None,
        };
        Some(self.0.with(dev, fi))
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
    crate::net::inet::arp::arp_tbl().confirm_key(&rt.dev, &crate::net::core::neigh::key4(key));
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

impl OutKey {
    /// The flow from `saddr` to `daddr` through `oif` a lookup of ours
    /// sees
    pub fn flow(&self, daddr: Ipv4Addr, saddr: Ipv4Addr, oif: u32) -> FlowKey {
        FlowKey {
            daddr,
            saddr,
            oif,
            iif: LOOPBACK_IFINDEX,
            tos: self.tos,
            mark: self.mark,
            uid: self.uid,
            proto: self.proto,
            sport: self.sport,
            dport: self.dport,
            ..Default::default()
        }
    }
}

/// The largest IPv4 packet there is (Linux IP_MAX_MTU)
pub const IP_MAX_MTU: u32 = 0xffff;

/// The MTU a route out of `dev` starts with (Linux
/// ip_dst_mtu_maybe_forward: lo's 65536 is more than a packet has)
pub fn dev_mtu(dev: &NetDevice) -> u32 {
    dev.mtu().min(IP_MAX_MTU)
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
    bind_exception(net, &mut rt);
    Ok(rt)
}

/// Give `rt` what was learned of its destination (Linux find_exception
/// on the nexthop, then rt_bind_exception)
pub fn bind_exception(net: &NetNamespace, rt: &mut Rtable) {
    let Some(ex) = &rt.nh_exceptions else {
        return;
    };
    let Some(known) = ex.find(rt.daddr, fnhe_genid(net)) else {
        return;
    };
    if let Some(m) = known.pmtu {
        rt.mtu = rt.mtu.min(m.mtu);
        rt.mtu_locked = m.locked;
    }
    if known.gw.is_some() {
        rt.gateway = known.gw;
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
        if !dev.is_up() || !dev.in_dev().is_on() {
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
    let key = k.flow(daddr, saddr, oif);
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
        // Linux binds exceptions to these too (fi is not NULL)
        rt.nh_exceptions = res.select_nh(&key, net.hash_mix).ok().map(|n| n.exceptions);
        rt.fi = Some(res);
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

/// Validate a caller-chosen local source address (Linux
/// ip_route_output_key_hash_rcu when `FLOWI_FLAG_ANYSRC` is not set, or to
/// select the source device for multicast/broadcast without `oif`). Multicast
/// and limited broadcast are EINVAL; any non-local address (`inet_addr_type !=
/// RTN_LOCAL`, including a deleted address) is ENETUNREACH, blocking source
/// spoofing via `IP_PKTINFO` or a stale bind. Returns a device owning it (`lo`
/// for addresses covered only by a local route).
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
    let in_dev = dev.in_dev();
    if !in_dev.is_on() {
        return Err(KernelError::InvalidArgument);
    }
    let localnet = || {
        dev.net()
            .is_some_and(|n| orconf(&n, &in_dev.cnf, ci::ROUTE_LOCALNET))
    };
    if saddr.is_loopback() && !dev.is_loopback() && !localnet() {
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
    let mtu = dev_mtu(&dev);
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
/// ip_rt_gc_timeout: how long a redirect is believed
const GC_TIMEOUT: u64 = 300_000;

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
static FNHE_LOCK: crate::sync::Spinlock<FnheLock> = crate::sync::Spinlock::new(FnheLock(()));

/// A learned exception for one destination through a nexthop (Linux
/// struct fib_nh_exception). Peer-driven (ICMP frag needed, redirects),
/// so bounded per chain; it expires after 10 minutes, 5 for a redirect.
pub struct FibNhException {
    daddr: Ipv4Addr,
    /// Sequence counter written under `FNHE_LOCK` so lockless RCU readers
    /// observe a tear-free snapshot of
    /// `(genid, gw, pmtu, mtu_locked, expires)`.
    seq: crate::sync::SeqCount,
    /// Generation it was learned in (Linux fnhe_genid), under FNHE_LOCK
    genid: AtomicU32,
    /// Gateway a redirect named, 0 = none (Linux fnhe_gw)
    gw: AtomicU32,
    /// Path MTU, 0 = none (Linux fnhe_pmtu, READ_ONCE by readers)
    pmtu: AtomicU32,
    /// It is ip_rt_min_pmtu, the path's being less (fnhe_mtu_locked)
    mtu_locked: AtomicBool,
    /// Expiry, ms; 0 = never (fnhe_expires)
    expires: AtomicU64,
    /// Last update, ms, to pick the oldest (fnhe_stamp), only under FNHE_LOCK
    stamp: crate::sync::LockedBy<u64, FnheLock>,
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

/// What is known of one destination (Linux fnhe_gw, fnhe_pmtu)
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Learned {
    pub gw: Option<Ipv4Addr>,
    pub pmtu: Option<Pmtu>,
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

    /// What was learned of `daddr` in generation `genid`, if anything:
    /// an expired exception is deleted (Linux find_exception), one of an
    /// older generation reset (rt_bind_exception)
    pub fn find(&self, daddr: Ipv4Addr, genid: u32) -> Option<Learned> {
        let chain = self.chain(daddr)?;
        let now = crate::net::now_ms();
        {
            let g = crate::sync::rcu::read_lock();
            let e = chain.iter(&g).find(|e| e.daddr == daddr)?;
            let (exp, e_genid, mtu, locked, gw_raw) = loop {
                let s = e.seq.read_begin();
                let exp = e.expires.load(Relaxed);
                let e_genid = e.genid.load(Relaxed);
                let mtu = e.pmtu.load(Relaxed);
                let locked = e.mtu_locked.load(Relaxed);
                let gw_raw = e.gw.load(Relaxed);
                if !e.seq.read_retry(s) {
                    break (exp, e_genid, mtu, locked, gw_raw);
                }
            };
            if exp == 0 || exp >= now {
                if e_genid == genid {
                    let gw = Ipv4Addr(gw_raw);
                    return Some(Learned {
                        gw: (!gw.is_unspecified()).then_some(gw),
                        pmtu: (mtu != 0).then_some(Pmtu { mtu, locked }),
                    });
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
    /// than `genid` (Linux rt_bind_exception under fnhe_lock: no
    /// gateway, no path MTU, no expiry, the current generation)
    fn reset_stale(&self, daddr: Ipv4Addr, genid: u32) {
        let Some(chain) = self.chain(daddr) else {
            return;
        };
        let o = FNHE_LOCK.lock();
        if let Some(e) = chain.iter_locked(&o).find(|e| e.daddr == daddr)
            && e.genid.load(Relaxed) != genid
        {
            // SAFETY: `FNHE_LOCK` (`o`) serializes all writers of `e`.
            let _seq = unsafe { e.seq.write() };
            e.gw.store(0, Relaxed);
            e.pmtu.store(0, Relaxed);
            e.expires.store(0, Relaxed);
            e.mtu_locked.store(false, Relaxed);
            e.genid.store(genid, Relaxed);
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
                        // SAFETY: `FNHE_LOCK` (`o`) serializes all writers of
                        // `e`.
                        let _seq = unsafe { e.seq.write() };
                        e.pmtu.store(new, Relaxed);
                        e.mtu_locked.store(false, Relaxed);
                    }
                } else if new < pmtu || orig == pmtu {
                    // SAFETY: `FNHE_LOCK` (`o`) serializes all writers of `e`.
                    let _seq = unsafe { e.seq.write() };
                    e.pmtu.store(new, Relaxed);
                }
            }
        }
    }

    /// Record what `new` says of `daddr` until `expires`, in
    /// generation `genid` (Linux update_or_create_fnhe): an existing
    /// exception is updated in place; a new one is allocated GFP_ATOMIC
    /// under the lock, the oldest of a chain past its (randomized)
    /// depth removed first. No memory: nothing is learned.
    fn update(&self, daddr: Ipv4Addr, new: Learned, expires: u64, genid: u32) {
        let now = crate::net::now_ms();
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
            // SAFETY: `FNHE_LOCK` (`o`) serializes all writers of `e`.
            let _seq = unsafe { e.seq.write() };
            if let Some(gw) = new.gw {
                e.gw.store(gw.0, Relaxed);
            }
            if let Some(p) = new.pmtu {
                e.pmtu.store(p.mtu, Relaxed);
                e.mtu_locked.store(p.locked, Relaxed);
            }
            e.expires.store(expires.max(1), Relaxed);
            e.genid.store(genid, Relaxed);
            drop(_seq);
            // SAFETY: `o` is a `MutexGuard<FnheLock>` (exclusive owner of
            // `FnheLock`) and no other reference to `e.stamp` is live.
            unsafe { *e.stamp.access_mut_unchecked(&o) = now };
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
            seq: crate::sync::SeqCount::new(),
            genid: AtomicU32::new(genid),
            gw: AtomicU32::new(new.gw.unwrap_or_default().0),
            pmtu: AtomicU32::new(new.pmtu.map_or(0, |p| p.mtu)),
            mtu_locked: AtomicBool::new(new.pmtu.is_some_and(|p| p.locked)),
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

/// Remove a chain's least recently updated exception (Linux
/// fnhe_remove_oldest)
fn fnhe_remove_oldest(chain: &FnheChain, o: &mut FnheLock) {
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
    let new = Learned {
        gw: None,
        pmtu: Some(Pmtu {
            mtu: if locked { rt.mtu.min(MIN_PMTU) } else { mtu },
            locked,
        }),
    };
    let expires = crate::net::now_ms() + PMTU_EXPIRES;
    let genid = fnhe_genid(net);
    if let Some(fi) = &rt.fi
        && fi.nh_count() > 1
    {
        fi.for_each_nh_exceptions(|ex| ex.update(rt.daddr, new, expires, genid));
    } else if let Some(ex) = &rt.nh_exceptions {
        ex.update(rt.daddr, new, expires, genid);
    }
}

/// Teach the route of the packet `e` quotes, sent through `oif` (0:
/// any) with `k` (Linux __ipv4_sk_update_pmtu, __ipv4_sk_redirect and
/// their socketless forms)
pub fn learn(net: &NetNamespace, e: &IcmpErr<'_>, oif: u32, k: &OutKey) {
    let (daddr, saddr) = (e.inner_daddr(), e.inner_saddr());
    // No route with a source that is not ours
    let Ok(rt) = output_key(net, daddr, saddr, oif, k) else {
        return;
    };
    if e.redirect() {
        do_redirect(net, &rt, &k.flow(daddr, saddr, oif), e);
    } else {
        update_pmtu(net, &rt, e.info);
    }
}

/// A redirect for the packets `key` routes by `rt` (Linux
/// __ip_do_redirect): `from`, received on `dev`, says that `gw` is the
/// better way. Believed from the present gateway alone, of a gateway
/// that may be one, and once its link address is known.
pub fn do_redirect(net: &NetNamespace, rt: &Rtable, key: &FlowKey, e: &IcmpErr<'_>) {
    // Net, net and TOS, host, host and TOS
    if e.code & 7 > 3 || rt.gateway != Some(e.from) {
        return;
    }
    let Some(dev) = net.dev_get_by_index(e.rx.ifindex) else {
        return;
    };
    let gw = Ipv4Addr(e.info);
    if !redirect_ok(net, &dev, gw, e.from) {
        if orconf(net, &dev.in_dev().cnf, ci::LOG_MARTIANS) && crate::net::net_ratelimit() {
            crate::printkln!(
                "IPv4: Redirect from {} on {} about {} ignored; advised path = {} -> {}",
                e.from,
                dev.name(),
                gw,
                e.inner_saddr(),
                e.inner_daddr()
            );
        }
        return;
    }
    let tbl = crate::net::inet::arp::arp_tbl();
    let Ok(n) = tbl.create(&rt.dev, &crate::net::core::neigh::key4(gw), false) else {
        return;
    };
    if n.state() & crate::net::core::neigh::nud::VALID == 0 {
        // Ask; the next redirect will find it known
        tbl.event_send(&n);
        return;
    }
    let Ok(res) = net.fib.lookup(key) else {
        return;
    };
    let res = net.fib.select_default(res, key);
    if let Ok(nh) = res.select_nh(key, net.hash_mix) {
        let new = Learned {
            gw: Some(gw),
            pmtu: None,
        };
        let expires = crate::net::now_ms() + GC_TIMEOUT;
        nh.exceptions
            .update(key.daddr, new, expires, fnhe_genid(net));
    }
}

/// May `dev` be redirected from gateway `old` to `gw` (Linux
/// __ip_do_redirect's reject_redirect)?
fn redirect_ok(net: &NetNamespace, dev: &NetDevice, gw: Ipv4Addr, old: Ipv4Addr) -> bool {
    let cnf = &dev.in_dev().cnf;
    if gw == old
        || !rx_redirects(net, dev)
        || gw.is_multicast()
        || gw.is_broadcast()
        || gw.is_unspecified()
    {
        return false;
    }
    if orconf(net, cnf, ci::SHARED_MEDIA) {
        return net.fib.addr_type(gw) == RouteType::Unicast;
    }
    inet_addr_onlink(dev, gw, old)
        && (!orconf(net, cnf, ci::SECURE_REDIRECTS) || net.fib.is_gateway(gw, dev))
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

    fn pm(m: Pmtu) -> Learned {
        Learned {
            gw: None,
            pmtu: Some(m),
        }
    }

    fn found(nh: &NhExceptions, d: Ipv4Addr, genid: u32) -> Option<Pmtu> {
        nh.find(d, genid).and_then(|l| l.pmtu)
    }

    /// A gateway and a path MTU are learned each by itself and forgotten
    /// together
    #[test]
    fn redirected_exception() {
        let nh = NhExceptions::default();
        let (d, gw) = (ip(192, 0, 2, 1), ip(192, 0, 2, 254));
        let later = crate::net::now_ms() + 60_000;
        let to = Learned {
            gw: Some(gw),
            pmtu: None,
        };
        nh.update(d, pm(m(1400)), later, 0);
        nh.update(d, to, later, 0);
        let both = Learned {
            gw: Some(gw),
            pmtu: Some(m(1400)),
        };
        assert_eq!(nh.find(d, 0), Some(both));
        nh.update(d, pm(m(1300)), later, 0);
        assert_eq!(nh.find(d, 0).unwrap().gw, Some(gw));
        // Another generation
        assert_eq!(nh.find(d, 1), None);
        assert_eq!(nh.find(d, 1), Some(Learned::default()));
    }

    /// The device's MTU changed (Linux fnhe_update_pmtu): a path MTU
    /// above it comes down, one equal to the old MTU follows, a smaller
    /// one stays; a locked one is replaced only by a smaller MTU
    #[test]
    fn device_mtu_changes() {
        let nh = NhExceptions::default();
        // No exceptions yet
        nh.update_mtu(1400, 1500);
        let later = crate::net::now_ms() + 60_000;
        let (a, b, c) = (ip(192, 0, 2, 1), ip(192, 0, 2, 2), ip(192, 0, 2, 3));
        let locked = Pmtu {
            mtu: 552,
            locked: true,
        };
        nh.update(a, pm(m(1400)), later, 0);
        nh.update(b, pm(m(1000)), later, 0);
        nh.update(c, pm(locked), later, 0);
        nh.update_mtu(1300, 1500);
        assert_eq!(found(&nh, a, 0), Some(m(1300)));
        assert_eq!(found(&nh, b, 0), Some(m(1000)));
        nh.update_mtu(1500, 1300);
        assert_eq!(found(&nh, a, 0), Some(m(1500)));
        assert_eq!(found(&nh, b, 0), Some(m(1000)));
        assert_eq!(found(&nh, c, 0), Some(locked));
        nh.update_mtu(500, 1500);
        assert_eq!(found(&nh, c, 0), Some(m(500)));
    }

    /// An exception is found until deleted, updated in place, and a
    /// chain never grows past twice the reclaim depth
    #[test]
    fn exceptions() {
        let nh = NhExceptions::default();
        let d = ip(192, 0, 2, 1);
        assert_eq!(found(&nh, d, 0), None);
        let later = crate::net::now_ms() + 60_000;
        nh.update(d, pm(m(1400)), later, 0);
        assert_eq!(found(&nh, d, 0), Some(m(1400)));
        nh.update(d, pm(m(1300)), later, 0);
        assert_eq!(found(&nh, d, 0), Some(m(1300)));
        // Deleted (as an expired one is)
        nh.del(d);
        assert_eq!(found(&nh, d, 0), None);
        // Destinations on one chain (same hash) reuse the oldest
        let h = fnhe_hashfun(d);
        let same: alloc::vec::Vec<Ipv4Addr> = (0..u32::MAX)
            .map(|i| Ipv4Addr(d.0.wrapping_add(i)))
            .filter(|a| fnhe_hashfun(*a) == h)
            .take(3 * FNHE_RECLAIM_DEPTH)
            .collect();
        for a in &same {
            nh.update(*a, pm(m(1000)), later, 0);
        }
        let g = crate::sync::rcu::read_lock();
        let depth = nh.chain(d).unwrap().iter(&g).count();
        assert!(depth <= 2 * FNHE_RECLAIM_DEPTH, "depth {depth}");
        drop(g);
        assert_eq!(found(&nh, *same.last().unwrap(), 0), Some(m(1000)));
    }

    /// After a flush (a new generation) an exception counts as reset:
    /// no path MTU, also for the old generation, until learned again
    #[test]
    fn exception_generations() {
        let nh = NhExceptions::default();
        let d = ip(198, 51, 100, 9);
        let later = crate::net::now_ms() + 60_000;
        nh.update(d, pm(m(1280)), later, 4);
        assert_eq!(found(&nh, d, 4), Some(m(1280)));
        assert_eq!(found(&nh, d, 5), None);
        assert_eq!(found(&nh, d, 5), None);
        assert_eq!(found(&nh, d, 4), None);
        let g = crate::sync::rcu::read_lock();
        assert_eq!(nh.chain(d).unwrap().iter(&g).count(), 1);
        drop(g);
        nh.update(d, pm(m(1300)), later, 5);
        assert_eq!(found(&nh, d, 5), Some(m(1300)));
    }
}
