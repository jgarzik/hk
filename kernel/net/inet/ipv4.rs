//! IPv4 packet parsing, building, routing, fragmentation, and delivery.

use crate::mm::alloc::page_alloc::Gfp;
use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;
use core::sync::atomic::{AtomicU32, Ordering};

use crate::net::NetNamespace;
use crate::net::core::skb::SkBuff;
use crate::net::ethernet::{self, ETH_ALEN, EtherType};
use crate::net::inet::arp;
use crate::net::inet::frag::{self, Defrag};
use crate::net::inet::route::{self, OutKey};
use crate::net::inet::rt_input::{self, InKey, Input};
use crate::net::inet::{devconf, forward, options};
use crate::net::mib::*;
use crate::net::tcp;
use crate::net::uapi::RouteType;
use crate::net::udp;
use crate::util::error::KernelError;

pub use crate::net::uapi::{IPPROTO_ICMP, IPPROTO_RAW, IPPROTO_TCP, IPPROTO_UDP};

pub const IP_HLEN_MIN: usize = 20;
pub const IP_DEFAULT_TTL: u8 = 64;

/// IPv4 address stored in host byte order.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Ipv4Addr(pub u32);

impl Ipv4Addr {
    pub const fn new(a: u8, b: u8, c: u8, d: u8) -> Self {
        Self(((a as u32) << 24) | ((b as u32) << 16) | ((c as u32) << 8) | (d as u32))
    }

    pub fn from_be_bytes(bytes: [u8; 4]) -> Self {
        Self(u32::from_be_bytes(bytes))
    }

    pub fn to_be_bytes(self) -> [u8; 4] {
        self.0.to_be_bytes()
    }

    pub fn to_u32(self) -> u32 {
        self.0
    }

    pub fn octets(self) -> [u8; 4] {
        [
            (self.0 >> 24) as u8,
            (self.0 >> 16) as u8,
            (self.0 >> 8) as u8,
            self.0 as u8,
        ]
    }

    /// 127.0.0.0/8
    pub fn is_loopback(self) -> bool {
        (self.0 >> 24) == 127
    }

    /// 255.255.255.255 (limited broadcast)
    pub fn is_broadcast(self) -> bool {
        self.0 == 0xFFFFFFFF
    }

    /// 224.0.0.0/4
    pub fn is_multicast(self) -> bool {
        (self.0 >> 28) == 0x0E
    }

    /// 0.0.0.0
    pub fn is_unspecified(self) -> bool {
        self.0 == 0
    }

    pub fn mask(self, netmask: Self) -> Self {
        Self(self.0 & netmask.0)
    }
}

impl fmt::Debug for Ipv4Addr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let o = self.octets();
        write!(f, "{}.{}.{}.{}", o[0], o[1], o[2], o[3])
    }
}

impl fmt::Display for Ipv4Addr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

impl core::ops::BitAnd for Ipv4Addr {
    type Output = Self;

    fn bitand(self, rhs: Self) -> Self::Output {
        Self(self.0 & rhs.0)
    }
}

/// Identification buckets (Linux ip_idents / ip_tstamps)
const IDENTS: usize = 2048;
static IP_IDENTS: [AtomicU32; IDENTS] = [const { AtomicU32::new(0) }; IDENTS];
static IP_TSTAMPS: [AtomicU32; IDENTS] = [const { AtomicU32::new(0) }; IDENTS];

/// Reserve `segs` ids from bucket `hash`, jumping by a random amount
/// that grows with the time since the bucket was last used, so ids do
/// not leak traffic counts (Linux ip_idents_reserve)
fn idents_reserve(hash: u32, segs: u32) -> u32 {
    let b = hash as usize & (IDENTS - 1);
    let now = crate::time::monotonic_ms() as u32;
    let old = IP_TSTAMPS[b].load(Ordering::Relaxed);
    let mut delta = 0;
    if old != now
        && IP_TSTAMPS[b]
            .compare_exchange(old, now, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
    {
        delta = crate::random::get_random_u32() % now.wrapping_sub(old).max(1);
    }
    // ids are a free-running 32-bit space (Linux ip_idents_reserve's
    // atomic_add_return wraps)
    IP_IDENTS[b]
        .fetch_add(segs.wrapping_add(delta), Ordering::Relaxed)
        .wrapping_add(delta)
}

/// IP id for a datagram without a connected socket's counter (Linux
/// __ip_select_ident: per-destination bucket chosen by a keyed hash);
/// the first of `segs`, one for each packet of a GSO skb
pub fn select_ident(
    net: &NetNamespace,
    saddr: Ipv4Addr,
    daddr: Ipv4Addr,
    proto: u8,
    segs: u16,
) -> u16 {
    let h = crate::net::inet::port::siphash(
        net.ip_id_key,
        &[
            (u64::from(daddr.0) << 32) | u64::from(saddr.0),
            u64::from(proto),
        ],
    );
    idents_reserve(h as u32, u32::from(segs)) as u16
}

/// 16-bit one's complement Internet checksum (RFC 1071).
pub fn ip_checksum(data: &[u8]) -> u16 {
    !crate::net::core::csum::csum(data)
}

pub fn ip_check_checksum(hdr: &[u8]) -> bool {
    ip_checksum(hdr) == 0
}

/// Unfolded IPv4 pseudo-header sum for TCP/UDP checksums.
pub fn pseudo_header_checksum(saddr: Ipv4Addr, daddr: Ipv4Addr, protocol: u8, len: u16) -> u32 {
    let mut sum: u32 = 0;
    let s = saddr.to_be_bytes();
    sum += u32::from(u16::from_be_bytes([s[0], s[1]]));
    sum += u32::from(u16::from_be_bytes([s[2], s[3]]));
    let d = daddr.to_be_bytes();
    sum += u32::from(u16::from_be_bytes([d[0], d[1]]));
    sum += u32::from(u16::from_be_bytes([d[2], d[3]]));
    sum += u32::from(protocol);
    sum += u32::from(len);
    sum
}

/// Receive an IP packet (EtherType 0x0800 handler; thread context)
///
/// The skb starts at the IP header (eth_type_trans pulled the MAC
/// header). The packet's namespace is its device's.
pub fn ip_rcv(mut skb: Box<SkBuff>) {
    let Some(dev) = skb.dev.clone() else {
        return;
    };
    let Some(net) = dev.net() else {
        return;
    };
    let Some(ihl) = ip_rcv_core(&net, &mut skb) else {
        return;
    };
    let Some(mut skb) = crate::net::netfilter::nf_hook(
        &crate::net::netfilter::NfHookState {
            pf: crate::net::netfilter::NFPROTO_IPV4,
            hook: crate::net::netfilter::NF_INET_PRE_ROUTING,
            net: &net,
            in_dev: Some(&dev),
            out_dev: None,
        },
        skb,
    ) else {
        return;
    };
    let (saddr, daddr) = {
        let h = skb.head();
        (
            Ipv4Addr::from_be_bytes([h[12], h[13], h[14], h[15]]),
            Ipv4Addr::from_be_bytes([h[16], h[17], h[18], h[19]]),
        )
    };
    if let Some(m) = skb.v4_mut() {
        m.saddr = saddr;
        m.daddr = daddr;
    }
    // Linux skb_valid_dst: what lo loops back keeps its output route: a
    // broadcast or an address the sender's lookup found local, or a
    // packet we pass on
    let looped = skb.pkt_type == ethernet::PktType::Loopback;
    let dst = skb
        .v4_mut()
        .and_then(|m| {
            m.forwarded = false;
            m.dst.take()
        })
        .filter(|_| dev.is_loopback());
    let key = InKey {
        dev: &dev,
        saddr,
        daddr,
        k: in_key(&skb, ihl),
        ip: true,
    };
    let mut rt = if looped {
        Route::Broadcast
    } else if let Some(dst) = dst {
        // Around until its TTL is spent, or lo or the route is gone
        // (Linux dst_discard)
        match dst.get(&net) {
            Some(rt) => Route::Forward(rt, false),
            None => Route::Drop,
        }
    } else if dev.is_loopback() {
        match loopback(&net, saddr, daddr) {
            Some(r) => r,
            None => return,
        }
    } else {
        rt_input::input(&net, &key).into()
    };
    if matches!(rt, Route::Drop) {
        return;
    }
    if ihl > IP_HLEN_MIN && !ip_rcv_options(&net, &key, &mut skb, &mut rt) {
        return;
    }
    let is_bcast = matches!(rt, Route::Broadcast);
    skb.v4_or_init().bcast = is_bcast;
    let bc_forward = matches!(&rt, Route::Forward(rt, _) if rt.rtype == RouteType::Broadcast);
    if is_bcast || bc_forward {
        // Linux ip_rcv_finish_core: RTN_BROADCAST route
        net.mib.ip.upd_po(
            IPSTATS_MIB_INBCASTPKTS,
            IPSTATS_MIB_INBCASTOCTETS,
            skb.len(),
        );
    }
    // RFC 1122 3.3.6: a unicast address in a link-layer broadcast
    let l2_mcast = matches!(
        skb.pkt_type,
        ethernet::PktType::Broadcast | ethernet::PktType::Multicast
    );
    if l2_mcast
        && !is_bcast
        && !bc_forward
        && devconf::orconf(
            &net,
            &dev.in_dev().cnf,
            devconf::ci::DROP_UNICAST_IN_L2_MULTICAST,
        )
    {
        return;
    }
    match rt {
        Route::Forward(rt, redirect) => {
            return forward::ip_forward(&net, skb, &rt, redirect);
        }
        Route::Error(e) => return forward::ip_error(&net, skb, e),
        Route::Drop => return,
        Route::Local | Route::Broadcast => {}
    }
    let fo = u16::from_be_bytes([skb.head()[6], skb.head()[7]]);
    if fo & 0x3fff == 0 {
        let Some(skb) = crate::net::netfilter::nf_hook(
            &crate::net::netfilter::NfHookState {
                pf: crate::net::netfilter::NFPROTO_IPV4,
                hook: crate::net::netfilter::NF_INET_LOCAL_IN,
                net: &net,
                in_dev: Some(&dev),
                out_dev: None,
            },
            skb,
        ) else {
            return;
        };
        return ip_local_deliver(skb);
    }
    // Linux ip_local_deliver -> ip_defrag
    // A fragment stands for itself: a datagram put together from some
    // that claim a segment size would lie about it
    skb.gso = crate::net::core::gso::Gso::default();
    if let Defrag::Whole(whole) = net.frags.add(&net, skb, frag::User::LocalDeliver) {
        net.mib.ip.inc(IPSTATS_MIB_REASMOKS);
        let Some(whole) = crate::net::netfilter::nf_hook(
            &crate::net::netfilter::NfHookState {
                pf: crate::net::netfilter::NFPROTO_IPV4,
                hook: crate::net::netfilter::NF_INET_LOCAL_IN,
                net: &net,
                in_dev: Some(&dev),
                out_dev: None,
            },
            whole,
        ) else {
            return;
        };
        ip_local_deliver(whole);
    }
}

/// Where a received packet goes (Linux the input of its dst)
enum Route {
    Local,
    Broadcast,
    Forward(route::Rtable, bool),
    Error(KernelError),
    Drop,
}

impl From<Input> for Route {
    fn from(i: Input) -> Self {
        match i {
            Input::Local(_) => Self::Local,
            Input::Broadcast(_) => Self::Broadcast,
            Input::Forward(rt, redirect) => Self::Forward(rt, redirect),
            Input::Error(e) => Self::Error(e),
            Input::Drop(_) => Self::Drop,
        }
    }
}

/// Where a packet on lo goes: it is our own, routed as it was sent
fn loopback(net: &NetNamespace, saddr: Ipv4Addr, daddr: Ipv4Addr) -> Option<Route> {
    if daddr.is_multicast() || saddr.is_multicast() || saddr.is_broadcast() {
        return None;
    }
    if daddr.is_unspecified() && !saddr.is_unspecified() {
        return None;
    }
    Some(match net.fib.addr_type(daddr) {
        RouteType::Broadcast => Route::Broadcast,
        _ => Route::Local,
    })
}

/// What rules and nexthops may look at in `skb`, a packet with a header
/// of `ihl` bytes; only a first fragment has ports (Linux
/// fib4_rules_early_flow_dissect)
fn in_key(skb: &SkBuff, ihl: usize) -> OutKey {
    let h = skb.head();
    let ports = matches!(h[9], IPPROTO_TCP | IPPROTO_UDP) && h[6] & 0x1f == 0 && h[7] == 0;
    let port = |at: usize| match h.get(ihl + at..ihl + at + 2) {
        Some(p) if ports => u16::from_be_bytes([p[0], p[1]]),
        _ => 0,
    };
    OutKey {
        // Linux ip4h_dscp
        tos: h[1] & 0xfc,
        mark: skb.mark,
        proto: h[9],
        sport: port(0),
        dport: port(2),
        ..Default::default()
    }
}

/// Header validation (Linux ip_rcv_core): version, header length,
/// checksum, total length, counted as Linux does; trims link-layer
/// padding. Returns the header length.
fn ip_rcv_core(net: &NetNamespace, skb: &mut SkBuff) -> Option<usize> {
    let ip = &net.mib.ip;
    ip.upd_po(IPSTATS_MIB_INPKTS, IPSTATS_MIB_INOCTETS, skb.len());
    if !skb.may_pull(IP_HLEN_MIN) {
        ip.inc(IPSTATS_MIB_INHDRERRORS);
        return None;
    }
    let h = skb.head();
    if h[0] >> 4 != 4 || h[0] & 0x0f < 5 {
        ip.inc(IPSTATS_MIB_INHDRERRORS);
        return None;
    }
    // Linux: InNoECTPkts + the ECN field
    let segs = u64::from(skb.gso.segs.max(1));
    ip.add(IPSTATS_MIB_NOECTPKTS + usize::from(h[1] & 3), segs);
    let ihl = ((h[0] & 0x0f) as usize) * 4;
    if !skb.may_pull(ihl) {
        ip.inc(IPSTATS_MIB_INHDRERRORS);
        return None;
    }
    let h = skb.head();
    if !ip_check_checksum(&h[..ihl]) {
        ip.inc(IPSTATS_MIB_CSUMERRORS);
        ip.inc(IPSTATS_MIB_INHDRERRORS);
        return None;
    }
    let tot = u16::from_be_bytes([h[2], h[3]]) as usize;
    let len = skb.len();
    if tot > len {
        ip.inc(IPSTATS_MIB_INTRUNCATEDPKTS);
        return None;
    }
    if tot < ihl {
        ip.inc(IPSTATS_MIB_INHDRERRORS);
        return None;
    }
    if skb.trim(len - tot).is_none() {
        ip.inc(IPSTATS_MIB_INDISCARDS);
        return None;
    }
    Some(ihl)
}

/// A received header's options (Linux ip_rcv_options): compiled, our
/// record route and timestamp slots filled (the checksum redone); a
/// malformed set is answered with a parameter problem and dropped
/// (InHdrErrors). Whether to go on.
#[cold]
#[inline(never)]
fn ip_rcv_options(net: &NetNamespace, key: &InKey<'_>, skb: &mut SkBuff, rt: &mut Route) -> bool {
    let local = matches!(rt, Route::Local);
    let spec = || rt_input::spec_dst(net, key, local);
    let at = |a| net.fib.addr_type(a);
    let rcv = options::Rcv { spec_dst: &spec };
    // Linux skb_cow: no memory for a header of our own
    let discard = || net.mib.ip.inc(IPSTATS_MIB_INDISCARDS);
    let Some(h) = cow_hdr(skb) else {
        discard();
        return false;
    };
    match options::compile(h, &rcv, &at) {
        Ok(m) => skb.v4_or_init().opt = m,
        Err(pp) => {
            net.mib.ip.inc(IPSTATS_MIB_INHDRERRORS);
            param_prob(net, skb, pp);
            return false;
        }
    }
    let srr = skb.v4().is_some_and(|m| m.opt.srr != 0);
    let go = !srr || ip_rcv_srr(net, key, skb, rt);
    if skb.v4().is_some_and(|m| m.opt.is_changed) {
        let Some(h) = cow_hdr(skb) else {
            discard();
            return false;
        };
        h[10..12].fill(0);
        let c = ip_checksum(h);
        h[10..12].copy_from_slice(&c.to_be_bytes());
    }
    go
}

/// The IP header of `skb` (its data from there), options included, to
/// write to: a received packet's is changed through this alone (Linux
/// skb_cow, then ip_hdr). None without memory for a copy, or if it is
/// not all there; the caller drops the packet.
pub fn cow_hdr(skb: &mut SkBuff) -> Option<&mut [u8]> {
    let ihl = usize::from(skb.head().first()? & 0x0f) * 4;
    skb.head_mut()?.get_mut(..ihl)
}

/// Tell the sender of `skb` that byte `at` of its header is wrong
fn param_prob(net: &NetNamespace, skb: &mut SkBuff, at: u8) {
    skb.mark_network_header();
    if let Some(o) = crate::net::inet::icmp::Offender::of(skb) {
        let ty = crate::net::inet::icmp::icmp_type::PARAMETERPROB;
        crate::net::inet::icmp::icmp_send(net, &o, ty, 0, [at, 0, 0, 0]);
    }
}

/// A source-routed packet: accepted only where "all" and its device
/// both say so (Linux IN_DEV_SOURCE_ROUTE), then followed to its next
/// hop, whose route replaces `rt` (Linux ip_options_rcv_srr). Whether
/// to go on.
fn ip_rcv_srr(net: &NetNamespace, key: &InKey<'_>, skb: &mut SkBuff, rt: &mut Route) -> bool {
    use devconf::ci;
    let cnf = &key.dev.in_dev().cnf;
    if !devconf::andconf(net, cnf, ci::ACCEPT_SOURCE_ROUTE) {
        if devconf::orconf(net, cnf, ci::LOG_MARTIANS) && crate::net::net_ratelimit() {
            crate::printkln!("IPv4: source route option {} -> {}", key.saddr, key.daddr);
        }
        return false;
    }
    if skb.pkt_type != ethernet::PktType::Host {
        return false;
    }
    let mut m = skb.v4().map(|v| v.opt).unwrap_or_default();
    match rt {
        Route::Local => {}
        // Only a loose route passes through a host it does not name
        Route::Forward(r, _) if r.rtype == RouteType::Unicast => {
            if m.is_strictroute {
                param_prob(net, skb, 16);
            }
            return !m.is_strictroute;
        }
        _ => return false,
    }
    let mut to = |hop| {
        let r = rt_input::input(net, &InKey { daddr: hop, ..*key });
        let local = match &r {
            Input::Local(_) => true,
            Input::Forward(r, _) if r.rtype == RouteType::Unicast => false,
            _ => return None,
        };
        *rt = r.into();
        Some(local)
    };
    let Some(h) = cow_hdr(skb) else {
        net.mib.ip.inc(IPSTATS_MIB_INDISCARDS);
        return false;
    };
    let r = options::rcv_srr(h, &mut m, &mut to);
    skb.v4_or_init().opt = m;
    match r {
        options::Srr::Done | options::Srr::Next => true,
        options::Srr::Drop => false,
        options::Srr::Bad(at) => {
            param_prob(net, skb, at);
            false
        }
    }
}

/// Deliver a whole datagram for us to its protocol (Linux
/// ip_local_deliver_finish)
fn ip_local_deliver(mut skb: Box<SkBuff>) {
    let mut h = [0u8; IP_HLEN_MIN];
    h.copy_from_slice(&skb.head()[..IP_HLEN_MIN]);
    let ihl = ((h[0] & 0x0f) as usize) * 4;
    let proto = h[9];
    skb.ip_protocol = proto;
    {
        let m = skb.v4_or_init();
        m.tos = h[1];
        m.ttl = h[8];
        m.saddr = Ipv4Addr::from_be_bytes([h[12], h[13], h[14], h[15]]);
        m.daddr = Ipv4Addr::from_be_bytes([h[16], h[17], h[18], h[19]]);
    }
    skb.mark_network_header();
    if skb.pull(ihl).is_none() {
        return;
    }
    let Some(net) = skb.net() else {
        return;
    };
    let raw = crate::net::inet::raw::raw_deliver(&net, &skb);
    // Linux ip_protocol_deliver_rcu: InDelivers for a protocol handler
    // or raw socket that took it, else InUnknownProtos
    let known = matches!(proto, IPPROTO_TCP | IPPROTO_UDP | IPPROTO_ICMP);
    if known || raw {
        net.mib.ip.inc(IPSTATS_MIB_INDELIVERS);
    }
    match proto {
        IPPROTO_TCP => tcp::tcp_rcv(skb),
        IPPROTO_UDP => udp::udp_rcv(*skb),
        IPPROTO_ICMP => crate::net::inet::icmp::icmp_rcv(*skb),
        _ if !raw => {
            net.mib.ip.inc(IPSTATS_MIB_INUNKNOWNPROTOS);
            crate::net::inet::icmp::prot_unreach(&net, &skb);
        }
        _ => {}
    }
}

/// Transmit a packet from `skb.v4().saddr` (0 = the route's source) to
/// `skb.v4().daddr` in namespace `net` (Linux ip_queue_xmit without the
/// socket's cached route)
pub fn ip_queue_xmit(
    net: &NetNamespace,
    skb: Box<SkBuff>,
    protocol: u8,
    p: IpParams,
) -> Result<(), KernelError> {
    let v4 = skb.v4().ok_or(KernelError::InvalidArgument)?;
    let (daddr, src) = (v4.daddr, v4.saddr);
    let rt = route::output(net, daddr, src, 0)?;
    ip_send_rt(net, &rt, skb, protocol, p)
}

/// Path MTU discovery modes (IP_MTU_DISCOVER values)
pub mod pmtu {
    pub const DONT: u8 = 0;
    pub const WANT: u8 = 1;
    pub const DO: u8 = 2;
    pub const PROBE: u8 = 3;
    pub const INTERFACE: u8 = 4;
    pub const OMIT: u8 = 5;
}

/// Per-packet IP header parameters (Linux ipcm_cookie + inet_sock bits)
#[derive(Clone, Copy, Debug)]
pub struct IpParams {
    pub tos: u8,
    pub ttl: u8,
    /// IP_MTU_DISCOVER mode (`pmtu::*`)
    pub pmtudisc: u8,
    /// Identification from a connected socket's counter (Linux
    /// inet_id); None = DF packets get 0, others a hashed id
    pub id: Option<u16>,
    /// ICMP type counted for the packet in place of its header's
    /// (Linux fl4_icmp_type of a SOCK_RAW sender, which
    /// __ip_make_skb counts)
    pub icmp_type: Option<u8>,
    /// Confirm the next hop's neighbour as it goes out (Linux
    /// skb_set_dst_pending_confirm: MSG_CONFIRM, TCP's forward progress)
    pub confirm: bool,
    /// Route from a source address that is not local (Linux
    /// FLOWI_FLAG_ANYSRC of inet_sk_flowi_flags)
    pub anysrc: bool,
    /// Options for the header (Linux ipc.opt / inet_opt) and the
    /// final destination a source route ends with
    pub opt: Option<TxOpt>,
    /// The sending socket's SO_MARK and owner, for a sender routing per
    /// packet (TCP: Linux keeps the connect-time flow's)
    pub mark: u32,
    pub uid: u32,
}

/// Options an outgoing header carries (Linux ip_options_build's opt
/// and daddr)
#[derive(Clone, Copy, Debug)]
pub struct TxOpt {
    pub opt: crate::net::inet::options::IpOptions,
    pub daddr: Ipv4Addr,
}

impl TxOpt {
    /// `opt` if it has any bytes, for a datagram to `daddr`
    pub fn of(opt: Option<crate::net::inet::options::IpOptions>, daddr: Ipv4Addr) -> Option<Self> {
        opt.filter(|o| o.m.optlen != 0)
            .map(|opt| Self { opt, daddr })
    }

    /// Where the route goes: a source route's first hop, else `daddr`
    /// (Linux udp_sendmsg's faddr)
    pub fn first_hop(t: &Option<Self>, daddr: Ipv4Addr) -> Ipv4Addr {
        match t {
            Some(t) if t.opt.m.srr != 0 => t.opt.faddr,
            _ => daddr,
        }
    }

    /// The bytes they take in the header
    pub fn len(t: &Option<Self>) -> usize {
        t.as_ref().map_or(0, |t| usize::from(t.opt.m.optlen))
    }
}

impl Default for IpParams {
    fn default() -> Self {
        Self {
            tos: 0,
            ttl: IP_DEFAULT_TTL,
            pmtudisc: pmtu::WANT,
            id: None,
            icmp_type: None,
            confirm: false,
            anysrc: false,
            opt: None,
            mark: 0,
            uid: 0,
        }
    }
}

impl IpParams {
    /// MTU the packet is sized against (Linux ip_sk_use_pmtu: PROBE,
    /// INTERFACE and OMIT ignore the learned path MTU)
    pub fn mtu(&self, rt: &route::Rtable) -> usize {
        if self.pmtudisc < pmtu::PROBE {
            rt.mtu as usize
        } else {
            rt.dev.mtu() as usize
        }
    }

    /// What ip_local_error says of a datagram too long for `mtu` (Linux
    /// __ip_append_data): the MTU less the options
    pub fn err_mtu(&self, mtu: usize) -> u32 {
        mtu.saturating_sub(TxOpt::len(&self.opt)) as u32
    }

    /// Larger datagrams may be fragmented (Linux ip_sk_ignore_df)
    pub fn may_frag(&self) -> bool {
        self.pmtudisc < pmtu::DO || self.pmtudisc == pmtu::OMIT
    }

    /// DF on a packet that fits (Linux __ip_make_skb, ip_dont_fragment)
    fn df(&self, rt: &route::Rtable) -> bool {
        match self.pmtudisc {
            pmtu::DO | pmtu::PROBE => true,
            pmtu::WANT => !rt.mtu_locked,
            _ => false,
        }
    }
}

/// Build the IP header for `skb` (source `skb.saddr`, else the route's)
/// and send it along `rt`, fragmenting a datagram larger than the MTU
/// when the socket's PMTU mode allows (else EMSGSIZE). Never delivers
/// synchronously: `lo` queues to the receive backlog. Callers may hold a
/// socket lock (TCP always does: it transmits owning `Sock.lock` or
/// under its slock; lock order: socket -> FIB -> neighbour -> device
/// TX -> backlog), so
/// nothing here may take a socket lock or flush the backlog.
pub fn ip_send_rt(
    net: &NetNamespace,
    rt: &route::Rtable,
    mut skb: Box<SkBuff>,
    protocol: u8,
    p: IpParams,
) -> Result<(), KernelError> {
    let src = skb.v4().map_or(Ipv4Addr(0), |m| m.saddr);
    let saddr = if src.is_unspecified() { rt.saddr } else { src };
    let hlen = IP_HLEN_MIN + TxOpt::len(&p.opt);
    let tot_len = hlen + skb.len();
    let mtu = p.mtu(rt);
    // Packets of a GSO skb are fragmented, not the skb
    let frag = skb.network_seglen(hlen) > mtu;
    if tot_len > u16::MAX as usize || (frag && !p.may_frag()) {
        return Err(KernelError::MessageTooLong);
    }
    let df = !frag && p.df(rt);
    let id = match p.id {
        Some(id) => id,
        None if df => 0,
        None => select_ident(net, saddr, rt.daddr, protocol, skb.gso.segs.max(1)),
    };
    let h = skb.push(hlen).ok_or(KernelError::NoBufferSpace)?;
    h[0] = 0x40 | (hlen / 4) as u8;
    h[1] = p.tos;
    h[2..4].copy_from_slice(&(tot_len as u16).to_be_bytes());
    h[4..6].copy_from_slice(&id.to_be_bytes());
    h[6] = if df { 0x40 } else { 0 };
    h[7] = 0;
    h[8] = p.ttl;
    h[9] = protocol;
    h[10] = 0;
    h[11] = 0;
    h[12..16].copy_from_slice(&saddr.to_be_bytes());
    h[16..20].copy_from_slice(&rt.daddr.to_be_bytes());
    if let Some(o) = &p.opt {
        crate::net::inet::options::build(h, &o.opt, o.daddr, saddr);
    }
    let c = ip_checksum(&h[..hlen]);
    h[10..12].copy_from_slice(&c.to_be_bytes());
    if protocol == IPPROTO_ICMP
        && let Some(ty) = p.icmp_type.or(skb.view().bytes::<1>(hlen).map(|b| b[0]))
    {
        // Linux __ip_make_skb
        net.mib.icmp_out_count(ty);
    }
    if p.confirm {
        skb.dst_pending_confirm = true;
    }
    // Linux __ip_local_out
    net.mib.ip.inc(IPSTATS_MIB_OUTREQUESTS);
    ip_output(net, rt, skb, saddr, mtu)
}

/// Send a packet with a complete IP header along `rt`, fragmenting it
/// to `mtu` if needed (Linux ip_finish_output -> ip_fragment); `net`
/// is the sender's namespace, where the IP MIB counts it
pub fn ip_output(
    net: &NetNamespace,
    rt: &route::Rtable,
    mut skb: Box<SkBuff>,
    saddr: Ipv4Addr,
    mtu: usize,
) -> Result<(), KernelError> {
    skb.dev = Some(Arc::clone(&rt.dev));
    let forwarded = {
        let m = skb.v4_or_init();
        m.saddr = saddr;
        m.daddr = rt.daddr;
        m.forwarded
    };
    if !forwarded {
        let Some(s) = crate::net::netfilter::nf_hook(
            &crate::net::netfilter::NfHookState {
                pf: crate::net::netfilter::NFPROTO_IPV4,
                hook: crate::net::netfilter::NF_INET_LOCAL_OUT,
                net,
                in_dev: None,
                out_dev: Some(&rt.dev),
            },
            skb,
        ) else {
            return Ok(());
        };
        skb = s;
    }
    let Some(skb) = crate::net::netfilter::nf_hook(
        &crate::net::netfilter::NfHookState {
            pf: crate::net::netfilter::NFPROTO_IPV4,
            hook: crate::net::netfilter::NF_INET_POST_ROUTING,
            net,
            in_dev: None,
            out_dev: Some(&rt.dev),
        },
        skb,
    ) else {
        return Ok(());
    };
    // Only an output route of ours has ip_mc_output (Linux
    // __mkroute_output); a broadcast passing through is not for us
    // (__mkroute_input: ip_output)
    let bcast = rt.rtype == crate::net::uapi::RouteType::Broadcast;
    if bcast && !rt.dev.is_loopback() && !forwarded {
        bcast_loopback(&skb);
    }
    if skb.gso.is_gso() {
        return ip_finish_output_gso(net, rt, skb, mtu);
    }
    ip_fragment(net, rt, skb, mtu)
}

/// A GSO skb goes out whole if its packets fit `mtu`, else it is cut up
/// here and each packet fragmented (Linux ip_finish_output_gso)
fn ip_finish_output_gso(
    net: &NetNamespace,
    rt: &route::Rtable,
    mut skb: Box<SkBuff>,
    mtu: usize,
) -> Result<(), KernelError> {
    use crate::net::core::features;
    if crate::net::core::gso::validate_network_len(&mut skb, 0, mtu) {
        return ip_finish_output2(net, rt, skb);
    }
    let f = rt.dev.features() & !features::GSO_SOFTWARE;
    let mut q = crate::net::core::gso::segment(&mut skb, 0, f, Gfp::ATOMIC)?;
    let mut r = Ok(());
    while let Some(s) = q.pop_front() {
        if let Err(e) = ip_fragment(net, rt, s, mtu) {
            r = Err(e);
        }
    }
    r
}

/// One packet, in fragments if it exceeds `mtu` (Linux ip_fragment)
fn ip_fragment(
    net: &NetNamespace,
    rt: &route::Rtable,
    mut skb: Box<SkBuff>,
    mtu: usize,
) -> Result<(), KernelError> {
    if skb.len() <= mtu {
        return ip_finish_output2(net, rt, skb);
    }
    // Linux ip_do_fragment (slow path): no fragment has the bytes of a
    // checksum left to the device
    let ip = &net.mib.ip;
    if !skb.checksum_help() {
        ip.inc(IPSTATS_MIB_FRAGFAILS);
        return Err(KernelError::OutOfMemory);
    }
    let frags = fragment(&skb, mtu).inspect_err(|_| ip.inc(IPSTATS_MIB_FRAGFAILS))?;
    for f in frags {
        ip_finish_output2(net, rt, f).inspect_err(|_| ip.inc(IPSTATS_MIB_FRAGFAILS))?;
        ip.inc(IPSTATS_MIB_FRAGCREATES);
    }
    ip.inc(IPSTATS_MIB_FRAGOKS);
    Ok(())
}

/// Give the host's own sockets a copy of a broadcast it sends, whole and
/// without a link header (Linux ip_mc_output, ip_mc_finish_output,
/// dev_loopback_xmit). It keeps its output route: routed as received,
/// its source would be a martian.
fn bcast_loopback(skb: &SkBuff) {
    let gfp = crate::mm::alloc::page_alloc::Gfp::ATOMIC;
    let copy = skb
        .clone_gfp(gfp)
        .and_then(|c| crate::util::kalloc::try_box_gfp(c, gfp).ok());
    if let Some(mut c) = copy {
        c.pkt_type = ethernet::PktType::Loopback;
        c.protocol = ethernet::EtherType::Ipv4;
        c.v4_or_init().bcast = true;
        c.owner = 0;
        crate::net::core::dev::netif_rx(c);
    }
}

/// One packet or fragment to its next hop (Linux ip_finish_output2:
/// OutTransmits and OutOctets after fragmenting)
fn ip_finish_output2(
    net: &NetNamespace,
    rt: &route::Rtable,
    skb: Box<SkBuff>,
) -> Result<(), KernelError> {
    use crate::net::uapi::RouteType;
    let ip = &net.mib.ip;
    match rt.rtype {
        RouteType::Multicast => ip.upd_po(
            IPSTATS_MIB_OUTMCASTPKTS,
            IPSTATS_MIB_OUTMCASTOCTETS,
            skb.len(),
        ),
        RouteType::Broadcast => ip.upd_po(
            IPSTATS_MIB_OUTBCASTPKTS,
            IPSTATS_MIB_OUTBCASTOCTETS,
            skb.len(),
        ),
        _ => {}
    }
    ip.upd_po(IPSTATS_MIB_OUTPKTS, IPSTATS_MIB_OUTOCTETS, skb.len());
    neigh_output(&rt.dev, rt, rt.nexthop(), skb)
}

/// Split an IP packet into fragments of at most `mtu` bytes, the first
/// with the whole header, the rest with only its copied options (Linux
/// ip_do_fragment slow path); ENOMEM if one cannot be allocated (Linux
/// ip_frag_next)
#[expect(
    clippy::vec_box,
    reason = "SkBuff is large and always heap-boxed across the net stack"
)]
pub fn fragment(skb: &SkBuff, mtu: usize) -> Result<Vec<Box<SkBuff>>, KernelError> {
    let pkt = skb.head();
    let ihl = ((pkt[0] & 0x0f) as usize) * 4;
    let room = (mtu.saturating_sub(ihl)) & !7;
    if room == 0 {
        return Err(KernelError::MessageTooLong);
    }
    let payload = skb.view().skip(ihl);
    // One passing through may itself be a fragment: its place in the
    // whole, and whether more follow it, stay
    let fo = u16::from_be_bytes([pkt[6], pkt[7]]);
    let (start, mf) = (fo & 0x1fff, fo & 0x2000);
    // Later fragments repeat only the copied options (Linux
    // ip_options_fragment after the first)
    let mut later = [0u8; 60];
    later[..ihl].copy_from_slice(&pkt[..ihl]);
    let mut m = crate::net::inet::options::OptMeta {
        optlen: (ihl - IP_HLEN_MIN) as u8,
        ..Default::default()
    };
    crate::net::inet::options::fragment(&mut later[..ihl], &mut m);
    // The list is made whole before the first fragment: a push that
    // grew it would be an allocation with no error path
    let mut out = Vec::new();
    crate::util::kmem::try_reserve(&mut out, payload.len().div_ceil(room))?;
    let mut off = 0;
    while off < payload.len() {
        let len = room.min(payload.len() - off);
        let more = off + len < payload.len();
        let mut f = SkBuff::alloc_tx(ihl + len, Gfp::ATOMIC).ok_or(KernelError::OutOfMemory)?;
        let hdr = if off == 0 { &pkt[..ihl] } else { &later[..ihl] };
        f.put_slice(hdr).ok_or(KernelError::OutOfMemory)?;
        let to = f.put(len).ok_or(KernelError::OutOfMemory)?;
        if !payload.copy_bits(off, to) {
            return Err(KernelError::BadAddress);
        }
        let h = f.head_mut().ok_or(KernelError::OutOfMemory)?;
        h[2..4].copy_from_slice(&((ihl + len) as u16).to_be_bytes());
        let fo = (start + (off / 8) as u16) | if more { 0x2000 } else { mf };
        h[6..8].copy_from_slice(&fo.to_be_bytes());
        h[10] = 0;
        h[11] = 0;
        let c = ip_checksum(&h[..ihl]);
        h[10..12].copy_from_slice(&c.to_be_bytes());
        f.dev = skb.dev.clone();
        // Linux ip_copy_metadata
        f.mark = skb.mark;
        f.priority = skb.priority;
        if let Some(m) = skb.v4() {
            let fm = f.v4_or_init();
            fm.saddr = m.saddr;
            fm.daddr = m.daddr;
            fm.forwarded = m.forwarded;
            fm.dst = m.dst.clone();
        }
        // Linux __ip_append_data marks the first skb only
        f.dst_pending_confirm = off == 0 && skb.dst_pending_confirm;
        // Linux ip_frag_next: skb_set_owner_w(skb2, skb->sk)
        f.sk = skb.sk.as_ref().map(|c| c.another(f.truesize()));
        out.push(f);
        off += len;
    }
    Ok(out)
}

/// Link-layer destination of a routed packet (Linux ip_finish_output2:
/// NOARP devices and broadcast/multicast map directly, unicast next hops
/// go through the ARP table)
fn neigh_output(
    dev: &Arc<crate::net::NetDevice>,
    rt: &route::Rtable,
    next_hop: Ipv4Addr,
    skb: Box<SkBuff>,
) -> Result<(), KernelError> {
    use crate::net::core::device::{ARPHRD_NONE, flags::IFF_NOARP};
    use crate::net::uapi::RouteType;
    if dev.link().dev_type == ARPHRD_NONE {
        let mut skb = skb;
        skb.protocol = ethernet::EtherType::Ipv4;
        return crate::net::core::dev::dev_queue_xmit(skb);
    }
    if dev.is_loopback() || dev.get_flags() & IFF_NOARP != 0 {
        return ip_finish_output(skb, dev.mac());
    }
    match rt.rtype {
        RouteType::Broadcast => ip_finish_output(skb, ethernet::ETH_BROADCAST),
        RouteType::Multicast => ip_finish_output(skb, mc_map(rt.daddr)),
        _ => arp::output(dev, next_hop, skb),
    }
}

/// Ethernet address of an IPv4 multicast group (Linux ip_eth_mc_map)
pub fn mc_map(a: Ipv4Addr) -> [u8; ETH_ALEN] {
    let o = a.octets();
    [0x01, 0x00, 0x5e, o[1] & 0x7f, o[2], o[3]]
}

/// A queued packet's next hop never answered (Linux ipv4_link_failure
/// via arp_error_report): tell its sender
pub fn ip_link_failure(skb: Box<SkBuff>) {
    crate::net::inet::icmp::link_failure(&skb);
}

/// Prepend Ethernet header and transmit (called by ARP once resolved).
pub fn ip_finish_output(mut skb: Box<SkBuff>, dest_mac: [u8; ETH_ALEN]) -> Result<(), KernelError> {
    let dev = skb.dev.as_ref().ok_or(KernelError::NoDevice)?;
    let source_mac = dev.mac();
    ethernet::eth_header(&mut skb, &dest_mac, &source_mac, EtherType::Ipv4)
        .ok_or(KernelError::NoBufferSpace)?;
    crate::net::core::dev::dev_queue_xmit(skb)
}

#[cfg(test)]
mod tests {
    use super::ip_checksum;

    #[test]
    fn checksum_long_input() {
        // 256KiB of 0xffff words: a 32-bit sum would carry out
        let b = alloc::vec![0xffu8; 256 << 10];
        assert_eq!(ip_checksum(&b), 0);
        assert_eq!(ip_checksum(&[0x45, 0x00, 0x00, 0x1c]), !0x451c);
        assert_eq!(ip_checksum(&[0x01]), !0x0100);
    }
}
