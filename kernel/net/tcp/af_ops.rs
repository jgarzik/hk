//! Network-layer dispatch for TCP (`struct inet_connection_sock_af_ops`).
//!
//! Mirrors Linux's `icsk_af_ops`: a `TcpSock` (and its `ReqSock` / `TimeWait`
//! children) dispatches wire-level segment transmission, stateless replies,
//! routing/PMTU/MSS/ISN calculations, address formatting, and family-level
//! socket options through a `&'static dyn TcpAfOps`.
//!
//! - `IPV4_SPECIFIC` (`ipv4_specific`): native `AF_INET` TCP sockets
//!   (`wire_family = Family::Inet`, `hdr_len = 40`).
//! - `IPV6_SPECIFIC` (`ipv6_specific`): native `AF_INET6` TCP sockets
//!   (`wire_family = Family::Inet6`, `hdr_len = 60`).
//! - `IPV6_MAPPED` (`ipv6_mapped`): dual-stack `AF_INET6` TCP sockets talking
//!   IPv4 on the wire (`wire_family = Family::Inet`, `hdr_len = 40`,
//!   `sockaddr_in6` with `::ffff:` formatting, `SOL_IPV6` + `SOL_IP` options).

use alloc::boxed::Box;
use alloc::vec::Vec;

use super::TcpSock;
use super::cb::{self, Open, Seg, Seq, TcpState, TxErr};
use super::output::{self, Tuple};
use super::syncookies;
use super::timewait::TimeWait;
use crate::mm::alloc::page_alloc::Gfp;
use crate::net::core::skb::SkBuff;
use crate::net::inet::af_inet::{self, SOL_IP};
use crate::net::inet::ipv4::{self, IPPROTO_TCP, IpParams, Ipv4Addr, TxOpt, pmtu};
use crate::net::inet::options::IpOptions;
use crate::net::inet::route;
use crate::net::inet6::af_inet6::{self, Inet6, SOL_IPV6};
use crate::net::inet6::ipv6::{self, Ipv6Addr, NEXTHDR_TCP};
use crate::net::inet6::route::{Flowi6, ip6_route_output, ip6_update_pmtu};
use crate::net::mib::*;
use crate::net::msg::RecvMsg;
use crate::net::socket::{OptIn, OptOut};
use crate::net::uapi::{Family, RouteType};
use crate::net::{IpAddr, NetNamespace};
use crate::util::error::KernelError;

/// Why a wire-level send did not complete.
pub(crate) enum SendErr {
    NoRoute,
    /// Routed, then this transport transmit error.
    Tx(TxErr),
}

/// Result of routing an active `connect()` through [`TcpAfOps::route_connect`].
#[derive(Clone, Copy, Debug)]
pub struct ConnectRoute {
    /// Selected local source address.
    pub saddr: IpAddr,
    /// Selected destination address (e.g. `0.0.0.0` rewritten to `127.0.0.1`).
    pub daddr: IpAddr,
    /// Path MTU of the selected route.
    pub mtu: u32,
    /// Device GSO caps for `TcpCb`.
    pub gso: cb::GsoMax,
    /// Extra IP header / option bytes (`IP_OPTIONS` length for v4).
    pub ext_hdr_len: u32,
}

/// Result of [`TcpAfOps::update_pmtu`] after teaching the route table a smaller MTU.
#[derive(Clone, Copy, Debug)]
pub struct PmtuUpdate {
    /// Re-queried route MTU.
    pub new_mtu: u32,
    /// Record `EMSGSIZE` as `soft_err` (`mtu < new_mtu && df`).
    pub set_soft_err: bool,
    /// Apply `cb.pmtu(new_mtu, ...)` (IPv4: true unless
    /// `IP_PMTUDISC_DONT`).
    pub apply: bool,
}

/// Linux `struct inet_connection_sock_af_ops`.
pub trait TcpAfOps: Send + Sync {
    /// Wire-level address family (`Family::Inet` for `IPV4_SPECIFIC` and
    /// `IPV6_MAPPED`; `Family::Inet6` for `IPV6_SPECIFIC`).
    fn wire_family(&self) -> Family;

    /// Fixed IP + TCP header length in bytes (`cb::HDRS` = 40 for IPv4 and
    /// IPv4-mapped; `cb::HDRS6` = 60 for IPv6).
    fn hdr_len(&self) -> u16;

    /// EtherType passed to socket BPF filters (`0x0800` for IPv4/mapped,
    /// `0x86DD` for IPv6).
    fn filter_proto(&self) -> u16 {
        match self.wire_family() {
            Family::Inet6 => 0x86DD,
            Family::Inet | Family::Unspec => 0x0800,
        }
    }

    /// Transmit a connection segment (Linux `icsk_af_ops->queue_xmit`).
    fn queue_xmit(&self, sk: &TcpSock, skb: Box<SkBuff>, confirm: &mut bool) -> Result<(), TxErr>;

    /// Send a stateless RST answering `skb` on `t` (Linux `tcp_v4_send_reset` /
    /// `tcp_v6_send_reset`).
    fn send_reset(&self, net: &NetNamespace, t: &Tuple, seg: &Seg, skb: &SkBuff);

    /// Send a SYN-ACK for a listener's request or SYN cookie (Linux
    /// `tcp_v4_send_synack` / `tcp_v6_send_synack`).
    fn send_synack(
        &self,
        listener: &TcpSock,
        t: &Tuple,
        seg: &Seg,
        opt: Option<IpOptions>,
        oif: u32,
    ) -> Result<(), SendErr>;

    /// Send a stateless ACK for a `ReqSock` answering `skb` (Linux
    /// `tcp_v4_reqsk_send_ack` / `tcp_v6_reqsk_send_ack`).
    fn send_req_ack(&self, listener: &TcpSock, t: &Tuple, seg: &Seg, skb: &SkBuff);

    /// Send a TIME_WAIT ACK (Linux `tcp_v4_timewait_ack` / `tcp_v6_timewait_ack`).
    fn send_tw_ack(&self, tw: &TimeWait, seg: &Seg);

    /// Route lookup for active `connect()` (Linux `ip_route_connect` /
    /// `ip6_route_output`).
    fn route_connect(
        &self,
        sk: &TcpSock,
        saddr: IpAddr,
        sport: u16,
        daddr: IpAddr,
        dport: u16,
        scope_id: u32,
    ) -> Result<ConnectRoute, KernelError>;

    /// Route lookup for passive open / SYN-ACK / child creation: returns
    /// advertised MSS and device GSO limits (`None` without a route).
    fn route_open(&self, net: &NetNamespace, t: &Tuple, oif: u32) -> Option<Open>;

    /// RFC 6528 initial sequence number (Linux `secure_tcp_seq` /
    /// `secure_tcpv6_seq`).
    fn init_isn(&self, t: &Tuple) -> Seq;

    /// RFC 7323 timestamp offset (Linux `secure_tcp_ts_off` /
    /// `secure_tcpv6_ts_off`).
    fn init_ts_off(&self, t: &Tuple) -> u32;

    /// Opening values for passive open: ISN, timestamp offset, MSS, GSO.
    fn open_params(&self, net: &NetNamespace, t: &Tuple, oif: u32) -> Option<Open> {
        Some(Open {
            iss: self.init_isn(t),
            ts_off: self.init_ts_off(t),
            ..self.route_open(net, t, oif)?
        })
    }

    /// Generate a SYN cookie ISN and quantized MSS (Linux
    /// `__cookie_v4_init_sequence` / `__cookie_v6_init_sequence`).
    fn cookie_init_seq(&self, t: &Tuple, seq: Seq, mss: u16, now: u64) -> (Seq, u16) {
        syncookies::init_sequence(t, seq, mss, now)
    }

    /// Validate a SYN cookie ACK, returning its MSS or 0 (Linux
    /// `__cookie_v4_check` / `__cookie_v6_check`).
    fn cookie_check(&self, t: &Tuple, seq: Seq, ack: Seq, now: u64) -> u16 {
        syncookies::check(t, seq, ack, now)
    }

    /// Save echoed IPv4 options from an incoming segment (Linux
    /// `tcp_v4_save_options`; `None` for native IPv6).
    fn save_ip_opts(&self, _net: &NetNamespace, _skb: &SkBuff) -> Option<IpOptions> {
        None
    }

    /// Teach the route a reduced PMTU and decide how `TcpCb` should react
    /// (Linux `tcp_v4_mtu_reduced` / `tcp_v6_mtu_reduced`).
    fn update_pmtu(&self, sk: &TcpSock, mtu: u32) -> Option<PmtuUpdate>;

    /// Whether the connection's current route exits via loopback (Linux
    /// `tcp_fastopen_active_disable_ofo_check`).
    fn is_loopback_route(&self, sk: &TcpSock) -> bool;

    /// Format local (`peer == false`) or peer (`peer == true`) socket address
    /// (Linux `inet_getname` / `inet6_getname`).
    fn fill_sockaddr(&self, sk: &TcpSock, peer: bool) -> Result<Vec<u8>, KernelError>;

    /// Family-level `setsockopt` (`SOL_IP` / `SOL_IPV6`); returns `None` if
    /// `level` is not handled by this address family.
    fn setsockopt(
        &self,
        sk: &TcpSock,
        level: i32,
        opt: i32,
        v: OptIn,
    ) -> Option<Result<(), KernelError>>;

    /// Family-level `getsockopt` (`SOL_IP` / `SOL_IPV6`); returns `None` if
    /// `level` is not handled by this address family.
    fn getsockopt(&self, sk: &TcpSock, level: i32, opt: i32)
    -> Option<Result<OptOut, KernelError>>;

    /// Dequeue an error message (`MSG_ERRQUEUE`) for this address family.
    fn recv_error(&self, sk: &TcpSock, m: &mut RecvMsg<'_>) -> Result<usize, KernelError>;
}

/// Extract an IPv4 address from `IpAddr::V4` or IPv4-mapped `IpAddr::V6(::ffff:a.b.c.d)`.
pub(crate) fn as_v4_or_mapped(a: IpAddr) -> Option<Ipv4Addr> {
    match a {
        IpAddr::V4(v4) => Some(v4),
        IpAddr::V6(v6) => v6.to_ipv4_mapped(),
    }
}

/// IPv4 TCP address-family operations (Linux `ipv4_specific`).
pub struct Ipv4Specific;

/// Static singleton for native `AF_INET` TCP sockets (Linux `ipv4_specific`).
pub static IPV4_SPECIFIC: Ipv4Specific = Ipv4Specific;

/// Native IPv6 TCP address-family operations (Linux `ipv6_specific`).
pub struct Ipv6Specific;

/// Static singleton for native `AF_INET6` TCP sockets (Linux `ipv6_specific`).
pub static IPV6_SPECIFIC: Ipv6Specific = Ipv6Specific;

/// Dual-stack IPv4-mapped IPv6 TCP address-family operations (Linux `ipv6_mapped`).
pub struct Ipv6Mapped;

/// Static singleton for `AF_INET6` sockets talking IPv4 on the wire (Linux `ipv6_mapped`).
pub static IPV6_MAPPED: Ipv6Mapped = Ipv6Mapped;

/// Save echoed IPv4 options from an incoming TCP segment (Linux
/// `tcp_v4_save_options`): None if no options or echoing fails.
pub(crate) fn save_ip_opts_v4(net: &NetNamespace, skb: &SkBuff) -> Option<IpOptions> {
    let opt = skb.v4().map(|m| m.opt).filter(|o| o.optlen != 0)?;
    let iph = skb.network_view()?.head();
    let o = crate::net::inet::options::echo(iph, &opt, &|a| net.fib.addr_type(a)).ok()?;
    (o.m.optlen != 0).then_some(o)
}

/// The largest skb IPv4 TCP gives `dev` (Linux `sk_setup_caps`): always of
/// many segments, which the stack cuts up for a device that cannot.
pub(crate) fn gso_max_v4(dev: &crate::net::NetDevice) -> cb::GsoMax {
    use crate::net::core::device::gso::{GSO_IPV4_MAX_SIZE_I, GSO_LEGACY_MAX_SIZE, GSO_MAX_SEGS_I};
    /// Linux MAX_TCP_HEADER (L1_CACHE_ALIGN(128 + MAX_HEADER))
    const MAX_TCP_HEADER: u32 = 320;
    // An IPv4 header's length field has 16 bits: no BIG TCP
    let size = dev.gso(GSO_IPV4_MAX_SIZE_I).min(GSO_LEGACY_MAX_SIZE);
    cb::GsoMax {
        size: size.saturating_sub(MAX_TCP_HEADER + 1),
        segs: dev.gso(GSO_MAX_SEGS_I).max(1),
    }
}

/// Route and send an IPv4 TCP `skb` (its TCP header already on) to `t`.
pub(crate) fn send_v4(
    net: &NetNamespace,
    t: &Tuple,
    skb: Box<SkBuff>,
    p: IpParams,
    oif: u32,
) -> Result<(), SendErr> {
    let t = t.canonical();
    let Some((laddr, raddr)) = t.v4_addrs() else {
        return Err(SendErr::NoRoute);
    };
    // Linux ip_route_connect's flow (tcp_v4_connect), the socket's
    // mark and owner with the connection's ports
    let k = route::OutKey {
        tos: p.tos & 0xfc,
        mark: p.mark,
        uid: p.uid,
        proto: IPPROTO_TCP,
        sport: t.lport,
        dport: t.rport,
        anysrc: p.anysrc,
    };
    let hop = TxOpt::first_hop(&p.opt, raddr);
    let rt = route::output_key(net, hop, laddr, oif, &k).map_err(|_| SendErr::NoRoute)?;
    ipv4::ip_send_rt(net, &rt, skb, IPPROTO_TCP, p).map_err(|e| match e {
        // Linux NET_XMIT_DROP: no room in the device's queue
        KernelError::NoBufferSpace => SendErr::Tx(TxErr::Dropped),
        _ => SendErr::Tx(TxErr::Failed),
    })
}

/// Transmit a header-only IPv4 segment `seg` on `t`, allocated `GFP_ATOMIC`
/// (Linux `tcp_v4_send_reset`'s `ip_send_unicast_reply`).
pub(crate) fn xmit_v4(net: &NetNamespace, t: &Tuple, seg: &Seg, p: IpParams, oif: u32) {
    if let Some(skb) = output::build(seg, t, Gfp::ATOMIC) {
        let _ = send_v4(net, t, skb, p, oif);
    }
}

/// RFC 6528 initial sequence number for IPv4: keyed hash of the tuple plus a
/// 64 ns clock (Linux `secure_tcp_seq`).
pub(crate) fn isn_v4(t: &Tuple) -> Seq {
    let t = t.canonical();
    let (laddr, raddr) = t.v4_addrs().unwrap_or_default();
    let w = [
        (u64::from(laddr.0) << 32) | u64::from(raddr.0),
        (u64::from(t.lport) << 16) | u64::from(t.rport),
    ];
    let h = crate::net::inet::port::secure_hash(0x7463_7073_6571, &w) as u32;
    Seq::new(h.wrapping_add((crate::time::monotonic_ns() >> 6) as u32))
}

/// Timestamp offset of an IPv4 connection (Linux `secure_tcp_seq_and_ts_off`:
/// keyed hash of the four-tuple, RFC 7323 7.1).
pub(crate) fn ts_off_v4(t: &Tuple) -> u32 {
    let t = t.canonical();
    let (laddr, raddr) = t.v4_addrs().unwrap_or_default();
    let w = [
        (u64::from(laddr.0) << 32) | u64::from(raddr.0),
        (u64::from(t.lport) << 16) | u64::from(t.rport),
    ];
    crate::net::inet::port::secure_hash(0x7463_7074_736f, &w) as u32
}

/// Route an IPv4 socket from `saddr:sport` to `daddr:dport`.
pub(crate) fn route_v4(
    sk: &TcpSock,
    (saddr, sport): (Ipv4Addr, u16),
    (daddr, dport): (Ipv4Addr, u16),
) -> Result<route::Rtable, KernelError> {
    let opt = TxOpt::of(sk.inet.options(), daddr);
    let hop = TxOpt::first_hop(&opt, daddr);
    let mut k = sk.sk.out_key(IPPROTO_TCP, sport, dport);
    k.tos = sk.inet.tos() & 0xfc;
    k.anysrc = sk.inet.anysrc();
    route::output_key(&sk.sk.net, hop, saddr, sk.oif(), &k)
}

/// Transmit an IPv4 TCP segment on `sk` (shared by `IPV4_SPECIFIC` and
/// `IPV6_MAPPED`).
pub(crate) fn queue_xmit_v4(
    sk: &TcpSock,
    mut skb: Box<SkBuff>,
    confirm: &mut bool,
) -> Result<(), TxErr> {
    let t = sk.cur_tuple().ok_or(TxErr::Failed)?;
    let (_, raddr) = t.v4_addrs().ok_or(TxErr::Failed)?;
    // Linux __ip_queue_xmit: ip_select_ident_segs(gso_segs)
    let mut p = sk.inet.params_segs(skb.gso.segs.max(1));
    p.opt = TxOpt::of(sk.inet.options(), raddr);
    let k = sk.sk.out_key(0, 0, 0);
    (p.mark, p.uid) = (k.mark, k.uid);
    p.confirm = *confirm;
    skb.set_owner_w(sk.arc());
    output::finish_hdr(&mut skb, &t).ok_or(TxErr::Failed)?;
    let net = &sk.sk.net;
    match send_v4(net, &t, skb, p, sk.oif()) {
        Ok(()) => {
            *confirm = false;
            Ok(())
        }
        Err(SendErr::Tx(e)) => {
            *confirm = false;
            Err(e)
        }
        Err(SendErr::NoRoute) => {
            net.mib.ip.inc(IPSTATS_MIB_OUTNOROUTES);
            Err(TxErr::Failed)
        }
    }
}

impl TcpAfOps for Ipv4Specific {
    fn wire_family(&self) -> Family {
        Family::Inet
    }

    fn hdr_len(&self) -> u16 {
        cb::HDRS as u16
    }

    fn queue_xmit(&self, sk: &TcpSock, skb: Box<SkBuff>, confirm: &mut bool) -> Result<(), TxErr> {
        queue_xmit_v4(sk, skb, confirm)
    }

    fn send_reset(&self, net: &NetNamespace, t: &Tuple, seg: &Seg, skb: &SkBuff) {
        let t = t.canonical();
        let Some((_, raddr)) = t.v4_addrs() else {
            return;
        };
        let p = IpParams {
            opt: TxOpt::of(save_ip_opts_v4(net, skb), raddr),
            ..Default::default()
        };
        xmit_v4(net, &t, seg, p, 0);
        net.mib.tcp.inc(TCP_MIB_OUTSEGS);
        net.mib.tcp.inc(TCP_MIB_OUTRSTS);
    }

    fn send_synack(
        &self,
        listener: &TcpSock,
        t: &Tuple,
        seg: &Seg,
        opt: Option<IpOptions>,
        oif: u32,
    ) -> Result<(), SendErr> {
        let t = t.canonical();
        let net = &listener.sk.net;
        let skb = output::build(seg, &t, Gfp::ATOMIC).ok_or(SendErr::NoRoute)?;
        net.mib.tcp.inc(TCP_MIB_OUTSEGS);
        send_v4(net, &t, skb, listener.req_params(opt, &t), oif)
    }

    fn send_req_ack(&self, listener: &TcpSock, t: &Tuple, seg: &Seg, skb: &SkBuff) {
        let t = t.canonical();
        let Some((_, raddr)) = t.v4_addrs() else {
            return;
        };
        let net = &listener.sk.net;
        let p = IpParams {
            opt: TxOpt::of(save_ip_opts_v4(net, skb), raddr),
            ..Default::default()
        };
        xmit_v4(net, &t, seg, p, 0);
        net.mib.tcp.inc(TCP_MIB_OUTSEGS);
    }

    fn send_tw_ack(&self, tw: &TimeWait, seg: &Seg) {
        xmit_v4(tw.net(), &tw.tuple, seg, tw.params(), tw.oif());
        tw.net().mib.tcp.inc(TCP_MIB_OUTSEGS);
    }

    fn route_connect(
        &self,
        sk: &TcpSock,
        saddr: IpAddr,
        sport: u16,
        daddr: IpAddr,
        dport: u16,
        _scope_id: u32,
    ) -> Result<ConnectRoute, KernelError> {
        let s4 = match saddr {
            IpAddr::V4(v4) => v4,
            IpAddr::V6(v6) => v6.to_ipv4_mapped().unwrap_or_default(),
        };
        let d4 = match daddr {
            IpAddr::V4(v4) => v4,
            IpAddr::V6(v6) => v6
                .to_ipv4_mapped()
                .ok_or(KernelError::AddressFamilyNotSupported)?,
        };
        let ip_opt = sk.inet.options();
        let srr = ip_opt.as_ref().is_some_and(|o| o.m.srr != 0);
        if srr && d4.is_unspecified() {
            return Err(KernelError::InvalidArgument);
        }
        let rt =
            route_v4(sk, (s4, sport), (d4, dport)).inspect_err(|e| sk.sk.net.mib.route_err(e))?;
        if matches!(rt.rtype, RouteType::Broadcast | RouteType::Multicast) {
            return Err(KernelError::NetworkUnreachable);
        }
        // Linux tcp_v4_connect: without a source route, adopt the routed
        // destination (rewrites 0.0.0.0 -> 127.0.0.1 so ehash matches
        // incoming SYN-ACK/RST segments).
        let final_d4 = if srr { d4 } else { rt.daddr };
        let final_s4 = if s4.is_unspecified() { rt.saddr } else { s4 };
        Ok(ConnectRoute {
            saddr: IpAddr::V4(final_s4),
            daddr: IpAddr::V4(final_d4),
            mtu: rt.mtu,
            gso: gso_max_v4(&rt.dev),
            ext_hdr_len: ip_opt.map_or(0, |o| u32::from(o.m.optlen)),
        })
    }

    fn route_open(&self, net: &NetNamespace, t: &Tuple, oif: u32) -> Option<Open> {
        let t = t.canonical();
        let (laddr, raddr) = t.v4_addrs()?;
        let rt = route::output(net, raddr, laddr, oif).ok()?;
        Some(Open {
            mss: rt.mtu.saturating_sub(u32::from(self.hdr_len())),
            gso: gso_max_v4(&rt.dev),
            ..Open::default()
        })
    }

    fn init_isn(&self, t: &Tuple) -> Seq {
        isn_v4(t)
    }

    fn init_ts_off(&self, t: &Tuple) -> u32 {
        ts_off_v4(t)
    }

    fn save_ip_opts(&self, net: &NetNamespace, skb: &SkBuff) -> Option<IpOptions> {
        save_ip_opts_v4(net, skb)
    }

    fn update_pmtu(&self, sk: &TcpSock, mtu: u32) -> Option<PmtuUpdate> {
        let a = sk.addr();
        let s4 = as_v4_or_mapped(a.saddr)?;
        let d4 = as_v4_or_mapped(a.daddr)?;
        let rt = || route_v4(sk, (s4, a.sport), (d4, a.dport));
        let old = rt().ok()?;
        route::update_pmtu(&sk.sk.net, &old, mtu);
        let new = rt().ok()?;
        let disc = sk.inet.pmtudisc();
        // "Something is about to be wrong": a smaller path than the
        // route believes, and no fragments (Linux ip_dont_fragment)
        let df = disc == pmtu::DO || (disc == pmtu::WANT && !new.mtu_locked);
        Some(PmtuUpdate {
            new_mtu: new.mtu,
            set_soft_err: mtu < new.mtu && df,
            apply: disc != pmtu::DONT,
        })
    }

    fn is_loopback_route(&self, sk: &TcpSock) -> bool {
        let a = sk.addr();
        let (Some(s4), Some(d4)) = (as_v4_or_mapped(a.saddr), as_v4_or_mapped(a.daddr)) else {
            return false;
        };
        route::output(&sk.sk.net, d4, s4, sk.oif()).is_ok_and(|rt| rt.dev.is_loopback())
    }

    fn fill_sockaddr(&self, sk: &TcpSock, peer: bool) -> Result<Vec<u8>, KernelError> {
        let a = sk.addr();
        if peer {
            if a.dport == 0 || matches!(sk.state(), TcpState::Closed | TcpState::SynSent) {
                return Err(KernelError::NotConnected);
            }
            let d4 = a.daddr.as_v4().unwrap_or_default();
            return Ok(af_inet::sin_bytes(d4, a.dport));
        }
        let s4 = if a.rcv_saddr.is_unspecified() {
            a.saddr.as_v4().unwrap_or_default()
        } else {
            a.rcv_saddr.as_v4().unwrap_or_default()
        };
        Ok(af_inet::sin_bytes(s4, a.sport))
    }

    fn setsockopt(
        &self,
        sk: &TcpSock,
        level: i32,
        opt: i32,
        v: OptIn,
    ) -> Option<Result<(), KernelError>> {
        (level == SOL_IP).then(|| sk.set_ip_opt(opt, v))
    }

    fn getsockopt(
        &self,
        sk: &TcpSock,
        level: i32,
        opt: i32,
    ) -> Option<Result<OptOut, KernelError>> {
        (level == SOL_IP).then(|| sk.inet.getsockopt(opt))
    }

    fn recv_error(&self, sk: &TcpSock, m: &mut RecvMsg<'_>) -> Result<usize, KernelError> {
        af_inet::ip_recv_error(&sk.sk, &sk.inet, m)
    }
}

/// What an IPv6 segment's route and header take from its sender beside
/// the tuple (Linux: the flowi6 fields `inet6_csk_xmit` and
/// `tcp_v6_send_response` fill, with `ip6_xmit`'s tclass and hop limit)
#[derive(Clone, Copy, Default)]
pub(crate) struct Tx6 {
    pub oif: u32,
    /// None: the route's hop limit
    pub hops: Option<u8>,
    pub tclass: u8,
    pub mark: u32,
    pub uid: u32,
}

/// Route and transmit an IPv6 TCP `skb` (its TCP header and checksum already
/// written) to `t`.
pub(crate) fn send_v6(
    net: &NetNamespace,
    t: &Tuple,
    skb: Box<SkBuff>,
    x: &Tx6,
) -> Result<(), SendErr> {
    let t = t.canonical();
    let Some((laddr, raddr)) = t.v6_addrs() else {
        return Err(SendErr::NoRoute);
    };
    let fl = Flowi6 {
        saddr: laddr,
        daddr: raddr,
        oif: x.oif,
        proto: NEXTHDR_TCP,
        sport: t.lport,
        dport: t.rport,
        tclass: x.tclass,
        mark: x.mark,
        uid: x.uid,
        ..Flowi6::default()
    };
    let rt = ip6_route_output(net, &fl).map_err(|_| SendErr::NoRoute)?;
    let hl = x.hops.unwrap_or(rt.hoplimit);
    ipv6::ip6_output(
        net,
        &rt,
        skb,
        ipv6::Ip6Tx {
            nexthdr: NEXTHDR_TCP,
            hop_limit: hl,
            tclass: x.tclass,
            flow_label: 0,
            mc_loop: false,
        },
    )
    .map_err(|e| match e {
        KernelError::NoBufferSpace => SendErr::Tx(TxErr::Dropped),
        _ => SendErr::Tx(TxErr::Failed),
    })
}

/// Transmit a header-only IPv6 segment `seg` on `t`, allocated `GFP_ATOMIC`.
pub(crate) fn xmit_v6(net: &NetNamespace, t: &Tuple, seg: &Seg, x: &Tx6) {
    if let Some(skb) = output::build(seg, t, Gfp::ATOMIC) {
        let _ = send_v6(net, t, skb, x);
    }
}

/// Pack an IPv6 four-tuple into five 64-bit words for SipHash-2-4 ISN /
/// timestamp-offset derivation (Linux `secure_tcpv6_seq` / `secure_tcpv6_ts_off`).
fn v6_tuple_words(t: &Tuple) -> [u64; 5] {
    let t = t.canonical();
    let (laddr, raddr) = t
        .v6_addrs()
        .unwrap_or((Ipv6Addr::UNSPECIFIED, Ipv6Addr::UNSPECIFIED));
    let lb = laddr.octets();
    let rb = raddr.octets();
    [
        u64::from_be_bytes([lb[0], lb[1], lb[2], lb[3], lb[4], lb[5], lb[6], lb[7]]),
        u64::from_be_bytes([lb[8], lb[9], lb[10], lb[11], lb[12], lb[13], lb[14], lb[15]]),
        u64::from_be_bytes([rb[0], rb[1], rb[2], rb[3], rb[4], rb[5], rb[6], rb[7]]),
        u64::from_be_bytes([rb[8], rb[9], rb[10], rb[11], rb[12], rb[13], rb[14], rb[15]]),
        (u64::from(t.lport) << 16) | u64::from(t.rport),
    ]
}

/// RFC 6528 initial sequence number for IPv6 (Linux `secure_tcpv6_seq`).
pub(crate) fn isn_v6(t: &Tuple) -> Seq {
    let w = v6_tuple_words(t);
    let h = crate::net::inet::port::secure_hash(0x7463_7036_7365, &w) as u32;
    Seq::new(h.wrapping_add((crate::time::monotonic_ns() >> 6) as u32))
}

/// RFC 7323 timestamp offset for an IPv6 connection (Linux `secure_tcpv6_ts_off`).
pub(crate) fn ts_off_v6(t: &Tuple) -> u32 {
    let w = v6_tuple_words(t);
    crate::net::inet::port::secure_hash(0x7463_7036_7473, &w) as u32
}

/// Format `sockaddr_in6` for both native `IPV6_SPECIFIC` and dual-stack
/// `IPV6_MAPPED` (`::ffff:a.b.c.d`) sockets (Linux `inet6_getname`).
fn fill_sockaddr_v6(sk: &TcpSock, peer: bool) -> Result<Vec<u8>, KernelError> {
    let a = sk.addr();
    if peer {
        if a.dport == 0 || matches!(sk.state(), TcpState::Closed | TcpState::SynSent) {
            return Err(KernelError::NotConnected);
        }
        let d6 = a.daddr.to_v6_mapped();
        let scope = if d6.needs_scope_id() { a.rscope } else { 0 };
        return Ok(af_inet6::encode_sin6(d6, a.dport, 0, scope));
    }
    let s = if a.rcv_saddr.is_any() && !a.saddr.is_any() {
        a.saddr
    } else {
        a.rcv_saddr
    };
    let s6 = s.to_v6_mapped();
    let scope = if s6.needs_scope_id() { a.lscope } else { 0 };
    Ok(af_inet6::encode_sin6(s6, a.sport, 0, scope))
}

/// Shared `SOL_IPV6` + dual-stack `SOL_IP` `setsockopt` dispatch (Linux
/// `ipv6_setsockopt` / `do_ipv6_setsockopt`).
fn setsockopt_v6(sk: &TcpSock, level: i32, opt: i32, v: OptIn) -> Option<Result<(), KernelError>> {
    match level {
        SOL_IPV6 => Some(sk.set_ipv6_opt(opt, v)),
        SOL_IP if !sk.v6only() => Some(sk.set_ip_opt(opt, v)),
        _ => None,
    }
}

/// Shared `SOL_IPV6` + dual-stack `SOL_IP` `getsockopt` dispatch (Linux
/// `ipv6_getsockopt` / `do_ipv6_getsockopt`).
fn getsockopt_v6(sk: &TcpSock, level: i32, opt: i32) -> Option<Result<OptOut, KernelError>> {
    match level {
        SOL_IPV6 => Some(sk.get_ipv6_opt(opt)),
        SOL_IP if !sk.v6only() => Some(sk.inet.getsockopt(opt)),
        _ => None,
    }
}

impl TcpAfOps for Ipv6Specific {
    fn wire_family(&self) -> Family {
        Family::Inet6
    }

    fn hdr_len(&self) -> u16 {
        cb::HDRS6 as u16
    }

    fn queue_xmit(
        &self,
        sk: &TcpSock,
        mut skb: Box<SkBuff>,
        confirm: &mut bool,
    ) -> Result<(), TxErr> {
        let a = sk.addr();
        let t = sk.cur_tuple().ok_or(TxErr::Failed)?;
        let k = sk.sk.out_key(NEXTHDR_TCP, t.lport, t.rport);
        let x = Tx6 {
            oif: sk.v6_oif(&a),
            hops: sk.inet6.as_ref().and_then(Inet6::explicit_unicast_hops),
            tclass: sk.inet6.as_ref().map_or(0, Inet6::tclass),
            mark: k.mark,
            uid: k.uid,
        };
        skb.set_owner_w(sk.arc());
        output::finish_hdr(&mut skb, &t).ok_or(TxErr::Failed)?;
        let net = &sk.sk.net;
        match send_v6(net, &t, skb, &x) {
            Ok(()) => {
                *confirm = false;
                Ok(())
            }
            Err(SendErr::Tx(e)) => {
                *confirm = false;
                Err(e)
            }
            Err(SendErr::NoRoute) => {
                net.mib.ip6.inc(IPSTATS_MIB_OUTNOROUTES);
                Err(TxErr::Failed)
            }
        }
    }

    fn send_reset(&self, net: &NetNamespace, t: &Tuple, seg: &Seg, skb: &SkBuff) {
        let t = t.canonical();
        let Some((laddr, raddr)) = t.v6_addrs() else {
            return;
        };
        let oif = if raddr.needs_scope_id() || laddr.needs_scope_id() {
            skb.tcp().iif
        } else {
            0
        };
        let x = Tx6 {
            oif,
            ..Tx6::default()
        };
        xmit_v6(net, &t, seg, &x);
        net.mib.tcp.inc(TCP_MIB_OUTSEGS);
        net.mib.tcp.inc(TCP_MIB_OUTRSTS);
    }

    fn send_synack(
        &self,
        listener: &TcpSock,
        t: &Tuple,
        seg: &Seg,
        _opt: Option<IpOptions>,
        oif: u32,
    ) -> Result<(), SendErr> {
        let t = t.canonical();
        let net = &listener.sk.net;
        let skb = output::build(seg, &t, Gfp::ATOMIC).ok_or(SendErr::NoRoute)?;
        net.mib.tcp.inc(TCP_MIB_OUTSEGS);
        let k = listener.sk.out_key(NEXTHDR_TCP, t.lport, t.rport);
        let x = Tx6 {
            oif,
            hops: listener
                .inet6
                .as_ref()
                .and_then(Inet6::explicit_unicast_hops),
            tclass: listener.inet6.as_ref().map_or(0, Inet6::tclass),
            mark: k.mark,
            uid: k.uid,
        };
        send_v6(net, &t, skb, &x)
    }

    fn send_req_ack(&self, listener: &TcpSock, t: &Tuple, seg: &Seg, skb: &SkBuff) {
        let t = t.canonical();
        let Some((laddr, raddr)) = t.v6_addrs() else {
            return;
        };
        let oif = if listener.oif() != 0 {
            listener.oif()
        } else if raddr.needs_scope_id() || laddr.needs_scope_id() {
            skb.tcp().iif
        } else {
            0
        };
        let net = &listener.sk.net;
        let k = listener.sk.out_key(NEXTHDR_TCP, t.lport, t.rport);
        let x = Tx6 {
            oif,
            hops: listener
                .inet6
                .as_ref()
                .and_then(Inet6::explicit_unicast_hops),
            tclass: listener.inet6.as_ref().map_or(0, Inet6::tclass),
            mark: k.mark,
            uid: k.uid,
        };
        xmit_v6(net, &t, seg, &x);
        net.mib.tcp.inc(TCP_MIB_OUTSEGS);
    }

    fn send_tw_ack(&self, tw: &TimeWait, seg: &Seg) {
        let p = tw.params();
        let x = Tx6 {
            oif: tw.oif(),
            hops: (p.ttl != 0).then_some(p.ttl),
            tclass: p.tos,
            mark: p.mark,
            uid: p.uid,
        };
        xmit_v6(tw.net(), &tw.tuple, seg, &x);
        tw.net().mib.tcp.inc(TCP_MIB_OUTSEGS);
    }

    fn route_connect(
        &self,
        sk: &TcpSock,
        saddr: IpAddr,
        sport: u16,
        daddr: IpAddr,
        dport: u16,
        scope_id: u32,
    ) -> Result<ConnectRoute, KernelError> {
        let s6 = match saddr {
            IpAddr::V6(v6) => v6,
            IpAddr::V4(_) => Ipv6Addr::UNSPECIFIED,
        };
        let d6_raw = match daddr {
            IpAddr::V6(v6) => v6,
            IpAddr::V4(_) => return Err(KernelError::AddressFamilyNotSupported),
        };
        // Linux tcp_v6_connect: unspecified destination connects to loopback `::1`.
        let d6 = if d6_raw.is_unspecified() {
            Ipv6Addr::LOOPBACK
        } else {
            d6_raw
        };
        if d6.is_multicast() {
            return Err(KernelError::NetworkUnreachable);
        }
        let bif = sk.oif();
        let oif = if d6.needs_scope_id() {
            if scope_id == 0 && bif == 0 {
                return Err(KernelError::InvalidArgument);
            }
            if bif != 0 && scope_id != 0 && bif != scope_id {
                return Err(KernelError::InvalidArgument);
            }
            if bif != 0 { bif } else { scope_id }
        } else {
            bif
        };
        let mut k = sk.sk.out_key(NEXTHDR_TCP, sport, dport);
        k.tos = sk.inet6.as_ref().map_or(0, Inet6::tclass);
        let rt = ip6_route_output(&sk.sk.net, &k.flow6(d6, s6, oif))
            .inspect_err(|e| sk.sk.net.mib.route_err(e))?;
        if matches!(rt.rtype, RouteType::Broadcast | RouteType::Multicast) {
            return Err(KernelError::NetworkUnreachable);
        }
        let final_s6 = if s6.is_unspecified() { rt.saddr } else { s6 };
        if final_s6.is_unspecified() {
            return Err(KernelError::NetworkUnreachable);
        }
        Ok(ConnectRoute {
            saddr: IpAddr::V6(final_s6),
            daddr: IpAddr::V6(d6),
            mtu: rt.mtu,
            gso: cb::GsoMax::default(),
            ext_hdr_len: 0,
        })
    }

    fn route_open(&self, net: &NetNamespace, t: &Tuple, oif: u32) -> Option<Open> {
        let t = t.canonical();
        let (laddr, raddr) = t.v6_addrs()?;
        let fl = Flowi6 {
            saddr: laddr,
            daddr: raddr,
            oif,
            proto: NEXTHDR_TCP,
            sport: t.lport,
            dport: t.rport,
            ..Flowi6::default()
        };
        let rt = ip6_route_output(net, &fl).ok()?;
        Some(Open {
            mss: rt.mtu.saturating_sub(u32::from(self.hdr_len())),
            gso: cb::GsoMax::default(),
            ..Open::default()
        })
    }

    fn init_isn(&self, t: &Tuple) -> Seq {
        isn_v6(t)
    }

    fn init_ts_off(&self, t: &Tuple) -> u32 {
        ts_off_v6(t)
    }

    fn update_pmtu(&self, sk: &TcpSock, mtu: u32) -> Option<PmtuUpdate> {
        let a = sk.addr();
        let (IpAddr::V6(s6), IpAddr::V6(d6)) = (a.saddr, a.daddr) else {
            return None;
        };
        let oif = sk.v6_oif(&a);
        let mut k = sk.sk.out_key(NEXTHDR_TCP, a.sport, a.dport);
        k.tos = sk.inet6.as_ref().map_or(0, Inet6::tclass);
        let fl = k.flow6(d6, s6, oif);
        ip6_update_pmtu(&sk.sk.net, &fl, mtu);
        let new = ip6_route_output(&sk.sk.net, &fl).ok()?;
        // Linux tcp_v6_mtu_reduced: no soft error, and the connection
        // follows the route whatever IPV6_MTU_DISCOVER says (the
        // sockets that take no path MTU never get here)
        Some(PmtuUpdate {
            new_mtu: new.mtu,
            set_soft_err: false,
            apply: true,
        })
    }

    fn is_loopback_route(&self, sk: &TcpSock) -> bool {
        let a = sk.addr();
        let (IpAddr::V6(s6), IpAddr::V6(d6)) = (a.saddr, a.daddr) else {
            return false;
        };
        let oif = sk.v6_oif(&a);
        let fl = Flowi6 {
            saddr: s6,
            daddr: d6,
            oif,
            proto: NEXTHDR_TCP,
            ..Flowi6::default()
        };
        ip6_route_output(&sk.sk.net, &fl).is_ok_and(|rt| rt.dev.is_loopback())
    }

    fn fill_sockaddr(&self, sk: &TcpSock, peer: bool) -> Result<Vec<u8>, KernelError> {
        fill_sockaddr_v6(sk, peer)
    }

    fn setsockopt(
        &self,
        sk: &TcpSock,
        level: i32,
        opt: i32,
        v: OptIn,
    ) -> Option<Result<(), KernelError>> {
        setsockopt_v6(sk, level, opt, v)
    }

    fn getsockopt(
        &self,
        sk: &TcpSock,
        level: i32,
        opt: i32,
    ) -> Option<Result<OptOut, KernelError>> {
        getsockopt_v6(sk, level, opt)
    }

    fn recv_error(&self, sk: &TcpSock, m: &mut RecvMsg<'_>) -> Result<usize, KernelError> {
        let Some(i6) = sk.inet6.as_ref() else {
            return Err(KernelError::WouldBlock);
        };
        crate::net::errqueue::recv_error(&sk.sk, m, |rx, c| i6.recv_cmsgs(c, rx))
    }
}

impl TcpAfOps for Ipv6Mapped {
    fn wire_family(&self) -> Family {
        Family::Inet
    }

    fn hdr_len(&self) -> u16 {
        cb::HDRS as u16
    }

    fn queue_xmit(&self, sk: &TcpSock, skb: Box<SkBuff>, confirm: &mut bool) -> Result<(), TxErr> {
        IPV4_SPECIFIC.queue_xmit(sk, skb, confirm)
    }

    fn send_reset(&self, net: &NetNamespace, t: &Tuple, seg: &Seg, skb: &SkBuff) {
        IPV4_SPECIFIC.send_reset(net, t, seg, skb);
    }

    fn send_synack(
        &self,
        listener: &TcpSock,
        t: &Tuple,
        seg: &Seg,
        opt: Option<IpOptions>,
        oif: u32,
    ) -> Result<(), SendErr> {
        IPV4_SPECIFIC.send_synack(listener, t, seg, opt, oif)
    }

    fn send_req_ack(&self, listener: &TcpSock, t: &Tuple, seg: &Seg, skb: &SkBuff) {
        IPV4_SPECIFIC.send_req_ack(listener, t, seg, skb);
    }

    fn send_tw_ack(&self, tw: &TimeWait, seg: &Seg) {
        IPV4_SPECIFIC.send_tw_ack(tw, seg);
    }

    fn route_connect(
        &self,
        sk: &TcpSock,
        saddr: IpAddr,
        sport: u16,
        daddr: IpAddr,
        dport: u16,
        scope_id: u32,
    ) -> Result<ConnectRoute, KernelError> {
        let mut cr = IPV4_SPECIFIC.route_connect(sk, saddr, sport, daddr, dport, scope_id)?;
        cr.saddr = IpAddr::V6(cr.saddr.to_v6_mapped());
        cr.daddr = IpAddr::V6(cr.daddr.to_v6_mapped());
        Ok(cr)
    }

    fn route_open(&self, net: &NetNamespace, t: &Tuple, oif: u32) -> Option<Open> {
        IPV4_SPECIFIC.route_open(net, t, oif)
    }

    fn init_isn(&self, t: &Tuple) -> Seq {
        IPV4_SPECIFIC.init_isn(t)
    }

    fn init_ts_off(&self, t: &Tuple) -> u32 {
        IPV4_SPECIFIC.init_ts_off(t)
    }

    fn save_ip_opts(&self, net: &NetNamespace, skb: &SkBuff) -> Option<IpOptions> {
        IPV4_SPECIFIC.save_ip_opts(net, skb)
    }

    fn update_pmtu(&self, sk: &TcpSock, mtu: u32) -> Option<PmtuUpdate> {
        IPV4_SPECIFIC.update_pmtu(sk, mtu)
    }

    fn is_loopback_route(&self, sk: &TcpSock) -> bool {
        IPV4_SPECIFIC.is_loopback_route(sk)
    }

    fn fill_sockaddr(&self, sk: &TcpSock, peer: bool) -> Result<Vec<u8>, KernelError> {
        fill_sockaddr_v6(sk, peer)
    }

    fn setsockopt(
        &self,
        sk: &TcpSock,
        level: i32,
        opt: i32,
        v: OptIn,
    ) -> Option<Result<(), KernelError>> {
        setsockopt_v6(sk, level, opt, v)
    }

    fn getsockopt(
        &self,
        sk: &TcpSock,
        level: i32,
        opt: i32,
    ) -> Option<Result<OptOut, KernelError>> {
        getsockopt_v6(sk, level, opt)
    }

    fn recv_error(&self, sk: &TcpSock, m: &mut RecvMsg<'_>) -> Result<usize, KernelError> {
        crate::net::errqueue::recv_error(&sk.sk, m, |rx, c| {
            if rx.daddr.is_v6() {
                if let Some(i6) = sk.inet6.as_ref() {
                    i6.recv_cmsgs(c, rx);
                }
            } else {
                sk.inet.recv_cmsgs(&sk.sk.net, c, rx, None);
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::sync::Arc;
    use core::sync::atomic::Ordering;

    use crate::bpf::classic::*;
    use crate::net::EtherType;
    use crate::net::core::dev;
    use crate::net::core::device::flags as dev_flags;
    use crate::net::core::filter::{Filter, Insn};
    use crate::net::core::rtnl;
    use crate::net::core::sock::Sock;
    use crate::net::inet6::af_inet6::{
        IPV6_V6ONLY, Inet6, SOL_IPV6, encode_sin6, ip6f, parse_sin6,
    };
    use crate::net::inet6::devconf::ci as ci6;
    use crate::net::socket::{AF_INET, AF_INET6, AF_UNSPEC, OptOut, ProtoOps, SOCK_STREAM};
    use crate::net::tcp::table::Ent;
    use crate::net::tcp::{TCP_CONGESTION, TCP_NODELAY};
    use crate::net::uapi::SOL_TCP as PROTO_TCP;

    fn stmt(code: u16, k: u32) -> Insn {
        Insn {
            code,
            jt: 0,
            jf: 0,
            k,
        }
    }

    fn jmp(code: u16, k: u32, jt: u8, jf: u8) -> Insn {
        Insn { code, jt, jf, k }
    }

    /// Serialize loopback tests that share CPU 0's `SOFTNET.backlog` under
    /// parallel `cargo test` threads.
    fn lo_test_lock() -> std::sync::MutexGuard<'static, ()> {
        dev::test_backlog_lock()
    }

    /// Bring up a fresh network namespace with loopback (`127.0.0.1` + `::1`)
    /// and wire IPv4/IPv6 packet handlers for synchronous loopback delivery.
    fn net_with_lo() -> crate::net::NetRef {
        static INIT: spin::Once<()> = spin::Once::new();
        INIT.call_once(|| {
            crate::time::timer::init_cpu(0);
            dev::net_dev_init();
            crate::net::core::netns::net_ns_init();
            crate::net::tcp::table::init();
            crate::net::tcp::tsq::init();
            crate::net::inet::arp::arp_init();
            crate::net::inet6::ndisc::ndisc_init();
            static IP_PT: dev::PacketType =
                dev::PacketType::new(EtherType::Ipv4.to_be(), crate::net::inet::ipv4::ip_rcv);
            static IPV6_PT: dev::PacketType =
                dev::PacketType::new(EtherType::Ipv6.to_be(), crate::net::inet6::ipv6::ipv6_rcv);
            dev::dev_add_pack(&IP_PT);
            dev::dev_add_pack(&IPV6_PT);
        });
        let net = NetNamespace::create(crate::ns::init_user_ns()).unwrap();
        let lo = net.loopback().expect("loopback device");
        let r = rtnl::lock();
        lo.in6_dev().cnf.set(ci6::DAD_TRANSMITS, 0);
        crate::net::core::dev::dev_change_flags(&r, &net, &lo, dev_flags::IFF_UP).unwrap();
        drop(r);
        net
    }

    fn make_tcp6(net: &crate::net::NetRef, v6only: bool) -> Arc<TcpSock> {
        let sk = Sock::new(net.clone(), AF_INET6, SOCK_STREAM, PROTO_TCP);
        let rmem = sk.net.sysctl.tcp_rmem[1].load(Ordering::Relaxed).max(1) as u32;
        let wmem = sk.net.sysctl.tcp_wmem[1].load(Ordering::Relaxed).max(1) as u32;
        sk.init_bufs(rmem, wmem);
        let i6 = Inet6::new(net);
        i6.set_flag(ip6f::V6ONLY, v6only);
        TcpSock::new_in(sk, Family::Inet6, Some(i6), &IPV6_SPECIFIC).unwrap()
    }

    fn make_tcp4(net: &crate::net::NetRef) -> Arc<TcpSock> {
        let sk = Sock::new(net.clone(), AF_INET, SOCK_STREAM, PROTO_TCP);
        let rmem = sk.net.sysctl.tcp_rmem[1].load(Ordering::Relaxed).max(1) as u32;
        let wmem = sk.net.sysctl.tcp_wmem[1].load(Ordering::Relaxed).max(1) as u32;
        sk.init_bufs(rmem, wmem);
        TcpSock::new(sk).unwrap()
    }

    fn flush_lo() {
        for _ in 0..8 {
            dev::netif_rx_flush_local();
        }
    }

    #[test]
    fn ipv4_specific_geometry_and_helpers() {
        let ops: &'static dyn TcpAfOps = &IPV4_SPECIFIC;
        assert_eq!(ops.wire_family(), Family::Inet);
        assert_eq!(ops.hdr_len(), 40);
        assert_eq!(ops.hdr_len(), cb::HDRS as u16);
        assert_eq!(ops.filter_proto(), 0x0800);

        let t1 = Tuple::v4(Ipv4Addr(0x7f00_0001), 80, Ipv4Addr(0x7f00_0002), 12345);
        let t2 = Tuple::v4(Ipv4Addr(0x7f00_0001), 80, Ipv4Addr(0x7f00_0002), 12346);
        // Timestamp offset is deterministic per tuple and varies across tuples.
        assert_eq!(ops.init_ts_off(&t1), ops.init_ts_off(&t1));
        assert_ne!(ops.init_ts_off(&t1), ops.init_ts_off(&t2));

        // SYN cookie round-trip through TcpAfOps.
        let now = 1_000_000;
        let (isn, mss) = ops.cookie_init_seq(&t1, Seq::new(42), 1460, now);
        assert_eq!(mss, 1460);
        assert_eq!(ops.cookie_check(&t1, Seq::new(43), isn + 1, now), 1460);
        assert_eq!(ops.cookie_check(&t2, Seq::new(43), isn + 1, now), 0);
    }

    #[test]
    fn ipv6_specific_and_mapped_geometry_and_helpers() {
        let v6: &'static dyn TcpAfOps = &IPV6_SPECIFIC;
        assert_eq!(v6.wire_family(), Family::Inet6);
        assert_eq!(v6.hdr_len(), 60);
        assert_eq!(v6.hdr_len(), cb::HDRS6 as u16);
        assert_eq!(v6.filter_proto(), 0x86DD);

        let t1 = Tuple::v6(Ipv6Addr::LOOPBACK, 443, Ipv6Addr::LOOPBACK, 54321);
        let t2 = Tuple::v6(Ipv6Addr::LOOPBACK, 443, Ipv6Addr::LOOPBACK, 54322);
        assert_eq!(v6.init_ts_off(&t1), v6.init_ts_off(&t1));
        assert_ne!(v6.init_ts_off(&t1), v6.init_ts_off(&t2));

        // IPv6 SYN cookie round-trip uses MSSTAB6 ([1220, 1420, 1440, 8940]).
        let now = 2_000_000;
        let (isn6, mss6) = v6.cookie_init_seq(&t1, Seq::new(100), 8940, now);
        assert_eq!(mss6, 8940);
        assert_eq!(v6.cookie_check(&t1, Seq::new(101), isn6 + 1, now), 8940);
        assert_eq!(v6.cookie_check(&t2, Seq::new(101), isn6 + 1, now), 0);
        let (isn6b, mss6b) = v6.cookie_init_seq(&t1, Seq::new(200), 1440, now);
        assert_eq!(mss6b, 1440);
        assert_eq!(v6.cookie_check(&t1, Seq::new(201), isn6b + 1, now), 1440);

        // IPV6_MAPPED uses IPv4 wire geometry (40-byte fixed header, 0x0800).
        let mapped: &'static dyn TcpAfOps = &IPV6_MAPPED;
        assert_eq!(mapped.wire_family(), Family::Inet);
        assert_eq!(mapped.hdr_len(), 40);
        assert_eq!(mapped.filter_proto(), 0x0800);
        let tm = Tuple::v6(
            Ipv6Addr::from_ipv4_mapped(Ipv4Addr::new(127, 0, 0, 1)),
            8080,
            Ipv6Addr::from_ipv4_mapped(Ipv4Addr::new(127, 0, 0, 1)),
            55555,
        );
        let (isnm, mssm) = mapped.cookie_init_seq(&tm, Seq::new(7), 1460, now);
        assert_eq!(mssm, 1460);
        assert_eq!(mapped.cookie_check(&tm, Seq::new(8), isnm + 1, now), 1460);
    }

    /// IPv6 TCP connections enter and complete real TIME_WAIT in `ehash`
    /// (instead of being deleted immediately) and show up in `/proc/net/tcp6`.
    #[test]
    fn tcp6_enters_and_completes_real_timewait() {
        let _lo = lo_test_lock();
        let net = net_with_lo();
        let srv = make_tcp6(&net, true);
        srv.bind(&encode_sin6(Ipv6Addr::LOOPBACK, 0, 0, 0)).unwrap();
        srv.listen(8).unwrap();
        let port = srv.addr().sport;
        assert!(port != 0);

        let cli = make_tcp6(&net, true);
        let r = cli.connect(&encode_sin6(Ipv6Addr::LOOPBACK, port, 0, 0), true);
        assert!(matches!(r, Ok(()) | Err(KernelError::InProgress)));
        flush_lo();

        assert_eq!(cli.state(), TcpState::Established);
        let acc = srv.accept(true).expect("accepted ipv6 child");
        let acc_tcp = acc.as_any().downcast_ref::<TcpSock>().unwrap();
        assert_eq!(acc_tcp.state(), TcpState::Established);

        let cli_tuple = cli.cur_tuple().expect("client tuple");
        assert_eq!(cli_tuple.family(), Family::Inet6);

        // Active close from client, then passive close from server -> client enters TIME_WAIT.
        cli.release();
        flush_lo();
        acc.release();
        flush_lo();

        // Client's 4-tuple must now be a real `Ent::Tw` in `ehash` with `sk_family == Inet6`.
        let tw = match net.tcp.lookup(&cli_tuple) {
            Some(Ent::Tw(tw)) => tw,
            Some(Ent::Sk(_)) => panic!("expected TIME_WAIT, still TcpSock"),
            Some(Ent::Req(_)) => panic!("expected TIME_WAIT, found ReqSock"),
            None => panic!("expected TIME_WAIT entry in ehash, found None"),
        };
        assert_eq!(tw.sk_family, Family::Inet6);
        assert_eq!(tw.substate(), TcpState::TimeWait);

        // `/proc/net/tcp6` must list the TIME_WAIT entry (state 06).
        let proc6 = alloc::string::String::from_utf8(
            crate::fs::seq_file::try_generate(|m| crate::net::tcp::info::proc_net_tcp6(&net, m))
                .expect("seq"),
        )
        .expect("utf8");
        assert!(
            proc6.contains(" 06 "),
            "expected TIME_WAIT state 06 in /proc/net/tcp6:\n{proc6}"
        );

        // Clean up TIME_WAIT entry and listener.
        tw.kill();
        assert!(net.tcp.lookup(&cli_tuple).is_none());
        srv.release();
    }

    /// `SO_ATTACH_FILTER` (`tcp_filter`) drops and accepts incoming IPv6 TCP
    /// segments with `SKF_AD_PROTOCOL == 0x86DD`.
    #[test]
    fn tcp6_so_attach_filter_drops_and_accepts() {
        let _lo = lo_test_lock();
        let net = net_with_lo();
        let srv = make_tcp6(&net, true);
        srv.bind(&encode_sin6(Ipv6Addr::LOOPBACK, 0, 0, 0)).unwrap();
        srv.listen(8).unwrap();
        let port = srv.addr().sport;

        // Attach a cBPF filter that ONLY accepts IPv6 packets (`0x86DD`) whose
        // TCP source port (bytes 0..2 of TCP header) is NOT 43210.
        let blocked_port: u16 = 43210;
        let prog = alloc::vec![
            stmt(LD | W | ABS, (SKF_AD_OFF + ad::PROTOCOL as i32) as u32),
            jmp(JMP | JEQ | K, u32::from(EtherType::Ipv6.to_be()), 0, 4),
            // Load sport[0] (high byte) and compare with blocked_port >> 8
            stmt(LD | B | ABS, 0),
            jmp(JMP | JEQ | K, u32::from(blocked_port >> 8), 0, 1),
            stmt(RET | K, 0),
            stmt(RET | K, 0x7fff_ffff),
            stmt(RET | K, 0),
        ];
        srv.sk
            .set_filter(Some(Arc::new(Filter::new(prog).unwrap())))
            .unwrap();

        // Client bound to `blocked_port`: SYN must be dropped by listener's cBPF filter!
        let cli_drop = make_tcp6(&net, true);
        cli_drop
            .bind(&encode_sin6(Ipv6Addr::LOOPBACK, blocked_port, 0, 0))
            .unwrap();
        let _ = cli_drop.connect(&encode_sin6(Ipv6Addr::LOOPBACK, port, 0, 0), true);
        flush_lo();
        assert_eq!(cli_drop.state(), TcpState::SynSent);
        assert!(matches!(srv.accept(true), Err(KernelError::WouldBlock)));
        assert_eq!(srv.reqsk_len(), 0);

        // Client bound to an allowed port (`43000`, high byte != blocked_port >> 8): accepted!
        let cli_ok = make_tcp6(&net, true);
        cli_ok
            .bind(&encode_sin6(Ipv6Addr::LOOPBACK, 43000, 0, 0))
            .unwrap();
        let _ = cli_ok.connect(&encode_sin6(Ipv6Addr::LOOPBACK, port, 0, 0), true);
        flush_lo();
        assert_eq!(cli_ok.state(), TcpState::Established);
        let acc = srv.accept(true).expect("allowed ipv6 client accepted");

        acc.release();
        cli_ok.release();
        cli_drop.release();
        srv.release();
        flush_lo();
    }

    /// Dual-stack `AF_INET6` listener (`::`, `!v6only`) accepts an IPv4
    /// connection directly onto a child `TcpSock` with `IPV6_MAPPED` (inheriting
    /// the listener's options), while `IPV6_V6ONLY = 1` rejects IPv4 SYNs.
    #[test]
    fn tcp6_dual_stack_accepts_ipv4_and_v6only_rejects() {
        let _lo = lo_test_lock();
        let net = net_with_lo();
        let lo4 = Ipv4Addr::new(127, 0, 0, 1);

        // 1. Dual-stack listener on `[::]:0` with custom options (`TCP_NODELAY`,
        //    `SO_MARK`, `TCP_CONGESTION = reno`) set BEFORE listen.
        let srv = make_tcp6(&net, false);
        srv.sk.mark.store(0x42, Ordering::Relaxed);
        {
            let mut g = srv.lock_sock();
            g.cb.opts.nodelay = true;
            let reno = crate::net::tcp::cong::find("reno").expect("reno ca");
            g.cb.opts.ca = reno;
            g.cb.opts.ca_set = true;
            g.cb.set_cc(reno);
        }
        srv.bind(&encode_sin6(Ipv6Addr::UNSPECIFIED, 0, 0, 0))
            .unwrap();
        srv.listen(8).unwrap();
        let port = srv.addr().sport;

        // Native IPv4 client connects to `127.0.0.1:port`.
        let cli4 = make_tcp4(&net);
        let _ = cli4.connect(&af_inet::sin_bytes(lo4, port), true);
        flush_lo();

        assert_eq!(cli4.state(), TcpState::Established);
        let child_dyn = srv.accept(true).expect("dual-stack accepted v4 child");
        let child = child_dyn
            .as_any()
            .downcast_ref::<TcpSock>()
            .expect("child is a TcpSock");
        assert_eq!(child.sk_family, Family::Inet6);
        assert_eq!(child.af_ops().wire_family(), Family::Inet);
        assert_eq!(child.af_ops().hdr_len(), 40);

        // `getpeername` formats the IPv4 peer as `::ffff:127.0.0.1`.
        let peer_bytes = child.getname(true).unwrap();
        let peer = parse_sin6(&peer_bytes).unwrap();
        assert_eq!(peer.addr, Ipv6Addr::from_ipv4_mapped(lo4));
        assert_eq!(peer.port, cli4.addr().sport);

        // The child inherited the listener's options
        assert_eq!(child.sk.mark.load(Ordering::Relaxed), 0x42);
        assert!(matches!(
            child
                .getsockopt(PROTO_TCP, TCP_NODELAY, OptIn::default())
                .unwrap()
                .unwrap(),
            OptOut::Int(1)
        ));
        if let OptOut::Bytes(ca) = child
            .getsockopt(PROTO_TCP, TCP_CONGESTION, OptIn::default())
            .unwrap()
            .unwrap()
        {
            assert!(ca.starts_with(b"reno\0"), "expected reno, got {ca:?}");
        } else {
            panic!("expected TCP_CONGESTION bytes");
        }

        // `IPV6_MAPPED` handles BOTH `SOL_IPV6` and `SOL_IP` getsockopt/setsockopt.
        assert!(matches!(
            child
                .getsockopt(SOL_IPV6, IPV6_V6ONLY, OptIn::default())
                .unwrap()
                .unwrap(),
            OptOut::Int(0)
        ));
        assert!(
            child
                .getsockopt(SOL_IP, af_inet::IP_TTL, OptIn::default())
                .unwrap()
                .is_ok()
        );

        child_dyn.release();
        cli4.release();
        srv.release();
        flush_lo();

        // 2. `IPV6_V6ONLY = 1` listener on `[::]:0` rejects IPv4 SYNs.
        let srv_only = make_tcp6(&net, true);
        srv_only
            .bind(&encode_sin6(Ipv6Addr::UNSPECIFIED, 0, 0, 0))
            .unwrap();
        srv_only.listen(8).unwrap();
        let port_only = srv_only.addr().sport;

        let cli4_rej = make_tcp4(&net);
        let _ = cli4_rej.connect(&af_inet::sin_bytes(lo4, port_only), true);
        flush_lo();

        // IPv4 SYN received RST (no matching IPv4 / dual-stack listener).
        assert_eq!(cli4_rej.state(), TcpState::Closed);
        assert!(matches!(
            srv_only.accept(true),
            Err(KernelError::WouldBlock)
        ));

        cli4_rej.release();
        srv_only.release();
        flush_lo();
    }

    /// Active `connect(::ffff:127.0.0.1)` swaps `af_ops` to `IPV6_MAPPED`
    /// (`hdr_len == 40`), `connect(AF_UNSPEC)` restores `IPV6_SPECIFIC`
    /// (`hdr_len == 60`), and native `connect(::1)` keeps `IPV6_SPECIFIC`.
    #[test]
    fn tcp6_active_connect_mapped_swaps_af_ops_and_native_keeps_v6() {
        let _lo = lo_test_lock();
        let net = net_with_lo();
        let lo4 = Ipv4Addr::new(127, 0, 0, 1);

        // IPv4 listener on 127.0.0.1.
        let srv4 = make_tcp4(&net);
        srv4.bind(&af_inet::sin_bytes(lo4, 0)).unwrap();
        srv4.listen(4).unwrap();
        let p4 = srv4.addr().sport;

        // AF_INET6 dual-stack client starts as IPV6_SPECIFIC (hdr_len = 60).
        let cli = make_tcp6(&net, false);
        assert_eq!(cli.af_ops().wire_family(), Family::Inet6);
        assert_eq!(cli.af_ops().hdr_len(), 60);

        // Connect to `::ffff:127.0.0.1:p4` -> swaps atomically to `IPV6_MAPPED` (`hdr_len == 40`).
        let mapped_dst = encode_sin6(Ipv6Addr::from_ipv4_mapped(lo4), p4, 0, 0);
        let _ = cli.connect(&mapped_dst, true);
        flush_lo();

        assert_eq!(cli.state(), TcpState::Established);
        assert_eq!(cli.af_ops().wire_family(), Family::Inet);
        assert_eq!(cli.af_ops().hdr_len(), 40);
        let peer = parse_sin6(&cli.getname(true).unwrap()).unwrap();
        assert_eq!(peer.addr, Ipv6Addr::from_ipv4_mapped(lo4));
        assert_eq!(peer.port, p4);

        let acc4 = srv4
            .accept(true)
            .expect("v4 listener accepted mapped v6 client");
        acc4.release();

        // Disconnect (`AF_UNSPEC`) restores `IPV6_SPECIFIC` (`hdr_len == 60`).
        let mut unspec = [0u8; 16];
        unspec[0..2].copy_from_slice(&AF_UNSPEC.to_ne_bytes());
        cli.connect(&unspec, true).unwrap();
        assert_eq!(cli.af_ops().wire_family(), Family::Inet6);
        assert_eq!(cli.af_ops().hdr_len(), 60);

        // Now connect natively to `[::1]` -> keeps `IPV6_SPECIFIC` (`hdr_len == 60`).
        let srv6 = make_tcp6(&net, true);
        srv6.bind(&encode_sin6(Ipv6Addr::LOOPBACK, 0, 0, 0))
            .unwrap();
        srv6.listen(4).unwrap();
        let p6 = srv6.addr().sport;

        let _ = cli.connect(&encode_sin6(Ipv6Addr::LOOPBACK, p6, 0, 0), true);
        flush_lo();
        assert_eq!(cli.state(), TcpState::Established);
        assert_eq!(cli.af_ops().wire_family(), Family::Inet6);
        assert_eq!(cli.af_ops().hdr_len(), 60);
        let peer6 = parse_sin6(&cli.getname(true).unwrap()).unwrap();
        assert_eq!(peer6.addr, Ipv6Addr::LOOPBACK);
        assert_eq!(peer6.port, p6);

        let acc6 = srv6
            .accept(true)
            .expect("v6 listener accepted native v6 client");
        acc6.release();
        cli.release();
        srv6.release();
        srv4.release();
        flush_lo();
    }

    /// Options set on a dual-stack `AF_INET6` socket before
    /// `connect(::ffff:127.0.0.1)` (`SO_MARK`, `TCP_NODELAY`, `TCP_CONGESTION`,
    /// `IP_TTL`, `IPV6_TCLASS`, `SO_ATTACH_FILTER`) are preserved across the
    /// `IPV6_SPECIFIC -> IPV6_MAPPED` transition.
    #[test]
    fn tcp6_dual_stack_options_preserved_across_mapped_connect() {
        let _lo = lo_test_lock();
        let net = net_with_lo();
        let lo4 = Ipv4Addr::new(127, 0, 0, 1);

        let srv4 = make_tcp4(&net);
        srv4.bind(&af_inet::sin_bytes(lo4, 0)).unwrap();
        srv4.listen(4).unwrap();
        let p4 = srv4.addr().sport;

        let cli = make_tcp6(&net, false);

        // Configure options across SOL_SOCKET, SOL_IP, SOL_IPV6, and IPPROTO_TCP
        // BEFORE connecting to `::ffff:127.0.0.1`.
        let opt_in = |bytes: &[u8]| {
            let m = crate::uaccess::UserMem::with(bytes, 0);
            let o = OptIn {
                ptr: m.addr(),
                len: bytes.len(),
            };
            (m, o)
        };
        cli.sk.mark.store(0x1337, Ordering::Relaxed);
        let (_m1, o1) = opt_in(&1i32.to_ne_bytes());
        cli.setsockopt(PROTO_TCP, TCP_NODELAY, o1).unwrap().unwrap();
        let (_m2, o2) = opt_in(b"reno");
        cli.setsockopt(PROTO_TCP, TCP_CONGESTION, o2)
            .unwrap()
            .unwrap();
        let (_m3, o3) = opt_in(&42i32.to_ne_bytes());
        cli.setsockopt(SOL_IP, af_inet::IP_TTL, o3)
            .unwrap()
            .unwrap();
        let (_m4, o4) = opt_in(&0x28i32.to_ne_bytes());
        cli.setsockopt(SOL_IPV6, af_inet6::IPV6_TCLASS, o4)
            .unwrap()
            .unwrap();
        let pass_prog = alloc::vec![stmt(RET | K, 0x7fff_ffff)];
        cli.sk
            .set_filter(Some(Arc::new(Filter::new(pass_prog).unwrap())))
            .unwrap();

        // Active connect to `::ffff:127.0.0.1:p4`.
        let mapped_dst = encode_sin6(Ipv6Addr::from_ipv4_mapped(lo4), p4, 0, 0);
        let _ = cli.connect(&mapped_dst, true);
        flush_lo();

        assert_eq!(cli.state(), TcpState::Established);
        assert_eq!(cli.af_ops().wire_family(), Family::Inet);
        assert_eq!(cli.af_ops().hdr_len(), 40);

        // Every pre-connect option must remain intact on the same `TcpSock`.
        assert_eq!(cli.sk.mark.load(Ordering::Relaxed), 0x1337);
        assert!(matches!(
            cli.getsockopt(PROTO_TCP, TCP_NODELAY, OptIn::default())
                .unwrap()
                .unwrap(),
            OptOut::Int(1)
        ));
        if let OptOut::Bytes(ca) = cli
            .getsockopt(PROTO_TCP, TCP_CONGESTION, OptIn::default())
            .unwrap()
            .unwrap()
        {
            assert!(ca.starts_with(b"reno\0"), "expected reno, got {ca:?}");
        } else {
            panic!("expected TCP_CONGESTION bytes");
        }
        assert!(matches!(
            cli.getsockopt(SOL_IP, af_inet::IP_TTL, OptIn::default())
                .unwrap()
                .unwrap(),
            OptOut::Int(42)
        ));
        assert!(matches!(
            cli.getsockopt(SOL_IPV6, af_inet6::IPV6_TCLASS, OptIn::default())
                .unwrap()
                .unwrap(),
            OptOut::Int(0x28)
        ));
        assert!(cli.sk.has_filter());

        let acc4 = srv4
            .accept(true)
            .expect("v4 listener accepted mapped client");
        acc4.release();
        cli.release();
        srv4.release();
        flush_lo();
    }

    /// What a socket's owner sends to this host is received before the
    /// owner lets go (Linux: local_bh_enable in __dev_queue_xmit runs
    /// the receive softirq): the SYN reaches the listener, whose SYN-ACK
    /// waits in the owned socket's backlog; the release that answers it
    /// completes the handshake with no receive pass of its own
    #[test]
    fn an_owner_delivers_what_it_sends() {
        let _lo = lo_test_lock();
        let net = net_with_lo();
        let lo4 = Ipv4Addr::new(127, 0, 0, 1);
        let srv = make_tcp4(&net);
        srv.bind(&af_inet::sin_bytes(lo4, 0)).unwrap();
        srv.listen(4).unwrap();
        let dst = af_inet::sin_bytes(lo4, srv.addr().sport);

        let cli = make_tcp4(&net);
        let mut g = cli.lock_sock();
        let mut out = cli.owner_out();
        let r = cli.connect_start(&mut g, &mut out, &dst);
        assert!(matches!(r, Ok(KernelError::InProgress)));
        cli.finish(&mut g, &mut out);
        assert_eq!(g.cb.state, TcpState::SynSent);
        assert!(g.backlog_pending(), "the SYN-ACK waits for the owner");
        drop(g);

        assert_eq!(cli.state(), TcpState::Established);
        let acc = srv.accept(true).expect("the listener's child");
        acc.release();
        cli.release();
        srv.release();
        flush_lo();
    }
}
