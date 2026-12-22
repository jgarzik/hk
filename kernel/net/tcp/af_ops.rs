//! Network-layer dispatch for TCP (`struct inet_connection_sock_af_ops`).
//!
//! Mirrors Linux's `icsk_af_ops`: a `TcpSock` (and its `ReqSock` / `TimeWait`
//! children) dispatches wire-level segment transmission, stateless replies,
//! routing/PMTU/MSS/ISN calculations, address formatting, and family-level
//! socket options through a `&'static dyn TcpAfOps`.
//!
//! - `IPV4_SPECIFIC` (`ipv4_specific`): native `AF_INET` TCP sockets
//!   (`wire_family = Family::Inet`, `hdr_len = 40`).
//! - Commit 3.7b plugs in `IPV6_SPECIFIC` (`wire_family = Family::Inet6`,
//!   `hdr_len = 60`) and `IPV6_MAPPED` (`wire_family = Family::Inet`,
//!   `hdr_len = 40`, `sockaddr_in6` with `::ffff:` formatting) without
//!   changing the trait or the TCP core.

use alloc::boxed::Box;
use alloc::vec::Vec;

use super::TcpSock;
use super::cb::{self, Open, Seg, Seq, TcpState, TxErr};
use super::output::{self, Tuple};
use super::syncookies;
use super::timewait::TimeWait;
use crate::mm::alloc::page_alloc::Gfp;
use crate::net::inet::af_inet::{self, SOL_IP};
use crate::net::inet::ipv4::{self, IPPROTO_TCP, IpParams, Ipv4Addr, TxOpt, pmtu};
use crate::net::inet::options::IpOptions;
use crate::net::inet::route;
use crate::net::mib::*;
use crate::net::msg::RecvMsg;
use crate::net::skb::SkBuff;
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
    /// Apply `cb.pmtu(new_mtu, ...)` (true unless `IP_PMTUDISC_DONT`).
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

/// IPv4 TCP address-family operations (Linux `ipv4_specific`).
pub struct Ipv4Specific;

/// Static singleton for native `AF_INET` TCP sockets (Linux `ipv4_specific`).
pub static IPV4_SPECIFIC: Ipv4Specific = Ipv4Specific;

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
    use crate::net::device::gso::{GSO_IPV4_MAX_SIZE_I, GSO_LEGACY_MAX_SIZE, GSO_MAX_SEGS_I};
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
/// `IPV6_MAPPED` in Commit 3.7b).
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
        let s4 = a.saddr.as_v4()?;
        let d4 = a.daddr.as_v4()?;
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
        let (Some(s4), Some(d4)) = (a.saddr.as_v4(), a.daddr.as_v4()) else {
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

#[cfg(test)]
mod tests {
    use super::*;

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
}
