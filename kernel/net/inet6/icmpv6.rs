//! ICMPv6 (RFC 4443; Linux `net/ipv6/icmp.c`).
//!
//! Handles ICMPv6 checksum verification, Echo Request/Reply, Neighbor
//! Discovery demux (`ndisc`), error generation (`icmpv6_send` with per-netns
//! token-bucket rate limiting), and error dispatch (Packet Too Big PMTU
//! learning, transport error notifications).

use alloc::boxed::Box;
use alloc::sync::Arc;
use core::sync::atomic::Ordering::Relaxed;

use crate::mm::alloc::page_alloc::Gfp;
use crate::net::NetNamespace;
use crate::net::core::csum::{csum, csum_view, finish};
use crate::net::core::device::NetDevice;
use crate::net::core::skb::SkBuff;
use crate::net::core::sock::Sock;
use crate::net::inet::raw;
use crate::net::inet6::ipv6::{
    self, IPV6_HLEN, IPV6_MIN_MTU, Ipv6Addr, Ipv6Hdr, NEXTHDR_ICMP, pseudo_header_checksum,
};
use crate::net::inet6::route::{Flowi6, Rt6Info, ip6_route_output, ip6_update_pmtu};
use crate::net::mib::*;
use crate::net::uapi::IpAddr;
use crate::util::error::KernelError;

/// Size of an ICMPv6 header (`type`, `code`, `checksum`, 4-byte body word).
pub const ICMPV6_HLEN: usize = 8;

/// ICMPv6 message types (RFC 4443, RFC 4861; Linux `include/uapi/linux/icmpv6.h`).
pub mod ty {
    pub const DEST_UNREACH: u8 = 1;
    pub const PKT_TOOBIG: u8 = 2;
    pub const TIME_EXCEED: u8 = 3;
    pub const PARAMPROB: u8 = 4;
    pub const ERRMSG_MAX: u8 = 127;

    pub const ECHO_REQUEST: u8 = 128;
    pub const ECHO_REPLY: u8 = 129;

    pub const ROUTER_SOLICITATION: u8 = 133;
    pub const ROUTER_ADVERTISEMENT: u8 = 134;
    pub const NEIGHBOR_SOLICITATION: u8 = 135;
    pub const NEIGHBOR_ADVERTISEMENT: u8 = 136;
    pub const REDIRECT: u8 = 137;
}

/// ICMPv6 codes (RFC 4443).
pub mod code {
    pub const NOROUTE: u8 = 0;
    pub const ADM_PROHIBITED: u8 = 1;
    pub const NOT_NEIGHBOUR: u8 = 2;
    pub const ADDR_UNREACH: u8 = 3;
    pub const PORT_UNREACH: u8 = 4;
    pub const POLICY_FAIL: u8 = 5;
    pub const REJECT_ROUTE: u8 = 6;

    pub const EXC_HOPLIMIT: u8 = 0;
    pub const EXC_FRAGTIME: u8 = 1;

    pub const HDR_FIELD: u8 = 0;
    pub const UNK_NEXTHDR: u8 = 1;
    pub const UNK_OPTION: u8 = 2;
}

/// Packed 8-byte ICMPv6 header (`struct icmp6hdr`).
#[repr(C, packed)]
#[derive(Clone, Copy)]
pub struct Icmp6Hdr {
    pub icmp6_type: u8,
    pub icmp6_code: u8,
    pub icmp6_cksum: [u8; 2],
    pub icmp6_data: [u8; 4],
}
crate::pod!(Icmp6Hdr {
    icmp6_type,
    icmp6_code,
    icmp6_cksum,
    icmp6_data
});

impl Icmp6Hdr {
    fn data_u32(&self) -> u32 {
        u32::from_be_bytes(self.icmp6_data)
    }
}

/// Whether ICMPv6 type `ty` is exempt from rate limiting (Linux
/// `icmpv6_mask_allow` with default ratemask `0-1,3-127`: informational
/// messages and Packet Too Big are never rate-limited so PMTU discovery works).
fn icmpv6_mask_allow(ty: u8) -> bool {
    ty > ty::ERRMSG_MAX || ty == ty::PKT_TOOBIG
}

/// Global ICMPv6 rate check (Linux `icmpv6_global_allow`): `None` if global
/// credit denies `ty` (counted on `ICMP_MIB_RATELIMITGLOBAL`, matching Linux
/// `net/ipv6/icmp.c`), else `Some(apply)` indicating whether `icmpv6_xrlim_allow`
/// must enforce per-peer limits and consume global credit.
fn icmpv6_global_allow(net: &NetNamespace, ty: u8, now: u64) -> Option<bool> {
    if icmpv6_mask_allow(ty) {
        return Some(false);
    }
    if net.icmp.global_allow(net, now) {
        return Some(true);
    }
    net.mib.icmp.inc(ICMP_MIB_RATELIMITGLOBAL);
    None
}

/// Per-destination ICMPv6 rate check (Linux `icmpv6_xrlim_allow`): uses
/// `net.ipv6.icmp.ratelimit` and the shared `net.peers` table (loopback and
/// `timeout == 0` are unlimited), then spends global credit.
fn icmpv6_xrlim_allow(
    net: &NetNamespace,
    rt: &Rt6Info,
    daddr: Ipv6Addr,
    now: u64,
    apply: bool,
) -> bool {
    if !apply {
        return true;
    }
    let timeout = net.sysctl.icmp6_ratelimit.load(Relaxed).max(0) as u64;
    if timeout != 0
        && !rt.dev.is_loopback()
        && net
            .peers
            .get(IpAddr::V6(daddr))
            .is_some_and(|p| !p.xrlim_allow(now, timeout))
    {
        net.mib.icmp6.inc(ICMP6_MIB_RATELIMITHOST);
        return false;
    }
    net.icmp.consume();
    true
}

/// An ICMPv6 error as the protocols' error handlers get it (Linux
/// icmpv6_notify and the skb it hands them)
#[derive(Clone, Copy, Debug)]
pub struct Icmp6Err<'a> {
    pub ty: u8,
    pub code: u8,
    pub info: u32,
    pub ifindex: u32,
    pub offender: Ipv6Addr,
    /// Whom the error was sent to: an address of ours
    pub to: Ipv6Addr,
    /// The error packet's own hop limit and traffic class, what a
    /// reader of the error queue is told of (Linux ipv6_recv_error)
    pub hop_limit: u8,
    pub tclass: u8,
    /// The quoted offending packet, IPv6 header first
    pub inner: &'a [u8],
    /// Where in `inner` its transport header starts, past the
    /// extension headers; at least 8 bytes follow
    pub l4_off: usize,
    /// That header's protocol
    pub proto: u8,
    pub inner_src: Ipv6Addr,
    pub inner_dst: Ipv6Addr,
    pub inner_sport: u16,
    pub inner_dport: u16,
    /// Quoted TCP sequence number (bytes 4..8 of inner transport header; 0 if short).
    pub inner_seq: u32,
    /// What [`err_convert`] makes of `ty` and `code`
    pub err: KernelError,
    pub fatal: bool,
}

impl Icmp6Err<'_> {
    /// Path MTU discovery's message
    pub fn toobig(&self) -> bool {
        self.ty == ty::PKT_TOOBIG
    }

    /// Learn the path MTU a packet too big names, for the route the
    /// offending packet takes out of `oif` with `mark` (Linux
    /// ip6_update_pmtu). Who learns it is the quoted protocol's to
    /// say: icmpv6_rcv itself learns nothing.
    pub fn update_pmtu(&self, net: &NetNamespace, oif: u32, mark: u32) {
        let fl = Flowi6 {
            saddr: self.inner_src,
            daddr: self.inner_dst,
            oif,
            mark,
            ..Flowi6::default()
        };
        ip6_update_pmtu(net, &fl, self.info);
    }

    /// The same for a socket's packet: by its device and mark (Linux
    /// ip6_sk_update_pmtu)
    pub fn sk_update_pmtu(&self, sk: &Sock) {
        self.update_pmtu(&sk.net, sk.bound_dev_if(), sk.mark.load(Relaxed));
    }

    /// The offending packet's transport header and data, as far as
    /// quoted
    pub fn l4(&self) -> &[u8] {
        &self.inner[self.l4_off..]
    }
}

/// The errno of an ICMPv6 error and whether it is fatal (Linux
/// icmpv6_err_convert and its tab_unreach)
pub fn err_convert(t: u8, c: u8) -> (KernelError, bool) {
    use KernelError as E;
    match t {
        ty::DEST_UNREACH => match c {
            code::NOROUTE => (E::NetworkUnreachable, false),
            code::ADM_PROHIBITED => (E::PermissionDenied, true),
            code::NOT_NEIGHBOUR | code::ADDR_UNREACH => (E::HostUnreachable, false),
            code::PORT_UNREACH => (E::ConnectionRefused, true),
            code::POLICY_FAIL | code::REJECT_ROUTE => (E::PermissionDenied, true),
            _ => (E::ProtocolError, true),
        },
        ty::PKT_TOOBIG => (E::MessageTooLong, false),
        ty::PARAMPROB => (E::ProtocolError, true),
        ty::TIME_EXCEED => (E::HostUnreachable, false),
        _ => (E::ProtocolError, false),
    }
}

/// Process a locally delivered ICMPv6 packet (`skb` starts at the ICMPv6 header,
/// with `NetMeta::V6` and `dev` populated by `ipv6_rcv`).
pub fn icmpv6_rcv(mut skb: Box<SkBuff>) {
    let (Some(dev), Some(v6)) = (skb.dev.clone(), skb.v6().copied()) else {
        return;
    };
    let Some(net) = dev.net() else {
        return;
    };
    let (saddr, daddr, hop_limit) = (v6.saddr, v6.daddr, v6.hop_limit);
    net.mib.icmp6.inc(ICMP6_MIB_INMSGS);
    if skb.len() < ICMPV6_HLEN || !skb.may_pull(ICMPV6_HLEN) {
        net.mib.icmp6.inc(ICMP6_MIB_INERRORS);
        return;
    }

    // Verify mandatory ICMPv6 checksum over pseudo-header + ICMPv6 message.
    if !skb.csum_unnecessary() {
        let init = pseudo_header_checksum(saddr, daddr, NEXTHDR_ICMP, skb.len() as u32);
        if finish(init, csum_view(skb.view())) != 0 {
            net.mib.icmp6.inc(ICMP6_MIB_CSUMERRORS);
            net.mib.icmp6.inc(ICMP6_MIB_INERRORS);
            return;
        }
    }

    let Some(hdr) = <Icmp6Hdr as crate::util::pod::FromBytes>::ref_from(skb.head()).copied() else {
        net.mib.icmp6.inc(ICMP6_MIB_INERRORS);
        return;
    };
    net.mib.icmp6msg_in(hdr.icmp6_type);

    match hdr.icmp6_type {
        ty::ECHO_REQUEST => {
            if !saddr.is_multicast() && !saddr.is_unspecified() {
                send_echo_reply(&net, &dev, saddr, daddr, &skb);
            }
        }
        ty::ECHO_REPLY => {
            crate::net::inet::ping::ping6_rcv(&net, &skb);
        }
        ty::ROUTER_SOLICITATION
        | ty::ROUTER_ADVERTISEMENT
        | ty::NEIGHBOR_SOLICITATION
        | ty::NEIGHBOR_ADVERTISEMENT
        | ty::REDIRECT => {
            crate::net::inet6::ndisc::ndisc_rcv(&net, &dev, saddr, daddr, hop_limit, hdr, skb);
        }
        ty::DEST_UNREACH | ty::PKT_TOOBIG | ty::TIME_EXCEED | ty::PARAMPROB => {
            // The quoted packet is read in one piece
            if skb.linearize() {
                handle_error(&net, &dev, &v6, hdr, &skb.data()[ICMPV6_HLEN..]);
            } else {
                net.mib.icmp6.inc(ICMP6_MIB_INERRORS);
            }
        }
        _ => {}
    }
}

fn send_echo_reply(
    net: &NetNamespace,
    in_dev: &Arc<NetDevice>,
    peer: Ipv6Addr,
    our_dst: Ipv6Addr,
    req: &SkBuff,
) {
    let len = req.len();
    let Some(mut reply) = SkBuff::alloc_tx(len, Gfp::ATOMIC) else {
        return;
    };
    let Some(buf) = reply.put(len) else {
        return;
    };
    if !req.view().copy_bits(0, buf) {
        return;
    }
    buf[0] = ty::ECHO_REPLY;
    buf[1] = 0;
    buf[2] = 0;
    buf[3] = 0;

    let saddr = if our_dst.is_multicast() {
        Ipv6Addr::UNSPECIFIED
    } else {
        our_dst
    };
    let oif = if peer.needs_scope_id() {
        in_dev.ifindex()
    } else {
        0
    };
    let fl = Flowi6 {
        saddr,
        daddr: peer,
        oif,
        proto: NEXTHDR_ICMP,
        ..Flowi6::default()
    };
    let Ok(rt) = ip6_route_output(net, &fl) else {
        return;
    };
    if rt.saddr.is_unspecified() {
        return;
    }
    let init = pseudo_header_checksum(rt.saddr, peer, NEXTHDR_ICMP, len as u32);
    let ck = finish(init, csum(reply.head()));
    if let Some(h) = reply.head_mut() {
        h[2..4].copy_from_slice(&ck.to_be_bytes());
    }
    net.mib.icmp6_out_count(ty::ECHO_REPLY);
    let _ = ipv6::ip6_output(
        net,
        &rt,
        reply,
        ipv6::Ip6Tx {
            nexthdr: NEXTHDR_ICMP,
            hop_limit: rt.hoplimit,
            tclass: 0,
            flow_label: 0,
            mc_loop: false,
        },
    );
}

/// Hand an ICMPv6 error to the protocol of the packet it quotes
/// (Linux icmpv6_notify). `quote` starts at that packet's IPv6 header.
fn handle_error(
    net: &NetNamespace,
    in_dev: &Arc<NetDevice>,
    outer: &crate::net::core::skb::Ip6Meta,
    hdr: Icmp6Hdr,
    quote: &[u8],
) {
    let Some((ih, l4_off, proto)) = quoted(quote) else {
        net.mib.icmp6.inc(ICMP6_MIB_INERRORS);
        return;
    };
    let l4 = &quote[l4_off..];
    let info = hdr.data_u32();

    let (err, fatal) = err_convert(hdr.icmp6_type, hdr.icmp6_code);
    let e = Icmp6Err {
        ty: hdr.icmp6_type,
        code: hdr.icmp6_code,
        info,
        ifindex: in_dev.ifindex(),
        offender: outer.saddr,
        to: outer.daddr,
        hop_limit: outer.hop_limit,
        tclass: outer.tclass,
        inner: quote,
        l4_off,
        proto,
        inner_src: ih.src(),
        inner_dst: ih.dst(),
        inner_sport: u16::from_be_bytes([l4[0], l4[1]]),
        inner_dport: u16::from_be_bytes([l4[2], l4[3]]),
        inner_seq: u32::from_be_bytes([l4[4], l4[5], l4[6], l4[7]]),
        err,
        fatal,
    };
    match proto {
        ipv6::NEXTHDR_TCP => crate::net::tcp::tcp6_err(net, &e),
        ipv6::NEXTHDR_UDP => crate::net::udp::udp6_err(net, &e),
        NEXTHDR_ICMP => icmpv6_err(net, &e),
        _ => {}
    }
    // Whatever the protocol, its raw sockets hear of it too
    raw::raw6_err(net, &e);
}

/// The packet an error quotes: its IPv6 header, where its transport
/// header starts and that header's protocol (Linux icmpv6_notify).
/// None if the transport header has not its first 8 bytes, which hold
/// the ports and sequence number or an ICMPv6 header, or if the packet
/// is of no protocol (IPPROTO_RAW).
fn quoted(quote: &[u8]) -> Option<(&Ipv6Hdr, usize, u8)> {
    let ih = <Ipv6Hdr as crate::util::pod::FromBytes>::ref_from(quote.get(..IPV6_HLEN)?)?;
    let (l4_off, proto) = ipv6::skip_exthdr(quote, IPV6_HLEN, ih.nexthdr)?;
    quote.get(l4_off..)?.first_chunk::<8>()?;
    (proto != crate::net::uapi::IPPROTO_RAW).then_some((ih, l4_off, proto))
}

/// An ICMPv6 error about an ICMPv6 message of ours (Linux icmpv6_err):
/// one about an echo request is its ping socket's
fn icmpv6_err(net: &NetNamespace, e: &Icmp6Err<'_>) {
    // No socket is asked: the echo may be the kernel's own
    if e.toobig() {
        e.update_pmtu(net, e.ifindex, 0);
    }
    crate::net::inet::ping::ping6_err(net, e);
}

/// Send an ICMPv6 error message in response to `skb` (Linux `icmp6_send`),
/// adhering to RFC 4443 section 2.4 rate-limiting and anti-amplification rules.
/// Reads the offending packet starting at its IPv6 network header directly
/// from `skb` without intermediate heap copies.
pub fn icmpv6_send(
    net: &NetNamespace,
    in_dev: &Arc<NetDevice>,
    skb: &SkBuff,
    err_type: u8,
    err_code: u8,
    info: u32,
) {
    let pkt = skb.network_view().unwrap_or_else(|| skb.view());
    let Some(hdr_bytes) = pkt.bytes::<IPV6_HLEN>(0) else {
        return;
    };
    let Some(hdr) = <Ipv6Hdr as crate::util::pod::FromBytes>::ref_from(&hdr_bytes) else {
        return;
    };
    let orig_saddr = hdr.src();
    let orig_daddr = hdr.dst();
    let orig_nexthdr = hdr.nexthdr;
    // RFC 4443 2.4(e): never reply to unspecified/multicast source, or to an
    // ICMPv6 error message, or to multicast dst (except Packet Too Big / ParamProb code 2).
    if orig_saddr.is_unspecified() || orig_saddr.is_multicast() {
        return;
    }
    if orig_daddr.is_multicast()
        && !(err_type == ty::PKT_TOOBIG
            || (err_type == ty::PARAMPROB && err_code == code::UNK_OPTION))
    {
        return;
    }
    if orig_nexthdr == NEXTHDR_ICMP
        && let Some([inner_type]) = pkt.bytes::<1>(IPV6_HLEN)
        && inner_type <= ty::ERRMSG_MAX
    {
        return;
    }
    let now = crate::time::monotonic_ms();
    let apply = if in_dev.is_loopback() {
        false
    } else {
        let Some(apply) = icmpv6_global_allow(net, err_type, now) else {
            return;
        };
        apply
    };

    let max_quote = (IPV6_MIN_MTU as usize).saturating_sub(IPV6_HLEN + ICMPV6_HLEN);
    let quote_len = pkt.len().min(max_quote);
    let total = ICMPV6_HLEN + quote_len;

    let oif = if orig_saddr.needs_scope_id() {
        in_dev.ifindex()
    } else {
        0
    };
    // Linux net/ipv6/icmp.c: only reuse orig_daddr as source if it is actually
    // a local address on this host (never spoof remote destinations on forwarded packets).
    let local_src = !orig_daddr.is_multicast()
        && crate::net::inet6::ifaddr::ipv6_chk_addr(net, orig_daddr, Some(in_dev), false);
    let fl = Flowi6 {
        saddr: if local_src {
            orig_daddr
        } else {
            Ipv6Addr::UNSPECIFIED
        },
        daddr: orig_saddr,
        oif,
        proto: NEXTHDR_ICMP,
        ..Flowi6::default()
    };
    let Ok(rt) = ip6_route_output(net, &fl) else {
        return;
    };
    if rt.saddr.is_unspecified() {
        return;
    }
    if !icmpv6_xrlim_allow(net, &rt, orig_saddr, now, apply) {
        return;
    }
    let Some(mut out) = SkBuff::alloc_tx(total, Gfp::ATOMIC) else {
        return;
    };
    let Some(buf) = out.put(total) else {
        return;
    };
    buf[0] = err_type;
    buf[1] = err_code;
    buf[2] = 0;
    buf[3] = 0;
    buf[4..8].copy_from_slice(&info.to_be_bytes());
    if !pkt.copy_bits(0, &mut buf[ICMPV6_HLEN..]) {
        return;
    }

    let init = pseudo_header_checksum(rt.saddr, orig_saddr, NEXTHDR_ICMP, total as u32);
    let ck = finish(init, csum(buf));
    buf[2..4].copy_from_slice(&ck.to_be_bytes());

    net.mib.icmp6_out_count(err_type);
    let _ = ipv6::ip6_output(
        net,
        &rt,
        out,
        ipv6::Ip6Tx {
            nexthdr: NEXTHDR_ICMP,
            hop_limit: rt.hoplimit,
            tclass: 0,
            flow_label: 0,
            mc_loop: false,
        },
    );
}

/// Send an ICMPv6 Destination Unreachable / Port Unreachable error about `skb`
/// (Linux `icmp6_send(skb, ICMPV6_DEST_UNREACH, ICMPV6_PORT_UNREACH, 0)`).
pub fn port_unreach6(net: &NetNamespace, skb: &SkBuff) {
    if let Some(dev) = skb.dev.as_ref()
        && skb.network_view().is_some()
    {
        icmpv6_send(net, dev, skb, ty::DEST_UNREACH, code::PORT_UNREACH, 0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Linux icmpv6_err_convert with tab_unreach, row by row
    #[test]
    fn err_convert_table() {
        use KernelError as E;
        let unreach = [
            (E::NetworkUnreachable, false),
            (E::PermissionDenied, true),
            (E::HostUnreachable, false),
            (E::HostUnreachable, false),
            (E::ConnectionRefused, true),
            (E::PermissionDenied, true),
            (E::PermissionDenied, true),
        ];
        for (c, want) in (0u8..).zip(unreach) {
            assert_eq!(err_convert(ty::DEST_UNREACH, c), want, "code {c}");
        }
        // A code past the table keeps the defaults of its type
        for c in [7, 8, 255] {
            assert_eq!(err_convert(ty::DEST_UNREACH, c), (E::ProtocolError, true));
        }
        for c in [0, 1, 9] {
            assert_eq!(err_convert(ty::PKT_TOOBIG, c), (E::MessageTooLong, false));
            assert_eq!(err_convert(ty::PARAMPROB, c), (E::ProtocolError, true));
            assert_eq!(err_convert(ty::TIME_EXCEED, c), (E::HostUnreachable, false));
        }
        // Not an error the table knows
        assert_eq!(err_convert(ty::REDIRECT, 0), (E::ProtocolError, false));
        assert_eq!(err_convert(100, 0), (E::ProtocolError, false));
    }

    #[test]
    fn rate_limit_shared_global_and_per_peer() {
        crate::net::core::netns::net_ns_init();
        let net = NetNamespace::create(crate::ns::init_user_ns()).unwrap();
        let dev =
            crate::net::vdev::new_dummy(alloc::string::String::from("dum0"), [0x02, 0, 0, 0, 0, 1])
                .unwrap();
        let peer = Ipv6Addr::from_segments([0x2001, 0xdb8, 0, 0, 0, 0, 0, 9]);
        let rt = Rt6Info {
            dev,
            gateway: None,
            saddr: Ipv6Addr::from_segments([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1]),
            daddr: peer,
            rtype: crate::net::uapi::RouteType::Unicast,
            table: 254,
            mtu: IPV6_MIN_MTU,
            hoplimit: 64,
            fi: None,
        };

        // Packet Too Big and informational messages bypass rate limiting.
        assert!(icmpv6_mask_allow(ty::PKT_TOOBIG));
        assert!(icmpv6_mask_allow(ty::ECHO_REPLY));
        assert!(!icmpv6_mask_allow(ty::DEST_UNREACH));
        assert_eq!(
            icmpv6_global_allow(&net, ty::PKT_TOOBIG, 100_000),
            Some(false)
        );

        // Per-peer burst (6) then host rate-limit counted on ICMP6_MIB_RATELIMITHOST.
        let allowed = (0..10)
            .filter(|_| icmpv6_xrlim_allow(&net, &rt, peer, 100_000, true))
            .count();
        assert_eq!(allowed, 6);
        assert_eq!(net.mib.icmp6.fold(ICMP6_MIB_RATELIMITHOST), 4);

        // Setting net.ipv6.icmp.ratelimit = 0 disables per-peer limiting.
        net.sysctl.icmp6_ratelimit.store(0, Relaxed);
        assert!(icmpv6_xrlim_allow(&net, &rt, peer, 100_000, true));

        // Global rate limit = 0 denies errors and counts ICMP_MIB_RATELIMITGLOBAL.
        net.sysctl.icmp_msgs_per_sec.store(0, Relaxed);
        net.sysctl.icmp_msgs_burst.store(0, Relaxed);
        assert_eq!(icmpv6_global_allow(&net, ty::DEST_UNREACH, 100_000), None);
        assert_eq!(net.mib.icmp.fold(ICMP_MIB_RATELIMITGLOBAL), 1);
    }
}
