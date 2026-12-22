//! ICMPv6 (RFC 4443; Linux `net/ipv6/icmp.c`).
//!
//! Handles ICMPv6 checksum verification, Echo Request/Reply, Neighbor
//! Discovery demux (`ndisc`), error generation (`icmpv6_send` with per-netns
//! token-bucket rate limiting), and error dispatch (Packet Too Big PMTU
//! learning, transport error notifications).

use alloc::boxed::Box;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicI64, AtomicU64, Ordering::Relaxed};

use crate::mm::alloc::page_alloc::Gfp;
use crate::net::NetNamespace;
use crate::net::csum::{csum, csum_view, finish};
use crate::net::device::NetDevice;
use crate::net::inet6::ipv6::{
    self, IPV6_HLEN, IPV6_MIN_MTU, Ipv6Addr, Ipv6Hdr, NEXTHDR_ICMP, pseudo_header_checksum,
};
use crate::net::inet6::route::{Flowi6, ip6_route_output};
use crate::net::mib::*;
use crate::net::skb::SkBuff;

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

    pub const EXC_HOPLIMIT: u8 = 0;
    #[expect(dead_code, reason = "Linux uapi constant")]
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
    pub fn data_u32(&self) -> u32 {
        u32::from_be_bytes(self.icmp6_data)
    }
}

/// Per-namespace ICMPv6 outbound error rate limiter (lockless atomics).
pub struct Icmpv6Rate {
    last_ms: AtomicU64,
    tokens: AtomicI64,
}

impl Default for Icmpv6Rate {
    fn default() -> Self {
        Self {
            last_ms: AtomicU64::new(0),
            tokens: AtomicI64::new(100),
        }
    }
}

impl Icmpv6Rate {
    fn allow(&self) -> bool {
        let now = crate::time::monotonic_ns() / 1_000_000;
        let prev = self.last_ms.swap(now, Relaxed);
        let refill = now.saturating_sub(prev) as i64; // 1000/s burst 100
        let cur = (self.tokens.load(Relaxed) + refill).min(100);
        if cur <= 0 {
            return false;
        }
        self.tokens.store(cur - 1, Relaxed);
        true
    }
}

/// Decoded ICMPv6 error passed to upper-layer error handlers.
#[derive(Clone, Copy, Debug)]
pub struct Icmp6Err {
    pub ty: u8,
    pub code: u8,
    pub info: u32,
    pub offender: Ipv6Addr,
    pub inner_src: Ipv6Addr,
    pub inner_dst: Ipv6Addr,
    pub inner_sport: u16,
    pub inner_dport: u16,
    /// Quoted TCP sequence number (bytes 4..8 of inner transport header; 0 if short).
    pub inner_seq: u32,
    pub errno: u32,
}

/// Map an ICMPv6 error `(type, code)` to Linux positive errno (`icmpv6_err_convert`).
pub fn err_to_errno(t: u8, c: u8) -> (u32, bool) {
    match t {
        ty::DEST_UNREACH => match c {
            code::NOROUTE => (113, false),       // EHOSTUNREACH
            code::ADM_PROHIBITED => (13, true),  // EACCES
            code::NOT_NEIGHBOUR => (113, false), // EHOSTUNREACH
            code::ADDR_UNREACH => (113, false),  // EHOSTUNREACH
            code::PORT_UNREACH => (111, true),   // ECONNREFUSED
            _ => (113, false),
        },
        ty::PKT_TOOBIG => (90, true), // EMSGSIZE
        ty::TIME_EXCEED => (113, false),
        ty::PARAMPROB => (71, true), // EPROTO
        _ => (113, false),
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
            crate::net::inet6::ping6::ping6_rcv(&net, &skb);
        }
        ty::ROUTER_SOLICITATION
        | ty::ROUTER_ADVERTISEMENT
        | ty::NEIGHBOR_SOLICITATION
        | ty::NEIGHBOR_ADVERTISEMENT
        | ty::REDIRECT => {
            crate::net::inet6::ndisc::ndisc_rcv(&net, &dev, saddr, daddr, hop_limit, hdr, skb);
        }
        ty::DEST_UNREACH | ty::PKT_TOOBIG | ty::TIME_EXCEED | ty::PARAMPROB => {
            handle_error(&net, &dev, saddr, hdr, &skb);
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
    let _ = ipv6::ip6_output(net, &rt, reply, NEXTHDR_ICMP, rt.hoplimit, 0, 0);
}

fn handle_error(
    net: &NetNamespace,
    in_dev: &Arc<NetDevice>,
    offender: Ipv6Addr,
    hdr: Icmp6Hdr,
    skb: &SkBuff,
) {
    // Quoted IPv6 packet starts immediately after the 8-byte ICMPv6 header.
    let quoted_len = skb.len().saturating_sub(ICMPV6_HLEN);
    if quoted_len < IPV6_HLEN {
        return;
    }
    let mut inner_buf = [0u8; IPV6_HLEN + 8];
    let take = quoted_len.min(inner_buf.len());
    if !skb.view().copy_bits(ICMPV6_HLEN, &mut inner_buf[..take]) {
        return;
    }
    let Some(ih) = <Ipv6Hdr as crate::util::pod::FromBytes>::ref_from(&inner_buf[..IPV6_HLEN])
    else {
        return;
    };
    let inner_dst = ih.dst();
    let inner_src = ih.src();
    let inner_proto = ih.nexthdr;
    let info = hdr.data_u32();

    // RFC 8201: learn reduced PMTU on Packet Too Big.
    if hdr.icmp6_type == ty::PKT_TOOBIG {
        let mtu = info.max(IPV6_MIN_MTU);
        net.pmtu6.update(net, inner_dst, in_dev.ifindex(), mtu);
    }

    let (sport, dport) = if take >= IPV6_HLEN + 4 {
        (
            u16::from_be_bytes([inner_buf[IPV6_HLEN], inner_buf[IPV6_HLEN + 1]]),
            u16::from_be_bytes([inner_buf[IPV6_HLEN + 2], inner_buf[IPV6_HLEN + 3]]),
        )
    } else {
        (0, 0)
    };
    let inner_seq = if take >= IPV6_HLEN + 8 {
        u32::from_be_bytes([
            inner_buf[IPV6_HLEN + 4],
            inner_buf[IPV6_HLEN + 5],
            inner_buf[IPV6_HLEN + 6],
            inner_buf[IPV6_HLEN + 7],
        ])
    } else {
        0
    };
    let (errno, _) = err_to_errno(hdr.icmp6_type, hdr.icmp6_code);
    let err = Icmp6Err {
        ty: hdr.icmp6_type,
        code: hdr.icmp6_code,
        info,
        offender,
        inner_src,
        inner_dst,
        inner_sport: sport,
        inner_dport: dport,
        inner_seq,
        errno,
    };
    match inner_proto {
        crate::net::inet6::ipv6::NEXTHDR_TCP => crate::net::inet6::tcp6::tcp6_err(net, &err),
        crate::net::inet6::ipv6::NEXTHDR_UDP => crate::net::inet6::udp6::udp6_err(net, &err),
        _ => {}
    }
}

/// Arguments for [`icmpv6_send`].
pub struct Icmp6Send<'a> {
    pub orig_saddr: Ipv6Addr,
    pub orig_daddr: Ipv6Addr,
    pub orig_nexthdr: u8,
    pub orig_pkt: &'a [u8],
    pub err_type: u8,
    pub err_code: u8,
    pub info: u32,
}

/// Send an ICMPv6 error message in response to `req.orig_pkt` (starting at
/// the offending IPv6 header), adhering to RFC 4443 section 2.4 rate-limiting
/// and anti-amplification rules.
pub fn icmpv6_send(net: &NetNamespace, in_dev: &Arc<NetDevice>, req: &Icmp6Send<'_>) {
    let orig_saddr = req.orig_saddr;
    let orig_daddr = req.orig_daddr;
    let orig_nexthdr = req.orig_nexthdr;
    let orig_pkt = req.orig_pkt;
    let err_type = req.err_type;
    let err_code = req.err_code;
    let info = req.info;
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
        && orig_pkt.len() > IPV6_HLEN
        && orig_pkt[IPV6_HLEN] <= ty::ERRMSG_MAX
    {
        return;
    }
    if !net.icmp6.allow() {
        net.mib.icmp6.inc(ICMP6_MIB_RATELIMITHOST);
        return;
    }

    let max_quote = (IPV6_MIN_MTU as usize).saturating_sub(IPV6_HLEN + ICMPV6_HLEN);
    let quote_len = orig_pkt.len().min(max_quote);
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
    let Some(mut skb) = SkBuff::alloc_tx(total, Gfp::ATOMIC) else {
        return;
    };
    let Some(buf) = skb.put(total) else {
        return;
    };
    buf[0] = err_type;
    buf[1] = err_code;
    buf[2] = 0;
    buf[3] = 0;
    buf[4..8].copy_from_slice(&info.to_be_bytes());
    buf[8..].copy_from_slice(&orig_pkt[..quote_len]);

    let init = pseudo_header_checksum(rt.saddr, orig_saddr, NEXTHDR_ICMP, total as u32);
    let ck = finish(init, csum(buf));
    buf[2..4].copy_from_slice(&ck.to_be_bytes());

    net.mib.icmp6_out_count(err_type);
    let _ = ipv6::ip6_output(net, &rt, skb, NEXTHDR_ICMP, rt.hoplimit, 0, 0);
}
