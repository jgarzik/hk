//! IPv4 forwarding (Linux net/ipv4/ip_forward.c, and route.c's
//! ip_error and ip_rt_send_redirect)
//!
//! A packet for another host arrives here with its input route. Its TTL
//! goes down, options get our address, and it leaves by the route; what
//! cannot go on is answered with an ICMP error to its sender. Both the
//! redirects and the unreachables a host is sent are limited by its
//! `InetPeer`.
//!
//! Locking: none; thread context (softnet).

use alloc::boxed::Box;

use crate::mm::alloc::page_alloc::Gfp;
use crate::net::NetNamespace;
use crate::net::core::gso;
use crate::net::core::skb::SkBuff;
use crate::net::ethernet::PktType;
use crate::net::inet::devconf::{self, ci};
use crate::net::inet::icmp::{self, Offender, code, icmp_type};
use crate::net::inet::ipv4::{self, Ipv4Addr, ip_checksum};
use crate::net::inet::options;
use crate::net::inet::peer::RedirectLimit;
use crate::net::inet::route::{self, Rtable};
use crate::net::mib::*;
use crate::util::error::KernelError;
use crate::util::kalloc::try_arc_gfp;

const IP_DF: u8 = 0x40;

/// Answer the packet `skb` (its data from the IP header) with an ICMP
/// error
fn answer(net: &NetNamespace, skb: &mut SkBuff, ty: u8, code: u8, rest: [u8; 4]) {
    skb.mark_network_header();
    if let Some(o) = Offender::of(skb) {
        icmp::icmp_send(net, &o, ty, code, rest);
    }
}

/// The header's source address
fn source(skb: &SkBuff) -> Ipv4Addr {
    let h = skb.head();
    Ipv4Addr::from_be_bytes([h[12], h[13], h[14], h[15]])
}

/// The MTU a packet passing through is held to (Linux
/// ip_dst_mtu_maybe_forward): the device's. A path MTU learned from
/// ICMP, which anyone off the path can forge, counts only with
/// ip_forward_use_pmtu.
fn forward_mtu(net: &NetNamespace, rt: &Rtable) -> u32 {
    if net.sysctl.ip_fwd_use_pmtu() {
        rt.mtu
    } else {
        route::dev_mtu(&rt.dev)
    }
}

/// `skb` may not be fragmented and does not fit `mtu` (Linux
/// ip_exceeds_mtu): a GSO skb is judged by the packets it stands for
fn exceeds_mtu(skb: &mut SkBuff, mtu: usize) -> bool {
    skb.len() > mtu
        && skb.head()[6] & IP_DF != 0
        && !(skb.gso.is_gso() && gso::validate_network_len(skb, 0, mtu))
}

/// Pass `skb` on along `rt` (Linux ip_forward); `redirect`: its sender
/// has a better way
pub fn ip_forward(net: &NetNamespace, mut skb: Box<SkBuff>, rt: &Rtable, redirect: bool) {
    if skb.pkt_type != PktType::Host {
        return;
    }
    let ip = &net.mib.ip;
    // RFC 1812 5.3.1: the TTL first
    if skb.head()[8] <= 1 {
        ip.inc(IPSTATS_MIB_INHDRERRORS);
        return answer(
            net,
            &mut skb,
            icmp_type::TIME_EXCEEDED,
            code::EXC_TTL,
            [0; 4],
        );
    }
    if skb.v4().is_some_and(|m| m.opt.is_strictroute) && rt.gateway.is_some() {
        // A strict source route names every router
        return answer(
            net,
            &mut skb,
            icmp_type::DEST_UNREACH,
            code::SR_FAILED,
            [0; 4],
        );
    }
    ip.inc(IPSTATS_MIB_OUTFORWDATAGRAMS);
    let mtu = forward_mtu(net, rt);
    if exceeds_mtu(&mut skb, mtu as usize) {
        ip.inc(IPSTATS_MIB_FRAGFAILS);
        let (ty, code) = (icmp_type::DEST_UNREACH, code::FRAG_NEEDED);
        return answer(net, &mut skb, ty, code, mtu.to_be_bytes());
    }
    // Linux skb_cow: dropped without memory, and not counted
    let Some(h) = ipv4::cow_hdr(&mut skb) else {
        return;
    };
    decrease_ttl(h);
    if redirect && skb.v4().is_none_or(|m| m.opt.srr == 0) {
        send_redirect(net, &mut skb, rt);
    }
    if net.sysctl.ip_fwd_update_priority() {
        skb.priority = crate::net::inet::af_inet::rt_tos2priority(skb.head()[1]);
    }
    if skb.v4().is_some_and(|m| m.opt.optlen != 0) && !forward_options(net, &mut skb, rt) {
        return;
    }
    // Linux skb_clear_tstamp
    skb.tstamp = 0;
    skb.v4_or_init().forwarded = true;
    if rt.dev.is_loopback() {
        let Ok(dst) = try_arc_gfp(rt.hold(), Gfp::ATOMIC) else {
            return;
        };
        skb.v4_or_init().dst = Some(dst);
    }
    let in_dev = skb.dev.clone();
    let Some(skb) = crate::net::netfilter::nf_hook(
        &crate::net::netfilter::NfHookState {
            pf: crate::net::netfilter::NFPROTO_IPV4,
            hook: crate::net::netfilter::NF_INET_FORWARD,
            net,
            in_dev: in_dev.as_deref(),
            out_dev: Some(&rt.dev),
        },
        skb,
    ) else {
        return;
    };
    let src = source(&skb);
    // An error is counted where it happens (FragFails, the device's
    // drops); nobody here waits for it
    let _ = ipv4::ip_output(net, rt, skb, src, mtu as usize);
}

/// Linux ip_decrease_ttl: the checksum, a ones' complement sum, goes up
/// as the TTL goes down (RFC 1141)
fn decrease_ttl(h: &mut [u8]) {
    let c = u32::from(u16::from_be_bytes([h[10], h[11]])) + 0x0100;
    // Folded: the carry comes back in at the bottom
    let c = (c + u32::from(c >= 0xffff)) as u16;
    h[10..12].copy_from_slice(&c.to_be_bytes());
    h[8] -= 1;
}

/// Fill the packet's record route, timestamp and source route slots in
/// as it leaves by `rt` (Linux ip_forward_options); false without
/// memory for a header to write to
#[cold]
fn forward_options(net: &NetNamespace, skb: &mut SkBuff, rt: &Rtable) -> bool {
    let mut m = skb.v4().map(|v| v.opt).unwrap_or_default();
    let h = skb.head();
    let key = crate::net::inet::fib::FlowKey {
        daddr: Ipv4Addr::from_be_bytes([h[16], h[17], h[18], h[19]]),
        saddr: source(skb),
        oif: rt.dev.ifindex(),
        iif: skb.dev.as_ref().map_or(0, |d| d.ifindex()),
        tos: h[1] & 0xfc,
        mark: skb.mark,
        ..Default::default()
    };
    // Linux ip_rt_get_source of an input route
    let ours = || {
        route::prefsrc(net, &key)
            .or_else(|| {
                use crate::net::inet::ifaddr::inet_select_addr;
                use crate::net::uapi::RT_SCOPE_UNIVERSE;
                inet_select_addr(net, &rt.dev, rt.nexthop(), RT_SCOPE_UNIVERSE)
            })
            .unwrap_or_default()
    };
    let Some(h) = ipv4::cow_hdr(skb) else {
        return false;
    };
    options::forward(h, &mut m, &ours);
    if m.is_changed {
        m.is_changed = false;
        h[10..12].fill(0);
        let c = ip_checksum(h);
        h[10..12].copy_from_slice(&c.to_be_bytes());
    }
    skb.v4_or_init().opt = m;
    true
}

/// Tell the sender of a packet that goes back to its own link which
/// router to use (Linux ip_rt_send_redirect): the first few times at
/// growing intervals, then not until it has been quiet for a while.
/// Without memory for the limit nothing is sent.
#[cold]
fn send_redirect(net: &NetNamespace, skb: &mut SkBuff, rt: &Rtable) {
    let cnf = &rt.dev.in_dev().cnf;
    if !devconf::orconf(net, cnf, ci::SEND_REDIRECTS) {
        return;
    }
    let src = source(skb);
    let Some(peer) = net.peers.get(crate::net::uapi::IpAddr::V4(src)) else {
        return;
    };
    let n = match peer.redirect_allow(crate::time::monotonic_ms()) {
        RedirectLimit::Send(n) => n,
        RedirectLimit::Wait => return,
    };
    let gw = rt.nexthop();
    let (ty, code) = (icmp_type::REDIRECT, code::REDIR_HOST);
    answer(net, skb, ty, code, gw.to_be_bytes());
    if n == crate::net::inet::peer::REDIRECT_NUMBER
        && devconf::orconf(net, cnf, ci::LOG_MARTIANS)
        && crate::net::net_ratelimit()
    {
        crate::printkln!(
            "IPv4: host {}/if{} ignores redirects for {} to {}",
            src,
            skb.dev.as_ref().map_or(0, |d| d.ifindex()),
            rt.daddr,
            gw
        );
    }
}

/// A packet no route takes, `err` saying why (Linux ip_error): counted;
/// a router tells its sender
#[cold]
pub fn ip_error(net: &NetNamespace, mut skb: Box<SkBuff>, err: KernelError) {
    let Some(dev) = skb.dev.as_ref() else {
        return;
    };
    let forward = devconf::forward(dev);
    let ip = &net.mib.ip;
    let code = match err {
        KernelError::HostUnreachable => {
            if !forward {
                ip.inc(IPSTATS_MIB_INADDRERRORS);
            }
            code::HOST_UNREACH
        }
        KernelError::NetworkUnreachable => {
            ip.inc(IPSTATS_MIB_INNOROUTES);
            code::NET_UNREACH
        }
        KernelError::PermissionDenied => code::PKT_FILTERED,
        _ => return,
    };
    if !forward {
        return;
    }
    // Without memory for the peer there is no limit (Linux); icmp_send
    // has its own
    let peer = net.peers.get(crate::net::uapi::IpAddr::V4(source(&skb)));
    if peer.is_none_or(|p| p.error_allow(crate::time::monotonic_ms())) {
        answer(net, &mut skb, icmp_type::DEST_UNREACH, code, [0; 4]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The checksum stays right for every TTL, its carry and the value
    /// 0xffff included
    #[test]
    fn ttl_checksum() {
        for id in [0u16, 1, 0x7fff, 0xb3e6, 0xfffe, 0xffff] {
            let mut h = [0u8; 20];
            h[..4].copy_from_slice(&[0x45, 0, 0, 20]);
            h[4..6].copy_from_slice(&id.to_be_bytes());
            h[8] = 255;
            h[9] = 17;
            h[12..20].copy_from_slice(&[10, 0, 0, 1, 10, 0, 1, 1]);
            let c = ip_checksum(&h);
            h[10..12].copy_from_slice(&c.to_be_bytes());
            for _ in 0..255 {
                decrease_ttl(&mut h);
                assert!(ipv4::ip_check_checksum(&h), "id {id} ttl {}", h[8]);
            }
            assert_eq!(h[8], 0);
        }
    }
}
