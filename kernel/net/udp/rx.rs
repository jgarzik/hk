//! UDP receive path, ICMP/ICMPv6 error delivery, and `recvmsg` formatting
//! (Linux `net/ipv4/udp.c`, `net/ipv6/udp.c`).

use alloc::boxed::Box;
use core::sync::atomic::Ordering;

use super::table::{self, Key4, Key6};
use super::{SOL_UDP, UDP_GRO, UDP_HLEN, UdpSock, uf};
use crate::mm::alloc::page_alloc::Gfp;
use crate::net::core::csum::{csum_view, finish};
use crate::net::core::dgram;
use crate::net::core::skb::{SkBuff, SkbCb};
use crate::net::core::skb_data::View;
use crate::net::inet::af_inet::{self, RxInfo};
use crate::net::inet::ipv4::{self, Ipv4Addr, pmtu};
use crate::net::inet6::af_inet6::{self, encode_sin6, ip6f};
use crate::net::inet6::icmpv6::Icmp6Err;
use crate::net::inet6::ipv6::{self, NEXTHDR_UDP};
use crate::net::mib::*;
use crate::net::msg::RecvMsg;
use crate::net::uapi::{Family, IPPROTO_UDP};
use crate::net::{EtherType, NetNamespace};
use crate::util::error::KernelError;

impl UdpSock {
    /// Copy datagram `skb` from offset `off` (Linux `udp_recvmsg` /
    /// `udpv6_recvmsg`): data (`MSG_TRUNC` when cut), source address
    /// (`sockaddr_in` for `AF_INET`, `sockaddr_in6` with `::ffff:a.b.c.d` for
    /// IPv4 senders on dual-stack `AF_INET6`), `SOL_SOCKET`, `UDP_GRO`, and
    /// `SOL_IP` / `SOL_IPV6` control messages.
    pub(super) fn deliver(
        &self,
        m: &mut RecvMsg<'_>,
        skb: &SkBuff,
        flags: i32,
        off: usize,
    ) -> Result<usize, KernelError> {
        let SkbCb::Inet(cb) = skb.cb else {
            return Err(KernelError::InvalidArgument);
        };
        let data = skb.view();
        let ulen = data.len();
        let off = off.min(ulen);
        let mut copied = m.data.len();
        if copied > ulen - off {
            copied = ulen - off;
        } else if copied < ulen {
            m.flags |= crate::net::msg::MSG_TRUNC;
        }
        let n = m.data.put_view(0, data.skip(off).first(copied))?;
        if m.want_name {
            m.name = Some(match self.family {
                Family::Inet | Family::Unspec => af_inet::sin_bytes(cb.info.saddr_v4(), cb.sport),
                Family::Inet6 => {
                    let saddr = cb.info.saddr_v6();
                    let scope = af_inet6::iface_scope_id(saddr, cb.info.ifindex);
                    encode_sin6(saddr, cb.sport, 0, scope)
                }
            });
        }
        dgram::sock_cmsgs(&self.sk, m, skb.tstamp, skb.dropcount);
        if self.uflag(uf::GRO_ENABLED) && skb.gso.is_gso() {
            // Linux udp_cmsg_recv, before the IP/IPv6 ones
            let size = i32::from(skb.gso.size);
            m.cmsg.put(SOL_UDP, UDP_GRO, &size.to_ne_bytes());
        }
        match self.family {
            Family::Inet | Family::Unspec => {
                self.inet
                    .recv_cmsgs(&self.sk.net, &mut m.cmsg, &cb.info, Some(skb));
            }
            Family::Inet6 => {
                if cb.info.saddr.is_v4() {
                    self.inet
                        .recv_cmsgs(&self.sk.net, &mut m.cmsg, &cb.info, Some(skb));
                }
                self.inet6().recv_cmsgs(&mut m.cmsg, &cb.info);
            }
        }
        Ok(if flags & crate::net::msg::MSG_TRUNC != 0 {
            ulen
        } else {
            n
        })
    }
}

/// Receive an IPv4 UDP packet (from `ip_rcv`; thread context; the device's
/// namespace). Delivers to matching `AF_INET` or dual-stack `AF_INET6`
/// (`!IPV6_V6ONLY`) sockets via `UDP_TABLE`.
pub fn udp_rcv(skb: SkBuff) {
    let Some(net) = skb.net() else {
        return;
    };
    udp_rcv_in(&net, skb);
}

pub(super) fn udp_rcv_in(net: &NetNamespace, mut skb: SkBuff) {
    let Some(v4) = skb.v4() else {
        return;
    };
    let (saddr, daddr, is_bcast) = (v4.saddr, v4.daddr, v4.bcast);
    let udp = &net.mib.udp;
    if !skb.may_pull(UDP_HLEN) {
        udp.inc(UDP_MIB_INERRORS);
        return;
    }
    let (b, len) = (skb.head(), skb.len());
    let ulen = u16::from_be_bytes([b[4], b[5]]) as usize;
    if ulen < UDP_HLEN || ulen > len {
        udp.inc(UDP_MIB_INERRORS);
        return;
    }
    let pkt = skb.view().first(ulen);
    if u16::from_be_bytes([b[6], b[7]]) != 0
        && !skb.csum_unnecessary()
        && !csum_ok(saddr, daddr, pkt)
    {
        udp.inc(UDP_MIB_CSUMERRORS);
        udp.inc(UDP_MIB_INERRORS);
        return;
    }
    let dif = skb.dev.as_ref().map_or(0, |d| d.ifindex());
    let k = Key4 {
        saddr,
        sport: u16::from_be_bytes([b[0], b[1]]),
        daddr,
        dport: u16::from_be_bytes([b[2], b[3]]),
        dif,
    };
    let mut info = RxInfo::of(net, &skb);
    info.dport = k.dport;
    if skb.trim(len - ulen).is_none() || skb.pull(UDP_HLEN).is_none() {
        udp.inc(UDP_MIB_INERRORS);
        return;
    }
    dgram::prepare(&mut skb, info, k.sport);
    if is_bcast || daddr.is_multicast() {
        return table::mcast_deliver4(net, skb, &k);
    }
    match table::lookup4(net, &k) {
        Some(s) => queue_rcv(net, &s, skb, false),
        None => {
            udp.inc(UDP_MIB_NOPORTS);
            crate::net::inet::icmp::port_unreach(net, &skb);
        }
    }
}

/// Receive an IPv6 UDP packet (from `ipv6_rcv`; `skb` starts at the 8-byte
/// UDP header with `NetMeta::V6` and `dev` populated). Delivers zero-copy
/// through `UDP_TABLE` and `UdpRxq`.
pub fn udp6_rcv(skb: Box<SkBuff>) {
    let Some(net) = skb.dev.as_ref().and_then(|d| d.net()) else {
        return;
    };
    udp6_rcv_in(&net, skb);
}

pub(super) fn udp6_rcv_in(net: &NetNamespace, mut skb: Box<SkBuff>) {
    let Some(v6) = skb.v6().copied() else {
        return;
    };
    let (saddr, daddr) = (v6.saddr, v6.daddr);
    let udp6 = &net.mib.udp6;
    if !skb.may_pull(UDP_HLEN) {
        udp6.inc(UDP_MIB_INERRORS);
        return;
    }
    let (b, len) = (skb.head(), skb.len());
    let sport = u16::from_be_bytes([b[0], b[1]]);
    let dport = u16::from_be_bytes([b[2], b[3]]);
    let ulen = u16::from_be_bytes([b[4], b[5]]) as usize;
    let cksum = u16::from_be_bytes([b[6], b[7]]);
    if ulen < UDP_HLEN || ulen > len {
        udp6.inc(UDP_MIB_INERRORS);
        return;
    }
    let zero_csum = cksum == 0 && !skb.csum_unnecessary();
    if !zero_csum && !skb.csum_unnecessary() {
        let pkt = skb.view().first(ulen);
        let init = ipv6::pseudo_header_checksum(saddr, daddr, NEXTHDR_UDP, ulen as u32);
        if finish(init, csum_view(pkt)) != 0 {
            udp6.inc(UDP_MIB_CSUMERRORS);
            udp6.inc(UDP_MIB_INERRORS);
            return;
        }
    }

    let dif = skb.dev.as_ref().map_or(0, |d| d.ifindex());
    let k = Key6 {
        saddr,
        sport,
        daddr,
        dport,
        dif,
    };
    let mut info = RxInfo::of(net, &skb);
    info.dport = dport;
    if skb.trim(len - ulen).is_none() || skb.pull(UDP_HLEN).is_none() {
        udp6.inc(UDP_MIB_INERRORS);
        return;
    }
    dgram::prepare(&mut skb, info, sport);

    if daddr.is_multicast() {
        return table::mcast_deliver6(net, *skb, &k, zero_csum);
    }
    match table::lookup6(net, &k) {
        Some(s) => {
            if zero_csum && !s.uflag(uf::NO_CHECK6_RX) {
                udp6.inc(UDP_MIB_CSUMERRORS);
                udp6.inc(UDP_MIB_INERRORS);
                return;
            }
            queue_rcv(net, &s, *skb, true);
        }
        None if zero_csum => {
            udp6.inc(UDP_MIB_CSUMERRORS);
            udp6.inc(UDP_MIB_INERRORS);
        }
        None => {
            udp6.inc(UDP_MIB_NOPORTS);
            crate::net::inet6::icmpv6::port_unreach6(net, &skb);
        }
    }
}

/// Queue a datagram to `s`, counting a drop (Linux `__udp_queue_rcv_skb`).
pub(super) fn queue_rcv(net: &NetNamespace, s: &UdpSock, mut skb: SkBuff, is_v6: bool) {
    if !skb.gso.is_gso() || s.uflag(uf::GRO_ENABLED) {
        return queue_rcv_one(net, s, skb, is_v6);
    }
    match skb.rcv_segments(Gfp::ATOMIC) {
        Ok(mut q) => {
            while let Some(d) = q.pop_front() {
                queue_rcv_one(net, s, *d, is_v6);
            }
        }
        Err(_) => {
            s.sk.drops.fetch_add(1, Ordering::Relaxed);
            if is_v6 {
                net.mib.udp6.inc(UDP_MIB_INERRORS);
            } else {
                net.mib.udp.inc(UDP_MIB_INERRORS);
            }
        }
    }
}

/// Queue one datagram, or with `UDP_GRO` one skb of several (Linux
/// `udp_queue_rcv_one_skb`).
fn queue_rcv_one(net: &NetNamespace, s: &UdpSock, mut skb: SkBuff, is_v6: bool) {
    let mib = if is_v6 { &net.mib.udp6 } else { &net.mib.udp };
    if s.encap_type.load(Ordering::Acquire) != 0
        && let Some(encap) = *s.encap_rcv.read()
    {
        let (family, src_bytes, sport, dst_bytes, dport) = match skb.cb {
            SkbCb::Inet(cb) => match (cb.info.saddr, cb.info.daddr) {
                (crate::net::IpAddr::V4(sa), crate::net::IpAddr::V4(da)) => {
                    let mut s16 = [0u8; 16];
                    let mut d16 = [0u8; 16];
                    s16[..4].copy_from_slice(&sa.octets());
                    d16[..4].copy_from_slice(&da.octets());
                    (crate::net::uapi::AF_INET, s16, cb.sport, d16, cb.info.dport)
                }
                _ => (
                    crate::net::uapi::AF_INET6,
                    cb.info.saddr_v6().octets(),
                    cb.sport,
                    cb.info.daddr_v6().octets(),
                    cb.info.dport,
                ),
            },
            _ => (0, [0; 16], 0, [0; 16], 0),
        };
        let Ok(boxed) = crate::util::kalloc::try_box_gfp(skb, Gfp::ATOMIC) else {
            mib.inc(UDP_MIB_MEMERRORS);
            return;
        };
        let raw = Box::into_raw(boxed).cast::<hk_abi::drv::HkSkb>();
        // SAFETY: `encap` is valid while registered on `s`; `raw` is a boxed `SkBuff`.
        let rc = unsafe {
            (encap.func)(
                encap.ctx,
                raw,
                family,
                src_bytes.as_ptr(),
                sport,
                dst_bytes.as_ptr(),
                dport,
            )
        };
        if rc <= 0 {
            if rc < 0 {
                mib.inc(UDP_MIB_INERRORS);
            }
            return;
        }
        // SAFETY: positive return means handler did not consume `raw`.
        skb = *unsafe { Box::from_raw(raw.cast::<SkBuff>()) };
    }
    // Linux udp_queue_rcv_one_skb -> sk_filter_trim_cap(sk, skb, sizeof(udphdr)):
    // filter sees the UDP header at offset 0 and never trims below UDP_HLEN;
    // drops jump to `drop:` which increments UDP_MIB_INERRORS and sk_drops.
    if s.sk.has_filter() {
        let proto = if is_v6 {
            EtherType::Ipv6.to_be()
        } else {
            EtherType::Ipv4.to_be()
        };
        if skb.unpull(UDP_HLEN).is_none() {
            mib.inc(UDP_MIB_INERRORS);
            s.sk.drops.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let keep = s.sk.filter_trim_cap(&mut skb, UDP_HLEN, proto);
        if !keep || skb.pull(UDP_HLEN).is_none() {
            mib.inc(UDP_MIB_INERRORS);
            s.sk.drops.fetch_add(1, Ordering::Relaxed);
            return;
        }
    }
    if s.connected.load(Ordering::Acquire) {
        s.sk.incoming_cpu_update();
    }
    let rmem_min = net.sysctl.udp_rmem_min.load(Ordering::Relaxed) as usize;
    let Err(e) = s.rxq.enqueue(&s.sk, rmem_min, skb) else {
        return;
    };
    mib.inc(match e {
        dgram::QueueErr::RcvBuf => UDP_MIB_RCVBUFERRORS,
        dgram::QueueErr::NoMem => UDP_MIB_MEMERRORS,
    });
    mib.inc(UDP_MIB_INERRORS);
}

/// An ICMPv4 error about a datagram we sent (Linux `udp_err`): reaches both
/// `AF_INET` and dual-stack `AF_INET6` sockets.
pub fn udp_err(net: &NetNamespace, e: &crate::net::inet::icmp::IcmpErr<'_>) {
    crate::net::inet::icmp::update_route(net, e);
    let l4 = e.l4();
    let (sport, dport) = (
        u16::from_be_bytes([l4[0], l4[1]]),
        u16::from_be_bytes([l4[2], l4[3]]),
    );
    let k = Key4 {
        saddr: e.inner_daddr(),
        sport: dport,
        daddr: e.inner_saddr(),
        dport: sport,
        dif: e.rx.ifindex,
    };
    let Some(s) = table::lookup4(net, &k) else {
        net.mib.icmp.inc(ICMP_MIB_INERRORS);
        return;
    };
    s.inet.update_route(&s.sk, e);
    if e.redirect() {
        return;
    }
    let Some((err, hard)) = e.errno(s.inet.pmtudisc()) else {
        return;
    };
    // Linux __udp4_lib_err: IP_RECVERR, for an AF_INET6 socket too
    // (IPV6_RECVERR is __udp6_lib_err's)
    if s.inet.flag(af_inet::ipf::RECVERR) {
        af_inet::ip_icmp_error(&s.sk, e, err, dport, &l4[UDP_HLEN..]);
    } else if !hard || !s.connected.load(Ordering::Acquire) {
        return;
    }
    s.sk.set_err(err);
}

/// An ICMPv6 error about an IPv6 UDP datagram we sent (Linux
/// `__udp6_lib_err`), looked up locklessly under RCU in `UDP_TABLE`: a
/// packet too big is hard unless the socket does IPV6_PMTUDISC_DONT,
/// and nothing to one that takes no path MTU from the network.
pub fn udp6_err(net: &NetNamespace, e: &Icmp6Err<'_>) {
    // Linux udpv6_err_update_exception: learned before a socket is
    // looked for, so that what is learned tells nothing of which ports
    // are in use
    if e.toobig() {
        e.update_pmtu(net, e.ifindex, 0);
    }
    let k = Key6 {
        saddr: e.inner_dst,
        sport: e.inner_dport,
        daddr: e.inner_src,
        dport: e.inner_sport,
        dif: e.ifindex,
    };
    let Some(s) = table::lookup6(net, &k) else {
        net.mib.icmp6.inc(ICMP6_MIB_INERRORS);
        return;
    };
    let i6 = s.inet6();
    let mut hard = e.fatal;
    if e.toobig() {
        if !i6.accept_pmtu() {
            return;
        }
        e.sk_update_pmtu(&s.sk);
        hard = i6.pmtudisc() != pmtu::DONT;
    }
    if i6.flag(ip6f::RECVERR) {
        // What the datagram carried, as far as quoted
        af_inet6::ipv6_icmp_error(&s.sk, i6, e, e.inner_dport, &e.l4()[UDP_HLEN..]);
    } else if !hard || !s.connected.load(Ordering::Acquire) {
        return;
    }
    s.sk.set_err(e.err);
}

/// Verify a received IPv4 UDP checksum.
fn csum_ok(saddr: Ipv4Addr, daddr: Ipv4Addr, pkt: View<'_>) -> bool {
    csum(saddr, daddr, pkt) == 0
}

/// What the checksum field adds to make `pkt` sum up with its IPv4 pseudo header.
fn csum(saddr: Ipv4Addr, daddr: Ipv4Addr, pkt: View<'_>) -> u16 {
    let init = ipv4::pseudo_header_checksum(saddr, daddr, IPPROTO_UDP, pkt.len() as u16);
    finish(init, csum_view(pkt))
}
