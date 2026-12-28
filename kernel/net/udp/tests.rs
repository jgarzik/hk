//! Unit tests for dual-stack UDP (`kernel/net/udp/`).

use super::rx::{udp_rcv_in, udp6_rcv_in};
use super::*;
use crate::bpf::classic::*;
use crate::fs::iov_iter::IovDest;
use crate::mm::alloc::page_alloc::Gfp;
use crate::net::core::csum::{csum as raw_csum, finish};
use crate::net::core::dev;
use crate::net::core::filter::{Filter, jmp, stmt};
use crate::net::core::skb::{Ip4Meta, Ip6Meta, SkBuff};
use crate::net::inet::ipv4;
use crate::net::inet6::af_inet6::{encode_sin6, ip6f, parse_sin6};
use crate::net::inet6::ipv6;
use crate::net::msg::{Cmsg, Dst, MSG_CONFIRM, MSG_PROBE, cmsgs};
use crate::net::{EtherType, NetNamespace, net_with_lo};
use alloc::boxed::Box;

fn make_udp4_skb(
    saddr: Ipv4Addr,
    sport: u16,
    daddr: Ipv4Addr,
    dport: u16,
    payload: &[u8],
) -> SkBuff {
    let ulen = UDP_HLEN + payload.len();
    let mut skb = SkBuff::alloc(0, ulen, Gfp::KERNEL).unwrap();
    let b = skb.put(ulen).unwrap();
    b[0..2].copy_from_slice(&sport.to_be_bytes());
    b[2..4].copy_from_slice(&dport.to_be_bytes());
    b[4..6].copy_from_slice(&(ulen as u16).to_be_bytes());
    b[6..8].fill(0);
    b[UDP_HLEN..].copy_from_slice(payload);
    let init = ipv4::pseudo_header_checksum(saddr, daddr, IPPROTO_UDP, ulen as u16);
    let ck = finish(init, raw_csum(b));
    let ck = if ck == 0 { 0xffff } else { ck };
    b[6..8].copy_from_slice(&ck.to_be_bytes());
    *skb.v4_or_init() = Ip4Meta {
        saddr,
        daddr,
        ttl: 64,
        tos: 0,
        ..Default::default()
    };
    *skb
}

fn make_udp6_skb(
    saddr: Ipv6Addr,
    sport: u16,
    daddr: Ipv6Addr,
    dport: u16,
    payload: &[u8],
) -> Box<SkBuff> {
    let ulen = UDP_HLEN + payload.len();
    let mut skb = SkBuff::alloc(0, ulen, Gfp::KERNEL).unwrap();
    let b = skb.put(ulen).unwrap();
    b[0..2].copy_from_slice(&sport.to_be_bytes());
    b[2..4].copy_from_slice(&dport.to_be_bytes());
    b[4..6].copy_from_slice(&(ulen as u16).to_be_bytes());
    b[6..8].fill(0);
    b[UDP_HLEN..].copy_from_slice(payload);
    let init = ipv6::pseudo_header_checksum(saddr, daddr, NEXTHDR_UDP, ulen as u32);
    let ck = finish(init, raw_csum(b));
    let ck = if ck == 0 { 0xffff } else { ck };
    b[6..8].copy_from_slice(&ck.to_be_bytes());
    skb.set_v6(Ip6Meta {
        saddr,
        daddr,
        hop_limit: 55,
        tclass: 0x28,
    });
    skb
}

fn recv_into(s: &UdpSock, buf: &mut [u8]) -> Result<(usize, Option<Vec<u8>>), KernelError> {
    let total = buf.len();
    let mut m = RecvMsg {
        data: Dst::Iter {
            to: IovDest::kernel(buf),
            total,
        },
        want_name: true,
        name: None,
        cmsg: Cmsg::new(0),
        flags: 0,
    };
    let n = s.recvmsg(&mut m, crate::net::msg::MSG_DONTWAIT)?;
    Ok((n, m.name))
}

/// `SO_ATTACH_FILTER` (`filter_trim_cap`) filters incoming IPv6 UDP packets
/// AND dual-stack IPv4-to-v6 packets, exposing the packet's `EtherType` in
/// `SKF_AD_PROTOCOL` and the UDP header at offset 0.
#[test]
fn ipv6_and_dualstack_cbpf_filter() {
    table::init();
    let net = NetNamespace::create(crate::ns::init_user_ns()).unwrap();
    let s = create_in(net.clone(), Family::Inet6).unwrap();
    s.inet6().set_flag(ip6f::V6ONLY, false);
    s.bind(&encode_sin6(Ipv6Addr::UNSPECIFIED, 41001, 0, 0))
        .unwrap();

    // Filter:
    // - If SKF_AD_PROTOCOL == 0x86DD (IPv6) and payload[0] (offset 8) == 0xAA -> accept & trim to 8+3
    // - If SKF_AD_PROTOCOL == 0x0800 (IPv4) and payload[0] (offset 8) == 0xBB -> accept full
    // - Otherwise drop (return 0).
    let prog = alloc::vec![
        stmt(LD | W | ABS, (SKF_AD_OFF + ad::PROTOCOL as i32) as u32),
        jmp(JMP | JEQ | K, u32::from(EtherType::Ipv6.to_be()), 0, 3),
        stmt(LD | B | ABS, UDP_HLEN as u32),
        jmp(JMP | JEQ | K, 0xAA, 0, 5),
        stmt(RET | K, (UDP_HLEN + 3) as u32),
        jmp(JMP | JEQ | K, u32::from(EtherType::Ipv4.to_be()), 0, 3),
        stmt(LD | B | ABS, UDP_HLEN as u32),
        jmp(JMP | JEQ | K, 0xBB, 0, 1),
        stmt(RET | K, 0x7fff_ffff),
        stmt(RET | K, 0),
    ];
    s.sk.set_filter(Some(Arc::new(Filter::new(prog).unwrap())))
        .unwrap();

    let src6 = Ipv6Addr::from_segments([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1]);
    let dst6 = Ipv6Addr::from_segments([0x2001, 0xdb8, 0, 0, 0, 0, 0, 2]);
    let src4 = Ipv4Addr::new(192, 0, 2, 10);
    let dst4 = Ipv4Addr::new(192, 0, 2, 20);

    // 1. Rejected IPv6 packet (payload[0] == 0x55): dropped by cBPF.
    udp6_rcv_in(
        &net,
        make_udp6_skb(src6, 9000, dst6, 41001, &[0x55, 1, 2, 3]),
    );
    assert!(s.sk.rxq_is_empty());
    assert_eq!(s.sk.drops.load(Ordering::Relaxed), 1);

    // 2. Accepted IPv6 packet (payload[0] == 0xAA): trimmed to 3 bytes.
    udp6_rcv_in(
        &net,
        make_udp6_skb(src6, 9001, dst6, 41001, &[0xAA, 1, 2, 3, 4]),
    );
    assert!(!s.sk.rxq_is_empty());
    let mut buf = [0u8; 16];
    let (n, name) = recv_into(&s, &mut buf).unwrap();
    assert_eq!(n, 3);
    assert_eq!(&buf[..3], &[0xAA, 1, 2]);
    let sa = parse_sin6(&name.unwrap()).unwrap();
    assert_eq!(sa.addr, src6);
    assert_eq!(sa.port, 9001);

    // 3. Rejected dual-stack IPv4 packet (payload[0] == 0xAA, wrong proto for 0xAA).
    udp_rcv_in(&net, make_udp4_skb(src4, 9002, dst4, 41001, &[0xAA, 9, 9]));
    assert!(s.sk.rxq_is_empty());
    assert_eq!(s.sk.drops.load(Ordering::Relaxed), 2);

    // 4. Accepted dual-stack IPv4 packet (payload[0] == 0xBB): delivered as ::ffff:192.0.2.10.
    udp_rcv_in(&net, make_udp4_skb(src4, 9003, dst4, 41001, &[0xBB, 7, 8]));
    assert!(!s.sk.rxq_is_empty());
    let (n, name) = recv_into(&s, &mut buf).unwrap();
    assert_eq!(n, 3);
    assert_eq!(&buf[..3], &[0xBB, 7, 8]);
    let sa = parse_sin6(&name.unwrap()).unwrap();
    assert_eq!(sa.addr, Ipv6Addr::from_ipv4_mapped(src4));
    assert_eq!(sa.port, 9003);

    s.release();
}

/// Dual-stack `::` (`!v6only`) receives IPv4 packets as `::ffff:a.b.c.d` and
/// conflicts with `AF_INET` binds on the same port; `IPV6_V6ONLY = 1`
/// isolates both bind conflicts and RX delivery.
#[test]
fn dualstack_mapped_rx_and_v6only_isolation() {
    table::init();
    let net = NetNamespace::create(crate::ns::init_user_ns()).unwrap();

    // 1. Dual-stack [::]:41010 (`v6only = false`).
    let dual = create_in(net.clone(), Family::Inet6).unwrap();
    dual.inet6().set_flag(ip6f::V6ONLY, false);
    dual.bind(&encode_sin6(Ipv6Addr::UNSPECIFIED, 41010, 0, 0))
        .unwrap();

    // AF_INET bind on same port conflicts (`EADDRINUSE`).
    let v4_clash = create_in(net.clone(), Family::Inet).unwrap();
    assert_eq!(
        v4_clash.bind(&af_inet::sin_bytes(Ipv4Addr::default(), 41010)),
        Err(KernelError::AddressInUse)
    );
    v4_clash.release();

    // IPv4 packet reaches `dual` and formats peer as `::ffff:127.0.0.1`.
    let lo4 = Ipv4Addr::new(127, 0, 0, 1);
    udp_rcv_in(&net, make_udp4_skb(lo4, 4444, lo4, 41010, b"hi4"));
    let mut buf = [0u8; 16];
    let (n, name) = recv_into(&dual, &mut buf).unwrap();
    assert_eq!(&buf[..n], b"hi4");
    let sa = parse_sin6(&name.unwrap()).unwrap();
    assert_eq!(sa.addr, Ipv6Addr::from_ipv4_mapped(lo4));
    assert_eq!(sa.port, 4444);

    // Native IPv6 packet also reaches `dual`.
    udp6_rcv_in(
        &net,
        make_udp6_skb(Ipv6Addr::LOOPBACK, 5555, Ipv6Addr::LOOPBACK, 41010, b"hi6"),
    );
    let (n, name) = recv_into(&dual, &mut buf).unwrap();
    assert_eq!(&buf[..n], b"hi6");
    let sa = parse_sin6(&name.unwrap()).unwrap();
    assert_eq!(sa.addr, Ipv6Addr::LOOPBACK);
    assert_eq!(sa.port, 5555);

    // /proc/net/udp6 shows `dual`; /proc/net/udp does not.
    let p4 = alloc::string::String::from_utf8(
        crate::fs::seq_file::try_generate(|m| proc_net_udp(&net, m)).unwrap(),
    )
    .unwrap();
    let p6 = alloc::string::String::from_utf8(
        crate::fs::seq_file::try_generate(|m| proc_net_udp6(&net, m)).unwrap(),
    )
    .unwrap();
    assert_eq!(p4.lines().count(), 1);
    assert_eq!(p6.lines().count(), 2);

    // 2. IPV6_V6ONLY = 1 allows AF_INET and AF_INET6 on the exact same port.
    let v6only = create_in(net.clone(), Family::Inet6).unwrap();
    v6only.inet6().set_flag(ip6f::V6ONLY, true);
    v6only
        .bind(&encode_sin6(Ipv6Addr::UNSPECIFIED, 41011, 0, 0))
        .unwrap();

    let v4_co = create_in(net.clone(), Family::Inet).unwrap();
    v4_co
        .bind(&af_inet::sin_bytes(Ipv4Addr::default(), 41011))
        .unwrap();

    // IPv4 packet goes ONLY to v4_co; IPv6 packet goes ONLY to v6only.
    udp_rcv_in(&net, make_udp4_skb(lo4, 7001, lo4, 41011, b"only4"));
    assert!(!v4_co.sk.rxq_is_empty());
    assert!(v6only.sk.rxq_is_empty());
    let (n, _) = recv_into(&v4_co, &mut buf).unwrap();
    assert_eq!(&buf[..n], b"only4");

    udp6_rcv_in(
        &net,
        make_udp6_skb(
            Ipv6Addr::LOOPBACK,
            7002,
            Ipv6Addr::LOOPBACK,
            41011,
            b"only6",
        ),
    );
    assert!(!v6only.sk.rxq_is_empty());
    assert!(v4_co.sk.rxq_is_empty());
    let (n, _) = recv_into(&v6only, &mut buf).unwrap();
    assert_eq!(&buf[..n], b"only6");

    // After releasing v4_co, IPv4 traffic STILL must not be delivered to v6only.
    v4_co.release();
    udp_rcv_in(&net, make_udp4_skb(lo4, 7003, lo4, 41011, b"drop4"));
    assert!(v6only.sk.rxq_is_empty());

    dual.release();
    v6only.release();
}

/// IPv6 UDP autobind allocates unique ports atomically under one table lock
/// and obeys dual-stack conflicts against IPv4 and `IPV6_V6ONLY` sockets.
#[test]
fn ipv6_autobind_atomic_and_dualstack_conflicts() {
    table::init();
    let net = NetNamespace::create(crate::ns::init_user_ns()).unwrap();
    // Narrow ephemeral range to 4 ports to test exhaustion and conflicts cleanly.
    net.port_range.set(50000, 50003);

    // Hold port 50000 with an AF_INET wildcard socket.
    let v4 = create_in(net.clone(), Family::Inet).unwrap();
    v4.bind(&af_inet::sin_bytes(Ipv4Addr::default(), 50000))
        .unwrap();

    // Three dual-stack AF_INET6 sockets autobind into 50001..=50003 with unique ports.
    let mut socks = Vec::new();
    let mut ports = Vec::new();
    for _ in 0..3 {
        let s = create_in(net.clone(), Family::Inet6).unwrap();
        s.inet6().set_flag(ip6f::V6ONLY, false);
        s.autobind().unwrap();
        let p = s.addr().sport;
        assert!((50001..=50003).contains(&p));
        assert!(!ports.contains(&p));
        ports.push(p);
        socks.push(s);
    }

    // A 4th dual-stack AF_INET6 socket has no free port (50000 conflicts with v4).
    let extra = create_in(net.clone(), Family::Inet6).unwrap();
    extra.inet6().set_flag(ip6f::V6ONLY, false);
    assert_eq!(extra.autobind(), Err(KernelError::WouldBlock));

    // An IPV6_V6ONLY socket does NOT conflict with `v4`, so it gets 50000!
    let v6o = create_in(net.clone(), Family::Inet6).unwrap();
    v6o.inet6().set_flag(ip6f::V6ONLY, true);
    v6o.autobind().unwrap();
    assert_eq!(v6o.addr().sport, 50000);

    // Verify ::ffff:a.b.c.d vs specific IPv4 overlap rule directly.
    let lo = Ipv4Addr::new(127, 0, 0, 1);
    let other = Ipv4Addr::new(10, 0, 0, 1);
    let b_v4_lo = BindInfo {
        addr: IpAddr::V4(lo),
        ..Default::default()
    };
    let b_v6_mapped_lo = BindInfo {
        addr: IpAddr::V6(Ipv6Addr::from_ipv4_mapped(lo)),
        ..Default::default()
    };
    let b_v6_mapped_other = BindInfo {
        addr: IpAddr::V6(Ipv6Addr::from_ipv4_mapped(other)),
        ..Default::default()
    };
    let b_v6_any_only = BindInfo {
        addr: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        v6only: true,
        ..Default::default()
    };
    assert!(crate::net::inet::port::conflict(
        &b_v4_lo,
        &b_v6_mapped_lo,
        false
    ));
    assert!(!crate::net::inet::port::conflict(
        &b_v4_lo,
        &b_v6_mapped_other,
        false
    ));
    assert!(!crate::net::inet::port::conflict(
        &b_v6_any_only,
        &b_v6_mapped_lo,
        false
    ));
    assert!(!crate::net::inet::port::conflict(
        &b_v4_lo,
        &b_v6_any_only,
        false
    ));

    v4.release();
    extra.release();
    v6o.release();
    for s in socks {
        s.release();
    }
}

/// IPv6 UDP `SO_REUSEPORT` selection (including UID enforcement) and
/// `UdpRxq` `rmem` accounting / `SO_RCVBUF` overflow work through the shared
/// `UDP_TABLE`.
#[test]
fn ipv6_reuseport_selection_and_rmem_accounting() {
    table::init();
    let net = NetNamespace::create(crate::ns::init_user_ns()).unwrap();

    let s1 = create_in(net.clone(), Family::Inet6).unwrap();
    let s2 = create_in(net.clone(), Family::Inet6).unwrap();
    s1.sk.set_flag(sf::REUSEPORT, true);
    s2.sk.set_flag(sf::REUSEPORT, true);
    s1.bind(&encode_sin6(Ipv6Addr::UNSPECIFIED, 41020, 0, 0))
        .unwrap();
    s2.bind(&encode_sin6(Ipv6Addr::UNSPECIFIED, 41020, 0, 0))
        .unwrap();

    // Different UID with SO_REUSEPORT conflicts.
    let b_other_uid = BindInfo {
        addr: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        v6only: s1.v6only(),
        reuseport: true,
        uid: s1.sk.cred.euid.raw().wrapping_add(1),
        ..Default::default()
    };
    assert!(crate::net::inet::port::conflict(
        &b_other_uid,
        &s1.bind_info(IpAddr::V6(Ipv6Addr::UNSPECIFIED)),
        false
    ));

    // Send 32 flows with varying source ports -> both reuseport members receive traffic.
    let src = Ipv6Addr::from_segments([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1]);
    let dst = Ipv6Addr::from_segments([0x2001, 0xdb8, 0, 0, 0, 0, 0, 2]);
    let (mut got1, mut got2) = (0usize, 0usize);
    let mut buf = [0u8; 16];
    for sp in 10000u16..10032 {
        udp6_rcv_in(&net, make_udp6_skb(src, sp, dst, 41020, b"rp"));
        if recv_into(&s1, &mut buf).is_ok() {
            got1 += 1;
        }
        if recv_into(&s2, &mut buf).is_ok() {
            got2 += 1;
        }
    }
    assert_eq!(got1 + got2, 32);
    assert!(got1 > 0 && got2 > 0);
    assert_eq!(s1.sk.rmem(), 0);
    assert_eq!(s2.sk.rmem(), 0);

    s1.release();
    s2.release();

    // Verify rmem accounting and SO_RCVBUF overflow on an IPv6 UDP socket.
    let s = create_in(net.clone(), Family::Inet6).unwrap();
    s.bind(&encode_sin6(Ipv6Addr::UNSPECIFIED, 41021, 0, 0))
        .unwrap();
    s.sk.set_rcvbuf(0, false);
    let big = alloc::vec![0x5Au8; s.sk.rcvbuf() as usize + 128];

    // First datagram admitted (queue empty) and charges truesize to rmem.
    udp6_rcv_in(&net, make_udp6_skb(src, 12000, dst, 41021, &big));
    let charged = s.sk.rmem();
    assert!(charged > s.sk.rcvbuf() as usize);
    assert_eq!(s.sk.drops.load(Ordering::Relaxed), 0);

    // Second datagram overflows SO_RCVBUF: dropped, drops & RcvbufErrors bump.
    let prev_err = net.mib.udp6.fold(UDP_MIB_RCVBUFERRORS);
    udp6_rcv_in(&net, make_udp6_skb(src, 12001, dst, 41021, &big));
    assert_eq!(s.sk.rmem(), charged);
    assert_eq!(s.sk.drops.load(Ordering::Relaxed), 1);
    assert_eq!(net.mib.udp6.fold(UDP_MIB_RCVBUFERRORS), prev_err + 1);

    // Release clears rxq and uncharges rmem back to 0.
    s.release();
    assert_eq!(s.sk.rmem(), 0);
}

fn send_to_with(
    s: &UdpSock,
    data: &[u8],
    addr: Option<Vec<u8>>,
    control: Vec<u8>,
    flags: i32,
) -> Result<usize, KernelError> {
    let mut m = SendMsg {
        data: crate::net::msg::Src::Iter {
            from: crate::fs::iov_iter::IovSource::kernel(data),
            total: data.len(),
        },
        addr: addr.as_deref(),
        control,
    };
    s.sendmsg(&mut m, flags)
}

fn recv_with_cmsg(s: &UdpSock, buf: &mut [u8]) -> Result<(usize, Vec<u8>), KernelError> {
    let total = buf.len();
    let mut m = RecvMsg {
        data: Dst::Iter {
            to: IovDest::kernel(buf),
            total,
        },
        want_name: false,
        name: None,
        cmsg: Cmsg::new(64),
        flags: 0,
    };
    let n = s.recvmsg(&mut m, crate::net::msg::MSG_DONTWAIT)?;
    Ok((n, m.cmsg.buf))
}

/// `UDP_SEGMENT` (both sockopt and `SOL_UDP`/`UDP_SEGMENT` cmsg) segments
/// native IPv6 sends into `gso_size`-byte datagrams (with final remainder),
/// rejects `> UDP_MAX_SEGMENTS` segments with `EINVAL`, and coalesces into
/// `UDP_GRO` when enabled on the IPv6 receiver.
#[test]
fn ipv6_udp_segment_gso_splits_datagrams() {
    let _lo_guard = dev::test_backlog_lock();
    let net = net_with_lo();
    let tx = create_in(net.clone(), Family::Inet6).unwrap();
    let rx = create_in(net.clone(), Family::Inet6).unwrap();
    let rx_addr = encode_sin6(Ipv6Addr::LOOPBACK, 42001, 0, 0);
    rx.bind(&rx_addr).unwrap();
    tx.bind(&encode_sin6(Ipv6Addr::LOOPBACK, 0, 0, 0)).unwrap();

    // 1. Sockopt UDP_SEGMENT = 1200: 12,000 bytes -> ten 1,200-byte datagrams.
    tx.gso_size.store(1200, Ordering::Relaxed);
    assert!(matches!(
        tx.udp_getsockopt(UDP_SEGMENT),
        Ok(OptOut::Int(1200))
    ));
    let payload: Vec<u8> = (0..12_000).map(|i| (i % 251) as u8).collect();
    assert_eq!(
        send_to_with(&tx, &payload, Some(rx_addr.clone()), Vec::new(), 0),
        Ok(12_000)
    );
    dev::netif_rx_flush_local();

    let mut buf = alloc::vec![0u8; 13_000];
    for seg in 0..10 {
        let (n, _) = recv_into(&rx, &mut buf).unwrap_or_else(|e| {
            panic!("expected segment {seg}/10, got {e:?}");
        });
        assert_eq!(n, 1200, "segment {seg} length mismatch");
        assert_eq!(&buf[..n], &payload[seg * 1200..(seg + 1) * 1200]);
    }
    assert_eq!(recv_into(&rx, &mut buf), Err(KernelError::WouldBlock));

    // 2. Non-multiple remainder: 2,500 bytes with UDP_SEGMENT = 1200 -> 1200 + 1200 + 100.
    assert_eq!(
        send_to_with(&tx, &payload[..2500], Some(rx_addr.clone()), Vec::new(), 0),
        Ok(2500)
    );
    dev::netif_rx_flush_local();
    let mut off = 0;
    for want in [1200usize, 1200, 100] {
        let (n, _) = recv_into(&rx, &mut buf).unwrap();
        assert_eq!(n, want);
        assert_eq!(&buf[..n], &payload[off..off + want]);
        off += want;
    }
    assert_eq!(recv_into(&rx, &mut buf), Err(KernelError::WouldBlock));

    // 3. SOL_UDP / UDP_SEGMENT cmsg overrides sockopt (0) for a single send.
    tx.gso_size.store(0, Ordering::Relaxed);
    let mut ctl = Cmsg::new(64);
    ctl.put(SOL_UDP, UDP_SEGMENT, &1000u16.to_ne_bytes());
    assert_eq!(
        send_to_with(&tx, &payload[..2500], Some(rx_addr.clone()), ctl.buf, 0),
        Ok(2500)
    );
    dev::netif_rx_flush_local();
    let mut off = 0;
    for want in [1000usize, 1000, 500] {
        let (n, _) = recv_into(&rx, &mut buf).unwrap();
        assert_eq!(n, want);
        assert_eq!(&buf[..n], &payload[off..off + want]);
        off += want;
    }
    assert_eq!(recv_into(&rx, &mut buf), Err(KernelError::WouldBlock));

    // 4. Too many segments (> UDP_MAX_SEGMENTS) rejected with EINVAL.
    tx.gso_size.store(1, Ordering::Relaxed);
    let too_many = alloc::vec![0x5Au8; UDP_MAX_SEGMENTS + 1];
    assert_eq!(
        send_to_with(&tx, &too_many, Some(rx_addr.clone()), Vec::new(), 0),
        Err(KernelError::InvalidArgument)
    );
    assert_eq!(recv_into(&rx, &mut buf), Err(KernelError::WouldBlock));

    // 5. UDP_GRO on IPv6 receiver delivers the coalesced datagram with UDP_GRO cmsg.
    rx.set_uflag(uf::GRO_ENABLED, true);
    tx.gso_size.store(1200, Ordering::Relaxed);
    assert_eq!(
        send_to_with(&tx, &payload[..3000], Some(rx_addr), Vec::new(), 0),
        Ok(3000)
    );
    dev::netif_rx_flush_local();
    let (n, cbuf) = recv_with_cmsg(&rx, &mut buf).unwrap();
    assert_eq!(n, 3000);
    assert_eq!(&buf[..n], &payload[..3000]);
    let gro = cmsgs(&cbuf).find_map(|r| {
        let (lvl, ty, d) = r.ok()?;
        (lvl == SOL_UDP && ty == UDP_GRO)
            .then(|| <[u8; 4]>::try_from(d).ok().map(i32::from_ne_bytes))
            .flatten()
    });
    assert_eq!(gro, Some(1200));

    tx.release();
    rx.release();
}

/// `MSG_MORE` and `UDP_CORK` coalesce multiple native IPv6 sends into one
/// datagram, holding everything until flush/uncork and dropping corked data
/// on socket release.
#[test]
fn ipv6_udp_cork_and_msg_more_coalesce_datagram() {
    let _lo_guard = dev::test_backlog_lock();
    let net = net_with_lo();
    let tx = create_in(net.clone(), Family::Inet6).unwrap();
    let rx = create_in(net.clone(), Family::Inet6).unwrap();
    let other = create_in(net.clone(), Family::Inet6).unwrap();
    let rx_addr = encode_sin6(Ipv6Addr::LOOPBACK, 42002, 0, 0);
    let other_addr = encode_sin6(Ipv6Addr::LOOPBACK, 42003, 0, 0);
    rx.bind(&rx_addr).unwrap();
    other.bind(&other_addr).unwrap();
    tx.bind(&encode_sin6(Ipv6Addr::LOOPBACK, 0, 0, 0)).unwrap();

    let mut buf = [0u8; 64];

    // 1. MSG_MORE holds data until final send without MSG_MORE; appends ignore new dest.
    assert_eq!(
        send_to_with(&tx, b"hello ", Some(rx_addr.clone()), Vec::new(), MSG_MORE),
        Ok(6)
    );
    dev::netif_rx_flush_local();
    assert_eq!(recv_into(&rx, &mut buf), Err(KernelError::WouldBlock));

    assert_eq!(
        send_to_with(&tx, b"ipv6 ", Some(rx_addr.clone()), Vec::new(), MSG_MORE),
        Ok(5)
    );
    dev::netif_rx_flush_local();
    assert_eq!(recv_into(&rx, &mut buf), Err(KernelError::WouldBlock));

    assert_eq!(
        send_to_with(&tx, b"world", Some(other_addr), Vec::new(), 0),
        Ok(5)
    );
    dev::netif_rx_flush_local();
    let (n, _) = recv_into(&rx, &mut buf).unwrap();
    assert_eq!(&buf[..n], b"hello ipv6 world");
    assert_eq!(recv_into(&rx, &mut buf), Err(KernelError::WouldBlock));
    assert_eq!(recv_into(&other, &mut buf), Err(KernelError::WouldBlock));

    // 2. UDP_CORK holds until uncorked, then flushes one coalesced datagram.
    tx.set_uflag(uf::CORK, true);
    assert_eq!(
        send_to_with(&tx, b"ab", Some(rx_addr.clone()), Vec::new(), 0),
        Ok(2)
    );
    assert_eq!(
        send_to_with(&tx, b"cd", Some(rx_addr.clone()), Vec::new(), 0),
        Ok(2)
    );
    dev::netif_rx_flush_local();
    assert_eq!(recv_into(&rx, &mut buf), Err(KernelError::WouldBlock));

    // Uncork via push (matching setsockopt(SOL_UDP, UDP_CORK, 0)).
    tx.set_uflag(uf::CORK, false);
    {
        let mut g = tx.lock_sock();
        tx.push(&mut g.cork).unwrap();
    }
    dev::netif_rx_flush_local();
    let (n, _) = recv_into(&rx, &mut buf).unwrap();
    assert_eq!(&buf[..n], b"abcd");
    assert_eq!(recv_into(&rx, &mut buf), Err(KernelError::WouldBlock));

    // 3. Closing a socket with corked IPv6 data drops it without transmitting.
    let tx2 = create_in(net, Family::Inet6).unwrap();
    tx2.set_uflag(uf::CORK, true);
    assert_eq!(
        send_to_with(&tx2, b"dropped", Some(rx_addr), Vec::new(), 0),
        Ok(7)
    );
    tx2.release();
    dev::netif_rx_flush_local();
    assert_eq!(recv_into(&rx, &mut buf), Err(KernelError::WouldBlock));

    tx.release();
    rx.release();
    other.release();
}

/// A device whose transmit queue is always full
struct FullOps;

impl crate::net::core::device::NetDeviceOps for FullOps {
    fn xmit(&self, _: Box<SkBuff>) -> Result<(), KernelError> {
        Err(KernelError::NoBufferSpace)
    }
}

/// Linux `udp_v6_send_skb`: the device's `ENOBUFS` is counted and
/// the send succeeds; with `IPV6_RECVERR` it is the sender's
#[test]
fn ipv6_enobufs_swallowed() {
    use crate::net::core::device::{LinkInfo, NetDevice, flags};
    use crate::net::core::neigh::{key6, nud, upd};
    use crate::net::core::rtnl;
    use crate::net::inet6::ifaddr::{Inet6Ifaddr, inet6_insert_ifa};

    let _lo_guard = dev::test_backlog_lock();
    let net = net_with_lo();
    let ops = Arc::new(FullOps);
    let full = Arc::new(NetDevice::new(
        alloc::string::String::from("udp6full0"),
        [0x02, 0, 0, 0, 0x07, 0x01],
        LinkInfo::ETHER,
        ops,
    ));
    let src = Ipv6Addr::from_segments([0x2001, 0xdb8, 7, 0, 0, 0, 0, 1]);
    let dst = Ipv6Addr::from_segments([0x2001, 0xdb8, 7, 0, 0, 0, 0, 2]);
    {
        let r = rtnl::lock();
        net.passive().register_device(&r, Arc::clone(&full));
        full.in6_dev()
            .cnf
            .set(crate::net::inet6::devconf::ci::DAD_TRANSMITS, 0);
        crate::net::core::dev::dev_change_flags(&r, &net, &full, flags::IFF_UP).unwrap();
        inet6_insert_ifa(&r, &net, &full, Inet6Ifaddr::new(src, 64)).unwrap();
    }
    let nd = crate::net::inet6::ndisc::nd_tbl();
    let n = nd.create(&full, &key6(dst), false).unwrap();
    let lladdr = Some([0x02, 0, 0, 0, 0x07, 0x02]);
    nd.update(&n, lladdr, nud::PERMANENT, upd::OVERRIDE | upd::ADMIN, 0);

    let s = create_in(net.clone(), Family::Inet6).unwrap();
    let to = encode_sin6(dst, 9, 0, 0);
    let send = || send_to_with(&s, b"abc", Some(to.clone()), Vec::new(), 0);
    let counts = || {
        let m = &net.mib;
        (
            m.udp6.fold(UDP_MIB_SNDBUFERRORS),
            m.udp6.fold(UDP_MIB_OUTDATAGRAMS),
        )
    };
    let discards = net.mib.ip6.fold(IPSTATS_MIB_OUTDISCARDS);
    assert_eq!(send(), Ok(3));
    assert_eq!(counts(), (1, 0));
    s.inet6().set_flag(ip6f::RECVERR, true);
    assert_eq!(send(), Err(KernelError::NoBufferSpace));
    assert_eq!(counts(), (2, 0));
    assert_eq!(net.mib.ip6.fold(IPSTATS_MIB_OUTDISCARDS), discards + 2);
    s.release();
}

/// A native IPv6 send only queues to lo's backlog, pushed by
/// `UDP_CORK` off under `op` or not: delivering it is the socket
/// call's last step (`netif_rx_flush_local` runs with no lock held)
#[test]
fn ipv6_send_leaves_backlog() {
    let _lo_guard = dev::test_backlog_lock();
    let net = net_with_lo();
    let tx = create_in(net.clone(), Family::Inet6).unwrap();
    let rx = create_in(net, Family::Inet6).unwrap();
    let rx_addr = encode_sin6(Ipv6Addr::LOOPBACK, 42004, 0, 0);
    rx.bind(&rx_addr).unwrap();
    let mut buf = [0u8; 16];
    let send = |d: &[u8]| send_to_with(&tx, d, Some(rx_addr.clone()), Vec::new(), 0);

    assert_eq!(send(b"one"), Ok(3));
    assert_eq!(recv_into(&rx, &mut buf), Err(KernelError::WouldBlock));
    dev::netif_rx_flush_local();
    assert_eq!(recv_into(&rx, &mut buf).map(|r| r.0), Ok(3));

    let m = crate::uaccess::UserMem::with(&0i32.to_ne_bytes(), 0);
    let off = OptIn {
        ptr: m.addr(),
        len: 4,
    };
    tx.set_uflag(uf::CORK, true);
    assert_eq!(send(b"two"), Ok(3));
    assert_eq!(tx.udp_setsockopt(UDP_CORK, off), Ok(()));
    assert_eq!(recv_into(&rx, &mut buf), Err(KernelError::WouldBlock));
    dev::netif_rx_flush_local();
    assert_eq!(recv_into(&rx, &mut buf).map(|r| r.0), Ok(3));

    tx.release();
    rx.release();
}

/// A corked datagram that cannot grow is ENOBUFS, an output discard
/// and a send buffer error of the socket's family (Linux
/// ip_append_data and ip6_append_data, udp_sendmsg and
/// udpv6_sendmsg)
#[test]
fn a_cork_that_cannot_grow_is_counted() {
    use crate::mm::alloc::fault_inject::{fail_nth, set_fail_nth};
    let _lo_guard = dev::test_backlog_lock();
    let net = net_with_lo();
    for v6 in [false, true] {
        let (fam, to) = if v6 {
            (Family::Inet6, encode_sin6(Ipv6Addr::LOOPBACK, 9, 0, 0))
        } else {
            let lo = Ipv4Addr::new(127, 0, 0, 1);
            (Family::Inet, af_inet::sin_bytes(lo, 9))
        };
        let s = create_in(net.clone(), fam).unwrap();
        let send = |d: &[u8], f: i32| send_to_with(&s, d, Some(to.clone()), Vec::new(), f);
        let counts = || {
            let m = &net.mib;
            let (ip, udp) = if v6 {
                (&m.ip6, &m.udp6)
            } else {
                (&m.ip, &m.udp)
            };
            (
                ip.fold(IPSTATS_MIB_OUTDISCARDS),
                udp.fold(UDP_MIB_SNDBUFERRORS),
            )
        };
        // Each allocation of the second send fails in turn, until
        // the one that grows the cork
        let mut seen = false;
        for nth in 1..32 {
            assert_eq!(send(b"abc", MSG_MORE), Ok(3));
            let (discards, errors) = counts();
            set_fail_nth(nth);
            let r = send(b"def", MSG_MORE);
            let left = fail_nth();
            set_fail_nth(0);
            if r == Err(KernelError::NoBufferSpace) {
                assert_eq!(counts(), (discards + 1, errors + 1));
                seen = true;
                break;
            }
            // What is corked goes, for the next round
            let _ = send(b"", 0);
            if left != 0 {
                break;
            }
        }
        assert!(seen, "no allocation grows the cork");
        dev::netif_rx_flush_local();
        s.release();
    }
}

/// IPv6 UDP `MSG_PROBE | MSG_CONFIRM` routes without transmitting, unified
/// `getname` formats both families, and `IPV6_DONTFRAG` cmsg enforces MTU.
#[test]
fn ipv6_udp_probe_dontfrag_cmsg_and_getname() {
    let _lo_guard = dev::test_backlog_lock();
    let net = net_with_lo();
    let rx = create_in(net.clone(), Family::Inet6).unwrap();
    rx.bind(&encode_sin6(Ipv6Addr::LOOPBACK, 0, 0, 0)).unwrap();
    let rport = parse_sin6(&rx.getname(false).unwrap()).unwrap().port;
    assert_ne!(rport, 0);

    let tx = create_in(net.clone(), Family::Inet6).unwrap();
    let dst = encode_sin6(Ipv6Addr::LOOPBACK, rport, 0, 0);
    // Unconnected getpeername -> ENOTCONN.
    assert_eq!(tx.getname(true), Err(KernelError::NotConnected));

    // MSG_PROBE | MSG_CONFIRM succeeds without queuing any datagram on rx.
    assert_eq!(
        send_to_with(
            &tx,
            b"probe",
            Some(dst.clone()),
            Vec::new(),
            MSG_PROBE | MSG_CONFIRM
        ),
        Ok(5)
    );
    dev::netif_rx_flush_local();
    let mut buf = [0u8; 16];
    assert_eq!(recv_into(&rx, &mut buf), Err(KernelError::WouldBlock));

    // Connect and verify getpeername & getsockname round-trip.
    tx.connect(&dst, false).unwrap();
    let peer = parse_sin6(&tx.getname(true).unwrap()).unwrap();
    assert_eq!(peer.addr, Ipv6Addr::LOOPBACK);
    assert_eq!(peer.port, rport);

    // IPV6_DONTFRAG cmsg with payload exceeding lo MTU (65536) fails EMSGSIZE.
    let mut cm = crate::net::msg::Cmsg::new(64);
    cm.put(SOL_IPV6, 62, &1i32.to_ne_bytes());
    let big = alloc::vec![0xabu8; 65500];
    assert_eq!(
        send_to_with(&tx, &big, None, cm.buf, 0),
        Err(KernelError::MessageTooLong)
    );

    tx.release();
    rx.release();
}
