//! What the host takes from the wire and how it answers

use crate::helpers::sleep_ms;
use hk_syscall::{
    AF_INET, IP_MTU, IP_RECVERR, IP_RECVTOS, SO_BINDTOIFINDEX, SO_BROADCAST, SOL_IP, sys_socket,
};

use super::*;
use crate::net::netlink::rtnl_ack::in_netns;
use crate::net::packet::raw::recv_ll;
use crate::net::routing::neigh_nl;
use crate::net::sk::{self, ANY, bind, close, cmsg_find, setint};
use crate::net::tcp::snmp::{Mib, SNMP};

pub fn run_tests() {
    in_netns(b"IP_BCAST_SELF", bcast_self);
    in_netns(b"IP_ZERO_BCAST", zero_bcast);
    in_netns(b"IP_NET0", net0);
    in_netns(b"ICMP_REPLY_DF", reply_df);
    in_netns(b"ICMP_EE_INFO", ee_info);
    in_netns(b"ICMP_ERR_PROTO_RAW", err_proto_raw);
    in_netns(b"IP_FRAG_ECN", frag_ecn);
    in_netns(b"ARP_SENDERS", arp_senders);
    in_netns(b"ARP_GARP_REPLY", garp_reply);
}

/// A UDP socket on `port` of any address
fn udp_on(port: u16) -> i32 {
    let fd = sk::udp();
    bind(fd, ANY, port);
    fd
}

/// One datagram within `ms`: (length, source)
fn recv(fd: i32, buf: &mut [u8], ms: i32) -> (i64, [u8; 4]) {
    sk::poll1(fd, 1, ms);
    let (n, from, _) = sk::recv_from(fd, buf, sk::MSG_DONTWAIT);
    (n, from)
}

/// The sender's own host hears its broadcasts too (Linux ip_mc_output),
/// and no packet socket sees that copy
fn bcast_self(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(w) = Wire::new(&mut t) else {
        return false;
    };
    let rx = udp_on(6600);
    let tx = sk::udp();
    t.eq(b"SO_BROADCAST", setint(tx, SO_BROADCAST, 1), 0);
    t.eq(
        b"device",
        setint(tx, SO_BINDTOIFINDEX, w.host as i32), // SO_BINDTOIFINDEX
        0,
    );
    let tap = bound(SOCK_RAW, ETH_P_IP, w.host as i32);
    let mut b = [0u8; 2000];
    for (to, len) in [
        ([10, 66, 0, 255], 5),
        ([255; 4], 6),
        ([10, 66, 0, 255], 1800),
    ] {
        let d = [7u8; 1800];
        t.eq(b"send", sk::send_to(tx, &d[..len], to, 6600, 0), len as i64);
        let (n, from) = recv(rx, &mut b, 1000);
        t.eq(b"own copy", n, len as i64);
        t.ok(b"source", from == ME, i64::from(from[3]));
        t.eq(b"one copy", recv(rx, &mut b, 50).0, sk::EAGAIN);
        let mut p = [0u8; 64];
        let k = w.next(ETH_P_IP, 1000, &mut p, &|_| true);
        t.ok(b"on the wire", k > 0, k as i64);
    }
    let (n, _) = recv_ll(tap, &mut b, 50, 0);
    t.eq(b"no tap", n, sk::EAGAIN);
    for fd in [rx, tx, tap] {
        close(fd);
    }
    !t.failed()
}

/// 0.0.0.0 to 0.0.0.0 counts as a limited broadcast (Linux
/// ip_route_input_slow's brd_input)
fn zero_bcast(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(w) = Wire::new(&mut t) else {
        return false;
    };
    let rx = udp_on(6601);
    let (mut u, mut p, mut b) = ([0u8; 32], [0u8; 64], [0u8; 32]);
    let k = udp_dgram(68, 6601, b"zero", &mut u);
    let k = Ip::new(IPPROTO_UDP, ANY, ANY).build(&u[..k], &mut p);
    w.put([0xff; 6], PEER_MAC, ETH_P_IP, &p[..k]);
    t.eq(b"received", recv(rx, &mut b, 1000).0, 4);
    close(rx);
    !t.failed()
}

/// Of 0.0.0.0/8 only 0.0.0.0 is special: the others are addresses like
/// any (Linux ipv4_is_zeronet)
fn net0(name: &'static [u8]) -> bool {
    const HERE: [u8; 4] = [0, 66, 0, 1];
    const THERE: [u8; 4] = [0, 66, 0, 2];
    let mut t = T::new(name);
    let Some(mut w) = Wire::new(&mut t) else {
        return false;
    };
    let a = addr(&mut w.nl, true, w.host, HERE, 24, NLM_F_CREATE);
    t.eq(b"address", i64::from(a), 0);
    let fd = sk::udp();
    t.eq(b"bind", bind(fd, HERE, 6602), 0);
    let q = arp(1, 1, PEER_MAC, THERE, [0; 6], HERE);
    w.put([0xff; 6], PEER_MAC, ETH_P_ARP, &q);
    let (mut u, mut p, mut b) = ([0u8; 32], [0u8; 64], [0u8; 64]);
    let n = w.next(ETH_P_ARP, 1000, &mut b, &|d| d[7] == 2);
    t.eq(b"ARP reply", n as i64, 28);
    let k = udp_dgram(68, 6602, b"net0", &mut u);
    let k = Ip::new(IPPROTO_UDP, THERE, HERE).build(&u[..k], &mut p);
    w.put_ip(&p[..k]);
    let (n, from) = recv(fd, &mut b, 1000);
    t.eq(b"received", n, 4);
    t.ok(b"from", from == THERE, i64::from(from[0]));
    t.eq(b"send", sk::send_to(fd, b"back", THERE, 68, 0), 4);
    let n = w.next(ETH_P_IP, 1000, &mut b, &|d| d[16..20] == THERE);
    t.eq(b"on the wire", n as i64, 32);
    close(fd);
    !t.failed()
}

/// Echo and timestamp replies do no path MTU discovery: no DF, whatever
/// the request had (Linux icmp_init)
fn reply_df(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(w) = Wire::new(&mut t) else {
        return false;
    };
    for (ty, reply) in [(8u8, 0u8), (13, 14)] {
        let (mut m, mut p, mut r) = ([0u8; 20], [0u8; 64], [0u8; 64]);
        m[0] = ty;
        m[4..8].copy_from_slice(&[0x66, 0, 0, 1]);
        let c = csum(&m);
        m[2..4].copy_from_slice(&c.to_be_bytes());
        let mut ip = Ip::new(IPPROTO_ICMP, PEER, ME);
        ip.frag = 0x4000;
        let k = ip.build(&m, &mut p);
        w.put_ip(&p[..k]);
        let n = w.next(ETH_P_IP, 1000, &mut r, &|d| {
            d[9] == IPPROTO_ICMP && d[20] == reply
        });
        t.eq(b"reply", n as i64, 40);
        t.eq(b"no DF", i64::from(r[6]), 0);
    }
    !t.failed()
}

/// ee_info of IP_RECVERR: the MTU, a parameter problem's pointer, else
/// 0; a reassembly timeout elsewhere is told to nobody (Linux
/// icmp_unreach)
fn ee_info(name: &'static [u8]) -> bool {
    const EAGAIN: i64 = -11;
    let mut t = T::new(name);
    let Some(w) = Wire::new(&mut t) else {
        return false;
    };
    let fd = sk::udp();
    bind(fd, ME, 0);
    t.eq(b"connect", sk::connect(fd, PEER, 6602), 0);
    t.eq(b"IP_RECVERR", setint(fd, IP_RECVERR, 1), 0);
    let port = sk::port(fd);
    let mut b = [0u8; 64];
    let cases = [
        ((11u8, 1u8), [0u8; 4], None),
        ((12, 0), [20, 1, 2, 3], Some(20)),
        ((3, 1), [1, 2, 3, 4], Some(0)),
        ((3, 4), [9, 9, 5, 0], Some(1280)),
        ((11, 0), [4, 3, 2, 1], Some(0)),
    ];
    for (tc, rest, info) in cases {
        let (mut m, mut p) = ([0u8; 64], [0u8; 96]);
        let k = icmp_err(tc, rest, port, (PEER, 6602), &mut m);
        let k = Ip::new(IPPROTO_ICMP, PEER, ME).build(&m[..k], &mut p);
        w.put_ip(&p[..k]);
        // POLLERR comes unasked
        sk::poll1(fd, 0, if info.is_some() { 1000 } else { 200 });
        let (r, _, ee, _, _) = crate::net::ipv4::icmp::recv_err(fd, &mut b);
        match (info, ee) {
            (None, _) => {
                t.eq(b"no error", r, EAGAIN);
            }
            (Some(want), Some(e)) => {
                t.eq(b"type", i64::from(e.ty), i64::from(tc.0));
                t.eq(b"ee_info", i64::from(e.info), want);
            }
            (Some(_), None) => {
                t.eq(b"error", r, 0);
            }
        }
    }
    close(fd);
    !t.failed()
}

/// An ICMP error about a packet of protocol 255 is an input error: no
/// IPPROTO_RAW socket hears of it, and no path MTU changes (Linux
/// icmp_socket_deliver, CVE-2026-46266; a reference kernel may be older)
fn err_proto_raw(name: &'static [u8]) -> bool {
    const IPPROTO_RAW: u8 = 255;
    const EAGAIN: i64 = -11;
    let mut t = T::new(name);
    let Some(w) = Wire::new(&mut t) else {
        return false;
    };
    let fd = sys_socket(AF_INET, SOCK_RAW, i32::from(IPPROTO_RAW)) as i32;
    t.ok(b"socket", fd >= 0, i64::from(fd));
    t.eq(b"IP_RECVERR", setint(fd, IP_RECVERR, 1), 0);
    let errors = || Mib::read(SNMP).map_or(-1, |m| m.val(b"Icmp", b"InErrors"));
    let before = errors();
    for (tc, rest) in [((3, 1), [0; 4]), ((3, 4), [0, 0, 3, 0xe8])] {
        let (mut m, mut p) = ([0u8; 64], [0u8; 96]);
        let k = icmp_err(tc, rest, 1, (PEER, 2), &mut m);
        m[8 + 9] = IPPROTO_RAW;
        m[2..4].fill(0);
        let c = csum(&m[..k]);
        m[2..4].copy_from_slice(&c.to_be_bytes());
        let k = Ip::new(IPPROTO_ICMP, PEER, ME).build(&m[..k], &mut p);
        w.put_ip(&p[..k]);
    }
    for _ in 0..100 {
        if errors() - before >= 2 {
            break;
        }
        sleep_ms(10);
    }
    let mut b = [0u8; 64];
    let r = crate::net::ipv4::icmp::recv_err(fd, &mut b).0;
    close(fd);
    if r >= 0 && crate::helpers::host_mode() {
        // Not fixed there
        return !t.failed();
    }
    t.eq(b"no error", r, EAGAIN);
    t.eq(b"InErrors", errors() - before, 2);
    let fd = sk::udp();
    sk::connect(fd, PEER, 6604);
    let mtu = sk::getint(fd, IP_MTU).1;
    t.eq(b"path MTU", i64::from(mtu), 1500);
    close(fd);
    !t.failed()
}

/// The ECN field of a reassembled datagram: CE if a fragment had it
/// among ECT ones; Not-ECT mixed with ECT is dropped (Linux
/// ip_frag_ecn_table)
fn frag_ecn(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(w) = Wire::new(&mut t) else {
        return false;
    };
    let rx = udp_on(6603);
    t.eq(b"IP_RECVTOS", setint(rx, IP_RECVTOS, 1), 0);
    let mut u = [0u8; 32];
    udp_dgram(1, 6603, &[5; 24], &mut u);
    // First fragment's TOS, second's, the whole's (-1: dropped)
    let cases = [
        (0x02u8, 0x03u8, 3i64),
        (0x01, 0x03, 3),
        (0x02, 0x01, 2),
        (0x03, 0x02, 3),
        (0x00, 0x00, 0),
        (0x00, 0x02, -1),
        (0x03, 0x00, -1),
    ];
    for (i, (a, b, want)) in cases.into_iter().enumerate() {
        for (tos, off) in [(a, 0usize), (b, 16)] {
            let mut ip = Ip::new(IPPROTO_UDP, PEER, ME);
            ip.tos = tos;
            ip.id = 0x6610 + i as u16;
            ip.frag = (off as u16 / 8) | if off == 0 { 0x2000 } else { 0 };
            let mut p = [0u8; 64];
            let k = ip.build(&u[off..off + 16], &mut p);
            w.put_ip(&p[..k]);
        }
        let (mut buf, mut ctl) = ([0u8; 64], [0u8; 64]);
        sk::poll1(rx, 1, if want < 0 { 200 } else { 1000 });
        let (r, _, cl) = sk::recv_msg(rx, &mut buf, &mut ctl, sk::MSG_DONTWAIT);
        let tos = cmsg_find(&ctl, cl, SOL_IP, sk::IP_TOS.name()).map_or(-2, |c| i64::from(c[0]));
        t.eq(b"TOS", if r == 24 { tos } else { -1 }, want);
    }
    close(rx);
    !t.failed()
}

/// An ARP packet's variable parts: operation, hardware type
pub fn arp(op: u8, hrd: u8, sha: [u8; 6], sip: [u8; 4], tha: [u8; 6], tip: [u8; 4]) -> [u8; 28] {
    let mut p = [0u8; 28];
    p[..8].copy_from_slice(&[0, hrd, 8, 0, 6, 4, 0, op]);
    p[8..14].copy_from_slice(&sha);
    p[14..18].copy_from_slice(&sip);
    p[18..24].copy_from_slice(&tha);
    p[24..28].copy_from_slice(&tip);
    p
}

/// Wait until the entry for `ip` has the address `ll`
pub fn has_ll(w: &mut Wire, ip: [u8; 4], ll: [u8; 6]) -> bool {
    for _ in 0..50 {
        if neigh_nl::get(&mut w.nl, w.host, 0, ip).is_ok_and(|n| n.ll == Some(ll)) {
            return true;
        }
        sleep_ms(10);
    }
    false
}

/// Requests from a group address (Microsoft NLB) and of IEEE 802.2
/// hardware type are answered (Linux arp_process)
fn arp_senders(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(mut w) = Wire::new(&mut t) else {
        return false;
    };
    let nlb = [0x03, 0xbf, 10, 66, 0, 9];
    for (hrd, sha, sip) in [
        (1u8, nlb, [10, 66, 0, 9]),
        (6, [2, 0x66, 0, 0, 0, 8], [10, 66, 0, 8]),
    ] {
        let q = arp(1, hrd, sha, sip, [0; 6], ME);
        w.put([0xff; 6], PEER_MAC, ETH_P_ARP, &q);
        let mut r = [0u8; 28];
        let n = w.next(ETH_P_ARP, 1000, &mut r, &|d| d[7] == 2);
        t.eq(b"reply", n as i64, 28);
        t.ok(b"to it", r[18..24] == sha, i64::from(r[18]));
        t.ok(b"learnt", has_ll(&mut w, sip, sha), i64::from(hrd));
    }
    !t.failed()
}

/// A gratuitous reply replaces an address learnt less than locktime ago
/// (Linux arp_is_garp); one that names another target does not
fn garp_reply(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(mut w) = Wire::new(&mut t) else {
        return false;
    };
    let ip = [10, 66, 0, 7];
    let (a, b, c) = (
        [2, 0x66, 0, 0, 0, 0xa],
        [2, 0x66, 0, 0, 0, 0xb],
        [2, 0x66, 0, 0, 0, 0xc],
    );
    // 10 s: the test must not outlast it
    let lock = c"/proc/sys/net/ipv4/neigh/ip0/locktime";
    t.ok(
        b"locktime",
        crate::proc::sysctl::write_file(lock, b"1000\n") > 0,
        0,
    );
    w.put([0xff; 6], a, ETH_P_ARP, &arp(1, 1, a, ip, [0; 6], ME));
    t.ok(b"learnt", has_ll(&mut w, ip, a), 0);
    w.put([0xff; 6], b, ETH_P_ARP, &arp(2, 1, b, ip, [0; 6], ip));
    sleep_ms(100);
    t.ok(b"no target: kept", has_ll(&mut w, ip, a), 0);
    w.put([0xff; 6], c, ETH_P_ARP, &arp(2, 1, c, ip, c, ip));
    t.ok(b"gratuitous: replaced", has_ll(&mut w, ip, c), 0);
    !t.failed()
}
