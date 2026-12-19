//! What the host takes from the wire and how it answers

use super::*;
use crate::net::packet::recv_ll;
use crate::net::rtnl_ack::in_netns;
use crate::net::sk::{self, ANY, SOL_IP, SOL_SOCKET, bind, close, cmsg_find, setint};

pub fn run_tests() {
    in_netns(b"IP_BCAST_SELF", bcast_self);
    in_netns(b"IP_ZERO_BCAST", zero_bcast);
    in_netns(b"ICMP_REPLY_DF", reply_df);
    in_netns(b"ICMP_EE_INFO", ee_info);
    in_netns(b"IP_FRAG_ECN", frag_ecn);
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
    t.eq(
        b"SO_BROADCAST",
        setint(tx, SOL_SOCKET, sk::SO_BROADCAST, 1),
        0,
    );
    t.eq(
        b"device",
        setint(tx, SOL_SOCKET, 62, w.host as i32), // SO_BINDTOIFINDEX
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
    t.eq(b"IP_RECVERR", setint(fd, SOL_IP, sk::IP_RECVERR, 1), 0);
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
        let (r, _, ee, _, _) = crate::net::icmp::recv_err(fd, &mut b);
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

/// The ECN field of a reassembled datagram: CE if a fragment had it
/// among ECT ones; Not-ECT mixed with ECT is dropped (Linux
/// ip_frag_ecn_table)
fn frag_ecn(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(w) = Wire::new(&mut t) else {
        return false;
    };
    let rx = udp_on(6603);
    t.eq(b"IP_RECVTOS", setint(rx, SOL_IP, sk::IP_RECVTOS, 1), 0);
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
        let tos = cmsg_find(&ctl, cl, SOL_IP, sk::IP_TOS).map_or(-2, |c| i64::from(c[0]));
        t.eq(b"TOS", if r == 24 { tos } else { -1 }, want);
    }
    close(rx);
    !t.failed()
}
