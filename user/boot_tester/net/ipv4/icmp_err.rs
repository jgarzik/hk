//! ICMPv4 errors where the socket's family or state decides what
//! becomes of them (hk and Linux: __udp4_lib_err, tcp_v4_err,
//! ip_icmp_error, ipv6_recv_error). The errors are made by hand on a
//! raw ICMP socket, each quoting a packet the socket could have sent.
//!
//! - ICMP_DUAL_UDP: an AF_INET6 UDP socket whose peer is v4-mapped goes
//!   by IP_RECVERR for an ICMPv4 error; IPV6_RECVERR is the IPv6
//!   path's alone. What is queued reads in the socket's family: an
//!   IPV6_RECVERR message with v4-mapped addresses
//! - ICMP_DUAL_TCP: the same for an established TCP connection: the
//!   error is the socket's with IP_RECVERR and a soft one without
//! - ICMP_SYN_QUEUED: the error that ends a TCP handshake is queued for
//!   MSG_ERRQUEUE whether or not the socket set IP_RECVERR
//! - ICMP_ERR_PURGE: IP_RECVERR turned off drops what is queued

use hk_syscall::{
    AF_INET, AF_INET6, IP_RECVERR, IPV6_RECVERR, IoOut, MsgIn, POLLERR, SOCK_DGRAM, SOCK_NONBLOCK,
    SOCK_RAW, SOCK_STREAM, SOL_IPV6, SockAddrIn6, sys_accept, sys_bind, sys_connect, sys_listen,
    sys_recvmsg, sys_sendto, sys_socket,
};

use crate::harness::T;
use crate::helpers::sleep_ms;
use crate::net::device::dev_gone::configure;
use crate::net::device::vdev::create_dummy_req;
use crate::net::ipv4::icmp::{EHOSTUNREACH, SO_EE_ORIGIN_ICMP, recv_err};
use crate::net::ipv4::raw::csum;
use crate::net::netlink::rtnl_ack::in_netns;
use crate::net::nl::*;
use crate::net::packet::raw::{ETH_P_ALL, ETH_P_IP, Sll, bound, find};
use crate::net::sk::*;

const DEST_UNREACH: u8 = 3;
const NET_UNREACH: u8 = 0;
const HOST_UNREACH: u8 = 1;
const PORT_UNREACH: u8 = 3;
const IPPROTO_ICMP: i32 = 1;
const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;
const IP_HLEN: usize = 20;
/// The discard port: nobody listens
const PEER: u16 = 9;
const ENETUNREACH_N: i64 = 101;
const ECONNREFUSED_N: i64 = 111;
const EHOSTUNREACH_N: i64 = 113;
const EINPROGRESS_N: i64 = -115;
/// ::ffff:127.0.0.1
const LO_MAPPED: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1];

pub fn run_tests() {
    crate::helpers::println(b"=== ICMP Socket Error Tests ===");
    in_netns(b"ICMP_DUAL_UDP", dual_udp);
    in_netns(b"ICMP_DUAL_TCP", dual_tcp);
    crate::net::device::vdev::ensure_vdev_modules();
    in_netns(b"ICMP_SYN_QUEUED", syn_queued);
    in_netns(b"ICMP_ERR_PURGE", purge);
}

fn purge(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(icmp) = icmp_socket(&mut t) else {
        return false;
    };
    let u = udp();
    t.eq(b"bind", bind(u, LO, 0), 0);
    t.eq(b"connect", connect(u, LO, PEER), 0);
    t.eq(b"on", setint(u, IP_RECVERR, 1), 0);
    for _ in 0..2 {
        let sent = send_err(icmp, NET_UNREACH, IPPROTO_UDP, (LO, LO), (port(u), PEER), 0);
        t.eq(b"sent", sent, 0);
    }
    poll1(u, 0, 500);
    sleep_ms(20);
    let mut buf = [0u8; 16];
    let r = recv(u, &mut buf, MSG_ERRQUEUE);
    t.ok(b"queued", r >= 0, r);
    t.eq(b"off", setint(u, IP_RECVERR, 0), 0);
    t.eq(b"purged", recv(u, &mut buf, MSG_ERRQUEUE), EAGAIN);
    close(u);
    close(icmp);
    !t.failed()
}

/// A raw ICMP socket with lo up
fn icmp_socket(t: &mut T) -> Option<i32> {
    let mut nl = Nl::open()?;
    t.eq(b"lo up", set_link_up(&mut nl, 1, true).into(), 0);
    let s = sys_socket(AF_INET, SOCK_RAW, IPPROTO_ICMP) as i32;
    t.ok(b"raw icmp", s >= 0, s.into());
    Some(s)
}

/// Send to `src` the destination unreachable `code` about a packet of
/// `proto` from `src` to `dst` whose transport header starts with
/// `ports` and goes on with `word` (a TCP sequence number)
fn send_err(
    icmp: i32,
    code: u8,
    proto: u8,
    (src, dst): ([u8; 4], [u8; 4]),
    ports: (u16, u16),
    word: u32,
) -> i64 {
    let mut p = [0u8; 8 + IP_HLEN + 8];
    (p[0], p[1]) = (DEST_UNREACH, code);
    // The quoted IP header: 28 bytes in all
    let q = &mut p[8..];
    (q[0], q[3], q[8], q[9]) = (0x45, 28, 64, proto);
    q[12..16].copy_from_slice(&src);
    q[16..20].copy_from_slice(&dst);
    q[20..22].copy_from_slice(&ports.0.to_be_bytes());
    q[22..24].copy_from_slice(&ports.1.to_be_bytes());
    q[24..28].copy_from_slice(&word.to_be_bytes());
    let c = csum(&p);
    p[2..4].copy_from_slice(&c.to_be_bytes());
    sys_sendto(icmp, &p, 0, &sin(src, 0)) - p.len() as i64
}

/// What recvmsg(MSG_ERRQUEUE) gives an AF_INET6 socket
struct Queued {
    /// sock_extended_err: errno, origin, type, code
    ee: (u32, u8, u8, u8),
    /// The offender's family and address
    offender: (u16, [u8; 16]),
    /// msg_name: the address and port the packet went to
    to: ([u8; 16], u16),
}

fn queued6(fd: i32) -> Result<Queued, i64> {
    let (mut buf, mut ctl) = ([0u8; 64], [0u8; 128]);
    let mut name = SockAddrIn6::any();
    let iov = [IoOut::new(&mut buf)];
    let mut m = MsgIn::new(&iov).name(&mut name).control(&mut ctl);
    let r = sys_recvmsg(fd, &mut m, MSG_ERRQUEUE);
    let clen = m.control_len();
    if r < 0 {
        return Err(r);
    }
    let d = cmsg_find(&ctl, clen, SOL_IPV6, IPV6_RECVERR.name()).ok_or(-1i64)?;
    if d.len() < 16 + 28 {
        return Err(-2);
    }
    let mut off = [0u8; 16];
    off.copy_from_slice(&d[24..40]);
    Ok(Queued {
        ee: (
            u32::from_ne_bytes([d[0], d[1], d[2], d[3]]),
            d[4],
            d[5],
            d[6],
        ),
        offender: (u16::from_ne_bytes([d[16], d[17]]), off),
        to: (name.sin6_addr, u16::from_be(name.sin6_port)),
    })
}

/// An AF_INET6 UDP socket from 127.0.0.1 to its discard port, and its
/// own port
fn mapped_udp() -> (i32, u16) {
    let u = sys_socket(AF_INET6, SOCK_DGRAM, 0) as i32;
    sys_bind(u, &SockAddrIn6::new(LO_MAPPED, 0, 0));
    sys_connect(u, &SockAddrIn6::new(LO_MAPPED, PEER, 0));
    let mut a = SockAddrIn6::any();
    let mut len = size_of::<SockAddrIn6>() as u32;
    hk_syscall::sys_getsockname(u, &mut a, &mut len);
    (u, u16::from_be(a.sin6_port))
}

fn dual_udp(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(icmp) = icmp_socket(&mut t) else {
        return false;
    };
    let mut buf = [0u8; 16];
    // IPV6_RECVERR is not asked about an ICMPv4 error: a soft one is
    // nothing to the socket, a hard one its error, neither is queued
    for (code, want) in [(NET_UNREACH, 0), (PORT_UNREACH, ECONNREFUSED_N)] {
        let (u, port) = mapped_udp();
        t.eq(b"IPV6_RECVERR", setint(u, IPV6_RECVERR, 1), 0);
        let sent = send_err(icmp, code, IPPROTO_UDP, (LO, LO), (port, PEER), 0);
        t.eq(b"sent", sent, 0);
        if want != 0 {
            poll1(u, 0, 500);
        } else {
            sleep_ms(20);
        }
        t.eq(b"v6 option: error", i64::from(getint(u, SO_ERROR).1), want);
        t.eq(
            b"v6 option: not queued",
            recv(u, &mut buf, MSG_ERRQUEUE),
            EAGAIN,
        );
        close(u);
    }
    // IP_RECVERR is: the soft error is queued, in the socket's family
    let (u, port) = mapped_udp();
    t.eq(b"IP_RECVERR", setint(u, IP_RECVERR, 1), 0);
    let sent = send_err(icmp, NET_UNREACH, IPPROTO_UDP, (LO, LO), (port, PEER), 0);
    t.eq(b"sent", sent, 0);
    poll1(u, 0, 500);
    match queued6(u) {
        Ok(q) => {
            let want = (ENETUNREACH_N as u32, SO_EE_ORIGIN_ICMP, DEST_UNREACH, 0);
            t.ok(b"ee", q.ee == want, q.ee.0.into());
            t.ok(
                b"offender",
                q.offender == (AF_INET6 as u16, LO_MAPPED),
                q.offender.0.into(),
            );
            t.ok(b"name", q.to == (LO_MAPPED, PEER), q.to.1.into());
        }
        Err(e) => {
            t.ok(b"queued", false, e);
        }
    }
    t.eq(b"queue empty", recv(u, &mut buf, MSG_ERRQUEUE), EAGAIN);
    close(u);
    close(icmp);
    !t.failed()
}

/// The next segment of the connection from 127.0.0.1 port `cport`:
/// one byte is sent from `c` to `s`, and the sequence number after it
/// read from the segment as lo carries it
fn next_seq(t: &mut T, tap: i32, c: i32, s: i32, cport: u16) -> u32 {
    let mut buf = [0u8; 256];
    t.eq(b"send", send(c, b"x", 0), 1);
    let ours = |f: &[u8], _: &Sll| {
        f.len() > IP_HLEN + 20
            && f[9] == IPPROTO_TCP
            && f[IP_HLEN..IP_HLEN + 2] == cport.to_be_bytes()
            && f.len() == IP_HLEN + usize::from(f[IP_HLEN + 12] >> 4) * 4 + 1
    };
    let seq = find(tap, &mut buf, 2000, &ours).map(|_| {
        let h = &buf[IP_HLEN..];
        u32::from_be_bytes([h[4], h[5], h[6], h[7]])
    });
    t.ok(b"segment seen", seq.is_some(), 0);
    poll1(s, 1, 1000);
    t.eq(b"arrived", recv(s, &mut buf, MSG_DONTWAIT), 1);
    seq.unwrap_or(0).wrapping_add(1)
}

fn dual_tcp(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(icmp) = icmp_socket(&mut t) else {
        return false;
    };
    let tap = bound(SOCK_DGRAM, ETH_P_IP, 1);
    for (opt, why, hard) in [
        (IPV6_RECVERR, &b"IPV6_RECVERR"[..], false),
        (IP_RECVERR, b"IP_RECVERR", true),
    ] {
        let l = tcp();
        t.eq(b"bind", bind(l, LO, 0), 0);
        t.eq(b"listen", sys_listen(l, 4), 0);
        let c = sys_socket(AF_INET6, SOCK_STREAM, 0) as i32;
        let to = SockAddrIn6::new(LO_MAPPED, port(l), 0);
        t.eq(b"connect", sys_connect(c, &to), 0);
        let s = sys_accept(l) as i32;
        t.ok(b"accept", s >= 0, s.into());
        let mut a = SockAddrIn6::any();
        let mut len = size_of::<SockAddrIn6>() as u32;
        hk_syscall::sys_getsockname(c, &mut a, &mut len);
        let ports = (u16::from_be(a.sin6_port), port(l));
        t.eq(why, setint(c, opt, 1), 0);
        let seq = next_seq(&mut t, tap, c, s, ports.0);
        let sent = send_err(icmp, HOST_UNREACH, IPPROTO_TCP, (LO, LO), ports, seq);
        t.eq(b"sent", sent, 0);
        let (_, rev) = poll1(c, 0, if hard { 500 } else { 20 });
        t.ok(why, (rev & POLLERR != 0) == hard, rev.into());
        // Either way SO_ERROR has it: the socket's error or the soft one
        t.eq(
            b"SO_ERROR",
            i64::from(getint(c, SO_ERROR).1),
            EHOSTUNREACH_N,
        );
        for fd in [c, s, l] {
            close(fd);
        }
    }
    close(tap);
    close(icmp);
    !t.failed()
}

fn syn_queued(name: &'static [u8]) -> bool {
    const HERE: [u8; 4] = [10, 9, 8, 1];
    const THERE: [u8; 4] = [10, 9, 8, 2];
    let mut t = T::new(name);
    let Some(icmp) = icmp_socket(&mut t) else {
        return false;
    };
    let Some(mut nl) = Nl::open() else {
        return false;
    };
    // A device that takes every packet and answers none
    t.eq(b"dummy", create_dummy_req(&mut nl, b"ie0\0"), 0);
    let Some(idx) = configure(&mut t, &mut nl, b"ie0\0", HERE) else {
        return false;
    };
    // Only a socket for every protocol sees what a device sends
    let tap = bound(SOCK_DGRAM, ETH_P_ALL, idx as i32);
    let c = sys_socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0) as i32;
    t.eq(b"connect", connect(c, THERE, PEER), EINPROGRESS_N);
    let mut buf = [0u8; 128];
    let syn = |f: &[u8], _: &Sll| {
        f.len() >= IP_HLEN + 20
            && f[0] == 0x45
            && f[9] == IPPROTO_TCP
            && f[IP_HLEN + 2..IP_HLEN + 4] == [0, 9]
    };
    let seen = find(tap, &mut buf, 2000, &syn).is_some();
    t.ok(b"SYN seen", seen, 0);
    let h = &buf[IP_HLEN..];
    let sport = u16::from_be_bytes([h[0], h[1]]);
    let isn = u32::from_be_bytes([h[4], h[5], h[6], h[7]]);
    let sent = send_err(
        icmp,
        HOST_UNREACH,
        IPPROTO_TCP,
        (HERE, THERE),
        (sport, PEER),
        isn,
    );
    t.eq(b"sent", sent, 0);
    let (_, rev) = poll1(c, 0, 1000);
    t.ok(b"POLLERR", rev & POLLERR != 0, rev.into());
    t.eq(
        b"SO_ERROR",
        i64::from(getint(c, SO_ERROR).1),
        EHOSTUNREACH_N,
    );
    // Queued without IP_RECVERR: the quoted TCP header is the data
    let (r, _, ee, addr, to_port) = recv_err(c, &mut buf);
    t.eq(b"queued", r, 8);
    t.ok(b"name", (addr, to_port) == (THERE, PEER), to_port.into());
    match ee {
        Some(e) => {
            let got = (i64::from(e.errno), e.origin, e.ty, e.code);
            let want = (-EHOSTUNREACH, SO_EE_ORIGIN_ICMP, DEST_UNREACH, HOST_UNREACH);
            t.ok(b"ee", got == want, e.errno.into());
            t.ok(b"offender", e.offender == HERE, e.off_family.into());
        }
        None => {
            t.ok(b"ee", false, 0);
        }
    }
    t.eq(b"queue empty", recv(c, &mut buf, MSG_ERRQUEUE), EAGAIN);
    for fd in [c, tap, icmp] {
        close(fd);
    }
    !t.failed()
}
