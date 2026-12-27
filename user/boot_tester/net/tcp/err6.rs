//! TCP over IPv6 where it follows tcp_v6_err and tcp_v6_rcv (hk and
//! Linux), next to the IPv4 path's same answers.
//!
//! - TCP6_ERR_EST: an ICMPv6 error about a segment of an established
//!   connection becomes the socket's error with IPV6_RECVERR and is not
//!   queued (only a handshake's is); without the option it is a soft
//!   error, which poll does not report; the connection goes on either
//!   way
//! - TCP6_SOFT_ERR: SO_ERROR reads that soft error, once
//! - TCP6_TOOBIG_WANT, _DONT, _INTERFACE, _OMIT: a packet too big
//!   lowers the connection's MSS unless the socket takes no path MTU
//!   from the network (IPV6_PMTUDISC_INTERFACE, IPV6_PMTUDISC_OMIT);
//!   IPV6_PMTUDISC_DONT still takes it. One that names an MTU below
//!   1280 lowers nothing, and none is an error of the socket's
//! - TCP_BAD_HDR: a segment too short for its header, or for the header
//!   length it states, is discarded and counted in InSegs alone; a
//!   header length below 20 bytes is counted in InErrs; IPv4 and IPv6

use hk_syscall::{
    AF_INET, AF_INET6, IPPROTO_TCP, IPV6_MTU_DISCOVER, IPV6_RECVERR, POLLERR, SOCK_DGRAM, SOCK_RAW,
    TCP_MAXSEG, sys_accept, sys_bind, sys_connect, sys_listen, sys_sendto, sys_socket,
};

use crate::harness::T;
use crate::helpers::sleep_ms;
use crate::net::icmp6_err::{DEST_UNREACH, icmp_socket, send_err};
use crate::net::ipv6::{LO6, sin6, sockname6, tcp6};
use crate::net::netlink::rtnl_ack::in_netns;
use crate::net::nl::*;
use crate::net::packet::raw::{Sll, bound, find};
use crate::net::sk::{
    EAGAIN, LO, MSG_DONTWAIT, MSG_ERRQUEUE, SO_ERROR, close, getint, poll1, recv, send, setint, sin,
};
use crate::net::tcp::snmp::Mib;

const ETH_P_IPV6: u16 = 0x86dd;
const NEXTHDR_TCP: u8 = 6;
const ADDR_UNREACH: u8 = 3;
const EHOSTUNREACH: i64 = 113;
const IPV6_HLEN: usize = 40;
const PKT_TOOBIG: u8 = 2;
const PMTUDISC_DONT: i32 = 0;
const PMTUDISC_INTERFACE: i32 = 4;
const PMTUDISC_OMIT: i32 = 5;

pub fn run_tests() {
    crate::helpers::println(b"=== TCP IPv6 Error Tests ===");
    in_netns(b"TCP6_ERR_EST", err_established);
    in_netns(b"TCP6_SOFT_ERR", soft_err);
    in_netns(b"TCP6_TOOBIG_WANT", toobig);
    in_netns(b"TCP6_TOOBIG_DONT", toobig);
    in_netns(b"TCP6_TOOBIG_INTERFACE", toobig);
    in_netns(b"TCP6_TOOBIG_OMIT", toobig);
    in_netns(b"TCP_BAD_HDR", bad_hdr);
}

/// A connection over ::1: (client, server end, client port, server port)
fn pair6(t: &mut T) -> (i32, i32, u16, u16) {
    let l = tcp6();
    t.eq(b"bind", sys_bind(l, &sin6(LO6, 0, 0)), 0);
    t.eq(b"listen", sys_listen(l, 4), 0);
    let lp = u16::from_be(sockname6(l).0.sin6_port);
    let c = tcp6();
    t.eq(b"connect", sys_connect(c, &sin6(LO6, lp, 0)), 0);
    let s = sys_accept(l) as i32;
    t.ok(b"accept", s >= 0, s.into());
    close(l);
    (c, s, u16::from_be(sockname6(c).0.sin6_port), lp)
}

/// Send one byte from `c` to `s` and return the sequence number after
/// it, read from the segment as lo carries it
fn next_seq(t: &mut T, tap: i32, c: i32, s: i32, cport: u16) -> u32 {
    let mut buf = [0u8; 256];
    t.eq(b"send", send(c, b"x", 0), 1);
    // A data segment of the client: IPv6, TCP, one byte after its header
    let ours = |f: &[u8], _: &Sll| {
        f.len() > IPV6_HLEN + 20
            && f[6] == NEXTHDR_TCP
            && f[IPV6_HLEN..IPV6_HLEN + 2] == cport.to_be_bytes()
            && f.len() == IPV6_HLEN + usize::from(f[IPV6_HLEN + 12] >> 4) * 4 + 1
    };
    let seq = find(tap, &mut buf, 2000, &ours).map(|_| {
        let h = &buf[IPV6_HLEN..];
        u32::from_be_bytes([h[4], h[5], h[6], h[7]])
    });
    t.ok(b"segment seen", seq.is_some(), 0);
    poll1(s, 1, 1000);
    t.eq(b"arrived", recv(s, &mut buf, MSG_DONTWAIT), 1);
    seq.unwrap_or(0).wrapping_add(1)
}

fn err_established(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(icmp) = icmp_socket(&mut t) else {
        return false;
    };
    let tap = bound(SOCK_DGRAM, ETH_P_IPV6, 1);
    for recverr in [true, false] {
        let (c, s, cport, sport) = pair6(&mut t);
        if recverr {
            t.eq(b"IPV6_RECVERR", setint(c, IPV6_RECVERR, 1), 0);
        }
        let seq = next_seq(&mut t, tap, c, s, cport);
        let ports = (cport, sport);
        let sent = send_err(icmp, DEST_UNREACH, ADDR_UNREACH, 0, NEXTHDR_TCP, ports, seq);
        t.eq(b"sent", sent, 0);
        let mut buf = [0u8; 16];
        // The socket's error with IPV6_RECVERR; else a soft error,
        // which poll does not report
        let wait = if recverr { 500 } else { 20 };
        let (_, rev) = poll1(c, 0, wait);
        t.eq(
            b"POLLERR",
            i64::from(rev & POLLERR != 0),
            i64::from(recverr),
        );
        if recverr {
            t.eq(b"SO_ERROR", i64::from(getint(c, SO_ERROR).1), EHOSTUNREACH);
            t.eq(b"SO_ERROR once", i64::from(getint(c, SO_ERROR).1), 0);
        }
        t.eq(b"not queued", recv(c, &mut buf, MSG_ERRQUEUE), EAGAIN);
        // The connection is as good as before
        t.eq(b"send after", send(c, b"y", 0), 1);
        poll1(s, 1, 1000);
        t.eq(b"arrives", recv(s, &mut buf, MSG_DONTWAIT), 1);
        close(c);
        close(s);
    }
    close(tap);
    close(icmp);
    !t.failed()
}

/// Linux sk_getsockopt: SO_ERROR with no error pending takes the soft
/// error (sk_err_soft)
fn soft_err(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(icmp) = icmp_socket(&mut t) else {
        return false;
    };
    let tap = bound(SOCK_DGRAM, ETH_P_IPV6, 1);
    let (c, s, cport, sport) = pair6(&mut t);
    let seq = next_seq(&mut t, tap, c, s, cport);
    let ports = (cport, sport);
    let sent = send_err(icmp, DEST_UNREACH, ADDR_UNREACH, 0, NEXTHDR_TCP, ports, seq);
    t.eq(b"sent", sent, 0);
    sleep_ms(20);
    t.eq(b"SO_ERROR", i64::from(getint(c, SO_ERROR).1), EHOSTUNREACH);
    t.eq(b"SO_ERROR once", i64::from(getint(c, SO_ERROR).1), 0);
    let mut buf = [0u8; 16];
    t.eq(b"send after", send(c, b"y", 0), 1);
    poll1(s, 1, 1000);
    t.eq(b"arrives", recv(s, &mut buf, MSG_DONTWAIT), 1);
    for fd in [c, s, tap, icmp] {
        close(fd);
    }
    !t.failed()
}

/// The MSS of `c` before and after a packet too big for `mtu` about
/// its next segment, which is no error of the socket's whatever
/// becomes of it
fn mss_after_toobig(t: &mut T, icmp: i32, tap: i32, disc: Option<i32>, mtu: u32) -> (i64, i64) {
    let (c, s, cport, sport) = pair6(t);
    if let Some(d) = disc {
        t.eq(b"IPV6_MTU_DISCOVER", setint(c, IPV6_MTU_DISCOVER, d), 0);
    }
    let seq = next_seq(t, tap, c, s, cport);
    let before = i64::from(getint(c, TCP_MAXSEG).1);
    let sent = send_err(icmp, PKT_TOOBIG, 0, mtu, NEXTHDR_TCP, (cport, sport), seq);
    t.eq(b"sent", sent, 0);
    sleep_ms(20);
    let after = i64::from(getint(c, TCP_MAXSEG).1);
    t.eq(b"no error", getint(c, SO_ERROR).1.into(), 0);
    close(c);
    close(s);
    (before, after)
}

/// One socket setting in a namespace of its own: a path MTU that is
/// taken stays with the route to ::1
fn toobig(name: &'static [u8]) -> bool {
    // Linux ip6_sk_accept_pmtu: all but INTERFACE and OMIT
    let (disc, lowers) = match name {
        b"TCP6_TOOBIG_DONT" => (Some(PMTUDISC_DONT), true),
        b"TCP6_TOOBIG_INTERFACE" => (Some(PMTUDISC_INTERFACE), false),
        b"TCP6_TOOBIG_OMIT" => (Some(PMTUDISC_OMIT), false),
        _ => (None, true),
    };
    let mut t = T::new(name);
    let Some(icmp) = icmp_socket(&mut t) else {
        return false;
    };
    let tap = bound(SOCK_DGRAM, ETH_P_IPV6, 1);
    // An MTU below IPv6's least is not believed (tcp_v6_err)
    let (before, after) = mss_after_toobig(&mut t, icmp, tap, disc, 1000);
    t.ok(b"mss before", before > 1280, before);
    t.eq(b"below 1280: kept", after, before);
    let (before, after) = mss_after_toobig(&mut t, icmp, tap, disc, 1280);
    if lowers {
        t.ok(b"lowered", after <= 1280 - 40 - 20, after);
    } else {
        t.eq(b"kept", after, before);
    }
    close(tap);
    close(icmp);
    !t.failed()
}

/// (InSegs, InErrs) of this namespace
fn tcp_in() -> (i64, i64) {
    Mib::read(c"/proc/net/snmp").map_or((-1, -1), |m| {
        (m.val(b"Tcp", b"InSegs"), m.val(b"Tcp", b"InErrs"))
    })
}

fn bad_hdr(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(mut nl) = Nl::open() else {
        return false;
    };
    t.eq(b"lo up", set_link_up(&mut nl, 1, true).into(), 0);
    let raw4 = sys_socket(AF_INET, SOCK_RAW, IPPROTO_TCP) as i32;
    let raw6 = sys_socket(AF_INET6, SOCK_RAW, IPPROTO_TCP) as i32;
    t.ok(b"raw sockets", raw4 >= 0 && raw6 >= 0, raw6.into());
    // A header that states `doff` words
    let seg = |doff: u8| {
        let mut h = [0u8; 20];
        h[0..2].copy_from_slice(&7u16.to_be_bytes());
        h[2..4].copy_from_slice(&9u16.to_be_bytes());
        h[12] = doff << 4;
        h
    };
    // (stated header words, bytes sent, InErrs counts it)
    let cases: [(u8, usize, i64, &[u8]); 3] = [
        (5, 10, 0, b"short"),
        (6, 20, 0, b"short for doff"),
        (4, 20, 1, b"doff below 5"),
    ];
    for v6 in [false, true] {
        for (doff, len, errs, why) in cases {
            let h = seg(doff);
            let (segs0, errs0) = tcp_in();
            let n = if v6 {
                sys_sendto(raw6, &h[..len], 0, &sin6(LO6, 0, 0))
            } else {
                sys_sendto(raw4, &h[..len], 0, &sin(LO, 0))
            };
            t.eq(b"sent", n, len as i64);
            sleep_ms(10);
            let (segs1, errs1) = tcp_in();
            t.eq(b"InSegs", segs1 - segs0, 1);
            t.ok(
                why,
                errs1 - errs0 == errs,
                i64::from(v6) * 10 + errs1 - errs0,
            );
        }
    }
    close(raw4);
    close(raw6);
    !t.failed()
}
