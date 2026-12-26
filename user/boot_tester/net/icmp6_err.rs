//! ICMPv6 errors as a UDP socket sees them (hk and Linux:
//! icmpv6_err_convert with its tab_unreach, __udp6_lib_err). The errors
//! are made by hand on a raw ICMPv6 socket over lo, each quoting a
//! datagram that a connected UDP socket could have sent.
//!
//! - ICMP6_ERR_UDP: which errno each type and code gives, and whether a
//!   socket without IPV6_RECVERR gets it at all (only the fatal ones);
//!   with IPV6_RECVERR the queued error carries the same errno
//! - ICMP6_ERR_TOOBIG: packet too big fails the socket with EMSGSIZE
//!   unless it does no path MTU discovery (IPV6_PMTUDISC_DONT) or takes
//!   no path MTUs (IPV6_PMTUDISC_INTERFACE)

use hk_syscall::{
    AF_INET6, IPPROTO_ICMPV6, IPV6_MTU_DISCOVER, IPV6_RECVERR, SOCK_RAW, SOL_IPV6, sys_bind,
    sys_connect, sys_sendto, sys_socket,
};

use crate::harness::T;
use crate::helpers::sleep_ms;
use crate::net::ipv6::{LO6, sin6, sockname6, udp6};
use crate::net::netlink::rtnl_ack::in_netns;
use crate::net::nl::*;
use crate::net::sk::{
    EAGAIN, MSG_ERRQUEUE, SO_ERROR, close, cmsg_find, getint, poll1, recv_msg, setint,
};

const EPROTO: i64 = 71;
const EMSGSIZE: i64 = 90;
const EACCES: i64 = 13;
const ENETUNREACH: i64 = 101;
const ECONNREFUSED: i64 = 111;
const EHOSTUNREACH: i64 = 113;

pub const DEST_UNREACH: u8 = 1;
const PKT_TOOBIG: u8 = 2;
const TIME_EXCEED: u8 = 3;
const PARAMPROB: u8 = 4;

const NEXTHDR_UDP: u8 = 17;
const SO_EE_ORIGIN_ICMP6: u8 = 3;
/// The discard port: nobody listens
const PEER: u16 = 9;
const PMTUDISC_DONT: i32 = 0;
const PMTUDISC_INTERFACE: i32 = 4;

pub fn run_tests() {
    crate::helpers::println(b"=== ICMPv6 Error Tests ===");
    in_netns(b"ICMP6_ERR_UDP", udp_errs);
    in_netns(b"ICMP6_ERR_TOOBIG", toobig);
}

/// A raw ICMPv6 socket with lo up
pub fn icmp_socket(t: &mut T) -> Option<i32> {
    let mut nl = Nl::open()?;
    t.eq(b"lo up", set_link_up(&mut nl, 1, true).into(), 0);
    let s = sys_socket(AF_INET6, SOCK_RAW, IPPROTO_ICMPV6) as i32;
    t.ok(b"raw icmpv6", s >= 0, s.into());
    Some(s)
}

/// Send over lo the ICMPv6 error (`ty`, `code`, `info`) about a packet
/// of protocol `proto` from ::1 port `sport` to ::1 port `dport`,
/// whose transport header goes on with `word` (a TCP sequence number)
pub fn send_err(
    icmp: i32,
    ty: u8,
    code: u8,
    info: u32,
    proto: u8,
    ports: (u16, u16),
    word: u32,
) -> i64 {
    let mut p = [0u8; 8 + 40 + 8];
    (p[0], p[1]) = (ty, code);
    p[4..8].copy_from_slice(&info.to_be_bytes());
    // The quoted IPv6 header: version 6, 8 bytes of payload
    let q = &mut p[8..];
    q[0] = 0x60;
    q[4..6].copy_from_slice(&8u16.to_be_bytes());
    (q[6], q[7]) = (proto, 64);
    q[8..24].copy_from_slice(&LO6);
    q[24..40].copy_from_slice(&LO6);
    q[40..42].copy_from_slice(&ports.0.to_be_bytes());
    q[42..44].copy_from_slice(&ports.1.to_be_bytes());
    q[44..48].copy_from_slice(&word.to_be_bytes());
    sys_sendto(icmp, &p, 0, &sin6(LO6, 0, 0)) - p.len() as i64
}

/// A UDP socket on ::1 connected to the discard port, and its port
fn connected(recverr: bool) -> (i32, u16) {
    let u = udp6();
    sys_bind(u, &sin6(LO6, 0, 0));
    sys_connect(u, &sin6(LO6, PEER, 0));
    if recverr {
        setint(u, IPV6_RECVERR, 1);
    }
    (u, u16::from_be(sockname6(u).0.sin6_port))
}

/// The socket's error once an ICMPv6 error had time to arrive: at once
/// when one is reported, after a short wait when none is
fn so_error(u: i32, want: i64) -> i64 {
    if want != 0 {
        poll1(u, 0, 500);
    } else {
        sleep_ms(20);
    }
    i64::from(getint(u, SO_ERROR).1)
}

/// The queued error's (errno, origin, type, code), or the failure
fn queued(u: i32) -> Result<(i64, u8, u8, u8), i64> {
    let (mut buf, mut ctl) = ([0u8; 64], [0u8; 128]);
    let (r, _, clen) = recv_msg(u, &mut buf, &mut ctl, MSG_ERRQUEUE);
    if r < 0 {
        return Err(r);
    }
    let ee = cmsg_find(&ctl, clen, SOL_IPV6, IPV6_RECVERR.name()).ok_or(-1i64)?;
    if ee.len() < 16 {
        return Err(-2);
    }
    let errno = u32::from_ne_bytes([ee[0], ee[1], ee[2], ee[3]]);
    Ok((errno.into(), ee[4], ee[5], ee[6]))
}

fn udp_errs(name: &'static [u8]) -> bool {
    // (type, code, IPV6_RECVERR, the socket's error)
    const CASES: [(u8, u8, bool, i64); 15] = [
        (DEST_UNREACH, 0, true, ENETUNREACH),
        (DEST_UNREACH, 0, false, 0),
        (DEST_UNREACH, 1, false, EACCES),
        (DEST_UNREACH, 2, true, EHOSTUNREACH),
        (DEST_UNREACH, 3, true, EHOSTUNREACH),
        (DEST_UNREACH, 3, false, 0),
        (DEST_UNREACH, 4, false, ECONNREFUSED),
        (DEST_UNREACH, 5, false, EACCES),
        (DEST_UNREACH, 6, false, EACCES),
        // A code past the table is a fatal EPROTO
        (DEST_UNREACH, 7, false, EPROTO),
        (DEST_UNREACH, 200, true, EPROTO),
        (TIME_EXCEED, 0, true, EHOSTUNREACH),
        (TIME_EXCEED, 0, false, 0),
        (PARAMPROB, 0, false, EPROTO),
        (PARAMPROB, 1, true, EPROTO),
    ];
    let mut t = T::new(name);
    let Some(icmp) = icmp_socket(&mut t) else {
        return false;
    };
    for (i, (ty, code, recverr, want)) in CASES.into_iter().enumerate() {
        let (u, port) = connected(recverr);
        let sent = send_err(icmp, ty, code, 0, NEXTHDR_UDP, (port, PEER), 0);
        t.eq(b"sent", sent, 0);
        if recverr {
            // Reading the queued error clears the socket's, so first
            poll1(u, 0, 500);
            let q = queued(u);
            let want_q = (want, SO_EE_ORIGIN_ICMP6, ty, code);
            t.ok(b"queued", q == Ok(want_q), i as i64);
            t.eq(b"queue empty", queued(u).err().unwrap_or(0), EAGAIN);
        } else {
            let got = so_error(u, want);
            t.ok(b"error", got == want, i as i64 * 1000 + got);
            t.eq(b"nothing queued", queued(u).err().unwrap_or(0), EAGAIN);
        }
        close(u);
    }
    close(icmp);
    !t.failed()
}

fn toobig(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(icmp) = icmp_socket(&mut t) else {
        return false;
    };
    let cases: [(Option<i32>, i64, &[u8]); 3] = [
        (None, EMSGSIZE, b"want"),
        (Some(PMTUDISC_DONT), 0, b"dont"),
        (Some(PMTUDISC_INTERFACE), 0, b"interface"),
    ];
    for (disc, want, why) in cases {
        let (u, port) = connected(false);
        if let Some(d) = disc {
            t.eq(b"IPV6_MTU_DISCOVER", setint(u, IPV6_MTU_DISCOVER, d), 0);
        }
        let sent = send_err(icmp, PKT_TOOBIG, 0, 1280, NEXTHDR_UDP, (port, PEER), 0);
        t.eq(b"sent", sent, 0);
        t.eq(why, so_error(u, want), want);
        close(u);
    }
    close(icmp);
    !t.failed()
}
