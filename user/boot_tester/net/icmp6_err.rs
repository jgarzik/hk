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
//! - ICMP6_ERR_PAYLOAD: the queued error's data is what the offending
//!   datagram carried, as far as the error quotes it (ipv6_icmp_error)
//! - ICMP6_ERR_PURGE: IPV6_RECVERR turned off drops what is queued
//! - ICMP6_ERR_RXINFO: the hop limit, traffic class and destination a
//!   queued error reports (IPV6_HOPLIMIT, IPV6_TCLASS, IPV6_PKTINFO)
//!   are those of the error packet itself (ipv6_recv_error)

use hk_syscall::{
    AF_INET6, IPPROTO_ICMPV6, IPV6_HOPLIMIT, IPV6_MTU_DISCOVER, IPV6_PKTINFO, IPV6_RECVERR,
    IPV6_RECVHOPLIMIT, IPV6_RECVPKTINFO, IPV6_RECVTCLASS, IPV6_TCLASS, IPV6_UNICAST_HOPS, SOCK_RAW,
    SOL_IPV6, sys_bind, sys_connect, sys_sendto, sys_socket,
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
pub const ENETUNREACH: i64 = 101;
pub const ECONNREFUSED: i64 = 111;
const EHOSTUNREACH: i64 = 113;

pub const DEST_UNREACH: u8 = 1;
pub const PKT_TOOBIG: u8 = 2;
const TIME_EXCEED: u8 = 3;
const PARAMPROB: u8 = 4;

pub const NEXTHDR_UDP: u8 = 17;
const NEXTHDR_DEST: u8 = 60;
pub const SO_EE_ORIGIN_ICMP6: u8 = 3;
/// The discard port: nobody listens
pub const PEER: u16 = 9;
const PMTUDISC_DONT: i32 = 0;
const PMTUDISC_INTERFACE: i32 = 4;

pub fn run_tests() {
    crate::helpers::println(b"=== ICMPv6 Error Tests ===");
    in_netns(b"ICMP6_ERR_UDP", udp_errs);
    in_netns(b"ICMP6_ERR_TOOBIG", toobig);
    in_netns(b"ICMP6_ERR_PAYLOAD", payload);
    in_netns(b"ICMP6_ERR_PURGE", purge);
    in_netns(b"ICMP6_ERR_RXINFO", rxinfo);
}

fn rxinfo(name: &'static [u8]) -> bool {
    const PORT_UNREACH: u8 = 4;
    let mut t = T::new(name);
    let Some(icmp) = icmp_socket(&mut t) else {
        return false;
    };
    // The error packet's own hop limit and traffic class
    t.eq(b"hops", setint(icmp, IPV6_UNICAST_HOPS, 33), 0);
    t.eq(b"class", setint(icmp, IPV6_TCLASS, 0x28), 0);
    let (u, port) = connected(true);
    for o in [IPV6_RECVHOPLIMIT, IPV6_RECVTCLASS, IPV6_RECVPKTINFO] {
        t.eq(b"option", setint(u, o, 1), 0);
    }
    let sent = send_err(
        icmp,
        DEST_UNREACH,
        PORT_UNREACH,
        0,
        NEXTHDR_UDP,
        (port, PEER),
        0,
    );
    t.eq(b"sent", sent, 0);
    poll1(u, 0, 500);
    let (mut buf, mut ctl) = ([0u8; 64], [0u8; 256]);
    let (r, _, clen) = recv_msg(u, &mut buf, &mut ctl, MSG_ERRQUEUE);
    t.ok(b"queued", r >= 0, r);
    let int = |ty: i32| {
        cmsg_find(&ctl, clen, SOL_IPV6, ty)
            .and_then(|d| d.first_chunk::<4>())
            .map_or(-1, |b| i64::from(i32::from_ne_bytes(*b)))
    };
    t.eq(b"hop limit", int(IPV6_HOPLIMIT.name()), 33);
    t.eq(b"traffic class", int(IPV6_TCLASS.name()), 0x28);
    let to = cmsg_find(&ctl, clen, SOL_IPV6, IPV6_PKTINFO.name());
    t.ok(
        b"sent to",
        to.is_some_and(|d| d.len() >= 20 && d[..16] == LO6 && d[16..20] == 1i32.to_ne_bytes()),
        to.map_or(-1, |d| d.len() as i64),
    );
    close(u);
    close(icmp);
    !t.failed()
}

fn purge(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(icmp) = icmp_socket(&mut t) else {
        return false;
    };
    let (u, port) = connected(true);
    let mut q = [0u8; 96];
    let n = quote6(&mut q, NEXTHDR_UDP, false, &udp_hdr(port, 0));
    for _ in 0..2 {
        t.eq(b"sent", send_quote(icmp, DEST_UNREACH, 0, 0, &q[..n]), 0);
    }
    poll1(u, 0, 500);
    sleep_ms(20);
    t.ok(b"queued", queued(u).is_ok(), 0);
    t.eq(b"off", setint(u, IPV6_RECVERR, 0), 0);
    t.eq(b"purged", queued(u).err().unwrap_or(0), EAGAIN);
    close(u);
    close(icmp);
    !t.failed()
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

/// Send over lo the ICMPv6 error (`ty`, `code`, `info`) about the
/// packet `quote`
pub fn send_quote(icmp: i32, ty: u8, code: u8, info: u32, quote: &[u8]) -> i64 {
    let mut p = [0u8; 8 + 96];
    let n = 8 + quote.len();
    (p[0], p[1]) = (ty, code);
    p[4..8].copy_from_slice(&info.to_be_bytes());
    p[8..n].copy_from_slice(quote);
    sys_sendto(icmp, &p[..n], 0, &sin6(LO6, 0, 0)) - n as i64
}

/// A packet from ::1 to ::1 as an error quotes it: the IPv6 header, a
/// destination options header if `opts`, then `l4` of protocol
/// `proto`; its length
pub fn quote6(out: &mut [u8; 96], proto: u8, opts: bool, l4: &[u8]) -> usize {
    let ext = if opts { 8 } else { 0 };
    out.fill(0);
    out[0] = 0x60;
    out[4..6].copy_from_slice(&((ext + l4.len()) as u16).to_be_bytes());
    (out[6], out[7]) = (if opts { NEXTHDR_DEST } else { proto }, 64);
    out[8..24].copy_from_slice(&LO6);
    out[24..40].copy_from_slice(&LO6);
    if opts {
        // Its next header, 8 bytes in all, a PadN option of six
        out[40..44].copy_from_slice(&[proto, 0, 1, 4]);
    }
    out[40 + ext..40 + ext + l4.len()].copy_from_slice(l4);
    40 + ext + l4.len()
}

/// The header of a UDP datagram from `sport` to the discard port that
/// carries `data`
pub fn udp_hdr(sport: u16, data: usize) -> [u8; 8] {
    let mut h = [0u8; 8];
    h[0..2].copy_from_slice(&sport.to_be_bytes());
    h[2..4].copy_from_slice(&PEER.to_be_bytes());
    h[4..6].copy_from_slice(&((8 + data) as u16).to_be_bytes());
    h
}

/// A UDP socket on ::1 connected to the discard port, and its port
pub fn connected(recverr: bool) -> (i32, u16) {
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
pub fn so_error(u: i32, want: i64) -> i64 {
    if want != 0 {
        poll1(u, 0, 500);
    } else {
        sleep_ms(20);
    }
    i64::from(getint(u, SO_ERROR).1)
}

/// A queued error's (errno, origin, type, code)
pub type Ee = (i64, u8, u8, u8);

/// The queued error's data, read into `buf`, and what it says; or the
/// failure
pub fn queued_data(u: i32, buf: &mut [u8]) -> Result<(usize, Ee), i64> {
    let mut ctl = [0u8; 128];
    let (r, _, clen) = recv_msg(u, buf, &mut ctl, MSG_ERRQUEUE);
    if r < 0 {
        return Err(r);
    }
    let ee = cmsg_find(&ctl, clen, SOL_IPV6, IPV6_RECVERR.name()).ok_or(-1i64)?;
    if ee.len() < 16 {
        return Err(-2);
    }
    let errno = u32::from_ne_bytes([ee[0], ee[1], ee[2], ee[3]]);
    Ok((r as usize, (errno.into(), ee[4], ee[5], ee[6])))
}

/// What the queued error says, or the failure
fn queued(u: i32) -> Result<Ee, i64> {
    queued_data(u, &mut [0u8; 64]).map(|(_, ee)| ee)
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

/// Linux ipv6_icmp_error: the error is queued with the offending
/// packet, read from its payload on
fn payload(name: &'static [u8]) -> bool {
    const PORT_UNREACH: u8 = 4;
    let mut t = T::new(name);
    let Some(icmp) = icmp_socket(&mut t) else {
        return false;
    };
    let (u, port) = connected(true);
    let mut l4 = [0u8; 16];
    l4[..8].copy_from_slice(&udp_hdr(port, 8));
    l4[8..].copy_from_slice(b"payload!");
    let mut q = [0u8; 96];
    let n = quote6(&mut q, NEXTHDR_UDP, false, &l4);
    let sent = send_quote(icmp, DEST_UNREACH, PORT_UNREACH, 0, &q[..n]);
    t.eq(b"sent", sent, 0);
    poll1(u, 0, 500);
    let mut buf = [0u8; 64];
    let got = queued_data(u, &mut buf);
    let want = (ECONNREFUSED, SO_EE_ORIGIN_ICMP6, DEST_UNREACH, PORT_UNREACH);
    t.ok(
        b"queued",
        got == Ok((8, want)),
        got.map_or_else(|e| e, |g| g.0 as i64),
    );
    t.ok(b"data", &buf[..8] == b"payload!", buf[0].into());
    close(u);
    close(icmp);
    !t.failed()
}
