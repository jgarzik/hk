//! ICMPv6 errors about packets that are not plainly TCP's or UDP's (hk
//! and Linux: icmpv6_notify; raw6_icmp_error with rawv6_err; icmpv6_err
//! with ping_err).
//!
//! - ICMP6_ERR_EXTHDR: the quoted packet's extension headers are
//!   skipped to find the protocol that sent it
//! - ICMP6_ERR_RAW: a raw socket of the quoted packet's protocol gets
//!   the error: a hard one if it is connected, any with IPV6_RECVERR,
//!   which also queues it with the packet from its transport header on
//! - ICMP6_ERR_PING: a ping socket gets the error about its echo
//!   request, by the request's identifier

use core::ffi::CStr;
use hk_syscall::{
    AF_INET6, IPPROTO_ICMPV6, IPV6_RECVERR, SOCK_DGRAM, SOCK_RAW, sys_bind, sys_connect, sys_socket,
};

use crate::harness::T;
use crate::net::icmp6_err::{
    DEST_UNREACH, ECONNREFUSED, ENETUNREACH, Ee, NEXTHDR_UDP, SO_EE_ORIGIN_ICMP6, connected,
    icmp_socket, queued_data, quote6, send_quote, so_error, udp_hdr,
};
use crate::net::ipv6::{LO6, sin6, sockname6};
use crate::net::netlink::rtnl_ack::in_netns;
use crate::net::sk::{EAGAIN, MSG_ERRQUEUE, close, poll1, recv, setint};
use crate::proc::sysctl::write_file;

const NOROUTE: u8 = 0;
const PORT_UNREACH: u8 = 4;
/// An experimental protocol (RFC 3692): no transport's
const PROTO: u8 = 253;
const ECHO_REQUEST: u8 = 128;
const PING_RANGE: &CStr = c"/proc/sys/net/ipv4/ping_group_range";

pub fn run_tests() {
    crate::helpers::println(b"=== ICMPv6 Raw and Ping Error Tests ===");
    in_netns(b"ICMP6_ERR_EXTHDR", exthdr);
    in_netns(b"ICMP6_ERR_RAW", raw);
    in_netns(b"ICMP6_ERR_PING", ping);
}

fn exthdr(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(icmp) = icmp_socket(&mut t) else {
        return false;
    };
    let (u, port) = connected(false);
    let mut q = [0u8; 96];
    let n = quote6(&mut q, NEXTHDR_UDP, true, &udp_hdr(port, 0));
    let sent = send_quote(icmp, DEST_UNREACH, PORT_UNREACH, 0, &q[..n]);
    t.eq(b"sent", sent, 0);
    t.eq(b"error", so_error(u, ECONNREFUSED), ECONNREFUSED);
    close(u);
    close(icmp);
    !t.failed()
}

/// The error (`code`) about `l4` of protocol `proto` as socket `s`
/// sees it: its error without IPV6_RECVERR and nothing queued; with
/// the option the queued error, whose data is `l4`
fn check(t: &mut T, icmp: i32, s: i32, proto: u8, l4: &[u8; 8], case: (bool, u8, i64)) {
    let (recverr, code, want) = case;
    let mut q = [0u8; 96];
    let n = quote6(&mut q, proto, false, l4);
    t.eq(b"sent", send_quote(icmp, DEST_UNREACH, code, 0, &q[..n]), 0);
    let mut buf = [0u8; 64];
    if recverr {
        poll1(s, 0, 500);
        let got = queued_data(s, &mut buf);
        let ee: Ee = (want, SO_EE_ORIGIN_ICMP6, DEST_UNREACH, code);
        t.ok(
            b"queued",
            got == Ok((8, ee)),
            got.map_or_else(|e| e, |g| g.0 as i64),
        );
        t.ok(b"data", buf[..8] == l4[..], buf[0].into());
    } else {
        let got = so_error(s, want);
        t.ok(b"error", got == want, i64::from(code) * 1000 + got);
        t.eq(b"not queued", recv(s, &mut buf, MSG_ERRQUEUE), EAGAIN);
    }
}

fn raw(name: &'static [u8]) -> bool {
    // (connected, IPV6_RECVERR, code, the socket's error)
    const CASES: [(bool, bool, u8, i64); 4] = [
        (true, false, PORT_UNREACH, ECONNREFUSED),
        (true, false, NOROUTE, 0),
        (false, false, PORT_UNREACH, 0),
        (false, true, NOROUTE, ENETUNREACH),
    ];
    let mut t = T::new(name);
    let Some(icmp) = icmp_socket(&mut t) else {
        return false;
    };
    for (conn, recverr, code, want) in CASES {
        let s = sys_socket(AF_INET6, SOCK_RAW, PROTO.into()) as i32;
        t.eq(b"bind", sys_bind(s, &sin6(LO6, 0, 0)), 0);
        if conn {
            t.eq(b"connect", sys_connect(s, &sin6(LO6, 0, 0)), 0);
        }
        if recverr {
            t.eq(b"IPV6_RECVERR", setint(s, IPV6_RECVERR, 1), 0);
        }
        check(&mut t, icmp, s, PROTO, b"rawdata!", (recverr, code, want));
        close(s);
    }
    close(icmp);
    !t.failed()
}

fn ping(name: &'static [u8]) -> bool {
    // (IPV6_RECVERR, code, the socket's error)
    const CASES: [(bool, u8, i64); 3] = [
        (false, PORT_UNREACH, ECONNREFUSED),
        (false, NOROUTE, 0),
        (true, NOROUTE, ENETUNREACH),
    ];
    let mut t = T::new(name);
    let Some(icmp) = icmp_socket(&mut t) else {
        return false;
    };
    t.ok(
        b"ping range",
        write_file(PING_RANGE, b"0 2147483647") > 0,
        0,
    );
    for case in CASES {
        let p = sys_socket(AF_INET6, SOCK_DGRAM, IPPROTO_ICMPV6) as i32;
        t.eq(b"bind", sys_bind(p, &sin6(LO6, 0, 0)), 0);
        t.eq(b"connect", sys_connect(p, &sin6(LO6, 0, 0)), 0);
        if case.0 {
            t.eq(b"IPV6_RECVERR", setint(p, IPV6_RECVERR, 1), 0);
        }
        // The echo request it could have sent: its identifier, sequence 1
        let id = u16::from_be(sockname6(p).0.sin6_port).to_be_bytes();
        let echo = [ECHO_REQUEST, 0, 0, 0, id[0], id[1], 0, 1];
        check(&mut t, icmp, p, IPPROTO_ICMPV6 as u8, &echo, case);
        close(p);
    }
    write_file(PING_RANGE, b"1 0");
    close(icmp);
    !t.failed()
}
