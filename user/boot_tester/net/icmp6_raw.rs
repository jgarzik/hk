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
//! - ICMP6_ERR_PING_ROUTER: also when a node other than the one it is
//!   connected to sent the error, as a router on the way does
//! - PING6_REPLY_ANY: nor is a connected ping socket's echo reply held
//!   to that node (ping_lookup: identifier, bound address and device)

use core::ffi::CStr;
use hk_syscall::{
    AF_INET6, IPPROTO_ICMPV6, IPV6_RECVERR, POLLIN, SOCK_DGRAM, SOCK_RAW, SOL_IPV6, SockAddrIn6,
    sys_bind, sys_connect, sys_recvfrom, sys_sendto, sys_socket,
};

use crate::harness::T;
use crate::net::icmp6_err::{
    DEST_UNREACH, ECONNREFUSED, ENETUNREACH, Ee, NEXTHDR_UDP, SO_EE_ORIGIN_ICMP6, connected,
    icmp_socket, queued_data, quote6, send_quote, so_error, udp_hdr,
};
use crate::net::ipv6::{LO6, add_addr6, sin6, sockname6};
use crate::net::netlink::rtnl_ack::in_netns;
use crate::net::nl::Nl;
use crate::net::sk::{
    EAGAIN, MSG_DONTWAIT, MSG_ERRQUEUE, close, cmsg_find, poll1, recv, recv_msg, setint,
};
use crate::proc::sysctl::write_file;

const NOROUTE: u8 = 0;
const PORT_UNREACH: u8 = 4;
/// An experimental protocol (RFC 3692): no transport's
const PROTO: u8 = 253;
const ECHO_REQUEST: u8 = 128;
const ECHO_REPLY: u8 = 129;
/// A second address of lo: the node that answers in place of the one
/// the socket is connected to
const ROUTER: [u8; 16] = [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
const PING_RANGE: &CStr = c"/proc/sys/net/ipv4/ping_group_range";

pub fn run_tests() {
    crate::helpers::println(b"=== ICMPv6 Raw and Ping Error Tests ===");
    in_netns(b"ICMP6_ERR_EXTHDR", exthdr);
    in_netns(b"ICMP6_ERR_RAW", raw);
    in_netns(b"ICMP6_ERR_PING", ping);
    in_netns(b"ICMP6_ERR_PING_ROUTER", ping_router);
    in_netns(b"PING6_REPLY_ANY", reply_any);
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

/// A raw ICMPv6 socket that sends from `ROUTER`, with lo up
fn router_socket(t: &mut T) -> Option<i32> {
    let mut nl = Nl::open()?;
    let icmp = icmp_socket(t)?;
    t.eq(b"address", add_addr6(&mut nl, 1, ROUTER, 128).into(), 0);
    t.eq(b"router", sys_bind(icmp, &sin6(ROUTER, 0, 0)), 0);
    Some(icmp)
}

/// Let every group open ping sockets
fn ping_range(t: &mut T) {
    t.ok(
        b"ping range",
        write_file(PING_RANGE, b"0 2147483647") > 0,
        0,
    );
}

/// A ping socket on ::1 connected to ::1, and the echo request it
/// could have sent: its identifier, sequence 1
fn ping_socket(t: &mut T, recverr: bool) -> (i32, [u8; 8]) {
    let p = sys_socket(AF_INET6, SOCK_DGRAM, IPPROTO_ICMPV6) as i32;
    t.eq(b"bind", sys_bind(p, &sin6(LO6, 0, 0)), 0);
    t.eq(b"connect", sys_connect(p, &sin6(LO6, 0, 0)), 0);
    if recverr {
        t.eq(b"IPV6_RECVERR", setint(p, IPV6_RECVERR, 1), 0);
    }
    let id = u16::from_be(sockname6(p).0.sin6_port).to_be_bytes();
    (p, [ECHO_REQUEST, 0, 0, 0, id[0], id[1], 0, 1])
}

/// The errors `icmp` sends about a connected ping socket's echo request
fn ping_errs(t: &mut T, icmp: i32) {
    // (IPV6_RECVERR, code, the socket's error)
    const CASES: [(bool, u8, i64); 3] = [
        (false, PORT_UNREACH, ECONNREFUSED),
        (false, NOROUTE, 0),
        (true, NOROUTE, ENETUNREACH),
    ];
    for case in CASES {
        let (p, echo) = ping_socket(t, case.0);
        check(t, icmp, p, IPPROTO_ICMPV6 as u8, &echo, case);
        close(p);
    }
}

fn ping(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(icmp) = icmp_socket(&mut t) else {
        return false;
    };
    ping_range(&mut t);
    ping_errs(&mut t, icmp);
    write_file(PING_RANGE, b"1 0");
    close(icmp);
    !t.failed()
}

/// The address of the node that sent the queued error (SO_EE_OFFENDER:
/// a sockaddr_in6 after the 16 bytes of sock_extended_err)
fn offender(s: i32) -> Option<[u8; 16]> {
    let mut ctl = [0u8; 128];
    let (r, _, clen) = recv_msg(s, &mut [0u8; 64], &mut ctl, MSG_ERRQUEUE);
    if r < 0 {
        return None;
    }
    let ee = cmsg_find(&ctl, clen, SOL_IPV6, IPV6_RECVERR.name())?;
    ee.get(24..40)?.try_into().ok()
}

fn ping_router(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(icmp) = router_socket(&mut t) else {
        return false;
    };
    ping_range(&mut t);
    ping_errs(&mut t, icmp);
    // The queued error names the node that sent it
    let (p, echo) = ping_socket(&mut t, true);
    let mut q = [0u8; 96];
    let n = quote6(&mut q, IPPROTO_ICMPV6 as u8, false, &echo);
    let sent = send_quote(icmp, DEST_UNREACH, NOROUTE, 0, &q[..n]);
    t.eq(b"sent", sent, 0);
    poll1(p, 0, 500);
    let from = offender(p);
    t.ok(
        b"offender",
        from == Some(ROUTER),
        from.map_or(-1, |a| a[15].into()),
    );
    close(p);
    write_file(PING_RANGE, b"1 0");
    close(icmp);
    !t.failed()
}

fn reply_any(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(icmp) = router_socket(&mut t) else {
        return false;
    };
    ping_range(&mut t);
    let (p, mut echo) = ping_socket(&mut t, false);
    echo[0] = ECHO_REPLY;
    let mut reply = [0u8; 16];
    reply[..8].copy_from_slice(&echo);
    reply[8..].copy_from_slice(b"reply!!!");
    t.eq(b"sent", sys_sendto(icmp, &reply, 0, &sin6(LO6, 0, 0)), 16);
    poll1(p, POLLIN, 500);
    let mut buf = [0u8; 64];
    let mut from = SockAddrIn6::any();
    let mut flen = size_of::<SockAddrIn6>() as u32;
    let r = sys_recvfrom(p, &mut buf, MSG_DONTWAIT, &mut from, &mut flen);
    t.eq(b"reply", r, 16);
    t.ok(b"type", buf[0] == ECHO_REPLY, buf[0].into());
    t.ok(b"data", &buf[8..16] == b"reply!!!", buf[8].into());
    t.ok(b"from", from.sin6_addr == ROUTER, from.sin6_addr[15].into());
    close(p);
    write_file(PING_RANGE, b"1 0");
    close(icmp);
    !t.failed()
}
