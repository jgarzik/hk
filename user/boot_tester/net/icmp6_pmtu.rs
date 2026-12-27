//! Who learns a path MTU from an ICMPv6 packet too big (hk and Linux:
//! the quoted protocol's error handler, never icmpv6_rcv itself). Each
//! case has its own namespace, as what is learned stays with the route
//! to ::1; a new connected socket's IPV6_MTU shows it.
//!
//! - ICMP6_PMTU_UDP: about a UDP datagram it is learned whether or not
//!   a socket sent it (udpv6_err: the exception comes before the socket
//!   is looked up), also for a socket that takes no path MTU itself
//! - ICMP6_PMTU_ECHO: about an echo request likewise (icmpv6_err)
//! - ICMP6_PMTU_TCP: about a TCP segment only a connection learns it
//!   (tcp_v6_err): nothing without one
//! - ICMP6_PMTU_RAW: about another protocol's packet a raw socket of
//!   that protocol does, if it hears of errors at all (rawv6_err: it is
//!   connected); nothing without one
//! - ICMP6_PMTU_SMALL: an MTU below the IPv6 minimum of 1280 is ignored
//!   (__ip6_rt_update_pmtu), not raised to it

use hk_syscall::{
    AF_INET6, IPPROTO_ICMPV6, IPV6_MTU, IPV6_MTU_DISCOVER, SOCK_RAW, sys_bind, sys_connect,
    sys_socket,
};

use crate::harness::T;
use crate::helpers::sleep_ms;
use crate::net::icmp6_err::{
    NEXTHDR_UDP, PKT_TOOBIG, connected, icmp_socket, quote6, send_quote, udp_hdr,
};
use crate::net::ipv6::{LO6, sin6};
use crate::net::netlink::rtnl_ack::in_netns;
use crate::net::sk::{close, getint, setint};

const PMTUDISC_INTERFACE: i32 = 4;
const ECHO_REQUEST: u8 = 128;
const NEXTHDR_TCP: u8 = 6;
/// An experimental protocol (RFC 3692): no transport's
const PROTO: u8 = 253;

pub fn run_tests() {
    crate::helpers::println(b"=== ICMPv6 Path MTU Tests ===");
    in_netns(b"ICMP6_PMTU_UDP", udp);
    in_netns(b"ICMP6_PMTU_ECHO", other);
    in_netns(b"ICMP6_PMTU_TCP", other);
    in_netns(b"ICMP6_PMTU_RAW", raw);
    in_netns(b"ICMP6_PMTU_SMALL", other);
}

/// The path MTU to ::1 as a new connected socket has it
fn mtu_lo() -> i64 {
    let (u, _) = connected(false);
    let (r, v) = getint(u, IPV6_MTU);
    close(u);
    if r != 0 { r } else { v.into() }
}

/// The path MTU to ::1 once a packet too big for `mtu` about `l4` of
/// protocol `proto` had time to arrive
fn mtu_after(t: &mut T, icmp: i32, proto: u8, l4: &[u8], mtu: u32) -> i64 {
    let mut q = [0u8; 96];
    let n = quote6(&mut q, proto, false, l4);
    t.eq(b"sent", send_quote(icmp, PKT_TOOBIG, 0, mtu, &q[..n]), 0);
    sleep_ms(20);
    mtu_lo()
}

/// A raw ICMPv6 socket to send the errors with, and the path MTU to
/// ::1 before any
fn start(t: &mut T) -> Option<(i32, i64)> {
    let icmp = icmp_socket(t)?;
    let before = mtu_lo();
    t.ok(b"before", before > 1400, before);
    Some((icmp, before))
}

fn udp(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some((icmp, _)) = start(&mut t) else {
        return false;
    };
    // A socket that takes no path MTU from the network
    let (u, port) = connected(false);
    let r = setint(u, IPV6_MTU_DISCOVER, PMTUDISC_INTERFACE);
    t.eq(b"IPV6_MTU_DISCOVER", r, 0);
    let got = mtu_after(&mut t, icmp, NEXTHDR_UDP, &udp_hdr(port, 0), 1400);
    t.eq(b"its socket refuses", got, 1400);
    close(u);
    // Nobody's datagram: the port is free again
    let got = mtu_after(&mut t, icmp, NEXTHDR_UDP, &udp_hdr(port, 0), 1300);
    t.eq(b"no socket", got, 1300);
    close(icmp);
    !t.failed()
}

fn raw(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some((icmp, before)) = start(&mut t) else {
        return false;
    };
    let got = mtu_after(&mut t, icmp, PROTO, b"rawdata!", 1400);
    t.eq(b"no socket", got, before);
    let s = sys_socket(AF_INET6, SOCK_RAW, PROTO.into()) as i32;
    t.eq(b"bind", sys_bind(s, &sin6(LO6, 0, 0)), 0);
    let got = mtu_after(&mut t, icmp, PROTO, b"rawdata!", 1400);
    t.eq(b"unconnected", got, before);
    t.eq(b"connect", sys_connect(s, &sin6(LO6, 0, 0)), 0);
    let got = mtu_after(&mut t, icmp, PROTO, b"rawdata!", 1400);
    t.eq(b"connected", got, 1400);
    close(s);
    close(icmp);
    !t.failed()
}

/// One message in a namespace of its own
fn other(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some((icmp, before)) = start(&mut t) else {
        return false;
    };
    let (u, port) = connected(false);
    let (proto, l4, mtu, want) = match name {
        b"ICMP6_PMTU_ECHO" => {
            let echo = [ECHO_REQUEST, 0, 0, 0, 0, 7, 0, 1];
            (IPPROTO_ICMPV6 as u8, echo, 1300, 1300)
        }
        // A segment from a port to the discard port: no connection's
        b"ICMP6_PMTU_TCP" => (NEXTHDR_TCP, udp_hdr(port, 0), 1300, before),
        // To a socket that would take it
        _ => (NEXTHDR_UDP, udp_hdr(port, 0), 1000, before),
    };
    let got = mtu_after(&mut t, icmp, proto, &l4, mtu);
    t.eq(b"after", got, want);
    close(u);
    close(icmp);
    !t.failed()
}
