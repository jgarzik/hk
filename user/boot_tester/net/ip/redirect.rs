//! ICMP redirects: what a router sends, what a host believes

use super::forward::{Router, conf, next_icmp};
use super::*;
use crate::net::packet::find;
use crate::net::rtnl_ack::in_netns;
use crate::net::sk::{self, bind, close};

const REDIRECT: u8 = 5;
/// Two more routers on the first network, and who is behind them
const R1: [u8; 4] = [10, 66, 0, 11];
const R2: [u8; 4] = [10, 66, 0, 12];
const R1_MAC: [u8; 6] = [2, 0x66, 0, 0, 0, 11];
const R2_MAC: [u8; 6] = [2, 0x66, 0, 0, 0, 12];
const FAR: [u8; 4] = [10, 99, 0, 1];

pub fn run_tests() {
    in_netns(b"ICMP_REDIRECT_SEND", sent);
    in_netns(b"ICMP_REDIRECT_LIMIT", limited);
}

/// A route to 10.99.0.0/24 by R1, and both routers' link addresses
fn behind(t: &mut T, w: &mut Wire) {
    let host = w.host;
    for (ip, mac) in [(R1, R1_MAC), (R2, R2_MAC)] {
        let r =
            crate::net::neigh_nl::add(&mut w.nl, host, NLM_F_CREATE, (0x80, 0), ip, Some(mac), 0);
        t.eq(b"router", r, 0);
    }
    let a = route(&mut w.nl, true, [10, 99, 0, 0], 24, R1, host, NLM_F_CREATE);
    t.eq(b"route", i64::from(a), 0);
}

/// A UDP packet from the peer to FAR
fn to_far(out: &mut [u8]) -> usize {
    let mut u = [0u8; 16];
    let k = udp_dgram(1, 2, &[0; 8], &mut u);
    Ip::new(IPPROTO_UDP, PEER, FAR).build(&u[..k], out)
}

/// A packet that goes back out the device it came by is forwarded, and
/// its sender told of the better way unless send_redirects is off
fn sent(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(mut r) = Router::new(&mut t) else {
        return false;
    };
    behind(&mut t, &mut r.a);
    let (mut p, mut q) = ([0u8; 100], [0u8; 100]);
    let n = to_far(&mut p);
    let udp = |d: &[u8]| d[9] == IPPROTO_UDP;
    for d in [&b"all"[..], b"ip0"] {
        conf(d, b"send_redirects", b"0\n");
    }
    r.a.put_ip(&p[..n]);
    let k = r.a.next(ETH_P_IP, 1000, &mut q, &udp);
    t.eq(b"forwarded", k as i64, n as i64);
    t.ok(b"no redirect", next_icmp(&r.a, 50).is_none(), 0);
    // Not shared: only to a sender on the gateway's own network
    conf(b"all", b"shared_media", b"0\n");
    conf(b"ip0", b"shared_media", b"0\n");
    conf(b"ip0", b"send_redirects", b"1\n");
    r.a.put_ip(&p[..n]);
    let got = next_icmp(&r.a, 1000);
    t.ok(
        b"redirect",
        got == Some((REDIRECT, 1, R1)),
        got.map_or(-1, |g| i64::from(g.0)),
    );
    let k = r.a.next(ETH_P_IP, 1000, &mut q, &udp);
    t.eq(b"forwarded too", k as i64, n as i64);
    t.eq(b"TTL", i64::from(q[8]), 63);
    !t.failed()
}

/// The time between redirects to one host doubles
fn limited(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(mut r) = Router::new(&mut t) else {
        return false;
    };
    behind(&mut t, &mut r.a);
    let mut p = [0u8; 100];
    let n = to_far(&mut p);
    for _ in 0..30 {
        r.a.put_ip(&p[..n]);
    }
    let mut got = 0;
    while next_icmp(&r.a, 100).is_some() {
        got += 1;
    }
    t.ok(b"redirects", (1..10).contains(&got), got);
    !t.failed()
}
