//! ICMP redirects: what a router sends, what a host believes

use crate::helpers::sleep_ms;
use hk_syscall::{AF_INET, SOCK_NONBLOCK, SOCK_STREAM, sys_socket};

use super::forward::{Router, conf, next_icmp};
use super::*;
use crate::net::netlink::rtnl_ack::in_netns;
use crate::net::packet::raw::find;
use crate::net::sk::{self, bind, close};

const REDIRECT: u8 = 5;
const IPPROTO_TCP: u8 = 6;
/// Two more routers on the first network, and who is behind them
const R1: [u8; 4] = [10, 66, 0, 11];
const R2: [u8; 4] = [10, 66, 0, 12];
const R1_MAC: [u8; 6] = [2, 0x66, 0, 0, 0, 11];
const R2_MAC: [u8; 6] = [2, 0x66, 0, 0, 0, 12];
const FAR: [u8; 4] = [10, 99, 0, 1];

pub fn run_tests() {
    in_netns(b"ICMP_REDIRECT_SEND", sent);
    in_netns(b"ICMP_REDIRECT_LIMIT", limited);
    in_netns(b"ICMP_REDIRECT_RCV", received);
    in_netns(b"ICMP_REDIRECT_REFUSED", refused);
    in_netns(b"ICMP_REDIRECT_SECURE", secure);
    in_netns(b"ICMP_REDIRECT_SOCKETS", sockets);
    in_netns(b"ICMP_REDIRECT_TCP", tcp);
}

/// A route to 10.99.0.0/24 by R1, and both routers' link addresses
fn behind(t: &mut T, w: &mut Wire) {
    let host = w.host;
    for (ip, mac) in [(R1, R1_MAC), (R2, R2_MAC)] {
        let r = crate::net::routing::neigh_nl::add(
            &mut w.nl,
            host,
            NLM_F_CREATE,
            (0x80, 0),
            ip,
            Some(mac),
            0,
        );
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

/// Send `to` a datagram; the link address it goes to
fn mac_to(w: &Wire, fd: i32, to: [u8; 4]) -> [u8; 6] {
    let mut f = [0u8; 200];
    sk::send_to(fd, b"way?", to, 6710, 0);
    let got = find(w.fd, &mut f, 1000, &|f, a| {
        a.pkttype != PACKET_OUTGOING
            && f.len() > 34
            && f[12..14] == ETH_P_IP.to_be_bytes()
            && f[23] == IPPROTO_UDP
            && f[30..34] == to
    });
    let mut m = [0u8; 6];
    if got.is_some() {
        m.copy_from_slice(&f[..6]);
    }
    m
}

/// `from` says that `gw` is the way to FAR, quoting a datagram of `sport`
fn redirect(w: &Wire, from: [u8; 4], gw: [u8; 4], code: u8, sport: u16) {
    let (mut m, mut p) = ([0u8; 64], [0u8; 96]);
    let k = icmp_err((REDIRECT, code), gw, sport, (FAR, 6710), &mut m);
    let k = Ip::new(IPPROTO_ICMP, from, ME).build(&m[..k], &mut p);
    w.put_ip(&p[..k]);
}

/// A host with a UDP socket, its way to FAR by R1
fn host(t: &mut T) -> Option<(Wire, i32, u16)> {
    let mut w = Wire::new(t)?;
    behind(t, &mut w);
    for d in [&b"all"[..], b"ip0"] {
        t.ok(b"accept_redirects", conf(d, b"accept_redirects", b"1\n"), 0);
    }
    let fd = sk::udp();
    bind(fd, ME, 0);
    let port = sk::port(fd);
    t.ok(b"first way", mac_to(&w, fd, FAR) == R1_MAC, 0);
    (!t.failed()).then_some((w, fd, port))
}

/// Wait until datagrams to FAR go to `mac`
fn goes_to(w: &Wire, fd: i32, mac: [u8; 6]) -> bool {
    for _ in 0..50 {
        if mac_to(w, fd, FAR) == mac {
            return true;
        }
        sleep_ms(10);
    }
    false
}

/// The present gateway's word changes the way to that host alone, and a
/// route flush undoes it
fn received(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some((w, fd, port)) = host(&mut t) else {
        return false;
    };
    redirect(&w, R1, R2, 1, port);
    t.ok(b"taken", goes_to(&w, fd, R2_MAC), 0);
    let other = [10, 99, 0, 2];
    t.ok(b"others stay", mac_to(&w, fd, other) == R1_MAC, 0);
    // From the new gateway, back again
    redirect(&w, R2, R1, 0, port);
    t.ok(b"taken back", goes_to(&w, fd, R1_MAC), 0);
    redirect(&w, R1, R2, 3, port);
    t.ok(b"and again", goes_to(&w, fd, R2_MAC), 0);
    let flush = c"/proc/sys/net/ipv4/route/flush";
    crate::proc::sysctl::write_file(flush, b"1\n");
    t.ok(b"flushed", goes_to(&w, fd, R1_MAC), 0);
    close(fd);
    !t.failed()
}

/// Redirects nobody should believe
fn refused(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some((w, fd, port)) = host(&mut t) else {
        return false;
    };
    for (what, from, gw, code) in [
        (&b"not from the gateway"[..], R2, R2, 1),
        (b"to itself", R1, R1, 1),
        (b"to us", R1, ME, 1),
        (b"to a broadcast", R1, [10, 66, 0, 255], 1),
        (b"to a group", R1, [224, 0, 0, 5], 1),
        (b"to 0.0.0.0", R1, [0; 4], 1),
        (b"unknown code", R1, R2, 4),
    ] {
        redirect(&w, from, gw, code, port);
        sleep_ms(30);
        t.ok(what, mac_to(&w, fd, FAR) == R1_MAC, 0);
    }
    // A host takes none only when both say so
    for (all, dev, want) in [(b"0\n", b"0\n", R1_MAC), (b"0\n", b"1\n", R2_MAC)] {
        conf(b"all", b"accept_redirects", all);
        conf(b"ip0", b"accept_redirects", dev);
        redirect(&w, R1, R2, 1, port);
        sleep_ms(50);
        t.ok(b"accept_redirects", mac_to(&w, fd, FAR) == want, 0);
    }
    // A router only when both say so
    let flush = c"/proc/sys/net/ipv4/route/flush";
    crate::proc::sysctl::write_file(flush, b"1\n");
    conf(b"ip0", b"forwarding", b"1\n");
    redirect(&w, R1, R2, 1, port);
    sleep_ms(50);
    t.ok(b"router", mac_to(&w, fd, FAR) == R1_MAC, 0);
    close(fd);
    !t.failed()
}

/// On a medium that is not shared the new gateway must be on the old
/// one's network, and a default gateway with secure_redirects
fn secure(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some((mut w, fd, port)) = host(&mut t) else {
        return false;
    };
    for d in [&b"all"[..], b"ip0"] {
        conf(d, b"shared_media", b"0\n");
        conf(d, b"secure_redirects", b"1\n");
    }
    redirect(&w, R1, [10, 98, 0, 1], 1, port);
    sleep_ms(50);
    t.ok(b"elsewhere", mac_to(&w, fd, FAR) == R1_MAC, 0);
    redirect(&w, R1, R2, 1, port);
    sleep_ms(50);
    t.ok(b"no gateway", mac_to(&w, fd, FAR) == R1_MAC, 0);
    let oif = w.host;
    let a = route(&mut w.nl, true, [0; 4], 0, R2, oif, NLM_F_CREATE);
    t.eq(b"default route", i64::from(a), 0);
    redirect(&w, R1, R2, 1, port);
    t.ok(b"a gateway", goes_to(&w, fd, R2_MAC), 0);
    close(fd);
    !t.failed()
}

/// The quoted packet's protocol looks for its socket; one that is not
/// there teaches the route all the same (UDP), and a redirect is no
/// error to anybody but ping
fn sockets(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some((w, fd, port)) = host(&mut t) else {
        return false;
    };
    t.eq(b"IP_RECVERR", sk::setint(fd, sk::IP_RECVERR, 1), 0);
    redirect(&w, R1, R2, 1, port ^ 1);
    t.ok(b"no socket", goes_to(&w, fd, R2_MAC), 0);
    redirect(&w, R2, R1, 1, port);
    t.ok(b"socket", goes_to(&w, fd, R1_MAC), 0);
    let mut b = [0u8; 64];
    let r = crate::net::ipv4::icmp::recv_err(fd, &mut b).0;
    t.eq(b"no error", r, sk::EAGAIN);
    close(fd);
    !t.failed()
}

/// The next SYN to FAR: its link address, source port and sequence
/// number
fn next_syn(w: &Wire, ms: u64) -> Option<([u8; 6], [u8; 8])> {
    let mut f = [0u8; 200];
    find(w.fd, &mut f, ms, &|f, a| {
        a.pkttype != PACKET_OUTGOING
            && f.len() >= 54
            && f[12..14] == ETH_P_IP.to_be_bytes()
            && f[23] == IPPROTO_TCP
            && f[30..34] == FAR
    })?;
    let (mut m, mut l4) = ([0u8; 6], [0u8; 8]);
    m.copy_from_slice(&f[..6]);
    l4.copy_from_slice(&f[34..42]);
    Some((m, l4))
}

/// `from` says that `gw` is the way to FAR, quoting a TCP segment's
/// first bytes
fn tcp_redirect(w: &Wire, from: [u8; 4], gw: [u8; 4], l4: &[u8; 8]) {
    let (mut m, mut p) = ([0u8; 64], [0u8; 96]);
    m[..8].copy_from_slice(&[REDIRECT, 1, 0, 0, gw[0], gw[1], gw[2], gw[3]]);
    let n = 8 + Ip::new(IPPROTO_TCP, ME, FAR).build(l4, &mut m[8..]);
    let c = csum(&m[..n]);
    m[2..4].copy_from_slice(&c.to_be_bytes());
    let k = Ip::new(IPPROTO_ICMP, from, ME).build(&m[..n], &mut p);
    w.put_ip(&p[..k]);
}

/// A redirect about a SYN is no error for the connect: the SYN goes
/// again by the new gateway. One quoting another sequence number is
/// not about us.
fn tcp(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some((w, fd, _)) = host(&mut t) else {
        return false;
    };
    let s = sys_socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0) as i32;
    t.eq(b"connect", sk::connect(s, FAR, 6711), sk::EINPROGRESS);
    let Some((mac, l4)) = next_syn(&w, 1000) else {
        t.ok(b"SYN", false, 0);
        return false;
    };
    t.ok(b"by R1", mac == R1_MAC, 0);
    let mut old = l4;
    old[4] ^= 0x40;
    tcp_redirect(&w, R1, R2, &old);
    let again = next_syn(&w, 4000);
    t.ok(b"another's", again.is_some_and(|a| a.0 == R1_MAC), 0);
    tcp_redirect(&w, R1, R2, &l4);
    let again = next_syn(&w, 8000);
    t.ok(b"by R2", again.is_some_and(|a| a.0 == R2_MAC), 0);
    t.eq(b"no error", i64::from(sk::getint(s, sk::SO_ERROR).1), 0);
    close(s);
    close(fd);
    !t.failed()
}
