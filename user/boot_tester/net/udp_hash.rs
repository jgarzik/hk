//! UDP socket table tests over lo (hk and Linux): many sockets on one
//! port by address (Linux udp_table.hash2, used once the port's slot
//! holds more than 10), rehash on connect/disconnect, connected
//! sockets beside wildcard ones, and a SO_REUSEPORT group with a
//! connected member.

use hk_syscall::SockAddrIn;

use crate::arch::fpu::{cpus, pin};
use crate::harness::T;
use crate::net::sk::*;

pub fn run_tests() {
    crate::helpers::println(b"=== UDP table Tests ===");
    test_addrs();
    test_rehash();
    test_connected();
    test_reuseport_connected();
    test_hash4();
    test_hash4_auto();
    test_incoming_cpu();
    test_reuseport_cpu();
}

/// A free port, by a bind and close
fn free_port() -> u16 {
    let s = udp();
    bind(s, ANY, 0);
    let p = port(s);
    close(s);
    p
}

/// A UDP socket with SO_REUSEADDR bound to `ip`:`p`, and the result
fn reuse_bind(ip: [u8; 4], p: u16) -> (i32, i64) {
    let s = udp();
    setint(s, SOL_SOCKET, SO_REUSEADDR, 1);
    (s, bind(s, ip, p))
}

/// One datagram's first byte, waiting up to a second; -1 if none
fn recv1(fd: i32) -> i64 {
    if poll1(fd, 1, 1000).0 != 1 {
        return -1;
    }
    let mut b = [0u8; 8];
    match recv(fd, &mut b, MSG_DONTWAIT) {
        n if n > 0 => i64::from(b[0]),
        n => n,
    }
}

/// Nothing queued after a short wait
fn quiet(fd: i32) -> bool {
    poll1(fd, 1, 50).0 == 0
}

/// Send byte `v` to `ip`:`p` from a fresh socket
fn send_byte(v: u8, ip: [u8; 4], p: u16) -> i64 {
    let c = udp();
    let r = send_to(c, &[v], ip, p, 0);
    close(c);
    r
}

/// 16 sockets bound to one port on 127.0.0.10..25 and one on INADDR_ANY:
/// each address reaches its own socket, another address the wildcard;
/// binds on the long slot check the address's and the wildcard's
/// hash2 slots (Linux udp_lib_lport_inuse2)
fn test_addrs() {
    let mut t = T::new(b"UDP_HASH2_ADDRS");
    let p = free_port();
    let mut s = [-1i32; 16];
    for (i, fd) in s.iter_mut().enumerate() {
        let (f, r) = reuse_bind([127, 0, 0, 10 + i as u8], p);
        t.eq(b"bind addr", r, 0);
        *fd = f;
    }
    let (any, r) = reuse_bind(ANY, p);
    t.eq(b"bind wildcard", r, 0);
    for (i, &fd) in s.iter().enumerate() {
        send_byte(i as u8, [127, 0, 0, 10 + i as u8], p);
        t.eq(b"own address", recv1(fd), i as i64);
    }
    send_byte(99, [127, 0, 0, 99], p);
    t.eq(b"wildcard gets other", recv1(any), 99);
    t.ok(b"addr sockets quiet", s.iter().all(|&fd| quiet(fd)), 0);
    let x = udp();
    t.eq(
        b"same addr no reuse",
        bind(x, [127, 0, 0, 10], p),
        EADDRINUSE,
    );
    t.eq(
        b"wildcard conflict",
        bind(x, [127, 0, 0, 200], p),
        EADDRINUSE,
    );
    close(x);
    let (y, r) = reuse_bind([127, 0, 0, 200], p);
    t.eq(b"reuse new addr", r, 0);
    send_byte(7, [127, 0, 0, 200], p);
    t.eq(b"exact beats wildcard", recv1(y), 7);
    t.ok(b"wildcard quiet", quiet(any), 0);
    for fd in s {
        close(fd);
    }
    close(any);
    close(y);
    t.done();
}

/// A socket bound to INADDR_ANY:port connects (its address becomes the
/// route's, Linux __ip4_datagram_connect's rehash), then disconnects
/// (back to INADDR_ANY, Linux __udp_disconnect's rehash): delivery
/// follows both
fn test_rehash() {
    let mut t = T::new(b"UDP_HASH2_REHASH");
    let p = free_port();
    let a = udp();
    t.eq(b"bind", bind(a, ANY, p), 0);
    let (c, pc) = udp_lo();
    t.eq(b"connect", connect(a, LO, pc), 0);
    t.ok(b"address set", name(a) == (LO, p), i64::from(name(a).1));
    send_to(c, &[1], LO, p, 0);
    t.eq(b"from peer", recv1(a), 1);
    send_byte(2, LO, p);
    t.ok(b"stranger filtered", quiet(a), 0);
    let unspec = SockAddrIn::new(0, 0, 0);
    t.eq(
        b"disconnect",
        hk_syscall::sys_connect(a, sa(&unspec), 16),
        0,
    );
    t.ok(b"address reset", name(a) == (ANY, p), i64::from(name(a).1));
    send_byte(3, [127, 0, 0, 7], p);
    t.eq(b"wildcard again", recv1(a), 3);
    close(a);
    close(c);
    t.done();
}

/// Two SO_REUSEADDR sockets on INADDR_ANY:port, one connected: its
/// peer's datagrams reach it, others the unconnected one
fn test_connected() {
    let mut t = T::new(b"UDP_HASH2_CONNECTED");
    let p = free_port();
    let (x, r) = reuse_bind(ANY, p);
    t.eq(b"bind x", r, 0);
    let (y, r) = reuse_bind(ANY, p);
    t.eq(b"bind y", r, 0);
    let (c, pc) = udp_lo();
    t.eq(b"connect x", connect(x, LO, pc), 0);
    send_to(c, &[1], LO, p, 0);
    t.eq(b"peer to connected", recv1(x), 1);
    t.ok(b"unconnected quiet", quiet(y), 0);
    send_byte(2, LO, p);
    t.eq(b"stranger to unconnected", recv1(y), 2);
    t.ok(b"connected quiet", quiet(x), 0);
    for fd in [x, y, c] {
        close(fd);
    }
    t.done();
}

/// A SO_REUSEPORT group on 127.0.0.1:port with one member connected:
/// the peer's datagrams all reach that member; the flow hash never
/// picks it for others (Linux reuseport_select_sock_by_hash skips
/// connected members, udp4_lib_lookup2 rescores the pick)
fn test_reuseport_connected() {
    let mut t = T::new(b"UDP_REUSEPORT_CONNECTED");
    let p = free_port();
    let mut g = [-1i32; 4];
    for fd in g.iter_mut() {
        let s = udp();
        setint(s, SOL_SOCKET, SO_REUSEPORT, 1);
        t.eq(b"join", bind(s, LO, p), 0);
        *fd = s;
    }
    let (c, pc) = udp_lo();
    t.eq(b"connect member", connect(g[0], LO, pc), 0);
    for i in 0..16u8 {
        send_to(c, &[i], LO, p, 0);
    }
    for i in 0..32u8 {
        send_byte(100 + i, LO, p);
    }
    let mut counts = [0i64; 4];
    let mut stray = 0;
    let mut buf = [0u8; 8];
    for _ in 0..200 {
        for (k, &s) in g.iter().enumerate() {
            while recv(s, &mut buf, MSG_DONTWAIT) > 0 {
                counts[k] += 1;
                if (k == 0) != (buf[0] < 100) {
                    stray += 1;
                }
            }
        }
        if counts.iter().sum::<i64>() >= 48 {
            break;
        }
        crate::helpers::msleep(10);
    }
    t.eq(b"all delivered", counts.iter().sum::<i64>(), 48);
    t.eq(b"peer to connected member", counts[0], 16);
    t.eq(b"none astray", stray, 0);
    for fd in g {
        close(fd);
    }
    close(c);
    t.done();
}

const SO_INCOMING_CPU: i32 = 49;

fn set_cpu(fd: i32, cpu: i32) -> i64 {
    setint(fd, SOL_SOCKET, SO_INCOMING_CPU, cpu)
}

fn get_cpu(fd: i32) -> i64 {
    i64::from(getint(fd, SOL_SOCKET, SO_INCOMING_CPU).1)
}

/// SO_INCOMING_CPU: none at first; a connected socket shows the CPU its
/// datagrams come in on; of two like sockets the one naming the
/// receiving CPU is preferred (Linux compute_score). Loopback receives
/// on the sender's CPU.
fn test_incoming_cpu() {
    let mut t = T::new(b"UDP_INCOMING_CPU");
    let all = cpus();
    let (a, pa) = udp_lo();
    let (c, pc) = udp_lo();
    t.eq(b"none", get_cpu(a), -1);
    t.eq(b"connect", connect(a, LO, pc), 0);
    for cpu in (0..64).filter(|c| all >> c & 1 != 0).take(4) {
        t.ok(b"pin", pin(1 << cpu), cpu);
        send_to(c, &[1], LO, pa, 0);
        t.eq(b"received", recv1(a), 1);
        t.eq(b"CPU", get_cpu(a), cpu);
    }
    let cpu = all.trailing_zeros() as i32;
    t.ok(b"pin first", pin(1 << cpu), 0);
    let p = free_port();
    let (x, r) = reuse_bind(ANY, p);
    t.eq(b"bind x", r, 0);
    let (y, r) = reuse_bind(ANY, p);
    t.eq(b"bind y", r, 0);
    for (on, off) in [(x, y), (y, x)] {
        t.eq(b"name this CPU", set_cpu(on, cpu), 0);
        t.eq(b"name another", set_cpu(off, cpu + 1), 0);
        t.eq(b"named", get_cpu(on), i64::from(cpu));
        send_byte(5, LO, p);
        t.eq(b"preferred", recv1(on), 5);
        t.ok(b"other quiet", quiet(off), 0);
    }
    pin(all);
    for fd in [a, c, x, y] {
        close(fd);
    }
    t.done();
}

/// A SO_REUSEPORT group with a member per CPU: each takes what comes in
/// on its CPU, whatever the flow (Linux reuseport_select_sock_by_hash);
/// naming none again, the flow hash spreads them
fn test_reuseport_cpu() {
    let mut t = T::new(b"UDP_REUSEPORT_CPU");
    let all = cpus();
    let n = (all.count_ones() as usize).min(4);
    let p = free_port();
    let mut g = [-1i32; 4];
    for (i, fd) in g.iter_mut().enumerate() {
        *fd = udp();
        setint(*fd, SOL_SOCKET, SO_REUSEPORT, 1);
        // Half of them name it before they join
        if i % 2 == 0 {
            t.eq(b"name", set_cpu(*fd, i as i32), 0);
        }
        t.eq(b"join", bind(*fd, LO, p), 0);
        t.eq(b"name", set_cpu(*fd, i as i32), 0);
    }
    for cpu in (0..n).filter(|&c| all >> c & 1 != 0) {
        t.ok(b"pin", pin(1 << cpu), cpu as i64);
        for i in 0..8u8 {
            send_byte(i, LO, p);
            t.eq(b"its CPU's member", recv1(g[cpu]), i64::from(i));
        }
    }
    pin(all);
    for &fd in &g {
        t.eq(b"name none", set_cpu(fd, -1), 0);
    }
    for i in 0..64u8 {
        send_byte(i, LO, p);
    }
    let mut got = [0i64; 4];
    let mut b = [0u8; 8];
    for (k, &fd) in g.iter().enumerate() {
        poll1(fd, 1, 200);
        while recv(fd, &mut b, MSG_DONTWAIT) > 0 {
            got[k] += 1;
        }
    }
    t.eq(b"all came", got.iter().sum::<i64>(), 64);
    t.ok(
        b"spread",
        got.iter().filter(|&&n| n > 0).count() > 1,
        got[0],
    );
    for fd in g {
        close(fd);
    }
    t.done();
}

/// Many sockets on one address and port, each connected to a peer of
/// its own (Linux udp_table.hash4): each peer reaches its socket alone;
/// one that connects elsewhere or disconnects is found by its new peer,
/// or by anybody, and no longer by its old one
fn test_hash4() {
    const N: usize = 48;
    let mut t = T::new(b"UDP_HASH4");
    let p = free_port();
    let (any, r) = reuse_bind(ANY, p);
    t.eq(b"bind wildcard", r, 0);
    let mut s = [(-1i32, -1i32); N];
    for x in &mut s {
        let (fd, r) = reuse_bind(LO, p);
        let (peer, port) = udp_lo();
        t.eq(b"bind", r, 0);
        t.eq(b"connect", connect(fd, LO, port), 0);
        *x = (fd, peer);
    }
    for (i, &(_, peer)) in s.iter().enumerate() {
        send_to(peer, &[i as u8], LO, p, 0);
    }
    for (i, &(fd, _)) in s.iter().enumerate() {
        t.eq(b"own peer", recv1(fd), i as i64);
    }
    // One send of several datagrams goes to the same socket
    const UDP_SEGMENT: i32 = 103;
    let (fd, peer) = s[1];
    t.eq(b"segment", setint(peer, SOL_UDP, UDP_SEGMENT, 100), 0);
    t.eq(b"send", send_to(peer, &[7; 250], LO, p, 0), 250);
    let mut b = [0u8; 300];
    for n in [100, 100, 50] {
        t.eq(b"part", recv(fd, &mut b, MSG_DONTWAIT), n);
    }
    t.eq(b"segment off", setint(peer, SOL_UDP, UDP_SEGMENT, 0), 0);
    t.ok(b"wildcard quiet", quiet(any), 0);
    // Connected elsewhere, its address unchanged
    let (fd, old) = s[0];
    let (new, port) = udp_lo();
    t.eq(b"reconnect", connect(fd, LO, port), 0);
    send_to(new, &[90], LO, p, 0);
    t.eq(b"new peer", recv1(fd), 90);
    send_to(old, &[91], LO, p, 0);
    t.eq(b"old peer", recv1(any), 91);
    t.ok(b"not the old peer's", quiet(fd), 0);
    let x = udp();
    t.eq(b"port in use", bind(x, ANY, p), EADDRINUSE);
    t.eq(b"address in use", bind(x, LO, p), EADDRINUSE);
    close(x);
    // Disconnected: bound to an address and a port it keeps both
    let unspec = SockAddrIn::new(0, 0, 0);
    let r = hk_syscall::sys_connect(fd, sa(&unspec), 16);
    t.eq(b"disconnect", r, 0);
    t.ok(b"name kept", name(fd) == (LO, p), i64::from(name(fd).1));
    send_to(new, &[92], LO, p, 0);
    t.eq(b"from anybody", recv1(fd), 92);
    for (i, &(fd, peer)) in s.iter().enumerate().skip(1) {
        send_to(peer, &[i as u8], LO, p, 0);
        t.eq(b"others stay", recv1(fd), i as i64);
        close(fd);
        send_to(peer, &[93], LO, p, 0);
        t.eq(b"closed", recv1(s[0].0), 93);
        close(peer);
    }
    for fd in [fd, old, new, any] {
        close(fd);
    }
    t.done();
}

/// A socket that never bound: connect gives it an address and a port,
/// disconnect takes both, again and again
fn test_hash4_auto() {
    let mut t = T::new(b"UDP_HASH4_AUTO");
    let a = udp();
    let (c, pc) = udp_lo();
    let (d, pd) = udp_lo();
    let unspec = SockAddrIn::new(0, 0, 0);
    for i in 0..20u8 {
        let (peer, port, other) = if i % 2 == 0 { (c, pc, d) } else { (d, pd, c) };
        t.eq(b"connect", connect(a, LO, port), 0);
        let (ip, p) = name(a);
        t.ok(b"named", ip == LO && p != 0, i64::from(p));
        send_to(peer, &[i], LO, p, 0);
        t.eq(b"from peer", recv1(a), i64::from(i));
        send_to(other, &[i], LO, p, 0);
        t.ok(b"stranger", quiet(a), 0);
        let r = hk_syscall::sys_connect(a, sa(&unspec), 16);
        t.eq(b"disconnect", r, 0);
        t.ok(b"no name", name(a) == (ANY, 0), i64::from(name(a).1));
        // The port is free again
        let x = udp();
        t.eq(b"port free", bind(x, LO, p), 0);
        close(x);
    }
    for fd in [a, c, d] {
        close(fd);
    }
    t.done();
}
