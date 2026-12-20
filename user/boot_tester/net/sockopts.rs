//! Socket option tests (hk and Linux): unknown options ENOPROTOOPT
//! (unknown levels: EOPNOTSUPP on get, like Linux),
//! length rules, SO_RCVBUF/SNDBUF doubling and limits, identity
//! options, boolean round trips, SO_LINGER, SO_RCVTIMEO encoding,
//! SO_BINDTODEVICE, IP-level options, TCP-level validation. Values are
//! compared with Linux semantics, not hk internals.

use hk_syscall::{
    IP_FREEBIND, IP_PKTINFO, IP_RECVERR, IP_TOS, IP_TRANSPARENT, IP_TTL, IPPROTO_TCP,
    SO_ACCEPTCONN, SO_BINDTODEVICE, SO_BROADCAST, SO_DOMAIN, SO_ERROR, SO_KEEPALIVE, SO_LINGER,
    SO_PROTOCOL, SO_RCVBUF, SO_RCVBUFFORCE, SO_RCVTIMEO, SO_REUSEADDR, SO_REUSEPORT, SO_SNDBUF,
    SO_SNDLOWAT, SO_SNDTIMEO, SO_TIMESTAMP, SO_TIMESTAMPNS, SO_TYPE, SOL_IP, SOL_SOCKET, SOL_UDP,
    TCP_KEEPCNT, TCP_KEEPIDLE, TCP_NODELAY, sys_exit, sys_fork, sys_getsockopt, sys_listen,
    sys_setresuid, sys_setsockopt, sys_wait4,
};

use crate::harness::T;
use crate::helpers::linux_at_least;
use crate::net::sk::*;

pub fn run_tests() {
    crate::helpers::println(b"=== Socket Option Tests ===");
    test_unknown();
    test_lengths();
    test_bufs();
    test_identity();
    test_bools();
    test_linger();
    test_linger_off();
    test_timestamps();
    test_timeo();
    test_bindtodevice();
    test_ip_opts();
    test_transparent();
    test_tcp_opts();
}

/// Not an address of ours
const FOREIGN: [u8; 4] = [10, 99, 99, 1];

/// IP_TRANSPARENT (Linux): turning it on needs CAP_NET_RAW or
/// CAP_NET_ADMIN; it allows binding an address that is not ours (as
/// IP_FREEBIND) and, unlike IP_FREEBIND, sending from it
/// (FLOWI_FLAG_ANYSRC: without it the route is ENETUNREACH)
fn test_transparent() {
    let mut t = T::new(b"SOCKOPT_TRANSPARENT");
    let u = udp();
    t.eq(b"default", i64::from(getint(u, IP_TRANSPARENT).1), 0);
    t.eq(b"foreign bind", bind(u, FOREIGN, 0), EADDRNOTAVAIL);
    t.eq(b"set", setint(u, IP_TRANSPARENT, 1), 0);
    t.eq(b"get", i64::from(getint(u, IP_TRANSPARENT).1), 1);
    t.eq(b"bind", bind(u, FOREIGN, 0), 0);
    let (r, rp) = udp_lo();
    t.eq(b"send", send_to(u, b"tp", LO, rp, 0), 2);
    let mut buf = [0u8; 8];
    let mut got = (-1, [0u8; 4], 0u16);
    for _ in 0..20 {
        got = recv_from(r, &mut buf, MSG_DONTWAIT);
        if got.0 >= 0 {
            break;
        }
        crate::helpers::sleep_ms(10);
    }
    t.ok(b"from foreign", got.0 == 2 && got.1 == FOREIGN, got.0);
    close(u);
    // IP_FREEBIND binds it, but its route needs the source to be ours
    let f = udp();
    t.eq(b"freebind", setint(f, IP_FREEBIND, 1), 0);
    t.eq(b"freebind bind", bind(f, FOREIGN, 0), 0);
    t.eq(b"freebind send", send_to(f, b"x", LO, rp, 0), ENETUNREACH);
    close(f);
    close(r);
    let pid = sys_fork();
    if pid == 0 {
        if sys_setresuid(65534, 65534, 65534) != 0 {
            sys_exit(90);
        }
        let u = udp();
        let on = setint(u, IP_TRANSPARENT, 1);
        let off = setint(u, IP_TRANSPARENT, 0);
        sys_exit(if on == EPERM && off == 0 { 0 } else { 1 });
    }
    let mut st = 0;
    sys_wait4(pid, Some(&mut st), 0, None);
    t.eq(b"unprivileged", i64::from(st), 0);
    t.done();
}

const ENODEV: i64 = -19;

/// Unknown options and levels: ENOPROTOOPT for get and set
fn test_unknown() {
    let mut t = T::new(b"SOCKOPT_ENOPROTOOPT");
    let (u, c) = (udp(), tcp());
    t.eq(
        b"SOL_SOCKET set",
        setint(u, no_opt(SOL_SOCKET, 999), 1),
        ENOPROTOOPT,
    );
    t.eq(
        b"SOL_SOCKET get",
        getint(u, no_opt(SOL_SOCKET, 999)).0,
        ENOPROTOOPT,
    );
    t.eq(
        b"SOL_IP set",
        setint(u, no_opt(SOL_IP, 999), 1),
        ENOPROTOOPT,
    );
    t.eq(b"SOL_IP get", getint(u, no_opt(SOL_IP, 999)).0, ENOPROTOOPT);
    t.eq(b"TCP opt on udp", setint(u, TCP_NODELAY, 1), ENOPROTOOPT);
    t.eq(
        b"TCP 999",
        setint(c, no_opt(IPPROTO_TCP, 999), 1),
        ENOPROTOOPT,
    );
    t.eq(
        b"set level 12345",
        setint(c, no_opt(12345, 1), 1),
        ENOPROTOOPT,
    );
    // Linux do_ip_getsockopt: unknown levels are EOPNOTSUPP on get
    t.eq(
        b"get level 12345",
        getint(c, no_opt(12345, 1)).0,
        EOPNOTSUPP,
    );
    t.eq(
        b"SOL_UDP 999",
        getint(u, no_opt(SOL_UDP, 999)).0,
        ENOPROTOOPT,
    );
    t.eq(b"SO_SNDLOWAT set", setint(u, SO_SNDLOWAT, 1), ENOPROTOOPT);
    t.eq(b"SO_SNDLOWAT get", i64::from(getint(u, SO_SNDLOWAT).1), 1);
    close(u);
    close(c);
    t.done();
}

/// Short and negative lengths
fn test_lengths() {
    let mut t = T::new(b"SOCKOPT_LENGTHS");
    let fd = udp();
    let v = 1i32;

    t.eq(
        b"set short",
        sys_setsockopt(fd, SO_REUSEADDR, &(v as u16)),
        EINVAL,
    );
    let at = &raw const v as u64;
    // SAFETY: a negative length is refused before the value is read
    let neg = unsafe { raw_setsockopt(fd, SOL_SOCKET, SO_REUSEADDR.name(), at, u32::MAX) };
    t.eq(b"set negative", neg, EINVAL);
    let mut out = [0xffu8; 4];
    let mut len = 2u32;
    let r = sys_getsockopt(fd, SO_TYPE, &mut out, &mut len);
    t.ok(
        b"get short",
        r == 0 && len == 2 && out[0] == 2 && out[2] == 0xff,
        i64::from(len),
    );
    let mut neg = u32::MAX;
    let (at, len_at) = (&raw mut out as u64, &raw mut neg as u64);
    // SAFETY: a negative length is refused before anything is written
    let r = unsafe { raw_getsockopt(fd, SO_TYPE, at, len_at) };
    t.eq(b"get negative", r, EINVAL);
    close(fd);
    t.done();
}

/// SO_RCVBUF/SO_SNDBUF are doubled, floored and capped at the sysctl
/// maximum (default 4 MiB, 212992 before Linux 6.18); *FORCE needs
/// CAP_NET_ADMIN
fn test_bufs() {
    let mut t = T::new(b"SOCKOPT_BUFS");
    let cap = 2 * if linux_at_least(6, 18) {
        4 << 20
    } else {
        212992
    };
    let fd = udp();
    setint(fd, SO_RCVBUF, 4096);
    t.eq(b"rcvbuf doubled", i64::from(getint(fd, SO_RCVBUF).1), 8192);
    setint(fd, SO_SNDBUF, 20000);
    t.eq(b"sndbuf doubled", i64::from(getint(fd, SO_SNDBUF).1), 40000);
    setint(fd, SO_RCVBUF, 0);
    let min = getint(fd, SO_RCVBUF).1;
    t.ok(b"rcvbuf floor", (2048..5000).contains(&min), i64::from(min));
    setint(fd, SO_SNDBUF, 0);
    let smin = getint(fd, SO_SNDBUF).1;
    t.ok(
        b"sndbuf floor",
        (2048..10000).contains(&smin),
        i64::from(smin),
    );
    setint(fd, SO_RCVBUF, i32::MAX);
    t.eq(b"rcvbuf cap", i64::from(getint(fd, SO_RCVBUF).1), cap);
    setint(fd, SO_RCVBUF, -1);
    t.eq(b"rcvbuf negative", i64::from(getint(fd, SO_RCVBUF).1), cap);
    t.eq(b"force as root", setint(fd, SO_RCVBUFFORCE, 1 << 20), 0);
    t.eq(b"force value", i64::from(getint(fd, SO_RCVBUF).1), 2 << 20);
    close(fd);
    let pid = sys_fork();
    if pid == 0 {
        sys_setresuid(65534, 65534, 65534);
        let fd = udp();
        sys_exit(if setint(fd, SO_RCVBUFFORCE, 1 << 20) == EPERM {
            0
        } else {
            1
        });
    }
    let mut st = 0;
    sys_wait4(pid, Some(&mut st), 0, None);
    t.eq(b"force unprivileged", i64::from(st), 0);
    t.done();
}

/// SO_TYPE/DOMAIN/PROTOCOL/ACCEPTCONN/ERROR
fn test_identity() {
    let mut t = T::new(b"SOCKOPT_IDENTITY");
    let (u, c) = (udp(), tcp());
    t.eq(b"udp type", i64::from(getint(u, SO_TYPE).1), 2);
    t.eq(b"udp domain", i64::from(getint(u, SO_DOMAIN).1), 2);
    t.eq(b"udp protocol", i64::from(getint(u, SO_PROTOCOL).1), 17);
    t.eq(b"tcp protocol", i64::from(getint(c, SO_PROTOCOL).1), 6);
    t.eq(b"error", i64::from(getint(u, SO_ERROR).1), 0);
    t.eq(b"acceptconn 0", i64::from(getint(c, SO_ACCEPTCONN).1), 0);
    bind(c, LO, 0);
    sys_listen(c, 1);
    t.eq(b"acceptconn 1", i64::from(getint(c, SO_ACCEPTCONN).1), 1);
    t.eq(b"set SO_TYPE", setint(u, SO_TYPE, 1), ENOPROTOOPT);
    close(u);
    close(c);
    t.done();
}

/// Boolean options read back as 0/1
fn test_bools() {
    let mut t = T::new(b"SOCKOPT_BOOLS");
    let fd = udp();
    for opt in [
        SO_REUSEADDR,
        SO_REUSEPORT,
        SO_KEEPALIVE,
        SO_BROADCAST,
        SO_TIMESTAMP,
    ] {
        t.eq(b"set", setint(fd, opt, 5), 0);
        t.eq(b"get on", i64::from(getint(fd, opt).1), 1);
        setint(fd, opt, 0);
        t.eq(b"get off", i64::from(getint(fd, opt).1), 0);
    }
    close(fd);
    t.done();
}

/// SO_LINGER round trip; shorter than struct linger is EINVAL
fn test_linger() {
    let mut t = T::new(b"SOCKOPT_LINGER");
    let fd = tcp();
    let l = [1i32, 7];
    t.eq(b"set", sys_setsockopt(fd, SO_LINGER, &l), 0);
    let mut out = [0i32; 2];
    let mut len = 8u32;
    sys_getsockopt(fd, SO_LINGER, &mut out, &mut len);
    t.ok(b"get", out == [1, 7] && len == 8, i64::from(out[1]));
    t.eq(b"short", sys_setsockopt(fd, SO_LINGER, &l[..1]), EINVAL);
    close(fd);
    t.done();
}

/// l_onoff 0 keeps the stored time (Linux sk_setsockopt)
fn test_linger_off() {
    let mut t = T::new(b"SOCKOPT_LINGER_OFF");
    let fd = tcp();
    for l in [[1i32, 7], [0, 9]] {
        let r = sys_setsockopt(fd, SO_LINGER, &l);
        t.eq(b"set", r, 0);
    }
    let mut out = [-1i32; 2];
    let mut len = 8u32;

    t.eq(b"get", sys_getsockopt(fd, SO_LINGER, &mut out, &mut len), 0);
    t.eq(b"off", i64::from(out[0]), 0);
    t.eq(b"time", i64::from(out[1]), 7);
    close(fd);
    t.done();
}

/// SO_TIMESTAMP and SO_TIMESTAMPNS are one setting (Linux
/// __sock_set_timestamps)
fn test_timestamps() {
    let mut t = T::new(b"SOCKOPT_TIMESTAMP_ONE");
    let fd = udp();
    let both = |fd| {
        let get = |o| i64::from(getint(fd, o).1);
        get(SO_TIMESTAMP) + 2 * get(SO_TIMESTAMPNS)
    };
    for (opt, v, want) in [
        (SO_TIMESTAMP, 1, 1),
        (SO_TIMESTAMPNS, 1, 2),
        (SO_TIMESTAMP, 1, 1),
        (SO_TIMESTAMPNS, 0, 0),
        (SO_TIMESTAMPNS, 1, 2),
        (SO_TIMESTAMP, 0, 0),
    ] {
        t.eq(b"set", setint(fd, opt, v), 0);
        t.eq(b"both", both(fd), want);
    }
    close(fd);
    t.done();
}

/// SO_RCVTIMEO as struct timeval: round trip, EDOM for bad usec,
/// EINVAL when short; 0 means no timeout
fn test_timeo() {
    let mut t = T::new(b"SOCKOPT_TIMEO");
    let fd = udp();
    let tv = [1i64, 500_000];

    t.eq(b"set", sys_setsockopt(fd, SO_RCVTIMEO, &tv), 0);
    let mut out = [0i64; 2];
    let mut len = 16u32;
    sys_getsockopt(fd, SO_RCVTIMEO, &mut out, &mut len);
    t.ok(b"get", out == [1, 500_000] && len == 16, out[1]);
    let bad = [0i64, 1_000_000];
    t.eq(b"EDOM", sys_setsockopt(fd, SO_SNDTIMEO, &bad), EDOM);
    t.eq(b"short", sys_setsockopt(fd, SO_SNDTIMEO, &tv[..1]), EINVAL);
    let zero = [0i64, 0];
    sys_setsockopt(fd, SO_RCVTIMEO, &zero);
    sys_getsockopt(fd, SO_RCVTIMEO, &mut out, &mut len);
    t.ok(b"zero", out == [0, 0], out[0]);
    close(fd);
    t.done();
}

/// SO_BINDTODEVICE by name: "lo" reads back, unknown is ENODEV
fn test_bindtodevice() {
    let mut t = T::new(b"SOCKOPT_BINDTODEVICE");
    let fd = udp();
    t.eq(b"lo", sys_setsockopt(fd, SO_BINDTODEVICE, b"lo\0"), 0);
    let mut out = [0u8; 16];
    let mut len = 16u32;
    let r = sys_getsockopt(fd, SO_BINDTODEVICE, &mut out, &mut len);
    t.ok(
        b"get",
        r == 0 && &out[..3] == b"lo\0" && len == 3,
        i64::from(len),
    );
    let fd2 = udp();
    t.eq(
        b"unknown",
        sys_setsockopt(fd2, SO_BINDTODEVICE, b"nosuch0\0"),
        ENODEV,
    );
    close(fd);
    close(fd2);
    t.done();
}

/// IP options: TTL default 64, byte-sized values, TOS/PKTINFO round trip
fn test_ip_opts() {
    let mut t = T::new(b"SOCKOPT_IP");
    let fd = udp();
    t.eq(b"ttl default", i64::from(getint(fd, IP_TTL).1), 64);
    let b7 = 7u8;
    t.eq(b"ttl byte", sys_setsockopt(fd, IP_TTL, &b7), 0);
    t.eq(b"ttl byte get", i64::from(getint(fd, IP_TTL).1), 7);
    t.eq(b"ttl -1", setint(fd, IP_TTL, -1), 0);
    t.eq(b"ttl reset", i64::from(getint(fd, IP_TTL).1), 64);
    t.eq(b"ttl 0", setint(fd, IP_TTL, 0), EINVAL);
    setint(fd, IP_TOS, 0x28);
    t.eq(b"tos", i64::from(getint(fd, IP_TOS).1), 0x28);
    setint(fd, IP_PKTINFO, 1);
    t.eq(b"pktinfo", i64::from(getint(fd, IP_PKTINFO).1), 1);
    setint(fd, IP_RECVERR, 1);
    t.eq(b"recverr", i64::from(getint(fd, IP_RECVERR).1), 1);
    close(fd);
    t.done();
}

/// TCP-level options validate their ranges
fn test_tcp_opts() {
    let mut t = T::new(b"SOCKOPT_TCP");
    let fd = tcp();
    t.eq(b"nodelay", setint(fd, TCP_NODELAY, 9), 0);
    t.eq(b"nodelay get", i64::from(getint(fd, TCP_NODELAY).1), 1);
    t.eq(b"keepidle 0", setint(fd, TCP_KEEPIDLE, 0), EINVAL);
    t.eq(b"keepidle", setint(fd, TCP_KEEPIDLE, 30), 0);
    t.eq(b"keepidle get", i64::from(getint(fd, TCP_KEEPIDLE).1), 30);
    t.eq(b"keepcnt 128", setint(fd, TCP_KEEPCNT, 128), EINVAL);
    close(fd);
    t.done();
}
