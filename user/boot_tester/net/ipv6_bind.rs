//! Binding an AF_INET6 socket to an address that is not local (hk and
//! Linux: ipv6_can_nonlocal_bind, and inet_can_nonlocal_bind for a
//! v4-mapped address). A socket has one flag behind IP_FREEBIND and
//! IPV6_FREEBIND and one behind IP_TRANSPARENT and IPV6_TRANSPARENT,
//! whichever level set it; a raw IPv6 socket has no SOL_IP options.
//!
//! - IPV6_NONLOCAL_BIND: TCP, UDP, raw and ping sockets bind
//!   2001:db8::99 with either option of either level and not without;
//!   TCP and UDP likewise ::ffff:10.9.8.7
//! - IPV6_NONLOCAL_SYSCTL: net.ipv6.ip_nonlocal_bind lets every socket,
//!   but not to a v4-mapped address
//! - IPV6_FLAG_SHARED: an option set at one level reads back at the
//!   other; IPV6_HDRINCL is a raw socket's alone, on by default for
//!   IPPROTO_RAW
//! - IPV6_BIND_MCAST: a stream socket refuses a multicast address with
//!   EINVAL, but takes a v4-mapped one as an AF_INET socket does
//! - IPV6_BIND_MAPPED_ANY: ::ffff:0.0.0.0 fixes the socket's address
//!   as any address but :: does: the source a connect chose stays over
//!   a disconnect, and a socket bound to a v4-mapped address, a
//!   group's too, has no way to a native peer, connecting or sending
//!   (EAFNOSUPPORT)

use core::ffi::CStr;
use hk_syscall::{
    AF_INET6, IP_FREEBIND, IP_TRANSPARENT, IPPROTO_ICMPV6, IPV6_FREEBIND, IPV6_HDRINCL,
    IPV6_TRANSPARENT, Opt, SOCK_DGRAM, SOCK_RAW, SOCK_STREAM, SOL_IP, SockAddrIn, sys_bind,
    sys_connect, sys_listen, sys_sendto, sys_socket,
};

use crate::harness::T;
use crate::net::ipv6::{LO6, sin6, sockname6};
use crate::net::netlink::rtnl_ack::in_netns;
use crate::net::nl::*;
use crate::net::sk::{
    EADDRNOTAVAIL, EFAULT, EINVAL, ENOPROTOOPT, LO, bind, close, getint, port, raw_setsockopt,
    setint, tcp,
};
use crate::proc::sysctl::{reads, write_file};

const EAFNOSUPPORT: i64 = -97;
/// In the documentation prefix (RFC 3849): nobody's
const FAR6: [u8; 16] = [
    0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x99,
];
/// ::ffff:10.9.8.7
const FAR4: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 10, 9, 8, 7];
const PING_RANGE: &CStr = c"/proc/sys/net/ipv4/ping_group_range";
const NONLOCAL6: &CStr = c"/proc/sys/net/ipv6/ip_nonlocal_bind";
const IPPROTO_RAW: i32 = 255;

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Tcp,
    Udp,
    Raw,
    Ping,
}

const KINDS: [(Kind, &[u8]); 4] = [
    (Kind::Tcp, b"tcp"),
    (Kind::Udp, b"udp"),
    (Kind::Raw, b"raw"),
    (Kind::Ping, b"ping"),
];

const OPTS: [(Opt, &[u8]); 4] = [
    (IPV6_FREEBIND, b"IPV6_FREEBIND"),
    (IP_FREEBIND, b"IP_FREEBIND"),
    (IPV6_TRANSPARENT, b"IPV6_TRANSPARENT"),
    (IP_TRANSPARENT, b"IP_TRANSPARENT"),
];

pub fn run_tests() {
    crate::helpers::println(b"=== IPv6 Non-local Bind Tests ===");
    in_netns(b"IPV6_NONLOCAL_BIND", nonlocal);
    in_netns(b"IPV6_NONLOCAL_SYSCTL", sysctl);
    in_netns(b"IPV6_FLAG_SHARED", shared);
    in_netns(b"IPV6_BIND_MCAST", mcast);
    in_netns(b"IPV6_BIND_MAPPED_ANY", mapped_any);
}

fn open(k: Kind) -> i32 {
    let (ty, proto) = match k {
        Kind::Tcp => (SOCK_STREAM, 0),
        Kind::Udp => (SOCK_DGRAM, 0),
        Kind::Raw => (SOCK_RAW, IPPROTO_ICMPV6),
        Kind::Ping => (SOCK_DGRAM, IPPROTO_ICMPV6),
    };
    sys_socket(AF_INET6, ty, proto) as i32
}

/// "a b c" for a verdict
struct Label {
    b: [u8; 48],
    n: usize,
}

impl Label {
    fn of(parts: [&[u8]; 3]) -> Self {
        let mut l = Self { b: [0; 48], n: 0 };
        for p in parts {
            if l.n != 0 {
                l.b[l.n] = b' ';
                l.n += 1;
            }
            l.b[l.n..l.n + p.len()].copy_from_slice(p);
            l.n += p.len();
        }
        l
    }

    fn get(&self) -> &[u8] {
        &self.b[..self.n]
    }
}

/// lo up, and ping sockets for everybody's group
fn setup(t: &mut T) -> bool {
    let Some(mut nl) = Nl::open() else {
        return false;
    };
    t.eq(b"lo up", set_link_up(&mut nl, 1, true).into(), 0);
    t.ok(
        b"ping range",
        write_file(PING_RANGE, b"0 2147483647") > 0,
        0,
    );
    true
}

/// bind() of a new `k` socket to `addr` after `opt`, if any, is set:
/// (setsockopt, bind)
fn bind_with(k: Kind, opt: Option<Opt>, addr: [u8; 16]) -> (i64, i64) {
    let s = open(k);
    let set = opt.map_or(0, |o| setint(s, o, 1));
    let r = sys_bind(s, &sin6(addr, 0, 0));
    close(s);
    (set, r)
}

fn nonlocal(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    if !setup(&mut t) {
        return false;
    }
    for (k, kn) in KINDS {
        let mapped = matches!(k, Kind::Tcp | Kind::Udp);
        let (_, r) = bind_with(k, None, FAR6);
        t.eq(Label::of([kn, b"plain", b"bind"]).get(), r, EADDRNOTAVAIL);
        if mapped {
            let (_, r) = bind_with(k, None, FAR4);
            t.eq(Label::of([kn, b"plain", b"mapped"]).get(), r, EADDRNOTAVAIL);
        }
        for (o, on) in OPTS {
            // Linux ipv6_setsockopt: SOL_IP is not a raw socket's
            let refused = k == Kind::Raw && o.level() == SOL_IP;
            let (want_set, want) = if refused {
                (ENOPROTOOPT, EADDRNOTAVAIL)
            } else {
                (0, 0)
            };
            let (set, r) = bind_with(k, Some(o), FAR6);
            t.eq(Label::of([kn, on, b"set"]).get(), set, want_set);
            t.eq(Label::of([kn, on, b"bind"]).get(), r, want);
            if mapped {
                let (_, r) = bind_with(k, Some(o), FAR4);
                t.eq(Label::of([kn, on, b"mapped"]).get(), r, 0);
            }
        }
    }
    write_file(PING_RANGE, b"1 0");
    !t.failed()
}

fn sysctl(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    if !setup(&mut t) {
        return false;
    }
    t.ok(b"default", reads(NONLOCAL6, b"0\n"), 0);
    t.eq(b"write", write_file(NONLOCAL6, b"1"), 1);
    t.ok(b"reads back", reads(NONLOCAL6, b"1\n"), 0);
    for (k, kn) in KINDS {
        let (_, r) = bind_with(k, None, FAR6);
        t.eq(Label::of([kn, b"sysctl", b"bind"]).get(), r, 0);
    }
    // A v4-mapped address goes by the IPv4 rules
    let (_, r) = bind_with(Kind::Udp, None, FAR4);
    t.eq(b"mapped", r, EADDRNOTAVAIL);
    t.eq(b"write 0", write_file(NONLOCAL6, b"0"), 1);
    let (_, r) = bind_with(Kind::Udp, None, FAR6);
    t.eq(b"off again", r, EADDRNOTAVAIL);
    write_file(PING_RANGE, b"1 0");
    !t.failed()
}

/// `a` set reads as `b`, and cleared through `b` reads so as `a`
fn pair(t: &mut T, s: i32, kn: &[u8], a: Opt, b: Opt, what: &[u8]) {
    t.eq(Label::of([kn, what, b"set"]).get(), setint(s, a, 1), 0);
    let got = i64::from(getint(s, b).1);
    t.eq(Label::of([kn, what, b"other level"]).get(), got, 1);
    t.eq(Label::of([kn, what, b"clear"]).get(), setint(s, b, 0), 0);
    let got = i64::from(getint(s, a).1);
    t.eq(Label::of([kn, what, b"cleared"]).get(), got, 0);
}

fn shared(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    if !setup(&mut t) {
        return false;
    }
    for (k, kn) in KINDS {
        let s = open(k);
        if k == Kind::Raw {
            t.eq(b"raw HDRINCL off", i64::from(getint(s, IPV6_HDRINCL).1), 0);
            t.eq(b"raw HDRINCL set", setint(s, IPV6_HDRINCL, 1), 0);
            t.eq(b"raw HDRINCL on", i64::from(getint(s, IPV6_HDRINCL).1), 1);
            // Linux do_rawv6_setsockopt: the raw level has it too,
            // and the value is read before the option is looked at
            let zero = 0i32;
            let (name, at) = (IPV6_HDRINCL.name(), &raw const zero as u64);
            // SAFETY: an int of ours, then an address the kernel refuses
            let (raw, null) = unsafe {
                (
                    raw_setsockopt(s, IPPROTO_RAW, name, at, 4),
                    raw_setsockopt(s, IPV6_HDRINCL.level(), name, 0, 4),
                )
            };
            t.eq(b"raw HDRINCL at SOL_RAW", raw, 0);
            t.eq(
                b"raw HDRINCL off again",
                i64::from(getint(s, IPV6_HDRINCL).1),
                0,
            );
            t.eq(b"raw HDRINCL null", null, EFAULT);
            close(s);
            continue;
        }
        pair(&mut t, s, kn, IPV6_FREEBIND, IP_FREEBIND, b"freebind 6>4");
        pair(&mut t, s, kn, IP_FREEBIND, IPV6_FREEBIND, b"freebind 4>6");
        pair(
            &mut t,
            s,
            kn,
            IPV6_TRANSPARENT,
            IP_TRANSPARENT,
            b"transp 6>4",
        );
        pair(
            &mut t,
            s,
            kn,
            IP_TRANSPARENT,
            IPV6_TRANSPARENT,
            b"transp 4>6",
        );
        let set = setint(s, IPV6_HDRINCL, 1);
        t.eq(Label::of([kn, b"HDRINCL", b"set"]).get(), set, ENOPROTOOPT);
        let get = getint(s, IPV6_HDRINCL).0;
        t.eq(Label::of([kn, b"HDRINCL", b"get"]).get(), get, ENOPROTOOPT);
        close(s);
    }
    let s = sys_socket(AF_INET6, SOCK_RAW, IPPROTO_RAW) as i32;
    t.eq(
        b"IPPROTO_RAW HDRINCL",
        i64::from(getint(s, IPV6_HDRINCL).1),
        1,
    );
    close(s);
    write_file(PING_RANGE, b"1 0");
    !t.failed()
}

fn mcast(name: &'static [u8]) -> bool {
    /// ff02::1
    const ALL_NODES: [u8; 16] = [0xff, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    /// ::ffff:224.0.0.1
    const MAPPED_MCAST: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 224, 0, 0, 1];
    let mut t = T::new(name);
    if !setup(&mut t) {
        return false;
    }
    let (_, r) = bind_with(Kind::Tcp, None, ALL_NODES);
    t.eq(b"tcp multicast", r, EINVAL);
    let (_, r) = bind_with(Kind::Tcp, None, MAPPED_MCAST);
    t.eq(b"tcp mapped multicast", r, 0);
    let (_, r) = bind_with(Kind::Udp, None, MAPPED_MCAST);
    t.eq(b"udp mapped multicast", r, 0);
    // The AF_INET socket it is likened to (Linux __inet_bind): the
    // address is the socket's name and no source address, so a connect
    // takes the route's for both (tcp_v4_connect)
    let l = tcp();
    bind(l, LO, 0);
    sys_listen(l, 2);
    for (a, an) in [
        ([224, 0, 0, 1], &b"multicast"[..]),
        ([127, 255, 255, 255], b"broadcast"),
    ] {
        let s = tcp();
        t.eq(Label::of([b"tcp", b"inet", an]).get(), bind(s, a, 0), 0);
        let named = crate::net::sk::name(s).0 == a;
        t.ok(Label::of([b"tcp", an, b"name"]).get(), named, 0);
        let r = crate::net::sk::connect(s, LO, port(l));
        t.eq(Label::of([b"tcp", an, b"connect"]).get(), r, 0);
        let named = crate::net::sk::name(s).0 == LO;
        t.ok(Label::of([b"tcp", an, b"source"]).get(), named, 0);
        close(s);
    }
    close(l);
    write_file(PING_RANGE, b"1 0");
    !t.failed()
}

/// Linux __inet6_bind: every address but :: fixes the socket's address
/// (SOCK_BINDADDR_LOCK), so a disconnect does not forget it
/// (__udp_disconnect, tcp_disconnect: inet_reset_saddr)
fn mapped_any(name: &'static [u8]) -> bool {
    /// ::ffff:0.0.0.0
    const ANY4: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 0, 0];
    /// ::ffff:127.0.0.1
    const LO4: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1];
    let mut t = T::new(name);
    if !setup(&mut t) {
        return false;
    }
    let l = tcp();
    t.eq(b"listener", bind(l, LO, 0), 0);
    t.eq(b"listen", sys_listen(l, 8), 0);
    let lp = port(l);
    for (k, kn) in [(Kind::Udp, &b"udp"[..]), (Kind::Tcp, b"tcp")] {
        for (addr, an, stays) in [(ANY4, &b"mapped any"[..], true), ([0; 16], b"any", false)] {
            let s = open(k);
            let r = sys_bind(s, &sin6(addr, 0, 0));
            t.eq(Label::of([kn, an, b"bind"]).get(), r, 0);
            let r = sys_connect(s, &sin6(LO4, lp, 0));
            t.eq(Label::of([kn, an, b"connect"]).get(), r, 0);
            let from = sockname6(s).0.sin6_addr;
            t.ok(Label::of([kn, an, b"source"]).get(), from == LO4, 0);
            let r = sys_connect(s, &SockAddrIn::new(0, 0, 0));
            t.eq(Label::of([kn, an, b"disconnect"]).get(), r, 0);
            let after = sockname6(s).0.sin6_addr;
            let want = if stays { LO4 } else { [0; 16] };
            let shown = i64::from(after[10]) << 8 | i64::from(after[12]);
            t.ok(Label::of([kn, an, b"after"]).get(), after == want, shown);
            close(s);
        }
    }
    // ::ffff:224.0.0.1: a group's address is no source, but it is
    // still the v4-mapped address the socket is bound to
    let mut group = ANY4;
    group[12..].copy_from_slice(&[224, 0, 0, 1]);
    for (addr, an) in [
        (ANY4, &b"mapped any"[..]),
        (LO4, b"mapped"),
        (group, b"mapped group"),
    ] {
        let s = open(Kind::Udp);
        t.eq(
            Label::of([b"udp", an, b"bind"]).get(),
            sys_bind(s, &sin6(addr, 0, 0)),
            0,
        );
        let r = sys_sendto(s, b"x", 0, &sin6(LO6, lp, 0));
        t.eq(
            Label::of([b"udp", an, b"send to native"]).get(),
            r,
            EAFNOSUPPORT,
        );
        let r = sys_connect(s, &sin6(LO6, lp, 0));
        t.eq(
            Label::of([b"udp", an, b"native peer"]).get(),
            r,
            EAFNOSUPPORT,
        );
        close(s);
    }
    close(l);
    write_file(PING_RANGE, b"1 0");
    !t.failed()
}
