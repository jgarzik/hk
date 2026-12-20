//! Which ICMP "fragmentation needed" errors lower a path MTU (hk and
//! Linux): one quoting a packet that a socket of ours can have sent, not
//! a forged one. The peers are on a veth link whose other end is silent;
//! the errors come over lo.
//!
//! - PMTU_FORGED: no TCP socket, a TCP socket with another sequence
//!   number, an echo request of no ping socket, a protocol nobody
//!   handles: nothing is learned
//! - PMTU_TCP: the sequence number of an unanswered SYN is believed, but
//!   not by a socket with IP_PMTUDISC_INTERFACE or _OMIT; _DONT, which
//!   keeps its MSS, still teaches the route (Linux tcp_v4_err; 6.8
//!   lets any socket teach it)
//! - PMTU_RAW: a raw socket of the quoted protocol teaches it, unless it
//!   has IP_PMTUDISC_OMIT (Linux raw_err)
//! - PMTU_ICMP: so do a ping socket's request and an echo reply, which
//!   only the kernel sends (Linux icmp_err)

use crate::helpers::sleep_ms;
use hk_syscall::{
    AF_INET, IP_MTU, IP_MTU_DISCOVER, SOCK_NONBLOCK, SOCK_RAW, SOCK_STREAM, sys_socket,
};

use crate::harness::T;
use crate::net::device::vdev::create_veth_req;
use crate::net::ipv4::icmp::{echo, ping_socket};
use crate::net::ipv4::raw::csum;
use crate::net::netlink::rtnl_ack::in_netns;
use crate::net::nl::*;
use crate::net::packet::raw::{ETH_P_ALL, bound, find, ifindex};
use crate::net::sk::*;
use crate::proc::sysctl::write_file;

const ME: [u8; 4] = [10, 77, 0, 1];
const PORT: u16 = 7700;
const IFF_NOARP: u32 = 1 << 7;
const PMTUDISC_DONT: i32 = 0;
const PMTUDISC_INTERFACE: i32 = 4;
const PMTUDISC_OMIT: i32 = 5;
const ICMP: u8 = 1;
const TCP: u8 = 6;
/// For experiments (RFC 3692): nobody handles it
const EXP: u8 = 253;
const DEV_MTU: i64 = 1500;
const LOW: u16 = 1280;

pub fn run_tests() {
    crate::helpers::println(b"=== Path MTU Error Tests ===");
    in_netns(b"PMTU_FORGED", forged);
    in_netns(b"PMTU_TCP", tcp_errs);
    in_netns(b"PMTU_RAW", raw_errs);
    in_netns(b"PMTU_ICMP", icmp_errs);
}

/// A peer on the link
fn peer(n: u8) -> [u8; 4] {
    [10, 77, 0, n]
}

struct Net {
    /// Packet socket on the silent end
    wire: i32,
    /// Raw ICMP socket the errors go out by
    icmp: i32,
}

impl Net {
    fn new(t: &mut T) -> Option<Self> {
        let mut nl = Nl::open()?;
        let r = create_veth_req(&mut nl, b"pm0\0", b"pm1\0", None);
        t.eq(b"veth", r, 0);
        let (a, b) = (ifindex(b"pm0") as u32, ifindex(b"pm1") as u32);
        // No ARP: what we send reaches the silent end at once
        let f = IFF_UP | IFF_NOARP;
        let r = nl.ack(&mut Req::new(RTM_NEWLINK, 0, &ifinfo(a, f, f)));
        t.eq(b"up pm0", i64::from(r), 0);
        t.eq(b"up pm1", i64::from(set_link_up(&mut nl, b, true)), 0);
        t.eq(b"up lo", i64::from(set_link_up(&mut nl, 1, true)), 0);
        let r = addr(&mut nl, true, a, ME, 24, NLM_F_CREATE | NLM_F_EXCL);
        t.eq(b"address", i64::from(r), 0);
        let wire = bound(SOCK_RAW, ETH_P_ALL, b as i32);
        let icmp = raw(ICMP);
        // Being of ICMP, it would itself take errors that quote ICMP
        setint(icmp, IP_MTU_DISCOVER, PMTUDISC_OMIT);
        t.ok(b"sockets", wire >= 0 && icmp >= 0, 0);
        (!t.failed()).then_some(Self { wire, icmp })
    }

    /// An error "the path to `dst` takes 1280 bytes", quoting a packet
    /// of ours of `proto` that starts with `l4`
    fn needed(&self, proto: u8, dst: [u8; 4], l4: [u8; 8]) {
        let mut p = [0u8; 36];
        p[0] = 3;
        p[1] = 4;
        p[6..8].copy_from_slice(&LOW.to_be_bytes());
        p[8..20].copy_from_slice(&[0x45, 0, 5, 220, 0, 1, 0x40, 0, 64, proto, 0, 0]);
        p[20..24].copy_from_slice(&ME);
        p[24..28].copy_from_slice(&dst);
        p[28..].copy_from_slice(&l4);
        let c = csum(&p);
        p[2..4].copy_from_slice(&c.to_be_bytes());
        send_to(self.icmp, &p, ME, 0, 0);
    }

    /// The same for a TCP segment
    fn needed_tcp(&self, dst: [u8; 4], sport: u16, seq: u32) {
        let mut l4 = [0u8; 8];
        l4[..2].copy_from_slice(&sport.to_be_bytes());
        l4[2..4].copy_from_slice(&PORT.to_be_bytes());
        l4[4..].copy_from_slice(&seq.to_be_bytes());
        self.needed(TCP, dst, l4);
    }

    /// A TCP socket that sent a SYN to `dst`: it, its port, the SYN's
    /// sequence number
    fn connecting(&self, dst: [u8; 4], disc: Option<i32>) -> (i32, u16, Option<u32>) {
        let fd = sys_socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0) as i32;
        if let Some(d) = disc {
            setint(fd, IP_MTU_DISCOVER, d);
        }
        connect(fd, dst, PORT);
        let mut b = [0u8; 256];
        let syn = find(self.wire, &mut b, 2000, &|f, _| {
            f.len() >= 54 && f[12..14] == [8, 0] && f[23] == TCP && f[30..34] == dst
        });
        let seq = syn.map(|_| u32::from_be_bytes([b[38], b[39], b[40], b[41]]));
        (fd, port(fd), seq)
    }
}

impl Drop for Net {
    fn drop(&mut self) {
        close(self.wire);
        close(self.icmp);
    }
}

fn raw(proto: u8) -> i32 {
    sys_socket(AF_INET, SOCK_RAW, i32::from(proto)) as i32
}

/// IP_MTU of a socket connected to `dst` now
fn path_mtu(dst: [u8; 4]) -> i64 {
    let fd = udp();
    connect(fd, dst, PORT);
    let m = getint(fd, IP_MTU).1;
    close(fd);
    i64::from(m)
}

/// The path MTU to `dst` once it was lowered, or after a second
fn lowered(dst: [u8; 4]) -> i64 {
    for _ in 0..100 {
        let m = path_mtu(dst);
        if m != DEV_MTU {
            return m;
        }
        sleep_ms(10);
    }
    DEV_MTU
}

/// Errors sent before this call have been handled when it returns: one
/// sent after them, for peer 250, shows
fn settle(t: &mut T, n: &Net) {
    let r = raw(EXP);
    n.needed(EXP, peer(250), [0; 8]);
    t.eq(b"a right one", lowered(peer(250)), i64::from(LOW));
    close(r);
    sleep_ms(20);
}

fn forged(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(n) = Net::new(&mut t) else {
        return false;
    };
    let (fd, sport, seq) = n.connecting(peer(11), None);
    t.ok(b"SYN", seq.is_some(), 0);
    let seq = seq.unwrap_or(0);
    t.eq(b"before", path_mtu(peer(11)), DEV_MTU);
    // No such socket
    n.needed_tcp(peer(10), 4242, 1);
    // Outside of what it sent: the SYN alone
    n.needed_tcp(peer(11), sport, seq.wrapping_sub(1));
    n.needed_tcp(peer(11), sport, seq.wrapping_add(100_000));
    n.needed(ICMP, peer(12), [8, 0, 0, 0, 0x42, 0x42, 0, 1]);
    n.needed(EXP, peer(13), [0; 8]);
    settle(&mut t, &n);
    t.eq(b"no socket", path_mtu(peer(10)), DEV_MTU);
    t.eq(b"wrong sequence", path_mtu(peer(11)), DEV_MTU);
    t.eq(b"no ping socket", path_mtu(peer(12)), DEV_MTU);
    t.eq(b"no protocol", path_mtu(peer(13)), DEV_MTU);
    close(fd);
    !t.failed()
}

fn tcp_errs(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(n) = Net::new(&mut t) else {
        return false;
    };
    let mut to = |p: u8, disc: Option<i32>| {
        let (fd, sport, seq) = n.connecting(peer(p), disc);
        t.ok(b"SYN", seq.is_some(), i64::from(p));
        n.needed_tcp(peer(p), sport, seq.unwrap_or(0));
        fd
    };
    let fds = [
        to(21, Some(PMTUDISC_INTERFACE)),
        to(22, Some(PMTUDISC_OMIT)),
        to(23, Some(PMTUDISC_DONT)),
        to(24, None),
    ];
    settle(&mut t, &n);
    let want = [DEV_MTU, DEV_MTU, i64::from(LOW), i64::from(LOW)];
    for (i, w) in want.into_iter().enumerate() {
        let why: [&[u8]; 4] = [b"INTERFACE", b"OMIT", b"DONT", b"WANT"];
        let m = path_mtu(peer(21 + i as u8));
        let old = i < 2 && m == i64::from(LOW) && crate::helpers::host_mode();
        t.ok(why[i], m == w || old, m);
    }
    for fd in fds {
        close(fd);
    }
    !t.failed()
}

fn raw_errs(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(n) = Net::new(&mut t) else {
        return false;
    };
    let r = raw(EXP);
    setint(r, IP_MTU_DISCOVER, PMTUDISC_OMIT);
    n.needed(EXP, peer(30), [0; 8]);
    sleep_ms(50);
    t.eq(b"OMIT", path_mtu(peer(30)), DEV_MTU);
    close(r);
    let r = raw(EXP);
    n.needed(EXP, peer(31), [0; 8]);
    t.eq(b"WANT", lowered(peer(31)), i64::from(LOW));
    close(r);
    !t.failed()
}

fn icmp_errs(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(n) = Net::new(&mut t) else {
        return false;
    };
    n.needed(ICMP, peer(40), [0, 0, 0, 0, 0, 1, 0, 1]);
    t.eq(b"echo reply", lowered(peer(40)), i64::from(LOW));
    let w = write_file(c"/proc/sys/net/ipv4/ping_group_range", b"0 0\n");
    t.eq(b"ping_group_range", w, 4);
    let p = ping_socket();
    t.ok(b"ping socket", p >= 0, i64::from(p));
    let mut m = [0u8; 16];
    let k = echo(0, 1, b"x", &mut m);
    t.eq(b"ping", send_to(p, &m[..k], peer(41), 0, 0), k as i64);
    let [h, l] = port(p).to_be_bytes();
    n.needed(ICMP, peer(41), [8, 0, 0, 0, h, l, 0, 1]);
    t.eq(b"echo request", lowered(peer(41)), i64::from(LOW));
    close(p);
    !t.failed()
}
