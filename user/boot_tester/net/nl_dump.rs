//! Netlink dumps (Linux netlink_dump and the tables' dump functions),
//! the same on hk and Linux:
//!
//! - NL_DUMP_PARTS: a part fits the reader's buffer of a page, and grows
//!   with a larger one
//! - NL_DUMP_KEYED: entries removed while a dump runs hide and repeat no
//!   other: it goes on from a key
//! - NL_DUMP_INTR: a part after a change of the addresses carries
//!   NLM_F_DUMP_INTR; without one no part does
//! - NL_DUMP_FILTER: dump parts pass the socket's filter
//! - NL_DUMP_TABLES: routes come by table, main before local
//! - NL_DUMP_TOOBIG: an object larger than a part ends the dump with
//!   EMSGSIZE in NLMSG_DONE; a reader with a larger buffer gets it all

use hk_syscall::{sys_recvfrom, sys_sendto, sys_setsockopt};

use crate::harness::T;
use crate::helpers::{host_mode, println};
use crate::net::nl::*;
use crate::net::rtnl_ack::in_netns;

const MSG_TRUNC: i32 = 0x20;
const MSG_DONTWAIT: i32 = 0x40;
const NLM_F_DUMP_INTR: u16 = 0x10;
const EAGAIN: i64 = -11;
const PAGE: usize = 4096;
/// Entries made: several parts of a page
const COUNT: usize = 400;

pub fn run_tests() {
    println(b"=== Netlink Dump Tests ===");
    in_netns(b"NL_DUMP_PARTS", parts);
    in_netns(b"NL_DUMP_KEYED", keyed);
    in_netns(b"NL_DUMP_INTR", intr);
    in_netns(b"NL_DUMP_FILTER", filter);
    in_netns(b"NL_DUMP_TABLES", tables);
    in_netns(b"NL_DUMP_TOOBIG", too_big);
}

fn ip(i: usize) -> [u8; 4] {
    [10, 98, (i / 250) as u8, (i % 250 + 1) as u8]
}

/// Which of the entries `ip` gives `dst` is
fn index(dst: [u8; 4]) -> Option<usize> {
    let i = usize::from(dst[2]) * 250 + usize::from(dst[3]).wrapping_sub(1);
    (dst[..2] == [10, 98] && i < COUNT).then_some(i)
}

/// What a dump showed
struct Seen {
    /// How often each entry came
    n: [u8; COUNT],
    done: bool,
    /// Messages with NLM_F_DUMP_INTR
    intr: usize,
}

impl Seen {
    fn new() -> Self {
        Self {
            n: [0; COUNT],
            done: false,
            intr: 0,
        }
    }

    /// Entries of `r` that came `times` times
    fn count(&self, r: core::ops::Range<usize>, times: u8) -> i64 {
        self.n[r].iter().filter(|&&n| n == times).count() as i64
    }

    /// Read one part with a buffer of `len`: its full length
    fn part(&mut self, nl: &Nl, len: usize) -> i64 {
        let buf = &mut rxbuf()[..len];
        let n = nl.recv(buf, MSG_TRUNC);
        if n <= 0 {
            return n;
        }
        each_msg(&buf[..(n as usize).min(len)], &mut |m| {
            self.intr += usize::from(m.flags & NLM_F_DUMP_INTR != 0);
            self.done |= m.ty == NLMSG_DONE;
            // ifaddrmsg is 8 bytes, rtmsg 12
            let dst = match m.ty {
                RTM_NEWADDR => m.attr_ip(8, IFA_LOCAL),
                RTM_NEWROUTE => m.attr_ip(12, RTA_DST),
                _ => None,
            };
            if let Some(i) = dst.and_then(index) {
                self.n[i] += 1;
            }
        });
        n
    }

    /// Read the parts up to NLMSG_DONE: the longest
    fn rest(&mut self, nl: &Nl, len: usize) -> i64 {
        let mut max = 0;
        while !self.done {
            let n = self.part(nl, len);
            if n <= 0 {
                return n;
            }
            max = max.max(n);
        }
        max
    }
}

/// `COUNT` host routes on lo, which is brought up
fn add_routes(t: &mut T, nl: &mut Nl) {
    t.eq(b"up", i64::from(set_link_up(nl, 1, true)), 0);
    let bad = (0..COUNT)
        .filter(|&i| route(nl, true, ip(i), 32, [0; 4], 1, NLM_F_CREATE | NLM_F_EXCL) != 0)
        .count();
    t.eq(b"routes added", bad as i64, 0);
}

fn dump_routes(nl: &mut Nl) {
    nl.send(&mut Req::new(
        RTM_GETROUTE,
        NLM_F_DUMP,
        &rtmsg(0, 0, 0, 0, 0),
    ));
}

fn parts(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let (Some(mut cfg), Some(mut nl)) = (Nl::open(), Nl::open()) else {
        return false;
    };
    add_routes(&mut t, &mut cfg);
    dump_routes(&mut nl);
    let mut s = Seen::new();
    let max = s.rest(&nl, PAGE);
    t.ok(b"a part fits a page", max > 0 && max <= PAGE as i64, max);
    t.eq(b"all routes", s.count(0..COUNT, 1), COUNT as i64);
    // The first part is made before the reader shows its buffer
    for _ in 0..2 {
        dump_routes(&mut nl);
        s = Seen::new();
        let max = s.rest(&nl, rxbuf().len());
        t.ok(b"parts grow", max > PAGE as i64, max);
        t.eq(b"all again", s.count(0..COUNT, 1), COUNT as i64);
    }
    !t.failed()
}

fn keyed(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let (Some(mut cfg), Some(mut nl)) = (Nl::open(), Nl::open()) else {
        return false;
    };
    add_routes(&mut t, &mut cfg);
    dump_routes(&mut nl);
    let mut s = Seen::new();
    s.part(&nl, PAGE);
    // Remove the routes of the first part
    let gone = s.n;
    let n = gone.iter().filter(|&&n| n == 1).count();
    t.ok(b"part of them", n > 8 && n < COUNT / 2, n as i64);
    for (i, _) in gone.iter().enumerate().filter(|(_, n)| **n == 1) {
        route(&mut cfg, false, ip(i), 32, [0; 4], 1, 0);
    }
    s.rest(&nl, PAGE);
    t.eq(b"missed", s.count(0..COUNT, 0), 0);
    t.eq(b"once", s.count(0..COUNT, 1), COUNT as i64);
    !t.failed()
}

fn intr(name: &'static [u8]) -> bool {
    /// Addresses made first; the last one is added while dumping
    const N: usize = 200;
    let mut t = T::new(name);
    let (Some(mut cfg), Some(mut nl)) = (Nl::open(), Nl::open()) else {
        return false;
    };
    t.eq(b"up", i64::from(set_link_up(&mut cfg, 1, true)), 0);
    let f = NLM_F_CREATE | NLM_F_EXCL;
    let bad = (0..N)
        .filter(|&i| addr(&mut cfg, true, 1, ip(i), 32, f) != 0)
        .count();
    t.eq(b"added", bad as i64, 0);
    for change in [false, true] {
        let mut s = Seen::new();
        nl.send(&mut Req::new(
            RTM_GETADDR,
            NLM_F_DUMP,
            &ifaddr(AF_INET, 0, 0),
        ));
        s.part(&nl, PAGE);
        t.ok(b"more to come", !s.done, 0);
        if change {
            let r = addr(&mut cfg, true, 1, ip(N), 32, f);
            t.eq(b"change", i64::from(r), 0);
        }
        s.rest(&nl, PAGE);
        t.eq(b"addresses", s.count(0..N, 1), N as i64);
        t.ok(b"interrupted", (s.intr > 0) == change, s.intr as i64);
    }
    !t.failed()
}

fn tables(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(mut nl) = Nl::open() else {
        return false;
    };
    t.eq(b"up", i64::from(set_link_up(&mut nl, 1, true)), 0);
    for table in [254, 100] {
        let flags = NLM_F_CREATE | NLM_F_EXCL;
        let mut r = Req::new(RTM_NEWROUTE, flags, &rtmsg(32, table, 4, 253, 1));
        r.attr(RTA_DST, &ip(0)).u32(RTA_OIF, 1);
        t.eq(b"route", nl.ack(&mut r).into(), 0);
    }
    // The tables in the order they come, each once
    let (mut seen, mut n) = ([0u8; 8], 0);
    let mut r = Req::new(RTM_GETROUTE, 0, &rtmsg(0, 0, 0, 0, 0));
    nl.dump(&mut r, &mut |m| {
        let table = m.body[4];
        if n < seen.len() && (n == 0 || seen[n - 1] != table) {
            seen[n] = table;
            n += 1;
        }
    });
    t.ok(b"order", seen[..n] == [100, 254, 255], n as i64);
    !t.failed()
}

fn filter(name: &'static [u8]) -> bool {
    const SOL_SOCKET: i32 = 1;
    const SO_ATTACH_FILTER: i32 = 26;
    /// struct sock_fprog on 64-bit: the length, then the pointer
    #[repr(C)]
    struct Fprog {
        len: u16,
        filter: *const [u8; 8],
    }
    let mut t = T::new(name);
    let Some(mut nl) = Nl::open() else {
        return false;
    };
    // BPF_RET | BPF_K, 0: drop everything
    let insn = [0x06u8, 0, 0, 0, 0, 0, 0, 0];
    let prog = Fprog {
        len: 1,
        filter: &insn,
    };
    let r = sys_setsockopt(
        nl.fd,
        SOL_SOCKET,
        SO_ATTACH_FILTER,
        (&raw const prog).cast(),
        size_of::<Fprog>() as u32,
    );
    t.eq(b"attach", r, 0);
    nl.send(&mut Req::new(RTM_GETLINK, NLM_F_DUMP, &ifinfo(0, 0, 0)));
    let buf = rxbuf();
    let n = sys_recvfrom(
        nl.fd,
        buf.as_mut_ptr(),
        buf.len(),
        MSG_DONTWAIT,
        core::ptr::null_mut(),
        core::ptr::null_mut(),
    );
    t.eq(b"nothing passes", n, EAGAIN);
    !t.failed()
}

const RTM_NEWNEXTHOP: u16 = 104;
const RTM_GETNEXTHOP: u16 = 106;
const NHA_ID: u16 = 1;
const NHA_GROUP: u16 = 2;
const NHA_OIF: u16 = 5;
const NHA_GATEWAY: u16 = 6;
const RTA_MULTIPATH: u16 = 9;
const RTA_NH_ID: u16 = 30;
const EINVAL: i64 = -22;
const EMSGSIZE: i64 = -90;
/// Hops of an object larger than a page, smaller than a part of 32 KiB
const HOPS: u32 = 600;
/// Hops of a group NHA_GROUP can hold, and RTA_MULTIPATH with their
/// gateways cannot
const HOPS_MAX: u32 = 4800;
const GROUP: u32 = 10000;

/// Send `head` with an attribute `ty` of `n` 8-byte records `rec` makes,
/// too long for a `Req`: the kernel's answer
fn big_req(nl: &mut Nl, head: &mut Req, ty: u16, n: u32, rec: &dyn Fn(u32) -> [u8; 8]) -> i64 {
    static mut BIG: [u8; 40 * 1024] = [0; 40 * 1024];
    // SAFETY: single-threaded test program; no other user of the buffer
    let buf = unsafe { &mut *(&raw mut BIG) };
    head.set_flags(head.flags() | NLM_F_ACK);
    let h = head.bytes(1);
    let at = h.len();
    buf[..at].copy_from_slice(h);
    let alen = 4 + 8 * n as usize;
    buf[at..at + 2].copy_from_slice(&(alen as u16).to_ne_bytes());
    buf[at + 2..at + 4].copy_from_slice(&ty.to_ne_bytes());
    for (i, r) in (0..n).zip(buf[at + 4..].chunks_exact_mut(8)) {
        r.copy_from_slice(&rec(i));
    }
    let len = at + alen;
    buf[..4].copy_from_slice(&(len as u32).to_ne_bytes());
    let k = nladdr(0, 0);
    sys_sendto(nl.fd, buf.as_ptr(), len, 0, k.as_ptr(), 12);
    nl.wait_ack(1).into()
}

/// struct nexthop_grp: nexthop `i + 1` with weight 1
fn member(i: u32) -> [u8; 8] {
    let mut r = [0; 8];
    r[..4].copy_from_slice(&(i + 1).to_ne_bytes());
    r
}

/// Nexthops `ids` on lo, by `gw` if given: how many were refused
fn add_nexthops(nl: &mut Nl, ids: core::ops::RangeInclusive<u32>, gw: Option<[u8; 4]>) -> i64 {
    let add = |id: &u32| {
        let mut r = Req::new(
            RTM_NEWNEXTHOP,
            NLM_F_CREATE,
            &[AF_INET, 0, 4, 0, 0, 0, 0, 0],
        );
        r.u32(NHA_ID, *id).u32(NHA_OIF, 1);
        if let Some(g) = gw {
            r.attr(NHA_GATEWAY, &g);
        }
        nl.ack(&mut r) != 0
    };
    ids.filter(add).count() as i64
}

fn group(nl: &mut Nl, id: u32, n: u32, rec: &dyn Fn(u32) -> [u8; 8]) -> i64 {
    let mut r = Req::new(RTM_NEWNEXTHOP, NLM_F_CREATE, &[0, 0, 4, 0, 0, 0, 0, 0]);
    r.u32(NHA_ID, id);
    big_req(nl, &mut r, NHA_GROUP, n, rec)
}

/// A new host route to `ip(1)`, its nexthops to follow
fn big_route() -> Req {
    let mut r = Req::new(
        RTM_NEWROUTE,
        NLM_F_CREATE | NLM_F_EXCL,
        &rtmsg(32, 254, 4, 253, 1),
    );
    r.attr(RTA_DST, &ip(1));
    r
}

fn del_big_route(nl: &mut Nl) -> i64 {
    let mut r = Req::new(RTM_DELROUTE, 0, &rtmsg(32, 254, 0, 255, 0));
    r.attr(RTA_DST, &ip(1));
    nl.ack(&mut r).into()
}

/// Dump `req` with a buffer of `len`: the error NLMSG_DONE tells, the
/// objects that came, and the size of attribute `ty` in them
fn dump_big(nl: &mut Nl, req: &mut Req, len: usize, hdr: usize, ty: u16) -> (i64, i64, i64) {
    req.set_flags(req.flags() | NLM_F_DUMP);
    let seq = nl.send(req);
    let (mut end, mut n, mut size) = (None, 0, 0);
    // No list here needs more parts: an endless dump is an error
    for _ in 0..100 {
        let buf = &mut rxbuf()[..len];
        let got = nl.recv(buf, MSG_TRUNC);
        if got <= 0 || got as usize > len {
            return (-10000, n, got);
        }
        each_msg(&buf[..got as usize], &mut |m| {
            if m.seq != seq {
                return;
            }
            if m.ty == NLMSG_DONE {
                end = Some(i64::from(m.error()));
            } else {
                n += 1;
                size += m.attr(hdr, ty).map_or(0, |a| a.len() as i64);
            }
        });
        if let Some(e) = end {
            return (e, n, size);
        }
    }
    (-10001, n, size)
}

/// The route to `ip(1)`, of `HOPS` hops, with small and large buffers
fn big_route_dumps(t: &mut T, cfg: &mut Nl) {
    const BYTES: i64 = HOPS as i64 * 8;
    let dump = |nl: &mut Nl, len| {
        let mut r = Req::new(RTM_GETROUTE, 0, &rtmsg(0, 0, 0, 0, 0));
        dump_big(nl, &mut r, len, 12, RTA_MULTIPATH)
    };
    let Some(mut nl) = Nl::open() else {
        t.ok(b"open", false, 0);
        return;
    };
    t.eq(
        b"small route",
        route(cfg, true, ip(0), 32, [0; 4], 1, NLM_F_CREATE).into(),
        0,
    );
    let (end, n, size) = dump(&mut nl, PAGE);
    t.eq(b"route does not fit", end, EMSGSIZE);
    t.ok(b"what came before", n == 1 && size == 0, n);
    // The buffer is now known to be large only after the first read
    let (end, n, size) = dump(&mut nl, rxbuf().len());
    t.eq(b"all routes", end, 0);
    t.ok(b"its hops", n > 1 && size == BYTES, size);

    // Alone in the first part, which is made before the first read
    t.eq(
        b"small route gone",
        route(cfg, false, ip(0), 32, [0; 4], 1, 0).into(),
        0,
    );
    let Some(mut nl) = Nl::open() else {
        t.ok(b"open", false, 0);
        return;
    };
    let (end, n, _) = dump(&mut nl, rxbuf().len());
    t.ok(b"first part", end == EMSGSIZE && n == 0, end);
    let (end, _, size) = dump(&mut nl, rxbuf().len());
    t.ok(b"then all", end == 0 && size == BYTES, end);
}

/// A route whose hops no attribute can hold: those who listen are told
/// that a message is missing, and dumps end with the error. (Linux
/// writes a length cut to 16 bits.)
fn no_attribute_holds(t: &mut T, cfg: &mut Nl) {
    const RTNLGRP_IPV4_ROUTE: u32 = 7;
    let Some(mut nl) = Nl::open() else {
        t.ok(b"open", false, 0);
        return;
    };
    t.eq(
        b"address",
        addr(cfg, true, 1, [10, 97, 0, 1], 24, NLM_F_CREATE).into(),
        0,
    );
    let gw = Some([10, 97, 0, 2]);
    t.eq(
        b"more nexthops",
        add_nexthops(cfg, HOPS + 1..=HOPS_MAX, gw),
        0,
    );
    t.eq(
        b"largest group",
        group(cfg, GROUP + 1, HOPS_MAX, &member),
        0,
    );
    let g = RTNLGRP_IPV4_ROUTE;
    t.eq(
        b"join",
        sys_setsockopt(nl.fd, 270, 1, (&raw const g).cast(), 4),
        0,
    );
    let mut r = big_route();
    r.u32(RTA_NH_ID, GROUP + 1);
    t.eq(b"largest route", cfg.ack(&mut r).into(), 0);
    t.eq(b"listener told", nl.recv(rxbuf(), 0), EMSGSIZE);
    for _ in 0..2 {
        let mut r = Req::new(RTM_GETROUTE, 0, &rtmsg(0, 0, 0, 0, 0));
        let (end, ..) = dump_big(&mut nl, &mut r, rxbuf().len(), 12, RTA_MULTIPATH);
        t.eq(b"largest dumped", end, EMSGSIZE);
    }
}

fn too_big(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let (Some(mut cfg), Some(mut nl)) = (Nl::open(), Nl::open()) else {
        return false;
    };
    t.eq(b"up", i64::from(set_link_up(&mut cfg, 1, true)), 0);
    t.eq(b"nexthops", add_nexthops(&mut cfg, 1..=HOPS, None), 0);
    let heavy = |i| {
        let mut r = member(i);
        r[4..6].fill(0xff);
        r
    };
    t.eq(b"weight 65536", group(&mut cfg, GROUP, 1, &heavy), EINVAL);
    t.eq(b"group", group(&mut cfg, GROUP, HOPS, &member), 0);
    let dump = |nl: &mut Nl, len| {
        let mut r = Req::new(RTM_GETNEXTHOP, 0, &[0; 8]);
        dump_big(nl, &mut r, len, 8, NHA_GROUP)
    };
    let (end, n, _) = dump(&mut nl, PAGE);
    t.eq(b"group does not fit", end, EMSGSIZE);
    t.eq(b"nexthops before it", n, HOPS.into());
    let (end, n, size) = dump(&mut nl, rxbuf().len());
    t.eq(b"all nexthops", end, 0);
    t.eq(b"and the group", n, i64::from(HOPS) + 1);
    t.eq(b"its members", size, i64::from(HOPS) * 8);

    let mut r = big_route();
    r.u32(RTA_NH_ID, GROUP);
    t.eq(b"route by group", cfg.ack(&mut r).into(), 0);
    big_route_dumps(&mut t, &mut cfg);
    t.eq(b"delete", del_big_route(&mut cfg), 0);

    // struct rtnexthop: its length, flags, weight less 1, ifindex of lo
    let hop = |_| {
        let mut r = [0; 8];
        r[..2].copy_from_slice(&8u16.to_ne_bytes());
        r[4..].copy_from_slice(&1u32.to_ne_bytes());
        r
    };
    t.eq(
        b"multipath",
        big_req(&mut cfg, &mut big_route(), RTA_MULTIPATH, HOPS, &hop),
        0,
    );
    big_route_dumps(&mut t, &mut cfg);
    t.eq(b"delete", del_big_route(&mut cfg), 0);
    if !host_mode() {
        no_attribute_holds(&mut t, &mut cfg);
    }
    !t.failed()
}
