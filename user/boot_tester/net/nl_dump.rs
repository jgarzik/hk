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

use hk_syscall::{sys_recvfrom, sys_setsockopt};

use crate::harness::T;
use crate::helpers::println;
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
