//! TCP throughput and latency, printed only (never a verdict), to compare
//! hk before and after a change and with Linux on the same QEMU: over lo,
//! a veth pair between two network namespaces, and eth0 (slirp's echo
//! peer, so each byte goes out and comes back). `NET_BENCH:` lines:
//!
//! - bulk: 64 KiB writes for `BULK_NS` after a warm-up; MB/s as the
//!   sender's send calls return, and the busy time of all CPUs as a
//!   percentage of one (/proc/stat)
//! - rr: one byte each way with TCP_NODELAY for `RR_NS`; round trips
//!   per second, the same busy time
//!
//! Only when the kernel command line has `hk.bench` (`make check BENCH=1`).

use hk_syscall::{
    AF_INET, CLONE_NEWNET, MAP_ANONYMOUS, MAP_PRIVATE, PROT_READ, PROT_WRITE, sys_exit, sys_fork,
    sys_kill, sys_listen, sys_mmap, sys_pipe, sys_read, sys_unshare, sys_write,
};

use crate::blk::dio_bench::{now_ns, wanted};
use crate::helpers::{msleep, print, print_num, println, read_file};
use crate::net::nl::*;
use crate::net::rtnl_ack::in_netns;
use crate::net::sk::*;
use crate::net::tcp_xfer::{accept, listener, set_timeo, wait_child};
use crate::net::vdev::{create_veth_req, get_link_by_name};

const ECHO: [u8; 4] = [10, 0, 2, 100];
const TCP_NODELAY: i32 = 1;
const SIGKILL: u32 = 9;
const IFF_UP: u32 = 1;
const CHUNK: usize = 64 * 1024;
const WARM_NS: i64 = 300_000_000;
const BULK_NS: i64 = 3_000_000_000;
const RR_NS: i64 = 2_000_000_000;
/// What a connection to `serve` starts with: read it all, or echo
const SINK: u8 = b'S';
const RR: u8 = b'R';

pub fn run_tests() {
    if !wanted() {
        return;
    }
    println(b"=== Network Benchmarks ===");
    lo();
    in_netns(b"NET_BENCH_VETH", veth);
    eth0();
}

/// `CHUNK` bytes of this process's own
fn buf() -> &'static mut [u8] {
    let p = sys_mmap(
        0,
        CHUNK as u64,
        PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS,
        -1,
        0,
    );
    if p <= 0 {
        return &mut [];
    }
    // SAFETY: a private mapping of CHUNK bytes just made, never unmapped
    unsafe { core::slice::from_raw_parts_mut(p as *mut u8, CHUNK) }
}

/// Busy and total time of all CPUs, in clock ticks (/proc/stat's first
/// line: user nice system idle iowait irq softirq steal)
fn ticks() -> (i64, i64) {
    let mut b = [0u8; 512];
    let n = read_file(b"/proc/stat\0", &mut b).max(0) as usize;
    let line = b[..n].split(|&c| c == b'\n').next().unwrap_or(&[]);
    let (mut busy, mut total) = (0, 0);
    let words = line.split(|&c| c == b' ').filter(|w| !w.is_empty());
    for (i, w) in words.skip(1).take(8).enumerate() {
        let v = w
            .iter()
            .fold(0i64, |v, &c| v * 10 + i64::from(c.wrapping_sub(b'0')));
        total += v;
        if i != 3 && i != 4 {
            busy += v;
        }
    }
    (busy, total)
}

/// A measurement's start
struct Meter {
    ns: i64,
    busy: i64,
}

impl Meter {
    fn start() -> Self {
        Self {
            busy: ticks().0,
            ns: now_ns(),
        }
    }

    /// Print a line: `n` of `unit` since the start, scaled by `div`
    fn line(&self, what: &[u8], n: i64, div: i64, unit: &[u8]) {
        let ns = (now_ns() - self.ns).max(1);
        let busy = (ticks().0 - self.busy) * 10_000_000;
        print(b"NET_BENCH: ");
        print(what);
        print(b" ");
        // No overflow: terabytes in microseconds
        print_num(n * 1_000_000 / (ns / 1000).max(1) / div);
        print(unit);
        print(b" cpu ");
        print_num(busy * 100 / ns);
        println(b"%");
    }
}

/// Serve connections on `l` one after the other, as their first byte asks
fn serve(l: i32) -> ! {
    let b = buf();
    loop {
        let c = accept(l);
        if c < 0 {
            sys_exit(1);
        }
        setint(c, IPPROTO_TCP, TCP_NODELAY, 1);
        let mut mode = [0u8; 1];
        recv(c, &mut mode, 0);
        loop {
            let n = recv(c, b, 0);
            if n <= 0 || (mode[0] == RR && send(c, &b[..n as usize], MSG_NOSIGNAL) != n) {
                break;
            }
        }
        close(c);
    }
}

/// A connection to `ip`:`port`, given a second to be there
fn dial(ip: [u8; 4], port: u16) -> Option<i32> {
    for _ in 0..50 {
        let c = tcp();
        set_timeo(c, 10_000);
        if connect(c, ip, port) == 0 {
            setint(c, IPPROTO_TCP, TCP_NODELAY, 1);
            return Some(c);
        }
        close(c);
        msleep(20);
    }
    None
}

/// Send for BULK_NS on `c` after the warm-up
fn bulk(what: &[u8], c: i32) {
    let b = buf();
    let end = now_ns() + WARM_NS;
    while now_ns() < end {
        if send(c, b, MSG_NOSIGNAL) <= 0 {
            return println(b"NET_BENCH: send error");
        }
    }
    let m = Meter::start();
    let mut sent = 0;
    while now_ns() - m.ns < BULK_NS {
        let n = send(c, b, MSG_NOSIGNAL);
        if n <= 0 {
            return println(b"NET_BENCH: send error");
        }
        sent += n;
    }
    m.line(what, sent, 1_000_000, b" MB/s");
}

/// One byte there and back for RR_NS on `c`
fn rr(what: &[u8], c: i32) {
    let m = Meter::start();
    let (mut n, mut b) = (0, [0u8; 1]);
    while now_ns() - m.ns < RR_NS {
        if send(c, &b, MSG_NOSIGNAL) != 1 || recv(c, &mut b, 0) != 1 {
            return println(b"NET_BENCH: rr error");
        }
        n += 1;
    }
    m.line(what, n, 1, b" rr/s");
}

/// Both runs against a `serve` at `ip`:`port`
fn client(names: [&[u8]; 2], ip: [u8; 4], port: u16) {
    for (what, mode) in names.into_iter().zip([SINK, RR]) {
        let Some(c) = dial(ip, port) else {
            return println(b"NET_BENCH: connect error");
        };
        send(c, &[mode], MSG_NOSIGNAL);
        if mode == SINK {
            bulk(what, c);
        } else {
            rr(what, c);
        }
        close(c);
    }
}

fn stop(pid: i64) {
    sys_kill(pid, SIGKILL);
    wait_child(pid);
}

fn lo() {
    let (l, p) = listener(8);
    let pid = sys_fork();
    if pid == 0 {
        serve(l);
    }
    client([b"lo bulk", b"lo rr"], LO, p);
    stop(pid);
    close(l);
}

/// `name` up with `ip`/24
fn set_up(name: &[u8], ip: [u8; 4]) -> bool {
    let Some(mut nl) = Nl::open() else {
        return false;
    };
    let Ok(q) = get_link_by_name(&mut nl, name) else {
        return false;
    };
    let mut r = Req::new(
        RTM_NEWADDR,
        NLM_F_CREATE | NLM_F_EXCL,
        &ifaddr(AF_INET as u8, 24, q.ifindex),
    );
    r.attr(IFA_LOCAL, &ip).attr(IFA_ADDRESS, &ip);
    let addr = nl.ack(&mut r);
    let mut r = Req::new(RTM_NEWLINK, 0, &ifinfo(q.ifindex, IFF_UP, IFF_UP));
    addr == 0 && nl.ack(&mut r) == 0
}

/// This namespace has nb0, a child's has nb1 and the server
fn veth(_name: &'static [u8]) -> bool {
    const A: [u8; 4] = [10, 77, 0, 1];
    const B: [u8; 4] = [10, 77, 0, 2];
    const PORT: u16 = 5001;
    let (mut up, mut go, mut b) = ([0i32; 2], [0i32; 2], 0u8);
    if sys_pipe(up.as_mut_ptr()) != 0 || sys_pipe(go.as_mut_ptr()) != 0 {
        return false;
    }
    let pid = sys_fork();
    if pid == 0 {
        if sys_unshare(CLONE_NEWNET) != 0 {
            sys_exit(1);
        }
        sys_write(up[1] as u64, &b, 1);
        sys_read(go[0] as u64, &mut b, 1);
        if !set_up(b"nb1\0", B) {
            sys_exit(1);
        }
        let l = tcp();
        bind(l, B, PORT);
        sys_listen(l, 8);
        serve(l);
    }
    sys_read(up[0] as u64, &mut b, 1);
    let made = Nl::open()
        .is_some_and(|mut nl| create_veth_req(&mut nl, b"nb0\0", b"nb1\0", Some(pid as u32)) == 0);
    let ok = made && set_up(b"nb0\0", A);
    sys_write(go[1] as u64, &b, 1);
    if ok {
        client([b"veth bulk", b"veth rr"], B, PORT);
    }
    stop(pid);
    ok
}

/// The echo peer sends everything back: a child reads it during the bulk
/// run
fn eth0() {
    if let Some(c) = dial(ECHO, 7) {
        let pid = sys_fork();
        if pid == 0 {
            let b = buf();
            while recv(c, b, 0) > 0 {}
            sys_exit(0);
        }
        bulk(b"eth0 bulk", c);
        stop(pid);
        close(c);
    } else {
        println(b"NET_BENCH: no echo peer");
    }
    if let Some(c) = dial(ECHO, 7) {
        rr(b"eth0 rr", c);
        close(c);
    }
}
