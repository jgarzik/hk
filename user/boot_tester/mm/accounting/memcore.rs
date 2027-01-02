//! Memory core (page allocator, slab): what /proc/meminfo reports for
//! RAM and the kernel heap
//!
//! Tests:
//! - MEM_TOTAL: MemTotal is whole pages, matches sysinfo's totalram
//!   (both are totalram_pages on Linux), exceeds MemFree, and leaves room
//!   for this suite (MEM_TOUCH_FREE's 300MB and more); nothing assumes
//!   one machine's RAM size
//! - MEM_TOUCH_FREE: a child touching 300MB of anonymous memory takes
//!   about that much MemFree, and it all comes back when the child exits
//!   (within 8MB on hk, 32MB on Linux)
//! - MEM_SLAB_TIME_WAIT: 2000 connections closed into TIME_WAIT are all
//!   listed in /proc/net/tcp (those not yet expired, if closing them
//!   outlasted TIME_WAIT), but for those reset (Linux under load: a
//!   peer's segment arriving after its FIN fails PAWS, the TIME_WAIT's
//!   dup ACK finds the peer gone and draws an RST, which kills it with
//!   tcp_rfc1337 off); on hk each entry costs at most 1KB of
//!   Slab with its table and timer entries (its own slab
//!   object and two of kmalloc-128, about 650 bytes, 860 with
//!   LOCKDEP's lock tracking: a compact timewait entry, not a whole
//!   control block, which was over 1.3KB;
//!   Linux's tw_sock slab varies with its other caches, so there only
//!   the entries are checked)

use crate::harness::verdict_detail;
use crate::helpers::sleep_ms;
use crate::helpers::{host_mode, print, print_num, println};
use crate::mm::reclaim::lifetime::{SI_TOTALRAM, meminfo, sysinfo_ram};
use crate::net::sk::{bind, close, connect, now_ms, port, tcp};
use crate::net::tcp::xfer::accept;
use crate::proc::sysctl::{read_file, write_file};
use core::ffi::CStr;
use hk_syscall::Anon;
use hk_syscall::Space;
use hk_syscall::{
    MAP_ANONYMOUS, MAP_PRIVATE, O_RDONLY, PROT_READ, PROT_WRITE, sys_bind, sys_close, sys_exit,
    sys_fork, sys_listen, sys_open, sys_read, sys_wait4,
};

const MB: i64 = 1024;
const TOUCH: u64 = 300 << 20;
const MAX_TW: &CStr = c"/proc/sys/net/ipv4/tcp_max_tw_buckets";

pub fn run_tests() {
    mem_total();
    touch_free();
    slab_time_wait();
}

fn mem_total() {
    let t = meminfo(b"MemTotal:");
    print(b"MEM_TOTAL: ");
    print_num(t);
    println(b" kB");
    let why: &[u8] = if t <= 0 || t % 4 != 0 {
        b"not whole pages"
    } else if t as u64 != sysinfo_ram(SI_TOTALRAM) >> 10 {
        b"sysinfo totalram differs"
    } else if meminfo(b"MemFree:") >= t {
        b"MemFree not below it"
    } else if t < (TOUCH as i64 >> 10) + 64 * MB {
        b"too small for the suite"
    } else {
        b""
    };
    if !why.is_empty() {
        print(b"MEM_TOTAL: ");
        println(why);
    }
    verdict_detail(b"MEM_TOTAL", why.is_empty(), t);
}

/// Child: touch TOUCH bytes; exit 0 if MemFree dropped by at least 90%
/// of it meanwhile
fn toucher(before: i64) -> u64 {
    let mut vm = Space::new();
    let p = vm.mmap(
        0,
        TOUCH,
        PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS,
        -1,
        0,
    );
    if p < 0 {
        return 2;
    }
    let mut a = p as u64;
    while a < p as u64 + TOUCH {
        vm.put::<u8>(a, 1);
        a += 4096;
    }
    let used = before - meminfo(b"MemFree:");
    if used < (TOUCH as i64 >> 10) * 9 / 10 {
        print(b"MEM_TOUCH_FREE: MemFree dropped by only ");
        print_num(used);
        println(b" kB");
        return 3;
    }
    0
}

/// MemFree once it stops moving (within 1MB over 100ms, at most 3 s):
/// frees an earlier test left in flight (Linux swap-cache and
/// writeback, per-CPU lists) land before the baseline is taken
fn settled_free() -> i64 {
    let mut last = meminfo(b"MemFree:");
    for _ in 0..30 {
        sleep_ms(100);
        let now = meminfo(b"MemFree:");
        if (now - last).abs() < 1024 {
            return now;
        }
        last = now;
    }
    last
}

fn touch_free() {
    let before = settled_free();
    let pid = sys_fork();
    if pid == 0 {
        sys_exit(toucher(before));
    }
    let mut st = 0i32;
    sys_wait4(pid, Some(&mut st), 0, None);
    // Everything comes back (within 8MB on hk: other activity, per-CPU
    // lists; Linux also keeps more on its per-CPU lists and caches)
    let slack = if host_mode() { 32 * MB } else { 8 * MB };
    let mut after = 0;
    for _ in 0..50 {
        sleep_ms(20);
        after = meminfo(b"MemFree:");
        if before - after <= slack {
            break;
        }
    }
    if before - after > slack {
        print(b"MEM_TOUCH_FREE: MemFree before ");
        print_num(before);
        print(b" kB, after ");
        print_num(after);
        println(b" kB");
    }
    verdict_detail(
        b"MEM_TOUCH_FREE",
        st == 0 && before - after <= slack,
        i64::from(st),
    );
}

/// TIME_WAIT lines (state 06) of /proc/net/tcp whose local port is in
/// `ports`: only this test's entries (older tests' expire meanwhile)
fn time_wait_count(ports: core::ops::Range<u16>) -> i64 {
    let fd = sys_open(c"/proc/net/tcp", O_RDONLY, 0);
    if fd < 0 {
        return -1;
    }
    // One read for the whole table (~150 bytes a line): the file is
    // generated per read, so between small reads entries expiring at
    // its head shift the text and lines are skipped
    let mut mem = Anon::new(1 << 19).expect("mmap");
    let buf = mem.bytes_mut(0, 1 << 19);
    let mut line = [0u8; 64];
    let (mut ll, mut n) = (0usize, 0i64);
    loop {
        let r = sys_read(fd as u64, &mut *buf);
        if r <= 0 {
            break;
        }
        for &b in &buf[..r as usize] {
            if b == b'\n' {
                if tw_port(&line[..ll]).is_some_and(|p| ports.contains(&p)) {
                    n += 1;
                }
                ll = 0;
            } else if ll < line.len() {
                line[ll] = b;
                ll += 1;
            }
        }
    }
    sys_close(fd as u64);
    n
}

/// Local port of a TIME_WAIT line: "  sl: AAAAAAAA:PPPP AAAAAAAA:PPPP 06 ..."
fn tw_port(l: &[u8]) -> Option<u16> {
    let mut f = l.split(|&b| b == b' ').filter(|f| !f.is_empty());
    let (_sl, local, _rem, st) = (f.next()?, f.next()?, f.next()?, f.next()?);
    if st != b"06" || local.len() != 13 {
        return None;
    }
    local[9..].iter().try_fold(0u16, |v, &c| {
        Some(v * 16 + (c as char).to_digit(16)? as u16)
    })
}

/// A listener on 127.0.0.1, any port
fn listener() -> i32 {
    let l = tcp();
    let a = crate::net::sk::sin([127, 0, 0, 1], 0);
    sys_bind(l, &a);
    sys_listen(l, 64);
    l
}

/// One connection from client port `cp`, closed client first: the
/// client end goes to TIME_WAIT (a fixed port each, so no connect
/// reuses a TIME_WAIT tuple: Linux tcp_tw_reuse on loopback)
fn cycle(l: i32, p: u16, cp: u16) -> bool {
    let c = tcp();
    if bind(c, [127, 0, 0, 1], cp) != 0 || connect(c, [127, 0, 0, 1], p) != 0 {
        close(c);
        return false;
    }
    let s = accept(l);
    close(c);
    if s >= 0 {
        close(s);
    }
    s >= 0
}

/// TIME_WAIT duration (Linux TCP_TIMEWAIT_LEN, hk TIMEWAIT_LEN)
const TW_MS: u64 = 60_000;

/// Tcp OutRsts of /proc/net/snmp (resets sent), 0 without the file
fn out_rsts() -> i64 {
    let mut buf = [0u8; 4096];
    let n = read_file(c"/proc/net/snmp", &mut buf);
    if n <= 0 {
        return 0;
    }
    // A "Tcp:" line of names, then one of values
    let mut tcp = buf[..n as usize]
        .split(|&b| b == b'\n')
        .filter(|l| l.starts_with(b"Tcp: "));
    let (Some(names), Some(vals)) = (tcp.next(), tcp.next()) else {
        return 0;
    };
    let mut vs = vals.split(|&b| b == b' ');
    for name in names.split(|&b| b == b' ') {
        let v = vs.next().unwrap_or(b"");
        if name == b"OutRsts" {
            return v
                .iter()
                .fold(0i64, |a, &c| a * 10 + i64::from(c.wrapping_sub(b'0')));
        }
    }
    0
}

/// Slab pages (kB) held by cache `name` in `/proc/slabinfo`, or -1 if absent.
/// Format: `<name> <active_objs> <num_objs> <objsize> <objperslab> <pagesperslab> : ... : slabdata <active_slabs> <num_slabs> <sharedavail>`
fn slabinfo_cache_kb(name: &[u8]) -> i64 {
    let mut buf = [0u8; 8192];
    let n = read_file(c"/proc/slabinfo", &mut buf);
    if n <= 0 {
        return -1;
    }
    for line in buf[..n as usize].split(|&b| b == b'\n') {
        let mut fields = line.split(|&b| b == b' ').filter(|f| !f.is_empty());
        if fields.next() != Some(name) {
            continue;
        }
        let mut pages_per_slab = 0i64;
        let mut num_slabs = 0i64;
        let mut seen_slabdata = false;
        let mut after_slabdata = 0usize;
        for (idx, f) in (1usize..).zip(fields) {
            if idx == 5 {
                pages_per_slab = parse_dec(f);
            }
            if seen_slabdata {
                after_slabdata += 1;
                if after_slabdata == 2 {
                    num_slabs = parse_dec(f);
                    break;
                }
            } else if f == b"slabdata" {
                seen_slabdata = true;
            }
        }
        return num_slabs * pages_per_slab * 4;
    }
    -1
}

fn parse_dec(tok: &[u8]) -> i64 {
    tok.iter()
        .fold(0i64, |a, &c| a * 10 + i64::from(c.wrapping_sub(b'0')))
}

/// Slab pages (kB) held by TIME_WAIT entries (`tw_sock_TCP` + `kmalloc-128`),
/// isolating the measurement from unrelated caches under LOCKDEP/host load.
fn tw_slab_kb() -> Option<i64> {
    let tw = slabinfo_cache_kb(b"tw_sock_TCP");
    let km = slabinfo_cache_kb(b"kmalloc-128");
    (tw >= 0 && km >= 0).then_some(tw + km)
}

fn slab_time_wait() {
    const N: i64 = 2000;
    const BASE: u16 = 20000;
    // tcp_max_tw_buckets is sized from RAM (about 1024 here); past it a
    // closing socket skips TIME_WAIT
    let mut buf = [0u8; 32];
    if read_file(MAX_TW, &mut buf) > 0 {
        write_file(MAX_TW, b"65536\n");
    }
    let l = listener();
    let p = port(l);
    for i in 0..32 {
        cycle(l, p, BASE - 100 + i);
    }
    sleep_ms(100);
    let rsts = out_rsts();
    // Slab halfway: by then the caches that connections only pass through
    // (sockets, skbs, files) have the slabs they keep, so the second half
    // grows by its entries
    let mut half = 0;
    let mut half_tw = None;
    // When each batch of 100 began closing: on a loaded TCG host the
    // loop can outlast TIME_WAIT (60 s), and the oldest entries expire
    let mut batch = [0u64; (N / 100) as usize];
    for i in 0..N {
        if i == N / 2 {
            sleep_ms(200);
            half = meminfo(b"Slab:");
            half_tw = tw_slab_kb();
        }
        if i % 100 == 0 {
            batch[(i / 100) as usize] = now_ms();
        }
        if !cycle(l, p, BASE + i as u16) {
            verdict_detail(b"MEM_SLAB_TIME_WAIT", false, -1000 - i);
            close(l);
            return;
        }
    }
    sleep_ms(200);
    let tw = time_wait_count(BASE..BASE + N as u16);
    let grew = meminfo(b"Slab:") - half;
    let tw_grew = half_tw.zip(tw_slab_kb()).map(|(a, b)| b - a);
    let measured = tw_grew.unwrap_or(grew);
    let reset = out_rsts() - rsts;
    // Batches begun less than TIME_WAIT (minus slack) ago are all listed
    let t = now_ms();
    let live = 100 * batch.iter().filter(|&&b| t - b < TW_MS - 5000).count() as i64;
    close(l);
    print(b"MEM_SLAB_TIME_WAIT: ");
    print_num(tw);
    print(b" entries, tw+k128 +");
    print_num(measured);
    print(b" kB (Slab +");
    print_num(grew);
    print(b" kB) in the second half, ");
    print_num(reset);
    println(b" resets");
    if tw + reset < live {
        verdict_detail(b"MEM_SLAB_TIME_WAIT", false, tw);
        return;
    }
    if host_mode() {
        verdict_detail(b"MEM_SLAB_TIME_WAIT", true, 0);
        return;
    }
    verdict_detail(
        b"MEM_SLAB_TIME_WAIT",
        measured * 1024 <= N / 2 * 1024,
        measured,
    );
}
