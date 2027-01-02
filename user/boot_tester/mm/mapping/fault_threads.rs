//! Page faults of threads that share an address space, each on its own
//! CPU's translations. A fault flushes other CPUs only where it must:
//!
//! - TLB_COW_THREADS: one thread's write replaces a page shared with a
//!   forked child; threads that were reading the old page see the write
//! - TLB_UPGRADE_THREADS: a write-protected page becomes writable in
//!   place; every thread that had read it can write it
//! - TLB_DONTNEED_THREADS: two threads' MADV_DONTNEED of one page overlap;
//!   once the one that found it gone already returned, no thread reads
//!   the old page
//! - TLB_FORK_ENOMEM: a fork that fails half way (fail-nth) leaves no
//!   thread able to write a page that the next fork shares
//! - FAULT_BENCH (`make check BENCH=1`, printed only): nanoseconds per
//!   page for 1, 2 and 4 threads that fault in pages of their own, and
//!   that write pages a fork had protected

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use hk_syscall::{
    MAP_ANONYMOUS, MAP_PRIVATE, PROT_READ, PROT_WRITE, Space, sys_exit, sys_fork, sys_wait4,
};

use crate::blk::dio_bench::wanted;
use crate::harness::{fail_num, verdict};
use crate::helpers::now_ns;
use crate::helpers::{PAGE, cas, print, print_num, println};
use crate::net::sk::now_ms;
use crate::thread::{Slot, Thread};

const MADV_DONTNEED: i32 = 4;
const MADV_NOHUGEPAGE: i32 = 15;
const THREADS: usize = 4;
/// Pages the threads of a test share
const PAGES: u64 = 16;
/// Pages a long MADV_DONTNEED drops: the first one's entry is gone well
/// before the flush
const ZAP_PAGES: u64 = 4096;
/// Pages in more than one page table
const FORK_PAGES: u64 = 1024;
/// Pages each thread of the benchmark faults in
const BENCH_PAGES: u64 = 4096;

static POOL: [Thread; THREADS] = [const { Thread::new() }; THREADS];
static AREA: Slot<(Space, u64)> = Slot::new();
/// Threads that have read every page of this round
static READY: AtomicU32 = AtomicU32::new(0);
/// The round whose writes the threads wait for
static ROUND: AtomicU32 = AtomicU32::new(0);
static STALE: AtomicU32 = AtomicU32::new(0);
static GO: AtomicBool = AtomicBool::new(false);
static END_NS: [AtomicU64; THREADS] = [const { AtomicU64::new(0) }; THREADS];

pub fn run_tests() {
    with_area(PAGES, || {
        let bad = cow_threads();
        verdict(b"TLB_COW_THREADS", bad == 0, bad);
        let bad = upgrade_threads();
        verdict(b"TLB_UPGRADE_THREADS", bad == 0, bad);
    });
    with_area(ZAP_PAGES, || {
        let bad = dontneed_threads();
        verdict(b"TLB_DONTNEED_THREADS", bad == 0, bad);
    });
    with_area(FORK_PAGES, fork_fail);
    if wanted() {
        bench();
    }
}

/// Run `f` with `pages` fresh small pages in AREA, which no thread uses
/// when it returns
fn with_area(pages: u64, f: impl FnOnce()) {
    let mut vm = Space::new();
    let rw = PROT_READ | PROT_WRITE;
    let a = vm.mmap(0, pages * PAGE, rw, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if a < 0 || vm.madvise(a as u64, pages * PAGE, MADV_NOHUGEPAGE) != 0 {
        fail_num(b"FAULT_THREADS_SETUP:FAIL ", a);
        return;
    }
    AREA.set((vm, a as u64));
    f();
    // SAFETY: every thread `f` started was joined (or `start_all` exits)
    drop(unsafe { AREA.take() });
}

/// Word `i` of page `page`
fn word(page: u64, i: usize) -> &'static AtomicU32 {
    let (vm, a) = AREA.get();
    vm.word(*a + page * PAGE + 4 * i as u64)
}

/// Start `n` threads on `f`, their number the argument
fn start_all(n: usize, f: extern "C" fn(u64) -> !) {
    for (i, t) in POOL[..n].iter().enumerate() {
        if t.start(f, i as u64) < 0 {
            fail_num(b"FAULT_THREADS_START:FAIL ", i as i64);
            sys_exit(1);
        }
    }
}

fn join_all(n: usize) {
    for t in &POOL[..n] {
        if !t.join() {
            fail_num(b"FAULT_THREADS_JOIN:FAIL ", 0);
            sys_exit(1);
        }
    }
}

/// Add one (no `fetch_add`: arm64's needs a C library)
fn inc(n: &AtomicU32) {
    let mut old = n.load(Ordering::Acquire);
    loop {
        match cas(n, old, old + 1) {
            found if found == old => return,
            found => old = found,
        }
    }
}

/// Until `f`, for up to 20 seconds
fn wait_for(mut f: impl FnMut() -> bool) -> bool {
    let t0 = now_ms();
    while !f() {
        if now_ms() - t0 > 20_000 {
            return false;
        }
        core::hint::spin_loop();
    }
    true
}

/// A child that shares this process's pages until `f` is over
fn with_child(f: impl FnOnce() -> i64) -> i64 {
    let pid = sys_fork();
    if pid < 0 {
        return pid;
    }
    if pid == 0 {
        crate::helpers::sleep_ms(60_000);
        sys_exit(0);
    }
    let r = f();
    hk_syscall::sys_kill(pid, 9);
    sys_wait4(pid, None, 0, None);
    r
}

const ROUNDS: u32 = 20;

/// Each round, the pages are shared with a child while the threads read
/// them; then each write here goes to a new page
fn cow_threads() -> i64 {
    READY.store(0, Ordering::Release);
    ROUND.store(0, Ordering::Release);
    STALE.store(0, Ordering::Release);
    start_all(THREADS - 1, cow_reader);
    let mut bad = 0;
    for round in 1..=ROUNDS {
        let r = with_child(|| {
            READY.store(0, Ordering::Release);
            ROUND.store(round, Ordering::Release);
            let all = THREADS as u32 - 1;
            if !wait_for(|| READY.load(Ordering::Acquire) >= all) {
                return -1;
            }
            for p in 0..PAGES {
                word(p, 0).store(round, Ordering::Release);
            }
            // Their reads run on, on the CPUs that read the old pages
            i64::from(!wait_for(|| READY.load(Ordering::Acquire) >= 2 * all))
        });
        if r != 0 {
            bad = i64::from(round);
            break;
        }
    }
    ROUND.store(u32::MAX, Ordering::Release);
    join_all(THREADS - 1);
    match STALE.load(Ordering::Acquire) {
        0 => bad,
        stale => 1000 + i64::from(stale),
    }
}

extern "C" fn cow_reader(_: u64) -> ! {
    let mut seen = 0;
    loop {
        while ROUND.load(Ordering::Acquire) == seen {
            core::hint::spin_loop();
        }
        seen = ROUND.load(Ordering::Acquire);
        if seen == u32::MAX {
            sys_exit(0);
        }
        for p in 0..PAGES {
            word(p, 0).load(Ordering::Acquire);
        }
        inc(&READY);
        // No system call while waiting: nothing else may flush
        for p in 0..PAGES {
            let t0 = now_ms();
            while word(p, 0).load(Ordering::Acquire) != seen {
                if ROUND.load(Ordering::Acquire) != seen || now_ms() - t0 > 10_000 {
                    inc(&STALE);
                    break;
                }
            }
        }
        inc(&READY);
    }
}

/// The child is gone before anyone writes: the pages, write-protected by
/// the fork and read by every thread, are reused in place
fn upgrade_threads() -> i64 {
    for round in 1..=ROUNDS {
        for p in 0..PAGES {
            word(p, 0).store(round, Ordering::Release);
        }
        let r = with_child(|| 0);
        if r != 0 {
            return r;
        }
        READY.store(0, Ordering::Release);
        start_all(THREADS, upgrade_writer);
        join_all(THREADS);
        let want = |i: usize| round * 10 + i as u32;
        let wrong = (0..PAGES)
            .flat_map(|p| (0..THREADS).map(move |i| (p, i)))
            .filter(|&(p, i)| word(p, i + 1).load(Ordering::Acquire) != want(i))
            .count();
        if wrong != 0 {
            return wrong as i64;
        }
    }
    0
}

extern "C" fn upgrade_writer(i: u64) -> ! {
    let round = (0..PAGES)
        .map(|p| word(p, 0).load(Ordering::Acquire))
        .max()
        .unwrap_or(0);
    // Every thread has the read-only translations before the first write
    inc(&READY);
    wait_for(|| READY.load(Ordering::Acquire) >= THREADS as u32);
    for p in 0..PAGES {
        word(p, i as usize + 1).store(round * 10 + i as u32, Ordering::Release);
    }
    sys_exit(0);
}

const ZAP_ROUNDS: u32 = 100;

/// Each round: one thread drops the whole area; as soon as the first
/// page's entry is gone this one drops that page again and stores to it;
/// a thread that had read the old page then looks
fn dontneed_threads() -> i64 {
    ROUND.store(0, Ordering::Release);
    STALE.store(0, Ordering::Release);
    GO.store(false, Ordering::Release);
    start_all(2, zap_thread);
    let (vm, a) = AREA.get();
    let mut bad = 0;
    for round in 1..=ZAP_ROUNDS {
        for p in 0..ZAP_PAGES {
            word(p, 0).store(2 * round, Ordering::Release);
        }
        READY.store(0, Ordering::Release);
        GO.store(false, Ordering::Release);
        ROUND.store(round, Ordering::Release);
        let mut there = [1u8];
        let gone =
            wait_for(|| hk_syscall::sys_mincore(*a, PAGE, &mut there) == 0 && there[0] & 1 == 0);
        vm.madvise(*a, PAGE, MADV_DONTNEED);
        word(0, 0).store(2 * round + 1, Ordering::Release);
        GO.store(true, Ordering::Release);
        if !gone || !wait_for(|| READY.load(Ordering::Acquire) >= 3) {
            bad = -i64::from(round);
            break;
        }
    }
    ROUND.store(u32::MAX, Ordering::Release);
    join_all(2);
    match STALE.load(Ordering::Acquire) {
        0 => bad,
        stale => i64::from(stale),
    }
}

/// The next round after `seen`; exits after the last
fn next_round(seen: u32) -> u32 {
    while ROUND.load(Ordering::Acquire) == seen {
        core::hint::spin_loop();
    }
    match ROUND.load(Ordering::Acquire) {
        u32::MAX => sys_exit(0),
        round => round,
    }
}

extern "C" fn zap_thread(i: u64) -> ! {
    if i == 0 { zapper() } else { zap_reader() }
}

fn zapper() -> ! {
    let (vm, a) = AREA.get();
    let mut round = 0;
    loop {
        round = next_round(round);
        wait_for(|| READY.load(Ordering::Acquire) >= 1);
        vm.madvise(*a, ZAP_PAGES * PAGE, MADV_DONTNEED);
        inc(&READY);
    }
}

fn zap_reader() -> ! {
    let mut round = 0;
    loop {
        round = next_round(round);
        let old = word(0, 0).load(Ordering::Acquire);
        inc(&READY);
        // No other access until the store: nothing faults it in anew
        while !GO.load(Ordering::Acquire) {
            core::hint::spin_loop();
        }
        // The new value, or zero if the long MADV_DONTNEED came later
        if word(0, 0).load(Ordering::Acquire) == old {
            inc(&STALE);
        }
        inc(&READY);
    }
}

/// Each of a fork's allocations fails in turn while a thread stores to
/// the area's first page. All its other pages stay write-protected from
/// the first fork on, so the fork after the failed one has nothing in the
/// area to flush for.
fn fork_fail() {
    const N: &[u8] = b"TLB_FORK_ENOMEM";
    let fd = hk_syscall::sys_open(c"/proc/self/fail-nth", hk_syscall::O_RDWR, 0);
    if fd < 0 {
        crate::helpers::skip(N, b"no /proc/self/fail-nth");
        return;
    }
    let fd = fd as i32;
    for p in 0..FORK_PAGES {
        word(p, 0).store(1, Ordering::Release);
    }
    small_stack_vma();
    with_child(|| 0);
    GO.store(true, Ordering::Release);
    start_all(1, storer);
    let reach = crate::io::fault::inject::Reach::new(true);
    let (mut failed, mut bad) = (0, 0);
    for nth in 1..1000 {
        // Its page is its own, writable, again
        let v = word(0, 0).load(Ordering::Acquire);
        wait_for(|| word(0, 0).load(Ordering::Acquire) != v);
        set_fail_nth(fd, nth);
        let r = child_exits(|| 0);
        let left = set_fail_nth(fd, 0);
        if left != 0 {
            break; // past the fork's last allocation
        }
        if r >= 0 {
            continue; // it did without
        }
        failed += 1;
        if child_exits(page_changes) != 0 {
            bad = nth;
            break;
        }
    }
    drop(reach);
    GO.store(false, Ordering::Release);
    join_all(1);
    hk_syscall::sys_close(fd as u64);
    verdict(N, failed > 0 && bad == 0, bad.into());
}

/// Make the part of the stack in use a VMA of its own, by advice that
/// nothing else has: every fork write-protects and flushes it, and past
/// some tens of pages x86 flushes the whole TLB instead, which would hide
/// a flush missing elsewhere
fn small_stack_vma() {
    let here = 0u8;
    let sp = core::ptr::from_ref(&here).addr() as u64 & !(PAGE - 1);
    // SAFETY: the advice keeps the contents
    unsafe { hk_syscall::sys_madvise(sp - 15 * PAGE, 17 * PAGE, MADV_NOHUGEPAGE) };
}

/// Arm fail-nth (0: disarm); what was left of it
fn set_fail_nth(fd: i32, nth: u32) -> u32 {
    let mut b = [0u8; 16];
    let n = hk_syscall::sys_pread64(fd, &mut b, 0);
    if n < 0 {
        // The read's own allocation was the Nth
        hk_syscall::sys_pwrite64(fd, b"0", 0);
        return 1;
    }
    let n = n as usize;
    let digits = b[..n].iter().take_while(|c| c.is_ascii_digit());
    let left = digits.fold(0, |v, c| v * 10 + u32::from(c - b'0'));
    let (mut i, mut v) = (b.len(), nth);
    loop {
        i -= 1;
        b[i] = b'0' + (v % 10) as u8;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    hk_syscall::sys_pwrite64(fd, &b[i..], 0);
    left
}

/// The exit status of a child that runs `f`, or -errno of the fork
fn child_exits(f: fn() -> u64) -> i64 {
    let pid = sys_fork();
    if pid == 0 {
        sys_exit(f());
    }
    if pid < 0 {
        return pid;
    }
    let mut st = 0;
    sys_wait4(pid, Some(&mut st), 0, None);
    i64::from(st)
}

/// In a child: 1 if someone else writes its first page
fn page_changes() -> u64 {
    let (v, t0) = (word(0, 0).load(Ordering::Acquire), now_ms());
    while now_ms() - t0 < 3 {
        if word(0, 0).load(Ordering::Acquire) != v {
            return 1;
        }
    }
    0
}

extern "C" fn storer(_: u64) -> ! {
    let w = word(0, 0);
    let mut v = 1u32;
    while GO.load(Ordering::Relaxed) {
        v = v.wrapping_add(1);
        w.store(v, Ordering::Relaxed);
    }
    sys_exit(0);
}

fn bench() {
    print(b"FAULT_BENCH: ns/page");
    for n in [1, 2, 4] {
        with_area(n as u64 * BENCH_PAGES, || {
            print(b"; threads ");
            print_num(n as i64);
            print(b" new ");
            print_num(bench_run(n));
            with_child(|| 0);
            print(b" unprotect ");
            print_num(bench_run(n));
        });
    }
    println(b"");
}

/// Nanoseconds for a page, as each of `n` threads writes BENCH_PAGES of
/// its own
fn bench_run(n: usize) -> i64 {
    READY.store(0, Ordering::Release);
    GO.store(false, Ordering::Release);
    start_all(n, bench_writer);
    wait_for(|| READY.load(Ordering::Acquire) >= n as u32);
    let t = now_ns();
    GO.store(true, Ordering::Release);
    join_all(n);
    let ends = END_NS[..n].iter().map(|e| e.load(Ordering::Acquire));
    (ends.max().unwrap_or(0) as i64 - t) / BENCH_PAGES as i64
}

extern "C" fn bench_writer(i: u64) -> ! {
    inc(&READY);
    while !GO.load(Ordering::Acquire) {
        core::hint::spin_loop();
    }
    for p in i * BENCH_PAGES..(i + 1) * BENCH_PAGES {
        word(p, 0).store(1, Ordering::Relaxed);
    }
    END_NS[i as usize].store(now_ns() as u64, Ordering::Release);
    sys_exit(0);
}
