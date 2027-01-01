//! Page faults of threads that share an address space, each on its own
//! CPU's translations. A fault flushes other CPUs only where it must:
//!
//! - TLB_COW_THREADS: one thread's write replaces a page shared with a
//!   forked child; threads that were reading the old page see the write
//! - TLB_UPGRADE_THREADS: a write-protected page becomes writable in
//!   place; every thread that had read it can write it
//! - FAULT_BENCH (`make check BENCH=1`, printed only): nanoseconds per
//!   page for 1, 2 and 4 threads that fault in pages of their own, and
//!   that write pages a fork had protected

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use hk_syscall::{
    MAP_ANONYMOUS, MAP_PRIVATE, PROT_READ, PROT_WRITE, Space, sys_exit, sys_fork, sys_wait4,
};

use crate::blk::dio_bench::{now_ns, wanted};
use crate::harness::{fail_num, verdict};
use crate::helpers::{PAGE, cas, print, print_num, println};
use crate::net::sk::now_ms;
use crate::thread::{Slot, Thread};

const MADV_NOHUGEPAGE: i32 = 15;
const THREADS: usize = 4;
/// Pages the threads of a test share
const PAGES: u64 = 16;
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
fn wait_for(f: impl Fn() -> bool) -> bool {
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
