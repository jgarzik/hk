//! Userspace Ring 0 boundary microbenchmarks (`hk.bench_r0`).
//!
//! Emits uniform `HK-BENCH-R0` lines for syscall entry/exit, small/page
//! `uaccess` round-trips, anonymous page-fault throughput, and two-process
//! context switches.

use core::hint::black_box;

use hk_syscall::Space;
use hk_syscall::{
    CLOCK_MONOTONIC, MAP_ANONYMOUS, MAP_PRIVATE, PROT_READ, PROT_WRITE, Timespec,
    sys_clock_gettime, sys_close, sys_exit, sys_fork, sys_getpid, sys_mmap, sys_munmap, sys_pipe,
    sys_read, sys_wait4, sys_write,
};

use crate::arch::fpu::{cpus, pin};
use crate::helpers::{PAGE, print, print_num, println};

const SAMPLES: usize = 31;

#[inline]
fn mono_ns() -> u64 {
    let mut ts = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    sys_clock_gettime(CLOCK_MONOTONIC, &mut ts);
    (ts.tv_sec as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add(ts.tv_nsec as u64)
}

#[inline]
fn read_cycles() -> u64 {
    #[cfg(target_arch = "x86_64")]
    {
        let lo: u32;
        let hi: u32;
        // SAFETY: unprivileged `rdtsc` reads the timestamp counter.
        unsafe {
            core::arch::asm!(
                "rdtsc",
                out("eax") lo,
                out("edx") hi,
                options(nomem, nostack, preserves_flags),
            );
        }
        (u64::from(hi) << 32) | u64::from(lo)
    }
    #[cfg(target_arch = "aarch64")]
    {
        let v: u64;
        // SAFETY: `cntvct_el0` is an unprivileged EL0 virtual counter read.
        unsafe {
            core::arch::asm!(
                "mrs {}, cntvct_el0",
                out(reg) v,
                options(nomem, nostack, preserves_flags),
            );
        }
        v
    }
}

fn print_tenths(v: u64) {
    print_num((v / 10) as i64);
    print(b".");
    print_num((v % 10) as i64);
}

fn summarize(samples: &mut [u64; SAMPLES], div: u64) -> (u64, u64, u64) {
    samples.sort_unstable();
    let d = div.max(1);
    let p50 = samples[SAMPLES / 2].saturating_mul(10) / d;
    let p95 = samples[(SAMPLES * 95) / 100].saturating_mul(10) / d;
    let sum: u64 = samples.iter().copied().fold(0u64, u64::saturating_add);
    let mean = sum.saturating_mul(10) / (d.saturating_mul(SAMPLES as u64));
    (p50, p95, mean)
}

fn measure(name: &[u8], batch: u64, ops_per_call: u64, mut f: impl FnMut()) {
    for _ in 0..batch.clamp(1, 16) {
        f();
    }
    let mut cyc = [0u64; SAMPLES];
    let mut ns = [0u64; SAMPLES];
    for s in 0..SAMPLES {
        let t0 = mono_ns();
        let c0 = read_cycles();
        for _ in 0..batch {
            f();
        }
        let c1 = read_cycles();
        let t1 = mono_ns();
        cyc[s] = c1.wrapping_sub(c0);
        ns[s] = t1.saturating_sub(t0);
    }
    let div = batch * ops_per_call;
    let (p50_c, p95_c, mean_c) = summarize(&mut cyc, div);
    let (p50_n, p95_n, mean_n) = summarize(&mut ns, div);
    print(b"HK-BENCH-R0 ");
    print(name);
    print(b" iters=");
    print_num((div * SAMPLES as u64) as i64);
    print(b" p50_cyc=");
    print_tenths(p50_c);
    print(b" p95_cyc=");
    print_tenths(p95_c);
    print(b" mean_cyc=");
    print_tenths(mean_c);
    print(b" p50_ns=");
    print_tenths(p50_n);
    print(b" p95_ns=");
    print_tenths(p95_n);
    print(b" mean_ns=");
    print_tenths(mean_n);
    println(b"");
}

fn bench_uaccess_pipe(name: &[u8], batch: u64, len: usize) {
    let mut fds = [0i32; 2];
    if sys_pipe(&mut fds) != 0 {
        return;
    }
    let mut wbuf = [0x5au8; 4096];
    let mut rbuf = [0u8; 4096];
    wbuf[0] = 0xa5;
    measure(name, batch, 1, || {
        black_box(sys_write(fds[1] as u64, &wbuf[..len]));
        black_box(sys_read(fds[0] as u64, &mut rbuf[..len]));
    });
    sys_close(fds[0] as u64);
    sys_close(fds[1] as u64);
}

fn bench_page_fault_anon() {
    const PAGES: usize = 256;
    const SIZE: u64 = (PAGES * 4096) as u64;
    measure(b"r0.page_fault_anon_256", 1, PAGES as u64, || {
        let p = sys_mmap(
            0,
            SIZE,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS,
            -1,
            0,
        );
        if p > 0 {
            let base = p as *mut u8;
            for i in 0..PAGES {
                // SAFETY: `[base, base + SIZE)` is a freshly mapped anonymous RW region.
                unsafe {
                    base.add(i * 4096).write_volatile(i as u8);
                }
            }
            // SAFETY: unmapping the region just returned by `sys_mmap`.
            unsafe {
                sys_munmap(p as u64, SIZE);
            }
        }
    });
}

/// A word of each of `pages` pages read in turn
fn read_pages(vm: &Space, base: u64, pages: u64) {
    for i in 0..pages {
        black_box(vm.get::<u64>(base + i * PAGE));
    }
}

/// A byte sent to another process and back. With `pages`, both stay on one
/// CPU, and each reads that many pages of its own whenever it runs: what
/// its TLB entries are worth after the other has run.
fn bench_ctx_switch(name: &[u8], pages: u64) {
    let mut vm = Space::new();
    let all = cpus();
    let mut base = 0;
    if pages > 0 {
        pin(all.isolate_lowest_one());
        let flags = MAP_PRIVATE | MAP_ANONYMOUS;
        let rw = PROT_READ | PROT_WRITE;
        base = vm.mmap(0, pages * PAGE, rw, flags, -1, 0) as u64;
        for i in 0..pages {
            vm.put::<u64>(base + i * PAGE, i);
        }
    }
    ping_pong(name, || read_pages(&vm, base, pages));
    pin(all);
}

fn ping_pong(name: &[u8], turn: impl Fn()) {
    let mut p2c = [0i32; 2];
    let mut c2p = [0i32; 2];
    if sys_pipe(&mut p2c) != 0 || sys_pipe(&mut c2p) != 0 {
        return;
    }
    let pid = sys_fork();
    if pid == 0 {
        sys_close(p2c[1] as u64);
        sys_close(c2p[0] as u64);
        let mut b = [0u8; 1];
        while sys_read(p2c[0] as u64, &mut b) == 1 {
            turn();
            if sys_write(c2p[1] as u64, &b) != 1 {
                break;
            }
        }
        sys_exit(0);
    }
    if pid < 0 {
        return;
    }
    sys_close(p2c[0] as u64);
    sys_close(c2p[1] as u64);
    let mut b = [1u8; 1];
    // 2 context switches per ping-pong round-trip (parent -> child -> parent).
    measure(name, 16, 2, || {
        black_box(sys_write(p2c[1] as u64, &b));
        black_box(sys_read(c2p[0] as u64, &mut b));
        turn();
    });
    sys_close(p2c[1] as u64);
    sys_close(c2p[0] as u64);
    let mut status: i32 = 0;
    sys_wait4(pid, Some(&mut status), 0, None);
}

/// Run the userspace Ring 0 boundary benchmarks and print `BENCH_R0_COMPLETE`.
pub fn run() {
    measure(b"r0.syscall_getpid", 256, 1, || {
        black_box(sys_getpid());
    });
    bench_uaccess_pipe(b"r0.uaccess_pipe_8b", 128, 8);
    bench_uaccess_pipe(b"r0.uaccess_pipe_4k", 64, 4096);
    bench_page_fault_anon();
    bench_ctx_switch(b"r0.ctx_switch_pipe", 0);
    bench_ctx_switch(b"r0.ctx_switch_64_pages", 64);
    println(b"BENCH_R0_COMPLETE");
}
