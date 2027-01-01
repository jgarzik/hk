//! Ring 0 microbenchmark and pathological-flow suite (`hk.bench_r0` / `make bench-r0`).
//!
//! Emits uniform `HK-BENCH-R0` lines parsed by `tools/bench_r0.py`:
//! `HK-BENCH-R0 <name> iters=<N> p50_cyc=<...> p95_cyc=<...> mean_cyc=<...> p50_ns=<...> p95_ns=<...> mean_ns=<...>`
//!
//! - Tier 1 (host, `#[cfg(test)]` `#[ignore]`): pure Ring 0 primitives and
//!   O(N²)/O(K*M) timer queue benchmarks run under `cargo test --release`.
//! - Tier 2 (in-kernel, `hk.bench_r0` cmdline): single-CPU and 4-vCPU Ring 0
//!   primitives, contention, IPI fanout, TLB shootdown, and timer queues.

use core::hint::black_box;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use crate::arch::{CurrentArch, TimekeeperOps};
use crate::cpu::{num_online_cpus, this_id};
use crate::printkln;
use crate::sync::qrwlock::QRwLock;
use crate::sync::{IrqSpinlock, SeqLock, local_irq_guard};
use crate::task::kthread::kthread_run;
use crate::time::monotonic_ns;

/// Number of timed samples per benchmark (odd so median is an exact sample).
const SAMPLES: usize = 31;

/// Fixed-point tenths (`val * 10`) formatting without floating point.
struct Tenths(u64);

impl core::fmt::Display for Tenths {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}.{}", self.0 / 10, self.0 % 10)
    }
}

/// Compute `(p50, p95, mean)` in tenths of a unit per single operation.
fn summarize(samples: &mut [u64; SAMPLES], batch: u64) -> (Tenths, Tenths, Tenths) {
    samples.sort_unstable();
    let per_tenth = |v: u64| ((u128::from(v) * 10) / u128::from(batch.max(1))) as u64;
    let p50 = Tenths(per_tenth(samples[SAMPLES / 2]));
    let p95 = Tenths(per_tenth(samples[(SAMPLES * 95) / 100]));
    let sum: u128 = samples.iter().map(|&v| u128::from(v)).sum();
    let mean = Tenths((sum * 10 / (u128::from(batch.max(1)) * SAMPLES as u128)) as u64);
    (p50, p95, mean)
}

/// Measure `batch` calls to `f` across [`SAMPLES`] batches and print one
/// `HK-BENCH-R0` line.
fn measure_kernel(name: &str, batch: u64, mut f: impl FnMut()) {
    // Warm up caches and branch predictors
    for _ in 0..batch.clamp(2, 64) {
        f();
    }
    let mut cyc = [0u64; SAMPLES];
    let mut ns = [0u64; SAMPLES];
    for s in 0..SAMPLES {
        let t0 = monotonic_ns();
        let c0 = CurrentArch::read_cycles();
        for _ in 0..batch {
            f();
        }
        let c1 = CurrentArch::read_cycles();
        let t1 = monotonic_ns();
        cyc[s] = c1.wrapping_sub(c0);
        ns[s] = t1.saturating_sub(t0);
    }
    let (p50_c, p95_c, mean_c) = summarize(&mut cyc, batch);
    let (p50_n, p95_n, mean_n) = summarize(&mut ns, batch);
    printkln!(
        "HK-BENCH-R0 {} iters={} p50_cyc={} p95_cyc={} mean_cyc={} p50_ns={} p95_ns={} mean_ns={}",
        name,
        batch * SAMPLES as u64,
        p50_c,
        p95_c,
        mean_c,
        p50_n,
        p95_n,
        mean_n
    );
}

crate::percpu! {
    static BENCH_PCPU: AtomicU64 = AtomicU64::new(0);
}

static CONTEND_START: AtomicBool = AtomicBool::new(false);
static CONTEND_STOP: AtomicBool = AtomicBool::new(false);
static CONTEND_READY: AtomicU32 = AtomicU32::new(0);
static CONTEND_DONE: AtomicU32 = AtomicU32::new(0);

static CONTEND_SPIN: IrqSpinlock<u64> = IrqSpinlock::new(0);
static CONTEND_RW: QRwLock = QRwLock::new();
static CONTEND_RW_VAL: AtomicU64 = AtomicU64::new(0);

/// Spawn `workers` helper kthreads pinned to CPUs `1..=workers`, run `body`
/// on the caller CPU while workers hammer the shared primitive, and join them.
fn with_smp_workers(worker_fn: fn(), body: impl FnOnce()) {
    let ncpus = num_online_cpus().min(4);
    let workers = ncpus.saturating_sub(1);
    CONTEND_START.store(false, Ordering::Release);
    CONTEND_STOP.store(false, Ordering::Release);
    CONTEND_READY.store(0, Ordering::Release);
    CONTEND_DONE.store(0, Ordering::Release);

    let mut spawned = 0u32;
    for cpu in 1..=workers {
        if crate::task::sched::cpu_has_scheduler(cpu)
            && kthread_run("bench_r0_w", Some(cpu), worker_fn).is_ok()
        {
            spawned += 1;
        }
    }
    let deadline = monotonic_ns() + 2_000_000_000;
    while CONTEND_READY.load(Ordering::Acquire) < spawned && monotonic_ns() < deadline {
        crate::task::sched::yield_now();
    }
    CONTEND_START.store(true, Ordering::Release);
    body();
    CONTEND_STOP.store(true, Ordering::Release);
    let done_deadline = monotonic_ns() + 2_000_000_000;
    while CONTEND_DONE.load(Ordering::Acquire) < spawned && monotonic_ns() < done_deadline {
        crate::task::sched::yield_now();
    }
}

fn spin_worker() {
    CONTEND_READY.fetch_add(1, Ordering::AcqRel);
    while !CONTEND_START.load(Ordering::Acquire) {
        core::hint::spin_loop();
    }
    while !CONTEND_STOP.load(Ordering::Acquire) {
        let mut g = CONTEND_SPIN.lock();
        *g = g.wrapping_add(1);
        drop(g);
    }
    CONTEND_DONE.fetch_add(1, Ordering::AcqRel);
}

fn qrw_worker() {
    CONTEND_READY.fetch_add(1, Ordering::AcqRel);
    while !CONTEND_START.load(Ordering::Acquire) {
        core::hint::spin_loop();
    }
    let is_writer = this_id() == 1;
    let mut i = 0u64;
    while !CONTEND_STOP.load(Ordering::Acquire) {
        if is_writer && (i & 63) == 0 {
            CONTEND_RW.write_lock();
            CONTEND_RW_VAL.fetch_add(1, Ordering::Relaxed);
            // SAFETY: acquired immediately above on this CPU.
            unsafe { CONTEND_RW.write_unlock() };
        } else {
            CONTEND_RW.read_lock();
            black_box(CONTEND_RW_VAL.load(Ordering::Relaxed));
            // SAFETY: acquired immediately above on this CPU.
            unsafe { CONTEND_RW.read_unlock() };
        }
        i = i.wrapping_add(1);
    }
    CONTEND_DONE.fetch_add(1, Ordering::AcqRel);
}

fn timekeeper_worker() {
    CONTEND_READY.fetch_add(1, Ordering::AcqRel);
    while !CONTEND_START.load(Ordering::Acquire) {
        core::hint::spin_loop();
    }
    let is_updater = this_id() == 1;
    let mut i = 0u64;
    while !CONTEND_STOP.load(Ordering::Acquire) {
        if is_updater && (i & 31) == 0 {
            crate::time::TIMEKEEPER.update();
        } else {
            black_box(monotonic_ns());
        }
        i = i.wrapping_add(1);
    }
    CONTEND_DONE.fetch_add(1, Ordering::AcqRel);
}

/// Run the Tier 2 in-kernel Ring 0 microbenchmark and pathological-flow suite.
pub fn run_kernel() {
    let spin = IrqSpinlock::new(0u64);
    let seqlock = SeqLock::new(0u64);
    let seq_val = AtomicU64::new(42);

    // 1. Nested local_irq_save / local_irq_restore (already masked)
    {
        let _outer = local_irq_guard();
        measure_kernel("r0.irq_save_restore_nested", 256, || {
            let inner = local_irq_guard();
            black_box(&inner);
            drop(inner);
        });
    }

    // 2. Uncontended IrqSpinlock
    measure_kernel("r0.spinlock_uncontended", 256, || {
        let mut g = spin.lock();
        *g = g.wrapping_add(1);
        black_box(*g);
    });

    // 3. 4-vCPU contended IrqSpinlock
    with_smp_workers(spin_worker, || {
        measure_kernel("r0.spinlock_4cpu_contended", 64, || {
            let mut g = CONTEND_SPIN.lock();
            *g = g.wrapping_add(1);
            black_box(*g);
        });
    });

    // 4. 4-vCPU mixed QRwLock (readers + periodic writer)
    with_smp_workers(qrw_worker, || {
        measure_kernel("r0.qrwlock_4cpu_mixed", 64, || {
            CONTEND_RW.read_lock();
            black_box(CONTEND_RW_VAL.load(Ordering::Relaxed));
            // SAFETY: acquired immediately above on this CPU.
            unsafe { CONTEND_RW.read_unlock() };
        });
    });

    // 5. SeqLock lockless read
    measure_kernel("r0.seqlock_read", 256, || {
        loop {
            let s = seqlock.read_begin();
            let v = black_box(seq_val.load(Ordering::Relaxed));
            if !seqlock.read_retry(s) {
                black_box(v);
                break;
            }
        }
    });

    // 6. Per-CPU local counter add
    {
        let _irq = local_irq_guard();
        measure_kernel("r0.percpu_this_add", 256, || {
            // SAFETY: IRQs are masked and `BENCH_PCPU` is touched only by this CPU.
            unsafe { BENCH_PCPU.this_add(1) };
        });
    }

    // 7. Single-CPU monotonic_ns()
    measure_kernel("r0.monotonic_ns", 128, || {
        black_box(monotonic_ns());
    });

    // 8. 4-vCPU concurrent monotonic_ns() under TIMEKEEPER.update()
    with_smp_workers(timekeeper_worker, || {
        measure_kernel("r0.monotonic_ns_4cpu", 128, || {
            black_box(monotonic_ns());
        });
    });

    // 9. Pathological O(N^2) hrtimer queue: 256 ascending inserts + cancels
    crate::time::hrtimer::with_bench_asc_cancel(256, |step| {
        measure_kernel("r0.hrtimer_asc_256", 1, || {
            black_box(step());
        });
    });

    // 10. Pathological O(K*M) timer wheel: 256 timers expiring in one slot
    crate::time::timer::with_bench_same_slot(256, |step| {
        measure_kernel("r0.timer_wheel_256", 1, || {
            black_box(step());
        });
    });

    // 11. Synchronous cross-CPU IPI broadcast to all active remote CPUs
    let others = crate::smp::active_cpus();
    fn empty_ipi() {}
    measure_kernel("r0.ipi_broadcast_sync", 8, || {
        crate::smp::smp_call_function_many(&others, empty_ipi, true);
    });

    // 12. Cross-CPU kernel-range TLB shootdown (single page)
    let page = (&raw const BENCH_PCPU as u64) & !0xfff;
    measure_kernel("r0.tlb_shootdown_page", 8, || {
        crate::mm::pgtable::tlb::flush_tlb_kernel_range(page, page + 4096);
    });
}

#[cfg(test)]
mod host_bench {
    use super::*;
    use crate::sync::Spinlock;
    use crate::time::{ClockId, TimeKeeper};
    use std::time::Instant;

    fn read_host_cycles() -> u64 {
        #[cfg(target_arch = "x86_64")]
        // SAFETY: `rdtsc` is an unprivileged monotonic cycle counter on x86-64.
        unsafe {
            core::arch::x86_64::_rdtsc()
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            0
        }
    }

    fn measure_host(name: &str, batch: u64, mut f: impl FnMut()) {
        for _ in 0..batch.clamp(2, 64) {
            f();
        }
        let mut cyc = [0u64; SAMPLES];
        let mut ns = [0u64; SAMPLES];
        for s in 0..SAMPLES {
            let t0 = Instant::now();
            let c0 = read_host_cycles();
            for _ in 0..batch {
                f();
            }
            let c1 = read_host_cycles();
            let dt = t0.elapsed().as_nanos() as u64;
            cyc[s] = c1.wrapping_sub(c0);
            ns[s] = dt;
        }
        let (p50_c, p95_c, mean_c) = summarize(&mut cyc, batch);
        let (p50_n, p95_n, mean_n) = summarize(&mut ns, batch);
        std::println!(
            "HK-BENCH-R0 {} iters={} p50_cyc={} p95_cyc={} mean_cyc={} p50_ns={} p95_ns={} mean_ns={}",
            name,
            batch * SAMPLES as u64,
            p50_c,
            p95_c,
            mean_c,
            p50_n,
            p95_n,
            mean_n
        );
    }

    #[test]
    #[ignore]
    fn bench_r0_host() {
        let spin = Spinlock::new(0u64);
        measure_host("host.spinlock_uncontended", 10_000, || {
            let mut g = spin.lock();
            *g = g.wrapping_add(1);
            black_box(*g);
        });

        let rw = QRwLock::new();
        measure_host("host.qrwlock_read", 10_000, || {
            rw.read_lock();
            black_box(&rw);
            // SAFETY: acquired immediately above.
            unsafe { rw.read_unlock() };
        });

        measure_host("host.qrwlock_write", 10_000, || {
            rw.write_lock();
            black_box(&rw);
            // SAFETY: acquired immediately above.
            unsafe { rw.write_unlock() };
        });

        let seq = SeqLock::new(0u64);
        let val = AtomicU64::new(7);
        measure_host("host.seqlock_read", 10_000, || {
            loop {
                let s = seq.read_begin();
                let v = black_box(val.load(Ordering::Relaxed));
                if !seq.read_retry(s) {
                    black_box(v);
                    break;
                }
            }
        });

        let tk = TimeKeeper::new();
        tk.init(1_700_000_000, 3_000_000_000, read_host_cycles);
        measure_host("host.timekeeper_read_mono", 10_000, || {
            black_box(tk.read_ns(ClockId::Monotonic));
        });

        crate::time::hrtimer::with_bench_asc_cancel(256, |step| {
            measure_host("host.hrtimer_asc_256", 4, || {
                black_box(step());
            });
        });

        crate::time::timer::with_bench_same_slot(256, |step| {
            measure_host("host.timer_wheel_256", 4, || {
                black_box(step());
            });
        });

        let mut idx = 0usize;
        measure_host("host.array_index_nospec", 10_000, || {
            idx = (idx + 1) & 511;
            black_box(crate::util::array_index_nospec(black_box(idx), 512));
        });
    }
}
