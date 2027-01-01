//! Boot-time checks that need a running kernel
//!
//! Runs in its own kernel thread (on CPU 1 when it exists, exercising
//! cross-CPU wakeups) in parallel with user space, and prints one line:
//! `KSELFTEST:OK`, or `KSELFTEST:FAIL ...` per failed check (make check
//! fails on any FAIL in the serial log).

use crate::util::kalloc::arc_nofail;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::printkln;
use crate::sync::IrqSpinlock;
use crate::sync::waitqueue::WaitQueue;
use crate::task::kthread::{
    kthread_park, kthread_parkme, kthread_run, kthread_should_park, kthread_should_stop,
    kthread_stop, kthread_unpark,
};
use crate::task::sched::{TICK_MS, cpu_has_scheduler, get_ticks, sleep_until};
use crate::task::workqueue::{DelayedWork, SYSTEM_WQ, Work};

pub mod bench_r0;
mod hardware;
mod ipi;
mod irq;
mod locking;
mod net;
mod task;
#[cfg(feature = "lockdep")]
mod tlb;

/// Canonical return type for every registered boot self-test: `Ok(())` on
/// success, or `Err((check_name, detail))` printed as
/// `KSELFTEST:FAIL <check_name> (<detail>)`.
pub type TestResult = Result<(), (&'static str, u64)>;

/// All boot self-tests run in sequence by the `kselftest` kernel thread.
const TESTS: &[fn() -> TestResult] = &[
    locking::preempt_count_tracking,
    locking::wait_queue_ops,
    locking::page_wait_table_hash,
    locking::page_guard_try_lock,
    task::tick_rate,
    task::queue_work,
    task::delayed_work,
    task::kthread_park_unpark,
    net::loopback_and_cleanup,
    crate::mm::vma::mremap::selftest,
    crate::mm::pgtable::pagewalk::selftest,
    crate::mm::pgtable::selftest,
    crate::mm::pgtable::swapper::selftest,
    crate::mm::reclaim::lru::selftest,
    crate::mm::dma::selftest,
    // No skb head for a device lies in vmalloc memory
    crate::net::core::skb_data::selftest,
    // Fallible Arc: std's Arc takes the block kalloc reserved
    crate::util::kalloc::selftest,
    // ... in an interrupt handler too
    crate::util::kalloc::irq_selftest,
    // Reclaim's heap allocations keep the context's GFP
    crate::util::kalloc::reclaim_gfp_selftest,
    // RCU: a replaced version is released after a grace period
    crate::sync::rcu::selftest,
    // An ArcTimer owner released in rcuc/N while its callback runs
    // goes without waiting for it
    crate::time::timer::selftest,
    ipi::run,
    #[cfg(feature = "lockdep")]
    tlb::run,
    irq::irq_stack,
    irq::printk_hardirq,
    irq::ist_gates,
    hardware::control_registers,
    hardware::ioremap_wc,
    hardware::firmware,
];

/// Run the self-test suite synchronously on the current thread (`hk.r0_test`).
pub fn run_sync() {
    selftest_thread();
}

/// Start the self-test thread
pub fn start() {
    let cpu = if cpu_has_scheduler(1) { 1 } else { 0 };
    if let Err(e) = kthread_run("kselftest", Some(cpu), selftest_thread) {
        printkln!("\nKSELFTEST:FAIL cannot start kthread: {:?}", e);
    }
}

fn sleep_ms(ms: u64) {
    let _ = sleep_until(
        crate::time::monotonic_ns() + ms * 1_000_000,
        crate::time::hrtimer::HrClock::Monotonic,
        false,
    );
}

fn selftest_thread() {
    let mut ok = true;
    for test in TESTS {
        if let Err((name, detail)) = test() {
            printkln!("\nKSELFTEST:FAIL {} ({})", name, detail);
            ok = false;
        }
    }

    if ok {
        printkln!("\nKSELFTEST:OK");
    }
}
