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

mod hardware;
mod ipi;
mod irq;
mod net;
mod task;
#[cfg(feature = "lockdep")]
mod tlb;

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
    let mut check = |name: &str, pass: bool, detail: u64| {
        if !pass {
            printkln!("\nKSELFTEST:FAIL {} ({})", name, detail);
            ok = false;
        }
    };

    task::run(&mut check);
    net::run(&mut check);

    for test in [
        crate::mm::vma::mremap::selftest,
        crate::mm::pgtable::pagewalk::selftest,
        crate::mm::pgtable::selftest,
        crate::mm::reclaim::lru::selftest,
        crate::hw::dma::selftest,
    ] {
        if let Some(what) = test() {
            check(what, false, 0);
        }
    }

    // No skb head for a device lies in vmalloc memory
    check("skb_head_contiguous", crate::net::skb::data::selftest(), 0);
    // Fallible Arc: std's Arc takes the block kalloc reserved
    check("kalloc_arc_reserve", crate::util::kalloc::selftest(), 0);
    // ... in an interrupt handler too
    check("kalloc_arc_irq", crate::util::kalloc::irq_selftest(), 0);
    // Reclaim's heap allocations keep the context's GFP
    check(
        "heap_gfp_reclaim",
        crate::util::kalloc::reclaim_gfp_selftest(),
        0,
    );
    // RCU: a replaced version is released after a grace period
    check("rcu_grace_period", crate::sync::rcu::selftest(), 0);
    // An ArcTimer owner released in rcuc/N while its callback runs
    //     goes without waiting for it
    check("arc_timer_rcu_put", crate::time::timer::selftest(), 0);

    if let Err((what, n)) = ipi::run() {
        check(what, false, n);
    }
    #[cfg(feature = "lockdep")]
    if let Err((what, n)) = tlb::run() {
        check(what, false, n);
    }
    irq::run(&mut check);
    for test in [hardware::ioremap_wc, hardware::firmware] {
        if let Err((name, detail)) = test() {
            check(name, false, detail);
        }
    }

    if ok {
        printkln!("\nKSELFTEST:OK");
    }
}
