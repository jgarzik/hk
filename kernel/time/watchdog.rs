//! Soft lockup detector (Linux kernel/watchdog.c, softlockup part)
//!
//! Every `watchdog_thresh * 2 / 5` seconds each CPU's tick queues a
//! touch on its stopper (`migration/N`, the highest priority): it runs
//! only once the CPU reaches a scheduling point. A touch older than
//! `2 * watchdog_thresh` seconds means the CPU ran kernel code that long
//! without scheduling (a task in user mode is preempted at its return):
//! reported once per stall as `BUG: soft lockup`. `watchdog_thresh=N`
//! on the command line sets it (Linux default 10; 0 turns it off).
//!
//! Locking: per-CPU atomics, written by that CPU's tick (interrupt
//! context) and its stopper.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

/// Seconds (Linux watchdog_thresh)
static THRESH: AtomicU32 = AtomicU32::new(10);
/// Generation counter bumped whenever `THRESH` changes so CPUs reset
/// stale `touched` timestamps instead of firing false soft-lockup reports.
static THRESH_GEN: AtomicU32 = AtomicU32::new(0);

/// One CPU's detector state
struct Cpu {
    /// Last time its stopper ran a touch (ns, monotonic; 0: not yet)
    touched: AtomicU64,
    /// Last time its tick queued one
    kicked: AtomicU64,
    /// Last `THRESH_GEN` observed on this CPU
    epoch: AtomicU32,
    /// This stall was reported
    reported: AtomicBool,
}

crate::percpu! {
    static CPUS: Cpu = Cpu {
    touched: AtomicU64::new(0),
    kicked: AtomicU64::new(0),
    epoch: AtomicU32::new(0),
    reported: AtomicBool::new(false),
};
}

/// `watchdog_thresh=` (Linux: 0..=60 seconds)
pub fn set_thresh(s: u32) {
    THRESH.store(s.min(60), Ordering::Relaxed);
    THRESH_GEN.fetch_add(1, Ordering::Release);
}

/// On the stopper: the CPU scheduled (Linux softlockup_fn)
fn touch(cpu: u32) {
    let c = CPUS.get(cpu);
    c.touched
        .store(crate::time::monotonic_ns(), Ordering::Relaxed);
    c.reported.store(false, Ordering::Relaxed);
}

/// From this CPU's tick (interrupt context; Linux
/// watchdog_timer_fn)
pub fn tick() {
    let thresh = u64::from(THRESH.load(Ordering::Relaxed)) * crate::time::uapi::NSEC_PER_SEC as u64;
    let cpu = crate::cpu::this_id();
    if thresh == 0 || !crate::time::TIMEKEEPER.is_initialized() {
        return;
    }
    let c = CPUS.get(cpu);
    let epoch = THRESH_GEN.load(Ordering::Acquire);
    if c.epoch.load(Ordering::Relaxed) != epoch {
        c.touched.store(0, Ordering::Relaxed);
        c.kicked.store(0, Ordering::Relaxed);
        c.reported.store(false, Ordering::Relaxed);
        c.epoch.store(epoch, Ordering::Relaxed);
    }
    let now = crate::time::monotonic_ns();
    if c.touched.load(Ordering::Relaxed) == 0 && crate::task::sched::cpu_has_scheduler(cpu) {
        // Arm the baseline timestamp as soon as scheduling is active on this
        // CPU, even if the stopper slot is currently occupied.
        c.touched.store(now, Ordering::Relaxed);
    }
    if now.saturating_sub(c.kicked.load(Ordering::Relaxed)) >= thresh * 2 / 5
        && crate::task::sched::stop_machine::stop_one_cpu_nowait(cpu, touch)
    {
        c.kicked.store(now, Ordering::Relaxed);
    }
    let touched = c.touched.load(Ordering::Relaxed);
    let stuck = now.saturating_sub(touched);
    if touched != 0 && stuck > 2 * thresh && !c.reported.swap(true, Ordering::Relaxed) {
        let me = crate::task::current::current();
        crate::printkln!(
            "BUG: soft lockup - CPU#{} stuck for {}s! [tid {}{}]",
            cpu,
            stuck / crate::time::uapi::NSEC_PER_SEC as u64,
            me.tid(),
            if me.has_flag(crate::task::pf::KTHREAD) {
                ", kernel thread"
            } else {
                ""
            }
        );
    }
}
