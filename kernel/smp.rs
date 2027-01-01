//! Cross-CPU function calls and the reschedule IPI (Linux kernel/smp.c)
//!
//! [`smp_call_function_many`] runs `func()` on other CPUs from their
//! call-function IPI and, with `wait`, returns once every one has
//! finished. Each target has a lock-free queue of pending calls
//! (`QUEUE`, Linux call_single_queue: an llist); each sender has one
//! call slot per target (`CFD`, Linux cfd_data). The queue is a LIFO
//! that many CPUs push onto (compare-and-swap) and only its owner
//! empties (one swap), so there is no ABA problem, no lock to order
//! against others and no interrupt masking on the sending side. Only
//! the first push onto an empty queue sends the IPI: whoever finds the
//! queue non-empty knows an IPI is on its way or the owner has not
//! emptied it yet.
//!
//! Waiting (for a call to finish, or for a slot reused before its last
//! call finished) never blocks this CPU's own queue: the wait loop runs
//! the calls queued here (`poll`), so two CPUs calling each other, or
//! a sender whose interrupts are off, make progress. Calls
//! must not be made from interrupt context or with an IrqSpinlock held
//! (a target spinning on that lock with interrupts off would never
//! answer: doc/LOCKING.md, Cross-CPU Calls).

use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicUsize, Ordering, fence};

use crate::arch::{CpuOps, CurrentArch, HaltOps, PerCpuOps, TimekeeperOps};
use crate::sync::local_irq_guard;
use alloc::boxed::Box;
use spin::Once;

use crate::cpu::{num_online_cpus, this_id};
use crate::util::cpumask::{CpuMask, CpuSet};

/// One call (Linux call_single_data); cache-line aligned so broadcast IPIs
/// to adjacent target CPUs do not false-share in `CFD`.
#[repr(align(64))]
struct Csd {
    /// Next queued call (the queue is a singly linked list)
    next: AtomicPtr<Csd>,
    /// `fn(*const ())` to run
    func: AtomicUsize,
    /// Opaque argument pointer preserving provenance
    info: AtomicPtr<()>,
    /// Queued or running (Linux CSD_FLAG_LOCK): set by the sender,
    /// cleared by the target once `func` returned
    locked: AtomicBool,
}

impl Csd {
    const fn new() -> Self {
        Self {
            next: AtomicPtr::new(core::ptr::null_mut()),
            func: AtomicUsize::new(0),
            info: AtomicPtr::new(core::ptr::null_mut()),
            locked: AtomicBool::new(false),
        }
    }
}

crate::percpu! {
    /// Per sender CPU, one call slot per target CPU (Linux per-CPU cfd_data),
    /// one per online CPU, allocated at bring-up (`init`). A CPU sends from
    /// thread context only and the kernel is not preemptive, so its row is
    /// used by one call at a time.
    static CFD: Once<Box<[Csd]>> = Once::new();
}

/// Cache-line-aligned per-CPU queue head so remote IPI pushes do not
/// false-share with neighboring per-CPU variables.
#[repr(align(64))]
struct AlignedQueue(AtomicPtr<Csd>);

crate::percpu! {
    /// Per-CPU queue of calls to run there (Linux call_single_queue)
    static QUEUE: AlignedQueue = AlignedQueue(AtomicPtr::new(core::ptr::null_mut()));
}

/// CPUs that take call-function IPIs (Linux cpu_active_mask): set by
/// each CPU once it services interrupts. One global mask: every sender
/// needs every CPU's state, and it changes once per CPU at boot.
static ACTIVE: CpuMask = CpuMask::new();

/// Handshake flag set by the secondary CPU being started once its early
/// arch bring-up finishes, cleared by the BSP via [`prepare_secondary`]
/// before kicking the next CPU.
static AP_READY: AtomicBool = AtomicBool::new(false);

/// Release gate set by the BSP via [`enable_ap_scheduling`] once timer
/// calibration finishes so secondary CPUs can start their local timers
/// and enter the scheduler.
static SCHEDULING_ENABLED: AtomicBool = AtomicBool::new(false);

/// Convert a millisecond timeout into cycle-counter ticks at `freq_hz`,
/// saturating at `u64::MAX`.
fn timeout_cycles(timeout_ms: u32, freq_hz: u64) -> u64 {
    u64::try_from(u128::from(timeout_ms) * u128::from(freq_hz) / 1000).unwrap_or(u64::MAX)
}

/// Whether a wrapping cycle counter reading `now` has elapsed at least
/// `limit` cycles since `start`.
fn deadline_reached(start: u64, now: u64, limit: u64) -> bool {
    now.wrapping_sub(start) >= limit
}

/// Reset the secondary-CPU handshake before kicking the next AP (BSP only,
/// APs are brought up sequentially).
pub fn prepare_secondary() {
    AP_READY.store(false, Ordering::SeqCst);
}

/// Wait up to `timeout_ms` for the secondary CPU being brought up to reach
/// [`secondary_start`] (Linux `bringup_cpu` wait).
pub fn wait_online(timeout_ms: u32) -> bool {
    let freq = CurrentArch::clock_freq().unwrap_or(0);
    let limit = timeout_cycles(timeout_ms, freq);
    if limit == 0 && timeout_ms > 0 {
        // Counter frequency unavailable (e.g., firmware left CNTFRQ_EL0 == 0):
        // fall back to a bounded spin count rather than expiring immediately.
        let spins = u64::from(timeout_ms).saturating_mul(10_000);
        for _ in 0..spins {
            if AP_READY.load(Ordering::Acquire) {
                return true;
            }
            core::hint::spin_loop();
        }
        return AP_READY.load(Ordering::Acquire);
    }
    let start = CurrentArch::read_cycles();
    loop {
        if AP_READY.load(Ordering::Acquire) {
            return true;
        }
        if deadline_reached(start, CurrentArch::read_cycles(), limit) {
            return AP_READY.load(Ordering::Acquire);
        }
        // Poll with `spin_loop()` rather than `wait_event()`: IRQs and the
        // local timer are off during `smp_init()`, so `wfe` on aarch64 would
        // hang forever if a faulty AP never signaled ready.
        core::hint::spin_loop();
    }
}

/// Release all secondary CPUs from their boot wait loop once the BSP has
/// calibrated the local timer.
pub fn enable_ap_scheduling() {
    SCHEDULING_ENABLED.store(true, Ordering::Release);
    CurrentArch::send_event();
}

/// Arch-neutral secondary CPU bring-up tail (Linux `secondary_start_kernel`).
///
/// Called by each architecture's AP entry point once per-CPU state,
/// exception/interrupt tables, and the local interrupt controller are up.
pub fn secondary_start(cpu_id: u32) -> ! {
    // Signal the BSP that this CPU is online.
    AP_READY.store(true, Ordering::SeqCst);

    // Wait for the BSP to finish timer calibration before starting our timer
    // (`enable_ap_scheduling()` issues `send_event()` to wake `wfe` on arm64).
    while !SCHEDULING_ENABLED.load(Ordering::Acquire) {
        CurrentArch::wait_event();
    }

    // Start this CPU's local tick timer using the BSP's calibration.
    CurrentArch::timer_start_ap(10);

    // Enable interrupts so the tick timer and IPIs can fire.
    CurrentArch::enable_interrupts();

    // From now on this CPU answers cross-CPU calls and TLB shootdowns.
    set_active(cpu_id);

    ap_idle_loop()
}

/// Secondary CPU boot idle loop until the BSP installs its per-CPU run queue
/// and `try_schedule()` switches into `idle_task_entry` for good.
fn ap_idle_loop() -> ! {
    loop {
        // Mask IRQs before checking `try_schedule()` so a wakeup arriving
        // before halt cannot be missed, and to satisfy `enable_and_halt()`'s
        // IRQs-masked precondition on aarch64.
        CurrentArch::disable_interrupts();
        crate::task::sched::try_schedule();
        CurrentArch::enable_and_halt();
    }
}

/// Stop every other CPU for good (Linux smp_send_stop, x86
/// native_stop_other_cpus): each leaves the active mask, so no cross-CPU
/// call or TLB flush waits for it, and halts with interrupts off. Waits
/// up to 1 s for them (Linux's wait before its NMI fallback, which hk
/// lacks: a CPU spinning with interrupts off is reported and left
/// running). For the end of halt, power-off and restart, after
/// device_shutdown.
pub fn stop_other_cpus() {
    let mut others = ACTIVE.snapshot();
    others.clear(this_id());
    if others.is_empty() {
        return;
    }
    smp_call_function_many(&others, stop_this_cpu, false);
    let gone = || ACTIVE.snapshot().and(&others).is_empty();
    if crate::time::delay::poll_timeout(1_000_000, 10, gone).is_err() {
        let left = ACTIVE.snapshot().and(&others);
        crate::printkln!("smp: CPUs {} did not stop", left.fmt_list());
    }
}

/// Leave the active mask and halt (Linux stop_this_cpu), from the
/// call-function IPI
fn stop_this_cpu() {
    ACTIVE.clear(this_id());
    CurrentArch::halt_loop();
}

/// SMP bring-up brought `n` CPUs up (ids 0..n): record them
/// (num_online_cpus) and give each its call slots, before any of them
/// is active
pub fn init(n: u32) {
    crate::cpu::set_num_online_cpus(n);
    let n = num_online_cpus();
    for cpu in 0..n {
        CFD.get(cpu)
            .call_once(|| (0..n).map(|_| Csd::new()).collect());
    }
}

/// This CPU now services call-function IPIs (its interrupt controller
/// is up and interrupts are enabled)
pub fn set_active(cpu: u32) {
    ACTIVE.set(cpu);
    // Before the local flush: a kernel-range flush that missed this
    // CPU changed its page tables before reading the mask
    fence(Ordering::SeqCst);
    crate::mm::pgtable::tlb::cpu_active();
    crate::task::sched::sched_cpu_update(cpu);
}

/// The CPUs that take call-function IPIs
pub fn active_cpus() -> CpuSet {
    ACTIVE.snapshot()
}

/// Run `func(info)` on each active CPU of `mask` other than this one
/// (Linux smp_call_function_many); with `wait`, return once all of them
/// finished it. Thread context only; interrupts may be off.
fn smp_call_function_many_raw(mask: &CpuSet, func: fn(*const ()), info: *const (), wait: bool) {
    check_context();
    let me = this_id();
    let mut targets = mask.and(&ACTIVE.snapshot());
    targets.clear(me);
    if targets.is_empty() {
        return;
    }
    // Every active CPU was brought up by `init`
    let row = CFD.this().get().expect("smp: no call slots");
    let mut need_ipi = CpuSet::new();
    let mut need_count = 0u32;
    for cpu in targets.iter() {
        let csd = &row[cpu as usize];
        // The slot's last (async) call must be done before reuse
        csd_wait(csd, me, cpu);
        csd.func.store(func as usize, Ordering::Relaxed);
        csd.info.store(info.cast_mut(), Ordering::Relaxed);
        csd.locked.store(true, Ordering::Relaxed);
        if enqueue(&QUEUE.get(cpu).0, csd) {
            need_ipi.set(cpu);
            need_count += 1;
        }
    }
    if need_count > 0 {
        let online = num_online_cpus();
        // When every other online CPU needs an IPI (and >1 remote targets),
        // one hardware broadcast write wakes all of them simultaneously.
        if online > 2 && need_count == online - 1 {
            crate::arch::ipi::send_call_function_all_excl_self();
        } else {
            for cpu in need_ipi.iter() {
                crate::arch::ipi::send_call_function(cpu);
            }
        }
    }
    if wait {
        for cpu in targets.iter() {
            csd_wait(&row[cpu as usize], me, cpu);
        }
    }
}

/// Trampoline for no-argument [`smp_call_function_many`] calls.
fn call_noarg(info: *const ()) {
    // SAFETY: `info` is a valid `fn()` pointer stored by `smp_call_function_many`.
    let func: fn() = unsafe { core::mem::transmute(info) };
    func();
}

/// Run `func()` on each active CPU of `mask` other than this one (Linux
/// `smp_call_function_many`); with `wait`, return once all of them finished it.
pub fn smp_call_function_many(mask: &CpuSet, func: fn(), wait: bool) {
    smp_call_function_many_raw(mask, call_noarg, func as *const (), wait);
}

/// Run `func()` on every active CPU, this one included (with interrupts off,
/// as on the others), and wait for all (Linux `on_each_cpu`).
pub fn on_each_cpu(func: fn()) {
    smp_call_function_many(&ACTIVE.snapshot(), func, true);
    let _irq = local_irq_guard();
    func();
}

/// Run `func()` on each active CPU for which `cond(cpu)` holds, this one
/// included (interrupts off), and wait for all (Linux `on_each_cpu_cond`):
/// `cond` runs here, for each CPU, before any call.
pub fn on_each_cpu_cond(cond: fn(u32) -> bool, func: fn()) {
    let mut mask = CpuSet::new();
    for cpu in ACTIVE.snapshot().iter() {
        if cond(cpu) {
            mask.set(cpu);
        }
    }
    smp_call_function_many(&mask, func, true);
    if mask.test(this_id()) {
        let _irq = local_irq_guard();
        func();
    }
}

/// [`smp_call_function_many`] with a borrowed argument, waiting: the
/// call returns once every target ran `func(arg)`, so `arg` outlives them
pub fn smp_call_many_ref<T: Sync>(mask: &CpuSet, func: fn(&T), arg: &T) {
    let call = (func, arg);
    smp_call_function_many_raw(mask, call_ref::<T>, (&raw const call).cast::<()>(), true);
}

/// [`on_each_cpu`] with a borrowed argument
pub fn on_each_cpu_ref<T: Sync>(func: fn(&T), arg: &T) {
    let call = (func, arg);
    let info = (&raw const call).cast::<()>();
    smp_call_function_many_raw(&ACTIVE.snapshot(), call_ref::<T>, info, true);
    let _irq = local_irq_guard();
    func(arg);
}

/// The target side of the `_ref` calls: `info` points to the sender's
/// `(func, arg)` pair
pub(crate) fn call_ref<T: Sync>(info: *const ()) {
    // SAFETY: the `_ref` senders pass their pair's pointer and wait for
    // every call, so it is live and unchanged
    let (func, arg) = unsafe { *info.cast::<(fn(&T), &T)>() };
    func(arg);
}

/// Ask `cpu` to reschedule (Linux smp_send_reschedule): wakes it from
/// idle to pick up a remote wakeup. Any context.
pub fn smp_send_reschedule(cpu: u32) {
    if cpu != this_id() && ACTIVE.test(cpu) {
        crate::arch::ipi::send_reschedule(cpu);
    }
}

/// Push `csd` onto `head`; true if the queue was empty (the IPI is ours
/// to send)
fn enqueue(head: &AtomicPtr<Csd>, csd: &Csd) -> bool {
    let new = core::ptr::from_ref::<Csd>(csd).cast_mut();
    let mut old = head.load(Ordering::Relaxed);
    loop {
        csd.next.store(old, Ordering::Relaxed);
        // Release: the slot's fields are visible to the owner's swap
        match head.compare_exchange_weak(old, new, Ordering::Release, Ordering::Relaxed) {
            Ok(_) => return old.is_null(),
            Err(cur) => old = cur,
        }
    }
}

/// Spin until `csd` is free, running this CPU's queued calls meanwhile.
/// Samples `monotonic_ns()` only every 4096 spins to avoid hammering the
/// global timekeeper during IPI waits.
fn csd_wait(csd: &Csd, me: u32, cpu: u32) {
    if !csd.locked.load(Ordering::Acquire) {
        return;
    }
    let my_q = &QUEUE.this().0;
    let mut start = 0;
    let mut reported = false;
    let mut spins = 0u32;
    while csd.locked.load(Ordering::Acquire) {
        if !my_q.load(Ordering::Relaxed).is_null() {
            poll_local();
        }
        core::hint::spin_loop();
        spins = spins.wrapping_add(1);
        // A target that does not answer for a second is reported once
        // per wait (Linux CSD_LOCK_WAIT_DEBUG csd_lock_wait_toolong)
        if !reported && (spins & 0xfff) == 0 && crate::time::TIMEKEEPER.is_initialized() {
            let now = crate::time::monotonic_ns();
            if start == 0 {
                start = now;
            } else if now - start > 1_000_000_000 {
                reported = true;
                crate::printkln!(
                    "csd: CPU#{} waiting {} ms for CPU#{} to run a cross-CPU call",
                    me,
                    (now - start) / 1_000_000,
                    cpu
                );
            }
        }
    }
}

/// Run the calls queued for this CPU now, with interrupts off (the IPI
/// handler may otherwise run calls concurrently on this CPU)
#[cold]
fn poll_local() {
    let _irq = local_irq_guard();
    // Run callbacks under full IRQ context (interrupt_depth + lockdep)
    // matching the call-function IPI handler so a callback taking a
    // non-IRQ spinlock cannot evade lockdep when serviced via `poll_local()`.
    let old = crate::irq::irq_enter(false);
    let _irq_ctx = crate::util::scope::ScopeGuard::new(|()| crate::irq::irq_exit(old));
    run_queue();
}

/// Call-function IPI handler (interrupts off, arch IPI entry): run the
/// calls queued for this CPU (Linux generic_smp_call_function_interrupt)
pub fn call_function_interrupt() {
    run_queue();
}

/// Reschedule IPI handler (Linux scheduler_ipi): another CPU queued a
/// task here that should run now (`resched_curr`) or wants the running
/// task to notice new work (`kick_process`); it switches at this CPU's
/// next scheduling point (the idle loop's, right after this interrupt),
/// or the running task's return to user mode (TIF_NEED_RESCHED)
pub fn reschedule_interrupt() {
    crate::task::current::current().set_tif(crate::task::tif::NEED_RESCHED);
}

/// Take every call queued for this CPU and run them in queue order
fn run_queue() {
    // Acquire: pairs with the senders' Release pushes
    let mut list = QUEUE
        .this()
        .0
        .swap(core::ptr::null_mut(), Ordering::Acquire);
    // LIFO to FIFO (Linux llist_reverse_order)
    let mut fifo: *mut Csd = core::ptr::null_mut();
    while !list.is_null() {
        // SAFETY: a slot in CFD (never freed), queued and owned by us until
        // `locked` is cleared
        let csd = unsafe { &*list };
        list = csd.next.load(Ordering::Relaxed);
        csd.next.store(fifo, Ordering::Relaxed);
        fifo = core::ptr::from_ref::<Csd>(csd).cast_mut();
    }
    while !fifo.is_null() {
        // SAFETY: as above
        let csd = unsafe { &*fifo };
        fifo = csd.next.load(Ordering::Relaxed);
        let func = csd.func.load(Ordering::Relaxed);
        let info = csd.info.load(Ordering::Relaxed).cast_const();
        // SAFETY: stored from a `fn(*const ())` by the sender
        let func: fn(*const ()) = unsafe { core::mem::transmute::<usize, fn(*const ())>(func) };
        func(info);
        // Release: the function's effects before the sender's return;
        // the slot is the sender's again
        csd.locked.store(false, Ordering::Release);
    }
}

/// A cross-CPU call from interrupt context, or with this CPU's interrupt
/// state owned by an IrqSpinlock, could deadlock (reported once)
fn check_context() {
    // An IrqSpinlock raises the preempt count with interrupts off; a
    // Spinlock raises it too, but its waiters spin with interrupts on
    // and so answer the call (Linux flushes TLBs under spinlocks too)
    if crate::sync::in_interrupt()
        || (crate::arch::preempt_count() > 0 && crate::sync::irqs_disabled())
    {
        static WARNED: AtomicBool = AtomicBool::new(false);
        if !WARNED.swap(true, Ordering::Relaxed) {
            crate::printkln!(
                "\nLOCKDEP:FAIL smp_call_function_many in atomic context (irq depth {}, preempt {})",
                CurrentArch::interrupt_depth(),
                crate::arch::preempt_count()
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wait_online_timeout_math_handles_wrap_and_saturation() {
        assert_eq!(timeout_cycles(200, 3_000_000_000), 600_000_000);
        assert_eq!(timeout_cycles(5000, 62_500_000), 312_500_000);
        assert_eq!(timeout_cycles(u32::MAX, u64::MAX), u64::MAX);

        let start = u64::MAX - 10;
        assert!(!deadline_reached(start, u64::MAX, 100));
        assert!(!deadline_reached(start, 88, 100));
        assert!(deadline_reached(start, 89, 100));
    }
}
