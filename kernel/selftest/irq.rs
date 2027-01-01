use super::*;

/// `irq_stack_fire` ran on the IRQ stack (else 2: off it; 0: not run)
const IRQ_ON_STACK: u64 = 1;
static IRQ_STACK_SEEN: AtomicU64 = AtomicU64::new(0);

/// A HARD hrtimer callback: in the timer interrupt
fn irq_stack_fire(_t: &crate::time::hrtimer::HrTimer) {
    let on = crate::irq_stack::on_irq_stack();
    IRQ_STACK_SEEN.store(if on { IRQ_ON_STACK } else { 2 }, Ordering::Release);
}

/// Where a timer interrupt on this CPU runs its handlers: a HARD
/// hrtimer 1 ms out, and this thread spins in kernel mode (interrupts
/// on, never off the CPU: no preemption in the kernel) until it fired
fn fire(callback: crate::time::hrtimer::HrFn, done: impl Fn() -> bool) {
    use crate::time::hrtimer::{HRTIMER_HARD, HrClock, HrTimer};
    let t = core::pin::pin!(HrTimer::new(callback, HRTIMER_HARD));
    let now = crate::time::monotonic_ns();
    t.as_ref().start(now + 1_000_000, HrClock::Monotonic);
    let deadline = now + 500_000_000;
    while !done() && crate::time::monotonic_ns() < deadline {
        core::hint::spin_loop();
    }
    t.cancel_sync();
}

static PRINTK_HARDIRQ_DONE: AtomicBool = AtomicBool::new(false);

/// A HARD hrtimer callback that prints
fn printk_hardirq_fire(_t: &crate::time::hrtimer::HrTimer) {
    printkln!("kselftest: printk in hardirq");
    PRINTK_HARDIRQ_DONE.store(true, Ordering::Release);
}

/// A timer interrupt taken in kernel mode runs its handlers on this CPU's
/// IRQ stack.
pub(super) fn irq_stack() -> TestResult {
    fire(irq_stack_fire, || {
        IRQ_STACK_SEEN.load(Ordering::Acquire) != 0
    });
    let seen = IRQ_STACK_SEEN.load(Ordering::Acquire);
    if seen != IRQ_ON_STACK {
        return Err(("irq_stack", seen));
    }
    Ok(())
}

/// A printk in an interrupt handler (the soft-lockup watchdog's) reaches every
/// console, the USB serial console too: LOCKDEP builds report any non-IRQ-safe
/// lock taken on the way.
pub(super) fn printk_hardirq() -> TestResult {
    fire(printk_hardirq_fire, || {
        PRINTK_HARDIRQ_DONE.load(Ordering::Acquire)
    });
    if !PRINTK_HARDIRQ_DONE.load(Ordering::Acquire) {
        return Err(("printk_hardirq", 0));
    }
    Ok(())
}

/// On x86-64, verify via `sidt` that #DB, NMI, #DF, and #MC gates use their
/// dedicated IST stacks (`IST_DB` defends CVE-2018-8897).
pub(super) fn ist_gates() -> TestResult {
    #[cfg(target_arch = "x86_64")]
    {
        crate::arch::x86_64::interrupts::verify_ist_gates()
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        Ok(())
    }
}
