//! ARM Generic Timer Driver
//!
//! Implements the ARM Generic Timer for timekeeping and preemption.
//!
//! Relevant system registers:
//! - CNTFRQ_EL0: Counter frequency (read-only)
//! - CNTPCT_EL0: Physical counter value
//! - CNTP_CTL_EL0: Physical timer control
//! - CNTP_TVAL_EL0: Physical timer value (countdown)
//! - CNTP_CVAL_EL0: Physical timer compare value (absolute)

use crate::printkln;
use core::arch::asm;
use core::sync::atomic::{AtomicU64, Ordering};

// CNTP_CTL_EL0 bits
const CNTP_CTL_ENABLE: u64 = 1 << 0;

/// Timer frequency in Hz (cached from CNTFRQ_EL0)
static TIMER_FREQ: AtomicU64 = AtomicU64::new(0);

/// Timer ticks per millisecond
static TICKS_PER_MS: AtomicU64 = AtomicU64::new(0);

/// Read the counter frequency from CNTFRQ_EL0
#[inline]
pub fn read_frequency() -> u64 {
    let freq: u64;
    // SAFETY: `cntfrq_el0` is a read-only architectural timer frequency register.
    unsafe {
        asm!(
            "mrs {}, cntfrq_el0",
            out(reg) freq,
            options(nostack, nomem, preserves_flags)
        );
    }
    freq
}

/// Write CNTP_CTL_EL0
#[inline]
fn write_ctl(val: u64) {
    // SAFETY: `cntp_ctl_el0` controls this CPU's EL1 physical generic timer.
    unsafe {
        asm!(
            "msr cntp_ctl_el0, {}",
            in(reg) val,
            options(nostack, nomem, preserves_flags)
        );
    }
}

/// Write CNTP_TVAL_EL0 (countdown timer value)
#[inline]
fn write_tval(val: u64) {
    // SAFETY: `cntp_tval_el0` programs this CPU's physical timer countdown.
    unsafe {
        asm!(
            "msr cntp_tval_el0, {}",
            in(reg) val,
            options(nostack, nomem, preserves_flags)
        );
    }
}

/// Read CNTPCT_EL0, ordered after earlier instructions (isb)
#[inline]
fn read_cntpct() -> u64 {
    let v: u64;
    // SAFETY: `isb` + reading `cntpct_el0` is a pure physical counter read.
    unsafe {
        asm!(
            "isb",
            "mrs {}, cntpct_el0",
            out(reg) v,
            options(nostack, nomem, preserves_flags)
        );
    }
    v
}

/// Write CNTP_CVAL_EL0 (absolute compare value)
#[inline]
fn write_cval(val: u64) {
    // SAFETY: `cntp_cval_el0` sets this CPU's physical timer compare value.
    unsafe {
        asm!(
            "msr cntp_cval_el0, {}",
            in(reg) val,
            options(nostack, nomem, preserves_flags)
        );
    }
}

/// Initialize the ARM Generic Timer
///
/// This sets up the timer frequency and enables the timer interrupt.
pub fn init() {
    // Read and cache the timer frequency
    let freq = read_frequency();
    TIMER_FREQ.store(freq, Ordering::Relaxed);

    // Calculate ticks per millisecond
    let ticks_per_ms = freq / 1000;
    TICKS_PER_MS.store(ticks_per_ms, Ordering::Relaxed);

    printkln!("Timer: frequency {} Hz ({} ticks/ms)", freq, ticks_per_ms);

    // Disable timer initially
    write_ctl(0);
}

/// Arm this CPU's timer to fire `interval_ms` from now and enable its
/// interrupt (one shot: `set_next_event` re-arms it)
pub fn start(interval_ms: u32) {
    let ticks_per_ms = TICKS_PER_MS.load(Ordering::Relaxed);
    let tval = ticks_per_ms * u64::from(interval_ms);

    // Set countdown value
    write_tval(tval);

    // Enable timer, unmask interrupt
    write_ctl(CNTP_CTL_ENABLE);

    // Enable the timer PPI in the GIC
    super::gic::enable_ppi(super::gic::TIMER_PPI);

    printkln!("Timer: started with {}ms interval", interval_ms);
}

/// Program this CPU's timer interrupt `delta_ns` from now (the clock
/// event device, Linux arch_timer_set_next_event; interrupts off)
pub fn set_next_event(delta_ns: u64) {
    let freq = TIMER_FREQ.load(Ordering::Relaxed);
    let cycles =
        (u128::from(delta_ns) * u128::from(freq) / 1_000_000_000).clamp(1, u128::from(u32::MAX));
    // An absolute compare value: no 32-bit countdown limit
    write_cval(read_cntpct().wrapping_add(cycles as u64));
}

/// Handle timer interrupt
///
/// Called from the IRQ handler when the timer fires. The interrupt
/// handler (`hrtimer::interrupt`) programs the next event.
pub fn handle_timer_irq() {
    // Update global timekeeper (only on CPU 0 to avoid contention)
    if super::percpu::try_current_cpu()
        .map(|p| p.id() == 0)
        .unwrap_or(false)
    {
        crate::time::TIMEKEEPER.update(crate::time::TIMEKEEPER.get_read_cycles());
    }

    // Due timers (the scheduler tick among them), the next event
    crate::time::hrtimer::interrupt();
}
