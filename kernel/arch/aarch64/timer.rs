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
use crate::sync::BootOnce;
use core::arch::asm;

// CNTP_CTL_EL0 bits
const CNTP_CTL_ENABLE: u64 = 1 << 0;

/// Boot-once ARM Generic Timer calibration (cached from `CNTFRQ_EL0`).
#[derive(Clone, Copy)]
struct TimerConfig {
    ticks_per_ms: u64,
    /// Fixed-point multiplier for `cycles = (delta_ns * mult) >> 32`
    /// (eliminates 128-bit division in `set_next_event`).
    ns_to_cycles_mult: u64,
}

static TIMER_CFG: BootOnce<TimerConfig> = BootOnce::new();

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

/// Write CNTP_CTL_EL0 (with trailing `isb` so timer enable/mask takes effect
/// immediately, ARMv8 ARM D11.2.4 / Linux `arch_timer_reg_write_cp15`)
#[inline]
fn write_ctl(val: u64) {
    // SAFETY: `cntp_ctl_el0` controls this CPU's EL1 physical generic timer.
    unsafe {
        asm!(
            "msr cntp_ctl_el0, {}",
            "isb",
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
            "isb",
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

/// Write CNTP_CVAL_EL0 (absolute compare value, synchronized with `isb` so
/// level-triggered PPI 30 de-asserts before GIC EOI)
#[inline]
fn write_cval(val: u64) {
    // SAFETY: `cntp_cval_el0` sets this CPU's physical timer compare value.
    unsafe {
        asm!(
            "msr cntp_cval_el0, {}",
            "isb",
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
    assert!(freq > 0, "ARM Generic Timer reported zero CNTFRQ_EL0");
    let ticks_per_ms = freq / 1000;
    let ns_to_cycles_mult = ((u128::from(freq) << 32) / 1_000_000_000) as u64;
    TIMER_CFG.set(TimerConfig {
        ticks_per_ms,
        ns_to_cycles_mult,
    });

    printkln!("Timer: frequency {} Hz ({} ticks/ms)", freq, ticks_per_ms);

    // Disable timer initially
    write_ctl(0);
}

/// Arm this CPU's timer to fire `interval_ms` from now and enable its
/// interrupt (one shot: `set_next_event` re-arms it)
pub fn start(interval_ms: u32) {
    // Allow EL0 reads of CNTVCT_EL0 and CNTFRQ_EL0 (Linux arch_timer_enable_el0
    // / CNTKCTL_EL1.EL0VCTEN = bit 1).
    // SAFETY: enabling EL0VCTEN exposes only the read-only virtual counter and
    // counter frequency to userspace, matching Linux arm64 ABI.
    unsafe {
        asm!(
            "mrs {t}, cntkctl_el1",
            "orr {t}, {t}, #(1 << 1)",
            "msr cntkctl_el1, {t}",
            "isb",
            t = out(reg) _,
            options(nostack, nomem, preserves_flags)
        );
    }

    let ticks_per_ms = TIMER_CFG.expect("Timer not initialized").ticks_per_ms;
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
    let mult = TIMER_CFG.get().map_or(0, |c| c.ns_to_cycles_mult);
    let cycles = ((u128::from(delta_ns) * u128::from(mult)) >> 32).clamp(1, u128::from(u32::MAX));
    // An absolute compare value: no 32-bit countdown limit
    write_cval(read_cntpct().wrapping_add(cycles as u64));
}

/// Handle timer interrupt
///
/// Called from the IRQ handler when the timer fires. The interrupt
/// handler (`hrtimer::interrupt`) programs the next event (and the CPU 0
/// periodic tick updates `TIMEKEEPER`).
pub fn handle_timer_irq() {
    crate::time::hrtimer::interrupt();
}
