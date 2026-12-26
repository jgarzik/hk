//! TSC (Time Stamp Counter) clocksource
//!
//! The TSC is a 64-bit register present in all x86-64 processors that counts
//! CPU cycles. On modern processors with invariant TSC, it runs at a constant
//! rate regardless of CPU frequency changes, making it ideal for timekeeping.

use crate::printkln;

/// TSC clocksource implementation
pub struct TscClockSource {
    /// Calibrated TSC frequency in Hz
    frequency_hz: u64,
}

impl TscClockSource {
    /// Detect TSC capabilities and calibrate frequency
    ///
    /// Always succeeds on x86-64 (TSC is mandatory). Logs a warning if
    /// invariant TSC is not available (may drift with CPU power states).
    pub fn new() -> Option<Self> {
        if !has_invariant_tsc() {
            printkln!("TSC: Warning - invariant TSC not detected, clock may drift");
        }

        // Calibrated against the PIT before the other CPUs started
        Some(Self { frequency_hz: hz() })
    }

    /// Get the calibrated TSC frequency in Hz
    pub fn frequency_hz(&self) -> u64 {
        self.frequency_hz
    }

    /// Read the current TSC value
    #[inline]
    pub fn read_tsc() -> u64 {
        let low: u32;
        let high: u32;
        // SAFETY: `lfence; rdtsc` is an architectural timestamp counter read
        // with no memory side effects.
        unsafe {
            // lfence: not before earlier loads (Linux rdtsc_ordered), so
            // a timekeeper read never sees a count older than its base
            ::core::arch::asm!(
                "lfence",
                "rdtsc",
                out("eax") low,
                out("edx") high,
                options(nostack, preserves_flags)
            );
        }
        (u64::from(high) << 32) | u64::from(low)
    }
}

/// Check CPUID for invariant TSC (constant rate across power states)
///
/// Invariant TSC is indicated by CPUID leaf 0x80000007, EDX bit 8
fn has_invariant_tsc() -> bool {
    let (max_extended, _, _, _) = super::msr::cpuid(0x8000_0000, 0);
    if max_extended < 0x8000_0007 {
        return false;
    }
    let (_, _, _, edx) = super::msr::cpuid(0x8000_0007, 0);

    // Bit 8 = Invariant TSC
    edx & (1 << 8) != 0
}

/// The TSC's frequency in Hz: measured once, by the first caller,
/// which is the boot CPU before it starts the others (their bring-up
/// is timed with it, `delay_ms` and `after_ms`; Linux tsc_early_init)
static TSC_HZ: spin::Once<u64> = spin::Once::new();

/// The TSC's frequency in Hz, calibrated against the PIT at the first
/// call (boot CPU, interrupts off)
pub fn hz() -> u64 {
    *TSC_HZ.call_once(calibrate)
}

/// Count the TSC over one PIT interval
fn calibrate() -> u64 {
    const CALIBRATION_MS: u32 = 10;
    let mut start = 0;
    super::pit::wait_ms(CALIBRATION_MS, || start = read_tsc());
    (read_tsc() - start) * 1000 / u64::from(CALIBRATION_MS)
}

/// The TSC's value `ms` milliseconds from now: a deadline to compare
/// [`read_tsc`] with
pub fn after_ms(ms: u32) -> u64 {
    read_tsc() + u64::from(ms) * hz() / 1000
}

/// Busy-wait `ms` milliseconds on the TSC (Linux delay_tsc)
pub fn delay_ms(ms: u32) {
    let end = after_ms(ms);
    while read_tsc() < end {
        core::hint::spin_loop();
    }
}

/// Global function to read TSC (for use when TscClockSource isn't available)
#[inline]
pub fn read_tsc() -> u64 {
    TscClockSource::read_tsc()
}
