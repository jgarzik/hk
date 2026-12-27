//! TSC (Time Stamp Counter) clocksource
//!
//! The TSC is a 64-bit register present in all x86-64 processors that counts
//! CPU cycles. On modern processors with invariant TSC, it runs at a constant
//! rate regardless of CPU frequency changes, making it ideal for timekeeping.

use crate::printkln;

/// Return the calibrated TSC frequency in Hz (logging a warning once if
/// invariant TSC is not reported by CPUID).
pub fn clock_freq() -> u64 {
    if !has_invariant_tsc() {
        printkln!("TSC: Warning - invariant TSC not detected, clock may drift");
    }
    hz()
}

/// Read the current TSC value (ordered with `lfence`, Linux `rdtsc_ordered`).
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
/// is timed with it, `delay_ms` and `Span`; Linux tsc_early_init)
static TSC_HZ: spin::Once<u64> = spin::Once::new();

/// The TSC's frequency in Hz, calibrated against the PIT at the first
/// call (boot CPU, interrupts off)
pub fn hz() -> u64 {
    *TSC_HZ.call_once(calibrate)
}

/// Whole calibrations tried before the boot gives up. Linux runs on
/// without the TSC when the PIT gives no rate and there is no HPET or
/// PM timer to take one from; hk has no other clock, so it tries again
/// (a round is 120 ms at most), then stops.
const ROUNDS: u32 = 16;

/// Measure the TSC against the PIT (Linux native_calibrate_cpu_early)
fn calibrate() -> u64 {
    for _ in 0..ROUNDS {
        match super::pit::calibrate(read_tsc) {
            Some(hz) if hz != 0 => return hz,
            _ => printkln!("TSC: PIT calibration disturbed, trying again"),
        }
    }
    panic!("TSC: no undisturbed calibration against the PIT");
}

/// `ms` milliseconds in TSC cycles (at most `u64::MAX`)
fn cycles(ms: u32, hz: u64) -> u64 {
    u64::try_from(u128::from(ms) * u128::from(hz) / 1000).unwrap_or(u64::MAX)
}

/// A span of time from a start, measured on the TSC as cycles gone by
/// (Linux delay_tsc's bclock and cycles): the count may wrap, a
/// difference of two reads does not
pub struct Span {
    start: u64,
    cycles: u64,
}

impl Span {
    /// `ms` milliseconds from now
    pub fn ms(ms: u32) -> Self {
        Self {
            start: read_tsc(),
            cycles: cycles(ms, hz()),
        }
    }

    /// Is the span over at TSC value `now`
    fn over_at(&self, now: u64) -> bool {
        now.wrapping_sub(self.start) >= self.cycles
    }

    /// Is the span over
    pub fn over(&self) -> bool {
        self.over_at(read_tsc())
    }
}

/// Busy-wait `ms` milliseconds on the TSC (Linux delay_tsc)
pub fn delay_ms(ms: u32) {
    let span = Span::ms(ms);
    while !span.over() {
        core::hint::spin_loop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn span_survives_a_wrapping_count() {
        let s = Span {
            start: u64::MAX - 5,
            cycles: 100,
        };
        assert!(!s.over_at(u64::MAX));
        // Wrapped: 6 cycles to 0, then 93 more
        assert!(!s.over_at(93));
        assert!(s.over_at(94));
    }

    #[test]
    fn long_wait_does_not_overflow() {
        assert_eq!(cycles(10, 3_000_000_000), 30_000_000);
        // 49 days at 5 GHz is more than 64 bits of cycles
        assert_eq!(cycles(u32::MAX, 5_000_000_000_000), u64::MAX);
        assert_eq!(cycles(0, 3_000_000_000), 0);
    }
}
