//! TSC (Time Stamp Counter) clocksource
//!
//! The TSC is a 64-bit register present in all x86-64 processors that counts
//! CPU cycles. On modern processors with invariant TSC, it runs at a constant
//! rate regardless of CPU frequency changes, making it ideal for timekeeping.

use crate::printkln;

/// Return the calibrated TSC frequency in Hz.
pub fn clock_freq() -> u64 {
    hz()
}

/// Read the current TSC value using `rdtscp`, which is architecturally
/// ordered with respect to prior loads on both Intel and pre-Zen3 AMD CPUs
/// (`cpu::check_cpu_features` mandates `RDTSCP` at boot).
#[inline]
pub fn read_tsc() -> u64 {
    let low: u32;
    let high: u32;
    // SAFETY: `rdtscp` is verified present in `cpu::check_cpu_features` and
    // reads the timestamp counter (and `IA32_TSC_AUX` into ecx) with no
    // memory side effects.
    unsafe {
        ::core::arch::asm!(
            "rdtscp",
            out("eax") low,
            out("edx") high,
            out("ecx") _,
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

/// CPUID.1:ECX bit 31: running under a hypervisor.
const CPUID_1_ECX_HYPERVISOR: u32 = 1 << 31;
/// Hypervisor CPUID base range and timing leaf offset (VMware/KVM 0x4000_0010).
const HYPERVISOR_BASE_START: u32 = 0x4000_0000;
const HYPERVISOR_BASE_END: u32 = 0x4001_0000;
const HYPERVISOR_BASE_STEP: usize = 0x100;
const HYPERVISOR_TIMING_OFFSET: u32 = 0x10;
const KVM_SIGNATURE: [u8; 12] = *b"KVMKVMKVM\0\0\0";
const VMWARE_SIGNATURE: [u8; 12] = *b"VMwareVMware";
/// KVM CPUID feature flags (leaf `kvm_base + 1`, EAX) and pvclock MSRs.
const KVM_FEATURE_CLOCKSOURCE: u32 = 1 << 0;
const KVM_FEATURE_CLOCKSOURCE2: u32 = 1 << 3;
const MSR_KVM_SYSTEM_TIME: u32 = 0x12;
const MSR_KVM_SYSTEM_TIME_NEW: u32 = 0x4b56_4d01;

/// KVM `pvclock_vcpu_time_info` ABI (Linux `arch/x86/include/asm/pvclock-abi.h`).
#[repr(C)]
struct PvclockVcpuTimeInfo {
    version: u32,
    pad0: u32,
    tsc_timestamp: u64,
    system_time: u64,
    tsc_to_system_mul: u32,
    tsc_shift: i8,
    flags: u8,
    pad: [u8; 2],
}

/// Source that provided the calibrated TSC frequency.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CalibSource {
    HypervisorCpuid,
    KvmPvclock,
    CpuidCrystal,
    Pit,
    CpuidBaseFreq,
}

impl CalibSource {
    fn label(self) -> &'static str {
        match self {
            Self::HypervisorCpuid => "hypervisor CPUID",
            Self::KvmPvclock => "KVM pvclock",
            Self::CpuidCrystal => "CPUID 0x15",
            Self::Pit => "PIT",
            Self::CpuidBaseFreq => "CPUID 0x16",
        }
    }
}

/// Decode a 12-byte hypervisor vendor signature from CPUID `(ebx, ecx, edx)`.
fn cpuid_sig(b: u32, c: u32, d: u32) -> [u8; 12] {
    let mut sig = [0u8; 12];
    sig[0..4].copy_from_slice(&b.to_le_bytes());
    sig[4..8].copy_from_slice(&c.to_le_bytes());
    sig[8..12].copy_from_slice(&d.to_le_bytes());
    sig
}

/// Query TSC frequency (Hz) from KVM/VMware generic timing leaf `base + 0x10`
/// (EAX = TSC frequency in kHz). Avoids slow/jittery PIT port I/O VMEXITs
/// under KVM and nested virtualization (Linux `kvm_get_tsc_khz` / VMware leaf).
fn hypervisor_tsc_hz_with(cpuid_fn: &impl Fn(u32, u32) -> (u32, u32, u32, u32)) -> Option<u64> {
    if cpuid_fn(1, 0).2 & CPUID_1_ECX_HYPERVISOR == 0 {
        return None;
    }
    for base in (HYPERVISOR_BASE_START..HYPERVISOR_BASE_END).step_by(HYPERVISOR_BASE_STEP) {
        let (max_leaf, b, c, d) = cpuid_fn(base, 0);
        let sig = cpuid_sig(b, c, d);
        if sig != KVM_SIGNATURE && sig != VMWARE_SIGNATURE {
            continue;
        }
        let timing_leaf = base + HYPERVISOR_TIMING_OFFSET;
        if max_leaf >= timing_leaf {
            let (tsc_khz, _, _, _) = cpuid_fn(timing_leaf, 0);
            if tsc_khz != 0 {
                return Some(u64::from(tsc_khz) * 1_000);
            }
        }
    }
    None
}

/// Return the KVM pvclock MSR (`MSR_KVM_SYSTEM_TIME_NEW` preferred) if KVM
/// advertises a paravirtualized clocksource in `kvm_base + 1`.
fn kvm_pvclock_msr_with(cpuid_fn: &impl Fn(u32, u32) -> (u32, u32, u32, u32)) -> Option<u32> {
    if cpuid_fn(1, 0).2 & CPUID_1_ECX_HYPERVISOR == 0 {
        return None;
    }
    for base in (HYPERVISOR_BASE_START..HYPERVISOR_BASE_END).step_by(HYPERVISOR_BASE_STEP) {
        let (max_leaf, b, c, d) = cpuid_fn(base, 0);
        if cpuid_sig(b, c, d) != KVM_SIGNATURE {
            continue;
        }
        if max_leaf != 0 && max_leaf < base + 1 {
            continue;
        }
        let features = cpuid_fn(base + 1, 0).0;
        if features & KVM_FEATURE_CLOCKSOURCE2 != 0 {
            return Some(MSR_KVM_SYSTEM_TIME_NEW);
        }
        if features & KVM_FEATURE_CLOCKSOURCE != 0 {
            return Some(MSR_KVM_SYSTEM_TIME);
        }
    }
    None
}

/// Convert KVM `pvclock_vcpu_time_info` scaling fields `(tsc_to_system_mul,
/// tsc_shift)` into TSC frequency in Hz (Linux `pvclock_tsc_khz` at 1 Hz
/// resolution).
fn pvclock_tsc_hz(mul: u32, shift: i8) -> Option<u64> {
    let abs_shift = u32::from(shift.unsigned_abs());
    if mul == 0 || abs_shift >= 64 {
        return None;
    }
    let base = (1_000_000_000u128 << 32) / u128::from(mul);
    let hz = if shift < 0 {
        base.checked_mul(1u128 << abs_shift)?
    } else {
        base >> abs_shift
    };
    u64::try_from(hz).ok().filter(|&v| v != 0)
}

/// Sample TSC frequency (Hz) from KVM pvclock `msr` using a temporary zeroed
/// page, then disable `msr` before freeing the page.
fn read_kvm_pvclock(msr: u32) -> Option<u64> {
    let frame = crate::FRAME_ALLOCATOR.alloc_zeroed_frame()?;
    let phys = frame.phys().as_u64();
    let ptr = super::paging::phys_to_virt(phys).cast::<PvclockVcpuTimeInfo>();

    // SAFETY: `msr` was advertised by KVM CPUID (`KVM_FEATURE_CLOCKSOURCE2` or
    // `KVM_FEATURE_CLOCKSOURCE`), `phys` is a uniquely owned 4 KiB RAM frame,
    // and bit 0 enables KVM's one-shot write to that page on vmentry.
    unsafe { super::msr::wrmsr(msr, phys | 1) };

    let mut hz = None;
    for _ in 0..64 {
        // SAFETY: `ptr` points to our uniquely owned direct-mapped 4 KiB frame
        // while KVM populates the 32-byte `PvclockVcpuTimeInfo` structure.
        let (v1, mul, shift, v2) = unsafe {
            let v1 = core::ptr::read_volatile(&raw const (*ptr).version);
            core::sync::atomic::fence(core::sync::atomic::Ordering::Acquire);
            if v1 == 0 || (v1 & 1) != 0 {
                core::hint::spin_loop();
                continue;
            }
            let mul = core::ptr::read_volatile(&raw const (*ptr).tsc_to_system_mul);
            let shift = core::ptr::read_volatile(&raw const (*ptr).tsc_shift);
            core::sync::atomic::fence(core::sync::atomic::Ordering::Acquire);
            let v2 = core::ptr::read_volatile(&raw const (*ptr).version);
            (v1, mul, shift, v2)
        };
        if v1 == v2 {
            hz = pvclock_tsc_hz(mul, shift);
            break;
        }
    }

    // SAFETY: `msr` was enabled above; writing 0 disables pvclock updates
    // before `frame` is dropped and returned to `FRAME_ALLOCATOR`.
    unsafe { super::msr::wrmsr(msr, 0) };
    drop(frame);
    hz
}

/// Query TSC frequency (Hz) from architectural CPUID leaf 0x15
/// (TSC / Core Crystal Clock Information: `crystal_hz * numer / denom`).
fn cpuid_crystal_tsc_hz_with(cpuid_fn: &impl Fn(u32, u32) -> (u32, u32, u32, u32)) -> Option<u64> {
    if cpuid_fn(0, 0).0 < 0x15 {
        return None;
    }
    let (denom, numer, crystal_hz, _) = cpuid_fn(0x15, 0);
    if denom == 0 || numer == 0 || crystal_hz == 0 {
        return None;
    }
    let hz = u128::from(crystal_hz) * u128::from(numer) / u128::from(denom);
    u64::try_from(hz).ok().filter(|&v| v != 0)
}

/// Query nominal processor base frequency (Hz) from CPUID leaf 0x16 as a
/// last-resort fallback when PIT calibration is disturbed on every round.
fn cpuid_base_freq_hz_with(cpuid_fn: &impl Fn(u32, u32) -> (u32, u32, u32, u32)) -> Option<u64> {
    if cpuid_fn(0, 0).0 < 0x16 {
        return None;
    }
    let mhz = u64::from(cpuid_fn(0x16, 0).0 & 0xFFFF);
    (mhz != 0).then_some(mhz * 1_000_000)
}

/// Calibrate TSC frequency using injected CPUID, KVM pvclock, and PIT probes.
fn calibrate_with(
    cpuid_fn: impl Fn(u32, u32) -> (u32, u32, u32, u32),
    kvm_pvclock_fn: impl Fn(u32) -> Option<u64>,
    pit_fn: impl Fn() -> Option<u64>,
) -> Option<(u64, CalibSource)> {
    if let Some(hz) = hypervisor_tsc_hz_with(&cpuid_fn) {
        return Some((hz, CalibSource::HypervisorCpuid));
    }
    if let Some(hz) = kvm_pvclock_msr_with(&cpuid_fn).and_then(&kvm_pvclock_fn) {
        return Some((hz, CalibSource::KvmPvclock));
    }
    if let Some(hz) = cpuid_crystal_tsc_hz_with(&cpuid_fn) {
        return Some((hz, CalibSource::CpuidCrystal));
    }
    for _ in 0..ROUNDS {
        match pit_fn() {
            Some(hz) if hz != 0 => return Some((hz, CalibSource::Pit)),
            _ => printkln!("TSC: PIT calibration disturbed, trying again"),
        }
    }
    cpuid_base_freq_hz_with(&cpuid_fn).map(|hz| (hz, CalibSource::CpuidBaseFreq))
}

/// Measure the TSC frequency (CPUID/pvclock timing first, then PIT fallback).
fn calibrate() -> u64 {
    if !has_invariant_tsc() {
        printkln!("TSC: Warning - invariant TSC not detected, clock may drift");
    }
    let Some((hz, src)) = calibrate_with(super::msr::cpuid, read_kvm_pvclock, || {
        super::pit::calibrate(read_tsc)
    }) else {
        panic!("TSC: unable to calibrate frequency against CPUID or PIT");
    };
    printkln!("TSC: {} MHz ({})", hz / 1_000_000, src.label());
    hz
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

    fn sig_words(sig: &[u8; 12]) -> (u32, u32, u32) {
        (
            u32::from_le_bytes([sig[0], sig[1], sig[2], sig[3]]),
            u32::from_le_bytes([sig[4], sig[5], sig[6], sig[7]]),
            u32::from_le_bytes([sig[8], sig[9], sig[10], sig[11]]),
        )
    }

    #[test]
    fn kvm_cpuid_timing_leaf_avoids_disturbed_pit() {
        let (b, c, d) = sig_words(b"KVMKVMKVM\0\0\0");
        let cpuid = |leaf: u32, _sub: u32| match leaf {
            1 => (0, 0, 1 << 31, 0),
            0x4000_0000 => (0x4000_0010, b, c, d),
            0x4000_0010 => (2_593_906, 1_000_000, 0, 0),
            _ => (0, 0, 0, 0),
        };
        assert_eq!(
            calibrate_with(cpuid, |_| None, || None),
            Some((2_593_906_000, CalibSource::HypervisorCpuid))
        );
    }

    #[test]
    fn kvm_pvclock_calibrates_without_invtsc_or_pit() {
        let (b, c, d) = sig_words(b"KVMKVMKVM\0\0\0");
        let cpuid = |leaf: u32, _sub: u32| match leaf {
            1 => (0, 0, 1 << 31, 0),
            0x4000_0000 => (0x4000_0001, b, c, d),
            0x4000_0001 => (KVM_FEATURE_CLOCKSOURCE2, 0, 0, 0),
            _ => (0, 0, 0, 0),
        };
        assert_eq!(
            calibrate_with(
                cpuid,
                |msr| {
                    assert_eq!(msr, MSR_KVM_SYSTEM_TIME_NEW);
                    pvclock_tsc_hz(2_330_421_755, -1)
                },
                || None,
            ),
            Some((3_686_000_000, CalibSource::KvmPvclock))
        );
        assert_eq!(pvclock_tsc_hz(2_147_483_648, 2), Some(500_000_000));
        assert_eq!(pvclock_tsc_hz(0, 0), None);
        assert_eq!(pvclock_tsc_hz(1_000, -64), None);
    }

    #[test]
    fn shifted_kvm_base_timing_leaf_works() {
        let (hb, hc, hd) = sig_words(b"Microsoft Hv");
        let (kb, kc, kd) = sig_words(b"KVMKVMKVM\0\0\0");
        let cpuid = |leaf: u32, _sub: u32| match leaf {
            1 => (0, 0, 1 << 31, 0),
            0x4000_0000 => (0x4000_000b, hb, hc, hd),
            0x4000_0100 => (0x4000_0110, kb, kc, kd),
            0x4000_0110 => (3_200_000, 1_000_000, 0, 0),
            _ => (0, 0, 0, 0),
        };
        assert_eq!(
            calibrate_with(cpuid, |_| None, || None),
            Some((3_200_000_000, CalibSource::HypervisorCpuid))
        );
    }

    #[test]
    fn cpuid_leaf_15_calibrates_without_pit() {
        let cpuid = |leaf: u32, _sub: u32| match leaf {
            0 => (0x16, 0, 0, 0),
            0x15 => (2, 240, 24_000_000, 0),
            _ => (0, 0, 0, 0),
        };
        assert_eq!(
            calibrate_with(cpuid, |_| None, || None),
            Some((2_880_000_000, CalibSource::CpuidCrystal))
        );
    }

    #[test]
    fn tcg_falls_through_to_pit_and_leaf_16_fallback() {
        let (tb, tc, td) = sig_words(b"TCGTCGTCGTCG");
        let cpuid = |leaf: u32, _sub: u32| match leaf {
            0 => (0x16, 0, 0, 0),
            1 => (0, 0, 1 << 31, 0),
            0x16 => (2400, 0, 0, 0),
            0x4000_0000 => (0x4000_0010, tb, tc, td),
            0x4000_0010 => (9_999_999, 0, 0, 0),
            _ => (0, 0, 0, 0),
        };
        assert_eq!(
            calibrate_with(cpuid, |_| None, || Some(1_500_000_000)),
            Some((1_500_000_000, CalibSource::Pit))
        );
        assert_eq!(
            calibrate_with(cpuid, |_| None, || None),
            Some((2_400_000_000, CalibSource::CpuidBaseFreq))
        );
    }
}
