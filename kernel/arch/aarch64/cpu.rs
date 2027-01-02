//! AArch64 CPU setup: FP/SIMD access and PAN, the CPU's hardware id,
//! interrupt masking and idle

use core::arch::asm;

use crate::arch::HwCpuId;

/// The affinity fields of MPIDR_EL1 (Aff3, Aff2..Aff0), as DT cpu `reg`
/// holds them (Linux MPIDR_HWID_BITMASK)
pub const MPIDR_HWID_BITMASK: HwCpuId = 0xff_00ff_ffff;

/// The CPU's identification, MIDR_EL1
pub fn read_midr() -> u64 {
    let midr: u64;
    // SAFETY: reads an ID register
    unsafe { core::arch::asm!("mrs {}, midr_el1", out(reg) midr, options(nomem, nostack)) };
    midr
}

/// Read MPIDR_EL1 (Multiprocessor Affinity Register)
///
/// Returns the CPU's affinity values used to identify it in SMP systems.
fn read_mpidr() -> u64 {
    let mpidr: u64;
    // SAFETY: reading `mpidr_el1` is always valid at EL1.
    unsafe {
        asm!("mrs {}, mpidr_el1", out(reg) mpidr);
    }
    mpidr
}

/// The calling CPU's hardware id: every affinity field of its MPIDR
/// (Linux read_cpuid_mpidr() & MPIDR_HWID_BITMASK)
pub fn hw_id() -> HwCpuId {
    read_mpidr() & MPIDR_HWID_BITMASK
}

/// SCTLR_EL1 as boot.S loads it on every CPU (its SCTLR_EL1_ON)
const SCTLR_EL1_ON: u64 = 0x34D0_D81D;
/// SCTLR_EL1.SPAN: exceptions leave PSTATE.PAN alone; clear where the
/// kernel uses PAN
const SCTLR_SPAN: u64 = 1 << 23;
/// TCR_EL1.HA: the CPU sets the Access flag of an old page itself; set by
/// boot.S on each CPU that can
const TCR_HA: u64 = 1 << 39;

/// Registers that decide how this CPU translates, caches and checks
/// memory (see `CpuOps::control_state`)
pub fn control_state() -> [u64; 4] {
    let (sctlr, tcr, mair, cpacr, mmfr1): (u64, u64, u64, u64, u64);
    // SAFETY: reads EL1 control registers, no side effects
    unsafe {
        asm!(
            "mrs {}, sctlr_el1",
            "mrs {}, tcr_el1",
            "mrs {}, mair_el1",
            "mrs {}, cpacr_el1",
            "mrs {}, id_aa64mmfr1_el1",
            out(reg) sctlr,
            out(reg) tcr,
            out(reg) mair,
            out(reg) cpacr,
            out(reg) mmfr1,
            options(nomem, nostack, preserves_flags)
        );
    }
    let span = if super::uaccess::pan_enabled() {
        0
    } else {
        SCTLR_SPAN
    };
    let want = SCTLR_EL1_ON & !SCTLR_SPAN | span;
    // ID_AA64MMFR1_EL1.HAFDBS, which CPUs of one machine may differ in
    let ha = if mmfr1 & 0xf != 0 { TCR_HA } else { 0 };
    let odd = (sctlr ^ want) | ((tcr & TCR_HA) ^ ha);
    [odd, tcr & !TCR_HA, mair, cpacr]
}

/// The boot CPU's features: FP/SIMD access and PAN. Called from
/// `early_init` on the boot page tables, at EL1 (an entry at EL2 is not
/// handled: BUGS.md).
pub fn init() {
    // Enable floating point and SIMD (NEON)
    // CPACR_EL1.FPEN = 0b11 (bits [21:20])
    // SAFETY: kernel runs at EL1 during early CPU init; enabling FPEN unlocks
    // FP/SIMD access and `isb` synchronizes the register write.
    unsafe {
        let mut cpacr: u64;
        asm!("mrs {}, cpacr_el1", out(reg) cpacr);
        cpacr |= 0x3 << 20; // FPEN = full access
        asm!("msr cpacr_el1, {}", in(reg) cpacr);
        asm!("isb");
    }

    // Privileged Access Never (ARMv8.1+), if implemented
    super::uaccess::pan_init_cpu(true);
    if super::uaccess::pan_enabled() {
        crate::printkln!("CPU: PAN (Privileged Access Never) enabled");
    }
}

/// Halt the CPU until an interrupt arrives
#[inline]
pub fn halt() {
    // SAFETY: `wfi` halts the core until an interrupt arrives.
    unsafe {
        asm!("wfi", options(nostack));
    }
}

/// Enable interrupts (clear DAIF.I bit)
#[inline]
pub fn enable_interrupts() {
    // SAFETY: clearing `DAIF.I` enables IRQs at EL1; no `nomem` acts as a
    // compiler barrier.
    unsafe {
        asm!("msr daifclr, #2", options(nostack));
    }
}

/// Disable interrupts (set DAIF.I bit)
#[inline]
pub fn disable_interrupts() {
    // SAFETY: setting `DAIF.I` masks IRQs at EL1; no `nomem` acts as a
    // compiler barrier.
    unsafe {
        asm!("msr daifset, #2", options(nostack));
    }
}

/// ELF auxv AT_HWCAP (Linux arch/arm64/include/uapi/asm/hwcap.h): FP and
/// ASIMD (always present here), plus the ID_AA64ISAR0_EL1 crypto, CRC32
/// and LSE atomics features. HWCAP_CPUID is not reported: EL0 reads of
/// ID registers are not emulated.
pub fn elf_hwcap() -> u64 {
    const FP: u64 = 1 << 0;
    const ASIMD: u64 = 1 << 1;
    const AES: u64 = 1 << 3;
    const PMULL: u64 = 1 << 4;
    const SHA1: u64 = 1 << 5;
    const SHA2: u64 = 1 << 6;
    const CRC32: u64 = 1 << 7;
    const ATOMICS: u64 = 1 << 8;
    let isar0: u64;
    // SAFETY: reading `id_aa64isar0_el1` is a pure feature-register read at EL1.
    unsafe {
        core::arch::asm!("mrs {}, id_aa64isar0_el1", out(reg) isar0, options(nomem, nostack))
    };
    let field = |shift: u32| (isar0 >> shift) & 0xf;
    let mut hwcap = FP | ASIMD;
    for (on, bit) in [
        (field(4) >= 1, AES),
        (field(4) >= 2, PMULL),
        (field(8) >= 1, SHA1),
        (field(12) >= 1, SHA2),
        (field(16) >= 1, CRC32),
        (field(20) >= 2, ATOMICS),
    ] {
        if on {
            hwcap |= bit;
        }
    }
    hwcap
}

/// ELF auxv AT_PLATFORM string
pub const ELF_PLATFORM: &[u8] = b"aarch64";

/// ELF auxv AT_HWCAP2 (Linux arch/arm64/include/uapi/asm/hwcap.h): the
/// ID-register features usable at EL0 without kernel support; ones that
/// need it (SVE, BTI, MTE, SME) are not reported
pub fn elf_hwcap2() -> u64 {
    const DCPODP: u64 = 1 << 0;
    const FLAGM2: u64 = 1 << 7;
    const FRINT: u64 = 1 << 8;
    const I8MM: u64 = 1 << 13;
    const BF16: u64 = 1 << 14;
    const DGH: u64 = 1 << 15;
    const RNG: u64 = 1 << 16;
    let (isar0, isar1): (u64, u64);
    // SAFETY: ID register reads
    unsafe {
        core::arch::asm!("mrs {}, id_aa64isar0_el1", out(reg) isar0, options(nomem, nostack));
        core::arch::asm!("mrs {}, id_aa64isar1_el1", out(reg) isar1, options(nomem, nostack));
    }
    let f = |r: u64, shift: u32| (r >> shift) & 0xf;
    let mut hwcap2 = 0;
    for (on, bit) in [
        (f(isar1, 0) >= 2, DCPODP),
        (f(isar0, 52) >= 2, FLAGM2),
        (f(isar1, 32) >= 1, FRINT),
        (f(isar1, 52) >= 1, I8MM),
        (f(isar1, 44) >= 1, BF16),
        (f(isar1, 48) >= 1, DGH),
        (f(isar0, 60) >= 1, RNG),
    ] {
        if on {
            hwcap2 |= bit;
        }
    }
    hwcap2
}

/// ELF auxv AT_MINSIGSTKSZ (Linux signal_minsigstksz): the signal frame
/// plus the frame record above it, 16-byte aligned
pub fn min_sigstksz() -> u64 {
    let size = super::signal::signal_frame_size() + 16 + 16;
    (size as u64 + 15) & !15
}

/// A hardware random seed (Linux arch_get_random_seed_longs): RNDRRS,
/// reseeded from the true source, when ID_AA64ISAR0_EL1.RNDR says it
/// exists; it reports failure in PSTATE.Z
pub fn arch_random_seed() -> Option<u64> {
    let isar0: u64;
    // SAFETY: an ID register read
    unsafe {
        core::arch::asm!("mrs {}, id_aa64isar0_el1", out(reg) isar0, options(nomem, nostack))
    };
    if (isar0 >> 60) & 0xf == 0 {
        return None;
    }
    for _ in 0..10 {
        let (v, fail): (u64, u64);
        // SAFETY: FEAT_RNG is present; s3_3_c2_c4_1 is RNDRRS
        unsafe {
            core::arch::asm!(
                "mrs {v}, s3_3_c2_c4_1",
                "cset {f}, eq",
                v = out(reg) v,
                f = out(reg) fail,
                options(nomem, nostack)
            )
        };
        if fail == 0 {
            return Some(v);
        }
    }
    None
}

/// A fast-changing counter to mix in as entropy (Linux
/// random_get_entropy: the virtual counter)
pub fn random_get_entropy() -> u64 {
    let c: u64;
    // SAFETY: CNTVCT_EL0 is readable at EL1
    unsafe { core::arch::asm!("mrs {}, cntvct_el0", out(reg) c, options(nomem, nostack)) };
    c
}
