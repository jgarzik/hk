//! AArch64 power management
//!
//! Provides shutdown, reboot, and halt functionality for aarch64.
//! Uses PSCI (Power State Coordination Interface) for power control.

/// PSCI function IDs (SMCCC compliant)
pub mod psci {
    /// PSCI version
    pub const PSCI_VERSION: u32 = 0x84000000;
    /// CPU_ON (64-bit)
    pub const CPU_ON_64: u32 = 0xC4000003;
    /// System off
    pub const SYSTEM_OFF: u32 = 0x84000008;
    /// System reset
    pub const SYSTEM_RESET: u32 = 0x84000009;

    /// PSCI return codes
    pub const SUCCESS: i64 = 0;
    pub const ALREADY_ON: i64 = -4;
}

/// Query PSCI version to test if PSCI is working
pub fn psci_version() -> u32 {
    let result: u32;
    // SAFETY: SMCCC `PSCI_VERSION` via `hvc #0` is a read-only firmware query;
    // clobbered registers x0-x3 are declared.
    unsafe {
        core::arch::asm!(
            "mov x0, {func}",
            "hvc #0",
            func = in(reg) u64::from(psci::PSCI_VERSION),
            lateout("x0") result,
            out("x1") _,
            out("x2") _,
            out("x3") _,
        );
    }
    result
}

/// Call PSCI CPU_ON to start a secondary CPU
///
/// # Arguments
/// * `target_mpidr` - MPIDR affinity fields of the target CPU (all of them)
/// * `entry_point` - Physical address where the CPU should start execution
/// * `context_id` - Value passed to the CPU in x0 register
///
/// # Returns
/// PSCI return code (0 = success)
///
/// # Safety
/// `entry_point` is the physical address of code that can start a CPU
/// with the MMU off, and `context_id` what that code expects in x0.
pub unsafe fn psci_cpu_on(target_mpidr: u64, entry_point: u64, context_id: u64) -> i64 {
    let result: i64;
    // SAFETY: caller guarantees `entry_point` and `context_id` are valid for
    // starting `target_mpidr` with MMU off via SMCCC `CPU_ON_64`.
    unsafe {
        core::arch::asm!(
            "mov x0, {func}",
            "mov x1, {mpidr}",
            "mov x2, {entry}",
            "mov x3, {ctx}",
            "hvc #0",
            func = in(reg) u64::from(psci::CPU_ON_64),
            mpidr = in(reg) target_mpidr,
            entry = in(reg) entry_point,
            ctx = in(reg) context_id,
            lateout("x0") result,
            out("x1") _,
            out("x2") _,
            out("x3") _,
        );
    }
    result
}

/// Shutdown the system using PSCI
pub fn shutdown() -> ! {
    crate::printkln!("System shutdown via PSCI");
    // SAFETY: SMCCC `SYSTEM_OFF` requests immediate firmware power-off.
    unsafe {
        core::arch::asm!(
            "mov x0, {func}",
            "hvc #0",
            func = in(reg) u64::from(psci::SYSTEM_OFF),
            options(nostack, nomem)
        );
    }
    // If PSCI fails, loop forever
    loop {
        // SAFETY: `wfi` halts the CPU while waiting for power-off.
        unsafe {
            core::arch::asm!("wfi");
        }
    }
}

/// Reboot the system using PSCI
pub fn reboot() -> ! {
    crate::printkln!("System reboot via PSCI");
    // SAFETY: SMCCC `SYSTEM_RESET` requests immediate firmware reboot.
    unsafe {
        core::arch::asm!(
            "mov x0, {func}",
            "hvc #0",
            func = in(reg) u64::from(psci::SYSTEM_RESET),
            options(nostack, nomem)
        );
    }
    // If PSCI fails, loop forever
    loop {
        // SAFETY: `wfi` halts the CPU while waiting for reset.
        unsafe {
            core::arch::asm!("wfi");
        }
    }
}

/// Halt the CPU
pub fn halt() -> ! {
    crate::printkln!("System halt");
    loop {
        // SAFETY: `wfi` halts the CPU permanently.
        unsafe {
            core::arch::asm!("wfi");
        }
    }
}
