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

/// PSCI conduit method selected from the device tree `/psci` node's
/// `method` property (Linux `psci_dt_init` / `get_set_conduit_method`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PsciConduit {
    Hvc,
    Smc,
}

static PSCI_CONDUIT: crate::sync::BootOnce<PsciConduit> = crate::sync::BootOnce::new();

/// Initialize the PSCI conduit (`smc` vs `hvc`) from the boot DTB.
pub fn init() {
    let conduit = if super::dtb::psci_method_is_smc() {
        PsciConduit::Smc
    } else {
        PsciConduit::Hvc
    };
    PSCI_CONDUIT.set(conduit);
    crate::printkln!("PSCI: conduit {:?}", conduit);
}

/// Call PSCI function `func` through the DTB-selected conduit (`hvc #0` or
/// `smc #0`, Linux `__invoke_psci_fn_{hvc,smc}`): its result, x0.
///
/// # Safety
/// `func` with `a1`-`a3` is a PSCI call the caller may make: whatever it
/// starts, stops or resets is the caller's to answer for.
unsafe fn psci_call(func: u32, a1: u64, a2: u64, a3: u64) -> u64 {
    let conduit = PSCI_CONDUIT.get().copied().unwrap_or(PsciConduit::Hvc);
    let result: u64;
    match conduit {
        PsciConduit::Hvc => {
            // SAFETY: SMCCC HVC call with arguments in x0-x3 and all
            // caller-saved registers declared; caller vouches for the call.
            unsafe {
                core::arch::asm!(
                    "hvc #0",
                    inout("x0") u64::from(func) => result,
                    inout("x1") a1 => _,
                    inout("x2") a2 => _,
                    inout("x3") a3 => _,
                    lateout("x4") _,
                    lateout("x5") _,
                    lateout("x6") _,
                    lateout("x7") _,
                    lateout("x8") _,
                    lateout("x9") _,
                    lateout("x10") _,
                    lateout("x11") _,
                    lateout("x12") _,
                    lateout("x13") _,
                    lateout("x14") _,
                    lateout("x15") _,
                    lateout("x16") _,
                    lateout("x17") _,
                    options(nostack),
                );
            }
        }
        PsciConduit::Smc => {
            // SAFETY: SMCCC SMC call with arguments in x0-x3 and all
            // caller-saved registers declared; caller vouches for the call.
            unsafe {
                core::arch::asm!(
                    "smc #0",
                    inout("x0") u64::from(func) => result,
                    inout("x1") a1 => _,
                    inout("x2") a2 => _,
                    inout("x3") a3 => _,
                    lateout("x4") _,
                    lateout("x5") _,
                    lateout("x6") _,
                    lateout("x7") _,
                    lateout("x8") _,
                    lateout("x9") _,
                    lateout("x10") _,
                    lateout("x11") _,
                    lateout("x12") _,
                    lateout("x13") _,
                    lateout("x14") _,
                    lateout("x15") _,
                    lateout("x16") _,
                    lateout("x17") _,
                    options(nostack),
                );
            }
        }
    }
    result
}

/// Query PSCI version to test if PSCI is working
pub fn psci_version() -> u32 {
    // SAFETY: PSCI_VERSION is a query: it changes nothing
    unsafe { psci_call(psci::PSCI_VERSION, 0, 0, 0) as u32 }
}

/// Call PSCI CPU_ON to start the secondary CPU whose MPIDR affinity
/// fields (all of them) are `target_mpidr`. Returns the PSCI return
/// code (0: success).
///
/// # Safety
/// `entry_point` is the physical address of code that can start a CPU
/// with the MMU off, and `context_id` what that code expects in x0.
pub unsafe fn psci_cpu_on(target_mpidr: u64, entry_point: u64, context_id: u64) -> i64 {
    // SAFETY: the caller's contract is CPU_ON's
    unsafe { psci_call(psci::CPU_ON_64, target_mpidr, entry_point, context_id) }.cast_signed()
}

/// Mask all interrupts and wait for firmware to act on a power call that returned
fn park() -> ! {
    // SAFETY: masking all DAIF interrupts before halting prevents further IRQs
    // from firing after shutdown/reboot/halt.
    unsafe {
        core::arch::asm!(
            "msr daifset, #0xf",
            options(nomem, nostack, preserves_flags)
        );
    }
    loop {
        // SAFETY: `wfi` idles the CPU until an interrupt
        unsafe {
            core::arch::asm!("wfi", options(nomem, nostack, preserves_flags));
        }
    }
}

/// Shutdown the system using PSCI
pub fn shutdown() -> ! {
    crate::printkln!("System shutdown via PSCI");
    // SAFETY: SYSTEM_OFF powers the machine off: the caller of a
    // diverging shutdown asked for exactly that
    unsafe { psci_call(psci::SYSTEM_OFF, 0, 0, 0) };
    park()
}

/// Reboot the system using PSCI
pub fn reboot() -> ! {
    crate::printkln!("System reboot via PSCI");
    // SAFETY: SYSTEM_RESET resets the machine: the caller of a
    // diverging reboot asked for exactly that
    unsafe { psci_call(psci::SYSTEM_RESET, 0, 0, 0) };
    park()
}

/// Halt the CPU
pub fn halt() -> ! {
    crate::printkln!("System halt");
    park()
}
