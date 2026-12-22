//! x86-64 Syscall entry/exit and dispatch
//!
//! This module handles:
//! - Syscall instruction MSR configuration (`EFER.SCE`, `STAR`, `LSTAR`, `SFMASK`)
//! - x86-64 architecture-specific hardware/trap-frame syscalls (`rt_sigreturn`,
//!   `arch_prctl`, `iopl`, `ioperm`)
//! - Delegation of all other syscalls to the shared table in `crate::syscall`

use crate::util::error::SysRet;

use super::cpu::{KERNEL_CODE_SELECTOR, USER_DATA_SELECTOR};
use super::msr::{rdmsr, wrmsr};

/// rt_sigreturn() - return from signal handler (restores trap frame)
pub const SYS_RT_SIGRETURN: u64 = 15;
/// arch_prctl(code, addr) - x86-64 thread state (FS/GS base)
const SYS_ARCH_PRCTL: u64 = 158;
/// iopl(level) - x86-64 I/O privilege level (0-3)
const SYS_IOPL: u64 = 172;
/// ioperm(from, num, turn_on) - x86-64 I/O port permission bitmap
const SYS_IOPERM: u64 = 173;

/// Model Specific Registers for syscall
const MSR_EFER: u32 = 0xC000_0080; // Extended Feature Enable Register
const MSR_STAR: u32 = 0xC000_0081; // Segment selectors for syscall/sysret
const MSR_LSTAR: u32 = 0xC000_0082; // Target RIP for syscall (64-bit mode)
const MSR_SFMASK: u32 = 0xC000_0084; // RFLAGS mask for syscall

/// EFER.SCE - Syscall Enable bit
const EFER_SCE: u64 = 1 << 0;

/// RFLAGS bits to clear on syscall entry (Linux syscall_init): the
/// arithmetic flags, TF, IF (on again once the entry has saved the user
/// state), DF (string instructions run forward), IOPL, NT, RF, AC (SMAP
/// stays in force) and ID
const SYSCALL_FLAG_MASK: u64 = 0x25_7fd5;

/// Initialize syscall/sysret mechanism
pub fn init() {
    // Enable SYSCALL instruction by setting EFER.SCE
    // SAFETY: x86-64 supports `MSR_EFER`; setting `EFER_SCE` enables `syscall`/`sysret`.
    unsafe {
        let efer = rdmsr(MSR_EFER);
        wrmsr(MSR_EFER, efer | EFER_SCE);
    }

    // STAR: segment selectors for syscall/sysret
    // Bits 47:32 = kernel CS (for syscall)
    // Bits 63:48 = user CS - 16 (for sysret; CPU adds 16 for CS, 8 for SS)
    // sysret loads: CS = STAR[63:48] + 16, SS = STAR[63:48] + 8
    // So we put (USER_DATA_SELECTOR - 8) in bits 63:48
    let star =
        (u64::from(KERNEL_CODE_SELECTOR) << 32) | ((u64::from(USER_DATA_SELECTOR) - 8) << 48);

    // LSTAR: target RIP for syscall
    let lstar = super::entry::syscall_entry as *const () as u64;

    // SFMASK: flags to clear on syscall
    let sfmask = SYSCALL_FLAG_MASK;

    // SAFETY: `star`, `lstar`, and `sfmask` hold valid GDT selectors, the
    // kernel `syscall_entry` symbol, and architectural RFLAGS mask bits.
    unsafe {
        wrmsr(MSR_STAR, star);
        wrmsr(MSR_LSTAR, lstar);
        wrmsr(MSR_SFMASK, sfmask);
    }
}

/// Dispatch syscall `num` with the argument registers.
pub fn x86_64_syscall_dispatch(
    num: u64,
    arg0: u64,
    arg1: u64,
    arg2: u64,
    arg3: u64,
    arg4: u64,
    arg5: u64,
) -> u64 {
    let args = [arg0, arg1, arg2, arg3, arg4, arg5];
    match num {
        SYS_RT_SIGRETURN => super::signal::sys_rt_sigreturn().ret() as u64,
        SYS_ARCH_PRCTL => super::process::sys_arch_prctl(args[0] as i32, args[1]).ret() as u64,
        SYS_IOPL => super::process::sys_iopl(args[0] as u32).ret() as u64,
        SYS_IOPERM => super::process::sys_ioperm(args[0], args[1], args[2] as i32).ret() as u64,
        _ => match crate::syscall::sys_of_x86_64(num) {
            Some(s) => crate::syscall::dispatch(s, args),
            None => {
                crate::trace::compat::enosys(num);
                crate::util::error::KernelError::NotImplemented.sysret() as u64
            }
        },
    }
}
