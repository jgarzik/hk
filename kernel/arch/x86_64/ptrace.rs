//! x86-64 ptrace support
//!
//! This module provides x86-64 specific register structures and functions
//! for ptrace operations.

use crate::task::Task;
use crate::task::ptrace::with_stopped_regs;
use crate::util::error::{KernelError, KernelResult};

// User register structure (matches Linux struct user_regs_struct)

/// x86-64 user_regs_struct (matches Linux layout)
///
/// This is the structure returned by PTRACE_GETREGS and set by PTRACE_SETREGS.
/// The order matches Linux's struct user_regs_struct from sys/user.h.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct UserRegsStruct {
    pub r15: u64,
    pub r14: u64,
    pub r13: u64,
    pub r12: u64,
    pub rbp: u64,
    pub rbx: u64,
    pub r11: u64,
    pub r10: u64,
    pub r9: u64,
    pub r8: u64,
    pub rax: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rsi: u64,
    pub rdi: u64,
    /// Original RAX value (syscall number before execution)
    pub orig_rax: u64,
    pub rip: u64,
    pub cs: u64,
    pub eflags: u64,
    pub rsp: u64,
    pub ss: u64,
    pub fs_base: u64,
    pub gs_base: u64,
    pub ds: u64,
    pub es: u64,
    pub fs: u64,
    pub gs: u64,
}
crate::pod!(UserRegsStruct {
    r15,
    r14,
    r13,
    r12,
    rbp,
    rbx,
    r11,
    r10,
    r9,
    r8,
    rax,
    rcx,
    rdx,
    rsi,
    rdi,
    orig_rax,
    rip,
    cs,
    eflags,
    rsp,
    ss,
    fs_base,
    gs_base,
    ds,
    es,
    fs,
    gs
});

/// The register block PTRACE_GETREGS / PTRACE_SETREGS copy
pub type UserRegs = UserRegsStruct;

/// x86-64 `struct user_fpregs_struct` (512-byte FXSAVE image, Linux
/// `arch/x86/include/uapi/asm/user_64.h`), used by `PTRACE_GETFPREGS` /
/// `PTRACE_SETFPREGS` and `PTRACE_GETREGSET` / `PTRACE_SETREGSET` (`NT_PRFPREG`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct UserFpRegs {
    pub data: [u8; super::fpu::FXSAVE_SIZE],
}
crate::pod!(UserFpRegs { data });

const _: () = assert!(core::mem::size_of::<UserFpRegs>() == 512);

/// x86-64 supports legacy `PTRACE_GETFPREGS` / `PTRACE_SETFPREGS`.
pub const SUPPORTS_LEGACY_FPREGS: bool = true;

/// `NT_PRFPREG` regset word size (`sizeof(long)` on x86-64, Linux `REGSET_FP`).
pub const FPREG_ALIGN: u64 = core::mem::size_of::<u64>() as u64;

/// x86-64 `xfpregs_set` requires the full 512-byte FXSAVE image so `MXCSR` is
/// always validated.
pub const FPREG_SET_FULL_ONLY: bool = true;

/// Read the 512-byte FXSAVE legacy FP/SIMD state of stopped tracee `t`.
pub fn get_fp_regs(t: &Task) -> KernelResult<UserFpRegs> {
    with_stopped_regs(t, |_| {
        let mut out = [0u8; super::fpu::FXSAVE_SIZE];
        // SAFETY: `t` is frozen in ptrace stop off every CPU (`with_stopped_regs`
        // + `ThreadStruct` invariant).
        let src = unsafe { &(*t.thread.fpu_ptr()).0 };
        out.copy_from_slice(&src[..super::fpu::FXSAVE_SIZE]);
        UserFpRegs { data: out }
    })
}

/// Validate and write a 512-byte FXSAVE legacy FP/SIMD state into stopped
/// tracee `t` (rejecting reserved `MXCSR` bits with `EINVAL`).
pub fn set_fp_regs(t: &Task, regs: &UserFpRegs) -> KernelResult<()> {
    with_stopped_regs(t, |_| {
        // SAFETY: `t` is frozen in ptrace stop off every CPU (`with_stopped_regs`
        // + `ThreadStruct` invariant).
        let dst = unsafe { &mut *t.thread.fpu_ptr() };
        super::fpu::write_legacy_fp(dst, &regs.data)
    })?
}

/// Arch-specific `PTRACE_GETREGSET` / `PTRACE_SETREGSET` dispatch (none on x86-64).
pub fn regset_arch(
    _t: &Task,
    _set: bool,
    _kind: u64,
    _iov: &mut crate::fs::iov::IoVec,
) -> KernelResult<Option<()>> {
    Ok(None)
}

// Register access functions

/// All general-purpose registers of tracee `t`, from its pt_regs, held
/// in its ptrace stop ([`with_stopped_regs`]; ESRCH otherwise)
pub fn get_user_regs(t: &Task) -> KernelResult<UserRegsStruct> {
    with_stopped_regs(t, |tf| UserRegsStruct {
        r15: tf.r15,
        r14: tf.r14,
        r13: tf.r13,
        r12: tf.r12,
        rbp: tf.rbp,
        rbx: tf.rbx,
        r11: tf.r11,
        r10: tf.r10,
        r9: tf.r9,
        r8: tf.r8,
        rax: tf.rax,
        rcx: tf.rcx,
        rdx: tf.rdx,
        rsi: tf.rsi,
        rdi: tf.rdi,
        orig_rax: tf.orig_rax,
        rip: tf.rip,
        cs: tf.cs,
        eflags: tf.rflags,
        rsp: tf.rsp,
        ss: tf.ss,
        fs_base: t.thread.fsbase(),
        gs_base: t.thread.gsbase(),
        ds: u64::from(super::cpu::USER_DATA_SELECTOR),
        es: u64::from(super::cpu::USER_DATA_SELECTOR),
        fs: 0,
        gs: 0,
    })
}

/// Set all general-purpose registers of tracee `t`, in its pt_regs,
/// held in its ptrace stop ([`with_stopped_regs`]; ESRCH otherwise), to
/// take effect when it resumes
pub fn set_user_regs(t: &Task, regs: &UserRegsStruct) -> KernelResult<()> {
    // A non-canonical RIP would fault on the return to user mode in ring
    // 0 (SYSRET with the user stack loaded): refused (EIO). Linux takes
    // it and returns through IRET, which delivers SIGSEGV.
    if regs.rip >= 0x0000_8000_0000_0000 {
        return Err(KernelError::Io);
    }
    // Linux putreg: a base at or above TASK_SIZE_MAX is EIO
    if !super::percpu::fs_base_ok(regs.fs_base) || !super::percpu::fs_base_ok(regs.gs_base) {
        return Err(KernelError::Io);
    }

    with_stopped_regs(t, |tf| put_regs(t, tf, regs))
}

/// Write `regs` into tracee `t`'s frame `tf`
fn put_regs(t: &Task, tf: &mut crate::task::ptrace::PtRegs, regs: &UserRegsStruct) {
    tf.r15 = regs.r15;
    tf.r14 = regs.r14;
    tf.r13 = regs.r13;
    tf.r12 = regs.r12;
    tf.rbp = regs.rbp;
    tf.rbx = regs.rbx;
    tf.r11 = regs.r11;
    tf.r10 = regs.r10;
    tf.r9 = regs.r9;
    tf.r8 = regs.r8;
    tf.rax = regs.rax;
    // The syscall number: a tracer at a syscall-entry stop changes or
    // (-1) skips the syscall (Linux putreg orig_ax)
    tf.orig_rax = regs.orig_rax;
    tf.rcx = regs.rcx;
    tf.rdx = regs.rdx;
    tf.rsi = regs.rsi;
    tf.rdi = regs.rdi;
    tf.rip = regs.rip;
    tf.rflags = sanitize_rflags(regs.eflags);
    tf.rsp = regs.rsp;

    t.thread.set_fsbase(regs.fs_base);
    t.thread.set_gsbase(regs.gs_base);
}

/// Sanitize RFLAGS to prevent setting dangerous flags.
///
/// Allow user/tracer-modifiable flags (Linux `FIX_EFLAGS`): CF, PF, AF, ZF,
/// SF, TF, DF, OF, RF, AC. Preserve IF (interrupts must stay enabled).
fn sanitize_rflags(rflags: u64) -> u64 {
    const USER_FLAGS: u64 = 0x5_0dd5; // CF, PF, AF, ZF, SF, TF, DF, OF, RF, AC
    const IF_FLAG: u64 = 0x200; // Interrupt flag (must stay set)

    // Keep only user/tracer-modifiable flags, ensure IF and reserved bit 1 are set
    (rflags & USER_FLAGS) | IF_FLAG | 0x2
}

// Single-step support

/// RFLAGS Trap Flag bit
const RFLAGS_TF: u64 = 0x100;

/// Single-step tracee `t` (Linux user_enable_single_step): TF in its
/// RFLAGS, so the CPU raises a debug exception after one instruction;
/// the tracee held in its ptrace stop ([`with_stopped_regs`])
pub fn enable_single_step(t: &Task) -> KernelResult<()> {
    with_stopped_regs(t, |tf| tf.rflags |= RFLAGS_TF)
}

/// Stop single-stepping tracee `t` (Linux user_disable_single_step):
/// TF cleared, the tracee held in its ptrace stop
pub fn disable_single_step(t: &Task) -> KernelResult<()> {
    with_stopped_regs(t, |tf| tf.rflags &= !RFLAGS_TF)
}

/// The last step back to user mode, interrupts off (Linux arm64
/// ret_to_user's enable_step_tsk): nothing here, TF lives in RFLAGS
#[inline]
pub fn exit_to_user() {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_rflags_preserves_tf_rf_ac_and_strips_privileged() {
        let tf = 0x100;
        let rf = 0x1_0000;
        let ac = 0x4_0000;
        let iopl = 0x3000;
        let nt = 0x4000;
        let vm = 0x2_0000;
        let out = sanitize_rflags(tf | rf | ac | iopl | nt | vm | 0x0cd5);
        assert_eq!(out & (tf | rf | ac), tf | rf | ac);
        assert_eq!(out & (iopl | nt | vm), 0);
        assert_eq!(out & 0x202, 0x202);
    }
}
