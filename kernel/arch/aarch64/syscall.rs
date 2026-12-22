//! AArch64 Linux syscall dispatch
//!
//! Key differences from x86_64:
//! - Syscall number in X8 (not RAX)
//! - Arguments in X0-X5 (not RDI/RSI/RDX/R10/R8/R9)
//! - Different syscall numbers (ARM64 uses asm-generic Linux ABI)
//! - Some legacy syscalls removed (open, fork, dup2, time, alarm, ...)
//!
//! All generic syscalls are dispatched via `crate::syscall::sys_of_aarch64`;
//! only `rt_sigreturn` (which restores the arch trap frame) is handled here.

use crate::util::error::SysRet;

/// rt_sigreturn() - return from signal handler (restores trap frame)
pub const SYS_RT_SIGRETURN: u64 = 139;

/// Dispatch syscall `num` with the argument registers.
pub fn aarch64_syscall_dispatch(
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
        _ => match crate::syscall::sys_of_aarch64(num) {
            Some(s) => crate::syscall::dispatch(s, args),
            None => {
                crate::trace::compat::enosys(num);
                crate::util::error::KernelError::NotImplemented.sysret() as u64
            }
        },
    }
}
