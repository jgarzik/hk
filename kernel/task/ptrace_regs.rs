//! What a tracer reads of its stopped tracee's registers by kind:
//! PTRACE_GET_SYSCALL_INFO (Linux kernel/ptrace.c
//! ptrace_get_syscall_info) and the register sets of PTRACE_GETREGSET /
//! PTRACE_SETREGSET (ptrace_regset), of which hk has the general
//! registers, NT_PRSTATUS.

use super::Task;
use super::ptrace::{self, PtRegs, with_stopped_regs};
use super::tasklist::TASKLIST;
use crate::arch::UserRegs;
use crate::arch::ptrace as arch;
use crate::fs::iov::IoVec;
use crate::signal::SIGTRAP;
use crate::uaccess::{UserPtr, copy_from_user, copy_to_user};
use crate::util::error::{KernelError, KernelResult};
use crate::util::pod::{IntoBytes, Pod};

// struct ptrace_syscall_info's op (include/uapi/linux/ptrace.h)
const INFO_NONE: u8 = 0;
const INFO_ENTRY: u8 = 1;
const INFO_EXIT: u8 = 2;
const INFO_SECCOMP: u8 = 3;

/// The general registers (struct elf_prstatus's pr_reg)
const NT_PRSTATUS: u64 = 1;
/// The floating-point / SIMD registers (user_fpregs_struct / user_fpsimd_state)
const NT_PRFPREG: u64 = 2;

/// struct ptrace_syscall_info, filled in field by field: `len` is how
/// much of it the stop's kind has
struct Info {
    buf: [u8; 88],
    len: usize,
}

impl Info {
    fn put(&mut self, v: &[u8]) {
        self.buf[self.len..self.len + v.len()].copy_from_slice(v);
        self.len += v.len();
    }
}

/// The kind of syscall stop `code`, its siginfo's si_code, and `message`
/// name (Linux ptrace_get_syscall_info_op)
fn op(code: i32, message: u64) -> u8 {
    const SYSGOOD: i32 = SIGTRAP.nr() as i32 | 0x80;
    const SECCOMP: i32 = SIGTRAP.nr() as i32 | (ptrace::PTRACE_EVENT_SECCOMP as i32) << 8;
    match (code, message) {
        (SYSGOOD, ptrace::EVENTMSG_SYSCALL_ENTRY) => INFO_ENTRY,
        (SYSGOOD, ptrace::EVENTMSG_SYSCALL_EXIT) => INFO_EXIT,
        (SECCOMP, _) => INFO_SECCOMP,
        _ => INFO_NONE,
    }
}

fn syscall_info(op: u8, message: u64, regs: &PtRegs) -> Info {
    let mut i = Info {
        buf: [0; 88],
        len: 0,
    };
    i.put(&[op, 0, 0, 0]);
    i.put(&crate::arch::uapi::AUDIT_ARCH.to_ne_bytes());
    i.put(&regs.ip().to_ne_bytes());
    i.put(&regs.sp().to_ne_bytes());
    match op {
        INFO_ENTRY | INFO_SECCOMP => {
            i.put(&regs.syscall_nr().to_ne_bytes());
            for a in regs.syscall_args() {
                i.put(&a.to_ne_bytes());
            }
            if op == INFO_SECCOMP {
                i.put(&(message as u32).to_ne_bytes());
            }
        }
        INFO_EXIT => {
            i.put(&regs.ret().to_ne_bytes());
            // Linux syscall_get_error: IS_ERR_VALUE
            i.put(&[u8::from(regs.ret() > u64::MAX - 4095)]);
        }
        _ => {}
    }
    i
}

/// PTRACE_GET_SYSCALL_INFO: at most `size` bytes of the stop's struct
/// ptrace_syscall_info to `data`; returns how many there are
#[inline(never)]
pub(super) fn get_syscall_info(t: &Task, size: u64, data: u64) -> KernelResult<i64> {
    let message = TASKLIST.read().view(t).map_or(0, |v| v.ptrace_message);
    let code = ptrace::stop_siginfo(t)?.map_or(0, |i| i.code);
    let info = with_stopped_regs(t, |r| syscall_info(op(code, message), message, r))?;
    let n = (info.len as u64).min(size) as usize;
    copy_to_user(data, &info.buf[..n])?;
    Ok(info.len as i64)
}

/// PTRACE_GETREGSET, PTRACE_SETREGSET (`set`): register set `kind` to or
/// from the iovec at `data`, whose length becomes the bytes copied
#[inline(never)]
pub(super) fn regset(t: &Task, set: bool, kind: u64, data: u64) -> KernelResult<i64> {
    let uiov = UserPtr::<IoVec>::new(data);
    let mut iov = uiov.read()?;
    match kind {
        NT_PRSTATUS => {
            let word = size_of::<u64>() as u64;
            if !iov.iov_len.is_multiple_of(word) {
                return Err(KernelError::InvalidArgument);
            }
            let mut regs = arch::get_user_regs(t)?;
            let n = (iov.iov_len as usize).min(size_of_val(&regs));
            iov.iov_len = n as u64;
            if set {
                // The registers past a short set stay
                copy_from_user(&mut regs.as_bytes_mut()[..n], iov.iov_base, n)?;
                arch::set_user_regs(t, &regs)?;
            } else {
                copy_to_user(iov.iov_base, &regs.as_bytes()[..n])?;
            }
        }
        NT_PRFPREG => {
            if !iov.iov_len.is_multiple_of(arch::FPREG_ALIGN) {
                return Err(KernelError::InvalidArgument);
            }
            let mut regs = arch::get_fp_regs(t)?;
            let n = (iov.iov_len as usize).min(size_of_val(&regs));
            if set && arch::FPREG_SET_FULL_ONLY && n < size_of_val(&regs) {
                return Err(KernelError::InvalidArgument);
            }
            iov.iov_len = n as u64;
            if set {
                copy_from_user(&mut regs.as_bytes_mut()[..n], iov.iov_base, n)?;
                arch::set_fp_regs(t, &regs)?;
            } else {
                copy_to_user(iov.iov_base, &regs.as_bytes()[..n])?;
            }
        }
        _ => {
            if arch::regset_arch(t, set, kind, &mut iov)?.is_none() {
                return Err(KernelError::InvalidArgument);
            }
        }
    }
    uiov.write(&iov)?;
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stop_kinds() {
        assert_eq!(op(0x85, 1), INFO_ENTRY);
        assert_eq!(op(0x85, 2), INFO_EXIT);
        assert_eq!(op(0x85, 0), INFO_NONE);
        // Without PTRACE_O_TRACESYSGOOD a stop does not say it is one
        assert_eq!(op(5, 1), INFO_NONE);
        assert_eq!(op(0x705, 1234), INFO_SECCOMP);
    }

    /// Each kind's size as Linux returns it, and where its fields lie
    #[test]
    fn layouts() {
        let mut r = PtRegs::default();
        r.set_ret(-2i64 as u64);
        assert_eq!(syscall_info(INFO_NONE, 0, &r).len, 24);
        assert_eq!(syscall_info(INFO_ENTRY, 1, &r).len, 80);
        let x = syscall_info(INFO_EXIT, 2, &r);
        assert_eq!((x.len, x.buf[32]), (33, 1));
        assert_eq!(x.buf[24..32], (-2i64).to_ne_bytes());
        r.set_ret(7);
        assert_eq!(syscall_info(INFO_EXIT, 2, &r).buf[32], 0);
        let s = syscall_info(INFO_SECCOMP, 0x1234, &r);
        assert_eq!(s.len, 84);
        assert_eq!(s.buf[80..84], 0x1234u32.to_ne_bytes());
    }
}
