//! Signals

use crate::arch::*;

#[inline(always)]
pub fn sys_rt_sigaction(sig: u32, act: u64, oact: u64, sigsetsize: u64) -> i64 {
    unsafe { syscall!(SYS_RT_SIGACTION, sig, act, oact, sigsetsize) }
}

#[inline(always)]
pub fn sys_rt_sigprocmask(how: i32, set: u64, oset: u64, sigsetsize: u64) -> i64 {
    unsafe { syscall!(SYS_RT_SIGPROCMASK, how, set, oset, sigsetsize) }
}

#[inline(always)]
pub fn sys_rt_sigpending(set: u64, sigsetsize: u64) -> i64 {
    unsafe { syscall!(SYS_RT_SIGPENDING, set, sigsetsize) }
}

#[inline(always)]
pub fn sys_rt_sigtimedwait(set: u64, info: u64, ts: u64, sigsetsize: u64) -> i64 {
    unsafe { syscall!(SYS_RT_SIGTIMEDWAIT, set, info, ts, sigsetsize) }
}

#[inline(always)]
pub fn sys_sigaltstack(ss: u64, oss: u64) -> i64 {
    unsafe { syscall!(SYS_SIGALTSTACK, ss, oss) }
}

#[inline(always)]
pub fn sys_kill(pid: i64, sig: u32) -> i64 {
    unsafe { syscall!(SYS_KILL, pid, sig) }
}

#[inline(always)]
pub fn sys_tgkill(tgid: i64, tid: i64, sig: u32) -> i64 {
    unsafe { syscall!(SYS_TGKILL, tgid, tid, sig) }
}

#[inline(always)]
pub fn sys_tkill(tid: i64, sig: u32) -> i64 {
    unsafe { syscall!(SYS_TKILL, tid, sig) }
}

/// rt_sigqueueinfo(pid, sig, uinfo) - send signal with info to process
#[inline(always)]
pub fn sys_rt_sigqueueinfo(pid: i64, sig: u32, uinfo: u64) -> i64 {
    unsafe { syscall!(SYS_RT_SIGQUEUEINFO, pid, sig, uinfo) }
}

/// rt_sigsuspend(mask, sigsetsize) - wait for signal with temporary mask
#[inline(always)]
pub fn sys_rt_sigsuspend(mask: u64, sigsetsize: u64) -> i64 {
    unsafe { syscall!(SYS_RT_SIGSUSPEND, mask, sigsetsize) }
}

/// rt_tgsigqueueinfo(tgid, tid, sig, uinfo) - send signal with info to thread
#[inline(always)]
pub fn sys_rt_tgsigqueueinfo(tgid: i64, tid: i64, sig: u32, uinfo: u64) -> i64 {
    unsafe { syscall!(SYS_RT_TGSIGQUEUEINFO, tgid, tid, sig, uinfo) }
}

/// rt_sigreturn() - return from signal handler
///
/// This syscall is called by the signal trampoline to restore the
/// context saved before the signal handler was invoked.
/// It never returns on success.
#[inline(always)]
pub fn sys_rt_sigreturn() -> ! {
    unsafe {
        syscall!(SYS_RT_SIGRETURN);
        // Should never reach here - kernel restores context
        core::hint::unreachable_unchecked()
    }
}
