//! Clocks and timers

use crate::arch::*;
use crate::types::*;

#[inline(always)]
pub fn sys_nanosleep(req: &Timespec, rem: Option<&mut Timespec>) -> i64 {
    // SAFETY: live references to what the kernel reads and writes
    unsafe { syscall!(SYS_NANOSLEEP, req, rem) }
}

#[inline(always)]
pub fn sys_clock_nanosleep(
    clockid: i32,
    flags: i32,
    req: &Timespec,
    rem: Option<&mut Timespec>,
) -> i64 {
    // SAFETY: live references to what the kernel reads and writes
    unsafe { syscall!(SYS_CLOCK_NANOSLEEP, clockid, flags, req, rem) }
}

#[inline(always)]
pub fn sys_clock_getres(clockid: i32, res: Option<&mut Timespec>) -> i64 {
    // SAFETY: live references to what the kernel reads and writes
    unsafe { syscall!(SYS_CLOCK_GETRES, clockid, res) }
}

#[inline(always)]
pub fn sys_clock_gettime(clockid: i32, tp: &mut Timespec) -> i64 {
    // SAFETY: live references to what the kernel reads and writes
    unsafe { syscall!(SYS_CLOCK_GETTIME, clockid, tp) }
}

#[inline(always)]
pub fn sys_clock_settime(clockid: i32, tp: &Timespec) -> i64 {
    // SAFETY: live references to what the kernel reads and writes
    unsafe { syscall!(SYS_CLOCK_SETTIME, clockid, tp) }
}

#[inline(always)]
pub fn sys_gettimeofday(tv: Option<&mut Timeval>, tz: Option<&mut [i32; 2]>) -> i64 {
    // SAFETY: live references to what the kernel reads and writes
    unsafe { syscall!(SYS_GETTIMEOFDAY, tv, tz) }
}

#[inline(always)]
pub fn sys_settimeofday(tv: Option<&Timeval>, tz: Option<&[i32; 2]>) -> i64 {
    // SAFETY: live references to what the kernel reads and writes
    unsafe { syscall!(SYS_SETTIMEOFDAY, tv, tz) }
}

#[inline(always)]
pub fn sys_timerfd_create(clockid: i32, flags: i32) -> i64 {
    // SAFETY: takes numbers only
    unsafe { syscall!(SYS_TIMERFD_CREATE, clockid, flags) }
}

#[inline(always)]
pub fn sys_timerfd_settime(
    fd: i32,
    flags: i32,
    new_value: &ITimerSpec,
    old_value: Option<&mut ITimerSpec>,
) -> i64 {
    // SAFETY: live references to what the kernel reads and writes
    unsafe { syscall!(SYS_TIMERFD_SETTIME, fd, flags, new_value, old_value) }
}

#[inline(always)]
pub fn sys_timerfd_gettime(fd: i32, curr_value: &mut ITimerSpec) -> i64 {
    // SAFETY: live references to what the kernel reads and writes
    unsafe { syscall!(SYS_TIMERFD_GETTIME, fd, curr_value) }
}

/// timer_create(clockid, sigevent, timerid)
#[inline(always)]
pub fn sys_timer_create(clockid: i32, sevp: Option<&SigEvent>, timerid: &mut i32) -> i64 {
    // SAFETY: live references to what the kernel reads and writes
    unsafe { syscall!(SYS_TIMER_CREATE, clockid, sevp, timerid) }
}

/// timer_settime(timerid, flags, new_value, old_value)
#[inline(always)]
pub fn sys_timer_settime(
    timerid: i32,
    flags: i32,
    new_value: &ITimerSpec,
    old_value: Option<&mut ITimerSpec>,
) -> i64 {
    // SAFETY: live references to what the kernel reads and writes
    unsafe { syscall!(SYS_TIMER_SETTIME, timerid, flags, new_value, old_value) }
}

/// timer_gettime(timerid, curr_value)
#[inline(always)]
pub fn sys_timer_gettime(timerid: i32, curr_value: &mut ITimerSpec) -> i64 {
    // SAFETY: live references to what the kernel reads and writes
    unsafe { syscall!(SYS_TIMER_GETTIME, timerid, curr_value) }
}

/// timer_getoverrun(timerid)
#[inline(always)]
pub fn sys_timer_getoverrun(timerid: i32) -> i64 {
    // SAFETY: takes numbers only
    unsafe { syscall!(SYS_TIMER_GETOVERRUN, timerid) }
}

/// timer_delete(timerid)
#[inline(always)]
pub fn sys_timer_delete(timerid: i32) -> i64 {
    // SAFETY: takes numbers only
    unsafe { syscall!(SYS_TIMER_DELETE, timerid) }
}

/// adjtimex(txc) - read/set kernel clock parameters
#[inline(always)]
pub fn sys_adjtimex(txc: &mut Timex) -> i64 {
    // SAFETY: live references to what the kernel reads and writes
    unsafe { syscall!(SYS_ADJTIMEX, txc) }
}

/// getitimer(which, curr_value)
#[inline(always)]
pub fn sys_getitimer(which: i32, curr: &mut ITimerVal) -> i64 {
    // SAFETY: live references to what the kernel reads and writes
    unsafe { syscall!(SYS_GETITIMER, which, curr) }
}

/// setitimer(which, new_value, old_value)
#[inline(always)]
pub fn sys_setitimer(which: i32, new: Option<&ITimerVal>, old: Option<&mut ITimerVal>) -> i64 {
    // SAFETY: live references to what the kernel reads and writes
    unsafe { syscall!(SYS_SETITIMER, which, new, old) }
}
