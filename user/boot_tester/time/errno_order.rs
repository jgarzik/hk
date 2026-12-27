//! Which error a timerfd or clock call reports (Linux fs/timerfd.c
//! do_timerfd_settime, do_timerfd_gettime; kernel/time/posix-timers.c
//! clock_gettime)
//!
//! - TIMERFD_NOT_TIMERFD: timerfd_settime and timerfd_gettime of an
//!   open file that is no timerfd are EINVAL
//! - TIME_ERRNO_ORDER: the descriptor or the clock id is resolved
//!   before the result is written: a bad one with a NULL pointer is
//!   EBADF (timerfd_gettime) or EINVAL (clock_gettime), not EFAULT

use crate::harness::{R, check, report_r};
use hk_syscall::{
    ITimerSpec, SYS_CLOCK_GETTIME, SYS_TIMERFD_GETTIME, Timespec, sys_close, sys_pipe2,
    sys_timerfd_gettime, sys_timerfd_settime, syscall6,
};

const EBADF: i64 = -9;
const EINVAL: i64 = -22;
const NULL: u64 = 0;

pub fn run_tests() {
    report_r(b"TIMERFD_NOT_TIMERFD", not_timerfd());
    report_r(b"TIME_ERRNO_ORDER", order());
}

fn not_timerfd() -> R {
    let mut p = [0i32; 2];
    let r = sys_pipe2(&mut p, 0);
    check(b"pipe", r == 0, r)?;
    let zero = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    let mut spec = ITimerSpec {
        it_interval: zero,
        it_value: zero,
    };
    let set = sys_timerfd_settime(p[0], 0, &spec, None);
    let get = sys_timerfd_gettime(p[0], &mut spec);
    sys_close(p[0] as u64);
    sys_close(p[1] as u64);
    check(b"settime", set == EINVAL, set)?;
    check(b"gettime", get == EINVAL, get)
}

fn order() -> R {
    // SAFETY: a descriptor that is not open, and no address
    let r = unsafe { syscall6(SYS_TIMERFD_GETTIME, u64::MAX, NULL, 0, 0, 0, 0) };
    check(b"timerfd_gettime", r == EBADF, r)?;
    // SAFETY: no such clock, and no address
    let r = unsafe { syscall6(SYS_CLOCK_GETTIME, 9999, NULL, 0, 0, 0, 0) };
    check(b"clock_gettime", r == EINVAL, r)
}
