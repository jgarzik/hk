//! Scheduling, limits and accounting

use crate::arch::*;
use crate::buf::{Dst, Src};
use crate::types::*;

/// getcpu(cpup, nodep) - get CPU and NUMA node for calling thread
#[inline(always)]
pub fn sys_getcpu(cpup: Option<&mut u32>, nodep: Option<&mut u32>) -> i64 {
    // SAFETY: live references to what the kernel reads and writes
    unsafe { syscall!(SYS_GETCPU, cpup, nodep, 0u64) }
}

#[inline(always)]
/// times(2): clock ticks since boot; fills `buf` (struct tms) if not
/// null
pub fn sys_times(buf: Option<&mut [i64; 4]>) -> i64 {
    // SAFETY: live references to what the kernel reads and writes
    unsafe { syscall!(SYS_TIMES, buf) }
}

pub fn sys_getrusage(who: i32, usage: &mut RUsage) -> i64 {
    // SAFETY: live references to what the kernel reads and writes
    unsafe { syscall!(SYS_GETRUSAGE, who, usage) }
}

#[inline(always)]
pub fn sys_getpriority(which: i32, who: u64) -> i64 {
    // SAFETY: takes numbers only
    unsafe { syscall!(SYS_GETPRIORITY, which, who) }
}

#[inline(always)]
pub fn sys_setpriority(which: i32, who: u64, niceval: i32) -> i64 {
    // SAFETY: takes numbers only
    unsafe { syscall!(SYS_SETPRIORITY, which, who, niceval) }
}

#[inline(always)]
pub fn sys_sched_getscheduler(pid: i64) -> i64 {
    // SAFETY: takes numbers only
    unsafe { syscall!(SYS_SCHED_GETSCHEDULER, pid) }
}

#[inline(always)]
pub fn sys_sched_setscheduler(pid: i64, policy: i32, param: &SchedParam) -> i64 {
    // SAFETY: live references to what the kernel reads and writes
    unsafe { syscall!(SYS_SCHED_SETSCHEDULER, pid, policy, param) }
}

#[inline(always)]
pub fn sys_sched_getparam(pid: i64, param: &mut SchedParam) -> i64 {
    // SAFETY: live references to what the kernel reads and writes
    unsafe { syscall!(SYS_SCHED_GETPARAM, pid, param) }
}

#[inline(always)]
pub fn sys_sched_setparam(pid: i64, param: &SchedParam) -> i64 {
    // SAFETY: live references to what the kernel reads and writes
    unsafe { syscall!(SYS_SCHED_SETPARAM, pid, param) }
}

#[inline(always)]
pub fn sys_sched_setattr(pid: i64, attr: &SchedAttr, flags: u32) -> i64 {
    // SAFETY: live reference to SchedAttr
    unsafe { syscall!(SYS_SCHED_SETATTR, pid, attr, flags) }
}

#[inline(always)]
pub fn sys_sched_getattr(pid: i64, attr: &mut SchedAttr, size: u32, flags: u32) -> i64 {
    // SAFETY: live mutable reference to SchedAttr
    unsafe { syscall!(SYS_SCHED_GETATTR, pid, attr, size, flags) }
}

#[inline(always)]
pub fn sys_sched_getaffinity(pid: i64, mask: impl Dst) -> i64 {
    let (ptr, len) = mask.raw();
    // SAFETY: `Dst`'s contract covers the mask
    unsafe { syscall!(SYS_SCHED_GETAFFINITY, pid, len, ptr) }
}

#[inline(always)]
pub fn sys_sched_setaffinity(pid: i64, mask: impl Src) -> i64 {
    let (ptr, len) = mask.raw();
    // SAFETY: `Src`'s contract covers the mask
    unsafe { syscall!(SYS_SCHED_SETAFFINITY, pid, len, ptr) }
}

#[inline(always)]
pub fn sys_sched_rr_get_interval(pid: i64, tp: &mut Timespec) -> i64 {
    // SAFETY: live references to what the kernel reads and writes
    unsafe { syscall!(SYS_SCHED_RR_GET_INTERVAL, pid, tp) }
}

#[inline(always)]
pub fn sys_sched_get_priority_max(policy: i32) -> i64 {
    // SAFETY: takes numbers only
    unsafe { syscall!(SYS_SCHED_GET_PRIORITY_MAX, policy) }
}

#[inline(always)]
pub fn sys_sched_get_priority_min(policy: i32) -> i64 {
    // SAFETY: takes numbers only
    unsafe { syscall!(SYS_SCHED_GET_PRIORITY_MIN, policy) }
}

#[inline(always)]
pub fn sys_ioprio_set(which: i32, who: i32, ioprio: i32) -> i64 {
    // SAFETY: takes numbers only
    unsafe { syscall!(SYS_IOPRIO_SET, which, who, ioprio) }
}

#[inline(always)]
pub fn sys_ioprio_get(which: i32, who: i32) -> i64 {
    // SAFETY: takes numbers only
    unsafe { syscall!(SYS_IOPRIO_GET, which, who) }
}

#[inline(always)]
pub fn sys_getrlimit(resource: u32, rlim: &mut RLimit) -> i64 {
    // SAFETY: live references to what the kernel reads and writes
    unsafe { syscall!(SYS_GETRLIMIT, resource, rlim) }
}

#[inline(always)]
pub fn sys_setrlimit(resource: u32, rlim: &RLimit) -> i64 {
    // SAFETY: live references to what the kernel reads and writes
    unsafe { syscall!(SYS_SETRLIMIT, resource, rlim) }
}

#[inline(always)]
pub fn sys_prlimit64(
    pid: i32,
    resource: u32,
    new_rlim: Option<&RLimit>,
    old_rlim: Option<&mut RLimit>,
) -> i64 {
    // SAFETY: live references to what the kernel reads and writes
    unsafe { syscall!(SYS_PRLIMIT64, pid, resource, new_rlim, old_rlim) }
}

/// sched_yield()
#[inline(always)]
pub fn sys_sched_yield() -> i64 {
    // SAFETY: takes no arguments
    unsafe { syscall!(SYS_SCHED_YIELD) }
}
