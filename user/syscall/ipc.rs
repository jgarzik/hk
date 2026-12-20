//! POSIX and SysV IPC, futexes

use crate::arch::*;
use crate::buf::{Dst, Src};
use crate::cmd::{Kind, Msgctl, Semctl, Shmctl};
use crate::types::*;
use core::ffi::CStr;

/// mq_open(name, oflag, mode, attr)
#[inline(always)]
pub fn sys_mq_open(name: &CStr, oflag: i32, mode: u32, attr: Option<&MqAttr>) -> i64 {
    // SAFETY: live references to what the kernel reads and writes
    unsafe { syscall!(SYS_MQ_OPEN, name, oflag, mode, attr) }
}

/// mq_unlink(name)
#[inline(always)]
pub fn sys_mq_unlink(name: &CStr) -> i64 {
    unsafe { syscall!(SYS_MQ_UNLINK, name) }
}

/// mq_timedsend(mqdes, msg_ptr, msg_len, msg_prio, abs_timeout)
#[inline(always)]
pub fn sys_mq_timedsend(mqdes: i32, msg: impl Src, prio: u32, timeout: Option<&Timespec>) -> i64 {
    let (ptr, len) = msg.raw();
    // SAFETY: `Src`'s contract covers the message
    unsafe { syscall!(SYS_MQ_TIMEDSEND, mqdes, ptr, len, prio, timeout) }
}

/// mq_timedreceive(mqdes, msg_ptr, msg_len, msg_prio, abs_timeout)
#[inline(always)]
pub fn sys_mq_timedreceive(
    mqdes: i32,
    msg: impl Dst,
    prio: Option<&mut u32>,
    timeout: Option<&Timespec>,
) -> i64 {
    let (ptr, len) = msg.raw();
    // SAFETY: `Dst`'s contract covers the message
    unsafe { syscall!(SYS_MQ_TIMEDRECEIVE, mqdes, ptr, len, prio, timeout) }
}

/// mq_notify(mqdes, sevp)
#[inline(always)]
pub fn sys_mq_notify(mqdes: i32, sevp: Option<&SigEvent>) -> i64 {
    // SAFETY: live references to what the kernel reads and writes
    unsafe { syscall!(SYS_MQ_NOTIFY, mqdes, sevp) }
}

/// mq_getsetattr(mqdes, newattr, oldattr)
#[inline(always)]
pub fn sys_mq_getsetattr(
    mqdes: i32,
    newattr: Option<&MqAttr>,
    oldattr: Option<&mut MqAttr>,
) -> i64 {
    // SAFETY: live references to what the kernel reads and writes
    unsafe { syscall!(SYS_MQ_GETSETATTR, mqdes, newattr, oldattr) }
}

#[inline(always)]
pub fn sys_shmget(key: i32, size: usize, shmflg: i32) -> i64 {
    unsafe { syscall!(SYS_SHMGET, key, size, shmflg) }
}

#[inline(always)]
pub fn sys_shmat(shmid: i32, shmaddr: u64, shmflg: i32) -> i64 {
    unsafe { syscall!(SYS_SHMAT, shmid, shmaddr, shmflg) }
}

#[inline(always)]
pub fn sys_shmdt(shmaddr: u64) -> i64 {
    unsafe { syscall!(SYS_SHMDT, shmaddr) }
}

#[inline(always)]
pub fn sys_shmctl<K: Kind>(shmid: i32, cmd: Shmctl<K>, arg: K::Arg<'_>) -> i64 {
    // SAFETY: the argument the command takes (`Cmd::new`)
    unsafe { syscall!(SYS_SHMCTL, shmid, cmd.nr(), K::reg(arg)) }
}

#[inline(always)]
pub fn sys_semget(key: i32, nsems: i32, semflg: i32) -> i64 {
    unsafe { syscall!(SYS_SEMGET, key, nsems, semflg) }
}

#[inline(always)]
pub fn sys_semop(semid: i32, sops: &[Sembuf]) -> i64 {
    // SAFETY: live references to what the kernel reads and writes
    unsafe { syscall!(SYS_SEMOP, semid, sops.as_ptr(), sops.len()) }
}

#[inline(always)]
pub fn sys_semtimedop(semid: i32, sops: &[Sembuf], timeout: &Timespec) -> i64 {
    // SAFETY: live references to what the kernel reads and writes
    unsafe { syscall!(SYS_SEMTIMEDOP, semid, sops.as_ptr(), sops.len(), timeout) }
}

#[inline(always)]
pub fn sys_semctl<K: Kind>(semid: i32, semnum: i32, cmd: Semctl<K>, arg: K::Arg<'_>) -> i64 {
    // SAFETY: the argument the command takes (`Cmd::new`)
    unsafe { syscall!(SYS_SEMCTL, semid, semnum, cmd.nr(), K::reg(arg)) }
}

/// semctl(GETALL): the value of every semaphore of the set
///
/// # Safety
/// `vals` has room for every semaphore of the set.
#[inline(always)]
pub unsafe fn sys_semctl_getall(semid: i32, vals: &mut [u16]) -> i64 {
    // SAFETY: the caller's
    unsafe { syscall!(SYS_SEMCTL, semid, 0, GETALL, vals.as_mut_ptr()) }
}

/// semctl(SETALL): set every semaphore of the set
///
/// # Safety
/// `vals` has a value for every semaphore of the set.
#[inline(always)]
pub unsafe fn sys_semctl_setall(semid: i32, vals: &[u16]) -> i64 {
    // SAFETY: the caller's
    unsafe { syscall!(SYS_SEMCTL, semid, 0, SETALL, vals.as_ptr()) }
}

#[inline(always)]
pub fn sys_msgget(key: i32, msgflg: i32) -> i64 {
    unsafe { syscall!(SYS_MSGGET, key, msgflg) }
}

#[inline(always)]
pub fn sys_msgsnd(msqid: i32, msg: impl Src, msgsz: usize, msgflg: i32) -> i64 {
    let (ptr, len) = msg.raw();
    assert!(msgsz.saturating_add(8) <= len);
    // SAFETY: `msg` holds the type and `msgsz` bytes
    unsafe { syscall!(SYS_MSGSND, msqid, ptr, msgsz, msgflg) }
}

#[inline(always)]
pub fn sys_msgrcv(msqid: i32, msg: impl Dst, msgsz: usize, msgtyp: i64, msgflg: i32) -> i64 {
    let (ptr, len) = msg.raw();
    assert!(msgsz.saturating_add(8) <= len);
    // SAFETY: `msg` has room for the type and `msgsz` bytes
    unsafe { syscall!(SYS_MSGRCV, msqid, ptr, msgsz, msgtyp, msgflg) }
}

#[inline(always)]
pub fn sys_msgctl<K: Kind>(msqid: i32, cmd: Msgctl<K>, arg: K::Arg<'_>) -> i64 {
    // SAFETY: the argument the command takes (`Cmd::new`)
    unsafe { syscall!(SYS_MSGCTL, msqid, cmd.nr(), K::reg(arg)) }
}

#[inline(always)]
pub fn sys_futex(
    uaddr: *mut u32,
    op: u32,
    val: u32,
    timeout: *const Timespec,
    uaddr2: *mut u32,
    val3: u32,
) -> i64 {
    unsafe { syscall!(SYS_FUTEX, uaddr, op, val, timeout, uaddr2, val3) }
}

#[inline(always)]
pub fn sys_set_robust_list(head: *const RobustListHead, len: usize) -> i64 {
    unsafe { syscall!(SYS_SET_ROBUST_LIST, head, len) }
}

#[inline(always)]
pub fn sys_get_robust_list(
    pid: i32,
    head_ptr: *mut *const RobustListHead,
    len_ptr: *mut usize,
) -> i64 {
    unsafe { syscall!(SYS_GET_ROBUST_LIST, pid, head_ptr, len_ptr) }
}

/// futex_waitv - wait on multiple futexes
///
/// # Arguments
/// * `waiters` - Pointer to array of FutexWaitv structures
/// * `nr_futexes` - Number of futexes in the array (1-128)
/// * `flags` - Syscall flags (must be 0)
/// * `timeout` - Optional pointer to absolute timeout (struct timespec)
/// * `clockid` - Clock for timeout (CLOCK_MONOTONIC=1 or CLOCK_REALTIME=0)
///
/// # Returns
/// * >= 0: Index of woken futex
/// * -EINVAL: Invalid arguments
/// * -EAGAIN: Value mismatch
/// * -ETIMEDOUT: Timeout expired
#[inline(always)]
pub fn sys_futex_waitv(
    waiters: *const FutexWaitv,
    nr_futexes: u32,
    flags: u32,
    timeout: *const Timespec,
    clockid: i32,
) -> i64 {
    unsafe {
        syscall!(
            SYS_FUTEX_WAITV,
            waiters,
            nr_futexes,
            flags,
            timeout,
            clockid
        )
    }
}
