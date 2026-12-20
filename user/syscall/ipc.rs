//! POSIX and SysV IPC, futexes

use crate::arch::*;
use crate::buf::{Dst, Src};
use crate::cmd::{Kind, Msgctl, Semctl, Shmctl};
use crate::types::*;
use core::ffi::CStr;
use core::ptr;
use core::sync::atomic::AtomicU32;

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

/// futex(2); `word2` is the word of the two-word operations. The requeue
/// operations are [`sys_futex_requeue`]'s.
#[inline(always)]
pub fn sys_futex(
    word: &AtomicU32,
    op: u32,
    val: u32,
    timeout: Option<&Timespec>,
    word2: Option<&AtomicU32>,
    val3: u32,
) -> i64 {
    let word2 = word2.map_or(ptr::null_mut(), AtomicU32::as_ptr);
    // SAFETY: the kernel reads and writes both words atomically
    unsafe { syscall!(SYS_FUTEX, word.as_ptr(), op, val, timeout, word2, val3) }
}

/// FUTEX_REQUEUE, FUTEX_CMP_REQUEUE: wake `wake` waiters of `from` and move up
/// to `requeue` others to `to`, if `from` still holds `val3`
#[inline(always)]
pub fn sys_futex_requeue(
    from: &AtomicU32,
    op: u32,
    wake: u32,
    requeue: u32,
    to: &AtomicU32,
    val3: u32,
) -> i64 {
    let (from, to) = (from.as_ptr(), to.as_ptr());
    let cmd = op & !(FUTEX_PRIVATE_FLAG | FUTEX_CLOCK_REALTIME);
    assert!(matches!(cmd, FUTEX_REQUEUE | FUTEX_CMP_REQUEUE));
    // SAFETY: the fourth argument is a count for these operations, and the
    // kernel reads both words atomically
    unsafe { syscall!(SYS_FUTEX, from, op, wake, requeue, to, val3) }
}

/// # Safety
/// The kernel reads `head` when the thread exits, and writes the futex words
/// of the list it heads: both stay valid until then, or until another head
/// (or NULL) replaces it.
#[inline(always)]
pub unsafe fn sys_set_robust_list(head: *const RobustListHead, len: usize) -> i64 {
    // SAFETY: the caller's contract
    unsafe { syscall!(SYS_SET_ROBUST_LIST, head, len) }
}

/// The address and the size of the head the thread `pid` has set
#[inline(always)]
pub fn sys_get_robust_list(pid: i32, head: &mut u64, len: &mut usize) -> i64 {
    // SAFETY: live references to what the kernel writes
    unsafe { syscall!(SYS_GET_ROBUST_LIST, pid, head, len) }
}

/// futex_waitv - wait on up to 128 futexes at once; the index of one that was
/// woken
///
/// `flags` must be 0, `clockid` is the clock of the absolute `timeout`.
#[inline(always)]
pub fn sys_futex_waitv(
    waiters: &[FutexWaitv<'_>],
    flags: u32,
    timeout: Option<&Timespec>,
    clockid: i32,
) -> i64 {
    let (list, n) = (waiters.as_ptr(), waiters.len());
    // SAFETY: a live list of `n` waiters, whose words live as long
    unsafe { syscall!(SYS_FUTEX_WAITV, list, n, flags, timeout, clockid) }
}
