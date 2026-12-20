//! A user struct pointer just below the top of the address space: the
//! struct runs past it, so reading or writing it is EFAULT (Linux
//! access_ok on the whole struct), never a field address wrapped
//! around to the bottom of memory
//!
//! UPTR_TOP_EFAULT: get_robust_list's head pointer, futex and
//! rt_sigtimedwait timeouts, a futex_waitv array and seccomp's struct
//! sock_fprog at 2^64 - 8

use crate::harness::T;
use hk_syscall::SYS_RT_SIGTIMEDWAIT;
use hk_syscall::{FUTEX_PRIVATE_FLAG, FUTEX_WAIT, SYS_SECCOMP, syscall6};
use hk_syscall::{SYS_FUTEX, SYS_FUTEX_WAITV, SYS_GET_ROBUST_LIST};

const EFAULT: i64 = -14;
const TOP: u64 = 0xffff_ffff_ffff_fff8;
const SECCOMP_SET_MODE_FILTER: u64 = 1;
const CLOCK_MONOTONIC: u64 = 1;

pub fn run_tests() {
    let mut t = T::new(b"UPTR_TOP_EFAULT");
    let (mut len, word) = (0usize, 0u32);
    let (len_at, word_at) = (&raw mut len as u64, &raw const word as u64);
    // SAFETY: TOP is refused; the length is live
    let r = unsafe { syscall6(SYS_GET_ROBUST_LIST, 0, TOP, len_at, 0, 0, 0) };
    t.eq(b"get_robust_list head", r, EFAULT);
    let op = u64::from(FUTEX_WAIT | FUTEX_PRIVATE_FLAG);
    // SAFETY: TOP is refused; the word is live
    let r = unsafe { syscall6(SYS_FUTEX, word_at, op, 0, TOP, 0, 0) };
    t.eq(b"futex timeout", r, EFAULT);
    let set = 1u64 << 9; // SIGUSR1's bit, never sent here
    let set_at = &raw const set as u64;
    // SAFETY: the set is live, and the kernel refuses TOP
    let r = unsafe { syscall6(SYS_RT_SIGTIMEDWAIT, set_at, 0, TOP, 8, 0, 0) };
    t.eq(b"rt_sigtimedwait timeout", r, EFAULT);
    // SAFETY: an address the kernel refuses
    let r = unsafe { syscall6(SYS_FUTEX_WAITV, TOP - 16, 1, 0, 0, CLOCK_MONOTONIC, 0) };
    t.eq(b"futex_waitv array", r, EFAULT);
    // SAFETY: the kernel only reads there, and refuses the address
    let r = unsafe { syscall6(SYS_SECCOMP, SECCOMP_SET_MODE_FILTER, 0, TOP, 0, 0, 0) };
    t.eq(b"seccomp sock_fprog", r, EFAULT);
    t.done();
}
