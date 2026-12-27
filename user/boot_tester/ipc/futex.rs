//! Futex tests
//!
//! Tests for fast userspace mutex (futex) syscalls.
//!
//! Tests:
//! - FUTEX_WAKE with no waiters returns 0
//! - FUTEX_WAIT with wrong value returns -EAGAIN
//! - set_robust_list with correct size returns 0
//! - set_robust_list with wrong size returns -EINVAL
//! - get_robust_list returns 0
//! - futex_waitv tests (error cases and basic operation)
//! - FUTEX_ARG_CHECKS: a wake validates its word whatever the count;
//!   FUTEX_CLOCK_REALTIME is ENOSYS on commands that take no absolute
//!   timeout (Linux do_futex); futex_waitv reads its clock id only with
//!   a timeout
//! - FUTEX_UNALIGNED: a futex word not 4-byte aligned is EINVAL for
//!   wait, wake and a requeue target (Linux get_futex_key)

use crate::harness::pass;
use crate::helpers::{linux_at_least, print, print_num, println, skip};
use core::ptr;
use core::sync::atomic::{AtomicU32, Ordering};
use hk_syscall::{
    CLOCK_MONOTONIC, FUTEX_PRIVATE_FLAG, FUTEX_WAIT, FUTEX_WAKE, FUTEX2_MPOL, FUTEX2_PRIVATE,
    FUTEX2_SIZE_U32, FutexWaitv, RobustListHead, sys_futex, sys_futex_waitv, sys_get_robust_list,
    sys_getcpu, sys_set_robust_list,
};
use hk_syscall::{FUTEX_CMP_REQUEUE, SYS_FUTEX, SYS_FUTEX_WAITV, syscall6};

/// Run all futex tests
pub fn run_tests() {
    test_futex_wake_no_waiters();
    test_futex_wait_wrong_value();
    test_set_robust_list();
    test_set_robust_list_einval();
    test_get_robust_list();
    // futex_waitv tests
    test_futex_waitv_invalid_flags();
    test_futex_waitv_invalid_count_zero();
    test_futex_waitv_invalid_count_too_large();
    test_futex_waitv_null_waiters();
    test_futex_waitv_reserved_nonzero();
    test_futex_waitv_wrong_value();
    test_futex_waitv_invalid_size();
    test_futex_waitv_val_range();
    test_futex_waitv_numa();
    test_futex_unaligned();
    crate::harness::report_r(b"FUTEX_ARG_CHECKS", arg_checks());
}

fn arg_checks() -> crate::harness::R {
    use crate::harness::check;
    use hk_syscall::FUTEX_CLOCK_REALTIME;
    const EAGAIN: i64 = -11;
    const EINVAL: i64 = -22;
    const ENOSYS: i64 = -38;
    let words = [0u32; 2];
    let odd = &raw const words as u64 + 1;
    let wake = u64::from(FUTEX_WAKE | FUTEX_PRIVATE_FLAG);
    // SAFETY: live memory, which a wake only names
    let r = unsafe { syscall6(SYS_FUTEX, odd, wake, 0, 0, 0, 0) };
    check(b"wake of 0 at an odd address", r == EINVAL, r)?;

    let word = AtomicU32::new(0);
    let op = FUTEX_WAKE | FUTEX_PRIVATE_FLAG | FUTEX_CLOCK_REALTIME;
    let r = sys_futex(&word, op, 1, None, None, 0);
    check(b"wake with CLOCK_REALTIME", r == ENOSYS, r)?;
    // The word is not 1: EAGAIN if the wait were tried
    let op = FUTEX_WAIT | FUTEX_PRIVATE_FLAG | FUTEX_CLOCK_REALTIME;
    let r = sys_futex(&word, op, 1, None, None, 0);
    check(b"wait with CLOCK_REALTIME", r == ENOSYS, r)?;

    let w = [FutexWaitv::new(&word, 1, FUTEX2_SIZE_U32 | FUTEX2_PRIVATE)];
    let r = sys_futex_waitv(&w, 0, None, 99);
    check(b"waitv clock id without a timeout", r == EAGAIN, r)
}

fn test_futex_unaligned() {
    const EINVAL: i64 = -22;
    let words = [0u32; 3];
    let base = &raw const words as u64;
    let odd = base + 1;
    // A short timeout: should the wait be accepted, it ends
    let ts = hk_syscall::Timespec {
        tv_sec: 0,
        tv_nsec: 10_000_000,
    };
    let at = &raw const ts as u64;
    let op = |op: u32| u64::from(op | FUTEX_PRIVATE_FLAG);
    // SAFETY: live memory, which these operations only read; a word that is
    // not aligned is refused
    let r = unsafe {
        [
            syscall6(SYS_FUTEX, odd, op(FUTEX_WAIT), 0, at, 0, 0),
            syscall6(SYS_FUTEX, odd, op(FUTEX_WAKE), 1, 0, 0, 0),
            syscall6(SYS_FUTEX, base, op(FUTEX_CMP_REQUEUE), 1, 1, odd, 0),
        ]
    };
    match r.iter().position(|&x| x != EINVAL) {
        None => println(b"FUTEX_UNALIGNED:OK"),
        Some(i) => {
            print(b"FUTEX_UNALIGNED:FAIL op ");
            print_num(i as i64);
            print(b" got ");
            print_num(r[i]);
            println(b"");
        }
    }
}

/// Test: FUTEX_WAKE with no waiters should return 0
fn test_futex_wake_no_waiters() {
    let futex_val = AtomicU32::new(0);
    let ret = sys_futex(
        &futex_val,
        FUTEX_WAKE | FUTEX_PRIVATE_FLAG,
        1,
        None,
        None,
        0,
    );

    if ret == 0 {
        pass(b"FUTEX_WAKE_NONE");
    } else {
        print(b"FUTEX_WAKE_NONE:FAIL: expected 0, got ");
        print_num(ret);
    }
}

/// Test: FUTEX_WAIT with wrong value should return -EAGAIN (-11)
fn test_futex_wait_wrong_value() {
    let futex_val = AtomicU32::new(42);
    let ret = sys_futex(
        &futex_val,
        FUTEX_WAIT | FUTEX_PRIVATE_FLAG,
        0,
        None,
        None,
        0,
    );

    if ret == -11 {
        // EAGAIN
        pass(b"FUTEX_WAIT_EAGAIN");
    } else {
        print(b"FUTEX_WAIT_EAGAIN:FAIL: expected -11 (EAGAIN), got ");
        print_num(ret);
    }
}

/// Test: set_robust_list with correct size should return 0
fn test_set_robust_list() {
    let robust_head = RobustListHead::new(0);

    // SAFETY: an empty list, replaced below before the head dies
    let ret = unsafe { sys_set_robust_list(&raw const robust_head, RobustListHead::SIZE) };

    if ret == 0 {
        pass(b"SET_ROBUST_LIST");
    } else {
        print(b"SET_ROBUST_LIST:FAIL: expected 0, got ");
        print_num(ret);
    }

    // Clear it by setting null
    // SAFETY: no list
    let _ = unsafe { sys_set_robust_list(ptr::null(), RobustListHead::SIZE) };
}

/// Test: set_robust_list with wrong size should return -EINVAL (-22)
fn test_set_robust_list_einval() {
    let robust_head = RobustListHead::new(0);

    // Use wrong size
    // SAFETY: refused for its size
    let ret = unsafe { sys_set_robust_list(&raw const robust_head, 1) };

    if ret == -22 {
        // EINVAL
        pass(b"SET_ROBUST_LIST_EINVAL");
    } else {
        print(b"SET_ROBUST_LIST_EINVAL:FAIL: expected -22 (EINVAL), got ");
        print_num(ret);
    }
}

/// Test: get_robust_list for current task should return 0
fn test_get_robust_list() {
    // First set a robust list so we can get it
    let robust_head = RobustListHead::new(0);
    // SAFETY: an empty list, replaced below before the head dies
    let _ = unsafe { sys_set_robust_list(&raw const robust_head, RobustListHead::SIZE) };

    // Now get it
    let mut head_ptr = 0u64;
    let mut len: usize = 0;

    let ret = sys_get_robust_list(0, &mut head_ptr, &mut len); // 0: the current task

    if ret == 0 {
        pass(b"GET_ROBUST_LIST");
    } else {
        print(b"GET_ROBUST_LIST:FAIL: expected 0, got ");
        print_num(ret);
    }

    // Clear it
    // SAFETY: no list
    let _ = unsafe { sys_set_robust_list(ptr::null(), RobustListHead::SIZE) };
}

// =============================================================================
// futex_waitv tests
// =============================================================================

/// Test: futex_waitv with non-zero flags should return -EINVAL (-22)
fn test_futex_waitv_invalid_flags() {
    let futex_val = AtomicU32::new(0);
    let waitv = [FutexWaitv::new(
        &futex_val,
        0,
        FUTEX2_SIZE_U32 | FUTEX2_PRIVATE,
    )];

    let ret = sys_futex_waitv(&waitv, 1, None, CLOCK_MONOTONIC);

    if ret == -22 {
        // EINVAL
        pass(b"FUTEX_WAITV_FLAGS");
    } else {
        print(b"FUTEX_WAITV_FLAGS:FAIL: expected -22 (EINVAL), got ");
        print_num(ret);
    }
}

/// Test: futex_waitv with nr_futexes=0 should return -EINVAL (-22)
fn test_futex_waitv_invalid_count_zero() {
    let futex_val = AtomicU32::new(0);
    let waitv = [FutexWaitv::new(
        &futex_val,
        0,
        FUTEX2_SIZE_U32 | FUTEX2_PRIVATE,
    )];

    let ret = sys_futex_waitv(&waitv[..0], 0, None, CLOCK_MONOTONIC);

    if ret == -22 {
        // EINVAL
        pass(b"FUTEX_WAITV_COUNT_ZERO");
    } else {
        print(b"FUTEX_WAITV_COUNT_ZERO:FAIL: expected -22 (EINVAL), got ");
        print_num(ret);
    }
}

/// Test: futex_waitv with nr_futexes > 128 should return -EINVAL (-22)
fn test_futex_waitv_invalid_count_too_large() {
    let futex_val = AtomicU32::new(0);
    let waitv = [FutexWaitv::new(
        &futex_val,
        0,
        FUTEX2_SIZE_U32 | FUTEX2_PRIVATE,
    )];

    let ret = sys_futex_waitv(&[waitv[0]; 129], 0, None, CLOCK_MONOTONIC);

    if ret == -22 {
        // EINVAL
        pass(b"FUTEX_WAITV_COUNT_LARGE");
    } else {
        print(b"FUTEX_WAITV_COUNT_LARGE:FAIL: expected -22 (EINVAL), got ");
        print_num(ret);
    }
}

/// Test: futex_waitv with null waiters should return -EINVAL (-22)
fn test_futex_waitv_null_waiters() {
    // SAFETY: NULL is refused
    let ret = unsafe { syscall6(SYS_FUTEX_WAITV, 0, 1, 0, 0, CLOCK_MONOTONIC as u64, 0) };

    if ret == -22 {
        // EINVAL
        pass(b"FUTEX_WAITV_NULL");
    } else {
        print(b"FUTEX_WAITV_NULL:FAIL: expected -22 (EINVAL), got ");
        print_num(ret);
    }
}

/// Test: futex_waitv with non-zero __reserved should return -EINVAL (-22)
fn test_futex_waitv_reserved_nonzero() {
    let futex_val = AtomicU32::new(0);
    // Create a waitv with non-zero reserved field
    let mut waitv = [FutexWaitv::new(
        &futex_val,
        0,
        FUTEX2_SIZE_U32 | FUTEX2_PRIVATE,
    )];
    waitv[0].__reserved = 1; // non-zero (invalid)

    let ret = sys_futex_waitv(&waitv, 0, None, CLOCK_MONOTONIC);

    if ret == -22 {
        // EINVAL
        pass(b"FUTEX_WAITV_RESERVED");
    } else {
        print(b"FUTEX_WAITV_RESERVED:FAIL: expected -22 (EINVAL), got ");
        print_num(ret);
    }
}

/// Test: futex_waitv with wrong value should return -EAGAIN (-11)
fn test_futex_waitv_wrong_value() {
    let futex_val = AtomicU32::new(42); // actual value
    let waitv = [FutexWaitv::new(
        &futex_val,
        0, // expected value (different from actual)
        FUTEX2_SIZE_U32 | FUTEX2_PRIVATE,
    )];

    let ret = sys_futex_waitv(&waitv, 0, None, CLOCK_MONOTONIC);

    if ret == -11 {
        // EAGAIN
        pass(b"FUTEX_WAITV_WRONG_VAL");
    } else {
        print(b"FUTEX_WAITV_WRONG_VAL:FAIL: expected -11 (EAGAIN), got ");
        print_num(ret);
    }
}

/// Test: futex_waitv with invalid size (not U32) should return -EINVAL (-22)
fn test_futex_waitv_invalid_size() {
    let futex_val = AtomicU32::new(0);
    // Try with SIZE_U64 which is not supported
    let waitv = [FutexWaitv::new(
        &futex_val,
        0,
        0x03 | FUTEX2_PRIVATE, // SIZE_U64 = 0x03
    )];

    let ret = sys_futex_waitv(&waitv, 0, None, CLOCK_MONOTONIC);

    if ret == -22 {
        // EINVAL
        pass(b"FUTEX_WAITV_SIZE");
    } else {
        print(b"FUTEX_WAITV_SIZE:FAIL: expected -22 (EINVAL), got ");
        print_num(ret);
    }
}

/// Test: a value wider than the 32-bit word is EINVAL (Linux
/// futex_validate_input)
fn test_futex_waitv_val_range() {
    // Not the truncated value: a kernel that truncates says EAGAIN
    let futex_val = AtomicU32::new(1);
    let mut w = FutexWaitv::new(&futex_val, 0, FUTEX2_SIZE_U32 | FUTEX2_PRIVATE);
    w.val = 1 << 32;
    let ret = sys_futex_waitv(&[w], 0, None, CLOCK_MONOTONIC);
    if ret == -22 {
        pass(b"FUTEX_WAITV_VAL_RANGE");
    } else {
        print(b"FUTEX_WAITV_VAL_RANGE:FAIL: expected -22, got ");
        print_num(ret);
        println(b"");
    }
}

/// FUTEX2_NUMA futexes: each a word and its node word
#[repr(C, align(8))]
struct NumaFutex<const N: usize>([AtomicU32; N]);

/// futex_waitv on a NUMA futex holding 42, expecting 0
fn waitv_numa(words: &[AtomicU32; 2], flags: u32) -> i64 {
    let w = FutexWaitv::numa(words, 0, FUTEX2_SIZE_U32 | FUTEX2_PRIVATE | flags);
    sys_futex_waitv(&[w], 0, None, CLOCK_MONOTONIC)
}

/// Test: FUTEX2_NUMA and FUTEX2_MPOL (Linux 6.16): an unset node word
/// gets this CPU's node (no policy set), a set one must name a node,
/// and the pair is 8-byte aligned
fn test_futex_waitv_numa() {
    if !linux_at_least(6, 16) {
        skip(b"FUTEX_WAITV_NUMA", b"Linux < 6.16");
        return;
    }
    let set = |flags: u32, name: &[u8]| {
        // The node of the CPU before and after: the task may migrate
        let (mut before, mut after) = (0u32, 0u32);
        let f = NumaFutex([42, u32::MAX].map(AtomicU32::new));
        sys_getcpu(None, Some(&mut before));
        let ret = waitv_numa(&f.0, flags);
        sys_getcpu(None, Some(&mut after));
        let got = f.0[1].load(Ordering::Relaxed);
        if ret == -11 && (got == before || got == after) {
            pass(name);
        } else {
            print(name);
            print(b":FAIL: ret ");
            print_num(ret);
            print(b" node ");
            print_num(i64::from(got));
            println(b"");
        }
    };
    set(0, b"FUTEX_WAITV_NUMA_SET");
    set(FUTEX2_MPOL, b"FUTEX_WAITV_NUMA_MPOL");

    let f = NumaFutex([42, 4000].map(AtomicU32::new));
    let bad = waitv_numa(&f.0, 0);
    let pair = NumaFutex([42, u32::MAX, 42, u32::MAX].map(AtomicU32::new));
    // From byte 4 on
    let [_, at4 @ .., _] = &pair.0;
    let odd = waitv_numa(at4, 0);
    if bad == -22 && odd == -22 {
        pass(b"FUTEX_WAITV_NUMA_EINVAL");
    } else {
        print(b"FUTEX_WAITV_NUMA_EINVAL:FAIL: bad node ");
        print_num(bad);
        print(b" unaligned ");
        print_num(odd);
        println(b"");
    }
}
