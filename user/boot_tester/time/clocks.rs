//! Sleep, clock resolution and wall time

use crate::harness::pass;
use crate::helpers::{print, print_num, println};
#[cfg(target_arch = "x86_64")]
use hk_syscall::sys_time;
use hk_syscall::{
    CLOCK_MONOTONIC, CLOCK_REALTIME, Timespec, sys_clock_getres, sys_clock_nanosleep, sys_nanosleep,
};

pub fn run_tests() {
    test_nanosleep();
    test_clock_nanosleep();
    test_clock_getres();
    #[cfg(target_arch = "x86_64")]
    test_time();
}

/// nanosleep syscall
fn test_nanosleep() {
    let req = Timespec {
        tv_sec: 0,
        tv_nsec: 100_000_000, // 100ms
    };
    let ret = sys_nanosleep(&req, None);
    if ret == 0 {
        pass(b"NANOSLEEP");
    } else {
        print(b"NANOSLEEP:FAIL ");
        print_num(ret);
    }
}

/// clock_nanosleep syscall
fn test_clock_nanosleep() {
    let req = Timespec {
        tv_sec: 0,
        tv_nsec: 100_000_000, // 100ms
    };
    let ret = sys_clock_nanosleep(CLOCK_MONOTONIC, 0, &req, None);
    if ret == 0 {
        pass(b"CLOCK_NANOSLEEP");
    } else {
        print(b"CLOCK_NANOSLEEP:FAIL ");
        print_num(ret);
    }
}

/// clock_getres syscall
fn test_clock_getres() {
    let mut ts = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };

    // Test CLOCK_REALTIME
    let ret = sys_clock_getres(CLOCK_REALTIME, Some(&mut ts));
    if ret != 0 || ts.tv_sec != 0 || ts.tv_nsec != 1 {
        println(b"CLOCK_GETRES_REALTIME:FAIL");
        return;
    }
    pass(b"CLOCK_GETRES_REALTIME");

    // Test CLOCK_MONOTONIC
    let ret = sys_clock_getres(CLOCK_MONOTONIC, Some(&mut ts));
    if ret == 0 && ts.tv_sec == 0 && ts.tv_nsec == 1 {
        pass(b"CLOCK_GETRES_MONOTONIC");
    } else {
        println(b"CLOCK_GETRES_MONOTONIC:FAIL");
    }

    // Test NULL pointer (should succeed per POSIX - validates clock ID only)
    let ret = sys_clock_getres(CLOCK_REALTIME, None);
    if ret == 0 {
        pass(b"CLOCK_GETRES_NULL");
    } else {
        println(b"CLOCK_GETRES_NULL:FAIL");
    }

    // Test invalid clock ID
    let ret = sys_clock_getres(999, Some(&mut ts));
    if ret == -22 {
        // -EINVAL
        pass(b"CLOCK_GETRES_EINVAL");
    } else {
        println(b"CLOCK_GETRES_EINVAL:FAIL");
    }
}

/// time() syscall (x86_64 only)
#[cfg(target_arch = "x86_64")]
fn test_time() {
    // Test with NULL pointer (just returns time)
    let ret = sys_time(None);
    // Time should be positive and reasonable (after year 2020: > 1577836800)
    if ret > 1577836800 {
        pass(b"TIME");
    } else {
        crate::harness::fail_num(b"TIME:FAIL: got ", ret);
    }
}
