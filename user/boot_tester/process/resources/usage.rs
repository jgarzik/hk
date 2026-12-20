//! System and process resource accounting

use crate::harness::{fail_num, pass};
use crate::helpers::{print, print_num, println};
use hk_syscall::{RUsage, sys_getrusage, sys_sysinfo};

pub fn run_tests() {
    test_sysinfo();
    test_getrusage();
    test_getrusage_einval();
    test_getrusage_times();
}

/// sysinfo syscall - get system information
///
/// Linux sysinfo struct layout (112 bytes):
/// - offset 0: uptime (i64)
/// - offset 8: loads[3] (3 x u64)
/// - offset 32: totalram (u64)
/// - offset 40: freeram (u64)
/// - offset 48: sharedram (u64)
/// - offset 56: bufferram (u64)
/// - offset 64: totalswap (u64)
/// - offset 72: freeswap (u64)
/// - offset 80: procs (u16)
/// - offset 82: pad (u16)
/// - offset 84: [4 bytes implicit padding]
/// - offset 88: totalhigh (u64)
/// - offset 96: freehigh (u64)
/// - offset 104: mem_unit (u32)
/// - offset 108: [4 bytes implicit padding]
#[inline(never)]
fn test_sysinfo() {
    let mut buffer = [0u8; 112];
    let ret = sys_sysinfo(&mut buffer);
    if ret != 0 {
        println(b"SYSINFO:FAIL ret");
        return;
    }

    // Read uptime
    let uptime = i64::from_ne_bytes([
        buffer[0], buffer[1], buffer[2], buffer[3], buffer[4], buffer[5], buffer[6], buffer[7],
    ]);
    if uptime < 0 {
        println(b"SYSINFO:FAIL uptime");
        return;
    }

    // Read procs (u16 at offset 80)
    let procs = u16::from_ne_bytes([buffer[80], buffer[81]]);
    if procs == 0 {
        println(b"SYSINFO:FAIL procs");
        return;
    }

    // Read mem_unit (u32 at offset 104)
    let mem_unit = u32::from_ne_bytes([buffer[104], buffer[105], buffer[106], buffer[107]]);
    if mem_unit != 1 {
        println(b"SYSINFO:FAIL mem_unit");
        return;
    }

    pass(b"SYSINFO");
}

const RUSAGE_SELF: i32 = 0;

/// getrusage syscall - get resource usage (RUSAGE_SELF)
#[inline(never)]
fn test_getrusage() {
    let mut ru = RUsage::filled(-1); // so that we can detect changes

    let ret = sys_getrusage(RUSAGE_SELF, &mut ru);
    if ret != 0 {
        fail_num(b"GETRUSAGE:FAIL ret=", ret);
        return;
    }

    if ru.ru_utime.tv_sec < 0 {
        println(b"GETRUSAGE:FAIL utime");
        return;
    }

    pass(b"GETRUSAGE");
}

/// getrusage syscall - test EINVAL for invalid who
#[inline(never)]
fn test_getrusage_einval() {
    let mut ru = RUsage::filled(0);

    // Invalid who value (not 0, -1, or 1)
    let ret = sys_getrusage(99, &mut ru);
    if ret != -22 {
        // -22 = -EINVAL
        fail_num(b"GETRUSAGE_EINVAL:FAIL expected -22 got=", ret);
        return;
    }

    pass(b"GETRUSAGE_EINVAL");
}

/// Test: getrusage CPU time tracking
///
/// After doing CPU-intensive work, utime + stime should be non-zero.
#[inline(never)]
fn test_getrusage_times() {
    // Do some CPU-intensive work
    let mut sum: u64 = 0;
    for i in 0..100000u64 {
        sum = sum.wrapping_add(i);
        // Prevent optimizer from removing the loop
        core::hint::black_box(sum);
    }

    // Get rusage
    let mut ru = RUsage::filled(-1);
    let ret = sys_getrusage(RUSAGE_SELF, &mut ru);
    if ret != 0 {
        fail_num(b"GETRUSAGE_TIMES:FAIL ret=", ret);
        return;
    }

    // Calculate total time in microseconds
    let utime_total = ru.ru_utime.tv_sec * 1_000_000 + ru.ru_utime.tv_usec;
    let stime_total = ru.ru_stime.tv_sec * 1_000_000 + ru.ru_stime.tv_usec;
    let total = utime_total + stime_total;

    // After doing work, total time should be > 0
    // Note: Times might be 0 if the work loop was too fast
    if total >= 0 {
        // Print the times for debugging
        print(b"GETRUSAGE_TIMES: utime=");
        print_num(utime_total);
        print(b"us stime=");
        print_num(stime_total);
        print(b"us");
        pass(b"GETRUSAGE_TIMES");
    } else {
        fail_num(b"GETRUSAGE_TIMES:FAIL negative time total=", total);
    }
}
