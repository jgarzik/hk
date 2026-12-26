//! A traced pid namespace init (Linux kernel/signal.c sig_ignored,
//! force_sig_info_to_task, get_signal)
//!
//! Each test runs in a forked process X whose child Y is pid 1 of a new
//! namespace and has X trace it (PTRACE_TRACEME).
//! - PIDNS_INIT_TRACED_SIGNAL: a signal Y sends itself with its action
//!   SIG_DFL is dropped on arrival, but not while Y is traced: Y stops
//!   for X with it. Resumed with it, Y is not killed (still
//!   SIGNAL_UNKILLABLE) and runs on.
//! - PIDNS_INIT_TRACED_FAULT: a fault's forced signal does not lift a
//!   traced init's protection: X sees SIGSEGV, and Y resumed with it
//!   faults again, alive.

use super::pidns::{ns_child, outer};
use crate::signal::jobctl::{kill_reap, wait_within};
use hk_syscall::{PTRACE_CONT, PTRACE_TRACEME, sys_getpid, sys_kill, sys_ptrace};

const SIGUSR1: i32 = 10;
const SIGSEGV: i32 = 11;
/// Never mapped: below mmap_min_addr
const UNMAPPED: usize = 8;

pub(super) fn run_tests() {
    outer(b"PIDNS_INIT_TRACED_SIGNAL", traced_signal);
    outer(b"PIDNS_INIT_TRACED_FAULT", traced_fault);
}

/// A wait4 status: stopped by `sig`
const fn stopped(sig: i32) -> i32 {
    (sig << 8) | 0x7f
}

/// Tracee `c`'s next wait status within 5 s is `want`; one that is not,
/// and still stopped, is killed and reaped
fn reports(c: i64, want: i32) -> bool {
    let mut st = 0i32;
    let got = wait_within(c, &mut st, 0);
    if got == c && st == want {
        return true;
    }
    if got != c || st & 0xff == 0x7f {
        kill_reap(c);
    }
    false
}

fn traced_signal() -> i32 {
    let c = ns_child(|| {
        sys_ptrace(PTRACE_TRACEME, 0, 0, 0);
        sys_kill(sys_getpid(), SIGUSR1 as u32);
        7
    });
    if c <= 0 {
        return 1;
    }
    if !reports(c, stopped(SIGUSR1)) {
        return 2;
    }
    sys_ptrace(PTRACE_CONT, c, 0, SIGUSR1 as u64);
    if !reports(c, 7 << 8) {
        return 3;
    }
    0
}

fn traced_fault() -> i32 {
    let c = ns_child(|| {
        sys_ptrace(PTRACE_TRACEME, 0, 0, 0);
        // SAFETY: not one: the read faults, which is the test
        unsafe { core::ptr::read_volatile(UNMAPPED as *const u8) };
        7
    });
    if c <= 0 {
        return 1;
    }
    if !reports(c, stopped(SIGSEGV)) {
        return 2;
    }
    sys_ptrace(PTRACE_CONT, c, 0, SIGSEGV as u64);
    if !reports(c, stopped(SIGSEGV)) {
        return 3;
    }
    kill_reap(c);
    0
}
