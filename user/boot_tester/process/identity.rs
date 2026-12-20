//! PID, parent, process group and session of init

use crate::harness::{fail_num, pass};
use crate::helpers::{print, print_num, println};
use core::sync::atomic::AtomicI32;
use hk_syscall::{
    sys_getpgid, sys_getpid, sys_getppid, sys_getsid, sys_set_tid_address, sys_setsid,
};

pub fn run_tests() {
    // Before setsid, init inherits both group and session 0 from init_task.
    const ESRCH: i64 = -3;
    for (name, got, want) in [
        (b"GETPID" as &[u8], sys_getpid(), 1),
        (b"GETPPID", sys_getppid(), 0),
        (b"GETPGID", sys_getpgid(0), 0),
        (b"GETSID", sys_getsid(0), 0),
        (b"GETPGID_EXPLICIT", sys_getpgid(1), 0),
        (b"GETSID_EXPLICIT", sys_getsid(1), 0),
        (b"GETPGID_ESRCH", sys_getpgid(999), ESRCH),
        (b"GETSID_ESRCH", sys_getsid(999), ESRCH),
    ] {
        crate::harness::verdict(name, got == want, got);
    }
    test_setsid_eperm();
    test_set_tid_address();
}

/// setsid: init (pgid 0) may create its own session once; after
/// that it is a process group leader and a second setsid() fails EPERM
fn test_setsid_eperm() {
    let first = sys_setsid();
    let second = sys_setsid();
    print(b"setsid() = ");
    print_num(first);
    print(b", again = ");
    print_num(second);
    if first == 1 && second == -1 && sys_getpgid(0) == 1 && sys_getsid(0) == 1 {
        pass(b"SETSID_EPERM");
    } else {
        println(b"SETSID_EPERM:FAIL");
    }
}

/// set_tid_address syscall - set clear_child_tid pointer
///
/// This syscall sets the address that will receive 0 when the thread exits,
/// and returns the caller's TID.
#[inline(never)]
fn test_set_tid_address() {
    static WORD: AtomicI32 = AtomicI32::new(-1);
    let ret = sys_set_tid_address(&WORD);

    // set_tid_address returns the current TID
    // For init (PID 1), TID should also be 1
    if ret > 0 {
        print(b"set_tid_address() returned TID=");
        print_num(ret);
        pass(b"SET_TID_ADDRESS");
    } else {
        fail_num(b"SET_TID_ADDRESS:FAIL ret=", ret);
    }
}
