//! PID, parent, process group and session of init

use crate::harness::{fail_num, pass};
use crate::helpers::{print, print_num, println};
use core::sync::atomic::AtomicI32;
use hk_syscall::{
    sys_getpgid, sys_getpid, sys_getppid, sys_getsid, sys_set_tid_address, sys_setsid,
};

pub fn run_tests() {
    test_getpid();
    test_getppid();
    test_getpgid();
    test_getsid();
    test_getpgid_explicit();
    test_getsid_explicit();
    test_getpgid_esrch();
    test_getsid_esrch();
    test_setsid_eperm();
    test_set_tid_address();
}

/// getpid syscall
fn test_getpid() {
    let pid = sys_getpid();
    print(b"getpid() = ");
    print_num(pid);
    if pid == 1 {
        pass(b"GETPID");
    } else {
        println(b"GETPID:FAIL");
    }
}

/// getppid syscall
fn test_getppid() {
    let ppid = sys_getppid();
    print(b"getppid() = ");
    print_num(ppid);
    // Init process (PID 1) should have ppid=0 (no parent)
    if ppid == 0 {
        pass(b"GETPPID");
    } else {
        println(b"GETPPID:FAIL");
    }
}

/// getpgid syscall
fn test_getpgid() {
    let pgid = sys_getpgid(0);
    print(b"getpgid(0) = ");
    print_num(pgid);
    // Init starts in init_task's process group 0 (Linux init/init_task.c)
    if pgid == 0 {
        pass(b"GETPGID");
    } else {
        println(b"GETPGID:FAIL");
    }
}

/// getsid syscall
fn test_getsid() {
    let sid = sys_getsid(0);
    print(b"getsid(0) = ");
    print_num(sid);
    // Init starts in init_task's session 0 until it calls setsid()
    if sid == 0 {
        pass(b"GETSID");
    } else {
        println(b"GETSID:FAIL");
    }
}

/// getpgid with explicit PID
fn test_getpgid_explicit() {
    let pgid_explicit = sys_getpgid(1);
    print(b"getpgid(1) = ");
    print_num(pgid_explicit);
    if pgid_explicit == 0 {
        pass(b"GETPGID_EXPLICIT");
    } else {
        println(b"GETPGID_EXPLICIT:FAIL");
    }
}

/// getsid with explicit PID
fn test_getsid_explicit() {
    let sid_explicit = sys_getsid(1);
    print(b"getsid(1) = ");
    print_num(sid_explicit);
    if sid_explicit == 0 {
        pass(b"GETSID_EXPLICIT");
    } else {
        println(b"GETSID_EXPLICIT:FAIL");
    }
}

/// getpgid with invalid PID
fn test_getpgid_esrch() {
    let pgid_invalid = sys_getpgid(999);
    print(b"getpgid(999) = ");
    print_num(pgid_invalid);
    if pgid_invalid == -3 {
        // ESRCH
        pass(b"GETPGID_ESRCH");
    } else {
        println(b"GETPGID_ESRCH:FAIL");
    }
}

/// getsid with invalid PID
fn test_getsid_esrch() {
    let sid_invalid = sys_getsid(999);
    print(b"getsid(999) = ");
    print_num(sid_invalid);
    if sid_invalid == -3 {
        // ESRCH
        pass(b"GETSID_ESRCH");
    } else {
        println(b"GETSID_ESRCH:FAIL");
    }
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
