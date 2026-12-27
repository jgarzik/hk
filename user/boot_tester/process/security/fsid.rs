//! fsuid and fsgid follow the effective ids (Linux kernel/sys.c
//! __sys_setreuid, __sys_setresuid and the gid twins)
//!
//! - SETRE_FSID: after setfsuid, a setresuid that changes nothing
//!   leaves fsuid alone; setreuid(-1, -1) and a setresuid that changes
//!   only the saved uid set it to the effective uid; the gid calls
//!   likewise

use crate::harness::report_step;
use hk_syscall::{
    sys_exit, sys_fork, sys_setfsgid, sys_setfsuid, sys_setregid, sys_setresgid, sys_setresuid,
    sys_setreuid, sys_wait4,
};

/// -1: leave this id (set*id), or an invalid id that changes nothing
/// (setfsuid, which then only returns the current one)
const NONE: u32 = u32::MAX;

pub fn run_tests() {
    let pid = sys_fork();
    if pid == 0 {
        sys_exit(fsid());
    }
    let mut st = 0i32;
    sys_wait4(pid, Some(&mut st), 0, None);
    let step = if st & 0x7f == 0 {
        (st >> 8) & 0xff
    } else {
        255
    };
    report_step(b"SETRE_FSID", i64::from(step));
}

/// The failed step, 0 if none (in a child: it changes its ids)
fn fsid() -> u64 {
    let fsuid = || sys_setfsuid(NONE);
    let fsgid = || sys_setfsgid(NONE);
    sys_setfsuid(1000);
    if fsuid() != 1000 {
        return 1;
    }
    if sys_setresuid(NONE, NONE, NONE) != 0 || fsuid() != 1000 {
        return 2;
    }
    if sys_setreuid(NONE, NONE) != 0 || fsuid() != 0 {
        return 3;
    }
    sys_setfsuid(1000);
    if sys_setresuid(NONE, NONE, 5) != 0 || fsuid() != 0 {
        return 4;
    }
    sys_setfsgid(1000);
    if fsgid() != 1000 {
        return 5;
    }
    if sys_setresgid(NONE, NONE, NONE) != 0 || fsgid() != 1000 {
        return 6;
    }
    if sys_setregid(NONE, NONE) != 0 || fsgid() != 0 {
        return 7;
    }
    sys_setfsgid(1000);
    if sys_setresgid(NONE, NONE, 5) != 0 || fsgid() != 0 {
        return 8;
    }
    0
}
