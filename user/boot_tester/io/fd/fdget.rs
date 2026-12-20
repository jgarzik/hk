//! Descriptor lookups with no lock (Linux fs/file.c fdget,
//! __fget_files_rcu): a table shared through CLONE_FILES grows and
//! changes under another task's lookups
//!
//! Tests:
//! - FDGET_SHARED_GROW: while a CLONE_FILES child grows the table
//!   (dup2 to ever higher descriptors) and closes what it made, the
//!   parent's walks from a directory descriptor it keeps open
//!   (fstatat, openat) never fail

use crate::harness::verdict;
use crate::harness::verdict_detail;
use hk_syscall::{
    O_DIRECTORY, O_RDONLY, Stat, sys_clone, sys_close, sys_dup, sys_dup3, sys_exit, sys_fork,
    sys_fstatat, sys_lseek, sys_open, sys_openat, sys_wait4,
};

const CLONE_FILES: u64 = 0x400;
const SIGCHLD: u64 = 17;
/// Rounds, each in a new process whose copied table starts small
const ROUNDS: usize = 8;
/// Lookups per round
const LOOKUPS: usize = 4000;

pub fn run_tests() {
    dup();
    let mut bad = 0i64;
    for _ in 0..ROUNDS {
        let pid = sys_fork();
        if pid == 0 {
            sys_exit(round() as u64);
        }
        let mut st = 0;
        sys_wait4(pid, Some(&mut st), 0, None);
        if st != 0 {
            bad = i64::from(st);
            break;
        }
    }
    verdict(b"FDGET_SHARED_GROW", bad == 0, bad);
}

/// One round: 0, or what went wrong
fn round() -> i64 {
    let dir = sys_open(c"/", O_RDONLY | O_DIRECTORY, 0) as i32;
    if dir < 0 {
        return 1;
    }
    let pid = sys_clone(CLONE_FILES | SIGCHLD, None, None);
    if pid == 0 {
        sys_exit(grow(dir));
    }
    let mut st = Stat::default();
    let mut r = 0;
    for i in 0..LOOKUPS {
        let n = if i % 2 == 0 {
            sys_fstatat(dir, c"dev", &mut st, 0)
        } else {
            let fd = sys_openat(dir, c"dev", O_RDONLY, 0);
            if fd >= 0 {
                sys_close(fd as u64);
            }
            fd.min(0)
        };
        if n < 0 {
            r = 1000 - n;
            break;
        }
    }
    let mut cst = 0;
    sys_wait4(pid, Some(&mut cst), 0, None);
    if r == 0 && cst != 0 { 2 } else { r }
}

/// The child: grow the shared table step by step, closing as it goes
fn grow(dir: i32) -> u64 {
    let mut fd = 70;
    while fd < 1000 {
        if sys_dup3(dir, fd, 0) != i64::from(fd) {
            return 3;
        }
        if fd % 3 == 0 {
            sys_close(fd as u64);
        }
        fd += 37;
    }
    0
}

fn dup() {
    let fd = sys_open(c"/test.txt", O_RDONLY, 0);
    if fd < 0 {
        verdict_detail(b"GEN_DUP", false, fd);
        return;
    }
    let d = sys_dup(fd as i32);
    // The duplicate shares the file offset
    let shared = d > fd && sys_lseek(fd as i32, 3, 0) == 3 && sys_lseek(d as i32, 0, 1) == 3;
    sys_close(fd as u64);
    if d >= 0 {
        sys_close(d as u64);
    }
    verdict_detail(b"GEN_DUP", shared, d);
}
