//! clone flag dependencies, clone3 size validation, and what a clone
//! waits for and writes (run on hk and real Linux)
//!
//! - VFORK_KILLABLE: SIGKILL ends a parent that waits for its vfork
//!   child to exec or exit (Linux wait_for_vfork_done: TASK_KILLABLE),
//!   while the child lives on
//! - CLONE_TID_FAULT_QUIET: a clone whose parent_tid and child_tid
//!   pointers cannot be written makes the child all the same (Linux
//!   ignores put_user's result) and puts nothing in the kernel log

use crate::harness::{R, check, pass, report_r};
use crate::helpers::{print, print_num, println, sleep_ms};
use crate::signal::jobctl::in_child;
use hk_syscall::{
    CLONE_CHILD_SETTID, CLONE_PARENT_SETTID, CLONE_SIGHAND, CLONE_VFORK, PR_SET_CHILD_SUBREAPER,
    clone_raw, sys_clone, sys_exit, sys_fork, sys_kill, sys_pipe2, sys_prctl, sys_read,
    sys_setpgid, sys_syslog, sys_wait4, sys_write,
};
use hk_syscall::{SYS_CLONE3, syscall6};

const SIGKILL: u32 = 9;
const SIGCHLD: u64 = 17;
const WNOHANG: i32 = 1;
const SYSLOG_ACTION_READ_ALL: i32 = 3;
/// Never mapped: below mmap_min_addr
const UNMAPPED: u64 = 8;

pub fn run_tests() {
    test_clone3_big_struct();
    clone_flag_deps();
    in_child(b"VFORK_KILLABLE", vfork_killable);
    report_r(b"CLONE_TID_FAULT_QUIET", clone_tid_quiet());
}

/// clone with `flags`: the child (if the kernel made one) exits at once
/// and is reaped; the result
fn clone_try(flags: u64) -> i64 {
    let r = sys_clone(flags, None, None);
    if r == 0 {
        sys_exit(0);
    }
    if r > 0 {
        let mut st = 0i32;
        sys_wait4(r, Some(&mut st), 0x4000_0000, None); // __WALL
    }
    r
}

/// CLONE_THREAD needs CLONE_SIGHAND, CLONE_SIGHAND needs CLONE_VM
fn clone_flag_deps() {
    const CLONE_THREAD: u64 = 0x0001_0000;
    const EINVAL: i64 = -22;
    let thread = clone_try(CLONE_THREAD);
    let sighand = clone_try(CLONE_SIGHAND | SIGCHLD);
    crate::harness::verdict(
        b"CLONE_FLAG_DEPS",
        thread == EINVAL && sighand == EINVAL,
        if thread != EINVAL { thread } else { sighand },
    );
}

/// clone3 with a struct larger than any the kernel knows (Linux
/// copy_struct_from_user): a zero tail is accepted, a nonzero byte in it
/// is E2BIG, and a size over a page is E2BIG
fn test_clone3_big_struct() {
    // 13 words: 104 bytes, past every clone_args version
    let mut a = [0u64; 13];
    a[4] = SIGCHLD; // exit_signal
    // SAFETY: a fork; the kernel reads 104 bytes of `a`, or refuses the size
    let clone3 =
        |a: &[u64; 13], size| unsafe { syscall6(SYS_CLONE3, a.as_ptr() as u64, size, 0, 0, 0, 0) };
    let pid = clone3(&a, 104);
    if pid == 0 {
        sys_exit(0);
    }
    let mut st = 0i32;
    let zero_tail_ok = pid > 0 && sys_wait4(pid, Some(&mut st), 0, None) == pid;
    a[12] = 1;
    let tail = clone3(&a, 104);
    if tail == 0 {
        sys_exit(0);
    }
    let big = clone3(&a, 4097);
    if big == 0 {
        sys_exit(0);
    }
    if zero_tail_ok && tail == -7 && big == -7 {
        pass(b"CLONE3_BIG_STRUCT");
    } else {
        print(b"CLONE3_BIG_STRUCT:FAIL: zero tail ");
        print_num(pid);
        print(b" nonzero tail ");
        print_num(tail);
        print(b" over a page ");
        print_num(big);
        println(b"");
    }
}

/// The step that failed, 0 if none. Runs as a child subreaper: the
/// vfork child comes to it when its parent dies.
fn vfork_killable() -> i32 {
    if sys_prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) != 0 {
        return 1;
    }
    let mut p = [0i32; 2];
    sys_pipe2(&mut p, 0);
    let parent = sys_fork();
    if parent == 0 {
        // Its own group, which its child joins: one kill ends both
        sys_setpgid(0, 0);
        let c = sys_clone(CLONE_VFORK | SIGCHLD, None, None);
        if c == 0 {
            // Running: the parent waits for this exit, 30 s away
            sys_write(p[1] as u64, b"x");
            sleep_ms(30_000);
        }
        sys_exit(0);
    }
    let mut b = [0u8; 1];
    if sys_read(p[0] as u64, &mut b) != 1 {
        return 2;
    }
    sys_kill(parent, SIGKILL);
    let mut st = 0i32;
    let mut got = 0;
    for _ in 0..200 {
        got = sys_wait4(parent, Some(&mut st), WNOHANG, None);
        if got != 0 {
            break;
        }
        sleep_ms(10);
    }
    // The child goes now, and with it a parent that still waits
    sys_kill(-parent, SIGKILL);
    if got == 0 {
        sys_wait4(parent, Some(&mut st), 0, None);
    }
    sys_wait4(-1, None, 0, None);
    if got != parent {
        return 3;
    }
    if st != SIGKILL as i32 {
        return 4;
    }
    0
}

fn clone_tid_quiet() -> R {
    let flags = CLONE_PARENT_SETTID | CLONE_CHILD_SETTID | SIGCHLD;
    // SAFETY: a fork (no CLONE_VM); both tid addresses are ones the
    // kernel cannot write
    let c = unsafe { clone_raw(flags, 0, UNMAPPED, UNMAPPED, 0) };
    if c == 0 {
        sys_exit(0);
    }
    check(b"clone", c > 0, c)?;
    let mut st = 0i32;
    let w = sys_wait4(c, Some(&mut st), 0, None);
    check(b"child exit", w == c && st == 0, i64::from(st))?;
    // The log's tail: what the clone printed would be at its end
    let mut log = [0u8; 4096];
    let n = sys_syslog(SYSLOG_ACTION_READ_ALL, &mut log);
    check(b"syslog", n >= 0, n)?;
    let said = log[..n as usize]
        .windows(19)
        .any(|w| w == b"SETTID write failed");
    check(b"log line", !said, 1)
}
