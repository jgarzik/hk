//! What ptrace attach and seize refuse (Linux kernel/ptrace.c
//! ptrace_attach; run on hk and real Linux)
//!
//! - PTRACE_SEIZE_ERRNO: the task is looked up first (ESRCH, whatever
//!   the options); then a non-zero addr, an unknown option and option
//!   bits above the low 32 are EIO, and attach nothing
//! - PTRACE_ATTACH_ZOMBIE: PTRACE_ATTACH and PTRACE_SEIZE of a zombie
//!   are EPERM
//! - PTRACE_SETOPTIONS_ERRNO: PTRACE_SETOPTIONS refuses an unknown
//!   option, and option bits above the low 32, with EINVAL (Linux
//!   check_ptrace_options), and sets nothing

use crate::helpers::sleep_ms;
use crate::signal::jobctl::{in_child, kill_reap};
use hk_syscall::{
    P_PID, PTRACE_ATTACH, PTRACE_INTERRUPT, PTRACE_SEIZE, PTRACE_SETOPTIONS, SigInfo, WEXITED,
    Zeroable, sys_exit, sys_fork, sys_ptrace, sys_ptrace_raw, sys_wait4, sys_waitid,
};

const WNOWAIT: i32 = 0x0100_0000;
const EPERM: i64 = -1;
const ESRCH: i64 = -3;
const EIO: i64 = -5;
const EINVAL: i64 = -22;
/// PTRACE_O_TRACESYSGOOD
const TRACESYSGOOD: u64 = 1;
/// A pid no task has
const NO_PID: i64 = 0x3fff_fff0;
/// Not a ptrace option
const BAD_OPT: u64 = 1 << 30;

pub(super) fn run_tests() {
    in_child(b"PTRACE_SEIZE_ERRNO", seize_errno);
    in_child(b"PTRACE_ATTACH_ZOMBIE", attach_zombie);
    in_child(b"PTRACE_SETOPTIONS_ERRNO", setoptions_errno);
}

/// A child that sleeps in a loop
fn sleeper() -> i64 {
    let c = sys_fork();
    if c == 0 {
        loop {
            sleep_ms(5);
        }
    }
    c
}

/// PTRACE_SEIZE with `addr` and `data` as given
fn seize(pid: i64, addr: u64, data: u64) -> i64 {
    // SAFETY: numbers only: no memory of this process is named
    unsafe { sys_ptrace_raw(PTRACE_SEIZE.nr() as i64, pid, addr, data) }
}

fn setoptions_errno() -> i32 {
    let c = sleeper();
    // SAFETY: numbers only: no memory of this process is named
    let ptrace = |req: i64, data: u64| unsafe { sys_ptrace_raw(req, c, 0, data) };
    let set = |data: u64| ptrace(PTRACE_SETOPTIONS.nr() as i64, data);
    let mut st = 0i32;
    let steps = [
        seize(c, 0, 0) == 0,
        ptrace(PTRACE_INTERRUPT.nr() as i64, 0) == 0,
        // Its stop: options are set on a stopped tracee
        sys_wait4(c, Some(&mut st), 0, None) == c && st & 0xff == 0x7f,
        set(BAD_OPT) == EINVAL,
        set(1 << 32) == EINVAL,
        set(1 << 32 | TRACESYSGOOD) == EINVAL,
        set(TRACESYSGOOD) == 0,
    ];
    kill_reap(c);
    steps.iter().position(|ok| !ok).map_or(0, |i| i as i32 + 1)
}

fn seize_errno() -> i32 {
    let c = sleeper();
    let steps = [
        seize(NO_PID, 0, BAD_OPT) == ESRCH,
        seize(c, 8, 0) == EIO,
        seize(c, 0, BAD_OPT) == EIO,
        seize(c, 0, 1 << 32) == EIO,
        // None of them attached
        seize(c, 0, 0) == 0,
    ];
    kill_reap(c);
    steps.iter().position(|ok| !ok).map_or(0, |i| i as i32 + 1)
}

fn attach_zombie() -> i32 {
    let c = sys_fork();
    if c == 0 {
        sys_exit(0);
    }
    // A zombie, left to reap
    let mut si = SigInfo::zeroed();
    if sys_waitid(P_PID, c as u64, Some(&mut si), WEXITED | WNOWAIT, None) != 0 {
        return 1;
    }
    let attach = sys_ptrace(PTRACE_ATTACH, c, 0, 0);
    let seized = sys_ptrace(PTRACE_SEIZE, c, 0, 0);
    sys_wait4(c, None, 0, None);
    if attach != EPERM {
        return 2;
    }
    if seized != EPERM {
        return 3;
    }
    0
}
