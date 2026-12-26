//! A process group orphaned by an exit (run on hk and real Linux)
//!
//! A group is orphaned once no member has a parent in another group of
//! its session. If an exit orphans a group with a stopped member, every
//! process of the group gets SIGHUP, then SIGCONT (Linux
//! kill_orphaned_pgrp). The stopped job here has SIGHUP at its default,
//! so it dies of it once the SIGCONT resumes it.
//!
//! - ORPHAN_PGRP_REPARENT: the job's parent, the session's only process
//!   outside the job's group, exits (Linux reparent_leader)
//! - ORPHAN_PGRP_EXIT: the leader of the job's group, its only member
//!   with a parent outside the group, exits (Linux exit_notify)

use crate::signal::jobctl::{in_child, kill_reap, wait_within};
use hk_syscall::{
    PR_SET_CHILD_SUBREAPER, sys_exit, sys_fork, sys_getpid, sys_kill, sys_pipe2, sys_prctl,
    sys_read, sys_setpgid, sys_setsid, sys_wait4, sys_write,
};

const SIGHUP: i32 = 1;
const SIGSTOP: u32 = 19;
const WUNTRACED: i32 = 2;

pub fn run_tests() {
    in_child(b"ORPHAN_PGRP_REPARENT", reparent);
    in_child(b"ORPHAN_PGRP_EXIT", leader_exit);
}

/// Stop, in the caller's own new group if `own`; exit 0 if resumed with
/// no SIGHUP
fn job(own: bool) -> ! {
    if own {
        sys_setpgid(0, 0);
    }
    sys_kill(sys_getpid(), SIGSTOP);
    sys_exit(0);
}

/// Child `c` has stopped
fn stopped(c: i64) -> bool {
    let mut st = 0i32;
    sys_wait4(c, Some(&mut st), WUNTRACED, None) == c && st & 0xff == 0x7f
}

/// A pipe: (read end, write end)
fn pipe() -> (u64, u64) {
    let mut p = [0i32; 2];
    sys_pipe2(&mut p, 0);
    (p[0] as u64, p[1] as u64)
}

/// Tell the test process the job's pid
fn tell(wr: u64, j: i64) {
    sys_write(wr, &j);
}

/// The job whose pid `rd` gives, adopted by this process (a child
/// subreaper) once `shell` has exited, died of SIGHUP; one that is
/// still stopped is killed
fn hung_up(shell: i64, rd: u64) -> i32 {
    let mut st = 0i32;
    if sys_wait4(shell, Some(&mut st), 0, None) != shell || st != 0 {
        return 2;
    }
    let mut j = 0i64;
    if sys_read(rd, &mut j) != 8 {
        return 3;
    }
    if wait_within(j, &mut st, 0) != j {
        kill_reap(j);
        return 4;
    }
    if st != SIGHUP {
        return 5;
    }
    0
}

fn reparent() -> i32 {
    if sys_prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) != 0 {
        return 1;
    }
    let (rd, wr) = pipe();
    let shell = sys_fork();
    if shell == 0 {
        sys_setsid();
        let j = sys_fork();
        if j == 0 {
            job(true);
        }
        tell(wr, j);
        sys_exit(u64::from(!stopped(j)));
    }
    hung_up(shell, rd)
}

fn leader_exit() -> i32 {
    if sys_prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) != 0 {
        return 1;
    }
    let (rd, wr) = pipe();
    let shell = sys_fork();
    if shell == 0 {
        sys_setsid();
        let leader = sys_fork();
        if leader == 0 {
            sys_setpgid(0, 0);
            let j = sys_fork();
            if j == 0 {
                job(false);
            }
            tell(wr, j);
            sys_exit(u64::from(!stopped(j)));
        }
        // Alive, in another group of the session, while the leader exits
        let mut st = 0i32;
        let ok = sys_wait4(leader, Some(&mut st), 0, None) == leader && st == 0;
        sys_exit(u64::from(!ok));
    }
    hung_up(shell, rd)
}
