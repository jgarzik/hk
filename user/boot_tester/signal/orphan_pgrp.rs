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
//! - ORPHAN_PGRP_ZOMBIE_LEADER: a process whose leader exited while
//!   another of its threads lives still ties its group to the session
//!   (Linux will_become_orphaned_pgrp: exit_state and
//!   thread_group_empty): the exit of another member with a parent
//!   outside the group orphans nothing

use crate::helpers::{read_file, sleep_ms};
use crate::path::Path;
use crate::signal::jobctl::{in_child, kill_reap, wait_within};
use crate::thread::Thread;
use hk_syscall::{
    PR_SET_CHILD_SUBREAPER, sys_close, sys_exit, sys_exit_group, sys_fork, sys_getpid, sys_kill,
    sys_pipe2, sys_prctl, sys_read, sys_setpgid, sys_setsid, sys_wait4, sys_write,
};

const SIGHUP: i32 = 1;
const SIGSTOP: u32 = 19;
const WUNTRACED: i32 = 2;

pub fn run_tests() {
    in_child(b"ORPHAN_PGRP_REPARENT", reparent);
    in_child(b"ORPHAN_PGRP_EXIT", leader_exit);
    in_child(b"ORPHAN_PGRP_ZOMBIE_LEADER", zombie_leader);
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
    job_hung_up(rd)
}

/// The job whose pid `rd` gives, adopted by this process, died of
/// SIGHUP; one that is still stopped is killed
fn job_hung_up(rd: u64) -> i32 {
    let mut st = 0i32;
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

/// The state letter of process `pid` in /proc/<pid>/stat, 0 if it
/// cannot be read
fn state(pid: i64) -> u8 {
    let mut b = [0u8; 256];
    let path: Path = Path::new().with(b"/proc/").with(pid).with(b"/stat");
    let n = read_file(&path, &mut b);
    let s = &b[..usize::try_from(n).unwrap_or(0)];
    // After the name's closing parenthesis and a space
    let at = s.iter().rposition(|&c| c == b')');
    at.and_then(|i| s.get(i + 2)).copied().unwrap_or(0)
}

static LATE: Thread = Thread::new();

/// A thread that outlives its process's leader: once the leader is a
/// zombie it says so (1) on pipe end `wr`, 0 if that never shows
extern "C" fn outlive(wr: u64) -> ! {
    let pid = sys_getpid();
    let mut seen = 0i64;
    for _ in 0..2500 {
        if state(pid) == b'Z' {
            seen = 1;
            break;
        }
        sleep_ms(2);
    }
    sys_write(wr, &seen);
    loop {
        sleep_ms(5);
    }
}

/// The session leader's part: process `m` leads the job's group and is
/// the job's parent; its leader exits and a second thread lives on.
/// Then `x`, a child of this process in the job's group, exits. The
/// group is not orphaned by that (`m` still has this process for a
/// parent), so the job stays stopped. 0, or the failed step
fn anchored(wr: u64) -> u64 {
    // From `m`: the job's pid, then whether its leader is a zombie
    let (rd, mwr) = pipe();
    let m = sys_fork();
    if m == 0 {
        sys_setpgid(0, 0);
        let j = sys_fork();
        if j == 0 {
            job(false);
        }
        if !stopped(j) {
            sys_exit_group(1);
        }
        tell(mwr, j);
        if LATE.start(outlive, mwr) < 0 {
            sys_exit_group(1);
        }
        // The leader alone
        sys_exit(0);
    }
    sys_close(mwr);
    let (mut j, mut seen) = (0i64, 0i64);
    if sys_read(rd, &mut j) != 8 {
        kill_reap(m);
        return 1;
    }
    tell(wr, j);
    if sys_read(rd, &mut seen) != 8 || seen != 1 {
        kill_reap(m);
        return 2;
    }
    let x = sys_fork();
    if x == 0 {
        sys_exit(u64::from(sys_setpgid(0, m as u64) != 0));
    }
    let mut st = 0i32;
    let exited = sys_wait4(x, Some(&mut st), 0, None) == x && st == 0;
    let still = state(j) == b'T';
    kill_reap(m);
    match (exited, still) {
        (false, _) => 3,
        (true, false) => 4,
        (true, true) => 0,
    }
}

fn zombie_leader() -> i32 {
    if sys_prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) != 0 {
        return 1;
    }
    let (rd, wr) = pipe();
    let shell = sys_fork();
    if shell == 0 {
        sys_setsid();
        sys_exit(anchored(wr));
    }
    let mut st = 0i32;
    if sys_wait4(shell, Some(&mut st), 0, None) != shell {
        return 2;
    }
    if st != 0 {
        return 10 + (st >> 8);
    }
    // `m` is dead: now the group is orphaned
    job_hung_up(rd)
}
