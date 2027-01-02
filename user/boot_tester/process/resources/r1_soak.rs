//! Ring 1 scheduler, RCU tasklist, and sleeping-sync soak test
//!
//! Runs identically on `hk` and reference Linux:
//! - `R1_SCHED_RCU_SOAK`: 4 worker processes churn priority changes,
//!   `sched_yield`, short `fork`/`exit`/`wait4` cycles (RCU tasklist insert,
//!   reclaim, and `Cred`/`Mm`/`SignalStruct` teardown), `/proc` directory
//!   scans + `/proc/self/stat` reads (concurrent RCU tasklist walks), and
//!   pipe round-trips (waitqueue + mutex contention), bounded by a 15 s
//!   deadline so any lost wakeup or deadlock fails cleanly.

use crate::harness::T;
use hk_syscall::{
    CLOCK_MONOTONIC, O_DIRECTORY, O_RDONLY, Timespec, sys_clock_gettime, sys_close, sys_exit,
    sys_fork, sys_getdents64, sys_kill, sys_nanosleep, sys_open, sys_pipe2, sys_read,
    sys_sched_yield, sys_setpriority, sys_wait4, sys_write,
};

const WORKERS: usize = 4;
const ROUNDS: u32 = 40;
const PRIO_PROCESS: i32 = 0;
const WNOHANG: i32 = 1;

pub fn run_tests() {
    sched_rcu_soak();
}

fn now_ms() -> i64 {
    let mut ts = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    sys_clock_gettime(CLOCK_MONOTONIC, &mut ts);
    ts.tv_sec * 1000 + ts.tv_nsec / 1_000_000
}

fn scan_proc_once() -> bool {
    let fd = sys_open(c"/proc", O_RDONLY | O_DIRECTORY, 0);
    if fd < 0 {
        return false;
    }
    let mut buf = [0u8; 1024];
    let n = sys_getdents64(fd as u64, &mut buf);
    sys_close(fd as u64);
    if n <= 0 {
        return false;
    }
    let sfd = sys_open(c"/proc/self/stat", O_RDONLY, 0);
    if sfd < 0 {
        return false;
    }
    let mut sbuf = [0u8; 256];
    let sn = sys_read(sfd as u64, &mut sbuf);
    sys_close(sfd as u64);
    sn > 0
}

fn worker_body(idx: usize, rfd: i32, wfd: i32) -> ! {
    for r in 0..ROUNDS {
        // 1. Nice-value churn + yield (EEVDF weight updates & reschedule).
        let nice = if (r + idx as u32) & 1 == 0 { 0 } else { 5 };
        let _ = sys_setpriority(PRIO_PROCESS, 0, nice);
        sys_sched_yield();

        // 2. Short fork/exit/wait cycle (TASKLIST + RCU task/cred/mm churn).
        let child = sys_fork();
        if child < 0 {
            sys_exit(10);
        }
        if child == 0 {
            sys_sched_yield();
            sys_exit(0);
        }
        let mut st = 0i32;
        if sys_wait4(child, Some(&mut st), 0, None) != child || st != 0 {
            sys_exit(11);
        }

        // 3. Concurrent RCU tasklist walk via /proc + /proc/self/stat.
        if !scan_proc_once() {
            sys_exit(12);
        }

        // 4. Pipe token pass across workers (waitqueue / pipe mutex wakeups).
        let mut tok = [0u8; 1];
        if idx == 0 {
            tok[0] = (r & 0xff) as u8;
            if sys_write(wfd as u64, &tok) != 1 || sys_read(rfd as u64, &mut tok) != 1 {
                sys_exit(13);
            }
        } else if sys_read(rfd as u64, &mut tok) != 1 || sys_write(wfd as u64, &tok) != 1 {
            sys_exit(14);
        }
    }
    sys_exit(0);
}

fn sched_rcu_soak() {
    let mut t = T::new(b"R1_SCHED_RCU_SOAK");
    let mut pipes = [[0i32; 2]; WORKERS];
    for p in &mut pipes {
        if sys_pipe2(p, 0) != 0 {
            t.ok(b"pipe2", false, -1);
            return t.done();
        }
    }

    let mut pids = [0i64; WORKERS];
    for i in 0..WORKERS {
        let pid = sys_fork();
        if pid == 0 {
            let rfd = pipes[i][0];
            let wfd = pipes[(i + 1) % WORKERS][1];
            for (j, p) in pipes.iter().enumerate() {
                if j != i {
                    sys_close(p[0] as u64);
                }
                if j != (i + 1) % WORKERS {
                    sys_close(p[1] as u64);
                }
            }
            worker_body(i, rfd, wfd);
        }
        pids[i] = pid;
    }
    for p in &pipes {
        sys_close(p[0] as u64);
        sys_close(p[1] as u64);
    }

    let deadline = now_ms() + 15_000;
    let mut done = [false; WORKERS];
    let mut ok = 0usize;
    while now_ms() < deadline && done.iter().any(|d| !d) {
        for (i, &p) in pids.iter().enumerate() {
            let mut st = 0i32;
            if !done[i] && p > 0 && sys_wait4(p, Some(&mut st), WNOHANG, None) == p {
                done[i] = true;
                ok += usize::from(st == 0);
            }
        }
        let nap = Timespec {
            tv_sec: 0,
            tv_nsec: 2_000_000,
        };
        sys_nanosleep(&nap, None);
    }
    for (i, &p) in pids.iter().enumerate() {
        if !done[i] && p > 0 {
            sys_kill(p, 9);
            let mut st = 0i32;
            sys_wait4(p, Some(&mut st), 0, None);
        }
    }
    t.eq(b"workers ok", ok as i64, WORKERS as i64);
    t.done();
}
