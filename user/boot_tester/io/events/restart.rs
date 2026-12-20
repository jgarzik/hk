//! Waits taken up again after a stop (hk and Linux restart_syscall(2)):
//! SIGSTOP and SIGCONT without a handler do not start a timeout over,
//! and poll(2) tells a handler's EINTR from what it found

use core::sync::atomic::AtomicU32;
use hk_syscall::{
    PollFd, Timespec, sys_exit, sys_fork, sys_futex, sys_kill, sys_nanosleep, sys_pipe, sys_poll,
    sys_wait4,
};

use crate::harness::T;
use crate::helpers::sleep_ms;
use crate::net::sk::{close, now_ms};

const SIGSTOP: u32 = 19;
const SIGCONT: u32 = 18;
/// The waits' length, and the stop within
const WAIT_MS: u64 = 1500;
const STOP_MS: u64 = 1000;

/// A test and its name
type Case = (&'static [u8], fn(i32));

pub fn run_tests() {
    test_stop();
    test_revents();
}

fn poll_wait(fd: i32) {
    sys_poll(
        core::slice::from_mut(&mut PollFd::new(fd, 1)),
        WAIT_MS as i32,
    );
}

fn ts() -> Timespec {
    Timespec {
        tv_sec: WAIT_MS as i64 / 1000,
        tv_nsec: WAIT_MS as i64 % 1000 * 1_000_000,
    }
}

fn sleep_wait(_: i32) {
    sys_nanosleep(&ts(), None);
}

fn futex_wait(_: i32) {
    const FUTEX_WAIT_PRIVATE: u32 = 128;
    let w = AtomicU32::new(0);
    sys_futex(&w, FUTEX_WAIT_PRIVATE, 0, Some(&ts()), None, 0);
}

/// Each wait in a child of its own, all stopped together. The child
/// exits with its wait's length in units of 50 ms
fn test_stop() {
    let mut t = T::new(b"RESTART_AFTER_STOP");
    let mut p = [-1i32; 2];
    sys_pipe(&mut p);
    let waits: [Case; 3] = [
        (b"poll", poll_wait),
        (b"nanosleep", sleep_wait),
        (b"futex", futex_wait),
    ];
    let pids = waits.map(|(_, f)| {
        let pid = sys_fork();
        if pid == 0 {
            let t0 = now_ms();
            f(p[0]);
            sys_exit(((now_ms() - t0) / 50).min(255));
        }
        pid
    });
    sleep_ms(200);
    for pid in pids {
        sys_kill(pid, SIGSTOP);
    }
    sleep_ms(STOP_MS);
    for pid in pids {
        sys_kill(pid, SIGCONT);
    }
    for ((why, _), pid) in waits.iter().zip(pids) {
        // aarch64 has ppoll(2) alone, which goes on with the time left
        // when the stop came (Linux poll_select_finish)
        let late = if cfg!(target_arch = "aarch64") && *why == b"poll" {
            STOP_MS * 3 / 2
        } else {
            STOP_MS * 3 / 4
        };
        let mut st = 0;
        sys_wait4(pid, Some(&mut st), 0, None);
        let ms = u64::from(st as u32 >> 8 & 0xff) * 50;
        t.ok(
            why,
            st & 0x7f == 0 && (WAIT_MS - 50..WAIT_MS + late).contains(&ms),
            ms as i64,
        );
    }
    close(p[0]);
    close(p[1]);
    t.done();
}

/// Linux do_sys_poll writes every revents back, also for EINTR
fn test_revents() {
    const SIGALRM: u32 = 14;
    let mut t = T::new(b"POLL_EINTR_REVENTS");
    let mut p = [-1i32; 2];
    sys_pipe(&mut p);
    crate::time::timing::set_handler(SIGALRM, 0);
    let tv = |us| hk_syscall::ITimerVal {
        it_interval: Default::default(),
        it_value: hk_syscall::Timeval {
            tv_sec: 0,
            tv_usec: us,
        },
    };
    hk_syscall::sys_setitimer(hk_syscall::ITIMER_REAL, Some(&tv(100_000)), None);
    let mut fds = [PollFd::new(p[0], 1), PollFd::new(p[0], 1)];
    fds[0].revents = 0x7f;
    fds[1].revents = 0x7f;
    t.eq(b"poll", sys_poll(&mut fds, 5000), -4);
    t.eq(b"revents", i64::from(fds[0].revents | fds[1].revents), 0);
    t.eq(b"events", i64::from(fds[1].events), 1);
    crate::time::timing::reset_handler(SIGALRM);
    close(p[0]);
    close(p[1]);
    t.done();
}
