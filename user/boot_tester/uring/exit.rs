//! A task's exit and the requests it left armed on a ring that outlives
//! it (Linux do_exit -> io_uring_files_cancel -> io_uring_cancel_generic,
//! hk and Linux). The exit ends only what holds an io_uring file (a poll
//! of a ring: ECANCELED); a timeout runs out as ever (ETIME) and its CQE
//! reaches whoever still has the ring.
//! - IO_URING_THREAD_EXIT: a thread arms a poll of a pipe, a timeout
//!   and a poll of another ring, and exits. Its sibling sees the ring
//!   poll end ECANCELED at the exit and nothing else; the timeout ends
//!   ETIME; the pipe poll ends when the pipe is written, with no task
//!   left to take the event (ECANCELED; EFAULT up to Linux 6.x)
//! - IO_URING_GROUP_EXIT: the same from a forked child on the ring it
//!   inherited. Its parent sees the timeout end ETIME; the pipe poll
//!   ends ECANCELED at the exit (a whole group goes: nobody is left to
//!   act on the event), or as above up to Linux 6.x

use super::Ring;
use super::wait::now_ms;
use crate::harness::{R, check, report_r};
use crate::helpers::sleep_ms;
use crate::thread::Thread;
use hk_syscall::{
    IORING_OP_POLL_ADD, IORING_OP_TIMEOUT, IoUringSqe, Timespec, sys_close, sys_exit, sys_fork,
    sys_pipe2, sys_wait4, sys_write,
};

const ECANCELED: i32 = -125;
const ETIME: i32 = -62;
const EFAULT: i32 = -14;
const POLLIN: u32 = 1;
/// user_data of the pipe poll, the timeout and the ring poll
const PIPE: u64 = 1;
const TIMEOUT: u64 = 2;
const RING: u64 = 3;
/// The timeout, ms
const T_MS: i64 = 500;

static TH: Thread = Thread::new();

pub fn run_tests() {
    report_r(b"IO_URING_THREAD_EXIT", run(true));
    report_r(b"IO_URING_GROUP_EXIT", run(false));
}

/// What the exiting task works on
struct Arm {
    r: Ring,
    /// Polled, never ready
    other: Ring,
    p: [i32; 2],
    ts: Timespec,
    /// The submit's result
    n: i64,
    /// The results by user_data
    got: [Option<i32>; 4],
}

impl Arm {
    fn new() -> Result<Self, (&'static [u8], i64)> {
        let mut p = [0i32; 2];
        let n = sys_pipe2(&mut p, 0);
        check(b"pipe", n == 0, n)?;
        let ring = || Ring::simple(8).map_err(|e| (&b"ring"[..], e));
        Ok(Self {
            r: ring()?,
            other: ring()?,
            p,
            ts: Timespec {
                tv_sec: 0,
                tv_nsec: T_MS * 1_000_000,
            },
            n: 0,
            got: [None; 4],
        })
    }

    /// Submit the three requests
    fn arm(&mut self) {
        let mut p = IoUringSqe::new(IORING_OP_POLL_ADD, self.p[0], PIPE);
        p.op_flags = POLLIN;
        self.r.push(p);
        let ts = (&raw const self.ts) as u64;
        // SAFETY: `ts` is read at the submit below
        self.r
            .push(unsafe { IoUringSqe::mem(IORING_OP_TIMEOUT, -1, ts, 1, 0, TIMEOUT) });
        let mut q = IoUringSqe::new(IORING_OP_POLL_ADD, self.other.fd, RING);
        q.op_flags = POLLIN;
        self.r.push(q);
        self.n = self.r.enter(3, 0, 0);
    }

    /// Take the CQEs there are; false for one that is not expected
    fn reap(&mut self) -> bool {
        while let Some(c) = self.r.pop() {
            match self.got.get_mut(c.user_data as usize) {
                Some(g @ None) if c.user_data != 0 => *g = Some(c.res),
                _ => return false,
            }
        }
        true
    }

    /// Wait up to a second for the CQE of `ud`
    fn wait(&mut self, ud: u64) -> bool {
        let t0 = now_ms();
        while self.reap() && self.got[ud as usize].is_none() && now_ms() - t0 < 1000 {
            sleep_ms(10);
        }
        self.got[ud as usize].is_some()
    }
}

impl Drop for Arm {
    fn drop(&mut self) {
        sys_close(self.p[0] as u64);
        sys_close(self.p[1] as u64);
    }
}

extern "C" fn thread_arm(arg: u64) -> ! {
    // SAFETY: the starter's `Arm`, which it leaves alone until this
    // thread has exited
    let a = unsafe { &mut *(arg as *mut Arm) };
    a.arm();
    sys_exit(0)
}

/// Have a thread (or, not `thread`, a forked child) arm and exit
fn arm_exit(a: &mut Arm, thread: bool) -> R {
    if thread {
        let tid = TH.start(thread_arm, (&raw mut *a) as u64);
        check(b"clone", tid > 0, tid)?;
        check(b"join", TH.join(), 0)?;
        return check(b"submitted", a.n == 3, a.n);
    }
    let pid = sys_fork();
    if pid == 0 {
        a.arm();
        sys_exit(u64::from(a.n != 3));
    }
    check(b"fork", pid > 0, pid)?;
    let mut st = 0i32;
    let w = sys_wait4(pid, Some(&mut st), 0, None);
    check(b"child", w == pid && st == 0, i64::from(st))
}

fn run(thread: bool) -> R {
    let mut a = Arm::new()?;
    arm_exit(&mut a, thread)?;
    sleep_ms(50);
    check(b"cqes at exit", a.reap(), 0)?;
    let [_, pipe, timeout, ring] = a.got;
    let v = |g: Option<i32>| i64::from(g.unwrap_or(0));
    check(b"ring poll ended at exit", ring == Some(ECANCELED), v(ring))?;
    check(b"timeout outlives the exit", timeout.is_none(), v(timeout))?;
    // A lone thread's polls stay; a group's end, on newer Linux
    let stays = pipe.is_none() || (!thread && pipe == Some(ECANCELED));
    check(b"pipe poll at exit", stays, v(pipe))?;
    check(b"timeout cqe", a.wait(TIMEOUT), 0)?;
    check(b"timeout ran out", a.got[2] == Some(ETIME), v(a.got[2]))?;
    let n = sys_write(a.p[1] as u64, b"x");
    check(b"write", n == 1, n)?;
    check(b"pipe poll cqe", a.wait(PIPE), 0)?;
    let res = a.got[1];
    let ended = res == Some(ECANCELED) || res == Some(EFAULT);
    check(b"pipe poll without its task", ended, v(res))?;
    sleep_ms(20);
    check(b"nothing else", a.reap(), 0)
}
