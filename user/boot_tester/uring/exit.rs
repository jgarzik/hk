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
//! - IO_URING_EXIT_HELD_TIMEOUT, IO_URING_EXIT_HELD_POLL: a thread arms
//!   a timeout (a poll of a pipe) with a poll of the ring's own fd
//!   linked behind it, and exits. The parked link has its file, the
//!   ring, from the submit (hk; Linux up to 6.x, io_req_prep_async), so
//!   the chain holds an io_uring file and ends at the exit, ECANCELED
//!   (Linux io_match_linked). Later Linux looks a link's file up when
//!   its turn comes: nothing holds the ring and the chain stays, the
//!   timeout runs out and fails the link (the pipe poll ends as above)
//! - IO_URING_EXIT_DRAIN: a thread arms a poll of a pipe, submits a
//!   NOP with IOSQE_IO_DRAIN, which the poll holds back, and exits.
//!   The NOP holds no io_uring file: it stays held back (Linux
//!   io_cancel_defer_files, io_match_task_safe) and ends EFAULT when
//!   the poll's end lets it go, with no task left to submit it (Linux
//!   io_req_task_submit)
//! - IO_URING_EXIT_DRAIN_CUT: the same with a poll of another ring held
//!   back behind the NOP. That one holds an io_uring file and ends at
//!   the exit, and everything held back before it with it, ECANCELED
//!   (Linux io_cancel_defer_files: list_cut_position). A Linux that
//!   looks a file up only when the request runs has nothing to end

use super::Ring;
use super::wait::now_ms;
use crate::harness::{R, check, report_r};
use crate::helpers::{host_mode, sleep_ms};
use crate::thread::Thread;
use hk_syscall::{
    IORING_OP_NOP, IORING_OP_POLL_ADD, IORING_OP_TIMEOUT, IOSQE_IO_DRAIN, IOSQE_IO_LINK,
    IoUringSqe, Timespec, sys_close, sys_exit, sys_fork, sys_pipe2, sys_wait4, sys_write,
};

const ECANCELED: i32 = -125;
const ETIME: i32 = -62;
const EFAULT: i32 = -14;
const POLLIN: u32 = 1;
/// user_data of the pipe poll, the timeout and the ring poll
const PIPE: u64 = 1;
const TIMEOUT: u64 = 2;
const RING: u64 = 3;
/// user_data of a chain's head and of the poll of the ring linked to it
const HEAD: u64 = 5;
const LINK: u64 = 6;
/// The timeout, ms
const T_MS: i64 = 500;

static TH: Thread = Thread::new();

pub fn run_tests() {
    report_r(b"IO_URING_THREAD_EXIT", run(true));
    report_r(b"IO_URING_GROUP_EXIT", run(false));
    report_r(b"IO_URING_EXIT_HELD_TIMEOUT", held(true));
    report_r(b"IO_URING_EXIT_HELD_POLL", held(false));
    report_r(b"IO_URING_EXIT_DRAIN", drain(false));
    report_r(b"IO_URING_EXIT_DRAIN_CUT", drain(true));
}

/// What a task arms before it exits
#[derive(Clone, Copy, PartialEq)]
enum What {
    /// A pipe poll, a timeout and a poll of another ring
    Three,
    /// A timeout, a poll of the ring itself linked to it
    TimeoutLink,
    /// A pipe poll, a poll of the ring itself linked to it
    PollLink,
    /// A pipe poll, a NOP that waits for it (IOSQE_IO_DRAIN)
    Drain,
    /// The same, and a poll of another ring behind the NOP
    DrainCut,
}

/// What the exiting task works on
struct Arm {
    r: Ring,
    /// Polled, never ready
    other: Ring,
    p: [i32; 2],
    ts: Timespec,
    what: What,
    /// The submit's result
    n: i64,
    /// The results by user_data
    got: [Option<i32>; 8],
}

impl Arm {
    fn new(what: What) -> Result<Self, (&'static [u8], i64)> {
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
            what,
            n: 0,
            got: [None; 8],
        })
    }

    fn poll(&mut self, fd: i32, ud: u64, flags: u8) {
        let mut p = IoUringSqe::new(IORING_OP_POLL_ADD, fd, ud);
        p.op_flags = POLLIN;
        p.flags = flags;
        self.r.push(p);
    }

    fn timeout(&mut self, ud: u64, flags: u8) {
        let ts = (&raw const self.ts) as u64;
        // SAFETY: `ts` is read at the submit that follows
        let mut t = unsafe { IoUringSqe::mem(IORING_OP_TIMEOUT, -1, ts, 1, 0, ud) };
        t.flags = flags;
        self.r.push(t);
    }

    /// Submit the requests of `what`
    fn arm(&mut self) {
        let (rd, me, other) = (self.p[0], self.r.fd, self.other.fd);
        match self.what {
            What::Three => {
                self.poll(rd, PIPE, 0);
                self.timeout(TIMEOUT, 0);
                self.poll(other, RING, 0);
            }
            What::TimeoutLink => {
                self.timeout(HEAD, IOSQE_IO_LINK);
                self.poll(me, LINK, 0);
            }
            What::PollLink => {
                self.poll(rd, HEAD, IOSQE_IO_LINK);
                self.poll(me, LINK, 0);
            }
            What::Drain | What::DrainCut => {
                self.poll(rd, PIPE, 0);
                let mut nop = IoUringSqe::new(IORING_OP_NOP, -1, HEAD);
                nop.flags = IOSQE_IO_DRAIN;
                self.r.push(nop);
                if self.what == What::DrainCut {
                    self.poll(other, RING, 0);
                }
            }
        }
        let n = match self.what {
            What::Three | What::DrainCut => 3,
            _ => 2,
        };
        self.n = i64::from(self.r.enter(n, 0, 0) == i64::from(n));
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
        return check(b"submitted", a.n == 1, a.n);
    }
    let pid = sys_fork();
    if pid == 0 {
        a.arm();
        sys_exit(u64::from(a.n != 1));
    }
    check(b"fork", pid > 0, pid)?;
    let mut st = 0i32;
    let w = sys_wait4(pid, Some(&mut st), 0, None);
    check(b"child", w == pid && st == 0, i64::from(st))
}

fn run(thread: bool) -> R {
    let mut a = Arm::new(What::Three)?;
    arm_exit(&mut a, thread)?;
    sleep_ms(50);
    check(b"cqes at exit", a.reap(), 0)?;
    let [_, pipe, timeout, ring, ..] = a.got;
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

fn held(timeout: bool) -> R {
    let what = if timeout {
        What::TimeoutLink
    } else {
        What::PollLink
    };
    let mut a = Arm::new(what)?;
    arm_exit(&mut a, true)?;
    sleep_ms(50);
    check(b"cqes at exit", a.reap(), 0)?;
    let v = |g: Option<i32>| i64::from(g.unwrap_or(0));
    let (head, link) = (a.got[HEAD as usize], a.got[LINK as usize]);
    if head.is_some() || !host_mode() {
        check(b"head ended at exit", head == Some(ECANCELED), v(head))?;
        return check(b"link ended at exit", link == Some(ECANCELED), v(link));
    }
    // A Linux that has not looked the link's file up yet
    check(b"chain stays", link.is_none(), v(link))?;
    if !timeout {
        let n = sys_write(a.p[1] as u64, b"x");
        check(b"write", n == 1, n)?;
    }
    check(b"head cqe", a.wait(HEAD), 0)?;
    check(b"link cqe", a.wait(LINK), 0)?;
    let (head, link) = (a.got[HEAD as usize], a.got[LINK as usize]);
    let want = if timeout {
        head == Some(ETIME)
    } else {
        head == Some(ECANCELED) || head == Some(EFAULT)
    };
    check(b"head without its task", want, v(head))?;
    check(b"link failed", link == Some(ECANCELED), v(link))
}

/// A thread's exit and what a drain holds back for it; `cut`: with a
/// request that holds an io_uring file last
fn drain(cut: bool) -> R {
    let mut a = Arm::new(if cut { What::DrainCut } else { What::Drain })?;
    arm_exit(&mut a, true)?;
    sleep_ms(50);
    check(b"cqes at exit", a.reap(), 0)?;
    let v = |g: Option<i32>| i64::from(g.unwrap_or(0));
    let (pipe, nop, ring) = (a.got[PIPE as usize], a.got[HEAD as usize], a.got[3]);
    check(b"pipe poll outlives the exit", pipe.is_none(), v(pipe))?;
    // A Linux that has not looked the ring poll's file up has nothing
    // to end at the exit
    let ends = cut && (ring.is_some() || !host_mode());
    if ends {
        check(b"ring poll ended at exit", ring == Some(ECANCELED), v(ring))?;
        check(b"nop before it ended too", nop == Some(ECANCELED), v(nop))?;
    } else {
        check(b"nop outlives the exit", nop.is_none(), v(nop))?;
    }
    let n = sys_write(a.p[1] as u64, b"x");
    check(b"write", n == 1, n)?;
    check(b"pipe poll cqe", a.wait(PIPE), 0)?;
    let res = a.got[PIPE as usize];
    let ended = res == Some(ECANCELED) || res == Some(EFAULT);
    check(b"pipe poll without its task", ended, v(res))?;
    if !ends {
        check(b"nop cqe", a.wait(HEAD), 0)?;
        let nop = a.got[HEAD as usize];
        check(b"nop let go without its task", nop == Some(EFAULT), v(nop))?;
    }
    if cut && !ends {
        check(b"ring poll cqe", a.wait(RING), 0)?;
        let ring = a.got[RING as usize];
        check(b"ring poll let go", ring == Some(EFAULT), v(ring))?;
    }
    sleep_ms(20);
    check(b"nothing else", a.reap(), 0)
}
