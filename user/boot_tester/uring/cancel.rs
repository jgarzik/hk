//! IORING_OP_ASYNC_CANCEL (Linux io_uring/cancel.c, hk and Linux)
//!
//! - URING_CANCEL_ALL: polls of two user_data interleaved: a cancel of
//!   one with IORING_ASYNC_CANCEL_ALL ends every one of its polls
//!   (ECANCELED each) and returns their number, the others stay; a plain
//!   cancel then ends one and returns 0; a cancel of nothing is
//!   ENOENT, or 0 for ALL
//!   (CVE-2026-99796 is about its cost: one pass over the pending
//!   requests)
//! - URING_CANCEL_BLOCKED: a read of an empty pipe waits (as an armed
//!   poll on Linux, in an io worker on hk): a cancel returns 0 and the
//!   read ends ECANCELED
//! - URING_CANCEL_WQ: with one unbound io worker allowed (RLIMIT_NPROC)
//!   a long read of /dev/zero runs in it and a second read waits behind
//!   it. A cancel of the waiting one returns 0 and ends it ECANCELED,
//!   unrun (Linux io_wq_cancel_cb: IO_WQ_CANCEL_OK); a cancel of the
//!   running one returns EALREADY (IO_WQ_CANCEL_RUNNING) and that read
//!   ends with what it has read

use super::Ring;
use super::dio::Buf;
use super::wait::now_ms;
use crate::harness::{R, check, isolated, report_r};
use crate::helpers::sleep_ms;
use hk_syscall::IoUringSqe;
use hk_syscall::{
    AT_FDCWD, IORING_ENTER_GETEVENTS, IORING_OP_POLL_ADD, IORING_OP_READ, IORING_OP_READV,
    IOSQE_ASYNC, O_RDONLY, RLIMIT_NPROC, RLimit, sys_close, sys_eventfd2, sys_openat, sys_pipe2,
    sys_sched_yield, sys_setrlimit, sys_write,
};

const ENOENT: i32 = -2;
const ECANCELED: i32 = -125;
const EALREADY: i32 = -114;
const CANCEL_ALL: u32 = 1;
const POLLIN: u32 = 1;
/// The polls' two user_data, and the cancel's
const A: u64 = 0xa;
const B: u64 = 0xb;
const C: u64 = 0xc;
/// A second cancel's
const D: u64 = 0xd;
/// Polls of each
const N: u32 = 100;

pub fn run_tests() {
    report_r(b"URING_CANCEL_ALL", cancel_all());
    report_r(b"URING_CANCEL_BLOCKED", blocked());
    // In a child: it lowers a limit
    isolated(b"URING_CANCEL_WQ", || {
        report_r(b"URING_CANCEL_WQ", wq());
    });
}

/// The results of the requests `a` and `b`, awaited up to `ms`; None
/// for one that has not ended
fn ends(r: &Ring, a: u64, b: u64, ms: i64) -> [Option<i32>; 2] {
    let mut got = [None; 2];
    let t0 = now_ms();
    loop {
        while let Some(c) = r.pop() {
            if c.user_data == a {
                got[0] = Some(c.res);
            } else if c.user_data == b {
                got[1] = Some(c.res);
            }
        }
        if (got[0].is_some() && got[1].is_some()) || now_ms() - t0 > ms {
            return got;
        }
        sleep_ms(5);
    }
}

/// Cancel `target` as `ud`: the target's result and the cancel's
fn cancel_one(
    r: &mut Ring,
    target: u64,
    ud: u64,
    ms: i64,
) -> Result<[i64; 2], (&'static [u8], i64)> {
    r.push(IoUringSqe::cancel(target, ud));
    let n = r.enter(1, 0, 0);
    check(b"cancel submit", n == 1, n)?;
    let [t, c] = ends(r, target, ud, ms);
    check(b"cancel cqe", c.is_some(), 0)?;
    check(b"target cqe", t.is_some(), i64::from(c.unwrap_or(0)))?;
    Ok([i64::from(t.unwrap_or(0)), i64::from(c.unwrap_or(0))])
}

fn blocked() -> R {
    let mut p = [0i32; 2];
    let n = sys_pipe2(&mut p, 0);
    check(b"pipe", n == 0, n)?;
    let res = blocked_in(p);
    // Whatever happened, nothing stays waiting on the pipe
    sys_write(p[1] as u64, b"x");
    sys_close(p[0] as u64);
    sys_close(p[1] as u64);
    res
}

fn blocked_in(p: [i32; 2]) -> R {
    let mut r = Ring::simple(4).map_err(|e| (&b"setup"[..], e))?;
    let mut buf = [0u8; 8];
    // SAFETY: `buf` outlives the request, ended below or by the write
    // that follows
    r.push(unsafe {
        IoUringSqe::mem(
            IORING_OP_READ,
            p[0],
            buf.as_mut_ptr() as u64,
            8,
            u64::MAX,
            A,
        )
    });
    let n = r.enter(1, 0, 0);
    check(b"submit", n == 1, n)?;
    sleep_ms(50);
    check(b"read waits", r.pop().is_none(), 0)?;
    let [read, cancel] = cancel_one(&mut r, A, C, 1000)?;
    check(b"cancel of a waiting read", cancel == 0, cancel)?;
    check(b"the read", read == i64::from(ECANCELED), read)
}

/// The long read: this many iovecs, each the same buffer of `MB` bytes
const IOVS: usize = 1024;
const MB: usize = 1 << 20;

fn wq() -> R {
    let lim = RLimit {
        rlim_cur: 1,
        rlim_max: 1,
    };
    let n = sys_setrlimit(RLIMIT_NPROC, &lim);
    check(b"setrlimit", n == 0, n)?;
    let zero = sys_openat(AT_FDCWD, c"/dev/zero", O_RDONLY, 0);
    check(b"/dev/zero", zero >= 0, zero)?;
    let mut r = Ring::simple(8).map_err(|e| (&b"setup"[..], e))?;
    let mut big = Buf::new(MB)?;
    big.bytes_mut(0, MB).fill(0xff);
    let mut iov = Buf::new(IOVS * 16)?;
    for v in iov.slice_mut::<u64>(0, IOVS * 2).as_chunks_mut::<2>().0 {
        *v = [big.addr(0), MB as u64];
    }
    let mut small = [0xffu8; 8];
    // SAFETY: the iovecs and buffers outlive both requests, awaited
    // below (the process exits otherwise)
    let (mut long, mut short) = unsafe {
        (
            IoUringSqe::mem(IORING_OP_READV, zero as i32, iov.addr(0), IOVS as u32, 0, A),
            IoUringSqe::mem(
                IORING_OP_READ,
                zero as i32,
                small.as_mut_ptr() as u64,
                8,
                0,
                B,
            ),
        )
    };
    long.flags = IOSQE_ASYNC;
    short.flags = IOSQE_ASYNC;
    r.push(long);
    r.push(short);
    let n = r.enter(2, 0, 0);
    check(b"submit", n == 2, n)?;
    // The long read runs once it has zeroed the buffer's first byte
    let t0 = now_ms();
    while big.bytes(0, 1)[0] != 0 && now_ms() - t0 < 5000 {
        sys_sched_yield();
    }
    check(b"long read runs", big.bytes(0, 1)[0] == 0, 0)?;
    check(b"none ended", r.pop().is_none(), 0)?;
    let [short, cancel] = cancel_one(&mut r, B, C, 2000)?;
    check(b"cancel of queued work", cancel == 0, cancel)?;
    check(b"queued read", short == i64::from(ECANCELED), short)?;
    let [long, cancel] = cancel_one(&mut r, A, D, 60_000)?;
    check(
        b"cancel of running work",
        cancel == i64::from(EALREADY),
        cancel,
    )?;
    check(b"running read", long > 0, long)
}

/// Cancel `target` with `flags`: the cancel's result, and the number
/// of `target`'s polls that ended ECANCELED; None for any other CQE
fn cancel(r: &mut Ring, target: u64, flags: u32, polls: u32) -> Option<(i32, u32)> {
    let mut c = IoUringSqe::cancel(target, C);
    c.op_flags = flags;
    r.push(c);
    r.enter(1, polls + 1, IORING_ENTER_GETEVENTS);
    let (mut res, mut ended) = (None, 0);
    while let Some(e) = r.pop() {
        match (e.user_data, e.res) {
            (C, n) => res = Some(n),
            (u, ECANCELED) if u == target => ended += 1,
            _ => return None,
        }
    }
    res.map(|n| (n, ended))
}

fn cancel_all() -> R {
    let mut r = Ring::simple(2 * N).map_err(|e| (&b"setup"[..], e))?;
    let fd = sys_eventfd2(0, 0);
    check(b"eventfd", fd >= 0, fd)?;
    for i in 0..2 * N {
        let mut p = IoUringSqe::new(
            IORING_OP_POLL_ADD,
            fd as i32,
            if i % 2 == 0 { A } else { B },
        );
        p.op_flags = POLLIN;
        r.push(p);
    }
    let n = r.enter(2 * N, 0, 0);
    check(b"submitted", n == i64::from(2 * N), n)?;
    // hk posts a 0 for a poll that stays pending (BUGS "io_uring gaps")
    if !crate::helpers::host_mode() {
        while r.pop().is_some() {}
    }
    let mut is = |what, target, flags, polls, res| {
        let got = cancel(&mut r, target, flags, polls);
        check(
            what,
            got == Some((res, polls)),
            got.map_or(-1, |g| i64::from(g.0)),
        )
    };
    is(b"all of one", A, CANCEL_ALL, N, N as i32)?;
    is(b"none left", A, CANCEL_ALL, 0, 0)?;
    is(b"one", B, 0, 1, 0)?;
    is(b"all of the rest", B, CANCEL_ALL, N - 1, N as i32 - 1)?;
    is(b"nothing", B, 0, 0, ENOENT)?;
    sys_close(fd as u64);
    Ok(())
}
