//! IORING_OP_ASYNC_CANCEL (Linux io_uring/cancel.c, hk and Linux)
//!
//! - URING_CANCEL_ALL: polls of two user_data interleaved: a cancel of
//!   one with IORING_ASYNC_CANCEL_ALL ends every one of its polls
//!   (ECANCELED each) and returns their number, the others stay; a plain
//!   cancel then ends one and returns 0; a cancel of nothing is
//!   ENOENT, or 0 for ALL
//!   (CVE-2026-99796 is about its cost: one pass over the pending
//!   requests)

use super::{Ring, sqe};
use crate::harness::{R, check, report_r};
use hk_syscall::{
    IORING_ENTER_GETEVENTS, IORING_OP_ASYNC_CANCEL, IORING_OP_POLL_ADD, sys_close, sys_eventfd2,
};

const ENOENT: i32 = -2;
const ECANCELED: i32 = -125;
const CANCEL_ALL: u32 = 1;
const POLLIN: u32 = 1;
/// The polls' two user_data, and the cancel's
const A: u64 = 0xa;
const B: u64 = 0xb;
const C: u64 = 0xc;
/// Polls of each
const N: u32 = 100;

pub fn run_tests() {
    report_r(b"URING_CANCEL_ALL", cancel_all());
}

/// Cancel `target` with `flags`: the cancel's result, and the number
/// of `target`'s polls that ended ECANCELED; None for any other CQE
fn cancel(r: &mut Ring, target: u64, flags: u32, polls: u32) -> Option<(i32, u32)> {
    let mut c = sqe(IORING_OP_ASYNC_CANCEL, -1, target, 0, 0, C);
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
        let mut p = sqe(
            IORING_OP_POLL_ADD,
            fd as i32,
            0,
            0,
            0,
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
