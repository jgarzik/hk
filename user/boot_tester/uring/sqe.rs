//! What a prep accepts (Linux io_uring.c io_init_req and each
//! io_*_prep), and the registered file table's edges:
//! - IO_URING_CLOSE_DIRECT: IORING_OP_CLOSE with file_index closes that
//!   registered slot and no fd of the task (Linux io_close_prep,
//!   io_close_fixed, io_fixed_fd_remove): ENXIO with no table, EINVAL
//!   past it or with an fd as well, EBADF for an empty slot
//! - IO_URING_FILES_LIMIT: IORING_REGISTER_FILES takes up to
//!   RLIMIT_NOFILE files and never more than 1 << 20 (EMFILE: Linux
//!   io_sqe_files_register)

use super::Ring;
use crate::harness::{R, check, isolated, report_r};
use crate::helpers::sleep_ms;
use hk_syscall::{
    F_GETFD, IORING_OP_CLOSE, IoUringSqe, RLIMIT_NOFILE, RLimit, sys_close, sys_fcntl,
    sys_io_uring_register_files, sys_pipe2, sys_setrlimit,
};

const ENXIO: i64 = -6;
const EBADF: i64 = -9;
const EINVAL: i64 = -22;
const EMFILE: i64 = -24;

pub fn run_tests() {
    // In a child: before the fix a direct close closed the task's fd 0
    isolated(b"IO_URING_SQE", || {
        report_r(b"IO_URING_CLOSE_DIRECT", close_direct());
        report_r(b"IO_URING_FILES_LIMIT", files_limit());
    });
}

/// Submit `sqe` alone without waiting for it: the result it completed
/// with at once (a request its prep refuses) or soon after (one a
/// worker fails); none if it is still pending
fn now(r: &mut Ring, sqe: IoUringSqe) -> Option<i64> {
    r.push(sqe);
    if r.enter(1, 0, 0) != 1 {
        return None;
    }
    for _ in 0..20 {
        if let Some(c) = r.pop() {
            return Some(i64::from(c.res));
        }
        sleep_ms(10);
    }
    None
}

/// A close of registered slot `slot - 1`
fn close_slot(slot: i32) -> IoUringSqe {
    let mut s = IoUringSqe::new(IORING_OP_CLOSE, 0, 1);
    s.splice_fd_in = slot;
    s
}

fn close_direct() -> R {
    let mut p = [0i32; 2];
    let n = sys_pipe2(&mut p, 0);
    check(b"pipe", n == 0, n)?;
    let r = close_direct_in(p);
    sys_close(p[0] as u64);
    sys_close(p[1] as u64);
    r
}

fn close_direct_in(p: [i32; 2]) -> R {
    let open = |fd: i32| sys_fcntl(fd, F_GETFD, 0) >= 0;
    let had0 = open(0);
    let mut r = Ring::simple(4).map_err(|e| (&b"ring"[..], e))?;
    let res = |r: &mut Ring, s| now(r, s).unwrap_or(1);
    let n = res(&mut r, close_slot(1));
    check(b"no table", n == ENXIO, n)?;
    let n = sys_io_uring_register_files(r.fd as u32, &[p[0], -1]);
    check(b"register", n == 0, n)?;
    let mut both = close_slot(1);
    both.fd = p[1];
    let n = res(&mut r, both);
    check(b"fd and slot", n == EINVAL, n)?;
    // SAFETY: names no memory: a close has no use for the length
    let mut len = unsafe { IoUringSqe::mem(IORING_OP_CLOSE, 0, 0, 1, 0, 1) };
    len.splice_fd_in = 1;
    let n = res(&mut r, len);
    check(b"len set", n == EINVAL, n)?;
    let n = res(&mut r, close_slot(3));
    check(b"past the table", n == EINVAL, n)?;
    let n = res(&mut r, close_slot(2));
    check(b"empty slot", n == EBADF, n)?;
    let n = res(&mut r, close_slot(1));
    check(b"close slot", n == 0, n)?;
    let n = res(&mut r, close_slot(1));
    check(b"slot is empty now", n == EBADF, n)?;
    check(b"fd 0 as it was", open(0) == had0, 0)?;
    check(b"the pipe's fds stay", open(p[0]) && open(p[1]), 0)
}

fn nofile(n: u64) -> i64 {
    sys_setrlimit(
        RLIMIT_NOFILE,
        &RLimit {
            rlim_cur: n,
            rlim_max: 1 << 20,
        },
    )
}

/// A sparse table of `n` slots: the register's result, the table gone
/// again
fn reg_sparse(fds: &[i32]) -> i64 {
    match Ring::simple(4) {
        Ok(r) => sys_io_uring_register_files(r.fd as u32, fds),
        Err(e) => e,
    }
}

fn files_limit() -> R {
    static SPARSE: [i32; (1 << 20) + 1] = [-1; (1 << 20) + 1];
    let n = nofile(64);
    check(b"setrlimit", n == 0, n)?;
    let n = reg_sparse(&SPARSE[..65]);
    check(b"past RLIMIT_NOFILE", n == EMFILE, n)?;
    let n = reg_sparse(&SPARSE[..64]);
    check(b"at RLIMIT_NOFILE", n == 0, n)?;
    let n = nofile(1 << 20);
    check(b"setrlimit max", n == 0, n)?;
    let n = reg_sparse(&SPARSE[..(1 << 15) + 1]);
    check(b"a large table", n == 0, n)?;
    let n = reg_sparse(&SPARSE);
    check(b"past the most", n == EMFILE, n)
}
