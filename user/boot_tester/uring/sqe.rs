//! What a prep accepts (Linux io_uring.c io_init_req and each
//! io_*_prep), and the registered file table's edges:
//! - IO_URING_CLOSE_DIRECT: IORING_OP_CLOSE with file_index closes that
//!   registered slot and no fd of the task (Linux io_close_prep,
//!   io_close_fixed, io_fixed_fd_remove): ENXIO with no table, EINVAL
//!   past it or with an fd as well, EBADF for an empty slot
//! - IO_URING_FILES_LIMIT: IORING_REGISTER_FILES takes up to
//!   RLIMIT_NOFILE files and never more than 1 << 20 (EMFILE: Linux
//!   io_sqe_files_register)
//! - IO_URING_PREP_FIELDS: an SQE field or flag its opcode does not use
//!   fails the request: IOSQE_BUFFER_SELECT on an opcode without
//!   provided buffers is EOPNOTSUPP, and with no buffer provided ENOBUFS;
//!   accept, send, recv, sendmsg, recvmsg, async cancel, poll add and
//!   timeout refuse unknown ioprio or command flags and nonzero unused
//!   fields with EINVAL; a timeout with no timespec is EFAULT

use core::sync::atomic::AtomicU64;

use super::Ring;
use crate::harness::{R, T, check, isolated, report_r};
use crate::helpers::sleep_ms;
use hk_syscall::{
    AF_UNIX, F_GETFD, IORING_OP_ACCEPT, IORING_OP_ASYNC_CANCEL, IORING_OP_CLOSE, IORING_OP_NOP,
    IORING_OP_POLL_ADD, IORING_OP_RECV, IORING_OP_RECVMSG, IORING_OP_SEND, IORING_OP_SENDMSG,
    IORING_OP_TIMEOUT, IOSQE_BUFFER_SELECT, IOSQE_CQE_SKIP_SUCCESS, IoUringSqe, RLIMIT_NOFILE,
    RLimit, sys_close, sys_fcntl, sys_io_uring_register_files, sys_pipe2, sys_setrlimit,
    sys_socketpair,
};

const ENOENT: i64 = -2;
const ENXIO: i64 = -6;
const EBADF: i64 = -9;
const EFAULT: i64 = -14;
const EINVAL: i64 = -22;
const EMFILE: i64 = -24;
const EOPNOTSUPP: i64 = -95;
const ENOBUFS: i64 = -105;
const SOCK_DGRAM: i32 = 2;
const POLLIN: u32 = 1;

pub fn run_tests() {
    // In a child: before the fix a direct close closed the task's fd 0
    isolated(b"IO_URING_SQE", || {
        report_r(b"IO_URING_CLOSE_DIRECT", close_direct());
        report_r(b"IO_URING_FILES_LIMIT", files_limit());
        prep_fields();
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

/// One refused request: `name`, the SQE and the errno
fn refuse(t: &mut T, r: &mut Ring, name: &[u8], s: IoUringSqe, want: i64) {
    let got = now(r, s);
    t.ok(name, got == Some(want), got.unwrap_or(1));
}

fn prep_fields() {
    let mut t = T::new(b"IO_URING_PREP_FIELDS");
    let mut sv = [0i32; 2];
    let n = sys_socketpair(AF_UNIX, SOCK_DGRAM, 0, &mut sv);
    let ring = Ring::simple(8);
    if let (true, Ok(mut r)) = (t.eq(b"socketpair", n, 0), ring) {
        select(&mut t, &mut r, sv[0]);
        net(&mut t, &mut r, sv[0]);
        cancel(&mut t, &mut r);
        poll(&mut t, &mut r, sv[0]);
        timeout(&mut t, &mut r);
    } else {
        t.ok(b"ring", false, 0);
    }
    sys_close(sv[0] as u64);
    sys_close(sv[1] as u64);
    t.done();
}

static BYTE: [u8; 1] = *b"x";
/// Eight bytes the kernel may write: an atomic, so the write goes
/// through interior mutability
static SINK: AtomicU64 = AtomicU64::new(0);

/// An SQE of `op` on `fd` over one static byte to send
fn tx(op: u8, fd: i32) -> IoUringSqe {
    // SAFETY: a static the kernel only reads
    unsafe { IoUringSqe::mem(op, fd, BYTE.as_ptr() as u64, 1, 0, 2) }
}

/// An SQE of `op` on `fd` into a static sink
fn rx(op: u8, fd: i32) -> IoUringSqe {
    // SAFETY: a static nothing else uses, written by the kernel alone
    unsafe { IoUringSqe::mem(op, fd, SINK.as_ptr() as u64, 8, 0, 3) }
}

/// A message SQE of `op` with the second address (addr2, the `off`
/// field) set
fn addr2(op: u8, fd: i32) -> IoUringSqe {
    // SAFETY: refused before the message header is read
    unsafe { IoUringSqe::mem(op, fd, SINK.as_ptr() as u64, 0, 1, 4) }
}

fn select(t: &mut T, r: &mut Ring, fd: i32) {
    const ECANCELED: i32 = -125;
    let mut s = IoUringSqe::new(IORING_OP_NOP, -1, 5);
    s.flags = IOSQE_BUFFER_SELECT;
    refuse(t, r, b"nop buffer select", s, EOPNOTSUPP);
    let mut s = rx(IORING_OP_RECV, fd);
    s.flags = IOSQE_BUFFER_SELECT;
    refuse(t, r, b"recv no buffers", s, ENOBUFS);

    // Multi-SQE batch: ENOBUFS is an issue-time error, so following SQEs still submit and run
    let mut s = rx(IORING_OP_RECV, fd);
    s.flags = IOSQE_BUFFER_SELECT;
    s.user_data = 51;
    r.push(s);
    r.push(IoUringSqe::new(IORING_OP_NOP, -1, 52));
    t.eq(
        b"bufsel batch submit",
        r.enter(2, 2, hk_syscall::IORING_ENTER_GETEVENTS),
        2,
    );
    let c1 = r.pop();
    let c2 = r.pop();
    t.ok(
        b"bufsel batch cqes",
        c1.is_some_and(|c| c.user_data == 51 && i64::from(c.res) == ENOBUFS)
            && c2.is_some_and(|c| c.user_data == 52 && c.res == 0),
        0,
    );

    // LINK chain: preceding NOP runs, RECV fails ENOBUFS, trailing NOP is ECANCELED
    let mut n1 = IoUringSqe::new(IORING_OP_NOP, -1, 61);
    n1.flags = hk_syscall::IOSQE_IO_LINK;
    let mut s = rx(IORING_OP_RECV, fd);
    s.flags = IOSQE_BUFFER_SELECT | hk_syscall::IOSQE_IO_LINK;
    s.user_data = 62;
    let n2 = IoUringSqe::new(IORING_OP_NOP, -1, 63);
    r.push(n1);
    r.push(s);
    r.push(n2);
    t.eq(
        b"bufsel link submit",
        r.enter(3, 3, hk_syscall::IORING_ENTER_GETEVENTS),
        3,
    );
    let c1 = r.pop();
    let c2 = r.pop();
    let c3 = r.pop();
    t.ok(
        b"bufsel link cqes",
        c1.is_some_and(|c| c.user_data == 61 && c.res == 0)
            && c2.is_some_and(|c| c.user_data == 62 && i64::from(c.res) == ENOBUFS)
            && c3.is_some_and(|c| c.user_data == 63 && c.res == ECANCELED),
        0,
    );

    // HARDLINK chain: RECV fails ENOBUFS, trailing NOP still runs
    let mut s = rx(IORING_OP_RECV, fd);
    s.flags = IOSQE_BUFFER_SELECT | hk_syscall::IOSQE_IO_HARDLINK;
    s.user_data = 71;
    let n2 = IoUringSqe::new(IORING_OP_NOP, -1, 72);
    r.push(s);
    r.push(n2);
    t.eq(
        b"bufsel hardlink submit",
        r.enter(2, 2, hk_syscall::IORING_ENTER_GETEVENTS),
        2,
    );
    let c1 = r.pop();
    let c2 = r.pop();
    t.ok(
        b"bufsel hardlink cqes",
        c1.is_some_and(|c| c.user_data == 71 && i64::from(c.res) == ENOBUFS)
            && c2.is_some_and(|c| c.user_data == 72 && c.res == 0),
        0,
    );
}

fn net(t: &mut T, r: &mut Ring, fd: i32) {
    const UNKNOWN: u16 = 0x8000;
    const RECV_MULTISHOT: u16 = 1 << 1;
    // A datagram socket cannot accept: the request itself is sound
    let acc = IoUringSqe::new(IORING_OP_ACCEPT, fd, 6);
    refuse(t, r, b"accept dgram", acc, EOPNOTSUPP);
    // SAFETY: names no memory: accept has no use for the length
    let len = unsafe { IoUringSqe::mem(IORING_OP_ACCEPT, fd, 0, 1, 0, 6) };
    refuse(t, r, b"accept len", len, EINVAL);
    let mut s = IoUringSqe::new(IORING_OP_ACCEPT, fd, 6);
    s.ioprio = UNKNOWN;
    refuse(t, r, b"accept ioprio", s, EINVAL);
    let mut s = IoUringSqe::new(IORING_OP_ACCEPT, fd, 6);
    s.buf_index = 1;
    refuse(t, r, b"accept buf_index", s, EINVAL);
    for (name, op, send) in [
        (&b"send ioprio"[..], IORING_OP_SEND, true),
        (b"recv ioprio", IORING_OP_RECV, false),
    ] {
        let mut s = if send { tx(op, fd) } else { rx(op, fd) };
        s.ioprio = UNKNOWN;
        refuse(t, r, name, s, EINVAL);
    }
    let mut s = rx(IORING_OP_RECV, fd);
    s.ioprio = RECV_MULTISHOT;
    refuse(t, r, b"recv multishot unbuffered", s, EINVAL);
    refuse(t, r, b"sendmsg addr2", addr2(IORING_OP_SENDMSG, fd), EINVAL);
    refuse(t, r, b"recvmsg addr2", addr2(IORING_OP_RECVMSG, fd), EINVAL);
}

fn cancel(t: &mut T, r: &mut Ring) {
    const FD: u32 = 1 << 1;
    const ANY: u32 = 1 << 2;
    let none = IoUringSqe::cancel(0x77, 7);
    refuse(t, r, b"cancel nothing", none, ENOENT);
    let mut s = IoUringSqe::cancel(0x77, 7);
    s.op_flags = 1 << 31;
    refuse(t, r, b"cancel flag", s, EINVAL);
    let mut s = IoUringSqe::cancel(0x77, 7);
    s.op_flags = FD | ANY;
    refuse(t, r, b"cancel fd and any", s, EINVAL);
    // SAFETY: names no memory: the address is the user_data to match
    let off = unsafe { IoUringSqe::mem(IORING_OP_ASYNC_CANCEL, -1, 0x77, 0, 1, 7) };
    refuse(t, r, b"cancel off", off, EINVAL);
}

fn poll(t: &mut T, r: &mut Ring, fd: i32) {
    const MULTI: u32 = 1;
    for (name, addr, off) in [(&b"poll addr"[..], 1, 0), (b"poll off", 0, 1)] {
        // SAFETY: names no memory: a poll has no use for either field
        let mut s = unsafe { IoUringSqe::mem(IORING_OP_POLL_ADD, fd, addr, 0, off, 8) };
        s.op_flags = POLLIN;
        refuse(t, r, name, s, EINVAL);
    }
    // SAFETY: names no memory: the length holds the poll flags
    let mut s = unsafe { IoUringSqe::mem(IORING_OP_POLL_ADD, fd, 0, MULTI, 0, 8) };
    s.op_flags = POLLIN;
    s.flags = IOSQE_CQE_SKIP_SUCCESS;
    refuse(t, r, b"poll multishot skip", s, EINVAL);
}

fn timeout(t: &mut T, r: &mut Ring) {
    const BOOTTIME: u32 = 1 << 2;
    const REALTIME: u32 = 1 << 3;
    static TS: [i64; 2] = [3600, 0];
    let ts = TS.as_ptr() as u64;
    let sqe = |addr: u64, len: u32, flags: u32| {
        // SAFETY: a static timespec the kernel only reads, or null
        let mut s = unsafe { IoUringSqe::mem(IORING_OP_TIMEOUT, -1, addr, len, 0, 9) };
        s.op_flags = flags;
        s
    };
    refuse(t, r, b"timeout len 0", sqe(ts, 0, 0), EINVAL);
    refuse(t, r, b"timeout len 2", sqe(ts, 2, 0), EINVAL);
    refuse(t, r, b"timeout flag", sqe(ts, 1, 1 << 31), EINVAL);
    let two = BOOTTIME | REALTIME;
    refuse(t, r, b"timeout two clocks", sqe(ts, 1, two), EINVAL);
    refuse(t, r, b"timeout null", sqe(0, 1, 0), EFAULT);
}
