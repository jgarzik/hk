//! Single static `io_uring` opcode dispatch table (Linux `io_issue_defs` /
//! `io_cold_defs` in `io_uring/opdef.c`).
//!
//! Every supported opcode is described once in [`OP_DEFS`], declaring its
//! static [`OpFlags`] (`NEEDS_FILE`, `SUPPORTS_NOWAIT`, `NEEDS_ASYNC_WQ`,
//! `POLLABLE`, `IOPOLL_OK`, `UNBOUND_WQ`, `INLINE_CHAIN`, `LINK_ONLY`), its
//! `prep` function, and its `issue` function.

use alloc::sync::Arc;

use super::abi::*;
use super::req::{IoReq, IssueFlags, IssueResult, OpData};
use super::{IoRing, Submit, ops, poll, rw, timeout};
use crate::fs::FileRef;
use crate::util::error::KernelResult;

bitflags::bitflags! {
    /// Static per-opcode capability and dispatch flags (Linux `io_issue_def`).
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct OpFlags: u32 {
        /// Core resolves `sqe.fd` (normal fd or `IOSQE_FIXED_FILE`) once in
        /// `IoReq::prep` into `req.file` before invoking `def.prep`.
        const NEEDS_FILE      = 1 << 0;
        /// Operation supports a nonblocking inline attempt (`IssueFlags::NONBLOCK`)
        /// before falling back to `io-wq` on `WouldBlock`/`OperationNotSupported`.
        const SUPPORTS_NOWAIT = 1 << 1;
        /// Operation always punts to `io-wq` (no nonblocking fast path).
        const NEEDS_ASYNC_WQ  = 1 << 2;
        /// Operation registers on file wait queues via `PollReg` (`POLL_ADD`).
        const POLLABLE        = 1 << 3;
        /// Operation is permitted on an `IORING_SETUP_IOPOLL` ring.
        const IOPOLL_OK       = 1 << 4;
        /// When punted to `io-wq`, may block indefinitely (socket/stream ->
        /// unbounded worker pool).
        const UNBOUND_WQ      = 1 << 5;
        /// Link chains containing this opcode run inline in `io_uring_enter`.
        const INLINE_CHAIN    = 1 << 6;
        /// Valid only inside a link chain (`IORING_OP_LINK_TIMEOUT`).
        const LINK_ONLY       = 1 << 7;
    }
}

/// Function pointer for per-opcode submission preparation (`def->prep`).
pub type PrepFn = fn(&Arc<IoRing>, &Submit, &IoUringSqe, Option<&FileRef>) -> KernelResult<OpData>;

/// Function pointer for per-opcode execution (`def->issue`).
pub type IssueFn = fn(IoReq, IssueFlags, Option<&mut Submit>) -> IssueResult;

/// Static definition of one `io_uring` opcode.
#[derive(Clone, Copy)]
pub struct IoOpDef {
    #[cfg_attr(not(test), expect(dead_code, reason = "diagnostic/test metadata"))]
    pub name: &'static str,
    pub flags: OpFlags,
    pub prep: PrepFn,
    pub issue: IssueFn,
}

const fn def(name: &'static str, flags: OpFlags, prep: PrepFn, issue: IssueFn) -> Option<IoOpDef> {
    Some(IoOpDef {
        name,
        flags,
        prep,
        issue,
    })
}

const fn build_op_defs() -> [Option<IoOpDef>; IORING_OP_LAST as usize] {
    let mut t: [Option<IoOpDef>; IORING_OP_LAST as usize] = [None; IORING_OP_LAST as usize];

    t[IORING_OP_NOP as usize] = def("NOP", OpFlags::IOPOLL_OK, ops::prep_nop, ops::issue_nop);

    let rw_flags = OpFlags::NEEDS_FILE
        .union(OpFlags::SUPPORTS_NOWAIT)
        .union(OpFlags::IOPOLL_OK);
    t[IORING_OP_READV as usize] = def("READV", rw_flags, rw::prep_readv, rw::issue_rw);
    t[IORING_OP_WRITEV as usize] = def("WRITEV", rw_flags, rw::prep_writev, rw::issue_rw);
    t[IORING_OP_READ_FIXED as usize] =
        def("READ_FIXED", rw_flags, rw::prep_read_fixed, rw::issue_rw);
    t[IORING_OP_WRITE_FIXED as usize] =
        def("WRITE_FIXED", rw_flags, rw::prep_write_fixed, rw::issue_rw);
    t[IORING_OP_READ as usize] = def("READ", rw_flags, rw::prep_read, rw::issue_rw);
    t[IORING_OP_WRITE as usize] = def("WRITE", rw_flags, rw::prep_write, rw::issue_rw);

    t[IORING_OP_FSYNC as usize] = def(
        "FSYNC",
        OpFlags::NEEDS_FILE.union(OpFlags::NEEDS_ASYNC_WQ),
        ops::prep_fsync,
        ops::issue_fsync,
    );
    t[IORING_OP_FTRUNCATE as usize] = def(
        "FTRUNCATE",
        OpFlags::NEEDS_FILE.union(OpFlags::NEEDS_ASYNC_WQ),
        ops::prep_ftruncate,
        ops::issue_ftruncate,
    );

    t[IORING_OP_POLL_ADD as usize] = def(
        "POLL_ADD",
        OpFlags::NEEDS_FILE
            .union(OpFlags::POLLABLE)
            .union(OpFlags::INLINE_CHAIN),
        poll::prep_poll_add,
        poll::issue_poll_add,
    );
    t[IORING_OP_POLL_REMOVE as usize] = def(
        "POLL_REMOVE",
        OpFlags::INLINE_CHAIN,
        poll::prep_poll_remove,
        poll::issue_poll_remove,
    );

    t[IORING_OP_TIMEOUT as usize] = def(
        "TIMEOUT",
        OpFlags::INLINE_CHAIN,
        timeout::prep_timeout,
        timeout::issue_timeout,
    );
    t[IORING_OP_TIMEOUT_REMOVE as usize] = def(
        "TIMEOUT_REMOVE",
        OpFlags::INLINE_CHAIN,
        timeout::prep_timeout_remove,
        timeout::issue_timeout_remove,
    );
    t[IORING_OP_ASYNC_CANCEL as usize] = def(
        "ASYNC_CANCEL",
        OpFlags::INLINE_CHAIN,
        ops::prep_async_cancel,
        ops::issue_async_cancel,
    );
    t[IORING_OP_LINK_TIMEOUT as usize] = def(
        "LINK_TIMEOUT",
        OpFlags::LINK_ONLY,
        ops::prep_link_timeout,
        ops::issue_link_timeout,
    );

    let sock_nowait = OpFlags::NEEDS_FILE
        .union(OpFlags::SUPPORTS_NOWAIT)
        .union(OpFlags::UNBOUND_WQ);
    let sock_punt = OpFlags::NEEDS_FILE
        .union(OpFlags::NEEDS_ASYNC_WQ)
        .union(OpFlags::UNBOUND_WQ);
    t[IORING_OP_SENDMSG as usize] = def(
        "SENDMSG",
        sock_nowait,
        ops::prep_sendmsg,
        ops::issue_sendmsg,
    );
    t[IORING_OP_RECVMSG as usize] = def(
        "RECVMSG",
        sock_nowait,
        ops::prep_recvmsg,
        ops::issue_recvmsg,
    );
    t[IORING_OP_SEND as usize] = def("SEND", sock_nowait, ops::prep_send, ops::issue_send);
    t[IORING_OP_RECV as usize] = def("RECV", sock_nowait, ops::prep_recv, ops::issue_recv);
    t[IORING_OP_ACCEPT as usize] = def("ACCEPT", sock_punt, ops::prep_accept, ops::issue_accept);
    t[IORING_OP_CONNECT as usize] =
        def("CONNECT", sock_punt, ops::prep_connect, ops::issue_connect);
    t[IORING_OP_SHUTDOWN as usize] = def(
        "SHUTDOWN",
        OpFlags::NEEDS_FILE,
        ops::prep_shutdown,
        ops::issue_shutdown,
    );

    t[IORING_OP_OPENAT as usize] = def(
        "OPENAT",
        OpFlags::NEEDS_ASYNC_WQ,
        ops::prep_openat,
        ops::issue_open,
    );
    t[IORING_OP_OPENAT2 as usize] = def(
        "OPENAT2",
        OpFlags::NEEDS_ASYNC_WQ,
        ops::prep_openat2,
        ops::issue_open,
    );
    t[IORING_OP_CLOSE as usize] = def("CLOSE", OpFlags::empty(), ops::prep_close, ops::issue_close);
    t[IORING_OP_STATX as usize] = def(
        "STATX",
        OpFlags::NEEDS_ASYNC_WQ,
        ops::prep_statx,
        ops::issue_statx,
    );

    t
}

/// Global static opcode dispatch table indexed by `IORING_OP_*`.
pub static OP_DEFS: [Option<IoOpDef>; IORING_OP_LAST as usize] = build_op_defs();

/// Look up the static definition for `opcode`.
#[inline]
pub fn op_def(opcode: u8) -> Option<&'static IoOpDef> {
    OP_DEFS.get(opcode as usize).and_then(Option::as_ref)
}
