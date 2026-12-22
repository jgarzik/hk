//! Unified `io_uring` request (`IoReq`, Linux `struct io_kiocb`).
//!
//! Replaces the previous split between `rw::Req` (async `O_DIRECT`) and
//! `opreq::OpReq` / `opreq::Sqe` (io-wq workers and link chains) with ONE
//! request type owning:
//! - its `Arc<IoRing>` context, `user_data`, `opcode`, and `sqe_flags`;
//! - its resolved `file: Option<FileRef>` (uniformly resolved during `prep` via
//!   `Submit::resolve_file` for EVERY opcode declaring `OpFlags::NEEDS_FILE`,
//!   handling both regular fds and `IOSQE_FIXED_FILE` in one place);
//! - its prepared per-opcode payload [`OpData`];
//! - its intrusive link for `Tctx.reqs` (`AsyncIo` completions) and its
//!   in-flight accounting on `IoRing` and `Tctx`.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicI32, Ordering};

use super::abi::*;
use super::opdef::{self, OpFlags};
use super::rw::{RwData, RwMem};
use super::tctx::{Tctx, tctx};
use super::{IoRing, Submit};
use crate::block::dio::AsyncIo;
use crate::fs::FileRef;
use crate::io::kiocb;
use crate::mm::vma::gup::PageSeg;
use crate::task::current::current;
use crate::task::tasklist::{TaskRef, task_ref};
use crate::task::{Cred, override_creds};
use crate::time::hrtimer::HrClock;
use crate::util::error::{KernelError, KernelResult};
use crate::util::kmem::KVec;
use crate::util::list::Link;

/// Valid SQE flags (Linux `SQE_VALID_FLAGS`).
pub const SQE_VALID_FLAGS: u8 = IOSQE_FIXED_FILE
    | IOSQE_IO_DRAIN
    | IOSQE_IO_LINK
    | IOSQE_IO_HARDLINK
    | IOSQE_ASYNC
    | IOSQE_BUFFER_SELECT
    | IOSQE_CQE_SKIP_SUCCESS;

bitflags::bitflags! {
    /// Flags passed to [`super::opdef::IoOpDef::issue`] (Linux `IO_URING_F_*`).
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct IssueFlags: u32 {
        /// Nonblocking inline attempt from `io_uring_enter` (`IO_URING_F_NONBLOCK`).
        const NONBLOCK      = 1 << 0;
        /// Caller currently holds `IoRing.submit` (`uring_lock`).
        const SUBMIT_LOCKED = 1 << 1;
        /// Running inside an `io-wq` worker thread (blocking allowed).
        const WORKER        = 1 << 2;
        /// Running as a member of a link chain (run to completion synchronously).
        const CHAIN         = 1 << 3;
    }
}

/// Result of issuing an [`IoReq`] via [`super::opdef::IoOpDef::issue`].
#[expect(
    clippy::large_enum_variant,
    reason = "inline fast path returns Done/Queued on stack without boxing IoReq"
)]
pub enum IssueResult {
    /// Request completed synchronously with CQE `res` (negative errno on error).
    Done(i32),
    /// Request is now armed or queued asynchronously (async `O_DIRECT`,
    /// `PollArm`, `TimeoutArm`) and will post its own CQE on completion.
    Queued,
    /// Nonblocking issue could not complete immediately (or `IOSQE_ASYNC` was
    /// requested); caller should punt the request to `io-wq`.
    NeedAsync(IoReq),
}

/// Convert a synchronous [`KernelResult<i32>`] into [`IssueResult::Done`],
/// normalizing kernel-internal restart codes to `-EINTR`
/// (Linux `io_fixup_restart_res`).
#[inline]
pub fn done(res: KernelResult<i32>) -> IssueResult {
    let v = res
        .map_err(kiocb::restart_to_eintr)
        .unwrap_or_else(KernelError::to_errno_neg);
    IssueResult::Done(v)
}

/// Prepared arguments for `IORING_OP_OPENAT` / `IORING_OP_OPENAT2`
/// (Linux `struct io_open`).
pub struct OpenArgs {
    pub dfd: i32,
    pub name: Vec<u8>,
    pub how: crate::fs::open::OpenHow,
    pub slot: u32,
    pub nofile: u64,
}

/// Prepared arguments for `IORING_OP_TIMEOUT` (Linux `struct io_timeout_data`).
#[derive(Clone, Copy, Debug)]
pub struct TimeoutPrep {
    pub clock: HrClock,
    pub deadline: u64,
    pub count: u64,
    pub etime_success: bool,
}

/// Per-opcode prepared payload carried by [`IoReq`].
pub enum OpData {
    Nop,
    Rw(RwData),
    Fsync {
        off: u64,
        end: u64,
        datasync: bool,
    },
    Ftruncate {
        length: i64,
    },
    Open(OpenArgs),
    Close {
        fd: i32,
    },
    Statx {
        dfd: i32,
        path_addr: u64,
        flags: i32,
        mask: u32,
        statxbuf_addr: u64,
    },
    Accept {
        addr: u64,
        addrlen_ptr: u64,
        flags: i32,
    },
    Connect {
        addr: u64,
        addrlen: u64,
    },
    Send {
        buf: u64,
        len: u64,
        flags: u32,
    },
    Recv {
        buf: u64,
        len: u64,
        flags: u32,
    },
    SendMsg {
        msg: u64,
        flags: u32,
    },
    RecvMsg {
        msg: u64,
        flags: u32,
    },
    Shutdown {
        how: i32,
    },
    PollAdd {
        events: u32,
        multishot: bool,
    },
    PollRemove {
        target_user_data: u64,
    },
    Timeout(TimeoutPrep),
    TimeoutRemove {
        target_user_data: u64,
    },
    AsyncCancel {
        target_user_data: u64,
        all: bool,
    },
    LinkTimeout,
    /// Prep failed (kept inside a link chain so the failing member reports its
    /// own error while the rest of the chain receives `-ECANCELED`).
    Failed(KernelError),
}

/// Single unified `io_uring` request (Linux `struct io_kiocb`).
pub struct IoReq {
    /// Intrusive link on `Tctx.reqs` for async `O_DIRECT` completion
    link: Link,
    pub ring: Arc<IoRing>,
    tctx: Option<Arc<Tctx>>,
    /// Submitter task ref (held by async `O_DIRECT` requests so `Tctx::push`
    /// queues `task_work` without dropping a task ref in hardirq)
    task: Option<TaskRef>,
    /// Submitter's credentials captured at submission for `io-wq` workers
    /// (Linux `req->creds`)
    creds: Option<Arc<Cred>>,
    pub user_data: u64,
    pub opcode: u8,
    pub sqe_flags: u8,
    /// Resolved open file for every opcode declaring `OpFlags::NEEDS_FILE`
    pub file: Option<FileRef>,
    pub data: OpData,
    /// CQE result for async `O_DIRECT` completions
    res: AtomicI32,
    /// Counted in flight on `ring` / `tctx`, released in `Drop`
    counted_ring: AtomicBool,
    counted_tctx: AtomicBool,
}

crate::adapter!(pub ReqAdapter, IoReq, link);

impl IoReq {
    /// Validate `raw`, uniformly resolve `raw.fd` (normal or `IOSQE_FIXED_FILE`)
    /// when `def.flags` contains [`OpFlags::NEEDS_FILE`], and invoke `def.prep`
    /// (Linux `io_init_req` + `io_file_get` + `def->prep`).
    pub fn prep(ring: &Arc<IoRing>, s: &Submit, raw: &IoUringSqe) -> KernelResult<Self> {
        let def = opdef::op_def(raw.opcode).ok_or(KernelError::InvalidArgument)?;
        if raw.flags & !SQE_VALID_FLAGS != 0 || raw.personality != 0 {
            return Err(KernelError::InvalidArgument);
        }
        if ring.iopoll && !def.flags.contains(OpFlags::IOPOLL_OK) {
            return Err(KernelError::InvalidArgument);
        }
        let file = if def.flags.contains(OpFlags::NEEDS_FILE) {
            let fixed = raw.flags & IOSQE_FIXED_FILE != 0;
            Some(s.resolve_file(raw.fd, fixed)?)
        } else {
            None
        };
        let data = (def.prep)(ring, s, raw, file.as_ref())?;
        Ok(Self {
            link: Link::new(),
            ring: ring.clone(),
            tctx: None,
            task: None,
            creds: None,
            user_data: raw.user_data,
            opcode: raw.opcode,
            sqe_flags: raw.flags,
            file,
            data,
            res: AtomicI32::new(0),
            counted_ring: AtomicBool::new(false),
            counted_tctx: AtomicBool::new(false),
        })
    }

    /// Construct a failed placeholder request (used when a member of a link
    /// chain fails `prep`).
    pub fn failed(ring: &Arc<IoRing>, raw: &IoUringSqe, err: KernelError) -> Self {
        Self {
            link: Link::new(),
            ring: ring.clone(),
            tctx: None,
            task: None,
            creds: None,
            user_data: raw.user_data,
            opcode: raw.opcode,
            sqe_flags: raw.flags,
            file: None,
            data: OpData::Failed(err),
            res: AtomicI32::new(0),
            counted_ring: AtomicBool::new(false),
            counted_tctx: AtomicBool::new(false),
        }
    }

    /// Construct a request with pre-populated `OpData` directly (host tests).
    #[cfg(test)]
    pub(super) fn from_data_for_test(
        ring: &Arc<IoRing>,
        user_data: u64,
        opcode: u8,
        sqe_flags: u8,
        file: Option<FileRef>,
        data: OpData,
    ) -> Self {
        Self {
            link: Link::new(),
            ring: ring.clone(),
            tctx: None,
            task: None,
            creds: None,
            user_data,
            opcode,
            sqe_flags,
            file,
            data,
            res: AtomicI32::new(0),
            counted_ring: AtomicBool::new(false),
            counted_tctx: AtomicBool::new(false),
        }
    }

    /// Prep error if this request is a failed chain placeholder.
    pub fn prep_err(&self) -> Option<KernelError> {
        match self.data {
            OpData::Failed(e) => Some(e),
            _ => None,
        }
    }

    /// Resolve `Tctx` and capture submitter credentials before queueing onto
    /// `io-wq` or `IoRing.defer`.
    pub fn prepare_async(&mut self) -> KernelResult<Arc<Tctx>> {
        if self.creds.is_none() {
            self.creds = Some(current().cred_arc());
        }
        match &self.tctx {
            Some(t) => Ok(t.clone()),
            None => {
                let t = tctx()?;
                self.tctx = Some(t.clone());
                Ok(t)
            }
        }
    }

    /// Resolve `Tctx`, capture submitter credentials, and pin submitter
    /// `TaskRef` before issuing asynchronous `O_DIRECT` I/O.
    pub fn prepare_dio(&mut self) -> KernelResult<Arc<Tctx>> {
        let t = self.prepare_async()?;
        if self.task.is_none() {
            self.task = Some(task_ref(&current()));
        }
        Ok(t)
    }

    /// Submitter's `Tctx` (present once `prepare_async` / `prepare_dio` ran).
    pub fn tctx(&self) -> Option<&Arc<Tctx>> {
        self.tctx.as_ref()
    }

    /// Submitter's `Task` (present for async `O_DIRECT` requests).
    pub fn task(&self) -> &crate::task::Task {
        self.task
            .as_deref()
            .expect("IoReq::task called without prepare_dio")
    }

    /// Count against the submitter's `Tctx`.
    pub fn count_tctx(&self) {
        if !self.counted_tctx.swap(true, Ordering::AcqRel)
            && let Some(t) = &self.tctx
        {
            t.get();
        }
    }

    /// Count against `IoRing.inflight`.
    pub fn count_ring(&self) {
        if !self.counted_ring.swap(true, Ordering::AcqRel) {
            self.ring.inflight_get();
        }
    }

    /// Count in flight on both `IoRing` and `Tctx`.
    pub fn count(&self) {
        self.count_ring();
        self.count_tctx();
    }

    /// True if this request should be dispatched to the unbounded `io-wq` pool
    /// (pipes, sockets, or opcodes marked [`OpFlags::UNBOUND_WQ`]).
    pub fn unbound(&self) -> bool {
        if let OpData::Rw(_) = &self.data {
            return self
                .file
                .as_ref()
                .is_some_and(|f| !kiocb::is_bounded_file(f));
        }
        opdef::op_def(self.opcode).is_some_and(|d| d.flags.contains(OpFlags::UNBOUND_WQ))
    }

    /// True if a link chain containing this request must run inline in
    /// `io_uring_enter` rather than in an `io-wq` worker.
    pub fn inline_chain(&self) -> bool {
        opdef::op_def(self.opcode).is_some_and(|d| d.flags.contains(OpFlags::INLINE_CHAIN))
    }

    /// Total bytes requested for a read/write (for link-chain short-I/O checks).
    fn want(&self) -> Option<usize> {
        match &self.data {
            OpData::Rw(rw) => Some(rw.want_len()),
            _ => None,
        }
    }

    /// Post a CQE for `res` respecting `IOSQE_CQE_SKIP_SUCCESS`.
    pub fn post_cqe_res(ring: &IoRing, user_data: u64, sqe_flags: u8, res: i32) {
        if res < 0 || sqe_flags & IOSQE_CQE_SKIP_SUCCESS == 0 {
            ring.post_cqe(user_data, res, 0);
        }
    }

    /// Run this request to completion inside an `io-wq` worker thread and post
    /// its CQE.
    pub fn run(self) {
        let ring = self.ring.clone();
        let ud = self.user_data;
        let sqe_flags = self.sqe_flags;
        let _creds = self.creds.clone().map(override_creds);
        let res = match opdef::op_def(self.opcode) {
            Some(def) => (def.issue)(self, IssueFlags::WORKER, None),
            None => IssueResult::Done(KernelError::InvalidArgument.to_errno_neg()),
        };
        match res {
            IssueResult::Done(v) => Self::post_cqe_res(&ring, ud, sqe_flags, v),
            IssueResult::Queued => {}
            IssueResult::NeedAsync(_) => {
                Self::post_cqe_res(&ring, ud, sqe_flags, KernelError::WouldBlock.to_errno_neg());
            }
        }
    }

    /// Complete this request unrun with `-ECANCELED`.
    pub fn cancel(self) {
        self.ring
            .post_cqe(self.user_data, KernelError::Canceled.to_errno_neg(), 0);
    }

    /// Run this request as a link-chain member, posting its CQE, and return
    /// whether it broke the chain (Linux `req_set_fail`: an error or short
    /// read/write unless `IOSQE_IO_HARDLINK` is set).
    pub fn run_linked(self, held: Option<&mut Submit>) -> bool {
        let hard = self.sqe_flags & IOSQE_IO_HARDLINK != 0;
        let want = self.want();
        let ring = self.ring.clone();
        let ud = self.user_data;
        let sqe_flags = self.sqe_flags;
        let _creds = self.creds.clone().map(override_creds);
        let flags = if held.is_some() {
            IssueFlags::CHAIN | IssueFlags::SUBMIT_LOCKED
        } else {
            IssueFlags::CHAIN | IssueFlags::WORKER
        };
        let res = match opdef::op_def(self.opcode) {
            Some(def) => (def.issue)(self, flags, held),
            None => IssueResult::Done(KernelError::InvalidArgument.to_errno_neg()),
        };
        match res {
            IssueResult::Done(v) => {
                Self::post_cqe_res(&ring, ud, sqe_flags, v);
                !hard && (v < 0 || want.is_some_and(|w| (v as usize) < w))
            }
            IssueResult::Queued => false,
            IssueResult::NeedAsync(_) => {
                let v = KernelError::WouldBlock.to_errno_neg();
                Self::post_cqe_res(&ring, ud, sqe_flags, v);
                !hard
            }
        }
    }

    /// Issue an asynchronous `O_DIRECT` request (nonblocking or blocking).
    pub fn dio_issue(self: &Arc<Self>, nowait: bool) -> KernelResult<Option<usize>> {
        let file = self.file.as_ref().ok_or(KernelError::BadFd)?;
        let OpData::Rw(rw) = &self.data else {
            return Err(KernelError::InvalidArgument);
        };
        rw.nowait_issue.store(nowait, Ordering::Relaxed);
        let mut flags = rw.flags;
        flags.set(crate::fs::file::RwFlags::NOWAIT, nowait || rw.rwf_nowait);
        flags.set(crate::fs::file::RwFlags::HIPRI, self.ring.iopoll);
        let io: Arc<dyn AsyncIo> = self.clone();
        file.f_op.dio_submit(file, io, rw.pos, rw.write, flags)
    }

    /// Re-queue an async `O_DIRECT` request onto its submitter's `io-wq` for a
    /// blocking `dio_submit` (Linux `io_queue_iowq`).
    pub fn dio_reissue(self: Arc<Self>) -> Option<KernelResult<i32>> {
        let wq = match self
            .tctx
            .as_ref()
            .ok_or(KernelError::InvalidArgument)
            .and_then(|t| t.io_wq())
        {
            Ok(wq) => wq,
            Err(e) => return Some(Err(e)),
        };
        match super::iowq::Work::new(super::iowq::WorkKind::Dio(self)) {
            Ok(w) => {
                wq.queue(w, false);
                None
            }
            Err(e) => Some(Err(e)),
        }
    }

    /// Cancel an unissued async `O_DIRECT` request from `io-wq` cancellation.
    pub fn dio_cancel(self: Arc<Self>) {
        self.complete(Err(KernelError::Canceled));
    }

    /// Run an async `O_DIRECT` request blocking in an `io-wq` worker.
    pub fn dio_issue_blocking(self: Arc<Self>) {
        let creds = self.creds.clone().map(override_creds);
        let r = self.dio_issue(false);
        drop(creds);
        match r {
            Ok(None) => {}
            Ok(Some(n)) => self.complete(Ok(n)),
            Err(e) => self.complete(Err(e)),
        }
    }

    /// Finish an ended async `O_DIRECT` request in the submitter's context
    /// (Linux `io_req_rw_complete` -> `io_req_task_complete`).
    pub fn finish(self: Arc<Self>) {
        if let OpData::Rw(rw) = &self.data
            && rw.reissue.swap(false, Ordering::Relaxed)
        {
            if let Some(Err(e)) = self.clone().dio_reissue() {
                self.res.store(e.to_errno_neg(), Ordering::Relaxed);
            } else {
                return;
            }
        }
        let res = self.res.load(Ordering::Relaxed);
        Self::post_cqe_res(&self.ring, self.user_data, self.sqe_flags, res);
    }
}

// SAFETY: For async `O_DIRECT` (`OpData::Rw` with `DioPinned`/`DioFixed`),
// `segs()` returns the request's own pinned pages or registered buffer pages
// held alive by `self.data` for the entire lifetime of `Arc<IoReq>`.
// `complete` only updates atomics and pushes `self` onto `Tctx.reqs`
// (an `IrqSpinlock` intrusive list with no allocation and no task ref drop).
unsafe impl AsyncIo for IoReq {
    fn segs(&self) -> &[PageSeg] {
        match &self.data {
            OpData::Rw(rw) => match &rw.mem {
                RwMem::DioPinned(p) => p.segs(),
                RwMem::DioFixed { segs, .. } => segs,
                _ => &[],
            },
            _ => &[],
        }
    }

    fn complete(self: Arc<Self>, res: Result<usize, KernelError>) {
        let again = if let OpData::Rw(rw) = &self.data {
            res == Err(KernelError::WouldBlock)
                && rw.nowait_issue.load(Ordering::Relaxed)
                && !rw.rwf_nowait
        } else {
            false
        };
        if again {
            if let OpData::Rw(rw) = &self.data {
                rw.reissue.store(true, Ordering::Relaxed);
            }
        } else {
            let v = res.map_or_else(
                |e| kiocb::restart_to_eintr(e).to_errno_neg(),
                super::ops::cqe_count,
            );
            self.res.store(v, Ordering::Relaxed);
        }
        if let Some(tctx) = self.tctx.clone() {
            tctx.push(self);
        }
    }
}

impl Drop for IoReq {
    fn drop(&mut self) {
        if *self.counted_tctx.get_mut()
            && let Some(t) = &self.tctx
        {
            t.put();
        }
        if *self.counted_ring.get_mut() {
            self.ring.inflight_put();
        }
    }
}

/// Run a link chain of [`IoReq`]s in order inside an `io-wq` worker; a failed
/// member (or short read/write) cancels the remainder with `-ECANCELED` unless
/// `IOSQE_IO_HARDLINK` is set.
pub fn run_chain(c: KVec<IoReq>) {
    let mut failed = false;
    for req in c.into_vec() {
        if failed {
            req.cancel();
        } else {
            failed = req.run_linked(None);
        }
    }
}
