//! The `io_uring` request (`IoReq`, Linux `struct io_kiocb`).
//!
//! One request type for every opcode and every way a request completes
//! (inline, async `O_DIRECT`, io-wq workers, link chains), owning:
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
use super::iowq::{self, IoWq};
use super::opdef::{self, OpFlags};
use super::rw::{RwData, RwMem};
use super::tctx::{Tctx, tctx};
use super::{IoRing, Submit};
use crate::block::dio::AsyncIo;
use crate::fs::FileRef;
use crate::io::async_io;
use crate::mm::vma::gup::PageSeg;
use crate::net::syscall::KMsg;
use crate::task::current::current;
use crate::task::tasklist::{TaskRef, task_ref};
use crate::task::{Cred, override_creds};
use crate::time::hrtimer::HrClock;
use crate::util::error::{KernelError, KernelResult};
use crate::util::kalloc::try_arc;
use crate::util::list::Link;

/// Valid SQE flags (Linux `SQE_VALID_FLAGS`).
const SQE_VALID_FLAGS: u8 = IOSQE_FIXED_FILE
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

/// Remaining members of a link chain transferred onto an armed `ArmedReq`.
/// Holds the head `Arc<IoReq>` (with its embedded `wq_link`) and
/// the submitter's `IoWq` captured at arming time so completion dispatches or
/// cancels the tail with zero allocation and runs user-context ops safely on
/// `io-wq`.
pub(super) struct ArmedTail {
    head: Arc<IoReq>,
    wq: Arc<IoWq>,
    unbound: bool,
}

impl ArmedTail {
    /// Prepare `head` (an intrusive `IoReq.next` chain in execution order) for
    /// asynchronous continuation after an armed `POLL_ADD` or `TIMEOUT`. On
    /// error, returns the untouched chain alongside the error so the caller
    /// can restore it and fail the chain cleanly.
    pub(super) fn prepare(mut head: Arc<IoReq>) -> Result<Self, (KernelError, Arc<IoReq>)> {
        let mut unbound = false;
        let mut wq_slot = None;
        let res = for_each_chain_mut(&mut head, |req| {
            req.in_chain = true;
            let t = req.prepare_async()?;
            if wq_slot.is_none() {
                wq_slot = Some(t.io_wq()?);
            }
            unbound |= req.unbound();
            Ok(())
        });
        if let Err(e) = res {
            return Err((e, head));
        }
        let Some(wq) = wq_slot else {
            return Err((KernelError::InvalidArgument, head));
        };
        // Parked, they hold the ring (a drain waits for them) but not
        // their task: its exit does not wait for an event that may
        // never come (Linux counts them, and waits only for the
        // requests that hold an io_uring file)
        for req in iter_chain(&head) {
            req.count_ring();
            req.uncount_tctx();
        }
        Ok(Self { head, wq, unbound })
    }

    /// Dispatch this tail in thread context with NO ring completion/poll locks
    /// held: queues onto `io-wq` if `continue_chain`, else cancels every
    /// remaining request with `-ECANCELED`.
    pub(super) fn dispatch(self, continue_chain: bool) {
        if continue_chain {
            // Queued, they hold their task again; its io-wq ends them
            // unrun (ECANCELED) if it has exited meanwhile
            for req in iter_chain(&self.head) {
                req.count_tctx();
            }
            self.wq.queue(self.head, self.unbound);
        } else {
            IoReq::cancel_chain(self.head);
        }
    }

    /// Hand back the untouched tail into `tail` when arming fails after
    /// `prepare()`, restoring prior inflight accounting so `run_linked` posts
    /// the head CQE before the tail is cancelled or (for `HARDLINK`) run.
    pub(super) fn restore(self, tail: &mut Option<Arc<IoReq>>, restore_tctx: bool) {
        for req in iter_chain(&self.head) {
            if restore_tctx {
                req.count_tctx();
            } else {
                req.uncount_ring();
            }
        }
        *tail = Some(self.head);
    }
}

/// Iterate over every member of a linked chain starting at `head`.
pub(super) fn iter_chain(head: &IoReq) -> impl Iterator<Item = &IoReq> {
    core::iter::successors(Some(head), |r| r.next.as_deref())
}

/// Visit every member of a uniquely-owned linked chain mutably.
pub(super) fn for_each_chain_mut<E>(
    head: &mut Arc<IoReq>,
    mut f: impl FnMut(&mut IoReq) -> Result<(), E>,
) -> Result<(), E> {
    let mut cur: Option<&mut Arc<IoReq>> = Some(head);
    while let Some(node) = cur {
        let r = Arc::get_mut(node).expect("io_uring chain node uniquely owned");
        f(r)?;
        cur = r.next.as_mut();
    }
    Ok(())
}

/// Link `reqs` (in execution order) into an intrusive `IoReq.next` chain,
/// marking every member `in_chain = true` and returning the head.
pub(super) fn link_chain(mut reqs: Vec<Arc<IoReq>>) -> Option<Arc<IoReq>> {
    let mut next: Option<Arc<IoReq>> = None;
    while let Some(mut req) = reqs.pop() {
        let r = Arc::get_mut(&mut req).expect("io_uring chain node uniquely owned");
        r.next = next;
        r.in_chain = true;
        next = Some(req);
    }
    next
}

/// Whether any member of the chain rooted at `head` needs the unbound `io-wq` pool.
pub(super) fn chain_unbound(head: &IoReq) -> bool {
    iter_chain(head).any(IoReq::unbound)
}

/// Whether a member of the optional chain `head` holds an io_uring file (Linux
/// io_match_linked). The members have their files from the submit
/// here, so the chain parked behind an armed poll or timeout counts
/// for it.
pub(super) fn chain_holds_ring(head: Option<&IoReq>) -> bool {
    head.is_some_and(|h| iter_chain(h).any(IoReq::holds_ring))
}

/// Outcome of running one member of a link chain (`IoReq::run_linked`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum LinkedOutcome {
    /// Member completed successfully (or was hard-linked); continue the chain.
    Continue,
    /// Member failed (or short I/O without hardlink); cancel remaining members.
    Failed,
    /// Member armed asynchronously (`POLL_ADD` or `TIMEOUT`) and took
    /// ownership of any remaining tail; caller must stop iterating.
    Armed,
}

/// Result of issuing an [`IoReq`] via [`super::opdef::IoOpDef::issue`].
pub enum IssueResult {
    /// Request completed synchronously with CQE `res` (negative errno on error).
    Done(i32),
    /// Request is now armed or queued asynchronously (async `O_DIRECT`,
    /// armed poll, or armed timeout) and will post its own CQE on completion.
    Queued,
    /// Nonblocking issue could not complete immediately (or `IOSQE_ASYNC` was
    /// requested); caller should punt the request to `io-wq`.
    NeedAsync(Arc<IoReq>),
}

/// Convert a synchronous [`KernelResult<i32>`] into [`IssueResult::Done`],
/// normalizing kernel-internal restart codes to `-EINTR`
/// (Linux `io_fixup_restart_res`).
#[inline]
pub fn done(res: KernelResult<i32>) -> IssueResult {
    let v = res
        .map_err(async_io::restart_to_eintr)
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
    /// `slot`: the registered file slot to close, plus one (Linux
    /// io_close.file_slot); 0 closes `fd`
    Close {
        fd: i32,
        slot: u32,
    },
    /// `name`: the path, copied in at prep (Linux io_statx_prep:
    /// getname)
    Statx {
        dfd: i32,
        name: Vec<u8>,
        flags: i32,
        mask: u32,
        statxbuf_addr: u64,
    },
    Accept {
        addr: u64,
        addrlen_ptr: u64,
        flags: i32,
    },
    /// The address, copied in at prep (Linux io_connect_prep:
    /// move_addr_to_kernel)
    Connect {
        addr: Vec<u8>,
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
    /// `k`: the msghdr, its iovec array and the destination address,
    /// copied in at prep (Linux io_sendmsg_copy_hdr)
    SendMsg {
        k: KMsg,
        flags: u32,
    },
    /// `k`: the msghdr and its iovec array, copied in at prep (Linux
    /// io_recvmsg_copy_hdr); `msg`: the user msghdr the lengths and
    /// flags go back to
    RecvMsg {
        k: KMsg,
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

/// An `io_uring` request (Linux `struct io_kiocb`), heap-allocated once as
/// `Arc<IoReq>` at submission prep time with an embedded `io-wq` / defer-list
/// link (Linux `req->work`) so queueing never allocates.
pub struct IoReq {
    /// Intrusive link on `Tctx.reqs` for async `O_DIRECT` completion
    link: Link,
    /// Intrusive link on `IoWq`'s `AcctQ.list` or `IoRing.defer` (disjoint
    /// from `link`; a request is never on `defer` and `io-wq` simultaneously)
    wq_link: Link,
    /// Next member in an `IOSQE_IO_LINK` / `IOSQE_IO_HARDLINK` chain (Linux
    /// `req->link`), detached and dropped iteratively so deep chains never
    /// overflow the 16 KiB kernel stack.
    next: Option<Arc<IoReq>>,
    /// True when this request belongs to a link chain (dispatched through
    /// `run_chain` on `io-wq` so `IOSQE_IO_HARDLINK` and `IssueFlags::CHAIN`
    /// semantics apply even for the final remaining member).
    pub(super) in_chain: bool,
    pub ring: Arc<IoRing>,
    tctx: Option<Arc<Tctx>>,
    /// Snapshot of the submitter's `IoWq` while held on `IoRing.defer`
    /// (taken and cleared when popped in `flush_defer` so no `IoWq` ref
    /// lingers while queued on `io-wq`).
    wq: Option<Arc<IoWq>>,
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
crate::adapter!(pub(super) WorkAdapter, IoReq, wq_link);

impl IoReq {
    /// Validate `raw`, uniformly resolve `raw.fd` (normal or `IOSQE_FIXED_FILE`)
    /// when `def.flags` contains [`OpFlags::NEEDS_FILE`], and invoke `def.prep`
    /// (Linux `io_init_req` + `io_file_get` + `def->prep`).
    pub fn prep(ring: &Arc<IoRing>, s: &Submit, raw: &IoUringSqe) -> KernelResult<Arc<Self>> {
        let def = opdef::op_def(raw.opcode).ok_or(KernelError::InvalidArgument)?;
        if raw.flags & !SQE_VALID_FLAGS != 0 || raw.personality != 0 {
            return Err(KernelError::InvalidArgument);
        }
        // Linux io_init_req: only an opcode that can take a provided
        // buffer may ask for one
        let select = raw.flags & IOSQE_BUFFER_SELECT != 0;
        if select && !def.flags.contains(OpFlags::BUFFER_SELECT) {
            return Err(KernelError::OperationNotSupported);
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
        try_arc(Self {
            link: Link::new(),
            wq_link: Link::new(),
            next: None,
            in_chain: false,
            ring: ring.clone(),
            tctx: None,
            wq: None,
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
    pub fn failed(
        ring: &Arc<IoRing>,
        raw: &IoUringSqe,
        err: KernelError,
    ) -> KernelResult<Arc<Self>> {
        try_arc(Self {
            link: Link::new(),
            wq_link: Link::new(),
            next: None,
            in_chain: true,
            ring: ring.clone(),
            tctx: None,
            wq: None,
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
        })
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
    ) -> Arc<Self> {
        try_arc(Self {
            link: Link::new(),
            wq_link: Link::new(),
            next: None,
            in_chain: false,
            ring: ring.clone(),
            tctx: None,
            wq: None,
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
        })
        .expect("alloc test IoReq")
    }

    /// True if this request is an async `O_DIRECT` request whose memory has
    /// been pinned/sliced for `FileOps::dio_submit`.
    #[inline]
    pub(super) fn is_dio(&self) -> bool {
        matches!(
            &self.data,
            OpData::Rw(rw) if matches!(rw.mem, RwMem::DioPinned(_) | RwMem::DioFixed { .. })
        )
    }

    /// True if this request carries `IOSQE_IO_DRAIN`.
    #[inline]
    pub(super) fn is_drain(&self) -> bool {
        self.sqe_flags & IOSQE_IO_DRAIN != 0
    }

    /// Store the submitter's `IoWq` while parked on `IoRing.defer`.
    #[inline]
    pub(super) fn set_wq(&mut self, wq: Arc<IoWq>) {
        self.wq = Some(wq);
    }

    /// Take the stored `IoWq` when popping from `IoRing.defer`.
    #[inline]
    pub(super) fn take_wq(req: &mut Arc<Self>) -> Option<Arc<IoWq>> {
        debug_assert_eq!(
            Arc::strong_count(req),
            1,
            "deferred IoReq must be uniquely owned"
        );
        Arc::get_mut(req).and_then(|r| r.wq.take())
    }

    /// Whether this queued work item belongs to the unbound `io-wq` pool.
    #[inline]
    pub(super) fn work_unbound(&self) -> bool {
        !self.is_dio() && chain_unbound(self)
    }

    /// Execute this queued work item on an `io-wq` worker thread (Linux
    /// `io_wq_submit_work`).
    pub(super) fn run_work(self: Arc<Self>, w: &iowq::Running<'_>) {
        if self.is_dio() {
            if w.canceled() {
                self.dio_cancel();
            } else {
                self.dio_issue_blocking();
            }
        } else if self.in_chain {
            run_chain(self, w);
        } else if w.canceled() {
            self.cancel();
        } else {
            self.run(w);
        }
    }

    /// End this queued work item unrun with `-ECANCELED` (Linux
    /// `io_wq_cancel_cb`).
    pub(super) fn cancel_work(self: Arc<Self>) {
        if self.is_dio() {
            self.dio_cancel();
        } else {
            Self::cancel_chain(self);
        }
    }

    /// Detach and return the next linked request from a uniquely-owned `Arc<IoReq>`.
    #[inline]
    pub(super) fn take_next(req: &mut Arc<Self>) -> Option<Arc<Self>> {
        debug_assert_eq!(
            Arc::strong_count(req),
            1,
            "linked IoReq must be uniquely owned"
        );
        Arc::get_mut(req).and_then(|r| r.next.take())
    }

    /// Cancel this request and every linked follower iteratively with `-ECANCELED`.
    pub fn cancel_chain(head: Arc<Self>) {
        let mut cur = Some(head);
        while let Some(mut req) = cur {
            cur = Self::take_next(&mut req);
            req.cancel();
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

    /// No longer counted against the submitter's `Tctx`: parked behind
    /// an armed poll or timeout, it needs no task until it is queued.
    fn uncount_tctx(&self) {
        if self.counted_tctx.swap(false, Ordering::AcqRel)
            && let Some(t) = &self.tctx
        {
            t.put();
        }
    }

    /// Count against `IoRing.inflight`.
    pub fn count_ring(&self) {
        if !self.counted_ring.swap(true, Ordering::AcqRel) {
            self.ring.inflight_get();
        }
    }

    /// Release the `IoRing.inflight` count taken by [`Self::count_ring`].
    fn uncount_ring(&self) {
        if self.counted_ring.swap(false, Ordering::AcqRel) {
            self.ring.inflight_put();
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
                .is_some_and(|f| !async_io::is_bounded_file(f));
        }
        opdef::op_def(self.opcode).is_some_and(|d| d.flags.contains(OpFlags::UNBOUND_WQ))
    }

    /// Whether its file is an io_uring file (Linux REQ_F_INFLIGHT,
    /// io_req_track_inflight): a request that holds one ends at its
    /// task's exit, or a ring could keep itself (or two each other)
    /// alive for good
    pub fn holds_ring(&self) -> bool {
        self.file
            .as_ref()
            .is_some_and(|f| super::get_io_uring(f).is_some())
    }

    /// Whether it waits, in its worker, where Linux parks the request
    /// on a poll (io_arm_poll_handler: an opcode with pollin or pollout
    /// on a file that has a poll): a cancel that interrupts the wait
    /// ends it ECANCELED, as the cancel of that poll would
    pub fn waits_pollable(&self) -> bool {
        let op = matches!(self.data, OpData::Rw(_))
            || opdef::op_def(self.opcode).is_some_and(|d| d.flags.contains(OpFlags::UNBOUND_WQ));
        op && self.file.as_ref().is_some_and(|f| f.can_poll())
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

    /// True if this is an `IORING_OP_TIMEOUT` with `IORING_TIMEOUT_ETIME_SUCCESS`.
    pub(super) fn etime_success(&self) -> bool {
        matches!(self.data, OpData::Timeout(p) if p.etime_success)
    }

    /// True if result `res` counts as success for `IOSQE_CQE_SKIP_SUCCESS` and
    /// `IOSQE_IO_LINK` (Linux `REQ_F_FAIL` absent: non-negative, or `-ETIME`
    /// with `IORING_TIMEOUT_ETIME_SUCCESS`).
    #[inline]
    pub(super) fn is_success(res: i32, etime_success: bool) -> bool {
        res >= 0 || (etime_success && res == KernelError::TimerExpired.to_errno_neg())
    }

    /// Post a CQE for `res` respecting `IOSQE_CQE_SKIP_SUCCESS` based on
    /// whether the operation succeeded (`ok`).
    pub fn post_cqe_outcome(ring: &IoRing, user_data: u64, sqe_flags: u8, res: i32, ok: bool) {
        if !ok || sqe_flags & IOSQE_CQE_SKIP_SUCCESS == 0 {
            ring.post_cqe(user_data, res, 0);
        }
    }

    /// Post a CQE for `res` respecting `IOSQE_CQE_SKIP_SUCCESS`.
    pub fn post_cqe_res(ring: &IoRing, user_data: u64, sqe_flags: u8, res: i32) {
        Self::post_cqe_outcome(ring, user_data, sqe_flags, res, res >= 0);
    }

    /// Run this request to completion inside an `io-wq` worker thread and post
    /// its CQE, the ring counted in flight until then.
    pub fn run(self: Arc<Self>, w: &iowq::Running<'_>) {
        let ring = self.ring.clone();
        let _hold = ring.inflight_hold();
        let ud = self.user_data;
        let sqe_flags = self.sqe_flags;
        let etime_success = self.etime_success();
        let _creds = self.creds.clone().map(override_creds);
        let res = match opdef::op_def(self.opcode) {
            Some(def) => (def.issue)(self, IssueFlags::WORKER, None),
            None => IssueResult::Done(KernelError::InvalidArgument.to_errno_neg()),
        };
        match res {
            IssueResult::Done(v) => {
                let v = w.result(v);
                Self::post_cqe_outcome(&ring, ud, sqe_flags, v, Self::is_success(v, etime_success));
            }
            IssueResult::Queued => {}
            IssueResult::NeedAsync(_) => {
                Self::post_cqe_res(&ring, ud, sqe_flags, KernelError::WouldBlock.to_errno_neg());
            }
        }
    }

    /// Complete this request unrun with `-ECANCELED`.
    pub fn cancel(self: Arc<Self>) {
        self.fail(KernelError::Canceled);
    }

    /// Complete this request unrun with `e`: its CQE first, then its
    /// count in flight goes with it
    pub fn fail(self: Arc<Self>, e: KernelError) {
        self.ring.post_cqe(self.user_data, e.to_errno_neg(), 0);
    }

    /// Run this request as a link-chain member, posting its CQE, and return
    /// whether the chain continues, failed (Linux `req_set_fail`: error or
    /// short read/write unless `IOSQE_IO_HARDLINK` is set), or armed
    /// asynchronously (taking ownership of `tail`, which holds the
    /// remaining chain members in execution order).
    pub(super) fn run_linked(
        self: Arc<Self>,
        held: Option<&mut Submit>,
        w: Option<&iowq::Running<'_>>,
        tail: &mut Option<Arc<Self>>,
    ) -> LinkedOutcome {
        let hard = self.sqe_flags & IOSQE_IO_HARDLINK != 0;
        let want = self.want();
        let etime_success = self.etime_success();
        let ring = self.ring.clone();
        // Its count in flight goes with it, inside its operation: the
        // ring stays counted until its CQE is posted
        let _hold = ring.inflight_hold();
        let ud = self.user_data;
        let sqe_flags = self.sqe_flags;
        let _creds = self.creds.clone().map(override_creds);
        let flags = if held.is_some() {
            IssueFlags::CHAIN | IssueFlags::SUBMIT_LOCKED
        } else {
            IssueFlags::CHAIN | IssueFlags::WORKER
        };
        let res = match self.opcode {
            IORING_OP_POLL_ADD => super::poll::issue_poll_add_with_tail(self, flags, held, tail),
            IORING_OP_TIMEOUT => super::timeout::issue_timeout_with_tail(self, flags, held, tail),
            op => match opdef::op_def(op) {
                Some(def) => (def.issue)(self, flags, held),
                None => IssueResult::Done(KernelError::InvalidArgument.to_errno_neg()),
            },
        };
        match res {
            IssueResult::Done(v) => {
                let v = w.map_or(v, |w| w.result(v));
                let ok = Self::is_success(v, etime_success);
                Self::post_cqe_outcome(&ring, ud, sqe_flags, v, ok);
                let broke = !hard && (!ok || (v >= 0 && want.is_some_and(|w| (v as usize) < w)));
                if broke {
                    LinkedOutcome::Failed
                } else {
                    LinkedOutcome::Continue
                }
            }
            IssueResult::Queued => LinkedOutcome::Armed,
            IssueResult::NeedAsync(_) => {
                let v = KernelError::WouldBlock.to_errno_neg();
                Self::post_cqe_res(&ring, ud, sqe_flags, v);
                if hard {
                    LinkedOutcome::Continue
                } else {
                    LinkedOutcome::Failed
                }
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
    /// blocking `dio_submit` (Linux `io_queue_iowq`). Cannot fail with OOM
    /// once `io_wq` exists because the work link is embedded in `IoReq`.
    pub fn dio_reissue(self: Arc<Self>) -> Result<(), (Arc<Self>, KernelError)> {
        let wq = match self
            .tctx
            .as_ref()
            .ok_or(KernelError::InvalidArgument)
            .and_then(|t| t.io_wq())
        {
            Ok(wq) => wq,
            Err(e) => return Err((self, e)),
        };
        wq.queue(self, false);
        Ok(())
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
            match self.dio_reissue() {
                Ok(()) => return,
                Err((req, e)) => {
                    let v = e.to_errno_neg();
                    req.res.store(v, Ordering::Relaxed);
                    Self::post_cqe_res(&req.ring, req.user_data, req.sqe_flags, v);
                    return;
                }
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
                |e| async_io::restart_to_eintr(e).to_errno_neg(),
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
        // Detach linked followers iteratively so dropping a deep chain (up to
        // 32,768 SQEs) never recurses across the 16 KiB kernel stack.
        let mut cur = self.next.take();
        while let Some(mut node) = cur {
            cur = Arc::get_mut(&mut node).and_then(|r| r.next.take());
            drop(node);
        }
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

/// Shared intrusive linked-chain driver used by both inline submission
/// (`IoRing::chain_inline`) and async worker execution (`run_chain`).
pub(super) fn drive_chain(
    head: Arc<IoReq>,
    mut before: impl FnMut(&IoReq),
    mut run: impl FnMut(Arc<IoReq>, &mut Option<Arc<IoReq>>) -> LinkedOutcome,
) {
    let mut cur = Some(head);
    let mut failed = false;
    while let Some(mut req) = cur {
        let mut next = IoReq::take_next(&mut req);
        before(&req);
        if failed {
            req.cancel();
            cur = next;
            continue;
        }
        match run(req, &mut next) {
            LinkedOutcome::Continue => cur = next,
            LinkedOutcome::Failed => {
                failed = true;
                cur = next;
            }
            LinkedOutcome::Armed => {
                debug_assert!(next.is_none(), "armed member must consume chain tail");
                break;
            }
        }
    }
}

/// Run a linked chain on an `io-wq` worker thread (Linux `io_wq_submit_work`).
pub fn run_chain(head: Arc<IoReq>, w: &iowq::Running<'_>) {
    let mut first = true;
    drive_chain(
        head,
        |req| {
            // The first is the worker's since it took the chain
            if !core::mem::take(&mut first) {
                w.begin(req);
            }
        },
        |req, tail| {
            if w.canceled() {
                let hard = req.sqe_flags & IOSQE_IO_HARDLINK != 0;
                req.cancel();
                return if hard {
                    LinkedOutcome::Continue
                } else {
                    LinkedOutcome::Failed
                };
            }
            req.run_linked(None, Some(w), tail)
        },
    );
}
