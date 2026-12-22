//! io_uring (Linux io_uring/io_uring.c, register.c, memmap.c)
//!
//! io_uring_setup makes the rings (`rings::Rings`): the SQ and CQ ring
//! region and the SQE array, mapped by user space at IORING_OFF_SQ_RING
//! (or CQ_RING: one region, IORING_FEAT_SINGLE_MMAP) and IORING_OFF_SQES.
//! io_uring_enter consumes the SQEs user space published (each copied
//! once), prepares a single unified [`req::IoReq`] via the static
//! [`opdef::OP_DEFS`] table (uniformly resolving `sqe.fd` and
//! `IOSQE_FIXED_FILE` for every file-taking opcode), runs them, and
//! posts one CQE each (unless IOSQE_CQE_SKIP_SUCCESS); a full CQ keeps
//! CQEs on an overflow list (IORING_FEAT_NODROP, IORING_SQ_CQ_OVERFLOW),
//! moved to the CQ by a later io_uring_enter with IORING_ENTER_GETEVENTS
//! once there is room.
//!
//! `IORING_OP_POLL_ADD` / `POLL_REMOVE` / `ASYNC_CANCEL` arm real
//! [`crate::io::poll::PollReg`] wait-queue registrations (`poll.rs`),
//! and `IORING_OP_TIMEOUT` / `TIMEOUT_REMOVE` / `ASYNC_CANCEL` arm real
//! [`crate::time::hrtimer::HrTimer`] timers (`timeout.rs`).
//!
//! ## Locking (doc/LOCKING.md 3.11)
//!
//! - `IoRing.submit` (Linux uring_lock; sleeping Mutex): the kernel's SQ
//!   head and the registered files/buffers; held across a submission and
//!   across registration. Above `Files`, `PollArm.regs`, `IoRing.polls`,
//!   and `IoRing.cq`.
//! - `PollArm.regs` (sleeping Mutex) -> `IoRing.polls` (sleeping Mutex)
//!   and `PollArm.regs` -> file `WaitQueue` (`IrqSpinlock`) ->
//!   `PollArm.st` (`IrqSpinlock` leaf) -> `Workqueue.inner`.
//! - `IoRing.cq` (Linux completion_lock; `IrqSpinlock`, any context): the
//!   kernel's CQ tail, overflow list (`Gfp::NOWAIT`), completion sequence
//!   counter, and armed/reap [`timeout::TimeoutArm`] intrusive lists.
//!   Order: `IoRing.cq` -> `HrBase.q` (`IrqSpinlock` leaf). Wakeups
//!   (`cq_wait`, `wq`) always follow unlocking `IoRing.cq`.

pub mod abi;
mod iowq;
mod opdef;
mod ops;
mod poll;
mod req;
mod rings;
mod rsrc;
mod rw;
mod tctx;
mod timeout;
mod wait;

pub use tctx::{Tctx, task_cancel};

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use abi::*;
use opdef::OpFlags;
use req::{IoReq, IssueFlags, IssueResult};
use rings::Rings;
use timeout::TimeoutAdapter;

use crate::fs::FileRef;
use crate::fs::KernelError;
use crate::fs::file::{File, FileOps, flags};
use crate::io::pipe::FD_CLOEXEC;
use crate::io::poll::{POLLIN, POLLOUT, POLLRDNORM, POLLWRNORM, PollTable};
use crate::mm::alloc::page_alloc::Gfp;
use crate::sync::waitqueue::WaitQueue;
use crate::sync::{IrqSpinlock, Mutex};
use crate::task::current::current;
use crate::uaccess::{UserPtr, copy_from_user, copy_val_from_user};
use crate::util::error::KernelResult;
use crate::util::kalloc::try_arc;
use crate::util::kmem::{KDeque, KVec};
use crate::util::list::ArcList;

/// What io_uring_setup reports (Linux IORING_FEAT_FLAGS, as far as hk
/// has them)
const FEATURES: u32 = IORING_FEAT_SINGLE_MMAP
    | IORING_FEAT_NODROP
    | IORING_FEAT_SUBMIT_STABLE
    | IORING_FEAT_RW_CUR_POS
    | IORING_FEAT_CUR_PERSONALITY
    | IORING_FEAT_EXT_ARG
    | IORING_FEAT_CQE_SKIP;

/// Setup flags hk implements
const SETUP_FLAGS: u32 = IORING_SETUP_CQSIZE | IORING_SETUP_CLAMP | IORING_SETUP_IOPOLL;

/// io_uring_enter flags hk accepts; SQ_WAKEUP and SQ_WAIT do nothing on
/// a ring without SQPOLL (Linux)
const ENTER_FLAGS: u32 =
    IORING_ENTER_GETEVENTS | IORING_ENTER_SQ_WAKEUP | IORING_ENTER_SQ_WAIT | IORING_ENTER_EXT_ARG;

/// The submission side, under `IoRing.submit` (Linux uring_lock)
pub struct Submit {
    /// SQ entries consumed (Linux cached_sq_head)
    sq_head: u32,
    /// Registered files
    files: Option<Vec<Option<FileRef>>>,
    /// Where a search for a free registered slot starts (Linux
    /// file_table.alloc_hint): past the last slot filled, at the last
    /// emptied, 0 at registration
    file_hint: usize,
    /// Registered buffers (Linux buf_table)
    bufs: Option<Vec<Option<Arc<rsrc::RegBuf>>>>,
}

/// The completion side, under `IoRing.cq` (`IrqSpinlock`, Linux completion_lock)
pub(super) struct Cq {
    /// CQEs posted (Linux cached_cq_tail)
    tail: u32,
    /// CQEs waiting for room (Linux cq_overflow_list)
    overflow: KDeque<IoUringCqe>,
    /// Monotonic non-timeout CQE counter for `IORING_OP_TIMEOUT` count triggers
    cq_seq: u64,
    /// Currently armed `IORING_OP_TIMEOUT` requests (`HrTimer`-backed)
    timeouts: ArcList<TimeoutAdapter>,
    /// Expired or count-completed `TimeoutArm`s awaiting thread-context
    /// `cancel_sync()` + drop (never dropped in hardirq)
    reap_timeouts: ArcList<TimeoutAdapter>,
}

/// One io_uring (Linux io_ring_ctx)
pub struct IoRing {
    rings: Rings,
    /// IORING_SETUP_IOPOLL: O_DIRECT only, completions polled for
    pub(super) iopoll: bool,
    /// Files with polled requests issued (Linux iopoll_list, by file):
    /// polled by GETEVENTS (`iopoll_check`); emptied once nothing is in
    /// flight
    poll_files: Mutex<KVec<FileRef>>,
    /// The user its locked memory is charged to (Linux ctx->user: none
    /// with CAP_IPC_LOCK), and its rings' pages charged
    acct: Option<crate::task::UcountsRef>,
    ring_pages: u64,
    submit: Mutex<Submit>,
    /// Armed `IORING_OP_POLL_ADD` requests (`PollReg`-backed)
    pub(super) polls: Mutex<KVec<Arc<poll::PollArm>>>,
    /// Completion ring, overflow queue, and armed `HrTimer` timeouts
    pub(super) cq: IrqSpinlock<Cq>,
    /// `cq.overflow` holds CQEs (Linux IO_CHECK_CQ_OVERFLOW_BIT): set and
    /// cleared under `cq`, read lock-free by poll and GETEVENTS to skip
    /// the lock when nothing waits
    overflowed: AtomicBool,
    /// A CQE was lost since GETEVENTS last said so (Linux
    /// IO_CHECK_CQ_DROPPED_BIT): set under `cq`, cleared by the wait
    /// that returns EBADR
    dropped: AtomicBool,
    /// Pollers of the ring fd (Linux poll_wq)
    wq: WaitQueue,
    /// GETEVENTS waiters (Linux cq_wait), woken by every CQE posted
    cq_wait: WaitQueue,
    /// Asynchronous requests in flight (Linux ctx->refs as a count)
    inflight: AtomicU32,
    /// Woken when `inflight` drops to zero
    idle: WaitQueue,
    /// Requests held back by a drain (Linux defer_list), in order: each
    /// boxed before the lock and linked through its own node
    defer: crate::sync::Spinlock<crate::util::list::BoxList<DeferredLink>>,
}

/// The SQEs' link state across one submission: a chain's members are
/// gathered, then run in order (Linux IOSQE_IO_LINK; a failed member
/// cancels the rest unless it is hard-linked)
struct Link {
    /// Inside a chain
    on: bool,
    /// Its prepared members so far
    reqs: KVec<IoReq>,
    /// A member failed its checks (Linux REQ_F_FAIL on the head): the
    /// chain is still gathered, then failed whole
    failed: bool,
}

impl Default for Link {
    fn default() -> Self {
        Self {
            on: false,
            reqs: KVec::new(),
            failed: false,
        }
    }
}

/// A request a drain held back (Linux io_defer_entry, allocated before
/// list_add_tail on the defer list)
struct Deferred {
    link: crate::util::list::Link,
    req: IoReq,
    /// Snapshot of the submitter's io-wq at submission time (never
    /// re-fetched post-exec)
    wq: Arc<iowq::IoWq>,
    /// It is itself an IOSQE_IO_DRAIN request: it runs alone, after
    /// everything before it, and before everything after it
    drain: bool,
}

/// Holds `IoRing.submit` during a submission batch and allows temporarily
/// releasing it around blocking linked chain members (`chain_inline`) so
/// concurrent submissions and `io-wq` workers cannot deadlock on `submit`.
struct SubmitGuard<'a> {
    ring: &'a IoRing,
    guard: Option<crate::sync::MutexGuard<'a, Submit>>,
}

impl<'a> SubmitGuard<'a> {
    fn lock(ring: &'a IoRing) -> Self {
        Self {
            ring,
            guard: Some(ring.submit.lock()),
        }
    }

    fn get(&mut self) -> &mut Submit {
        self.guard.as_mut().expect("SubmitGuard locked")
    }

    fn unlocked<R>(&mut self, f: impl FnOnce() -> R) -> R {
        if let Some(g) = self.guard.take() {
            self.ring.rings.set_sq_head(g.sq_head);
            drop(g);
        }
        let r = f();
        self.guard = Some(self.ring.submit.lock());
        r
    }
}

crate::adapter!(DeferredLink, Deferred, link);

impl Submit {
    /// Resolve `fd` uniformly for EVERY file-taking opcode: fixed registered
    /// file when `fixed == true` (`IOSQE_FIXED_FILE`), else the current task's
    /// fd table (`fget`); `EBADF` on bad index or closed slot.
    pub fn resolve_file(&self, fd: i32, fixed: bool) -> KernelResult<FileRef> {
        if fixed {
            let idx = usize::try_from(fd).map_err(|_| KernelError::BadFd)?;
            return self
                .files
                .as_ref()
                .and_then(|f| f.get(idx))
                .and_then(Clone::clone)
                .ok_or(KernelError::BadFd);
        }
        crate::fs::io::fget(crate::task::Fd::from_raw(fd)).map_err(|_| KernelError::BadFd)
    }

    /// [`IoRing::fixed_install`] with the submission lock held (Linux
    /// __io_fixed_fd_install): its result, and the file it replaced, to
    /// release after the lock
    pub fn fixed_install(
        &mut self,
        file: FileRef,
        file_index: u32,
    ) -> (KernelResult<i32>, Option<FileRef>) {
        let alloc = file_index == IORING_FILE_INDEX_ALLOC;
        let hint = self.file_hint;
        // Linux io_file_bitmap_get first (ENFILE: no table, or full)
        let idx = if alloc {
            let t = self.files.as_deref().unwrap_or(&[]);
            let n = t.len();
            match (hint.min(n)..n)
                .chain(0..hint.min(n))
                .find(|&i| t[i].is_none())
            {
                Some(i) => i,
                None => return (Err(KernelError::SystemFileLimit), None),
            }
        } else {
            file_index as usize - 1
        };
        // Then io_install_fixed_file: EBADF, ENXIO, EINVAL
        if is_uring(&file) {
            return (Err(KernelError::BadFd), None);
        }
        let Some(t) = self.files.as_mut() else {
            return (Err(KernelError::NoDeviceOrAddress), None);
        };
        let Some(slot) = t.get_mut(idx) else {
            return (Err(KernelError::InvalidArgument), None);
        };
        let old = slot.replace(file);
        if old.is_none() {
            // Linux io_file_bitmap_set
            self.file_hint = idx + 1;
        }
        (Ok(if alloc { idx as i32 } else { 0 }), old)
    }

    /// Registered buffer `i` (EFAULT for none: Linux io_import_reg_buf)
    pub fn fixed_buf(&self, i: u16) -> KernelResult<&Arc<rsrc::RegBuf>> {
        self.bufs
            .as_ref()
            .and_then(|t| t.get(usize::from(i)))
            .and_then(Option::as_ref)
            .ok_or(KernelError::BadAddress)
    }
}

impl IoRing {
    fn new(sq: u32, cq: u32, flags: u32) -> KernelResult<Arc<Self>> {
        let rings = Rings::new(sq, cq)?;
        let acct = rsrc::acct_user();
        let ring_pages = rings.pages();
        rsrc::account(acct.as_ref(), ring_pages)?;
        try_arc(Self::with_rings(
            rings,
            flags & IORING_SETUP_IOPOLL != 0,
            acct,
            ring_pages,
        ))
        // A failed allocation drops the ring it was given, whose Drop
        // gives the charge back: nothing to undo here
    }

    fn with_rings(
        rings: Rings,
        iopoll: bool,
        acct: Option<crate::task::UcountsRef>,
        ring_pages: u64,
    ) -> Self {
        Self {
            rings,
            iopoll,
            poll_files: Mutex::new(KVec::new()),
            acct,
            ring_pages,
            submit: Mutex::new(Submit {
                sq_head: 0,
                files: None,
                file_hint: 0,
                bufs: None,
            }),
            polls: Mutex::new(KVec::new()),
            cq: IrqSpinlock::new(Cq {
                tail: 0,
                overflow: KDeque::new(),
                cq_seq: 0,
                timeouts: ArcList::new(),
                reap_timeouts: ArcList::new(),
            }),
            overflowed: AtomicBool::new(false),
            dropped: AtomicBool::new(false),
            wq: WaitQueue::new(),
            cq_wait: WaitQueue::new(),
            inflight: AtomicU32::new(0),
            idle: WaitQueue::new(),
            defer: crate::sync::Spinlock::new(crate::util::list::BoxList::new()),
        }
    }

    /// Disarm all pending `PollArm`s and cancel/wait out all pending
    /// `TimeoutArm` `HrTimer`s (idempotent; called from `IoUringFileOps::release`
    /// and `IoRing::drop`).
    pub(super) fn teardown(&self) {
        poll::teardown_polls(self);
        timeout::teardown_timeouts(self);
    }

    /// Consume up to `nr` published SQEs and run them (Linux
    /// io_submit_sqes): the number consumed. An SQ array slot naming no
    /// SQE is dropped (sq_dropped) and ends the batch; so does an SQE
    /// that fails before it runs, counted.
    fn submit(self: &Arc<Self>, nr: u32) -> u32 {
        let mut sg = SubmitGuard::lock(self);
        let ready = self.rings.sq_tail().wrapping_sub(sg.get().sq_head);
        let n = nr.min(ready.min(self.rings.sq_entries()));
        let mut link = Link::default();
        let mut done = 0;
        for _ in 0..n {
            let slot = sg.get().sq_head;
            sg.get().sq_head = slot.wrapping_add(1);
            let i = self.rings.sq_index(slot);
            if i >= self.rings.sq_entries() {
                self.rings.inc_dropped();
                break;
            }
            let sqe = self.rings.sqe(i);
            done += 1;
            if !self.submit_sqe(&mut sg, &sqe, &mut link) {
                break;
            }
            // A batch is up to 32768 SQEs; yield cooperatively between items
            crate::task::sched::cond_resched();
        }
        // A chain the batch ended inside is queued as it is (Linux
        // io_submit_state_end: io_queue_sqe_fallback of the link head)
        if !link.reqs.is_empty() {
            let l = core::mem::take(&mut link);
            if l.failed {
                self.fail_chain(&l.reqs);
            } else {
                self.chain(&mut sg, l.reqs);
            }
        }
        // The SQEs are copied: their slots are user space's again
        self.rings.set_sq_head(sg.get().sq_head);
        drop(sg);
        timeout::reap_done_timeouts(self);
        done
    }

    /// Prepare and dispatch one SQE: false if it failed `prep` outside a chain
    /// (or ending one), which stops the batch (Linux `io_submit_sqe` +
    /// `io_init_req` + `io_submit_fail_init`).
    fn submit_sqe(
        self: &Arc<Self>,
        sg: &mut SubmitGuard<'_>,
        raw: &IoUringSqe,
        link: &mut Link,
    ) -> bool {
        let linked = raw.flags & (IOSQE_IO_LINK | IOSQE_IO_HARDLINK) != 0;
        let prepped = IoReq::prep(self, sg.get(), raw);
        let (req, err) = match prepped {
            Ok(req) => (req, None),
            Err(e) => (IoReq::failed(self, raw, e), Some(e)),
        };

        // Linux io_submit_fail_init: a failure outside a chain ends the batch;
        // inside a chain it fails the chain while still gathering all links.
        if let Some(e) = err
            && !link.on
            && !linked
        {
            self.post_cqe(raw.user_data, e.to_errno_neg(), 0);
            return false;
        }
        if link.on || linked {
            link.failed |= err.is_some();
            let ud = req.user_data;
            if let Err(e) = link.reqs.try_push(req) {
                self.post_cqe(ud, e.to_errno_neg(), 0);
                link.failed = true;
            }
            link.on = linked;
            if !linked {
                let l = core::mem::take(link);
                if l.failed {
                    self.fail_chain(&l.reqs);
                } else {
                    self.chain(sg, l.reqs);
                }
                return err.is_none();
            }
            return true;
        }

        let drain = req.sqe_flags & IOSQE_IO_DRAIN != 0;
        if drain || !self.defer.lock().is_empty() {
            match self.try_defer_req(req, drain) {
                None => return true,
                Some(req) => {
                    self.issue_req(sg.get(), req);
                    return true;
                }
            }
        }
        self.issue_req(sg.get(), req);
        true
    }

    /// Issue a prepared [`IoReq`] via [`opdef::OP_DEFS`]: punt directly if
    /// `NEEDS_ASYNC_WQ`, else invoke `def.issue` with `IssueFlags::NONBLOCK`
    /// and handle `Done` / `Queued` / `NeedAsync`.
    fn issue_req(&self, s: &mut Submit, req: IoReq) {
        let ud = req.user_data;
        let sqe_flags = req.sqe_flags;
        let Some(def) = opdef::op_def(req.opcode) else {
            self.post_cqe(ud, KernelError::InvalidArgument.to_errno_neg(), 0);
            return;
        };
        if def.flags.contains(OpFlags::NEEDS_ASYNC_WQ) {
            self.punt_req(req);
            return;
        }
        match (def.issue)(
            req,
            IssueFlags::NONBLOCK | IssueFlags::SUBMIT_LOCKED,
            Some(s),
        ) {
            IssueResult::Done(res) => IoReq::post_cqe_res(self, ud, sqe_flags, res),
            IssueResult::Queued => {}
            IssueResult::NeedAsync(req) => self.punt_req(req),
        }
    }

    /// Queue `req` onto the submitter's `io-wq` for blocking execution.
    fn punt_req(&self, mut req: IoReq) {
        let ud = req.user_data;
        let wq = match req.prepare_async().and_then(|t| t.io_wq()) {
            Ok(wq) => wq,
            Err(e) => {
                self.post_cqe(ud, e.to_errno_neg(), 0);
                return;
            }
        };
        let unbound = req.unbound();
        req.count();
        match iowq::Work::new(iowq::WorkKind::Req(req)) {
            Ok(w) => wq.queue(w, unbound),
            Err(e) => self.post_cqe(ud, e.to_errno_neg(), 0),
        }
    }

    /// Run a link chain (Linux `IOSQE_IO_LINK`): members run in order in an
    /// `io-wq` worker unless a member declares [`OpFlags::INLINE_CHAIN`], in
    /// which case the chain runs inline in `io_uring_enter`.
    fn chain(self: &Arc<Self>, sg: &mut SubmitGuard<'_>, mut reqs: KVec<IoReq>) {
        if reqs.iter().any(IoReq::inline_chain) {
            return self.chain_inline(sg, reqs);
        }
        let mut unbound = false;
        let mut wq_slot = None;
        for req in reqs.iter_mut() {
            match req.prepare_async() {
                Ok(t) => {
                    if wq_slot.is_none() {
                        match t.io_wq() {
                            Ok(wq) => wq_slot = Some(wq),
                            Err(e) => return self.fail_all(&reqs, e),
                        }
                    }
                    unbound |= req.unbound();
                    req.count();
                }
                Err(e) => return self.fail_all(&reqs, e),
            }
        }
        let Some(wq) = wq_slot else {
            return;
        };
        let mut uds = match KVec::try_with_capacity(reqs.len()) {
            Ok(v) => v,
            Err(e) => return self.fail_all(&reqs, e),
        };
        for r in reqs.iter() {
            let _ = uds.try_push(r.user_data);
        }
        match iowq::Work::new(iowq::WorkKind::Chain(reqs)) {
            Ok(w) => wq.queue(w, unbound),
            Err(e) => {
                for &ud in uds.iter() {
                    self.post_cqe(ud, e.to_errno_neg(), 0);
                }
            }
        }
    }

    /// Run a link chain inline in `io_uring_enter`. Releases `IoRing.submit`
    /// around potentially blocking chain members so concurrent submitters and
    /// `io-wq` workers cannot deadlock on `submit`.
    fn chain_inline(self: &Arc<Self>, sg: &mut SubmitGuard<'_>, reqs: KVec<IoReq>) {
        let mut failed = false;
        for req in reqs.into_vec() {
            crate::task::sched::cond_resched();
            if failed {
                req.cancel();
                continue;
            }
            let blocking = opdef::op_def(req.opcode).is_some_and(|d| {
                d.flags
                    .intersects(OpFlags::NEEDS_ASYNC_WQ | OpFlags::SUPPORTS_NOWAIT)
            });
            failed = if blocking {
                sg.unlocked(|| req.run_linked(None))
            } else {
                req.run_linked(Some(sg.get()))
            };
        }
    }

    /// A chain one of whose members failed `prep` (Linux `io_fail_links`):
    /// failing members report their errors, the rest receive `-ECANCELED`.
    fn fail_chain(&self, reqs: &[IoReq]) {
        for r in reqs {
            let e = r.prep_err().unwrap_or(KernelError::Canceled);
            self.post_cqe(r.user_data, e.to_errno_neg(), 0);
        }
    }

    /// Fail every request in `reqs` with `e`.
    fn fail_all(&self, reqs: &[IoReq], e: KernelError) {
        for r in reqs {
            self.post_cqe(r.user_data, e.to_errno_neg(), 0);
        }
    }

    /// Hold `req` back on the defer list (Linux `io_drain_req`): returns
    /// `Some(req)` if nothing is in flight or deferred and it may run now, or
    /// `None` if it was deferred (or failed with a CQE posted).
    fn try_defer_req(self: &Arc<Self>, mut req: IoReq, drain: bool) -> Option<IoReq> {
        {
            let d = self.defer.lock();
            if d.is_empty() && self.inflight.load(Ordering::Acquire) == 0 {
                return Some(req);
            }
        }
        let user_data = req.user_data;
        let tctx = match req.prepare_async() {
            Ok(t) => t,
            Err(e) => {
                self.post_cqe(user_data, e.to_errno_neg(), 0);
                return None;
            }
        };
        let wq = match tctx.io_wq() {
            Ok(wq) => wq,
            Err(e) => {
                self.post_cqe(user_data, e.to_errno_neg(), 0);
                return None;
            }
        };
        if let Err(e) = tctx.note_deferred(self) {
            self.post_cqe(user_data, e.to_errno_neg(), 0);
            return None;
        }
        req.count_tctx();
        match crate::util::kalloc::try_box(Deferred {
            link: crate::util::list::Link::new(),
            req,
            wq,
            drain,
        }) {
            Ok(d) => self.defer.lock().push_back(d),
            Err(e) => {
                self.post_cqe(user_data, e.to_errno_neg(), 0);
                return None;
            }
        }
        self.flush_defer();
        None
    }

    /// Cancel all deferred entries owned by `tctx` (called during exit/exec).
    pub(super) fn cancel_tctx_deferred(&self, tctx: &tctx::Tctx) {
        let mut canceled = crate::util::list::BoxList::<DeferredLink>::new();
        {
            let mut d = self.defer.lock();
            let mut keep = crate::util::list::BoxList::<DeferredLink>::new();
            while let Some(item) = d.pop_front() {
                if item
                    .req
                    .tctx()
                    .is_some_and(|t| core::ptr::eq(Arc::as_ptr(t), tctx))
                {
                    canceled.push_back(item);
                } else {
                    keep.push_back(item);
                }
            }
            *d = keep;
        }
        let had = !canceled.is_empty();
        while let Some(item) = canceled.pop_front() {
            item.req.cancel();
        }
        if had {
            self.flush_defer();
        }
    }

    /// With nothing in flight, queue what the defer list holds up to the
    /// next drain: a drain alone, else every request before the next one
    /// (Linux io_queue_deferred). Increments `self.inflight` under
    /// `self.defer.lock()` so concurrent submissions cannot bypass an
    /// active drain.
    fn flush_defer(&self) {
        let first = {
            let mut d = self.defer.lock();
            if self.inflight.load(Ordering::Acquire) != 0 {
                return;
            }
            let Some(f) = d.pop_front() else {
                return;
            };
            f.req.count_ring();
            f
        };
        let drain = first.drain;
        self.queue_deferred(first.req, first.wq);
        if drain {
            return;
        }
        loop {
            let next = {
                let mut d = self.defer.lock();
                if d.iter().next().is_none_or(|f| f.drain) {
                    return;
                }
                d.pop_front().inspect(|n| {
                    n.req.count_ring();
                })
            };
            if let Some(n) = next {
                self.queue_deferred(n.req, n.wq);
            }
        }
    }

    /// Queue a held-back request on its captured io-wq
    fn queue_deferred(&self, req: IoReq, wq: Arc<iowq::IoWq>) {
        let unbound = req.unbound();
        req.count();
        if let Ok(w) = iowq::Work::new(iowq::WorkKind::Req(req)) {
            wq.queue(w, unbound);
        }
    }

    /// One more asynchronous request in flight
    pub(super) fn inflight_get(&self) {
        self.inflight.fetch_add(1, Ordering::Relaxed);
    }

    /// One fewer; the last lets the held-back requests go
    pub(super) fn inflight_put(&self) {
        if self.inflight.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.idle.wake_all();
            self.flush_defer();
        }
    }

    /// Post a CQE (Linux io_post_aux_cqe / io_req_complete_post): into
    /// the CQ if it has room and nothing overflowed before, else onto the
    /// overflow list; advances `cq_seq` and fires any count-based timeouts
    /// whose threshold has been met.
    pub fn post_cqe(&self, user_data: u64, res: i32, flags: u32) {
        {
            let mut cq = self.cq.lock();
            self.post_cqe_locked(&mut cq, user_data, res, flags, true);
        }
        self.cq_wake();
    }

    /// Post a CQE while `self.cq` is already held (IRQ-safe). When `bump_seq`
    /// is true (non-timeout CQEs), increments `cq.cq_seq` and completes any
    /// count-based `TimeoutArm`s whose threshold was reached.
    pub(super) fn post_cqe_locked(
        &self,
        cq: &mut Cq,
        user_data: u64,
        res: i32,
        flags: u32,
        bump_seq: bool,
    ) {
        let cqe = IoUringCqe {
            user_data,
            res,
            flags,
        };
        if cq.overflow.is_empty() && self.cq_room(cq.tail) {
            self.rings.write_cqe(cq.tail, cqe);
            cq.tail = cq.tail.wrapping_add(1);
            self.rings.set_cq_tail(cq.tail);
        } else {
            self.overflow(cq, cqe);
        }
        if bump_seq {
            cq.cq_seq = cq.cq_seq.wrapping_add(1);
            timeout::flush_count_timeouts_locked(self, cq);
        }
    }

    /// Wake GETEVENTS waiters and pollers (Linux io_cqring_wake)
    pub(super) fn cq_wake(&self) {
        self.cq_wait.wake_all();
        self.wq.wake_poll(u32::from(POLLIN | POLLRDNORM));
    }

    /// The CQ has room past `tail`
    fn cq_room(&self, tail: u32) -> bool {
        tail.wrapping_sub(self.rings.cq_head()) < self.rings.cq_entries()
    }

    /// Keep `cqe` until there is room (Linux io_cqe_overflow_locked,
    /// GFP_NOWAIT under the completion lock)
    fn overflow(&self, cq: &mut Cq, cqe: IoUringCqe) {
        if cq.overflow.len() >= self.rings.cq_entries() as usize
            || cq.overflow.try_push_back_gfp(cqe, Gfp::NOWAIT).is_err()
        {
            self.rings.inc_cq_overflow();
            self.dropped.store(true, Ordering::Release);
            return;
        }
        if cq.overflow.len() == 1 {
            self.overflowed.store(true, Ordering::Release);
            self.rings.sq_flags(IORING_SQ_CQ_OVERFLOW, true);
        }
    }

    /// Move overflowed CQEs into the CQ while it has room (Linux
    /// __io_cqring_overflow_flush)
    fn flush_overflow(&self) {
        if !self.overflowed.load(Ordering::Acquire) {
            return;
        }
        let mut cq = self.cq.lock();
        let start = cq.tail;
        while let Some(&cqe) = cq.overflow.front() {
            if !self.cq_room(cq.tail) {
                break;
            }
            self.rings.write_cqe(cq.tail, cqe);
            cq.tail = cq.tail.wrapping_add(1);
            cq.overflow.pop_front();
        }
        if cq.tail != start {
            self.rings.set_cq_tail(cq.tail);
        }
        if cq.overflow.is_empty() {
            self.overflowed.store(false, Ordering::Release);
            self.rings.sq_flags(IORING_SQ_CQ_OVERFLOW, false);
        }
    }

    /// CQEs user space has not consumed, or overflowed ones wait
    fn cq_ready(&self) -> bool {
        self.rings.cq_tail() != self.rings.cq_head() || self.overflowed.load(Ordering::Acquire)
    }

    /// Install `file` in a registered slot (Linux io_fixed_fd_install,
    /// under uring_lock)
    pub fn fixed_install(&self, file: FileRef, file_index: u32) -> KernelResult<i32> {
        let mut s = self.submit.lock();
        let (r, old) = s.fixed_install(file, file_index);
        drop(s);
        drop(old);
        r
    }

    /// Register files for fixed file access (Linux
    /// io_sqe_files_register): EBUSY if some are
    fn register_files(&self, fds: &[i32]) -> KernelResult<()> {
        let mut files = KVec::try_with_capacity(fds.len())?;
        let fd_table = current().files().ok_or(KernelError::BadFd)?;
        let mut s = self.submit.lock();
        if s.files.is_some() {
            return Err(KernelError::Busy);
        }
        {
            let t = fd_table.lock();
            for &fd in fds {
                let slot = if fd == -1 {
                    None
                } else {
                    Some(reg_file(t.get(crate::task::Fd::from_raw(fd)))?)
                };
                let _ = files.try_push(slot);
            }
        }
        s.files = Some(files.into_vec());
        s.file_hint = 0;
        Ok(())
    }

    /// Register `nr` buffers from the iovec array at `arg` (Linux
    /// io_sqe_buffers_register)
    fn register_buffers(&self, arg: u64, nr: u32) -> KernelResult<()> {
        let n = nr as usize;
        if n == 0 || n > rsrc::IORING_MAX_REG_BUFFERS {
            return Err(KernelError::InvalidArgument);
        }
        let mut iovs = crate::util::kmem::try_vec(n, crate::fs::iov::IoVec::default())?;
        copy_from_user(crate::util::pod::slice_bytes_mut(&mut iovs), arg, n * 16)?;
        let mut s = self.submit.lock();
        if s.bufs.is_some() {
            return Err(KernelError::Busy);
        }
        s.bufs = Some(rsrc::register(&iovs, self.acct.as_ref())?);
        Ok(())
    }

    /// Drop the registered buffers (ENXIO if none)
    fn unregister_buffers(&self) -> KernelResult<()> {
        let old = self.submit.lock().bufs.take();
        old.map(drop).ok_or(KernelError::NoDeviceOrAddress)
    }

    /// Drop the registered files (ENXIO if none)
    fn unregister_files(&self) -> KernelResult<()> {
        let old = self.submit.lock().files.take();
        old.map(drop).ok_or(KernelError::NoDeviceOrAddress)
    }

    /// Replace registered files from `offset` on
    fn update_files(&self, offset: u32, fds: &[i32]) -> KernelResult<usize> {
        const SKIP: i32 = -2;
        let mut old = KVec::try_with_capacity(fds.len())?;
        let fd_table = current().files().ok_or(KernelError::BadFd)?;
        let mut s = self.submit.lock();
        let mut hint = s.file_hint;
        let reg = s.files.as_mut().ok_or(KernelError::NoDeviceOrAddress)?;
        let offset = offset as usize;
        if offset.checked_add(fds.len()).is_none_or(|e| e > reg.len()) {
            return Err(KernelError::InvalidArgument);
        }
        let t = fd_table.lock();
        let (mut done, mut err) = (0, None);
        for (i, &fd) in fds.iter().enumerate() {
            if fd == SKIP {
                done += 1;
                continue;
            }
            let gone = reg[offset + i].take();
            if gone.is_some() {
                hint = offset + i;
            }
            let _ = old.try_push(gone);
            if fd != -1 {
                match reg_file(t.get(crate::task::Fd::from_raw(fd))) {
                    Ok(f) => {
                        reg[offset + i] = Some(f);
                        hint = offset + i + 1;
                    }
                    Err(e) => {
                        err = Some(e);
                        break;
                    }
                }
            }
            done += 1;
        }
        s.file_hint = hint;
        drop(t);
        drop(s);
        drop(old);
        match err {
            Some(e) if done == 0 => Err(e),
            _ => Ok(done),
        }
    }

    /// The SQ head user space sees (the kernel's last published one)
    fn sq_head(&self) -> u32 {
        self.rings.sq_head()
    }
}

impl Drop for IoRing {
    fn drop(&mut self) {
        self.teardown();
        rsrc::unaccount(self.acct.as_ref(), self.ring_pages);
    }
}

// ============================================================================
// The io_uring file
// ============================================================================

/// File operations of an io_uring fd (Linux io_uring_fops)
pub struct IoUringFileOps;

static IO_URING_FOPS: IoUringFileOps = IoUringFileOps;

struct IoRingPages {
    ring: Arc<IoRing>,
    region_off: u64,
}

// SAFETY: `IoRing::rings` regions hold only the rings and SQEs shared with
// user space, and `SharedRegion::map_page` increments each frame's refcount
// for its PTE.
unsafe impl crate::fs::DriverPages for IoRingPages {
    fn page(&self, idx: u64) -> Option<u64> {
        self.ring.rings.region(self.region_off)?.map_page(idx)
    }
}

impl FileOps for IoUringFileOps {
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }

    fn f_mode(&self, _file: &File) -> crate::fs::FMode {
        crate::fs::FMode::CAN_POLL
    }

    /// Readable with CQEs to reap (or overflowed ones), writable while
    /// the SQ has room (Linux io_uring_poll)
    fn poll(&self, file: &File, pt: Option<&mut PollTable<'_>>) -> u16 {
        let Some(r) = file.private_ref::<IoRing>() else {
            return crate::io::poll::POLLERR;
        };
        if let Some(pt) = pt {
            pt.poll_wait(&r.wq);
        }
        let mut mask = 0;
        if r.rings.sq_tail().wrapping_sub(r.sq_head()) != r.rings.sq_entries() {
            mask |= POLLOUT | POLLWRNORM;
        }
        if r.cq_ready() {
            mask |= POLLIN | POLLRDNORM;
        }
        mask
    }

    /// The rings map at IORING_OFF_SQ_RING, CQ_RING or SQES only (Linux
    /// io_uring_mmap + io_uring_validate_mmap_request)
    fn mmap(
        &self,
        file: &File,
        req: &crate::fs::MmapReq,
    ) -> Result<crate::fs::MmapSpec, KernelError> {
        let r = file.private_arc::<IoRing>().ok_or(KernelError::BadFd)?;
        let region_off = req.offset & IORING_OFF_MMAP_MASK;
        if r.rings.region(region_off).is_none() {
            return Err(KernelError::InvalidArgument);
        }
        let pages = try_arc(IoRingPages {
            ring: r,
            region_off,
        })?;
        Ok(crate::fs::MmapSpec::driver_pages(pages))
    }

    /// Ring fd closed: disarm all pending polls and cancel all pending
    /// `HrTimer` timeouts immediately (Linux `io_uring_release`).
    fn release(&self, file: &File) -> Result<(), KernelError> {
        if let Some(r) = file.private_ref::<IoRing>() {
            r.teardown();
        }
        Ok(())
    }
}

/// The io_uring behind `file`
pub fn get_io_uring(file: &File) -> Option<Arc<IoRing>> {
    file.private_arc::<IoRing>()
}

/// Copy an `int fds[n]` array from user space (EMFILE over
/// IORING_MAX_FIXED_FILES, as Linux io_sqe_files_register)
fn read_user_fds(arg: u64, n: usize) -> Result<Vec<i32>, KernelError> {
    const IORING_MAX_FIXED_FILES: usize = 1 << 15;
    if n > IORING_MAX_FIXED_FILES {
        return Err(KernelError::ProcessFileLimit);
    }
    let mut fds = crate::util::kmem::try_vec(n, 0i32)?;
    copy_from_user(crate::util::pod::slice_bytes_mut(&mut fds), arg, n * 4)?;
    Ok(fds)
}

/// A file to register: none, a path-only one or an io_uring is EBADF
fn reg_file(f: Option<FileRef>) -> KernelResult<FileRef> {
    f.filter(|f| !f.is_path() && !is_uring(f))
        .ok_or(KernelError::BadFd)
}

/// `f` is an io_uring (Linux io_is_uring_fops)
pub fn is_uring(f: &File) -> bool {
    f.f_op.as_any().is::<IoUringFileOps>()
}

// ============================================================================
// Syscalls
// ============================================================================

/// The SQ and CQ sizes for `entries` and `p` (Linux io_uring_fill_params)
fn ring_sizes(entries: u32, p: &IoUringParams) -> KernelResult<(u32, u32)> {
    let clamp = p.flags & IORING_SETUP_CLAMP != 0;
    let fit = |n: u32, max: u32| match n {
        0 => Err(KernelError::InvalidArgument),
        n if n > max && !clamp => Err(KernelError::InvalidArgument),
        n => Ok(n.min(max).next_power_of_two()),
    };
    let sq = fit(entries, IORING_MAX_ENTRIES)?;
    if p.flags & IORING_SETUP_CQSIZE == 0 {
        return Ok((sq, 2 * sq));
    }
    let cq = fit(p.cq_entries, IORING_MAX_CQ_ENTRIES)?;
    if cq < sq {
        return Err(KernelError::InvalidArgument);
    }
    Ok((sq, cq))
}

/// io_uring_setup(entries, params)
pub fn sys_io_uring_setup(
    entries: u32,
    params_ptr: UserPtr<IoUringParams>,
) -> KernelResult<crate::task::Fd> {
    let mut p = params_ptr.read()?;
    if p.resv.iter().any(|&r| r != 0) || p.flags & !SETUP_FLAGS != 0 {
        return Err(KernelError::InvalidArgument);
    }
    let (sq, cq) = ring_sizes(entries, &p)?;
    let ring = IoRing::new(sq, cq, p.flags)?;
    p.sq_entries = sq;
    p.cq_entries = cq;
    p.features = FEATURES;
    (p.sq_off, p.cq_off) = ring.rings.offsets();
    params_ptr.write(&p)?;
    let file = crate::fs::filesystems::anon_inodes::anon_inode_getfile(
        "[io_uring]",
        &IO_URING_FOPS,
        ring,
        flags::O_RDWR,
    )?;
    crate::fs::io::fd_install(file, FD_CLOEXEC)
}

/// io_uring_enter(fd, to_submit, min_complete, flags, argp, argsz)
pub fn sys_io_uring_enter(
    fd: u32,
    to_submit: u32,
    min_complete: u32,
    flags: u32,
    argp: u64,
    argsz: usize,
) -> KernelResult<u32> {
    if flags & !ENTER_FLAGS != 0 {
        return Err(KernelError::InvalidArgument);
    }
    let ring = ring_of(fd)?;
    let mut ret = 0;
    if to_submit > 0 {
        ret = ring.submit(to_submit);
        if ret != to_submit {
            return Ok(ret);
        }
    }
    if flags & IORING_ENTER_GETEVENTS != 0 {
        let consume_drop = ret == 0;
        let r = wait::get_ext_arg(flags, argp, argsz).and_then(|ext| {
            if ring.iopoll {
                ring.iopoll_check(min_complete, consume_drop)
            } else {
                ring.cq_wait(min_complete, &ext, consume_drop)
            }
        });
        if ret == 0 {
            r?;
        }
    }
    Ok(ret)
}

/// The io_uring open at `fd`: EBADF for no file, EOPNOTSUPP for another
/// kind (Linux io_uring_ctx_get_file)
fn ring_of(fd: u32) -> KernelResult<Arc<IoRing>> {
    let file = crate::fs::io::fget(crate::task::Fd::from_raw(fd as i32))?;
    get_io_uring(&file).ok_or(KernelError::OperationNotSupported)
}

/// struct io_uring_files_update
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FilesUpdate {
    offset: u32,
    resv: u32,
    fds: u64,
}
crate::pod!(FilesUpdate { offset, resv, fds });

/// io_uring_register(fd, opcode, arg, nr_args)
pub fn sys_io_uring_register(fd: u32, opcode: u32, arg: u64, nr_args: u32) -> KernelResult<usize> {
    let ring = ring_of(fd)?;
    match opcode {
        IORING_REGISTER_FILES => {
            if nr_args == 0 {
                return Err(KernelError::InvalidArgument);
            }
            let fds = read_user_fds(arg, nr_args as usize)?;
            ring.register_files(&fds).map(|()| 0)
        }
        IORING_UNREGISTER_FILES if arg == 0 && nr_args == 0 => ring.unregister_files().map(|()| 0),
        IORING_UNREGISTER_FILES => Err(KernelError::InvalidArgument),
        IORING_REGISTER_BUFFERS => ring.register_buffers(arg, nr_args).map(|()| 0),
        IORING_UNREGISTER_BUFFERS if arg == 0 && nr_args == 0 => {
            ring.unregister_buffers().map(|()| 0)
        }
        IORING_UNREGISTER_BUFFERS => Err(KernelError::InvalidArgument),
        IORING_REGISTER_EVENTFD | IORING_UNREGISTER_EVENTFD => {
            Err(KernelError::OperationNotSupported)
        }
        IORING_REGISTER_FILES_UPDATE => {
            if nr_args == 0 {
                return Err(KernelError::InvalidArgument);
            }
            let up: FilesUpdate = copy_val_from_user(arg)?;
            if up.resv != 0 {
                return Err(KernelError::InvalidArgument);
            }
            let fds = read_user_fds(up.fds, nr_args as usize)?;
            ring.update_files(up.offset, &fds)
        }
        _ => Err(KernelError::InvalidArgument),
    }
}

// ============================================================================
// Host Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs::dentry::{Dentry, DentryRef};
    use crate::fs::inode::{Inode, InodeMode, NULL_INODE_OPS};
    use crate::io::poll::{POLLERR, POLLHUP, POLLIN, POLLOUT};
    use crate::time::Timespec;
    use crate::time::hrtimer::HrClock;
    use core::sync::atomic::{AtomicU16, AtomicUsize};

    impl IoRing {
        fn new_for_test(sq: u32, cq: u32) -> Arc<Self> {
            Arc::new(Self::with_rings(
                Rings::new_for_test(sq, cq),
                false,
                None,
                0,
            ))
        }

        fn set_fixed_files_for_test(&self, files: Vec<Option<FileRef>>) {
            let mut s = self.submit.lock();
            s.files = Some(files);
            s.file_hint = 0;
        }

        fn drain_poll_work(&self) {
            let arms: Vec<Arc<poll::PollArm>> = {
                let polls = self.polls.lock();
                polls.iter().filter(|a| a.is_scheduled()).cloned().collect()
            };
            for arm in arms {
                poll::poll_complete_work(&arm);
            }
        }
    }

    /// Fake pollable + fsyncable file backed by a real `WaitQueue`.
    struct MockPollFile {
        wq: WaitQueue,
        ready: AtomicU16,
        fsync_calls: AtomicUsize,
    }

    struct MockPollFops;
    static MOCK_POLL_FOPS: MockPollFops = MockPollFops;

    impl FileOps for MockPollFops {
        fn as_any(&self) -> &dyn core::any::Any {
            self
        }

        fn f_mode(&self, _file: &File) -> crate::fs::FMode {
            crate::fs::FMode::CAN_POLL
        }

        fn poll(&self, file: &File, pt: Option<&mut PollTable<'_>>) -> u16 {
            let Some(m) = file.private_ref::<MockPollFile>() else {
                return POLLERR;
            };
            if let Some(pt) = pt {
                pt.poll_wait(&m.wq);
            }
            m.ready.load(Ordering::Acquire)
        }

        fn fsync(
            &self,
            file: &File,
            _start: u64,
            _end: u64,
            _datasync: bool,
        ) -> Result<(), KernelError> {
            if let Some(m) = file.private_ref::<MockPollFile>() {
                m.fsync_calls.fetch_add(1, Ordering::SeqCst);
            }
            Ok(())
        }
    }

    fn make_mock_file(
        mode: InodeMode,
        open_flags: u32,
        fops: &'static dyn FileOps,
        priv_data: Arc<dyn core::any::Any + Send + Sync>,
    ) -> FileRef {
        let inode = Inode::alloc(
            Inode::new(100, mode, 0, 0, 0, Timespec::ZERO, None, &NULL_INODE_OPS).with_fop(fops),
        )
        .expect("alloc test inode");
        let dentry = DentryRef::new(Dentry::new_root(inode, alloc::sync::Weak::new())).unwrap();
        File::try_alloc_with(dentry, None, open_flags, fops, |f| {
            f.private.call_once(|| priv_data);
            f.refresh_f_mode();
            Ok(())
        })
        .expect("alloc test FileRef")
    }

    #[test]
    fn op_defs_table_consistency() {
        // Every supported file-taking opcode MUST declare `OpFlags::NEEDS_FILE`.
        let file_ops = [
            IORING_OP_READ,
            IORING_OP_WRITE,
            IORING_OP_READV,
            IORING_OP_WRITEV,
            IORING_OP_READ_FIXED,
            IORING_OP_WRITE_FIXED,
            IORING_OP_FSYNC,
            IORING_OP_FTRUNCATE,
            IORING_OP_POLL_ADD,
            IORING_OP_ACCEPT,
            IORING_OP_CONNECT,
            IORING_OP_SEND,
            IORING_OP_RECV,
            IORING_OP_SENDMSG,
            IORING_OP_RECVMSG,
            IORING_OP_SHUTDOWN,
        ];
        for op in file_ops {
            let def = opdef::op_def(op).expect("file opcode must be in OP_DEFS");
            assert!(
                def.flags.contains(OpFlags::NEEDS_FILE),
                "opcode {} ({}) must set NEEDS_FILE",
                op,
                def.name
            );
        }

        // Non-file opcodes must NOT declare `OpFlags::NEEDS_FILE`.
        let non_file_ops = [
            IORING_OP_NOP,
            IORING_OP_POLL_REMOVE,
            IORING_OP_TIMEOUT,
            IORING_OP_TIMEOUT_REMOVE,
            IORING_OP_ASYNC_CANCEL,
            IORING_OP_LINK_TIMEOUT,
            IORING_OP_OPENAT,
            IORING_OP_OPENAT2,
            IORING_OP_CLOSE,
            IORING_OP_STATX,
        ];
        for op in non_file_ops {
            let def = opdef::op_def(op).expect("non-file opcode must be in OP_DEFS");
            assert!(
                !def.flags.contains(OpFlags::NEEDS_FILE),
                "opcode {} ({}) must not set NEEDS_FILE",
                op,
                def.name
            );
        }

        // IOPOLL_OK must hold only for NOP and RW ops.
        assert!(
            opdef::op_def(IORING_OP_NOP)
                .unwrap()
                .flags
                .contains(OpFlags::IOPOLL_OK)
        );
        assert!(
            opdef::op_def(IORING_OP_READ)
                .unwrap()
                .flags
                .contains(OpFlags::IOPOLL_OK)
        );
        assert!(
            !opdef::op_def(IORING_OP_FSYNC)
                .unwrap()
                .flags
                .contains(OpFlags::IOPOLL_OK)
        );
        assert!(
            !opdef::op_def(IORING_OP_POLL_ADD)
                .unwrap()
                .flags
                .contains(OpFlags::IOPOLL_OK)
        );

        // Unknown opcodes return None.
        assert!(opdef::op_def(IORING_OP_LAST).is_none());
        assert!(opdef::op_def(u8::MAX).is_none());
    }

    #[test]
    // `File::try_alloc_with` calls `current_cred()`, which reads EL1 on aarch64.
    #[cfg_attr(target_arch = "aarch64", ignore)]
    fn uniform_fixed_file_resolution_for_fsync_ftruncate_and_sockets() {
        let ring = IoRing::new_for_test(8, 16);
        let mock = Arc::new(MockPollFile {
            wq: WaitQueue::new(),
            ready: AtomicU16::new(0),
            fsync_calls: AtomicUsize::new(0),
        });
        let file = make_mock_file(
            InodeMode::regular(0o644),
            flags::O_RDWR,
            &MOCK_POLL_FOPS,
            mock.clone(),
        );
        ring.set_fixed_files_for_test(alloc::vec![None, Some(file.clone())]);

        let s = ring.submit.lock();

        // FSYNC with IOSQE_FIXED_FILE at slot 1 resolves `file` and runs fsync!
        let mut sqe = IoUringSqe {
            opcode: IORING_OP_FSYNC,
            flags: IOSQE_FIXED_FILE,
            fd: 1,
            user_data: 101,
            ..Default::default()
        };
        let req = IoReq::prep(&ring, &s, &sqe).expect("fsync fixed slot 1 prep");
        assert!(FileRef::ptr_eq(req.file.as_ref().unwrap(), &file));
        let res = ops::issue_fsync(req, IssueFlags::WORKER, None);
        assert!(matches!(res, IssueResult::Done(0)));
        assert_eq!(mock.fsync_calls.load(Ordering::SeqCst), 1);

        // Bad fixed slots (empty slot 0, out-of-range slot 9, negative -1) -> EBADF!
        for bad_fd in [0, 9, -1] {
            sqe.fd = bad_fd;
            assert_eq!(IoReq::prep(&ring, &s, &sqe).err(), Some(KernelError::BadFd));
        }

        // FTRUNCATE with IOSQE_FIXED_FILE resolves `file` (and bad slot -> EBADF).
        let ftrunc_sqe = IoUringSqe {
            opcode: IORING_OP_FTRUNCATE,
            flags: IOSQE_FIXED_FILE,
            fd: 1,
            off: 64,
            user_data: 102,
            ..Default::default()
        };
        let req = IoReq::prep(&ring, &s, &ftrunc_sqe).expect("ftruncate fixed slot 1 prep");
        assert!(FileRef::ptr_eq(req.file.as_ref().unwrap(), &file));
        let mut bad_ftrunc = ftrunc_sqe;
        bad_ftrunc.fd = 0;
        assert_eq!(
            IoReq::prep(&ring, &s, &bad_ftrunc).err(),
            Some(KernelError::BadFd)
        );

        // Socket opcodes (SEND, RECV, ACCEPT, CONNECT, SHUTDOWN) with
        // IOSQE_FIXED_FILE resolve `file` uniformly (and reject bad index with
        // EBADF; issuing on a non-socket fixed file returns -ENOTSOCK, proving
        // the resolved fixed `FileRef` is used instead of raw `sqe.fd`!).
        for op in [
            IORING_OP_SEND,
            IORING_OP_RECV,
            IORING_OP_ACCEPT,
            IORING_OP_CONNECT,
            IORING_OP_SHUTDOWN,
        ] {
            let sock_sqe = IoUringSqe {
                opcode: op,
                flags: IOSQE_FIXED_FILE,
                fd: 1,
                user_data: 200 + u64::from(op),
                ..Default::default()
            };
            let req = IoReq::prep(&ring, &s, &sock_sqe).expect("socket op fixed slot 1 prep");
            assert!(FileRef::ptr_eq(req.file.as_ref().unwrap(), &file));
            if op == IORING_OP_SHUTDOWN {
                let res = ops::issue_shutdown(req, IssueFlags::NONBLOCK, None);
                assert!(matches!(
                    res,
                    IssueResult::Done(v) if v == KernelError::NotSocket.to_errno_neg()
                ));
            }

            let mut bad = sock_sqe;
            bad.fd = 5;
            assert_eq!(IoReq::prep(&ring, &s, &bad).err(), Some(KernelError::BadFd));
        }
    }

    #[test]
    #[cfg_attr(target_arch = "aarch64", ignore)]
    fn poll_add_arms_wakes_with_mask_and_cancels() {
        let ring = IoRing::new_for_test(8, 16);
        let mock = Arc::new(MockPollFile {
            wq: WaitQueue::new(),
            ready: AtomicU16::new(0),
            fsync_calls: AtomicUsize::new(0),
        });
        let file = make_mock_file(
            InodeMode::fifo(0o600),
            flags::O_RDWR,
            &MOCK_POLL_FOPS,
            mock.clone(),
        );
        ring.set_fixed_files_for_test(alloc::vec![Some(file)]);

        // 1. Submit POLL_ADD(POLLIN) while not ready -> stays armed on WaitQueue, no CQE yet!
        ring.rings.test_push_sqe(IoUringSqe {
            opcode: IORING_OP_POLL_ADD,
            flags: IOSQE_FIXED_FILE,
            fd: 0,
            op_flags: u32::from(POLLIN),
            user_data: 0x1111,
            ..Default::default()
        });
        assert_eq!(ring.submit(1), 1);
        assert!(
            ring.rings.test_pop_cqe().is_none(),
            "pending poll must not post CQE"
        );
        assert_eq!(ring.polls.lock().len(), 1);
        assert!(
            !mock.wq.is_empty(),
            "PollReg must be linked on file WaitQueue"
        );

        // Non-matching wake (POLLOUT) must be ignored and keep PollArm armed.
        assert_eq!(mock.wq.wake_poll(u32::from(POLLOUT)), 0);
        ring.drain_poll_work();
        assert!(ring.rings.test_pop_cqe().is_none());
        assert_eq!(ring.polls.lock().len(), 1);

        // Matching wake (POLLIN) marks file ready, wakes PollArm, auto-unlinks via
        // PollWakeAction::Remove, and delivers exact readiness mask CQE!
        mock.ready.store(POLLIN | POLLHUP, Ordering::Release);
        assert_eq!(mock.wq.wake_poll(u32::from(POLLIN)), 1);
        assert!(
            mock.wq.is_empty(),
            "single-shot keyed wake auto-unlinks WaitEntry"
        );
        ring.drain_poll_work();
        assert_eq!(ring.polls.lock().len(), 0);
        let cqe = ring
            .rings
            .test_pop_cqe()
            .expect("woken poll must deliver CQE");
        assert_eq!(cqe.user_data, 0x1111);
        assert_eq!(cqe.res, i32::from(POLLIN | POLLHUP));

        // 2. Arm another POLL_ADD, then disarm with POLL_REMOVE -> posts -ECANCELED + 0.
        mock.ready.store(0, Ordering::Release);
        ring.rings.test_push_sqe(IoUringSqe {
            opcode: IORING_OP_POLL_ADD,
            flags: IOSQE_FIXED_FILE,
            fd: 0,
            op_flags: u32::from(POLLIN),
            user_data: 0x2222,
            ..Default::default()
        });
        assert_eq!(ring.submit(1), 1);
        assert!(!mock.wq.is_empty());

        ring.rings.test_push_sqe(IoUringSqe {
            opcode: IORING_OP_POLL_REMOVE,
            addr: 0x2222,
            user_data: 0x3333,
            ..Default::default()
        });
        assert_eq!(ring.submit(1), 1);
        assert!(mock.wq.is_empty(), "POLL_REMOVE must unlink PollReg");
        assert_eq!(ring.polls.lock().len(), 0);

        let c1 = ring.rings.test_pop_cqe().expect("cancelled poll CQE");
        let c2 = ring.rings.test_pop_cqe().expect("POLL_REMOVE CQE");
        assert_eq!(c1.user_data, 0x2222);
        assert_eq!(c1.res, KernelError::Canceled.to_errno_neg());
        assert_eq!(c2.user_data, 0x3333);
        assert_eq!(c2.res, 0);

        // Removing again returns -ENOENT.
        ring.rings.test_push_sqe(IoUringSqe {
            opcode: IORING_OP_POLL_REMOVE,
            addr: 0x2222,
            user_data: 0x3334,
            ..Default::default()
        });
        assert_eq!(ring.submit(1), 1);
        let c3 = ring.rings.test_pop_cqe().expect("missing POLL_REMOVE CQE");
        assert_eq!(c3.res, KernelError::NotFound.to_errno_neg());

        // 3. Arm via POLL_ADD and cancel via ASYNC_CANCEL.
        ring.rings.test_push_sqe(IoUringSqe {
            opcode: IORING_OP_POLL_ADD,
            flags: IOSQE_FIXED_FILE,
            fd: 0,
            op_flags: u32::from(POLLIN),
            user_data: 0x4444,
            ..Default::default()
        });
        assert_eq!(ring.submit(1), 1);
        ring.rings.test_push_sqe(IoUringSqe {
            opcode: IORING_OP_ASYNC_CANCEL,
            addr: 0x4444,
            user_data: 0x5555,
            ..Default::default()
        });
        assert_eq!(ring.submit(1), 1);
        assert!(mock.wq.is_empty());
        let ca = ring.rings.test_pop_cqe().expect("canceled poll");
        let cb = ring.rings.test_pop_cqe().expect("cancel result");
        assert_eq!(
            (ca.user_data, ca.res),
            (0x4444, KernelError::Canceled.to_errno_neg())
        );
        assert_eq!((cb.user_data, cb.res), (0x5555, 0));

        // 4. Arm and drop ring -> teardown disarms WaitQueue cleanly.
        ring.rings.test_push_sqe(IoUringSqe {
            opcode: IORING_OP_POLL_ADD,
            flags: IOSQE_FIXED_FILE,
            fd: 0,
            op_flags: u32::from(POLLIN),
            user_data: 0x6666,
            ..Default::default()
        });
        assert_eq!(ring.submit(1), 1);
        assert!(!mock.wq.is_empty());
        drop(ring);
        assert!(mock.wq.is_empty(), "ring teardown must disarm all PollRegs");
    }

    #[test]
    fn timeout_arms_hrtimer_expires_counts_and_cancels() {
        // Validate timespec parsing & flag validation.
        assert_eq!(
            timeout::parse_timespec(-1, 0, 0).err(),
            Some(KernelError::InvalidArgument)
        );
        assert_eq!(
            timeout::parse_timespec(0, 1_000_000_000, 0).err(),
            Some(KernelError::InvalidArgument)
        );
        assert_eq!(
            timeout::parse_timespec(1, 0, IORING_TIMEOUT_BOOTTIME | IORING_TIMEOUT_REALTIME).err(),
            Some(KernelError::InvalidArgument)
        );
        assert_eq!(
            timeout::parse_timespec(1, 0, IORING_TIMEOUT_REALTIME)
                .unwrap()
                .0,
            HrClock::Realtime
        );
        assert_eq!(
            timeout::parse_timespec(1, 0, IORING_TIMEOUT_BOOTTIME)
                .unwrap()
                .0,
            HrClock::Monotonic
        );

        let ring = IoRing::new_for_test(8, 16);

        // 1. Arm a real HrTimer timeout and fire its expiry callback -> -ETIME.
        let req = IoReq::from_data_for_test(
            &ring,
            0xA001,
            IORING_OP_TIMEOUT,
            0,
            None,
            req::OpData::Timeout(req::TimeoutPrep {
                clock: HrClock::Monotonic,
                deadline: u64::MAX / 2,
                count: 0,
                etime_success: false,
            }),
        );
        assert!(matches!(
            timeout::issue_timeout(req, IssueFlags::NONBLOCK, None),
            IssueResult::Queued
        ));
        assert!(
            ring.rings.test_pop_cqe().is_none(),
            "armed timeout has no CQE yet"
        );

        let arm = timeout::front_timeout_for_test(&ring).expect("TimeoutArm must be armed");
        assert!(arm.timer_pending(), "real HrTimer must be pending");
        arm.fire_for_test();
        assert!(!arm.timer_pending());
        drop(arm);
        timeout::reap_done_timeouts(&ring);
        let cqe = ring.rings.test_pop_cqe().expect("expired timeout CQE");
        assert_eq!(cqe.user_data, 0xA001);
        assert_eq!(cqe.res, KernelError::TimerExpired.to_errno_neg());

        // 2. Count-based timeout (`count = 2`): completes with `0` once 2 CQEs arrive!
        let req_cnt = IoReq::from_data_for_test(
            &ring,
            0xA002,
            IORING_OP_TIMEOUT,
            0,
            None,
            req::OpData::Timeout(req::TimeoutPrep {
                clock: HrClock::Monotonic,
                deadline: u64::MAX / 2,
                count: 2,
                etime_success: false,
            }),
        );
        assert!(matches!(
            timeout::issue_timeout(req_cnt, IssueFlags::NONBLOCK, None),
            IssueResult::Queued
        ));
        // First CQE: still armed.
        ring.post_cqe(1, 0, 0);
        assert_eq!(ring.rings.test_pop_cqe().unwrap().user_data, 1);
        assert!(ring.rings.test_pop_cqe().is_none());
        // Second CQE: triggers count completion (`res == 0`) and cancels HrTimer!
        ring.post_cqe(2, 0, 0);
        assert_eq!(ring.rings.test_pop_cqe().unwrap().user_data, 2);
        let tcqe = ring
            .rings
            .test_pop_cqe()
            .expect("count-triggered timeout CQE");
        assert_eq!(tcqe.user_data, 0xA002);
        assert_eq!(tcqe.res, 0);
        timeout::reap_done_timeouts(&ring);

        // 3. TIMEOUT_REMOVE cancels an armed HrTimer cleanly with -ECANCELED + 0.
        let req_rm = IoReq::from_data_for_test(
            &ring,
            0xA003,
            IORING_OP_TIMEOUT,
            0,
            None,
            req::OpData::Timeout(req::TimeoutPrep {
                clock: HrClock::Monotonic,
                deadline: u64::MAX / 2,
                count: 0,
                etime_success: false,
            }),
        );
        assert!(matches!(
            timeout::issue_timeout(req_rm, IssueFlags::NONBLOCK, None),
            IssueResult::Queued
        ));
        let arm_rm = timeout::front_timeout_for_test(&ring).unwrap();
        assert!(arm_rm.timer_pending());

        ring.rings.test_push_sqe(IoUringSqe {
            opcode: IORING_OP_TIMEOUT_REMOVE,
            addr: 0xA003,
            user_data: 0xA004,
            ..Default::default()
        });
        assert_eq!(ring.submit(1), 1);
        assert!(
            !arm_rm.timer_pending(),
            "TIMEOUT_REMOVE must cancel HrTimer"
        );
        drop(arm_rm);

        let c1 = ring.rings.test_pop_cqe().expect("canceled timeout CQE");
        let c2 = ring.rings.test_pop_cqe().expect("TIMEOUT_REMOVE CQE");
        assert_eq!(
            (c1.user_data, c1.res),
            (0xA003, KernelError::Canceled.to_errno_neg())
        );
        assert_eq!((c2.user_data, c2.res), (0xA004, 0));

        // Second TIMEOUT_REMOVE returns -ENOENT.
        ring.rings.test_push_sqe(IoUringSqe {
            opcode: IORING_OP_TIMEOUT_REMOVE,
            addr: 0xA003,
            user_data: 0xA005,
            ..Default::default()
        });
        assert_eq!(ring.submit(1), 1);
        let c3 = ring
            .rings
            .test_pop_cqe()
            .expect("missing TIMEOUT_REMOVE CQE");
        assert_eq!(c3.res, KernelError::NotFound.to_errno_neg());
    }
}
