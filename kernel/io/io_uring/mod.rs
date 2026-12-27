//! io_uring (Linux io_uring/io_uring.c, register.c, memmap.c)
//!
//! io_uring_setup makes the rings (`rings::Rings`): the SQ and CQ ring
//! region and the SQE array, mapped by user space at IORING_OFF_SQ_RING
//! (or CQ_RING: one region, IORING_FEAT_SINGLE_MMAP) and IORING_OFF_SQES.
//! io_uring_enter consumes the SQEs user space published (each copied
//! once), prepares a [`req::IoReq`] for each via the static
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
use crate::fs::uapi::FD_CLOEXEC;
use crate::io::poll::{POLLHUP, POLLIN, POLLOUT, POLLRDNORM, POLLWRNORM, PollTable};
use crate::mm::alloc::page_alloc::Gfp;
use crate::sync::waitqueue::WaitQueue;
use crate::sync::{IrqSpinlock, Mutex};
use crate::task::current::current;
use crate::task::rlimit::{RLIMIT_NOFILE, rlimit};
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
    /// Armed `IORING_OP_POLL_ADD` requests (`PollReg`-backed), hashed by
    /// `user_data` (`PollArm.regs` -> `polls`).
    polls: Mutex<poll::PollHash>,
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
    /// Pollers of the ring fd (Linux poll_wq). Stored in its own `Arc` so
    /// another (or the same) `IoRing`'s `PollArm` can register on it via
    /// `PollOwner::Object` without holding a strong `FileRef` / `Arc<IoRing>`
    /// reference cycle.
    pub(super) wq: Arc<WaitQueue>,
    /// Set once `teardown()` begins so weak ring pollers observe `POLLHUP`.
    closed: AtomicBool,
    /// Single reusable `SYSTEM_WQ` work item (lazily created when a `TIMEOUT`
    /// with a linked chain arms) that calls `timeout::reap_done_timeouts` in
    /// thread context so `timeout_fire` never runs chain ops in hardirq.
    timeout_tail_work: spin::Once<Arc<IrqSpinlock<crate::task::workqueue::Work>>>,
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
    reqs: KVec<Arc<IoReq>>,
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

/// [`IoRing::inflight_hold`]'s count on the ring
pub(super) struct InflightHold<'a>(&'a IoRing);

impl Drop for InflightHold<'_> {
    fn drop(&mut self) {
        self.0.inflight_put();
    }
}

/// A request a drain held back (Linux io_defer_entry, allocated before
/// list_add_tail on the defer list)
struct Deferred {
    link: crate::util::list::Link,
    req: Arc<IoReq>,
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
        crate::task::fdtable::fget(crate::task::Fd::from_raw(fd)).map_err(|_| KernelError::BadFd)
    }

    /// Empty registered slot `idx` (Linux io_fixed_fd_remove): the file
    /// it held, for the caller to release after the lock. ENXIO with no
    /// table, EINVAL past it, EBADF for an empty slot.
    pub fn fixed_remove(&mut self, idx: usize) -> KernelResult<FileRef> {
        let t = self.files.as_mut().ok_or(KernelError::NoDeviceOrAddress)?;
        let slot = t.get_mut(idx).ok_or(KernelError::InvalidArgument)?;
        let old = slot.take().ok_or(KernelError::BadFd)?;
        // Linux io_file_bitmap_clear
        self.file_hint = idx;
        Ok(old)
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
        let wq = try_arc(WaitQueue::new())?;
        let polls = poll::PollHash::try_new()?;
        let acct = rsrc::acct_user();
        let ring_pages = rings.pages();
        rsrc::account(acct.as_ref(), ring_pages)?;
        try_arc(Self::with_rings(
            rings,
            wq,
            polls,
            flags & IORING_SETUP_IOPOLL != 0,
            acct,
            ring_pages,
        ))
        // A failed allocation drops the ring it was given, whose Drop
        // gives the charge back: nothing to undo here
    }

    fn with_rings(
        rings: Rings,
        wq: Arc<WaitQueue>,
        polls: poll::PollHash,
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
            polls: Mutex::new(polls),
            cq: IrqSpinlock::new(Cq {
                tail: 0,
                overflow: KDeque::new(),
                cq_seq: 0,
                timeouts: ArcList::new(),
                reap_timeouts: ArcList::new(),
            }),
            overflowed: AtomicBool::new(false),
            dropped: AtomicBool::new(false),
            wq,
            closed: AtomicBool::new(false),
            timeout_tail_work: spin::Once::new(),
            cq_wait: WaitQueue::new(),
            inflight: AtomicU32::new(0),
            idle: WaitQueue::new(),
            defer: crate::sync::Spinlock::new(crate::util::list::BoxList::new()),
        }
    }

    /// Initialize `timeout_tail_work` once (thread context, before arming a
    /// `TIMEOUT` with a linked chain tail).
    pub(super) fn ensure_timeout_tail_work(self: &Arc<Self>) -> KernelResult<()> {
        let weak = Arc::downgrade(self);
        self.timeout_tail_work.try_call_once(|| {
            let work = crate::task::workqueue::Work::try_new(move || {
                if let Some(ring) = weak.upgrade() {
                    timeout::reap_done_timeouts(&ring);
                }
            })?;
            try_arc(IrqSpinlock::new(work))
        })?;
        Ok(())
    }

    /// Schedule `timeout_tail_work` on `SYSTEM_WQ` (IRQ-safe, zero allocation;
    /// MUST be called strictly AFTER dropping `self.cq`).
    pub(super) fn schedule_timeout_tail_work(&self) {
        #[cfg(not(test))]
        if let Some(w) = self.timeout_tail_work.get() {
            crate::task::workqueue::SYSTEM_WQ.queue_work(w.clone());
        }
        #[cfg(test)]
        {
            // Host unit tests drive `timeout::reap_done_timeouts(&ring)` directly.
            let _ = &self.timeout_tail_work;
        }
    }

    /// Poll readiness mask for this ring fd (Linux `io_uring_poll`).
    pub(super) fn poll_mask(&self) -> u16 {
        if self.closed.load(Ordering::Acquire) {
            return POLLHUP;
        }
        let mut mask = 0;
        if self.rings.sq_tail().wrapping_sub(self.sq_head()) != self.rings.sq_entries() {
            mask |= POLLOUT | POLLWRNORM;
        }
        if self.cq_ready() {
            mask |= POLLIN | POLLRDNORM;
        }
        mask
    }

    /// Disarm all pending `PollArm`s and cancel/wait out all pending
    /// `TimeoutArm` `HrTimer`s (idempotent; called from `IoUringFileOps::release`
    /// and `IoRing::drop`).
    fn teardown(&self) {
        self.closed.store(true, Ordering::Release);
        poll::teardown_polls(self);
        timeout::teardown_timeouts(self);
        self.wq.wake_poll(u32::from(POLLHUP));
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
        let err = prepped.as_ref().err().copied();

        // Linux io_submit_fail_init: a failure outside a chain ends the batch;
        // inside a chain it fails the chain while still gathering all links.
        if link.on || linked {
            link.failed |= err.is_some();
            let req = match prepped {
                Ok(req) => Ok(req),
                Err(e) => IoReq::failed(self, raw, e),
            };
            match req {
                Ok(req) => {
                    let ud = req.user_data;
                    if let Err(e) = link.reqs.try_push(req) {
                        self.post_cqe(ud, e.to_errno_neg(), 0);
                        link.failed = true;
                    }
                }
                Err(e) => {
                    self.post_cqe(raw.user_data, err.unwrap_or(e).to_errno_neg(), 0);
                    link.failed = true;
                }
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

        let req = match prepped {
            Ok(req) => req,
            Err(e) => {
                self.post_cqe(raw.user_data, e.to_errno_neg(), 0);
                return false;
            }
        };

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
    fn issue_req(&self, s: &mut Submit, req: Arc<IoReq>) {
        let ud = req.user_data;
        let sqe_flags = req.sqe_flags;
        let etime_success = req.etime_success();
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
            IssueResult::Done(res) => IoReq::post_cqe_outcome(
                self,
                ud,
                sqe_flags,
                res,
                IoReq::is_success(res, etime_success),
            ),
            IssueResult::Queued => {}
            IssueResult::NeedAsync(req) => self.punt_req(req),
        }
    }

    /// Queue `req` onto the submitter's `io-wq` for blocking execution.
    fn punt_req(&self, mut req: Arc<IoReq>) {
        let ud = req.user_data;
        let wq = Arc::get_mut(&mut req)
            .ok_or(KernelError::InvalidArgument)
            .and_then(IoReq::prepare_async)
            .and_then(|t| t.io_wq());
        match wq {
            Ok(wq) => self.queue_iowq(req, &wq),
            Err(e) => self.post_cqe(ud, e.to_errno_neg(), 0),
        }
    }

    /// Hand `req`, counted in flight, to a worker of `wq` (Linux
    /// io_queue_iowq). Its work item is allocated here (Linux embeds it
    /// in the request): without memory the request ends with ENOMEM,
    /// never without a completion, and still counted when that is
    /// posted.
    fn queue_iowq(&self, req: Arc<IoReq>, wq: &iowq::IoWq) {
        let unbound = req.unbound();
        req.count();
        match iowq::Work::slot() {
            Ok(s) => wq.queue(s.put(iowq::WorkKind::Req(req)), unbound),
            Err(e) => req.fail(e),
        }
    }

    /// Run a link chain (Linux `IOSQE_IO_LINK`): members run in order in an
    /// `io-wq` worker unless a member declares [`OpFlags::INLINE_CHAIN`], in
    /// which case the chain runs inline in `io_uring_enter`.
    fn chain(self: &Arc<Self>, sg: &mut SubmitGuard<'_>, mut reqs: KVec<Arc<IoReq>>) {
        if reqs.iter().any(|r| r.inline_chain()) {
            return self.chain_inline(sg, reqs);
        }
        let mut unbound = false;
        let mut wq_slot = None;
        for req in reqs.iter_mut() {
            let prepared = Arc::get_mut(req)
                .ok_or(KernelError::InvalidArgument)
                .and_then(IoReq::prepare_async);
            match prepared {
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
        match iowq::Work::slot() {
            Ok(s) => {
                if let Some(head) = req::link_chain(reqs.into_vec()) {
                    wq.queue(s.put(iowq::WorkKind::Req(head)), unbound);
                }
            }
            // Counted until their CQEs are posted
            Err(e) => self.fail_all(&reqs, e),
        }
    }

    /// Run a link chain inline in `io_uring_enter`. Releases `IoRing.submit`
    /// around potentially blocking chain members so concurrent submitters and
    /// `io-wq` workers cannot deadlock on `submit`. If a member arms
    /// asynchronously (`POLL_ADD` or `TIMEOUT`), it takes ownership of the
    /// remaining tail and this function returns immediately.
    fn chain_inline(self: &Arc<Self>, sg: &mut SubmitGuard<'_>, reqs: KVec<Arc<IoReq>>) {
        let Some(head) = req::link_chain(reqs.into_vec()) else {
            return;
        };
        req::drive_chain(
            head,
            |_| crate::task::sched::cond_resched(),
            |req, tail| {
                let blocking = opdef::op_def(req.opcode).is_some_and(|d| {
                    d.flags
                        .intersects(OpFlags::NEEDS_ASYNC_WQ | OpFlags::SUPPORTS_NOWAIT)
                });
                if blocking {
                    sg.unlocked(|| req.run_linked(None, None, tail))
                } else {
                    req.run_linked(Some(sg.get()), None, tail)
                }
            },
        );
    }

    /// A chain one of whose members failed `prep` (Linux `io_fail_links`):
    /// failing members report their errors, the rest receive `-ECANCELED`.
    fn fail_chain(&self, reqs: &[Arc<IoReq>]) {
        for r in reqs {
            let e = r.prep_err().unwrap_or(KernelError::Canceled);
            self.post_cqe(r.user_data, e.to_errno_neg(), 0);
        }
    }

    /// Fail every request in `reqs` with `e`.
    fn fail_all(&self, reqs: &[Arc<IoReq>], e: KernelError) {
        for r in reqs {
            self.post_cqe(r.user_data, e.to_errno_neg(), 0);
        }
    }

    /// Hold `req` back on the defer list (Linux `io_drain_req`): returns
    /// `Some(req)` if nothing is in flight or deferred and it may run now, or
    /// `None` if it was deferred (or failed with a CQE posted).
    fn try_defer_req(self: &Arc<Self>, mut req: Arc<IoReq>, drain: bool) -> Option<Arc<IoReq>> {
        {
            let d = self.defer.lock();
            if d.is_empty() && self.inflight.load(Ordering::Acquire) == 0 {
                return Some(req);
            }
        }
        let user_data = req.user_data;
        let tctx = match Arc::get_mut(&mut req)
            .ok_or(KernelError::InvalidArgument)
            .and_then(IoReq::prepare_async)
        {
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
        // Held back, it does not hold its task (Linux: only a tracked
        // request counts for a thread's exit, and that one the exit
        // ends, `cancel_tctx_deferred`)
        if let Err(e) = tctx.note_ring(self) {
            self.post_cqe(user_data, e.to_errno_neg(), 0);
            return None;
        }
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

    /// End the held-back requests of `tctx`'s task that its exit or
    /// exec ends: all of them (`all`: its group exits, or an exec), else
    /// those that hold an io_uring file. Everything held back before
    /// the last of them ends with it, whoever's it is (Linux
    /// io_cancel_defer_files: list_cut_position at the last match of
    /// io_match_task_safe); the rest stays for the drain to let go.
    pub(super) fn cancel_tctx_deferred(&self, tctx: &tctx::Tctx, all: bool) {
        let ends = |d: &Deferred| {
            let t = d.req.tctx();
            t.is_some_and(|t| core::ptr::eq(Arc::as_ptr(t), tctx)) && (all || d.req.holds_ring())
        };
        let mut canceled = crate::util::list::BoxList::<DeferredLink>::new();
        {
            let mut d = self.defer.lock();
            let last = d.iter().zip(1usize..).filter(|(f, _)| ends(f)).last();
            for _ in 0..last.map_or(0, |(_, n)| n) {
                if let Some(item) = d.pop_front() {
                    canceled.push_back(item);
                }
            }
        }
        let had = !canceled.is_empty();
        while let Some(item) = canceled.pop_front() {
            item.req.cancel();
        }
        if had {
            self.flush_defer();
        }
    }

    /// Queue what the defer list lets go (Linux io_queue_deferred): its
    /// first request and a drain only with nothing in flight, a drain
    /// alone, else every request up to the next drain. A request is
    /// counted in flight under `self.defer.lock()` as it leaves the
    /// list, so concurrent submissions cannot bypass an active drain.
    /// One whose task has gone meanwhile ends here (`fail_deferred`),
    /// and the loop goes on to what it held back.
    fn flush_defer(&self) {
        let mut first = true;
        loop {
            let next = {
                let mut d = self.defer.lock();
                let waits = match d.iter().next() {
                    None => return,
                    Some(f) => first || f.drain,
                };
                if waits && self.inflight.load(Ordering::Acquire) != 0 {
                    return;
                }
                d.pop_front().inspect(|n| n.req.count_ring())
            };
            let Some(n) = next else {
                return;
            };
            if n.req.tctx().is_some_and(|t| t.in_cancel()) {
                self.fail_deferred(n.req);
                first = n.drain;
                continue;
            }
            self.queue_iowq(n.req, &n.wq);
            if n.drain {
                return;
            }
            first = false;
        }
    }

    /// End `req`, let go by a drain after its task began its exit: no
    /// task is left to submit it (Linux io_req_task_submit in the
    /// fallback work: -EFAULT). The ring stays counted in flight across
    /// its end, so its count's drop does not flush the defer list from
    /// inside `flush_defer`, whose loop goes on.
    fn fail_deferred(&self, req: Arc<IoReq>) {
        self.inflight_get();
        req.fail(KernelError::BadAddress);
        if self.inflight.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.idle.wake_all();
        }
    }

    /// The ring counted in flight until the result is dropped, for the
    /// one who ends a request: the request's own count goes when its
    /// operation is done with it, before its CQE is posted, and what a
    /// drain holds back may go only after that (Linux
    /// __io_submit_flush_completions: the CQEs, then the requests
    /// freed, then io_queue_deferred)
    pub(super) fn inflight_hold(&self) -> InflightHold<'_> {
        self.inflight_get();
        InflightHold(self)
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
        let schedule_tail = {
            let mut cq = self.cq.lock();
            self.post_cqe_locked(&mut cq, user_data, res, flags, true)
        };
        self.cq_wake();
        if schedule_tail {
            self.schedule_timeout_tail_work();
        }
    }

    /// Post a CQE while `self.cq` is already held (IRQ-safe). When `bump_seq`
    /// is true (non-timeout CQEs), increments `cq.cq_seq` and completes any
    /// count-based `TimeoutArm`s whose threshold was reached. Returns `true`
    /// if a completed count-based timeout has a linked chain tail awaiting
    /// `schedule_timeout_tail_work()` after unlocking `self.cq`.
    pub(super) fn post_cqe_locked(
        &self,
        cq: &mut Cq,
        user_data: u64,
        res: i32,
        flags: u32,
        bump_seq: bool,
    ) -> bool {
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
            timeout::flush_count_timeouts_locked(self, cq)
        } else {
            false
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

    /// Register the `nr` files of the fd array at `arg` for fixed file
    /// access (Linux io_sqe_files_register): EBUSY if some are, then
    /// the count's limits, then the array
    fn register_files(&self, arg: u64, nr: u32) -> KernelResult<()> {
        if self.submit.lock().files.is_some() {
            return Err(KernelError::Busy);
        }
        let fds = read_user_fds(arg, files_nr(nr)?)?;
        let mut files = KVec::try_with_capacity(fds.len())?;
        let fd_table = current().files().ok_or(KernelError::BadFd)?;
        let mut s = self.submit.lock();
        if s.files.is_some() {
            return Err(KernelError::Busy);
        }
        {
            let t = fd_table.lock();
            for &fd in &fds {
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
    fn update_files(&self, offset: u32, arg: u64, nr: u32) -> KernelResult<usize> {
        const SKIP: i32 = -2;
        // Linux __io_sqe_files_update checks the table and the range
        // before it reads the first fd
        let len = self.submit.lock().files.as_ref().map(|t| t.len());
        let len = len.ok_or(KernelError::NoDeviceOrAddress)?;
        if (offset as usize)
            .checked_add(nr as usize)
            .is_none_or(|e| e > len)
        {
            return Err(KernelError::InvalidArgument);
        }
        let fds = &read_user_fds(arg, nr as usize)?[..];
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

// The io_uring file

/// File operations of an io_uring fd (Linux io_uring_fops)
struct IoUringFileOps;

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
    fn seekable(&self, _file: &File) -> bool {
        false
    }

    fn positional(&self, _file: &File) -> bool {
        false
    }

    fn can_splice_read(&self, _file: &File) -> bool {
        false
    }

    fn can_splice_write(&self, _file: &File) -> bool {
        false
    }

    fn f_mode(&self, _file: &File) -> crate::fs::FMode {
        crate::fs::FMode::CAN_POLL
    }

    /// Readable with CQEs to reap (or overflowed ones), writable while
    /// the SQ has room (Linux io_uring_poll)
    fn poll<'f>(&'f self, file: &'f File, pt: Option<&mut PollTable<'f>>) -> u16 {
        let Some(r) = file.private_ref::<IoRing>() else {
            return crate::io::poll::POLLERR;
        };
        if let Some(pt) = pt {
            pt.poll_wait(&r.wq);
        }
        r.poll_mask()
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

/// The size of a file table to register (Linux io_sqe_files_register):
/// EINVAL for none, EMFILE past IORING_MAX_FIXED_FILES or the caller's
/// RLIMIT_NOFILE
fn files_nr(nr: u32) -> KernelResult<usize> {
    const IORING_MAX_FIXED_FILES: u32 = 1 << 20;
    if nr == 0 {
        return Err(KernelError::InvalidArgument);
    }
    if nr > IORING_MAX_FIXED_FILES || u64::from(nr) > rlimit(RLIMIT_NOFILE) {
        return Err(KernelError::ProcessFileLimit);
    }
    Ok(nr as usize)
}

/// Copy an `int fds[n]` array from user space; the caller bounds `n`
fn read_user_fds(arg: u64, n: usize) -> Result<Vec<i32>, KernelError> {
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
    (f.f_op as &dyn core::any::Any).is::<IoUringFileOps>()
}

// Syscalls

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
    crate::task::fdtable::fd_install(file, FD_CLOEXEC)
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
    let file = crate::task::fdtable::fget(crate::task::Fd::from_raw(fd as i32))?;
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
        IORING_REGISTER_FILES => ring.register_files(arg, nr_args).map(|()| 0),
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
            ring.update_files(up.offset, up.fds, nr_args)
        }
        _ => Err(KernelError::InvalidArgument),
    }
}

#[cfg(test)]
mod tests;
