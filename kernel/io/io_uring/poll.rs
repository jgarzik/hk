//! `IORING_OP_POLL_ADD` / `IORING_OP_POLL_REMOVE` backed by safe [`PollReg`]
//! wait-queue registrations (Linux `io_uring/poll.c`).
//!
//! ## Locking (`doc/LOCKING.md` 3.11)
//!
//! - `PollArm.regs` (sleeping `sync::Mutex<Vec<PollReg>>`): held across
//!   `file.poll(Some(&mut pt))` during submission, across `file.poll(None)` and
//!   disarm in `poll_complete_work`, and across disarm in cancel/teardown.
//! - `IoRing.polls` (sleeping `sync::Mutex<PollHash>`): hash table of armed
//!   polls keyed by `user_data` (intrusive `ArcList<PollAdapter>` buckets,
//!   Linux `ctx->cancel_table`); `poll_add` and `poll_complete_work` take
//!   `PollArm.regs` → `IoRing.polls`; cancel and teardown unlink `Arc<PollArm>`s
//!   under `IoRing.polls` alone (zero allocation), drop `IoRing.polls`, and only
//!   then lock each `PollArm.regs` (strictly acyclic).
//! - `PollArm.st` (`IrqSpinlock<PollArmState>`): leaf lock for wake scheduling
//!   and completion arbitration (`scheduled`/`resched`/`completed`/`cancelled`).
//!   `UringPollConsumer::wake()` runs under the polled file's `WaitQueue`
//!   `IrqSpinlock` (possibly in IRQ/softirq context), checks `key & events`,
//!   updates `PollArm.st`, drops `PollArm.st`, and schedules `PollArm.work` on
//!   `SYSTEM_WQ` without ever sleeping, allocating, or touching `IoRing.polls`
//!   or `IoRing.cq`.
//! - No reference cycle: `PollArm` holds `Weak<IoRing>` (and `Weak<Tctx>`),
//!   `UringPollConsumer` holds `Weak<PollArm>`, and polling an `io_uring` fd
//!   holds `Weak<IoRing>` + `Arc<WaitQueue>` (never a strong `FileRef`) so
//!   self-poll and mutual ring-poll cycles cannot pin a ring's `File` alive.
//!   Disarming unlinks every `PollReg` (synchronizing against any in-flight
//!   `wake()` under the `WaitQueue` lock) before dropping `Arc<PollArm>`.

use alloc::boxed::Box;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use super::abi::*;
use super::req::{ArmedTail, IoReq, IssueFlags, IssueResult, OpData, chain_holds_ring, done};
use super::tctx::{Tctx, tctx};
use super::{IoRing, Submit};
use crate::fs::FileRef;
use crate::io::poll::{
    POLLERR, POLLHUP, PollCaller, PollConsumer, PollOwner, PollQueue, PollReg, PollWakeAction,
    WakeCoalescer,
};
use crate::sync::waitqueue::WaitQueue;
use crate::sync::{IrqSpinlock, Mutex};
use crate::task::workqueue::Work;
use crate::util::error::{KernelError, KernelResult};
use crate::util::kalloc::try_arc;
use crate::util::list::{ArcList, Link};

/// IRQ-safe wake/completion state of one armed [`PollArm`].
#[derive(Default)]
struct PollArmState {
    /// Shared wakeup-to-workqueue coalescing and cancellation state.
    work_st: WakeCoalescer,
    /// Final CQE (ready or `-ECANCELED`) has already been claimed.
    completed: bool,
    /// Single-shot wakeup returned `PollWakeAction::Remove` with a keyed mask.
    removed_by_wake: bool,
    /// Accumulated keyed event bits delivered by `wake(key)`.
    woken_key: u32,
}

/// Target watched by one [`PollArm`].
///
/// Polling another (or the same) `io_uring` fd stores a `Weak<IoRing>` plus
/// its `Arc<WaitQueue>` instead of a strong `FileRef`, so self-poll and mutual
/// ring-poll never form a `FileRef` / `Arc<IoRing>` cycle that leaks ring
/// pages and locked-memory charges on `close(fd)` or task exit.
enum PollTarget {
    File(FileRef),
    Ring {
        target: Weak<IoRing>,
        wq: Arc<WaitQueue>,
    },
}

/// One armed `IORING_OP_POLL_ADD` request backed by real [`PollReg`] entries.
pub struct PollArm {
    /// Intrusive link in `IoRing.polls` (`PollHash` bucket list) or a
    /// detached cancellation list after `PollHash::take_*`.
    link: Link,
    /// True strictly while linked in `IoRing.polls` (read/written exclusively
    /// under `IoRing.polls`, so `PollHash::remove` never touches a node parked
    /// on another thread's detached cancellation `ArcList`).
    in_polls: AtomicBool,
    ring: Weak<IoRing>,
    owner_tctx: Weak<Tctx>,
    pub user_data: u64,
    target: PollTarget,
    events: u32,
    multishot: bool,
    sqe_flags: u8,
    /// It, or a request of the chain parked behind it, holds an
    /// io_uring file (Linux io_match_linked: REQ_F_INFLIGHT), set when
    /// armed: its task's exit ends it, whoever stays
    tracked: bool,
    /// Counted against `IoRing.inflight` while armed so `IOSQE_IO_DRAIN` waits
    /// until final completion, cancellation, or teardown.
    counted_ring: AtomicBool,
    /// Optional linked chain tail waiting for this poll's final completion
    /// (leaf mutex; always taken and dropped before dispatching to `io-wq`).
    tail: Mutex<Option<ArmedTail>>,
    regs: Mutex<Vec<PollReg>>,
    st: IrqSpinlock<PollArmState>,
    work: Arc<IrqSpinlock<Work>>,
}

crate::adapter!(pub PollAdapter, PollArm, link);

/// Number of hash index bits for `PollHash` (64 buckets, heap-allocated so
/// `IoRing` stays compact on the 16 KiB kernel stack).
const POLL_HASH_BITS: u32 = 6;

/// Intrusive hash table of armed [`PollArm`]s keyed by `user_data` (Linux
/// `ctx->cancel_table`). Every insert, completion removal, and cancellation
/// unlinks nodes in place with zero heap allocation.
pub(super) struct PollHash {
    buckets: Box<[ArcList<PollAdapter>]>,
    len: usize,
}

impl PollHash {
    pub(super) fn try_new() -> KernelResult<Self> {
        let buckets =
            crate::util::kmem::try_vec_with(1 << POLL_HASH_BITS, ArcList::new)?.into_boxed_slice();
        Ok(Self { buckets, len: 0 })
    }

    #[inline]
    fn bucket_idx(user_data: u64) -> usize {
        crate::util::hash::hash_64(user_data, POLL_HASH_BITS) as usize
    }

    /// Insert an unlinked `PollArm` into its `user_data` bucket (O(1), infallible).
    pub(super) fn insert(&mut self, arm: Arc<PollArm>) {
        arm.in_polls.store(true, Ordering::Relaxed);
        let idx = Self::bucket_idx(arm.user_data);
        self.buckets[idx].push_back(arm);
        self.len += 1;
    }

    /// Remove `arm` in O(1) if it is still linked in this table, returning the
    /// table's `Arc` reference so the caller can drop it after unlocking.
    pub(super) fn remove(&mut self, arm: &PollArm) -> Option<Arc<PollArm>> {
        if !arm.in_polls.swap(false, Ordering::Relaxed) {
            return None;
        }
        let idx = Self::bucket_idx(arm.user_data);
        // SAFETY: `in_polls` is read and mutated exclusively under `IoRing.polls`,
        // so seeing `true` guarantees `arm` is currently linked in
        // `self.buckets[idx]` and not on any detached cancellation list.
        let owned = unsafe { self.buckets[idx].remove(arm) };
        self.len -= 1;
        Some(owned)
    }

    /// Unlink one (`all == false`) or all (`all == true`) `PollArm`s with
    /// `user_data == target` from the single matching bucket (zero allocation).
    pub(super) fn take_by_user_data(&mut self, target: u64, all: bool) -> ArcList<PollAdapter> {
        let mut out = ArcList::<PollAdapter>::new();
        let idx = Self::bucket_idx(target);
        let mut found = false;
        self.buckets[idx].move_if(&mut out, |arm| {
            if arm.user_data == target && (all || !found) {
                found = true;
                arm.in_polls.store(false, Ordering::Relaxed);
                true
            } else {
                false
            }
        });
        self.len -= out.len();
        out
    }

    /// Unlink every `PollArm` matching `pred` in a single O(N + B) pass
    /// (zero allocation).
    pub(super) fn take_matching(
        &mut self,
        mut pred: impl FnMut(&PollArm) -> bool,
    ) -> ArcList<PollAdapter> {
        let mut out = ArcList::<PollAdapter>::new();
        for bucket in self.buckets.iter_mut() {
            bucket.move_if(&mut out, |arm| {
                if pred(arm) {
                    arm.in_polls.store(false, Ordering::Relaxed);
                    true
                } else {
                    false
                }
            });
        }
        self.len -= out.len();
        out
    }

    /// Unlink every `PollArm` in the table for ring teardown (zero allocation).
    pub(super) fn take_all(&mut self) -> ArcList<PollAdapter> {
        let mut out = ArcList::<PollAdapter>::new();
        for bucket in self.buckets.iter_mut() {
            bucket.move_if(&mut out, |arm| {
                arm.in_polls.store(false, Ordering::Relaxed);
                true
            });
        }
        self.len = 0;
        out
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.len
    }

    #[cfg(test)]
    pub(super) fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[cfg(test)]
    pub(super) fn scheduled_arms(&self) -> Vec<Arc<PollArm>> {
        let mut out = Vec::new();
        for bucket in self.buckets.iter() {
            for arm in bucket.iter() {
                if arm.is_scheduled() {
                    // SAFETY: `arm` is owned by an `Arc<PollArm>` in `bucket`
                    // while `IoRing.polls` is held.
                    let cloned = unsafe {
                        let ptr = core::ptr::from_ref(arm);
                        Arc::increment_strong_count(ptr);
                        Arc::from_raw(ptr)
                    };
                    out.push(cloned);
                }
            }
        }
        out
    }
}

impl Drop for PollArm {
    fn drop(&mut self) {
        if *self.counted_ring.get_mut()
            && let Some(ring) = self.ring.upgrade()
        {
            ring.inflight_put();
        }
    }
}

/// [`PollConsumer`] adapter for one [`PollArm`].
struct UringPollConsumer(Weak<PollArm>);

impl PollConsumer for UringPollConsumer {
    fn wake(&self, key: u32) -> PollWakeAction {
        let Some(arm) = self.0.upgrade() else {
            return PollWakeAction::Ignore;
        };
        arm.on_wake(key)
    }
}

/// [`PollQueue`] sink collecting every wait-queue registration for a [`PollArm`].
struct UringPollSink<'a> {
    regs: &'a mut Vec<PollReg>,
    consumer: Arc<dyn PollConsumer>,
    error: Option<KernelError>,
}

impl PollQueue for UringPollSink<'_> {
    unsafe fn poll_queue(&mut self, wq: &WaitQueue, owner: PollOwner, key: u32) {
        if self.error.is_some() || self.regs.iter().any(|r| r.is_on(wq)) {
            return;
        }
        if self.regs.try_reserve(1).is_err() {
            self.error = Some(KernelError::OutOfMemory);
            return;
        }
        // SAFETY: this fn's contract
        match unsafe { PollReg::register(wq, self.consumer.clone(), owner, key) } {
            Ok(reg) => self.regs.push(reg),
            Err(e) => self.error = Some(e),
        }
    }
}

impl PollArm {
    /// The armed form of the poll request `req`
    fn new(
        req: &IoReq,
        owner_tctx: Weak<Tctx>,
        target: PollTarget,
        events: u32,
        multishot: bool,
        tracked: bool,
    ) -> KernelResult<Arc<Self>> {
        // Preallocate an empty slot for the work item and bind its `Weak<Self>`
        // once `Arc<Self>` exists (avoids `arc_nofail` panic on OOM).
        let arm_slot: Arc<IrqSpinlock<Option<Weak<PollArm>>>> = try_arc(IrqSpinlock::new(None))?;
        let slot_for_work = arm_slot.clone();
        let work = try_arc(IrqSpinlock::new(Work::try_new(move || {
            let weak = slot_for_work.lock().clone();
            if let Some(arm) = weak.and_then(|w| w.upgrade()) {
                poll_complete_work(&arm);
            }
        })?))?;
        let arm = try_arc(Self {
            link: Link::new(),
            in_polls: AtomicBool::new(false),
            ring: Arc::downgrade(&req.ring),
            owner_tctx,
            user_data: req.user_data,
            target,
            events,
            multishot,
            sqe_flags: req.sqe_flags,
            tracked,
            counted_ring: AtomicBool::new(false),
            tail: Mutex::new(None),
            regs: Mutex::new(Vec::new()),
            st: IrqSpinlock::new(PollArmState::default()),
            work,
        })?;
        *arm_slot.lock() = Some(Arc::downgrade(&arm));
        Ok(arm)
    }

    /// Increment `ring.inflight` once when armed.
    fn count_ring(&self, ring: &IoRing) {
        if !self.counted_ring.swap(true, Ordering::AcqRel) {
            ring.inflight_get();
        }
    }

    /// Decrement `ring.inflight` at most once (on final completion, cancel, or
    /// teardown — never on non-final multishot CQEs).
    fn release_inflight(&self, ring: &IoRing) {
        if self.counted_ring.swap(false, Ordering::AcqRel) {
            ring.inflight_put();
        }
    }

    /// Re-poll the underlying file or target `IoRing` without registering.
    fn poll_target(&self) -> u16 {
        match &self.target {
            PollTarget::File(f) => f.poll(None),
            PollTarget::Ring { target, .. } => match target.upgrade() {
                Some(r) => r.poll_mask(),
                None => POLLHUP,
            },
        }
    }

    /// Handle a wakeup under the polled file's `WaitQueue` lock (IRQ-safe).
    fn on_wake(&self, key: u32) -> PollWakeAction {
        if key != 0 && (key & self.events) == 0 {
            return PollWakeAction::Ignore;
        }
        let (action, should_queue) = {
            let mut st = self.st.lock();
            if st.completed || st.work_st.is_cancelled() {
                return PollWakeAction::Remove;
            }
            st.woken_key |= key;
            let action = if !self.multishot && key != 0 {
                st.removed_by_wake = true;
                PollWakeAction::Remove
            } else {
                PollWakeAction::Keep
            };
            let should_queue = st.work_st.schedule();
            (action, should_queue)
        };
        if should_queue {
            self.enqueue_work();
        }
        action
    }

    #[inline]
    fn enqueue_work(&self) {
        #[cfg(not(test))]
        crate::task::workqueue::SYSTEM_WQ.queue_work(self.work.clone());
        #[cfg(test)]
        {
            // Host unit tests have no running `kworker` thread; tests invoke
            // `IoRing::drain_poll_work()` to drive scheduled completion work in
            // thread context without leaving entries on global `SYSTEM_WQ`.
            let _ = &self.work;
        }
    }

    /// Unlink all wait-queue registrations under `regs_guard` and return them
    /// so the caller drops every `PollReg` strictly after releasing
    /// `PollArm.regs` (Linux `io_poll_remove_entries`).
    fn unlink_regs(regs_guard: &mut Vec<PollReg>) -> Vec<PollReg> {
        for reg in regs_guard.iter() {
            reg.unlink();
        }
        core::mem::take(regs_guard)
    }

    /// Complete (and optionally mark cancelled) and disarm this `PollArm`
    /// using an already-held `PollArm.regs` guard, returning `true` iff this
    /// caller won completion arbitration.
    fn disarm_with_guard(
        &self,
        mut regs_guard: crate::sync::MutexGuard<'_, Vec<PollReg>>,
        mark_cancelled: bool,
    ) -> bool {
        let won = {
            let mut st = self.st.lock();
            if st.completed {
                false
            } else {
                st.completed = true;
                if mark_cancelled {
                    st.work_st.mark_cancelled();
                }
                true
            }
        };
        let dropped = Self::unlink_regs(&mut regs_guard);
        drop(regs_guard);
        drop(dropped);
        won
    }

    /// Disarm this `PollArm` (unlinking all `PollReg`s) and return `true` if
    /// this caller won completion arbitration and should post `-ECANCELED`.
    fn disarm(&self, mark_cancelled: bool) -> bool {
        self.disarm_with_guard(self.regs.lock(), mark_cancelled)
    }

    /// Whether its task exits or is gone: nobody is left to take the
    /// event (Linux io_should_terminate_tw: PF_EXITING, or the fallback
    /// work of a task that has exited)
    fn orphan(&self) -> bool {
        self.owner_tctx.upgrade().is_none_or(|t| t.in_cancel())
    }

    /// End it ECANCELED unless it has ended, its link chain failed with
    /// it or (`cont`) going on; true if this ended it
    fn cancel(&self, ring: &IoRing, cont: bool) -> bool {
        if !self.disarm(true) {
            return false;
        }
        ring.post_cqe(self.user_data, KernelError::Canceled.to_errno_neg(), 0);
        if let Some(tail) = self.tail.lock().take() {
            tail.dispatch(cont);
        }
        self.release_inflight(ring);
        true
    }

    #[cfg(test)]
    pub(super) fn is_scheduled(&self) -> bool {
        self.st.lock().work_st.is_scheduled()
    }
}

/// Thread-context completion work for an armed [`PollArm`]: re-polls the file,
/// disarms on single-shot completion, removes from `IoRing.polls`, and posts
/// the CQE with the exact readiness mask.
pub(super) fn poll_complete_work(arm: &Arc<PollArm>) {
    if arm.orphan() {
        return end_orphan(arm);
    }
    let mut regs_guard = arm.regs.lock();
    if arm.st.lock().completed {
        return;
    }

    let polled = u32::from(arm.poll_target()) & arm.events;

    let (post_mask, finish_single, requeue) = {
        let mut st = arm.st.lock();
        if st.completed || st.work_st.is_cancelled() {
            return;
        }
        let woken_key = core::mem::replace(&mut st.woken_key, 0);
        let eff_mask = if polled != 0 {
            polled
        } else if !arm.multishot && st.removed_by_wake {
            woken_key & arm.events
        } else {
            0
        };
        if eff_mask == 0 {
            (0, false, st.work_st.finish_or_resched())
        } else if arm.multishot {
            (eff_mask, false, st.work_st.finish_or_resched())
        } else {
            st.completed = true;
            st.work_st.finish_done();
            (eff_mask, true, false)
        }
    };

    if finish_single {
        let dropped = PollArm::unlink_regs(&mut regs_guard);
        let removed = if let Some(ring) = arm.ring.upgrade() {
            ring.polls.lock().remove(arm)
        } else {
            None
        };
        drop(regs_guard);
        drop(dropped);
        drop(removed);
        if let Some(ring) = arm.ring.upgrade() {
            IoReq::post_cqe_res(&ring, arm.user_data, arm.sqe_flags, post_mask as i32);
            if let Some(tail) = arm.tail.lock().take() {
                tail.dispatch(true);
            }
            arm.release_inflight(&ring);
        } else {
            drop(arm.tail.lock().take());
        }
        return;
    }

    drop(regs_guard);

    if post_mask != 0
        && let Some(ring) = arm.ring.upgrade()
    {
        ring.post_cqe(arm.user_data, post_mask as i32, IORING_CQE_F_MORE);
    }
    if requeue {
        arm.enqueue_work();
    }
}

/// The event of a poll whose task exits or is gone: ECANCELED, and it
/// is off the ring (Linux io_poll_check_events: tw.cancel)
fn end_orphan(arm: &Arc<PollArm>) {
    let Some(ring) = arm.ring.upgrade() else {
        return;
    };
    let removed = ring.polls.lock().remove(arm);
    drop(removed);
    arm.cancel(&ring, false);
}

/// `IORING_OP_POLL_ADD` prep: validate flags and compute masked events
/// (always including `POLLERR | POLLHUP`, Linux `io_poll_add_prep`).
pub fn prep_poll_add(
    _ring: &Arc<IoRing>,
    _s: &Submit,
    sqe: &IoUringSqe,
    _file: Option<&FileRef>,
) -> KernelResult<OpData> {
    if sqe.buf_index != 0 || sqe.off != 0 || sqe.addr != 0 {
        return Err(KernelError::InvalidArgument);
    }
    if sqe.len & !IORING_POLL_ADD_MULTI != 0 {
        return Err(KernelError::InvalidArgument);
    }
    let multishot = sqe.len & IORING_POLL_ADD_MULTI != 0;
    if multishot && sqe.flags & IOSQE_CQE_SKIP_SUCCESS != 0 {
        return Err(KernelError::InvalidArgument);
    }
    let events = u32::from((sqe.op_flags & 0xFFFF) as u16 | POLLERR | POLLHUP);
    Ok(OpData::PollAdd { events, multishot })
}

/// `IORING_OP_POLL_ADD` issue: check immediate readiness while registering on
/// the file's wait queues via [`PollReg`]. Ready single-shot polls complete
/// immediately; otherwise the [`PollArm`] stays armed on `IoRing.polls`.
pub fn issue_poll_add(req: IoReq, flags: IssueFlags, held: Option<&mut Submit>) -> IssueResult {
    let mut empty = Vec::new();
    issue_poll_add_with_tail(req, flags, held, &mut empty)
}

fn build_poll_arm(
    req: &IoReq,
    tail_rev: &[IoReq],
    events: u32,
    multishot: bool,
) -> KernelResult<(Arc<PollArm>, Option<Arc<IoRing>>)> {
    let file = req.file.clone().ok_or(KernelError::BadFd)?;
    let owner_tctx = match req.tctx() {
        Some(t) => t.clone(),
        None => tctx()?,
    };
    owner_tctx.note_ring(&req.ring)?;

    // Target io_uring files use `Weak<IoRing>` + `Arc<WaitQueue>` (no strong
    // `FileRef` on `PollArm` or `PollReg`) to prevent self-poll / mutual-poll
    // reference cycles.
    let target_ring = super::get_io_uring(&file);
    let tracked = target_ring.is_some() || chain_holds_ring(tail_rev);
    let target = match &target_ring {
        Some(tr) => PollTarget::Ring {
            target: Arc::downgrade(tr),
            wq: tr.wq.clone(),
        },
        None => PollTarget::File(file),
    };
    let arm = PollArm::new(
        req,
        Arc::downgrade(&owner_tctx),
        target,
        events,
        multishot,
        tracked,
    )?;
    Ok((arm, target_ring))
}

fn register_poll_target(
    arm: &Arc<PollArm>,
    consumer: Arc<dyn PollConsumer>,
    target_ring: Option<Arc<IoRing>>,
    events: u32,
    regs: &mut Vec<PollReg>,
) -> KernelResult<u32> {
    let (ready, sink_err) = match &arm.target {
        PollTarget::Ring { wq, .. } => {
            let mut err = None;
            if regs.try_reserve(1).is_err() {
                err = Some(KernelError::OutOfMemory);
            } else {
                match PollReg::register_owned(wq, |q| q, consumer, crate::io::poll::POLL_ALL) {
                    Ok(reg) => regs.push(reg),
                    Err(e) => err = Some(e),
                }
            }
            let ready = target_ring
                .as_ref()
                .map_or(u32::from(POLLHUP), |tr| u32::from(tr.poll_mask()))
                & events;
            (ready, err)
        }
        PollTarget::File(f) => {
            let mut sink = UringPollSink {
                regs,
                consumer,
                error: None,
            };
            let ready = u32::from(PollCaller::new(&mut sink).poll(f)) & events;
            (ready, sink.error)
        }
    };
    drop(target_ring);
    if let Some(e) = sink_err {
        return Err(e);
    }
    Ok(ready)
}

fn arm_poll_on_ring(
    req: &IoReq,
    arm: &Arc<PollArm>,
    regs_guard: crate::sync::MutexGuard<'_, Vec<PollReg>>,
    flags: IssueFlags,
    tail_rev: &mut Vec<IoReq>,
) -> KernelResult<()> {
    // Transfer any remaining linked chain onto this armed `PollArm` BEFORE
    // making `arm` visible on `ring.polls`.
    let mut prepared_tail = None;
    if !tail_rev.is_empty() {
        let mut remaining = core::mem::take(tail_rev);
        remaining.reverse();
        match ArmedTail::prepare(remaining) {
            Ok(t) => prepared_tail = Some(t),
            Err((e, mut back)) => {
                back.reverse();
                *tail_rev = back;
                let _ = arm.disarm_with_guard(regs_guard, false);
                return Err(e);
            }
        }
    }
    if let Some(t) = prepared_tail {
        *arm.tail.lock() = Some(t);
    }

    // Arm on `ring.polls` while holding `regs_guard` so any racing wakeup's
    // `poll_complete_work` waits until `arm` is visible in `ring.polls`.
    // Increment `ring.inflight` while holding `ring.polls` so a subsequent
    // `IOSQE_IO_DRAIN` sees `inflight > 0` and concurrent cancel cannot drop
    // `inflight` before it is accounted.
    let push_res = {
        let mut polls = req.ring.polls.lock();
        if req.ring.closed.load(Ordering::Acquire) {
            Err(KernelError::Canceled)
        } else {
            polls.insert(arm.clone());
            arm.count_ring(&req.ring);
            Ok(())
        }
    };
    if let Err(e) = push_res {
        let _ = arm.disarm_with_guard(regs_guard, false);
        if let Some(tail) = arm.tail.lock().take() {
            tail.restore(tail_rev, flags.contains(IssueFlags::WORKER));
        }
        return Err(e);
    }

    drop(regs_guard);
    Ok(())
}

/// `IORING_OP_POLL_ADD` issue with an optional reversed linked-chain tail
/// (`tail_rev`). If the poll arms asynchronously, `tail_rev` is consumed and
/// attached to the [`PollArm`] so the remaining linked SQEs wait for the
/// poll's final completion instead of running immediately.
pub(super) fn issue_poll_add_with_tail(
    req: IoReq,
    flags: IssueFlags,
    _held: Option<&mut Submit>,
    tail_rev: &mut Vec<IoReq>,
) -> IssueResult {
    let OpData::PollAdd { events, multishot } = req.data else {
        return done(Err(KernelError::InvalidArgument));
    };
    let (arm, target_ring) = match build_poll_arm(&req, tail_rev, events, multishot) {
        Ok(pair) => pair,
        Err(e) => return done(Err(e)),
    };

    let consumer: Arc<dyn PollConsumer> = match try_arc(UringPollConsumer(Arc::downgrade(&arm))) {
        Ok(c) => c,
        Err(e) => return done(Err(e)),
    };

    let mut regs_guard = arm.regs.lock();
    let ready = match register_poll_target(&arm, consumer, target_ring, events, &mut regs_guard) {
        Ok(r) => r,
        Err(e) => {
            let _ = arm.disarm_with_guard(regs_guard, false);
            return done(Err(e));
        }
    };

    // Immediate readiness for single-shot, or multishot on a file with no wait
    // queue (e.g., regular file that is always ready): disarm and finish inline.
    if (ready != 0 && !multishot) || regs_guard.is_empty() {
        let _ = arm.disarm_with_guard(regs_guard, false);
        return IssueResult::Done(ready as i32);
    }

    if let Err(e) = arm_poll_on_ring(&req, &arm, regs_guard, flags, tail_rev) {
        return done(Err(e));
    }

    if ready != 0 && multishot {
        req.ring
            .post_cqe(req.user_data, ready as i32, IORING_CQE_F_MORE);
    }
    IssueResult::Queued
}

/// `IORING_OP_POLL_REMOVE` prep.
pub fn prep_poll_remove(
    _ring: &Arc<IoRing>,
    _s: &Submit,
    sqe: &IoUringSqe,
    _file: Option<&FileRef>,
) -> KernelResult<OpData> {
    if sqe.buf_index != 0 || sqe.splice_fd_in != 0 || sqe.op_flags != 0 {
        return Err(KernelError::InvalidArgument);
    }
    Ok(OpData::PollRemove {
        target_user_data: sqe.addr,
    })
}

/// `IORING_OP_POLL_REMOVE` issue: cancel the first armed [`PollArm`] matching
/// `target_user_data`, posting `-ECANCELED` for it and returning `0` (or
/// `-ENOENT` if none matched).
pub fn issue_poll_remove(
    req: IoReq,
    _flags: IssueFlags,
    _held: Option<&mut Submit>,
) -> IssueResult {
    let OpData::PollRemove { target_user_data } = req.data else {
        return done(Err(KernelError::InvalidArgument));
    };
    let n = cancel_polls(&req.ring, target_user_data, false);
    if n == 0 {
        done(Err(KernelError::NotFound))
    } else {
        IssueResult::Done(0)
    }
}

/// Cancel one (`all == false`) or all (`all == true`) armed [`PollArm`]s on
/// `ring` whose `user_data == target`, posting `-ECANCELED` for each one
/// actually cancelled. Returns the number cancelled.
pub fn cancel_polls(ring: &IoRing, target: u64, all: bool) -> i32 {
    let mut removed = ring.polls.lock().take_by_user_data(target, all);
    let mut cancelled = 0i32;
    while let Some(arm) = removed.pop_front() {
        if arm.cancel(ring, arm.sqe_flags & IOSQE_IO_HARDLINK != 0) {
            cancelled += 1;
        }
    }
    cancelled
}

/// Cancel the armed [`PollArm`]s on `ring` submitted by `owner`, at its
/// exit or exec (`Tctx::cancel`, Linux io_poll_remove_all with
/// io_match_task_safe): every one (`all`), or only those that hold an
/// io_uring file. Single O(N + B) pass, allocation-free so OOM during exit
/// cannot leave armed polls pinned.
pub fn cancel_tctx_polls(ring: &IoRing, owner: &Tctx, all: bool) {
    let mut removed = ring.polls.lock().take_matching(|a| {
        a.owner_tctx.strong_count() > 0
            && core::ptr::eq(a.owner_tctx.as_ptr(), owner)
            && (all || a.tracked)
    });
    while let Some(arm) = removed.pop_front() {
        arm.cancel(ring, false);
    }
}

/// Disarm every remaining [`PollArm`] on `ring` during close / drop.
pub fn teardown_polls(ring: &IoRing) {
    let mut pending = ring.polls.lock().take_all();
    while let Some(arm) = pending.pop_front() {
        let _ = arm.disarm(true);
        drop(arm.tail.lock().take());
        arm.release_inflight(ring);
    }
}
