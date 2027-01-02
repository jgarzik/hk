//! `IORING_OP_POLL_ADD` / `IORING_OP_POLL_REMOVE` backed by safe [`PollReg`]
//! wait-queue registrations (Linux `io_uring/poll.c`), built on the shared
//! [`super::armed::ArmedReq`] core.
//!
//! ## Locking (`doc/LOCKING.md` 3.11)
//!
//! - `PollPayload.regs` (sleeping `sync::Mutex<Vec<PollReg>>`): held across
//!   `file.poll(Some(&mut pt))` during submission, across `file.poll(None)` and
//!   disarm in `poll_complete_work`, and across disarm in cancel/teardown.
//! - `IoRing.polls` (sleeping `sync::Mutex<PollHash>`): hash table of armed
//!   polls keyed by `user_data` (intrusive `ArcList<ArmedAdapter>` buckets,
//!   Linux `ctx->cancel_table`); `poll_add` and `poll_complete_work` take
//!   `PollPayload.regs` → `IoRing.polls`; cancel and teardown unlink
//!   `Arc<ArmedReq>`s under `IoRing.polls` alone (zero allocation), drop
//!   `IoRing.polls`, and only then lock each `PollPayload.regs` (strictly acyclic).
//! - `PollPayload.st` (`IrqSpinlock<PollArmState>`): leaf lock for wake scheduling
//!   and completion arbitration (`scheduled`/`resched`/`completed`/`cancelled`).
//!   `UringPollConsumer::wake()` runs under the polled file's `WaitQueue`
//!   `IrqSpinlock` (possibly in IRQ/softirq context), checks `key & events`,
//!   updates `PollPayload.st`, drops `PollPayload.st`, and schedules
//!   `PollPayload.work` on `SYSTEM_WQ` without ever sleeping, allocating, or
//!   touching `IoRing.polls` or `IoRing.cq`.
//! - No reference cycle: `ArmedReq` holds `Weak<IoRing>` (and `Weak<Tctx>`),
//!   `UringPollConsumer` holds `Weak<ArmedReq>`, and polling an `io_uring` fd
//!   holds `Weak<IoRing>` + `Arc<WaitQueue>` (never a strong `FileRef`) so
//!   self-poll and mutual ring-poll cycles cannot pin a ring's `File` alive.
//!   Disarming unlinks every `PollReg` (synchronizing against any in-flight
//!   `wake()` under the `WaitQueue` lock) before dropping `Arc<ArmedReq>`.

use crate::util::kmem::TryReserveExt;
use alloc::boxed::Box;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use super::abi::*;
use super::armed::{self, ArmedAdapter, ArmedKind, ArmedReq, CancelMatch, CancelTargets};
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
use crate::util::list::ArcList;

/// IRQ-safe wake/completion state of one armed poll request.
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

/// Target watched by one armed poll request.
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

/// Poll-specific payload embedded in [`ArmedReq`] (`ArmedKind::Poll`).
pub(super) struct PollPayload {
    /// True strictly while linked in `IoRing.polls` (read/written exclusively
    /// under `IoRing.polls`, so `PollHash::remove` never touches a node parked
    /// on another thread's detached cancellation `ArcList`).
    in_polls: AtomicBool,
    target: PollTarget,
    events: u32,
    multishot: bool,
    regs: Mutex<Vec<PollReg>>,
    st: IrqSpinlock<PollArmState>,
    work: Arc<IrqSpinlock<Work>>,
}

/// Number of hash index bits for `PollHash` (64 buckets, heap-allocated so
/// `IoRing` stays compact on the 16 KiB kernel stack).
const POLL_HASH_BITS: u32 = 6;

/// Intrusive hash table of armed poll [`ArmedReq`]s keyed by `user_data` (Linux
/// `ctx->cancel_table`). Every insert, completion removal, and cancellation
/// unlinks nodes in place with zero heap allocation.
pub(super) struct PollHash {
    buckets: Box<[ArcList<ArmedAdapter>]>,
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

    /// Insert an unlinked poll `ArmedReq` into its `user_data` bucket (O(1), infallible).
    pub(super) fn insert(&mut self, arm: Arc<ArmedReq>) {
        arm.poll_payload().in_polls.store(true, Ordering::Relaxed);
        let idx = Self::bucket_idx(arm.user_data);
        self.buckets[idx].push_back(arm);
        self.len += 1;
    }

    /// Remove `arm` in O(1) if it is still linked in this table, returning the
    /// table's `Arc` reference so the caller can drop it after unlocking.
    pub(super) fn remove(&mut self, arm: &ArmedReq) -> Option<Arc<ArmedReq>> {
        if !arm.poll_payload().in_polls.swap(false, Ordering::Relaxed) {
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

    /// Unlink one (`all == false`) or all (`all == true`) poll `ArmedReq`s with
    /// `user_data == target` from the single matching bucket (zero allocation).
    pub(super) fn take_by_user_data(&mut self, target: u64, all: bool) -> ArcList<ArmedAdapter> {
        let mut out = ArcList::<ArmedAdapter>::new();
        let idx = Self::bucket_idx(target);
        let mut found = false;
        self.buckets[idx].move_if(&mut out, |arm| {
            if arm.matches_user_data(target) && (all || !found) {
                found = true;
                arm.poll_payload().in_polls.store(false, Ordering::Relaxed);
                true
            } else {
                false
            }
        });
        self.len -= out.len();
        out
    }

    /// Unlink every poll `ArmedReq` matching `pred` in a single O(N + B) pass
    /// (zero allocation).
    fn take_matching(&mut self, mut pred: impl FnMut(&ArmedReq) -> bool) -> ArcList<ArmedAdapter> {
        let mut out = ArcList::<ArmedAdapter>::new();
        for bucket in self.buckets.iter_mut() {
            bucket.move_if(&mut out, |arm| {
                if pred(arm) {
                    arm.poll_payload().in_polls.store(false, Ordering::Relaxed);
                    true
                } else {
                    false
                }
            });
        }
        self.len -= out.len();
        out
    }

    /// Unlink every poll `ArmedReq` in the table for ring teardown (zero allocation).
    pub(super) fn take_all(&mut self) -> ArcList<ArmedAdapter> {
        let mut out = ArcList::<ArmedAdapter>::new();
        for bucket in self.buckets.iter_mut() {
            bucket.move_if(&mut out, |arm| {
                arm.poll_payload().in_polls.store(false, Ordering::Relaxed);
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
    pub(super) fn scheduled_arms(&self) -> Vec<Arc<ArmedReq>> {
        let mut out = Vec::new();
        for bucket in self.buckets.iter() {
            for arm in bucket.iter() {
                if arm.poll_payload().is_scheduled() {
                    // SAFETY: `arm` is owned by an `Arc<ArmedReq>` in `bucket`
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

/// [`PollConsumer`] adapter for one armed poll [`ArmedReq`].
struct UringPollConsumer(Weak<ArmedReq>);

impl PollConsumer for UringPollConsumer {
    fn wake(&self, key: u32) -> PollWakeAction {
        let Some(arm) = self.0.upgrade() else {
            return PollWakeAction::Ignore;
        };
        arm.poll_payload().on_wake(key)
    }
}

/// [`PollQueue`] sink collecting every wait-queue registration for an armed poll.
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
        if self.regs.ktry_reserve(1).is_err() {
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

impl PollPayload {
    /// Allocate an [`ArmedReq`] wrapping a new [`PollPayload`] for `req`.
    fn new_armed(
        req: &IoReq,
        owner_tctx: Weak<Tctx>,
        target: PollTarget,
        events: u32,
        multishot: bool,
        tracked: bool,
    ) -> KernelResult<Arc<ArmedReq>> {
        // Preallocate an empty slot for the work item and bind its `Weak<ArmedReq>`
        // once `Arc<ArmedReq>` exists (avoids `arc_nofail` panic on OOM).
        let arm_slot: Arc<IrqSpinlock<Option<Weak<ArmedReq>>>> = try_arc(IrqSpinlock::new(None))?;
        let slot_for_work = arm_slot.clone();
        let work = try_arc(IrqSpinlock::new(Work::try_new(move || {
            let weak = slot_for_work.lock().clone();
            if let Some(arm) = weak.and_then(|w| w.upgrade()) {
                poll_complete_work(&arm);
            }
        })?))?;
        let payload = Self {
            in_polls: AtomicBool::new(false),
            target,
            events,
            multishot,
            regs: Mutex::new(Vec::new()),
            st: IrqSpinlock::new(PollArmState::default()),
            work,
        };
        let arm = ArmedReq::new(req, owner_tctx, tracked, ArmedKind::Poll(payload))?;
        *arm_slot.lock() = Some(Arc::downgrade(&arm));
        Ok(arm)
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
    /// `PollPayload.regs` (Linux `io_poll_remove_entries`).
    fn unlink_regs(regs_guard: &mut Vec<PollReg>) -> Vec<PollReg> {
        for reg in regs_guard.iter() {
            reg.unlink();
        }
        core::mem::take(regs_guard)
    }

    /// Complete (and optionally mark cancelled) and disarm this poll using an
    /// already-held `PollPayload.regs` guard, returning `true` iff this caller
    /// won completion arbitration.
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

    /// Disarm this poll (unlinking all `PollReg`s) and return `true` if this
    /// caller won completion arbitration and should post `-ECANCELED`.
    fn disarm(&self, mark_cancelled: bool) -> bool {
        self.disarm_with_guard(self.regs.lock(), mark_cancelled)
    }

    #[cfg(test)]
    fn is_scheduled(&self) -> bool {
        self.st.lock().work_st.is_scheduled()
    }

    #[cfg(test)]
    pub(super) fn mark_completed_for_test(&self) {
        self.st.lock().completed = true;
    }
}

/// End an armed poll `ECANCELED` unless it has already ended, failing or
/// (`cont`) continuing its linked chain; returns `true` iff this call ended it.
pub(super) fn finish_cancel(arm: &ArmedReq, ring: &IoRing, cont: bool) -> bool {
    if !arm.poll_payload().disarm(true) {
        return false;
    }
    arm.post_cqe_canceled(ring);
    arm.dispatch_tail(cont);
    arm.release_inflight(ring);
    true
}

/// Thread-context completion work for an armed poll [`ArmedReq`]: re-polls the
/// file, disarms on single-shot completion (or orphan task exit), removes from
/// `IoRing.polls`, and posts the CQE with the exact readiness mask.
pub(super) fn poll_complete_work(arm: &Arc<ArmedReq>) {
    let p = arm.poll_payload();
    let mut regs_guard = p.regs.lock();
    if p.st.lock().completed {
        return;
    }
    // Check orphan status under `p.regs` so this cannot race `arm_poll_on_ring`
    // and leave a completed zombie `ArmedReq` linked in `ring.polls`
    // (Linux `io_poll_check_events`: `tw.cancel`, lock order `regs` -> `polls`).
    if arm.is_orphan() {
        let removed = arm.ring().and_then(|ring| ring.polls.lock().remove(arm));
        let won = p.disarm_with_guard(regs_guard, true);
        drop(removed);
        if won {
            if let Some(ring) = arm.ring() {
                arm.post_cqe_canceled(&ring);
                arm.dispatch_tail(false);
                arm.release_inflight(&ring);
            } else {
                arm.drop_tail();
            }
        }
        return;
    }

    let polled = u32::from(p.poll_target()) & p.events;

    let (post_mask, finish_single, requeue) = {
        let mut st = p.st.lock();
        if st.completed || st.work_st.is_cancelled() {
            return;
        }
        let woken_key = core::mem::replace(&mut st.woken_key, 0);
        let eff_mask = if polled != 0 {
            polled
        } else if !p.multishot && st.removed_by_wake {
            woken_key & p.events
        } else {
            0
        };
        if eff_mask == 0 {
            (0, false, st.work_st.finish_or_resched())
        } else if p.multishot {
            (eff_mask, false, st.work_st.finish_or_resched())
        } else {
            st.completed = true;
            st.work_st.finish_done();
            (eff_mask, true, false)
        }
    };

    if finish_single {
        let dropped = PollPayload::unlink_regs(&mut regs_guard);
        let removed = if let Some(ring) = arm.ring() {
            ring.polls.lock().remove(arm)
        } else {
            None
        };
        drop(regs_guard);
        drop(dropped);
        drop(removed);
        if let Some(ring) = arm.ring() {
            let v = post_mask as i32;
            arm.post_cqe(&ring, v, v >= 0);
            arm.dispatch_tail(true);
            arm.release_inflight(&ring);
        } else {
            arm.drop_tail();
        }
        return;
    }

    drop(regs_guard);

    if post_mask != 0
        && let Some(ring) = arm.ring()
    {
        ring.post_cqe(arm.user_data, post_mask as i32, IORING_CQE_F_MORE);
    }
    if requeue {
        p.enqueue_work();
    }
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
/// immediately; otherwise the [`ArmedReq`] stays armed on `IoRing.polls`.
pub fn issue_poll_add(
    req: Arc<IoReq>,
    flags: IssueFlags,
    held: Option<&mut Submit>,
) -> IssueResult {
    let mut empty = None;
    issue_poll_add_with_tail(req, flags, held, &mut empty)
}

fn build_poll_arm(
    req: &IoReq,
    tail: Option<&IoReq>,
    events: u32,
    multishot: bool,
) -> KernelResult<(Arc<ArmedReq>, Option<Arc<IoRing>>)> {
    let file = req.file.clone().ok_or(KernelError::BadFd)?;
    let owner_tctx = match req.tctx() {
        Some(t) => t.clone(),
        None => tctx()?,
    };
    owner_tctx.note_ring(&req.ring)?;

    // Target io_uring files use `Weak<IoRing>` + `Arc<WaitQueue>` (no strong
    // `FileRef` on `ArmedReq` or `PollReg`) to prevent self-poll / mutual-poll
    // reference cycles.
    let target_ring = super::get_io_uring(&file);
    let tracked = target_ring.is_some() || chain_holds_ring(tail);
    let target = match &target_ring {
        Some(tr) => PollTarget::Ring {
            target: Arc::downgrade(tr),
            wq: tr.wq.clone(),
        },
        None => PollTarget::File(file),
    };
    let arm = PollPayload::new_armed(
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
    arm: &Arc<ArmedReq>,
    consumer: Arc<dyn PollConsumer>,
    target_ring: Option<Arc<IoRing>>,
    events: u32,
    regs: &mut Vec<PollReg>,
) -> KernelResult<u32> {
    let (ready, sink_err) = match &arm.poll_payload().target {
        PollTarget::Ring { wq, .. } => {
            let mut err = None;
            if regs.ktry_reserve(1).is_err() {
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
    arm: &Arc<ArmedReq>,
    regs_guard: crate::sync::MutexGuard<'_, Vec<PollReg>>,
    flags: IssueFlags,
    tail: &mut Option<Arc<IoReq>>,
    initial_cqe: Option<u32>,
) -> KernelResult<()> {
    let p = arm.poll_payload();
    // Transfer any remaining linked chain onto this armed poll BEFORE
    // making `arm` visible on `ring.polls`.
    let mut prepared_tail = None;
    if let Some(remaining) = tail.take() {
        match ArmedTail::prepare(remaining) {
            Ok(t) => prepared_tail = Some(t),
            Err((e, back)) => {
                *tail = Some(back);
                let _ = p.disarm_with_guard(regs_guard, false);
                return Err(e);
            }
        }
    }
    if let Some(t) = prepared_tail {
        arm.attach_tail(t);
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
        let _ = p.disarm_with_guard(regs_guard, false);
        if let Some(t) = arm.take_tail() {
            t.restore(tail, flags.contains(IssueFlags::WORKER));
        }
        return Err(e);
    }

    // Post an immediately-ready multishot `IORING_CQE_F_MORE` CQE while still
    // holding `regs_guard` (after releasing `ring.polls`) so a racing cancel
    // or teardown cannot post a terminal `-ECANCELED` ahead of `MORE`.
    if let Some(ready) = initial_cqe {
        req.ring
            .post_cqe(req.user_data, ready as i32, IORING_CQE_F_MORE);
    }

    drop(regs_guard);
    Ok(())
}

/// `IORING_OP_POLL_ADD` issue with an optional linked-chain tail (`tail`). If
/// the poll arms asynchronously, `tail` is consumed and attached to the
/// [`ArmedReq`] so the remaining linked SQEs wait for the poll's final
/// completion instead of running immediately.
pub(super) fn issue_poll_add_with_tail(
    req: Arc<IoReq>,
    flags: IssueFlags,
    _held: Option<&mut Submit>,
    tail: &mut Option<Arc<IoReq>>,
) -> IssueResult {
    let OpData::PollAdd { events, multishot } = req.data else {
        return done(Err(KernelError::InvalidArgument));
    };
    let (arm, target_ring) = match build_poll_arm(&req, tail.as_deref(), events, multishot) {
        Ok(pair) => pair,
        Err(e) => return done(Err(e)),
    };

    let consumer: Arc<dyn PollConsumer> = match try_arc(UringPollConsumer(Arc::downgrade(&arm))) {
        Ok(c) => c,
        Err(e) => return done(Err(e)),
    };

    let p = arm.poll_payload();
    let mut regs_guard = p.regs.lock();
    let ready = match register_poll_target(&arm, consumer, target_ring, events, &mut regs_guard) {
        Ok(r) => r,
        Err(e) => {
            let _ = p.disarm_with_guard(regs_guard, false);
            return done(Err(e));
        }
    };

    // Immediate readiness for single-shot, or multishot on a file with no wait
    // queue (e.g., regular file that is always ready): disarm and finish inline.
    if (ready != 0 && !multishot) || regs_guard.is_empty() {
        let _ = p.disarm_with_guard(regs_guard, false);
        return IssueResult::Done(ready as i32);
    }

    let initial_cqe = (ready != 0 && multishot).then_some(ready);
    if let Err(e) = arm_poll_on_ring(&req, &arm, regs_guard, flags, tail, initial_cqe) {
        return done(Err(e));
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

/// `IORING_OP_POLL_REMOVE` issue: cancel the first armed poll [`ArmedReq`]
/// matching `target_user_data`, posting `-ECANCELED` for it and returning `0`
/// (or `-ENOENT` if none matched).
pub fn issue_poll_remove(
    req: Arc<IoReq>,
    _flags: IssueFlags,
    _held: Option<&mut Submit>,
) -> IssueResult {
    let OpData::PollRemove { target_user_data } = req.data else {
        return done(Err(KernelError::InvalidArgument));
    };
    let n = armed::cancel_armed(
        &req.ring,
        CancelMatch::UserData {
            ring: &req.ring,
            user_data: target_user_data,
            all: false,
        },
        CancelTargets::POLLS,
    );
    if n == 0 {
        done(Err(KernelError::NotFound))
    } else {
        IssueResult::Done(0)
    }
}

/// Unlink matching armed poll [`ArmedReq`]s from `ring.polls` for the unified
/// [`armed::cancel_armed`] walk (O(1) single-bucket lookup for `UserData`,
/// allocation-free O(N + B) pass for `Task`).
pub(super) fn take_for_cancel(ring: &IoRing, m: CancelMatch<'_>) -> ArcList<ArmedAdapter> {
    let mut polls = ring.polls.lock();
    match m {
        CancelMatch::UserData { user_data, all, .. } => polls.take_by_user_data(user_data, all),
        CancelMatch::Task { .. } => polls.take_matching(|arm| m.matches_armed(arm)),
    }
}

/// Disarm every remaining armed poll [`ArmedReq`] on `ring` during close / drop.
pub fn teardown_polls(ring: &IoRing) {
    let mut pending = ring.polls.lock().take_all();
    while let Some(arm) = pending.pop_front() {
        let _ = arm.poll_payload().disarm(true);
        arm.drop_tail();
        arm.release_inflight(ring);
    }
}
