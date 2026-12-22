//! `IORING_OP_POLL_ADD` / `IORING_OP_POLL_REMOVE` backed by safe [`PollReg`]
//! wait-queue registrations (Linux `io_uring/poll.c`).
//!
//! ## Locking (`doc/LOCKING.md` 3.11)
//!
//! - `PollArm.regs` (sleeping `sync::Mutex<Vec<PollReg>>`): held across
//!   `file.poll(Some(&mut pt))` during submission, across `file.poll(None)` and
//!   disarm in `poll_complete_work`, and across disarm in cancel/teardown.
//! - `IoRing.polls` (sleeping `sync::Mutex<KVec<Arc<PollArm>>>`): list of armed
//!   polls; `poll_add` and `poll_complete_work` take `PollArm.regs` →
//!   `IoRing.polls`; cancel and teardown pop `Arc<PollArm>`s under `IoRing.polls`
//!   alone, drop `IoRing.polls`, and only then lock each `PollArm.regs`
//!   (strictly acyclic).
//! - `PollArm.st` (`IrqSpinlock<PollArmState>`): leaf lock for wake scheduling
//!   and completion arbitration (`scheduled`/`resched`/`completed`/`cancelled`).
//!   `UringPollConsumer::wake()` runs under the polled file's `WaitQueue`
//!   `IrqSpinlock` (possibly in IRQ/softirq context), checks `key & events`,
//!   updates `PollArm.st`, drops `PollArm.st`, and schedules `PollArm.work` on
//!   `SYSTEM_WQ` without ever sleeping, allocating, or touching `IoRing.polls`
//!   or `IoRing.cq`.
//! - No reference cycle: `PollArm` holds `Weak<IoRing>`, and `UringPollConsumer`
//!   holds `Weak<PollArm>`. Disarming unlinks every `PollReg` (synchronizing
//!   against any in-flight `wake()` under the `WaitQueue` lock) before dropping
//!   `Arc<PollArm>`.

use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;

use super::abi::*;
use super::req::{IoReq, IssueFlags, IssueResult, OpData, done};
use super::{IoRing, Submit};
use crate::fs::FileRef;
use crate::io::poll::{
    POLLERR, POLLHUP, PollConsumer, PollOwner, PollQueue, PollReg, PollTable, PollWakeAction,
};
use crate::sync::waitqueue::WaitQueue;
use crate::sync::{IrqSpinlock, Mutex};
use crate::task::workqueue::Work;
use crate::util::error::{KernelError, KernelResult};
use crate::util::kalloc::try_arc;
use crate::util::kmem::KVec;

/// IRQ-safe wake/completion state of one armed [`PollArm`].
#[derive(Default)]
struct PollArmState {
    /// Completion work item is queued or running on `SYSTEM_WQ`.
    scheduled: bool,
    /// Another matching wakeup arrived while `scheduled` was true.
    resched: bool,
    /// Final CQE (ready or `-ECANCELED`) has already been claimed.
    completed: bool,
    /// Cancelled via `POLL_REMOVE`, `ASYNC_CANCEL`, or ring teardown.
    cancelled: bool,
    /// Single-shot wakeup returned `PollWakeAction::Remove` with a keyed mask.
    removed_by_wake: bool,
    /// Accumulated keyed event bits delivered by `wake(key)`.
    woken_key: u32,
}

/// One armed `IORING_OP_POLL_ADD` request backed by real [`PollReg`] entries.
pub struct PollArm {
    ring: Weak<IoRing>,
    pub user_data: u64,
    file: FileRef,
    events: u32,
    multishot: bool,
    sqe_flags: u8,
    regs: Mutex<Vec<PollReg>>,
    st: IrqSpinlock<PollArmState>,
    work: Arc<IrqSpinlock<Work>>,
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
    fn poll_queue(&mut self, wq: &WaitQueue, owner: PollOwner) {
        if self.error.is_some() || self.regs.iter().any(|r| r.is_on(wq)) {
            return;
        }
        if self.regs.try_reserve(1).is_err() {
            self.error = Some(KernelError::OutOfMemory);
            return;
        }
        match PollReg::register(wq, self.consumer.clone(), owner) {
            Ok(reg) => self.regs.push(reg),
            Err(e) => self.error = Some(e),
        }
    }
}

impl PollArm {
    fn new(
        ring: &Arc<IoRing>,
        user_data: u64,
        file: FileRef,
        events: u32,
        multishot: bool,
        sqe_flags: u8,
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
            ring: Arc::downgrade(ring),
            user_data,
            file,
            events,
            multishot,
            sqe_flags,
            regs: Mutex::new(Vec::new()),
            st: IrqSpinlock::new(PollArmState::default()),
            work,
        })?;
        *arm_slot.lock() = Some(Arc::downgrade(&arm));
        Ok(arm)
    }

    /// Handle a wakeup under the polled file's `WaitQueue` lock (IRQ-safe).
    fn on_wake(&self, key: u32) -> PollWakeAction {
        if key != 0 && (key & self.events) == 0 {
            return PollWakeAction::Ignore;
        }
        let (action, should_queue) = {
            let mut st = self.st.lock();
            if st.completed || st.cancelled {
                return PollWakeAction::Remove;
            }
            st.woken_key |= key;
            let action = if !self.multishot && key != 0 {
                st.removed_by_wake = true;
                PollWakeAction::Remove
            } else {
                PollWakeAction::Keep
            };
            let should_queue = if st.scheduled {
                st.resched = true;
                false
            } else {
                st.scheduled = true;
                true
            };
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

    /// Disarm this `PollArm` (unlinking all `PollReg`s) and return `true` if
    /// this caller won completion arbitration and should post `-ECANCELED`.
    fn disarm_for_cancel(&self) -> bool {
        let mut regs_guard = self.regs.lock();
        let won = {
            let mut st = self.st.lock();
            if st.completed {
                false
            } else {
                st.completed = true;
                st.cancelled = true;
                true
            }
        };
        for reg in regs_guard.iter() {
            reg.unlink();
        }
        let dropped = core::mem::take(&mut *regs_guard);
        drop(regs_guard);
        drop(dropped);
        won
    }

    #[cfg(test)]
    pub(super) fn is_scheduled(&self) -> bool {
        self.st.lock().scheduled
    }
}

/// Thread-context completion work for an armed [`PollArm`]: re-polls the file,
/// disarms on single-shot completion, removes from `IoRing.polls`, and posts
/// the CQE with the exact readiness mask.
pub(super) fn poll_complete_work(arm: &Arc<PollArm>) {
    let mut regs_guard = arm.regs.lock();
    if arm.st.lock().completed {
        return;
    }

    let polled = u32::from(arm.file.poll(None)) & arm.events;

    let (post_mask, finish_single, requeue) = {
        let mut st = arm.st.lock();
        if st.completed || st.cancelled {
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
            if st.resched {
                st.resched = false;
                (0, false, true)
            } else {
                st.scheduled = false;
                (0, false, false)
            }
        } else if arm.multishot {
            let requeue = st.resched;
            st.resched = false;
            if !requeue {
                st.scheduled = false;
            }
            (eff_mask, false, requeue)
        } else {
            st.completed = true;
            st.scheduled = false;
            (eff_mask, true, false)
        }
    };

    if finish_single {
        for reg in regs_guard.iter() {
            reg.unlink();
        }
        let dropped = core::mem::take(&mut *regs_guard);
        if let Some(ring) = arm.ring.upgrade() {
            let mut polls = ring.polls.lock();
            if let Some(idx) = polls.iter().position(|p| Arc::ptr_eq(p, arm)) {
                polls.remove(idx);
            }
        }
        drop(regs_guard);
        drop(dropped);
        if let Some(ring) = arm.ring.upgrade() {
            IoReq::post_cqe_res(&ring, arm.user_data, arm.sqe_flags, post_mask as i32);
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

/// `IORING_OP_POLL_ADD` prep: validate flags and compute masked events
/// (always including `POLLERR | POLLHUP`, Linux `io_poll_add_prep`).
pub fn prep_poll_add(
    _ring: &Arc<IoRing>,
    _s: &Submit,
    sqe: &IoUringSqe,
    _file: Option<&FileRef>,
) -> KernelResult<OpData> {
    if sqe.buf_index != 0 || sqe.splice_fd_in != 0 {
        return Err(KernelError::InvalidArgument);
    }
    if sqe.len & !IORING_POLL_ADD_MULTI != 0 {
        return Err(KernelError::InvalidArgument);
    }
    let multishot = sqe.len & IORING_POLL_ADD_MULTI != 0;
    let events = u32::from((sqe.op_flags & 0xFFFF) as u16 | POLLERR | POLLHUP);
    Ok(OpData::PollAdd { events, multishot })
}

/// `IORING_OP_POLL_ADD` issue: check immediate readiness while registering on
/// the file's wait queues via [`PollReg`]. Ready single-shot polls complete
/// immediately; otherwise the [`PollArm`] stays armed on `IoRing.polls`.
pub fn issue_poll_add(req: IoReq, _flags: IssueFlags, _held: Option<&mut Submit>) -> IssueResult {
    let OpData::PollAdd { events, multishot } = req.data else {
        return done(Err(KernelError::InvalidArgument));
    };
    let Some(file) = req.file.clone() else {
        return done(Err(KernelError::BadFd));
    };
    let arm = match PollArm::new(
        &req.ring,
        req.user_data,
        file,
        events,
        multishot,
        req.sqe_flags,
    ) {
        Ok(a) => a,
        Err(e) => return done(Err(e)),
    };
    let consumer: Arc<dyn PollConsumer> = match try_arc(UringPollConsumer(Arc::downgrade(&arm))) {
        Ok(c) => c,
        Err(e) => return done(Err(e)),
    };

    let mut regs_guard = arm.regs.lock();
    let (ready, sink_err) = {
        let mut sink = UringPollSink {
            regs: &mut regs_guard,
            consumer,
            error: None,
        };
        let mut pt = PollTable::new(&mut sink);
        pt.key = events;
        pt.hold_file(&arm.file);
        let ready = u32::from(arm.file.poll(Some(&mut pt))) & events;
        (ready, sink.error)
    };

    if let Some(e) = sink_err {
        arm.st.lock().completed = true;
        for reg in regs_guard.iter() {
            reg.unlink();
        }
        let dropped = core::mem::take(&mut *regs_guard);
        drop(regs_guard);
        drop(dropped);
        return done(Err(e));
    }

    // Immediate readiness for single-shot, or multishot on a file with no wait
    // queue (e.g., regular file that is always ready): disarm and finish inline.
    if (ready != 0 && !multishot) || regs_guard.is_empty() {
        arm.st.lock().completed = true;
        for reg in regs_guard.iter() {
            reg.unlink();
        }
        let dropped = core::mem::take(&mut *regs_guard);
        drop(regs_guard);
        drop(dropped);
        return IssueResult::Done(ready as i32);
    }

    // Arm on `ring.polls` while holding `regs_guard` so any racing wakeup's
    // `poll_complete_work` waits until `arm` is visible in `ring.polls`.
    let push_res = req.ring.polls.lock().try_push(arm.clone());
    if let Err(e) = push_res {
        arm.st.lock().completed = true;
        for reg in regs_guard.iter() {
            reg.unlink();
        }
        let dropped = core::mem::take(&mut *regs_guard);
        drop(regs_guard);
        drop(dropped);
        return done(Err(e));
    }

    drop(regs_guard);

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
    let mut removed = KVec::<Arc<PollArm>>::new();
    {
        let mut polls = ring.polls.lock();
        if all {
            let matching = polls.iter().filter(|a| a.user_data == target).count();
            let _ = removed.try_reserve(matching);
        }
        let mut found = false;
        // Single O(n) pass (CVE-2026-99796); `removed` holds a clone before
        // `retain` drops the slot, so no `PollArm` drops under `ring.polls`.
        polls.retain(|arm| {
            if arm.user_data == target && (all || !found) && removed.try_push(arm.clone()).is_ok() {
                found = true;
                false
            } else {
                true
            }
        });
    }
    let mut cancelled = 0i32;
    for arm in removed.into_vec() {
        if arm.disarm_for_cancel() {
            ring.post_cqe(arm.user_data, KernelError::Canceled.to_errno_neg(), 0);
            cancelled += 1;
        }
    }
    cancelled
}

/// Disarm every remaining [`PollArm`] on `ring` during close / drop.
pub fn teardown_polls(ring: &IoRing) {
    let pending = {
        let mut polls = ring.polls.lock();
        core::mem::replace(&mut *polls, KVec::new())
    };
    for arm in pending.into_vec() {
        let _ = arm.disarm_for_cancel();
    }
}
