//! `IORING_OP_TIMEOUT` / `IORING_OP_TIMEOUT_REMOVE` backed by real [`HrTimer`]
//! timers (Linux `io_uring/timeout.c`).
//!
//! ## Locking (`doc/LOCKING.md` 3.11)
//!
//! - Armed [`TimeoutArm`]s live on an intrusive `ArcList<TimeoutAdapter>` inside
//!   `IoRing.cq` (`IrqSpinlock<Cq>`).
//! - Arming allocates `Arc<TimeoutArm>` before taking `IoRing.cq`, then pushes
//!   onto `cq.timeouts` and starts the `HRTIMER_HARD` [`HrTimer`] under
//!   `IoRing.cq` (lock order: `IoRing.cq` → `HrBase.q`, leaf).
//! - Expiry (`timeout_fire`) runs in hardirq with `HrBase.q` ALREADY dropped
//!   (`time/hrtimer.rs`): it acquires `IoRing.cq`, arbitrates via
//!   `arm.done.swap(true, AcqRel)`, moves the `Arc<TimeoutArm>` to
//!   `cq.reap_timeouts` (ZERO allocation, ZERO `Arc` drop in hardirq), always
//!   posts `-ETIME` (unless `IORING_TIMEOUT_ETIME_SUCCESS` +
//!   `IOSQE_CQE_SKIP_SUCCESS`), drops `IoRing.cq`, wakes CQ waiters
//!   (`cq_wake`), and if a linked chain tail is attached, schedules
//!   `IoRing.timeout_tail_work` on `SYSTEM_WQ` (strictly outside `IoRing.cq`).
//! - Count-based early completion runs inside `IoRing::post_cqe` under the same
//!   `IoRing.cq` hold: when `cq.cq_seq` reaches `arm.target_seq`, it moves `arm`
//!   to `cq.reap_timeouts`, calls non-blocking `arm.timer.try_cancel()`, and
//!   posts `0` without advancing `cq_seq`.
//! - Cancellation (`TIMEOUT_REMOVE`, `ASYNC_CANCEL`), `reap_done_timeouts`, and
//!   ring `teardown` pop completed/cancelled `TimeoutArm`s under `IoRing.cq`,
//!   drop `IoRing.cq`, and call `arm.timer.cancel_sync()` in thread context
//!   before dropping the `Arc<TimeoutArm>` — guaranteeing no timer callback can
//!   ever run during or after `IoRing` deallocation and never calls
//!   `cancel_sync()` from its own callback.

use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::pin::Pin;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use super::abi::*;
use super::req::{
    ArmedTail, IoReq, IssueFlags, IssueResult, OpData, TimeoutPrep, chain_holds_ring, done,
};
use super::tctx::{Tctx, tctx};
use super::{Cq, IoRing, Submit};
use crate::fs::FileRef;
use crate::sync::Mutex;
use crate::time::ClockId;
use crate::time::hrtimer::{HRTIMER_HARD, HrClock, HrTimer};
use crate::time::uapi::LinuxTimespec;
use crate::uaccess::UserPtr;
use crate::util::error::{KernelError, KernelResult};
use crate::util::kalloc::try_arc;
use crate::util::list::{ArcList, Link};

/// Valid `IORING_OP_TIMEOUT` flags supported by hk.
const TIMEOUT_VALID_FLAGS: u32 = IORING_TIMEOUT_ABS
    | IORING_TIMEOUT_BOOTTIME
    | IORING_TIMEOUT_REALTIME
    | IORING_TIMEOUT_ETIME_SUCCESS;

/// One armed `IORING_OP_TIMEOUT` request backed by a real [`HrTimer`].
pub struct TimeoutArm {
    /// Intrusive link on `Cq.timeouts` or `Cq.reap_timeouts`.
    link: Link,
    /// Owning `IoRing` pointer; valid for the entire lifetime of this
    /// `TimeoutArm` because `IoRing::teardown` cancels and `cancel_sync()`s
    /// every `TimeoutArm` before `IoRing` is freed.
    ring_ptr: *const IoRing,
    /// Submitter's `Tctx` (weak, for task exit/exec cancellation).
    owner_tctx: Weak<Tctx>,
    pub user_data: u64,
    /// Non-zero if completion-count early trigger is active (`sqe.off > 0`).
    has_count: bool,
    /// Target `Cq.cq_seq` at which count-based completion fires (set under
    /// `IoRing.cq` when armed).
    target_seq: AtomicU64,
    /// Expiry does not break an `IOSQE_IO_LINK` chain and counts as success
    /// for `IOSQE_CQE_SKIP_SUCCESS` (CQE still reports `-ETIME`).
    etime_success: bool,
    /// Original SQE flags (`IOSQE_CQE_SKIP_SUCCESS`, `IOSQE_IO_HARDLINK`).
    sqe_flags: u8,
    /// True if a linked chain tail was attached when armed (immutable).
    has_tail: bool,
    /// A request of that tail holds an io_uring file (Linux
    /// io_match_linked: REQ_F_INFLIGHT; immutable): its task's exit
    /// ends the timeout, whoever stays
    tracked: bool,
    /// Whether the linked tail should continue (`true`) or cancel (`false`),
    /// stored under `IoRing.cq` before moving to `cq.reap_timeouts`.
    tail_continue: AtomicBool,
    /// Optional linked chain tail dispatched in thread context by
    /// `reap_done_timeouts` / `cancel_timeouts` (leaf mutex).
    tail: Mutex<Option<ArmedTail>>,
    /// Set once under `IoRing.cq` when this timeout finishes (expiry, count,
    /// cancel, or teardown) to prevent double CQE delivery.
    done: AtomicBool,
    /// Real `HRTIMER_HARD` timer (dropped after `cancel_sync()` in thread ctx).
    timer: HrTimer,
}

crate::adapter!(pub TimeoutAdapter, TimeoutArm, link);

// SAFETY: `ring_ptr` points to the owning `IoRing`, which is `Send + Sync` and
// cannot be freed while any `TimeoutArm` or its `HrTimer` callback is active
// (`IoRing::teardown` drains `cq.timeouts` and `cq.reap_timeouts` and waits out
// every `HrTimer` via `cancel_sync()` in both `IoUringFileOps::release` and
// `IoRing::drop`).
unsafe impl Send for TimeoutArm {}
// SAFETY: see `Send` impl above; mutable fields are atomic or guarded by
// `IoRing.cq` / `HrBase.q`.
unsafe impl Sync for TimeoutArm {}

impl TimeoutArm {
    fn new(
        ring: &Arc<IoRing>,
        owner_tctx: Weak<Tctx>,
        user_data: u64,
        prep: TimeoutPrep,
        sqe_flags: u8,
        has_tail: bool,
        tracked: bool,
    ) -> KernelResult<Arc<Self>> {
        let arm = try_arc(Self {
            link: Link::new(),
            ring_ptr: Arc::as_ptr(ring),
            owner_tctx,
            user_data,
            has_count: prep.count > 0,
            target_seq: AtomicU64::new(0),
            etime_success: prep.etime_success,
            sqe_flags,
            has_tail,
            tracked,
            tail_continue: AtomicBool::new(false),
            tail: Mutex::new(None),
            done: AtomicBool::new(false),
            timer: HrTimer::new(timeout_fire, HRTIMER_HARD),
        })?;
        arm.timer.set_owner(Arc::as_ptr(&arm));
        Ok(arm)
    }

    /// Pinned reference to the embedded `HrTimer` (pinned inside `Arc<Self>`).
    fn timer_pin(&self) -> Pin<&HrTimer> {
        // SAFETY: `TimeoutArm` lives inside an `Arc` and never moves.
        unsafe { Pin::new_unchecked(&self.timer) }
    }

    #[cfg(test)]
    pub(super) fn timer_pending(&self) -> bool {
        self.timer.pending()
    }

    #[cfg(test)]
    pub(super) fn fire_for_test(&self) {
        let _ = self.timer.try_cancel();
        timeout_fire(&self.timer);
    }
}

/// Return a cloned `Arc<TimeoutArm>` for the front armed timeout (host tests).
#[cfg(test)]
pub(super) fn front_timeout_for_test(ring: &IoRing) -> Option<Arc<TimeoutArm>> {
    let mut cq = ring.cq.lock();
    let arm = cq.timeouts.pop_front()?;
    let ret = arm.clone();
    cq.timeouts.push_front(arm);
    Some(ret)
}

/// `HRTIMER_HARD` expiry callback (runs in timer interrupt with `HrBase.q`
/// already dropped).
fn timeout_fire(t: &HrTimer) {
    // SAFETY: `t.owner()` was set to `Arc::as_ptr(&arm)` in `TimeoutArm::new`,
    // and every teardown/drop path waits out running callbacks via
    // `HrTimer::cancel_sync()` before freeing `TimeoutArm` or its `IoRing`.
    let arm = unsafe { &*t.owner::<TimeoutArm>() };
    if arm.done.load(Ordering::Acquire) {
        return;
    }
    // SAFETY: `IoRing::teardown` cancels and waits out all `TimeoutArm` timers
    // before `IoRing` is deallocated.
    let ring = unsafe { &*arm.ring_ptr };
    let (posted, schedule_tail) = {
        let mut cq = ring.cq.lock();
        if arm.done.swap(true, Ordering::AcqRel) {
            (false, false)
        } else {
            let has_tail = arm.has_tail;
            let ok = arm.etime_success;
            if has_tail {
                let cont = ok || (arm.sqe_flags & IOSQE_IO_HARDLINK != 0);
                arm.tail_continue.store(cont, Ordering::Release);
            }
            // SAFETY: `arm` is linked on `cq.timeouts` until the single winner
            // of `arm.done.swap(true)` under `ring.cq` removes it.
            let owned = unsafe { cq.timeouts.remove(arm) };
            cq.reap_timeouts.push_back(owned);
            // Linux `io_timeout_fn`: expiry always reports `-ETIME`;
            // `IORING_TIMEOUT_ETIME_SUCCESS` only marks it non-failing for
            // link chains and `IOSQE_CQE_SKIP_SUCCESS`.
            if !ok || arm.sqe_flags & IOSQE_CQE_SKIP_SUCCESS == 0 {
                ring.post_cqe_locked(
                    &mut cq,
                    arm.user_data,
                    KernelError::TimerExpired.to_errno_neg(),
                    0,
                    false,
                );
            }
            (true, has_tail)
        }
    };
    if posted {
        ring.cq_wake();
    }
    if schedule_tail {
        ring.schedule_timeout_tail_work();
    }
}

/// The timeout flags, which Linux __io_timeout_prep checks before it
/// reads the timespec
fn check_flags(op_flags: u32) -> KernelResult<()> {
    if op_flags & !TIMEOUT_VALID_FLAGS != 0 {
        return Err(KernelError::InvalidArgument);
    }
    // CLOCK_BOOTTIME and CLOCK_REALTIME are mutually exclusive
    if op_flags & IORING_TIMEOUT_BOOTTIME != 0 && op_flags & IORING_TIMEOUT_REALTIME != 0 {
        return Err(KernelError::InvalidArgument);
    }
    Ok(())
}

/// Validate a `__kernel_timespec` `[tv_sec, tv_nsec]` and compute
/// `(HrClock, deadline_ns)`.
pub fn parse_timespec(sec: i64, nsec: i64, op_flags: u32) -> KernelResult<(HrClock, u64)> {
    check_flags(op_flags)?;
    let ts = LinuxTimespec {
        tv_sec: sec,
        tv_nsec: nsec,
    };
    let (clock, clock_id) = if op_flags & IORING_TIMEOUT_REALTIME != 0 {
        (HrClock::Realtime, ClockId::Realtime)
    } else {
        // Default CLOCK_MONOTONIC (and CLOCK_BOOTTIME, which aliases Monotonic in hk)
        (HrClock::Monotonic, ClockId::Monotonic)
    };
    let deadline = if op_flags & IORING_TIMEOUT_ABS != 0 {
        ts.to_abs_deadline()?
    } else {
        ts.to_rel_deadline(clock_id)?
    };
    Ok((clock, deadline))
}

/// `IORING_OP_TIMEOUT` prep: copy and validate user `__kernel_timespec` at
/// submission time (`IORING_FEAT_SUBMIT_STABLE`).
pub fn prep_timeout(
    _ring: &Arc<IoRing>,
    _s: &Submit,
    sqe: &IoUringSqe,
    _file: Option<&FileRef>,
) -> KernelResult<OpData> {
    if sqe.buf_index != 0 || sqe.len != 1 || sqe.splice_fd_in != 0 {
        return Err(KernelError::InvalidArgument);
    }
    if sqe.flags & IOSQE_FIXED_FILE != 0 {
        return Err(KernelError::InvalidArgument);
    }
    check_flags(sqe.op_flags)?;
    let ts = LinuxTimespec::read_user(UserPtr::new(sqe.addr))?;
    let (clock, deadline) = parse_timespec(ts.tv_sec, ts.tv_nsec, sqe.op_flags)?;
    Ok(OpData::Timeout(TimeoutPrep {
        clock,
        deadline,
        count: sqe.off,
        etime_success: sqe.op_flags & IORING_TIMEOUT_ETIME_SUCCESS != 0,
    }))
}

/// `IORING_OP_TIMEOUT` issue: arm a real [`HrTimer`] (or complete immediately
/// if the deadline has already passed).
pub fn issue_timeout(req: IoReq, flags: IssueFlags, held: Option<&mut Submit>) -> IssueResult {
    let mut empty = Vec::new();
    issue_timeout_with_tail(req, flags, held, &mut empty)
}

/// `IORING_OP_TIMEOUT` issue with an optional reversed linked-chain tail
/// (`tail_rev`). If the timer arms asynchronously, `tail_rev` is transferred
/// onto the [`TimeoutArm`] and dispatched in thread context on expiry/count/cancel.
pub(super) fn issue_timeout_with_tail(
    req: IoReq,
    flags: IssueFlags,
    held: Option<&mut Submit>,
    tail_rev: &mut Vec<IoReq>,
) -> IssueResult {
    let OpData::Timeout(prep) = req.data else {
        return done(Err(KernelError::InvalidArgument));
    };
    if held.is_none() {
        reap_done_timeouts(&req.ring);
    }

    if prep.clock.now() >= prep.deadline {
        // Expiry always reports `-ETIME`; `etime_success` is handled by the
        // caller for `IOSQE_CQE_SKIP_SUCCESS` and `IOSQE_IO_LINK`.
        return IssueResult::Done(KernelError::TimerExpired.to_errno_neg());
    }

    let owner_tctx = match req.tctx() {
        Some(t) => t.clone(),
        None => match tctx() {
            Ok(t) => t,
            Err(e) => return done(Err(e)),
        },
    };
    if let Err(e) = owner_tctx.note_ring(&req.ring) {
        return done(Err(e));
    }

    let has_tail = !tail_rev.is_empty();
    if has_tail && let Err(e) = req.ring.ensure_timeout_tail_work() {
        return done(Err(e));
    }

    let arm = match TimeoutArm::new(
        &req.ring,
        Arc::downgrade(&owner_tctx),
        req.user_data,
        prep,
        req.sqe_flags,
        has_tail,
        chain_holds_ring(tail_rev),
    ) {
        Ok(a) => a,
        Err(e) => return done(Err(e)),
    };

    if has_tail {
        let mut remaining = core::mem::take(tail_rev);
        remaining.reverse();
        match ArmedTail::prepare(remaining) {
            Ok(t) => *arm.tail.lock() = Some(t),
            Err((e, mut back)) => {
                back.reverse();
                *tail_rev = back;
                return done(Err(e));
            }
        }
    }

    let closed = {
        let mut cq = req.ring.cq.lock();
        if req.ring.closed.load(Ordering::Acquire) {
            true
        } else {
            if prep.count > 0 {
                let target_seq = cq.cq_seq.saturating_add(prep.count);
                arm.target_seq.store(target_seq, Ordering::Release);
                // Keep count-based timeouts sorted ascending by `target_seq`
                // at the front of `cq.timeouts`, ahead of timer-only entries
                // (Linux `io_timeout_insert`); ties preserve FIFO order.
                let after: Option<*const TimeoutArm> = cq
                    .timeouts
                    .iter()
                    .take_while(|e| {
                        e.has_count && e.target_seq.load(Ordering::Acquire) <= target_seq
                    })
                    .last()
                    .map(core::ptr::from_ref);
                match after {
                    Some(at) => {
                        // SAFETY: `at` is a live node linked on `cq.timeouts`
                        // under `ring.cq`; `arm` is newly allocated and unlinked.
                        unsafe { cq.timeouts.insert_after(&*at, arm.clone()) };
                    }
                    None => cq.timeouts.push_front(arm.clone()),
                }
            } else {
                cq.timeouts.push_back(arm.clone());
            }
            // Start under `ring.cq` so `timeout_fire` can never acquire `ring.cq`
            // before `arm` is linked on `cq.timeouts` (order: `IoRing.cq` -> `HrBase.q`).
            arm.timer_pin().start(prep.deadline, prep.clock);
            false
        }
    };
    if closed {
        if let Some(tail) = arm.tail.lock().take() {
            tail.restore(tail_rev, flags.contains(IssueFlags::WORKER));
        }
        return done(Err(KernelError::Canceled));
    }

    IssueResult::Queued
}

/// `IORING_OP_TIMEOUT_REMOVE` prep.
pub fn prep_timeout_remove(
    _ring: &Arc<IoRing>,
    _s: &Submit,
    sqe: &IoUringSqe,
    _file: Option<&FileRef>,
) -> KernelResult<OpData> {
    if sqe.buf_index != 0 || sqe.splice_fd_in != 0 || sqe.op_flags != 0 {
        return Err(KernelError::InvalidArgument);
    }
    Ok(OpData::TimeoutRemove {
        target_user_data: sqe.addr,
    })
}

/// `IORING_OP_TIMEOUT_REMOVE` issue: cancel the first armed [`TimeoutArm`]
/// matching `target_user_data`, posting `-ECANCELED` for it and returning `0`
/// (or `-ENOENT` if none matched).
pub fn issue_timeout_remove(
    req: IoReq,
    _flags: IssueFlags,
    _held: Option<&mut Submit>,
) -> IssueResult {
    let OpData::TimeoutRemove { target_user_data } = req.data else {
        return done(Err(KernelError::InvalidArgument));
    };
    let n = cancel_timeouts(&req.ring, target_user_data, false);
    if n == 0 {
        done(Err(KernelError::NotFound))
    } else {
        IssueResult::Done(0)
    }
}

/// Complete any count-based [`TimeoutArm`]s whose `target_seq` has been reached
/// by `cq.cq_seq`. Called under `IoRing.cq` lock after a non-timeout CQE is
/// posted. Because count-based timeouts are sorted ascending at the front of
/// `cq.timeouts` ahead of timer-only entries (Linux `io_flush_timeouts`), this
/// stops at the first unreached or non-count entry in O(1) when none fire.
/// Returns `true` if any completed timeout has a linked chain tail awaiting
/// dispatch via `IoRing::schedule_timeout_tail_work`.
pub(super) fn flush_count_timeouts_locked(ring: &IoRing, cq: &mut Cq) -> bool {
    let seq = cq.cq_seq;
    let mut any_tail = false;
    while let Some(front) = cq.timeouts.front() {
        if !front.has_count || seq < front.target_seq.load(Ordering::Acquire) {
            break;
        }
        let Some(arm) = cq.timeouts.pop_front() else {
            break;
        };
        let was_done = arm.done.swap(true, Ordering::AcqRel);
        debug_assert!(!was_done, "timeout linked on cq.timeouts already done");
        let (ud, sqe_flags) = if !was_done {
            let _ = arm.timer.try_cancel();
            if arm.has_tail {
                arm.tail_continue.store(true, Ordering::Release);
                any_tail = true;
            }
            (Some(arm.user_data), arm.sqe_flags)
        } else {
            (None, 0)
        };
        // Always defer `Arc<TimeoutArm>` drop to `reap_timeouts` so we never
        // drop a `TimeoutArm` under `IoRing.cq` `IrqSpinlock`.
        cq.reap_timeouts.push_back(arm);
        if let Some(ud) = ud
            && sqe_flags & IOSQE_CQE_SKIP_SUCCESS == 0
        {
            ring.post_cqe_locked(cq, ud, 0, 0, false);
        }
    }
    any_tail
}

/// Shared cancellation core for [`cancel_timeouts`] and
/// [`cancel_tctx_timeouts`]: unlinks matching armed timeouts in place under
/// `IoRing.cq` (preserving sorted order without rebuilding the list), posts
/// `-ECANCELED`, wakes CQ waiters, and synchronously cancels their `HrTimer`s
/// + dispatches any linked tail strictly outside `IoRing.cq`.
fn cancel_timeouts_matching(
    ring: &IoRing,
    mut pred: impl FnMut(&TimeoutArm, i32) -> bool,
    respect_hardlink: bool,
) -> i32 {
    reap_done_timeouts(ring);
    let mut cancelled = 0i32;
    let mut removed = ArcList::<TimeoutAdapter>::new();
    {
        let mut cq = ring.cq.lock();
        let mut matched = 0i32;
        cq.timeouts.move_if(&mut removed, |arm| {
            if pred(arm, matched) {
                matched += 1;
                true
            } else {
                false
            }
        });
        for arm in removed.iter() {
            if !arm.done.swap(true, Ordering::AcqRel) {
                let _ = arm.timer.try_cancel();
                if arm.has_tail {
                    let cont = respect_hardlink && (arm.sqe_flags & IOSQE_IO_HARDLINK != 0);
                    arm.tail_continue.store(cont, Ordering::Release);
                }
                ring.post_cqe_locked(
                    &mut cq,
                    arm.user_data,
                    KernelError::Canceled.to_errno_neg(),
                    0,
                    false,
                );
                cancelled += 1;
            }
        }
    }
    if cancelled > 0 {
        ring.cq_wake();
    }
    while let Some(arm) = removed.pop_front() {
        arm.timer.cancel_sync();
        if let Some(tail) = arm.tail.lock().take() {
            let cont = respect_hardlink && arm.tail_continue.load(Ordering::Acquire);
            tail.dispatch(cont);
        }
        drop(arm);
    }
    cancelled
}

/// Cancel one (`all == false`) or all (`all == true`) armed [`TimeoutArm`]s on
/// `ring` whose `user_data == target`, posting `-ECANCELED` for each one
/// cancelled and cancelling their `HrTimer`s cleanly outside `IoRing.cq`.
pub fn cancel_timeouts(ring: &IoRing, target: u64, all: bool) -> i32 {
    cancel_timeouts_matching(
        ring,
        |arm, cancelled| arm.user_data == target && (all || cancelled == 0),
        true,
    )
}

/// Cancel every armed [`TimeoutArm`] on `ring` submitted by `owner` (called on
/// task exit/exec via `Tctx::cancel`).
pub fn cancel_tctx_timeouts(ring: &IoRing, owner: &Tctx, all: bool) {
    let _ = cancel_timeouts_matching(
        ring,
        |arm, _| {
            arm.owner_tctx.strong_count() > 0
                && core::ptr::eq(arm.owner_tctx.as_ptr(), owner)
                && (all || arm.tracked)
        },
        false,
    );
}

/// Reap completed/expired [`TimeoutArm`]s in thread context (running
/// `cancel_sync()` and dispatching any linked chain tail outside `IoRing.cq`
/// before dropping).
pub fn reap_done_timeouts(ring: &IoRing) {
    let mut dead = {
        let mut cq = ring.cq.lock();
        if cq.reap_timeouts.is_empty() {
            return;
        }
        core::mem::take(&mut cq.reap_timeouts)
    };
    while let Some(arm) = dead.pop_front() {
        arm.timer.cancel_sync();
        if let Some(tail) = arm.tail.lock().take() {
            tail.dispatch(arm.tail_continue.load(Ordering::Acquire));
        }
        drop(arm);
    }
}

/// Cancel and wait out EVERY armed and completed [`TimeoutArm`] on `ring`
/// during close / drop so no `HrTimer` callback can ever fire after teardown.
pub fn teardown_timeouts(ring: &IoRing) {
    let mut dead = ArcList::<TimeoutAdapter>::new();
    {
        let mut cq = ring.cq.lock();
        while let Some(arm) = cq.timeouts.pop_front() {
            arm.done.store(true, Ordering::Release);
            let _ = arm.timer.try_cancel();
            dead.push_back(arm);
        }
        while let Some(arm) = cq.reap_timeouts.pop_front() {
            dead.push_back(arm);
        }
    }
    while let Some(arm) = dead.pop_front() {
        arm.timer.cancel_sync();
        drop(arm.tail.lock().take());
        drop(arm);
    }
}
