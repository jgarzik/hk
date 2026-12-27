//! `IORING_OP_TIMEOUT` / `IORING_OP_TIMEOUT_REMOVE` backed by real [`HrTimer`]
//! timers (Linux `io_uring/timeout.c`), built on the shared
//! [`super::armed::ArmedReq`] core.
//!
//! ## Locking (`doc/LOCKING.md` 3.11)
//!
//! - Armed timeout [`ArmedReq`]s live on an intrusive `ArcList<ArmedAdapter>`
//!   inside `IoRing.cq` (`IrqSpinlock<Cq>`).
//! - Arming allocates `Arc<ArmedReq>` before taking `IoRing.cq`, then pushes
//!   onto `cq.timeouts` and starts the `HRTIMER_HARD` [`HrTimer`] under
//!   `IoRing.cq` (lock order: `IoRing.cq` → `HrBase.q`, leaf).
//! - Expiry (`timeout_fire`) runs in hardirq with `HrBase.q` ALREADY dropped
//!   (`time/hrtimer.rs`): it acquires `IoRing.cq`, arbitrates via
//!   `p.done.swap(true, AcqRel)`, moves the `Arc<ArmedReq>` to
//!   `cq.reap_timeouts` (ZERO allocation, ZERO `Arc` drop in hardirq), always
//!   posts `-ETIME` (unless `IORING_TIMEOUT_ETIME_SUCCESS` +
//!   `IOSQE_CQE_SKIP_SUCCESS`), drops `IoRing.cq`, wakes CQ waiters
//!   (`cq_wake`), and if a linked chain tail is attached, schedules
//!   `IoRing.timeout_tail_work` on `SYSTEM_WQ` (strictly outside `IoRing.cq`).
//! - Count-based early completion runs inside `IoRing::post_cqe` under the same
//!   `IoRing.cq` hold: when `cq.cq_seq` reaches `p.target_seq`, it moves `arm`
//!   to `cq.reap_timeouts`, calls non-blocking `p.timer.try_cancel()`, and
//!   posts `0` without advancing `cq_seq`.
//! - Cancellation (`TIMEOUT_REMOVE`, `ASYNC_CANCEL`), `reap_done_timeouts`, and
//!   ring `teardown` pop completed/cancelled `ArmedReq`s under `IoRing.cq`,
//!   drop `IoRing.cq`, and call `p.timer.cancel_sync()` in thread context
//!   before dropping the `Arc<ArmedReq>` — guaranteeing no timer callback can
//!   ever run during or after `IoRing` deallocation and never calls
//!   `cancel_sync()` from its own callback.

use alloc::sync::{Arc, Weak};
use core::pin::Pin;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use super::abi::*;
use super::armed::{ArmedAdapter, ArmedKind, ArmedReq};
use super::req::{
    ArmedTail, IoReq, IssueFlags, IssueResult, OpData, TimeoutPrep, chain_holds_ring, done,
};
use super::tctx::{Tctx, tctx};
use super::{Cq, IoRing, Submit};
use crate::fs::FileRef;
use crate::time::ClockId;
use crate::time::hrtimer::{HRTIMER_HARD, HrClock, HrTimer};
use crate::time::uapi::LinuxTimespec;
use crate::uaccess::UserPtr;
use crate::util::error::{KernelError, KernelResult};
use crate::util::list::ArcList;

/// Valid `IORING_OP_TIMEOUT` flags supported by hk.
const TIMEOUT_VALID_FLAGS: u32 = IORING_TIMEOUT_ABS
    | IORING_TIMEOUT_BOOTTIME
    | IORING_TIMEOUT_REALTIME
    | IORING_TIMEOUT_ETIME_SUCCESS;

/// Timeout-specific payload embedded in [`ArmedReq`] (`ArmedKind::Timeout`).
pub(super) struct TimeoutPayload {
    /// Non-zero if completion-count early trigger is active (`sqe.off > 0`).
    has_count: bool,
    /// Target `Cq.cq_seq` at which count-based completion fires (set under
    /// `IoRing.cq` when armed).
    target_seq: AtomicU64,
    /// Expiry does not break an `IOSQE_IO_LINK` chain and counts as success
    /// for `IOSQE_CQE_SKIP_SUCCESS` (CQE still reports `-ETIME`).
    etime_success: bool,
    /// True if a linked chain tail was attached when armed (immutable).
    has_tail: bool,
    /// Whether the linked tail should continue (`true`) or cancel (`false`),
    /// stored under `IoRing.cq` before moving to `cq.reap_timeouts`.
    tail_continue: AtomicBool,
    /// Set once under `IoRing.cq` when this timeout finishes (expiry, count,
    /// cancel, or teardown) to prevent double CQE delivery.
    done: AtomicBool,
    /// Real `HRTIMER_HARD` timer (dropped after `cancel_sync()` in thread ctx).
    timer: HrTimer,
}

impl TimeoutPayload {
    fn new_armed(
        req: &IoReq,
        owner_tctx: Weak<Tctx>,
        prep: TimeoutPrep,
        has_tail: bool,
        tracked: bool,
    ) -> KernelResult<Arc<ArmedReq>> {
        let payload = Self {
            has_count: prep.count > 0,
            target_seq: AtomicU64::new(0),
            etime_success: prep.etime_success,
            has_tail,
            tail_continue: AtomicBool::new(false),
            done: AtomicBool::new(false),
            timer: HrTimer::new(timeout_fire, HRTIMER_HARD),
        };
        let arm = ArmedReq::new(req, owner_tctx, tracked, ArmedKind::Timeout(payload))?;
        arm.timeout_payload().timer.set_owner(Arc::as_ptr(&arm));
        Ok(arm)
    }
}

/// Pinned reference to the embedded `HrTimer` (pinned inside `Arc<ArmedReq>`).
fn timer_pin(arm: &ArmedReq) -> Pin<&HrTimer> {
    // SAFETY: `ArmedReq` lives inside an `Arc` and never moves.
    unsafe { Pin::new_unchecked(&arm.timeout_payload().timer) }
}

#[cfg(test)]
pub(super) fn timer_pending(arm: &ArmedReq) -> bool {
    arm.timeout_payload().timer.pending()
}

#[cfg(test)]
pub(super) fn fire_for_test(arm: &ArmedReq) {
    let t = &arm.timeout_payload().timer;
    let _ = t.try_cancel();
    timeout_fire(t);
}

/// Return a cloned `Arc<ArmedReq>` for the front armed timeout (host tests).
#[cfg(test)]
pub(super) fn front_timeout_for_test(ring: &IoRing) -> Option<Arc<ArmedReq>> {
    let mut cq = ring.cq.lock();
    let arm = cq.timeouts.pop_front()?;
    let ret = arm.clone();
    cq.timeouts.push_front(arm);
    Some(ret)
}

/// `HRTIMER_HARD` expiry callback (runs in timer interrupt with `HrBase.q`
/// already dropped).
fn timeout_fire(t: &HrTimer) {
    // SAFETY: `t.owner()` was set to `Arc::as_ptr(&arm)` in
    // `TimeoutPayload::new_armed`, and every teardown/drop path waits out
    // running callbacks via `HrTimer::cancel_sync()` before freeing `ArmedReq`
    // or its `IoRing`.
    let arm = unsafe { &*t.owner::<ArmedReq>() };
    let p = arm.timeout_payload();
    if p.done.load(Ordering::Acquire) {
        return;
    }
    // SAFETY: `IoRing::teardown` cancels and waits out all timeout `HrTimer`s
    // before `IoRing` is deallocated.
    let ring = unsafe { arm.ring_unchecked() };
    let (posted, schedule_tail) = {
        let mut cq = ring.cq.lock();
        if p.done.swap(true, Ordering::AcqRel) {
            (false, false)
        } else {
            let has_tail = p.has_tail;
            let ok = p.etime_success;
            if has_tail {
                let cont = ok || arm.is_hardlink();
                p.tail_continue.store(cont, Ordering::Release);
            }
            // SAFETY: `arm` is linked on `cq.timeouts` until the single winner
            // of `p.done.swap(true)` under `ring.cq` removes it.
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
pub fn issue_timeout(req: Arc<IoReq>, flags: IssueFlags, held: Option<&mut Submit>) -> IssueResult {
    let mut empty = None;
    issue_timeout_with_tail(req, flags, held, &mut empty)
}

/// `IORING_OP_TIMEOUT` issue with an optional linked-chain tail (`tail`). If
/// the timer arms asynchronously, `tail` is transferred onto the
/// [`TimeoutArm`] and dispatched in thread context on expiry/count/cancel.
pub(super) fn issue_timeout_with_tail(
    req: Arc<IoReq>,
    flags: IssueFlags,
    held: Option<&mut Submit>,
    tail: &mut Option<Arc<IoReq>>,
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

    let has_tail = tail.is_some();
    if has_tail && let Err(e) = req.ring.ensure_timeout_tail_work() {
        return done(Err(e));
    }

    let arm = match TimeoutPayload::new_armed(
        &req,
        Arc::downgrade(&owner_tctx),
        prep,
        has_tail,
        chain_holds_ring(tail.as_deref()),
    ) {
        Ok(a) => a,
        Err(e) => return done(Err(e)),
    };

    if let Some(remaining) = tail.take() {
        match ArmedTail::prepare(remaining) {
            Ok(t) => arm.attach_tail(t),
            Err((e, back)) => {
                *tail = Some(back);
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
                arm.timeout_payload()
                    .target_seq
                    .store(target_seq, Ordering::Release);
                // Keep count-based timeouts sorted ascending by `target_seq`
                // at the front of `cq.timeouts`, ahead of timer-only entries
                // (Linux `io_timeout_insert`); ties preserve FIFO order.
                let after: Option<*const ArmedReq> = cq
                    .timeouts
                    .iter()
                    .take_while(|e| {
                        let ep = e.timeout_payload();
                        ep.has_count && ep.target_seq.load(Ordering::Acquire) <= target_seq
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
            timer_pin(&arm).start(prep.deadline, prep.clock);
            false
        }
    };
    if closed {
        if let Some(t) = arm.take_tail() {
            t.restore(tail, flags.contains(IssueFlags::WORKER));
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
    req: Arc<IoReq>,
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

/// Complete any count-based timeout [`ArmedReq`]s whose `target_seq` has been
/// reached by `cq.cq_seq`. Called under `IoRing.cq` lock after a non-timeout
/// CQE is posted. Because count-based timeouts are sorted ascending at the
/// front of `cq.timeouts` ahead of timer-only entries (Linux
/// `io_flush_timeouts`), this stops at the first unreached or non-count entry
/// in O(1) when none fire. Returns `true` if any completed timeout has a
/// linked chain tail awaiting dispatch via `IoRing::schedule_timeout_tail_work`.
pub(super) fn flush_count_timeouts_locked(ring: &IoRing, cq: &mut Cq) -> bool {
    let seq = cq.cq_seq;
    let mut any_tail = false;
    while let Some(front) = cq.timeouts.front() {
        let fp = front.timeout_payload();
        if !fp.has_count || seq < fp.target_seq.load(Ordering::Acquire) {
            break;
        }
        let Some(arm) = cq.timeouts.pop_front() else {
            break;
        };
        let p = arm.timeout_payload();
        let was_done = p.done.swap(true, Ordering::AcqRel);
        debug_assert!(!was_done, "timeout linked on cq.timeouts already done");
        let (ud, sqe_flags) = if !was_done {
            let _ = p.timer.try_cancel();
            if p.has_tail {
                p.tail_continue.store(true, Ordering::Release);
                any_tail = true;
            }
            (Some(arm.user_data), arm.sqe_flags)
        } else {
            (None, 0)
        };
        // Always defer `Arc<ArmedReq>` drop to `reap_timeouts` so we never
        // drop a timeout `ArmedReq` under `IoRing.cq` `IrqSpinlock`.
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
    mut pred: impl FnMut(&ArmedReq, i32) -> bool,
    respect_hardlink: bool,
) -> i32 {
    reap_done_timeouts(ring);
    let mut cancelled = 0i32;
    let mut removed = ArcList::<ArmedAdapter>::new();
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
            let p = arm.timeout_payload();
            if !p.done.swap(true, Ordering::AcqRel) {
                let _ = p.timer.try_cancel();
                if p.has_tail {
                    let cont = respect_hardlink && arm.is_hardlink();
                    p.tail_continue.store(cont, Ordering::Release);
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
        let p = arm.timeout_payload();
        p.timer.cancel_sync();
        arm.dispatch_tail(respect_hardlink && p.tail_continue.load(Ordering::Acquire));
        drop(arm);
    }
    cancelled
}

/// Cancel one (`all == false`) or all (`all == true`) armed timeout
/// [`ArmedReq`]s on `ring` whose `user_data == target`, posting `-ECANCELED`
/// for each one cancelled and cancelling their `HrTimer`s cleanly outside
/// `IoRing.cq`.
pub fn cancel_timeouts(ring: &IoRing, target: u64, all: bool) -> i32 {
    cancel_timeouts_matching(
        ring,
        |arm, cancelled| arm.matches_user_data(target) && (all || cancelled == 0),
        true,
    )
}

/// Cancel every armed timeout [`ArmedReq`] on `ring` submitted by `owner`
/// (called on task exit/exec via `Tctx::cancel`).
pub fn cancel_tctx_timeouts(ring: &IoRing, owner: &Tctx, all: bool) {
    let _ = cancel_timeouts_matching(ring, |arm, _| arm.matches_tctx(owner, all), false);
}

/// Reap completed/expired timeout [`ArmedReq`]s in thread context (running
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
        let p = arm.timeout_payload();
        p.timer.cancel_sync();
        arm.dispatch_tail(p.tail_continue.load(Ordering::Acquire));
        drop(arm);
    }
}

/// Cancel and wait out EVERY armed and completed timeout [`ArmedReq`] on `ring`
/// during close / drop so no `HrTimer` callback can ever fire after teardown.
pub fn teardown_timeouts(ring: &IoRing) {
    let mut dead = ArcList::<ArmedAdapter>::new();
    {
        let mut cq = ring.cq.lock();
        while let Some(arm) = cq.timeouts.pop_front() {
            let p = arm.timeout_payload();
            p.done.store(true, Ordering::Release);
            let _ = p.timer.try_cancel();
            dead.push_back(arm);
        }
        while let Some(arm) = cq.reap_timeouts.pop_front() {
            dead.push_back(arm);
        }
    }
    while let Some(arm) = dead.pop_front() {
        arm.timeout_payload().timer.cancel_sync();
        arm.drop_tail();
        drop(arm);
    }
}
