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
//!   `cq.reap_timeouts` (ZERO allocation, ZERO `Arc` drop in hardirq), posts
//!   `-ETIME` (or `0` with `IORING_TIMEOUT_ETIME_SUCCESS`), drops `IoRing.cq`,
//!   and wakes CQ waiters (`cq_wake`).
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

use alloc::sync::Arc;
use core::pin::Pin;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use super::abi::*;
use super::req::{IoReq, IssueFlags, IssueResult, OpData, TimeoutPrep, done};
use super::{Cq, IoRing, Submit};
use crate::fs::FileRef;
use crate::time::hrtimer::{HRTIMER_HARD, HrClock, HrTimer};
use crate::uaccess::copy_val_from_user;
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
    pub user_data: u64,
    /// Non-zero if completion-count early trigger is active (`sqe.off > 0`).
    has_count: bool,
    /// Target `Cq.cq_seq` at which count-based completion fires (set under
    /// `IoRing.cq` when armed).
    target_seq: AtomicU64,
    /// Post `0` instead of `-ETIME` on timer expiry.
    etime_success: bool,
    /// Skip CQE on success (`IOSQE_CQE_SKIP_SUCCESS`).
    sqe_flags: u8,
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
        user_data: u64,
        prep: TimeoutPrep,
        sqe_flags: u8,
    ) -> KernelResult<Arc<Self>> {
        let arm = try_arc(Self {
            link: Link::new(),
            ring_ptr: Arc::as_ptr(ring),
            user_data,
            has_count: prep.count > 0,
            target_seq: AtomicU64::new(0),
            etime_success: prep.etime_success,
            sqe_flags,
            done: AtomicBool::new(false),
            timer: HrTimer::new(timeout_fire, HRTIMER_HARD),
        })?;
        arm.timer.set_data(Arc::as_ptr(&arm) as usize);
        Ok(arm)
    }

    /// Pinned reference to the embedded `HrTimer` (pinned inside `Arc<Self>`).
    fn timer_pin(&self) -> Pin<&HrTimer> {
        // SAFETY: `TimeoutArm` lives inside an `Arc` and never moves.
        unsafe { Pin::new_unchecked(&self.timer) }
    }

    /// Expiry result code (`0` with `IORING_TIMEOUT_ETIME_SUCCESS`, else `-ETIME`).
    #[inline]
    fn expiry_res(&self) -> i32 {
        if self.etime_success {
            0
        } else {
            KernelError::TimerExpired.to_errno_neg()
        }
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
    // SAFETY: `t.data()` was set to `Arc::as_ptr(&arm)` in `TimeoutArm::new`,
    // and every teardown/drop path waits out running callbacks via
    // `HrTimer::cancel_sync()` before freeing `TimeoutArm` or its `IoRing`.
    let arm = unsafe { &*(t.data() as *const TimeoutArm) };
    if arm.done.load(Ordering::Acquire) {
        return;
    }
    // SAFETY: `IoRing::teardown` cancels and waits out all `TimeoutArm` timers
    // before `IoRing` is deallocated.
    let ring = unsafe { &*arm.ring_ptr };
    let posted = {
        let mut cq = ring.cq.lock();
        if arm.done.swap(true, Ordering::AcqRel) {
            false
        } else {
            // SAFETY: `arm` is linked on `cq.timeouts` until the single winner
            // of `arm.done.swap(true)` under `ring.cq` removes it.
            let owned = unsafe { cq.timeouts.remove(arm) };
            cq.reap_timeouts.push_back(owned);
            let res = arm.expiry_res();
            if res < 0 || arm.sqe_flags & IOSQE_CQE_SKIP_SUCCESS == 0 {
                ring.post_cqe_locked(&mut cq, arm.user_data, res, 0, false);
            }
            true
        }
    };
    if posted {
        ring.cq_wake();
    }
}

/// Validate a `__kernel_timespec` `[tv_sec, tv_nsec]` and compute
/// `(HrClock, deadline_ns)`.
pub fn parse_timespec(sec: i64, nsec: i64, op_flags: u32) -> KernelResult<(HrClock, u64)> {
    if op_flags & !TIMEOUT_VALID_FLAGS != 0 {
        return Err(KernelError::InvalidArgument);
    }
    // CLOCK_BOOTTIME and CLOCK_REALTIME are mutually exclusive
    if op_flags & IORING_TIMEOUT_BOOTTIME != 0 && op_flags & IORING_TIMEOUT_REALTIME != 0 {
        return Err(KernelError::InvalidArgument);
    }
    if sec < 0 || !(0..1_000_000_000).contains(&nsec) {
        return Err(KernelError::InvalidArgument);
    }
    let ns = (sec as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add(nsec as u64);
    let clock = if op_flags & IORING_TIMEOUT_REALTIME != 0 {
        HrClock::Realtime
    } else {
        // Default CLOCK_MONOTONIC (and CLOCK_BOOTTIME, which aliases Monotonic in hk)
        HrClock::Monotonic
    };
    let deadline = if op_flags & IORING_TIMEOUT_ABS != 0 {
        ns
    } else {
        crate::time::deadline_after(clock.now(), ns)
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
    if sqe.addr == 0 || sqe.buf_index != 0 || sqe.splice_fd_in != 0 {
        return Err(KernelError::InvalidArgument);
    }
    if sqe.flags & IOSQE_FIXED_FILE != 0 {
        return Err(KernelError::InvalidArgument);
    }
    let [sec, nsec] = copy_val_from_user::<[i64; 2]>(sqe.addr)?;
    let (clock, deadline) = parse_timespec(sec, nsec, sqe.op_flags)?;
    Ok(OpData::Timeout(TimeoutPrep {
        clock,
        deadline,
        count: sqe.off,
        etime_success: sqe.op_flags & IORING_TIMEOUT_ETIME_SUCCESS != 0,
    }))
}

/// `IORING_OP_TIMEOUT` issue: arm a real [`HrTimer`] (or complete immediately
/// if the deadline has already passed).
pub fn issue_timeout(req: IoReq, _flags: IssueFlags, _held: Option<&mut Submit>) -> IssueResult {
    let OpData::Timeout(prep) = req.data else {
        return done(Err(KernelError::InvalidArgument));
    };
    reap_done_timeouts(&req.ring);

    if prep.clock.now() >= prep.deadline {
        let res = if prep.etime_success {
            0
        } else {
            KernelError::TimerExpired.to_errno_neg()
        };
        return IssueResult::Done(res);
    }

    let arm = match TimeoutArm::new(&req.ring, req.user_data, prep, req.sqe_flags) {
        Ok(a) => a,
        Err(e) => return done(Err(e)),
    };

    {
        let mut cq = req.ring.cq.lock();
        if prep.count > 0 {
            arm.target_seq
                .store(cq.cq_seq.wrapping_add(prep.count), Ordering::Release);
        }
        cq.timeouts.push_back(arm.clone());
        // Start under `ring.cq` so `timeout_fire` can never acquire `ring.cq`
        // before `arm` is linked on `cq.timeouts` (order: `IoRing.cq` -> `HrBase.q`).
        arm.timer_pin().start(prep.deadline, prep.clock);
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
/// posted.
pub(super) fn flush_count_timeouts_locked(ring: &IoRing, cq: &mut Cq) {
    if cq.timeouts.is_empty() {
        return;
    }
    let seq = cq.cq_seq;
    let mut keep = ArcList::<TimeoutAdapter>::new();
    while let Some(arm) = cq.timeouts.pop_front() {
        let reached =
            arm.has_count && (seq.wrapping_sub(arm.target_seq.load(Ordering::Acquire)) as i64) >= 0;
        if reached && !arm.done.swap(true, Ordering::AcqRel) {
            let _ = arm.timer.try_cancel();
            let ud = arm.user_data;
            let sqe_flags = arm.sqe_flags;
            cq.reap_timeouts.push_back(arm);
            if sqe_flags & IOSQE_CQE_SKIP_SUCCESS == 0 {
                ring.post_cqe_locked(cq, ud, 0, 0, false);
            }
        } else {
            keep.push_back(arm);
        }
    }
    cq.timeouts = keep;
}

/// Cancel one (`all == false`) or all (`all == true`) armed [`TimeoutArm`]s on
/// `ring` whose `user_data == target`, posting `-ECANCELED` for each one
/// cancelled and cancelling their `HrTimer`s cleanly outside `IoRing.cq`.
pub fn cancel_timeouts(ring: &IoRing, target: u64, all: bool) -> i32 {
    reap_done_timeouts(ring);
    let mut cancelled = 0i32;
    let mut removed = ArcList::<TimeoutAdapter>::new();
    {
        let mut cq = ring.cq.lock();
        let mut keep = ArcList::<TimeoutAdapter>::new();
        while let Some(arm) = cq.timeouts.pop_front() {
            if arm.user_data == target && (all || cancelled == 0) {
                if !arm.done.swap(true, Ordering::AcqRel) {
                    let _ = arm.timer.try_cancel();
                    let ud = arm.user_data;
                    removed.push_back(arm);
                    ring.post_cqe_locked(
                        &mut cq,
                        ud,
                        KernelError::Canceled.to_errno_neg(),
                        0,
                        false,
                    );
                    cancelled += 1;
                } else {
                    removed.push_back(arm);
                }
            } else {
                keep.push_back(arm);
            }
        }
        cq.timeouts = keep;
    }
    if cancelled > 0 {
        ring.cq_wake();
    }
    while let Some(arm) = removed.pop_front() {
        arm.timer.cancel_sync();
        drop(arm);
    }
    cancelled
}

/// Reap completed/expired [`TimeoutArm`]s in thread context (running
/// `cancel_sync()` outside `IoRing.cq` before dropping).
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
        drop(arm);
    }
}
