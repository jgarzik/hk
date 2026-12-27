//! Shared core for armed asynchronous `io_uring` requests (`POLL_ADD` and
//! `TIMEOUT`).
//!
//! Instead of duplicating request identity, owner tracking, ring inflight
//! accounting, linked-chain tail storage, and CQE helpers across separate
//! `PollArm` and `TimeoutArm` structs, both armed request types share one
//! [`ArmedReq`] wrapper with a single intrusive [`ArmedAdapter`] link and
//! per-opcode [`ArmedKind`] payloads ([`PollPayload`] and [`TimeoutPayload`]).
//!
//! ## Lifetime & Reference Cycles
//!
//! - `ArmedReq` holds only `Weak<IoRing>` (never a strong `Arc<IoRing>`) and
//!   `Weak<Tctx>`, so self-poll and mutual ring-poll cannot form reference
//!   cycles that leak `IoRing` on `close(fd)` or task exit.
//! - `ring_ptr: *const IoRing` is used exclusively by the `HRTIMER_HARD`
//!   callback (`timeout_fire`), where `IoRing::teardown` guarantees every
//!   `Timeout` `ArmedReq` is cancelled and `HrTimer::cancel_sync()`ed before
//!   `IoRing` is deallocated.
//! - `Poll` armed requests count against `IoRing.inflight` while armed (so
//!   `IOSQE_IO_DRAIN` waits for them); `Timeout` armed requests do NOT count
//!   against `IoRing.inflight` (matching Linux and ensuring `timeout_fire`
//!   never calls `inflight_put` / `flush_defer` from hardirq).

use alloc::sync::{Arc, Weak};
use core::sync::atomic::{AtomicBool, Ordering};

use super::IoRing;
use super::abi::IOSQE_IO_HARDLINK;
use super::iowq::Found;
use super::poll::PollPayload;
use super::req::{ArmedTail, IoReq, IssueResult, done};
use super::tctx::Tctx;
use super::timeout::TimeoutPayload;
use crate::sync::Mutex;
use crate::util::error::{KernelError, KernelResult};
use crate::util::kalloc::try_arc;
use crate::util::list::Link;

/// Unified cancellation criteria (Linux `struct io_cancel_data`) shared
/// across `io-wq`, `IoRing.defer`, armed polls, and armed timeouts.
#[derive(Clone, Copy)]
pub(super) enum CancelMatch<'a> {
    /// `IORING_OP_ASYNC_CANCEL` / `POLL_REMOVE` / `TIMEOUT_REMOVE`:
    /// match by `(ring, user_data)`, stopping after the first match unless
    /// `all` is set (`IORING_ASYNC_CANCEL_ALL`), and respecting
    /// `IOSQE_IO_HARDLINK` on cancelled tails.
    UserData {
        ring: &'a IoRing,
        user_data: u64,
        all: bool,
    },
    /// Task exit or exec (`Tctx::cancel`): match every armed/deferred request
    /// owned by `owner` (`all` or `tracked`), never continuing hardlinked
    /// tails.
    Task { owner: &'a Tctx, all: bool },
}

impl CancelMatch<'_> {
    /// True when cancellation stops after cancelling the first matching
    /// request (`UserData { all: false }`). Task-exit / exec scopes always
    /// cancel every matching request.
    #[inline]
    pub(super) fn stop_after_first(&self) -> bool {
        matches!(self, Self::UserData { all: false, .. })
    }

    /// True when cancelling a request with `IOSQE_IO_HARDLINK` should still
    /// dispatch its linked tail.
    #[inline]
    pub(super) fn respect_hardlink(&self) -> bool {
        matches!(self, Self::UserData { .. })
    }

    /// Match a running `io-wq` worker's `(ring, user_data)` pair.
    #[inline]
    pub(super) fn matches_ring_ud(&self, ring: &IoRing, user_data: u64) -> bool {
        match *self {
            Self::UserData {
                ring: target_ring,
                user_data: target_ud,
                ..
            } => core::ptr::eq(target_ring, ring) && target_ud == user_data,
            Self::Task { .. } => false,
        }
    }

    /// Match a queued `IoReq` on `io-wq` or `IoRing.defer`.
    #[inline]
    pub(super) fn matches_req(&self, req: &IoReq) -> bool {
        match *self {
            Self::UserData { .. } => self.matches_ring_ud(&req.ring, req.user_data),
            Self::Task { owner, all } => {
                req.tctx()
                    .is_some_and(|t| core::ptr::eq(Arc::as_ptr(t), owner))
                    && (all || req.holds_ring())
            }
        }
    }

    /// Match an armed poll or timeout [`ArmedReq`].
    #[inline]
    pub(super) fn matches_armed(&self, arm: &ArmedReq) -> bool {
        match *self {
            Self::UserData { user_data, .. } => arm.matches_user_data(user_data),
            Self::Task { owner, all } => arm.matches_tctx(owner, all),
        }
    }
}

bitflags::bitflags! {
    /// Which armed-request classes a cancellation walk targets.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(super) struct CancelTargets: u8 {
        const POLLS    = 1 << 0;
        const TIMEOUTS = 1 << 1;
        const ALL      = Self::POLLS.bits() | Self::TIMEOUTS.bits();
    }
}

/// Unified armed-request cancellation walk (Linux `io_try_cancel` armed
/// half): cancels matching armed polls and/or armed timeouts in one place.
pub(super) fn cancel_armed(ring: &IoRing, m: CancelMatch<'_>, targets: CancelTargets) -> i32 {
    let mut n = 0i32;
    if targets.contains(CancelTargets::POLLS) {
        loop {
            let mut removed = super::poll::take_for_cancel(ring, m);
            if removed.is_empty() {
                break;
            }
            while let Some(arm) = removed.pop_front() {
                if super::poll::finish_cancel(&arm, ring, m.respect_hardlink() && arm.is_hardlink())
                {
                    n += 1;
                }
            }
            if !m.stop_after_first() || n > 0 {
                break;
            }
        }
    }
    if targets.contains(CancelTargets::TIMEOUTS) && (!m.stop_after_first() || n == 0) {
        n += super::timeout::cancel_matching(ring, m);
    }
    n
}

/// Full `IORING_OP_ASYNC_CANCEL` walk (Linux `io_try_cancel`): submitter's
/// `io-wq` first, then armed polls, then armed timeouts.
pub(super) fn try_cancel(
    ring: &IoRing,
    tctx: Option<Arc<Tctx>>,
    user_data: u64,
    all: bool,
) -> IssueResult {
    let m = CancelMatch::UserData {
        ring,
        user_data,
        all,
    };
    let found = tctx.map_or_else(Found::default, |c| c.cancel_work(m));
    if found.ended != 0 && !all {
        return IssueResult::Done(0);
    }
    let n = cancel_armed(ring, m, CancelTargets::ALL);
    if all {
        // Each request found counts, running ones too (Linux __io_async_cancel)
        IssueResult::Done(n + (found.ended + found.running) as i32)
    } else if n != 0 {
        IssueResult::Done(0)
    } else if found.running != 0 {
        done(Err(KernelError::AlreadyInProgress))
    } else {
        done(Err(KernelError::NotFound))
    }
}

/// Cancel a task's armed polls and timeouts on `ring` according to its
/// exit/exec scope (Linux `io_uring_cancel_generic`).
pub(super) fn cancel_tctx_armed(ring: &IoRing, owner: &Tctx, all_polls: bool, all_timeouts: bool) {
    let _ = cancel_armed(
        ring,
        CancelMatch::Task {
            owner,
            all: all_polls,
        },
        CancelTargets::POLLS,
    );
    let _ = cancel_armed(
        ring,
        CancelMatch::Task {
            owner,
            all: all_timeouts,
        },
        CancelTargets::TIMEOUTS,
    );
}

/// Disarm and wait out every armed poll and timeout on `ring` during
/// close / drop.
pub(super) fn teardown_armed(ring: &IoRing) {
    super::poll::teardown_polls(ring);
    super::timeout::teardown_timeouts(ring);
}

/// Opcode-specific payload stored inside an [`ArmedReq`].
pub(super) enum ArmedKind {
    Poll(PollPayload),
    Timeout(TimeoutPayload),
}

/// Shared core for an armed `IORING_OP_POLL_ADD` or `IORING_OP_TIMEOUT`
/// request.
pub(super) struct ArmedReq {
    /// Intrusive link in `IoRing.polls` (`PollHash` bucket list),
    /// `Cq.timeouts`, `Cq.reap_timeouts`, or a detached cancel/reap list.
    link: Link,
    /// Owning `IoRing` (weak to prevent `IoRing <-> ArmedReq` cycles).
    ring: Weak<IoRing>,
    /// Raw pointer to the owning `IoRing` for hardirq `timeout_fire` ONLY.
    ring_ptr: *const IoRing,
    /// Submitter's `Tctx` (weak, for task exit/exec cancellation and
    /// orphan-poll detection).
    owner_tctx: Weak<Tctx>,
    pub(super) user_data: u64,
    pub(super) sqe_flags: u8,
    /// This armed request, or a request in the link chain parked behind it,
    /// holds an `io_uring` file (Linux `io_match_linked` / `REQ_F_INFLIGHT`);
    /// immutable once armed so thread-exit cancellation matches without
    /// locking `self.tail`.
    tracked: bool,
    /// Counted against `IoRing.inflight` while armed (`Poll` only; never set
    /// for `Timeout`).
    counted_ring: AtomicBool,
    /// Optional linked chain tail waiting for this armed request's final
    /// completion (leaf sleeping `Mutex`; always taken and unlocked before
    /// dispatching to `io-wq` or cancelling in thread context).
    tail: Mutex<Option<ArmedTail>>,
    /// Poll or timeout payload.
    pub(super) kind: ArmedKind,
}

crate::adapter!(pub(super) ArmedAdapter, ArmedReq, link);

// SAFETY: `ring_ptr` points to the owning `IoRing`, which is `Send + Sync` and
// is dereferenced only via `ring_unchecked()` inside `timeout_fire`;
// `IoRing::teardown` drains `cq.timeouts` and `cq.reap_timeouts` and waits out
// every `HrTimer` via `cancel_sync()` in both `IoUringFileOps::release` and
// `IoRing::drop` before `IoRing` is deallocated. All other fields are `Send + Sync`.
unsafe impl Send for ArmedReq {}
// SAFETY: see `Send` impl above; mutable state is atomic or guarded by
// `IoRing.polls`, `IoRing.cq`, `PollPayload.{regs, st}`, `HrBase.q`, or `tail`.
unsafe impl Sync for ArmedReq {}

impl ArmedReq {
    /// Allocate a new [`ArmedReq`] carrying the shared request identity from
    /// `req` and the opcode-specific `kind` payload.
    pub(super) fn new(
        req: &IoReq,
        owner_tctx: Weak<Tctx>,
        tracked: bool,
        kind: ArmedKind,
    ) -> KernelResult<Arc<Self>> {
        try_arc(Self {
            link: Link::new(),
            ring: Arc::downgrade(&req.ring),
            ring_ptr: Arc::as_ptr(&req.ring),
            owner_tctx,
            user_data: req.user_data,
            sqe_flags: req.sqe_flags,
            tracked,
            counted_ring: AtomicBool::new(false),
            tail: Mutex::new(None),
            kind,
        })
    }

    /// Upgrade the weak reference to the owning `IoRing`.
    #[inline]
    pub(super) fn ring(&self) -> Option<Arc<IoRing>> {
        self.ring.upgrade()
    }

    /// Borrow the owning `IoRing` from hardirq (`timeout_fire`).
    ///
    /// # Safety
    /// Caller must be executing within a `Timeout` `HrTimer` callback whose
    /// timer is waited out by `IoRing::teardown` via `HrTimer::cancel_sync()`
    /// before `IoRing` is deallocated.
    #[inline]
    pub(super) unsafe fn ring_unchecked(&self) -> &IoRing {
        // SAFETY: guaranteed by caller contract and `IoRing::teardown`.
        unsafe { &*self.ring_ptr }
    }

    /// True if this armed request has `user_data == target`.
    #[inline]
    pub(super) fn matches_user_data(&self, target: u64) -> bool {
        self.user_data == target
    }

    /// True if this armed request belongs to `owner` and matches the task
    /// exit/exec cancellation scope (`all || self.tracked`).
    #[inline]
    pub(super) fn matches_tctx(&self, owner: &Tctx, all: bool) -> bool {
        self.owner_tctx.strong_count() > 0
            && core::ptr::eq(self.owner_tctx.as_ptr(), owner)
            && (all || self.tracked)
    }

    /// True if the submitter task is exiting or already gone (Linux
    /// `io_should_terminate_tw`: `PF_EXITING`).
    #[inline]
    pub(super) fn is_orphan(&self) -> bool {
        self.owner_tctx.upgrade().is_none_or(|t| t.in_cancel())
    }

    /// True if `IOSQE_IO_HARDLINK` was set on the original SQE.
    #[inline]
    pub(super) fn is_hardlink(&self) -> bool {
        self.sqe_flags & IOSQE_IO_HARDLINK != 0
    }

    /// Increment `ring.inflight` once when armed (`Poll` only).
    #[inline]
    pub(super) fn count_ring(&self, ring: &IoRing) {
        if !self.counted_ring.swap(true, Ordering::AcqRel) {
            ring.inflight_get();
        }
    }

    /// Decrement `ring.inflight` at most once (on final completion, cancel, or
    /// teardown — never on non-final multishot CQEs).
    #[inline]
    pub(super) fn release_inflight(&self, ring: &IoRing) {
        if self.counted_ring.swap(false, Ordering::AcqRel) {
            ring.inflight_put();
        }
    }

    /// Attach a prepared linked-chain tail before publishing this armed
    /// request on its ring list.
    #[inline]
    pub(super) fn attach_tail(&self, tail: ArmedTail) {
        *self.tail.lock() = Some(tail);
    }

    /// Take the attached linked-chain tail (if any) without holding `tail`
    /// across dispatch or drop.
    #[inline]
    pub(super) fn take_tail(&self) -> Option<ArmedTail> {
        self.tail.lock().take()
    }

    /// Take and dispatch any attached linked-chain tail strictly outside ring
    /// locks (queues onto `io-wq` if `continue_chain`, else cancels with
    /// `-ECANCELED`).
    #[inline]
    pub(super) fn dispatch_tail(&self, continue_chain: bool) {
        if let Some(tail) = self.take_tail() {
            tail.dispatch(continue_chain);
        }
    }

    /// Take and drop any attached linked-chain tail (used on ring teardown /
    /// orphan ring drop).
    #[inline]
    pub(super) fn drop_tail(&self) {
        drop(self.take_tail());
    }

    /// Post a CQE for `res` respecting `IOSQE_CQE_SKIP_SUCCESS` based on `ok`.
    #[inline]
    pub(super) fn post_cqe(&self, ring: &IoRing, res: i32, ok: bool) {
        IoReq::post_cqe_outcome(ring, self.user_data, self.sqe_flags, res, ok);
    }

    /// Post an `-ECANCELED` CQE for this armed request.
    #[inline]
    pub(super) fn post_cqe_canceled(&self, ring: &IoRing) {
        ring.post_cqe(self.user_data, KernelError::Canceled.to_errno_neg(), 0);
    }

    /// Access the [`PollPayload`] of a poll `ArmedReq`.
    #[inline]
    pub(super) fn poll_payload(&self) -> &PollPayload {
        match &self.kind {
            ArmedKind::Poll(p) => p,
            ArmedKind::Timeout(_) => unreachable!("expected Poll ArmedReq"),
        }
    }

    /// Access the [`TimeoutPayload`] of a timeout `ArmedReq`.
    #[inline]
    pub(super) fn timeout_payload(&self) -> &TimeoutPayload {
        match &self.kind {
            ArmedKind::Timeout(t) => t,
            ArmedKind::Poll(_) => unreachable!("expected Timeout ArmedReq"),
        }
    }

    #[cfg(test)]
    pub(super) fn timer_pending(&self) -> bool {
        super::timeout::timer_pending(self)
    }

    #[cfg(test)]
    pub(super) fn fire_for_test(&self) {
        super::timeout::fire_for_test(self);
    }
}

impl Drop for ArmedReq {
    fn drop(&mut self) {
        if *self.counted_ring.get_mut()
            && let Some(ring) = self.ring.upgrade()
        {
            ring.inflight_put();
        }
    }
}
