//! Priority-inheriting real-time mutex (`RtMutex`, Linux `kernel/locking/rtmutex.c`).
//!
//! Used by PI futexes (`FUTEX_LOCK_PI`, `FUTEX_LOCK_PI2`, `FUTEX_TRYLOCK_PI`,
//! `FUTEX_UNLOCK_PI`) to prevent unbounded priority inversion:
//!
//! - Waiters on an `RtMutex` are ordered by ascending effective Linux priority
//!   (lower number = higher priority; FIFO among equal priorities).
//! - The top waiter of each `RtMutex` owned by task `O` is linked onto
//!   `O.pi_lock`'s `pi_waiters` list (also sorted ascending by priority).
//! - `O`'s effective priority is `min(O.normal_prio, top(O.pi_waiters))`,
//!   applied via `sched::rt_mutex_setprio_locked`.
//! - When a task boosts or de-boosts an owner `O` that is itself blocked on
//!   another `RtMutex`, [`adjust_prio_chain`] walks the blocking chain
//!   transitively to propagate the priority change and detect lock cycles
//!   (`KernelError::Deadlock`, `-EDEADLK`).
//!
//! ## Lock ordering (doc/LOCKING.md 1.4, 3.1)
//!
//! ```text
//! futex hb.lock (Spinlock)
//!   -> RtMutex.wait_lock (IrqSpinlock)
//!     -> Task.pi_lock (IrqSpinlock, at most one task at a time)
//!       -> per-CPU rq lock (IrqSpinlock)
//! ```
//!
//! Never hold two `RtMutex.wait_lock`s or two `Task.pi_lock`s simultaneously.
//! Each hop of [`adjust_prio_chain`] drops `task.pi_lock` before acquiring the
//! next `RtMutex.wait_lock`, then re-validates membership under both locks.

use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};

use crate::sync::{IrqSpinlock, IrqSpinlockGuard};
use crate::task::Task;
use crate::task::sched::SleepState;
use crate::task::sched::entity::NO_PI_BOOST;
use crate::task::tasklist::TaskRef;
use crate::time::hrtimer::{HrClock, WakeReason, sleep_until_woken};
use crate::util::error::{KernelError, KernelResult};
use crate::util::kalloc::try_arc;
use crate::util::list::{Link, List, PtrList};

/// Defense-in-depth cap on transitive PI chain length (Linux `MAX_LOCK_DEPTH`
/// / `RT_MUTEX_MAX_CHAIN_DEPTH`).
const MAX_PI_CHAIN_DEPTH: usize = 1024;

/// Per-task PI state protected by `Task::pi_lock` (Linux `task_struct::pi_waiters`
/// and `task_struct::pi_blocked_on`).
pub struct TaskPiState {
    /// Waiter node for the `RtMutex` this task is currently blocked on, if any.
    pi_blocked_on: Option<Arc<RtMutexWaiter>>,
    /// Top waiters of all `RtMutex`es currently owned by this task, ordered
    /// ascending by waiter `prio` (front = highest-priority booster).
    pi_waiters: List<PiWaiterAdapter>,
    /// Contended PI futex states currently owned by this task (Linux
    /// `task_struct::pi_state_list`), drained by `futex::exit_pi_state_list`.
    pub(crate) pi_state_list:
        PtrList<crate::task::futex::PiOwnerAdapter, Arc<crate::task::futex::FutexPiState>>,
    /// Set by `futex::exit_pi_state_list` once `pi_state_list` is drained so
    /// concurrent PI contenders cannot attach a new `FutexPiState` to a task
    /// whose PI exit already finished.
    pub(crate) exited: bool,
}

// SAFETY: `TaskPiState` is exclusively accessed while holding `Task::pi_lock`.
unsafe impl Send for TaskPiState {}

impl TaskPiState {
    /// Create empty per-task PI state (const for static boot task init).
    pub const fn new() -> Self {
        Self {
            pi_blocked_on: None,
            pi_waiters: List::new(),
            pi_state_list: PtrList::new(),
            exited: false,
        }
    }

    /// Top priority among all waiters boosting this task, or [`NO_PI_BOOST`].
    pub(crate) fn top_prio(&self) -> u8 {
        self.pi_waiters.front().map_or(NO_PI_BOOST, |p| {
            // SAFETY: `p` is a live waiter linked on `self.pi_waiters` under
            // the owning task's `pi_lock`.
            unsafe { &*p }.prio.load(Ordering::Acquire)
        })
    }

    /// True if this task is currently blocked waiting on an `RtMutex`.
    pub(crate) fn is_blocked(&self) -> bool {
        self.pi_blocked_on.is_some()
    }
}

/// Waiter node representing a task waiting on an [`RtMutex`].
///
/// Allocated as `Arc<RtMutexWaiter>` before acquiring any spinlock so list
/// insertions under `wait_lock` / `pi_lock` never allocate.
pub struct RtMutexWaiter {
    /// Intrusive link in `RtMutex.waiters` (protected by `RtMutex.wait_lock`).
    lock_link: Link,
    /// Intrusive link in `owner.pi_waiters` when this waiter is the lock's top
    /// waiter (protected by `RtMutex.wait_lock` + `owner.pi_lock`).
    pi_link: Link,
    /// Waiting task.
    task: TaskRef,
    /// Target mutex (set once before linking on `lock.waiters`).
    lock: spin::Once<Arc<RtMutex>>,
    /// Effective Linux priority snapshot (lower = higher priority).
    prio: AtomicU8,
    /// True while linked in `lock.waiters`.
    on_lock: AtomicBool,
    /// True while linked in `owner.pi_waiters`.
    on_pi: AtomicBool,
}

// SAFETY: `lock_link` is guarded by `lock.wait_lock`, `pi_link` by
// `lock.wait_lock -> owner.pi_lock`, and all other fields are immutable or atomic.
unsafe impl Sync for RtMutexWaiter {}
// SAFETY: all fields are `Send` or lock-protected as above.
unsafe impl Send for RtMutexWaiter {}

crate::adapter!(LockWaiterAdapter, RtMutexWaiter, lock_link);
crate::adapter!(PiWaiterAdapter, RtMutexWaiter, pi_link);

impl RtMutexWaiter {
    /// Allocate a new unlinked, unbound waiter for `task` outside spinlocks;
    /// bound to an `RtMutex` inside [`RtMutex::enqueue_locked`].
    pub fn try_new_unbound(task: TaskRef) -> KernelResult<Arc<Self>> {
        let prio = task.se.eff_prio();
        try_arc(Self {
            lock_link: Link::new(),
            pi_link: Link::new(),
            task,
            lock: spin::Once::new(),
            prio: AtomicU8::new(prio),
            on_lock: AtomicBool::new(false),
            on_pi: AtomicBool::new(false),
        })
    }

    /// Allocate a new unlinked waiter already bound to `lock`.
    #[cfg(test)]
    pub fn try_new(lock: Arc<RtMutex>, task: TaskRef) -> KernelResult<Arc<Self>> {
        let w = Self::try_new_unbound(task)?;
        w.lock.call_once(|| lock);
        Ok(w)
    }

    /// True if this waiter is still queued on its mutex (not yet granted).
    #[inline]
    pub fn is_queued(&self) -> bool {
        self.on_lock.load(Ordering::Acquire)
    }
}

/// Priority-inheriting mutex core (Linux `struct rt_mutex_base`).
pub struct RtMutex {
    wait_lock: IrqSpinlock<RtMutexInner>,
}

struct RtMutexInner {
    owner: Option<TaskRef>,
    waiters: List<LockWaiterAdapter>,
}

/// Result of [`RtMutex::try_lock_or_enqueue`].
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnqueueResult {
    /// Lock was free and immediately acquired by the caller.
    Acquired,
    /// Lock is contended; waiter is queued and PI chain has been boosted.
    Queued,
}

/// Result of [`RtMutex::unlock_to_next`].
pub enum UnlockResult {
    /// Lock had no waiters and is now unowned.
    Unlocked,
    /// Ownership was handed directly to `new_owner`; caller must wake it
    /// outside `wait_lock` (and any futex bucket lock).
    HandedTo {
        new_owner: TaskRef,
        has_more_waiters: bool,
    },
    /// Caller was not the current owner (returns `EPERM` to PI futex unlock).
    NotOwner,
}

impl RtMutex {
    /// Allocate a new `RtMutex` already owned by `owner` (Linux
    /// `rt_mutex_init_proxy_locked`, used when creating `FutexPiState` for a
    /// previously uncontended userspace PI futex).
    pub fn try_new_proxy_locked(owner: TaskRef) -> KernelResult<Arc<Self>> {
        try_arc(Self {
            wait_lock: IrqSpinlock::new(RtMutexInner {
                owner: Some(owner),
                waiters: List::new(),
            }),
        })
    }

    /// Current owner of the mutex, if any.
    pub fn owner(&self) -> Option<TaskRef> {
        self.wait_lock.lock().owner.clone()
    }

    /// True if at least one waiter is queued on this mutex.
    pub fn has_waiters(&self) -> bool {
        !self.wait_lock.lock().waiters.is_empty()
    }

    /// Stage 1 of contended acquire (may be called under futex `hb.lock`):
    /// binds `waiter` to `self`, enqueues it in priority order, updates the
    /// immediate owner's `pi_waiters` and priority, and records the waiter
    /// the owner is blocked on (if any) under `wait_lock -> owner.pi_lock` to
    /// pass to [`Self::finish_enqueue_chain`] after dropping `hb.lock`.
    pub fn enqueue_locked(
        self: &Arc<Self>,
        waiter: &Arc<RtMutexWaiter>,
    ) -> KernelResult<Option<(TaskRef, Arc<RtMutexWaiter>)>> {
        let mut lg = self.wait_lock.lock();
        if let Some(owner) = &lg.owner
            && Arc::ptr_eq(owner, &waiter.task)
        {
            return Err(KernelError::Deadlock);
        }
        waiter.lock.call_once(|| self.clone());

        // Snapshot effective priority and publish pi_blocked_on under
        // `waiter.task.pi_lock` (STRICT ORDER: wait_lock -> task.pi_lock).
        let prio = {
            let mut my_pi = waiter.task.pi_lock.lock();
            let prio = waiter.task.se.eff_prio();
            waiter.prio.store(prio, Ordering::Release);
            my_pi.pi_blocked_on = Some(waiter.clone());
            prio
        };

        let old_top = lg.waiters.front();
        // SAFETY: `waiter` is unlinked and stays alive on the caller's stack
        // and in `my_pi.pi_blocked_on` until unlinked.
        unsafe { insert_lock_waiter(&mut lg.waiters, &raw const **waiter, prio) };
        waiter.on_lock.store(true, Ordering::Release);
        let new_top = lg.waiters.front();

        let owner = lg.owner.clone();
        let chain_start = if let Some(owner) = &owner {
            let mut owner_pi = owner.pi_lock.lock();
            if new_top == Some(&raw const **waiter) {
                if let Some(old_ptr) = old_top {
                    // SAFETY: `old_ptr` is linked in `lg.waiters`, so live.
                    let old_w = unsafe { &*old_ptr };
                    if old_w.on_pi.swap(false, Ordering::AcqRel) {
                        // SAFETY: `old_ptr` was linked in `owner_pi.pi_waiters`.
                        unsafe { owner_pi.pi_waiters.remove(old_ptr) };
                    }
                }
                // SAFETY: `waiter` is live and not yet on any `pi_waiters`.
                unsafe { insert_pi_waiter(&mut owner_pi.pi_waiters, &raw const **waiter, prio) };
                waiter.on_pi.store(true, Ordering::Release);
                adjust_prio_locked(owner, &mut owner_pi);
            }
            owner_pi
                .pi_blocked_on
                .clone()
                .map(|next_waiter| (owner.clone(), next_waiter))
        } else {
            None
        };
        Ok(chain_start)
    }

    /// Stage 2 of contended acquire (MUST be called with NO `hb.lock`, NO
    /// `wait_lock`, and NO `pi_lock` held): walks the transitive PI chain
    /// starting at `(owner, expected_waiter)` and checks for cycles when
    /// `detect_deadlock` is true.
    pub fn finish_enqueue_chain(
        self: &Arc<Self>,
        owner: TaskRef,
        expected_waiter: Arc<RtMutexWaiter>,
        waiter: &Arc<RtMutexWaiter>,
        detect_deadlock: bool,
    ) -> KernelResult<()> {
        adjust_prio_chain(
            owner,
            Some(expected_waiter),
            Some(self),
            Some(waiter),
            detect_deadlock,
        )
    }

    /// Propagate a de-boost transitively after removing a top waiter (MUST be
    /// called with NO `hb.lock`, NO `wait_lock`, and NO `pi_lock` held).
    pub fn finish_deboost_chain(owner: TaskRef, expected_waiter: Arc<RtMutexWaiter>) {
        let _ = adjust_prio_chain(owner, Some(expected_waiter), None, None, false);
    }

    /// Acquire immediately if unowned, else enqueue `waiter` in priority order,
    /// boost the owner (and transitively the entire PI blocking chain), and
    /// optionally detect lock cycles (`KernelError::Deadlock`).
    #[cfg(test)]
    pub fn try_lock_or_enqueue(
        self: &Arc<Self>,
        waiter: &Arc<RtMutexWaiter>,
        detect_deadlock: bool,
    ) -> KernelResult<EnqueueResult> {
        {
            let mut lg = self.wait_lock.lock();
            if lg.owner.is_none() && lg.waiters.is_empty() {
                lg.owner = Some(waiter.task.clone());
                return Ok(EnqueueResult::Acquired);
            }
        }
        let chain = self.enqueue_locked(waiter)?;
        if let Some((owner, next_lock)) = chain
            && let Err(e) = self.finish_enqueue_chain(owner, next_lock, waiter, detect_deadlock)
        {
            let _ = self.remove_waiter(waiter);
            return Err(e);
        }
        Ok(EnqueueResult::Queued)
    }

    /// Sleep until ownership is handed to `waiter`, `deadline_ns` expires, or
    /// a signal arrives. Caller must then check/remove `waiter` via
    /// [`Self::remove_waiter_locked`] (under `hb.lock` for PI futexes).
    pub fn sleep_waiter(
        waiter: &Arc<RtMutexWaiter>,
        deadline_ns: Option<u64>,
        realtime: bool,
        state: SleepState,
    ) -> WakeReason {
        sleep_until_woken(
            || !waiter.is_queued(),
            deadline_ns,
            HrClock::from_realtime(realtime),
            state,
        )
    }

    /// Remove `waiter` under `wait_lock` (safe to call while holding futex
    /// `hb.lock`). Returns `None` if ownership was already handed to `waiter`,
    /// or `Some(chain_to_deboost)` if `waiter` was removed (caller must pass
    /// any `Some((owner, expected_waiter))` to [`Self::finish_deboost_chain`]
    /// after dropping `hb.lock`).
    pub fn remove_waiter_locked(
        &self,
        waiter: &Arc<RtMutexWaiter>,
    ) -> Option<Option<(TaskRef, Arc<RtMutexWaiter>)>> {
        let mut lg = self.wait_lock.lock();
        if !waiter.on_lock.swap(false, Ordering::AcqRel) {
            return None;
        }
        let was_top = lg.waiters.front() == Some(&raw const **waiter);
        // SAFETY: `waiter` was linked on `lg.waiters` (`on_lock` was true).
        unsafe { lg.waiters.remove(&raw const **waiter) };

        {
            let mut my_pi = waiter.task.pi_lock.lock();
            if my_pi
                .pi_blocked_on
                .as_ref()
                .is_some_and(|b| Arc::ptr_eq(b, waiter))
            {
                my_pi.pi_blocked_on = None;
            }
        }

        let owner = lg.owner.clone();
        let to_walk = if was_top && let Some(owner) = &owner {
            let mut owner_pi = owner.pi_lock.lock();
            if waiter.on_pi.swap(false, Ordering::AcqRel) {
                // SAFETY: `waiter` was linked on `owner_pi.pi_waiters`.
                unsafe { owner_pi.pi_waiters.remove(&raw const **waiter) };
            }
            if let Some(next_ptr) = lg.waiters.front() {
                // SAFETY: `next_ptr` is linked on `lg.waiters`, so live.
                let next_w = unsafe { &*next_ptr };
                let next_prio = next_w.prio.load(Ordering::Acquire);
                // SAFETY: `next_ptr` is live and not yet on `pi_waiters`.
                unsafe { insert_pi_waiter(&mut owner_pi.pi_waiters, next_ptr, next_prio) };
                next_w.on_pi.store(true, Ordering::Release);
            }
            adjust_prio_locked(owner, &mut owner_pi);
            owner_pi
                .pi_blocked_on
                .clone()
                .map(|next_waiter| (owner.clone(), next_waiter))
        } else {
            None
        };
        Some(to_walk)
    }

    /// Remove `waiter` and run the transitive de-boost walk (convenience for
    /// standalone `RtMutex` tests without `hb.lock`).
    #[cfg(test)]
    pub fn remove_waiter(&self, waiter: &Arc<RtMutexWaiter>) -> bool {
        let Some(chain) = self.remove_waiter_locked(waiter) else {
            return false;
        };
        if let Some((owner, expected_waiter)) = chain {
            Self::finish_deboost_chain(owner, expected_waiter);
        }
        true
    }

    /// Atomically commit a caller callback (e.g. non-sleeping `cmpxchg` on a
    /// userspace PI futex word) and hand off ownership while holding
    /// `self.wait_lock` continuously, so no concurrent PI chain walk can
    /// reorder `waiters` between choosing the top waiter and transferring
    /// ownership (Linux `wake_futex_pi`).
    ///
    /// If `commit` returns `Err(e)`, ownership is left untouched.
    pub fn unlock_with<E>(
        &self,
        expected_owner: &Task,
        commit: impl FnOnce(Option<(&Task, bool)>) -> Result<(), E>,
    ) -> Result<UnlockResult, E> {
        let mut lg = self.wait_lock.lock();
        let Some(cur_owner) = lg.owner.as_ref() else {
            return Ok(UnlockResult::NotOwner);
        };
        if !core::ptr::eq(&raw const **cur_owner, expected_owner) {
            return Ok(UnlockResult::NotOwner);
        }
        let next = lg.waiters.front().map(|p| {
            // SAFETY: `p` is linked on `lg.waiters` under `wait_lock`.
            let top = unsafe { &*p };
            (&*top.task, lg.waiters.len() > 1)
        });
        commit(next)?;
        Ok(Self::hand_off_locked(&mut lg))
    }

    /// Release ownership held by `expected_owner`, handing the lock directly to
    /// the highest-priority waiter (if any) and updating both old and new
    /// owners' priorities.
    pub fn unlock_to_next(&self, expected_owner: &Task) -> UnlockResult {
        let mut lg = self.wait_lock.lock();
        let Some(cur_owner) = lg.owner.as_ref() else {
            return UnlockResult::NotOwner;
        };
        if !core::ptr::eq(&raw const **cur_owner, expected_owner) {
            return UnlockResult::NotOwner;
        }
        Self::hand_off_locked(&mut lg)
    }

    /// Force release by an exiting owner (used by `exit_pi_state_list`): hands
    /// off to the highest-priority waiter (if any) or clears the owner.
    pub fn unlock_on_exit(&self, exiting_owner: &Task) -> UnlockResult {
        self.unlock_to_next(exiting_owner)
    }

    /// Core handoff under `wait_lock`: pops the top waiter, de-boosts old owner,
    /// transfers ownership to the top waiter, and transfers the next waiter (if
    /// any) onto the new owner's `pi_waiters`.
    fn hand_off_locked(lg: &mut RtMutexInner) -> UnlockResult {
        let old_owner = lg.owner.take().expect("hand_off_locked: no owner");
        let Some(top_ptr) = lg.waiters.front() else {
            return UnlockResult::Unlocked;
        };

        // SAFETY: `top_ptr` is the front waiter on `lg.waiters`, so live.
        let top = unsafe { &*top_ptr };
        let new_owner = top.task.clone();

        // Remove `top` from `lg.waiters` and de-boost `old_owner`.
        // SAFETY: `top_ptr` is linked on `lg.waiters`.
        unsafe { lg.waiters.remove(top_ptr) };
        {
            let mut old_pi = old_owner.pi_lock.lock();
            if top.on_pi.swap(false, Ordering::AcqRel) {
                // SAFETY: `top_ptr` was linked on `old_pi.pi_waiters`.
                unsafe { old_pi.pi_waiters.remove(top_ptr) };
            }
            adjust_prio_locked(&old_owner, &mut old_pi);
        }

        // Assign `new_owner` and inherit any remaining waiters' top priority.
        lg.owner = Some(new_owner.clone());
        let has_more_waiters = !lg.waiters.is_empty();
        {
            let mut new_pi = new_owner.pi_lock.lock();
            if new_pi
                .pi_blocked_on
                .as_ref()
                .is_some_and(|b| core::ptr::eq(&raw const **b, top_ptr))
            {
                new_pi.pi_blocked_on = None;
            }
            if let Some(next_ptr) = lg.waiters.front() {
                // SAFETY: `next_ptr` is linked on `lg.waiters`, so live.
                let next_w = unsafe { &*next_ptr };
                let next_prio = next_w.prio.load(Ordering::Acquire);
                // SAFETY: `next_ptr` is live and not yet on `new_pi.pi_waiters`.
                unsafe { insert_pi_waiter(&mut new_pi.pi_waiters, next_ptr, next_prio) };
                next_w.on_pi.store(true, Ordering::Release);
            }
            adjust_prio_locked(&new_owner, &mut new_pi);
        }

        // Last touch of `top`: clearing `on_lock` with Release lets the woken
        // waiter observe ownership even if it finishes `sleep_until_woken`
        // before returning from `remove_waiter`.
        top.on_lock.store(false, Ordering::Release);
        UnlockResult::HandedTo {
            new_owner,
            has_more_waiters,
        }
    }
}

/// Recompute `task`'s effective priority from its `pi_waiters` under
/// `task.pi_lock` and notify the scheduler.
fn adjust_prio_locked(task: &Task, pi: &mut IrqSpinlockGuard<'_, TaskPiState>) {
    let top_prio = pi.top_prio();
    crate::task::sched::rt_mutex_setprio_locked(task, pi, top_prio);
}

/// Insert `item` into `list` sorted ascending by waiter `prio` (FIFO within
/// equal priorities).
///
/// # Safety
/// `item` is live, unlinked from `LockWaiterAdapter`, and stays live until
/// removed.
unsafe fn insert_lock_waiter(
    list: &mut List<LockWaiterAdapter>,
    item: *const RtMutexWaiter,
    prio: u8,
) {
    let mut after: Option<*const RtMutexWaiter> = None;
    let mut cur = list.front();
    while let Some(p) = cur {
        // SAFETY: `p` is a live waiter linked on `list`.
        let w = unsafe { &*p };
        if w.prio.load(Ordering::Relaxed) > prio {
            break;
        }
        after = Some(p);
        // SAFETY: `p` is linked on `list`.
        cur = unsafe { list.next(p) };
    }
    // SAFETY: `item` is live and unlinked; `after` (if Some) is on `list`.
    unsafe {
        match after {
            Some(prev) => list.insert_after(prev, item),
            None => list.push_front(item),
        }
    }
}

/// Insert `item` into `pi_waiters` sorted ascending by waiter `prio`.
///
/// # Safety
/// `item` is live, unlinked from `PiWaiterAdapter`, and stays live until
/// removed.
unsafe fn insert_pi_waiter(list: &mut List<PiWaiterAdapter>, item: *const RtMutexWaiter, prio: u8) {
    let mut after: Option<*const RtMutexWaiter> = None;
    let mut cur = list.front();
    while let Some(p) = cur {
        // SAFETY: `p` is a live waiter linked on `list`.
        let w = unsafe { &*p };
        if w.prio.load(Ordering::Relaxed) > prio {
            break;
        }
        after = Some(p);
        // SAFETY: `p` is linked on `list`.
        cur = unsafe { list.next(p) };
    }
    // SAFETY: `item` is live and unlinked; `after` (if Some) is on `list`.
    unsafe {
        match after {
            Some(prev) => list.insert_after(prev, item),
            None => list.push_front(item),
        }
    }
}

/// Propagate a priority change on `task` (e.g. from `setpriority` or
/// `sched_setscheduler`) through any `RtMutex` chain it is currently blocked
/// on (Linux `rt_mutex_adjust_pi`). Caller must hold NO `RtMutex.wait_lock`,
/// `Task.pi_lock`, or run-queue lock (may hold `TASKLIST` read lock or RCU
/// read lock, as in `sys_setpriority`).
pub fn rt_mutex_adjust_pi(task: &Task) {
    let blocked = task.pi_lock.lock().pi_blocked_on.clone();
    if let Some(waiter) = blocked {
        let task_ref = crate::task::tasklist::task_ref(task);
        let _ = adjust_prio_chain(task_ref, Some(waiter), None, None, false);
    }
}

/// Transitive priority inheritance chain walk (Linux `rt_mutex_adjust_prio_chain`).
///
/// Starts at `(task, expected_waiter)` with NO `RtMutex.wait_lock` and NO
/// `Task.pi_lock` held. Verifies `pi_blocked_on == expected_waiter` by waiter
/// identity at every hop so a concurrent unlock, re-queue on `orig_lock`, or
/// re-block on the same lock with a fresh waiter terminates cleanly rather
/// than reporting a false deadlock. Follows `task -> pi_blocked_on -> lock ->
/// owner -> ...`, re-sorting each waiter in its lock and updating the next
/// owner's `pi_waiters` + scheduler priority.
fn adjust_prio_chain(
    mut task: TaskRef,
    mut expected_waiter: Option<Arc<RtMutexWaiter>>,
    orig_lock: Option<&Arc<RtMutex>>,
    orig_waiter: Option<&Arc<RtMutexWaiter>>,
    detect_deadlock: bool,
) -> KernelResult<()> {
    for _ in 0..MAX_PI_CHAIN_DEPTH {
        // Step 1: inspect `task.pi_blocked_on` under `task.pi_lock`, then drop
        // `task.pi_lock` BEFORE acquiring `lock.wait_lock` (lock ordering).
        let (waiter, lock) = {
            let pi = task.pi_lock.lock();
            let Some(waiter) = pi.pi_blocked_on.clone() else {
                return Ok(());
            };
            // If `task` is no longer blocked on the exact waiter observed under
            // the previous `wait_lock`, the causal chain broke: stop cleanly.
            if let Some(ref exp) = expected_waiter
                && !Arc::ptr_eq(&waiter, exp)
            {
                return Ok(());
            }
            let Some(lock) = waiter.lock.get().cloned() else {
                return Ok(());
            };
            if let Some(ow) = orig_waiter
                && Arc::ptr_eq(&waiter, ow)
            {
                return Err(KernelError::Deadlock);
            }
            if detect_deadlock
                && let Some(ol) = orig_lock
                && Arc::ptr_eq(&lock, ol)
            {
                return Err(KernelError::Deadlock);
            }
            let cur_prio = task.se.eff_prio();
            if !detect_deadlock && waiter.prio.load(Ordering::Acquire) == cur_prio {
                return Ok(());
            }
            (waiter, lock)
        };

        // Step 2: lock `lock.wait_lock`, then re-validate under `task.pi_lock`
        // (STRICT ORDER: wait_lock -> task.pi_lock).
        let next_hop = {
            let mut lg = lock.wait_lock.lock();
            let new_prio = {
                let pi = task.pi_lock.lock();
                let still_same = pi
                    .pi_blocked_on
                    .as_ref()
                    .is_some_and(|b| Arc::ptr_eq(b, &waiter))
                    && waiter.on_lock.load(Ordering::Acquire);
                if !still_same {
                    return Ok(());
                }
                task.se.eff_prio()
            };

            let next_owner = lg.owner.clone();
            if detect_deadlock
                && let Some(ow) = orig_waiter
                && next_owner
                    .as_ref()
                    .is_some_and(|o| Arc::ptr_eq(o, &ow.task))
                && ow.on_lock.load(Ordering::Acquire)
            {
                return Err(KernelError::Deadlock);
            }

            let old_prio = waiter.prio.load(Ordering::Acquire);
            let prio_changed = old_prio != new_prio;
            if prio_changed {
                let old_top = lg.waiters.front();
                // SAFETY: `waiter` is verified linked on `lg.waiters`.
                unsafe { lg.waiters.remove(&raw const *waiter) };
                waiter.prio.store(new_prio, Ordering::Release);
                // SAFETY: `waiter` is live and just unlinked above.
                unsafe { insert_lock_waiter(&mut lg.waiters, &raw const *waiter, new_prio) };
                let new_top = lg.waiters.front();

                if let Some(owner) = &next_owner {
                    let mut owner_pi = owner.pi_lock.lock();
                    if old_top != new_top {
                        if let Some(old_ptr) = old_top {
                            // SAFETY: `old_ptr` is linked on `lg.waiters`.
                            let old_w = unsafe { &*old_ptr };
                            if old_w.on_pi.swap(false, Ordering::AcqRel) {
                                // SAFETY: `old_ptr` was on `owner_pi.pi_waiters`.
                                unsafe { owner_pi.pi_waiters.remove(old_ptr) };
                            }
                        }
                        if let Some(new_ptr) = new_top {
                            // SAFETY: `new_ptr` is linked on `lg.waiters`.
                            let new_w = unsafe { &*new_ptr };
                            let np = new_w.prio.load(Ordering::Acquire);
                            // SAFETY: `new_ptr` is live and not on `pi_waiters`.
                            unsafe { insert_pi_waiter(&mut owner_pi.pi_waiters, new_ptr, np) };
                            new_w.on_pi.store(true, Ordering::Release);
                        }
                    } else if new_top == Some(&raw const *waiter)
                        && waiter.on_pi.load(Ordering::Acquire)
                    {
                        // Still the top waiter, but its priority changed:
                        // reposition in `owner_pi.pi_waiters`.
                        // SAFETY: `waiter` is linked on `owner_pi.pi_waiters`.
                        unsafe { owner_pi.pi_waiters.remove(&raw const *waiter) };
                        // SAFETY: `waiter` is live and just unlinked above.
                        unsafe {
                            insert_pi_waiter(&mut owner_pi.pi_waiters, &raw const *waiter, new_prio)
                        };
                    }
                    adjust_prio_locked(owner, &mut owner_pi);
                    owner_pi
                        .pi_blocked_on
                        .clone()
                        .map(|next_w| (owner.clone(), next_w))
                } else {
                    None
                }
            } else if !detect_deadlock {
                return Ok(());
            } else if let Some(owner) = &next_owner {
                let owner_pi = owner.pi_lock.lock();
                owner_pi
                    .pi_blocked_on
                    .clone()
                    .map(|next_w| (owner.clone(), next_w))
            } else {
                None
            }
        };

        let Some((next, next_w)) = next_hop else {
            return Ok(());
        };
        task = next;
        expected_waiter = Some(next_w);
    }
    Err(KernelError::Deadlock)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::task::sched::entity::{Class, SCHED_FIFO, SCHED_NORMAL};
    use crate::task::{Cred, TaskAlloc, TaskInit, TaskInner, TaskKind};
    use crate::util::cpumask::CpuSet;

    fn make_task(tid: u64, class: Class, static_prio: u8, rt_prio: u8) -> TaskRef {
        let t = Task::alloc(TaskInit {
            tid,
            pid: tid,
            thread_pid: None,
            kind: TaskKind::UserProcess,
            kstack_top: 0,
            cpu: 0,
            cpus: CpuSet::all(),
            cred: Arc::new(Cred::root()),
            mm: None,
            alloc: TaskAlloc::named(b"rtm-test"),
            sig: crate::signal::TaskSignalState::new(),
            inner: TaskInner::new(0),
        })
        .expect("Task::alloc");
        let policy = match class {
            Class::Rt => SCHED_FIFO,
            _ => SCHED_NORMAL,
        };
        t.se.set_params(class, policy, static_prio, rt_prio);
        t
    }

    #[test]
    fn rt_mutex_direct_boost_and_deboost() {
        // Low-priority fair task (nice +10 -> prio 130) owns lock.
        let low = make_task(1001, Class::Fair, 130, 0);
        // High-priority RT task (SCHED_FIFO 49 -> prio 50) contends.
        let high = make_task(1002, Class::Rt, 120, 49);

        let lock = RtMutex::try_new_proxy_locked(low.clone()).unwrap();
        assert_eq!(low.se.eff_prio(), 130);
        assert_eq!(low.se.eff_class(), Class::Fair);

        let w = RtMutexWaiter::try_new(lock.clone(), high.clone()).unwrap();
        assert!(matches!(
            lock.try_lock_or_enqueue(&w, true),
            Ok(EnqueueResult::Queued)
        ));

        // Low task is boosted to RT priority 49 (prio 50) while normal_prio stays 130.
        assert_eq!(low.se.eff_prio(), 50);
        assert_eq!(low.se.normal_prio(), 130);
        assert_eq!(low.se.eff_class(), Class::Rt);
        assert_eq!(low.se.eff_rt_priority(), 49);

        // Unlock hands ownership to `high` and de-boosts `low` back to 130.
        match lock.unlock_to_next(&low) {
            UnlockResult::HandedTo {
                new_owner,
                has_more_waiters,
            } => {
                assert!(Arc::ptr_eq(&new_owner, &high));
                assert!(!has_more_waiters);
            }
            _ => panic!("expected HandedTo"),
        }
        assert_eq!(low.se.eff_prio(), 130);
        assert_eq!(low.se.eff_class(), Class::Fair);
        assert!(!w.is_queued());
        assert!(matches!(lock.unlock_to_next(&high), UnlockResult::Unlocked));
    }

    #[test]
    fn rt_mutex_transitive_three_hop_boost_and_deboost() {
        let t1 = make_task(2001, Class::Fair, 130, 0); // owns L1
        let t2 = make_task(2002, Class::Fair, 120, 0); // owns L2, waits on L1
        let t3 = make_task(2003, Class::Rt, 120, 59); // prio 40, waits on L2

        let l1 = RtMutex::try_new_proxy_locked(t1.clone()).unwrap();
        let l2 = RtMutex::try_new_proxy_locked(t2.clone()).unwrap();

        let w2 = RtMutexWaiter::try_new(l1.clone(), t2.clone()).unwrap();
        assert!(matches!(
            l1.try_lock_or_enqueue(&w2, true),
            Ok(EnqueueResult::Queued)
        ));
        assert_eq!(t1.se.eff_prio(), 120);

        let w3 = RtMutexWaiter::try_new(l2.clone(), t3.clone()).unwrap();
        assert!(matches!(
            l2.try_lock_or_enqueue(&w3, true),
            Ok(EnqueueResult::Queued)
        ));
        // Both T2 and T1 are transitively boosted to prio 40 (RT 59).
        assert_eq!(t2.se.eff_prio(), 40);
        assert_eq!(t1.se.eff_prio(), 40);
        assert_eq!(t1.se.eff_class(), Class::Rt);

        // Removing T3 (e.g. timeout/signal) de-boosts T2 to 120 and T1 back to 120.
        assert!(l2.remove_waiter(&w3));
        assert_eq!(t2.se.eff_prio(), 120);
        assert_eq!(t1.se.eff_prio(), 120);
        assert_eq!(t1.se.eff_class(), Class::Fair);

        // Removing T2 de-boosts T1 all the way back to 130.
        assert!(l1.remove_waiter(&w2));
        assert_eq!(t1.se.eff_prio(), 130);
    }

    #[test]
    fn rt_mutex_deadlock_detection_direct_and_transitive() {
        let t1 = make_task(3001, Class::Fair, 120, 0);
        let t2 = make_task(3002, Class::Fair, 120, 0);
        let l1 = RtMutex::try_new_proxy_locked(t1.clone()).unwrap();
        let l2 = RtMutex::try_new_proxy_locked(t2.clone()).unwrap();

        // Direct self-deadlock: T1 already owns L1.
        let w_self = RtMutexWaiter::try_new(l1.clone(), t1.clone()).unwrap();
        assert_eq!(
            l1.try_lock_or_enqueue(&w_self, true),
            Err(KernelError::Deadlock)
        );
        assert!(!l1.has_waiters());

        // Transitive 2-hop cycle: T1 blocks on L2 (owned by T2); T2 attempts L1 (owned by T1).
        let w1 = RtMutexWaiter::try_new(l2.clone(), t1.clone()).unwrap();
        assert!(matches!(
            l2.try_lock_or_enqueue(&w1, true),
            Ok(EnqueueResult::Queued)
        ));

        let w2 = RtMutexWaiter::try_new(l1.clone(), t2.clone()).unwrap();
        assert_eq!(
            l1.try_lock_or_enqueue(&w2, true),
            Err(KernelError::Deadlock)
        );
        assert!(!l1.has_waiters());
        assert!(!w2.is_queued());

        // Clean up.
        assert!(l2.remove_waiter(&w1));
    }

    #[test]
    fn rt_mutex_handoff_order_and_remaining_waiter_inheritance() {
        let owner = make_task(4001, Class::Fair, 120, 0);
        let w_low = make_task(4002, Class::Fair, 110, 0);
        let w_high = make_task(4003, Class::Rt, 120, 49); // prio 50
        let w_mid = make_task(4004, Class::Rt, 120, 19); // prio 80

        let lock = RtMutex::try_new_proxy_locked(owner.clone()).unwrap();
        let n_low = RtMutexWaiter::try_new(lock.clone(), w_low.clone()).unwrap();
        let n_high = RtMutexWaiter::try_new(lock.clone(), w_high.clone()).unwrap();
        let n_mid = RtMutexWaiter::try_new(lock.clone(), w_mid.clone()).unwrap();

        assert!(matches!(
            lock.try_lock_or_enqueue(&n_low, true),
            Ok(EnqueueResult::Queued)
        ));
        assert_eq!(owner.se.eff_prio(), 110);
        assert!(matches!(
            lock.try_lock_or_enqueue(&n_high, true),
            Ok(EnqueueResult::Queued)
        ));
        assert_eq!(owner.se.eff_prio(), 50);
        assert!(matches!(
            lock.try_lock_or_enqueue(&n_mid, true),
            Ok(EnqueueResult::Queued)
        ));
        assert_eq!(owner.se.eff_prio(), 50);

        // First unlock hands to w_high (50), which inherits w_mid (80) in pi_waiters.
        match lock.unlock_to_next(&owner) {
            UnlockResult::HandedTo {
                new_owner,
                has_more_waiters,
            } => {
                assert!(Arc::ptr_eq(&new_owner, &w_high));
                assert!(has_more_waiters);
            }
            _ => panic!("expected HandedTo w_high"),
        }
        assert_eq!(owner.se.eff_prio(), 120);
        assert_eq!(w_high.se.eff_prio(), 50);

        // Second unlock hands to w_mid (80).
        match lock.unlock_to_next(&w_high) {
            UnlockResult::HandedTo {
                new_owner,
                has_more_waiters,
            } => {
                assert!(Arc::ptr_eq(&new_owner, &w_mid));
                assert!(has_more_waiters);
            }
            _ => panic!("expected HandedTo w_mid"),
        }

        // Third unlock hands to w_low (110), no more waiters.
        match lock.unlock_to_next(&w_mid) {
            UnlockResult::HandedTo {
                new_owner,
                has_more_waiters,
            } => {
                assert!(Arc::ptr_eq(&new_owner, &w_low));
                assert!(!has_more_waiters);
            }
            _ => panic!("expected HandedTo w_low"),
        }
        assert!(matches!(
            lock.unlock_to_next(&w_low),
            UnlockResult::Unlocked
        ));
    }

    #[test]
    fn rt_mutex_moved_owner_no_false_deadlock() {
        // A owns L and blocks on M (held by B); C enqueues on L and records
        // chain start `(A, wa_on_m)`. Before C runs `finish_enqueue_chain`, A
        // leaves M, unlocks L (handing to B), and re-queues on L. Waiter
        // identity validation (`wa_on_l != wa_on_m`) must end the walk cleanly
        // instead of returning a false EDEADLK.
        let a = make_task(41, Class::Fair, 120, 0);
        let b = make_task(42, Class::Fair, 120, 0);
        let c = make_task(43, Class::Fair, 110, 0);

        let l = RtMutex::try_new_proxy_locked(a.clone()).unwrap();
        let m = RtMutex::try_new_proxy_locked(b.clone()).unwrap();

        let wa_on_m = RtMutexWaiter::try_new_unbound(a.clone()).unwrap();
        assert!(matches!(
            m.try_lock_or_enqueue(&wa_on_m, true),
            Ok(EnqueueResult::Queued)
        ));

        let wc_on_l = RtMutexWaiter::try_new_unbound(c.clone()).unwrap();
        let chain = l.enqueue_locked(&wc_on_l).unwrap();
        let (owner, exp_waiter) = chain.expect("A is blocked on M");
        assert!(Arc::ptr_eq(&owner, &a));
        assert!(Arc::ptr_eq(&exp_waiter, &wa_on_m));

        // A leaves M, unlocks L (handing to B), and re-queues on L.
        assert!(m.remove_waiter(&wa_on_m));
        let wb_on_l = RtMutexWaiter::try_new_unbound(b.clone()).unwrap();
        b.se.set_params(Class::Rt, SCHED_FIFO, 120, 50);
        let _ = l.enqueue_locked(&wb_on_l).unwrap();
        let _ = l.unlock_to_next(&a);
        let wa_on_l = RtMutexWaiter::try_new_unbound(a.clone()).unwrap();
        let _ = l.enqueue_locked(&wa_on_l).unwrap();

        // A is now blocked on a different waiter (`wa_on_l`): must NOT return Deadlock.
        assert_eq!(
            l.finish_enqueue_chain(owner, exp_waiter, &wc_on_l, true),
            Ok(())
        );

        assert!(l.remove_waiter(&wa_on_l));
        assert!(l.remove_waiter(&wc_on_l));
        assert!(matches!(l.unlock_to_next(&b), UnlockResult::Unlocked));
        assert!(matches!(m.unlock_to_next(&b), UnlockResult::Unlocked));
    }

    #[test]
    fn rt_mutex_adjust_pi_propagates_waiter_priority_change() {
        // Raising/lowering a blocked waiter's priority via `rt_mutex_adjust_pi`
        // must propagate immediately to the lock owner's effective priority.
        let owner = make_task(51, Class::Fair, 130, 0);
        let waiter = make_task(52, Class::Fair, 120, 0);
        let lock = RtMutex::try_new_proxy_locked(owner.clone()).unwrap();

        let w = RtMutexWaiter::try_new_unbound(waiter.clone()).unwrap();
        assert!(matches!(
            lock.try_lock_or_enqueue(&w, true),
            Ok(EnqueueResult::Queued)
        ));
        assert_eq!(owner.se.eff_prio(), 120);

        // Raise blocked waiter to SCHED_FIFO 50 (Linux prio 49) -> owner must boost to 49.
        waiter.se.set_params(Class::Rt, SCHED_FIFO, 120, 50);
        rt_mutex_adjust_pi(&waiter);
        assert_eq!(owner.se.eff_prio(), 49);

        // Lower blocked waiter back to SCHED_NORMAL nice +5 (prio 125) -> owner drops to 125.
        waiter.se.set_params(Class::Fair, SCHED_NORMAL, 125, 0);
        rt_mutex_adjust_pi(&waiter);
        assert_eq!(owner.se.eff_prio(), 125);

        assert!(lock.remove_waiter(&w));
        assert_eq!(owner.se.eff_prio(), 130);
        assert!(matches!(
            lock.unlock_to_next(&owner),
            UnlockResult::Unlocked
        ));
    }

    #[test]
    fn rt_mutex_reblocked_same_lock_no_false_deadlock() {
        // C owns M, A owns L and blocks on M (wa1), D waits on L. C enqueues
        // wc on L and observes `(A, wa1)`. Before C runs `finish_enqueue_chain`,
        // A times out on M, unlocks L to D, and re-blocks on M with fresh wa2.
        // The graph is acyclic (A -> M -> C -> L -> D); waiter identity checks
        // must stop the walk cleanly instead of returning false EDEADLK.
        let a = make_task(61, Class::Fair, 120, 0);
        let c = make_task(62, Class::Fair, 120, 0);
        let d = make_task(63, Class::Rt, 120, 50);

        let l = RtMutex::try_new_proxy_locked(a.clone()).unwrap();
        let m = RtMutex::try_new_proxy_locked(c.clone()).unwrap();

        let wa1 = RtMutexWaiter::try_new_unbound(a.clone()).unwrap();
        assert!(matches!(
            m.try_lock_or_enqueue(&wa1, true),
            Ok(EnqueueResult::Queued)
        ));
        let wd = RtMutexWaiter::try_new_unbound(d.clone()).unwrap();
        assert!(matches!(
            l.try_lock_or_enqueue(&wd, true),
            Ok(EnqueueResult::Queued)
        ));

        let wc = RtMutexWaiter::try_new_unbound(c.clone()).unwrap();
        let (owner, exp_waiter) = l.enqueue_locked(&wc).unwrap().expect("A is blocked on M");
        assert!(Arc::ptr_eq(&owner, &a));
        assert!(Arc::ptr_eq(&exp_waiter, &wa1));

        assert!(m.remove_waiter(&wa1));
        assert!(matches!(
            l.unlock_to_next(&a),
            UnlockResult::HandedTo { .. }
        ));
        let wa2 = RtMutexWaiter::try_new_unbound(a.clone()).unwrap();
        assert!(matches!(
            m.try_lock_or_enqueue(&wa2, true),
            Ok(EnqueueResult::Queued)
        ));

        // Even though A is blocked on M again, `wa2 != wa1`, so no false EDEADLK.
        assert_eq!(l.finish_enqueue_chain(owner, exp_waiter, &wc, true), Ok(()));

        assert!(m.remove_waiter(&wa2));
        assert!(l.remove_waiter(&wc));
        assert!(matches!(l.unlock_to_next(&d), UnlockResult::Unlocked));
        assert!(matches!(m.unlock_to_next(&c), UnlockResult::Unlocked));
    }
}
