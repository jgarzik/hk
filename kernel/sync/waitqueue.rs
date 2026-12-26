//! Wait queue infrastructure for blocking synchronization
//!
//! Linux-style wait queues (include/linux/wait.h, kernel/sched/wait.c):
//!
//! - A sleeper links a [`WaitEntry`] pinned on its stack into the queue
//!   and sets its sleep state *before* re-checking its condition
//!   (`prepare_to_wait`), then calls `schedule()`. A wakeup that lands
//!   between the check and `schedule()` flips the state back to Running,
//!   so `schedule()` returns at once: no lost wakeups.
//! - `wait_event*` wrap the loop; the `_interruptible` variants return
//!   `Err(KernelError::RestartSys)` when a signal is pending (the syscall
//!   exit path turns that into a restart or -EINTR), `_killable` returns
//!   `Err(KernelError::Interrupted)` on SIGKILL only, `_timeout` variants
//!   take scheduler ticks and return the ticks left, `_exclusive` waits
//!   are woken one at a time.
//! - Wakers (`wake_one`/`wake_all`) may run in any context, including IRQ
//!   handlers: the queue lock is an `IrqSpinlock`, the task wakeup only
//!   takes the task's pi_lock and a run-queue lock (never TASKLIST), and
//!   nothing on the wake path allocates. `wake_one` is Linux wake_up:
//!   every non-exclusive waiter and one exclusive waiter.
//! - An entry may carry its own wake function (poll and epoll use one,
//!   Linux pollwake): it runs under the queue lock instead of the
//!   default task wakeup.
//!
//! ## Usage
//!
//! ```ignore
//! static WQ: WaitQueue = WaitQueue::new();
//! // sleeper
//! WQ.wait_event_interruptible(|| data_ready())?;
//! // waker: make the condition true first, then
//! WQ.wake_all();
//! // open-coded
//! let w = core::pin::pin!(WaitEntry::new());
//! loop {
//!     WQ.prepare_to_wait(w.as_ref(), SleepState::Interruptible);
//!     if data_ready() { break; }
//!     schedule();
//! }
//! WQ.finish_wait(w.as_ref());
//! ```
//!
//! ## Lifetime
//!
//! An entry is linked only while pinned; it records the queue it is on,
//! and dropping it unlinks it (under that queue's lock), so no exit path
//! (a signal, an error, a panic unwinding) leaves a stale entry behind.
//! A waker that removes an entry clears its queue pointer last
//! (Release): once a waiter sees it clear (Acquire) the waker no longer
//! touches the entry.
//!
//! The queue outlives its entries' time on it, in one of two ways:
//! - A waiter's entry, `WaitEntry<'q>`, borrows the queue it is linked
//!   on for `'q` (`prepare_to_wait`): the queue cannot be dropped or
//!   moved while the entry exists (Linux DEFINE_WAIT and finish_wait
//!   in one scope).
//! - An entry that lives in an object (`WaitEntry<'static>`: a poll
//!   registration, AF_UNIX `peer_wake`) is linked by the `unsafe`
//!   `add_wait_queue_unbound`/`add_wait_queue_once_unbound`, whose
//!   caller holds what keeps the queue alive until the entry is off it
//!   (Linux __pollwait: get_file).
//!
//! The task an entry wakes is held by reference, so an entry that is
//! moved or leaked never names a freed task.
//!
//! ## Lock Ordering
//!
//! The queue's IrqSpinlock is taken before the task's pi_lock and the
//! run-queue lock (wakeups are issued under it, like Linux); nothing
//! else nests inside it, but what an entry's wake function takes (an
//! IrqSpinlock leaf). Never call a `wait*` function while holding a
//! spinlock, and never wake while holding this CPU's run-queue lock.

/// A lock guard that can let its lock go for a while (the waits that
/// take a guard: [`WaitQueue::wait_event_interruptible_locked`])
pub trait Relock {
    /// Release the lock, run `f`, take the lock again, also when `f`
    /// unwinds (host tests), so the guard is never released twice
    fn unlocked<R>(&mut self, f: impl FnOnce() -> R) -> R;
}

use core::marker::{PhantomData, PhantomPinned};
use core::pin::Pin;
use core::sync::atomic::{AtomicPtr, Ordering};

use crate::sync::IrqSpinlock;
use crate::task::sched::{
    MAX_SCHEDULE_TIMEOUT, SleepState, WakeMode, schedule_timeout, set_current_state, try_to_wake_up,
};
use crate::task::tasklist::Wakee;
use crate::time::hrtimer::HrClock;
use crate::util::error::KernelError;
use crate::util::hash::{hash_64, hash_long};
use crate::util::list::{Link, List};

/// Woken one at a time (Linux WQ_FLAG_EXCLUSIVE): appended, and a
/// `wake_one` stops after waking one
pub const WQ_EXCLUSIVE: u8 = 1;
/// Unlinked by the waker that woke it (Linux autoremove_wake_function)
pub const WQ_AUTOREMOVE: u8 = 2;
/// Unlinked by the wakeup that calls it, whatever its function returns
/// (a one-shot relay such as AF_UNIX `peer_wake_relay`, which Linux
/// has remove itself). The function runs first: the entry stays
/// claimed until it has returned, so its owner cannot go meanwhile
pub const WQ_ONCE: u8 = 4;

/// Outcome of a wait-queue entry's wake callback.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WakeOutcome {
    /// Wakeup did not apply (e.g. poll key mismatch); keep the entry queued
    /// and do not count it as woken.
    Ignore,
    /// Wakeup delivered; keep the entry queued unless `WQ_AUTOREMOVE` is set.
    Keep,
    /// Wakeup delivered; unlink this entry under the queue lock before
    /// returning (one-shot wakeup).
    Remove,
}

impl WakeOutcome {
    /// Convert a boolean wake result into [`WakeOutcome::Keep`] or
    /// [`WakeOutcome::Ignore`].
    #[inline]
    pub const fn from_woke(woke: bool) -> Self {
        if woke { Self::Keep } else { Self::Ignore }
    }
}

/// An entry's wake function (Linux wait_queue_func_t): called under the
/// queue lock with the wake mode and key.
pub type WakeFn = fn(&WaitEntry<'_>, WakeMode, usize) -> WakeOutcome;

/// Typed wakeup handler borrowing `&Self` from a [`WaitEntry`] created with
/// [`WaitEntry::for_handler`].
pub trait WaitHandler: Sync + Sized + 'static {
    fn wake(&self, e: &WaitEntry<'_>, mode: WakeMode, key: usize) -> bool;
}

/// A registration on one wait queue (Linux `wait_queue_entry`)
///
/// Pin it (on the stack: `pin!(WaitEntry::new())`) before linking it.
/// `'q` is the borrow of the queue it may be linked on: `'static` for
/// an entry that lives in an object and is linked by the `unsafe`
/// `*_unbound` functions.
///
/// # Invariants
/// `wq` is the queue the entry is linked on, or null when unlinked; it
/// and `link` change only under that queue's lock: a linker claims the
/// entry by setting `wq` first (null to its queue, one winner), and
/// whoever unlinks it clears `wq` last (Release). A queue in `wq` is
/// alive: it is borrowed for `'q`, which outlives the entry, or the
/// caller of an `*_unbound` function keeps it.
pub struct WaitEntry<'q> {
    link: Link,
    /// The task a wakeup wakes (`default_wake`, [`Self::wake_task`]);
    /// none for an entry whose function wakes by other means
    task: Option<Wakee>,
    /// WQ_EXCLUSIVE | WQ_AUTOREMOVE | WQ_ONCE; accessed solely under the
    /// owning queue's lock (`Cell`, Rule 1).
    flags: core::cell::Cell<u8>,
    /// Called by wakers instead of waking `task`
    func: Option<WakeFn>,
    /// The wake function's opaque data (either plain numeric data for
    /// [`WaitEntry::with_func`] or a typed `*const T` for [`WaitEntry::for_handler`]).
    data: usize,
    /// The queue it is on (null: none); written under that queue's lock
    wq: AtomicPtr<WaitQueue>,
    /// Invariant in `'q`: an entry made for a long borrow must not pass
    /// for one of a shorter-lived queue
    _q: PhantomData<fn(&'q WaitQueue) -> &'q WaitQueue>,
    _pin: PhantomPinned,
}

// SAFETY: the links and `flags` are only touched under the owning
// queue's lock (type invariant); the rest is `Sync`
unsafe impl Sync for WaitEntry<'_> {}
// SAFETY: an unlinked entry's link pointers are null, and a linked one
// is pinned; the task is held by reference
unsafe impl Send for WaitEntry<'_> {}

/// An entry as a queue's list keeps it: the list holds no borrow, so
/// the entry's `'q` is not part of what it stores
type Queued = WaitEntry<'static>;

crate::adapter!(EntryAdapter, Queued, link);

impl<'q> WaitEntry<'q> {
    /// An entry that wakes the current task (unlinked)
    pub fn new() -> Self {
        Self::build(Some(Wakee::current()), None, 0)
    }

    /// An entry of the current task whose wakeups call `func` with
    /// plain numeric `data`; `func` wakes the task with
    /// [`Self::wake_task`]
    pub fn with_wake(func: WakeFn, data: usize) -> Self {
        Self::build(Some(Wakee::current()), Some(func), data)
    }

    /// An entry of no task, whose wakeups call `func` with plain
    /// numeric `data`
    pub fn with_func(func: WakeFn, data: usize) -> Self {
        Self::build(None, Some(func), data)
    }

    fn build(task: Option<Wakee>, func: Option<WakeFn>, data: usize) -> Self {
        Self {
            link: Link::new(),
            task,
            flags: core::cell::Cell::new(0),
            func,
            data,
            wq: AtomicPtr::new(core::ptr::null_mut()),
            _q: PhantomData,
            _pin: PhantomPinned,
        }
    }

    /// An entry whose wakeups invoke `<T as WaitHandler>::wake` on `owner`.
    ///
    /// # Safety
    /// `owner` must remain valid and immutable for `&T` for as long as this
    /// `WaitEntry` is on a `WaitQueue` (`is_queued`, which holds through
    /// a wakeup's call of it: an owner that drops the entry before the
    /// rest of itself meets this).
    pub unsafe fn for_handler<T: WaitHandler>(owner: *const T) -> Self {
        fn trampoline<T: WaitHandler>(
            e: &WaitEntry<'_>,
            mode: WakeMode,
            key: usize,
        ) -> WakeOutcome {
            // SAFETY: caller of `for_handler` guarantees `e.data` was exposed
            // from a live `*const T` while this entry is on a `WaitQueue`,
            // which it is until its wake function has returned.
            let owner = unsafe { &*core::ptr::with_exposed_provenance::<T>(e.data) };
            WakeOutcome::from_woke(owner.wake(e, mode, key))
        }
        Self::with_func(trampoline::<T>, owner.expose_provenance())
    }

    /// Plain numeric data passed to [`WaitEntry::with_func`].
    #[inline]
    pub fn data(&self) -> usize {
        self.data
    }

    /// Wake the entry's task (Linux default_wake_function, for a wake
    /// function that filters first): true if it was woken, false also
    /// for an entry of no task
    pub fn wake_task(&self, mode: WakeMode) -> bool {
        self.task
            .as_ref()
            .is_some_and(|t| try_to_wake_up(t.task(), mode))
    }

    /// Linked on a queue (Linux !list_empty_careful)
    pub fn is_queued(&self) -> bool {
        !self.wq.load(Ordering::Acquire).is_null()
    }

    /// True if currently linked on `wq`.
    pub fn is_on(&self, wq: &WaitQueue) -> bool {
        core::ptr::eq(self.wq.load(Ordering::Acquire), wq)
    }

    /// Unlink this entry from whatever wait queue it is currently on, if any.
    pub fn unlink(self: Pin<&Self>) {
        let wq = self.wq.load(Ordering::Acquire);
        // SAFETY: a queue the entry is on is alive (type invariant)
        if let Some(wq) = unsafe { wq.as_ref() } {
            wq.remove_wait_queue(self);
        }
    }

    /// The entry as the queue's list keeps it
    fn as_item(&self) -> *const Queued {
        core::ptr::from_ref(self).cast()
    }
}

impl Drop for WaitEntry<'_> {
    fn drop(&mut self) {
        // SAFETY: pinned until now
        unsafe { Pin::new_unchecked(&*self) }.unlink();
    }
}

/// Wake `e`'s task (Linux default_wake_function)
fn default_wake(e: &WaitEntry<'_>, mode: WakeMode, _key: usize) -> WakeOutcome {
    WakeOutcome::from_woke(e.wake_task(mode))
}

/// A wait queue for blocking synchronization
///
/// Tasks can wait on this queue and be woken by other tasks or IRQ
/// handlers.
pub struct WaitQueue {
    /// Waiters: non-exclusive ones first, exclusive ones FIFO
    head: IrqSpinlock<List<EntryAdapter>>,
}

/// True if the current task has a deliverable signal pending, or
/// callbacks to run (TIF_NOTIFY_SIGNAL: the sleep ends, the syscall
/// restarts after them; Linux signal_pending)
pub fn signal_pending() -> bool {
    use crate::task::tif;
    crate::task::current::current().has_tif(tif::SIGPENDING | tif::NOTIFY_SIGNAL)
}

/// A deliverable signal is pending; callbacks queued on the task alone
/// (TIF_NOTIFY_SIGNAL) run here and the sleep goes on (call with the
/// task's state set for the sleep: it is Running on return, and the
/// caller's loop sets it again). For sleeps whose interruption is
/// reported as EINTR only for a signal (sigtimedwait), or taken up again
/// with the same deadline anyway (futex and nanosleep timeouts).
pub fn signal_pending_run_work() -> bool {
    use crate::task::tif;
    let me = crate::task::current::current();
    if me.has_tif(tif::NOTIFY_SIGNAL) && !me.sigpending() {
        crate::task::sched::set_current_state(crate::task::sched::SleepState::Running);
        crate::task::task_work::task_work_run();
    }
    me.sigpending()
}

/// A pending signal ends a sleep in `state`: any signal an
/// interruptible one, SIGKILL a killable one (Linux
/// signal_pending_state)
pub fn signal_pending_state(state: SleepState) -> bool {
    match state {
        SleepState::Interruptible => signal_pending(),
        SleepState::Killable => crate::signal::fatal_signal_pending(),
        _ => false,
    }
}

impl WaitQueue {
    /// Create a new empty wait queue
    pub const fn new() -> Self {
        Self {
            head: IrqSpinlock::new(List::new()),
        }
    }

    /// Link `w` unless it is linked, here or on another queue (head
    /// lock held). The entry is claimed first, by its queue pointer
    /// going from null to this queue: an entry is `Sync`, so another
    /// queue may be linking it under its own lock, and only the claim's
    /// winner touches `flags` and the link
    fn link(&self, list: &mut List<EntryAdapter>, w: Pin<&WaitEntry<'_>>, flags: u8) {
        let me = core::ptr::from_ref::<Self>(self).cast_mut();
        if w.wq
            .compare_exchange(
                core::ptr::null_mut(),
                me,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_err()
        {
            return;
        }
        w.flags.set(flags);
        let p = w.as_item();
        // SAFETY: pinned, on no list (claimed above: its queue pointer
        // was null, and is cleared only after the unlink), unlinked
        // before it goes (Drop)
        unsafe {
            if flags & WQ_EXCLUSIVE != 0 {
                list.push_back(p);
            } else {
                list.push_front(p);
            }
        }
    }

    /// Register `w` (if not registered) and set the current task's state
    ///
    /// Linux `prepare_to_wait`: call at the top of every wait-loop
    /// iteration, then re-check the condition, then `schedule()`.
    pub fn prepare_to_wait<'q>(&'q self, w: Pin<&WaitEntry<'q>>, state: SleepState) {
        let mut list = self.head.lock();
        self.link(&mut list, w, WQ_AUTOREMOVE);
        set_current_state(state);
    }

    /// `prepare_to_wait` for an exclusive waiter (Linux
    /// prepare_to_wait_exclusive)
    pub fn prepare_to_wait_exclusive<'q>(&'q self, w: Pin<&WaitEntry<'q>>, state: SleepState) {
        let mut list = self.head.lock();
        self.link(&mut list, w, WQ_AUTOREMOVE | WQ_EXCLUSIVE);
        set_current_state(state);
    }

    /// Register `w` until `remove_wait_queue` (Linux add_wait_queue:
    /// every wakeup calls its function). The kernel's entries of this
    /// kind live in objects and use [`Self::add_wait_queue_unbound`];
    /// the host tests link stack entries
    #[cfg(test)]
    pub fn add_wait_queue<'q>(&'q self, w: Pin<&WaitEntry<'q>>) {
        let mut list = self.head.lock();
        self.link(&mut list, w, 0);
    }

    /// Register `w` until `remove_wait_queue` (Linux add_wait_queue: poll
    /// and epoll; every wakeup calls its function), for an entry that
    /// lives in an object, not in a frame that borrows the queue
    ///
    /// # Safety
    /// The queue outlives the entry's time on it: the caller holds
    /// what keeps the queue alive until the entry is unlinked
    /// (`remove_wait_queue`, a wakeup that removes it, or its drop).
    pub unsafe fn add_wait_queue_unbound(&self, w: Pin<&WaitEntry<'static>>) {
        let mut list = self.head.lock();
        self.link(&mut list, w, 0);
    }

    /// Register `w` until the next wakeup: the waker calls its function
    /// and unlinks it, whatever that returns (Linux: a wake function
    /// that removes its own entry, unix_dgram_peer_wake_relay)
    ///
    /// # Safety
    /// As [`Self::add_wait_queue_unbound`].
    pub unsafe fn add_wait_queue_once_unbound(&self, w: Pin<&WaitEntry<'static>>) {
        let mut list = self.head.lock();
        self.link(&mut list, w, WQ_ONCE);
    }

    /// Unlink `w` if it is on this queue (Linux remove_wait_queue)
    pub fn remove_wait_queue(&self, w: Pin<&WaitEntry<'_>>) {
        let mut list = self.head.lock();
        if core::ptr::eq(w.wq.load(Ordering::Relaxed), self) {
            // SAFETY: on this list (its queue pointer says so)
            unsafe { list.remove(w.as_item()) };
            w.wq.store(core::ptr::null_mut(), Ordering::Release);
        }
    }

    /// End a wait: back to Running and unregister (Linux `finish_wait`)
    pub fn finish_wait(&self, w: Pin<&WaitEntry<'_>>) {
        let _ = self.finish_wait_checked(w);
    }

    /// End a wait, returning whether `w` was still queued when removed
    /// (false if a waker already picked and autoremoved it).
    fn finish_wait_checked(&self, w: Pin<&WaitEntry<'_>>) -> bool {
        set_current_state(SleepState::Running);
        if !w.is_queued() {
            return false;
        }
        let mut list = self.head.lock();
        if core::ptr::eq(w.wq.load(Ordering::Relaxed), self) {
            // SAFETY: on this list (its queue pointer says so)
            unsafe { list.remove(w.as_item()) };
            w.wq.store(core::ptr::null_mut(), Ordering::Release);
            true
        } else {
            false
        }
    }

    /// Sleep (uninterruptibly) until `cond()` is true
    pub fn wait_event<F: FnMut() -> bool>(&self, cond: F) {
        let r = self.wait_common(
            cond,
            MAX_SCHEDULE_TIMEOUT,
            SleepState::Uninterruptible,
            false,
        );
        debug_assert!(r.is_ok());
    }

    /// `wait_event` as an exclusive waiter: one `wake_one` wakes one
    /// such waiter (a lock or a completion handed to one task)
    pub fn wait_event_exclusive<F: FnMut() -> bool>(&self, cond: F) {
        let r = self.wait_common(
            cond,
            MAX_SCHEDULE_TIMEOUT,
            SleepState::Uninterruptible,
            true,
        );
        debug_assert!(r.is_ok());
    }

    /// Sleep until `cond()` is true or a signal is pending
    ///
    /// Returns `Err(KernelError::RestartSys)` on a signal.
    pub fn wait_event_interruptible<F: FnMut() -> bool>(&self, cond: F) -> Result<(), KernelError> {
        self.wait_event_interruptible_timeout(cond, MAX_SCHEDULE_TIMEOUT)
            .map(|_| ())
    }

    /// Sleep until `cond()` is true or SIGKILL is pending (Linux
    /// wait_event_killable). Returns `Err(KernelError::Interrupted)` on
    /// a fatal signal; other signals do not end the wait.
    pub fn wait_event_killable<F: FnMut() -> bool>(&self, cond: F) -> Result<(), KernelError> {
        self.wait_common(cond, MAX_SCHEDULE_TIMEOUT, SleepState::Killable, false)
            .map(|_| ())
    }

    /// [`Self::wait_event_killable`] as an exclusive waiter (Linux
    /// wait_event_killable_exclusive): one `wake_one` wakes one such
    /// waiter; one that SIGKILL takes after it was picked passes the
    /// wakeup on
    pub fn wait_event_killable_exclusive<F: FnMut() -> bool>(
        &self,
        cond: F,
    ) -> Result<(), KernelError> {
        self.wait_common(cond, MAX_SCHEDULE_TIMEOUT, SleepState::Killable, true)
            .map(|_| ())
    }

    /// Sleep (uninterruptibly) until `cond()` is true or `timeout` ticks
    /// pass. Returns 0 if the timeout elapsed with `cond()` false, else the
    /// ticks left (at least 1), like Linux `wait_event_timeout`.
    pub fn wait_event_timeout<F: FnMut() -> bool>(&self, cond: F, timeout: u64) -> u64 {
        match self.wait_common(cond, timeout, SleepState::Uninterruptible, false) {
            Ok(left) => left,
            Err(_) => unreachable!("uninterruptible wait interrupted"),
        }
    }

    /// Exclusive [`Self::wait_event_timeout`] (for FIFO completions and locks
    /// with a timeout).
    pub fn wait_event_exclusive_timeout<F: FnMut() -> bool>(&self, cond: F, timeout: u64) -> u64 {
        match self.wait_common(cond, timeout, SleepState::Uninterruptible, true) {
            Ok(left) => left,
            Err(_) => unreachable!("uninterruptible wait interrupted"),
        }
    }

    /// Sleep until `cond()` is true, a signal is pending, or `timeout`
    /// ticks pass (`MAX_SCHEDULE_TIMEOUT` = forever).
    ///
    /// `Ok(0)`: timed out; `Ok(n >= 1)`: condition true with n ticks left;
    /// `Err(RestartSys)`: signal pending.
    pub fn wait_event_interruptible_timeout<F: FnMut() -> bool>(
        &self,
        cond: F,
        timeout: u64,
    ) -> Result<u64, KernelError> {
        self.wait_common(cond, timeout, SleepState::Interruptible, false)
    }

    /// Sleep until `cond()` is true, a signal, or `deadline` ns on `clock`
    /// (`None` = never). `Ok(true)`: condition true; `Ok(false)`: deadline
    /// passed; `Err(RestartSys)`: signal.
    pub fn wait_event_interruptible_deadline<F: FnMut() -> bool>(
        &self,
        cond: F,
        deadline: Option<u64>,
        clock: HrClock,
    ) -> Result<bool, KernelError> {
        self.deadline_common(cond, deadline, clock, SleepState::Interruptible)
    }

    /// The deadline wait loop (Linux ___wait_event with
    /// schedule_hrtimeout): ns-precise, never early, and an absolute
    /// CLOCK_REALTIME deadline follows clock steps
    fn deadline_common<F: FnMut() -> bool>(
        &self,
        mut cond: F,
        deadline: Option<u64>,
        clock: HrClock,
        state: SleepState,
    ) -> Result<bool, KernelError> {
        crate::sync::might_sleep();
        if cond() {
            return Ok(true);
        }
        let w = core::pin::pin!(WaitEntry::new());
        let result = loop {
            self.prepare_to_wait(w.as_ref(), state);
            if cond() {
                break Ok(true);
            }
            if signal_pending_state(state) {
                break Err(match state {
                    SleepState::Killable => KernelError::Interrupted,
                    _ => KernelError::RestartSys,
                });
            }
            if crate::time::hrtimer::schedule_hrtimeout(deadline, clock) {
                // Timed out: one last look
                break Ok(cond());
            }
        };
        self.finish_wait(w.as_ref());
        result
    }

    /// The wait loop (Linux ___wait_event); the entry is unlinked on
    /// every way out (finish_wait, else its Drop)
    fn wait_common<F: FnMut() -> bool>(
        &self,
        mut cond: F,
        timeout: u64,
        state: SleepState,
        exclusive: bool,
    ) -> Result<u64, KernelError> {
        crate::sync::might_sleep();
        self.wait_ctx(
            &mut (),
            |()| cond(),
            |(), t| schedule_timeout(t),
            timeout,
            state,
            exclusive,
        )
    }

    /// Sleep until `cond(guard)` is true or a signal is pending, with
    /// the lock `guard` holds taken around every check and let go only
    /// while asleep (Linux wait_event_interruptible_locked, Rust-for-Linux
    /// CondVar::wait). Returns with the lock held, `Ok` with the
    /// condition true or `Err(KernelError::RestartSys)` on a signal.
    /// A waker makes the condition true under the lock and wakes after.
    /// Lock order: the guard's lock, then this queue's.
    pub fn wait_event_interruptible_locked<G: Relock>(
        &self,
        guard: &mut G,
        cond: impl FnMut(&mut G) -> bool,
    ) -> Result<(), KernelError> {
        self.wait_ctx(
            guard,
            cond,
            |g, t| {
                g.unlocked(|| {
                    crate::sync::might_sleep();
                    schedule_timeout(t)
                })
            },
            MAX_SCHEDULE_TIMEOUT,
            SleepState::Interruptible,
            false,
        )
        .map(|_| ())
    }

    /// The wait loop: `cond(ctx)` is checked after queueing, `sleep(ctx,
    /// ticks)` sleeps and returns the ticks left
    fn wait_ctx<C>(
        &self,
        ctx: &mut C,
        mut cond: impl FnMut(&mut C) -> bool,
        mut sleep: impl FnMut(&mut C, u64) -> u64,
        timeout: u64,
        state: SleepState,
        exclusive: bool,
    ) -> Result<u64, KernelError> {
        let signal_err = || match state {
            SleepState::Killable => KernelError::Interrupted,
            _ => KernelError::RestartSys,
        };
        if cond(ctx) {
            return Ok(timeout.max(1));
        }
        if signal_pending_state(state) {
            return Err(signal_err());
        }
        if timeout == 0 {
            return Ok(0);
        }
        let w = core::pin::pin!(WaitEntry::new());
        let prepare = |w| {
            if exclusive {
                self.prepare_to_wait_exclusive(w, state)
            } else {
                self.prepare_to_wait(w, state)
            }
        };
        let mut left = timeout;
        let result = loop {
            prepare(w.as_ref());
            if cond(ctx) {
                break Ok(left.max(1));
            }
            if signal_pending_state(state) {
                break Err(signal_err());
            }
            left = sleep(ctx, left);
            if left == 0 {
                // Timed out: one last look without re-linking `w`
                // (Linux __wait_event_timeout)
                break Ok(if cond(ctx) { 1 } else { 0 });
            }
            if signal_pending_state(state) {
                // Check condition before aborting, without re-linking
                // an already-picked exclusive entry
                break if cond(ctx) {
                    Ok(left.max(1))
                } else {
                    Err(signal_err())
                };
            }
        };
        // A waker that picked this exclusive entry (it is no longer
        // queued) while it gives up (signal, timeout) passes its wakeup
        // on, or the next exclusive waiter would sleep with the
        // condition true (Linux abort_exclusive_wait). Checked under
        // `self.head` inside `finish_wait_checked` so no race can drop
        // the wakeup.
        let gave_up = !matches!(result, Ok(n) if n > 0);
        let was_queued = self.finish_wait_checked(w.as_ref());
        if exclusive && gave_up && !was_queued {
            self.wake_one();
        }
        result
    }

    /// Wake waiters (Linux __wake_up_common) under the head lock without
    /// allocating, so IRQ handlers may wake: every non-exclusive entry
    /// and up to `nr_exclusive` exclusive ones whose wake succeeded.
    /// Order: head -> pi_lock -> run-queue lock. Returns the waiters
    /// woken.
    fn wake_common(&self, mode: WakeMode, nr_exclusive: usize, key: usize) -> usize {
        let mut list = self.head.lock();
        let (mut woken, mut excl) = (0, nr_exclusive);
        let mut cur = list.cursor_front_mut();
        while let Some(e) = cur.current() {
            let flags = e.flags.get();
            let once = flags & WQ_ONCE != 0;
            let outcome = e.func.unwrap_or(default_wake)(e, mode, key);
            if once || outcome == WakeOutcome::Remove || {
                outcome != WakeOutcome::Ignore && flags & WQ_AUTOREMOVE != 0
            } {
                let Some(p) = cur.remove_current() else {
                    break;
                };
                // SAFETY: last touch of `p`: its owner may let it go
                // once it sees `wq == null`. Until then, and so through
                // the callback above, the owner's unlink (its drop)
                // waits for this lock.
                unsafe { (*p).wq.store(core::ptr::null_mut(), Ordering::Release) };
            } else {
                cur.move_next();
            }
            if outcome == WakeOutcome::Ignore {
                continue;
            }
            woken += 1;
            if flags & WQ_EXCLUSIVE != 0 {
                excl -= 1;
                if excl == 0 {
                    break;
                }
            }
        }
        woken
    }

    /// Wake every non-exclusive waiter and one exclusive waiter (Linux
    /// wake_up). Returns true if a task was woken.
    pub fn wake_one(&self) -> bool {
        self.wake_common(WakeMode::Any, 1, 0) != 0
    }

    /// Wake every waiter for the poll events `key` (POLL* bits; Linux
    /// wake_up_poll): tasks wake as for `wake_all`; an epoll callback
    /// whose item waits for none of them ignores it. Returns the number
    /// woken.
    pub fn wake_poll(&self, key: u32) -> usize {
        self.wake_common(WakeMode::Any, usize::MAX, key as usize)
    }

    /// Wake all waiters. Returns the number of waiters woken.
    pub fn wake_all(&self) -> usize {
        self.wake_common(WakeMode::Any, usize::MAX, 0)
    }

    /// Check if the wait queue is empty
    pub fn is_empty(&self) -> bool {
        self.head.lock().is_empty()
    }
}

impl Drop for WaitQueue {
    /// No entry in use is linked here: a waiter's entry borrows the
    /// queue, and an unbound one's linker took it off first. What is
    /// left was leaked while linked (it is never dropped, so it never
    /// looks for its queue again); it is let go of.
    fn drop(&mut self) {
        let list = self.head.get_mut();
        while let Some(p) = list.pop_front() {
            // SAFETY: an entry on the list is live and pinned (a leaked
            // one's memory is never freed)
            unsafe { (*p).wq.store(core::ptr::null_mut(), Ordering::Release) };
        }
    }
}

// Page Wait Table (Linux folio_wait_table pattern)

/// Number of buckets in the page wait hash table
const PAGE_WAIT_TABLE_BITS: u32 = 8;
const PAGE_WAIT_TABLE_SIZE: usize = 1 << PAGE_WAIT_TABLE_BITS;

/// Global page wait hash table
///
/// Like Linux's `folio_wait_table`, this provides a fixed number of wait queues
/// for page locking. Pages hash to a bucket to find their wait queue.
/// This is more memory-efficient than per-page wait queues.
static PAGE_WAIT_TABLE: [WaitQueue; PAGE_WAIT_TABLE_SIZE] =
    [const { WaitQueue::new() }; PAGE_WAIT_TABLE_SIZE];

/// Get the wait queue for a page address
///
/// The bucket is the address's hash (Linux folio_waitqueue: hash_ptr of
/// the folio).
pub fn page_wait_queue(page_addr: u64) -> &'static WaitQueue {
    &PAGE_WAIT_TABLE[hash_64(page_addr, PAGE_WAIT_TABLE_BITS) as usize]
}

/// Shared wait queues for waiting on a variable's value (Linux
/// bit_wait_table behind wait_var_event / wake_up_var): an object with
/// rare waiters (an inode's direct I/O count) needs no queue of its own.
/// A queue may hold waiters for several variables: each re-checks its
/// own condition.
static VAR_WAIT_TABLE: [WaitQueue; VAR_WAIT_TABLE_SIZE] =
    [const { WaitQueue::new() }; VAR_WAIT_TABLE_SIZE];

const VAR_WAIT_TABLE_BITS: u32 = 8;
const VAR_WAIT_TABLE_SIZE: usize = 1 << VAR_WAIT_TABLE_BITS;

/// The wait queue of the variable at address `addr` (Linux
/// __var_waitqueue)
pub fn var_waitqueue(addr: usize) -> &'static WaitQueue {
    // Linux hash_ptr
    &VAR_WAIT_TABLE[hash_long(addr, VAR_WAIT_TABLE_BITS) as usize]
}

// Locking Self-Tests

/// Run all locking infrastructure self-tests
///
/// These tests verify that the locking primitives work correctly:
/// - Preemption count tracking across architectures
/// - Wait queue basic operations
/// - Page wait table hash distribution
///
/// Should be called right before jumping to user mode, after all subsystems
/// are initialized.
pub fn run_locking_tests() {
    use crate::printkln;

    printkln!("Running locking infrastructure self-tests...");
    test_preempt_count_tracking();
    test_wait_queue_operations();
    test_page_wait_table_hash();
    test_page_guard_try_lock();
    printkln!("All locking tests passed!");
}

/// Verify that a failed `PageGuard::try_lock` leaves an already-held page lock intact.
fn test_page_guard_try_lock() {
    use crate::mm::alloc::page::{PageGuard, phys_to_page};
    use crate::printkln;

    let frame = crate::FRAME_ALLOCATOR
        .alloc_frame()
        .expect("page guard selftest frame alloc");
    let pa = frame.phys();
    let pg = phys_to_page(pa).expect("page guard selftest struct page");
    assert!(!pg.is_locked(), "fresh frame must be unlocked");

    {
        let _guard = PageGuard::lock(pa);
        assert!(pg.is_locked(), "PageGuard::lock must set PG_LOCKED");
        assert!(
            PageGuard::try_lock(pa).is_none(),
            "PageGuard::try_lock must fail on a locked page"
        );
        assert!(
            pg.is_locked(),
            "failed PageGuard::try_lock must not unlock a held page"
        );
    }
    assert!(!pg.is_locked(), "dropping PageGuard must unlock the page");

    {
        let _guard = PageGuard::try_lock(pa).expect("PageGuard::try_lock on unlocked page");
        assert!(pg.is_locked(), "PageGuard::try_lock must set PG_LOCKED");
    }
    assert!(
        !pg.is_locked(),
        "dropping PageGuard from try_lock must unlock the page"
    );

    drop(frame);
    printkln!("  PageGuard::try_lock: OK");
}

/// Test that IrqSpinlock correctly tracks preempt_count
fn test_preempt_count_tracking() {
    use crate::printkln;

    use crate::arch::{preempt_count, preempt_disable, preempt_enable};

    // Get initial preempt_count
    let initial_count = preempt_count();

    // Test manual preempt_disable/enable
    preempt_disable();
    let after_disable = preempt_count();
    assert!(
        after_disable == initial_count + 1,
        "preempt_disable should increment preempt_count"
    );

    preempt_enable();
    let after_enable = preempt_count();
    assert!(
        after_enable == initial_count,
        "preempt_enable should restore preempt_count"
    );

    // Test IrqSpinlock preempt tracking
    let test_lock = crate::sync::IrqSpinlock::new(42u32);
    let before_lock = preempt_count();

    {
        let _guard = test_lock.lock();
        let during_lock = preempt_count();
        assert!(
            during_lock == before_lock + 1,
            "IrqSpinlock::lock should increment preempt_count"
        );
    }

    let after_drop = preempt_count();
    assert!(
        after_drop == before_lock,
        "IrqSpinlock guard drop should restore preempt_count"
    );

    printkln!("  preempt_count tracking: OK");
}

/// Test basic WaitQueue operations
fn test_wait_queue_operations() {
    use crate::printkln;

    let wq = WaitQueue::new();

    // Initially empty
    assert!(wq.is_empty(), "New WaitQueue should be empty");
    assert!(wq.is_empty(), "New WaitQueue should have len 0");

    // wake_one on empty queue returns false
    assert!(
        !wq.wake_one(),
        "wake_one on empty queue should return false"
    );

    // wake_all on empty queue returns 0
    assert!(
        wq.wake_all() == 0,
        "wake_all on empty queue should return 0"
    );

    printkln!("  wait queue basic ops: OK");
}

/// Test page wait table hash distribution
fn test_page_wait_table_hash() {
    use crate::printkln;

    // Test that different page addresses hash to different buckets
    let wq1 = page_wait_queue(0x1000); // Page 1
    let wq2 = page_wait_queue(0x2000); // Page 2
    let wq3 = page_wait_queue(0x3000); // Page 3

    // These should be different wait queues (different bucket indices)
    // We test by checking their addresses are different
    let addr1 = core::ptr::from_ref::<WaitQueue>(wq1) as usize;
    let addr2 = core::ptr::from_ref::<WaitQueue>(wq2) as usize;
    let addr3 = core::ptr::from_ref::<WaitQueue>(wq3) as usize;

    // At least 2 of 3 should be different (with good hash)
    let different_count = (if addr1 != addr2 { 1 } else { 0 })
        + (if addr2 != addr3 { 1 } else { 0 })
        + (if addr1 != addr3 { 1 } else { 0 });
    assert!(
        different_count >= 2,
        "Page wait hash should distribute across buckets"
    );

    // Verify the hash function is consistent
    let wq1_again = page_wait_queue(0x1000);
    assert!(
        core::ptr::eq(wq1, wq1_again),
        "Same page address should hash to same bucket"
    );

    printkln!("  page wait table hash: OK");
}

#[cfg(test)]
mod relock_tests {
    extern crate std;
    use super::Relock;
    use crate::sync::IrqSpinlock;
    use core::panic::AssertUnwindSafe;

    /// A closure that unwinds out of `unlocked` leaves the lock held
    /// again, so the guard still owns it (no double release)
    #[test]
    fn irqspinlock_relocks_on_unwind() {
        let l = IrqSpinlock::new(0u32);
        let mut g = l.lock();
        let r = std::panic::catch_unwind(AssertUnwindSafe(|| g.unlocked(|| panic!("boom"))));
        assert!(r.is_err());
        assert!(l.try_lock().is_none(), "lock released by the unwind");
        *g += 1;
        drop(g);
        assert_eq!(*l.lock(), 1);
    }

    #[test]
    fn relock_after_normal_return() {
        let l = IrqSpinlock::new(5u32);
        let mut g = l.lock();
        assert_eq!(g.unlocked(|| 7), 7);
        assert!(l.try_lock().is_none());
        drop(g);
    }
}

#[cfg(test)]
mod link_tests {
    extern crate std;
    use super::{WaitEntry, WaitQueue, WakeOutcome};
    use crate::task::sched::WakeMode;
    use core::pin::pin;
    use core::sync::atomic::{AtomicUsize, Ordering};

    /// Counts the wakeups that reach it
    fn count(e: &WaitEntry<'_>, _: WakeMode, _: usize) -> WakeOutcome {
        // SAFETY: `data` is the test's counter, which outlives the entry
        let n = unsafe { &*core::ptr::with_exposed_provenance::<AtomicUsize>(e.data()) };
        n.fetch_add(1, Ordering::Relaxed);
        WakeOutcome::Keep
    }

    /// An entry linked on one queue is left alone by another
    #[test]
    fn linked_entry_is_not_linked_again() {
        let (q1, q2) = (WaitQueue::new(), WaitQueue::new());
        let n = AtomicUsize::new(0);
        let w = pin!(WaitEntry::with_func(
            count,
            (&raw const n).expose_provenance()
        ));
        q1.add_wait_queue(w.as_ref());
        q2.add_wait_queue(w.as_ref());
        assert!(w.is_on(&q1));
        assert_eq!(q2.wake_all(), 0);
        assert_eq!(q1.wake_all(), 1);
        q1.remove_wait_queue(w.as_ref());
        assert!(!w.is_queued());
    }

    /// An entry leaked while linked (safe code can: `mem::forget` of
    /// its box) is taken off by its queue's drop, and stays valid
    #[test]
    fn queue_drop_lets_go_of_a_leaked_entry() {
        let n: &'static AtomicUsize =
            std::boxed::Box::leak(std::boxed::Box::new(AtomicUsize::new(0)));
        let q = WaitQueue::new();
        let w = std::boxed::Box::pin(WaitEntry::with_func(
            count,
            core::ptr::from_ref(n).expose_provenance(),
        ));
        q.add_wait_queue(w.as_ref());
        let p: *const WaitEntry<'static> = core::ptr::from_ref(&*w).cast();
        core::mem::forget(w);
        assert_eq!(q.wake_all(), 1);
        drop(q);
        // SAFETY: the leaked box's memory is never freed
        assert!(!unsafe { &*p }.is_queued());
        assert_eq!(n.load(Ordering::Relaxed), 1);
    }

    /// Records whether the entry is claimed while its callback runs
    fn seen(e: &WaitEntry<'_>, _: WakeMode, _: usize) -> WakeOutcome {
        // SAFETY: `data` is the test's cell, which outlives the entry
        let n = unsafe { &*core::ptr::with_exposed_provenance::<AtomicUsize>(e.data()) };
        n.store(1 + usize::from(e.is_queued()), Ordering::Relaxed);
        WakeOutcome::Keep
    }

    /// A one-shot entry is taken off by the wakeup that calls it, and
    /// stays claimed (its queue pointer set) until its callback has
    /// returned: its owner's drop, which looks at that pointer, then
    /// waits for the callback under the queue's lock
    #[test]
    fn once_entry_is_claimed_through_its_callback() {
        let q = WaitQueue::new();
        let n = AtomicUsize::new(0);
        let w = pin!(WaitEntry::with_func(
            seen,
            (&raw const n).expose_provenance()
        ));
        // SAFETY: `q` is dropped after `w`
        unsafe { q.add_wait_queue_once_unbound(w.as_ref()) };
        assert_eq!(q.wake_all(), 1);
        assert_eq!(n.load(Ordering::Relaxed), 2, "unclaimed in its callback");
        assert!(!w.is_queued());
        assert!(q.is_empty());
        // Gone: a second wakeup finds nothing
        assert_eq!(q.wake_all(), 0);
    }

    /// The entry is `Sync`: two queues that link it at the same time do
    /// not both take it (each list stays whole, and every wakeup that
    /// finds the entry finds it on the queue it says it is on)
    #[test]
    fn two_queues_racing_link_one_entry_once() {
        let (q1, q2) = (WaitQueue::new(), WaitQueue::new());
        let n = AtomicUsize::new(0);
        let w = pin!(WaitEntry::with_func(
            count,
            (&raw const n).expose_provenance()
        ));
        let w = w.as_ref();
        std::thread::scope(|s| {
            for q in [&q1, &q2] {
                s.spawn(move || {
                    for _ in 0..200_000 {
                        q.add_wait_queue(w);
                        q.remove_wait_queue(w);
                    }
                });
            }
        });
        assert!(!w.is_queued());
        assert_eq!(q1.wake_all() + q2.wake_all(), 0);
        assert_eq!(n.load(Ordering::Relaxed), 0);
    }
}
