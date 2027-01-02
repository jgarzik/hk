//! Callbacks a task runs in its own context (Linux kernel/task_work.c)
//!
//! `task_work_add` queues a [`CallbackHead`] on a task from any
//! context, hardirq included (an IrqSpinlock and an intrusive list that
//! never allocates), and flags the task by `notify` (Linux enum
//! task_work_notify_mode):
//! - [`Twa::Resume`]: TIF_NOTIFY_RESUME, no wakeup; the work runs on the
//!   task's next return to user mode (`entry::exit_to_user_mode`, Linux
//!   resume_user_mode_work). A file's deferred release (`fs::file`).
//! - [`Twa::Signal`]: TIF_NOTIFY_SIGNAL and a wakeup from an
//!   interruptible sleep (Linux TWA_SIGNAL_NO_IPI): `signal_pending` is
//!   true while it is set, so the sleep ends and its syscall restarts
//!   after the work ran (`signal::do_signal`, Linux get_signal's
//!   task_work_run). io_uring's completions and worker starts.
//!
//! Code that waits for the work itself runs it (`task_work_run`). At
//! exit the list is closed (`exit_task_work`): later adds fail and the
//! caller falls back (a file goes to the delayed list).
//!
//! A head is embedded in its owner (Linux struct callback_head) with
//! the function that runs it; the queuer hands the list a reference to
//! the owner, which that function takes back. [`WorkHead`] is the
//! shared-ownership form: an `Arc`'d head naming its work weakly, so a
//! queued head never keeps its owner alive.
//!
//! Locking: `TaskWorks.q` is an IrqSpinlock leaf (the wakeup comes after
//! it is released); callbacks run with nothing held.

use alloc::sync::{Arc, Weak};

use crate::sync::IrqSpinlock;
use crate::task::current::current;
use crate::task::sched::{WakeMode, try_to_wake_up};
use crate::task::{Task, tif};
use crate::util::error::KernelError;
use crate::util::list::{Link, List};

/// A queueable callback (Linux struct callback_head)
pub struct CallbackHead {
    link: Link,
    /// Runs the work and takes back the reference its queuer handed the
    /// list (Linux callback_head.func)
    func: unsafe fn(*const CallbackHead),
}

crate::adapter!(pub CbAdapter, CallbackHead, link);

impl CallbackHead {
    /// A head that runs `func` (Linux init_task_work)
    pub const fn new(func: unsafe fn(*const CallbackHead)) -> Self {
        Self {
            link: Link::new(),
            func,
        }
    }

    /// Run the head's function
    ///
    /// # Safety
    /// `cb` came off a list it was queued on, and the reference its
    /// queuer handed over is not used again.
    pub unsafe fn run(cb: *const CallbackHead) {
        // SAFETY: live until its function takes the reference back
        let func = unsafe { (*cb).func };
        // SAFETY: the caller's contract is the function's
        unsafe { func(cb) }
    }

    /// Recover the enclosing owner pointer from an embedded `CallbackHead`
    /// at byte offset `offset` (Linux `container_of`).
    ///
    /// # Safety
    /// `cb` must be the embedded `CallbackHead` at byte offset `offset` inside
    /// a live allocation of `T`.
    #[inline]
    pub unsafe fn owner<T>(cb: *const CallbackHead, offset: usize) -> core::ptr::NonNull<T> {
        // SAFETY: caller guarantees `cb` is at byte offset `offset` in a live `T`.
        unsafe { crate::util::container_of(cb.cast::<u8>(), offset) }
    }

    /// Recover the enclosing `Arc<T>` whose raw reference was handed to the
    /// callback list via `Arc::into_raw`.
    ///
    /// # Safety
    /// `cb` must be the embedded `CallbackHead` at byte offset `offset` inside
    /// a live `T` whose single `Arc::into_raw` reference is transferred here.
    #[inline]
    pub unsafe fn owner_arc<T>(cb: *const CallbackHead, offset: usize) -> Arc<T> {
        // SAFETY: caller transfers ownership of one `Arc<T>` raw pointer
        // corresponding to the enclosing `T` recovered at `offset`.
        unsafe { Arc::from_raw(Self::owner::<T>(cb, offset).as_ptr()) }
    }
}

/// How a task is told of queued work (Linux enum task_work_notify_mode)
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Twa {
    /// On the return to user mode (TWA_RESUME)
    Resume,
    /// As a signal would, ending an interruptible sleep
    /// (TWA_SIGNAL_NO_IPI, with the wakeup)
    Signal,
}

/// A task's queued callbacks (Linux task->task_works)
///
/// Split into `signal` (`Twa::Signal`, e.g. io_uring completions/workers) and
/// `resume` (`Twa::Resume`, e.g. deferred `fput`/`mntput`):
/// - `task_work_run_signal` drains only `signal` so deferred file releases
///   never run inside futex/nanosleep sleeps or `do_signal`.
/// - `exit_signal_task_work` closes `signal` right after `io_uring::task_cancel`
///   during exit while keeping `resume` open until `exit_task_work`.
pub struct TaskWorks {
    q: IrqSpinlock<Queue>,
}

struct Queue {
    signal: List<CbAdapter>,
    resume: List<CbAdapter>,
    /// Signal queue closed after `io_uring::task_cancel(false)` during exit
    signal_exited: bool,
    /// Full queue closed at `exit_task_work` (Linux &work_exited)
    exited: bool,
}

impl TaskWorks {
    pub const fn new() -> Self {
        Self {
            q: IrqSpinlock::new(Queue {
                signal: List::new(),
                resume: List::new(),
                signal_exited: false,
                exited: false,
            }),
        }
    }
}

/// Queue `cb` on `task` and tell it by `notify` (Linux task_work_add);
/// ESRCH once the task has exited, with `cb` not queued. Any context.
///
/// # Safety
/// `cb` is on no task's list, and stays live until its function ran:
/// on success the caller hands that function the reference keeping it.
pub unsafe fn task_work_add(
    task: &Task,
    cb: *const CallbackHead,
    notify: Twa,
) -> Result<(), KernelError> {
    // SAFETY: the caller's contract
    unsafe { add(task, cb, notify, false) }.map(drop)
}

/// As `task_work_add`; with `once`, a head already on the list stays
/// where it is: Ok(false), no reference handed over
///
/// # Safety
/// `cb` stays live until its function ran; without `once` it is on no
/// task's list, with it on no list but `task`'s.
unsafe fn add(
    task: &Task,
    cb: *const CallbackHead,
    notify: Twa,
    once: bool,
) -> Result<bool, KernelError> {
    {
        let mut q = task.task_works.q.lock();
        if q.exited || (notify == Twa::Signal && q.signal_exited) {
            return Err(KernelError::NoProcess);
        }
        // SAFETY: live (the caller); its link is only ever on this
        // task's list, read and changed under its lock
        if once && unsafe { (*cb).link.is_linked() } {
            return Ok(false);
        }
        // SAFETY: live and unlinked, linked under its lock
        unsafe {
            match notify {
                Twa::Signal => q.signal.push_back(cb),
                Twa::Resume => q.resume.push_back(cb),
            }
        }
    }
    match notify {
        Twa::Resume => task.set_tif(tif::NOTIFY_RESUME),
        Twa::Signal => {
            task.set_tif(tif::NOTIFY_SIGNAL);
            try_to_wake_up(task, WakeMode::Interruptible);
        }
    }
    Ok(true)
}

/// Run only `Twa::Signal` callbacks queued on the current task, leaving
/// `Twa::Resume` callbacks (deferred `fput`/`mntput`) for the return to user
/// mode (`entry::exit_to_user_mode`).
pub fn task_work_run_signal() {
    let me = current();
    loop {
        let cb = {
            let mut q = me.task_works.q.lock();
            let cb = q.signal.pop_front();
            if cb.is_none() {
                me.clear_tif(tif::NOTIFY_SIGNAL);
            }
            cb
        };
        let Some(cb) = cb else { break };
        // SAFETY: just taken off `q.signal`; its queuer's reference is the
        // function's
        unsafe { CallbackHead::run(cb) };
    }
}

/// Run all queued callbacks (`Twa::Signal` and `Twa::Resume`) on the current
/// task, those they queue included (Linux task_work_run).
pub fn task_work_run() {
    let me = current();
    loop {
        let cb = {
            let mut q = me.task_works.q.lock();
            let cb = q.signal.pop_front();
            if cb.is_none() {
                me.clear_tif(tif::NOTIFY_SIGNAL);
                q.resume.pop_front()
            } else {
                cb
            }
        };
        let Some(cb) = cb else { break };
        // SAFETY: just taken off the list; its queuer's reference is the
        // function's
        unsafe { CallbackHead::run(cb) };
    }
}

/// Close the `Twa::Signal` queue right after `io_uring::task_cancel(false)`
/// and drain any remaining signal callbacks so late `TIF_NOTIFY_SIGNAL`
/// arrivals cannot interrupt sleeps during the rest of `do_exit`, while
/// keeping `Twa::Resume` open for `exit_files`/`exit_fs`/`exit_mm`.
pub fn exit_signal_task_work() {
    task_work_run_signal();
    current().task_works.q.lock().signal_exited = true;
    task_work_run_signal();
}

/// Close the current task's list and run what is on it (Linux
/// exit_task_work)
pub fn exit_task_work() {
    task_work_run();
    {
        let me = current();
        let mut q = me.task_works.q.lock();
        q.signal_exited = true;
        q.exited = true;
    }
    task_work_run();
}

/// Work run in a task's context through a [`WorkHead`]
pub trait TaskWork: Send + Sync {
    fn run(&self);
}

/// A shared callback head (`Arc`'d by its owner) naming its work weakly
pub struct WorkHead {
    cb: CallbackHead,
    /// Set once by its owner (`set_work`); a head without one runs
    /// nothing
    work: spin::Once<Weak<dyn TaskWork>>,
}

impl WorkHead {
    pub const fn new() -> Self {
        Self {
            cb: CallbackHead::new(Self::func),
            work: spin::Once::new(),
        }
    }

    /// Name the work the head runs (once; its owner, weakly)
    pub fn set_work(&self, work: Weak<dyn TaskWork>) {
        self.work.call_once(|| work);
    }

    /// Queue the head on `task` (once: a head already queued stays where
    /// it is) and kick it as a signal would (`Twa::Signal`); ESRCH once
    /// the task has exited. Any context.
    pub fn queue(self: &Arc<Self>, task: &Task) -> Result<(), KernelError> {
        let p = Arc::into_raw(self.clone());
        // SAFETY: `p` is live; its owner queues it on `task` only, so it
        // is on no other list; a queued head keeps the reference until
        // `func`
        let r = unsafe { add(task, &raw const (*p).cb, Twa::Signal, true) };
        if !matches!(r, Ok(true)) {
            // SAFETY: not queued by this call: the reference is still ours
            drop(unsafe { Arc::from_raw(p) });
        }
        r.map(drop)
    }

    /// Run the named work and drop the list's reference
    ///
    /// # Safety
    /// `cb` is the head of a `WorkHead` queued by `queue`.
    unsafe fn func(cb: *const CallbackHead) {
        let off = core::mem::offset_of!(WorkHead, cb);
        // SAFETY: `cb` is inside a WorkHead whose reference `queue`
        // handed the list (Arc::into_raw)
        let h = unsafe { Arc::from_raw(cb.cast::<u8>().sub(off).cast::<WorkHead>()) };
        if let Some(w) = h.work.get().and_then(Weak::upgrade) {
            w.run();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::sync::atomic::{AtomicU32, Ordering};

    struct CountingCb {
        cb: CallbackHead,
        tag: u32,
        log: &'static AtomicU32,
    }

    /// # Safety
    /// `cb` is the embedded `CallbackHead` of a `CountingCb` on the test stack.
    unsafe fn record(cb: *const CallbackHead) {
        let off = core::mem::offset_of!(CountingCb, cb);
        // SAFETY: `cb` is inside `CountingCb` kept alive by the test.
        let owner = unsafe { CallbackHead::owner::<CountingCb>(cb, off).as_ref() };
        owner.log.fetch_or(owner.tag, Ordering::Relaxed);
    }

    #[test]
    fn signal_run_leaves_resume_work_queued() {
        static LOG: AtomicU32 = AtomicU32::new(0);
        LOG.store(0, Ordering::Relaxed);

        let me = current();
        let sig_cb = CountingCb {
            cb: CallbackHead::new(record),
            tag: 1,
            log: &LOG,
        };
        let res_cb = CountingCb {
            cb: CallbackHead::new(record),
            tag: 2,
            log: &LOG,
        };

        // SAFETY: both callbacks stay alive on the stack until drained below.
        unsafe {
            task_work_add(&me, &raw const sig_cb.cb, Twa::Signal).unwrap();
            task_work_add(&me, &raw const res_cb.cb, Twa::Resume).unwrap();
        }
        assert!(me.has_tif(tif::NOTIFY_SIGNAL));
        assert!(me.has_tif(tif::NOTIFY_RESUME));

        task_work_run_signal();
        assert_eq!(LOG.load(Ordering::Relaxed), 1);
        assert!(!me.has_tif(tif::NOTIFY_SIGNAL));
        assert!(me.has_tif(tif::NOTIFY_RESUME));

        task_work_run();
        assert_eq!(LOG.load(Ordering::Relaxed), 3);
        me.clear_tif(tif::NOTIFY_RESUME);
    }
}
