//! A task's io_uring context (Linux io_uring/tctx.c, tw.c)
//!
//! Asynchronous requests end in any context (a bio's end_io in hardirq):
//! `Tctx::push` puts the request on its submitter's list (an
//! IrqSpinlock over an intrusive list: no allocation) and queues the
//! context's callback on the task (`task_work`, Linux
//! io_req_normal_work_add -> task_work_add). The task then finishes its
//! requests in its own context (`run`, Linux tctx_task_work): posts their
//! CQEs and releases their pinned pages, dirtying page-cache pages under
//! their page locks, which an interrupt handler could not.
//!
//! Exit and exec wait until the task has no request in flight (Linux
//! io_uring_files_cancel / io_uring_task_cancel), finishing them as they
//! end, so a request always finds its task. An armed poll or timeout,
//! and the link chain parked behind one, is not in flight on its task:
//! it ends in the system workqueue or the timer interrupt, and a
//! thread's exit leaves it on the ring for whoever still holds that
//! (`Scope`).

use alloc::sync::{Arc, Weak};
use core::sync::atomic::{AtomicU32, Ordering};

use super::IoRing;
use super::iowq::IoWq;
use super::req::{IoReq, ReqAdapter};
use crate::sync::IrqSpinlock;
use crate::sync::waitqueue::WaitQueue;
use crate::task::current::current;
use crate::task::task_work::{TaskWork, WorkHead, task_work_run};
use crate::util::error::{KernelError, KernelResult};
use crate::util::kalloc::try_arc;
use crate::util::kmem::KVec;
use crate::util::list::ArcList;

/// One task's io_uring state (Linux struct io_uring_task)
pub struct Tctx {
    /// Ended requests to finish in the task's context (Linux task_list)
    reqs: IrqSpinlock<ArcList<ReqAdapter>>,
    /// Queued on the task while `reqs` holds requests
    cb: Arc<WorkHead>,
    /// Requests of the task in flight (Linux tctx->inflight)
    inflight: AtomicU32,
    /// Woken when `inflight` drops to zero
    idle: WaitQueue,
    /// IOPOLL rings it issued polled requests on: nothing but polling
    /// ends those, so `cancel` polls them (Linux io_uring_cancel_generic
    /// -> io_iopoll_try_reap_events). A sleeping lock: noted at submit
    /// and walked by the cancel's polls, thread context (Linux keeps
    /// tctx->xa changed only by its task); -> `IoRing.poll_files`
    polled: crate::sync::Mutex<KVec<Weak<IoRing>>>,
    /// Rings where this task has (or had) deferred (`IOSQE_IO_DRAIN`)
    /// requests so `cancel` can drain and cancel them on exit/exec.
    deferred: crate::sync::Mutex<KVec<Weak<IoRing>>>,
    /// Rings where this task has armed `POLL_ADD` or `TIMEOUT` requests so
    /// `cancel` can disarm and cancel them on exit/exec (leaf mutex; taken
    /// only to register/drain the list, never held across ring cancellation).
    armed: crate::sync::Mutex<KVec<Weak<IoRing>>>,
    /// Its io-wq, made by its first request that needs one and gone at
    /// exit or exec (Linux tctx->io_wq, tctx->in_cancel)
    io_wq: WqSlot<IoWq>,
}

/// Which of the task's armed requests a cancel ends (Linux
/// io_uring_cancel_generic)
#[derive(Clone, Copy, PartialEq, Eq)]
enum Scope {
    /// A thread exits and its group goes on: the polls and timeouts
    /// that hold an io_uring file, themselves or in the chain parked
    /// behind them (Linux's tracked requests: io_match_task_safe,
    /// io_match_linked, REQ_F_INFLIGHT). The rest stays armed: a
    /// timeout runs out as ever, a poll's event finds no task and ends
    /// it ECANCELED (`poll::end_orphan`)
    Thread,
    /// The whole group exits, nobody is left to act on a completion:
    /// every poll, and of the timeouts those that hold an io_uring
    /// file (Linux io_task_group_exiting: IO_CANCEL_ALL |
    /// IO_CANCEL_KEEP_TIMEOUTS, which leaves io_kill_timeouts the
    /// tracked ones)
    Group,
    /// exec: all of them (Linux io_uring_task_cancel)
    Exec,
}

impl Scope {
    /// The scope of the current task's exit (`exec`: of its exec)
    fn of(exec: bool) -> Self {
        if exec {
            Self::Exec
        } else if group_exiting() {
            Self::Group
        } else {
            Self::Thread
        }
    }
}

/// Whether the current task's whole thread group exits (Linux
/// SIGNAL_GROUP_EXIT, which do_exit's synchronize_group_exit sets for
/// the last thread too, before io_uring_files_cancel). The group's
/// status is set later here (`SignalStruct::thread_exiting`), so the
/// last thread is told by the live count: itself only.
fn group_exiting() -> bool {
    use crate::signal::{GroupExit, get_task_signal_struct};
    get_task_signal_struct(&current())
        .is_none_or(|s| matches!(s.group_exit(), GroupExit::Exit(_)) || s.live() == 1)
}

/// A task's io-wq and whether a cancel began (Linux tctx->io_wq,
/// tctx->in_cancel). A cancel keeps the io-wq in place, refusing work
/// (ECANCELED), until it is done; then it goes, and none is made again
/// after exit (Linux io_queue_iowq: no io_wq, -ECANCELED); after exec
/// the task may make a new one (Linux frees the tctx).
struct WqSlot<T> {
    s: crate::sync::Spinlock<SlotState<T>>,
}

struct SlotState<T> {
    wq: Option<Arc<T>>,
    in_cancel: bool,
}

impl<T> WqSlot<T> {
    const fn new() -> Self {
        Self {
            s: crate::sync::Spinlock::new(SlotState {
                wq: None,
                in_cancel: false,
            }),
        }
    }

    /// The io-wq, made by `make` (unlocked: it allocates) if there is
    /// none; ECANCELED during or after a cancel without one
    fn get_or_make(&self, make: impl FnOnce() -> KernelResult<Arc<T>>) -> KernelResult<Arc<T>> {
        if let Some(wq) = self.get_live()? {
            return Ok(wq);
        }
        let new = make()?;
        let mut s = self.s.lock();
        if let Some(wq) = s.wq.as_ref() {
            return Ok(wq.clone());
        }
        if s.in_cancel {
            return Err(KernelError::Canceled);
        }
        s.wq = Some(new.clone());
        Ok(new)
    }

    /// The io-wq if there is one; ECANCELED if none may be made
    fn get_live(&self) -> KernelResult<Option<Arc<T>>> {
        let s = self.s.lock();
        match s.wq.as_ref() {
            Some(wq) => Ok(Some(wq.clone())),
            None if s.in_cancel => Err(KernelError::Canceled),
            None => Ok(None),
        }
    }

    /// Whether a cancel began and, but after an exec, is over
    fn in_cancel(&self) -> bool {
        self.s.lock().in_cancel
    }

    /// A cancel begins (Linux io_uring_cancel_generic: in_cancel): the
    /// io-wq to cancel, which stays in place
    fn cancel_start(&self) -> Option<Arc<T>> {
        let mut s = self.s.lock();
        s.in_cancel = true;
        s.wq.clone()
    }

    /// The cancel is done (Linux io_uring_clean_tctx): the io-wq goes,
    /// returned to drop unlocked; at exec (`exec`) a new one may be made
    fn cancel_end(&self, exec: bool) -> Option<Arc<T>> {
        let mut s = self.s.lock();
        if exec {
            s.in_cancel = false;
        }
        s.wq.take()
    }
}

impl TaskWork for Tctx {
    /// Finish the ended requests (Linux tctx_task_work)
    fn run(&self) {
        loop {
            let req = self.reqs.lock().pop_front();
            let Some(req) = req else { break };
            req.finish();
        }
    }
}

impl Tctx {
    fn new() -> KernelResult<Arc<Self>> {
        let cb = try_arc(WorkHead::new())?;
        let t = try_arc(Self {
            reqs: IrqSpinlock::new(ArcList::new()),
            cb: cb.clone(),
            inflight: AtomicU32::new(0),
            idle: WaitQueue::new(),
            polled: crate::sync::Mutex::new(KVec::new()),
            deferred: crate::sync::Mutex::new(KVec::new()),
            armed: crate::sync::Mutex::new(KVec::new()),
            io_wq: WqSlot::new(),
        })?;
        // Named weakly: a queued callback never keeps the context alive
        let weak: Weak<dyn TaskWork> = Arc::downgrade(&t) as Weak<Self>;
        cb.set_work(weak);
        Ok(t)
    }
}

/// The current task's context if it has one
pub fn tctx_get() -> Option<Arc<Tctx>> {
    current().io_uring.get().cloned()
}

/// The current task's context, made on first use; ENOMEM
pub fn tctx() -> KernelResult<Arc<Tctx>> {
    current().io_uring.try_call_once(Tctx::new).map(Arc::clone)
}

impl Tctx {
    /// A request of the task is in flight
    pub fn get(&self) {
        self.inflight.fetch_add(1, Ordering::Relaxed);
    }

    /// One in flight is done (dropped); the last wakes `idle`
    pub fn put(&self) {
        if self.inflight.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.idle.wake_all();
        }
    }

    /// `req` ended: finish it in its submitter's context (any context).
    /// The callback is queued while `req`, which holds the task, is
    /// still ours: no reference to the task is dropped here (that could
    /// free it in an interrupt handler). Lock order: `reqs` ->
    /// `TaskWorks.q` and the wakeup.
    pub fn push(&self, req: Arc<IoReq>) {
        let mut l = self.reqs.lock();
        // A task that has exited finishes its requests itself first
        // (`cancel`): nothing is lost if this fails
        if l.is_empty() {
            let _ = self.cb.queue(req.task());
        }
        l.push_back(req);
    }

    /// Its io-wq (made by the owner: the first caller is its
    /// submission, as after an exec); ECANCELED once the task's cancel
    /// began without one
    pub fn io_wq(&self) -> KernelResult<Arc<IoWq>> {
        self.io_wq.get_or_make(IoWq::new)
    }

    /// Cancel `t`'s work on its io-wq (`IoWq::cancel_work`); nothing
    /// is found without one
    pub fn cancel_work(&self, t: super::iowq::Target<'_>, all: bool) -> super::iowq::Found {
        match self.io_wq.get_live() {
            Ok(Some(wq)) => wq.cancel_work(t, all),
            _ => super::iowq::Found::default(),
        }
    }

    /// Note that the task issued polled requests on `r`
    pub fn note_polled(&self, r: &Arc<IoRing>) -> KernelResult<()> {
        note_live(&mut self.polled.lock(), r)
    }

    /// Note that the task has deferred (`IOSQE_IO_DRAIN`) requests on `r`
    pub fn note_deferred(&self, r: &Arc<IoRing>) -> KernelResult<()> {
        note_live(&mut self.deferred.lock(), r)
    }

    /// Note that the task armed a `POLL_ADD` or `TIMEOUT` request on `r`
    pub fn note_armed(&self, r: &Arc<IoRing>) -> KernelResult<()> {
        note_live(&mut self.armed.lock(), r)
    }

    /// End the requests of this task a drain holds back that `scope`
    /// ends, across the rings it submitted to (Linux
    /// io_cancel_defer_files): all at its group's exit or an exec, so
    /// none survives the exec; at a lone thread's exit those that hold
    /// an io_uring file
    fn cancel_deferred(&self, scope: Scope) {
        let mut l = self.deferred.lock();
        prune(&mut l);
        for r in l.iter().filter_map(Weak::upgrade) {
            r.cancel_tctx_deferred(self, scope != Scope::Thread);
        }
    }

    /// Cancel the armed `PollArm` and `TimeoutArm` requests of this task
    /// that `scope` ends, across the rings it submitted to (Linux
    /// `io_uring_try_cancel_requests`: io_poll_remove_all,
    /// io_kill_timeouts). Drains `self.armed` without allocation and
    /// releases the lock before touching any ring lock (keeps
    /// `Tctx.armed` a strict leaf).
    fn cancel_armed(&self, scope: Scope) {
        let rings = core::mem::replace(&mut *self.armed.lock(), KVec::new());
        for r in rings.into_vec().into_iter().filter_map(|w| w.upgrade()) {
            super::poll::cancel_tctx_polls(&r, self, scope != Scope::Thread);
            super::timeout::cancel_tctx_timeouts(&r, self, scope == Scope::Exec);
        }
    }

    /// Whether its task exits, has exited, or is in an exec's cancel:
    /// no event of an armed request finds it (Linux PF_EXITING as
    /// io_should_terminate_tw reads it)
    pub fn in_cancel(&self) -> bool {
        self.io_wq.in_cancel()
    }

    /// Drive all queued `io-wq` work synchronously (host unit tests).
    #[cfg(test)]
    pub(super) fn drain_iowq_for_test(&self) {
        if let Ok(Some(wq)) = self.io_wq.get_live() {
            wq.drain_for_test();
        }
    }

    /// Poll the IOPOLL rings the task issued on, once; rings gone are
    /// dropped from the list
    fn poll_rings(&self) {
        // Walked in place (Linux xa_for_each over tctx->xa): the list is
        // a sleeping lock and a ring's drop never touches it
        let mut l = self.polled.lock();
        prune(&mut l);
        for r in l.iter().filter_map(Weak::upgrade) {
            r.poll_once();
        }
    }

    /// End what `scope` ends, then finish requests until none of the
    /// task's is in flight, polling its IOPOLL rings meanwhile (the
    /// task goes on after an exec)
    fn cancel(&self, scope: Scope) {
        // Its workers first: queued work ends, running work is
        // interrupted, and they are gone. The io-wq stays, refusing
        // work: a request queued meanwhile (a reissue as it ends) ends
        // ECANCELED, and no new io-wq starts workers that outlive this
        if let Some(wq) = self.io_wq.cancel_start() {
            wq.cancel();
        }
        self.cancel_deferred(scope);
        self.cancel_armed(scope);
        loop {
            task_work_run();
            self.poll_rings();
            self.run();
            if self.inflight.load(Ordering::Acquire) == 0 {
                break;
            }
            // Woken at zero; a tick bounds the wait for ended requests,
            // which kick the task's callback, not this queue
            self.idle.wait_event_timeout(
                || self.inflight.load(Ordering::Acquire) == 0 || !self.reqs.lock().is_empty(),
                1,
            );
        }
        drop(self.io_wq.cancel_end(scope == Scope::Exec));
    }
}

/// End the current task's requests that its exit (or, `exec`, its
/// exec) ends and wait out those in flight (Linux io_uring_files_cancel
/// at exit, io_uring_task_cancel at exec)
pub fn task_cancel(exec: bool) {
    if let Some(t) = current().io_uring.get() {
        t.cancel(Scope::of(exec));
    }
}

/// Drop the entries of rings that are gone
fn prune<T>(l: &mut KVec<Weak<T>>) {
    let mut i = 0;
    while i < l.len() {
        if l[i].strong_count() == 0 {
            l.remove(i);
        } else {
            i += 1;
        }
    }
}

/// Add `r` to `l` once, the dead entries pruned first: the list holds
/// live rings only, plus none dead (Linux io_uring_add_tctx_node, with
/// the node removed when the ring goes)
fn note_live<T>(l: &mut KVec<Weak<T>>, r: &Arc<T>) -> KernelResult<()> {
    prune(l);
    if !l.iter().any(|w| core::ptr::eq(w.as_ptr(), Arc::as_ptr(r))) {
        l.try_push(Arc::downgrade(r))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn polled_list_stays_bounded() {
        let mut l: KVec<Weak<u32>> = KVec::new();
        let keep = Arc::new(0u32);
        for i in 0..1000 {
            let r = Arc::new(i);
            note_live(&mut l, &r).unwrap();
            note_live(&mut l, &keep).unwrap();
            assert!(l.len() <= 2, "list grew to {}", l.len());
        }
        drop(keep);
        prune(&mut l);
        assert!(l.is_empty());
    }

    /// A request queued while (or after) the task cancels gets the
    /// cancelled io-wq or ECANCELED, never a new one; exec allows one
    #[test]
    fn no_new_io_wq_in_cancel() {
        let slot: WqSlot<u32> = WqSlot::new();
        let first = slot.get_or_make(|| Ok(Arc::new(1))).unwrap();
        let wq = slot.cancel_start().unwrap();
        assert!(Arc::ptr_eq(&wq, &first));
        let again = slot
            .get_or_make(|| panic!("new io-wq during cancel"))
            .unwrap();
        assert!(Arc::ptr_eq(&again, &first));
        assert!(slot.cancel_end(false).is_some());
        let after = slot.get_or_make(|| panic!("new io-wq after exit"));
        assert_eq!(after.err(), Some(KernelError::Canceled));
        // No io-wq when the cancel began: none is made during it either
        let s2: WqSlot<u32> = WqSlot::new();
        assert!(s2.cancel_start().is_none());
        let r = s2.get_or_make(|| panic!("new io-wq during cancel"));
        assert_eq!(r.err(), Some(KernelError::Canceled));
        assert!(s2.cancel_end(true).is_none());
        assert_eq!(*s2.get_or_make(|| Ok(Arc::new(2))).unwrap(), 2);
    }
}
