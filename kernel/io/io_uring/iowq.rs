//! io-wq: the worker threads of a task's io_uring requests that would
//! block (Linux io_uring/io-wq.c)
//!
//! A request whose nonblocking attempt would wait, or that asks for it
//! (IOSQE_ASYNC), or an operation Linux always runs asynchronously
//! (fsync, statx, openat, ...), a link chain, or a request a drain held
//! back is queued on its submitter's io-wq and run to its end, blocking,
//! by a worker (Linux io_queue_iowq -> io_wq_enqueue). Workers are io
//! threads of the submitter's process (`task::fork::create_io_thread`,
//! Linux create_io_thread): they share its mm, descriptors and fs
//! context. Each request runs with the credentials its submitter had
//! when it was queued (`task::override_creds`, Linux io_prep_async_work's
//! req->creds and io_issue_sqe's override_creds), not the worker's own,
//! which are the owner's at the worker's creation: a submitter that
//! dropped privilege since does not get it back through a worker.
//!
//! Two pools (Linux io_wq_acct): bounded work (regular files and block
//! devices), at most four workers per CPU, and unbounded work (pipes,
//! sockets, ...), up to RLIMIT_NPROC, since each may block for good.
//! Workers start on demand, when the pool has none idle, by the owner;
//! asked from another context (a worker, another task's completion), the
//! owner starts them in a task_work callback (Linux create_worker_cb).
//! They exit after five idle seconds, but a pool's last one (Linux
//! WORKER_IDLE_TIMEOUT, IO_WORKER_F_FIXED). At the owner's exit or exec
//! (`cancel`) the queued work ends with ECANCELED, running workers are
//! interrupted (TIF_NOTIFY_SIGNAL: a blocking operation ends with EINTR,
//! Linux io_wq_cancel_running) and the owner waits until every worker is
//! gone (Linux io_wq_exit_start, io_wq_put_and_exit); SIGKILL (a group
//! exit, exec's de_thread) ends them too.
//!
//! IORING_OP_ASYNC_CANCEL finds a request here (`IoWq::cancel_work`,
//! Linux io_wq_cancel_cb): queued, it ends unrun, ECANCELED; running,
//! its worker is told and interrupted. Each worker keeps the request it
//! runs (`IoWorker.cur`, Linux cur_work) for that.
//!
//! Locking: `Acct.q` and `IoWq.workers` are Spinlocks, thread context
//! (no work is queued from an interrupt handler: completions go through
//! the task context first), each with one leaf under it, a worker's
//! `IoWorker.cur`; workers are started and woken after they are
//! released. Work comes boxed (`Work::new`) and a worker's node
//! is allocated when it is started (Linux create_io_worker), so nothing
//! allocates under them.

use alloc::boxed::Box;
use alloc::sync::{Arc, Weak};
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use super::IoRing;
use super::req::{self, IoReq, run_chain};
use crate::sync::Spinlock;
use crate::sync::waitqueue::WaitQueue;
use crate::task::current::current;
use crate::task::task_work::{TaskWork, WorkHead, task_work_run};
use crate::task::tasklist::{TaskRef, task_ref};
use crate::util::error::{KernelError, KernelResult};
use crate::util::kalloc::{try_arc, try_box_uninit};
use crate::util::list::{ArcList, BoxList, Link};

/// A worker idle this long exits, unless it is its pool's last (Linux
/// WORKER_IDLE_TIMEOUT: 5 s)
const IDLE_MS: u64 = 5000;

/// What a worker runs
pub enum WorkKind {
    /// An asynchronous O_DIRECT request whose nonblocking issue would
    /// wait: issued again, blocking (its end comes through its bios)
    Dio(Arc<IoReq>),
    /// An operation (or intrusive link chain head when `req.in_chain`) run to
    /// its end
    Req(Arc<IoReq>),
}

/// A queued work item (Linux io_wq_work on its acct's work_list)
pub struct Work {
    link: Link,
    kind: WorkKind,
}

crate::adapter!(WorkAdapter, Work, link);

/// Room for a work item (Linux embeds io_wq_work in the request)
pub struct WorkSlot(Box<core::mem::MaybeUninit<Work>>);

impl WorkSlot {
    /// The work item, for a queue
    pub fn put(self, kind: WorkKind) -> Box<Work> {
        Box::write(
            self.0,
            Work {
                link: Link::new(),
                kind,
            },
        )
    }
}

impl Work {
    /// Room for one: the only allocation, before any lock, and before
    /// its requests are given up. Without it they are still the
    /// caller's to end, counted in flight until their CQEs are posted.
    pub fn slot() -> KernelResult<WorkSlot> {
        try_box_uninit().map(WorkSlot)
    }

    /// The request a cancel finds it by: its own, or a chain's first
    /// (Linux queues a chain's head; its links hang off that)
    fn head(&self) -> Option<&IoReq> {
        match &self.kind {
            WorkKind::Dio(r) | WorkKind::Req(r) => Some(r),
        }
    }

    /// Whether this work item belongs to the unbound io-wq pool.
    fn unbound(&self) -> bool {
        match &self.kind {
            WorkKind::Dio(_) => false,
            WorkKind::Req(o) => req::chain_unbound(o),
        }
    }

    /// Run it to its end in the worker `w`; unrun (ECANCELED) if a
    /// cancel found it there first (Linux io_wq_submit_work:
    /// IO_WQ_WORK_CANCEL). Chains handle cancellation per link in
    /// `run_chain` so `IOSQE_IO_HARDLINK` tails still execute.
    fn run(self, w: &Running<'_>) {
        match self.kind {
            WorkKind::Dio(r) => {
                if w.canceled() {
                    r.dio_cancel();
                } else {
                    r.dio_issue_blocking();
                }
            }
            WorkKind::Req(o) if o.in_chain => run_chain(o, w),
            WorkKind::Req(o) => {
                if w.canceled() {
                    o.cancel();
                } else {
                    o.run(w);
                }
            }
        }
    }

    /// Unwrap the work payload without running or cancelling it.
    pub(super) fn into_kind(self) -> WorkKind {
        self.kind
    }

    /// Its requests hold their task again: a chain that was parked
    /// behind an armed poll or timeout is queued
    pub(super) fn count_tctx(&self) {
        if let WorkKind::Req(head) = &self.kind {
            for r in req::iter_chain(head) {
                r.count_tctx();
            }
        }
    }

    /// End it unrun: ECANCELED (Linux io_wq_cancel_cb)
    pub(super) fn cancel(self) {
        match self.kind {
            WorkKind::Dio(r) => r.dio_cancel(),
            WorkKind::Req(o) => IoReq::cancel_chain(o),
        }
    }
}

/// What a cancel looks for: a ring's requests with a user_data (Linux
/// io_cancel_data, as io_cancel_req_match reads it by user_data)
#[derive(Clone, Copy)]
pub struct Target<'a> {
    pub ring: &'a IoRing,
    pub user_data: u64,
}

impl Target<'_> {
    fn is(&self, ring: &IoRing, user_data: u64) -> bool {
        core::ptr::eq(self.ring, ring) && self.user_data == user_data
    }

    fn is_req(&self, r: Option<&IoReq>) -> bool {
        r.is_some_and(|r| self.is(&r.ring, r.user_data))
    }
}

/// What a cancel found on an io-wq (Linux enum io_wq_cancel, counted
/// for IORING_ASYNC_CANCEL_ALL)
#[derive(Default)]
pub struct Found {
    /// Ended ECANCELED: queued work, unrun (IO_WQ_CANCEL_OK), and
    /// requests interrupted in the wait Linux arms a poll for
    pub ended: u32,
    /// Running otherwise: told, and interrupted if they sleep
    /// (IO_WQ_CANCEL_RUNNING)
    pub running: u32,
}

/// One pool (Linux io_wq_acct)
struct Acct {
    q: Spinlock<AcctQ>,
    /// Its workers wait here for work
    wait: WaitQueue,
}

struct AcctQ {
    list: BoxList<WorkAdapter>,
    workers: u32,
    idle: u32,
    /// A worker was asked for from a context that cannot start one
    want: bool,
}

impl Acct {
    const fn new() -> Self {
        Self {
            q: Spinlock::new(AcctQ {
                list: BoxList::new(),
                workers: 0,
                idle: 0,
                want: false,
            }),
            wait: WaitQueue::new(),
        }
    }
}

/// A task's io-wq (Linux struct io_wq)
pub struct IoWq {
    /// Bounded (0) and unbounded (1) work
    accts: [Acct; 2],
    /// The submitter whose process the workers join
    owner: Weak<crate::task::Task>,
    /// Itself, for the workers it starts
    me: spin::Once<Weak<IoWq>>,
    /// The owner exits or execs: nothing more runs
    exiting: AtomicBool,
    /// The running workers, to interrupt them at `cancel` (Linux
    /// wq->all_list through io_worker.all_list): each links itself, its
    /// node allocated when it was started
    workers: Spinlock<ArcList<WorkerLink>>,
    /// Woken when a worker exits
    gone: WaitQueue,
    /// Queued on the owner to start workers asked for elsewhere
    spawn: Arc<WorkHead>,
    /// Queues `spawn` again after a creation a signal interrupted
    /// (Linux queue_create_worker_retry's delayed work)
    retry: Arc<crate::sync::IrqSpinlock<crate::task::workqueue::DelayedWork>>,
    /// Creations retried since the last that worked (Linux
    /// io_worker.init_retries)
    retries: AtomicU32,
}

/// Most retries of an interrupted worker creation (Linux
/// WORKER_INIT_LIMIT)
const WORKER_INIT_LIMIT: u32 = 3;

impl TaskWork for IoWq {
    /// Start the workers asked for from other contexts (Linux
    /// create_worker_cb), in the owner
    fn run(&self) {
        for i in 0..2 {
            let start = core::mem::replace(&mut self.accts[i].q.lock().want, false);
            if start {
                self.start(i);
            }
        }
    }
}

impl IoWq {
    /// The current task's io-wq
    pub fn new() -> KernelResult<Arc<Self>> {
        let spawn = try_arc(WorkHead::new())?;
        let owner = Arc::downgrade(&task_ref(&current()));
        let (o, s) = (owner.clone(), spawn.clone());
        let retry = crate::task::workqueue::DelayedWork::try_new(move || {
            if let Some(t) = o.upgrade() {
                let _ = s.queue(&t);
            }
        })
        .and_then(|dw| try_arc(crate::sync::IrqSpinlock::new(dw)))?;
        let wq = try_arc(Self {
            accts: [Acct::new(), Acct::new()],
            owner,
            me: spin::Once::new(),
            exiting: AtomicBool::new(false),
            workers: Spinlock::new(ArcList::new()),
            gone: WaitQueue::new(),
            spawn: spawn.clone(),
            retry,
            retries: AtomicU32::new(0),
        })?;
        wq.me.call_once(|| Arc::downgrade(&wq));
        let weak: Weak<dyn TaskWork> = Arc::downgrade(&wq) as Weak<Self>;
        spawn.set_work(weak);
        Ok(wq)
    }

    /// Most workers of pool `i` (Linux: bounded 4 per CPU, unbounded
    /// RLIMIT_NPROC)
    fn max(i: usize) -> u32 {
        if i == 0 {
            4 * crate::cpu::num_online_cpus()
        } else {
            let n = crate::task::rlimit::rlimit(crate::task::rlimit::RLIMIT_NPROC);
            u32::try_from(n).unwrap_or(u32::MAX).max(1)
        }
    }

    /// Queue `w` (`unbound`: on a file that may block for good) and make
    /// sure a worker comes for it (Linux io_wq_enqueue); thread context.
    /// After `cancel` it ends unrun (ECANCELED).
    pub fn queue(&self, w: Box<Work>, unbound: bool) {
        if self.exiting.load(Ordering::Acquire) {
            return (*w).cancel();
        }
        let i = usize::from(unbound);
        let a = &self.accts[i];
        let start = {
            let mut q = a.q.lock();
            // Re-check `exiting` under `a.q` so a concurrent `cancel()`
            // cannot drain `q.list` and finish before `w` is pushed.
            if self.exiting.load(Ordering::Acquire) {
                drop(q);
                return (*w).cancel();
            }
            q.list.push_back(w);
            q.idle == 0 && q.workers < Self::max(i)
        };
        if start {
            self.ask_start(i);
        }
        a.wait.wake_one();
    }

    /// Start a worker of pool `i`: here in the owner, else through its
    /// callback
    fn ask_start(&self, i: usize) {
        let Some(owner) = self.owner.upgrade() else {
            return;
        };
        if core::ptr::eq(Arc::as_ptr(&owner), &raw const *current()) {
            self.start(i);
            return;
        }
        self.accts[i].q.lock().want = true;
        let _ = self.spawn.queue(&owner);
    }

    /// Start a worker of pool `i` in the owner's process (Linux
    /// create_io_worker); the owner runs this
    fn start(&self, i: usize) {
        #[cfg(test)]
        {
            // Host unit tests have no kernel scheduler / `create_io_thread`;
            // tests drive queued work explicitly via `drain_for_test()`.
            let _ = i;
            return;
        }
        #[cfg(not(test))]
        {
            let Some(wq) = self.me.get().and_then(Weak::upgrade) else {
                return;
            };
            {
                let mut q = self.accts[i].q.lock();
                if self.exiting.load(Ordering::Acquire)
                    || q.workers >= Self::max(i)
                    || q.list.is_empty()
                {
                    return;
                }
                q.workers += 1;
            }
            let started = try_arc(IoWorker::new())
                .and_then(|worker| try_arc(WorkerArg { wq, i, worker }))
                .and_then(|a| {
                    let a: Arc<dyn core::any::Any + Send + Sync> = a;
                    crate::task::fork::create_io_thread(worker, a)
                });
            if started.is_ok() {
                self.retries.store(0, Ordering::Relaxed);
            }
            if let Err(e) = started {
                if self.should_retry(e) {
                    // Asked again a little later, the signal handled by
                    // then (Linux queue_create_worker_retry: 5 ms per try)
                    {
                        let mut q = self.accts[i].q.lock();
                        q.workers -= 1;
                        q.want = true;
                    }
                    let n = self.retries.fetch_add(1, Ordering::Relaxed) + 1;
                    let ticks = crate::task::sched::ms_to_ticks(u64::from(n) * 5).max(1);
                    crate::task::workqueue::SYSTEM_WQ.queue_delayed_work(self.retry.clone(), ticks);
                    return;
                }
                let orphans = {
                    let mut q = self.accts[i].q.lock();
                    q.workers -= 1;
                    // None left to run them: they end unrun
                    if q.workers == 0 {
                        core::mem::take(&mut q.list)
                    } else {
                        BoxList::new()
                    }
                };
                cancel_all(orphans);
            }
        }
    }

    /// Execute all currently queued work items synchronously (host unit tests).
    #[cfg(test)]
    pub(super) fn drain_for_test(&self) {
        let me = IoWorker::new();
        loop {
            let mut ran = false;
            for a in &self.accts {
                loop {
                    // Unlocked before the work runs: it may queue more
                    let next = a.q.lock().list.pop_front();
                    let Some(w) = next else {
                        break;
                    };
                    ran = true;
                    if self.exiting.load(Ordering::Acquire) {
                        (*w).cancel();
                    } else {
                        drop(me.set(w.head()));
                        (*w).run(&Running(&me));
                        drop(me.set(None));
                    }
                }
            }
            if !ran {
                break;
            }
        }
    }

    /// A worker creation that failed with `e` is tried again (Linux
    /// io_should_retry_thread): a signal the owner had to handle first
    /// (copy_process's ERESTARTNOINTR), or no memory or pid for now
    /// (EAGAIN), a few times, unless the owner is dying
    fn should_retry(&self, e: KernelError) -> bool {
        let retryable = matches!(
            e,
            KernelError::WouldBlock
                | KernelError::RestartSys
                | KernelError::RestartNoIntr
                | KernelError::RestartNoHand
        );
        retryable
            && !crate::signal::fatal_signal_pending()
            && !self.exiting.load(Ordering::Acquire)
            && self.retries.load(Ordering::Relaxed) < WORKER_INIT_LIMIT
    }

    /// Cancel `t`'s work (Linux io_wq_cancel_cb): the first found, or
    /// (`all`) all of it. Queued work ends unrun, ECANCELED. A worker
    /// that runs it is told and interrupted (TIF_NOTIFY_SIGNAL, as
    /// Linux __io_wq_worker_cancel): a request in the wait Linux arms a
    /// poll for ends ECANCELED, as that poll's cancel would end it;
    /// any other ends as its operation does.
    pub fn cancel_work(&self, t: Target<'_>, all: bool) -> Found {
        let mut found = Found::default();
        let mut gone = BoxList::new();
        for a in &self.accts {
            let mut q = a.q.lock();
            if all {
                q.list.move_if(&mut gone, |w| t.is_req(w.head()));
            } else if gone.is_empty()
                && let Some(w) = q.list.remove_first(|w| t.is_req(w.head()))
            {
                gone.push_back(w);
            }
        }
        let mut requeue: BoxList<WorkAdapter> = BoxList::new();
        while let Some(mut w) = gone.pop_front() {
            found.ended += 1;
            match &mut w.kind {
                WorkKind::Req(head)
                    if head.in_chain
                        && head.sqe_flags & super::abi::IOSQE_IO_HARDLINK != 0
                        && head.has_next() =>
                {
                    if let Some(next) = IoReq::take_next(head) {
                        let old_head = core::mem::replace(head, next);
                        old_head.cancel();
                        requeue.push_back(w);
                    } else {
                        (*w).cancel();
                    }
                }
                _ => (*w).cancel(),
            }
        }
        if found.ended == 0 || all {
            self.cancel_running(t, all, &mut found);
        }
        while let Some(w) = requeue.pop_front() {
            let unbound = w.unbound();
            self.queue(w, unbound);
        }
        found
    }

    /// Tell the workers that run `t`'s requests, one or (`all`) each
    fn cancel_running(&self, t: Target<'_>, all: bool, found: &mut Found) {
        // Woken after `workers` and `cur` are released
        let mut wq = crate::task::sched::wake_q::WakeQ::new();
        {
            let workers = self.workers.lock();
            for w in workers.iter() {
                let mut c = w.cur.lock();
                let Some(task) = w.task.get() else { continue };
                if !c.tell(t, all) {
                    continue;
                }
                task.set_tif(crate::task::tif::NOTIFY_SIGNAL);
                wq.add_safe(task.clone());
                if c.pollable {
                    found.ended += 1;
                } else {
                    found.running += 1;
                }
                if !all {
                    break;
                }
            }
        }
        wq.wake();
    }

    /// The owner exits or execs (Linux io_wq_exit_start, the cancel of
    /// queued and running work, io_wq_put_and_exit): queued work ends with
    /// ECANCELED, running workers are interrupted, and this waits until
    /// every worker is gone
    pub fn cancel(&self) {
        self.exiting.store(true, Ordering::Release);
        for a in &self.accts {
            let l = core::mem::take(&mut a.q.lock().list);
            cancel_all(l);
            a.wait.wake_all();
        }
        // Collect tasks onto a WakeQ under leaf `self.workers` and wake
        // after releasing `self.workers` (preserves leaf discipline).
        let mut wq = crate::task::sched::wake_q::WakeQ::new();
        {
            let workers = self.workers.lock();
            for w in workers.iter() {
                if let Some(t) = w.task.get() {
                    t.set_tif(crate::task::tif::NOTIFY_SIGNAL);
                    wq.add_safe(t.clone());
                }
            }
        }
        wq.wake();
        while !self.none_left() {
            // The workers' ends may need this task's callbacks
            task_work_run();
            self.gone.wait_event_timeout(|| self.none_left(), 1);
        }
    }

    fn none_left(&self) -> bool {
        self.accts.iter().all(|a| a.q.lock().workers == 0)
    }
}

/// End every item of `l` unrun
fn cancel_all(mut l: BoxList<WorkAdapter>) {
    while let Some(w) = l.pop_front() {
        (*w).cancel();
    }
}

/// A worker (Linux struct io_worker), allocated before it starts
struct IoWorker {
    link: Link,
    task: spin::Once<TaskRef>,
    /// The request it runs (Linux io_worker.cur_work under its lock):
    /// a spin leaf under `Acct.q` (it takes work) and `IoWq.workers`
    /// (a cancel's walk)
    cur: Spinlock<Cur>,
}

impl IoWorker {
    fn new() -> Self {
        Self {
            link: Link::new(),
            task: spin::Once::new(),
            cur: Spinlock::new(Cur::default()),
        }
    }

    /// It runs `req` now (None: nothing); what it ran, for the caller
    /// to drop with no lock held (it holds a ring)
    #[must_use]
    fn set(&self, req: Option<&IoReq>) -> Cur {
        let new = req.map_or_else(Cur::default, Cur::of);
        core::mem::replace(&mut *self.cur.lock(), new)
    }
}

/// The request a worker runs, as a cancel finds it
#[derive(Default)]
struct Cur {
    /// Its ring and user_data; None between requests
    req: Option<(Arc<IoRing>, u64)>,
    /// It waits where Linux arms a poll (`IoReq::waits_pollable`): a
    /// cancel that interrupts the wait ends it ECANCELED
    pollable: bool,
    /// A cancel found it (Linux IO_WQ_WORK_CANCEL)
    canceled: bool,
}

impl Cur {
    fn of(r: &IoReq) -> Self {
        Self {
            req: Some((r.ring.clone(), r.user_data)),
            pollable: r.waits_pollable(),
            canceled: false,
        }
    }

    /// A cancel of `t` looks at it: true if it is `t`'s and is told
    /// now. One told before is told again unless its end is settled:
    /// the cancel counts each once (`all`, Linux's cancel sequence),
    /// or it ends ECANCELED (the poll Linux would have removed is not
    /// found a second time)
    fn tell(&mut self, t: Target<'_>, all: bool) -> bool {
        let mine = self.req.as_ref().is_some_and(|(r, ud)| t.is(r, *ud));
        if !mine || (self.canceled && (all || self.pollable)) {
            return false;
        }
        self.canceled = true;
        true
    }
}

/// A worker as the request it runs sees it
pub struct Running<'a>(&'a IoWorker);

impl Running<'_> {
    /// The worker goes on to `req`, a chain's next member (Linux sets
    /// cur_work for each linked request)
    pub fn begin(&self, req: &IoReq) {
        let old = self.0.set(Some(req));
        // The interrupt of a cancel of the last one is not this one's
        if old.canceled {
            task_work_run();
        }
    }

    /// Whether a cancel found the request it runs
    pub fn canceled(&self) -> bool {
        self.0.cur.lock().canceled
    }

    /// The result `v` of the request it runs, as its CQE has it:
    /// ECANCELED for a wait that a cancel interrupted where Linux would
    /// have cancelled the request's poll
    pub fn result(&self, v: i32) -> i32 {
        let c = self.0.cur.lock();
        let intr = [KernelError::Interrupted, KernelError::RestartSys]
            .into_iter()
            .any(|e| v == e.to_errno_neg());
        if c.canceled && c.pollable && intr {
            KernelError::Canceled.to_errno_neg()
        } else {
            v
        }
    }
}

crate::adapter!(WorkerLink, IoWorker, link);

/// What a worker is started with
struct WorkerArg {
    wq: Arc<IoWq>,
    i: usize,
    worker: Arc<IoWorker>,
}

/// A worker: its pool's work until it is idle too long (and not the
/// last), the owner cancels, or SIGKILL (Linux io_wq_worker)
fn worker(arg: Arc<dyn core::any::Any + Send + Sync>) {
    let Ok(arg) = arg.downcast::<WorkerArg>() else {
        return;
    };
    let (wq, i) = (&arg.wq, arg.i);
    let me = &arg.worker;
    me.task.call_once(|| task_ref(&current()));
    wq.workers.lock().push_back(me.clone());
    let decremented = work_loop(wq, i, me);
    let gone = {
        let mut l = wq.workers.lock();
        // SAFETY: only this worker links its node, on this list, above
        unsafe { l.remove(me) }
    };
    drop(gone);
    // The last one out with work left (a kill raced a queue): it ends.
    // Idle-timeout exits already decremented `q.workers` under `a.q.lock()`
    // while deciding to exit so two idle workers cannot race to 0.
    let orphans = {
        let mut q = wq.accts[i].q.lock();
        if !decremented {
            q.workers -= 1;
        }
        if q.workers == 0 {
            core::mem::take(&mut q.list)
        } else {
            BoxList::new()
        }
    };
    cancel_all(orphans);
    wq.gone.wake_all();
}

/// Returns `true` if `q.workers` was already decremented under `a.q.lock()`.
fn work_loop(wq: &IoWq, i: usize, me: &IoWorker) -> bool {
    let a = &wq.accts[i];
    loop {
        // An interrupt at cancel arrives as a callback flag: consumed here
        task_work_run();
        if crate::signal::fatal_signal_pending() || wq.exiting.load(Ordering::Acquire) {
            return false;
        }
        // A cancel finds the work on the queue or, from the same
        // instant, as this worker's (Linux io_worker_handle_work sets
        // next_work under acct->lock)
        let (w, old) = {
            let mut q = a.q.lock();
            let w = q.list.pop_front();
            let old = w.as_ref().map(|w| me.set(w.head()));
            (w, old)
        };
        drop(old);
        if let Some(w) = w {
            (*w).run(&Running(me));
            drop(me.set(None));
            continue;
        }
        a.q.lock().idle += 1;
        let ticks = crate::task::sched::ms_to_ticks(IDLE_MS);
        let left = a.wait.wait_event_interruptible_timeout(
            || {
                !a.q.lock().list.is_empty()
                    || wq.exiting.load(Ordering::Acquire)
                    || crate::signal::fatal_signal_pending()
            },
            ticks,
        );
        let mut q = a.q.lock();
        q.idle -= 1;
        // Idle too long: decrement `q.workers` right here under `a.q.lock()`
        // so concurrent idle workers cannot both see `workers > 1` and exit
        // together leaving 0 workers.
        if matches!(left, Ok(0)) && q.list.is_empty() && q.workers > 1 {
            q.workers -= 1;
            return true;
        }
    }
}
