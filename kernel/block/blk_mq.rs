//! blk-mq-lite: per-CPU software queues feeding hardware queues
//!
//! Linux reference: `block/blk-mq.c` (plugging and request merging live in
//! `block/plug.rs` and `block/request.rs`; no I/O scheduler or cross-queue
//! shared tags).
//!
//! A submitter wraps its bio in a [`Request`] (or merges it into a plugged
//! request), places the request on its CPU's software queue (Linux
//! `blk_mq_ctx`), then runs the hardware queue that CPU maps to (Linux
//! `blk_mq_hw_ctx`; consecutive CPUs share one via `util::group_cpus`, as
//! Linux `blk_mq_map_queues` and a driver's interrupt affinity map them):
//! the software queues of that hardware queue with requests pending (its
//! `ctx_map` bitmap, Linux `blk_mq_hctx_mark_pending` / `flush_busy_ctxs`)
//! are spliced onto its dispatch list and the driver's `queue_rq` takes
//! requests until it is full. The driver's interrupt handler calls
//! [`BlkMq::complete`]: finished requests are collected, the dispatch list is
//! run again (room was freed: Linux restarts the queue from completion), and
//! each finished request completes its owned bios after the lock is dropped.
//!
//! ## Locking (doc/LOCKING.md 3.10)
//!
//! - Software queue (`ctx`): `IrqSpinlock<RequestList>`, one per CPU, leaf;
//!   taken by submitters, and by a completion that sends a post-flush.
//!   Its pending bit in the hardware queue's `ctx_map` is set and
//!   cleared under it; a run that misses a bit being set is followed by
//!   the submitter's own run.
//! - Hardware queue: one `IrqSpinlock` over the dispatch list and the
//!   driver's queue state (for virtio-blk the virtqueue: Linux
//!   `virtio_blk_vq.lock`), taken in thread context (dispatch) and in
//!   the driver's IRQ handler (completion): a software queue is
//!   never locked under it, and `queue_rq`/`complete` must not allocate,
//!   sleep or take other locks (MMIO and DMA map/unmap only, which take
//!   at most a swiotlb area's lock).
//! - `Request::complete` (`end_io`) runs after the hardware queue lock is
//!   released.
//!
//! A bio the driver has no room for goes back to the dispatch list. A
//! completion on that hardware queue runs it again, which is enough if
//! what it lacks is the queue's own (`Queued::Busy`). What others hold
//! too (`Queued::Resource`: memory to map it, a controller queue shared
//! by several disks) may come free with nothing in flight here: kblockd
//! runs the queue again a moment later as well.
//!
//! ## Removal (Linux del_gendisk: blk_queue_start_drain,
//! blk_mq_freeze_queue_wait; the driver's blk_mq_free_tag_set)
//!
//! `start_drain` marks every hardware queue dying under its lock and
//! runs it: from then on nothing reaches `queue_rq`, and every request
//! not yet started (on a software queue, parked for kblockd, or on the
//! dispatch list) ends with EIO, as do new ones. `drain` sleeps on
//! `drained` until every request taken (`get_rq`, counted per hardware
//! queue until its end: Linux q_usage_counter) has ended; the end that
//! empties a count wakes. `release` then hands the driver's queue state
//! back to its remove, which stops the device and frees the rings; a
//! kblockd run still queued holds the `BlkMq` and finds no driver queue.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use alloc::sync::{Arc, Weak};

use crate::sync::IrqSpinlock;
use crate::sync::Spinlock;
use crate::sync::waitqueue::WaitQueue;
use crate::task::workqueue::{
    DelayedWork, Work, Workqueue, wq_flags::WQ_HIGHPRI, wq_flags::WQ_MEM_RECLAIM,
};
use crate::util::cpumask::NR_CPUS;
use crate::util::kalloc::try_arc;
use crate::util::kmem::KVec;

use super::bio::{Bio, BioFlags, bio_io_error};
use super::request::{Request, RequestList};
use crate::util::error::KernelError;
use crate::util::group_cpus::{first_cpu, group_of};

/// Result of `MqOps::queue_rq` (Linux blk_status_t of queue_rq)
pub enum Queued {
    Started,
    /// The hardware queue is full: retried when one of its requests
    /// completes, so only if there is one in flight (Linux
    /// BLK_STS_DEV_RESOURCE)
    Busy(Box<Request>),
    /// Something this queue does not own is used up: retried then, and
    /// after `RESOURCE_DELAY` (Linux BLK_STS_RESOURCE)
    Resource(Box<Request>),
    /// Cannot be issued: ended with the error
    Failed(Box<Request>, KernelError),
}

/// Driver side of one hardware queue (Linux blk_mq_ops + hctx->driver_data)
///
/// Called with the hardware queue lock held, possibly in hardirq
/// context: no allocation, no sleeping, no other locks.
pub trait MqOps: Send {
    /// Start `rq`
    fn queue_rq(&mut self, rq: Box<Request>) -> Queued;
    /// Notify the device of the requests just queued (Linux commit_rqs)
    fn commit(&mut self);
    /// Move finished requests, status set, to `done`
    fn complete(&mut self, done: &mut RequestList);
    /// Requests it can have started at once (Linux tag set queue_depth)
    fn depth(&self) -> usize;
    /// The driver's own type, for its remove to take apart (`release`)
    #[expect(
        dead_code,
        reason = "implemented by ModMqOps in module/drv_exports/blk.rs"
    )]
    fn into_any(self: Box<Self>) -> Box<dyn core::any::Any + Send>;
}

/// Cache-line-aligned wrapper preventing false sharing across per-CPU /
/// per-hctx slots in `BlkMq` (`ctxs`, `hctxs`, `rqs`, `polls`).
#[repr(align(64))]
struct CacheAligned<T>(T);

impl<T> core::ops::Deref for CacheAligned<T> {
    type Target = T;
    #[inline]
    fn deref(&self) -> &T {
        &self.0
    }
}

struct HwState {
    /// Requests taken from the software queues, not yet started
    dispatch: RequestList,
    /// The driver's queue; None once released
    ops: Option<Box<dyn MqOps>>,
}

impl HwState {
    /// Start what fits; failed requests go to `done`. True if it stopped for
    /// `Queued::Resource`: the queue must run again after a while.
    fn dispatch(&mut self, dying: bool, done: &mut RequestList) -> bool {
        let Some(ops) = self.ops.as_mut().filter(|_| !dying) else {
            while let Some(mut rq) = self.dispatch.pop() {
                rq.set_status(Err(KernelError::Io));
                done.push(rq);
            }
            return false;
        };
        let mut n = 0;
        let mut again = false;
        while let Some(rq) = self.dispatch.pop() {
            match ops.queue_rq(rq) {
                Queued::Started => n += 1,
                Queued::Busy(r) => {
                    self.dispatch.push_front(r);
                    break;
                }
                Queued::Resource(r) => {
                    self.dispatch.push_front(r);
                    again = true;
                    break;
                }
                Queued::Failed(mut r, e) => {
                    r.set_status(Err(e));
                    done.push(r);
                }
            }
        }
        if n > 0 {
            ops.commit();
        }
        again
    }
}

/// A hardware queue over the driver queue `ops`
fn hw_state(ops: Box<dyn MqOps>) -> CacheAligned<IrqSpinlock<HwState>> {
    CacheAligned(IrqSpinlock::new(HwState {
        dispatch: RequestList::new(),
        ops: Some(ops),
    }))
}

/// End every request of `l` (no queue lock held): how many
fn end_all(l: &mut RequestList) -> usize {
    let mut n = 0;
    while let Some(rq) = l.pop() {
        rq.complete();
        n += 1;
    }
    n
}

/// The software and hardware queues of one request queue
pub struct BlkMq {
    ctxs: Vec<CacheAligned<IrqSpinlock<RequestList>>>,
    /// Never empty (`new` refuses that): `map` divides by its length
    hctxs: Vec<CacheAligned<IrqSpinlock<HwState>>>,
    /// Per hardware queue, a bit per software queue mapped to it with
    /// bios pending (bit `cpu - ` its group's first CPU; Linux
    /// hctx->ctx_map)
    ctx_maps: Vec<Box<[AtomicU64]>>,
    /// `drain` waits here (Linux mq_freeze_wq)
    drained: WaitQueue,
    /// Per hardware queue, requests taken and not yet ended (Linux tags
    /// in use: a lock-free count, as Linux's sbitmap), and the driver's
    /// depth; a NOWAIT bio finding them all taken ends with EAGAIN
    rqs: Vec<CacheAligned<AtomicUsize>>,
    depth: Vec<usize>,
    /// Per hardware queue, its kblockd runs (Linux hctx->run_work)
    runs: Vec<HctxRun>,
    /// These queues, for the delayed runs (set by `with_polls`)
    me: Arc<spin::Once<Weak<BlkMq>>>,
    /// `start_drain` was called: the request that brings a hardware
    /// queue's count to 0 wakes `drained` (set once), and `dispatch`
    /// fails pending bios with EIO
    dying: AtomicBool,
    /// Poll queues (Linux HCTX_TYPE_POLL): no interrupt; a polled bio
    /// goes straight to one (by CPU, no software queue), and its end is
    /// found by `poll_queues`
    polls: Vec<CacheAligned<IrqSpinlock<HwState>>>,
    /// Polled requests not yet ended
    poll_rqs: AtomicUsize,
}

crate::percpu! {
    /// The block layer's workqueues: one worker per CPU, high priority
    /// (Linux kblockd_workqueue: per-CPU, WQ_MEM_RECLAIM | WQ_HIGHPRI, the
    /// highpri pool's nice -20 workers)
    static KBLOCKD: Workqueue = Workqueue::new("kblockd", WQ_MEM_RECLAIM | WQ_HIGHPRI);
}

/// Start each CPU's kblockd worker, bound to it (Linux blk_dev_init);
/// before any disk
pub fn kblockd_init() {
    for cpu in 0..crate::cpu::nr_cpu_ids() {
        if !crate::task::sched::cpu_has_scheduler(cpu) {
            continue;
        }
        if let Err(e) = KBLOCKD.get(cpu).start(Some(cpu)) {
            crate::printkln!("blk-mq: no kblockd on CPU {} ({:?})", cpu, e);
        }
    }
}

/// CPU `cpu`'s kblockd, once its worker runs
fn kblockd(cpu: u32) -> Option<&'static Workqueue> {
    let wq = KBLOCKD.try_get(cpu)?;
    wq.is_initialized().then_some(wq)
}

/// Ticks before a queue that stopped for `Queued::Resource` runs again
/// (Linux BLK_MQ_RESOURCE_DELAY, 3 ms)
const RESOURCE_DELAY: u64 = 3_u64.div_ceil(crate::task::sched::TICK_MS);

/// A hardware queue's kblockd run: the work item, and a hold on the
/// queues while it is queued (the work drops it after the run)
struct HctxRun {
    work: Arc<IrqSpinlock<Work>>,
    hold: Arc<Spinlock<Option<Arc<BlkMq>>>>,
    /// The run after `RESOURCE_DELAY`, queued from any context: it holds
    /// nothing, and finds the queues gone if they are
    delayed: Arc<IrqSpinlock<DelayedWork>>,
}

impl HctxRun {
    fn new(h: usize, me: &Arc<spin::Once<Weak<BlkMq>>>) -> Result<Self, KernelError> {
        let hold: Arc<Spinlock<Option<Arc<BlkMq>>>> = try_arc(Spinlock::new(None))?;
        let k = hold.clone();
        let work = try_arc(IrqSpinlock::new(Work::new(move || {
            // Taken under the lock, run and dropped unlocked: it may be
            // the queues' last hold
            let mq = k.lock().take();
            if let Some(mq) = mq {
                mq.run(h);
            }
        })))?;
        let me = me.clone();
        let delayed = try_arc(IrqSpinlock::new(DelayedWork::new(move || {
            if let Some(mq) = me.get().and_then(Weak::upgrade) {
                mq.run(h);
            }
        })))?;
        Ok(Self {
            work,
            hold,
            delayed,
        })
    }
}

/// A set of hardware queues (at most one per CPU)
#[derive(Default)]
struct HctxSet([u64; NR_CPUS.div_ceil(64)]);

impl HctxSet {
    fn add(&mut self, h: usize) {
        self.0[h / 64] |= 1 << (h % 64);
    }

    fn iter(&self) -> impl Iterator<Item = usize> + '_ {
        (0..NR_CPUS).filter(|&h| self.0[h / 64] & (1 << (h % 64)) != 0)
    }
}

impl BlkMq {
    /// One hardware queue per element of `ops`; EINVAL for none (Linux
    /// blk_mq_alloc_tag_set refuses nr_hw_queues 0)
    #[cfg(test)]
    pub fn new(ops: Vec<Box<dyn MqOps>>) -> Result<Arc<Self>, KernelError> {
        Self::with_polls(ops, Vec::new())
    }

    /// `new`, plus a poll queue per element of `polls` (Linux the
    /// HCTX_TYPE_POLL map)
    pub fn with_polls(
        ops: Vec<Box<dyn MqOps>>,
        polls: Vec<Box<dyn MqOps>>,
    ) -> Result<Arc<Self>, KernelError> {
        if ops.is_empty() || ops.len() > crate::util::cpumask::NR_CPUS {
            return Err(KernelError::InvalidArgument);
        }
        let n = crate::cpu::nr_cpu_ids() as usize;
        let words = n.div_ceil(ops.len()).div_ceil(64);
        let me = try_arc(spin::Once::new())?;
        let mut runs = KVec::try_with_capacity(ops.len())?;
        for h in 0..ops.len() {
            runs.try_push(HctxRun::new(h, &me)?)?;
        }
        let mq = try_arc(Self {
            runs: runs.into_vec(),
            me,
            dying: AtomicBool::new(false),
            rqs: ops
                .iter()
                .map(|_| CacheAligned(AtomicUsize::new(0)))
                .collect(),
            depth: ops.iter().map(|o| o.depth().max(1)).collect(),
            ctxs: (0..n)
                .map(|_| CacheAligned(IrqSpinlock::new(RequestList::new())))
                .collect(),
            ctx_maps: (0..ops.len())
                .map(|_| (0..words).map(|_| AtomicU64::new(0)).collect())
                .collect(),
            hctxs: ops.into_iter().map(hw_state).collect(),
            drained: WaitQueue::new(),
            polls: polls.into_iter().map(hw_state).collect(),
            poll_rqs: AtomicUsize::new(0),
        })?;
        mq.me.call_once(|| Arc::downgrade(&mq));
        Ok(mq)
    }

    /// It has poll queues (Linux blk_mq_can_poll)
    pub fn can_poll(&self) -> bool {
        !self.polls.is_empty()
    }

    /// Queue the polled `bio` on this CPU's poll queue and dispatch it
    /// (Linux blk_mq_submit_bio with REQ_POLLED: the HCTX_TYPE_POLL
    /// hctx). Only for a queue that `can_poll`.
    pub fn submit_polled(&self, bio: Box<Bio>) {
        // Allocate the `Request` before acquiring the poll hctx spinlock.
        let rq = Request::new(bio);
        let h = crate::cpu::this_id() as usize % self.polls.len();
        self.poll_rqs.fetch_add(1, Ordering::Relaxed);
        let mut failed = RequestList::new();
        {
            let mut hw = self.polls[h].lock();
            hw.dispatch.push(rq);
            // One with no room goes when its poller reaps the queue
            hw.dispatch(self.dying.load(Ordering::Acquire), &mut failed);
        }
        let n = end_all(&mut failed);
        self.put_polled(n);
    }

    /// Reap every poll queue once, restarting dispatch into the freed
    /// room (Linux blk_mq_poll); whether anything ended
    pub fn poll_queues(&self) -> bool {
        let mut n = 0;
        for q in &self.polls {
            let mut done = RequestList::new();
            {
                let mut hw = q.lock();
                let hw = &mut *hw;
                if let Some(ops) = hw.ops.as_mut() {
                    ops.complete(&mut done);
                }
                hw.dispatch(self.dying.load(Ordering::Acquire), &mut done);
            }
            n += end_all(&mut done);
        }
        self.put_polled(n);
        n > 0
    }

    /// `n` polled requests ended; the last of a dying queue wakes `drain`
    fn put_polled(&self, n: usize) {
        if n > 0
            && self.poll_rqs.fetch_sub(n, Ordering::AcqRel) == n
            && self.dying.load(Ordering::Acquire)
        {
            self.drained.wake_all();
        }
    }

    pub fn nr_hw_queues(&self) -> usize {
        self.hctxs.len()
    }

    /// CPUs and hardware queues, for `util::group_cpus`
    fn groups(&self) -> (u32, u32) {
        // Both are at most NR_CPUS resp. a driver's u16 queue count
        (self.ctxs.len() as u32, self.hctxs.len() as u32)
    }

    /// Hardware queue of `cpu` (Linux blk_mq_map_queues)
    fn map(&self, cpu: usize) -> usize {
        let (n, g) = self.groups();
        group_of(cpu as u32, n, g) as usize
    }

    /// `cpu`'s word and bit in its hardware queue's `ctx_map`
    fn ctx_bit(&self, cpu: usize) -> (usize, u64) {
        let (n, g) = self.groups();
        let i = cpu - first_cpu(self.map(cpu) as u32, n, g) as usize;
        (i / 64, 1 << (i % 64))
    }

    /// Reserve a request slot on this CPU's hardware queue for a bio/request
    /// with `flags` (Linux `blk_mq_get_new_requests`, `BLK_MQ_REQ_NOWAIT` for
    /// `BioFlags::NOWAIT`). Returns the software queue CPU index, or `None` if
    /// `NOWAIT` and every tag is taken.
    pub fn alloc_ctx(&self, flags: BioFlags) -> Option<u16> {
        let cpu = crate::cpu::this_id() as usize % self.ctxs.len();
        let h = self.map(cpu);
        let n = &self.rqs[h];
        if flags.contains(BioFlags::NOWAIT) {
            let depth = self.depth[h];
            if n.try_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
                (v < depth).then_some(v + 1)
            })
            .is_err()
            {
                return None;
            }
        } else {
            n.fetch_add(1, Ordering::Relaxed);
        }
        // cpu < NR_CPUS (256)
        Some(cpu as u16)
    }

    /// Take a request slot for `rq` on this CPU's hardware queue; false if it
    /// is NOWAIT and every tag is taken.
    pub fn get_rq(&self, rq: &mut Request) -> bool {
        let Some(cpu) = self.alloc_ctx(rq.flags()) else {
            return false;
        };
        rq.ctx = cpu;
        true
    }

    /// `n` requests of hardware queue `h` ended; the last of a dying
    /// queue wakes `drain`
    fn put_rqs(&self, h: usize, n: usize) {
        if n > 0 {
            let was = self.rqs[h].fetch_sub(n, Ordering::AcqRel);
            debug_assert!(
                was >= n,
                "hardware queue {h}: {n} requests ended, {was} taken"
            );
            if was == n && self.dying.load(Ordering::Acquire) {
                self.drained.wake_all();
            }
        }
    }

    /// Wrap `bio` in a `Request` (thread context; allocates outside any lock)
    /// and queue it; a NOWAIT bio with no free tag ends with EAGAIN without
    /// allocating a `Request`.
    pub fn submit(self: &Arc<Self>, bio: Box<Bio>) {
        let Some(cpu) = self.alloc_ctx(bio.flags) else {
            return bio_io_error(bio, KernelError::WouldBlock);
        };
        let mut rq = Request::new(bio);
        rq.ctx = cpu;
        let mut l = RequestList::new();
        l.push(rq);
        self.submit_list(&mut l, false);
    }

    /// Submit a preallocated `Request` (e.g. a `FlushQueue`'s shared flush)
    /// without allocating — safe in hardirq context when no queue lock is held.
    pub fn submit_rq(self: &Arc<Self>, mut rq: Box<Request>) {
        if !self.get_rq(&mut rq) {
            return rq.complete_with_error(KernelError::WouldBlock);
        }
        let mut l = RequestList::new();
        l.push(rq);
        self.submit_list(&mut l, false);
    }

    /// Queue the requests of `l` (taken by `get_rq` / `alloc_ctx`; a plug's,
    /// Linux `blk_mq_flush_plug_list`), each on its software queue, then run
    /// each hardware queue they reach once: one dispatch, one notify of
    /// the device for the lot (Linux `queue_rqs` / `commit_rqs`). From a
    /// task about to sleep (`from_schedule`) kblockd runs them, so
    /// nothing is dispatched or ended inside `schedule()`
    pub fn submit_list(self: &Arc<Self>, l: &mut RequestList, from_schedule: bool) {
        for h in self.insert(l).iter() {
            if from_schedule {
                self.run_async(h);
            } else {
                self.run(h);
            }
        }
    }

    /// Put the requests of `l` on their software queues: the hardware
    /// queues they reach
    fn insert(&self, l: &mut RequestList) -> HctxSet {
        let mut set = HctxSet::default();
        while let Some(first) = l.pop() {
            let cpu = usize::from(first.ctx) % self.ctxs.len();
            let h = self.map(cpu);
            let (w, bit) = self.ctx_bit(cpu);
            let mut ctx = self.ctxs[cpu].lock();
            ctx.push(first);
            while l.first_ctx() == Some(cpu) {
                if let Some(r) = l.pop() {
                    ctx.push(r);
                }
            }
            self.ctx_maps[h][w].fetch_or(bit, Ordering::Relaxed);
            set.add(h);
        }
        set
    }

    /// Have kblockd run hardware queue `h` on the first CPU it serves,
    /// always the same one (Linux blk_mq_run_hw_queue async,
    /// kblockd_mod_delayed_work_on with blk_mq_hctx_next_cpu, which
    /// stays on a CPU for a batch); synchronously if that kblockd is not
    /// running
    fn run_async(self: &Arc<Self>, h: usize) {
        let (n, g) = self.groups();
        let Some(wq) = kblockd(first_cpu(h as u32, n, g)) else {
            return self.run(h);
        };
        let r = &self.runs[h];
        {
            let mut hold = r.hold.lock();
            if hold.is_none() {
                *hold = Some(self.clone());
            }
        }
        wq.queue_work(r.work.clone());
    }

    /// Have kblockd run hardware queue `h` in a moment, unless it is to
    /// already (Linux blk_mq_delay_run_hw_queue). Any context, no queue
    /// lock held.
    fn run_delayed(&self, h: usize) {
        let (n, g) = self.groups();
        if let Some(wq) = kblockd(first_cpu(h as u32, n, g)) {
            wq.queue_delayed_work(self.runs[h].delayed.clone(), RESOURCE_DELAY);
        }
    }

    /// The hardware queue this CPU submits to
    pub fn this_hctx(&self) -> usize {
        self.map(crate::cpu::this_id() as usize % self.ctxs.len())
    }

    /// Splice the software queues of hardware queue `h` with requests
    /// pending, then dispatch (Linux blk_mq_run_hw_queue)
    fn run(&self, h: usize) {
        let mut batch = RequestList::new();
        let (n, g) = self.groups();
        let first = first_cpu(h as u32, n, g) as usize;
        for (w, word) in self.ctx_maps[h].iter().enumerate() {
            let mut bits = word.load(Ordering::Relaxed);
            while bits != 0 {
                let b = bits.trailing_zeros() as usize;
                bits &= bits - 1;
                let cpu = first + w * 64 + b;
                let mut ctx = self.ctxs[cpu].lock();
                batch.append(&mut ctx);
                word.fetch_and(!(1 << b), Ordering::Relaxed);
            }
        }
        let mut failed = RequestList::new();
        let again = {
            let mut hw = self.hctxs[h].lock();
            hw.dispatch.append(&mut batch);
            hw.dispatch(self.dying.load(Ordering::Acquire), &mut failed)
        };
        if again {
            self.run_delayed(h);
        }
        let n = end_all(&mut failed);
        self.put_rqs(h, n);
    }

    /// Reap hardware queue `h` (the driver's IRQ handler, or polling):
    /// end finished requests and restart dispatch into the freed room
    pub fn complete(&self, h: usize) {
        let mut done = RequestList::new();
        let again = {
            let mut hw = self.hctxs[h].lock();
            let hw = &mut *hw;
            let Some(ops) = hw.ops.as_mut() else { return };
            let mut got = RequestList::new();
            ops.complete(&mut got);
            let mut n = 0;
            while let Some(r) = got.pop() {
                done.push(r);
                n += 1;
            }
            n > 0 && hw.dispatch(self.dying.load(Ordering::Acquire), &mut done)
        };
        if again {
            self.run_delayed(h);
        }
        let n = end_all(&mut done);
        self.put_rqs(h, n);
    }

    /// Reap every hardware queue (polled completion before interrupts
    /// or scheduling work)
    pub fn poll(&self) {
        for h in 0..self.hctxs.len() {
            self.complete(h);
        }
    }

    /// Start nothing more: requests not yet started, on a software
    /// queue (parked for kblockd too) or the dispatch list, end with
    /// EIO (Linux blk_queue_start_drain on a dead disk)
    pub fn start_drain(&self) {
        self.dying.store(true, Ordering::Release);
        for h in 0..self.hctxs.len() {
            self.run(h);
        }
        self.poll_queues();
    }

    /// No request taken is left: every one from `get_rq` has ended
    fn idle(&self) -> bool {
        self.rqs.iter().all(|n| n.load(Ordering::Acquire) == 0)
            && self.poll_rqs.load(Ordering::Acquire) == 0
    }

    /// Sleep until every request taken has ended, started or not
    /// (Linux blk_mq_freeze_queue_wait on q_usage_counter, taken in
    /// submit_bio and dropped at the request's end), polling the poll
    /// queues each tick, as nothing else ends their requests. Thread
    /// context.
    pub fn drain(&self) {
        while !self.idle() {
            self.poll_queues();
            let wait = if self.can_poll() {
                1
            } else {
                crate::task::sched::MAX_SCHEDULE_TIMEOUT
            };
            self.drained.wait_event_timeout(|| self.idle(), wait);
        }
    }

    /// Hand the driver's queue state back after `drain`, for its
    /// remove to stop the device and free the rings (Linux
    /// blk_mq_free_tag_set, then the driver's del_vqs); later
    /// completions and dispatches find no queue. Thread context.
    pub fn release(&self) -> Vec<Box<dyn MqOps>> {
        self.hctxs
            .iter()
            .chain(self.polls.iter())
            .filter_map(|h| h.lock().ops.take())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block::bio::BioOp;

    /// A driver queue of depth 2 that starts nothing
    struct Full;

    impl MqOps for Full {
        fn queue_rq(&mut self, rq: Box<Request>) -> Queued {
            Queued::Busy(rq)
        }
        fn commit(&mut self) {}
        fn complete(&mut self, _done: &mut RequestList) {}
        fn depth(&self) -> usize {
            2
        }
        fn into_any(self: Box<Self>) -> Box<dyn core::any::Any + Send> {
            self
        }
    }

    fn bio(nowait: bool) -> Box<Bio> {
        let mut b = Bio::new(BioOp::Read, 0);
        if nowait {
            b.flags = BioFlags::NOWAIT;
        }
        b
    }

    fn rq(nowait: bool) -> Box<Request> {
        Request::new(bio(nowait))
    }

    /// A NOWAIT request finds no slot once the depth's worth are taken;
    /// others still get one; an ended request frees one
    #[test]
    fn nowait_requests_bounded_by_depth() {
        let mq = BlkMq::new(alloc::vec![Box::new(Full) as Box<dyn MqOps>]).unwrap();
        assert!(mq.get_rq(&mut rq(true)));
        assert!(mq.get_rq(&mut rq(true)));
        assert!(!mq.get_rq(&mut rq(true)));
        assert!(mq.get_rq(&mut rq(false)));
        mq.put_rqs(0, 1);
        assert!(!mq.get_rq(&mut rq(true)));
        mq.put_rqs(0, 1);
        assert!(mq.get_rq(&mut rq(true)));
    }

    /// A request parked on its software queue (as for kblockd) and one
    /// the driver refused (on the dispatch list) both count until they
    /// end: draining fails them with EIO and only then finds the queue
    /// idle (Linux freezes on q_usage_counter, taken in submit_bio)
    #[test]
    fn drain_waits_for_parked_requests() {
        use core::sync::atomic::AtomicU32;
        static EIO: AtomicU32 = AtomicU32::new(0);
        fn done(b: Box<Bio>) {
            if b.status == Err(KernelError::Io) {
                EIO.fetch_add(1, Ordering::Relaxed);
            }
        }
        let mq = BlkMq::new(alloc::vec![Box::new(Full) as Box<dyn MqOps>]).unwrap();
        let mut l = RequestList::new();
        for _ in 0..2 {
            let mut b = bio(false);
            b.end_io = Some(crate::block::bio::BioEndIo::from_fn(done));
            let mut r = Request::new(b);
            assert!(mq.get_rq(&mut r));
            l.push(r);
        }
        // One run reaches the driver (which refuses it), one stays parked
        let mut first = RequestList::new();
        first.push(l.pop().unwrap());
        mq.submit_list(&mut first, false);
        let _ = mq.insert(&mut l);
        assert!(!mq.idle());
        mq.start_drain();
        assert!(mq.idle());
        assert_eq!(EIO.load(Ordering::Relaxed), 2);
        mq.drain();
    }

    /// A driver queue with room for one request: others are refused
    /// (Busy) until it completes
    struct One {
        busy: Option<Box<Request>>,
    }

    impl MqOps for One {
        fn queue_rq(&mut self, rq: Box<Request>) -> Queued {
            if self.busy.is_some() {
                return Queued::Busy(rq);
            }
            self.busy = Some(rq);
            Queued::Started
        }
        fn commit(&mut self) {}
        /// The started request is done
        fn complete(&mut self, done: &mut RequestList) {
            if let Some(r) = self.busy.take() {
                done.push(r);
            }
        }
        fn depth(&self) -> usize {
            4
        }
        fn into_any(self: Box<Self>) -> Box<dyn core::any::Any + Send> {
            self
        }
    }

    /// A request the driver refuses for want of room (virtio-blk: no
    /// free full-size table) waits on the dispatch list and starts when
    /// a completion makes room (Linux BLK_STS_RESOURCE, rerun on
    /// completion); nothing else need run the queue
    #[test]
    fn refused_request_restarts_on_completion() {
        use core::sync::atomic::AtomicU32;
        static ENDED: AtomicU32 = AtomicU32::new(0);
        fn done(_b: Box<Bio>) {
            ENDED.fetch_add(1, Ordering::Relaxed);
        }
        let ops = One { busy: None };
        let mq = BlkMq::new(alloc::vec![Box::new(ops) as Box<dyn MqOps>]).unwrap();
        for _ in 0..2 {
            let mut b = bio(false);
            b.end_io = Some(crate::block::bio::BioEndIo::from_fn(done));
            mq.submit(b);
        }
        // One started, one refused and waiting
        assert_eq!(mq.rqs[0].load(Ordering::Relaxed), 2);
        assert!(!mq.hctxs[0].lock().dispatch.is_empty());
        // The first completes: it ends and the waiting one starts
        mq.complete(0);
        assert_eq!(ENDED.load(Ordering::Relaxed), 1);
        assert!(mq.hctxs[0].lock().dispatch.is_empty());
        assert_eq!(mq.rqs[0].load(Ordering::Relaxed), 1);
        mq.complete(0);
        assert_eq!(ENDED.load(Ordering::Relaxed), 2);
        assert!(mq.idle());
    }

    /// A driver queue that needs something others hold: none to be had
    /// for the first `short` tries
    struct Short {
        short: usize,
    }

    impl MqOps for Short {
        fn queue_rq(&mut self, mut rq: Box<Request>) -> Queued {
            if self.short > 0 {
                self.short -= 1;
                return Queued::Resource(rq);
            }
            rq.set_status(Err(KernelError::NoSpace));
            Queued::Failed(rq, KernelError::NoSpace)
        }
        fn commit(&mut self) {}
        fn complete(&mut self, _done: &mut RequestList) {}
        fn depth(&self) -> usize {
            4
        }
        fn into_any(self: Box<Self>) -> Box<dyn core::any::Any + Send> {
            self
        }
    }

    /// With nothing in flight no completion runs the queue again: a
    /// dispatch that stops for a resource others hold says so (kblockd
    /// then does), one that stops for the queue's own room does not
    #[test]
    fn resource_shortage_asks_for_a_rerun() {
        let mq = |ops| BlkMq::new(alloc::vec![ops]).unwrap();
        let m = mq(Box::new(Short { short: 2 }) as Box<dyn MqOps>);
        let mut r = rq(false);
        assert!(m.get_rq(&mut r));
        let mut done = RequestList::new();
        let mut hw = m.hctxs[0].lock();
        hw.dispatch.push(r);
        assert!(hw.dispatch(false, &mut done) && !hw.dispatch.is_empty());
        assert!(hw.dispatch(false, &mut done) && done.is_empty());
        // There now is: the next run takes it off the list
        assert!(!hw.dispatch(false, &mut done) && hw.dispatch.is_empty());
        drop(hw);
        let n = end_all(&mut done);
        m.put_rqs(0, n);
        assert!(m.idle());
        let m = mq(Box::new(Full) as Box<dyn MqOps>);
        let mut hw = m.hctxs[0].lock();
        hw.dispatch.push(rq(false));
        assert!(!hw.dispatch(false, &mut done) && !hw.dispatch.is_empty());
        hw.dispatch.pop();
    }

    /// A delayed run still queued does not keep the queues, and finds
    /// them while they live
    #[test]
    fn delayed_run_holds_nothing() {
        let m = BlkMq::new(alloc::vec![Box::new(Full) as Box<dyn MqOps>]).unwrap();
        let (me, work) = (m.me.clone(), m.runs[0].delayed.clone());
        assert!(me.get().unwrap().upgrade().is_some());
        assert_eq!(Arc::strong_count(&m), 1);
        drop(m);
        assert!(me.get().unwrap().upgrade().is_none());
        drop(work);
    }

    /// A merged `Request` submitted through `BlkMq` preserves all merged bios'
    /// segments and completes every merged bio's callback on completion.
    #[test]
    fn merged_request_completes_all_bios_through_blkmq() {
        use crate::block::bio::{BioEndIo, BioU64Cb};
        static SEEN: Spinlock<Vec<u64>> = Spinlock::new(Vec::new());
        struct Record;
        impl BioU64Cb for Record {
            fn complete(bio: Box<Bio>, tag: u64) {
                assert!(bio.status.is_ok());
                SEEN.lock().push(tag);
            }
        }

        SEEN.lock().clear();
        let ops = One { busy: None };
        let mq = BlkMq::new(alloc::vec![Box::new(ops) as Box<dyn MqOps>]).unwrap();

        let make = |sector: u64, tag: u64| {
            let mut b = Bio::new(BioOp::Read, sector);
            b.add_seg(0x1000 * sector, 0, 4096);
            b.end_io = Some(BioEndIo::from_u64::<Record>(tag));
            b
        };
        let mut r = Request::new(make(16, 2));
        r.push_back(make(24, 3));
        r.push_front(make(8, 1));
        assert_eq!(r.nr_sectors(), 24);
        assert_eq!(r.nr_segs(), 3);

        mq.submit_rq(r);
        mq.complete(0);
        assert_eq!(*SEEN.lock(), [1, 2, 3]);
        assert!(mq.idle());
    }
}
