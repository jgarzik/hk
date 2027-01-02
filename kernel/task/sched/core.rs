//! Per-CPU scheduler with IRQ-safe locking
//!
//! Implements Linux-style per-CPU run queues where each CPU has its own
//! run queue protected by its own lock. This avoids contention on a global
//! lock and allows each CPU to schedule independently.
//!
//! Key invariants:
//! - Run queue mutations hold the target CPU's run-queue lock (ordered by CPU
//!   ID when locking two queues for load balancing or migration)
//! - Run queue lock must be held with IRQs disabled
//! - Context switch happens with the run queue lock held

use crate::util::kalloc::box_nofail;
use ::core::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use alloc::sync::Arc;

use super::entity::KthreadClass;
use super::entity::{self, Class, ClassQueues, SeRq};
use crate::arch::CurrentArch;
use crate::arch::{ContextOps, CpuOps, FpuSwitch, PerCpuOps};
use crate::printkln;
use crate::sync::IrqSpinlock;
use crate::task::current::{current, current_tid};
use crate::task::tasklist::TaskRef;
use crate::task::{Task, TaskKind};
use crate::util::error::{KernelError, KernelResult};

/// Sleep state of a task (Linux TASK_RUNNING / TASK_INTERRUPTIBLE /
/// TASK_UNINTERRUPTIBLE / TASK_KILLABLE / TASK_DEAD), kept in the task
/// (`Task.se`): set by the task itself before it re-checks its wait
/// condition, set back to Running by its wakers (`try_to_wake_up`)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum SleepState {
    /// Runnable or running
    Running = 0,
    /// Sleeping; woken by wakeups and by signals
    Interruptible = 1,
    /// Sleeping; woken only by explicit wakeups / timeouts
    Uninterruptible = 2,
    /// Sleeping; woken by explicit wakeups / timeouts and by SIGKILL
    /// only (Linux TASK_KILLABLE)
    Killable = 3,
    /// Exited; never woken again (Linux TASK_DEAD)
    Dead = 4,
}

/// Which sleepers a wakeup may wake
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WakeMode {
    /// Wait-queue / timer wakeup: wakes any sleeper
    Any,
    /// Signal wakeup: wakes only `SleepState::Interruptible` sleepers
    Interruptible,
    /// Fatal signal (SIGKILL) wakeup: wakes `Interruptible` and
    /// `Killable` sleepers
    Fatal,
}

impl WakeMode {
    /// A sleeper in `state` (`SleepState` as u8) is one this wakeup ends
    /// (Linux ttwu_state_match)
    fn wakes(self, state: u8) -> bool {
        const I: u8 = SleepState::Interruptible as u8;
        const U: u8 = SleepState::Uninterruptible as u8;
        const K: u8 = SleepState::Killable as u8;
        matches!(
            (state, self),
            (I, _) | (U | K, WakeMode::Any) | (K, WakeMode::Fatal)
        )
    }
}

const RUNNING: u8 = SleepState::Running as u8;
const DEAD: u8 = SleepState::Dead as u8;

crate::adapter!(RunAdapter, Task, se.link);

/// Per-CPU run queue (Linux struct rq), under `PerCpuScheduler.lock`
///
/// The run queue owns one reference to each task of its CPU, taken when
/// the task is first made runnable (or created asleep) and handed to
/// `dead` at its final switch (Linux: the task's own usage count,
/// dropped in finish_task_switch for TASK_DEAD); the priority lists
/// and `curr` hold none of their own.
pub struct CpuRunQueue {
    /// Runnable tasks but the running one and the idle task (allocated
    /// with the idle task)
    queue: Option<alloc::boxed::Box<ClassQueues<RunAdapter>>>,
    /// The running task (null until this CPU's first switch)
    curr: *const Task,
    /// This CPU's idle task (Linux rq->idle): runs when nothing is
    /// queued; never queued, never asleep
    idle: *const Task,
    /// The task that exited on this CPU, released once it has switched
    /// away from it (Linux finish_task_switch for TASK_DEAD); one at a
    /// time: the next task takes it before anything else runs
    dead: Option<DeadTask>,
    /// The task this CPU is switching away from (Linux switch_to's
    /// `last`): the task switched to clears its `on_cpu` once off its
    /// stack (`finish_task_switch`). Kept alive by the scheduler's
    /// reference, or by `dead`.
    prev: *const Task,
    /// The address space a kernel thread (or a task past exit_mm) runs on:
    /// that of the last user task here, still loaded (`mm::pgtable::tlb`;
    /// Linux the task's active_mm). None once a user task runs.
    lazy_mm: Option<Arc<crate::mm::Mm>>,
    /// What `lazy_mm` was before this switch: the task switched to drops
    /// it (Linux rq->prev_mm)
    prev_mm: Option<Arc<crate::mm::Mm>>,
    /// The CPU this run queue belongs to (Linux rq->cpu)
    cpu: u32,
    /// Fair: a vruntime no fair task here is behind (Linux
    /// cfs_rq->min_vruntime), the average when none is queued
    min_vruntime: u64,
    /// rt time used in this period (Linux rt_rq rt_time)
    rt_bw: super::rt::RtBandwidth,
}

// SAFETY: the task pointers are owned references (see above), used
// under the rq lock
unsafe impl Send for CpuRunQueue {}

/// What an exited task still holds while its CPU runs on its stack: freed
/// by the next task (`DeadTask::drop`)
pub struct DeadTask {
    /// Its kernel stack, if it owned one
    stack: Option<crate::mm::alloc::vmstack::VmStack>,
    /// The run queue's reference (per-CPU `curr` pointed at it)
    task: Option<TaskRef>,
}

/// Stack an exiting task must have left untouched: room for an
/// interrupt (trap frame with the FP/SIMD registers, handler, tick work)
/// on top of the deepest syscall path
const STACK_MIN_LEFT: usize = 4096;

/// Linux CONFIG_DEBUG_STACK_USAGE check_stack_usage: kernel stacks start
/// zeroed, so the untouched bottom shows how deep the task ever went.
/// An overflow faults in the guard gap below the stack (a "kernel stack
/// overflow" panic); this reports a path that came close. Reported once.
fn check_stack_usage(stack: &crate::mm::alloc::vmstack::VmStack, task: Option<&Task>) {
    /// The least left so far (Linux lowest_to_date)
    static LOWEST: AtomicUsize = AtomicUsize::new(usize::MAX);
    let size = crate::mm::alloc::vmstack::THREAD_SIZE;
    let base = crate::util::addr::kstack::<u64>(stack.base());
    // SAFETY: the dead task's stack, mapped while `stack` lives and no
    // longer in use
    let words = unsafe { core::slice::from_raw_parts(base, size / 8) };
    let left = words.iter().position(|&w| w != 0).unwrap_or(words.len()) * 8;
    let tid = task.map_or(0, Task::tid);
    // A new lowest is reported with its task (Linux: "%s (%d) used
    // greatest stack depth: %lu bytes left"), racy as Linux's check
    if left < LOWEST.load(Ordering::Relaxed) {
        LOWEST.store(left, Ordering::Relaxed);
        printkln!(
            "stack: tid {} used greatest stack depth: {} bytes left",
            tid,
            left
        );
    }
    if left < STACK_MIN_LEFT {
        static REPORTED: AtomicBool = AtomicBool::new(false);
        if !REPORTED.swap(true, Ordering::Relaxed) {
            printkln!(
                "STACK:FAIL kernel stack nearly overflowed: {} of {} bytes left (need {}) by tid {}",
                left,
                size,
                STACK_MIN_LEFT,
                tid
            );
        }
    }
}

impl Drop for DeadTask {
    fn drop(&mut self) {
        if let Some(stack) = self.stack.take() {
            check_stack_usage(&stack, self.task.as_deref());
        }
        drop(self.task.take());
    }
}

impl CpuRunQueue {
    /// An empty run queue (no idle task yet)
    pub const fn uninit() -> Self {
        Self {
            queue: None,
            curr: core::ptr::null(),
            idle: core::ptr::null(),
            dead: None,
            prev: core::ptr::null(),
            lazy_mm: None,
            prev_mm: None,
            cpu: 0,
            min_vruntime: 0,
            rt_bw: super::rt::RtBandwidth::new(),
        }
    }

    fn queue(&mut self) -> &mut ClassQueues<RunAdapter> {
        self.queue.as_mut().expect("run queue not initialized")
    }

    /// `t` belongs to this run queue (Linux task_rq(p) == rq): its
    /// `Task.cpu` names it, so its `se.rq` is ours to touch
    fn owns(&self, t: &Task) -> bool {
        cpu_rq(t.cpu()).lock.owns(self)
    }

    /// `t`'s run-queue fields (panics unless `t` belongs here)
    fn ent(&self, t: &Task) -> SeRq {
        assert!(self.owns(t), "sched: task not on this run queue");
        // SAFETY: `self` is the data of `t`'s rq lock (checked), held by
        // the guard it is borrowed from; `Task.cpu` moves only under
        // this lock or while nothing holding an rq lock reaches `t`
        // (LOCKING.md 3.1, rule 1)
        unsafe { t.se.rq.get(self) }
    }

    fn set_ent(&mut self, t: &Task, e: SeRq) {
        assert!(self.owns(t), "sched: task not on this run queue");
        // SAFETY: as in `ent`, borrowed mutably
        unsafe { t.se.rq.set(self, e) };
    }

    /// Change `t`'s run-queue fields with `f`
    fn with_ent<R>(&mut self, t: &Task, f: impl FnOnce(&mut SeRq) -> R) -> R {
        let mut e = self.ent(t);
        let r = f(&mut e);
        self.set_ent(t, e);
        r
    }

    /// Put `p` (runnable, neither running nor queued, carrying the scheduler's
    /// `Arc::into_raw` provenance) on its class's list (Linux enqueue_task)
    fn enqueue(&mut self, p: *const Task) {
        self.enqueue_at(p, false);
    }

    /// `enqueue` at the head of its level (`head`) or the tail
    fn enqueue_at(&mut self, p: *const Task, head: bool) {
        // SAFETY: the rq owns the `Arc::into_raw` reference `p`; it is on no list
        let t = unsafe { &*p };
        // SAFETY: as above; `p` keeps the scheduler's `Arc::into_raw` provenance
        unsafe {
            self.queue()
                .push(p, t.se.eff_class(), t.se.eff_rt_priority(), head)
        };
    }

    /// Put the task switched away from back: an rt task preempted
    /// before its slice ran out keeps the head of its level (Linux
    /// put_prev_task_rt), anything else goes to the tail
    fn enqueue_prev(&mut self, p: *const Task, preempted: bool) {
        // SAFETY: the rq owns the `Arc::into_raw` reference `p`
        let t = unsafe { &*p };
        let expired = self.take_requeue_tail(t);
        self.enqueue_at(p, preempted && t.se.eff_class() == Class::Rt && !expired);
    }

    /// Whether preempted `p` goes to the tail (its slice ran out),
    /// clearing that
    fn take_requeue_tail(&mut self, p: &Task) -> bool {
        self.with_ent(p, |e| core::mem::take(&mut e.requeue_tail))
    }

    /// Take queued `p` off its list (Linux dequeue_task), returning the
    /// stored `Arc::into_raw` pointer
    fn dequeue(&mut self, p: &Task) -> *const Task {
        // SAFETY: queued, so on its class's list of this run queue
        unsafe {
            self.queue()
                .remove(p, p.se.eff_class(), p.se.eff_rt_priority())
        }
    }

    /// Make `p` runnable (Linux ttwu_do_activate): Running, and queued
    /// unless it still is on the run queue (running, or not yet switched
    /// out)
    fn activate(&mut self, p: &Task) {
        p.se.set_state(RUNNING);
        // Under this rq's lock: plain updates (Linux
        // p->sched_contributes_to_load, rq->nr_uninterruptible--); a
        // run queue's count may go negative, the sum is right
        if self.with_ent(p, |e| core::mem::take(&mut e.contrib_load)) {
            crate::sync::Sole::sole_add(&cpu_rq(self.cpu).nr_uninterruptible, -1);
        }
        if !p.se.on_rq() {
            self.place_fair(p, false);
            p.se.set_on_rq(true);
            self.add_nr(1);
            self.enqueue(p.se.rq_ref());
            self.check_preempt(p);
        }
    }

    /// A task made runnable preempts the running one of a lower class,
    /// or of the rt class at a lower rt priority (Linux wakeup_preempt:
    /// a higher class always wins; within rt, the higher priority;
    /// once this CPU's rt runtime is used up, fair wins over rt,
    /// `rt_throttled`); a fair task waits for the tick
    fn check_preempt(&mut self, p: &Task) {
        // SAFETY: the running task, kept alive by this run queue
        let Some(curr) = (unsafe { self.curr.as_ref() }) else {
            return;
        };
        let (pc, cc) = (p.se.eff_class(), curr.se.eff_class());
        // Throttling swaps rt and fair's order
        let throttled = pc.max(cc) == Class::Fair && pc.min(cc) == Class::Rt && self.rt_throttled();
        if self.curr_is_idle()
            || (pc < cc) != throttled
            || (pc == Class::Rt
                && cc == Class::Rt
                && p.se.eff_rt_priority() > curr.se.eff_rt_priority())
            || (pc == Class::Fair && cc == Class::Fair && self.fair_wakeup_preempts(p, curr))
        {
            self.resched_curr();
        }
    }

    /// A woken fair task preempts the running fair one if EEVDF would
    /// pick it now (Linux check_preempt_wakeup_fair): never a SCHED_BATCH
    /// or SCHED_IDLE one, always over a SCHED_IDLE one
    fn fair_wakeup_preempts(&mut self, p: &Task, curr: &Task) -> bool {
        use super::entity::{SCHED_BATCH, SCHED_IDLE};
        let (pp, cp) = (p.se.policy(), curr.se.policy());
        if pp == SCHED_BATCH || pp == SCHED_IDLE {
            return false;
        }
        if cp == SCHED_IDLE {
            return true;
        }
        self.update_curr(crate::time::monotonic_ns());
        let ents = self.fair_tasks(true).map(|t| self.fair_ent(t));
        super::fair::pick(ents).is_some_and(|t| core::ptr::eq(t, p))
    }

    /// A task joined (+1) or left (-1) this run queue (Linux
    /// add_nr_running / sub_nr_running)
    fn add_nr(&self, d: i32) {
        // Under this rq's lock, read lock-free elsewhere (Linux
        // rq->nr_running, READ_ONCE): a load and a store
        crate::sync::Sole::sole_add(&cpu_rq(self.cpu).nr_running, d as u32);
    }

    /// Make the running task switch at its next scheduling point: flag
    /// it, and interrupt its CPU if that is another one (Linux
    /// resched_curr; the reschedule IPI also ends an idle halt)
    fn resched_curr(&self) {
        // SAFETY: the running task, kept alive by this run queue
        let Some(curr) = (unsafe { self.curr.as_ref() }) else {
            return;
        };
        if curr.has_tif(crate::task::tif::NEED_RESCHED) {
            return;
        }
        curr.set_tif(crate::task::tif::NEED_RESCHED);
        if crate::cpu::this_id() != self.cpu {
            crate::smp::smp_send_reschedule(self.cpu);
        }
    }

    /// The next task to run: a stopper, else the highest rt task
    /// (unless throttled), else EEVDF's fair pick, else an rt task,
    /// else the idle task (Linux pick_next_task)
    fn pick_next(&mut self) -> *const Task {
        let rt = !self.rt_throttled();
        if let Some(t) = self.queue().pop_stop_rt(rt) {
            return t;
        }
        if let Some(t) = self.pick_fair() {
            return t;
        }
        self.queue().pop_stop_rt(true).unwrap_or(self.idle)
    }

    /// EEVDF's pick among the queued fair tasks, taken off their list
    fn pick_fair(&mut self) -> Option<*const Task> {
        let t = super::fair::pick(self.fair_tasks(false).map(|t| self.fair_ent(t)))?;
        // SAFETY: on the fair list (just found there); capture the stored
        // `Arc::into_raw` pointer returned by `remove` rather than the
        // `&Task`-derived pointer from `fair::pick`.
        let t = unsafe { self.queue().remove(&*t, Class::Fair, 0) };
        // SAFETY: as above
        let v = self.ent(unsafe { &*t }).vruntime;
        self.min_vruntime = self.min_vruntime.max(v.min(self.fair_avg(false)));
        Some(t)
    }

    /// This CPU's rt tasks give way to its fair ones: their runtime in
    /// this period is used up and a fair task waits or runs (Linux
    /// rt_rq->rt_throttled; the fair server's rule that throttling
    /// never idles the CPU). The clock is read only once the runtime is
    /// used up.
    fn rt_throttled(&self) -> bool {
        let q = self.queue.as_ref().expect("run queue not initialized");
        self.rt_bw.exceeded()
            && self.rt_bw.exceeded_at(crate::time::monotonic_ns())
            && (q.has_fair() || self.curr_fair().is_some())
    }

    /// Charge the running task for its time since it last was (Linux
    /// curr->sched_class->update_curr): its runtime in every class but
    /// idle (`sched::update_se`), then a fair task's vruntime (true:
    /// its slice ran out) or an rt task's time against this CPU's rt
    /// runtime (update_curr_rt)
    fn update_curr(&mut self, now: u64) -> bool {
        // SAFETY: the running task, kept alive by this run queue
        let Some(curr) = (unsafe { self.curr.as_ref() }) else {
            return false;
        };
        if self.curr_is_idle() {
            return false;
        }
        let mut e = self.ent(curr);
        let delta = entity::update_se(curr, &mut e, now);
        let out = match curr.se.eff_class() {
            Class::Fair if delta != 0 => super::fair::update_curr(&curr.se, &mut e, delta),
            Class::Rt if delta != 0 => {
                self.rt_bw.charge(now, delta);
                false
            }
            _ => false,
        };
        self.set_ent(curr, e);
        out
    }

    /// The tick of a running rt task: charged, true if that used up
    /// its CPU's rt runtime with fair tasks waiting (Linux
    /// sched_rt_runtime_exceeded -> resched_curr)
    fn rt_tick(&mut self, now: u64) -> bool {
        self.update_curr(now);
        self.rt_throttled()
    }

    /// The tick of a running fair task: true if a new period ends a
    /// throttle with rt tasks waiting (Linux do_sched_rt_period_timer)
    fn rt_period_tick(&mut self, now: u64) -> bool {
        self.rt_bw.roll(now) && self.queue().has_rt()
    }

    /// The running task if it is a fair task still on this run queue
    /// and not on its list (Linux cfs_rq->curr)
    fn curr_fair(&self) -> Option<&Task> {
        // SAFETY: the running task, kept alive by this run queue
        unsafe { self.curr.as_ref() }
            .filter(|c| !self.curr_is_idle() && c.se.eff_class() == Class::Fair && c.se.on_rq())
    }

    /// The fair tasks competing here: the queued ones, plus the running
    /// one if `with_curr` and it is one (`curr_fair`)
    fn fair_tasks(&self, with_curr: bool) -> impl Iterator<Item = &Task> + Clone {
        let q = self.queue.as_ref().expect("run queue not initialized");
        let curr = if with_curr { self.curr_fair() } else { None };
        q.fair_iter().chain(curr)
    }

    /// Fair task `t` of this run queue as EEVDF sees it: its address,
    /// weight and run-queue fields
    fn fair_ent(&self, t: &Task) -> (*const Task, u64, SeRq) {
        (
            core::ptr::from_ref(t),
            super::fair::weight(&t.se),
            self.ent(t),
        )
    }

    /// Their weighted average vruntime (`min_vruntime` if none)
    fn fair_avg(&self, with_curr: bool) -> u64 {
        let ents = self.fair_tasks(with_curr).map(|t| {
            let (_, w, e) = self.fair_ent(t);
            (w, e.vruntime)
        });
        super::fair::avg_vruntime(ents).unwrap_or(self.min_vruntime)
    }

    /// Their total weight (Linux cfs_rq->load.weight)
    fn fair_load(&self, with_curr: bool) -> u64 {
        self.fair_tasks(with_curr)
            .map(|t| super::fair::weight(&t.se))
            .sum()
    }

    /// Place fair `p`, joining this run queue, by its lag (Linux
    /// place_entity; `initial`: a new task)
    fn place_fair(&mut self, p: &Task, initial: bool) {
        self.place_fair_with_curr(p, initial, true);
    }

    /// Place fair `p` using `fair_avg(with_curr)` / `fair_load(with_curr)`.
    /// Pass `with_curr = false` when `p` itself is currently running and
    /// transitioning into the fair class so its stale `vruntime` does not
    /// skew the average.
    fn place_fair_with_curr(&mut self, p: &Task, initial: bool, with_curr: bool) {
        if p.se.eff_class() == Class::Fair {
            let (avg, load) = (self.fair_avg(with_curr), self.fair_load(with_curr));
            self.with_ent(p, |e| super::fair::place(&p.se, e, avg, load, initial));
        }
    }

    /// Fair `p` (queued here, or running) leaves: keep its lag (Linux
    /// update_entity_lag)
    fn save_lag(&mut self, p: &Task) {
        let avg = self.fair_avg(true);
        self.save_lag_at(p, avg);
    }

    /// `save_lag` against the average `avg`, measured before `p` left
    /// its list
    fn save_lag_at(&mut self, p: &Task, avg: u64) {
        if p.se.eff_class() == Class::Fair {
            self.with_ent(p, |e| super::fair::save_lag(&p.se, e, avg));
        }
    }

    /// The running task is the idle task
    fn curr_is_idle(&self) -> bool {
        core::ptr::eq(self.curr, self.idle)
    }
}

/// Per-CPU scheduler state (lock + run queue)
///
/// Any CPU may take another CPU's rq `lock` (Linux: wakeups lock the
/// target's run queue, `ttwu_queue`); the order between two is lowest
/// CPU first (`double_rq_lock`).
pub struct PerCpuScheduler {
    /// IRQ-safe lock protecting the run queue
    pub lock: IrqSpinlock<CpuRunQueue>,
    /// Whether this CPU's scheduler is initialized
    pub initialized: AtomicBool,
    /// Context switches performed on this CPU (a QSBR RCU would treat a
    /// change as a quiescent state)
    pub nr_switches: AtomicU64,
    /// The address space of the running task (its `Mm` address, 0 for
    /// none), set at each switch: membarrier compares it (Linux reads
    /// rq->curr->mm under RCU); never dereferenced through this
    pub curr_mm: AtomicUsize,
    /// That address space's membarrier registrations, cached at each
    /// switch (Linux rq->membarrier_state)
    pub membarrier_state: AtomicU32,
    /// The running task's `rank`, set at each switch and when it changes
    /// class or priority (Linux cpupri: rt wakeups look for the CPU
    /// running the least important task)
    pub curr_rank: AtomicU32,
    /// This CPU's ticks, for its balancing interval (Linux
    /// rq->next_balance)
    pub ticks: AtomicU64,
    /// Tasks on this run queue, queued or running, the idle task aside
    /// (Linux rq->nr_running): changed under the rq lock, read without
    /// it to place tasks
    pub nr_running: AtomicU32,
    /// Tasks that went to sleep here uninterruptibly (or killably) less
    /// those woken here (Linux rq->nr_uninterruptible: only the sum over
    /// CPUs means anything; one CPU's may be negative)
    pub nr_uninterruptible: AtomicI64,
    /// Per-CPU tick counts for `/proc/stat` (USER_HZ = 100 Hz)
    pub user_ticks: AtomicU64,
    pub sys_ticks: AtomicU64,
    pub idle_ticks: AtomicU64,
}

impl PerCpuScheduler {
    /// Create an uninitialized per-CPU scheduler
    pub const fn new() -> Self {
        Self {
            lock: IrqSpinlock::new(CpuRunQueue::uninit()),
            nr_running: AtomicU32::new(0),
            nr_uninterruptible: AtomicI64::new(0),
            initialized: AtomicBool::new(false),
            nr_switches: AtomicU64::new(0),
            curr_mm: AtomicUsize::new(0),
            membarrier_state: AtomicU32::new(0),
            curr_rank: AtomicU32::new(0),
            ticks: AtomicU64::new(0),
            user_ticks: AtomicU64::new(0),
            sys_ticks: AtomicU64::new(0),
            idle_ticks: AtomicU64::new(0),
        }
    }
}

crate::percpu! {
    /// Global per-CPU scheduler array, indexed by CPU ID.
    ///
    /// Any CPU may lock another CPU's entry for wakeups, load balancing, or
    /// migration (ordered by CPU ID when locking two queues).
    static PERCPU_SCHEDS: PerCpuScheduler = PerCpuScheduler::new();
}

/// Timer tick counter (global)
static TICK_COUNT: AtomicU64 = AtomicU64::new(0);

/// CPU `cpu`'s run-queue / scheduler (Linux `cpu_rq`).
pub fn cpu_rq(cpu: u32) -> &'static PerCpuScheduler {
    PERCPU_SCHEDS.get(cpu)
}

/// This CPU's initialized run-queue / scheduler (Linux `this_rq`), or `None`
/// before scheduler init or in host unit tests.
pub fn this_rq() -> Option<&'static PerCpuScheduler> {
    (!cfg!(test))
        .then(|| cpu_rq(crate::cpu::this_id()))
        .filter(|s| s.initialized.load(Ordering::Acquire))
}

/// Idle task entry function - runs when no other work is available
///
/// This is the idle task (`KthreadClass::Idle`) on each CPU.
/// It halts the CPU until an interrupt arrives, then yields immediately
/// to give higher priority tasks a chance to run.
fn idle_task_entry() -> ! {
    // Enable interrupts - they may be disabled from context switch
    // (IrqSpinlock was held during switch but never dropped on our stack)
    CurrentArch::enable_interrupts();

    loop {
        // Yield immediately to give other tasks priority
        yield_now();
        // Idle holds nothing: a quiescent state (Linux rcu_idle_enter's
        // extended one, here reported each pass)
        crate::sync::rcu::idle();
        // Nothing to run here: pull from a busier CPU (Linux
        // sched_balance_newidle); a task pulled flags us to switch
        sched_balance_rq(crate::cpu::this_id());

        // Halt until an interrupt unless a wakeup made a task runnable
        // since the yield (it flags the idle task, interrupts off
        // closes the window; the STI;HLT pattern enables them and halts
        // atomically)
        CurrentArch::disable_interrupts();
        if current().has_tif(crate::task::tif::NEED_RESCHED) {
            CurrentArch::enable_interrupts();
            continue;
        }
        CurrentArch::enable_and_halt();
    }
}

/// Make `idle` the idle task of `cpu`, allocating its priority lists
/// (bring-up, before the CPU schedules)
pub(in crate::task) fn set_idle(cpu: u32, idle: &TaskRef) {
    // CPU bring-up: failure cannot be reported
    let q = box_nofail(ClassQueues::new());
    idle.se.set_on_rq(true);
    let mut rq = cpu_rq(cpu).lock.lock();
    rq.queue = Some(q);
    rq.cpu = cpu;
    // The run queue's reference, kept for good
    let raw = Arc::into_raw(idle.clone());
    idle.se.set_rq_ref(raw);
    rq.idle = raw;
}

/// Give `p`'s run queue its reference to a task created asleep: it
/// runs once woken (`try_to_wake_up`)
pub(in crate::task) fn attach_asleep(p: &TaskRef) {
    p.se.set_state(SleepState::Uninterruptible as u8);
    p.se.set_rq_ref(Arc::into_raw(p.clone()));
}

/// Balance [`attach_asleep`] for a host-test task that is never scheduled.
#[cfg(test)]
pub(in crate::task) fn detach_asleep(p: &Task) {
    let raw = p.se.take_rq_ref();
    if !raw.is_null() {
        // SAFETY: `raw` was stored by `attach_asleep`'s `Arc::into_raw` and
        // this test task was never scheduled onto a run queue.
        drop(unsafe { Arc::from_raw(raw) });
    }
}

/// Install boot-time init (`PID 1`) as `cpu`'s currently running task.
///
/// The boot context becomes this task (Linux: `init_task`'s `kernel_init`
/// execs `/sbin/init`); its boot-allocated stack is never freed, and its
/// switch frame is saved on its first switch out.
pub(in crate::task) fn install_boot_init_task(cpu: u32, task: &TaskRef) {
    task.se.set_state(RUNNING);
    task.se.set_on_rq(true);
    task.se.set_on_cpu(true);
    let sched = cpu_rq(cpu);
    // SAFETY: the task is not running yet; only its creator sees it
    let mm = unsafe { task.mm() }
        .as_ref()
        .map_or(0, |m| Arc::as_ptr(m.arc()) as usize);
    sched.curr_mm.store(mm, Ordering::SeqCst);
    let mut rq = sched.lock.lock();
    rq.add_nr(1);
    task.started.store(true, Ordering::Release);
    let raw = Arc::into_raw(task.clone());
    task.se.set_rq_ref(raw);
    rq.curr = raw;
    // SAFETY: the reference the run queue took just above, kept while
    // the task is its `curr`
    unsafe { CurrentArch::set_current_task_ptr(raw) };
}

/// Start a new task: the scheduler takes its reference and queues it
/// on the CPU `select_task_rq` picks (Linux wake_up_new_task)
pub(in crate::task) fn wake_up_new_task(p: &TaskRef) {
    // Its owner fields are its own from here (TaskLock::owner_check)
    p.started.store(true, Ordering::Release);
    let _pi = p.pi_lock.lock();
    set_task_cpu(p, select_task_rq(p, Placement::Fork));
    let mut rq = cpu_rq(p.cpu()).lock.lock();
    let raw = Arc::into_raw(p.clone());
    p.se.set_rq_ref(raw);
    p.se.set_state(RUNNING);
    rq.place_fair(p, true);
    p.se.set_on_rq(true);
    rq.add_nr(1);
    rq.enqueue(raw);
    rq.check_preempt(p);
}

/// Create the idle task for a specific CPU and mark its scheduler ready
///
/// The idle task runs in `KthreadClass::Idle`. The CPU may enter
/// the scheduler only once this is done, so `initialized` is set last.
fn create_idle_task(cpu_id: u32) -> Result<(), KernelError> {
    crate::time::timer::init_cpu(cpu_id);
    crate::task::fork::spawn_idle(cpu_id, idle_task_entry as *const () as usize)?;
    // Its ticks report quiescent states from here (Linux
    // rcutree_online_cpu), before anything runs on it
    crate::sync::rcu::cpu_online(cpu_id);
    cpu_rq(cpu_id).initialized.store(true, Ordering::Release);
    sched_cpu_update(cpu_id);
    printkln!("IDLE_TASK_CREATED: cpu={} tid=0", cpu_id);
    Ok(())
}

/// Give every online AP a scheduler (idle task); each AP switches into it
/// from its boot idle loop via `try_schedule()`
pub fn init_ap_schedulers() {
    let bsp = crate::cpu::this_id();
    for (cpu, _) in PERCPU_SCHEDS.for_each_possible() {
        if cpu != bsp
            && CurrentArch::cpu_online(cpu)
            && let Err(e) = create_idle_task(cpu)
        {
            printkln!("SCHED: no scheduler for CPU {}: {:?}", cpu, e);
        }
    }
}

/// Whether `cpu` runs a scheduler (can own tasks)
pub fn cpu_has_scheduler(cpu: u32) -> bool {
    PERCPU_SCHEDS
        .try_get(cpu)
        .is_some_and(|s| s.initialized.load(Ordering::Acquire))
}

/// Initialize the global scheduler with idle task for BSP
pub fn init() {
    // Initialize BSP's per-CPU scheduler
    let cpu_id = crate::cpu::this_id();

    printkln!("Per-CPU scheduler initialized for CPU {}", cpu_id);

    // Create idle task for BSP
    match create_idle_task(cpu_id) {
        Ok(_tid) => {}
        Err(e) => panic!("Failed to create BSP idle task: {:?}", e),
    }
}

/// The caller is a task that may sleep: this CPU's scheduler runs and
/// it is neither an idle task nor the boot context before pid 1 exists
/// (both tid 0, which never sleep; Linux: no might_sleep before
/// SYSTEM_SCHEDULING, and idle never sleeps)
pub fn can_sleep() -> bool {
    current_tid() != 0 && this_rq().is_some()
}

/// The exiting current task's last switch (Linux do_task_dead): Dead
/// under its pi_lock, off the run queue for good, its stack and the run
/// queue's reference freed by the next task
pub(in crate::task) fn do_task_dead() -> ! {
    // No wakeup touches the task from here on (Linux TASK_DEAD): they
    // see Dead under its pi_lock
    let me = current();
    {
        let _pi = me.pi_lock.lock();
        me.se.set_state(DEAD);
    }

    let sched = this_rq().expect("No scheduler");
    let mut rq = sched.lock.lock();
    // Its last slice (Linux do_task_dead -> __schedule -> put_prev_task
    // -> update_curr): its runtime, its group's running CPU-timer totals
    // and rt bandwidth
    rq.update_curr(crate::time::monotonic_ns());

    // Off the run queue for good; its stack and the run queue's
    // reference go once this CPU runs something else
    me.se.set_on_rq(false);
    rq.add_nr(-1);
    let stack = me.se.stack.take();
    let prev = rq.curr;
    let rq_ref = me.se.take_rq_ref();
    debug_assert!(core::ptr::eq(rq_ref, prev));
    // SAFETY: `prev` is the run queue's `Arc::into_raw` reference to the
    // running task
    let task = Some(unsafe { Arc::from_raw(prev) });
    rq.dead = Some(DeadTask { stack, task });

    let next = rq.pick_next();
    // The arch thread state while `current` is still the outgoing task
    // (Linux __switch_to: fpsimd_thread_switch)
    // SAFETY: interrupts off (the rq lock), the switch to `next`, a task
    // of this run queue (alive while it holds it, not running), follows
    unsafe { crate::arch::thread_switch(&*next) };
    let (next_kstack, next_mm) = make_current(&mut rq, next);
    rq.curr = next;
    rq.prev = prev;
    // Under the rq lock (Linux rq->nr_switches++)
    crate::sync::Sole::sole_add(&sched.nr_switches, 1);

    // SAFETY: `next_mm` is the next task's (`make_current`). The exiting
    // task has left its own (exit_mm).
    unsafe { switch_mm(&mut rq, None, next_mm) };
    // The rq lock stays held across the switch, as for any switch: the
    // next task releases it (finish_task_switch), and only then frees our
    // stack (`rq.dead`)
    check_switch_atomic();
    core::mem::forget(rq);

    // Switch to next task - never returns
    // SAFETY: interrupts are off (rq lock held across the switch), `next`
    // is a runnable task owned by this run queue with a valid context and
    // kernel stack, and `finish_task_switch` will release the rq lock.
    unsafe { CurrentArch::context_switch_first((*next).se.ctx(), next_kstack) }
}

/// Make `next` (on this run queue) this CPU's current task: per-CPU
/// `curr` points at it. Returns its kernel stack for user entry (0 for
/// kernel threads, which never return to user mode) and its address space
/// (null for none).
///
/// The caller holds the rq lock and `next` is not running, so nothing
/// changes its address space meanwhile (only the task itself does, or
/// its creator before it first runs), and the run queue's reference
/// keeps it alive until it has switched away for good.
fn make_current(rq: &mut CpuRunQueue, next: *const Task) -> (u64, *const crate::mm::Mm) {
    // SAFETY: `next` is a live task owned by this run queue
    let t = unsafe { &*next };
    // Running: its owner fields are its own from now on (owner_check;
    // covers kernel threads and every other way a task first runs)
    if !t.started.load(Ordering::Relaxed) {
        t.started.store(true, Ordering::Release);
    }
    let kstack = if matches!(t.kind, TaskKind::KernelThread) {
        0
    } else {
        t.kstack_top
    };
    // SAFETY: see above
    let mm = unsafe { t.mm() }
        .as_ref()
        .map_or(core::ptr::null(), |m| Arc::as_ptr(m.arc()));
    let s = cpu_rq(rq.cpu);
    // Full barrier: a membarrier caller that misses this CPU's new
    // address space is ordered before the task's return to user
    // mode (Linux: the barriers around rq->curr's update)
    s.curr_mm.store(mm as usize, Ordering::SeqCst);
    // Then its registrations (Linux membarrier_switch_mm, after
    // rq->curr): a registration either sees this CPU in the mm and
    // updates its cache by IPI, or is seen here
    core::sync::atomic::fence(Ordering::SeqCst);
    // SAFETY: the task's address space, alive while it runs
    let st = unsafe { mm.as_ref() }.map_or(0, |m| m.membarrier_state().load(Ordering::Relaxed));
    s.membarrier_state.store(st, Ordering::Relaxed);
    s.curr_rank.store(rank(t), Ordering::Relaxed);
    // SAFETY: the task this CPU switches to: its run queue's `curr`,
    // whose reference is dropped only after the switch away from it
    // (`finish_task_switch`); `next` retains `Arc::into_raw` provenance
    unsafe { CurrentArch::set_current_task_ptr(next) };
    // Linux prepare_task
    t.se.set_on_cpu(true);
    // Its runtime counts from now (Linux set_next_entity, set_next_task_*)
    let now = crate::time::monotonic_ns();
    rq.with_ent(t, |e| e.exec_start = now);
    (kstack, mm)
}

/// The address spaces of a switch (Linux context_switch) from a task with
/// `prev` to one with `next`. A task without one runs on what is loaded,
/// with a reference of the run queue. Under the rq lock none is dropped:
/// one no longer needed waits in `prev_mm` (`finish_task_switch`).
///
/// # Safety
/// `next` is null or an address space kept alive by the task switched to.
unsafe fn switch_mm(
    rq: &mut CpuRunQueue,
    prev: Option<&Arc<crate::mm::Mm>>,
    next: *const crate::mm::Mm,
) {
    use crate::mm::pgtable::tlb;
    // SAFETY: see above
    if let Some(next) = unsafe { next.as_ref() } {
        tlb::switch_mm(next);
        rq.prev_mm = rq.lazy_mm.take();
        return;
    }
    tlb::enter_lazy_tlb();
    if let Some(prev) = prev {
        rq.prev_mm = rq.lazy_mm.replace(prev.clone());
    }
}

/// The current task just gave up `mm`, loaded on this CPU: run on it like a
/// kernel thread from here (Linux exit_mm: mmgrab_lazy_tlb,
/// enter_lazy_tlb)
pub fn keep_lazy_mm(mm: Arc<crate::mm::Mm>) {
    let sched = this_rq().expect("No scheduler");
    let mut rq = sched.lock.lock();
    crate::mm::pgtable::tlb::enter_lazy_tlb();
    let old = rq.lazy_mm.replace(mm);
    drop(rq);
    drop(old);
}

/// Switch from the current task `prev` to `next` with `rq` held (Linux
/// context_switch)
///
/// The lock stays held across the switch and is released by whichever task
/// runs next (`finish_task_switch`, from here or from
/// `finish_context_switch` for a new task). `prev`'s user registers stay
/// in its pt_regs, on its own kernel stack.
fn context_switch_locked(
    sched: &PerCpuScheduler,
    mut rq: crate::sync::IrqSpinlockGuard<'_, CpuRunQueue>,
    prev: &Task,
    next: *const Task,
) {
    check_switch_atomic();
    crate::sync::rcu::note_context_switch();
    // SAFETY: a task of this run queue, alive while it holds it
    let n = unsafe { &*next };
    // The outgoing task's runtime up to now if it stays on the run
    // queue (Linux put_prev_entity: `if (prev->on_rq) update_curr`; a
    // sleeper was charged as it left, in deactivate); the incoming one's
    // counts from `make_current` (set_next_entity): its time off the CPU
    // is nobody's
    if prev.se.on_rq() {
        rq.update_curr(crate::time::monotonic_ns());
    }
    // The arch thread state (TLS/FS/GS bases, arm64 lazy FP/SIMD) while
    // `current` is still `prev` (Linux __switch_to)
    // SAFETY: interrupts off (the rq lock), the switch to `n` (not
    // running) follows
    unsafe { crate::arch::thread_switch(n) };
    let (next_kstack, next_mm) = make_current(&mut rq, next);
    let prev_ptr = rq.curr;
    rq.curr = next;
    rq.prev = prev_ptr;
    // Under the rq lock (Linux rq->nr_switches++)
    crate::sync::Sole::sole_add(&sched.nr_switches, 1);

    let fpu_switch = FpuSwitch::for_task_flags(prev.flags());
    // SAFETY: the task switching out itself: no one else changes its mm
    let prev_mm = unsafe { prev.mm() }.as_ref().map(|m| m.arc());
    // SAFETY: both frames are under the rq lock we hold; `next_mm` is the
    // next task's (`make_current`)
    unsafe {
        switch_mm(&mut rq, prev_mm, next_mm);
        CurrentArch::context_switch(prev.se.ctx(), n.se.ctx(), next_kstack, fpu_switch);
    }
    // Back on `prev`, holding the rq lock of the CPU it runs on now
    // (taken by the task that switched to it there), which need not be
    // the one `rq` locked
    let this = this_rq().expect("No scheduler");
    // SAFETY: the switch handed this CPU's rq lock to us
    finish_task_switch(unsafe { rq.rebind(&this.lock) });
}

/// Complete a switch on the task switched to, with this CPU's rq lock
/// (Linux finish_task_switch): the task switched away from is off its
/// stack now, so its `on_cpu` clears; release the lock, then free what
/// a task that exited here left, and the address space the CPU was lazy
/// on, if it has left it
fn finish_task_switch(mut rq: crate::sync::IrqSpinlockGuard<'_, CpuRunQueue>) {
    // SAFETY: kept alive by the scheduler's reference or by `rq.dead`
    if let Some(prev) = unsafe { rq.prev.as_ref() } {
        prev.se.set_on_cpu(false);
    }
    rq.prev = core::ptr::null();
    let dead = rq.dead.take();
    let lazy_mm = rq.prev_mm.take();
    drop(rq);
    if let Some(mm) = lazy_mm {
        super::membarrier::sync_core_before_usermode(&mm);
        // mmdrop: the last reference frees the top-level table
        drop(mm);
    }
    drop(dead);
}

/// Linux schedule_debug ("scheduling while atomic"): a task switches
/// out holding only its rq lock, so the preempt count it leaves behind
/// is exactly that lock's; any other spin lock would stay held (and the
/// count raised) while another task runs. Reported once.
fn check_switch_atomic() {
    let pc = crate::arch::preempt_count();
    if pc != 1 {
        static REPORTED: AtomicBool = AtomicBool::new(false);
        if !REPORTED.swap(true, Ordering::Relaxed) {
            printkln!(
                "SCHED:FAIL scheduling while atomic: preempt count {} (tid {})",
                pc,
                current_tid()
            );
        }
    }
}

/// Set the current task's sleep state (Linux set_current_state)
///
/// Call before re-checking the wait condition (a full barrier orders the
/// two); a wakeup arriving after this point sets it back to Running, so
/// the following `schedule()` returns immediately.
pub fn set_current_state(state: SleepState) {
    current().se.set_state(state as u8);
}

/// Give up the CPU until woken, if the current task's state is not Running
///
/// Linux `schedule()` for a voluntary sleep: callers set their state with
/// [`set_current_state`], re-check their condition, then call this. If a
/// wakeup already arrived (state back to Running) it returns at once.
pub fn schedule() {
    crate::sync::might_sleep();
    let Some(sched) = this_rq() else { return };
    let me = current();
    // Held bios go out before a sleep that may wait for them (Linux
    // sched_submit_work: blk_flush_plug)
    if me.se.state() != RUNNING {
        crate::block::plug::flush_on_sleep();
    }
    let mut rq = sched.lock.lock();
    if rq.curr.is_null() || rq.curr_is_idle() {
        return;
    }
    // A waker takes this rq lock to see us on it (ttwu_runnable): it set
    // Running before we got here, or finds us off it. Woken already,
    // the task stays on the CPU unless a reschedule was asked for
    // meanwhile (`resched_curr`, under this lock), which is not lost:
    // Linux __schedule picks again for a runnable prev
    if me.se.state() == RUNNING {
        drop(rq);
        cond_resched();
        return;
    }
    // Leave the run queue (Linux deactivate_task), a fair task keeping
    // its lag; an uninterruptible or killable sleep counts in the load
    // (task_contributes_to_load)
    rq.update_curr(crate::time::monotonic_ns());
    rq.save_lag(&me);
    me.se.set_on_rq(false);
    rq.add_nr(-1);
    // A slice that ran out is not carried past the sleep
    rq.take_requeue_tail(&me);
    let st = me.se.state();
    if st == SleepState::Uninterruptible as u8 || st == SleepState::Killable as u8 {
        rq.with_ent(&me, |e| e.contrib_load = true);
        // Under this rq's lock (Linux rq->nr_uninterruptible++)
        crate::sync::Sole::sole_add(&sched.nr_uninterruptible, 1);
    }
    // The task's own counter (Linux prev->nvcsw++)
    crate::sync::Sole::sole_add(&me.nvcsw, 1);
    let next = rq.pick_next();
    // This is the rescheduling a pending NEED_RESCHED asked for: taken
    // back once the next task is picked, under the rq lock that
    // `resched_curr` sets it under (Linux __schedule:
    // clear_tsk_need_resched after pick_next_task)
    me.clear_tif(crate::task::tif::NEED_RESCHED);
    context_switch_locked(sched, rq, &me, next);
}

/// Timeout value meaning "no timeout" for [`schedule_timeout`]
pub const MAX_SCHEDULE_TIMEOUT: u64 = u64::MAX;

/// `schedule()` with a timeout in scheduler ticks (Linux schedule_timeout)
///
/// The caller sets its state first. Returns the ticks left (0 if the
/// timeout expired); whichever of wakeup and timeout comes first ends the
/// sleep and the other is cancelled. The timeout is a HARD timer on
/// this stack (Linux process_timeout), deleted before returning.
pub fn schedule_timeout(timeout: u64) -> u64 {
    if timeout == MAX_SCHEDULE_TIMEOUT {
        schedule();
        return MAX_SCHEDULE_TIMEOUT;
    }
    if this_rq().is_none() {
        return 0;
    }
    let me = current();
    if timeout == 0 {
        me.se.set_state(RUNNING);
        return 0;
    }
    let expire = get_ticks().saturating_add(timeout);
    let t = core::pin::pin!(crate::time::timer::TimerList::new(
        process_timeout,
        crate::time::timer::TIMER_HARD
    ));
    t.set_owner(&raw const *me);
    t.as_ref().mod_timer(expire);
    schedule();
    t.del_timer_sync();
    expire.saturating_sub(get_ticks())
}

/// A `schedule_timeout` sleep timed out (tick interrupt): wake its task
fn process_timeout(t: *const crate::time::timer::TimerList) {
    // SAFETY: `t` is pinned on the sleeper's stack (`del_timer_sync` runs
    // before it returns) and its owner pointer is the sleeping `Task`.
    try_to_wake_up(unsafe { &*(*t).owner::<Task>() }, WakeMode::Any);
}

/// Lock the run queue `p` is on (Linux task_rq_lock): the CPU it names
/// once the lock is held
fn task_rq_lock(p: &Task) -> crate::sync::IrqSpinlockGuard<'static, CpuRunQueue> {
    loop {
        let cpu = p.cpu();
        let rq = cpu_rq(cpu).lock.lock();
        if p.cpu() == cpu {
            return rq;
        }
    }
}

/// Task `p`'s runtime with the slice it is running now (Linux
/// task_sched_runtime: under its rq lock, the running task is charged
/// up to now first, `update_curr`)
pub fn task_sched_runtime(p: &Task) -> u64 {
    // Not running or not queued: nothing pending (Linux's 64-bit fast
    // path)
    if !p.se.on_cpu() || !p.se.on_rq() {
        return p.se.sum_exec_runtime();
    }
    let mut rq = task_rq_lock(p);
    if core::ptr::eq(rq.curr, p) && p.se.on_rq() && rq.update_curr(crate::time::monotonic_ns()) {
        // Its slice ran out (Linux update_curr -> resched_curr)
        rq.resched_curr();
    }
    p.se.sum_exec_runtime()
}

/// Move `p` to `cpu`'s run queue's ownership (Linux set_task_cpu):
/// under its pi_lock while it is off every run queue (a wakeup, a new
/// task), or under its old rq lock while queued (a migration)
fn set_task_cpu(p: &Task, cpu: u32) {
    p.wake_cpu.store(cpu, Ordering::Relaxed);
    p.cpu.store(cpu, Ordering::Release);
}

/// The class of SCHED_* `policy` (Linux __setscheduler_class)
pub(in crate::task) fn policy_class(policy: i32) -> Class {
    if super::entity::is_rt_policy(policy) {
        Class::Rt
    } else {
        Class::Fair
    }
}

/// Configure a kernel thread's scheduling class from [`KthreadClass`].
pub(in crate::task) fn set_kthread_class(se: &entity::SchedEntity, class: KthreadClass) {
    use super::entity::{SCHED_FIFO, SCHED_NORMAL};
    let d = entity::DEFAULT_PRIO;
    match class {
        KthreadClass::Idle => se.set_params(Class::Idle, SCHED_NORMAL, d, 0),
        KthreadClass::Stop => se.set_params(Class::Stop, SCHED_FIFO, d, 99),
        KthreadClass::Rt => se.set_params(Class::Rt, SCHED_FIFO, d, 1),
        KthreadClass::HighPri => se.set_params(Class::Fair, SCHED_NORMAL, d - 20, 0),
        KthreadClass::Normal => se.set_params(Class::Fair, SCHED_NORMAL, d, 0),
    }
}

/// Why a CPU is being chosen (Linux WF_TTWU / WF_FORK)
#[derive(Clone, Copy, PartialEq, Eq)]
enum Placement {
    Wake,
    Fork,
}

/// CPUs that run a scheduler and take IPIs (Linux cpu_active_mask):
/// kept as each becomes active and gets its scheduler, read by every
/// wakeup and balancing pass
static SCHED_CPUS: crate::util::cpumask::CpuMask = crate::util::cpumask::CpuMask::new();

fn sched_cpus() -> crate::util::cpumask::CpuSet {
    let s = SCHED_CPUS.snapshot();
    // Pairs with `sched_cpu_update`: a CPU found here has its run queue
    core::sync::atomic::fence(Ordering::Acquire);
    s
}

/// `cpu` became active or got its scheduler: in `sched_cpus` once both
pub fn sched_cpu_update(cpu: u32) {
    if crate::smp::active_cpus().test(cpu) && cpu_has_scheduler(cpu) {
        core::sync::atomic::fence(Ordering::Release);
        SCHED_CPUS.set(cpu);
    }
}

/// Linux p->prio: effective priority accounting for any PI boost
/// (lower is more important)
fn prio(se: &entity::SchedEntity) -> i32 {
    i32::from(se.eff_prio())
}

/// How important `p` is to keep running, for rt placement (Linux
/// cpupri): idle 0, fair 1, rt 2 + its priority, stop above all
fn rank(p: &Task) -> u32 {
    match p.se.eff_class() {
        Class::Idle => 0,
        Class::Fair => 1,
        Class::Rt => 2 + u32::from(p.se.eff_rt_priority()),
        Class::Stop => 200,
    }
}

/// An rt task's CPU (Linux select_task_rq_rt / find_lowest_rq): its
/// previous one if it would preempt what runs there, else the allowed
/// CPU running the least important task if `p` would preempt that,
/// else its previous one
fn select_task_rq_rt(p: &Task, allowed: &crate::util::cpumask::CpuSet, prev: u32) -> u32 {
    let r = rank(p);
    let at = |c: u32| cpu_rq(c).curr_rank.load(Ordering::Relaxed);
    if allowed.test(prev) && at(prev) < r {
        return prev;
    }
    let lowest = allowed.iter().min_by_key(|&c| (at(c), c != prev));
    match lowest {
        Some(c) if at(c) < r => c,
        _ if allowed.test(prev) => prev,
        _ => find_idlest_cpu(allowed, prev),
    }
}

/// CPU `cpu` has nothing to run but its idle task (Linux idle_cpu)
fn idle_cpu(cpu: u32) -> bool {
    cpu_rq(cpu).nr_running.load(Ordering::Relaxed) == 0
}

/// The CPU to run `p` on (Linux select_task_rq): one it may run on, as
/// idle as possible. All CPUs form one domain (one LLC), so Linux's
/// domain walk reduces to a scan; a task that may run nowhere active
/// stays where it is.
fn select_task_rq(p: &Task, why: Placement) -> u32 {
    let prev = p.wake_cpu.load(Ordering::Relaxed);
    let allowed = p.cpus_mask.snapshot().and(&sched_cpus());
    if allowed.is_empty() {
        return prev;
    }
    if p.se.eff_class() == Class::Rt && why == Placement::Wake {
        return select_task_rq_rt(p, &allowed, prev);
    }
    match why {
        Placement::Fork => find_idlest_cpu(&allowed, crate::cpu::this_id()),
        Placement::Wake => select_idle_sibling(&allowed, prev),
    }
}

/// The allowed CPU with the fewest tasks, the first found from `from`
/// on (Linux sched_balance_find_dst_cpu, without groups or idle states)
fn find_idlest_cpu(allowed: &crate::util::cpumask::CpuSet, from: u32) -> u32 {
    let n = crate::cpu::num_online_cpus();
    let mut best = (u32::MAX, from);
    for i in 0..n {
        let cpu = (from + i) % n;
        if allowed.test(cpu) {
            let nr = cpu_rq(cpu).nr_running.load(Ordering::Relaxed);
            if nr < best.0 {
                best = (nr, cpu);
            }
        }
    }
    best.1
}

/// A waking task's CPU (Linux select_idle_sibling, wake_affine left
/// out): its previous one if idle (warm cache), else an idle one, else
/// its previous one, else the least loaded
fn select_idle_sibling(allowed: &crate::util::cpumask::CpuSet, prev: u32) -> u32 {
    if allowed.test(prev) && idle_cpu(prev) {
        return prev;
    }
    let n = crate::cpu::num_online_cpus();
    for i in 1..n {
        let cpu = (prev + i) % n;
        if allowed.test(cpu) && idle_cpu(cpu) {
            return cpu;
        }
    }
    if allowed.test(prev) {
        return prev;
    }
    find_idlest_cpu(allowed, prev)
}

/// Wake `p` if it sleeps in a state `mode` ends (Linux try_to_wake_up)
///
/// Any context, including IRQ handlers, but never with an rq lock held.
/// Under `p.pi_lock` (which serializes its wakers):
/// - still on its run queue (it has not switched out, checked under
///   that rq lock): set Running, which its `schedule()` sees (Linux
///   ttwu_runnable);
/// - else wait until its CPU is off its stack (`on_cpu`), choose a CPU
///   (`select_task_rq`) and activate it under that CPU's rq lock (Linux
///   ttwu_queue), interrupting the CPU if it should preempt.
///
/// Returns true if `p` was asleep.
///
/// The sleeper sets its state, then checks its condition; the waker
/// makes the condition true, then reads the state: each side's store
/// comes before its load (full barriers), so one of them sees the
/// other's (no lost wakeup).
pub fn try_to_wake_up(p: &Task, mode: WakeMode) -> bool {
    let _pi = p.pi_lock.lock();
    // Order the caller's condition store before the state load (Linux
    // smp_mb__after_spinlock)
    core::sync::atomic::fence(Ordering::SeqCst);
    if !mode.wakes(p.se.state()) {
        return false;
    }
    if !cpu_has_scheduler(p.cpu()) {
        return false;
    }
    {
        let _rq = task_rq_lock(p);
        if p.se.on_rq() {
            p.se.set_state(RUNNING);
            return true;
        }
    }
    // Its CPU may still be switching away from it (Linux
    // smp_cond_load_acquire(&p->on_cpu, !VAL)): not runnable elsewhere
    // until that is done. The switch runs with interrupts off, so this
    // CPU is never the one being waited for.
    while p.se.on_cpu() {
        core::hint::spin_loop();
    }
    let cpu = select_task_rq(p, Placement::Wake);
    set_task_cpu(p, cpu);
    cpu_rq(cpu).lock.lock().activate(p);
    true
}

/// Most tasks one balancing pass moves (Linux sysctl_sched_nr_migrate)
const NR_MIGRATE: usize = 32;

/// Two run queues locked lowest CPU first (Linux double_rq_lock),
/// released in reverse: each guard restores the interrupt state it
/// found, so the second lock's (interrupts off) goes first and the
/// first lock's turns them back on once both are free
struct DoubleRq {
    /// Taken second: fields drop in declaration order
    inner: crate::sync::IrqSpinlockGuard<'static, CpuRunQueue>,
    outer: crate::sync::IrqSpinlockGuard<'static, CpuRunQueue>,
    /// `outer` is `b`'s
    swapped: bool,
}

impl DoubleRq {
    /// The run queues of `a` and `b`, in that order
    fn split(&mut self) -> (&mut CpuRunQueue, &mut CpuRunQueue) {
        if self.swapped {
            (&mut self.inner, &mut self.outer)
        } else {
            (&mut self.outer, &mut self.inner)
        }
    }
}

/// Lock the run queues of CPUs `a` and `b` (different), lowest CPU
/// first (Linux double_rq_lock)
fn double_rq_lock(a: u32, b: u32) -> DoubleRq {
    let (lo, hi) = if a < b { (a, b) } else { (b, a) };
    let outer = cpu_rq(lo).lock.lock();
    DoubleRq {
        inner: cpu_rq(hi).lock.lock(),
        outer,
        swapped: a > b,
    }
}

/// Runnable tasks on every CPU (Linux nr_running())
pub fn nr_running_all() -> u32 {
    (0..crate::cpu::num_online_cpus())
        .map(cpu_rq)
        .map(|s| s.nr_running.load(Ordering::Relaxed))
        .sum()
}

/// Tasks counting in the load: runnable, or asleep uninterruptibly
/// (Linux calc_load_fold_active, summed at once)
pub fn nr_active() -> u64 {
    let unint: i64 = (0..crate::cpu::num_online_cpus())
        .map(cpu_rq)
        .map(|s| s.nr_uninterruptible.load(Ordering::Relaxed))
        .sum();
    u64::from(nr_running_all()) + unint.max(0) as u64
}

/// Total idle ticks across all possible CPUs (for `/proc/uptime`)
pub fn total_idle_ticks() -> u64 {
    PERCPU_SCHEDS
        .for_each_possible()
        .map(|(_, s)| s.idle_ticks.load(Ordering::Relaxed))
        .sum()
}

/// `cpu`'s load for balancing: its task count, one more while an rt or
/// stop task runs there, which keeps the tasks queued behind it from
/// running (Linux lowers such a CPU's capacity, scale_rt_capacity)
fn balance_load(cpu: u32) -> u32 {
    let s = cpu_rq(cpu);
    s.nr_running.load(Ordering::Relaxed) + u32::from(s.curr_rank.load(Ordering::Relaxed) > 1)
}

/// Pull queued tasks from the busiest CPU to `this` until the two are
/// within one task of each other (Linux sched_balance_rq: one flat
/// domain, the task count as the load, no cache-hot or active
/// balancing). A task moves only to a CPU its mask allows; the running
/// ones stay. Any context, no rq lock held.
fn sched_balance_rq(this: u32) {
    let cpus = sched_cpus();
    if !cpus.test(this) {
        return;
    }
    let (mut busiest, mut max) = (this, 0);
    for c in cpus.iter() {
        let n = balance_load(c);
        // Something queued to pull (Linux: busiest->nr_running > 1)
        let queued = cpu_rq(c).nr_running.load(Ordering::Relaxed) > 1;
        if c != this && queued && n > max {
            (busiest, max) = (c, n);
        }
    }
    if busiest == this || max <= balance_load(this) + 1 {
        return;
    }
    let mut rqs = double_rq_lock(busiest, this);
    let (src, dst) = rqs.split();
    let (sn, dn) = (balance_load(busiest), balance_load(this));
    if sn <= dn + 1 {
        return;
    }
    let mut moved = [core::ptr::null::<Task>(); NR_MIGRATE];
    let want = (((sn - dn) / 2) as usize).clamp(1, NR_MIGRATE);
    // Queued rt tasks, then fair ones: the running one and idle are on
    // no list
    let mut n = 0;
    while n < want {
        // Its lag on the old queue, measured before it leaves (Linux
        // update_entity_lag at dequeue; migrate_task_rq_fair keeps it)
        let avg = src.fair_avg(true);
        let one = src.queue().take(&mut moved[n..n + 1], |t| {
            // SAFETY: on this run queue's list, kept alive by the scheduler
            unsafe { &*t }.cpus_mask.test(this)
        });
        if one == 0 {
            break;
        }
        // SAFETY: as above
        src.save_lag_at(unsafe { &*moved[n] }, avg);
        n += 1;
    }
    for &t in &moved[..n] {
        // SAFETY: as above
        let p = unsafe { &*t };
        src.add_nr(-1);
        set_task_cpu(p, this);
        dst.place_fair(p, false);
        dst.add_nr(1);
        dst.enqueue(t);
        dst.check_preempt(p);
    }
}

/// The tick's balancing (Linux sched_balance_trigger): an idle CPU
/// every tick, a busy one every 8
fn balance_tick(cpu: u32) {
    let interval = if idle_cpu(cpu) { 1 } else { 8 };
    // This CPU's tick count, written only by its tick
    let ticks = &cpu_rq(cpu).ticks;
    let t = ticks.load(Ordering::Relaxed);
    ticks.store(t.wrapping_add(1), Ordering::Relaxed);
    if t.is_multiple_of(interval) {
        sched_balance_rq(cpu);
    }
}

/// A task to move and where (`migration_cpu_stop`'s argument)
struct Migration<'a> {
    task: &'a Task,
    dest: u32,
}

/// On the stopper of the task's CPU (Linux migration_cpu_stop): move
/// it to `dest` if it is still on this CPU's run queue. Nothing of this
/// CPU runs meanwhile, so a task on it is queued, not running. One that
/// sleeps (it moved meanwhile, or it is the caller waiting for this)
/// wakes on `dest` if it can (its `wake_cpu`).
fn migration_cpu_stop(m: &Migration<'_>) {
    let p = m.task;
    let _pi = p.pi_lock.lock();
    let Some(sched) = this_rq() else { return };
    let rq = sched.lock.lock();
    if p.cpu() != rq.cpu || !p.cpus_mask.test(m.dest) {
        return;
    }
    if p.se.on_rq() && !core::ptr::eq(rq.curr, m.task) {
        move_queued_task(rq, p, m.dest);
    } else if !p.se.on_rq() {
        p.wake_cpu.store(m.dest, Ordering::Relaxed);
    }
}

/// Move queued `p` from the run queue `rq` (locked, its CPU's) to
/// `dest`'s (Linux move_queued_task), its pi_lock held: off one list,
/// on the other, the two locks one after the other. In between it is on
/// no list while `on_rq`: everything that touches a queued task on its
/// run queue holds its pi_lock or found it on that list.
fn move_queued_task(mut rq: crate::sync::IrqSpinlockGuard<'_, CpuRunQueue>, p: &Task, dest: u32) {
    rq.save_lag(p);
    let raw = rq.dequeue(p);
    rq.add_nr(-1);
    set_task_cpu(p, dest);
    drop(rq);
    let mut d = cpu_rq(dest).lock.lock();
    d.place_fair(p, false);
    d.add_nr(1);
    d.enqueue(raw);
    d.check_preempt(p);
}

/// Restrict `p` to `mask` (Linux __set_cpus_allowed_ptr ->
/// affine_move_task): written under its pi_lock and rq lock; if it runs
/// or is queued on a CPU it may no longer use, that CPU's stopper moves
/// it (the caller sleeps meanwhile, which for a task restricting itself
/// is what lets the stopper find it off the CPU). EINVAL if no active
/// CPU is in `mask`.
fn set_cpus_allowed_ptr(p: &Task, mask: &crate::util::cpumask::CpuSet) -> KernelResult<()> {
    let allowed = mask.and(&sched_cpus());
    if mask.and(&crate::smp::active_cpus()).is_empty() {
        return Err(KernelError::InvalidArgument);
    }
    let (cpu, dest) = {
        let _pi = p.pi_lock.lock();
        if !cpu_has_scheduler(p.cpu()) {
            p.cpus_mask.assign(mask);
            return Ok(());
        }
        let _rq = task_rq_lock(p);
        p.cpus_mask.assign(mask);
        let cpu = p.cpu();
        if mask.test(cpu) || !p.se.on_rq() || allowed.is_empty() {
            return Ok(());
        }
        (cpu, find_idlest_cpu(&allowed, cpu))
    };
    let m = Migration { task: p, dest };
    super::stop_machine::stop_one_cpu_ref(cpu, migration_cpu_stop, &m);
    Ok(())
}

/// At exec, move to the least loaded allowed CPU if that is another
/// one (Linux sched_exec: the image is small and the cache cold)
pub fn sched_exec() {
    let me = current();
    let this = crate::cpu::this_id();
    let dest = {
        let _pi = me.pi_lock.lock();
        let allowed = me.cpus_mask.snapshot().and(&sched_cpus());
        if allowed.is_empty() {
            return;
        }
        find_idlest_cpu(&allowed, this)
    };
    if dest == this {
        return;
    }
    let m = Migration { task: &me, dest };
    super::stop_machine::stop_one_cpu_ref(this, migration_cpu_stop, &m);
}

/// Wait until `p`, asleep, is off its CPU (Linux wait_task_inactive):
/// what its switch-out saves (user TLS, GS base, FP state) is complete
/// once its CPU has cleared `on_cpu`, which takes no longer than the
/// rest of a context switch. False if it woke meanwhile.
pub fn wait_task_inactive(p: &Task) -> bool {
    while p.se.on_cpu() {
        if p.se.state() == RUNNING {
            return false;
        }
        core::hint::spin_loop();
    }
    p.se.state() != RUNNING
}

/// Make a task running on another CPU notice new work flags (a signal)
/// soon: a reschedule IPI interrupts it, and its return to user mode
/// runs the work (Linux kick_process). Nothing to do for a task on this
/// CPU (it is the caller, or not running) or not running at all.
pub fn kick_process(t: &Task) {
    let cpu = t.cpu();
    let running = core::ptr::eq(CurrentArch::current_task_ptr_of(cpu), t);
    if running && crate::cpu::this_id() != cpu {
        crate::smp::smp_send_reschedule(cpu);
    }
}

/// Scheduler tick period (each CPU's tick is a HARD hrtimer re-armed
/// every TICK_NS: `hrtimer::tick_fire`)
pub const TICK_MS: u64 = 10;
/// Scheduler tick period in nanoseconds
pub const TICK_NS: u64 = TICK_MS * 1_000_000;

/// Convert milliseconds to ticks, rounding up
pub fn ms_to_ticks(ms: u64) -> u64 {
    ms.div_ceil(TICK_MS)
}

/// Per-CPU timer tick (IRQ context, every CPU)
/// Advance the global jiffies tick counter and load average on CPU 0
/// (Linux `do_timer`, called from `time::timer::update_process_times`).
pub(crate) fn do_timer() {
    if crate::cpu::this_id() == 0 {
        // CPU 0's tick alone writes it (Linux jiffies on the do_timer CPU)
        let t = TICK_COUNT.load(Ordering::Relaxed).wrapping_add(1);
        TICK_COUNT.store(t, Ordering::Relaxed);
        super::loadavg::tick(t);
    }
}

/// Charge one tick to the current task and this CPU's tick counters
/// (Linux `account_process_tick`, called from `time::timer::update_process_times`).
pub(crate) fn account_tick(from_user: bool) {
    let me = current();
    super::cputime::account_process_tick(&me, from_user);
    if let Some(s) = this_rq() {
        let ctr = if me.se.eff_class() == Class::Idle {
            &s.idle_ticks
        } else if from_user {
            &s.user_ticks
        } else {
            &s.sys_ticks
        };
        crate::sync::Sole::sole_add(ctr, 1);
    }
}

/// Per-CPU scheduler tick (Linux `sched_tick`, called from
/// `time::timer::update_process_times`): periodic load-balance trigger and
/// the running task's class tick (`NEED_RESCHED` acted on at the next return
/// to user mode via `entry::exit_to_user_mode`).
pub fn scheduler_tick() {
    balance_tick(crate::cpu::this_id());
    // The running task's slice (Linux task_tick of its class): fair and
    // idle one tick, SCHED_RR its RR_TICKS, SCHED_FIFO and the stoppers
    // none (they run until they block or something higher wakes)
    // rt and fair tasks are charged under the rq lock, rt time against
    // the CPU's rt runtime (`rt_tick`, `rt_period_tick`)
    let me = current();
    let now = crate::time::monotonic_ns();
    let resched = match me.se.eff_class() {
        Class::Stop => false,
        // Under the rq lock (Linux scheduler_tick -> task_tick_rt)
        Class::Rt => this_rq().is_some_and(|s| {
            let mut rq = s.lock.lock();
            let rr = me.se.policy() == super::entity::SCHED_RR && rq.with_ent(&me, SeRq::rr_tick);
            rr | rq.rt_tick(now)
        }),
        // A used-up slice (new deadline) lets EEVDF pick again (Linux
        // task_tick_fair -> update_deadline)
        Class::Fair => this_rq().is_some_and(|s| {
            let mut rq = s.lock.lock();
            rq.update_curr(now) | rq.rt_period_tick(now)
        }),
        Class::Idle => true,
    };
    if resched {
        me.set_tif(crate::task::tif::NEED_RESCHED);
    }
}

/// Get current tick count
pub fn get_ticks() -> u64 {
    TICK_COUNT.load(Ordering::Relaxed)
}

/// Sleep until `clock` reaches `deadline` ns (Linux hrtimer_nanosleep)
///
/// Interruptible sleeps stop early when a signal is pending and return
/// `Err(ns_left)`. ns-precise (an hrtimer), never before the deadline;
/// an absolute CLOCK_REALTIME deadline follows clock steps.
pub fn sleep_until(
    deadline: u64,
    clock: crate::time::hrtimer::HrClock,
    interruptible: bool,
) -> Result<(), u64> {
    let state = if interruptible {
        SleepState::Interruptible
    } else {
        SleepState::Uninterruptible
    };
    loop {
        set_current_state(state);
        let now = clock.now();
        if now >= deadline {
            set_current_state(SleepState::Running);
            return Ok(());
        }
        if interruptible && crate::signal::signal_pending() {
            set_current_state(SleepState::Running);
            if crate::signal::signal_pending_run_work() {
                return Err(deadline - now);
            }
            // Only TIF_NOTIFY_SIGNAL task_work ran; loop back to restore
            // SleepState::Interruptible and re-check the deadline.
            continue;
        }
        if this_rq().is_none() || current_tid() == 0 {
            set_current_state(SleepState::Running);
            core::hint::spin_loop();
            continue;
        }
        crate::time::hrtimer::schedule_hrtimeout(Some(deadline), clock);
    }
}

/// Sleep the current task (uninterruptibly) for at least `ms` milliseconds
pub fn sleep_current_ms(ms: u64) {
    sleep_current_until(get_ticks().saturating_add(ms_to_ticks(ms)));
}

/// First run of a task (the arch's new-task trampoline): complete the
/// switch to it (Linux schedule_tail -> finish_task_switch). Interrupts
/// stay disabled; the trampoline enables them.
pub fn finish_context_switch() {
    let Some(sched) = this_rq() else {
        return;
    };
    // SAFETY: the switch handed this CPU's rq lock to the new task
    finish_task_switch(unsafe { sched.lock.assume_held() });
}

/// Write the child TID for CLONE_CHILD_SETTID (from the fork child's
/// first return: clone_child_entry / ret_from_fork)
///
/// The child of a clone without CLONE_VM writes it itself, in its own
/// address space, which the parent cannot reach (Linux schedule_tail).
/// With CLONE_VM the parent wrote it (`install_clone_tid_ptrs`).
#[unsafe(no_mangle)]
pub extern "C" fn write_child_tid_if_needed() {
    let me = current();
    if me.tid() == 0 {
        return;
    }
    let addr = me.with_private_mut(|p| {
        let addr = core::mem::take(&mut p.set_child_tid);
        (addr != 0).then_some(addr)
    });
    if let Some(addr) = addr {
        use crate::uaccess::put_user;
        // Its own number, in its namespace (Linux schedule_tail:
        // task_pid_vnr(current))
        let nr = crate::task::pid::vnr(me.tid()) as i32;
        // A failed write is ignored (Linux schedule_tail)
        let _ = put_user::<i32>(addr, nr);
    }
}

/// Put current task to sleep (uninterruptibly) until the specified tick
pub fn sleep_current_until(wake_tick: u64) {
    if this_rq().is_none() || current_tid() == 0 {
        // Early boot / no task: busy-wait with interrupts enabled
        CurrentArch::enable_interrupts();
        while get_ticks() < wake_tick {
            core::hint::spin_loop();
        }
        return;
    }
    loop {
        set_current_state(SleepState::Uninterruptible);
        let now = get_ticks();
        if now >= wake_tick {
            set_current_state(SleepState::Running);
            return;
        }
        schedule_timeout(wake_tick - now);
    }
}

/// Yield the current thread (cooperative scheduling)
///
/// The current thread stays runnable and goes to the back of its priority
/// queue; another runnable thread (if any) gets to run.
pub fn yield_now() {
    yield_cpu(false);
}

/// A scheduling point in a long kernel loop (Linux cond_resched): yield
/// only if this task's slice is used up (TIF_NEED_RESCHED)
pub fn cond_resched() {
    if current().has_tif(crate::task::tif::NEED_RESCHED) {
        preempt_schedule();
    }
}

/// Give up the CPU on the way back to user mode, the slice used up
/// (TIF_NEED_RESCHED; Linux schedule() in exit_to_user_mode_loop)
pub fn preempt_schedule_user() {
    preempt_schedule();
}

/// Give up the CPU, preempted (Linux __schedule(SM_PREEMPT), from
/// preempt_schedule_common and the way out to user mode): like
/// `yield_now`, but an involuntary switch if another task runs
fn preempt_schedule() {
    if yield_cpu(true) {
        crate::sync::Sole::sole_add(&current().nivcsw, 1);
    }
}

/// Switch to the next task if there is one, staying runnable: true if
/// another task ran meanwhile. `preempted`: a preemption (NEED_RESCHED),
/// not sched_yield, so an rt task keeps its place (`enqueue_prev`)
fn yield_cpu(preempted: bool) -> bool {
    crate::sync::might_sleep();
    let Some(sched) = this_rq() else {
        return false;
    };
    let me = current();
    let mut rq = sched.lock.lock();
    let curr = rq.curr;
    if curr.is_null() {
        // No scheduler here yet: nothing to switch to
        me.clear_tif(crate::task::tif::NEED_RESCHED);
        return false;
    }
    // Back on its class's list, a fair task charged first (and a
    // sched_yield moves its deadline on); the idle task is never queued
    me.se.set_state(RUNNING);
    if !rq.curr_is_idle() {
        rq.update_curr(crate::time::monotonic_ns());
        if me.se.eff_class() == Class::Fair && !preempted {
            rq.with_ent(&me, |e| super::fair::yield_task(&me.se, e));
        }
        rq.enqueue_prev(curr, preempted);
    }
    let next = rq.pick_next();
    // Picked: the request is served, under the lock it is made under
    // (Linux __schedule: clear_tsk_need_resched after pick_next_task)
    me.clear_tif(crate::task::tif::NEED_RESCHED);
    if core::ptr::eq(next, curr) {
        return false;
    }
    context_switch_locked(sched, rq, &me, next);
    true
}

/// Task `t`'s nice value; None once it is reaped (Linux pid_alive: no
/// lock, so a caller may hold TASKLIST)
pub fn lookup_task_nice(t: &Task) -> Option<i32> {
    t.pid_alive().then(|| t.se.nice())
}

/// Task `t`'s scheduling policy, with SCHED_RESET_ON_FORK if set; None
/// once it is reaped (Linux pid_alive: lock-free)
pub fn lookup_task_policy(t: &Task) -> Option<i32> {
    t.pid_alive().then(|| {
        let mut policy = t.se.policy();
        if t.se.reset_on_fork() {
            policy |= super::entity::SCHED_RESET_ON_FORK;
        }
        policy
    })
}

/// Task `t`'s real-time priority (0 for SCHED_NORMAL); None once it is
/// reaped (Linux pid_alive: lock-free)
pub fn lookup_task_rt_priority(t: &Task) -> Option<i32> {
    t.pid_alive().then(|| i32::from(t.se.rt_priority()))
}

/// Task `t`'s CPU affinity mask; None once it is reaped (Linux pid_alive:
/// lock-free)
pub fn lookup_task_cpus_allowed(t: &Task) -> Option<crate::util::cpumask::CpuSet> {
    t.pid_alive().then(|| t.cpus_mask.snapshot())
}

/// ESRCH once task `t` is reaped (Linux pid_alive: no lock, so a
/// caller may hold TASKLIST; a task reaped after the check has its
/// parameters changed to no effect)
fn esrch_if_reaped(t: &Task) -> KernelResult<()> {
    if t.pid_alive() {
        Ok(())
    } else {
        Err(KernelError::NoProcess)
    }
}

/// Load `mm`, which exec just gave the current task (Linux exec_mmap):
/// this CPU's cached `curr_mm` and `membarrier_state` follow
/// (membarrier_exec_mmap), and a kernel thread is no longer lazy
pub fn exec_mm(mm: &crate::mm::Mm) {
    crate::mm::pgtable::tlb::switch_mm(mm);
    if let Some(s) = this_rq() {
        let lazy_mm = s.lock.lock().lazy_mm.take();
        drop(lazy_mm);
        s.curr_mm
            .store(core::ptr::from_ref(mm).addr(), Ordering::SeqCst);
        core::sync::atomic::fence(Ordering::SeqCst);
        let st = mm.membarrier_state().load(Ordering::Relaxed);
        s.membarrier_state.store(st, Ordering::Relaxed);
    }
}

/// A policy and rt priority a task may be given: checked before the
/// task's permissions are, in Linux __sched_setscheduler's order
#[derive(Clone, Copy)]
pub struct SchedAttr {
    /// SCHED_* without SCHED_RESET_ON_FORK
    policy: i32,
    reset_on_fork: bool,
    /// 1..=MAX_RT_PRIO for an rt policy, else 0
    rt_priority: u8,
}

impl SchedAttr {
    /// `policy` (SCHED_RESET_ON_FORK may be set in it) at `rt_priority`:
    /// EINVAL for an unknown policy, an rt policy without a priority in
    /// 1..=MAX_RT_PRIO, or another policy with a priority but 0
    pub fn new(policy: i32, rt_priority: i32) -> KernelResult<Self> {
        use super::entity::{MAX_RT_PRIO, SCHED_RESET_ON_FORK, is_rt_policy, is_valid_policy};
        if !is_valid_policy(policy) {
            return Err(KernelError::InvalidArgument);
        }
        let prio = u8::try_from(rt_priority)
            .ok()
            .filter(|&p| i32::from(p) <= MAX_RT_PRIO)
            .ok_or(KernelError::InvalidArgument)?;
        if is_rt_policy(policy) != (prio != 0) {
            return Err(KernelError::InvalidArgument);
        }
        Ok(Self {
            policy: policy & !SCHED_RESET_ON_FORK,
            reset_on_fork: policy & SCHED_RESET_ON_FORK != 0,
            rt_priority: prio,
        })
    }

    pub fn policy(self) -> i32 {
        self.policy
    }

    pub fn reset_on_fork(self) -> bool {
        self.reset_on_fork
    }

    pub fn rt_priority(self) -> u8 {
        self.rt_priority
    }
}

/// Give task `task` the policy and priority `attr` (Linux
/// __setscheduler_params under the task's pi_lock and rq lock,
/// `change_class`: a queued task moves to its new class's list at
/// once). ESRCH once it is reaped; EINVAL for a stopper or an idle task.
pub fn set_task_scheduler(task: &Task, attr: SchedAttr) -> KernelResult<()> {
    esrch_if_reaped(task)?;
    // Not the stoppers nor an idle task (Linux: EINVAL for rq->stop)
    if matches!(task.se.class(), Class::Stop | Class::Idle) {
        return Err(KernelError::InvalidArgument);
    }
    // Check current policy/priority, read `static_prio`, and update
    // `reset_on_fork` inside `change_class` under `pi_lock` + `rq.lock`
    // so concurrent `set_task_nice` updates are never clobbered.
    change_class(task, |se| {
        if attr.policy != se.policy() || attr.rt_priority != se.rt_priority() {
            let static_prio = se.static_prio();
            se.set_params(
                policy_class(attr.policy),
                attr.policy,
                static_prio,
                attr.rt_priority,
            );
        }
        se.set_reset_on_fork(attr.reset_on_fork);
    });
    Ok(())
}

/// Task `t`'s round-robin interval in ns (Linux sched_rr_get_interval:
/// its class's get_rr_interval in ticks): SCHED_RR's slice; of a fair
/// task the base slice in whole ticks while its run queue has fair
/// load (get_rr_interval_fair; less than one at this tick period); 0
/// for SCHED_FIFO, the stoppers and the idle tasks
pub fn rr_interval(t: &Task) -> u64 {
    // Its class and its queue's load under the queue's lock (Linux
    // task_rq_lock around get_rr_interval)
    let rq = task_rq_lock(t);
    let ticks = match t.se.class() {
        Class::Rt if t.se.policy() == super::entity::SCHED_RR => u64::from(entity::RR_TICKS),
        Class::Fair if rq.fair_load(true) != 0 => super::fair::base_slice() / TICK_NS,
        _ => 0,
    };
    ticks * TICK_NS
}

/// Set task `t`'s CPU affinity mask (bit N: CPU N is allowed). ESRCH
/// once it is reaped; EINVAL for a mask with no usable CPU or a bound
/// kernel thread.
///
/// See [`set_cpus_allowed_ptr`]: a task on a CPU it may no longer use
/// is moved before this returns.
pub fn set_task_cpus_allowed(t: &Task, mask: crate::util::cpumask::CpuSet) -> KernelResult<()> {
    esrch_if_reaped(t)?;
    // Bound kernel threads (Linux sched_setaffinity: EINVAL)
    if t.has_flag(crate::task::pf::NO_SETAFFINITY) {
        return Err(KernelError::InvalidArgument);
    }
    set_cpus_allowed_ptr(t, &mask)
}

/// Set task `t`'s nice value (Linux set_user_nice: static_prio,
/// whatever its policy; it counts for the fair class)
///
/// ESRCH once it is reaped
pub fn set_task_nice(t: &Task, nice: i32) -> KernelResult<()> {
    esrch_if_reaped(t)?;
    let static_prio = (i32::from(entity::DEFAULT_PRIO) + nice.clamp(-20, 19)) as u8;
    change_class(t, |se| {
        se.set_params(se.class(), se.policy(), static_prio, se.rt_priority())
    });
    Ok(())
}

/// Change `p`'s scheduling class or parameters with `f` (Linux
/// __sched_setscheduler, set_user_nice: dequeue, change, enqueue under
/// its pi_lock and rq lock): a queued task moves to its new list and
/// may preempt; the running one reschedules, so the next pick sees the
/// change
fn change_class(p: &Task, f: impl FnOnce(&entity::SchedEntity)) {
    let pi_blocked = {
        let pi = p.pi_lock.lock();
        let top = pi.top_prio();
        change_class_locked(p, &pi, |se| {
            f(se);
            // Re-clamp active PI boost against the updated `normal_prio` so
            // lowering priority while holding a contended RtMutex never drops
            // below its highest-priority waiter.
            let clamped = if top < se.normal_prio() {
                top
            } else {
                entity::NO_PI_BOOST
            };
            se.set_pi_prio(clamped);
        });
        pi.is_blocked()
    };
    if pi_blocked {
        crate::sync::rtmutex::rt_mutex_adjust_pi(p);
    }
}

/// Apply priority-inheritance boost `new_pi_prio` (or `NO_PI_BOOST` to clear)
/// to `p` while the caller ALREADY holds `p.pi_lock` (Linux `rt_mutex_setprio`).
pub fn rt_mutex_setprio_locked(
    p: &Task,
    pi: &crate::sync::IrqSpinlockGuard<'_, crate::sync::rtmutex::TaskPiState>,
    new_pi_prio: u8,
) {
    let clamped = if new_pi_prio < p.se.normal_prio() {
        new_pi_prio
    } else {
        entity::NO_PI_BOOST
    };
    if p.se.pi_prio() == clamped {
        return;
    }
    change_class_locked(p, pi, |se| se.set_pi_prio(clamped));
}

/// Common implementation of `change_class` and `rt_mutex_setprio_locked`
/// with `p.pi_lock` already held (`p.pi_lock -> rq.lock`).
fn change_class_locked(
    p: &Task,
    _pi: &crate::sync::IrqSpinlockGuard<'_, crate::sync::rtmutex::TaskPiState>,
    f: impl FnOnce(&entity::SchedEntity),
) {
    if !cpu_has_scheduler(p.cpu()) {
        f(&p.se);
        return;
    }
    let mut rq = task_rq_lock(p);
    let pp = core::ptr::from_ref::<Task>(p);
    let running = core::ptr::eq(rq.curr, pp);
    let queued = p.se.on_rq() && !running && !core::ptr::eq(rq.idle, pp);
    let (old, old_rt, old_prio) = (p.se.eff_class(), p.se.eff_rt_priority(), prio(&p.se));
    if running {
        // Account runtime spent under the previous class/weight before
        // changing parameters (Linux __sched_setscheduler / set_user_nice).
        rq.update_curr(crate::time::monotonic_ns());
    }
    f(&p.se);
    let (new_class, new_prio) = (p.se.eff_class(), prio(&p.se));
    // An rt task whose effective priority stays keeps its place (sched(7); Linux
    // set_user_nice leaves an rt task's queue position alone)
    if old == Class::Rt && new_class == Class::Rt && old_prio == new_prio {
        return;
    }
    let raw = queued.then(|| {
        // SAFETY: queued on the list of its old effective class and priority
        unsafe { rq.queue().remove(p, old, old_rt) }
    });
    // Into the fair class: placed at the average (Linux switched_to_fair),
    // excluding `p` itself when running so its stale vruntime cannot drag
    // down the average.
    if old != Class::Fair && new_class == Class::Fair {
        rq.with_ent(p, |e| e.vlag = 0);
        rq.place_fair_with_curr(p, false, !running);
    }
    if let Some(raw) = raw {
        // Lowered: the head of its new level, else the tail (Linux
        // __sched_setscheduler ENQUEUE_HEAD)
        rq.enqueue_at(raw, old_prio < new_prio);
        rq.check_preempt(p);
    } else if running {
        // Its CPU's rank follows now: it may run on without a switch
        // (Linux updates cpupri in __sched_setscheduler)
        cpu_rq(rq.cpu).curr_rank.store(rank(p), Ordering::Relaxed);
        rq.resched_curr();
    }
}

/// An AP's way into the scheduler, called from its boot idle loop:
/// nothing until the BSP gave this CPU a scheduler
/// (`init_ap_schedulers`), then a switch off the boot stack (tid 0) to
/// the first task, for good. Called by a task it is `yield_now()`.
pub fn try_schedule() {
    let Some(sched) = this_rq() else { return };
    if current().tid() != 0 {
        yield_now();
        return;
    }
    let mut rq = sched.lock.lock();
    let next = rq.pick_next();
    // The arch thread state while `current` is still the outgoing task
    // (Linux __switch_to: fpsimd_thread_switch)
    // SAFETY: interrupts off (the rq lock), the switch to `next`, a task
    // of this run queue (alive while it holds it, not running), follows
    unsafe { crate::arch::thread_switch(&*next) };
    let (next_kstack, next_mm) = make_current(&mut rq, next);
    rq.curr = next;
    // Under the rq lock (Linux rq->nr_switches++)
    crate::sync::Sole::sole_add(&sched.nr_switches, 1);
    // SAFETY: `next_mm` is the next task's (`make_current`). The boot
    // context has none.
    unsafe { switch_mm(&mut rq, None, next_mm) };
    // Held across the switch like any other: the task switched to
    // releases it (finish_context_switch or its own guard), so this
    // guard must not (the preempt count would be dropped twice)
    core::mem::forget(rq); // context_switch_first never returns
    // SAFETY: interrupts are off (rq lock held across the switch), `next`
    // is a runnable task owned by this run queue with a valid context and
    // kernel stack, and the incoming task releases the rq lock.
    unsafe { CurrentArch::context_switch_first((*next).se.ctx(), next_kstack) }
}
