//! The scheduler's part of a task (Linux sched_entity plus the
//! scheduling fields of task_struct) and the run queue lists built from
//! it, one set per scheduling class (Linux sched_class): stop (the CPU
//! stoppers), rt (SCHED_FIFO/RR: 100 levels with an O(1)
//! highest-priority lookup), fair (SCHED_NORMAL/BATCH/IDLE) and idle
//! (the idle task, never queued). Nothing here allocates, so run queues
//! change in interrupt context.

use core::cell::UnsafeCell;
use core::ptr::null_mut;
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU8, AtomicU32, AtomicU64, Ordering};

use crate::sync::LockedCell;
use crate::util::bitmap;
use crate::util::list::{Adapter, Link, List};

/// Scheduling class for kernel threads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KthreadClass {
    /// Per-CPU idle thread (`swapper`, `Class::Idle`).
    Idle,
    /// Ordinary kernel thread (`SCHED_NORMAL`, nice 0).
    Normal,
    /// High-priority workqueue worker (`SCHED_NORMAL`, nice -20).
    HighPri,
    /// Realtime kernel thread (`SCHED_FIFO` 1, e.g. `ktimers/N`, `rcu_gp`).
    Rt,
    /// Stop-machine thread (`Class::Stop`, `SCHED_FIFO` 99).
    Stop,
}

/// Priority "which" values for getpriority/setpriority syscalls
pub(super) const PRIO_PROCESS: i32 = 0;
/// Get/set priority for all processes in a process group
pub(super) const PRIO_PGRP: i32 = 1;
/// Get/set priority for all processes owned by a user
pub(super) const PRIO_USER: i32 = 2;

/// Minimum nice value (highest priority)
pub(super) const PRIO_MIN: i32 = -20;
/// Maximum nice value (lowest priority)
pub(super) const PRIO_MAX: i32 = 19;

// Linux scheduling policy constants (from include/uapi/linux/sched.h)

/// SCHED_NORMAL: Default CFS (Completely Fair Scheduler) policy
pub const SCHED_NORMAL: i32 = 0;
/// SCHED_FIFO: First-in, first-out real-time policy
pub const SCHED_FIFO: i32 = 1;
/// SCHED_RR: Round-robin real-time policy
pub const SCHED_RR: i32 = 2;
/// SCHED_BATCH: CPU-intensive batch processing
pub const SCHED_BATCH: i32 = 3;
/// SCHED_IDLE: Very low priority background tasks
pub const SCHED_IDLE: i32 = 5;
/// SCHED_DEADLINE: Deadline-based scheduling (not implemented)
pub const SCHED_DEADLINE: i32 = 6;

/// SCHED_RESET_ON_FORK: Reset scheduling policy on fork
/// When set, child processes will not inherit privileged scheduling policies
pub const SCHED_RESET_ON_FORK: i32 = 0x40000000;

/// Maximum real-time priority (for SCHED_FIFO/RR; the minimum is 1)
pub(super) const MAX_RT_PRIO: i32 = 99;

/// sched_param structure for sched_setparam/sched_getparam
/// Matches Linux struct sched_param layout
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct SchedParam {
    /// Scheduling priority (1-99 for SCHED_FIFO/RR, 0 for SCHED_NORMAL)
    pub sched_priority: i32,
}
crate::pod!(SchedParam { sched_priority });

/// Check if a scheduling policy is real-time
pub fn is_rt_policy(policy: i32) -> bool {
    let p = policy & !SCHED_RESET_ON_FORK;
    p == SCHED_FIFO || p == SCHED_RR
}

/// Check if a scheduling policy is valid
pub(super) fn is_valid_policy(policy: i32) -> bool {
    let p = policy & !SCHED_RESET_ON_FORK;
    matches!(
        p,
        SCHED_NORMAL | SCHED_FIFO | SCHED_RR | SCHED_BATCH | SCHED_IDLE
    )
}

/// Scheduling class, highest first (Linux stop/rt/fair/idle_sched_class)
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum Class {
    /// The CPU stoppers (`migration/N`)
    Stop = 0,
    /// SCHED_FIFO, SCHED_RR
    Rt = 1,
    /// SCHED_NORMAL, SCHED_BATCH, SCHED_IDLE
    Fair = 2,
    /// The idle task
    Idle = 3,
}

impl Class {
    fn from_u8(v: u8) -> Self {
        match v {
            0 => Class::Stop,
            1 => Class::Rt,
            2 => Class::Fair,
            _ => Class::Idle,
        }
    }
}

/// A task's scheduling parameters in one word (`SchedEntity.params`):
/// class, policy, static priority and rt priority, a byte each
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Params(u32);

impl Params {
    const fn pack(class: Class, policy: u8, static_prio: u8, rt_priority: u8) -> u32 {
        class as u32
            | (policy as u32) << 8
            | (static_prio as u32) << 16
            | (rt_priority as u32) << 24
    }

    pub fn class(self) -> Class {
        Class::from_u8(self.0 as u8)
    }

    pub fn policy(self) -> i32 {
        i32::from((self.0 >> 8) as u8)
    }

    pub fn static_prio(self) -> u8 {
        (self.0 >> 16) as u8
    }

    pub fn rt_priority(self) -> u8 {
        (self.0 >> 24) as u8
    }

    /// Linux task_nice
    pub fn nice(self) -> i32 {
        i32::from(self.static_prio()) - i32::from(DEFAULT_PRIO)
    }
}

/// Linux NICE_TO_PRIO(0): static_prio of nice 0
pub const DEFAULT_PRIO: u8 = 120;

/// Sentinel stored in `SchedEntity::pi_prio` when no PI boost is active.
pub const NO_PI_BOOST: u8 = u8::MAX;

/// SCHED_RR's time slice in ticks (Linux RR_TIMESLICE, 100 ms)
pub const RR_TICKS: u32 = 10;

/// The arch's switch frame (callee-saved registers)
pub type TaskContext = <crate::arch::CurrentArch as crate::arch::ContextOps>::TaskContext;

/// Number of priority levels (0-255)
const NUM_PRIORITIES: usize = 256;

/// The fields of a task's entity owned by the lock of the run queue it
/// is on (Linux plain sched_entity / sched_rt_entity fields under
/// rq->lock): read and written only through that `CpuRunQueue`
/// (`SchedEntity.rq`, a `LockedCell`)
#[derive(Clone, Copy)]
pub struct SeRq {
    /// Fair: virtual runtime, ns (Linux se->vruntime; `fair`)
    pub vruntime: u64,
    /// Fair: virtual deadline (Linux se->deadline)
    pub deadline: u64,
    /// Fair: lag saved when it left its run queue (Linux se->vlag)
    pub vlag: i64,
    /// When it last started running or was charged (monotonic ns; 0
    /// before it first runs; Linux se->exec_start)
    pub exec_start: u64,
    /// SCHED_RR: ticks left of its slice (Linux p->rt.time_slice)
    pub rr_left: u32,
    /// Its slice ran out: requeued at the tail, not the head
    pub requeue_tail: bool,
    /// It went to sleep counted in its run queue's `nr_uninterruptible`
    /// (Linux p->sched_contributes_to_load); its wakeup uncounts it
    pub contrib_load: bool,
}

impl SeRq {
    const fn new() -> Self {
        Self {
            vruntime: 0,
            deadline: 0,
            vlag: 0,
            exec_start: 0,
            rr_left: RR_TICKS,
            requeue_tail: false,
            contrib_load: false,
        }
    }

    /// SCHED_RR tick (its own CPU's tick): true once its slice is used
    /// up, which starts a new one and requeues it at the tail (Linux
    /// task_tick_rt)
    pub fn rr_tick(&mut self) -> bool {
        if self.rr_left > 1 {
            self.rr_left -= 1;
            return false;
        }
        self.rr_left = RR_TICKS;
        self.requeue_tail = true;
        true
    }
}

/// A task's scheduling state (Linux p->__state, p->on_rq, run_list)
///
/// `state` is written by the task itself (set_current_state) and by its
/// wakers (try_to_wake_up, under the task's pi_lock); `on_rq` and `link`
/// change only under the rq lock of the task's CPU. The task is on its
/// run queue (`on_rq`) while it is queued or running; a sleeper leaves
/// it in `schedule()`.
pub struct SchedEntity {
    /// `SleepState` as u8: set by the task and its wakers with no rq
    /// lock, read by wakers before any (Linux p->__state, READ_ONCE)
    state: AtomicU8,
    /// Queued or running on its CPU's run queue: changed under that rq
    /// lock, read without it (task_sched_runtime's fast path;
    /// Linux task_on_rq_queued's READ_ONCE of p->on_rq)
    on_rq: AtomicBool,
    /// Its CPU runs it or is still switching away from it (Linux
    /// p->on_cpu): set when it is made current, cleared by the task
    /// switched to once the switch is complete (finish_task_switch);
    /// a waker spins on it with no rq lock (smp_cond_load_acquire)
    on_cpu: AtomicBool,
    /// Scheduling parameters, one word so a lockless reader sees one
    /// setting (`Params`): class, SCHED_* policy (Linux p->policy),
    /// 100 + 20 + nice (p->static_prio), 1..99 for SCHED_FIFO/RR else 0
    /// (p->rt_priority); set under pi_lock and the rq lock, read
    /// lock-free (getpriority, sched_getattr, /proc, wakeup placement)
    params: AtomicU32,
    /// Effective priority inherited from `RtMutex` waiters (`NO_PI_BOOST` when
    /// unboosted), updated under `pi_lock` + `rq.lock` via
    /// `sched::rt_mutex_setprio_locked`.
    pi_prio: AtomicU8,
    /// A fork child starts with SCHED_NORMAL and nice >= 0 (Linux
    /// p->sched_reset_on_fork): set under pi_lock and the rq lock, read
    /// lock-free by fork and sched_getattr
    reset_on_fork: AtomicBool,
    /// Owned by the lock of the run queue it is on, `Task.cpu`'s
    /// (accessed through `CpuRunQueue::ent`, which checks that)
    pub(super) rq: LockedCell<SeRq>,
    /// Time run in total, ns (Linux se->sum_exec_runtime): advanced
    /// under the rq lock of its CPU (`update_se`), read lock-free
    /// (thread_group_cputime, cputime_adjust: Linux
    /// read_sum_exec_runtime's READ_ONCE)
    sum_exec_runtime: AtomicU64,
    /// Its place in a priority list (under the rq lock)
    pub link: Link,
    /// The scheduler's `Arc::into_raw` pointer for this task (set once when
    /// attached to the scheduler, cleared on teardown in `do_task_dead`), so
    /// re-enqueueing from `&Task` after sleep queues the original owning
    /// pointer rather than narrowing `&Task`.
    rq_ref: AtomicPtr<crate::task::Task>,
    /// Saved kernel context while switched out (under the rq lock)
    ctx: UnsafeCell<TaskContext>,
    /// The kernel stack it owns, freed after its last switch away (none
    /// for the boot stack of the first user task, nor an idle task's)
    pub stack: crate::mm::alloc::vmstack::StackSlot,
}

// SAFETY: `ctx` (the UnsafeCell) is only touched under the rq lock of the
// task's CPU; `rq` is Sync itself, `rq_ref` is an atomic pointer to the
// owning `Arc<Task>`, and every other field is atomic
unsafe impl Sync for SchedEntity {}

impl SchedEntity {
    /// A SCHED_NORMAL nice 0 entity in sleep state `state`
    pub const fn new(state: u8) -> Self {
        Self {
            state: AtomicU8::new(state),
            on_rq: AtomicBool::new(false),
            on_cpu: AtomicBool::new(false),
            params: AtomicU32::new(Params::pack(Class::Fair, 0, DEFAULT_PRIO, 0)),
            pi_prio: AtomicU8::new(NO_PI_BOOST),
            reset_on_fork: AtomicBool::new(false),
            rq: LockedCell::new(SeRq::new()),
            sum_exec_runtime: AtomicU64::new(0),
            link: Link::new(),
            rq_ref: AtomicPtr::new(null_mut()),
            ctx: UnsafeCell::new(
                <crate::arch::CurrentArch as crate::arch::ContextOps>::ZERO_CONTEXT,
            ),
            stack: crate::mm::alloc::vmstack::StackSlot::empty(),
        }
    }

    /// Record the scheduler's `Arc::into_raw` pointer for this task once at
    /// attach time (`set_idle`, `attach_asleep`, `install_boot_init_task`,
    /// `wake_up_new_task`).
    #[inline]
    pub(super) fn set_rq_ref(&self, p: *const crate::task::Task) {
        let prev = self.rq_ref.swap(p.cast_mut(), Ordering::Release);
        debug_assert!(prev.is_null(), "sched: rq_ref set twice");
    }

    /// The scheduler's `Arc::into_raw` pointer for this task.
    #[inline]
    pub(super) fn rq_ref(&self) -> *const crate::task::Task {
        let p = self.rq_ref.load(Ordering::Acquire).cast_const();
        debug_assert!(!p.is_null(), "sched: rq_ref not set");
        p
    }

    /// Take and clear the scheduler's `Arc::into_raw` pointer on teardown.
    #[inline]
    pub(super) fn take_rq_ref(&self) -> *const crate::task::Task {
        self.rq_ref.swap(null_mut(), Ordering::AcqRel).cast_const()
    }

    /// The sleep state (`SleepState` as u8)
    #[inline]
    pub fn state(&self) -> u8 {
        self.state.load(Ordering::SeqCst)
    }

    /// Set the sleep state; a full barrier orders it before the caller's
    /// condition check (Linux smp_store_mb in set_current_state). The
    /// fence is needed: a SeqCst swap alone (arm64 ldaxr/stlxr) lets a
    /// later relaxed load, such as the TIF_SIGPENDING or flag a waker set
    /// before its try_to_wake_up, be satisfied before the store is
    /// visible, and both sides then miss each other (a lost wakeup)
    #[inline]
    pub fn set_state(&self, s: u8) {
        self.state.store(s, Ordering::SeqCst);
        core::sync::atomic::fence(Ordering::SeqCst);
    }

    #[inline]
    pub fn on_rq(&self) -> bool {
        self.on_rq.load(Ordering::Acquire)
    }

    /// Under the rq lock
    #[inline]
    pub fn set_on_rq(&self, v: bool) {
        self.on_rq.store(v, Ordering::Release);
    }

    /// Running, or not yet switched away from (Acquire: what the task
    /// did on its CPU is visible once this reads false)
    #[inline]
    pub fn on_cpu(&self) -> bool {
        self.on_cpu.load(Ordering::Acquire)
    }

    /// Under the rq lock of its CPU (Release: see `on_cpu`)
    #[inline]
    pub fn set_on_cpu(&self, v: bool) {
        self.on_cpu.store(v, Ordering::Release);
    }

    /// Time run in total as of its last charge (Linux
    /// read_sum_exec_runtime; `task_sched_runtime` adds a running
    /// slice)
    pub fn sum_exec_runtime(&self) -> u64 {
        self.sum_exec_runtime.load(Ordering::Relaxed)
    }

    /// The scheduling parameters, one setting (one load)
    pub fn params(&self) -> Params {
        Params(self.params.load(Ordering::Relaxed))
    }

    pub fn class(&self) -> Class {
        self.params().class()
    }

    pub fn policy(&self) -> i32 {
        self.params().policy()
    }

    pub fn static_prio(&self) -> u8 {
        self.params().static_prio()
    }

    /// Linux task_nice
    pub fn nice(&self) -> i32 {
        i32::from(self.static_prio()) - i32::from(DEFAULT_PRIO)
    }

    pub fn rt_priority(&self) -> u8 {
        self.params().rt_priority()
    }

    /// Normal (unboosted) Linux priority (0..98 for RT, 100..139 for Fair, 140 Idle).
    pub fn normal_prio(&self) -> u8 {
        let p = self.params();
        match p.class() {
            Class::Stop => 0,
            Class::Rt => 99u8.saturating_sub(p.rt_priority()),
            Class::Fair => p.static_prio(),
            Class::Idle => 140,
        }
    }

    /// Current PI boost priority (`NO_PI_BOOST` if none).
    pub fn pi_prio(&self) -> u8 {
        self.pi_prio.load(Ordering::Acquire)
    }

    /// Update PI boost priority (under `task.pi_lock` + `rq.lock`).
    pub(crate) fn set_pi_prio(&self, prio: u8) {
        self.pi_prio.store(prio, Ordering::Release);
    }

    /// Effective Linux priority: `min(normal_prio, pi_prio)` (lower is higher).
    pub fn eff_prio(&self) -> u8 {
        self.normal_prio().min(self.pi_prio())
    }

    /// Effective scheduling class accounting for active PI priority boost.
    pub fn eff_class(&self) -> Class {
        let base = self.class();
        if base == Class::Stop {
            return Class::Stop;
        }
        let pi = self.pi_prio();
        if pi < self.normal_prio() {
            if pi < 100 { Class::Rt } else { Class::Fair }
        } else {
            base
        }
    }

    /// Effective RT priority (1..=99) when `eff_class() == Class::Rt`.
    pub fn eff_rt_priority(&self) -> u8 {
        let pi = self.pi_prio();
        if pi < self.normal_prio() && pi < 100 {
            99u8.saturating_sub(pi)
        } else {
            self.rt_priority()
        }
    }

    /// Effective nice value (-20..=19) for fair-class weight calculation.
    pub fn eff_nice(&self) -> i32 {
        i32::from(self.eff_prio().clamp(100, 139)) - i32::from(DEFAULT_PRIO)
    }

    pub fn reset_on_fork(&self) -> bool {
        self.reset_on_fork.load(Ordering::Relaxed)
    }

    /// Set the scheduling class and parameters (the task's pi_lock and
    /// rq lock held, and off the run queue lists, or not yet started).
    /// A SCHED_RR slice goes on (Linux leaves p->rt.time_slice).
    pub fn set_params(&self, class: Class, policy: i32, static_prio: u8, rt_priority: u8) {
        let p = Params::pack(class, policy as u8, static_prio, rt_priority);
        self.params.store(p, Ordering::Relaxed);
    }

    pub fn set_reset_on_fork(&self, v: bool) {
        self.reset_on_fork.store(v, Ordering::Relaxed);
    }

    /// The switch frame
    ///
    /// # Safety
    /// The rq lock of the task's CPU is held (or the task is not yet
    /// on a run queue), and no other reference to the frame is live.
    #[expect(
        clippy::mut_from_ref,
        reason = "UnsafeCell accessor: the rq lock the caller holds makes the borrow unique"
    )]
    pub unsafe fn ctx(&self) -> &mut TaskContext {
        // SAFETY: see above
        unsafe { &mut *self.ctx.get() }
    }
}

/// Charge running task `t` (its run-queue fields `e`) for its time
/// since `exec_start` (Linux update_se, every class's update_curr): its
/// sum_exec_runtime and, while its thread group keeps CPU timer totals,
/// the group's (account_group_exec_runtime). Under the rq lock of its
/// CPU. The time charged, 0 for none.
pub fn update_se(t: &crate::task::Task, e: &mut SeRq, now: u64) -> u64 {
    let start = e.exec_start;
    if now <= start {
        return 0;
    }
    e.exec_start = now;
    if start == 0 {
        return 0;
    }
    let delta = now - start;
    // Under the rq lock: a load and a store (Linux
    // se->sum_exec_runtime += delta)
    crate::sync::Sole::sole_add(&t.se.sum_exec_runtime, delta);
    if let Some(g) = t.signal() {
        g.cputimer.account_exec_runtime(delta);
    }
    delta
}

/// The runnable tasks of a CPU but the running one and the idle task,
/// one FIFO list per priority (Linux rt_prio_array). The run queue owns
/// a reference to each of its tasks (from their first wakeup until
/// their final switch away), so the lists hold no counts of their own.
pub struct PrioQueue<A: Adapter> {
    lists: [List<A>; NUM_PRIORITIES],
    /// Bit N set: priority N has tasks
    bitmap: [u64; 4],
}

impl<A: Adapter> PrioQueue<A> {
    pub const fn new() -> Self {
        Self {
            lists: [const { List::new() }; NUM_PRIORITIES],
            bitmap: [0; 4],
        }
    }

    /// Append `item` at priority `prio`
    ///
    /// # Safety
    /// `item` is live, on no priority list, and stays live until
    /// removed.
    pub unsafe fn push(&mut self, item: *const A::Item, prio: u8) {
        let p = prio as usize;
        // SAFETY: see above
        unsafe { self.lists[p].push_back(item) };
        bitmap::set_bit(&mut self.bitmap, p);
    }

    /// Put `item` first at priority `prio`
    ///
    /// # Safety
    /// As for `push`.
    pub unsafe fn push_front(&mut self, item: *const A::Item, prio: u8) {
        let p = prio as usize;
        // SAFETY: see above
        unsafe { self.lists[p].push_front(item) };
        bitmap::set_bit(&mut self.bitmap, p);
    }

    /// Remove `item`, queued at `prio`, returning the stored item pointer
    ///
    /// # Safety
    /// `item` is on the list of `prio`.
    pub unsafe fn remove(&mut self, item: &A::Item, prio: u8) -> *const A::Item {
        let p = prio as usize;
        // SAFETY: see above
        let raw = unsafe { self.lists[p].remove(item) };
        if self.lists[p].is_empty() {
            bitmap::clear_bit(&mut self.bitmap, p);
        }
        raw
    }

    /// Remove and return the first task of the highest priority
    pub fn pop(&mut self) -> Option<*const A::Item> {
        let p = bitmap::find_last_bit(&self.bitmap, NUM_PRIORITIES);
        if p == NUM_PRIORITIES {
            return None;
        }
        let item = self.lists[p].pop_front();
        if self.lists[p].is_empty() {
            bitmap::clear_bit(&mut self.bitmap, p);
        }
        item
    }

    pub fn is_empty(&self) -> bool {
        self.bitmap == [0; 4]
    }
}

/// A run queue's lists, one set per class (Linux rq->{stop, rt, cfs}):
/// the stoppers, the rt priority levels (by rt_priority, 1..99), and the
/// fair tasks in arrival order
pub struct ClassQueues<A: Adapter> {
    stop: List<A>,
    rt: PrioQueue<A>,
    fair: List<A>,
}

impl<A: Adapter> ClassQueues<A> {
    pub const fn new() -> Self {
        Self {
            stop: List::new(),
            rt: PrioQueue::new(),
            fair: List::new(),
        }
    }

    /// Queue `item` of `class` (rt: at `rt_prio`); at the front of its
    /// list if `head` (a preempted rt task keeps its place)
    ///
    /// # Safety
    /// `item` is live, on no list, and stays live until removed.
    pub unsafe fn push(&mut self, item: *const A::Item, class: Class, rt_prio: u8, head: bool) {
        // SAFETY: see above
        unsafe {
            match class {
                Class::Stop => self.stop.push_back(item),
                Class::Rt if head => self.rt.push_front(item, rt_prio),
                Class::Rt => self.rt.push(item, rt_prio),
                Class::Fair => self.fair.push_back(item),
                Class::Idle => unreachable!("the idle task is never queued"),
            }
        }
    }

    /// Remove `item`, queued as `class` (rt: at `rt_prio`), returning the
    /// stored item pointer
    ///
    /// # Safety
    /// `item` is on that list.
    pub unsafe fn remove(&mut self, item: &A::Item, class: Class, rt_prio: u8) -> *const A::Item {
        // SAFETY: see above
        unsafe {
            match class {
                Class::Stop => self.stop.remove(item),
                Class::Rt => self.rt.remove(item, rt_prio),
                Class::Fair => self.fair.remove(item),
                Class::Idle => unreachable!("the idle task is never queued"),
            }
        }
    }

    /// Remove and return the next stop task, or rt task if `rt` (Linux
    /// pick_next_task down to the rt class); the fair one is EEVDF's to
    /// choose
    pub fn pop_stop_rt(&mut self, rt: bool) -> Option<*const A::Item> {
        self.stop
            .pop_front()
            .or_else(|| if rt { self.rt.pop() } else { None })
    }

    /// rt tasks are queued
    pub fn has_rt(&self) -> bool {
        !self.rt.is_empty()
    }

    /// The queued fair tasks
    pub fn fair_iter(&self) -> crate::util::list::Iter<'_, A> {
        self.fair.iter()
    }

    /// Fair tasks are queued
    pub fn has_fair(&self) -> bool {
        !self.fair.is_empty()
    }

    /// Remove up to `out.len()` queued tasks `f` accepts, rt ones first
    /// (highest priority first: they wait behind a higher one, Linux
    /// pull_rt_task), then fair ones oldest first (Linux load_balance);
    /// the number taken. Stoppers stay.
    pub fn take(
        &mut self,
        out: &mut [*const A::Item],
        mut f: impl FnMut(*const A::Item) -> bool,
    ) -> usize {
        let mut n = 0;
        for p in (0..NUM_PRIORITIES).rev() {
            let mut cur = self.rt.lists[p].cursor_front_mut();
            while n < out.len()
                && let Some(item) = cur.current_ptr()
            {
                if f(item) {
                    out[n] = cur.remove_current().expect("current");
                    n += 1;
                } else {
                    cur.move_next();
                }
            }
            if self.rt.lists[p].is_empty() {
                self.rt.bitmap[p / 64] &= !(1u64 << (p % 64));
            }
            if n == out.len() {
                return n;
            }
        }
        n + self.take_fair(&mut out[n..], f)
    }

    /// Remove up to `out.len()` fair tasks `f` accepts, oldest first;
    /// the number taken
    fn take_fair(
        &mut self,
        out: &mut [*const A::Item],
        mut f: impl FnMut(*const A::Item) -> bool,
    ) -> usize {
        let mut n = 0;
        let mut cur = self.fair.cursor_front_mut();
        while let Some(item) = cur.current_ptr() {
            if n == out.len() {
                break;
            }
            if f(item) {
                out[n] = cur.remove_current().expect("current");
                n += 1;
            } else {
                cur.move_next();
            }
        }
        n
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct N {
        v: u32,
        link: Link,
    }
    crate::adapter!(NA, N, link);

    fn n(v: u32) -> N {
        N {
            v,
            link: Link::new(),
        }
    }

    #[test]
    fn highest_first_fifo_within() {
        let (a, b, c, d) = (n(1), n(2), n(3), n(4));
        let mut q: PrioQueue<NA> = PrioQueue::new();
        // SAFETY: `a..=d` live on this stack frame and are popped before drop.
        unsafe {
            q.push(&a, 10);
            q.push(&b, 200);
            q.push(&c, 10);
            q.push(&d, 0);
            let removed = q.remove(&c, 10);
            assert_eq!(removed, core::ptr::from_ref(&c));
        }
        let got: alloc::vec::Vec<u32> = core::iter::from_fn(|| {
            // SAFETY: popped item points to a live stack node `a..=d`.
            q.pop().map(|p| unsafe { (*p).v })
        })
        .collect();
        assert_eq!(got, [2, 1, 4]);
        assert!(q.is_empty());
    }
}
