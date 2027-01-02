//! High-resolution timers, reduced (Linux kernel/time/hrtimer.c)
//!
//! An [`HrTimer`] (Linux struct hrtimer) is embedded in its pinned owner
//! and fires at an absolute ns time on CLOCK_MONOTONIC or
//! CLOCK_REALTIME. Each CPU keeps its pending timers in sorted intrusive
//! lists (one per clock, O(n) insert: no rbtree yet), in a HARD and a
//! SOFT base like the timer wheel (`time/timer.rs`): HARD callbacks run in
//! the timer interrupt and only wake tasks; SOFT ones run in
//! `ktimers/N`.
//!
//! The CPU's clock event device runs one-shot (`arch::clockevent_next`:
//! LAPIC one-shot count on x86-64, CNTP_CVAL on arm64), programmed for
//! the earliest pending timer; due SOFT timers waiting for `ktimers/N`
//! do not count until it has run them (`SOFT_ACTIVATED`). The scheduler tick is itself a HARD
//! timer re-armed every TICK_NS, so an interrupt comes at least that
//! often: a CLOCK_REALTIME timer is compared with the realtime clock at
//! every interrupt, so a clock step (clock_settime) delays it by at most
//! a tick (no clock_was_set retrigger). Starting a timer moves it to the
//! starting CPU's base unless its callback is running (Linux
//! switch_hrtimer_base), so a task that moved CPUs re-arms its timers
//! where it runs; a timer started while its callback runs elsewhere stays
//! there, and does not reprogram that CPU: it fires by that CPU's next
//! tick at the latest.
//!
//! Callbacks run with the base lock dropped and `running` set;
//! `cancel_sync` waits out a running callback like `del_timer_sync`,
//! and dropping a timer does that.
//!
//! Locking: `HrBase.q` is an IrqSpinlock leaf over the lists, `running`
//! and each timer's `node` (expiry, clock) on that base; `pending` is
//! also read without it. Callbacks run with no timer lock held. A
//! timer's `base` changes only under its old base's lock, so lockers
//! recheck it once they hold a lock (Linux lock_hrtimer_base); two base
//! locks are never held together.

use core::marker::PhantomPinned;
use core::pin::Pin;
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU32, AtomicU64, Ordering};

use crate::arch::{CurrentArch, PerCpuOps};
use crate::sync::{IrqSpinlock, IrqSpinlockGuard, LockedCell};
use crate::task::sched::TICK_NS;
use crate::util::rbtree::{RbNode, RbRootCached};

/// A timer callback; the owner is reached through `data`
pub type HrFn = fn(&HrTimer);

/// Callback runs in the timer interrupt (Linux HRTIMER_MODE_HARD); the
/// default is `ktimers/N` (HRTIMER_MODE_SOFT)
pub const HRTIMER_HARD: u8 = 1;

/// The clock an expiry is measured on
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum HrClock {
    Monotonic = 0,
    Realtime = 1,
}

impl HrClock {
    /// Select `Realtime` when `realtime` is true, else `Monotonic`.
    pub const fn from_realtime(realtime: bool) -> Self {
        if realtime {
            HrClock::Realtime
        } else {
            HrClock::Monotonic
        }
    }

    /// The clock's time now, in ns
    pub fn now(self) -> u64 {
        match self {
            HrClock::Monotonic => crate::time::monotonic_ns(),
            HrClock::Realtime => crate::time::realtime_ns(),
        }
    }
}

/// Callbacks run per interrupt at most
const MAX_RUN: usize = 256;

/// Shortest programmed delay (an earlier event just interrupts again)
const MIN_DELTA_NS: u64 = 1_000;

/// A timer's expiry (Linux hrtimer node.expires and its clock base)
#[derive(Clone, Copy)]
struct HrNode {
    /// Expiry on `clock`, ns
    expires: u64,
    clock: HrClock,
}

/// A high-resolution timer (Linux struct hrtimer)
pub struct HrTimer {
    rb: RbNode,
    /// Owned by its base's lock (`HrQueues::node`)
    node: LockedCell<HrNode>,
    func: HrFn,
    /// The callback's typed owner pointer (preserving pointer provenance)
    owner: AtomicPtr<()>,
    flags: u8,
    /// The base it is started on (set at its first start, kept)
    base: AtomicPtr<HrBase>,
    /// Queued: changed under the base lock, read without it (`pending`)
    pending: AtomicBool,
    _pin: PhantomPinned,
}

crate::rb_adapter!(HrAdapter, HrTimer, rb);

impl HrTimer {
    /// An inactive timer calling `func` (`flags`: HRTIMER_HARD or 0)
    pub const fn new(func: HrFn, flags: u8) -> Self {
        Self {
            rb: RbNode::new(),
            node: LockedCell::new(HrNode {
                expires: 0,
                clock: HrClock::Monotonic,
            }),
            func,
            owner: AtomicPtr::new(core::ptr::null_mut()),
            flags,
            base: AtomicPtr::new(core::ptr::null_mut()),
            pending: AtomicBool::new(false),
            _pin: PhantomPinned,
        }
    }

    /// The callback's typed owner pointer (null if unset)
    #[inline]
    pub fn owner<T>(&self) -> *const T {
        self.owner.load(Ordering::Acquire).cast::<T>().cast_const()
    }

    /// Set the callback's typed owner pointer (before starting)
    #[inline]
    pub fn set_owner<T>(&self, owner: *const T) {
        self.owner
            .store(owner.cast::<()>().cast_mut(), Ordering::Release);
    }

    /// Queued and not yet expired (Linux hrtimer_active, roughly)
    pub fn pending(&self) -> bool {
        self.pending.load(Ordering::Acquire)
    }

    /// Its expiry (as last started; 0: never started)
    pub fn expires(&self) -> u64 {
        self.lock_base().map_or(0, |(_, q)| q.node(self).expires)
    }

    fn home(&self) -> &'static HrBase {
        if let Some(b) = base_ref(self.base.load(Ordering::Acquire)) {
            return b;
        }
        let cpu = crate::cpu::this_id();
        let want = base_of(cpu, self.flags);
        let p = core::ptr::from_ref::<HrBase>(want).cast_mut();
        match self.base.compare_exchange(
            core::ptr::null_mut(),
            p,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => want,
            Err(cur) => base_ref(cur).expect("a stored base is never null"),
        }
    }

    /// Its base, locked: the one `base` names once the lock is held
    /// (Linux lock_hrtimer_base); None if it was never started. Spins
    /// while `MIGRATION_BASE` indicates an in-flight base switch.
    fn lock_base(&self) -> Option<(&'static HrBase, IrqSpinlockGuard<'static, HrQueues>)> {
        loop {
            let p = self.base.load(Ordering::Acquire);
            if core::ptr::eq(p, &raw const MIGRATION_BASE) {
                core::hint::spin_loop();
                continue;
            }
            let base = base_ref(p)?;
            let q = base.q.lock();
            if core::ptr::eq(self.base.load(Ordering::Acquire), base) {
                return Some((base, q));
            }
        }
    }

    /// (Re)start to fire at `expires` ns on `clock` (Linux
    /// hrtimer_start, absolute mode); true if it was pending
    pub fn start(self: Pin<&Self>, expires: u64, clock: HrClock) -> bool {
        // Interrupts off: no migration or timer interrupt between
        // queueing and programming this CPU's clock event
        let _irq = crate::sync::local_irq_guard();
        self.home();
        let (mut base, mut q) = self.lock_base().expect("hrtimer: no base");
        let was = q.detach(&self);
        // Linux switch_hrtimer_base: onto this CPU's base, unless its
        // callback is running on the old one (cancel_sync waits there).
        // Publish MIGRATION_BASE while dropping the old lock so concurrent
        // lockers spin instead of racing on `here.q` before `self.base`
        // settles.
        if !cfg!(test) {
            let cpu = crate::cpu::this_id();
            let here = base_of(cpu, self.flags);
            let me = core::ptr::from_ref::<HrTimer>(&self).addr();
            if !core::ptr::eq(base, here) && q.running != me {
                self.base.store(
                    core::ptr::from_ref::<HrBase>(&MIGRATION_BASE).cast_mut(),
                    Ordering::Release,
                );
                drop(q);
                base = here;
                q = here.q.lock();
                self.base.store(
                    core::ptr::from_ref::<HrBase>(here).cast_mut(),
                    Ordering::Release,
                );
            }
        }
        q.set_node(&self, HrNode { expires, clock });
        let became_earliest = q.insert(&self);
        drop(q);
        let cpu = base_cpu(base);
        // Skip hardware reprogramming when already inside `interrupt()` (which
        // always calls `reprogram(cpu)` once before returning) or when an
        // inserted timer is not earlier than the existing queue head and did
        // not displace an earlier pending arm.
        if !cfg!(test)
            && crate::cpu::this_id() == cpu
            && !IN_HRTIRQ.this().load(Ordering::Relaxed)
            && (was || became_earliest)
        {
            reprogram(cpu);
        }
        was
    }

    /// Non-blocking cancel (Linux `hrtimer_try_to_cancel`): returns `None`
    /// if the callback is currently executing (caller must drop its own
    /// lock and wait via `cancel_sync`), else `Some(was_pending)`.
    pub fn try_cancel(&self) -> Option<bool> {
        let Some((_, mut q)) = self.lock_base() else {
            return Some(false);
        };
        let me = core::ptr::from_ref::<HrTimer>(self).addr();
        if q.running == me {
            return None;
        }
        Some(q.detach(self))
    }

    /// Stop it and wait out a running callback (Linux hrtimer_cancel);
    /// thread context unless HARD, never from its own callback
    pub fn cancel_sync(&self) -> bool {
        let me = core::ptr::from_ref::<HrTimer>(self).addr();
        let mut was = false;
        // Linux hrtimer_cancel: hrtimer_try_to_cancel under the base
        // lock, then wait for the callback with the lock dropped
        loop {
            let Some((base, mut q)) = self.lock_base() else {
                return was;
            };
            was |= q.detach(self);
            if q.running != me {
                return was;
            }
            drop(q);
            if self.flags & HRTIMER_HARD != 0 {
                core::hint::spin_loop();
            } else {
                crate::time::timer::wait_soft(base_cpu(base), || base.q.lock().running != me);
            }
        }
    }
}

impl Drop for HrTimer {
    fn drop(&mut self) {
        self.cancel_sync();
    }
}

/// A base's queued timers, each tree sorted by expiry with an O(1) cached
/// leftmost pointer (Linux `timerqueue_head`), and the callback running
/// (Linux `hrtimer_cpu_base` under its lock).
struct HrQueues {
    mono: RbRootCached<HrAdapter>,
    real: RbRootCached<HrAdapter>,
    /// Address of the timer whose callback runs now, 0: none (Linux
    /// hrtimer_cpu_base.running); compared only, never dereferenced
    running: usize,
}

impl HrQueues {
    fn tree(&mut self, clock: HrClock) -> &mut RbRootCached<HrAdapter> {
        match clock {
            HrClock::Realtime => &mut self.real,
            HrClock::Monotonic => &mut self.mono,
        }
    }

    fn is_empty(&self) -> bool {
        self.mono.is_empty() && self.real.is_empty()
    }

    /// `t`'s base is this one (its `node` is ours to touch)
    fn owns(&self, t: &HrTimer) -> bool {
        base_ref(t.base.load(Ordering::Acquire)).is_some_and(|b| b.q.owns(self))
    }

    /// `t`'s expiry (debug-asserts `t` is on this base)
    #[inline]
    fn node(&self, t: &HrTimer) -> HrNode {
        debug_assert!(self.owns(t), "hrtimer: not on this base");
        // SAFETY: `self` is the data of `t`'s base lock (upheld by callers),
        // held by the guard it is borrowed from; `base` changes only under
        // that lock
        unsafe { t.node.get(self) }
    }

    #[inline]
    fn set_node(&mut self, t: &HrTimer, n: HrNode) {
        debug_assert!(self.owns(t), "hrtimer: not on this base");
        // SAFETY: as in `node`, borrowed mutably
        unsafe { t.node.set(self, n) };
    }

    /// The expiry of a queued timer (`first` hands out raw pointers)
    #[inline]
    fn expiry(&self, t: *const HrTimer) -> u64 {
        // SAFETY: queued timers are live (their drop unlinks them)
        self.node(unsafe { &*t }).expires
    }

    /// Link `t` in expiry order (after equal ones: FIFO) in O(log N);
    /// returns `true` if `t` became the earliest timer on its clock tree.
    fn insert(&mut self, t: &HrTimer) -> bool {
        let HrNode { expires: e, clock } = self.node(t);
        // Borrow a disjoint field as the `LockedCell` proof token so `&mut`
        // on the tree does not overlap `&self`.
        let token = &self.running;
        let tree = match clock {
            HrClock::Realtime => &mut self.real,
            HrClock::Monotonic => &mut self.mono,
        };
        // SAFETY: `self` is locked (`token` borrows `self.running`, disjoint
        // from `tree`); `t` is pinned and unlinked, and every existing item in
        // `tree` belongs to this base.
        let became_earliest =
            unsafe { tree.insert_by(t, |_, existing| e < existing.node.get(token).expires) };
        t.pending.store(true, Ordering::Release);
        became_earliest
    }

    /// Unlink `t` if queued; true if it was
    fn detach(&mut self, t: &HrTimer) -> bool {
        if !t.pending.load(Ordering::Relaxed) {
            return false;
        }
        let clock = self.node(t).clock;
        // SAFETY: a pending timer is on its clock's tree
        unsafe { self.tree(clock).remove(t) };
        t.pending.store(false, Ordering::Release);
        true
    }

    /// The first timer due by `mono`/`real` now, unlinked
    fn pop_due(&mut self, mono: u64, real: u64) -> Option<*const HrTimer> {
        let t = self.first_due(mono, real)?;
        // SAFETY: as above
        self.detach(unsafe { &*t });
        Some(t)
    }

    /// The first timer due by `mono`/`real` now, still queued
    fn first_due(&self, mono: u64, real: u64) -> Option<*const HrTimer> {
        let due =
            |t: &RbRootCached<HrAdapter>, now: u64| t.first().filter(|&p| self.expiry(p) <= now);
        due(&self.mono, mono).or_else(|| due(&self.real, real))
    }

    /// The earliest expiry, as CLOCK_MONOTONIC ns (`off`: realtime -
    /// monotonic now)
    fn next(&self, off: i128) -> Option<u64> {
        let head = |t: &RbRootCached<HrAdapter>| t.first().map(|p| self.expiry(p));
        let real =
            head(&self.real).map(|e| (i128::from(e) - off).clamp(0, i128::from(u64::MAX)) as u64);
        match (head(&self.mono), real) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }
}

/// A CPU's high-resolution timers of one kind (Linux
/// hrtimer_cpu_base's clock bases, hard or soft)
pub struct HrBase {
    q: IrqSpinlock<HrQueues>,
    /// Its CPU (Linux hrtimer_cpu_base.cpu): 0 in the template, set by
    /// `prepare_cpu` in each other CPU's area before the area is
    /// published (cpu::setup_areas); read only after
    cpu: AtomicU32,
}

impl HrBase {
    const fn new() -> Self {
        Self {
            q: IrqSpinlock::new(HrQueues {
                mono: RbRootCached::new(),
                real: RbRootCached::new(),
                running: 0,
            }),
            cpu: AtomicU32::new(0),
        }
    }

    /// Run the callbacks due now (Linux __hrtimer_run_queues). When
    /// `wake_sync` is true (SOFT base), wake `sync_wq` immediately after
    /// each callback clears `running = 0`.
    fn run(&self, wake_sync: bool) {
        let mut q = self.q.lock();
        for _ in 0..MAX_RUN {
            if q.is_empty() {
                break;
            }
            let (mono, real_off) = crate::time::TIMEKEEPER.read_mono_and_real_offset();
            let real = (i128::from(mono) + i128::from(real_off)).max(0) as u64;
            let Some(p) = q.pop_due(mono, real) else {
                break;
            };
            // Linux __run_hrtimer: running set under the lock, the lock
            // dropped for the callback, cleared once it is taken again
            q.running = p.addr();
            drop(q);
            // SAFETY: a queued timer is live (its drop unlinks it), and
            // stays so while `running` names it (cancel_sync)
            let t = unsafe { &*p };
            (t.func)(t);
            q = self.q.lock();
            q.running = 0;
            if wake_sync {
                let cpu = base_cpu(self);
                drop(q);
                crate::time::timer::wake_soft_sync(cpu);
                q = self.q.lock();
            }
        }
    }

    /// A timer is due now
    fn due(&self) -> bool {
        let q = self.q.lock();
        if q.is_empty() {
            return false;
        }
        let (mono, real_off) = crate::time::TIMEKEEPER.read_mono_and_real_offset();
        let real = (i128::from(mono) + i128::from(real_off)).max(0) as u64;
        q.first_due(mono, real).is_some()
    }
}

/// Sentinel base stored in `HrTimer.base` during `start()` base migration
/// (Linux `migration_base`).
static MIGRATION_BASE: HrBase = HrBase::new();

crate::percpu! {
    /// Per CPU: [HARD, SOFT]
    static BASES: [HrBase; 2] = [HrBase::new(), HrBase::new()];
}

crate::percpu! {
    /// Per CPU: due SOFT timers were handed to `ktimers/N`, which has not
    /// run them yet (Linux cpu_base->softirq_activated): the clock event
    /// is programmed from the HARD timers only meanwhile, or the expired
    /// SOFT expiry would make it fire again at once, over and over, and
    /// keep the CPU in the interrupt instead of letting `ktimers/N` run
    static SOFT_ACTIVATED: AtomicBool = AtomicBool::new(false);
}

crate::percpu! {
    /// Per CPU: true while `hrtimer::interrupt()` is running HARD callbacks
    /// (Linux `cpu_base->in_hrtirq`), so `start()` inside `tick_fire` defers
    /// hardware clock-event reprogramming to `interrupt()`'s single tail call.
    static IN_HRTIRQ: AtomicBool = AtomicBool::new(false);
}

crate::percpu! {
    /// Per CPU: last programmed monotonic deadline (diagnostics / fast skip).
    static EXPIRES_NEXT: AtomicU64 = AtomicU64::new(0);
}

/// The CPU whose base `b` is
fn base_cpu(b: &HrBase) -> u32 {
    b.cpu.load(Ordering::Relaxed)
}

/// Give CPU `cpu`'s bases their CPU (Linux hrtimers_prepare_cpu), in
/// its new per-CPU area before the area is published
///
/// # Safety
/// As [`crate::cpu::PerCpu::get_unpublished`].
pub unsafe fn prepare_cpu(cpu: u32) {
    // SAFETY: the caller's contract
    for b in unsafe { BASES.get_unpublished(cpu) } {
        b.cpu.store(cpu, Ordering::Relaxed);
    }
}

fn base_of(cpu: u32, flags: u8) -> &'static HrBase {
    &BASES.get(cpu)[if flags & HRTIMER_HARD != 0 { 0 } else { 1 }]
}

/// Program `cpu`'s (this CPU's) clock event for its earliest timer
/// (interrupts off)
fn reprogram(cpu: u32) {
    let (mono, real_off) = crate::time::TIMEKEEPER.read_mono_and_real_offset();
    let off = i128::from(real_off);
    let [hard, soft] = BASES.get(cpu);
    // SOFT timers handed to ktimers/N are its to run (SOFT_ACTIVATED)
    let bases: &[&HrBase] = match SOFT_ACTIVATED.get(cpu).load(Ordering::Relaxed) {
        true => &[hard],
        false => &[hard, soft],
    };
    let next = bases.iter().filter_map(|b| b.q.lock().next(off)).min();
    let delta = next.map_or(TICK_NS, |n| {
        n.saturating_sub(mono).clamp(MIN_DELTA_NS, TICK_NS)
    });
    EXPIRES_NEXT
        .get(cpu)
        .store(mono.saturating_add(delta), Ordering::Relaxed);
    crate::arch::clockevent_next(delta);
}

crate::percpu! {
    /// The scheduler tick of each CPU (Linux tick_sched_timer)
    static TICK: HrTimer = HrTimer::new(tick_fire, HRTIMER_HARD);
}

/// The tick: timer accounting + deferred work + scheduler tick, then
/// the next tick (catching up from now if ticks were lost)
fn tick_fire(t: &HrTimer) {
    crate::time::timer::update_process_times(CurrentArch::irq_from_user());
    let now = crate::time::monotonic_ns();
    let mut next = t.expires().saturating_add(TICK_NS);
    if next <= now {
        next = now + TICK_NS;
    }
    // The tick is this CPU's static TICK (its callback runs on its CPU)
    let tick = TICK.this();
    debug_assert!(core::ptr::eq(tick, t));
    Pin::static_ref(tick).start(next, HrClock::Monotonic);
}

/// The clock event interrupt of this CPU (any arch, interrupts off):
/// run the due HARD timers, wake `ktimers/N` for SOFT ones, program the
/// next event. Before the clock runs (early boot) it is a plain tick.
pub fn interrupt() {
    let cpu = crate::cpu::this_id();
    crate::sync::rcu::clock_irq();
    if !crate::time::TIMEKEEPER.is_initialized() {
        crate::time::timer::update_process_times(CurrentArch::irq_from_user());
        crate::arch::clockevent_next(TICK_NS);
        return;
    }
    IN_HRTIRQ.get(cpu).store(true, Ordering::Relaxed);
    let tick = TICK.get(cpu);
    if !tick.pending() && tick.base.load(Ordering::Relaxed).is_null() {
        // First interrupt with a clock: the tick becomes a timer
        let now = crate::time::monotonic_ns();
        Pin::static_ref(tick).start(now + TICK_NS, HrClock::Monotonic);
    }
    let [hard, soft] = BASES.get(cpu);
    hard.run(false);
    // Set or cleared at every interrupt: a due timer cancelled before
    // ktimers/N ran leaves nothing to wait for. Only wake ktimers/N on the
    // false -> true edge; `ktimers/N` also checks `soft_activated(cpu)` in
    // its `wait_event` predicate so it never sleeps with `SOFT_ACTIVATED`
    // left set.
    let due = soft.due();
    let prev = SOFT_ACTIVATED.get(cpu).swap(due, Ordering::AcqRel);
    if due && !prev {
        crate::time::timer::wake_ktimers(cpu);
    }
    IN_HRTIRQ.get(cpu).store(false, Ordering::Relaxed);
    reprogram(cpu);
}

/// True while `SOFT_ACTIVATED` is set on `cpu` (`ktimers/N` must run
/// `run_soft(cpu)` to clear it and reprogram the clock event even if the
/// triggering timer was cancelled in the meantime).
pub fn soft_activated(cpu: u32) -> bool {
    SOFT_ACTIVATED.get(cpu).load(Ordering::Acquire)
}

/// A SOFT timer of `cpu` is due (`ktimers/N`)
pub fn soft_due(cpu: u32) -> bool {
    BASES.get(cpu)[1].due()
}

/// Ring 0 benchmark helper: pre-allocate `n` timers on an isolated [`HrBase`]
/// and pass a repeatable step closure that inserts all `n` timers in ascending
/// expiry order and detaches them all.
pub(crate) fn with_bench_asc_cancel(n: usize, mut body: impl FnMut(&mut dyn FnMut() -> usize)) {
    fn noop(_t: &HrTimer) {}

    let base = alloc::boxed::Box::pin(HrBase::new());
    let base_ptr = core::ptr::from_ref::<HrBase>(&base).cast_mut();
    let mut timers = alloc::vec::Vec::with_capacity(n);
    for _ in 0..n {
        let t = alloc::boxed::Box::pin(HrTimer::new(noop, 0));
        t.base.store(base_ptr, Ordering::Release);
        timers.push(t);
    }
    let mut step = || {
        let mut removed = 0usize;
        let mut q = base.q.lock();
        for (i, t) in timers.iter().enumerate() {
            q.set_node(
                t,
                HrNode {
                    expires: 1_000_000 + (i as u64) * 1_000,
                    clock: HrClock::Monotonic,
                },
            );
            q.insert(t);
        }
        for t in &timers {
            if q.detach(t) {
                removed += 1;
            }
        }
        removed
    };
    body(&mut step);
    for t in &timers {
        t.base.store(core::ptr::null_mut(), Ordering::Release);
    }
}

/// Run `cpu`'s due SOFT timers (`ktimers/N` of `cpu`, process
/// context), then program the clock event with the SOFT timers counted
/// again (Linux hrtimer_run_softirq)
pub fn run_soft(cpu: u32) {
    BASES.get(cpu)[1].run(true);
    let _irq = crate::sync::local_irq_guard();
    // If more than MAX_RUN SOFT timers were due, keep SOFT_ACTIVATED set
    // so ktimers/N drains them after cond_resched() without programming a
    // 1 us hardware timer interrupt storm.
    let still_due = BASES.get(cpu)[1].due();
    SOFT_ACTIVATED.get(cpu).store(still_due, Ordering::Release);
    reprogram(cpu);
}

/// Why [`sleep_until_woken`] returned.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum WakeReason {
    /// The caller's wakeup predicate returned `true`.
    Woken,
    /// A pending signal permitted by `state` interrupted the sleep.
    Signal,
    /// The optional deadline passed.
    Timeout,
}

/// Sleep until `woken()` returns `true`, a signal permitted by `state`
/// arrives, or `deadline` (absolute ns on `clock`) expires (`None` = no
/// timeout).
///
/// Sets `state` before evaluating `woken()` on every iteration so a
/// concurrent waker that updates the condition and wakes this task can never
/// be missed. Always restores `SleepState::Running` before returning.
pub fn sleep_until_woken(
    mut woken: impl FnMut() -> bool,
    deadline: Option<u64>,
    clock: HrClock,
    state: crate::task::sched::SleepState,
) -> WakeReason {
    use crate::task::sched::{SleepState, set_current_state};

    let reason = loop {
        // State first, then check `woken()`: pairs with the waker's Release
        // store + try_to_wake_up (no missed wakeup).
        set_current_state(state);
        if woken() {
            break WakeReason::Woken;
        }
        match state {
            SleepState::Interruptible => {
                // Run TIF_NOTIFY_SIGNAL task_work in-place without returning
                // a spurious Signal; since running task_work resets state to
                // Running, loop around to re-arm state and recheck `woken()`.
                let me = crate::task::current::current();
                if me.has_tif(crate::task::tif::NOTIFY_SIGNAL) && !me.sigpending() {
                    set_current_state(SleepState::Running);
                    crate::task::task_work::task_work_run_signal();
                    continue;
                }
                if me.sigpending() {
                    break WakeReason::Signal;
                }
            }
            SleepState::Killable => {
                if crate::signal::fatal_signal_pending() {
                    break WakeReason::Signal;
                }
            }
            SleepState::Running | SleepState::Uninterruptible | SleepState::Dead => {}
        }
        if deadline.is_some_and(|d| clock.now() >= d) {
            break WakeReason::Timeout;
        }
        schedule_hrtimeout(deadline, clock);
    };
    set_current_state(SleepState::Running);
    reason
}

/// Sleep until woken or `deadline` ns on `clock` passes (Linux
/// schedule_hrtimeout): the caller set its sleep state; true if the
/// deadline passed. `None` sleeps until woken.
pub fn schedule_hrtimeout(deadline: Option<u64>, clock: HrClock) -> bool {
    let Some(d) = deadline else {
        crate::task::sched::schedule();
        return false;
    };
    if clock.now() >= d {
        crate::task::sched::set_current_state(crate::task::sched::SleepState::Running);
        return true;
    }
    let t = core::pin::pin!(HrTimer::new(wakeup_fire, HRTIMER_HARD));
    t.set_owner(&raw const *crate::task::current::current());
    t.as_ref().start(d, clock);
    crate::task::sched::schedule();
    t.cancel_sync();
    clock.now() >= d
}

/// A sleep's deadline passed: wake its task
fn wakeup_fire(t: &HrTimer) {
    // SAFETY: the sleeper, which cancels the timer before it returns
    let task = unsafe { &*t.owner::<crate::task::Task>() };
    crate::task::sched::try_to_wake_up(task, crate::task::sched::WakeMode::Any);
}

/// The base `p` names (null: none)
///
/// # Invariants
/// `base` fields hold null or the address of a static per-CPU base: only
/// `home` stores one, from `base_of`.
fn base_ref(p: *mut HrBase) -> Option<&'static HrBase> {
    // SAFETY: null or a static base (above)
    unsafe { p.as_ref() }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn noop(_: &HrTimer) {}

    #[test]
    fn owner_pointer_roundtrip() {
        let t = HrTimer::new(noop, 0);
        assert!(t.owner::<u64>().is_null());
        let val = 0xcafe_babe_u64;
        t.set_owner(&raw const val);
        assert_eq!(t.owner::<u64>(), &raw const val);
        // SAFETY: `val` is live on this stack frame.
        assert_eq!(unsafe { *t.owner::<u64>() }, 0xcafe_babe_u64);
    }

    #[test]
    fn next_clamps_realtime_overflow_when_offset_negative() {
        let base = alloc::boxed::Box::leak(alloc::boxed::Box::new(HrBase::new()));
        let t = core::pin::pin!(HrTimer::new(noop, 0));
        t.base.store(
            core::ptr::from_ref::<HrBase>(base).cast_mut(),
            Ordering::Release,
        );
        let mut q = base.q.lock();
        q.set_node(
            &t,
            HrNode {
                expires: u64::MAX,
                clock: HrClock::Realtime,
            },
        );
        q.insert(&t);
        // Negative offset (realtime behind monotonic) must saturate to u64::MAX,
        // never wrapping around to a small expiry.
        assert_eq!(q.next(-10_000), Some(u64::MAX));
        assert!(q.detach(&t));
    }
}
