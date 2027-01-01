//! Per-CPU timer wheel (Linux kernel/time/timer.c, much reduced)
//!
//! A [`TimerList`] (Linux timer_list) is embedded in its owner, pinned
//! (a static, a heap object, or the stack of a sleeper), and fires at a
//! jiffy (`task::sched::get_ticks`, TICK_MS = 10 ms), optionally not
//! before a CLOCK_MONOTONIC instant (`mod_timer_ns`). Each CPU has two
//! bases, each a 64-slot hashed wheel:
//! - HARD: callbacks run in that CPU's tick interrupt, with interrupts
//!   off; they may only wake tasks (timeouts of sleepers);
//! - SOFT: callbacks run in the CPU's `ktimers/N` thread, in process
//!   context (they may send signals, take sleeping locks, allocate);
//!   the tick only wakes the thread when one is due.
//!
//! A timer stays on the base of the CPU that first armed it. Callbacks
//! run with the base lock dropped and `running` set; `del_timer_sync`
//! waits until the callback is done (spinning for HARD, sleeping on the
//! base's wait queue for SOFT), and dropping a timer does that too, so
//! its owner may go once it returns. A callback may re-arm its own
//! timer, and may drop the timer's owner (the timer with it): from its
//! own callback `del_timer_sync` does not wait (the base records who
//! runs it, a HARD one's CPU or a SOFT one's task, and touches the
//! timer no more once it returns),
//! as Linux frees a socket from its timer's final sock_put.
//! [`ArcTimer`] is a timer embedded in an `Arc`-owned object whose
//! pending arm holds a reference to it (Linux sk_reset_timer, neigh_hold
//! in neigh_add_timer); its callback releases that reference at its
//! end, so the owner's last drop never finds it pending or running and
//! only disarms, in any context (Linux neigh_destroy, sk_free).
//!
//! Locking: `TimerBase.wheel` is an IrqSpinlock leaf over the wheel's
//! lists, `running`/`runner`, and each armed timer's `pos` (expiry,
//! bound, slot) and `pending` (read locklessly by `pending`, Linux
//! timer_pending); callbacks run with no timer lock held.

use crate::util::kalloc::box_nofail;
use alloc::boxed::Box;
use alloc::sync::Arc;
use core::marker::PhantomPinned;
use core::mem::ManuallyDrop;
use core::pin::Pin;
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU64, Ordering};

use crate::sync::waitqueue::WaitQueue;
use crate::sync::{IrqSpinlock, LockedCell};
use crate::task::sched::{TICK_NS, get_ticks};
use crate::util::list::{Link, List};

/// A timer callback (Linux timer_list.function); the owner is reached
/// through `owner` (or the timer's place in it). Takes a raw pointer so
/// callbacks that drop the timer's owner (such as [`ArcTimer`]) never
/// hold a live `&TimerList` across deallocation.
pub type TimerFn = fn(*const TimerList);

/// Callback runs in the tick interrupt (Linux TIMER_IRQSAFE / hard
/// expiry); the default is the CPU's `ktimers/N` thread
pub const TIMER_HARD: u8 = 1;

/// Wheel slots per base
const WHEEL: usize = 64;

/// Sentinel slot index for timers partitioned into `Wheel::due_head`.
const DUE_SLOT: usize = WHEEL;

/// Callbacks run per pass at most (a pass resumes at the next tick)
const MAX_RUN: usize = 256;

/// A timer's place on its wheel (Linux timer_list.expires and the
/// wheel index in its flags)
#[derive(Clone, Copy)]
struct WheelPos {
    /// Expiry in jiffies
    expires: u64,
    /// Not before this CLOCK_MONOTONIC ns (0: no bound; `mod_timer_ns`),
    /// set with the expiry
    not_before: u64,
    /// Its slot while pending
    slot: usize,
}

/// A timer (Linux struct timer_list)
pub struct TimerList {
    link: Link,
    /// Owned by its base's wheel lock (`Wheel::pos`)
    pos: LockedCell<WheelPos>,
    func: TimerFn,
    /// The callback's typed owner pointer (preserving pointer provenance)
    owner: AtomicPtr<()>,
    flags: u8,
    /// The base it is armed on (set at its first arm, kept)
    base: AtomicPtr<TimerBase>,
    /// On the wheel: changed under the base lock, read without it
    /// (`pending`, Linux timer_pending)
    pending: AtomicBool,
    _pin: PhantomPinned,
}

crate::adapter!(TimerAdapter, TimerList, link);

impl TimerList {
    /// An unarmed timer calling `func` (`flags`: TIMER_HARD or 0)
    pub const fn new(func: TimerFn, flags: u8) -> Self {
        Self {
            link: Link::new(),
            pos: LockedCell::new(WheelPos {
                expires: 0,
                not_before: 0,
                slot: 0,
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

    /// Set the callback's typed owner pointer (before arming)
    #[inline]
    pub fn set_owner<T>(&self, owner: *const T) {
        self.owner
            .store(owner.cast::<()>().cast_mut(), Ordering::Release);
    }

    /// Armed and not yet expired (Linux timer_pending)
    pub fn pending(&self) -> bool {
        self.pending.load(Ordering::Acquire)
    }

    /// Its base: the one it was first armed on, else this CPU's
    fn home(&self) -> &'static TimerBase {
        if let Some(b) = base_ref(self.base.load(Ordering::Acquire)) {
            return b;
        }
        let want = base_of(crate::cpu::this_id(), self.flags);
        let want = if want.ready() {
            want
        } else {
            base_of(0, self.flags)
        };
        let p = core::ptr::from_ref::<TimerBase>(want).cast_mut();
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

    /// (Re)arm to fire at jiffy `expires` (Linux mod_timer); true if it
    /// was pending
    pub fn mod_timer(self: Pin<&Self>, expires: u64) -> bool {
        self.arm(expires, 0)
    }

    /// (Re)arm to fire once CLOCK_MONOTONIC reaches `deadline_ns`, at
    /// tick granularity, never early; true if it was pending
    pub fn mod_timer_ns(self: Pin<&Self>, deadline_ns: u64) -> bool {
        let now = crate::time::monotonic_ns();
        let ticks = deadline_ns.saturating_sub(now).div_ceil(TICK_NS);
        // The current jiffy is partly over: one more never fires early
        let expires = get_ticks().saturating_add(ticks).saturating_add(1);
        self.arm(expires, deadline_ns.max(1))
    }

    /// Expiry and lower bound change together under the base lock, so
    /// a `run` racing a re-arm sees one arm's pair, never a mix (a
    /// jiffy-armed timer firing early on a stale bound, or the reverse)
    fn arm(self: Pin<&Self>, expires: u64, not_before: u64) -> bool {
        let base = self.home();
        let mut w = base.wheel.lock();
        let was = w.detach(&self);
        w.insert(&self, expires, not_before);
        was
    }

    /// Disarm (Linux del_timer / timer_delete); true if it was pending.
    /// A callback already running may still be running.
    fn del_timer(&self) -> bool {
        let Some(base) = base_ref(self.base.load(Ordering::Acquire)) else {
            return false;
        };
        base.wheel.lock().detach(self)
    }

    /// Disarm and wait for a running callback to finish (Linux
    /// del_timer_sync / timer_delete_sync); thread context unless HARD.
    /// From its own callback (the owner dropped there) it only disarms:
    /// the callback is this task, and the base does not touch the timer
    /// after it returns.
    pub fn del_timer_sync(&self) -> bool {
        self.del_timer_sync_count() != 0
    }

    /// Like [`Self::del_timer_sync`], returning the exact number of pending
    /// armings detached across retries (used by `ArcTimer::stop_sync` so a
    /// callback that re-arms before finishing never leaks an `Arc`).
    fn del_timer_sync_count(&self) -> usize {
        let Some(base) = base_ref(self.base.load(Ordering::Acquire)) else {
            return 0;
        };
        let me = core::ptr::from_ref::<TimerList>(self).addr();
        let mut detached = 0usize;
        // Linux timer_delete_sync: try_to_del_timer_sync under the base
        // lock, then wait for the callback with the lock dropped
        loop {
            let mut w = base.wheel.lock();
            if w.detach(self) {
                detached += 1;
            }
            let inside = || {
                w.runner
                    .is_caller(crate::cpu::this_id(), crate::task::current::current_tid())
            };
            if w.running != me || inside() {
                return detached;
            }
            drop(w);
            if self.flags & TIMER_HARD != 0 {
                // Its callback runs in another CPU's tick, interrupts off
                core::hint::spin_loop();
            } else {
                base.sync_wq.wait_event(|| base.wheel.lock().running != me);
            }
        }
    }
}

impl Drop for TimerList {
    fn drop(&mut self) {
        self.del_timer_sync();
    }
}

/// One base's timers: `WHEEL` lists hashed by expiry jiffy, and the
/// callback running (Linux struct timer_base under base->lock)
struct Wheel {
    /// Allocated at CPU bring-up (`init_cpu`)
    slots: Option<Box<[List<TimerAdapter>; WHEEL]>>,
    /// Bit `i` is set iff `slots[i]` is non-empty (O(1) idle/empty-slot skip).
    bitmap: u64,
    /// Due timers partitioned out of a wheel slot in a single O(M + K) pass
    /// (still `pending == true` with `slot == DUE_SLOT` so `del_timer_sync`
    /// from an earlier callback safely unlinks them).
    due_head: List<TimerAdapter>,
    /// The next jiffy to process
    clk: u64,
    /// Address of the timer whose callback runs now, 0: none (Linux
    /// running_timer); compared only, never dereferenced
    running: usize,
    /// Who runs it (valid while `running` is set): a `del_timer_sync`
    /// by that one is inside the callback
    runner: Runner,
}

/// Who runs a base's callback
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Runner {
    /// A HARD base: the tick interrupt of this CPU, whatever task it
    /// interrupted (every CPU's idle task has tid 0)
    Tick(u32),
    /// A SOFT base: this task (`ktimers/N`)
    Task(u64),
}

impl Runner {
    /// The caller, task `tid` on CPU `cpu` with the base's lock held
    /// (interrupts off), is inside the callback. A HARD callback runs
    /// with interrupts off: while it runs, nothing else on its CPU
    /// reaches the base's lock.
    fn is_caller(self, cpu: u32, tid: u64) -> bool {
        match self {
            Self::Tick(c) => cpu == c,
            Self::Task(t) => tid == t,
        }
    }
}

impl Wheel {
    fn slot(&mut self, i: usize) -> &mut List<TimerAdapter> {
        let s = self.slots.as_mut().expect("timer base not initialized");
        &mut s[i]
    }

    /// `t`'s base is this wheel's (its `pos` is ours to touch)
    fn owns(&self, t: &TimerList) -> bool {
        base_ref(t.base.load(Ordering::Acquire)).is_some_and(|b| b.wheel.owns(self))
    }

    /// `t`'s place on this wheel (debug-asserts `t` is armed on it)
    #[inline]
    fn pos(&self, t: &TimerList) -> WheelPos {
        debug_assert!(self.owns(t), "timer: not on this base");
        // SAFETY: `self` is the data of `t`'s base lock (upheld by callers),
        // held by the guard it is borrowed from
        unsafe { t.pos.get(self) }
    }

    #[inline]
    fn set_pos(&mut self, t: &TimerList, p: WheelPos) {
        debug_assert!(self.owns(t), "timer: not on this base");
        // SAFETY: as in `pos`, borrowed mutably
        unsafe { t.pos.set(self, p) };
    }

    /// Link `t` to fire at `expires`, not before `not_before` (an
    /// expiry already past goes in the slot processed next)
    fn insert(&mut self, t: &TimerList, expires: u64, not_before: u64) {
        let slot = (expires.max(self.clk) % WHEEL as u64) as usize;
        self.set_pos(
            t,
            WheelPos {
                expires,
                not_before,
                slot,
            },
        );
        // SAFETY: pinned (callers take Pin), unlinked first
        unsafe { self.slot(slot).push_back(t) };
        self.bitmap |= 1u64 << slot;
        t.pending.store(true, Ordering::Release);
    }

    /// Unlink `t` if pending; true if it was
    fn detach(&mut self, t: &TimerList) -> bool {
        if !t.pending.load(Ordering::Relaxed) {
            return false;
        }
        let i = self.pos(t).slot;
        if i == DUE_SLOT {
            // SAFETY: `slot == DUE_SLOT` means `t` is linked on `self.due_head`.
            unsafe { self.due_head.remove(t) };
        } else {
            // SAFETY: a pending timer is on its recorded slot
            unsafe { self.slot(i).remove(t) };
            if self.slot(i).is_empty() {
                self.bitmap &= !(1u64 << i);
            }
        }
        t.pending.store(false, Ordering::Release);
        true
    }

    /// Partition due timers (`expires <= now`) out of slot `i` into
    /// `self.due_head` in a single O(M + K) pass.
    fn collect_slot(&mut self, i: usize, now: u64) {
        let mut keep = List::<TimerAdapter>::new();
        while let Some(p) = self.slot(i).pop_front() {
            // SAFETY: pending timer on slot `i` is live until unlinked/dropped.
            let t = unsafe { &*p };
            let mut pos = self.pos(t);
            if pos.expires <= now {
                pos.slot = DUE_SLOT;
                self.set_pos(t, pos);
                // SAFETY: just popped from slot `i`, pinned by caller.
                unsafe { self.due_head.push_back(t) };
            } else {
                // SAFETY: just popped from slot `i`, pinned by caller.
                unsafe { keep.push_back(t) };
            }
        }
        if keep.is_empty() {
            self.bitmap &= !(1u64 << i);
        } else {
            *self.slot(i) = keep;
        }
    }

    /// Pop the next timer due by jiffy `now` from `due_head` or the wheel
    /// slots from `clk` on, clearing `pending` and returning `(ptr, not_before)`.
    ///
    /// Fast path: when the front of the active slot is due, pops in O(1)
    /// without an intermediate copy. Slow path (mixed due and non-due timers
    /// in one hashed slot): partitions the slot once into `due_head` in
    /// O(M + K) so non-due timers are never re-scanned.
    fn pop_due(&mut self, now: u64) -> Option<(*const TimerList, u64)> {
        if let Some(p) = self.due_head.pop_front() {
            // SAFETY: a pending timer on `due_head` is live until unlinked.
            let t = unsafe { &*p };
            let nb = self.pos(t).not_before;
            t.pending.store(false, Ordering::Release);
            return Some((p, nb));
        }
        self.slots.as_ref()?;
        if self.bitmap == 0 {
            if self.clk <= now {
                self.clk = now + 1;
            }
            return None;
        }
        let end = now.min(self.clk.saturating_add(WHEEL as u64 - 1));
        while self.clk <= end {
            let slot = (self.clk % WHEEL as u64) as usize;
            if self.bitmap & (1u64 << slot) == 0 {
                self.clk += 1;
                continue;
            }
            if let Some(front) = self.slot(slot).front() {
                // SAFETY: pending timer on `slot` is live.
                let t = unsafe { &*front };
                let pos = self.pos(t);
                if pos.expires <= now {
                    // O(1) direct pop: no copy through `due_head`.
                    let _ = self.slot(slot).pop_front();
                    if self.slot(slot).is_empty() {
                        self.bitmap &= !(1u64 << slot);
                        self.clk += 1;
                    }
                    t.pending.store(false, Ordering::Release);
                    return Some((front, pos.not_before));
                }
            }
            // Front is not due: partition this slot once in O(M + K) and
            // advance `clk` so non-due timers in `slot` are never re-scanned.
            self.clk += 1;
            self.collect_slot(slot, now);
            if let Some(p) = self.due_head.pop_front() {
                // SAFETY: a pending timer on `due_head` is live until unlinked.
                let t = unsafe { &*p };
                let nb = self.pos(t).not_before;
                t.pending.store(false, Ordering::Release);
                return Some((p, nb));
            }
        }
        if self.clk <= now {
            self.clk = now + 1;
        }
        None
    }

    /// The first timer in slot `i` due by `now`
    fn due_in(&self, i: usize, now: u64) -> Option<*const TimerList> {
        if self.bitmap & (1u64 << i) == 0 {
            return None;
        }
        let s = self.slots.as_ref()?;
        s[i].iter()
            .find(|t| self.pos(t).expires <= now)
            .map(core::ptr::from_ref::<TimerList>)
    }

    /// Some timer is due by `now` (without moving `clk`)
    fn any_due(&self, now: u64) -> bool {
        if !self.due_head.is_empty() {
            return true;
        }
        if now < self.clk {
            return false;
        }
        if self.bitmap == 0 {
            return false;
        }
        let n = now
            .saturating_sub(self.clk)
            .saturating_add(1)
            .min(WHEEL as u64);
        (0..n).any(|k| {
            self.due_in(((self.clk + k) % WHEEL as u64) as usize, now)
                .is_some()
        })
    }
}

/// A CPU's timers of one kind (Linux struct timer_base)
pub struct TimerBase {
    wheel: IrqSpinlock<Wheel>,
    /// True once `init_cpu` has allocated `wheel.slots` (avoids locking in `home()`).
    ready: AtomicBool,
    /// SOFT: `ktimers/N` waits here for due timers
    wq: WaitQueue,
    /// SOFT: `del_timer_sync` / `cancel_sync` waiters wait here and are
    /// woken immediately after each SOFT callback clears `running = 0`,
    /// preventing cross-timer AB-BA deadlocks with later callbacks.
    sync_wq: WaitQueue,
}

impl TimerBase {
    const fn new() -> Self {
        Self {
            wheel: IrqSpinlock::new(Wheel {
                slots: None,
                bitmap: 0,
                due_head: List::new(),
                clk: 0,
                running: 0,
                runner: Runner::Task(0),
            }),
            ready: AtomicBool::new(false),
            wq: WaitQueue::new(),
            sync_wq: WaitQueue::new(),
        }
    }

    #[inline]
    fn ready(&self) -> bool {
        self.ready.load(Ordering::Acquire)
    }

    /// Run the callbacks due by jiffy `now` (Linux __run_timers) as
    /// `runner`; on the SOFT base (a task runs them), wake `sync_wq`
    /// immediately after each callback clears `running = 0`.
    fn run(&self, now: u64, runner: Runner) {
        let wake_sync = matches!(runner, Runner::Task(_));
        let mut w = self.wheel.lock();
        if w.due_head.is_empty() && w.bitmap == 0 {
            if w.clk <= now {
                w.clk = now + 1;
            }
            return;
        }
        for _ in 0..MAX_RUN {
            let Some((p, nb)) = w.pop_due(now) else { break };
            let func = {
                // SAFETY: `p` was just popped from this base while locked.
                let t = unsafe { &*p };
                if nb != 0 && crate::time::monotonic_ns() < nb {
                    // The tick ran ahead of the clock: next jiffy
                    w.insert(t, now + 1, nb);
                    continue;
                }
                t.func
            };
            // Linux __run_timers / expire_timers: running_timer set
            // under the lock, the lock dropped for the callback, cleared
            // once it is taken again
            w.running = p.addr();
            w.runner = runner;
            drop(w);
            // `p` may be freed by its callback: no `&TimerList` is live
            // across the call
            func(p);
            w = self.wheel.lock();
            w.running = 0;
            if wake_sync {
                drop(w);
                self.sync_wq.wake_all();
                w = self.wheel.lock();
            }
        }
    }
}

/// Advance a periodic expiry past `now` (Linux hrtimer_forward): the
/// periods that ended (at least one) and the next expiry (None if
/// `interval == 0` or at/past KTIME_MAX: never)
pub fn forward(expires: u64, interval: u64, now: u64) -> (u64, Option<u64>) {
    if interval == 0 {
        return (1, None);
    }
    let missed = now
        .saturating_sub(expires)
        .checked_div(interval)
        .unwrap_or(0)
        .saturating_add(1);
    let next = missed
        .checked_mul(interval)
        .and_then(|d| expires.checked_add(d))
        .filter(|&n| n < crate::time::KTIME_MAX);
    (missed, next)
}

crate::percpu! {
    /// Per CPU: [HARD, SOFT]
    static BASES: [TimerBase; 2] = [TimerBase::new(), TimerBase::new()];
}

fn base_of(cpu: u32, flags: u8) -> &'static TimerBase {
    &BASES.get(cpu)[if flags & TIMER_HARD != 0 { 0 } else { 1 }]
}

/// Give `cpu` its wheels (bring-up, thread context)
pub fn init_cpu(cpu: u32) {
    for b in BASES.get(cpu) {
        // CPU bring-up: failure cannot be reported
        let slots = box_nofail([const { List::new() }; WHEEL]);
        let mut w = b.wheel.lock();
        if w.slots.is_none() {
            w.slots = Some(slots);
            w.clk = get_ticks();
            b.ready.store(true, Ordering::Release);
        }
    }
}

/// Tick work of this CPU's timers (interrupt context): run the due
/// HARD callbacks, wake `ktimers/N` if a SOFT one is due
fn run_local() {
    let cpu = crate::cpu::this_id();
    let now = get_ticks();
    let [hard, soft] = BASES.get(cpu);
    hard.run(now, Runner::Tick(cpu));
    if soft.wheel.lock().any_due(now) {
        soft.wq.wake_all();
    }
}

/// Per-CPU tick accounting and deferred work (Linux `update_process_times`,
/// called from `hrtimer::tick_fire` and early-boot `hrtimer::interrupt` with
/// interrupts disabled).
pub fn update_process_times(user_tick: bool) {
    if crate::cpu::this_id() == 0 {
        crate::time::TIMEKEEPER.update();
    }
    crate::task::sched::do_timer();
    crate::task::sched::account_tick(user_tick);
    run_local();
    crate::irq_work::tick();
    crate::task::sched::scheduler_tick();
    // POSIX CPU timers, on the samples and runtime charged above (Linux
    // run_posix_cpu_timers after sched_tick).
    let me = crate::task::current::current();
    if me.tid() != 0 {
        crate::time::cpu_timer::tick(&me);
    }
    crate::mm::alloc::vmstat::tick();
    crate::time::watchdog::tick();
}

/// `ktimers/N`: runs CPU N's SOFT timer and hrtimer callbacks (Linux
/// ktimers / the TIMER and HRTIMER softirqs)
fn ktimers(cpu: u32) {
    let soft = &BASES.get(cpu)[1];
    loop {
        soft.wq.wait_event(|| {
            soft.wheel.lock().any_due(get_ticks())
                || crate::time::hrtimer::soft_due(cpu)
                || crate::time::hrtimer::soft_activated(cpu)
        });
        soft.run(
            get_ticks(),
            Runner::Task(crate::task::current::current_tid()),
        );
        crate::time::hrtimer::run_soft(cpu);
        // A scheduling point between passes: callbacks due again at
        // once cannot keep this CPU's tasks off it
        crate::task::sched::cond_resched();
    }
}

/// Wake `ktimers/N` of `cpu` (a SOFT hrtimer is due; any context)
pub fn wake_ktimers(cpu: u32) {
    BASES.get(cpu)[1].wq.wake_all();
}

/// Ring 0 benchmark helper: pre-allocate `n` timers on an isolated
/// [`TimerBase`] and pass a repeatable step closure that arms all `n` timers
/// in the same wheel slot and expires them via [`TimerBase::run`].
pub(crate) fn with_bench_same_slot(n: usize, mut body: impl FnMut(&mut dyn FnMut() -> usize)) {
    static FIRED: AtomicU64 = AtomicU64::new(0);
    fn noop(_t: *const TimerList) {
        FIRED.fetch_add(1, Ordering::Relaxed);
    }

    let base = Box::pin(TimerBase::new());
    let slots = box_nofail([const { List::new() }; WHEEL]);
    {
        let mut w = base.wheel.lock();
        w.slots = Some(slots);
        w.clk = 1;
    }
    let base_ptr = core::ptr::from_ref::<TimerBase>(&base).cast_mut();
    let mut timers = alloc::vec::Vec::with_capacity(n);
    for _ in 0..n {
        let t = Box::pin(TimerList::new(noop, TIMER_HARD));
        t.base.store(base_ptr, Ordering::Release);
        timers.push(t);
    }
    let mut step = || {
        {
            let mut w = base.wheel.lock();
            w.clk = 1;
            for t in &timers {
                w.insert(t, 1, 0);
            }
        }
        let before = FIRED.load(Ordering::Relaxed);
        base.run(1, Runner::Tick(0));
        FIRED.load(Ordering::Relaxed).wrapping_sub(before) as usize
    };
    body(&mut step);
    for t in &timers {
        t.base.store(core::ptr::null_mut(), Ordering::Release);
    }
}

/// Wake `del_timer_sync` / `cancel_sync` waiters on `cpu`'s SOFT base
/// immediately after a SOFT callback clears `running = 0`.
pub fn wake_soft_sync(cpu: u32) {
    BASES.get(cpu)[1].sync_wq.wake_all();
}

/// Sleep until `cond` holds, woken immediately after each SOFT callback
/// on `cpu` clears `running = 0`.
pub fn wait_soft(cpu: u32, cond: impl FnMut() -> bool) {
    BASES.get(cpu)[1].sync_wq.wait_event(cond);
}

/// Host unit-test serialization guard for [`run_soft_at_for_test`].
#[cfg(test)]
pub(crate) static TEST_SOFT_TIMER_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Test helper: run due SOFT timers on `cpu` as if the clock were at
/// `(now_ticks, now_ns)`, without permanently advancing the wheel cursor
/// `clk` past unrelated timers. Returns the number of callbacks executed.
#[cfg(test)]
pub fn run_soft_at_for_test(cpu: u32, now_ticks: u64, now_ns: u64) -> usize {
    let soft = &BASES.get(cpu)[1];
    let mut ran = 0usize;
    let mut w = soft.wheel.lock();
    for _ in 0..MAX_RUN {
        let found = w.slots.as_ref().and_then(|slots| {
            slots.iter().find_map(|list| {
                list.iter()
                    .find(|t| {
                        let p = w.pos(t);
                        p.expires <= now_ticks && (p.not_before == 0 || p.not_before <= now_ns)
                    })
                    .map(core::ptr::from_ref::<TimerList>)
            })
        });
        let Some(p) = found else { break };
        let func = {
            // SAFETY: a pending timer is live (its drop unlinks it).
            let t = unsafe { &*p };
            w.detach(t);
            t.func
        };
        w.running = p.addr();
        w.runner = Runner::Task(crate::task::current::current_tid());
        drop(w);
        func(p);
        ran += 1;
        w = soft.wheel.lock();
        w.running = 0;
    }
    ran
}

/// Start `ktimers/N` on every CPU with a scheduler
pub fn start_ktimers() {
    for cpu in 0..crate::cpu::num_online_cpus() {
        if !crate::task::sched::cpu_has_scheduler(cpu) {
            continue;
        }
        let name = alloc::format!("ktimers/{}", cpu);
        if let Err(e) = crate::task::kthread::kthread_run_class(
            &name,
            Some(cpu),
            crate::task::sched::KthreadClass::Rt,
            move || ktimers(cpu),
        ) {
            crate::printkln!("timer: cannot start {}: {:?}", name, e);
        }
    }
}

/// A SOFT timer embedded in an `Arc`-owned object, its callback given
/// a strong reference to that object (Linux sk_reset_timer /
/// sk_stop_timer around a timer_list in struct sock): a pending arm
/// holds one reference, which the callback receives and drops at its
/// end, so the owner lives while the timer can fire, and the owner's
/// last reference may go in its own timer's callback.
///
/// Its drop does not wait for a callback (Linux neigh_destroy and
/// sk_free only disarm): it runs at the owner's last drop, and a pending
/// arm or a running callback still holds a reference until the base no
/// longer touches the timer (`arc_timer_fire` reads nothing of it after
/// the callback, the base only clears `running`, an address it never
/// dereferences). So the owner may go anywhere, e.g. in `rcuc/N` after
/// `kfree_rcu`.
///
/// # Invariants
/// `timer` is the first field (`repr(C)`; `ManuallyDrop` is
/// transparent), so a `&TimerList` the base passes to
/// [`arc_timer_fire`] is this `ArcTimer`'s. While `timer` is
/// pending its data is `Arc::into_raw` of the owning `Arc<T>`, whose
/// reference the pending arm holds; at most one such reference per
/// pending period (taken when an arm finds it idle, given back by the
/// callback or by `stop` when it disarms it).
#[repr(C)]
pub struct ArcTimer<T> {
    /// Never dropped: [`ArcTimer`]'s drop disarms it, without
    /// `del_timer_sync`'s wait
    timer: ManuallyDrop<TimerList>,
    func: fn(Arc<T>),
    _owner: core::marker::PhantomData<fn(Arc<T>)>,
}

impl<T: Send + Sync> ArcTimer<T> {
    /// An idle timer calling `func` in `ktimers/N`
    pub const fn new(func: fn(Arc<T>)) -> Self {
        Self {
            timer: ManuallyDrop::new(TimerList::new(arc_timer_fire::<T>, 0)),
            func,
            _owner: core::marker::PhantomData,
        }
    }

    /// (Re)arm for CLOCK_MONOTONIC `at_ns` (Linux sk_reset_timer: an
    /// idle timer takes a reference to `owner`); true if it was pending.
    /// Panics unless this timer is a field of `*owner`.
    pub fn reset(&self, owner: &Arc<T>, at_ns: u64) -> bool {
        let base = Arc::as_ptr(owner).addr();
        let me = core::ptr::from_ref(self).addr();
        assert!(
            me >= base && me + size_of::<Self>() <= base + size_of::<T>(),
            "ArcTimer: not a field of its owner"
        );
        self.timer.set_owner(Arc::as_ptr(owner));
        // SAFETY: a field of `*owner`, which an `Arc` never moves; it is
        // moved or reused only through `&mut T` (`Arc::get_mut`), which
        // the reference a pending arm or a running callback holds rules
        // out until it is idle again
        let t = unsafe { Pin::new_unchecked(&*self.timer) };
        // INVARIANT: the reference an idle timer's arm hands over is
        // taken before arming: the timer may fire on another CPU at once
        // and its callback consumes it
        let raw = Arc::into_raw(owner.clone());
        let was = t.mod_timer_ns(at_ns);
        if was {
            // SAFETY: `raw` is the reference just taken; it was pending
            // already and keeps its own, so this one goes back unused
            drop(unsafe { Arc::from_raw(raw) });
        }
        was
    }

    /// Disarm (Linux sk_stop_timer); true if it was pending (its
    /// reference dropped). A running callback may still run.
    pub fn stop(&self) -> bool {
        if !self.timer.del_timer() {
            return false;
        }
        // SAFETY: it was pending, so its owner pointer is the reference the
        // arm took (type invariant), given back once here
        drop(unsafe { Arc::from_raw(self.timer.owner::<T>()) });
        true
    }

    /// Disarm and wait for a running callback (Linux
    /// sk_stop_timer_sync); thread context, may sleep
    pub fn stop_sync(&self) -> bool {
        let count = self.timer.del_timer_sync_count();
        for _ in 0..count {
            // SAFETY: each detached pending arming held one Arc reference
            // taken via `Arc::into_raw` when armed.
            drop(unsafe { Arc::from_raw(self.timer.owner::<T>()) });
        }
        count != 0
    }

    /// Armed and not yet fired (Linux timer_pending)
    pub fn pending(&self) -> bool {
        self.timer.pending()
    }
}

impl<T> Drop for ArcTimer<T> {
    /// The owner's last reference went (Linux neigh_destroy's
    /// neigh_del_timer): none is pending, since an arm holds one, and no
    /// callback runs that the base still touches, since it holds one
    /// until the base is done with the timer. Disarm only, as Linux
    /// warns of the impossible pending case; never wait.
    fn drop(&mut self) {
        if self.timer.del_timer() {
            crate::printkln!("timer: ArcTimer dropped while pending");
        }
    }
}

/// An [`ArcTimer`] expired: its callback, with the arm's reference
fn arc_timer_fire<T: Send + Sync>(t: *const TimerList) {
    // SAFETY: the base calls this only for an `ArcTimer<T>`'s timer
    // (its `new`), the first field of a `repr(C)` struct, live while
    // the pending arm's `Arc` reference is held until `owner` is dropped.
    // Reading through raw pointers ensures no `&TimerList` or `&ArcTimer<T>`
    // reference survives across `func(owner)`, which may drop the last `Arc`.
    let (owner, func) = unsafe {
        let at = t.cast::<ArcTimer<T>>();
        let owner = Arc::from_raw((*t).owner::<T>());
        let func = (&raw const (*at).func).read();
        (owner, func)
    };
    func(owner);
}

/// Boot self-test of [`ArcTimer`]'s drop: a callback hands its owner's
/// last reference to `kfree_rcu` and runs on until the owner is gone,
/// which happens in `rcuc/N`, preemption off, while the base still runs
/// that callback (Linux: a neighbour unlinked and released while its
/// timer runs). The drop must not wait for the callback (a sleep there,
/// and here it would never end before the callback gives up). True if
/// the owner went in atomic context while its callback still ran.
pub fn selftest() -> crate::selftest::TestResult {
    use crate::sync::rcu::{RcuHead, kfree_rcu, rcu_barrier};
    static WQ: WaitQueue = WaitQueue::new();
    /// The owner went: 1, in atomic context: 2
    static GONE: AtomicU64 = AtomicU64::new(0);
    /// The callback saw the owner go: 1; gave up waiting: 2
    static SEEN: AtomicU64 = AtomicU64::new(0);
    /// Dropped after `timer` (fields drop in order)
    struct Gone;
    impl Drop for Gone {
        fn drop(&mut self) {
            let atomic = crate::arch::preempt_count() > 0;
            GONE.store(1 + u64::from(atomic), Ordering::Release);
            WQ.wake_all();
        }
    }
    struct Probe {
        timer: ArcTimer<Probe>,
        rcu: RcuHead,
        _gone: Gone,
    }
    crate::rcu_head!(Probe, rcu);
    fn fire(p: Arc<Probe>) {
        kfree_rcu(p);
        let left = WQ.wait_event_timeout(|| GONE.load(Ordering::Acquire) != 0, 500);
        SEEN.store(if left > 0 { 1 } else { 2 }, Ordering::Release);
        WQ.wake_all();
    }
    let p = crate::util::kalloc::try_arc(Probe {
        timer: ArcTimer::new(fire),
        rcu: RcuHead::new(),
        _gone: Gone,
    })
    .map_err(|_| ("arc_timer_rcu_put", 0))?;
    p.timer.reset(&p, crate::time::monotonic_ns());
    drop(p);
    WQ.wait_event_timeout(|| SEEN.load(Ordering::Acquire) != 0, 1000);
    rcu_barrier();
    let seen = SEEN.load(Ordering::Acquire);
    let gone = GONE.load(Ordering::Acquire);
    if seen == 1 && gone == 2 {
        Ok(())
    } else {
        Err(("arc_timer_rcu_put", (seen << 8) | gone))
    }
}

/// A one-shot timer that tracks its earliest wanted deadline (for
/// subsystems that keep their own per-object deadlines and need one
/// kernel timer: neighbour tables, IP reassembly, TCP).
///
/// The callback must call [`Alarm::fired`] before it scans its state and
/// then re-arm for the earliest remaining deadline, so a deadline set
/// concurrently is never lost. Locking: `st` is a `crate::sync::Spinlock`
/// taken in thread context only and held across arming (-> the timer
/// base's IrqSpinlock); the callback runs in `ktimers/N`.
pub struct Alarm {
    /// Armed deadline (ns; u64::MAX: none)
    st: crate::sync::Spinlock<u64>,
    timer: TimerList,
    cb: fn(u64),
}

impl Alarm {
    pub const fn new(cb: fn(u64)) -> Self {
        Self {
            st: crate::sync::Spinlock::new(u64::MAX),
            timer: TimerList::new(alarm_fire, 0),
            cb,
        }
    }

    /// Fire no later than `at_ns` (monotonic)
    pub fn arm(&'static self, at_ns: u64) {
        let mut s = self.st.lock();
        if *s <= at_ns && self.timer.pending() {
            return;
        }
        *s = at_ns;
        self.timer.set_owner(core::ptr::from_ref::<Alarm>(self));
        let _ = Pin::static_ref(&self.timer).mod_timer_ns(at_ns);
    }

    /// The timer ran (call first thing in the callback)
    pub fn fired(&self) {
        *self.st.lock() = u64::MAX;
    }
}

/// An `Alarm`'s timer expired: its callback (the alarm is static)
fn alarm_fire(t: *const TimerList) {
    // SAFETY: `t` is the static `Alarm::timer`, and its owner pointer was
    // set by `arm` to the static `Alarm` owning `t`.
    let a = unsafe { &*(*t).owner::<Alarm>() };
    (a.cb)(0);
}

/// The base `p` names (null: none)
///
/// # Invariants
/// `base` fields hold null or the address of a static per-CPU base: only
/// `home` stores one, from `base_of`.
fn base_ref(p: *mut TimerBase) -> Option<&'static TimerBase> {
    // SAFETY: null or a static base (above)
    unsafe { p.as_ref() }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::sync::atomic::AtomicBool;

    fn noop(_: *const TimerList) {}

    /// A HARD callback that runs in another CPU's tick is waited for,
    /// whatever task that tick interrupted: every CPU's idle task has
    /// tid 0, the caller's here
    #[test]
    fn hard_del_sync_waits_for_another_cpus_callback() {
        init_cpu(0);
        let t = core::pin::pin!(TimerList::new(noop, TIMER_HARD));
        t.as_ref().mod_timer(u64::MAX / 2);
        let base = base_of(0, TIMER_HARD);
        let me = core::ptr::from_ref::<TimerList>(&t).addr();
        {
            let mut w = base.wheel.lock();
            w.running = me;
            w.runner = Runner::Tick(7);
        }
        let done = AtomicBool::new(false);
        std::thread::scope(|s| {
            s.spawn(|| {
                std::thread::sleep(std::time::Duration::from_millis(50));
                done.store(true, Ordering::Release);
                base.wheel.lock().running = 0;
            });
            assert!(t.del_timer_sync(), "the pending timer is detached");
            assert!(
                done.load(Ordering::Acquire),
                "returned while the callback ran"
            );
        });
    }

    #[test]
    fn runner_is_a_cpu_or_a_task() {
        assert!(Runner::Tick(1).is_caller(1, 0));
        assert!(!Runner::Tick(1).is_caller(0, 0));
        assert!(Runner::Task(9).is_caller(3, 9));
        assert!(!Runner::Task(9).is_caller(3, 0));
    }

    #[test]
    fn owner_pointer_roundtrip() {
        let t = TimerList::new(noop, 0);
        assert!(t.owner::<u64>().is_null());
        let val = 0xdead_beef_u64;
        t.set_owner(&raw const val);
        assert_eq!(t.owner::<u64>(), &raw const val);
        // SAFETY: `val` is live on this stack frame.
        assert_eq!(unsafe { *t.owner::<u64>() }, 0xdead_beef_u64);
    }

    /// Regression test for ktimers RT livelock: when `due(now)` has already
    /// advanced `clk` to `now + 1`, a past/now timer inserted into slot
    /// `clk % WHEEL` must not make `any_due(now)` return true while `due(now)`
    /// returns None.
    #[test]
    fn any_due_matches_due_when_now_before_clk() {
        let base = Box::leak(Box::new(TimerBase::new()));
        {
            let mut w = base.wheel.lock();
            w.slots = Some(box_nofail([const { List::new() }; WHEEL]));
            w.clk = 10;
        }
        let t = core::pin::pin!(TimerList::new(noop, 0));
        t.base.store(
            core::ptr::from_ref::<TimerBase>(base).cast_mut(),
            Ordering::Release,
        );
        {
            let mut w = base.wheel.lock();
            assert!(w.pop_due(10).is_none());
            assert_eq!(w.clk, 11);
            // Timer armed for jiffy 10 while clk is already 11
            w.insert(&t, 10, 0);
            assert!(
                w.pop_due(10).is_none(),
                "pop_due(10) must not advance when now < clk"
            );
            assert!(
                !w.any_due(10),
                "any_due(10) must agree with due(10) when now < clk"
            );
            assert!(w.any_due(11), "any_due(11) must report the timer at clk=11");
            assert!(w.detach(&t));
        }
    }

    #[test]
    fn forward_edge_cases() {
        assert_eq!(forward(100, 0, 200), (1, None));
        assert_eq!(forward(0, 1, u64::MAX), (u64::MAX, None));
        assert_eq!(forward(100, 10, 105), (1, Some(110)));
        assert_eq!(forward(100, 10, 125), (3, Some(130)));
    }
}
