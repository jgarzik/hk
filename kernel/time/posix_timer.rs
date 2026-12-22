//! POSIX interval timer implementation
//!
//! Provides POSIX timer APIs compatible with Linux timer_create/timer_settime/etc.
//!
//! ## Architecture
//!
//! ```text
//! User Process
//!     |
//!     v
//! timer_create(clockid, sigevent, &timer_id) -> Allocates per-process timer
//!     |
//!     v
//! timer_settime(timer_id, ...) -> Arms timer via time/timer.rs
//!     |
//!     v
//! Timer expires -> Callback sends signal (or no-op for SIGEV_NONE)
//! ```
//!
//! ## Key Features
//!
//! - Per-process timer IDs (0, 1, 2, ...)
//! - Signal notification (SIGEV_SIGNAL, SIGEV_NONE)
//! - Overrun counting for missed expirations
//! - One-shot and periodic timers

use crate::util::error::KernelError;
use crate::util::kalloc::try_arc;
use crate::util::pod::FromBytes;
use crate::util::rbtree::{RbTree, RbTreeNode, RbTreeNodeReservation};
use alloc::sync::Arc;
use core::pin::Pin;

use crate::signal::{PidType, SIGALRM, SigQueue, Signal};
use crate::sync::IrqSpinlock;
use crate::sync::Spinlock;
use crate::task::{Task, Tid};
use crate::time::hrtimer::{HrClock, HrTimer};
use crate::time::time_syscall::CLOCK_REALTIME;
use crate::time::timerfd::ITimerSpec;
use alloc::boxed::Box;

/// POSIX timer notification types (matches Linux)
pub mod sigev_notify {
    /// Notify via signal (default)
    pub const SIGEV_SIGNAL: i32 = 0;
    /// No notification
    pub const SIGEV_NONE: i32 = 1;
    /// Notify via thread (not supported)
    pub const SIGEV_THREAD: i32 = 2;
    /// Signal specific thread
    pub const SIGEV_THREAD_ID: i32 = 4;
}

/// timer_settime flags
pub mod timer_flags {
    /// Use absolute time
    pub const TIMER_ABSTIME: i32 = 1;
}

/// struct sigevent (Linux ABI compatible)
///
/// Note: Linux sigevent is 64 bytes with padding. We use the minimal
/// fields needed for timer notification.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct SigEvent {
    /// Data passed with notification (union sigval: an int or a
    /// pointer, its 8 bytes)
    pub sigev_value: u64,
    /// Signal number (for SIGEV_SIGNAL)
    pub sigev_signo: i32,
    /// Notification method (SIGEV_SIGNAL, SIGEV_NONE, etc.)
    pub sigev_notify: i32,
    /// Thread ID for SIGEV_THREAD_ID (union with sigev_notify_function/attributes)
    pub sigev_notify_thread_id: i32,
    /// Padding to match Linux sigevent size (64 bytes)
    pub _pad: [i32; 11],
}
crate::pod!(SigEvent {
    sigev_value,
    sigev_signo,
    sigev_notify,
    sigev_notify_thread_id,
    _pad
});

impl SigEvent {
    /// Its signal: None for 0 or a number no signal has (a SIGEV_NONE
    /// timer's, unchecked by timer_create)
    pub fn signal(&self) -> Option<Signal> {
        Signal::from_int(self.sigev_signo)
    }
}

impl Default for SigEvent {
    fn default() -> Self {
        Self {
            sigev_signo: i32::from(SIGALRM),
            sigev_notify: sigev_notify::SIGEV_SIGNAL,
            ..FromBytes::zeroed()
        }
    }
}

/// timer_t type (opaque timer ID)
pub type TimerT = i32;

/// Internal POSIX timer state
struct PosixTimerInner {
    /// Next expiration time (absolute ns on `clock`, 0 if disarmed)
    expires_ns: u64,
    /// The clock `expires_ns` is on: CLOCK_REALTIME only for an
    /// absolute realtime timer (Linux: relative timers run on
    /// CLOCK_MONOTONIC)
    clock: HrClock,
    /// Interval for periodic timers (0 = one-shot)
    interval_ns: u64,
    /// Periods missed while the signal waited, counted at its rearm
    /// (Linux it_overrun; -1 until the first)
    overrun: i64,
    /// What the last delivered signal's si_overrun said (Linux
    /// it_overrun_last: timer_getoverrun)
    overrun_last: i64,
    /// Expiry pending (Linux POSIX_TIMER_ARMED)
    armed: bool,
    /// An interval timer that fired and rearms when its signal is
    /// dequeued (Linux POSIX_TIMER_REQUEUE_PENDING)
    requeue: bool,
    /// Bumped by settime and delete; a queued signal from before is
    /// dropped at dequeue (Linux it_signal_seq, it_sigqueue_seq)
    signal_seq: u64,
    sigqueue_seq: u64,
    /// The signal was sent as an interval timer's (Linux it_sig_periodic)
    sig_periodic: bool,
    /// A CPU timer on a firing list (`elist`) waiting to fire (Linux
    /// it.cpu.firing): settime and delete clear it, and the firer then
    /// drops the event
    firing: bool,
    /// Its `elist` is on a firing list: it is collected again only once
    /// the firer has unlinked it (Linux never re-links a timer still on
    /// a firing list: settime waits out the firing)
    collected: bool,
    /// Timer has been deleted (`invalidate()` ran); rejects racing `settime`
    deleted: bool,
}

impl PosixTimerInner {
    fn new() -> Self {
        Self {
            expires_ns: 0,
            clock: HrClock::Monotonic,
            interval_ns: 0,
            overrun: -1,
            overrun_last: 0,
            armed: false,
            requeue: false,
            signal_seq: 0,
            sigqueue_seq: 0,
            sig_periodic: false,
            firing: false,
            collected: false,
            deleted: false,
        }
    }
}

/// POSIX timer structure
pub struct PosixTimer {
    /// An itimer (ITIMER_VIRTUAL/PROF rearm themselves and signal the
    /// process; ITIMER_REAL has its own callback)
    itimer: bool,
    /// Clock ID (CLOCK_REALTIME or CLOCK_MONOTONIC)
    clockid: i32,
    /// Whom it signals (Linux it_pid, a counted struct pid): the
    /// thread for SIGEV_THREAD_ID, else its process's leader; a struct
    /// pid, never a number, so a reaped target's reused number never
    /// gets it, and an exec that takes the leader's pid keeps it
    target: Option<Arc<crate::task::pid::Pid>>,
    /// Its signal is for the thread (SIGEV_THREAD_ID) or the process
    /// (Linux it_pid_type)
    pid_type: PidType,
    /// Its preallocated signal entry while not queued (Linux sigq,
    /// SIGQUEUE_PREALLOC): spin leaf, thread context
    sigq: Spinlock<Option<Box<SigQueue>>>,
    /// Notification settings
    sigevent: SigEvent,
    /// Inner state protected by IRQ spinlock
    inner: IrqSpinlock<PosixTimerInner>,
    /// Its expiry timer (SOFT: the callback sends a signal; data: this
    /// timer, which outlives it: dropping it waits out its callback).
    /// Unused by a CPU timer.
    timer: HrTimer,
    /// A CPU-time timer's clock (`cpu_timer`): its expiry is checked
    /// by the tick and run on the way back to user mode, not an hrtimer
    cpu: Option<crate::time::cpu_timer::CpuClock>,
    /// A clock_nanosleep's timer: its expiry wakes the sleeper on `wq`
    /// instead of signalling; never seen by timer_* syscalls
    sleeper: bool,
    wq: crate::sync::waitqueue::WaitQueue,
    /// A CPU timer's link on `cpu_timer::run`'s firing list (Linux
    /// it.cpu.elist): linked under the group's `posix_timers`, unlinked
    /// by that run alone after it drops the lock (`inner.collected`)
    elist: crate::util::list::Link,
    /// Its link on its process's `SignalStruct.ignored_timers` while its
    /// interval signal waits to be unignored (Linux ignored_list), under
    /// that process's siglock
    ignored_link: crate::util::list::Link,
    ignored_owner: crate::util::list::Owner,
    /// The references its signal entry's flush puts, dropped a grace
    /// period later (Linux posixtimer_putref -> posixtimer_free_timer:
    /// kfree_rcu)
    rcu: crate::sync::rcu::RcuPuts,
}

crate::adapter!(pub ElistAdapter, PosixTimer, elist);
crate::owned_adapter!(pub IgnoredAdapter, PosixTimer, ignored_link, ignored_owner);
crate::rcu_puts!(PosixTimer, rcu);

impl PosixTimer {
    /// An itimer, embedded in its SignalStruct (Linux signal->real_timer,
    /// signal->it[]): no target of its own (ITIMER_REAL signals the
    /// group's leader pid, `it_real_fn`; the CPU ones the process whose
    /// thread runs them); `fire`: its hrtimer's callback
    fn itimer(
        clockid: i32,
        sigevent: SigEvent,
        cpu: Option<crate::time::cpu_timer::CpuClock>,
        fire: fn(&HrTimer),
    ) -> Self {
        Self {
            itimer: true,
            clockid,
            target: None,
            pid_type: PidType::Tgid,
            sigq: Spinlock::new(None),
            sigevent,
            inner: IrqSpinlock::new(PosixTimerInner::new()),
            timer: HrTimer::new(fire, 0),
            cpu,
            sleeper: false,
            wq: crate::sync::waitqueue::WaitQueue::new(),
            elist: crate::util::list::Link::new(),
            ignored_link: crate::util::list::Link::new(),
            ignored_owner: crate::util::list::Owner::new(),
            rcu: crate::sync::rcu::RcuPuts::new(),
        }
    }

    /// A timer on CPU clock `cpu` (if any); `sleeper`: clock_nanosleep's.
    /// ENOMEM
    fn with_cpu(
        clockid: i32,
        owner_tid: Tid,
        sigevent: SigEvent,
        cpu: Option<crate::time::cpu_timer::CpuClock>,
        sleeper: bool,
    ) -> Result<Arc<Self>, KernelError> {
        Ok(Self::own_data(try_arc(Self::fresh(
            clockid, owner_tid, sigevent, cpu, sleeper,
        ))?))
    }

    /// Its state, before it is in its Arc
    fn fresh(
        clockid: i32,
        owner_tid: Tid,
        sigevent: SigEvent,
        cpu: Option<crate::time::cpu_timer::CpuClock>,
        sleeper: bool,
    ) -> Self {
        let pid_type = if sigevent.sigev_notify == sigev_notify::SIGEV_THREAD_ID {
            PidType::Pid
        } else {
            PidType::Tgid
        };
        let nr = match pid_type {
            PidType::Pid => owner_tid,
            PidType::Tgid | PidType::Pgid => crate::task::current::current_pid(),
        };
        let target = u32::try_from(nr)
            .ok()
            .and_then(|n| crate::task::pid::find_pid(&crate::ns::INIT_PID_NS, n));
        Self {
            itimer: false,
            clockid,
            target,
            pid_type,
            sigq: Spinlock::new(None),
            sigevent,
            inner: IrqSpinlock::new(PosixTimerInner::new()),
            timer: HrTimer::new(posix_timer_fire, 0),
            cpu,
            sleeper,
            wq: crate::sync::waitqueue::WaitQueue::new(),
            elist: crate::util::list::Link::new(),
            ignored_link: crate::util::list::Link::new(),
            ignored_owner: crate::util::list::Owner::new(),
            rcu: crate::sync::rcu::RcuPuts::new(),
        }
    }

    /// Point its timer at it, in its Arc
    fn own_data(timer: Arc<Self>) -> Arc<Self> {
        timer.timer.set_data(Arc::as_ptr(&timer) as usize);
        timer
    }

    /// Its timer (pinned: the timer lives in an Arc, its own or, an
    /// itimer, its SignalStruct's)
    fn timer(&self) -> Pin<&HrTimer> {
        // SAFETY: an Arc's contents never move, and every PosixTimer is
        // in one (`with_cpu`, `ITimers` in `SignalStruct::alloc`)
        unsafe { Pin::new_unchecked(&self.timer) }
    }

    /// Arm the timer
    ///
    /// # Arguments
    /// * `new_value` - New timer specification
    /// * `flags` - TIMER_ABSTIME for absolute time
    ///
    /// # Returns
    /// Previous timer value, or `EINVAL` if the timer was deleted concurrently.
    pub fn settime(&self, new_value: &ITimerSpec, flags: i32) -> Result<ITimerSpec, KernelError> {
        if let Some(c) = self.cpu {
            return self.cpu_settime(c, new_value, flags);
        }
        // Cancel any armed hrtimer under `inner.lock()`, retrying after
        // `cancel_sync()` if a callback is executing (Linux common_timer_set).
        let mut inner = loop {
            let inner = self.inner.lock();
            if inner.deleted {
                return Err(KernelError::InvalidArgument);
            }
            if self.timer.try_cancel().is_none() {
                drop(inner);
                self.timer.cancel_sync();
                continue;
            }
            break inner;
        };

        // Save old value
        let old_value = self.get_current_value_locked(&mut inner);

        // A queued signal from before is dropped; overruns start over
        // (Linux do_timer_settime, posix_timer_set_common)
        reset_signal(&mut inner);

        // Check if disarming
        if new_value.is_disarmed() {
            inner.expires_ns = 0;
            inner.interval_ns = 0;
            inner.armed = false;
            return Ok(old_value);
        }

        // Calculate expiration time
        let value_ns = new_value.value_to_ns();
        inner.interval_ns = new_value.interval_to_ns();

        let (expires_ns, clock) = if flags & timer_flags::TIMER_ABSTIME != 0 {
            // Absolute, kept on its clock: a realtime one follows
            // clock_settime. A TAI deadline is the realtime one TAI - UTC
            // earlier (as clock_nanosleep's)
            let pclock = crate::time::time_syscall::PosixClock::decode(self.clockid);
            let clock = pclock
                .and_then(|c| c.timer_base())
                .unwrap_or(HrClock::Monotonic);
            let value_ns = if pclock == Some(crate::time::time_syscall::PosixClock::Tai) {
                (i128::from(value_ns) - crate::time::time_syscall::tai_offset_ns()).max(0) as u64
            } else {
                value_ns
            };
            (value_ns, clock)
        } else {
            // Relative time (saturates: a huge value never fires)
            let now = crate::time::monotonic_ns();
            (
                crate::time::deadline_after(now, value_ns),
                HrClock::Monotonic,
            )
        };

        inner.expires_ns = expires_ns;
        inner.clock = clock;
        inner.armed = true;
        self.timer().start(expires_ns, clock);

        Ok(old_value)
    }

    /// Get current timer value
    pub fn gettime(&self) -> ITimerSpec {
        if let Some(c) = self.cpu {
            let now = crate::time::cpu_timer::sample_now(c, crate::task::current::current_pid());
            let mut inner = self.inner.lock();
            return cpu_value(&mut inner, now.unwrap_or(0));
        }
        let mut inner = self.inner.lock();
        self.get_current_value_locked(&mut inner)
    }

    /// settime of a CPU-time timer: its expiry in that clock's ns
    /// (relative values from the clock's value now), then the cache the
    /// tick checks (Linux posix_cpu_timer_set)
    fn cpu_settime(
        &self,
        c: crate::time::cpu_timer::CpuClock,
        new_value: &ITimerSpec,
        flags: i32,
    ) -> Result<ITimerSpec, KernelError> {
        // The clock's value, before `inner` (it may take TASKLIST)
        let now =
            crate::time::cpu_timer::sample_now(c, crate::task::current::current_pid()).unwrap_or(0);
        let mut inner = self.inner.lock();
        if inner.deleted {
            return Err(KernelError::InvalidArgument);
        }
        let old_value = cpu_value(&mut inner, now);
        reset_signal(&mut inner);
        // A firing under way generates no event (Linux
        // posix_cpu_timer_set clears it.cpu.firing)
        inner.firing = false;
        if new_value.is_disarmed() {
            inner.expires_ns = 0;
            inner.interval_ns = 0;
            inner.armed = false;
            return Ok(old_value);
        }
        let value_ns = new_value.value_to_ns();
        inner.interval_ns = new_value.interval_to_ns();
        let at = if flags & timer_flags::TIMER_ABSTIME != 0 {
            value_ns
        } else {
            crate::time::deadline_after(now, value_ns)
        };
        inner.expires_ns = at;
        inner.armed = true;
        drop(inner);
        crate::time::cpu_timer::arm(c, at);
        Ok(old_value)
    }

    /// A CPU-time timer's clock
    pub fn cpu_clock(&self) -> Option<crate::time::cpu_timer::CpuClock> {
        self.cpu
    }

    /// Armed
    pub fn armed(&self) -> bool {
        self.inner.lock().armed
    }

    /// When the armed CPU timer next expires (its clock's ns)
    pub fn cpu_expiry(&self) -> Option<u64> {
        let i = self.inner.lock();
        i.armed.then_some(i.expires_ns)
    }

    /// The CPU timer at clock value `now`: if due, what it does (Linux
    /// cpu_timer_fire). A timer_create timer's signal is queued and an
    /// interval one rearmed when it is dequeued; an itimer
    /// (ITIMER_VIRTUAL/PROF) rearms a whole number of periods on at once
    /// and signals its process (Linux check_cpu_itimer).
    /// A timer still on a firing list is left as it is (checked again
    /// at a later pass); one put on the caller's firing list is marked
    /// `collected` and `firing` (Linux collect_timerqueue), under the
    /// group's `posix_timers`.
    pub fn cpu_expire(&self, now: u64) -> Option<crate::time::cpu_timer::Expired> {
        use crate::time::cpu_timer::Expired;
        let mut i = self.inner.lock();
        if !i.armed || now < i.expires_ns || i.collected {
            return None;
        }
        let itimer = self.itimer;
        match (now - i.expires_ns).checked_div(i.interval_ns) {
            Some(late) if itimer => {
                i.expires_ns = i
                    .expires_ns
                    .saturating_add((late + 1).saturating_mul(i.interval_ns));
            }
            interval => {
                i.armed = false;
                i.requeue = interval.is_some();
            }
        }
        if itimer {
            drop(i);
            return self
                .signals()
                .then(|| self.sigevent.signal())
                .flatten()
                .map(Expired::Signal);
        }
        if !self.sleeper && !self.signals() {
            return None;
        }
        i.firing = true;
        i.collected = true;
        Some(Expired::Collect)
    }

    /// Off its firing list (the caller unlinked it): fire unless a
    /// settime or delete came meanwhile (Linux handle_posix_cpu_timers:
    /// cpu_timer_fire if it.cpu.firing). No lock held.
    pub fn cpu_fire(&self) {
        let fire = {
            let mut i = self.inner.lock();
            i.collected = false;
            core::mem::take(&mut i.firing)
        };
        if !fire {
            return;
        }
        if self.sleeper {
            self.wake_sleeper();
        } else {
            self.queue_signal();
        }
    }

    /// Its target is a thread of the caller's process (Linux
    /// good_sigevent: pid_task, same_thread_group, under RCU)
    fn target_in_group(&self) -> bool {
        let g = crate::sync::rcu::read_lock();
        self.target
            .as_ref()
            .and_then(|p| p.task(&g))
            .is_some_and(|t| t.pid == crate::task::current::current_pid())
    }

    /// Its expiry sends a signal
    fn signals(&self) -> bool {
        let n = self.sigevent.sigev_notify;
        n != sigev_notify::SIGEV_NONE && !self.sleeper
    }

    /// Queue its signal entry (Linux posix_timer_queue_signal ->
    /// posixtimer_send_sigqueue): nothing while it is still queued; an
    /// ignored interval timer's waits to be unignored. No lock held.
    fn queue_signal(&self) {
        let Some(q) = self.sigq.lock().take() else {
            return;
        };
        {
            let mut i = self.inner.lock();
            i.sigqueue_seq = i.signal_seq;
            i.sig_periodic = i.requeue;
        }
        self.send_sigq(q);
    }

    /// Send its entry `q` as stamped when it was first queued (Linux
    /// posixtimer_send_sigqueue): ignored, it goes back to the timer
    /// under the receiver's siglock, an interval timer's listed to be
    /// unignored ([`sig_ignore`])
    fn send_sigq(&self, q: Box<SigQueue>) {
        let Some(target) = &self.target else {
            *self.sigq.lock() = Some(q);
            return;
        };
        if let Err(q) = crate::signal::send_timer_sigqueue(target, self.pid_type, q) {
            *self.sigq.lock() = Some(q);
        }
    }

    /// Its signal was dequeued, the info in `info` (Linux
    /// __posixtimer_deliver_signal): false if settime or delete came
    /// since it was queued; an interval timer rearms here, its missed
    /// periods into si_overrun
    fn deliver_locked(&self, info: &mut crate::signal::SigInfo) -> bool {
        // A CPU clock is read before `inner` (its sample takes TASKLIST
        // and a run-queue lock: LOCKING.md, CPU-time timers)
        let cpu_now = self
            .cpu
            .map(|c| crate::time::cpu_timer::sample_now(c, crate::task::current::current_pid()));
        let (rearm, value) = {
            let mut i = self.inner.lock();
            if i.signal_seq != i.sigqueue_seq {
                return false;
            }
            if i.interval_ns == 0 || !i.requeue {
                return true;
            }
            let now = match cpu_now {
                Some(s) => s.unwrap_or(i.expires_ns),
                None => i.clock.now(),
            };
            let (missed, next) = forward_now(i.expires_ns, i.interval_ns, now);
            i.overrun = i.overrun.saturating_add(missed as i64);
            i.overrun_last = i.overrun;
            i.overrun = -1;
            i.signal_seq += 1;
            i.requeue = false;
            if let Some(n) = next {
                i.expires_ns = n;
                i.armed = true;
                if self.cpu.is_none() {
                    self.timer().start(n, i.clock);
                }
            }
            (
                next.filter(|_| self.cpu.is_some()),
                overrun_int(i.overrun_last),
            )
        };
        if let (Some(at), Some(c)) = (rearm, self.cpu) {
            crate::time::cpu_timer::arm(c, at);
        }
        let mut f = info.fields();
        if let crate::signal::SigFields::Timer { overrun, .. } = &mut f {
            *overrun = value;
        }
        *info = info.with_fields(f);
        true
    }

    /// clock_nanosleep's timer expired: wake its sleeper
    fn wake_sleeper(&self) {
        self.wq.wake_all();
    }

    /// Get current value while holding the lock: an interval timer
    /// waiting for its signal's dequeue, or a SIGEV_NONE one, is moved
    /// forward past now, its periods counted (Linux common_timer_get)
    fn get_current_value_locked(&self, inner: &mut PosixTimerInner) -> ITimerSpec {
        let now = inner.clock.now();
        forward_waiting(inner, now);
        if !inner.armed && !inner.requeue {
            return ITimerSpec::default();
        }
        let remaining = inner.expires_ns.saturating_sub(now).max(1);
        ITimerSpec::from_ns(remaining, inner.interval_ns)
    }

    /// The last delivered signal's overrun count (Linux
    /// timer_getoverrun: it_overrun_last)
    pub fn getoverrun(&self) -> i32 {
        overrun_int(self.inner.lock().overrun_last)
    }

    /// The hrtimer expired: false if it was disarmed meanwhile; an
    /// interval timer rearms when its signal is dequeued
    fn expire(&self) -> bool {
        let mut inner = self.inner.lock();
        if !inner.armed {
            return false;
        }
        inner.armed = false;
        inner.requeue = inner.interval_ns != 0;
        true
    }

    /// Called when timer expires (from timer callback): its signal is
    /// queued; an interval timer is rearmed when that is dequeued
    /// (Linux posix_timer_fn)
    fn on_expire(&self) {
        if self.expire() && self.signals() {
            self.queue_signal();
        }
    }

    /// Delete the timer by a thread of its process (Linux
    /// posix_timer_delete: timer_delete, exec, the process's last exit;
    /// cancel, waiting out its callback; thread context): it leaves the
    /// ignored list under that thread's siglock (Linux
    /// posix_timer_cleanup_ignored under current->sighand->siglock); a
    /// queued signal of it is dropped at dequeue
    fn delete(&self) {
        self.invalidate();
        crate::signal::cleanup_ignored(self);
        self.stop();
    }

    /// No signal of it is delivered or rearms it from now (Linux
    /// it_signal_seq++ and the it_signal invalidation)
    fn invalidate(&self) {
        let mut i = self.inner.lock();
        i.deleted = true;
        i.armed = false;
        i.requeue = false;
        i.firing = false;
        i.signal_seq += 1;
    }

    /// Cancel its hrtimer, waiting out a running callback, and wake a
    /// clock_nanosleep sleeper (Linux timer_del)
    fn stop(&self) {
        self.timer.cancel_sync();
        self.wq.wake_all();
    }
}

/// A settime: a queued signal from before is dropped, overruns start
/// over (Linux it_signal_seq++, posix_timer_set_common)
fn reset_signal(i: &mut PosixTimerInner) {
    i.signal_seq += 1;
    i.requeue = false;
    i.overrun = -1;
    i.overrun_last = 0;
}

/// An interval timer not armed (waiting for its signal's dequeue, or
/// SIGEV_NONE) moved past `now`, its periods counted (Linux
/// common_timer_get: timer_forward)
fn forward_waiting(i: &mut PosixTimerInner, now: u64) {
    if i.interval_ns == 0 || i.armed || !i.requeue || i.expires_ns > now {
        return;
    }
    let (missed, next) = crate::time::timer::forward(i.expires_ns, i.interval_ns, now);
    i.overrun = i.overrun.saturating_add(missed as i64);
    if let Some(n) = next {
        i.expires_ns = n;
    }
}

/// `expires` moved whole `interval`s past `now`, and how many (Linux
/// hrtimer_forward: none if it is still ahead)
fn forward_now(expires: u64, interval: u64, now: u64) -> (u64, Option<u64>) {
    if expires > now {
        return (0, Some(expires));
    }
    crate::time::timer::forward(expires, interval, now)
}

/// si_overrun and timer_getoverrun are int: clamped (Linux
/// timer_overrun_to_int)
fn overrun_int(v: i64) -> i32 {
    i32::try_from(v.max(0)).unwrap_or(i32::MAX)
}

/// Timer `q`'s signal was dequeued (Linux posixtimer_deliver_signal):
/// its info, or None if the timer no longer wants it delivered (deleted,
/// or set again since); the entry goes back to a live timer
pub fn deliver(q: Box<SigQueue>) -> Option<crate::signal::SigInfo> {
    let t = q.timer()?.upgrade()?;
    let mut info = *q.info();
    // Return the preallocated SigQueue before deliver_locked() re-arms
    // the periodic timer so a fast next expiry never sees t.sigq == None.
    *t.sigq.lock() = Some(q);
    let ok = t.deliver_locked(&mut info);
    ok.then_some(info)
}

/// Timer `q`'s entry was flushed or not queued (Linux __sigqueue_free
/// of a SIGQUEUE_PREALLOC entry, sigqueue_free_ignored): back to its
/// timer; an interval timer's signal discarded as ignored waits to be
/// unignored (Linux posixtimer_sig_ignore). Any context but hardirq,
/// spin locks held or not (kill_fasync drops what its F_SETSIG stop
/// signal or SIGCONT flushes under its own): the timer reference taken
/// here is put a grace period later (Linux posixtimer_putref ->
/// posixtimer_free_timer: kfree_rcu), so a timer deleted meanwhile is
/// never torn down here. That drop, in `rcuc/N`, finds the timer
/// deleted (the registry's reference goes after `delete`), its hrtimer
/// idle.
pub fn reclaim(q: Box<SigQueue>) {
    let Some(t) = q.timer().and_then(alloc::sync::Weak::upgrade) else {
        return;
    };
    *t.sigq.lock() = Some(q);
    crate::sync::rcu::put_rcu(t);
}

/// Timer entry `q` was not queued, its signal ignored, or was flushed,
/// under the siglock `g` of process `group`'s table (Linux
/// posixtimer_sig_ignore, from posixtimer_send_sigqueue and
/// sigqueue_free_ignored): back to its timer; a live interval timer's
/// is listed on `group.ignored_timers` to be queued again when the
/// action stops ignoring it, any other timer comes off that list (an
/// interval timer set to one shot since). The timer's own lock is a
/// leaf under the siglock (no path takes the siglock under it: its
/// signal is sent after it is dropped); a timer reference dropped here
/// goes a grace period late (`put_rcu`): a deleted timer is never torn
/// down under the siglock.
pub fn sig_ignore(
    g: &crate::signal::SigGuard<'_>,
    group: &crate::signal::SignalStruct,
    q: Box<SigQueue>,
) {
    let Some(t) = q.timer().and_then(alloc::sync::Weak::upgrade) else {
        return;
    };
    let wait = {
        let i = t.inner.lock();
        i.sig_periodic && i.signal_seq == i.sigqueue_seq
    };
    *t.sigq.lock() = Some(q);
    let mut l = group.ignored_timers(g);
    if wait {
        if !l.contains(&t) {
            l.push_back(t);
            return;
        }
    } else if let Some(r) = l.remove(&t) {
        crate::sync::rcu::put_rcu(r);
    }
    drop(l);
    crate::sync::rcu::put_rcu(t);
}

/// The timer entries among `gone`, just flushed under siglock `g` from
/// `group`'s sets, go back to their timers ([`sig_ignore`]; Linux
/// flush_sigqueue_mask: sigqueue_free_ignored)
pub fn flush_ignored(
    g: &crate::signal::SigGuard<'_>,
    group: &crate::signal::SignalStruct,
    gone: &mut crate::signal::SigPending,
) {
    gone.drain_timers(|q| sig_ignore(g, group, q));
}

/// `sig`'s action no longer ignores it: `group`'s interval timers whose
/// signal it ignored queue it now, under its siglock `g` (Linux
/// posixtimer_sig_unignore: the rearm is left to the dequeue). A timer
/// whose target cannot take it keeps its entry.
pub fn sig_unignore(
    g: &crate::signal::SigGuard<'_>,
    group: &crate::signal::SignalStruct,
    sig: Signal,
) {
    loop {
        let found = group
            .ignored_timers(g)
            .remove_first(|t| t.sigevent.signal() == Some(sig));
        let Some(t) = found else {
            return;
        };
        let q = t.sigq.lock().take();
        if let (Some(q), Some(pid)) = (q, t.target.as_ref())
            && let Err(q) = crate::signal::queue_timer_locked(g, pid, t.pid_type, q)
        {
            *t.sigq.lock() = Some(q);
        }
        crate::sync::rcu::put_rcu(t);
    }
}

/// A SIGALRM of the current process was dequeued: an interval
/// ITIMER_REAL that is not running rearms a whole number of periods
/// on (Linux posixtimer_rearm_itimer)
pub fn rearm_itimer_real() {
    let Some(sig) = crate::signal::get_task_signal_struct(&current()) else {
        return;
    };
    let t = &sig.itimers.real;
    let mut i = t.inner.lock();
    if i.interval_ns == 0 || i.armed {
        return;
    }
    let now = i.clock.now();
    let (_, next) = forward_now(i.expires_ns, i.interval_ns, now);
    i.requeue = false;
    if let Some(n) = next {
        i.expires_ns = n;
        i.armed = true;
        t.timer().start(n, i.clock);
    }
}

/// A CPU timer's remaining time and interval at clock value `now`
fn cpu_value(inner: &mut PosixTimerInner, now: u64) -> ITimerSpec {
    forward_waiting(inner, now);
    if !inner.armed && !inner.requeue {
        return ITimerSpec::default();
    }
    // A due timer not yet run reads as 1 ns left (Linux: never 0)
    ITimerSpec::from_ns(
        inner.expires_ns.saturating_sub(now).max(1),
        inner.interval_ns,
    )
}

/// A POSIX timer expired (`ktimers/N`)
fn posix_timer_fire(t: &HrTimer) {
    // SAFETY: `data` is the PosixTimer owning `t` (see `PosixTimer::timer`)
    unsafe { &*(t.data() as *const PosixTimer) }.on_expire();
}

/// A registry node, allocated before the registry lock is taken
type TimerNode = RbTreeNodeReservation<TimerT, Option<Arc<PosixTimer>>>;
/// A node taken out under the lock, freed after it
type TimerOut = RbTreeNode<TimerT, Option<Arc<PosixTimer>>>;

/// Per-process POSIX timer registry (Linux signal->posix_timers and the
/// posix_timers_hashtable entries of the process). A timer_create's
/// id is held by a placeholder (None) until the timer is complete
/// (Linux posix_timer_add hashes the timer with it_signal marked
/// invalid): lookups skip it.
pub struct PosixTimerRegistry {
    /// timer id -> timer; nodes come in reserved and go out to be freed
    /// after the lock, so nothing allocates or frees under it
    timers: RbTree<TimerT, Option<Arc<PosixTimer>>>,
    /// Next timer ID to allocate
    next_id: TimerT,
}

impl PosixTimerRegistry {
    /// Create a new empty registry
    pub const fn new() -> Self {
        Self {
            timers: RbTree::new(),
            next_id: 0,
        }
    }

    /// A free timer id, or None (EAGAIN) (Linux posix_timer_add)
    fn alloc_id(&mut self) -> Option<TimerT> {
        let timers = &self.timers;
        next_free(&mut self.next_id, |id| timers.get(&id).is_some())
    }

    /// Take an id for a timer being made, held by a placeholder in
    /// `node` (Linux posix_timer_add); the node back if every id is
    /// taken (EAGAIN)
    fn reserve(&mut self, node: TimerNode) -> Result<TimerT, TimerNode> {
        let Some(id) = self.alloc_id() else {
            return Err(node);
        };
        self.timers.insert(node.into_node(id, None));
        Ok(id)
    }

    /// The timer reserved as `id` is complete: visible from now on
    /// (Linux do_timer_create's it_signal store); the timer back if its
    /// placeholder is gone (an exec or the group's exit took it)
    fn publish(&mut self, id: TimerT, t: Arc<PosixTimer>) -> Result<(), Arc<PosixTimer>> {
        match self.timers.get_mut(&id) {
            Some(slot @ None) => {
                *slot = Some(t);
                Ok(())
            }
            _ => Err(t),
        }
    }

    /// The timer reserved as `id` failed: its placeholder out
    fn unreserve(&mut self, id: TimerT) -> Option<TimerOut> {
        if !matches!(self.timers.get(&id), Some(None)) {
            return None;
        }
        self.timers.remove_node(&id)
    }

    /// Add complete timer `t` in `node` under a new id (one hold);
    /// `node` back if every id is taken
    fn insert(&mut self, node: TimerNode, t: Arc<PosixTimer>) -> Result<TimerT, TimerNode> {
        let Some(id) = self.alloc_id() else {
            return Err(node);
        };
        self.timers.insert(node.into_node(id, Some(t)));
        Ok(id)
    }

    /// Get a timer by ID (none while it is being made)
    fn get(&self, timer_id: TimerT) -> Option<Arc<PosixTimer>> {
        self.timers.get(&timer_id)?.clone()
    }

    /// Take out timer `timer_id` if `f` accepts it (not one being made);
    /// its node is freed after the lock
    fn remove(&mut self, timer_id: TimerT, f: impl Fn(&PosixTimer) -> bool) -> Option<TimerOut> {
        let t = self.timers.get(&timer_id).and_then(Option::as_deref);
        if !t.is_some_and(f) {
            return None;
        }
        self.timers.remove_node(&timer_id)
    }

    /// Every complete timer, borrowed under the registry lock (cpu_timer's
    /// expiry pass)
    pub fn iter(&self) -> impl Iterator<Item = &Arc<PosixTimer>> {
        self.timers.iter().filter_map(|(_, t)| t.as_ref())
    }

    /// All its timers taken out (the tree freed after the lock)
    fn take(&mut self) -> RbTree<TimerT, Option<Arc<PosixTimer>>> {
        core::mem::replace(&mut self.timers, RbTree::new())
    }
}

/// The timer a removed node held (freeing the node: no lock held)
fn node_timer(n: TimerOut) -> Option<Arc<PosixTimer>> {
    n.into_key_value().1
}

/// Delete every timer of `tree` (no lock held), then free it
fn delete_all(tree: RbTree<TimerT, Option<Arc<PosixTimer>>>) {
    for t in tree.iter().filter_map(|(_, t)| t.as_ref()) {
        t.delete();
    }
}

/// The next id from counter `next` that is not `taken`, clamped to
/// 0..=INT_MAX; None once every id was
/// tried (Linux posix_timer_add: next_posix_timer_id & INT_MAX, skipping
/// hashed ids)
fn next_free(next: &mut TimerT, taken: impl Fn(TimerT) -> bool) -> Option<TimerT> {
    for _ in 0..=TimerT::MAX as u32 {
        let id = *next & TimerT::MAX;
        *next = next.wrapping_add(1);
        if !taken(id) {
            return Some(id);
        }
    }
    None
}

/// Its SignalStruct is going, no thread or reference left to reach it
/// (`sig`, borrowed exclusively): timers its last exit did not delete
/// (two last threads raced) stop without a siglock, ITIMER_REAL's
/// callback is waited out, then the interval timers still on its
/// ignored list are put (Linux exit_itimers: posix_timer_delete, then
/// the ignored list's mop-up with posix_timer_cleanup_ignored)
pub fn drop_timers(sig: &mut crate::signal::SignalStruct) {
    let timers = sig.posix_timers.get_mut().take();
    for t in timers.iter().filter_map(|(_, t)| t.as_ref()) {
        t.invalidate();
        t.stop();
    }
    sig.itimers.real.timer.cancel_sync();
    let l = sig.ignored_timers_mut();
    while let Some(t) = l.pop_front() {
        crate::sync::rcu::put_rcu(t);
    }
}

// =============================================================================
// Per-process POSIX timer storage (Linux signal->posix_timers)
// =============================================================================

/// The timers of task `t`'s thread group (its SignalStruct's)
fn with_timers<R>(t: &Task, f: impl FnOnce(&mut PosixTimerRegistry) -> R) -> Option<R> {
    let sig = crate::signal::get_task_signal_struct(t)?;
    let r = f(&mut sig.posix_timers.lock());
    Some(r)
}

/// Create a new POSIX timer for task `me` on `clockid` with `sigevent`
/// (None: the default) and store its id at `timerid` (Linux
/// do_timer_create): its id is taken with a placeholder under the
/// registry lock, the timer made and the id copied out with no lock
/// held, then the timer made visible, or the placeholder removed on an
/// error (the id is never visible as a timer that does not exist)
pub fn create_posix_timer(
    me: &Task,
    clockid: i32,
    sigevent: Option<SigEvent>,
    timerid: UserPtr<TimerT>,
) -> Result<(), KernelError> {
    // Realtime, monotonic, boottime and TAI; the alarm clocks need
    // CAP_WAKE_ALARM (EPERM); CPU clocks of the caller's own process or
    // its threads (Linux also takes other processes': BUGS.md)
    use crate::time::time_syscall::{
        CLOCK_BOOTTIME, CLOCK_BOOTTIME_ALARM, CLOCK_MONOTONIC, CLOCK_REALTIME_ALARM, CLOCK_TAI,
    };
    let mut cpu = None;
    match clockid {
        CLOCK_REALTIME | CLOCK_MONOTONIC | CLOCK_BOOTTIME | CLOCK_TAI => {}
        CLOCK_REALTIME_ALARM | CLOCK_BOOTTIME_ALARM => {
            if !crate::task::capable(crate::task::CAP_WAKE_ALARM) {
                return Err(KernelError::NotPermitted);
            }
        }
        _ => cpu = Some(own_cpu_clock(clockid).ok_or(KernelError::InvalidArgument)?),
    }

    // Linux good_sigevent: SIGEV_THREAD_ID names a thread of the
    // caller's group; a signalling timer a valid signal (SIGEV_THREAD
    // signals like SIGEV_SIGNAL: glibc runs its threads itself)
    use sigev_notify::{SIGEV_NONE, SIGEV_SIGNAL, SIGEV_THREAD, SIGEV_THREAD_ID};
    let mut sev = sigevent.unwrap_or(SigEvent {
        sigev_signo: i32::from(SIGALRM),
        ..SigEvent::default()
    });
    let default_value = sigevent.is_none();
    match sev.sigev_notify {
        // Checked on its struct pid once the timer holds it
        SIGEV_THREAD_ID => {}
        SIGEV_SIGNAL | SIGEV_THREAD => sev.sigev_notify = SIGEV_SIGNAL,
        SIGEV_NONE => {}
        _ => return Err(KernelError::InvalidArgument),
    }
    // A signalling timer's signal, parsed once (not 0, not past NSIG)
    let sig = (sev.sigev_notify != SIGEV_NONE)
        .then(|| sev.signal().ok_or(KernelError::InvalidArgument))
        .transpose()?;
    let owner = match sev.sigev_notify {
        // The caller's number (Linux good_sigevent: find_task_by_vpid);
        // one it does not see names no task (0), so EINVAL below
        SIGEV_THREAD_ID => {
            crate::task::pid::from_vnr(sev.sigev_notify_thread_id as Tid).unwrap_or(0)
        }
        _ => me.tid(),
    };

    // The id with its placeholder (the node allocated first: Linux
    // alloc_posix_timer's EAGAIN), then the timer and its signal entry
    // outside the registry lock (Linux posixtimer_init_sigqueue: EAGAIN
    // past RLIMIT_SIGPENDING) and the id copied out, then the timer in
    // its place
    let node = TimerNode::new().map_err(|_| KernelError::WouldBlock)?;
    // A node back (no id free) is freed here, after the lock
    let Some(Ok(id)) = with_timers(me, |reg| reg.reserve(node)) else {
        return Err(KernelError::WouldBlock);
    };
    if default_value {
        // Linux: sival_int = the timer id
        sev.sigev_value = u64::from(id as u32);
    }
    let made = make_timer(id, clockid, owner, sev, cpu, sig).and_then(|t| {
        timerid.write(&id)?;
        Ok(t)
    });
    match made {
        Ok(t) => {
            // An exec or the group's exit took the placeholder: as if
            // deleted at once
            if let Some(Err(t)) = with_timers(me, |reg| reg.publish(id, t)) {
                t.delete();
            }
            Ok(())
        }
        Err(e) => {
            let _gone = with_timers(me, |reg| reg.unreserve(id));
            Err(e)
        }
    }
}

/// The timer for id `id` and its signal entry if it signals `sig`
fn make_timer(
    id: TimerT,
    clockid: i32,
    owner: Tid,
    sev: SigEvent,
    cpu: Option<crate::time::cpu_timer::CpuClock>,
    sig: Option<Signal>,
) -> Result<Arc<PosixTimer>, KernelError> {
    let t = PosixTimer::with_cpu(clockid, owner, sev, cpu, false)
        .map_err(|_| KernelError::WouldBlock)?;
    if sev.sigev_notify == sigev_notify::SIGEV_THREAD_ID && !t.target_in_group() {
        return Err(KernelError::InvalidArgument);
    }
    if let Some(sig) = sig {
        let fields = crate::signal::SigFields::Timer {
            tid: id,
            overrun: 0,
            value: sev.sigev_value,
        };
        let info = crate::signal::SigInfo::new(sig, crate::signal::si_code::SI_TIMER, fields);
        let q = SigQueue::alloc_timer(sig, info, Arc::downgrade(&t));
        let q = q.ok_or(KernelError::WouldBlock)?;
        *t.sigq.lock() = Some(q);
    }
    Ok(t)
}

/// CPU clock `clockid` if it is the caller's own process or one of its
/// threads (pid 0, its own pid or tid; a thread clock any thread of its
/// group)
fn own_cpu_clock(clockid: i32) -> Option<crate::time::cpu_timer::CpuClock> {
    use crate::task::current::{current_pid, current_tid};
    let crate::time::time_syscall::PosixClock::Cpu { pid, thread, which } =
        crate::time::time_syscall::PosixClock::decode(clockid)?
    else {
        return None;
    };
    let pid = crate::time::time_syscall::clock_pid(pid)?;
    let sample = crate::time::cpu_timer::Sample::of(which);
    if thread {
        let tid = if pid == 0 { current_tid() } else { pid };
        // Under RCU (Linux pid_for_clock: find_task_by_vpid,
        // same_thread_group)
        let g = crate::sync::rcu::read_lock();
        let same = crate::task::tasklist::pid_ns_task(tid, &crate::ns::INIT_PID_NS, &g)
            .is_some_and(|t| t.pid == current_pid());
        return same.then_some(crate::time::cpu_timer::CpuClock {
            thread: Some(tid),
            sample,
        });
    }
    (pid == 0 || pid == current_pid() || pid == current_tid()).then_some(
        crate::time::cpu_timer::CpuClock {
            thread: None,
            sample,
        },
    )
}

/// clock_nanosleep on the caller's process CPU clock `clockid` (Linux
/// posix_cpu_nsleep): a hidden CPU timer wakes it; until `value_ns` of
/// that clock (TIMER_ABSTIME) or that much more. On a signal, the time
/// left is returned with the error (a relative sleep reports it).
pub fn cpu_nanosleep(clockid: i32, abs: bool, value_ns: u64) -> Result<(), (KernelErrorT, u64)> {
    use crate::task::current::current_pid;
    let Some(c) = own_cpu_clock(clockid).filter(|c| c.thread.is_none()) else {
        return Err((crate::util::error::KernelError::InvalidArgument, 0));
    };
    let me = crate::task::current::current();
    let tid = me.tid();
    let sev = SigEvent {
        sigev_notify: sigev_notify::SIGEV_NONE,
        ..SigEvent::default()
    };
    // The timer and its node before the registry lock, inserted in one
    // hold
    let node = TimerNode::new().map_err(|e| (e, 0))?;
    let t = PosixTimer::with_cpu(clockid, tid, sev, Some(c), true).map_err(|e| (e, 0))?;
    let id = match with_timers(&me, |reg| reg.insert(node, t.clone())) {
        Some(Ok(id)) => id,
        Some(Err(_node)) => return Err((KernelError::WouldBlock, 0)),
        None => return Err((KernelError::InvalidArgument, 0)),
    };
    let spec = ITimerSpec::from_ns(value_ns, 0);
    let r = if value_ns == 0 && !abs {
        Ok(())
    } else {
        let _ = t.settime(&spec, if abs { timer_flags::TIMER_ABSTIME } else { 0 });
        t.wq.wait_event_interruptible(|| !t.armed())
    };
    let left = match crate::time::cpu_timer::sample_now(c, current_pid()) {
        Some(now) => t.cpu_expiry().map_or(0, |at| at.saturating_sub(now)),
        None => 0,
    };
    let _gone = with_timers(&me, |reg| reg.remove(id, |_| true));
    t.delete();
    r.map_err(|e| (e, left))
}

type KernelErrorT = crate::util::error::KernelError;

/// Task `t`'s POSIX timer `timer_id`
pub fn get_posix_timer(t: &Task, timer_id: TimerT) -> Option<Arc<PosixTimer>> {
    with_timers(t, |reg| reg.get(timer_id)).flatten()
}

/// A timer_create timer of `t` (negative ids are internal: ITIMER_REAL)
fn user_timer(t: &Task, timer_id: TimerT) -> Option<Arc<PosixTimer>> {
    if timer_id < 0 {
        return None;
    }
    get_posix_timer(t, timer_id).filter(|t| !t.sleeper)
}

/// Delete task `t`'s POSIX timer: EINVAL if there is none
pub fn delete_posix_timer(t: &Task, timer_id: TimerT) -> Result<(), KernelError> {
    let node = with_timers(t, |reg| reg.remove(timer_id, |t| !t.sleeper)).flatten();
    let timer = node.and_then(node_timer);
    timer.ok_or(KernelError::InvalidArgument)?.delete();
    Ok(())
}

/// The thread group's last thread is exiting: its timer_create timers
/// are deleted and ITIMER_REAL stopped (Linux do_exit with group_dead:
/// hrtimer_cancel(&sig->real_timer), exit_itimers). The CPU itimers run
/// only in the group's own threads: none is left to run them.
pub fn exit_itimers(sig: &crate::signal::SignalStruct) {
    exec_timers(sig);
    sig.itimers.real.delete();
}

/// An exec deletes the process's timer_create timers; its itimers stay
/// (Linux posixtimer_exec -> exit_itimers, which leaves signal->it and
/// real_timer: ITIMER_REAL survives exec as POSIX wants). The registry
/// is taken out under its lock, the timers deleted after it
/// (cancel_sync waits out a running callback).
pub fn exec_timers(sig: &crate::signal::SignalStruct) {
    let timers = sig.posix_timers.lock().take();
    delete_all(timers);
}

// =============================================================================
// Syscall implementations
// =============================================================================

use crate::task::current::current;
use crate::uaccess::UserPtr;
use crate::util::error::KernelResult;

/// timer_create(clockid, sevp, timerid): `sevp` NULL is the default
/// sigevent
pub fn sys_timer_create(
    clockid: i32,
    sevp: UserPtr<SigEvent>,
    timerid: UserPtr<TimerT>,
) -> KernelResult<()> {
    let me = current();
    let sigevent = if sevp.is_null() {
        None
    } else {
        Some(sevp.read()?)
    };
    create_posix_timer(&me, clockid, sigevent, timerid)
}

/// timer_settime(timerid, flags, new_value, old_value)
pub fn sys_timer_settime(
    timerid: TimerT,
    flags: i32,
    new_value: UserPtr<ITimerSpec>,
    old_value: UserPtr<ITimerSpec>,
) -> KernelResult<()> {
    if flags & !timer_flags::TIMER_ABSTIME != 0 {
        return Err(KernelError::InvalidArgument);
    }
    let timer = user_timer(&current(), timerid).ok_or(KernelError::InvalidArgument)?;
    let new_spec = new_value.read()?;
    // Linux itimerspec64_valid: negative or unnormalized values -> EINVAL
    if !new_spec.is_valid() {
        return Err(KernelError::InvalidArgument);
    }

    // A thread CPU clock whose thread is gone: ESRCH (Linux
    // posix_cpu_timer_set finds no task, under RCU)
    if let Some(crate::time::cpu_timer::CpuClock {
        thread: Some(t), ..
    }) = timer.cpu
        && crate::task::tasklist::pid_ns_task(
            t,
            &crate::ns::INIT_PID_NS,
            &crate::sync::rcu::read_lock(),
        )
        .is_none()
    {
        return Err(KernelError::NoProcess);
    }

    let old_spec = timer.settime(&new_spec, flags)?;
    if !old_value.is_null() {
        old_value.write(&old_spec)?;
    }
    Ok(())
}

/// timer_gettime(timerid, curr_value)
pub fn sys_timer_gettime(timerid: TimerT, curr_value: UserPtr<ITimerSpec>) -> KernelResult<()> {
    let timer = user_timer(&current(), timerid).ok_or(KernelError::InvalidArgument)?;
    Ok(curr_value.write(&timer.gettime())?)
}

/// timer_getoverrun(timerid): the overrun count
pub fn sys_timer_getoverrun(timerid: TimerT) -> KernelResult<i32> {
    let timer = user_timer(&current(), timerid).ok_or(KernelError::InvalidArgument)?;
    Ok(timer.getoverrun())
}

/// timer_delete(timerid)
pub fn sys_timer_delete(timerid: TimerT) -> KernelResult<()> {
    if timerid < 0 {
        return Err(KernelError::InvalidArgument); // not a timer_create id
    }
    delete_posix_timer(&current(), timerid)
}

// =============================================================================
// Interval timers: setitimer/getitimer/alarm (Linux kernel/time/itimer.c)
// =============================================================================
//
// The itimers live in the SignalStruct, made with it (Linux
// signal->real_timer and signal->it[2]): getitimer, setitimer and alarm
// cannot fail. ITIMER_REAL is a CLOCK_MONOTONIC timer sending SIGALRM to
// the group's leader pid; alarm() is ITIMER_REAL in whole seconds.
// ITIMER_VIRTUAL and ITIMER_PROF are process CPU timers (user time,
// user + system) sending SIGVTALRM and SIGPROF to the process
// (`cpu_timer::run`, after the registry's timers).

/// setitimer(2) `which`: real time (SIGALRM)
pub const ITIMER_REAL: i32 = 0;
const ITIMER_VIRTUAL: i32 = 1;
const ITIMER_PROF: i32 = 2;

/// A thread group's interval timers (Linux signal->real_timer,
/// it_real_incr and it[CPUCLOCK_PROF], it[CPUCLOCK_VIRT]), embedded in
/// its SignalStruct
pub struct ITimers {
    /// ITIMER_REAL: its hrtimer's data is the SignalStruct (`own`)
    pub real: PosixTimer,
    /// ITIMER_VIRTUAL, ITIMER_PROF (process CPU clocks: no hrtimer)
    pub cpu: [PosixTimer; 2],
}

impl ITimers {
    /// # Safety
    /// The value is placed where it never moves (its SignalStruct's Arc)
    /// and [`own`](Self::own) is called with that SignalStruct before
    /// any timer is armed: an armed hrtimer is queued by address, and
    /// ITIMER_REAL's callback reaches the SignalStruct through it.
    pub unsafe fn new() -> Self {
        use crate::time::cpu_timer::{CpuClock, Sample};
        let cpu = |sample, sig: Signal| {
            let sev = SigEvent {
                sigev_signo: sig.into(),
                sigev_notify: sigev_notify::SIGEV_SIGNAL,
                ..SigEvent::default()
            };
            let clock = CpuClock {
                thread: None,
                sample,
            };
            // CLOCK_PROCESS_CPUTIME_ID
            PosixTimer::itimer(2, sev, Some(clock), posix_timer_fire)
        };
        Self {
            // CLOCK_MONOTONIC
            real: PosixTimer::itimer(1, SigEvent::default(), None, it_real_fn),
            cpu: [
                cpu(Sample::Virt, crate::signal::SIGVTALRM),
                cpu(Sample::Prof, crate::signal::SIGPROF),
            ],
        }
    }

    /// Point ITIMER_REAL's hrtimer at `sig`, the SignalStruct holding
    /// these, in its Arc (before it can be armed)
    pub fn own(&self, sig: *const crate::signal::SignalStruct) {
        self.real.timer.set_data(sig as usize);
    }

    /// Itimer `which` (a valid one)
    fn get(&self, which: i32) -> &PosixTimer {
        match which {
            ITIMER_VIRTUAL => &self.cpu[0],
            ITIMER_PROF => &self.cpu[1],
            _ => &self.real,
        }
    }
}

/// ITIMER_REAL expired (`ktimers/N`; Linux it_real_fn): SIGALRM from
/// the kernel to the group's leader pid; an interval one rearms when
/// it is dequeued (`rearm_itimer_real`)
fn it_real_fn(t: &HrTimer) {
    // SAFETY: `data` is the SignalStruct embedding `t` (`ITimers::own`),
    // whose Drop waits out this callback before anything in it goes
    let sig = unsafe { &*(t.data() as *const crate::signal::SignalStruct) };
    if !sig.itimers.real.expire() {
        return;
    }
    // A reference taken under RCU, the send after it (it allocates;
    // Linux sends with sig->pids[PIDTYPE_TGID] read in place)
    let pid = sig.leader_pid.get(&crate::sync::rcu::read_lock());
    if let Some(pid) = pid {
        let info = crate::signal::SendInfo::Kernel;
        let _ = crate::signal::kill_pid_info(&pid, SIGALRM, info, |_, _| Ok(()));
    }
}

/// struct itimerval
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct ITimerVal {
    pub it_interval: crate::time::time_syscall::Timeval,
    pub it_value: crate::time::time_syscall::Timeval,
}
crate::pod!(ITimerVal {
    it_interval,
    it_value
});

/// `f` on the current process's itimer `which` (a valid one); None for
/// a task with no SignalStruct (never a syscall's caller)
fn with_itimer<R>(which: i32, f: impl FnOnce(&PosixTimer) -> R) -> Option<R> {
    let sig = crate::signal::get_task_signal_struct(&current())?;
    Some(f(sig.itimers.get(which)))
}

/// timeval -> timespec; None if invalid (negative, usec >= 1e6)
fn tv_to_ts(
    tv: crate::time::time_syscall::Timeval,
) -> Option<crate::time::time_syscall::LinuxTimespec> {
    (tv.tv_sec >= 0 && (0..1_000_000).contains(&tv.tv_usec)).then(|| {
        crate::time::time_syscall::LinuxTimespec {
            tv_sec: tv.tv_sec,
            tv_nsec: tv.tv_usec * 1000,
        }
    })
}

/// timespec -> timeval, rounding up a partial microsecond (Linux
/// rounds remaining time so a live timer never reads as 0)
fn ts_to_tv(ts: crate::time::time_syscall::LinuxTimespec) -> crate::time::time_syscall::Timeval {
    let mut tv = crate::time::time_syscall::Timeval {
        tv_sec: ts.tv_sec,
        tv_usec: (ts.tv_nsec + 999) / 1000,
    };
    if tv.tv_usec >= 1_000_000 {
        tv.tv_sec += 1;
        tv.tv_usec -= 1_000_000;
    }
    tv
}

fn to_itimerval(s: ITimerSpec) -> ITimerVal {
    ITimerVal {
        it_interval: ts_to_tv(s.it_interval),
        it_value: ts_to_tv(s.it_value),
    }
}

/// Validate the timer kind
fn which_ok(which: i32) -> KernelResult<()> {
    match which {
        ITIMER_REAL | ITIMER_VIRTUAL | ITIMER_PROF => Ok(()),
        _ => Err(KernelError::InvalidArgument),
    }
}

/// getitimer(which, curr_value)
pub fn sys_getitimer(which: i32, curr: UserPtr<ITimerVal>) -> KernelResult<()> {
    which_ok(which)?;
    let cur = with_itimer(which, PosixTimer::gettime).unwrap_or_default();
    Ok(curr.write(&to_itimerval(cur))?)
}

/// setitimer(which, new_value, old_value); a NULL new value disarms
/// (Linux accepts it for compatibility)
pub fn sys_setitimer(
    which: i32,
    new: UserPtr<ITimerVal>,
    old: UserPtr<ITimerVal>,
) -> KernelResult<()> {
    which_ok(which)?;
    let nv = if new.is_null() {
        ITimerVal::default()
    } else {
        new.read()?
    };
    let (Some(interval), Some(value)) = (tv_to_ts(nv.it_interval), tv_to_ts(nv.it_value)) else {
        return Err(KernelError::InvalidArgument);
    };
    let prev = do_setitimer(
        which,
        &ITimerSpec {
            it_interval: interval,
            it_value: value,
        },
    );
    if !old.is_null() {
        old.write(&prev)?;
    }
    Ok(())
}

/// Arm the current process's itimer `which` (a valid one) with `spec`,
/// returning its previous setting (Linux do_setitimer)
pub fn do_setitimer(which: i32, spec: &ITimerSpec) -> ITimerVal {
    to_itimerval(with_itimer(which, |t| t.settime(spec, 0).unwrap_or_default()).unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Ids count up from the counter, skip ones in use, and wrap from
    /// INT_MAX to 0, never negative
    #[test]
    fn ids_clamp_and_skip() {
        let mut next = 0;
        assert_eq!(next_free(&mut next, |id| id == 0 || id == 1), Some(2));
        assert_eq!(next, 3);
        let mut next = TimerT::MAX;
        assert_eq!(next_free(&mut next, |_| false), Some(TimerT::MAX));
        assert_eq!(next, TimerT::MIN);
        assert_eq!(next_free(&mut next, |id| id == 0), Some(1));
        let mut next = -5;
        let id = next_free(&mut next, |_| false);
        assert!(id.is_some_and(|id| id >= 0));
    }
}
