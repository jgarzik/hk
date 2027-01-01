//! Kernel timekeeping
//!
//! Provides the core timekeeping infrastructure using TSC for high-precision
//! time measurements and a seqlock-protected timekeeper for safe concurrent access.
//!
//! # Architecture
//!
//! The timekeeper maintains:
//! - `mono_base_ns`: Monotonic time (never goes backward, starts at 0 at boot)
//! - `realtime_offset_ns`: Offset to convert monotonic to wall-clock time
//!
//! Time is read by:
//! 1. Reading current TSC cycles
//! 2. Computing delta from last update
//! 3. Converting cycles to nanoseconds using mult/shift
//! 4. Adding to base time
//!
//! The seqlock ensures readers get consistent snapshots without blocking.

pub mod cpu_timer;
pub mod delay;
pub mod hrtimer;
pub mod posix_timer;
pub mod rtc;
pub(crate) mod time_syscall;
pub mod timer;
pub mod timerfd;
pub mod uapi;
pub mod watchdog;

use ::core::sync::atomic::{AtomicI32, AtomicI64, AtomicU32, AtomicU64, Ordering};

use crate::sync::IrqSpinlock;
use crate::time::uapi::NSEC_PER_SEC;

/// Filesystem timestamp (seconds + nanoseconds since Unix epoch)
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Timespec {
    /// Seconds since Unix epoch (1970-01-01 00:00:00 UTC)
    pub sec: i64,
    /// Nanoseconds (0-999999999)
    pub nsec: u32,
}

impl Timespec {
    /// Zero timestamp (Unix epoch)
    pub const ZERO: Self = Self { sec: 0, nsec: 0 };

    /// Create timestamp from seconds only
    pub const fn from_secs(sec: i64) -> Self {
        Self { sec, nsec: 0 }
    }

    /// Create timestamp from nanoseconds (Euclidean division keeps
    /// `0 <= nsec < 1_000_000_000` even for negative timestamps)
    pub fn from_nanos(ns: i128) -> Self {
        let sec = ns.div_euclid(i128::from(NSEC_PER_SEC)) as i64;
        let nsec = ns.rem_euclid(i128::from(NSEC_PER_SEC)) as u32;
        Self { sec, nsec }
    }

    /// Convert to total nanoseconds
    pub fn to_nanos(self) -> i128 {
        i128::from(self.sec) * i128::from(NSEC_PER_SEC) + i128::from(self.nsec)
    }
}

/// Clock identifiers (Linux-compatible)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClockId {
    /// CLOCK_REALTIME - Wall clock time, can jump forward/backward
    Realtime,
    /// CLOCK_MONOTONIC - Never goes backward, unaffected by time adjustments
    Monotonic,
    /// CLOCK_TAI - realtime plus the TAI offset, read in the same
    /// seqlock pass
    Tai,
}

impl ClockId {
    /// Current time of this clock in nanoseconds (clamped to `[0, KTIME_MAX]`).
    pub fn now_ns(self) -> u64 {
        clamp_ktime(TIMEKEEPER.read_ns(self))
    }
}

/// Clock ticks per second of the user ABI (Linux USER_HZ): times(),
/// /proc stat fields, netlink and /proc/net ages are in these units
pub const USER_HZ: u64 = 100;

/// Nanoseconds to user clock ticks (Linux nsec_to_clock_t)
pub fn ns_to_clock_t(ns: u64) -> u64 {
    ns / (NSEC_PER_SEC as u64 / USER_HZ)
}

/// Milliseconds to user clock ticks (Linux jiffies_to_clock_t of
/// msecs_to_jiffies)
pub fn ms_to_clock_t(ms: u64) -> u64 {
    ms / (1000 / USER_HZ)
}

/// Scheduler ticks to user clock ticks (Linux jiffies_to_clock_t)
pub fn ticks_to_clock_t(ticks: u64) -> u64 {
    ms_to_clock_t(ticks * crate::task::sched::TICK_MS)
}

// NTP state for adjtimex

/// NTP status flags (Linux STA_*, uapi/linux/timex.h)
pub const STA_PLL: i32 = 0x0001;
pub const STA_PPSFREQ: i32 = 0x0002;
pub const STA_PPSTIME: i32 = 0x0004;
pub const STA_FLL: i32 = 0x0008;
pub const STA_INS: i32 = 0x0010;
pub const STA_DEL: i32 = 0x0020;
pub const STA_UNSYNC: i32 = 0x0040;
pub const STA_FREQHOLD: i32 = 0x0080;
pub const STA_NANO: i32 = 0x2000;

/// The NTP state adjtimex sets and reads back (Linux struct ntp_data
/// fields hk keeps), under `TimeKeeper.lock` as Linux's under
/// tk_core.lock
#[derive(Clone, Copy)]
pub struct Ntp {
    /// Maximum error (microseconds)
    pub maxerror: i64,
    /// Estimated error (microseconds)
    pub esterror: i64,
    /// Clock status flags (STA_*)
    pub status: i32,
    /// PLL time constant
    pub constant: i64,
    /// Tick value (usec per tick, nominally 10000 for 100Hz)
    pub tick: i64,
    /// Frequency offset, ns/s << 32 (Linux time_freq; reported, not
    /// applied to the clock: BUGS.md)
    pub freq: i64,
    /// The monotonic second `maxerror` was last aged to
    aged: u64,
}

/// Beyond the largest dispersion, us (Linux NTP_PHASE_LIMIT)
pub const NTP_PHASE_LIMIT: i64 = (500_000_000 / 1000) << 5;

impl Ntp {
    const fn new() -> Self {
        Self {
            maxerror: NTP_PHASE_LIMIT,
            esterror: NTP_PHASE_LIMIT,
            freq: 0,
            status: STA_UNSYNC, // Initially unsynchronized
            constant: 2,
            tick: 10000, // 10ms in usec (100Hz)
            aged: 0,
        }
    }

    /// Bring `maxerror` to second `now` (Linux second_overflow, once a
    /// second): 500 us more per second (MAXFREQ), capped at
    /// NTP_PHASE_LIMIT, where the clock counts as unsynchronized
    fn age(&mut self, now: u64) {
        let secs = now.saturating_sub(self.aged);
        self.aged = now;
        if secs == 0 {
            return;
        }
        let grown = self
            .maxerror
            .saturating_add(i64::try_from(secs).unwrap_or(i64::MAX).saturating_mul(500));
        if grown > NTP_PHASE_LIMIT {
            self.maxerror = NTP_PHASE_LIMIT;
            self.status |= STA_UNSYNC;
        } else {
            self.maxerror = grown;
        }
    }
}

/// The clock's conversion factors and cycle reader: set once at boot
/// (`TimeKeeper::init`, a `spin::Once`), so a reader gets all of them
/// or none
#[derive(Clone, Copy)]
struct ClockConfig {
    mult: u64,
    shift: u32,
    tsc_freq_hz: u64,
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "used by injectable clock hook in host unit tests")
    )]
    read_cycles: fn() -> u64,
}

/// Writer-side lock padded to its own 64-byte cache line so lock-free readers
/// never false-share with `TIMEKEEPER.update()` / `adjtimex()` writers.
#[repr(align(64))]
struct AlignedLock<T>(IrqSpinlock<T>);

/// Global timekeeper with seqlock protection
///
/// Uses a `SeqCount` for lock-free reads:
/// - Writers enter an RAII write guard under `self.lock` (IRQs off)
/// - Readers check seq before and after reading; retry if odd or changed
///
/// Reader-hot fields live in cache line 0; the writer lock sits on a
/// separate cache line (`AlignedLock`) to avoid 4-vCPU false sharing.
#[repr(C, align(64))]
pub struct TimeKeeper {
    /// RAII seqlock sequence counter (written under `self.lock`)
    seq: crate::sync::SeqCount,

    /// Sub-nanosecond fractional remainder (scaled by `1 << shift`, Linux
    /// `tkr_mono.xtime_nsec` low bits) preserved across `update()` calls so
    /// zero fractional cycles are dropped and reads remain strictly monotonic
    mono_sub_ns: AtomicU32,

    /// TSC cycle count at last update
    cycle_base: AtomicU64,

    /// Monotonic time base in nanoseconds (at cycle_base)
    mono_base_ns: AtomicU64,

    /// Realtime offset from monotonic in nanoseconds
    /// realtime = monotonic + offset
    realtime_offset_ns: AtomicI64,

    /// TAI - UTC in seconds (Linux tk->tai_offset), seqlock-protected
    tai_offset: AtomicI32,

    /// Immutable clock parameters initialized once at boot
    config: spin::Once<ClockConfig>,

    /// Serializes writers (Linux timekeeper_lock, raw_spin_lock_irqsave):
    /// IRQs stay off for the whole odd-`seq` window, so the tick on this
    /// CPU never spins on a write it interrupted, and two writers (the
    /// CPU 0 tick, clock_settime) never interleave their `seq` bumps.
    /// Leaf: nothing is taken under it; readers never take it. It also
    /// holds the NTP state adjtimex changes (Linux: under tk_core.lock)
    lock: AlignedLock<Ntp>,
}

/// Read the hardware cycle counter directly on bare metal (avoiding an
/// indirect `fn()` call on every `monotonic_ns()`) while retaining the
/// injectable clock hook for host unit tests.
#[inline(always)]
fn read_cycles_fast(cfg: &ClockConfig) -> u64 {
    #[cfg(not(test))]
    {
        let _ = cfg;
        <crate::arch::CurrentArch as crate::arch::TimekeeperOps>::read_cycles()
    }
    #[cfg(test)]
    {
        (cfg.read_cycles)()
    }
}

impl TimeKeeper {
    /// Create a new uninitialized timekeeper
    pub const fn new() -> Self {
        Self {
            seq: crate::sync::SeqCount::new(),
            mono_sub_ns: AtomicU32::new(0),
            cycle_base: AtomicU64::new(0),
            mono_base_ns: AtomicU64::new(0),
            realtime_offset_ns: AtomicI64::new(0),
            tai_offset: AtomicI32::new(0),
            config: spin::Once::new(),
            lock: AlignedLock(IrqSpinlock::new(Ntp::new())),
        }
    }

    /// The cycle counter's frequency (0 before [`init`](Self::init))
    pub fn tsc_hz(&self) -> u64 {
        self.config.get().map_or(0, |c| c.tsc_freq_hz)
    }

    /// Start the clock: wall time `rtc_time_secs` (seconds since the Unix
    /// epoch, from the RTC), counted by `read_tsc` cycles at `tsc_freq_hz`
    pub fn init(&self, rtc_time_secs: i64, tsc_freq_hz: u64, read_tsc: fn() -> u64) {
        assert!(tsc_freq_hz > 0, "timekeeper: zero cycle frequency");
        // Calculate mult/shift for cycles->ns conversion
        // We want: ns = cycles * 1_000_000_000 / freq
        // Using fixed-point: ns = (cycles * mult) >> shift
        // Choose shift=32 for good precision
        let shift = 32u32;
        let mult = ((NSEC_PER_SEC as u128) << shift) / u128::from(tsc_freq_hz);

        let now_cycles = read_tsc();

        // Realtime offset = RTC time in nanoseconds
        // At init: monotonic = 0, realtime = rtc_time
        // So offset = rtc_time_ns - 0 = rtc_time_ns
        let realtime_offset = rtc_time_secs.saturating_mul(NSEC_PER_SEC);

        // Publish bases before publishing `config` so any reader seeing
        // `config.get().is_some()` observes initialized bases.
        let _g = self.lock.0.lock();
        // SAFETY: `self.lock` serializes all writers of `self.seq`.
        let _seq = unsafe { self.seq.write() };
        self.cycle_base.store(now_cycles, Ordering::Relaxed);
        self.mono_base_ns.store(0, Ordering::Relaxed);
        self.mono_sub_ns.store(0, Ordering::Relaxed);
        self.realtime_offset_ns
            .store(realtime_offset, Ordering::Release);
        drop(_seq);
        self.config.call_once(|| ClockConfig {
            mult: mult as u64,
            shift,
            tsc_freq_hz,
            read_cycles: read_tsc,
        });
    }

    /// Check if the timekeeper has been initialized
    pub fn is_initialized(&self) -> bool {
        self.config.is_completed()
    }

    /// Called from timer interrupt to update base values
    ///
    /// This keeps the cycle_base reasonably fresh so that delta calculations
    /// don't overflow for very long uptimes.
    pub fn update(&self) {
        let Some(cfg) = self.config.get() else {
            return;
        };

        let _g = self.lock.0.lock();
        // SAFETY: `self.lock` serializes all writers of `self.seq`.
        let _seq = unsafe { self.seq.write() };

        let now_cycles = read_cycles_fast(cfg);
        let cycle_base = self.cycle_base.load(Ordering::Relaxed);
        let mono_base = self.mono_base_ns.load(Ordering::Relaxed);
        let sub_ns = self.mono_sub_ns.load(Ordering::Relaxed);

        let delta_cycles = cycles_delta(now_cycles, cycle_base);
        let scaled = u128::from(delta_cycles) * u128::from(cfg.mult) + u128::from(sub_ns);
        let delta_ns = (scaled >> cfg.shift) as u64;
        let new_sub = (scaled & ((1u128 << cfg.shift) - 1)) as u32;

        self.cycle_base.store(now_cycles, Ordering::Relaxed);
        self.mono_base_ns
            .store(mono_base.wrapping_add(delta_ns), Ordering::Relaxed);
        self.mono_sub_ns.store(new_sub, Ordering::Relaxed);
    }

    /// Read `(monotonic_ns, realtime_offset_ns)` consistently in a single
    /// seqlock pass (used by `hrtimer` to avoid double clock reads).
    #[inline]
    pub fn read_mono_and_real_offset(&self) -> (u64, i64) {
        let Some(cfg) = self.config.get() else {
            return (0, 0);
        };
        loop {
            let seq = self.seq.read_begin();
            let cycle_base = self.cycle_base.load(Ordering::Relaxed);
            let mono_base = self.mono_base_ns.load(Ordering::Relaxed);
            let sub_ns = self.mono_sub_ns.load(Ordering::Relaxed);
            let realtime_offset = self.realtime_offset_ns.load(Ordering::Relaxed);
            let now_cycles = read_cycles_fast(cfg);
            if self.seq.read_retry(seq) {
                ::core::hint::spin_loop();
                continue;
            }
            let delta_cycles = cycles_delta(now_cycles, cycle_base);
            let scaled = u128::from(delta_cycles) * u128::from(cfg.mult) + u128::from(sub_ns);
            let delta_ns = (scaled >> cfg.shift) as u64;
            return (mono_base.wrapping_add(delta_ns), realtime_offset);
        }
    }

    /// Read time for a given clock in nanoseconds (seqlock reader, Linux
    /// `ktime_get` core).
    ///
    /// Lock-free; retries if a write is in progress. Returns `0` before
    /// [`init`](Self::init).
    #[inline]
    pub fn read_ns(&self, clock_id: ClockId) -> i128 {
        let Some(cfg) = self.config.get() else {
            return 0;
        };

        if matches!(clock_id, ClockId::Monotonic) {
            loop {
                let seq = self.seq.read_begin();
                let cycle_base = self.cycle_base.load(Ordering::Relaxed);
                let mono_base = self.mono_base_ns.load(Ordering::Relaxed);
                let sub_ns = self.mono_sub_ns.load(Ordering::Relaxed);
                let now_cycles = read_cycles_fast(cfg);
                if self.seq.read_retry(seq) {
                    ::core::hint::spin_loop();
                    continue;
                }
                let delta_cycles = cycles_delta(now_cycles, cycle_base);
                let scaled = u128::from(delta_cycles) * u128::from(cfg.mult) + u128::from(sub_ns);
                let delta_ns = (scaled >> cfg.shift) as u64;
                return i128::from(mono_base.wrapping_add(delta_ns));
            }
        }

        loop {
            let seq = self.seq.read_begin();

            let cycle_base = self.cycle_base.load(Ordering::Relaxed);
            let mono_base = self.mono_base_ns.load(Ordering::Relaxed);
            let sub_ns = self.mono_sub_ns.load(Ordering::Relaxed);
            let realtime_offset = self.realtime_offset_ns.load(Ordering::Relaxed);
            let tai = self.tai_offset.load(Ordering::Relaxed);
            let now_cycles = read_cycles_fast(cfg);

            if self.seq.read_retry(seq) {
                ::core::hint::spin_loop();
                continue;
            }

            let delta_cycles = cycles_delta(now_cycles, cycle_base);
            let scaled = u128::from(delta_cycles) * u128::from(cfg.mult) + u128::from(sub_ns);
            let delta_ns = (scaled >> cfg.shift) as u64;
            let mono_ns = mono_base.wrapping_add(delta_ns);

            return match clock_id {
                ClockId::Monotonic => i128::from(mono_ns),
                ClockId::Realtime => i128::from(mono_ns) + i128::from(realtime_offset),
                ClockId::Tai => {
                    i128::from(mono_ns)
                        + i128::from(realtime_offset)
                        + i128::from(tai) * i128::from(NSEC_PER_SEC)
                }
            };
        }
    }

    /// Read time for a given clock as a [`Timespec`] (seqlock reader)
    pub fn read(&self, clock_id: ClockId) -> Timespec {
        Timespec::from_nanos(self.read_ns(clock_id))
    }

    /// Set the wall clock: CLOCK_REALTIME reads `new_time` from now on,
    /// CLOCK_MONOTONIC is unaffected. False if the timekeeper is not
    /// initialized or the time is out of range (Linux
    /// timespec64_valid_settod).
    pub fn set_realtime(&self, new_time: Timespec) -> bool {
        if !self.is_initialized() || !settod_valid(&new_time) {
            return false;
        }

        let Some(cfg) = self.config.get() else {
            return false;
        };

        let _g = self.lock.0.lock();
        // SAFETY: `self.lock` serializes all writers of `self.seq`.
        let _seq = unsafe { self.seq.write() };

        // Read current monotonic time
        let now_cycles = read_cycles_fast(cfg);
        let cycle_base = self.cycle_base.load(Ordering::Relaxed);
        let mono_base = self.mono_base_ns.load(Ordering::Relaxed);
        let sub_ns = self.mono_sub_ns.load(Ordering::Relaxed);

        let delta_cycles = cycles_delta(now_cycles, cycle_base);
        let scaled = u128::from(delta_cycles) * u128::from(cfg.mult) + u128::from(sub_ns);
        let delta_ns = (scaled >> cfg.shift) as u64;
        let mono_ns = mono_base.wrapping_add(delta_ns);

        // Calculate new offset: realtime = monotonic + offset
        // So offset = realtime - monotonic
        let new_time_ns = new_time.to_nanos();
        let new_offset = new_time_ns - i128::from(mono_ns);

        // Store new offset
        self.realtime_offset_ns
            .store(new_offset as i64, Ordering::Release);

        drop(_seq);
        drop(_g);
        clock_was_set();
        true
    }

    /// CLOCK_REALTIME - CLOCK_MONOTONIC, ns
    pub fn real_offset(&self) -> i64 {
        self.realtime_offset_ns.load(Ordering::Acquire)
    }

    /// TAI - UTC, seconds (a single word; writers hold the lock)
    pub fn tai_offset(&self) -> i32 {
        self.tai_offset.load(Ordering::Acquire)
    }

    /// Add `delta_ns` to CLOCK_REALTIME in one write section (Linux
    /// timekeeping_inject_offset): concurrent offsets all count and no
    /// time passes between reading the clock and moving it. False, with
    /// nothing changed, if the result is out of range.
    pub fn inject_offset(&self, delta_ns: i64) -> bool {
        if !self.is_initialized() {
            return false;
        }
        let g = self.lock.0.lock();
        let now = self.read_ns(ClockId::Realtime);
        if !settod_valid(&Timespec::from_nanos(now + i128::from(delta_ns))) {
            return false;
        }
        // SAFETY: `self.lock` serializes all writers of `self.seq`.
        let _seq = unsafe { self.seq.write() };
        let off = self.realtime_offset_ns.load(Ordering::Relaxed);
        self.realtime_offset_ns
            .store(off.wrapping_add(delta_ns), Ordering::Release);
        drop(_seq);
        drop(g);
        clock_was_set();
        true
    }

    /// adjtimex's state change and read-back under one hold of the lock
    /// (Linux __do_adjtimex under tk_core.lock): `f` changes the NTP state
    /// and may set a new TAI offset; returns the NTP state, the TAI
    /// offset and CLOCK_REALTIME as they are after it
    pub fn ntp_update(&self, f: impl FnOnce(&mut Ntp) -> Option<i32>) -> (Ntp, i32, Timespec) {
        let secs = self.read(ClockId::Monotonic).sec;
        let mut g = self.lock.0.lock();
        g.age(u64::try_from(secs).unwrap_or(0));
        if let Some(tai) = f(&mut g) {
            // SAFETY: `self.lock` serializes all writers of `self.seq`.
            let _seq = unsafe { self.seq.write() };
            self.tai_offset.store(tai, Ordering::Release);
        }
        let now = self.read(ClockId::Realtime);
        (*g, self.tai_offset.load(Ordering::Relaxed), now)
    }
}

/// Counter cycles since `base`; 0 if `now` is behind it, as when another
/// CPU's counter lags the one that set the base (Linux clocksource_delta:
/// a negative delta would wrap to centuries)
fn cycles_delta(now: u64, base: u64) -> u64 {
    let d = now.wrapping_sub(base);
    if d & (1 << 63) != 0 { 0 } else { d }
}

/// Largest settable CLOCK_REALTIME second (Linux TIME_SETTOD_SEC_MAX:
/// KTIME_SEC_MAX less 30 years of uptime, so realtime ns never overflow)
const TIME_SETTOD_SEC_MAX: i64 = (KTIME_MAX / NSEC_PER_SEC as u64) as i64 - 30 * 365 * 24 * 3600;

/// A wall-clock time that may be set (Linux timespec64_valid_settod)
fn settod_valid(t: &Timespec) -> bool {
    t.sec >= 0 && t.sec < TIME_SETTOD_SEC_MAX && t.nsec < NSEC_PER_SEC as u32
}

/// CLOCK_REALTIME was set (Linux clock_was_set; thread context, no
/// timekeeper lock): absolute realtime hrtimers see the new time at the
/// next clock event (at most a tick away); cancel-on-set timerfds fail
/// their next read
fn clock_was_set() {
    crate::time::timerfd::clock_was_set();
}

/// CLOCK_REALTIME - CLOCK_MONOTONIC now, ns
pub fn real_offset() -> i64 {
    TIMEKEEPER.real_offset()
}

/// Global timekeeper instance
pub static TIMEKEEPER: TimeKeeper = TimeKeeper::new();

/// CLOCK_MONOTONIC now in milliseconds (Linux ktime_to_ms(ktime_get());
/// also what a site whose Linux counterpart stamps with jiffies reads),
/// for coarse timeouts and timestamps; 0 before the timekeeper runs
pub fn monotonic_ms() -> u64 {
    monotonic_ns() / 1_000_000
}

/// Largest time value in ns (Linux KTIME_MAX); deadlines at or beyond it
/// never expire
pub const KTIME_MAX: u64 = i64::MAX as u64;

/// Convert a user (sec, nsec) to ns, clamping to [0, KTIME_MAX] like Linux
/// timespec64_to_ktime (callers validate ranges/negatives first)
pub fn timespec_to_ns(sec: i64, nsec: i64) -> u64 {
    if sec < 0 || nsec < 0 {
        return 0;
    }
    (sec as u64)
        .checked_mul(NSEC_PER_SEC as u64)
        .and_then(|ns| ns.checked_add(nsec as u64))
        .map_or(KTIME_MAX, |ns| ns.min(KTIME_MAX))
}

/// `now + delta` for deadlines, saturating at KTIME_MAX ("never")
pub fn deadline_after(now_ns: u64, delta_ns: u64) -> u64 {
    now_ns.saturating_add(delta_ns).min(KTIME_MAX)
}

/// A wait's timeout: `None` waits forever, `Some(0)` does not block,
/// else an absolute CLOCK_MONOTONIC deadline in ns (Linux end_time)
pub type Deadline = Option<u64>;

/// The deadline of a timeout in ms (<0 = none; poll, epoll_wait)
pub fn deadline_ms(ms: i32) -> Deadline {
    match ms {
        t if t < 0 => None,
        0 => Some(0),
        t => Some(deadline_after(monotonic_ns(), t as u64 * 1_000_000)),
    }
}

/// Clamp signed nanoseconds to `[0, KTIME_MAX]`.
#[inline]
fn clamp_ktime(ns: i128) -> u64 {
    ns.clamp(0, i128::from(KTIME_MAX)) as u64
}

/// CLOCK_REALTIME now (Linux ktime_get_real_ts64)
pub fn realtime_ts() -> Timespec {
    TIMEKEEPER.read(ClockId::Realtime)
}

/// CLOCK_REALTIME now in whole seconds (Linux ktime_get_real_seconds)
pub fn realtime_secs() -> i64 {
    realtime_ts().sec
}

/// CLOCK_REALTIME now in ns (0 before the epoch)
pub fn realtime_ns() -> u64 {
    clamp_ktime(TIMEKEEPER.read_ns(ClockId::Realtime))
}

/// Get current monotonic time in nanoseconds (Linux `ktime_get`)
///
/// Returns the current monotonic clock time since boot in nanoseconds.
/// Suitable for process start times and precise timing measurements.
pub fn monotonic_ns() -> u64 {
    clamp_ktime(TIMEKEEPER.read_ns(ClockId::Monotonic))
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::sync::atomic::AtomicU64;

    static FAKE_CYCLES: AtomicU64 = AtomicU64::new(0);

    fn read_fake() -> u64 {
        FAKE_CYCLES.load(Ordering::Relaxed)
    }

    #[test]
    fn timespec_from_nanos_negative_normalized() {
        let ts = Timespec::from_nanos(-500_000_000);
        assert_eq!(ts.sec, -1);
        assert_eq!(ts.nsec, 500_000_000);
        assert_eq!(ts.to_nanos(), -500_000_000);

        let exact = Timespec::from_nanos(-2 * i128::from(NSEC_PER_SEC));
        assert_eq!(exact.sec, -2);
        assert_eq!(exact.nsec, 0);
        assert_eq!(exact.to_nanos(), -2 * i128::from(NSEC_PER_SEC));
    }

    /// Regression test: sub-nanosecond fractional remainders must not be
    /// discarded by `update()`, preserving cross-CPU monotonicity and
    /// eliminating drift under frequent updates.
    #[test]
    fn timekeeper_update_strictly_monotonic_and_drift_free() {
        let tk = TimeKeeper::new();
        FAKE_CYCLES.store(0, Ordering::Relaxed);
        // 3 GHz: 1 ns = 3 cycles (mult = 1_431_655_765, 3*mult = 2^32 - 1)
        tk.init(1_700_000_000, 3_000_000_000, read_fake);

        let mut prev = tk.read_ns(ClockId::Monotonic);
        for c in 1u64..=300 {
            FAKE_CYCLES.store(c, Ordering::Relaxed);
            let before = tk.read_ns(ClockId::Monotonic);
            assert!(before >= prev, "before={before} < prev={prev} at c={c}");
            tk.update();
            let after = tk.read_ns(ClockId::Monotonic);
            assert_eq!(
                after, before,
                "update() changed monotonic time at c={c}: before={before} after={after}"
            );
            prev = after;
        }
        // 300 cycles at 3 GHz = 100 ns (within 1 ns rounding of 100)
        assert!(
            (99..=100).contains(&prev),
            "expected ~100 ns after 300 cycles at 3 GHz, got {prev}"
        );
    }
}
