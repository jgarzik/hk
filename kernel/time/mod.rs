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
pub(crate) mod time_syscall;
pub mod timer;
pub mod timerfd;
pub mod watchdog;

use ::core::sync::atomic::{AtomicI32, AtomicI64, AtomicU32, AtomicU64, Ordering};

use crate::sync::IrqSpinlock;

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

    /// Create timestamp from nanoseconds
    pub fn from_nanos(ns: i128) -> Self {
        let sec = (ns / 1_000_000_000) as i64;
        let nsec = (ns % 1_000_000_000) as u32;
        Self { sec, nsec }
    }

    /// Convert to total nanoseconds
    pub fn to_nanos(&self) -> i128 {
        i128::from(self.sec) * 1_000_000_000 + i128::from(self.nsec)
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

/// Placeholder function for uninitialized TSC reader
fn null_read_tsc() -> u64 {
    0
}

// ============================================================================
// NTP state for adjtimex syscall
// ============================================================================

/// NTP-related status flags (from Linux)
/// Clock ticks per second of the user ABI (Linux USER_HZ): times(),
/// /proc stat fields, netlink and /proc/net ages are in these units
pub const USER_HZ: u64 = 100;

/// Nanoseconds to user clock ticks (Linux nsec_to_clock_t)
pub fn ns_to_clock_t(ns: u64) -> u64 {
    ns / (1_000_000_000 / USER_HZ)
}

/// Milliseconds to user clock ticks (Linux jiffies_to_clock_t of
/// msecs_to_jiffies)
pub fn ms_to_clock_t(ms: u64) -> u64 {
    ms / (1000 / USER_HZ)
}

/// Scheduler ticks to user clock ticks (Linux jiffies_to_clock_t)
pub fn ticks_to_clock_t(ticks: u64) -> u64 {
    ms_to_clock_t(ticks * crate::task::percpu::TICK_MS)
}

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
    /// Frequency offset, ns/s << 32 (Linux time_freq; reported, not yet
    /// applied to the clock)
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

/// Global timekeeper with seqlock protection
///
/// Uses a seqlock pattern for lock-free reads:
/// - Writers increment seq to odd before updating, even after
/// - Readers check seq before and after reading; retry if odd or changed
pub struct TimeKeeper {
    /// Serializes writers (Linux timekeeper_lock, raw_spin_lock_irqsave):
    /// IRQs stay off for the whole odd-`seq` window, so the tick on this
    /// CPU never spins on a write it interrupted, and two writers (the
    /// CPU 0 tick, clock_settime) never interleave their `seq` bumps.
    /// Leaf: nothing is taken under it; readers never take it. It also
    /// holds the NTP state adjtimex changes (Linux: under tk_core.lock)
    lock: IrqSpinlock<Ntp>,

    /// Seqlock sequence counter (odd = write in progress)
    seq: AtomicU32,

    /// TSC cycle count at last update
    cycle_base: AtomicU64,

    /// Monotonic time base in nanoseconds (at cycle_base)
    mono_base_ns: AtomicU64,

    /// Realtime offset from monotonic in nanoseconds
    /// realtime = monotonic + offset
    realtime_offset_ns: AtomicI64,

    /// TAI - UTC in seconds (Linux tk->tai_offset), seqlock-protected
    tai_offset: AtomicI32,

    /// Cycles to nanoseconds multiplier
    /// ns = (cycles * mult) >> shift
    mult: AtomicU64,

    /// Cycles to nanoseconds shift
    shift: AtomicU32,

    /// TSC frequency in Hz (for reference)
    tsc_freq_hz: AtomicU64,

    /// Whether the timekeeper has been initialized
    initialized: AtomicU32,

    /// Stored function pointer for reading cycles (set during init)
    read_cycles_fn: spin::Once<fn() -> u64>,
}

impl TimeKeeper {
    /// Create a new uninitialized timekeeper
    pub const fn new() -> Self {
        Self {
            lock: IrqSpinlock::new(Ntp::new()),
            seq: AtomicU32::new(0),
            cycle_base: AtomicU64::new(0),
            mono_base_ns: AtomicU64::new(0),
            realtime_offset_ns: AtomicI64::new(0),
            tai_offset: AtomicI32::new(0),
            mult: AtomicU64::new(0),
            shift: AtomicU32::new(0),
            tsc_freq_hz: AtomicU64::new(0),
            initialized: AtomicU32::new(0),
            read_cycles_fn: spin::Once::new(),
        }
    }

    /// Get the stored read_cycles function
    ///
    /// This returns the function pointer that was passed to `init()`.
    /// Useful for code that needs to call `read()` but doesn't have
    /// direct access to architecture-specific modules.
    pub fn get_read_cycles(&self) -> fn() -> u64 {
        self.read_cycles_fn.get().copied().unwrap_or(null_read_tsc)
    }

    /// The cycle counter's frequency (0 before [`init`](Self::init))
    pub fn tsc_hz(&self) -> u64 {
        self.tsc_freq_hz.load(Ordering::Relaxed)
    }

    /// Initialize the timekeeper with RTC time and TSC frequency
    ///
    /// # Arguments
    /// * `rtc_time_secs` - Wall-clock time from RTC (seconds since Unix epoch)
    /// * `tsc_freq_hz` - TSC frequency in Hz (from calibration)
    /// * `read_tsc` - Function to read the current TSC value
    pub fn init(&self, rtc_time_secs: i64, tsc_freq_hz: u64, read_tsc: fn() -> u64) {
        // Store the read_tsc function for later use
        self.read_cycles_fn.call_once(|| read_tsc);

        // Calculate mult/shift for cycles->ns conversion
        // We want: ns = cycles * 1_000_000_000 / freq
        // Using fixed-point: ns = (cycles * mult) >> shift
        // Choose shift=32 for good precision
        let shift = 32u32;
        let mult = ((1_000_000_000u128) << shift) / u128::from(tsc_freq_hz);

        let now_cycles = read_tsc();

        // Realtime offset = RTC time in nanoseconds
        // At init: monotonic = 0, realtime = rtc_time
        // So offset = rtc_time_ns - 0 = rtc_time_ns
        let realtime_offset = rtc_time_secs * 1_000_000_000;

        // Begin write sequence
        let _g = self.lock.lock();
        self.write_begin();

        self.cycle_base.store(now_cycles, Ordering::Relaxed);
        self.mono_base_ns.store(0, Ordering::Relaxed);
        self.realtime_offset_ns
            .store(realtime_offset, Ordering::Relaxed);
        self.mult.store(mult as u64, Ordering::Relaxed);
        self.shift.store(shift, Ordering::Relaxed);
        self.tsc_freq_hz.store(tsc_freq_hz, Ordering::Relaxed);
        self.initialized.store(1, Ordering::Relaxed);

        self.write_end();
    }

    /// Linux write_seqcount_begin: `seq` odd, then smp_wmb so no field
    /// store is seen before it (caller holds `lock`, IRQs off)
    fn write_begin(&self) {
        crate::sync::Sole::sole_add(&self.seq, 1);
        ::core::sync::atomic::fence(Ordering::Release);
    }

    /// Linux write_seqcount_end: smp_wmb, then `seq` even again
    fn write_end(&self) {
        ::core::sync::atomic::fence(Ordering::Release);
        crate::sync::Sole::sole_add(&self.seq, 1);
    }

    /// Check if the timekeeper has been initialized
    pub fn is_initialized(&self) -> bool {
        self.initialized.load(Ordering::Relaxed) != 0
    }

    /// Called from timer interrupt to update base values
    ///
    /// This keeps the cycle_base reasonably fresh so that delta calculations
    /// don't overflow for very long uptimes.
    pub fn update(&self, read_tsc: fn() -> u64) {
        if !self.is_initialized() {
            return;
        }

        let _g = self.lock.lock();
        self.write_begin();

        let now_cycles = read_tsc();
        let cycle_base = self.cycle_base.load(Ordering::Relaxed);
        let mono_base = self.mono_base_ns.load(Ordering::Relaxed);
        let mult = self.mult.load(Ordering::Relaxed);
        let shift = self.shift.load(Ordering::Relaxed);

        let delta_cycles = cycles_delta(now_cycles, cycle_base);
        let delta_ns = ((u128::from(delta_cycles) * u128::from(mult)) >> shift) as u64;

        self.cycle_base.store(now_cycles, Ordering::Relaxed);
        self.mono_base_ns
            .store(mono_base.wrapping_add(delta_ns), Ordering::Relaxed);

        self.write_end();
    }

    /// Read time for a given clock (seqlock reader)
    ///
    /// This is lock-free but may retry if a write is in progress.
    pub fn read(&self, clock_id: ClockId, read_tsc: fn() -> u64) -> Timespec {
        if !self.is_initialized() {
            return Timespec::ZERO;
        }

        loop {
            // Read sequence number
            let seq1 = self.seq.load(Ordering::Acquire);

            // If odd, writer is active - retry
            if seq1 & 1 != 0 {
                ::core::hint::spin_loop();
                continue;
            }

            // Read all values
            let cycle_base = self.cycle_base.load(Ordering::Relaxed);
            let mono_base = self.mono_base_ns.load(Ordering::Relaxed);
            let realtime_offset = self.realtime_offset_ns.load(Ordering::Relaxed);
            let tai = self.tai_offset.load(Ordering::Relaxed);
            let mult = self.mult.load(Ordering::Relaxed);
            let shift = self.shift.load(Ordering::Relaxed);

            // Read current TSC
            let now_cycles = read_tsc();

            // Check sequence didn't change (Linux read_seqcount_retry:
            // smp_rmb orders the field loads before the second seq load)
            ::core::sync::atomic::fence(Ordering::Acquire);
            let seq2 = self.seq.load(Ordering::Relaxed);
            if seq1 != seq2 {
                ::core::hint::spin_loop();
                continue;
            }

            // Calculate current time
            let delta_cycles = cycles_delta(now_cycles, cycle_base);
            let delta_ns = ((u128::from(delta_cycles) * u128::from(mult)) >> shift) as u64;
            let mono_ns = mono_base.wrapping_add(delta_ns);

            let ns = match clock_id {
                ClockId::Monotonic => i128::from(mono_ns),
                ClockId::Realtime => i128::from(mono_ns) + i128::from(realtime_offset),
                ClockId::Tai => {
                    i128::from(mono_ns)
                        + i128::from(realtime_offset)
                        + i128::from(tai) * 1_000_000_000
                }
            };

            return Timespec::from_nanos(ns);
        }
    }

    /// Get current wall-clock time using the stored read_cycles function
    ///
    /// This is a convenience method for code that doesn't have access to
    /// architecture-specific modules (like the filesystem layer).
    pub fn current_time(&self) -> Timespec {
        self.read(ClockId::Realtime, self.get_read_cycles())
    }

    /// Set the realtime clock to a new value
    ///
    /// This updates the realtime offset so that CLOCK_REALTIME returns the
    /// specified time. CLOCK_MONOTONIC is unaffected.
    ///
    /// # Arguments
    /// * `new_time` - The new wall-clock time to set
    ///
    /// # Returns
    /// `true` if successful, `false` if the timekeeper is not initialized
    /// or the time is out of range (Linux timespec64_valid_settod)
    pub fn set_realtime(&self, new_time: Timespec) -> bool {
        if !self.is_initialized() || !settod_valid(&new_time) {
            return false;
        }

        let read_tsc = self.get_read_cycles();

        let _g = self.lock.lock();
        self.write_begin();

        // Read current monotonic time
        let now_cycles = read_tsc();
        let cycle_base = self.cycle_base.load(Ordering::Relaxed);
        let mono_base = self.mono_base_ns.load(Ordering::Relaxed);
        let mult = self.mult.load(Ordering::Relaxed);
        let shift = self.shift.load(Ordering::Relaxed);

        let delta_cycles = cycles_delta(now_cycles, cycle_base);
        let delta_ns = ((u128::from(delta_cycles) * u128::from(mult)) >> shift) as u64;
        let mono_ns = mono_base.wrapping_add(delta_ns);

        // Calculate new offset: realtime = monotonic + offset
        // So offset = realtime - monotonic
        let new_time_ns = new_time.to_nanos();
        let new_offset = new_time_ns - i128::from(mono_ns);

        // Store new offset
        self.realtime_offset_ns
            .store(new_offset as i64, Ordering::Relaxed);

        self.write_end();
        drop(_g);
        clock_was_set();
        true
    }

    /// CLOCK_REALTIME - CLOCK_MONOTONIC, ns
    pub fn real_offset(&self) -> i64 {
        self.realtime_offset_ns.load(Ordering::Relaxed)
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
        let read_tsc = self.get_read_cycles();
        let g = self.lock.lock();
        let now = self.read(ClockId::Realtime, read_tsc).to_nanos();
        if !settod_valid(&Timespec::from_nanos(now + i128::from(delta_ns))) {
            return false;
        }
        self.write_begin();
        let off = self.realtime_offset_ns.load(Ordering::Relaxed);
        self.realtime_offset_ns
            .store(off.wrapping_add(delta_ns), Ordering::Relaxed);
        self.write_end();
        drop(g);
        clock_was_set();
        true
    }

    /// adjtimex's state change and read-back under one hold of the lock
    /// (Linux __do_adjtimex under tk_core.lock): `f` changes the NTP state
    /// and may set a new TAI offset; returns the NTP state, the TAI
    /// offset and CLOCK_REALTIME as they are after it
    pub fn ntp_update(&self, f: impl FnOnce(&mut Ntp) -> Option<i32>) -> (Ntp, i32, Timespec) {
        let secs = self.read(ClockId::Monotonic, self.get_read_cycles()).sec;
        let mut g = self.lock.lock();
        g.age(u64::try_from(secs).unwrap_or(0));
        if let Some(tai) = f(&mut g) {
            self.write_begin();
            self.tai_offset.store(tai, Ordering::Relaxed);
            self.write_end();
        }
        let now = self.read(ClockId::Realtime, self.get_read_cycles());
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
pub const TIME_SETTOD_SEC_MAX: i64 = (KTIME_MAX / 1_000_000_000) as i64 - 30 * 365 * 24 * 3600;

/// A wall-clock time that may be set (Linux timespec64_valid_settod)
pub fn settod_valid(t: &Timespec) -> bool {
    t.sec >= 0 && t.sec < TIME_SETTOD_SEC_MAX && t.nsec < 1_000_000_000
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

/// CLOCK_MONOTONIC now in milliseconds, for coarse timeouts and
/// timestamps (0 before the timekeeper runs)
pub fn current_ticks() -> u64 {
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
        .checked_mul(1_000_000_000)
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

/// The deadline of a relative (sec, nsec) timeout; EINVAL if invalid
/// (Linux poll_select_set_timeout)
pub fn deadline_ts(sec: i64, nsec: i64) -> Result<Deadline, crate::util::error::KernelError> {
    if sec < 0 || !(0..1_000_000_000).contains(&nsec) {
        return Err(crate::util::error::KernelError::InvalidArgument);
    }
    if sec == 0 && nsec == 0 {
        return Ok(Some(0));
    }
    Ok(Some(deadline_after(
        monotonic_ns(),
        timespec_to_ns(sec, nsec),
    )))
}

/// CLOCK_REALTIME now in ns (0 before the epoch)
pub fn realtime_ns() -> u64 {
    let ts = TIMEKEEPER.read(ClockId::Realtime, TIMEKEEPER.get_read_cycles());
    if ts.sec < 0 {
        return 0;
    }
    timespec_to_ns(ts.sec, i64::from(ts.nsec))
}

/// Get current monotonic time in nanoseconds
///
/// Returns the current monotonic clock time since boot in nanoseconds.
/// Suitable for process start times and precise timing measurements.
pub fn monotonic_ns() -> u64 {
    let ts = TIMEKEEPER.read(ClockId::Monotonic, TIMEKEEPER.get_read_cycles());
    timespec_to_ns(ts.sec, i64::from(ts.nsec))
}
