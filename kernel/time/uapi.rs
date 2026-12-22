//! Canonical Linux 64-bit UAPI time and notification structures.
//!
//! Single source of truth for user-space time structs (`LinuxTimespec`,
//! `LinuxTimeval`, `ITimerSpec`, `ITimerVal`) and `SigEvent`, with validating
//! conversions to kernel nanosecond durations and deadlines.
//!
//! All user-space timeout syscalls (`futex`, `semtimedop`, `mq_timed*`,
//! `recvmmsg`, `ppoll`/`select`/`pselect6`, `epoll_pwait2`, `nanosleep`,
//! `clock_*`, `timerfd_*`, `timer_*`, `rt_sigtimedwait`, `io_uring`, `aio`)
//! parse user time values through this module.

use crate::time::{ClockId, KTIME_MAX, deadline_after, monotonic_ns, timespec_to_ns};
use crate::uaccess::UserPtr;
use crate::util::error::{KernelError, KernelResult};
use crate::util::pod::FromBytes;

/// Nanoseconds per second.
pub const NSEC_PER_SEC: i64 = 1_000_000_000;
/// Microseconds per second.
pub const USEC_PER_SEC: i64 = 1_000_000;
/// Nanoseconds per microsecond.
pub const NSEC_PER_USEC: i64 = 1_000;

// ============================================================================
// LinuxTimespec (struct timespec / struct __kernel_timespec)
// ============================================================================

/// Linux `struct timespec` / `struct __kernel_timespec` (64-bit ABI).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LinuxTimespec {
    pub tv_sec: i64,
    pub tv_nsec: i64,
}
crate::pod!(LinuxTimespec { tv_sec, tv_nsec });

const _: () = assert!(core::mem::size_of::<LinuxTimespec>() == 16);

impl LinuxTimespec {
    /// Construct from a nanosecond count.
    pub const fn from_ns(ns: u64) -> Self {
        Self {
            tv_sec: (ns / NSEC_PER_SEC as u64) as i64,
            tv_nsec: (ns % NSEC_PER_SEC as u64) as i64,
        }
    }

    /// True if both seconds and nanoseconds are zero.
    pub const fn is_zero(&self) -> bool {
        self.tv_sec == 0 && self.tv_nsec == 0
    }

    /// Validate that `tv_sec >= 0` and `0 <= tv_nsec < 1_000_000_000`
    /// (Linux `timespec64_valid_strict`).
    pub const fn is_valid(&self) -> bool {
        self.tv_sec >= 0 && self.tv_nsec >= 0 && self.tv_nsec < NSEC_PER_SEC
    }

    /// Validate and convert to a nanosecond duration, clamping overflow to
    /// [`KTIME_MAX`] (matching Linux `timespec64_valid` + `timespec64_to_ktime`).
    ///
    /// Rejects negative `tv_sec`, negative `tv_nsec`, or `tv_nsec >= 1_000_000_000`
    /// with `EINVAL`.
    pub fn to_duration_ns(self) -> KernelResult<u64> {
        if !self.is_valid() {
            return Err(KernelError::InvalidArgument);
        }
        Ok(timespec_to_ns(self.tv_sec, self.tv_nsec))
    }

    /// Validate as a relative timeout and compute an absolute deadline on
    /// `clock`, clamping overflow to [`KTIME_MAX`].
    pub fn to_rel_deadline(self, clock: ClockId) -> KernelResult<u64> {
        let dur = self.to_duration_ns()?;
        Ok(deadline_after(clock.now_ns(), dur))
    }

    /// Validate as a relative `CLOCK_MONOTONIC` poll/select/epoll timeout
    /// (Linux `poll_select_set_timeout`): returns `Ok(0)` for a zero timeout
    /// (meaning "do not block"), else an absolute `CLOCK_MONOTONIC` deadline
    /// clamped to [`KTIME_MAX`].
    pub fn to_poll_deadline(self) -> KernelResult<u64> {
        let dur = self.to_duration_ns()?;
        if dur == 0 {
            return Ok(0);
        }
        Ok(deadline_after(monotonic_ns(), dur))
    }

    /// Validate as an absolute deadline (`tv_sec >= 0 && 0..1_000_000_000`,
    /// returning `EINVAL` otherwise) and convert to nanoseconds clamped to
    /// [`KTIME_MAX`].
    pub fn to_abs_deadline(self) -> KernelResult<u64> {
        self.to_duration_ns()
    }

    /// Convert to nanoseconds like Linux `timespec64_to_ktime` without
    /// rejecting negative or unnormalized inputs: negative total values clamp
    /// to `0` (already due) and overflow clamps to [`KTIME_MAX`].
    ///
    /// Used only by Linux ABIs that intentionally accept unvalidated timeouts
    /// (`io_getevents`, `io_uring_enter(IORING_ENTER_EXT_ARG)`).
    pub fn to_ktime_clamped(self) -> u64 {
        let ns = i128::from(self.tv_sec) * i128::from(NSEC_PER_SEC) + i128::from(self.tv_nsec);
        ns.clamp(0, i128::from(KTIME_MAX)) as u64
    }

    /// Read a `LinuxTimespec` from user memory.
    pub fn read_user(ptr: UserPtr<Self>) -> KernelResult<Self> {
        Ok(ptr.read()?)
    }

    /// Read an optional `LinuxTimespec` from user memory (`NULL` -> `Ok(None)`).
    pub fn read_user_opt(ptr: UserPtr<Self>) -> KernelResult<Option<Self>> {
        if ptr.is_null() {
            return Ok(None);
        }
        Ok(Some(ptr.read()?))
    }
}

// ============================================================================
// LinuxTimeval (struct timeval / struct __kernel_timex_timeval)
// ============================================================================

/// Linux `struct timeval` / `struct __kernel_timex_timeval` (64-bit ABI).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LinuxTimeval {
    pub tv_sec: i64,
    pub tv_usec: i64,
}
crate::pod!(LinuxTimeval { tv_sec, tv_usec });

const _: () = assert!(core::mem::size_of::<LinuxTimeval>() == 16);

impl LinuxTimeval {
    /// Construct from a nanosecond count (truncating sub-microsecond remainder).
    pub const fn from_ns(ns: u64) -> Self {
        Self {
            tv_sec: (ns / NSEC_PER_SEC as u64) as i64,
            tv_usec: ((ns % NSEC_PER_SEC as u64) / NSEC_PER_USEC as u64) as i64,
        }
    }

    /// Convert a [`LinuxTimespec`] to `LinuxTimeval`, rounding up any partial
    /// microsecond (Linux `itimer` remaining time never rounds down to 0).
    pub const fn from_timespec_ceil(ts: LinuxTimespec) -> Self {
        let mut sec = ts.tv_sec;
        let mut usec = (ts.tv_nsec + (NSEC_PER_USEC - 1)) / NSEC_PER_USEC;
        if usec >= USEC_PER_SEC {
            sec = sec.saturating_add(1);
            usec -= USEC_PER_SEC;
        }
        Self {
            tv_sec: sec,
            tv_usec: usec,
        }
    }

    /// Validate that `tv_sec >= 0` and `0 <= tv_usec < 1_000_000`.
    pub const fn is_valid(&self) -> bool {
        self.tv_sec >= 0 && self.tv_usec >= 0 && self.tv_usec < USEC_PER_SEC
    }

    /// Strictly validate (`tv_sec >= 0 && 0..1_000_000`) and convert to
    /// [`LinuxTimespec`], returning `EINVAL` otherwise.
    pub fn to_timespec(self) -> KernelResult<LinuxTimespec> {
        if !self.is_valid() {
            return Err(KernelError::InvalidArgument);
        }
        Ok(LinuxTimespec {
            tv_sec: self.tv_sec,
            tv_nsec: self.tv_usec * NSEC_PER_USEC,
        })
    }

    /// Normalize a `select(2)` timeval (Linux `kern_select`): rejects negative
    /// `tv_sec` or `tv_usec` with `EINVAL`, carrying `tv_usec >= 1_000_000`
    /// into `tv_sec`.
    pub fn normalize_to_timespec(self) -> KernelResult<LinuxTimespec> {
        if self.tv_sec < 0 || self.tv_usec < 0 {
            return Err(KernelError::InvalidArgument);
        }
        let carry = self.tv_usec / USEC_PER_SEC;
        let rem_usec = self.tv_usec % USEC_PER_SEC;
        Ok(LinuxTimespec {
            tv_sec: self.tv_sec.saturating_add(carry),
            tv_nsec: rem_usec * NSEC_PER_USEC,
        })
    }

    /// Strictly validate (`tv_sec >= 0 && 0..1_000_000`) and convert to a
    /// nanosecond duration, clamping overflow to [`KTIME_MAX`].
    pub fn to_duration_ns(self) -> KernelResult<u64> {
        self.to_timespec()?.to_duration_ns()
    }

    /// Strictly validate as a relative timeout and compute an absolute
    /// deadline on `clock`, clamping overflow to [`KTIME_MAX`].
    #[allow(dead_code)] // Part of canonical time::uapi API; covered by unit tests.
    pub fn to_rel_deadline(self, clock: ClockId) -> KernelResult<u64> {
        self.to_timespec()?.to_rel_deadline(clock)
    }

    /// Read a `LinuxTimeval` from user memory.
    pub fn read_user(ptr: UserPtr<Self>) -> KernelResult<Self> {
        Ok(ptr.read()?)
    }

    /// Read an optional `LinuxTimeval` from user memory (`NULL` -> `Ok(None)`).
    pub fn read_user_opt(ptr: UserPtr<Self>) -> KernelResult<Option<Self>> {
        if ptr.is_null() {
            return Ok(None);
        }
        Ok(Some(ptr.read()?))
    }
}

// ============================================================================
// ITimerSpec & ITimerVal
// ============================================================================

/// Linux `struct itimerspec` (64-bit ABI, used by `timerfd_*` and POSIX `timer_*`).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ITimerSpec {
    /// Interval for periodic timer (0 = one-shot)
    pub it_interval: LinuxTimespec,
    /// Initial expiration time
    pub it_value: LinuxTimespec,
}
crate::pod!(ITimerSpec {
    it_interval,
    it_value
});

const _: () = assert!(core::mem::size_of::<ITimerSpec>() == 32);

impl ITimerSpec {
    /// Check if this timer spec represents a disarmed timer (`it_value == 0`).
    pub const fn is_disarmed(&self) -> bool {
        self.it_value.is_zero()
    }

    /// Linux `itimerspec64_valid`: both `it_value` and `it_interval` are valid.
    pub const fn is_valid(&self) -> bool {
        self.it_value.is_valid() && self.it_interval.is_valid()
    }

    /// Validate both fields, returning `EINVAL` if either is invalid.
    pub fn validate(&self) -> KernelResult<()> {
        if self.is_valid() {
            Ok(())
        } else {
            Err(KernelError::InvalidArgument)
        }
    }

    /// Convert `it_value` to nanoseconds (clamped to `[0, KTIME_MAX]`).
    pub fn value_to_ns(&self) -> u64 {
        timespec_to_ns(self.it_value.tv_sec, self.it_value.tv_nsec)
    }

    /// Convert `it_interval` to nanoseconds (clamped to `[0, KTIME_MAX]`).
    pub fn interval_to_ns(&self) -> u64 {
        timespec_to_ns(self.it_interval.tv_sec, self.it_interval.tv_nsec)
    }

    /// Construct from nanosecond `(value_ns, interval_ns)`.
    pub const fn from_ns(value_ns: u64, interval_ns: u64) -> Self {
        Self {
            it_value: LinuxTimespec::from_ns(value_ns),
            it_interval: LinuxTimespec::from_ns(interval_ns),
        }
    }

    /// Read an `ITimerSpec` from user memory.
    pub fn read_user(ptr: UserPtr<Self>) -> KernelResult<Self> {
        Ok(ptr.read()?)
    }
}

/// Linux `struct itimerval` (64-bit ABI, used by `getitimer`/`setitimer`).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ITimerVal {
    pub it_interval: LinuxTimeval,
    pub it_value: LinuxTimeval,
}
crate::pod!(ITimerVal {
    it_interval,
    it_value
});

const _: () = assert!(core::mem::size_of::<ITimerVal>() == 32);

impl ITimerVal {
    /// Convert an [`ITimerSpec`] to `ITimerVal` (rounding partial microseconds up).
    pub const fn from_itimerspec(spec: ITimerSpec) -> Self {
        Self {
            it_interval: LinuxTimeval::from_timespec_ceil(spec.it_interval),
            it_value: LinuxTimeval::from_timespec_ceil(spec.it_value),
        }
    }

    /// Strictly validate and convert to [`ITimerSpec`], returning `EINVAL` if
    /// either field is negative or has `tv_usec >= 1_000_000`.
    pub fn to_itimerspec(self) -> KernelResult<ITimerSpec> {
        Ok(ITimerSpec {
            it_interval: self.it_interval.to_timespec()?,
            it_value: self.it_value.to_timespec()?,
        })
    }
}

// ============================================================================
// SigEvent (struct sigevent)
// ============================================================================

/// POSIX notification methods (`sigev_notify`, Linux `include/uapi/asm-generic/siginfo.h`).
pub mod sigev_notify {
    /// Notify via signal (default).
    pub const SIGEV_SIGNAL: i32 = 0;
    /// No notification.
    pub const SIGEV_NONE: i32 = 1;
    /// Notify via thread (or netlink cookie for POSIX mqueues).
    pub const SIGEV_THREAD: i32 = 2;
    /// Signal a specific thread (POSIX timers).
    pub const SIGEV_THREAD_ID: i32 = 4;
}

/// Linux `struct sigevent` (64-bit ABI, 64 bytes).
///
/// Shared between POSIX timers (`timer_create`) and POSIX message queues
/// (`mq_notify`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SigEvent {
    /// Data passed with notification (`union sigval`: int or pointer, 8 bytes).
    pub sigev_value: u64,
    /// Signal number (`SIGEV_SIGNAL`) or netlink fd (mqueue `SIGEV_THREAD`).
    pub sigev_signo: i32,
    /// Notification method (`SIGEV_SIGNAL`, `SIGEV_NONE`, `SIGEV_THREAD`, `SIGEV_THREAD_ID`).
    pub sigev_notify: i32,
    /// Thread ID for `SIGEV_THREAD_ID` (union with `sigev_notify_function`/`attributes`).
    pub sigev_notify_thread_id: i32,
    /// Padding to match Linux `sizeof(struct sigevent) == 64`.
    pub _pad: [i32; 11],
}
crate::pod!(SigEvent {
    sigev_value,
    sigev_signo,
    sigev_notify,
    sigev_notify_thread_id,
    _pad
});

const _: () = assert!(core::mem::size_of::<SigEvent>() == 64);

impl SigEvent {
    /// Default POSIX timer `sigevent` (`SIGEV_SIGNAL`, `SIGALRM`).
    pub fn timer_default() -> Self {
        Self {
            sigev_signo: i32::from(crate::signal::SIGALRM),
            sigev_notify: sigev_notify::SIGEV_SIGNAL,
            ..FromBytes::zeroed()
        }
    }

    /// Parsed signal: `None` for 0 or an out-of-range signal number.
    pub fn signal(&self) -> Option<crate::signal::Signal> {
        crate::signal::Signal::from_int(self.sigev_signo)
    }

    /// Read an optional `SigEvent` from user memory (`NULL` -> `Ok(None)`).
    pub fn read_user_opt(ptr: UserPtr<Self>) -> KernelResult<Option<Self>> {
        if ptr.is_null() {
            return Ok(None);
        }
        Ok(Some(ptr.read()?))
    }
}

impl Default for SigEvent {
    fn default() -> Self {
        Self::timer_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::uaccess::UserMem;
    use crate::util::pod::IntoBytes;

    #[test]
    fn timespec_validation_and_duration() {
        // Valid values
        let z = LinuxTimespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        assert!(z.is_zero());
        assert!(z.is_valid());
        assert_eq!(z.to_duration_ns(), Ok(0));
        assert_eq!(z.to_abs_deadline(), Ok(0));
        assert_eq!(z.to_poll_deadline(), Ok(0));

        let ts = LinuxTimespec {
            tv_sec: 2,
            tv_nsec: 999_999_999,
        };
        assert!(!ts.is_zero());
        assert!(ts.is_valid());
        assert_eq!(ts.to_duration_ns(), Ok(2_999_999_999));
        assert_eq!(ts.to_abs_deadline(), Ok(2_999_999_999));
        assert_eq!(LinuxTimespec::from_ns(2_999_999_999), ts);

        // Negative tv_sec rejected with EINVAL
        for bad_sec in [-1, -100, i64::MIN] {
            let bad = LinuxTimespec {
                tv_sec: bad_sec,
                tv_nsec: 0,
            };
            assert!(!bad.is_valid());
            assert_eq!(bad.to_duration_ns(), Err(KernelError::InvalidArgument));
            assert_eq!(bad.to_abs_deadline(), Err(KernelError::InvalidArgument));
            assert_eq!(
                bad.to_rel_deadline(ClockId::Monotonic),
                Err(KernelError::InvalidArgument)
            );
            assert_eq!(bad.to_poll_deadline(), Err(KernelError::InvalidArgument));
        }

        // Negative or out-of-range tv_nsec rejected with EINVAL
        for bad_nsec in [-1, i64::MIN, NSEC_PER_SEC, NSEC_PER_SEC + 1, i64::MAX] {
            let bad = LinuxTimespec {
                tv_sec: 1,
                tv_nsec: bad_nsec,
            };
            assert!(!bad.is_valid());
            assert_eq!(bad.to_duration_ns(), Err(KernelError::InvalidArgument));
            assert_eq!(bad.to_abs_deadline(), Err(KernelError::InvalidArgument));
            assert_eq!(
                bad.to_rel_deadline(ClockId::Realtime),
                Err(KernelError::InvalidArgument)
            );
        }

        // Overflow clamps to KTIME_MAX
        let huge = LinuxTimespec {
            tv_sec: i64::MAX,
            tv_nsec: 999_999_999,
        };
        assert!(huge.is_valid());
        assert_eq!(huge.to_duration_ns(), Ok(KTIME_MAX));
        assert_eq!(huge.to_abs_deadline(), Ok(KTIME_MAX));
        assert_eq!(huge.to_rel_deadline(ClockId::Monotonic), Ok(KTIME_MAX));
        assert_eq!(huge.to_poll_deadline(), Ok(KTIME_MAX));

        // Boundary just past KTIME_MAX / 1e9
        let just_over = LinuxTimespec {
            tv_sec: (KTIME_MAX / NSEC_PER_SEC as u64) as i64 + 1,
            tv_nsec: 0,
        };
        assert_eq!(just_over.to_duration_ns(), Ok(KTIME_MAX));
    }

    #[test]
    fn timespec_ktime_clamped() {
        assert_eq!(
            LinuxTimespec {
                tv_sec: -1,
                tv_nsec: 0
            }
            .to_ktime_clamped(),
            0
        );
        assert_eq!(
            LinuxTimespec {
                tv_sec: i64::MIN,
                tv_nsec: i64::MIN
            }
            .to_ktime_clamped(),
            0
        );
        assert_eq!(
            LinuxTimespec {
                tv_sec: -1,
                tv_nsec: 1_500_000_000
            }
            .to_ktime_clamped(),
            500_000_000
        );
        assert_eq!(
            LinuxTimespec {
                tv_sec: i64::MAX,
                tv_nsec: i64::MAX
            }
            .to_ktime_clamped(),
            KTIME_MAX
        );
    }

    #[test]
    fn timespec_read_user_and_opt() {
        assert_eq!(LinuxTimespec::read_user_opt(UserPtr::new(0)), Ok(None));
        assert_eq!(
            LinuxTimespec::read_user(UserPtr::new(0)),
            Err(KernelError::BadAddress)
        );

        let expected = LinuxTimespec {
            tv_sec: 42,
            tv_nsec: 123_456,
        };
        let mem = UserMem::with(expected.as_bytes(), 0);
        let ptr = UserPtr::<LinuxTimespec>::new(mem.addr());
        assert_eq!(LinuxTimespec::read_user(ptr), Ok(expected));
        assert_eq!(LinuxTimespec::read_user_opt(ptr), Ok(Some(expected)));
    }

    #[test]
    fn timeval_validation_and_normalization() {
        let tv = LinuxTimeval {
            tv_sec: 3,
            tv_usec: 250_000,
        };
        assert!(tv.is_valid());
        assert_eq!(tv.to_duration_ns(), Ok(3_250_000_000));
        assert_eq!(
            tv.to_timespec(),
            Ok(LinuxTimespec {
                tv_sec: 3,
                tv_nsec: 250_000_000,
            })
        );
        assert_eq!(LinuxTimeval::from_ns(3_250_000_999), tv);

        // Strict validation rejects negative tv_sec, negative tv_usec, or tv_usec >= 1e6
        for bad in [
            LinuxTimeval {
                tv_sec: -1,
                tv_usec: 0,
            },
            LinuxTimeval {
                tv_sec: i64::MIN,
                tv_usec: 0,
            },
            LinuxTimeval {
                tv_sec: 0,
                tv_usec: -1,
            },
            LinuxTimeval {
                tv_sec: 0,
                tv_usec: USEC_PER_SEC,
            },
        ] {
            assert!(!bad.is_valid());
            assert_eq!(bad.to_duration_ns(), Err(KernelError::InvalidArgument));
            assert_eq!(
                bad.to_rel_deadline(ClockId::Monotonic),
                Err(KernelError::InvalidArgument)
            );
        }

        // select(2) normalization carries tv_usec >= 1e6 into tv_sec, rejects negatives
        assert_eq!(
            LinuxTimeval {
                tv_sec: 1,
                tv_usec: 2_500_000,
            }
            .normalize_to_timespec(),
            Ok(LinuxTimespec {
                tv_sec: 3,
                tv_nsec: 500_000_000,
            })
        );
        assert_eq!(
            LinuxTimeval {
                tv_sec: -1,
                tv_usec: 2_000_000,
            }
            .normalize_to_timespec(),
            Err(KernelError::InvalidArgument)
        );
        assert_eq!(
            LinuxTimeval {
                tv_sec: 1,
                tv_usec: -1,
            }
            .normalize_to_timespec(),
            Err(KernelError::InvalidArgument)
        );

        // Ceiling conversion for getitimer/setitimer
        assert_eq!(
            LinuxTimeval::from_timespec_ceil(LinuxTimespec {
                tv_sec: 0,
                tv_nsec: 1,
            }),
            LinuxTimeval {
                tv_sec: 0,
                tv_usec: 1,
            }
        );
        assert_eq!(
            LinuxTimeval::from_timespec_ceil(LinuxTimespec {
                tv_sec: 1,
                tv_nsec: 999_999_001,
            }),
            LinuxTimeval {
                tv_sec: 2,
                tv_usec: 0,
            }
        );
    }

    #[test]
    fn itimerspec_and_itimerval_validation() {
        let disarmed = ITimerSpec::from_ns(0, 500_000_000);
        assert!(disarmed.is_disarmed());
        assert!(disarmed.is_valid());
        assert_eq!(disarmed.validate(), Ok(()));
        assert_eq!(disarmed.value_to_ns(), 0);
        assert_eq!(disarmed.interval_to_ns(), 500_000_000);

        let bad_val = ITimerSpec {
            it_interval: LinuxTimespec::default(),
            it_value: LinuxTimespec {
                tv_sec: -1,
                tv_nsec: 0,
            },
        };
        assert!(!bad_val.is_valid());
        assert_eq!(bad_val.validate(), Err(KernelError::InvalidArgument));

        let bad_intv = ITimerSpec {
            it_interval: LinuxTimespec {
                tv_sec: 0,
                tv_nsec: NSEC_PER_SEC,
            },
            it_value: LinuxTimespec::from_ns(1000),
        };
        assert!(!bad_intv.is_valid());
        assert_eq!(bad_intv.validate(), Err(KernelError::InvalidArgument));

        let iv = ITimerVal::from_itimerspec(ITimerSpec::from_ns(1_000_001, 2_000_000));
        assert_eq!(
            iv.it_value,
            LinuxTimeval {
                tv_sec: 0,
                tv_usec: 1001,
            }
        );
        assert_eq!(
            iv.it_interval,
            LinuxTimeval {
                tv_sec: 0,
                tv_usec: 2000,
            }
        );
        assert!(iv.to_itimerspec().is_ok());

        let bad_iv = ITimerVal {
            it_interval: LinuxTimeval {
                tv_sec: 0,
                tv_usec: USEC_PER_SEC,
            },
            it_value: LinuxTimeval::default(),
        };
        assert_eq!(bad_iv.to_itimerspec(), Err(KernelError::InvalidArgument));
    }

    #[test]
    fn sigevent_layout_and_helpers() {
        assert_eq!(core::mem::size_of::<SigEvent>(), 64);
        assert_eq!(core::mem::offset_of!(SigEvent, sigev_value), 0);
        assert_eq!(core::mem::offset_of!(SigEvent, sigev_signo), 8);
        assert_eq!(core::mem::offset_of!(SigEvent, sigev_notify), 12);
        assert_eq!(core::mem::offset_of!(SigEvent, sigev_notify_thread_id), 16);

        assert_eq!(sigev_notify::SIGEV_SIGNAL, 0);
        assert_eq!(sigev_notify::SIGEV_NONE, 1);
        assert_eq!(sigev_notify::SIGEV_THREAD, 2);
        assert_eq!(sigev_notify::SIGEV_THREAD_ID, 4);

        let def = SigEvent::default();
        assert_eq!(def.sigev_notify, sigev_notify::SIGEV_SIGNAL);
        assert_eq!(def.sigev_signo, i32::from(crate::signal::SIGALRM));
        assert_eq!(def.signal(), Some(crate::signal::SIGALRM));

        let bad = SigEvent {
            sigev_signo: 0,
            ..def
        };
        assert_eq!(bad.signal(), None);
        let bad_neg = SigEvent {
            sigev_signo: -1,
            ..def
        };
        assert_eq!(bad_neg.signal(), None);
    }
}
