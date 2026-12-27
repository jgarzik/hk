//! Kernel printk frontend
//!
//! Implements Linux-style printk backed by the single structured record ring
//! in [`crate::kmsg`]:
//! - Messages are appended once into `kmsg`'s statically-allocated record ring
//!   (usable from the very first `printk!` before heap init)
//! - Each registered console tracks its own record sequence cursor (`seq`)
//! - Newly registered consoles with `CON_PRINTBUFFER` replay missed records
//!   independently without duplicating output across boot-to-real handoff
//!
//! ## SMP Locking
//!
//! Lock order (strictly maintained across `printk`, `/dev/kmsg` writes,
//! `register_console`, and `unregister_console`):
//! 1. `OUTPUT_LOCK` (`IrqSpinlock`, held for entire message or replay record)
//! 2. `kmsg::LOG` (`IrqSpinlock` leaf, record ring read/write, released before
//!    `CONSOLE_REGISTRY` and console I/O)
//! 3. `CONSOLE_REGISTRY` (`IrqSpinlock` leaf, snapshot/seq update, released
//!    before console I/O)
//! 4. Console driver `write()` (e.g., `UartPort.xmit`)
//!
//! ## Panic-Safe Output
//!
//! During panic (`OOPS_IN_PROGRESS`), `output_lock()`, `kmsg::LOG`, and
//! `CONSOLE_REGISTRY` all use `try_lock()` and fall back to
//! `CurrentArch::early_write` / `console::panic_flush` if contended or
//! recursive on the same CPU.

use ::core::fmt::{self, Write};
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use super::console;
use crate::arch::{CurrentArch, EarlyConOps};
use crate::sync::{IrqSpinlock, IrqSpinlockGuard};

/// Staging and console-emit buffer protected by `OUTPUT_LOCK`.
///
/// Batches `fmt::Write::write_str` fragments into a single `kmsg::log_text()`
/// call, then reuses the same static buffer (zero stack allocation) to format
/// completed records out of `kmsg::LOG` for `console::console_write_at()`.
struct LineBuf {
    buf: [u8; crate::kmsg::CONSOLE_LINE_MAX],
    len: usize,
}

impl LineBuf {
    const fn new() -> Self {
        Self {
            buf: [0; crate::kmsg::CONSOLE_LINE_MAX],
            len: 0,
        }
    }
}

/// Output lock - serializes all console/serial writes, `/dev/kmsg` console
/// emits, and console registration replays across CPUs (Linux `console_lock`
/// role for output atomicity).
static OUTPUT_LOCK: IrqSpinlock<LineBuf> = IrqSpinlock::new(LineBuf::new());

/// The CPU holding OUTPUT_LOCK, plus one (0: none or not known)
static OUTPUT_OWNER: AtomicU32 = AtomicU32::new(0);

/// OUTPUT_LOCK held, its owner recorded
pub(crate) struct OutputGuard {
    lock: IrqSpinlockGuard<'static, LineBuf>,
}

impl OutputGuard {
    /// Stage `bytes` into the line buffer, flushing whenever full.
    fn push(&mut self, bytes: &[u8]) {
        let mut rem = bytes;
        while !rem.is_empty() {
            let space = self.lock.buf.len() - self.lock.len;
            if space == 0 {
                self.flush();
                continue;
            }
            let n = rem.len().min(space);
            let dst = self.lock.len;
            self.lock.buf[dst..dst + n].copy_from_slice(&rem[..n]);
            self.lock.len = dst + n;
            rem = &rem[n..];
        }
    }

    /// Append staged bytes to `kmsg::LOG` and emit every completed record to
    /// enabled consoles.
    fn flush(&mut self) {
        let len = self.lock.len;
        if len == 0 {
            return;
        }
        self.lock.len = 0;
        let oops = oops_in_progress();
        let Some((start_seq, end_seq)) = crate::kmsg::log_text(&self.lock.buf[..len], oops) else {
            // Panic path with kmsg::LOG contended: emit staged bytes directly
            // so panic output is never lost or deadlocked.
            console::console_write_oops_raw(&self.lock.buf[..len]);
            return;
        };
        if start_seq < end_seq {
            let emitted = self.emit_records(start_seq, end_seq, oops);
            if emitted == 0 && oops {
                // LOG became contended before the first record overwrote buf
                console::console_write_oops_raw(&self.lock.buf[..len]);
            }
        }
    }

    /// Read and emit records in `start_seq..end_seq` from `kmsg::LOG` to
    /// enabled consoles, reusing `self.lock.buf` (which must be empty).
    /// Returns the number of records emitted.
    fn emit_records(&mut self, start_seq: u64, end_seq: u64, oops: bool) -> usize {
        debug_assert_eq!(self.lock.len, 0);
        let mut seq = start_seq;
        let mut hint = None;
        let mut emitted = 0usize;
        while seq < end_seq {
            let (rec, _dropped) =
                crate::kmsg::read_console_record(&mut seq, &mut hint, &mut self.lock.buf, oops);
            let Some(n) = rec else {
                break;
            };
            console::console_write_at(&self.lock.buf[..n], seq);
            emitted += 1;
        }
        emitted
    }
}

impl Drop for OutputGuard {
    fn drop(&mut self) {
        // Before the lock goes (the field drops after this)
        OUTPUT_OWNER.store(0, Ordering::Relaxed);
    }
}

/// This CPU, plus one (0 in host tests where parallel threads share slot 0)
fn me() -> u32 {
    if cfg!(test) {
        0
    } else {
        crate::cpu::this_id() + 1
    }
}

/// Take OUTPUT_LOCK: None when this CPU already holds it (a nested
/// printk) or, when `oops` is true, when another CPU does.
fn output_lock_inner(oops: bool) -> Option<OutputGuard> {
    let me = me();
    if me != 0 && OUTPUT_OWNER.load(Ordering::Relaxed) == me {
        return None;
    }
    let g = if oops {
        OUTPUT_LOCK.try_lock()?
    } else {
        OUTPUT_LOCK.lock()
    };
    OUTPUT_OWNER.store(me, Ordering::Relaxed);
    Some(OutputGuard { lock: g })
}

/// Take OUTPUT_LOCK respecting `OOPS_IN_PROGRESS`.
fn output_lock() -> Option<OutputGuard> {
    output_lock_inner(oops_in_progress())
}

/// Run `f` while holding `OUTPUT_LOCK` (used by `console::register_console`
/// and `console::unregister_console` to preserve the
/// `OUTPUT_LOCK -> kmsg::LOG / CONSOLE_REGISTRY -> driver` lock order).
pub(crate) fn with_output_lock<R>(f: impl FnOnce() -> R) -> Option<R> {
    let _g = output_lock()?;
    Some(f())
}

/// Run `f` while holding `OUTPUT_LOCK`, lending its static line buffer so
/// `console::replay_console` needs zero stack allocation for record formatting.
pub(crate) fn with_output_lock_buf<R>(f: impl FnOnce(&mut [u8]) -> R) -> Option<R> {
    let mut g = output_lock()?;
    debug_assert_eq!(g.lock.len, 0);
    Some(f(&mut g.lock.buf))
}

/// True when the current CPU currently holds `OUTPUT_LOCK` (e.g., inside
/// `printk` -> console driver `write`). Console backends must not perform
/// waitqueue/workqueue wakeups (which take `rq.lock`) while this is true.
pub fn in_output_lock() -> bool {
    let me = me();
    me != 0 && OUTPUT_OWNER.load(Ordering::Relaxed) == me
}

/// Panic/oops in progress - use non-blocking output
static OOPS_IN_PROGRESS: AtomicBool = AtomicBool::new(false);

/// Enter panic mode - subsequent printk uses try_lock
///
/// Call this at the start of the panic handler before any printk calls.
/// Once set, it is never cleared (panic is a one-way trip).
pub fn set_oops_in_progress() {
    OOPS_IN_PROGRESS.store(true, Ordering::Release);
}

/// A panic is printing (Linux oops_in_progress): console drivers only
/// try their locks
pub fn oops_in_progress() -> bool {
    OOPS_IN_PROGRESS.load(Ordering::Acquire)
}

/// Append a pre-structured `/dev/kmsg` record into `kmsg::LOG` and emit it to
/// enabled consoles under `OUTPUT_LOCK`.
pub(crate) fn emit_kmsg_record(pri: u16, text: &[u8]) {
    let oops = oops_in_progress();
    let Some(mut output) = output_lock() else {
        let _ = crate::kmsg::push_record(pri, text, true);
        direct_serial_write(text);
        direct_serial_write(b"\n");
        if oops {
            console::panic_flush(text);
            console::panic_flush(b"\n");
        }
        return;
    };
    if let Some(seq) = crate::kmsg::push_record(pri, text, oops) {
        if output.emit_records(seq, seq + 1, oops) == 0 && oops {
            console::console_write_oops_raw(text);
            console::console_write_oops_raw(b"\n");
        }
    } else {
        console::console_write_oops_raw(text);
        console::console_write_oops_raw(b"\n");
    }
}

/// Direct serial write - bypasses console subsystem for panic safety
fn direct_serial_write(bytes: &[u8]) {
    CurrentArch::early_write(bytes);
}

/// Printk writer for fmt::Write
///
/// Holds OUTPUT_LOCK for the duration of all write_str calls,
/// ensuring entire formatted messages are written atomically.
///
/// In panic mode (OOPS_IN_PROGRESS), uses try_lock() with direct
/// serial fallback to avoid deadlock.
pub struct PrintkWriter {
    /// Lock guard (None if nested on this CPU, or in panic mode with the
    /// lock unavailable)
    guard: Option<OutputGuard>,
}

impl PrintkWriter {
    /// Create a new PrintkWriter, acquiring the output lock
    ///
    /// Nested on this CPU, or in panic mode with the lock held elsewhere,
    /// writes go directly to serial.
    pub fn new() -> Self {
        Self {
            guard: output_lock(),
        }
    }
}

impl Write for PrintkWriter {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        if let Some(ref mut g) = self.guard {
            // Normal path: stage under OUTPUT_LOCK so the formatted message
            // reaches kmsg::LOG and console drivers atomically on drop.
            g.push(s.as_bytes());
        } else {
            // Panic/nested path: couldn't get lock, write directly to serial
            // and flush straight to the foreground VT screen on panic.
            let _ = crate::kmsg::log_text(s.as_bytes(), true);
            direct_serial_write(s.as_bytes());
            if OOPS_IN_PROGRESS.load(Ordering::Acquire) {
                crate::console::panic_flush(s.as_bytes());
            }
        }
        Ok(())
    }
}

impl Drop for PrintkWriter {
    fn drop(&mut self) {
        if let Some(ref mut g) = self.guard {
            g.flush();
        }
    }
}

/// Print to kernel log (like Linux printk)
///
/// Messages are buffered and optionally sent to console.
/// Always succeeds - never blocks or fails.
/// The output lock is held for the entire format operation,
/// ensuring atomic output even for messages with multiple arguments.
#[macro_export]
macro_rules! printk {
    ($($arg:tt)*) => {{
        use ::core::fmt::Write;
        // The arguments are evaluated (the scrutinee's temporaries live
        // to the end of the match) before OUTPUT_LOCK is taken, as a
        // Linux printk caller's are
        match ::core::format_args!($($arg)*) {
            args => {
                let mut writer = $crate::printk::PrintkWriter::new();
                let _ = writer.write_fmt(args);
                // writer dropped here, releasing OUTPUT_LOCK
            }
        }
    }};
}

/// Print to kernel log with newline
///
/// Uses a single writer for the message and newline to ensure atomicity.
#[macro_export]
macro_rules! printkln {
    () => {
        $crate::printk!("\n")
    };
    ($($arg:tt)*) => {{
        use ::core::fmt::Write;
        // Arguments evaluated before OUTPUT_LOCK is taken (`printk!`)
        match ::core::format_args!($($arg)*) {
            args => {
                let mut writer = $crate::printk::PrintkWriter::new();
                let _ = writer.write_fmt(args);
                let _ = writer.write_str("\n");
                // writer dropped here, releasing OUTPUT_LOCK
            }
        }
    }};
}

/// Get kernel log record ring statistics (non-blocking during oops)
pub fn stats() -> (usize, usize, bool) {
    crate::kmsg::stats(oops_in_progress())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn output_lock_oops_trylock_never_deadlocks() {
        let _held = OUTPUT_LOCK.lock();
        assert!(output_lock_inner(true).is_none());
    }

    #[test]
    fn stats_reflects_single_kmsg_ring() {
        let (_used, cap, _overflow) = stats();
        assert_eq!(cap, crate::kmsg::LOG_BUF_LEN);
    }
}
