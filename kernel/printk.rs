//! Kernel printk with buffering
//!
//! Implements Linux-style printk that always works:
//! - Messages are stored in a non-destructive monotonic ring buffer
//! - Each registered console tracks its own sequence cursor (`seq`)
//! - Newly registered consoles with `CON_PRINTBUFFER` replay missed bytes
//!   independently without duplicating output across boot-to-real handoff
//!
//! ## SMP Locking
//!
//! Lock order (strictly maintained across `printk`, `register_console`, and
//! `unregister_console`):
//! 1. `OUTPUT_LOCK` (`IrqSpinlock`, held for entire message or console replay)
//! 2. `PRINTK` (`IrqSpinlock`, brief ring buffer read/write, released before I/O)
//! 3. `CONSOLE_REGISTRY` (`IrqSpinlock`, brief snapshot/seq update, released before I/O)
//! 4. Console driver `write()` (e.g., `UartPort.xmit`)
//!
//! ## Panic-Safe Output
//!
//! During panic (`OOPS_IN_PROGRESS`), `output_lock()` uses `try_lock()` and
//! falls back to `CurrentArch::early_write` if contended or recursive on the
//! same CPU.

use ::core::fmt::{self, Write};
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use super::console;
use crate::arch::{CurrentArch, EarlyConOps};
use crate::sync::{IrqSpinlock, IrqSpinlockGuard};

/// Staging line buffer protected by `OUTPUT_LOCK` so formatted `printk!` /
/// `printkln!` messages (and `/dev/kmsg` `console_line` calls) emit as a
/// single `console_write_at()` call instead of releasing each UART's port lock
/// between `fmt::Write::write_str` fragments (matching Linux `vprintk_emit`).
struct LineBuf {
    buf: [u8; 512],
    len: usize,
}

impl LineBuf {
    const fn new() -> Self {
        Self {
            buf: [0; 512],
            len: 0,
        }
    }
}

/// Output lock - serializes all console/serial writes and console registration
/// replays across CPUs (Linux `console_lock` role for output atomicity).
static OUTPUT_LOCK: IrqSpinlock<LineBuf> = IrqSpinlock::new(LineBuf::new());

/// The CPU holding OUTPUT_LOCK, plus one (0: none or not known)
static OUTPUT_OWNER: AtomicU32 = AtomicU32::new(0);

/// OUTPUT_LOCK held, its owner recorded
pub(crate) struct OutputGuard {
    lock: IrqSpinlockGuard<'static, LineBuf>,
}

impl OutputGuard {
    /// Stage `bytes` into the line buffer, flushing via `emit` whenever full.
    fn push(&mut self, bytes: &[u8], emit: fn(&[u8])) {
        let mut rem = bytes;
        while !rem.is_empty() {
            let space = self.lock.buf.len() - self.lock.len;
            if space == 0 {
                self.flush(emit);
                continue;
            }
            let n = rem.len().min(space);
            let dst = self.lock.len;
            self.lock.buf[dst..dst + n].copy_from_slice(&rem[..n]);
            self.lock.len = dst + n;
            rem = &rem[n..];
        }
    }

    /// Flush staged bytes via `emit`.
    fn flush(&mut self, emit: fn(&[u8])) {
        let len = self.lock.len;
        if len > 0 {
            self.lock.len = 0;
            emit(&self.lock.buf[..len]);
        }
    }
}

impl Drop for OutputGuard {
    fn drop(&mut self) {
        // Before the lock goes (the field drops after this)
        OUTPUT_OWNER.store(0, Ordering::Relaxed);
    }
}

/// This CPU, plus one (0 before its per-CPU data exists)
fn me() -> u32 {
    crate::cpu::try_this_id().map_or(0, |c| c + 1)
}

/// Take OUTPUT_LOCK: None when this CPU already holds it (a nested
/// printk) or, during an oops, when another CPU does
fn output_lock() -> Option<OutputGuard> {
    let me = me();
    if me != 0 && OUTPUT_OWNER.load(Ordering::Relaxed) == me {
        return None;
    }
    let g = if OOPS_IN_PROGRESS.load(Ordering::Acquire) {
        OUTPUT_LOCK.try_lock()?
    } else {
        OUTPUT_LOCK.lock()
    };
    OUTPUT_OWNER.store(me, Ordering::Relaxed);
    Some(OutputGuard { lock: g })
}

/// Run `f` while holding `OUTPUT_LOCK` (used by `console::register_console`
/// and `console::unregister_console` to preserve the `OUTPUT_LOCK -> PRINTK ->
/// CONSOLE_REGISTRY -> driver` lock order).
pub(crate) fn with_output_lock<R>(f: impl FnOnce() -> R) -> Option<R> {
    let _g = output_lock()?;
    Some(f())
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

/// Ring buffer size (must be power of 2)
const PRINTK_BUFFER_SIZE: usize = 32768; // 32 KiB
const PRINTK_BUFFER_MASK: usize = PRINTK_BUFFER_SIZE - 1;
/// Upper bound on bytes replayed in one `register_console` call before snapping
/// to `next_seq`, preventing livelock under a continuous concurrent printk flood.
pub(crate) const REPLAY_MAX_BYTES: usize = PRINTK_BUFFER_SIZE * 4;

/// Non-destructive monotonic ring buffer for printk messages.
///
/// Each console tracks its own byte cursor (`seq`) against `next_seq` so
/// multiple consoles registering at different boot stages replay independently.
struct RingBuffer {
    /// Buffer storage
    data: [u8; PRINTK_BUFFER_SIZE],
    /// Monotonic byte offset of the next byte to write
    next_seq: u64,
}

impl RingBuffer {
    const fn new() -> Self {
        Self {
            data: [0; PRINTK_BUFFER_SIZE],
            next_seq: 0,
        }
    }

    /// Oldest byte sequence number still retained in the ring
    fn oldest_seq(&self) -> u64 {
        self.next_seq.saturating_sub(PRINTK_BUFFER_SIZE as u64)
    }

    /// Next byte sequence number to be written
    fn next_seq(&self) -> u64 {
        self.next_seq
    }

    /// Write a byte to the ring
    fn write_byte(&mut self, byte: u8) {
        let idx = (self.next_seq as usize) & PRINTK_BUFFER_MASK;
        self.data[idx] = byte;
        self.next_seq = self.next_seq.wrapping_add(1);
    }

    /// Write bytes to the ring
    fn write_bytes(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.write_byte(b);
        }
    }

    /// Read bytes starting at `*seq` into `buf`, advancing `*seq`.
    /// Returns `(count, dropped)` where `dropped` is true if `*seq` had fallen
    /// behind `oldest_seq()`.
    #[cfg(test)]
    fn read_from(&self, seq: &mut u64, buf: &mut [u8]) -> (usize, bool) {
        let oldest = self.oldest_seq();
        let dropped = *seq < oldest;
        if dropped {
            *seq = oldest;
        }
        let avail = self.next_seq.saturating_sub(*seq) as usize;
        let n = avail.min(buf.len());
        for (i, slot) in buf[..n].iter_mut().enumerate() {
            let idx = ((*seq as usize).wrapping_add(i)) & PRINTK_BUFFER_MASK;
            *slot = self.data[idx];
        }
        *seq = seq.wrapping_add(n as u64);
        (n, dropped)
    }

    /// Read up to one line (ending at and including `'\n'`, capped at `buf.len()`)
    /// starting at `*seq`, advancing `*seq`. Used by chunked `CON_PRINTBUFFER`
    /// replay so `OUTPUT_LOCK` is dropped between lines.
    fn read_line_from(&self, seq: &mut u64, buf: &mut [u8]) -> (usize, bool) {
        let oldest = self.oldest_seq();
        let dropped = *seq < oldest;
        if dropped {
            *seq = oldest;
        }
        let avail = self.next_seq.saturating_sub(*seq) as usize;
        let max_n = avail.min(buf.len());
        let mut n = 0;
        while n < max_n {
            let idx = ((*seq as usize).wrapping_add(n)) & PRINTK_BUFFER_MASK;
            let b = self.data[idx];
            buf[n] = b;
            n += 1;
            if b == b'\n' {
                break;
            }
        }
        *seq = seq.wrapping_add(n as u64);
        (n, dropped)
    }

    /// Bytes currently retained in the ring
    fn available(&self) -> usize {
        self.next_seq.saturating_sub(self.oldest_seq()) as usize
    }

    /// True if the ring has ever wrapped
    fn has_overflow(&self) -> bool {
        self.next_seq > PRINTK_BUFFER_SIZE as u64
    }
}

/// Global printk ring buffer
static PRINTK: IrqSpinlock<RingBuffer> = IrqSpinlock::new(RingBuffer::new());

/// Current monotonic `next_seq` of the printk ring buffer
pub(crate) fn next_seq() -> u64 {
    PRINTK.lock().next_seq()
}

/// Read up to one line (capped at `out.len()`) starting at `*seq`, advancing `*seq`
pub(crate) fn read_ring_line_from(seq: &mut u64, out: &mut [u8]) -> (usize, bool) {
    PRINTK.lock().read_line_from(seq, out)
}

/// Write bytes to printk (internal) - must be called with OUTPUT_LOCK held
fn printk_write_locked(bytes: &[u8]) {
    crate::kmsg::log_text(bytes, OOPS_IN_PROGRESS.load(Ordering::Acquire));
    console_write_locked(bytes);
}

/// A line written by user space (/dev/kmsg), already a log record: to
/// the console the way printk output goes
pub fn console_line(text: &[u8]) {
    let Some(mut output) = output_lock() else {
        direct_serial_write(text);
        direct_serial_write(b"\n");
        return;
    };
    output.push(text, console_write_locked);
    output.push(b"\n", console_write_locked);
    output.flush(console_write_locked);
}

/// Buffer in the byte ring and emit to enabled consoles (OUTPUT_LOCK held)
fn console_write_locked(bytes: &[u8]) {
    let next_seq = if oops_in_progress() {
        // Panic path: PRINTK may be held without OUTPUT_LOCK (e.g. stats());
        // never block waiting for it during an oops.
        if let Some(mut buf) = PRINTK.try_lock() {
            buf.write_bytes(bytes);
            buf.next_seq()
        } else {
            0
        }
    } else {
        let mut buf = PRINTK.lock();
        buf.write_bytes(bytes);
        buf.next_seq()
    };
    console::console_write_at(bytes, next_seq);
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
            // reaches console drivers as one contiguous write on drop.
            g.push(s.as_bytes(), printk_write_locked);
        } else {
            // Panic/nested path: couldn't get lock, write directly to serial
            // and flush straight to the foreground VT screen on panic.
            crate::kmsg::log_text(s.as_bytes(), true);
            direct_serial_write(s.as_bytes());
            if OOPS_IN_PROGRESS.load(Ordering::Acquire) {
                crate::tty::vt::console::console_flush_on_panic(s.as_bytes());
            }
        }
        Ok(())
    }
}

impl Drop for PrintkWriter {
    fn drop(&mut self) {
        if let Some(ref mut g) = self.guard {
            g.flush(printk_write_locked);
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

/// Get printk buffer statistics (non-blocking during oops)
pub fn stats() -> (usize, usize, bool) {
    if oops_in_progress() {
        let Some(buf) = PRINTK.try_lock() else {
            return (0, PRINTK_BUFFER_SIZE, false);
        };
        return (buf.available(), PRINTK_BUFFER_SIZE, buf.has_overflow());
    }
    let buf = PRINTK.lock();
    (buf.available(), PRINTK_BUFFER_SIZE, buf.has_overflow())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ring_per_console_replay() {
        let mut ring = RingBuffer::new();
        ring.write_bytes(b"hello ");
        let mid = ring.next_seq();
        ring.write_bytes(b"world\n");

        // Console 1 replays from 0
        let mut seq1 = 0u64;
        let mut out = [0u8; 32];
        let (n1, d1) = ring.read_from(&mut seq1, &mut out);
        assert!(!d1);
        assert_eq!(&out[..n1], b"hello world\n");
        assert_eq!(seq1, ring.next_seq());

        // Console 2 replays independently from `mid`
        let mut seq2 = mid;
        let (n2, d2) = ring.read_from(&mut seq2, &mut out);
        assert!(!d2);
        assert_eq!(&out[..n2], b"world\n");
        assert_eq!(seq2, ring.next_seq());

        // Overflow drops old bytes and clamps cursor to oldest_seq
        let fill = [b'x'; 256];
        for _ in 0..(PRINTK_BUFFER_SIZE / 256 + 2) {
            ring.write_bytes(&fill);
        }
        assert!(ring.has_overflow());
        let mut stale = 0u64;
        let (n3, d3) = ring.read_from(&mut stale, &mut out);
        assert!(d3);
        assert_eq!(n3, out.len());
        assert_eq!(stale, ring.oldest_seq() + out.len() as u64);
    }

    #[test]
    fn ring_read_line_from_splits_at_newline_and_cap() {
        let mut ring = RingBuffer::new();
        ring.write_bytes(b"first line\nsecond\n0123456789abcdef\n");
        let mut seq = 0u64;
        let mut out = [0u8; 12];

        let (n, d) = ring.read_line_from(&mut seq, &mut out);
        assert!(!d && &out[..n] == b"first line\n");

        let (n, d) = ring.read_line_from(&mut seq, &mut out);
        assert!(!d && &out[..n] == b"second\n");

        // Long line is split at buffer cap without losing bytes
        let (n, d) = ring.read_line_from(&mut seq, &mut out);
        assert!(!d && &out[..n] == b"0123456789ab");

        let (n, d) = ring.read_line_from(&mut seq, &mut out);
        assert!(!d && &out[..n] == b"cdef\n");

        let (n, d) = ring.read_line_from(&mut seq, &mut out);
        assert!(!d && n == 0 && seq == ring.next_seq());
    }
}
