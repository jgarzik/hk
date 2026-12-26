//! The kernel log as records, /dev/kmsg and syslog(2) reads (Linux
//! kernel/printk/printk.c, the log_buf of Linux 3.5-5.9)
//!
//! Every printk line becomes a record {seq, timestamp, facility/level,
//! text} in a single statically-allocated ring of [`LOG_BUF_LEN`] bytes;
//! the oldest records are dropped to make room. Consoles, `/dev/kmsg`,
//! and `syslog(2)` all read from this one record ring via independent
//! sequence cursors (Linux `con->seq` / `devkmsg_user` / `syslog_seq`).
//!
//! - Reading needs CAP_SYSLOG (dmesg_restrict = 1): every syslog(2)
//!   action, and opening /dev/kmsg other than write-only.
//! - /dev/kmsg (1:11): each open has its own cursor (seq + ring index,
//!   valid while seq >= the first record's). A read returns one record
//!   as `pri,seq,usec,-;text\n` (non-printable bytes as `\xNN`), EINVAL
//!   if the buffer is too small, EPIPE once if records were dropped
//!   under the cursor, EAGAIN or a wait at the end. lseek(0) with
//!   SEEK_SET/SEEK_DATA/SEEK_END moves to the first record, the first
//!   after the last syslog CLEAR, or the end. A write is one record:
//!   an optional `<N>` prefix (level N & 7, facility N >> 3, facility 0
//!   made LOG_USER), rate-limited to 10 per 5 s per open file.
//! - syslog(2) READ_ALL / READ_CLEAR / READ / SIZE_*: `<pri>[ts] text`
//!   lines.
//!
//! Locking: `LOG` is an IrqSpinlock leaf (printk runs in any context);
//! printk takes it under its OUTPUT_LOCK. Readers are woken from the
//! scheduler tick (printk may hold run-queue locks; Linux defers the
//! klogd wakeup through irq_work).

use core::sync::atomic::{AtomicBool, Ordering};

use alloc::vec::Vec;

use crate::fs::iov_iter::{IovDest, IovSource};
use crate::sync::IrqSpinlock;
use crate::sync::waitqueue::WaitQueue;
use crate::util::error::KernelError;
use crate::util::kalloc::try_arc;

/// Ring size in bytes
pub const LOG_BUF_LEN: usize = 1 << 17;
/// Longest record text (Linux LOG_LINE_MAX: 1024 - 32)
pub const LOG_LINE_MAX: usize = 992;
/// Longest formatted console line (`LOG_LINE_MAX` + trailing `'\n'`)
pub const CONSOLE_LINE_MAX: usize = LOG_LINE_MAX + 1;
/// Level of printk lines without one (Linux MESSAGE_LOGLEVEL_DEFAULT)
pub const DEFAULT_LEVEL: u8 = 4;
/// syslog facility of user-written records (Linux LOG_USER)
const LOG_USER: u8 = 1;
/// Record header: len u16, text_len u16, pri u16, 2 pad, ts u64
const HDR: usize = 16;

/// One record as read from the ring
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rec<'a> {
    pub seq: u64,
    /// facility << 3 | level (Linux: facility up to 127)
    pub pri: u16,
    pub ts_ns: u64,
    pub text: &'a [u8],
}

/// The record ring (Linux log_buf with log_first_idx/log_next_idx)
pub struct LogBuf {
    data: [u8; LOG_BUF_LEN],
    first_idx: usize,
    next_idx: usize,
    first_seq: u64,
    next_seq: u64,
}

impl LogBuf {
    pub const fn new() -> Self {
        Self {
            data: [0; LOG_BUF_LEN],
            first_idx: 0,
            next_idx: 0,
            first_seq: 0,
            next_seq: 0,
        }
    }

    pub fn first_seq(&self) -> u64 {
        self.first_seq
    }

    pub fn next_seq(&self) -> u64 {
        self.next_seq
    }

    /// Ring index of the first record, and one past the last
    pub fn first_idx(&self) -> usize {
        self.first_idx
    }

    pub fn next_idx(&self) -> usize {
        self.next_idx
    }

    /// Bytes currently occupied by retained records in the ring
    pub fn used_bytes(&self) -> usize {
        if self.first_seq == self.next_seq {
            0
        } else if self.next_idx >= self.first_idx {
            self.next_idx - self.first_idx
        } else {
            (LOG_BUF_LEN - self.first_idx) + self.next_idx
        }
    }

    /// True if at least one oldest record was dropped due to ring wrap-around
    pub fn has_overflow(&self) -> bool {
        self.first_seq > 0
    }

    /// Find the ring index of record `target_seq` by walking from `first_seq`
    fn find_idx(&self, target_seq: u64) -> Option<usize> {
        if target_seq < self.first_seq || target_seq >= self.next_seq {
            return None;
        }
        let mut seq = self.first_seq;
        let mut idx = self.first_idx;
        while seq < target_seq {
            let at = self.unwrap_idx(idx);
            let len = self.rd16(at);
            if len == 0 {
                return None;
            }
            idx = at + len;
            seq += 1;
        }
        Some(idx)
    }

    /// Read the next record starting at `*seq`, advancing `*seq` past it.
    ///
    /// If `*seq` has fallen behind `first_seq` due to ring wrap-around, `*seq`
    /// is clamped to `first_seq` and `dropped` is returned as `true`.
    ///
    /// `idx_hint` caches `(seq, ring_idx)` for O(1) sequential traversal; if
    /// `None` or mismatched, the ring index is resolved from `first_seq`.
    pub fn read_seq(
        &self,
        seq: &mut u64,
        idx_hint: &mut Option<(u64, usize)>,
    ) -> (Option<Rec<'_>>, bool) {
        let dropped = *seq < self.first_seq;
        if dropped {
            *seq = self.first_seq;
            *idx_hint = Some((self.first_seq, self.first_idx));
        }
        if *seq >= self.next_seq {
            return (None, dropped);
        }
        let idx = match *idx_hint {
            Some((h_seq, h_idx)) if h_seq == *seq => h_idx,
            _ if *seq == self.first_seq => self.first_idx,
            _ => match self.find_idx(*seq) {
                Some(i) => i,
                None => return (None, dropped),
            },
        };
        let Some((rec, next_idx)) = self.read(*seq, idx) else {
            return (None, dropped);
        };
        *seq = seq.wrapping_add(1);
        *idx_hint = Some((*seq, next_idx));
        (Some(rec), dropped)
    }

    fn rd16(&self, at: usize) -> usize {
        crate::util::bytes::le16(&self.data, at).map_or(0, usize::from)
    }

    /// The real start of a record at `idx`: a zero length or the end of
    /// the ring means it wrapped to 0
    fn unwrap_idx(&self, idx: usize) -> usize {
        if idx + HDR > LOG_BUF_LEN || self.rd16(idx) == 0 {
            0
        } else {
            idx
        }
    }

    /// The record `seq` at ring index `idx` (seq in first..next), and the
    /// index of the next one
    pub fn read(&self, seq: u64, idx: usize) -> Option<(Rec<'_>, usize)> {
        if seq < self.first_seq || seq >= self.next_seq {
            return None;
        }
        let at = self.unwrap_idx(idx);
        let len = self.rd16(at);
        let text_len = self.rd16(at + 2);
        let pri = crate::util::bytes::le16(&self.data, at + 4)?;
        let ts = crate::util::bytes::le64(&self.data, at + 8)?;
        let text = self.data.get(at + HDR..at + HDR + text_len)?;
        Some((
            Rec {
                seq,
                pri,
                ts_ns: ts,
                text,
            },
            at + len,
        ))
    }

    /// Room for a record of `size` bytes without dropping any
    fn has_space(&self, size: usize) -> bool {
        if self.first_seq == self.next_seq {
            return size <= LOG_BUF_LEN;
        }
        if self.next_idx >= self.first_idx {
            LOG_BUF_LEN - self.next_idx >= size || self.first_idx > size
        } else {
            self.first_idx - self.next_idx > size
        }
    }

    fn drop_oldest(&mut self) {
        let at = self.unwrap_idx(self.first_idx);
        self.first_idx = at + self.rd16(at);
        self.first_seq += 1;
        if self.first_seq == self.next_seq {
            self.first_idx = 0;
            self.next_idx = 0;
        }
    }

    /// Append a record (text cut at LOG_LINE_MAX), dropping the oldest
    /// ones as needed; returns its seq
    pub fn push(&mut self, pri: u16, ts_ns: u64, text: &[u8]) -> u64 {
        let text = &text[..text.len().min(LOG_LINE_MAX)];
        let size = (HDR + text.len() + 3) & !3;
        if self.first_seq == self.next_seq {
            self.first_idx = 0;
            self.next_idx = 0;
        }
        while !self.has_space(size) {
            self.drop_oldest();
        }
        if self.next_idx + size > LOG_BUF_LEN {
            // Mark the wrap and start over at 0
            if self.next_idx + 2 <= LOG_BUF_LEN {
                self.data[self.next_idx..self.next_idx + 2].fill(0);
            }
            self.next_idx = 0;
        }
        let at = self.next_idx;
        self.data[at..at + 2].copy_from_slice(&(size as u16).to_le_bytes());
        self.data[at + 2..at + 4].copy_from_slice(&(text.len() as u16).to_le_bytes());
        self.data[at + 4..at + 6].copy_from_slice(&pri.to_le_bytes());
        self.data[at + 6..at + 8].fill(0);
        self.data[at + 8..at + 16].copy_from_slice(&ts_ns.to_le_bytes());
        self.data[at + HDR..at + HDR + text.len()].copy_from_slice(text);
        self.next_idx = at + size;
        let seq = self.next_seq;
        self.next_seq += 1;
        seq
    }
}

/// The log: records, the partial line printk is building, and the
/// syslog cursors
struct Log {
    buf: LogBuf,
    line: [u8; LOG_LINE_MAX],
    line_len: usize,
    line_ts: u64,
    /// First record after the last SYSLOG_ACTION_CLEAR (seq, idx)
    clear: (u64, usize),
    /// syslog READ's destructive cursor
    syslog: (u64, usize),
    /// Bytes of the record at `syslog` that READ already returned
    /// (Linux syslog_partial)
    syslog_partial: usize,
}

static LOG: IrqSpinlock<Log> = IrqSpinlock::new(Log {
    buf: LogBuf::new(),
    line: [0; LOG_LINE_MAX],
    line_len: 0,
    line_ts: 0,
    clear: (0, 0),
    syslog: (0, 0),
    syslog_partial: 0,
});

/// Readers of /dev/kmsg and syslog READ
static WAITERS: WaitQueue = WaitQueue::new();
/// New records since the last wakeup of WAITERS
static WAKE_PENDING: AtomicBool = AtomicBool::new(false);

/// A cursor still pointing into the ring, else the first record
fn valid(buf: &LogBuf, c: (u64, usize)) -> (u64, usize) {
    if c.0 < buf.first_seq() {
        (buf.first_seq(), buf.first_idx())
    } else {
        c
    }
}

/// Format a log record for console output (`text` + `'\n'`), returning the
/// number of bytes written into `out`.
pub fn format_console(r: &Rec<'_>, out: &mut [u8]) -> usize {
    if out.is_empty() {
        return 0;
    }
    let max_text = out.len() - 1;
    let n = r.text.len().min(max_text);
    out[..n].copy_from_slice(&r.text[..n]);
    out[n] = b'\n';
    n + 1
}

/// Current monotonic `next_seq` of the single kernel log record ring.
/// Non-blocking when `panicking` is true.
pub(crate) fn next_seq(panicking: bool) -> Option<u64> {
    let log = if panicking {
        LOG.try_lock()?
    } else {
        LOG.lock()
    };
    Some(log.buf.next_seq())
}

/// Return `(used_bytes, capacity_bytes, has_overflow)` for the single record
/// ring (non-blocking when `panicking` is true).
pub(crate) fn stats(panicking: bool) -> (usize, usize, bool) {
    let log = if panicking {
        let Some(l) = LOG.try_lock() else {
            return (0, LOG_BUF_LEN, false);
        };
        l
    } else {
        LOG.lock()
    };
    (log.buf.used_bytes(), LOG_BUF_LEN, log.buf.has_overflow())
}

/// Read and format the next record starting at `*seq` into `out` for console
/// output (`text\n`), advancing `*seq` and updating `idx_hint`.
///
/// Returns `(Some(len), dropped)` when a record was read, or `(None, dropped)`
/// when caught up to `next_seq` (or when `panicking` and `LOG` is contended).
pub(crate) fn read_console_record(
    seq: &mut u64,
    idx_hint: &mut Option<(u64, usize)>,
    out: &mut [u8],
    panicking: bool,
) -> (Option<usize>, bool) {
    let log = if panicking {
        match LOG.try_lock() {
            Some(l) => l,
            None => return (None, false),
        }
    } else {
        LOG.lock()
    };
    let (rec, dropped) = log.buf.read_seq(seq, idx_hint);
    let len = rec.map(|r| format_console(&r, out));
    (len, dropped)
}

/// Feed printk output (any context): complete lines become records at
/// the default level, a `\x01N` (KERN_SOH) prefix sets the level.
///
/// Returns `Some((start_seq, end_seq))` covering any records completed by
/// this call (`start_seq == end_seq` if no `'\n'` was seen yet), or `None`
/// when `panicking` is true and `LOG` is contended.
pub fn log_text(bytes: &[u8], panicking: bool) -> Option<(u64, u64)> {
    let mut log = if panicking {
        LOG.try_lock()?
    } else {
        LOG.lock()
    };
    // No clock read while panicking: the panic may be inside the
    // timekeeper's write section, where a read would spin
    let now = if panicking {
        0
    } else {
        crate::time::monotonic_ns()
    };
    let start_seq = log.buf.next_seq();
    for &b in bytes {
        if log.line_len == 0 {
            log.line_ts = now;
        }
        if b == b'\n' {
            let Log {
                buf,
                line,
                line_len,
                line_ts,
                ..
            } = &mut *log;
            let (level, text) = match &line[..*line_len] {
                [1, l @ b'0'..=b'7', rest @ ..] => (u16::from(l - b'0'), rest),
                t => (u16::from(DEFAULT_LEVEL), t),
            };
            buf.push(level, *line_ts, text);
            *line_len = 0;
            WAKE_PENDING.store(true, Ordering::Release);
        } else if log.line_len < LOG_LINE_MAX {
            let n = log.line_len;
            log.line[n] = b;
            log.line_len += 1;
        }
    }
    Some((start_seq, log.buf.next_seq()))
}

/// Push one structured record directly (used by `/dev/kmsg` writes under
/// `printk::OUTPUT_LOCK`). Returns the assigned `seq`, or `None` when
/// `panicking` is true and `LOG` is contended.
pub(crate) fn push_record(pri: u16, text: &[u8], panicking: bool) -> Option<u64> {
    let mut log = if panicking {
        LOG.try_lock()?
    } else {
        LOG.lock()
    };
    let now = if panicking {
        0
    } else {
        crate::time::monotonic_ns()
    };
    let seq = log.buf.push(pri, now, text);
    WAKE_PENDING.store(true, Ordering::Release);
    Some(seq)
}

/// Wake readers if records came in (the scheduler tick: no locks held)
pub fn tick() {
    // A plain load first: every CPU's tick would otherwise write the line
    if WAKE_PENDING.load(Ordering::Relaxed) && WAKE_PENDING.swap(false, Ordering::AcqRel) {
        WAITERS.wake_all();
    }
}

/// Add a record directly (a /dev/kmsg write) and show it on the console
fn emit(pri: u16, text: &[u8]) {
    crate::printk::emit_kmsg_record(pri, text);
}

/// Append `n` in decimal
fn push_num(out: &mut Vec<u8>, mut n: u64, width: usize) {
    let mut d = [0u8; 20];
    let mut i = d.len();
    loop {
        i -= 1;
        d[i] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    for _ in (d.len() - i)..width {
        out.push(b' ');
    }
    out.extend_from_slice(&d[i..]);
}

/// A record in /dev/kmsg form: `pri,seq,usec,-;text\n` (Linux
/// info_print_ext_header + msg_print_ext_body)
pub fn format_kmsg(r: &Rec<'_>, out: &mut Vec<u8>) {
    push_num(out, u64::from(r.pri), 0);
    out.push(b',');
    push_num(out, r.seq, 0);
    out.push(b',');
    push_num(out, r.ts_ns / 1000, 0);
    out.extend_from_slice(b",-;");
    for &c in r.text {
        if !(b' '..127).contains(&c) || c == b'\\' {
            const HEX: &[u8; 16] = b"0123456789abcdef";
            out.extend_from_slice(&[b'\\', b'x', HEX[(c >> 4) as usize], HEX[(c & 15) as usize]]);
        } else {
            out.push(c);
        }
    }
    out.push(b'\n');
}

/// A record in syslog(2) form: `<pri>[ssss.uuuuuu] text\n`
fn format_syslog(r: &Rec<'_>, out: &mut Vec<u8>) {
    out.push(b'<');
    push_num(out, u64::from(r.pri), 0);
    out.extend_from_slice(b">[");
    push_num(out, r.ts_ns / 1_000_000_000, 5);
    out.push(b'.');
    let us = (r.ts_ns / 1000) % 1_000_000;
    for d in [100_000, 10_000, 1_000, 100, 10, 1] {
        out.push(b'0' + ((us / d) % 10) as u8);
    }
    out.extend_from_slice(b"] ");
    out.extend_from_slice(r.text);
    out.push(b'\n');
}

/// Decimal digits of `n`
fn ndigits(mut n: u64) -> usize {
    let mut d = 1;
    while n >= 10 {
        n /= 10;
        d += 1;
    }
    d
}

/// Length of `format_syslog(r)`, without formatting
fn syslog_len(r: &Rec<'_>) -> usize {
    // '<' pri ">[" secs '.' usecs "] " text '\n'
    let secs = ndigits(r.ts_ns / 1_000_000_000).max(5);
    1 + ndigits(u64::from(r.pri)) + 2 + secs + 1 + 6 + 2 + r.text.len() + 1
}

/// Longest formatted record: header text plus every byte escaped
const MAX_FMT: usize = 64 + 4 * LOG_LINE_MAX;

/// Whether the caller may read the log (Linux check_syslog_permissions
/// with dmesg_restrict = 1, CONFIG_SECURITY_DMESG_RESTRICT as in
/// Ubuntu's kernel): CAP_SYSLOG, or the deprecated CAP_SYS_ADMIN
pub fn syslog_read_allowed() -> bool {
    use crate::task::{CAP_SYS_ADMIN, CAP_SYSLOG, capable};
    capable(CAP_SYSLOG) || capable(CAP_SYS_ADMIN)
}

/// syslog(2) SIZE_BUFFER
pub fn syslog_size_buffer() -> usize {
    LOG_BUF_LEN
}

/// A copy of the ring and a cursor, taken under LOG (one memcpy into a
/// buffer allocated before locking) so formatting runs with IRQs on
fn snapshot(
    cursor: impl FnOnce(&Log) -> (u64, usize),
) -> (alloc::boxed::Box<LogBuf>, (u64, usize)) {
    // Zeroed on the heap (all zero is an empty ring): built on the stack
    // first, 128KB would overflow a kernel stack
    // SAFETY: every field of LogBuf is an integer or integer array
    let mut snap = unsafe { alloc::boxed::Box::<LogBuf>::new_zeroed().assume_init() };
    let log = LOG.lock();
    snap.data.copy_from_slice(&log.buf.data);
    snap.first_idx = log.buf.first_idx;
    snap.next_idx = log.buf.next_idx;
    snap.first_seq = log.buf.first_seq;
    snap.next_seq = log.buf.next_seq;
    let c = valid(&log.buf, cursor(&log));
    (snap, c)
}

/// syslog-format the newest records of `buf` from `start` on that fit
/// in `len` bytes together, oldest first, handing each to `put` (Linux
/// syslog_print_all): the bytes handed over, and the cursor of the
/// first record not handed over. A `put` that fails ends it with its
/// error, the cursor at the record it refused.
fn format_from(
    buf: &LogBuf,
    start: (u64, usize),
    len: usize,
    mut put: impl FnMut(&[u8]) -> Result<(), KernelError>,
) -> (Result<usize, KernelError>, (u64, usize)) {
    let mut sizes = Vec::new();
    let (mut seq, mut idx) = start;
    while let Some((r, next)) = buf.read(seq, idx) {
        sizes.push(syslog_len(&r));
        seq += 1;
        idx = next;
    }
    let mut skip = 0;
    let mut total: usize = sizes.iter().sum();
    while total > len && skip < sizes.len() {
        total -= sizes[skip];
        skip += 1;
    }
    let mut out = Vec::new();
    let (mut seq, mut idx) = start;
    let mut i = 0;
    let mut done = 0;
    while let Some((r, next)) = buf.read(seq, idx) {
        if i >= skip {
            out.clear();
            format_syslog(&r, &mut out);
            if let Err(e) = put(&out) {
                return (Err(e), (seq, idx));
            }
            done += out.len();
        }
        i += 1;
        seq += 1;
        idx = next;
    }
    (Ok(done), (seq, idx))
}

/// syslog(2) SIZE_UNREAD: bytes READ would return, counted under LOG
/// from record headers (no copy, no formatting)
pub fn syslog_size_unread() -> usize {
    let log = LOG.lock();
    // Linux: minus what a partial READ already returned
    let ((mut seq, mut idx), part) = log.syslog_pos();
    let mut all = 0;
    while let Some((r, next)) = log.buf.read(seq, idx) {
        all += syslog_len(&r);
        seq += 1;
        idx = next;
    }
    all.saturating_sub(part)
}

/// syslog(2) CLEAR: later READ_ALL starts after the current records
pub fn syslog_clear() {
    let mut log = LOG.lock();
    log.clear = (log.buf.next_seq(), log.buf.next_idx());
}

/// syslog(2) READ_ALL (and READ_CLEAR with `clear`): the newest records
/// since the last CLEAR that fit in `len` bytes, oldest first, each
/// handed to `put` (the copy to the caller): the bytes handed over.
/// READ_CLEAR clears what `put` took and no more (Linux
/// syslog_print_all: clear_seq is the record the copy stopped at), so
/// a copy that faults loses nothing.
pub fn syslog_read_all(
    len: usize,
    clear: bool,
    put: impl FnMut(&[u8]) -> Result<(), KernelError>,
) -> Result<usize, KernelError> {
    let (snap, start) = snapshot(|l| l.clear);
    let (res, end) = format_from(&snap, start, len, put);
    if clear {
        let mut log = LOG.lock();
        // Records added since the snapshot stay after the clear point
        if log.clear.0 <= end.0 {
            log.clear = end;
        }
    }
    res
}

impl Log {
    /// READ's cursor, and the bytes of the record at it that READ
    /// already returned; a record overwritten meanwhile starts its
    /// successor from the top
    fn syslog_pos(&self) -> ((u64, usize), usize) {
        let c = valid(&self.buf, self.syslog);
        let part = if c.0 == self.syslog.0 {
            self.syslog_partial
        } else {
            0
        };
        (c, part)
    }
}

/// What READ takes of a record `flen` bytes long when formatted, `skip`
/// of them returned before, with `room` bytes left in the reader's
/// buffer (Linux syslog_print): the bytes, and whether they finish the
/// record. The rest of it if that fits; the `first` record of a READ is
/// cut to the room when it does not; a later one waits for the next
/// READ.
fn syslog_piece(
    flen: usize,
    skip: usize,
    room: usize,
    first: bool,
) -> Option<(core::ops::Range<usize>, bool)> {
    let skip = skip.min(flen);
    if flen - skip <= room {
        Some((skip..flen, true))
    } else if first {
        Some((skip..skip + room, false))
    } else {
        None
    }
}

/// syslog(2) READ: records not yet read this way, as many whole ones as
/// fit in `len` bytes; when not even the first does, as much of it as
/// fits, the rest on the next READ (Linux syslog_print, syslog_partial).
/// Each piece is handed to `put` (the copy to the caller); the bytes
/// handed over. Waits for a record if there are none.
///
/// The cursor moves past a piece under `LOG` before `put` sees it, as
/// Linux moves syslog_seq before its copy_to_user: no reader gets it
/// twice, and one whose copy faults has consumed that piece and no
/// later one (EFAULT only if it was the first).
pub fn syslog_read(
    len: usize,
    mut put: impl FnMut(&[u8]) -> Result<(), KernelError>,
) -> Result<usize, KernelError> {
    loop {
        WAITERS.wait_event_interruptible(|| {
            let log = LOG.lock();
            log.syslog_pos().0.0 < log.buf.next_seq()
        })?;
        let (snap, _) = snapshot(|l| l.syslog);
        let n = syslog_copy(&snap, len, &mut put)?;
        // Nothing: another reader took the records first
        if n != 0 || len == 0 {
            return Ok(n);
        }
    }
}

/// [`syslog_read`]'s records, out of the copy `snap` of the ring
fn syslog_copy(
    snap: &LogBuf,
    len: usize,
    put: &mut impl FnMut(&[u8]) -> Result<(), KernelError>,
) -> Result<usize, KernelError> {
    let mut text = Vec::new();
    let mut total = 0;
    while total < len {
        // Where the cursor is now: another reader may have moved it
        // during the last copy
        let (cur, skip) = LOG.lock().syslog_pos();
        let Some((r, next)) = snap.read(cur.0, cur.1) else {
            break;
        };
        text.clear();
        format_syslog(&r, &mut text);
        let Some((piece, whole)) = syslog_piece(text.len(), skip, len - total, total == 0) else {
            break;
        };
        {
            let mut log = LOG.lock();
            if log.syslog_pos() != (cur, skip) {
                continue;
            }
            (log.syslog, log.syslog_partial) = if whole {
                ((cur.0 + 1, next), 0)
            } else {
                (cur, piece.end)
            };
        }
        let n = piece.len();
        if let Err(e) = put(&text[piece]) {
            return if total == 0 { Err(e) } else { Ok(total) };
        }
        total += n;
    }
    Ok(total)
}

// /dev/kmsg

/// One open of /dev/kmsg
struct KmsgUser {
    cur: crate::sync::Spinlock<(u64, usize)>,
    /// Writes in the current 5 s window, and when it began
    rate: crate::sync::Spinlock<(u32, u64)>,
}

fn user(file: &crate::fs::File) -> Result<&KmsgUser, KernelError> {
    file.private
        .get()
        .and_then(|p| p.downcast_ref::<KmsgUser>())
        .ok_or(KernelError::BadFd)
}

/// The facility, the level and the text of a /dev/kmsg write: a "<N>"
/// prefix gives the first two (Linux devkmsg_write: simple_strtoul,
/// base 10, then '>'; no digit reads as 0)
fn devkmsg_prefix(buf: &[u8]) -> (u16, u16, &[u8]) {
    let (mut fac, mut level, mut text) = (u16::from(LOG_USER), u16::from(DEFAULT_LEVEL), buf);
    if let [b'<', rest @ ..] = buf
        && let (n, [b'>', after @ ..]) = crate::util::kstrtox::simple_strtoull(rest, 10)
    {
        // Linux LOG_LEVEL / LOG_FACILITY (LOG_FACMASK 0x3f8): the
        // facility is 0..127, and 0 (the kernel) becomes LOG_USER
        level = (n & 7) as u16;
        fac = ((n & 0x3f8) >> 3) as u16;
        if fac == 0 {
            fac = u16::from(LOG_USER);
        }
        text = after;
    }
    (fac, level, text)
}

/// The record of a /dev/kmsg write; one trailing newline goes
fn devkmsg_emit(buf: &[u8]) {
    let (fac, level, text) = devkmsg_prefix(buf);
    let text = text.strip_suffix(b"\n").unwrap_or(text);
    emit(fac << 3 | level, text);
}

/// Format the record at `u`'s cursor into `out` and move the cursor
/// past it, unless it is longer than `room` (EINVAL); records dropped
/// under the cursor are EPIPE once. Some(seq): no record yet, wait for
/// one past `seq`. The cursor lock is a spinlock: never held across the
/// wait or the copy out.
fn next_record(u: &KmsgUser, room: usize, out: &mut Vec<u8>) -> Result<Option<u64>, KernelError> {
    let mut cur = u.cur.lock();
    let log = LOG.lock();
    if cur.0 < log.buf.first_seq() {
        *cur = (log.buf.first_seq(), log.buf.first_idx());
        return Err(KernelError::BrokenPipe);
    }
    let Some((r, next)) = log.buf.read(cur.0, cur.1) else {
        return Ok(Some(cur.0));
    };
    format_kmsg(&r, out);
    drop(log);
    if out.len() > room {
        return Err(KernelError::InvalidArgument);
    }
    *cur = (cur.0 + 1, next);
    Ok(None)
}

/// /dev/kmsg file operations (Linux devkmsg_fops)
pub struct KmsgFileOps;

pub static KMSG_FILE_OPS: KmsgFileOps = KmsgFileOps;

impl crate::fs::FileOps for KmsgFileOps {
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }

    fn open(&self, file: &crate::fs::File) -> Result<(), KernelError> {
        // Linux devkmsg_open: reading needs syslog READ_ALL rights
        if file.get_flags() & crate::fs::flags::O_ACCMODE != crate::fs::flags::O_WRONLY
            && !syslog_read_allowed()
        {
            return Err(KernelError::NotPermitted);
        }
        let first = {
            let log = LOG.lock();
            (log.buf.first_seq(), log.buf.first_idx())
        };
        let u = try_arc(KmsgUser {
            cur: crate::sync::Spinlock::new(first),
            rate: crate::sync::Spinlock::new((0, 0)),
        })?;
        file.private.call_once(|| u);
        Ok(())
    }

    /// One record per read (Linux devkmsg_read): formatted and the
    /// cursor moved under the locks, copied out after them; a fault
    /// loses the record (EFAULT). No pread or RWF_NOWAIT.
    fn read_iter(
        &self,
        file: &crate::fs::File,
        to: &mut IovDest<'_>,
        at: Option<u64>,
        flags: crate::fs::RwFlags,
    ) -> Result<usize, KernelError> {
        if at.is_some() || flags.nowait() {
            return Err(KernelError::OperationNotSupported);
        }
        let u = user(file)?;
        let mut out = Vec::with_capacity(MAX_FMT);
        loop {
            match next_record(u, to.len(), &mut out)? {
                None => break,
                Some(seq) => {
                    if file.get_flags() & crate::fs::flags::O_NONBLOCK != 0 {
                        return Err(KernelError::WouldBlock);
                    }
                    WAITERS.wait_event_interruptible(|| LOG.lock().buf.next_seq() > seq)?;
                }
            }
        }
        match to.copy_to(&out)? {
            n if n == out.len() => Ok(n),
            _ => Err(KernelError::BadAddress),
        }
    }

    /// One record per write (Linux devkmsg_write); no pwrite or
    /// RWF_NOWAIT
    fn write_iter(
        &self,
        file: &crate::fs::File,
        from: &mut IovSource<'_>,
        at: Option<u64>,
        flags: crate::fs::RwFlags,
    ) -> Result<usize, KernelError> {
        if at.is_some() || flags.nowait() {
            return Err(KernelError::OperationNotSupported);
        }
        let u = user(file)?;
        let len = from.len();
        if len > LOG_LINE_MAX {
            return Err(KernelError::InvalidArgument);
        }
        // Linux printk.devkmsg=ratelimit: 10 records per 5 s per open,
        // the rest dropped silently
        {
            let now = crate::time::monotonic_ns();
            let mut r = u.rate.lock();
            if r.1 == 0 || now.saturating_sub(r.1) >= 5_000_000_000 {
                *r = (0, now.max(1));
            }
            r.0 += 1;
            if r.0 > 10 {
                return Ok(len);
            }
        }
        let mut buf = crate::util::kmem::try_vec(len, 0u8)?;
        if from.copy_from(&mut buf)? != len {
            return Err(KernelError::BadAddress);
        }
        devkmsg_emit(&buf);
        Ok(len)
    }

    fn llseek(&self, file: &crate::fs::File, offset: i64, whence: i32) -> Result<u64, KernelError> {
        const SEEK_SET: i32 = 0;
        const SEEK_END: i32 = 2;
        const SEEK_DATA: i32 = 3;
        let u = user(file)?;
        if offset != 0 {
            return Err(KernelError::IllegalSeek);
        }
        // Lock order cur -> LOG, as in read and poll
        let mut cur = u.cur.lock();
        let log = LOG.lock();
        *cur = match whence {
            SEEK_SET => (log.buf.first_seq(), log.buf.first_idx()),
            SEEK_DATA => valid(&log.buf, log.clear),
            SEEK_END => (log.buf.next_seq(), log.buf.next_idx()),
            _ => return Err(KernelError::InvalidArgument),
        };
        Ok(0)
    }

    fn f_mode(&self, _file: &crate::fs::File) -> crate::fs::FMode {
        crate::fs::FMode::CAN_POLL
    }

    fn poll(&self, file: &crate::fs::File, pt: Option<&mut crate::io::poll::PollTable<'_>>) -> u16 {
        use crate::io::poll::{POLLERR, POLLIN, POLLPRI, POLLRDNORM};
        if let Some(pt) = pt {
            pt.poll_wait(&WAITERS);
        }
        let Ok(u) = user(file) else {
            return POLLERR;
        };
        let seq = u.cur.lock().0;
        let log = LOG.lock();
        if seq < log.buf.first_seq() {
            POLLIN | POLLRDNORM | POLLERR | POLLPRI
        } else if seq < log.buf.next_seq() {
            POLLIN | POLLRDNORM
        } else {
            0
        }
    }
}

/// /dev/kmsg as a character device: its own file operations
pub struct KmsgCharDevice;

impl crate::fs::chardev::CharDevice for KmsgCharDevice {
    /// Not reached: the file uses `KMSG_FILE_OPS`
    fn read(&self, _file: &crate::fs::File, _to: &mut IovDest<'_>) -> Result<usize, KernelError> {
        Err(KernelError::OperationNotSupported)
    }

    fn write(
        &self,
        _file: &crate::fs::File,
        _from: &mut IovSource<'_>,
    ) -> Result<usize, KernelError> {
        Err(KernelError::OperationNotSupported)
    }

    fn fops(&self) -> Option<&'static dyn crate::fs::FileOps> {
        Some(&KMSG_FILE_OPS)
    }
}

// syslog syscall - Kernel logging operations

/// Syslog action codes (from Linux include/linux/syslog.h)
pub mod syslog_action {
    /// Close the log (nop for us)
    pub const SYSLOG_ACTION_CLOSE: i32 = 0;
    /// Open the log (nop for us)
    pub const SYSLOG_ACTION_OPEN: i32 = 1;
    /// Read from the log
    pub const SYSLOG_ACTION_READ: i32 = 2;
    /// Read all messages (and mark as read)
    pub const SYSLOG_ACTION_READ_ALL: i32 = 3;
    /// Read all messages and clear ring buffer
    pub const SYSLOG_ACTION_READ_CLEAR: i32 = 4;
    /// Clear ring buffer
    pub const SYSLOG_ACTION_CLEAR: i32 = 5;
    /// Disable printk to console
    pub const SYSLOG_ACTION_CONSOLE_OFF: i32 = 6;
    /// Enable printk to console
    pub const SYSLOG_ACTION_CONSOLE_ON: i32 = 7;
    /// Set console log level
    pub const SYSLOG_ACTION_CONSOLE_LEVEL: i32 = 8;
    /// Return number of unread characters
    pub const SYSLOG_ACTION_SIZE_UNREAD: i32 = 9;
    /// Return size of the log buffer
    pub const SYSLOG_ACTION_SIZE_BUFFER: i32 = 10;
}

/// syslog(2): read or clear the kernel log, or query it (Linux
/// do_syslog). Every action needs CAP_SYSLOG, checked first (Linux
/// check_syslog_permissions with dmesg_restrict = 1); `len` counts only
/// in the read actions and as the level of CONSOLE_LEVEL.
pub fn sys_syslog(
    type_: i32,
    buf: crate::uaccess::UserPtr<u8>,
    len: i32,
) -> crate::util::error::KernelResult<i64> {
    use syslog_action::*;

    if !syslog_read_allowed() {
        return Err(KernelError::NotPermitted);
    }

    match type_ {
        SYSLOG_ACTION_CLOSE | SYSLOG_ACTION_OPEN => Ok(0),

        SYSLOG_ACTION_READ | SYSLOG_ACTION_READ_ALL | SYSLOG_ACTION_READ_CLEAR => {
            let Some(len) = syslog_read_len(buf, len)? else {
                return Ok(0);
            };
            // Record by record, as Linux: what a faulting copy did
            // not take is neither consumed nor cleared
            let mut at = buf.addr();
            let put = |b: &[u8]| {
                crate::uaccess::copy_to_user(at, b)?;
                at += b.len() as u64;
                Ok(())
            };
            let n = match type_ {
                SYSLOG_ACTION_READ => syslog_read(len, put)?,
                _ => syslog_read_all(len, type_ == SYSLOG_ACTION_READ_CLEAR, put)?,
            };
            Ok(n as i64)
        }

        SYSLOG_ACTION_CLEAR => {
            syslog_clear();
            Ok(0)
        }

        // hk has one console and no console log level: accepted, no
        // effect
        SYSLOG_ACTION_CONSOLE_OFF | SYSLOG_ACTION_CONSOLE_ON => Ok(0),

        SYSLOG_ACTION_CONSOLE_LEVEL => {
            if !(1..=8).contains(&len) {
                return Err(KernelError::InvalidArgument);
            }
            Ok(0)
        }

        SYSLOG_ACTION_SIZE_UNREAD => Ok(syslog_size_unread() as i64),

        SYSLOG_ACTION_SIZE_BUFFER => Ok(syslog_size_buffer() as i64),

        _ => Err(KernelError::InvalidArgument),
    }
}

/// The length a syslog read action may copy to `buf`, in Linux
/// do_syslog's order: EINVAL for a NULL buffer or a negative length,
/// None for a zero length (nothing to read: the action returns 0), then
/// EFAULT for a range outside user space
fn syslog_read_len(
    buf: crate::uaccess::UserPtr<u8>,
    len: i32,
) -> crate::util::error::KernelResult<Option<usize>> {
    let len = usize::try_from(len).map_err(|_| KernelError::InvalidArgument)?;
    if buf.is_null() {
        return Err(KernelError::InvalidArgument);
    }
    if len == 0 {
        return Ok(None);
    }
    if !crate::uaccess::access_ok(buf.addr(), len) {
        return Err(KernelError::BadAddress);
    }
    Ok(Some(len))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::boxed::Box;

    /// A /dev/kmsg prefix as Linux's simple_strtoul reads it
    #[test]
    fn devkmsg_prefixes() {
        let (user, dfl) = (u16::from(LOG_USER), u16::from(DEFAULT_LEVEL));
        assert_eq!(devkmsg_prefix(b"hi"), (user, dfl, &b"hi"[..]));
        assert_eq!(devkmsg_prefix(b"<3>hi"), (user, 3, &b"hi"[..]));
        assert_eq!(devkmsg_prefix(b"<30>hi"), (3, 6, &b"hi"[..]));
        // No digit is 0: the kernel facility becomes LOG_USER, level 0
        assert_eq!(devkmsg_prefix(b"<>hi"), (user, 0, &b"hi"[..]));
        // A sign, a space or anything else before '>' is no prefix
        for s in [&b"<+3>hi"[..], b"<3 >hi", b"<3", b"<x>hi", b"< 3>hi"] {
            assert_eq!(devkmsg_prefix(s), (user, dfl, s));
        }
    }

    fn texts(b: &LogBuf) -> Vec<Vec<u8>> {
        let (mut s, mut i) = (b.first_seq(), b.first_idx());
        let mut v = Vec::new();
        while let Some((r, n)) = b.read(s, i) {
            v.push(r.text.to_vec());
            s += 1;
            i = n;
        }
        v
    }

    /// READ_ALL hands records over one at a time; one the copy refuses
    /// is where READ_CLEAR's clear point stops
    #[test]
    fn read_all_stops_at_the_record_its_copy_refused() {
        let mut b = Box::new(LogBuf::new());
        b.push(6, 10, b"one");
        b.push(6, 20, b"two");
        b.push(6, 30, b"three");
        let start = (b.first_seq(), b.first_idx());
        let mut got = Vec::new();
        let mut calls = 0;
        let (res, end) = format_from(&b, start, usize::MAX, |t| {
            calls += 1;
            if calls == 2 {
                return Err(KernelError::BadAddress);
            }
            got.extend_from_slice(t);
            Ok(())
        });
        assert_eq!(res, Err(KernelError::BadAddress));
        assert!(got.ends_with(b"one\n") && !got.ends_with(b"two\n"));
        // "two" and "three" are still there to read from the cursor
        assert_eq!(end.0, start.0 + 1);
        let mut rest = Vec::new();
        let (res, _) = format_from(&b, end, usize::MAX, |t| {
            rest.extend_from_slice(t);
            Ok(())
        });
        assert_eq!(res, Ok(rest.len()));
        assert!(rest.windows(4).any(|w| w == b"two\n") && rest.ends_with(b"three\n"));
    }

    /// READ_ALL leaves out the oldest records when not all fit
    #[test]
    fn read_all_keeps_the_newest_that_fit() {
        let mut b = Box::new(LogBuf::new());
        b.push(6, 10, b"one");
        b.push(6, 20, b"two");
        let start = (b.first_seq(), b.first_idx());
        let (r, _) = b
            .read(start.0 + 1, b.read(start.0, start.1).unwrap().1)
            .unwrap();
        let mut got = Vec::new();
        let (res, end) = format_from(&b, start, syslog_len(&r), |t| {
            got.extend_from_slice(t);
            Ok(())
        });
        assert_eq!(res, Ok(got.len()));
        assert!(got.ends_with(b"two\n") && !got.windows(4).any(|w| w == b"one\n"));
        assert_eq!(end.0, start.0 + 2);
    }

    /// READ takes the rest of a record if it fits, cuts the first one
    /// of a call to the room, and leaves a later one for the next call
    #[test]
    fn read_takes_whole_records_or_a_cut_first_one() {
        assert_eq!(syslog_piece(30, 0, 30, true), Some((0..30, true)));
        assert_eq!(syslog_piece(30, 10, 20, false), Some((10..30, true)));
        assert_eq!(syslog_piece(30, 0, 12, true), Some((0..12, false)));
        assert_eq!(syslog_piece(30, 12, 12, true), Some((12..24, false)));
        assert_eq!(syslog_piece(30, 0, 12, false), None);
        // All of it was returned before: nothing more, and done
        assert_eq!(syslog_piece(30, 30, 5, false), Some((30..30, true)));
    }

    #[test]
    fn push_read() {
        let mut b = Box::new(LogBuf::new());
        b.push(6, 10, b"one");
        b.push(4, 20, b"two");
        assert_eq!(texts(&b), [b"one".to_vec(), b"two".to_vec()]);
        let (r, _) = b.read(1, 20).unwrap();
        assert_eq!((r.seq, r.pri, r.ts_ns), (1, 4, 20));
    }

    #[test]
    fn wraps_and_drops_oldest() {
        let mut b = Box::new(LogBuf::new());
        let line = [b'x'; 900];
        for i in 0..1000u64 {
            let mut t = line.to_vec();
            t[..8].copy_from_slice(&i.to_le_bytes());
            b.push(6, i, &t);
        }
        assert_eq!(b.next_seq(), 1000);
        assert!(b.first_seq() > 800, "first {}", b.first_seq());
        let all = texts(&b);
        assert_eq!(all.len() as u64, b.next_seq() - b.first_seq());
        for (k, t) in all.iter().enumerate() {
            let want = b.first_seq() + k as u64;
            assert_eq!(u64::from_le_bytes(t[..8].try_into().unwrap()), want);
        }
    }

    #[test]
    fn syslog_len_matches() {
        for (ts, pri) in [(0, 0), (1_234_567_891, 6), (123_456 * 1_000_000_000, 191)] {
            let r = Rec {
                seq: 0,
                pri,
                ts_ns: ts,
                text: b"hello",
            };
            let mut out = Vec::new();
            format_syslog(&r, &mut out);
            assert_eq!(syslog_len(&r), out.len());
        }
    }

    #[test]
    fn long_text_cut() {
        let mut b = Box::new(LogBuf::new());
        b.push(6, 0, &[b'a'; 5000]);
        assert_eq!(texts(&b)[0].len(), LOG_LINE_MAX);
    }

    #[test]
    fn kmsg_format() {
        let r = Rec {
            seq: 7,
            pri: 14,
            ts_ns: 1_500_000,
            text: b"a\tb\\",
        };
        let mut out = Vec::new();
        format_kmsg(&r, &mut out);
        assert_eq!(out, b"14,7,1500,-;a\\x09b\\x5c\n");
    }

    #[test]
    fn static_record_ring_works_without_heap() {
        // Static storage (BSS) with const construction — usable before heap init
        static STATIC_RING: IrqSpinlock<LogBuf> = IrqSpinlock::new(LogBuf::new());
        let mut ring = STATIC_RING.lock();
        assert_eq!(ring.used_bytes(), 0);
        assert!(!ring.has_overflow());

        let s0 = ring.push(u16::from(DEFAULT_LEVEL), 0, b"early boot 0");
        let s1 = ring.push(6, 1000, b"early boot 1");
        assert_eq!((s0, s1), (0, 1));
        assert!(ring.used_bytes() > 0);
        assert!(!ring.has_overflow());

        let mut seq = 0u64;
        let mut hint = None;
        let mut line = [0u8; CONSOLE_LINE_MAX];

        let (r0, d0) = ring.read_seq(&mut seq, &mut hint);
        assert!(!d0);
        let n0 = format_console(&r0.unwrap(), &mut line);
        assert_eq!(&line[..n0], b"early boot 0\n");
        assert_eq!(seq, 1);

        let (r1, d1) = ring.read_seq(&mut seq, &mut hint);
        assert!(!d1);
        let n1 = format_console(&r1.unwrap(), &mut line);
        assert_eq!(&line[..n1], b"early boot 1\n");
        assert_eq!(seq, 2);

        let (r2, d2) = ring.read_seq(&mut seq, &mut hint);
        assert!(!d2 && r2.is_none() && seq == 2);
    }

    #[test]
    fn read_seq_independent_consoles_and_wraparound() {
        let mut b = Box::new(LogBuf::new());
        b.push(4, 1, b"first");
        let mid = b.next_seq();
        b.push(6, 2, b"second");
        b.push(3, 3, b"third");

        // Console 1 replays from seq 0 without losing or duplicating lines
        let mut seq1 = 0u64;
        let mut hint1 = None;
        let mut got1 = Vec::new();
        while let (Some(r), dropped) = b.read_seq(&mut seq1, &mut hint1) {
            assert!(!dropped);
            got1.push(r.text.to_vec());
        }
        assert_eq!(
            got1,
            [b"first".to_vec(), b"second".to_vec(), b"third".to_vec()]
        );
        assert_eq!(seq1, b.next_seq());

        // Console 2 replays independently from `mid` with a mismatched hint
        let mut seq2 = mid;
        let mut hint2 = Some((0, 0)); // stale hint forces find_idx fallback
        let mut got2 = Vec::new();
        while let (Some(r), dropped) = b.read_seq(&mut seq2, &mut hint2) {
            assert!(!dropped);
            got2.push(r.text.to_vec());
        }
        assert_eq!(got2, [b"second".to_vec(), b"third".to_vec()]);
        assert_eq!(seq2, b.next_seq());

        // Overflow the ring so first_seq advances past 0
        let payload = [b'z'; 900];
        for i in 0..300u64 {
            let mut msg = payload.to_vec();
            msg[..8].copy_from_slice(&i.to_le_bytes());
            b.push(4, i, &msg);
        }
        assert!(b.has_overflow());
        assert!(b.first_seq() > 0);
        assert!(b.used_bytes() > 0 && b.used_bytes() <= LOG_BUF_LEN);

        // Stale console cursor at seq = 0 clamps cleanly to first_seq with dropped = true
        let mut stale_seq = 0u64;
        let mut stale_hint = Some((0, 0));
        let (first_rec, dropped) = b.read_seq(&mut stale_seq, &mut stale_hint);
        assert!(dropped);
        let first_rec = first_rec.expect("should return oldest surviving record");
        assert_eq!(first_rec.seq, b.first_seq());
        assert_eq!(stale_seq, b.first_seq() + 1);

        // Remaining records stream sequentially without reporting dropped again
        let mut count = 1u64;
        while let (Some(r), d) = b.read_seq(&mut stale_seq, &mut stale_hint) {
            assert!(!d);
            assert_eq!(r.seq, b.first_seq() + count);
            count += 1;
        }
        assert_eq!(count, b.next_seq() - b.first_seq());
        assert_eq!(stale_seq, b.next_seq());
    }

    #[test]
    fn panic_path_trylock_never_deadlocks() {
        // Hold LOG on the current thread and verify every panicking=true entry
        // point returns immediately instead of spinning/deadlocking.
        let _held = LOG.lock();
        assert_eq!(log_text(b"panic line\n", true), None);
        assert_eq!(push_record(3, b"panic rec", true), None);
        assert_eq!(next_seq(true), None);
        assert_eq!(stats(true), (0, LOG_BUF_LEN, false));
        let mut seq = 0u64;
        let mut hint = None;
        let mut out = [0u8; 64];
        assert_eq!(
            read_console_record(&mut seq, &mut hint, &mut out, true),
            (None, false)
        );
    }
}
