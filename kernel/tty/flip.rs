//! Flip buffers (Linux drivers/tty/tty_buffer.c)
//!
//! A UART interrupt handler queues received bytes in its tty's flip
//! buffer (`Tty.flip`, an IrqSpinlock ring) and pushes them
//! (`tty_flip_buffer_push`): the port's work item (`Tty.flip_work`,
//! Linux `tty_bufhead.work`) runs on `SYSTEM_WQ` in thread context and
//! feeds them to the line discipline, where echo may write the UART and
//! signals may be sent (neither is possible in the handler). The same
//! work item sends the SIGIO of a write wakeup that came from a TX
//! interrupt (`Tty::write_wakeup`).

use alloc::sync::Arc;

use super::{Tty, n_tty};
use crate::sync::IrqSpinlock;
use crate::task::workqueue::{self, SYSTEM_WQ, Work};
use crate::util::error::KernelError;
use crate::util::kalloc::{arc_nofail, try_arc};

/// Flip ring size; input beyond it (the line discipline full, or the
/// worker not yet run) is dropped
const FLIP_SIZE: usize = 1024;

/// Scratch buffer owned by `Tty.buf_lock` so `flush_to_ldisc` and
/// `lookahead_bufs` drain up to a full `FLIP_SIZE` burst in one
/// `n_tty::receive_buf` call without placing 1 KiB on the kernel stack.
pub struct DrainBuf {
    buf: [u8; FLIP_SIZE],
}

impl DrainBuf {
    pub const fn new() -> Self {
        Self {
            buf: [0; FLIP_SIZE],
        }
    }

    /// Initialize a `DrainBuf` in place at `p` without putting 1 KiB on the stack.
    ///
    /// # Safety
    /// `p` must be valid for writes and unshared.
    pub unsafe fn init_at(p: *mut Self) {
        let _ = |d: &Self| {
            let Self { buf: _ } = d;
        };
        // SAFETY: `DrainBuf` is a plain `[u8; FLIP_SIZE]`.
        unsafe {
            core::ptr::write_bytes(p, 0, 1);
        }
    }
}

/// A tty's received bytes not yet given to the line discipline
pub struct Flip {
    buf: [u8; FLIP_SIZE],
    head: usize,
    len: usize,
    /// Bytes from `head` whose flow control characters the line
    /// discipline has seen ahead (Linux tty_buffer.lookahead)
    lookahead: usize,
}

impl Flip {
    pub const fn new() -> Self {
        Self {
            buf: [0; FLIP_SIZE],
            head: 0,
            len: 0,
            lookahead: 0,
        }
    }

    /// Initialize a `Flip` in place at `p` without putting 1 KiB on the stack.
    ///
    /// # Safety
    /// `p` must be valid for writes and unshared.
    pub unsafe fn init_at(p: *mut Self) {
        let _ = |f: &Self| {
            let Self {
                buf: _,
                head: _,
                len: _,
                lookahead: _,
            } = f;
        };
        // SAFETY: all fields of `Flip` are integers / `[u8; FLIP_SIZE]`.
        unsafe {
            core::ptr::write_bytes(p, 0, 1);
        }
    }

    fn insert(&mut self, bytes: &[u8]) {
        let _ = self.insert_partial(bytes);
    }

    fn insert_partial(&mut self, bytes: &[u8]) -> usize {
        let mut n = 0;
        for &b in bytes {
            if self.len == FLIP_SIZE {
                break;
            }
            self.buf[(self.head + self.len) % FLIP_SIZE] = b;
            self.len += 1;
            n += 1;
        }
        n
    }

    fn room(&self) -> usize {
        FLIP_SIZE - self.len
    }

    fn len(&self) -> usize {
        self.len
    }

    /// Copy out the oldest bytes, leaving them queued
    fn peek(&self, out: &mut [u8]) -> usize {
        self.peek_at(0, out)
    }

    /// Copy out bytes from `off` past the oldest, leaving them queued
    fn peek_at(&self, off: usize, out: &mut [u8]) -> usize {
        let n = self.len.saturating_sub(off).min(out.len());
        for (i, o) in out[..n].iter_mut().enumerate() {
            *o = self.buf[(self.head + off + i) % FLIP_SIZE];
        }
        n
    }

    /// Drop everything (an input flush)
    pub(super) fn clear(&mut self) {
        self.head = 0;
        self.len = 0;
        self.lookahead = 0;
    }

    /// Drop the oldest `n` bytes (the line discipline took them)
    fn consume(&mut self, n: usize) {
        self.head = (self.head + n) % FLIP_SIZE;
        self.len -= n;
        self.lookahead = self.lookahead.saturating_sub(n);
    }
}

/// Queue `tty`'s flip work item on `SYSTEM_WQ` (IRQ-safe, no allocation).
#[inline]
fn schedule(tty: &Tty) {
    if let Some(work) = tty.flip_work.get() {
        SYSTEM_WQ.queue_work(Arc::clone(work));
    }
}

/// Wait for any queued or running flip work on `tty` to finish (Linux
/// `tty_buffer_cancel_work` / `flush_work(&buf->work)`). Sleeps; no lock held.
pub fn flush_work(tty: &Tty) {
    if let Some(work) = tty.flip_work.get() {
        let _ = workqueue::flush_work(work);
    }
}

/// Initialize the per-port flip work item for a dynamically allocated tty
/// (Unix98 pty master/slave). Captures only a `Weak<Tty>` so dropping the
/// tty never leaks or forms a reference cycle.
pub fn register_dyn(tty: &Arc<Tty>) -> Result<(), KernelError> {
    let weak = Arc::downgrade(tty);
    let work = try_arc(IrqSpinlock::new(Work::try_new(move || {
        let Some(tty) = weak.upgrade() else {
            return;
        };
        tty.deferred_hangup();
        tty.deferred_wakeup();
        if flush_to_ldisc(&tty) {
            tty.driver.unthrottle(&tty);
        }
    })?))?;
    tty.flip_work.call_once(|| work);
    if !flip_empty(tty) || tty.has_wakeup_due() || tty.has_hangup_due() {
        schedule(tty);
    }
    Ok(())
}

/// Bytes the driver received, from its interrupt handler (Linux
/// tty_insert_flip_string + tty_flip_buffer_push)
pub fn receive(tty: &Tty, bytes: &[u8]) {
    if bytes.is_empty() {
        return;
    }
    tty.flip.lock().insert(bytes);
    schedule(tty);
}

/// Insert up to available flip space and push to `SYSTEM_WQ` (for ptys):
/// returns the count inserted.
pub fn receive_partial(tty: &Tty, bytes: &[u8]) -> usize {
    if bytes.is_empty() {
        return 0;
    }
    let n = tty.flip.lock().insert_partial(bytes);
    if n > 0 {
        schedule(tty);
    }
    n
}

/// Free space in `tty`'s flip buffer
pub fn room(tty: &Tty) -> usize {
    tty.flip.lock().room()
}

/// Bytes queued in `tty`'s flip buffer
pub fn len(tty: &Tty) -> usize {
    tty.flip.lock().len()
}

/// True if `tty`'s flip buffer has no unread bytes
pub fn flip_empty(tty: &Tty) -> bool {
    tty.flip.lock().len() == 0
}

/// Feed `tty`'s flip buffer to the line discipline (Linux
/// flush_to_ldisc); returns true if any bytes were consumed.
fn flush_to_ldisc(tty: &Tty) -> bool {
    let mut consumed = false;
    // Held from peek to consume, so a flush_input cannot slip between;
    // draining up to a full FLIP_SIZE (1024 B) in one receive_buf avoids
    // splitting writes >256 B across premature read_wait wakeups.
    let mut drain = tty.buf_lock.lock();
    loop {
        let n = tty.flip.lock().peek(&mut drain.buf);
        if n == 0 {
            return consumed;
        }
        let taken = n_tty::receive_buf(tty, &drain.buf[..n]);
        tty.flip.lock().consume(taken);
        if taken > 0 {
            consumed = true;
        }
        if taken < n {
            // The line discipline is full: a read kicks it on; flow
            // control in what waits acts now (Linux lookahead_bufs)
            lookahead_bufs(tty, &mut drain.buf);
            return consumed;
        }
    }
}

/// Synchronously flush `tty`'s flip buffer into its line discipline in thread
/// context (used by pty slave close / master drain).
pub fn flush_now(tty: &Tty) {
    if flush_to_ldisc(tty) && tty.pty().is_some() {
        tty.driver.unthrottle(tty);
    }
}

/// Show the line discipline the bytes past its last look, for their
/// flow control characters (Linux lookahead_bufs), under buf_lock
fn lookahead_bufs(tty: &Tty, chunk: &mut [u8]) {
    loop {
        let n = {
            let mut f = tty.flip.lock();
            let n = f.peek_at(f.lookahead, chunk);
            f.lookahead += n;
            n
        };
        if n == 0 {
            return;
        }
        n_tty::lookahead_flow_ctrl(tty, &chunk[..n]);
    }
}

/// Room was made in `tty`'s line discipline: feed it what its flip
/// buffer holds (Linux n_tty_kick_worker)
pub fn kick(tty: &Tty) {
    if tty.flip.lock().len != 0 {
        schedule(tty);
    }
}

/// A tty's write wakeup is due from an interrupt handler
/// (`Tty::write_wakeup`): its flip work sends the SIGIO
pub fn kick_wakeup(tty: &Tty) {
    schedule(tty);
}

/// A tty's carrier-loss hangup is due from an interrupt handler or modem
/// status check (`Tty::carrier_lost`): its flip work runs `hangup(false)`
pub fn kick_hangup(tty: &Tty) {
    schedule(tty);
}

/// Initialize per-port flip work items for all static serial ttys.
pub fn init() {
    for &tty in super::all() {
        tty.flip_work.call_once(|| {
            arc_nofail(IrqSpinlock::new(Work::new(move || {
                tty.deferred_hangup();
                tty.deferred_wakeup();
                let _ = flush_to_ldisc(tty);
            })))
        });
        if !flip_empty(tty) || tty.has_wakeup_due() || tty.has_hangup_due() {
            schedule(tty);
        }
    }
}
