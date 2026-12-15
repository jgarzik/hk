//! Flip buffers (Linux drivers/tty/tty_buffer.c)
//!
//! A UART interrupt handler queues received bytes in its tty's flip
//! buffer (`Tty.flip`, an IrqSpinlock ring) and pushes them
//! (`tty_flip_buffer_push`): the `ttyflip` kernel thread then feeds them
//! to the line discipline in thread context, where echo may write the
//! UART and signals may be sent (neither is possible in the handler).
//! The thread also sends the SIGIO of a write wakeup that came from a
//! TX interrupt (`Tty::write_wakeup`).
//! Linux queues per-port work on a workqueue instead; hk's queue_work
//! is not IRQ-safe and one thread serves the few serial ports.

use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use super::{Tty, n_tty};
use crate::sync::Mutex;
use crate::sync::waitqueue::WaitQueue;

/// Flip ring size; input beyond it (the line discipline full, or the
/// thread not yet run) is dropped
const FLIP_SIZE: usize = 1024;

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

/// Some flip buffer has input (set by handlers, cleared by the thread)
static PENDING: AtomicBool = AtomicBool::new(false);

/// The flip thread sleeps here
static FLIP_WAIT: WaitQueue = WaitQueue::new();

/// Dynamically allocated ttys (Unix98 ptys) polled by `flip_thread`
static DYN_TTYS: Mutex<Vec<Weak<Tty>>> = Mutex::new(Vec::new());

/// Register a dynamic tty (pty master/slave) with the flip thread
pub fn register_dyn(tty: &Arc<Tty>) {
    let mut list = DYN_TTYS.lock();
    list.retain(|w| w.strong_count() > 0);
    list.push(Arc::downgrade(tty));
}

/// Bytes the driver received, from its interrupt handler (Linux
/// tty_insert_flip_string + tty_flip_buffer_push)
pub fn receive(tty: &Tty, bytes: &[u8]) {
    if bytes.is_empty() {
        return;
    }
    tty.flip.lock().insert(bytes);
    PENDING.store(true, Ordering::Release);
    FLIP_WAIT.wake_all();
}

/// Insert up to available flip space and push to the flip thread (for ptys):
/// returns the count inserted.
pub fn receive_partial(tty: &Tty, bytes: &[u8]) -> usize {
    if bytes.is_empty() {
        return 0;
    }
    let n = tty.flip.lock().insert_partial(bytes);
    if n > 0 {
        PENDING.store(true, Ordering::Release);
        FLIP_WAIT.wake_all();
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
    let mut chunk = [0u8; 256];
    let mut consumed = false;
    // Held from peek to consume, so a flush_input cannot slip between
    let _b = tty.buf_lock.lock();
    loop {
        let n = tty.flip.lock().peek(&mut chunk);
        if n == 0 {
            return consumed;
        }
        let taken = n_tty::receive_buf(tty, &chunk[..n]);
        tty.flip.lock().consume(taken);
        if taken > 0 {
            consumed = true;
        }
        if taken < n {
            // The line discipline is full: a read kicks it on; flow
            // control in what waits acts now (Linux lookahead_bufs)
            lookahead_bufs(tty);
            return consumed;
        }
    }
}

/// Synchronously flush `tty`'s flip buffer into its line discipline in thread
/// context (used by pty slave close / master drain).
pub fn flush_now(tty: &Tty) {
    if flush_to_ldisc(tty) {
        tty.driver.unthrottle(tty);
    }
}

/// Show the line discipline the bytes past its last look, for their
/// flow control characters (Linux lookahead_bufs), under buf_lock
fn lookahead_bufs(tty: &Tty) {
    let mut chunk = [0u8; 256];
    loop {
        let n = {
            let mut f = tty.flip.lock();
            let n = f.peek_at(f.lookahead, &mut chunk);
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
        PENDING.store(true, Ordering::Release);
        FLIP_WAIT.wake_all();
    }
}

/// A tty's write wakeup is due from an interrupt handler
/// (`Tty::write_wakeup`): the thread sends its SIGIO
pub fn kick_wakeup() {
    PENDING.store(true, Ordering::Release);
    FLIP_WAIT.wake_all();
}

fn flip_thread(_: usize) {
    let mut live: Vec<Arc<Tty>> = Vec::new();
    loop {
        // Kernel threads get no signals: this only returns on input or
        // a due write wakeup
        let _ = FLIP_WAIT.wait_event_interruptible(|| PENDING.load(Ordering::Acquire));
        PENDING.store(false, Ordering::Release);
        for &tty in super::all() {
            tty.deferred_wakeup();
            let _ = flush_to_ldisc(tty);
        }
        live.clear();
        {
            let mut dyn_list = DYN_TTYS.lock();
            dyn_list.retain(|w| {
                if let Some(t) = w.upgrade() {
                    live.push(t);
                    true
                } else {
                    false
                }
            });
        }
        for tty in live.drain(..) {
            tty.deferred_wakeup();
            if flush_to_ldisc(&tty) {
                tty.driver.unthrottle(&tty);
            }
        }
    }
}

/// Start the flip thread
pub fn init() {
    if let Err(e) = crate::task::kthread::kthread_run("ttyflip", flip_thread, 0, None) {
        crate::printkln!("tty: no flip thread: {:?}", e);
    }
}
