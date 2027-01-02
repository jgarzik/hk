//! Poll/Select Infrastructure
//!
//! This module implements the consumer-agnostic wait-queue registration
//! machinery shared by `poll(2)`/`select(2)`, `epoll`, AIO `IOCB_CMD_POLL`,
//! and `io_uring` `POLL_ADD`.
//!
//! ## Architecture (following Linux `fs/select.c`)
//!
//! ```text
//! Consumer (poll/select, epoll, AIO poll, io_uring)
//!        ↓
//! PollCaller::new(&mut sink)  — consumer-agnostic PollQueue sink
//!        ↓
//! PollCaller::poll(&file)     — makes the file's PollTable<'f>
//!        ↓
//! Driver: FileOps::poll(file, Some(pt)) -> pt.poll_wait(&wq)
//!        ↓
//! PollReg::register(wq, consumer, owner, key)
//!   - Pin<Box<PollRegInner>> { entry: WaitEntry, key, consumer: Arc<dyn PollConsumer> }
//!   - _owner: PollOwner (FileRef and/or Arc<dyn Any + Send + Sync>)
//!   Drop order structurally guarantees `entry` unlinks from `wq` BEFORE
//!   `consumer` and `_owner` drop.
//! ```
//!
//! ## What keeps a polled queue alive
//!
//! A registration's entry sits on a driver's wait queue long after the
//! `poll` call that put it there, so the queue must live until the
//! registration is dropped (Linux: __pollwait takes a reference to the
//! file, and a queue that can die before its file must send POLLFREE).
//! hk has no POLLFREE; every polled queue is kept by one of:
//!
//! - The polled file. [`PollTable::poll_wait`] takes `&'f WaitQueue`,
//!   where `'f` is the borrow of the file that `FileOps::poll` is
//!   generic over: a driver can only pass a queue it reaches from the
//!   file (its private data, its inode, its socket) or a static one,
//!   and such a queue lives while the file does. The registration
//!   holds the file ([`PollCaller::poll`]) or its consumer keeps the
//!   file until it has dropped the registration
//!   ([`PollCaller::poll_unheld`]: epoll, whose items a file's last
//!   close removes).
//! - An object the registration holds
//!   ([`PollTable::poll_wait_owned`]: signalfd's `SigHand`).

use crate::util::kmem::TryReserveExt;
use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::any::Any;
use core::marker::PhantomData;
use core::pin::Pin;

use crate::fs::{File, FileRef};
use crate::sync::waitqueue::{WaitEntry, WaitQueue, WakeOutcome};
use crate::task::sched::{WakeMode, try_to_wake_up};
use crate::task::tasklist::Wakee;
use crate::util::error::KernelError;
use crate::util::kalloc::{try_arc, try_box};

// Poll Event Masks (from include/uapi/asm-generic/poll.h)

/// Data available for reading
pub const POLLIN: u16 = 0x0001;
/// Urgent data for reading (OOB data on sockets)
pub const POLLPRI: u16 = 0x0002;
/// Ready for writing
pub const POLLOUT: u16 = 0x0004;
/// Error condition (output only)
pub const POLLERR: u16 = 0x0008;
/// Hang up (output only)
pub const POLLHUP: u16 = 0x0010;
/// Invalid fd (output only)
pub const POLLNVAL: u16 = 0x0020;
/// Normal data readable (same as POLLIN for most)
pub const POLLRDNORM: u16 = 0x0040;
/// Priority data readable
pub const POLLRDBAND: u16 = 0x0080;
/// Normal data writable (same as POLLOUT for most)
pub const POLLWRNORM: u16 = 0x0100;
/// Priority data writable
pub const POLLWRBAND: u16 = 0x0200;
/// Linux extension: message available
pub const POLLMSG: u16 = 0x0400;
/// Linux extension: peer closed connection
pub const POLLRDHUP: u16 = 0x2000;

/// Every event: the key of a poll table whose caller names none (Linux
/// init_poll_funcptr: `_key = ~0`)
pub const POLL_ALL: u32 = u32::MAX;

/// What select's read set reports (Linux POLLIN_SET)
const POLLIN_SET: u16 = POLLRDNORM | POLLRDBAND | POLLIN | POLLHUP | POLLERR | POLLNVAL;
/// What select's write set reports (Linux POLLOUT_SET)
const POLLOUT_SET: u16 = POLLWRBAND | POLLWRNORM | POLLOUT | POLLERR | POLLNVAL;
/// What select's exception set reports (Linux POLLEX_SET)
const POLLEX_SET: u16 = POLLPRI | POLLNVAL;

// User-Space Structures (Linux ABI)

/// User-space pollfd structure (exact Linux layout)
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct PollFd {
    /// File descriptor
    pub fd: i32,
    /// Requested events
    pub events: i16,
    /// Returned events
    pub revents: i16,
}
crate::pod!(PollFd {
    fd,
    events,
    revents
});

// Consumer-Agnostic Poll Registration (PollConsumer + PollReg + PollQueue)

/// Action returned by [`PollConsumer::wake`] under the wait queue lock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PollWakeAction {
    /// Event did not match (e.g. filtered out by `key`); keep registration
    /// armed and do not count as a wakeup.
    Ignore,
    /// Wakeup delivered; stay armed for subsequent wakeups (`poll`/`select`,
    /// `epoll`, AIO poll, multishot `io_uring` poll).
    Keep,
    /// Wakeup delivered; atomically unlink this registration under the queue
    /// lock (one-shot wakeups such as single-shot `io_uring` `POLL_ADD`).
    Remove,
}

/// Coalesced wakeup-to-workqueue state machine shared by asynchronous poll
/// consumers (AIO `IOCB_CMD_POLL` and `io_uring` `IORING_OP_POLL_ADD`).
///
/// Guarded by the consumer's `IrqSpinlock`: wakeups arriving while the work
/// item is already queued or running set `resched` instead of queueing a
/// duplicate work item; the work item re-queues itself once when `resched` is
/// observed before returning to idle.
#[derive(Default)]
pub struct WakeCoalescer {
    /// Work item is queued or running on `SYSTEM_WQ` (Linux `work_scheduled`).
    scheduled: bool,
    /// Another wakeup arrived while `scheduled` was true (Linux `work_need_resched`).
    resched: bool,
    /// Consumer was cancelled (`io_cancel`, `POLL_REMOVE`, `ASYNC_CANCEL`, or teardown).
    cancelled: bool,
}

impl WakeCoalescer {
    /// Record a wakeup; returns `true` iff the caller must queue the work item
    /// now (not already scheduled).
    pub fn schedule(&mut self) -> bool {
        if self.scheduled {
            self.resched = true;
            false
        } else {
            self.scheduled = true;
            true
        }
    }

    /// Mark this consumer cancelled without altering `scheduled`/`resched`.
    pub fn mark_cancelled(&mut self) {
        self.cancelled = true;
    }

    /// Finish a non-terminal work iteration: returns `true` iff another wakeup
    /// arrived while running and the caller must requeue work; otherwise clears
    /// `scheduled` and transitions back to idle.
    pub fn finish_or_resched(&mut self) -> bool {
        if self.resched {
            self.resched = false;
            true
        } else {
            self.scheduled = false;
            false
        }
    }

    /// Terminal completion: clear both `scheduled` and `resched`.
    pub fn finish_done(&mut self) {
        self.scheduled = false;
        self.resched = false;
    }

    #[inline]
    pub fn is_scheduled(&self) -> bool {
        self.scheduled
    }

    #[inline]
    pub fn is_cancelled(&self) -> bool {
        self.cancelled
    }
}

/// Callback invoked when a [`PollReg`]'s wait queue wakes.
///
/// Runs under the wait queue's `IrqSpinlock` (possibly in interrupt context):
/// implementations must not sleep, allocate, or take non-IRQ-safe locks.
pub trait PollConsumer: Send + Sync + 'static {
    /// Handle a wakeup carrying poll event bits `key` (`0` for unkeyed wakes).
    fn wake(&self, key: u32) -> PollWakeAction;
}

/// Keeps the [`WaitQueue`] targeted by a [`PollReg`] alive until after the
/// registration's [`WaitEntry`] has been unlinked.
pub enum PollOwner {
    /// Nothing held: who registered keeps the queue alive (an epoll
    /// item, unregistered by `eventpoll_release` before the file
    /// frees). [`PollReg::register`]'s and
    /// [`PollCaller::poll_unheld`]'s contracts.
    External,
    /// Reference to the polled [`File`] owning the wait queue.
    File { _file: FileRef },
    /// Arbitrary refcounted owner (e.g. `Arc<SigHand>` for `signalfd`).
    Object { _obj: Arc<dyn Any + Send + Sync> },
    /// Both a [`FileRef`] and an auxiliary owner (e.g. `poll(2)` on a
    /// `signalfd`).
    FileAndObject {
        _file: FileRef,
        _obj: Arc<dyn Any + Send + Sync>,
    },
}

impl PollOwner {
    /// Combine optional file and auxiliary owners into a [`PollOwner`].
    pub fn from_parts(file: Option<FileRef>, obj: Option<Arc<dyn Any + Send + Sync>>) -> Self {
        match (file, obj) {
            (None, None) => Self::External,
            (Some(_file), None) => Self::File { _file },
            (None, Some(_obj)) => Self::Object { _obj },
            (Some(_file), Some(_obj)) => Self::FileAndObject { _file, _obj },
        }
    }
}

/// Pinned heap state of one [`PollReg`].
///
/// Field drop order is safety-critical:
/// 1. `entry` drops FIRST (`WaitEntry::drop` acquires the queue lock and
///    unlinks `entry`, waiting out any in-flight `poll_wake_trampoline`).
/// 2. `consumer` drops SECOND, once no waker can reach it.
struct PollRegInner {
    entry: WaitEntry<'static>,
    /// The events it was registered for (Linux `poll_table_entry.key`)
    key: u32,
    consumer: Arc<dyn PollConsumer>,
}

/// Trampoline invoked under the wait queue's lock for every [`PollReg`].
/// A wakeup that names its events and none the registration is for does
/// not reach the consumer (Linux pollwake: `key && !(key & entry->key)`).
fn poll_wake_trampoline(e: &WaitEntry<'_>, _mode: WakeMode, key: usize) -> WakeOutcome {
    // SAFETY: `PollReg::register` exposes `&PollRegInner`'s provenance into
    // `e.data`, and `PollRegInner::entry` unlinks under the queue lock before
    // `PollRegInner::consumer` or the `Box<PollRegInner>` is dropped.
    let inner = unsafe { &*core::ptr::with_exposed_provenance::<PollRegInner>(e.data()) };
    let key = key as u32;
    if key != 0 && key & inner.key == 0 {
        return WakeOutcome::Ignore;
    }
    match inner.consumer.wake(key) {
        PollWakeAction::Ignore => WakeOutcome::Ignore,
        PollWakeAction::Keep => WakeOutcome::Keep,
        PollWakeAction::Remove => WakeOutcome::Remove,
    }
}

/// One safe RAII wait-queue registration for a [`PollConsumer`].
///
/// Rust's struct field drop order structurally enforces the unlink ordering:
/// 1. `inner` drops FIRST (`entry` unlinks from the `WaitQueue`, then
///    `consumer` drops).
/// 2. `_owner` drops LAST, keeping the `WaitQueue` alive until after `entry`
///    has been removed from it.
pub struct PollReg {
    inner: Pin<Box<PollRegInner>>,
    _owner: PollOwner,
}

impl PollReg {
    /// Register `consumer` on `wq` for the events `key` (the poll
    /// table's, as [`PollQueue::poll_queue`] hands it over), retaining
    /// `owner` until after the wait entry is unlinked on drop.
    ///
    /// # Safety
    /// `wq` is alive until the registration is dropped: `owner` keeps
    /// it alive (it holds the object the queue is in, or the polled
    /// file when the queue came through [`PollQueue::poll_queue`]), or
    /// the caller does.
    pub unsafe fn register(
        wq: &WaitQueue,
        consumer: Arc<dyn PollConsumer>,
        owner: PollOwner,
        key: u32,
    ) -> Result<Self, KernelError> {
        let boxed = try_box(PollRegInner {
            entry: WaitEntry::with_func(poll_wake_trampoline, 0),
            key,
            consumer,
        })?;
        let raw: *mut PollRegInner = Box::into_raw(boxed);
        // SAFETY: `raw` is uniquely owned, valid, aligned, and not yet linked
        // on any `WaitQueue`. Writing `entry` via `raw` preserves provenance
        // over the entire `PollRegInner` allocation for `poll_wake_trampoline`.
        // The overwritten placeholder entry is unlinked and owns nothing,
        // so not dropping it loses nothing.
        unsafe {
            core::ptr::addr_of_mut!((*raw).entry).write(WaitEntry::with_func(
                poll_wake_trampoline,
                raw.cast_const().expose_provenance(),
            ));
        }
        // SAFETY: `raw` came from `Box::into_raw` above and all fields are valid.
        let inner = Pin::from(unsafe { Box::from_raw(raw) });
        let reg = Self {
            inner,
            _owner: owner,
        };
        // SAFETY: `wq` outlives the registration (the caller's
        // contract), whose drop takes the entry off first
        unsafe { wq.add_wait_queue_unbound(reg.entry_pin()) };
        Ok(reg)
    }

    /// Register `consumer` for the events `key` on a queue that lives in
    /// `owner`, which the registration holds; `wq` picks the queue out
    /// of the owner.
    pub fn register_owned<T: Any + Send + Sync>(
        owner: &Arc<T>,
        wq: impl for<'a> FnOnce(&'a T) -> &'a WaitQueue,
        consumer: Arc<dyn PollConsumer>,
        key: u32,
    ) -> Result<Self, KernelError> {
        let q = wq(owner);
        let held = PollOwner::Object {
            _obj: owner.clone(),
        };
        // SAFETY: `wq` is generic over the borrow of the owner, so the
        // queue it returns is reached from the owner (or static): it
        // lives while `held` keeps the owner
        unsafe { Self::register(q, consumer, held, key) }
    }

    /// Structurally pinned reference to the embedded `WaitEntry`.
    fn entry_pin(&self) -> Pin<&WaitEntry<'static>> {
        // SAFETY: `entry` is structurally pinned inside `PollRegInner` and
        // never moved out of `self.inner`.
        unsafe { self.inner.as_ref().map_unchecked(|inner| &inner.entry) }
    }

    /// Unlink this registration from its wait queue now (idempotent).
    ///
    /// Useful when unlinking must complete under a lock while dropping the
    /// `PollReg` (and freeing its heap allocation / owner ref) is deferred
    /// until after unlocking. Dropping `PollReg` also unlinks automatically.
    pub fn unlink(&self) {
        self.entry_pin().unlink();
    }

    /// True if this registration is currently linked on `wq`.
    pub fn is_on(&self, wq: &WaitQueue) -> bool {
        self.inner.entry.is_on(wq)
    }
}

/// Sink passed to [`PollCaller::new`] to receive wait-queue registrations from
/// `FileOps::poll` without `io/poll.rs` knowing any concrete consumer type.
pub trait PollQueue {
    /// Register on `wq` for the events `key` (the table's, for
    /// [`PollReg::register`]), keeping `owner` alive for the
    /// registration's lifetime.
    ///
    /// # Safety
    /// `wq` is alive as long as `owner` is held, and, when `owner`
    /// holds no file, as long as the file being polled is alive (the
    /// consumer's [`PollCaller::poll_unheld`] promise covers that).
    unsafe fn poll_queue(&mut self, wq: &WaitQueue, owner: PollOwner, key: u32);
}

// Poll Context (Per-Syscall State for poll/select)

/// [`PollConsumer`] that wakes a polling task (used by [`PollContext`]).
struct TaskWaker(Wakee);

impl TaskWaker {
    fn current() -> Self {
        Self(Wakee::current())
    }
}

impl PollConsumer for TaskWaker {
    fn wake(&self, _key: u32) -> PollWakeAction {
        try_to_wake_up(self.0.task(), WakeMode::Any);
        PollWakeAction::Keep
    }
}

/// Per-syscall poll context (like Linux `poll_wqueues`).
///
/// Holds [`PollReg`] registrations for the polling task on every polled file's
/// wait queues. Dropping the context unlinks every registration before dropping
/// its file/object owners.
pub struct PollContext {
    /// Active wait-queue registrations (each owns its `WaitEntry` and queue owner)
    regs: Vec<PollReg>,
    /// Shared task waker consumer, allocated lazily on the first registration
    waker: Option<Arc<dyn PollConsumer>>,
    /// First registration failure (`ENOMEM`, Linux `poll_wqueues.error`): once
    /// set, no further registrations are attempted and a poll that finds
    /// nothing ready returns it instead of sleeping on missed queues
    error: Option<KernelError>,
}

impl PollContext {
    /// A context pre-sized for about `n` registering files when memory allows
    /// so the first scan does not grow one fd at a time.
    pub fn sized(n: usize) -> Self {
        let mut c = Self {
            regs: Vec::new(),
            waker: None,
            error: None,
        };
        let _ = c.regs.ktry_reserve_exact(n);
        c
    }

    /// The registration failure, if any (Linux `poll_wqueues.error`).
    pub fn error(&self) -> Option<KernelError> {
        self.error
    }

    /// Register the polling task on `wq` (Linux `__pollwait`): one entry per
    /// call so registering stays O(1) per fd, woken for the events `key`
    /// alone (Linux `entry->key = p->_key`).
    ///
    /// # Safety
    /// As [`PollQueue::poll_queue`].
    unsafe fn add_entry(&mut self, wq: &WaitQueue, owner: PollOwner, key: u32) {
        if self.error.is_some() {
            return;
        }
        if self.regs.ktry_reserve(1).is_err() {
            self.error = Some(KernelError::OutOfMemory);
            return;
        }
        let waker = match &self.waker {
            Some(w) => w.clone(),
            None => match try_arc(TaskWaker::current()) {
                Ok(w) => {
                    let w: Arc<dyn PollConsumer> = w;
                    self.waker = Some(w.clone());
                    w
                }
                Err(e) => {
                    self.error = Some(e);
                    return;
                }
            },
        };
        // SAFETY: the caller's contract, which is `PollReg::register`'s
        match unsafe { PollReg::register(wq, waker, owner, key) } {
            Ok(reg) => self.regs.push(reg),
            Err(e) => self.error = Some(e),
        }
    }
}

impl PollQueue for PollContext {
    unsafe fn poll_queue(&mut self, wq: &WaitQueue, owner: PollOwner, key: u32) {
        // SAFETY: this fn's contract
        unsafe { self.add_entry(wq, owner, key) };
    }
}

// Poll Table (Passed to file->poll())

/// A consumer's side of its polls (Linux `poll_table` in its
/// `poll_wqueues`: `_qproc` and `_key`): where registrations go, the
/// events waited for on the file polled next, and whether to register
/// at all.
pub struct PollCaller<'s> {
    /// Consumer sink receiving each `(wq, owner)` pair
    sink: &'s mut dyn PollQueue,
    /// Whether to actually register (false after first ready event)
    qproc_enabled: bool,
    /// The events the caller waits for on the file it polls next (Linux
    /// `poll_table._key`): what its registrations are woken for
    key: u32,
}

impl<'s> PollCaller<'s> {
    /// Polls whose registrations go to `sink`.
    pub fn new(sink: &'s mut dyn PollQueue) -> Self {
        Self {
            sink,
            qproc_enabled: true,
            key: POLL_ALL,
        }
    }

    /// The events waited for on the file polled next (Linux do_pollfd,
    /// wait_key_set: `pwait->_key`)
    pub fn set_key(&mut self, key: u32) {
        self.key = key;
    }

    /// Disable further registrations.
    ///
    /// Called after finding a ready fd to avoid unnecessary registrations.
    pub fn disable(&mut self) {
        self.qproc_enabled = false;
    }

    /// Poll `file`: its ready events, with a registration on each of
    /// its queues unless registering is disabled. Each registration
    /// holds the file (Linux __pollwait: get_file).
    pub fn poll(&mut self, file: &FileRef) -> u16 {
        self.poll_with(file, Some(file))
    }

    /// `poll` whose registrations hold nothing (Linux
    /// ep_ptable_queue_proc: the file's last close takes them off).
    ///
    /// # Safety
    /// The caller keeps `file` alive until every registration this
    /// makes has been dropped.
    pub unsafe fn poll_unheld(&mut self, file: &File) -> u16 {
        self.poll_with(file, None)
    }

    /// Poll `file` with its table: `held` is what each registration
    /// keeps the file by
    fn poll_with<'f>(&'f mut self, file: &'f File, held: Option<&'f FileRef>) -> u16 {
        if !self.qproc_enabled {
            return file.poll(None);
        }
        let mut pt = PollTable {
            sink: &mut *self.sink,
            file: held,
            key: self.key,
            _f: PhantomData,
        };
        file.poll(Some(&mut pt))
    }
}

/// Poll table passed to `FileOps::poll` for one poll of one file.
///
/// The file's `poll` calls [`Self::poll_wait`] for each of its wait
/// queues (or [`Self::poll_wait_owned`] for a queue that is not the
/// file's own, such as `signalfd`'s in its `SigHand`), then returns a
/// mask of currently ready events.
///
/// `'f` is the borrow of the file being polled. `FileOps::poll` is
/// generic over it, so a `&'f WaitQueue` it can produce is one it
/// reaches from the file or a static: a queue that lives as long as the
/// file. A table is made only by [`PollCaller`], straight into
/// `File::poll`, and is invariant in `'f`: nothing can pass a table
/// made for one borrow as a table for a shorter one.
pub struct PollTable<'f> {
    /// Consumer sink receiving each `(wq, owner)` pair
    sink: &'f mut dyn PollQueue,
    /// The polled file, for each registration to hold (none: the
    /// consumer keeps the file, [`PollCaller::poll_unheld`])
    file: Option<&'f FileRef>,
    /// What the registrations are woken for
    key: u32,
    _f: PhantomData<fn(&'f WaitQueue) -> &'f WaitQueue>,
}

impl<'f> PollTable<'f> {
    /// Register interest in a wait queue of the polled file.
    ///
    /// Called by `FileOps::poll` implementations.
    pub fn poll_wait(&mut self, wq: &'f WaitQueue) {
        // SAFETY: `wq` is reached from the polled file for any borrow
        // `'f` of it (see the type), so it lives while the file does
        unsafe { self.poll_wait_raw(wq) };
    }

    /// `poll_wait` for a queue of unknown origin.
    ///
    /// # Safety
    /// `wq` is alive as long as the file being polled is.
    pub unsafe fn poll_wait_raw(&mut self, wq: &WaitQueue) {
        let owner = PollOwner::from_parts(self.file.cloned(), None);
        // SAFETY: the caller's contract; a held file is in `owner`
        unsafe { self.sink.poll_queue(wq, owner, self.key) };
    }

    /// Register interest in a wait queue that lives in `owner`, not in
    /// the polled file (`signalfd`: its `SigHand`'s queue). `wq` picks
    /// the queue out of the owner, which the registration holds.
    pub fn poll_wait_owned<T: Any + Send + Sync>(
        &mut self,
        owner: &Arc<T>,
        wq: impl for<'a> FnOnce(&'a T) -> &'a WaitQueue,
    ) {
        let q = wq(owner);
        let obj: Arc<dyn Any + Send + Sync> = owner.clone();
        let held = PollOwner::from_parts(self.file.cloned(), Some(obj));
        // SAFETY: `wq` is generic over the borrow of the owner, so the
        // queue it returns is reached from the owner (or static): it
        // lives while `held` keeps the owner
        unsafe { self.sink.poll_queue(q, held, self.key) };
    }
}

// Helper Functions

/// Convert poll events to select category
///
/// Maps POLL* events to read/write/except categories for select()
/// (Linux POLLIN_SET, POLLOUT_SET, POLLEX_SET: a hangup only reads, an
/// error is no exceptional condition).
pub fn poll_to_select(events: u16) -> (bool, bool, bool) {
    (
        events & POLLIN_SET != 0,
        events & POLLOUT_SET != 0,
        events & POLLEX_SET != 0,
    )
}

/// The events select waits for on an fd in its read set (`r`) and its
/// write set (`w`): those of the sets, the exception set's always
/// (Linux wait_key_set)
pub fn select_key(r: bool, w: bool) -> u32 {
    let mut key = POLLEX_SET;
    if r {
        key |= POLLIN_SET;
    }
    if w {
        key |= POLLOUT_SET;
    }
    u32::from(key)
}

// Default Poll Mask

/// Default poll mask for regular files
///
/// Regular files are always readable and writable.
pub const DEFAULT_POLLMASK: u16 = POLLIN | POLLOUT | POLLRDNORM | POLLWRNORM;

#[cfg(test)]
mod tests {
    use super::*;
    use core::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};

    struct OwnedQueue {
        wq: WaitQueue,
        queue_was_empty_on_drop: Arc<AtomicBool>,
        dropped: Arc<AtomicBool>,
    }

    impl Drop for OwnedQueue {
        fn drop(&mut self) {
            self.queue_was_empty_on_drop
                .store(self.wq.is_empty(), Ordering::SeqCst);
            self.dropped.store(true, Ordering::SeqCst);
        }
    }

    struct RecordingConsumer {
        calls: AtomicUsize,
        last_key: AtomicU32,
        wanted_mask: u32,
        one_shot: bool,
    }

    impl RecordingConsumer {
        fn new(wanted_mask: u32, one_shot: bool) -> Arc<Self> {
            Arc::new(Self {
                calls: AtomicUsize::new(0),
                last_key: AtomicU32::new(0),
                wanted_mask,
                one_shot,
            })
        }
    }

    impl PollConsumer for RecordingConsumer {
        fn wake(&self, key: u32) -> PollWakeAction {
            if key != 0 && (key & self.wanted_mask) == 0 {
                return PollWakeAction::Ignore;
            }
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.last_key.store(key, Ordering::SeqCst);
            if self.one_shot {
                PollWakeAction::Remove
            } else {
                PollWakeAction::Keep
            }
        }
    }

    #[test]
    fn poll_reg_persistent_consumer_and_drop_order() {
        let queue_was_empty = Arc::new(AtomicBool::new(false));
        let owner_dropped = Arc::new(AtomicBool::new(false));
        let owner = Arc::new(OwnedQueue {
            wq: WaitQueue::new(),
            queue_was_empty_on_drop: queue_was_empty.clone(),
            dropped: owner_dropped.clone(),
        });
        let consumer = RecordingConsumer::new(u32::from(POLLIN | POLLERR), false);

        let reg = PollReg::register_owned(&owner, |o| &o.wq, consumer.clone(), POLL_ALL)
            .expect("register");
        assert!(reg.is_on(&owner.wq));
        assert!(!owner.wq.is_empty());

        // Non-matching key is ignored and does not count as woken
        assert_eq!(owner.wq.wake_poll(u32::from(POLLOUT)), 0);
        assert_eq!(consumer.calls.load(Ordering::SeqCst), 0);
        assert!(reg.is_on(&owner.wq));

        // Matching key wakes consumer and keeps registration armed
        assert_eq!(owner.wq.wake_poll(u32::from(POLLIN)), 1);
        assert_eq!(consumer.calls.load(Ordering::SeqCst), 1);
        assert_eq!(consumer.last_key.load(Ordering::SeqCst), u32::from(POLLIN));
        assert!(reg.is_on(&owner.wq));

        // Unkeyed wake also invokes persistent consumer
        assert_eq!(owner.wq.wake_all(), 1);
        assert_eq!(consumer.calls.load(Ordering::SeqCst), 2);
        assert_eq!(consumer.last_key.load(Ordering::SeqCst), 0);
        assert!(reg.is_on(&owner.wq));

        // Drop our external Arc<OwnedQueue>; PollReg still keeps the WaitQueue alive
        drop(owner);
        assert!(!owner_dropped.load(Ordering::SeqCst));

        // Dropping PollReg must unlink WaitEntry BEFORE OwnedQueue::drop runs
        drop(reg);
        assert!(owner_dropped.load(Ordering::SeqCst));
        assert!(
            queue_was_empty.load(Ordering::SeqCst),
            "WaitEntry must be unlinked before queue owner drops"
        );
    }

    #[test]
    fn poll_reg_one_shot_consumer_auto_unlinks() {
        let queue_was_empty = Arc::new(AtomicBool::new(false));
        let owner_dropped = Arc::new(AtomicBool::new(false));
        let owner = Arc::new(OwnedQueue {
            wq: WaitQueue::new(),
            queue_was_empty_on_drop: queue_was_empty.clone(),
            dropped: owner_dropped.clone(),
        });
        let consumer = RecordingConsumer::new(u32::from(POLLOUT), true);

        let reg = PollReg::register_owned(&owner, |o| &o.wq, consumer.clone(), POLL_ALL)
            .expect("register");
        assert!(reg.is_on(&owner.wq));

        // Non-matching key must leave one-shot registration armed
        assert_eq!(owner.wq.wake_poll(u32::from(POLLIN)), 0);
        assert_eq!(consumer.calls.load(Ordering::SeqCst), 0);
        assert!(reg.is_on(&owner.wq));
        assert!(!owner.wq.is_empty());

        // Matching key wakes once and atomically unlinks under the queue lock
        assert_eq!(owner.wq.wake_poll(u32::from(POLLOUT)), 1);
        assert_eq!(consumer.calls.load(Ordering::SeqCst), 1);
        assert!(!reg.is_on(&owner.wq));
        assert!(owner.wq.is_empty());

        // Subsequent wakeups do not fire the disarmed consumer
        assert_eq!(owner.wq.wake_poll(u32::from(POLLOUT)), 0);
        assert_eq!(consumer.calls.load(Ordering::SeqCst), 1);

        drop(owner);
        drop(reg);
        assert!(owner_dropped.load(Ordering::SeqCst));
        assert!(queue_was_empty.load(Ordering::SeqCst));
    }

    /// A poll or select entry is woken for the events its table named
    /// when it was made, and by a wakeup that names none (Linux
    /// pollwake); other events on the queue pass it by
    #[test]
    fn poll_context_wakes_for_its_key_only() {
        let wq = WaitQueue::new();
        let mut ctx = PollContext::sized(1);
        table(&mut ctx, u32::from(POLLOUT | POLLERR | POLLHUP)).poll_wait(&wq);
        assert_eq!(wq.wake_poll(u32::from(POLLIN | POLLRDNORM)), 0);
        assert_eq!(wq.wake_poll(u32::from(POLLOUT)), 1);
        assert_eq!(wq.wake_poll(u32::from(POLLIN | POLLHUP)), 1);
        assert_eq!(wq.wake_all(), 1);
        // A table whose caller names no events takes them all
        let mut all = PollContext::sized(1);
        table(&mut all, POLL_ALL).poll_wait(&wq);
        assert_eq!(wq.wake_poll(u32::from(POLLIN)), 1);
        drop((ctx, all));
    }

    /// A table as `PollCaller` makes one, of no file: the test keeps
    /// each queue past its registrations
    fn table<'f>(sink: &'f mut dyn PollQueue, key: u32) -> PollTable<'f> {
        PollTable {
            sink,
            file: None,
            key,
            _f: PhantomData,
        }
    }

    /// select waits for its sets' events (Linux wait_key_set)
    #[test]
    fn select_key_follows_the_sets() {
        let has = |key: u32, ev: u16| key & u32::from(ev) != 0;
        let none = select_key(false, false);
        assert!(has(none, POLLPRI) && !has(none, POLLIN | POLLOUT | POLLHUP | POLLERR));
        let r = select_key(true, false);
        assert!(has(r, POLLIN) && has(r, POLLHUP) && has(r, POLLERR) && !has(r, POLLOUT));
        let w = select_key(false, true);
        assert!(has(w, POLLOUT) && has(w, POLLERR) && !has(w, POLLIN | POLLHUP));
    }

    #[test]
    fn poll_table_hands_a_custom_sink_the_queue_and_its_owner() {
        struct VecSink {
            regs: Vec<PollReg>,
            consumer: Arc<dyn PollConsumer>,
        }
        impl PollQueue for VecSink {
            unsafe fn poll_queue(&mut self, wq: &WaitQueue, owner: PollOwner, key: u32) {
                // SAFETY: this fn's contract
                let reg = unsafe { PollReg::register(wq, self.consumer.clone(), owner, key) }
                    .expect("register");
                self.regs.push(reg);
            }
        }

        let empty_flag = Arc::new(AtomicBool::new(false));
        let dropped_flag = Arc::new(AtomicBool::new(false));
        let owner = Arc::new(OwnedQueue {
            wq: WaitQueue::new(),
            queue_was_empty_on_drop: empty_flag.clone(),
            dropped: dropped_flag.clone(),
        });
        let consumer = RecordingConsumer::new(u32::from(POLLIN), false);
        let mut sink = VecSink {
            regs: Vec::new(),
            consumer: consumer.clone(),
        };

        table(&mut sink, POLL_ALL).poll_wait_owned(&owner, |o| &o.wq);

        assert_eq!(sink.regs.len(), 1);
        assert_eq!(owner.wq.wake_poll(u32::from(POLLIN)), 1);
        assert_eq!(consumer.calls.load(Ordering::SeqCst), 1);

        drop(owner);
        assert!(!dropped_flag.load(Ordering::SeqCst));
        drop(sink);
        assert!(dropped_flag.load(Ordering::SeqCst));
        assert!(empty_flag.load(Ordering::SeqCst));
    }

    #[test]
    fn wake_coalescer_coalesces_resched_and_cancel() {
        let mut wc = WakeCoalescer::default();
        assert!(!wc.is_scheduled());
        assert!(!wc.is_cancelled());

        // First wakeup schedules work; subsequent wakeups while running set resched.
        assert!(wc.schedule());
        assert!(wc.is_scheduled());
        assert!(!wc.schedule());
        assert!(!wc.schedule());

        // Non-terminal finish sees resched and requests one requeue while staying scheduled.
        assert!(wc.finish_or_resched());
        assert!(wc.is_scheduled());

        // Second non-terminal finish with no intervening wake returns to idle.
        assert!(!wc.finish_or_resched());
        assert!(!wc.is_scheduled());

        // Cancel while scheduled coalesces into resched; finish_done clears both.
        assert!(wc.schedule());
        wc.mark_cancelled();
        assert!(wc.is_cancelled());
        assert!(!wc.schedule());
        wc.finish_done();
        assert!(!wc.is_scheduled());
        assert!(wc.is_cancelled());
    }
}
