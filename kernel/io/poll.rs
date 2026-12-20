//! Poll/Select Infrastructure
//!
//! This module implements the core I/O multiplexing mechanism for poll(2),
//! ppoll(2), select(2), and pselect6(2) syscalls.
//!
//! ## Architecture (following Linux fs/select.c)
//!
//! ```text
//! User space: poll(fds, nfds, timeout)
//!        ↓
//! Kernel: Create PollContext for this syscall
//!        ↓
//! Loop: For each fd, call file.poll(&mut PollTable)
//!        ↓
//! Driver: Calls poll_wait() to register on wait queues
//!        ↓
//! If events ready → return immediately
//! Else → sleep until triggered or timeout
//! ```
//!
//! ## Key Components
//!
//! - `PollContext` - Per-syscall state (like Linux poll_wqueues)
//! - `PollTable` - Passed to file->poll() for registration
//! - `poll_wait()` - Called by drivers to register on wait queues
//!
//! ## Reference
//!
//! - `./select-poll.md` - Implementation guide
//! - `./external-linux/fs/select.c` - Linux implementation

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::pin::Pin;

use crate::fs::FileRef;
use crate::sync::waitqueue::{WaitEntry, WaitQueue};
use crate::util::error::KernelError;
use crate::util::kalloc::try_box;

// =============================================================================
// Poll Event Masks (from include/uapi/asm-generic/poll.h)
// =============================================================================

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

/// Default readable events mask
pub const POLL_IN_EVENTS: u16 = POLLIN | POLLRDNORM;
/// Default writable events mask
pub const POLL_OUT_EVENTS: u16 = POLLOUT | POLLWRNORM;
/// Error events (always checked)
pub const POLL_ERR_EVENTS: u16 = POLLERR | POLLHUP;

// =============================================================================
// User-Space Structures (Linux ABI)
// =============================================================================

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

/// fd_set for select(2) - 1024 bits = 128 bytes
#[repr(C)]
#[derive(Clone, Copy)]
pub struct FdSet {
    pub bits: [u64; 16], // 16 * 64 = 1024 bits
}

impl FdSet {
    /// Create an empty fd_set
    pub const fn new() -> Self {
        Self { bits: [0; 16] }
    }

    /// Check if fd is set
    pub fn is_set(&self, fd: i32) -> bool {
        if !(0..1024).contains(&fd) {
            return false;
        }
        let idx = fd as usize / 64;
        let bit = fd as usize % 64;
        (self.bits[idx] >> bit) & 1 != 0
    }

    /// Set fd
    pub fn set(&mut self, fd: i32) {
        if !(0..1024).contains(&fd) {
            return;
        }
        let idx = fd as usize / 64;
        let bit = fd as usize % 64;
        self.bits[idx] |= 1 << bit;
    }

    /// Clear fd
    pub fn clear(&mut self, fd: i32) {
        if !(0..1024).contains(&fd) {
            return;
        }
        let idx = fd as usize / 64;
        let bit = fd as usize % 64;
        self.bits[idx] &= !(1 << bit);
    }

    /// Clear all
    pub fn zero(&mut self) {
        self.bits = [0; 16];
    }

    /// Count set bits up to nfds
    pub fn count(&self, nfds: i32) -> i32 {
        let mut count = 0;
        for fd in 0..nfds.min(1024) {
            if self.is_set(fd) {
                count += 1;
            }
        }
        count
    }

    /// Get number of bytes needed for nfds
    pub fn bytes_for_nfds(nfds: i32) -> usize {
        if nfds <= 0 {
            return 0;
        }
        // Round up to nearest 8 bytes (64 bits)
        let bits = nfds as usize;
        bits.div_ceil(64) * 8
    }
}

// =============================================================================
// Poll Context (Per-Syscall State)
// =============================================================================

/// Per-syscall poll context (like Linux poll_wqueues)
///
/// Holds the polling task's registrations on the wait queues of the polled
/// files (entries pinned on the heap, Linux poll_table_entry, waking the
/// poller, until the poll ends; the poller sets its sleep state before
/// each scan, so no wakeup is lost) and references to those files, which
/// keep the wait queues alive. Dropping the context removes all
/// registrations.
pub struct PollContext {
    /// Registered (wait queue, entry) pairs
    entries: Vec<(*const WaitQueue, Pin<Box<WaitEntry>>)>,
    /// Files whose wait queues we registered on (keeps them alive)
    files: Vec<FileRef>,
    /// Other owners of wait queues registered on (a signalfd's poll
    /// registers on the caller's SigHand), kept alive likewise
    owners: Vec<Arc<dyn core::any::Any + Send + Sync>>,
    /// A registration failed for memory (Linux poll_wqueues.error): no
    /// more are made, and a poll that finds nothing ready returns it
    /// instead of sleeping on queues it may have missed
    error: Option<KernelError>,
}

impl PollContext {
    /// A context for about `n` registering files, sized up front when
    /// memory allows so the first scan does not grow it one fd at a
    /// time (failing that, it grows as fds register)
    pub fn sized(n: usize) -> Self {
        let mut c = Self {
            entries: Vec::new(),
            files: Vec::new(),
            owners: Vec::new(),
            error: None,
        };
        let _ = c.entries.try_reserve_exact(n);
        let _ = c.files.try_reserve_exact(n);
        c
    }

    /// The registration failure, if any (Linux poll_wqueues.error)
    pub fn error(&self) -> Option<KernelError> {
        self.error
    }

    /// Room for one more in `v`, or record ENOMEM and refuse (also once
    /// an earlier registration failed)
    fn room<T>(v: &mut Vec<T>, error: &mut Option<KernelError>) -> bool {
        if error.is_none() && v.try_reserve(1).is_err() {
            *error = Some(KernelError::OutOfMemory);
        }
        error.is_none()
    }

    /// Keep `file` alive for the lifetime of this context (call before
    /// polling it with a registering table)
    pub fn hold_file(&mut self, file: FileRef) {
        if Self::room(&mut self.files, &mut self.error) {
            self.files.push(file);
        }
    }

    /// Keep `owner` alive likewise
    fn hold_owner(&mut self, owner: Arc<dyn core::any::Any + Send + Sync>) {
        if Self::room(&mut self.owners, &mut self.error) {
            self.owners.push(owner);
        }
    }

    /// Register the polling task on `wq`: one entry per call, even for a
    /// queue already registered on (Linux __pollwait; each wakes the
    /// poller, which re-scans), so registering stays O(1) per fd
    fn add_entry(&mut self, wq: &WaitQueue) {
        // Never register on a queue whose owner could not be held
        if !Self::room(&mut self.entries, &mut self.error) {
            return;
        }
        let Ok(entry) = try_box(WaitEntry::new()) else {
            self.error = Some(KernelError::OutOfMemory);
            return;
        };
        let entry = Box::into_pin(entry);
        wq.add_wait_queue(entry.as_ref());
        self.entries
            .push((core::ptr::from_ref::<WaitQueue>(wq), entry));
    }

    /// Number of registrations
    pub fn entry_count(&self) -> usize {
        self.entries.len()
    }
}

impl Drop for PollContext {
    fn drop(&mut self) {
        for (wq, entry) in self.entries.drain(..) {
            // Safety: the wait queues belong to files in `self.files` or
            // objects in `self.owners`, still alive (dropped after this
            // loop)
            unsafe { (*wq).remove_wait_queue(entry.as_ref()) };
        }
        self.files.clear();
        self.owners.clear();
    }
}

// =============================================================================
// Poll Table (Passed to file->poll())
// =============================================================================

/// Poll table passed to file->poll() method
///
/// Files call `poll_wait()` on this to register interest in wait queues.
/// After poll_wait(), they return a mask of currently ready events.
/// Who a poll table registers for
enum Target<'a> {
    /// A poll()/select() caller: wake it (its context)
    Ctx(&'a mut PollContext),
    /// An epoll item: its callback entries (Linux ep_ptable_queue_proc)
    Ep(&'a mut crate::io::epoll::EpRegs),
    /// An AIO poll request: its one entry (Linux aio_poll_queue_proc)
    Aio(&'a mut crate::io::aio::poll::AioRegs),
}

pub struct PollTable<'a> {
    /// Who the registrations are for
    target: Target<'a>,
    /// Event mask of interest (filters wakeups)
    pub key: u32,
    /// Whether to actually register (false after first ready event)
    qproc_enabled: bool,
}

impl<'a> PollTable<'a> {
    /// Create a new poll table
    pub fn new(ctx: &'a mut PollContext) -> Self {
        Self {
            target: Target::Ctx(ctx),
            key: 0,
            qproc_enabled: true,
        }
    }

    /// A table registering an epoll item's callbacks
    pub(crate) fn for_epoll(regs: &'a mut crate::io::epoll::EpRegs) -> Self {
        Self {
            target: Target::Ep(regs),
            key: 0,
            qproc_enabled: true,
        }
    }

    /// A table registering an AIO poll request's entry
    pub(crate) fn for_aio(regs: &'a mut crate::io::aio::poll::AioRegs) -> Self {
        Self {
            target: Target::Aio(regs),
            key: 0,
            qproc_enabled: true,
        }
    }

    /// Register interest in a wait queue
    ///
    /// Called by file->poll() implementations. The wait queue will wake
    /// the polling task when events matching `self.key` occur.
    ///
    /// # Arguments
    /// * `wq` - The wait queue to register on
    pub fn poll_wait(&mut self, wq: &WaitQueue) {
        if !self.qproc_enabled {
            return;
        }
        // Wakeups are not filtered by key: the poller re-scans all fds
        match &mut self.target {
            Target::Ctx(c) => c.add_entry(wq),
            Target::Ep(r) => r.add(wq),
            Target::Aio(r) => r.add(wq),
        }
    }

    /// Keep `file` alive while registered on its wait queues (no-op once
    /// registration is disabled)
    /// (An epoll item holds no reference to its file: the file's last
    /// close unregisters it.)
    pub fn hold_file(&mut self, file: &FileRef) {
        if self.qproc_enabled
            && let Target::Ctx(c) = &mut self.target
        {
            c.hold_file(file.clone());
        }
    }

    /// Keep `owner` (what a wait queue about to be registered on lives
    /// in) alive while registered, like `hold_file` (no-op once
    /// registration is disabled)
    pub fn hold(&mut self, owner: Arc<dyn core::any::Any + Send + Sync>) {
        if self.qproc_enabled {
            match &mut self.target {
                Target::Ctx(c) => c.hold_owner(owner),
                Target::Ep(r) => r.hold(owner),
                Target::Aio(r) => r.hold(owner),
            }
        }
    }

    /// Disable further registrations
    ///
    /// Called after finding a ready fd to avoid unnecessary registrations.
    pub fn disable(&mut self) {
        self.qproc_enabled = false;
    }

    /// Check if registrations are enabled
    pub fn is_enabled(&self) -> bool {
        self.qproc_enabled
    }

    /// Set the event key for the next poll_wait call
    pub fn set_key(&mut self, events: u16) {
        // Include error/hangup events that are always monitored
        self.key = u32::from(events | POLLERR | POLLHUP);
    }
}

// =============================================================================
// Helper Functions
// =============================================================================

/// Convert poll events to select category
///
/// Maps POLL* events to read/write/except categories for select()
/// (Linux POLLIN_SET, POLLOUT_SET, POLLEX_SET: a hangup only reads, an
/// error is no exceptional condition).
pub fn poll_to_select(events: u16) -> (bool, bool, bool) {
    let readable = events & (POLLIN | POLLRDNORM | POLLRDBAND | POLLHUP | POLLERR) != 0;
    let writable = events & (POLLOUT | POLLWRNORM | POLLWRBAND | POLLERR) != 0;
    let exceptional = events & POLLPRI != 0;
    (readable, writable, exceptional)
}

/// Convert select category to poll events
pub fn select_to_poll(readable: bool, writable: bool, exceptional: bool) -> u16 {
    let mut events = 0u16;
    if readable {
        events |= POLLIN | POLLRDNORM;
    }
    if writable {
        events |= POLLOUT | POLLWRNORM;
    }
    if exceptional {
        events |= POLLPRI;
    }
    events
}

// =============================================================================
// Default Poll Mask
// =============================================================================

/// Default poll mask for regular files
///
/// Regular files are always readable and writable.
pub const DEFAULT_POLLMASK: u16 = POLLIN | POLLOUT | POLLRDNORM | POLLWRNORM;

/// Default poll mask for directories
///
/// Directories cannot be read/written via read()/write().
pub const DIR_POLLMASK: u16 = POLLERR;
