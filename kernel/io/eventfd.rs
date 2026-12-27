//! Event file descriptor (eventfd) implementation
//!
//! Provides file descriptor-based event notification compatible with Linux eventfd API.
//!
//! ## Architecture
//!
//! ```text
//! User Process
//!     |
//!     v
//! eventfd2(initval, flags) -> fd
//!     |
//!     v
//! write(fd, &value, 8)  -> Adds value to counter
//! read(fd, buf, 8)      -> Returns counter (blocks if 0)
//! poll(fd)              -> POLLIN if count>0, POLLOUT if not at max
//! ```
//!
//! ## Key Features
//!
//! - Simple u64 counter for inter-process signaling
//! - Blocking and non-blocking reads/writes
//! - poll() support for integration with select/poll/epoll
//! - Semaphore mode (EFD_SEMAPHORE) for decrement-by-1 semantics

use crate::fs::FileRef;
use crate::util::kalloc::try_arc;
use alloc::sync::Arc;

use crate::fs::KernelError;
use crate::fs::file::{File, FileOps, RwFlags, flags, nowait_rw};
use crate::fs::iov_iter::{IovDest, IovSource};
use crate::io::poll::{POLLERR, POLLIN, POLLOUT, POLLRDNORM, POLLWRNORM, PollTable};
use crate::sync::IrqSpinlock;
use crate::sync::waitqueue::WaitQueue;

/// Eventfd flags
pub mod efd_flags {
    /// Semaphore mode - read returns 1 and decrements by 1
    pub const EFD_SEMAPHORE: i32 = 1;
    /// Set close-on-exec flag
    pub const EFD_CLOEXEC: i32 = 0o2000000;
    /// Set non-blocking flag
    pub const EFD_NONBLOCK: i32 = 0o4000;
}

/// Maximum value before overflow
const ULLONG_MAX: u64 = u64::MAX;

/// Internal eventfd state
struct EventfdInner {
    /// The counter value
    count: u64,
    /// Flags (EFD_SEMAPHORE, etc.)
    flags: i32,
}

impl EventfdInner {
    fn new(initval: u64, flags: i32) -> Self {
        Self {
            count: initval,
            flags,
        }
    }

    /// Check if semaphore mode is enabled
    fn is_semaphore(&self) -> bool {
        self.flags & efd_flags::EFD_SEMAPHORE != 0
    }
}

/// Eventfd structure
pub struct Eventfd {
    /// Inner state protected by IRQ spinlock
    inner: IrqSpinlock<EventfdInner>,
    /// Wait queue for blocking readers/writers
    wait_queue: WaitQueue,
}

impl Eventfd {
    /// Create a new eventfd
    pub fn new(initval: u64, flags: i32) -> Result<Arc<Self>, KernelError> {
        try_arc(Self {
            inner: IrqSpinlock::new(EventfdInner::new(initval, flags)),
            wait_queue: WaitQueue::new(),
        })
    }

    /// Read the eventfd (returns counter value)
    ///
    /// Blocks until counter is non-zero (unless O_NONBLOCK is set).
    /// Returns the counter value as an 8-byte u64.
    /// In normal mode, resets counter to 0.
    /// In semaphore mode, decrements counter by 1.
    pub fn read(&self, nonblock: bool) -> Result<u64, KernelError> {
        let mut inner = self.inner.lock();
        if inner.count == 0 {
            if nonblock {
                return Err(KernelError::WouldBlock);
            }
            // Wait for someone to write (a signal ends the wait)
            self.wait_queue
                .wait_event_interruptible_locked(&mut inner, |i| i.count > 0)?;
        }
        let value = if inner.is_semaphore() {
            // Semaphore mode: return 1, decrement by 1
            inner.count -= 1;
            1
        } else {
            // Normal mode: return count, reset to 0
            core::mem::take(&mut inner.count)
        };
        // Wake any blocked writers since we freed up space
        drop(inner);
        self.wait_queue.wake_poll(u32::from(POLLOUT));
        Ok(value)
    }

    /// Write to the eventfd (adds to counter)
    ///
    /// Adds the value to the counter.
    /// Blocks if counter would overflow (unless O_NONBLOCK is set).
    /// The value must not be ULLONG_MAX.
    pub fn write(&self, value: u64, nonblock: bool) -> Result<usize, KernelError> {
        // Value of ULLONG_MAX is not allowed
        if value == ULLONG_MAX {
            return Err(KernelError::InvalidArgument);
        }

        let mut inner = self.inner.lock();
        // Room for `value` more: count + value < ULLONG_MAX
        if ULLONG_MAX - inner.count <= value {
            if nonblock {
                return Err(KernelError::WouldBlock);
            }
            // Wait for someone to read (a signal ends the wait)
            self.wait_queue
                .wait_event_interruptible_locked(&mut inner, |i| ULLONG_MAX - i.count > value)?;
        }
        inner.count += value;
        // Wake any blocked readers
        drop(inner);
        self.wait_queue.wake_poll(u32::from(POLLIN));
        Ok(8)
    }

    /// Add one to the counter, saturating, and wake the readers (Linux
    /// eventfd_signal): any context, an interrupt handler's included
    pub fn signal(&self) {
        {
            let mut inner = self.inner.lock();
            if inner.count < ULLONG_MAX {
                inner.count += 1;
            }
        }
        self.wait_queue.wake_poll(u32::from(POLLIN));
    }

    /// Poll for readiness
    pub fn poll<'f>(&'f self, pt: Option<&mut PollTable<'f>>) -> u16 {
        if let Some(poll_table) = pt {
            poll_table.poll_wait(&self.wait_queue);
        }

        let inner = self.inner.lock();
        let mut events: u16 = 0;

        // POLLIN if count > 0
        if inner.count > 0 {
            events |= POLLIN | POLLRDNORM;
        }

        // POLLERR if count == ULLONG_MAX (overflow indicator)
        if inner.count == ULLONG_MAX {
            events |= POLLERR;
        }

        // POLLOUT if count < ULLONG_MAX - 1 (room to write at least 1)
        if ULLONG_MAX - 1 > inner.count {
            events |= POLLOUT | POLLWRNORM;
        }

        events
    }
}

/// File operations for eventfd
pub struct EventfdFileOps;

static EVENTFD_FOPS: EventfdFileOps = EventfdFileOps;

impl FileOps for EventfdFileOps {
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }

    fn llseek(&self, file: &File, offset: i64, whence: i32) -> Result<u64, KernelError> {
        crate::fs::file::noop_llseek(file, offset, whence)
    }

    fn positional(&self, _file: &File) -> bool {
        false
    }

    fn can_splice_read(&self, _file: &File) -> bool {
        false
    }

    fn can_splice_write(&self, _file: &File) -> bool {
        false
    }

    fn f_mode(&self, _file: &File) -> crate::fs::FMode {
        crate::fs::FMode::CAN_POLL | crate::fs::FMode::NOWAIT
    }

    /// One counter read, 8 bytes; a smaller buffer is EINVAL. The
    /// counter is taken under the lock and copied out after it.
    fn read_iter(
        &self,
        file: &File,
        to: &mut IovDest<'_>,
        at: Option<u64>,
        flags: RwFlags,
    ) -> Result<usize, KernelError> {
        let nb = nowait_rw(file, at, flags)?;
        let eventfd = file.private_ref::<Eventfd>().ok_or(KernelError::BadFd)?;
        if to.len() < 8 {
            return Err(KernelError::InvalidArgument);
        }
        let count = eventfd.read(nb)?;
        to.copy_to_full(&count.to_le_bytes())?;
        Ok(8)
    }

    /// Add the first 8 bytes to the counter; fewer is EINVAL
    fn write_iter(
        &self,
        file: &File,
        from: &mut IovSource<'_>,
        at: Option<u64>,
        flags: RwFlags,
    ) -> Result<usize, KernelError> {
        let nb = nowait_rw(file, at, flags)?;
        let eventfd = file.private_ref::<Eventfd>().ok_or(KernelError::BadFd)?;
        if from.len() < 8 {
            return Err(KernelError::InvalidArgument);
        }
        let mut v = [0u8; 8];
        from.copy_from_full(&mut v)?;
        eventfd.write(u64::from_le_bytes(v), nb)
    }

    fn poll<'f>(&'f self, file: &'f File, pt: Option<&mut PollTable<'f>>) -> u16 {
        let Some(eventfd) = file.private_ref::<Eventfd>() else {
            return POLLERR;
        };
        eventfd.poll(pt)
    }
}

/// Create an eventfd file with counter `initval`; `efd_flags` are EFD_*
pub fn create_eventfd(initval: u64, efd_flags: i32) -> Result<FileRef, KernelError> {
    let eventfd = Eventfd::new(initval, efd_flags)?;

    // Create dummy dentry for eventfd

    // Determine file flags - eventfd is read/write
    let mut file_flags = flags::O_RDWR;
    if efd_flags & efd_flags::EFD_NONBLOCK != 0 {
        file_flags |= flags::O_NONBLOCK;
    }

    let file = crate::fs::filesystems::anon_inodes::anon_inode_getfile(
        "[eventfd]",
        &EVENTFD_FOPS,
        eventfd,
        file_flags,
    )?;
    Ok(file)
}

/// Get the Eventfd from a File (for syscall implementations)
pub fn get_eventfd(file: &File) -> Option<Arc<Eventfd>> {
    file.private_arc::<Eventfd>()
}

/// eventfd(initval): legacy x86-64 wrapper equivalent to `eventfd2(initval, 0)`
pub fn sys_eventfd(initval: u32) -> crate::util::error::KernelResult<crate::task::Fd> {
    sys_eventfd2(initval, 0)
}

/// eventfd2(initval, flags): the new descriptor
pub fn sys_eventfd2(initval: u32, flags: i32) -> crate::util::error::KernelResult<crate::task::Fd> {
    let valid_flags = efd_flags::EFD_CLOEXEC | efd_flags::EFD_NONBLOCK | efd_flags::EFD_SEMAPHORE;
    if flags & !valid_flags != 0 {
        return Err(KernelError::InvalidArgument);
    }
    let file = create_eventfd(u64::from(initval), flags)?;
    let fd_flags = if flags & efd_flags::EFD_CLOEXEC != 0 {
        crate::task::FD_CLOEXEC
    } else {
        0
    };
    crate::fs::io::fd_install(file, fd_flags)
}
