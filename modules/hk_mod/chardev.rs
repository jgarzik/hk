//! Safe character device wrappers (`CharDevRegistration`, `FileRef`, `IovDestRef`,
//! `IovSourceRef`, `PollTableRef`) for `.ko` modules.

use core::ffi::c_void;

use crate::abi::HkFile;
use crate::drv_abi::{
    Access, HkCharDevOps, HkIovDest, HkIovSource, HkPollTable, hk_file_flags, hk_file_get_private,
    hk_file_pos, hk_file_rdev, hk_file_set_pos, hk_file_set_private, hk_generic_llseek,
    hk_iov_dest_copy_to, hk_iov_dest_len, hk_iov_src_copy_from, hk_iov_src_len, hk_poll_wait,
    hk_register_chardev, hk_unregister_chardev,
};
use crate::err::{ModResult, check};
use crate::sync::{ModuleOwner, WaitQueue};

/// Linux poll event mask bits (`include/uapi/asm-generic/poll.h`).
pub const POLLIN: u16 = 0x0001;
pub const POLLOUT: u16 = 0x0004;
pub const POLLERR: u16 = 0x0008;
pub const POLLHUP: u16 = 0x0010;
pub const POLLRDNORM: u16 = 0x0040;
pub const POLLWRNORM: u16 = 0x0100;

/// Open file flags.
pub const O_WRONLY: u32 = 1;
pub const O_RDWR: u32 = 2;
pub const O_ACCMODE: u32 = 3;
pub const O_NONBLOCK: u32 = 0o4000;

/// Well-known character device major numbers.
pub mod major {
    pub const SCSI_GENERIC: u16 = 21;
    pub const TTYUSB: u16 = 188;
    pub const USB_DEVICE: u16 = 189;
}

/// Borrowed handle to a kernel open `File` inside character device callbacks.
#[derive(Clone, Copy)]
pub struct FileRef {
    raw: *const HkFile,
}

impl FileRef {
    /// Wrap a kernel-provided `*const HkFile`.
    ///
    /// # Safety
    /// `raw` must be live for the duration of the callback.
    pub const unsafe fn from_raw(raw: *const HkFile) -> Self {
        Self { raw }
    }

    /// Store an opaque per-open pointer on this file.
    ///
    /// # Safety
    /// Caller owns `ptr` and must manage its lifetime across `release`.
    pub unsafe fn set_private(&self, ptr: *mut c_void) {
        // SAFETY: `self.raw` is live.
        unsafe { hk_file_set_private(self.raw, ptr) };
    }

    pub fn get_private(&self) -> *mut c_void {
        // SAFETY: `self.raw` is live.
        unsafe { hk_file_get_private(self.raw) }
    }

    pub fn pos(&self) -> u64 {
        // SAFETY: `self.raw` is live.
        unsafe { hk_file_pos(self.raw) }
    }

    pub fn set_pos(&self, pos: u64) {
        // SAFETY: `self.raw` is live.
        unsafe { hk_file_set_pos(self.raw, pos) };
    }

    pub fn flags(&self) -> u32 {
        // SAFETY: `self.raw` is live.
        unsafe { hk_file_flags(self.raw) }
    }

    /// Whether it may write (Linux FMODE_WRITE)
    pub fn access(&self) -> Access {
        match self.flags() & O_ACCMODE {
            O_WRONLY | O_RDWR => Access::Write,
            _ => Access::Read,
        }
    }

    pub fn rdev(&self) -> Option<(u16, u16)> {
        let mut ma = 0u16;
        let mut mi = 0u16;
        // SAFETY: `self.raw` is live; `ma` and `mi` are writable locals.
        let ok = unsafe { hk_file_rdev(self.raw, &raw mut ma, &raw mut mi) };
        ok.then_some((ma, mi))
    }

    pub fn generic_llseek(&self, size: u64, offset: i64, whence: i32) -> ModResult<u64> {
        let mut out = 0u64;
        // SAFETY: `self.raw` is live; `out` is writable.
        let rc = unsafe { hk_generic_llseek(self.raw, size, offset, whence, &raw mut out) };
        check(rc)?;
        Ok(out)
    }
}

/// Borrowed cursor for copying data out to a reader (`IovDest`).
pub struct IovDestRef {
    raw: *mut HkIovDest,
}

impl IovDestRef {
    /// Wrap a kernel-provided `*mut HkIovDest`.
    ///
    /// # Safety
    /// `raw` must be live for the duration of the `read` callback.
    pub const unsafe fn from_raw(raw: *mut HkIovDest) -> Self {
        Self { raw }
    }

    pub fn len(&self) -> usize {
        // SAFETY: `self.raw` is live.
        unsafe { hk_iov_dest_len(self.raw) }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn copy_to(&mut self, src: &[u8]) -> ModResult<usize> {
        let mut n = 0usize;
        // SAFETY: `self.raw` is live; `src` is readable; `n` is writable.
        let rc = unsafe { hk_iov_dest_copy_to(self.raw, src.as_ptr(), src.len(), &raw mut n) };
        check(rc)?;
        Ok(n)
    }
}

/// Borrowed cursor for copying data in from a writer (`IovSource`).
pub struct IovSourceRef {
    raw: *mut HkIovSource,
}

impl IovSourceRef {
    /// Wrap a kernel-provided `*mut HkIovSource`.
    ///
    /// # Safety
    /// `raw` must be live for the duration of the `write` callback.
    pub const unsafe fn from_raw(raw: *mut HkIovSource) -> Self {
        Self { raw }
    }

    pub fn len(&self) -> usize {
        // SAFETY: `self.raw` is live.
        unsafe { hk_iov_src_len(self.raw) }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn copy_from(&mut self, dst: &mut [u8]) -> ModResult<usize> {
        let mut n = 0usize;
        // SAFETY: `self.raw` is live; `dst` is writable; `n` is writable.
        let rc = unsafe { hk_iov_src_copy_from(self.raw, dst.as_mut_ptr(), dst.len(), &raw mut n) };
        check(rc)?;
        Ok(n)
    }
}

/// Borrowed handle to a kernel `PollTable` inside `poll` callbacks.
pub struct PollTableRef {
    raw: *mut HkPollTable,
}

impl PollTableRef {
    /// Wrap a kernel-provided `*mut HkPollTable` (may be null).
    ///
    /// # Safety
    /// When non-null, `raw` must be live for the duration of the `poll` callback.
    pub const unsafe fn from_raw(raw: *mut HkPollTable) -> Self {
        Self { raw }
    }

    pub fn poll_wait(&mut self, wq: &WaitQueue) {
        if !self.raw.is_null() {
            // SAFETY: `self.raw` and `wq` are live.
            unsafe { hk_poll_wait(self.raw, wq.as_ptr()) };
        }
    }
}

/// Registered character device `(major, minor)`; unregisters on `Drop`.
pub struct CharDevRegistration {
    major: u16,
    minor: u16,
}

impl CharDevRegistration {
    /// Register a character device at `(major, minor)` with `ops`.
    ///
    /// # Safety
    /// All callbacks in `ops` must be sound while the device or any open fd exists.
    pub unsafe fn register_raw(
        major: u16,
        minor: u16,
        name: &str,
        owner: Option<&ModuleOwner>,
        ops: HkCharDevOps,
    ) -> ModResult<Self> {
        let owner_ptr = owner.map_or(core::ptr::null(), ModuleOwner::as_ptr);
        // SAFETY: caller contract.
        let rc = unsafe {
            hk_register_chardev(
                major,
                minor,
                name.as_ptr(),
                name.len(),
                owner_ptr,
                &raw const ops,
            )
        };
        check(rc)?;
        Ok(Self { major, minor })
    }

    #[inline]
    pub fn devt(&self) -> (u16, u16) {
        (self.major, self.minor)
    }
}

impl Drop for CharDevRegistration {
    fn drop(&mut self) {
        // SAFETY: `(self.major, self.minor)` was registered by `register_raw`.
        unsafe { hk_unregister_chardev(self.major, self.minor) };
    }
}
