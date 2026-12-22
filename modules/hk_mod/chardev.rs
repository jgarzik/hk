//! Safe character device wrappers (`CharDevOps`, `CharDevRegistration`, `FileRef`,
//! `IovDestRef`, `IovSourceRef`, `PollTableRef`) for `.ko` modules.

use alloc::boxed::Box;
use core::ffi::c_void;
use core::mem::MaybeUninit;

use crate::abi::HkFile;
use crate::drv_abi::{
    Access, HkCharDevOps, HkIovDest, HkIovSource, HkPollTable, hk_file_flags, hk_file_get_private,
    hk_file_pos, hk_file_rdev, hk_file_set_pos, hk_file_set_private, hk_generic_llseek,
    hk_iov_dest_copy_to, hk_iov_dest_len, hk_iov_src_copy_from, hk_iov_src_len, hk_poll_wait,
    hk_register_chardev, hk_unregister_chardev,
};
use crate::err::{EBADF, ENOTTY, EOPNOTSUPP, ModResult, check};
use crate::sync::{ModuleOwner, WaitQueue};
use crate::try_box;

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

/// Safe character device callbacks implemented by `.ko` modules.
pub trait CharDevOps: Send + Sync + 'static {
    /// Per-open file state created in [`open`](Self::open) and destroyed in
    /// [`release`](Self::release). Use `()` when no per-open state is needed.
    type FileState: Send + Sync + 'static;

    /// Whether `poll`/`epoll`/`select` is supported (`FMode::CAN_POLL`).
    const CAN_POLL: bool = false;
    /// Whether `pread`/`pwrite` positional offsets are supported.
    const POSITIONAL: bool = false;

    fn open(&self, file: &FileRef) -> ModResult<Self::FileState>;

    fn release(&self, _file: &FileRef, _state: Self::FileState) {}

    fn read(
        &self,
        _file: &FileRef,
        _state: &Self::FileState,
        _dst: &mut IovDestRef,
        _at: Option<u64>,
    ) -> ModResult<usize> {
        Err(EOPNOTSUPP)
    }

    fn write(
        &self,
        _file: &FileRef,
        _state: &Self::FileState,
        _src: &mut IovSourceRef,
        _at: Option<u64>,
    ) -> ModResult<usize> {
        Err(EOPNOTSUPP)
    }

    fn llseek(
        &self,
        _file: &FileRef,
        _state: &Self::FileState,
        _offset: i64,
        _whence: i32,
    ) -> ModResult<u64> {
        Err(EOPNOTSUPP)
    }

    fn ioctl(
        &self,
        _file: &FileRef,
        _state: &Self::FileState,
        _cmd: u32,
        _arg: u64,
    ) -> ModResult<i64> {
        Err(ENOTTY)
    }

    fn poll(&self, _file: &FileRef, _state: &Self::FileState, _pt: &mut PollTableRef) -> u16 {
        POLLIN | POLLRDNORM | POLLOUT | POLLWRNORM
    }
}

/// Registered character device `(major, minor)`; unregisters on `Drop`.
pub struct CharDevRegistration {
    major: u16,
    minor: u16,
}

impl CharDevRegistration {
    /// Register a character device at `(major, minor)` backed by safe [`CharDevOps`].
    pub fn register<C: CharDevOps>(
        major: u16,
        minor: u16,
        name: &str,
        owner: Option<&ModuleOwner>,
        ops: C,
    ) -> ModResult<Self> {
        /// # Safety
        /// Invoked by kernel chardev VFS with live `ctx` (`Box<C>`) and `file`.
        unsafe extern "C" fn tramp_open<C: CharDevOps>(
            ctx: *mut c_void,
            file: *const HkFile,
        ) -> i32 {
            if ctx.is_null() || file.is_null() {
                return EBADF;
            }
            let slot = match try_box(MaybeUninit::<C::FileState>::uninit()) {
                Ok(s) => s,
                Err(e) => return e,
            };
            // SAFETY: `ctx` points to live `C` owned by `ModCharDev`.
            let ops = unsafe { &*ctx.cast::<C>() };
            // SAFETY: `file` is live for this callback.
            let f = unsafe { FileRef::from_raw(file) };
            match ops.open(&f) {
                Ok(st) => {
                    let boxed = Box::write(slot, st);
                    // SAFETY: ownership transfers to `file` until `tramp_release`.
                    unsafe { f.set_private(Box::into_raw(boxed).cast::<c_void>()) };
                    0
                }
                Err(e) => e,
            }
        }

        /// # Safety
        /// Invoked on final close with live `ctx` (`Box<C>`) and `file`.
        unsafe extern "C" fn tramp_release<C: CharDevOps>(ctx: *mut c_void, file: *const HkFile) {
            if ctx.is_null() || file.is_null() {
                return;
            }
            // SAFETY: `ctx` points to live `C`.
            let ops = unsafe { &*ctx.cast::<C>() };
            // SAFETY: `file` is live for this callback.
            let f = unsafe { FileRef::from_raw(file) };
            let p = f.get_private();
            if !p.is_null() {
                // SAFETY: clear private pointer before reclaiming ownership.
                unsafe { f.set_private(core::ptr::null_mut()) };
                // SAFETY: matches `Box::into_raw` in `tramp_open`.
                let st = unsafe { *Box::from_raw(p.cast::<C::FileState>()) };
                ops.release(&f, st);
            }
        }

        /// # Safety
        /// Invoked by kernel chardev VFS with live `ctx`, `file`, `dst`, and `read_out`.
        unsafe extern "C" fn tramp_read<C: CharDevOps>(
            ctx: *mut c_void,
            file: *const HkFile,
            dst: *mut HkIovDest,
            has_pos: bool,
            pos: u64,
            read_out: *mut usize,
        ) -> i32 {
            if ctx.is_null() || file.is_null() || dst.is_null() {
                return EBADF;
            }
            // SAFETY: `ctx` points to live `C`.
            let ops = unsafe { &*ctx.cast::<C>() };
            // SAFETY: `file` is live.
            let f = unsafe { FileRef::from_raw(file) };
            let p = f.get_private();
            if p.is_null() {
                return EBADF;
            }
            // SAFETY: `p` points to live `C::FileState` owned by `file`.
            let st = unsafe { &*p.cast::<C::FileState>() };
            // SAFETY: `dst` is live for this callback.
            let mut to = unsafe { IovDestRef::from_raw(dst) };
            match ops.read(&f, st, &mut to, has_pos.then_some(pos)) {
                Ok(n) => {
                    if !read_out.is_null() {
                        // SAFETY: `read_out` is writable per caller contract.
                        unsafe { *read_out = n };
                    }
                    0
                }
                Err(e) => e,
            }
        }

        /// # Safety
        /// Invoked by kernel chardev VFS with live `ctx`, `file`, `src`, and `written_out`.
        unsafe extern "C" fn tramp_write<C: CharDevOps>(
            ctx: *mut c_void,
            file: *const HkFile,
            src: *mut HkIovSource,
            has_pos: bool,
            pos: u64,
            written_out: *mut usize,
        ) -> i32 {
            if ctx.is_null() || file.is_null() || src.is_null() {
                return EBADF;
            }
            // SAFETY: `ctx` points to live `C`.
            let ops = unsafe { &*ctx.cast::<C>() };
            // SAFETY: `file` is live.
            let f = unsafe { FileRef::from_raw(file) };
            let p = f.get_private();
            if p.is_null() {
                return EBADF;
            }
            // SAFETY: `p` points to live `C::FileState` owned by `file`.
            let st = unsafe { &*p.cast::<C::FileState>() };
            // SAFETY: `src` is live for this callback.
            let mut from = unsafe { IovSourceRef::from_raw(src) };
            match ops.write(&f, st, &mut from, has_pos.then_some(pos)) {
                Ok(n) => {
                    if !written_out.is_null() {
                        // SAFETY: `written_out` is writable per caller contract.
                        unsafe { *written_out = n };
                    }
                    0
                }
                Err(e) => e,
            }
        }

        /// # Safety
        /// Invoked by kernel chardev VFS with live `ctx`, `file`, and writable `new_pos_out`.
        unsafe extern "C" fn tramp_llseek<C: CharDevOps>(
            ctx: *mut c_void,
            file: *const HkFile,
            offset: i64,
            whence: i32,
            new_pos_out: *mut u64,
        ) -> i32 {
            if ctx.is_null() || file.is_null() {
                return EBADF;
            }
            // SAFETY: `ctx` points to live `C`.
            let ops = unsafe { &*ctx.cast::<C>() };
            // SAFETY: `file` is live.
            let f = unsafe { FileRef::from_raw(file) };
            let p = f.get_private();
            if p.is_null() {
                return EBADF;
            }
            // SAFETY: `p` points to live `C::FileState`.
            let st = unsafe { &*p.cast::<C::FileState>() };
            match ops.llseek(&f, st, offset, whence) {
                Ok(pos) => {
                    if !new_pos_out.is_null() {
                        // SAFETY: `new_pos_out` is writable per caller contract.
                        unsafe { *new_pos_out = pos };
                    }
                    0
                }
                Err(e) => e,
            }
        }

        /// # Safety
        /// Invoked by kernel chardev VFS with live `ctx`, `file`, and writable `ret_out`.
        unsafe extern "C" fn tramp_ioctl<C: CharDevOps>(
            ctx: *mut c_void,
            file: *const HkFile,
            cmd: u32,
            arg: u64,
            ret_out: *mut i64,
        ) -> i32 {
            if ctx.is_null() || file.is_null() {
                return EBADF;
            }
            // SAFETY: `ctx` points to live `C`.
            let ops = unsafe { &*ctx.cast::<C>() };
            // SAFETY: `file` is live.
            let f = unsafe { FileRef::from_raw(file) };
            let p = f.get_private();
            if p.is_null() {
                return EBADF;
            }
            // SAFETY: `p` points to live `C::FileState`.
            let st = unsafe { &*p.cast::<C::FileState>() };
            match ops.ioctl(&f, st, cmd, arg) {
                Ok(v) => {
                    if !ret_out.is_null() {
                        // SAFETY: `ret_out` is writable per caller contract.
                        unsafe { *ret_out = v };
                    }
                    0
                }
                Err(e) => e,
            }
        }

        /// # Safety
        /// Invoked by kernel chardev VFS with live `ctx`, `file`, and optional `pt`.
        unsafe extern "C" fn tramp_poll<C: CharDevOps>(
            ctx: *mut c_void,
            file: *const HkFile,
            pt: *mut HkPollTable,
        ) -> u16 {
            if ctx.is_null() || file.is_null() {
                return POLLERR | POLLHUP;
            }
            // SAFETY: `ctx` points to live `C`.
            let ops = unsafe { &*ctx.cast::<C>() };
            // SAFETY: `file` is live.
            let f = unsafe { FileRef::from_raw(file) };
            let p = f.get_private();
            if p.is_null() {
                return POLLERR | POLLHUP;
            }
            // SAFETY: `p` points to live `C::FileState`.
            let st = unsafe { &*p.cast::<C::FileState>() };
            // SAFETY: `pt` is null or live for this callback.
            let mut table = unsafe { PollTableRef::from_raw(pt) };
            ops.poll(&f, st, &mut table)
        }

        /// # Safety
        /// Invoked once when `ModCharDev` drops; `ctx` came from `Box::into_raw(C)`.
        unsafe extern "C" fn tramp_drop_ctx<C: CharDevOps>(ctx: *mut c_void) {
            if !ctx.is_null() {
                // SAFETY: matches `Box::into_raw` below.
                unsafe { drop(Box::from_raw(ctx.cast::<C>())) };
            }
        }

        let boxed = try_box(ops)?;
        let raw_ops = HkCharDevOps {
            ctx: Box::into_raw(boxed).cast::<c_void>(),
            open: Some(tramp_open::<C>),
            release: Some(tramp_release::<C>),
            read: Some(tramp_read::<C>),
            write: Some(tramp_write::<C>),
            llseek: Some(tramp_llseek::<C>),
            ioctl: Some(tramp_ioctl::<C>),
            poll: Some(tramp_poll::<C>),
            drop_ctx: Some(tramp_drop_ctx::<C>),
            can_poll: C::CAN_POLL,
            positional: C::POSITIONAL,
            _pad: [0; 6],
        };
        let owner_ptr = owner.map_or(core::ptr::null(), ModuleOwner::as_ptr);
        // SAFETY: `raw_ops` callbacks match `C`; `hk_register_chardev` invokes `drop_ctx` on error.
        let rc = unsafe {
            hk_register_chardev(
                major,
                minor,
                name.as_ptr(),
                name.len(),
                owner_ptr,
                &raw const raw_ops,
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
        // SAFETY: `(self.major, self.minor)` was registered by `register`.
        unsafe { hk_unregister_chardev(self.major, self.minor) };
    }
}
