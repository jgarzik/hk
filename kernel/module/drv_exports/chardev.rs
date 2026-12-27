//! Character device (`fs/chardev.rs`) exports for loadable `.ko` modules.

use alloc::sync::Arc;
use core::any::Any;
use core::ffi::c_void;
use core::sync::atomic::{AtomicPtr, Ordering};

use crate::export_symbol;
use crate::fs::File;
use crate::fs::chardev::{self, CharDevice, DevId};
use crate::fs::file::{FileOps, RwFlags, generic_llseek};
use crate::fs::iov_iter::{IovDest, IovSource};
use crate::io::poll::PollTable;
use crate::module::{Module, out_bytes};
use crate::sync::RwSem;
use crate::util::error::KernelError;
use crate::util::kalloc::try_arc;

use super::super::drv_abi::*;
use super::super::fs_abi::HkFile;
use super::{DropCtx, errno_to_err, owner_upgrade, str_from_raw};

// Character devices (`fs/chardev.rs`)

struct ModCharDev {
    ops: HkCharDevOps,
    /// Placed last so `ops.drop_ctx` runs before `Arc<Module>` drops (keeping `.ko` mapped
    /// even if a concurrent `open()` holds the last `Arc<ModCharDev>` past `delete_module`).
    owner: Option<Arc<Module>>,
}

// SAFETY: module warrants character device context is Send + Sync.
unsafe impl Send for ModCharDev {}
// SAFETY: module warrants character device context is Send + Sync.
unsafe impl Sync for ModCharDev {}

impl Drop for ModCharDev {
    fn drop(&mut self) {
        if let Some(f) = self.ops.drop_ctx {
            // SAFETY: module drop callback matches `ops.ctx`.
            unsafe { f(self.ops.ctx) };
        }
    }
}

/// Per-open state stored in `File.private` for every `ModCharDev` open so
/// `read`/`write`/`ioctl`/`poll`/`release` keep working even after hot-unplug
/// (`unregister_chardev`) while `File.mod_ref` keeps the owning `.ko` pinned.
struct ModCharFile {
    cdev: Arc<ModCharDev>,
    priv_ptr: AtomicPtr<c_void>,
}

struct ModCharFileOps;

static MOD_CHAR_FILE_OPS: ModCharFileOps = ModCharFileOps;

impl FileOps for ModCharFileOps {
    fn as_any(&self) -> &dyn Any {
        self
    }

    fn open(&self, file: &File) -> Result<(), KernelError> {
        // Bound directly by `ModCharDev::prepare_file` from the exact
        // `CharDevice` whose module `open.rs` pinned into `file.mod_ref`
        // (no second `MOD_CHARDEVS` lookup that could race `(major, minor)` reuse).
        let state = file
            .private_arc::<ModCharFile>()
            .ok_or(KernelError::NoDeviceOrAddress)?;
        if let Some(open_fn) = state.cdev.ops.open {
            // SAFETY: `file` is valid for the duration of `open_fn`.
            let rc = unsafe {
                open_fn(
                    state.cdev.ops.ctx,
                    core::ptr::from_ref(file).cast::<HkFile>(),
                )
            };
            if rc != 0 {
                return Err(errno_to_err(rc));
            }
        }
        Ok(())
    }

    fn release(&self, file: &File) -> Result<(), KernelError> {
        if let Some(st) = file.private_arc::<ModCharFile>()
            && let Some(rel_fn) = st.cdev.ops.release
        {
            // SAFETY: `file` and `st.cdev` are live; `File.mod_ref` drops after `release`.
            unsafe { rel_fn(st.cdev.ops.ctx, core::ptr::from_ref(file).cast::<HkFile>()) };
        }
        Ok(())
    }

    fn read_iter(
        &self,
        file: &File,
        to: &mut IovDest<'_>,
        at: Option<u64>,
        flags: RwFlags,
    ) -> Result<usize, KernelError> {
        let st = file
            .private_ref::<ModCharFile>()
            .ok_or(KernelError::BadFd)?;
        if (at.is_some() && !st.cdev.ops.positional) || flags.nowait() {
            return Err(KernelError::OperationNotSupported);
        }
        let Some(read_fn) = st.cdev.ops.read else {
            return Err(KernelError::OperationNotSupported);
        };
        let mut n = 0usize;
        // SAFETY: `file`, `to`, and `n` are valid for the duration of `read_fn`.
        let rc = unsafe {
            read_fn(
                st.cdev.ops.ctx,
                core::ptr::from_ref(file).cast::<HkFile>(),
                core::ptr::from_mut(to).cast::<HkIovDest>(),
                at.is_some(),
                at.unwrap_or(0),
                &raw mut n,
            )
        };
        if rc == 0 {
            Ok(n)
        } else {
            Err(errno_to_err(rc))
        }
    }

    fn write_iter(
        &self,
        file: &File,
        from: &mut IovSource<'_>,
        at: Option<u64>,
        flags: RwFlags,
    ) -> Result<usize, KernelError> {
        let st = file
            .private_ref::<ModCharFile>()
            .ok_or(KernelError::BadFd)?;
        if (at.is_some() && !st.cdev.ops.positional) || flags.nowait() {
            return Err(KernelError::OperationNotSupported);
        }
        let Some(write_fn) = st.cdev.ops.write else {
            return Err(KernelError::OperationNotSupported);
        };
        let mut n = 0usize;
        // SAFETY: `file`, `from`, and `n` are valid for the duration of `write_fn`.
        let rc = unsafe {
            write_fn(
                st.cdev.ops.ctx,
                core::ptr::from_ref(file).cast::<HkFile>(),
                core::ptr::from_mut(from).cast::<HkIovSource>(),
                at.is_some(),
                at.unwrap_or(0),
                &raw mut n,
            )
        };
        if rc == 0 {
            Ok(n)
        } else {
            Err(errno_to_err(rc))
        }
    }

    /// With the module's llseek, once `open` has bound the device
    fn seekable(&self, file: &File) -> bool {
        file.private_ref::<ModCharFile>()
            .is_some_and(|st| st.cdev.ops.llseek.is_some())
    }

    fn positional(&self, file: &File) -> bool {
        file.private_ref::<ModCharFile>()
            .is_some_and(|st| st.cdev.ops.positional)
    }

    fn llseek(&self, file: &File, offset: i64, whence: i32) -> Result<u64, KernelError> {
        let st = file
            .private_ref::<ModCharFile>()
            .ok_or(KernelError::BadFd)?;
        let Some(llseek_fn) = st.cdev.ops.llseek else {
            return Err(KernelError::OperationNotSupported);
        };
        let mut new_pos = 0u64;
        // SAFETY: `file` and `new_pos` are valid for the duration of `llseek_fn`.
        let rc = unsafe {
            llseek_fn(
                st.cdev.ops.ctx,
                core::ptr::from_ref(file).cast::<HkFile>(),
                offset,
                whence,
                &raw mut new_pos,
            )
        };
        if rc == 0 {
            Ok(new_pos)
        } else {
            Err(errno_to_err(rc))
        }
    }

    fn ioctl(&self, file: &File, cmd: crate::fs::IoctlCmd, arg: u64) -> Result<i64, KernelError> {
        let st = file
            .private_ref::<ModCharFile>()
            .ok_or(KernelError::BadFd)?;
        let Some(ioctl_fn) = st.cdev.ops.ioctl else {
            return Err(KernelError::NotTty);
        };
        let mut ret = 0i64;
        // SAFETY: `file` and `ret` are valid for the duration of `ioctl_fn`.
        let rc = unsafe {
            ioctl_fn(
                st.cdev.ops.ctx,
                core::ptr::from_ref(file).cast::<HkFile>(),
                cmd.raw(),
                arg,
                &raw mut ret,
            )
        };
        if rc == 0 {
            Ok(ret)
        } else {
            Err(errno_to_err(rc))
        }
    }

    fn poll<'f>(&self, file: &'f File, pt: Option<&mut PollTable<'f>>) -> u16 {
        let Some(st) = file.private_ref::<ModCharFile>() else {
            return crate::io::poll::POLLERR | crate::io::poll::POLLHUP;
        };
        let Some(poll_fn) = st.cdev.ops.poll else {
            return crate::io::poll::POLLIN
                | crate::io::poll::POLLRDNORM
                | crate::io::poll::POLLOUT
                | crate::io::poll::POLLWRNORM;
        };
        let pt_ptr = match pt {
            Some(t) => core::ptr::from_mut(t).cast::<HkPollTable>(),
            None => core::ptr::null_mut(),
        };
        // SAFETY: `file` and optional `pt_ptr` are valid for the duration of `poll_fn`.
        unsafe {
            poll_fn(
                st.cdev.ops.ctx,
                core::ptr::from_ref(file).cast::<HkFile>(),
                pt_ptr,
            )
        }
    }

    fn f_mode(&self, file: &File) -> crate::fs::FMode {
        if file
            .private_ref::<ModCharFile>()
            .is_some_and(|st| st.cdev.ops.can_poll)
        {
            crate::fs::FMode::CAN_POLL
        } else {
            crate::fs::FMode::empty()
        }
    }
}

/// Typed lookup of active module character devices (sleeping `RwSem`, never
/// nested inside `CHARDEV_REGISTRY`; taken in `open`, `register`, `unregister`).
static MOD_CHARDEVS: RwSem<alloc::collections::BTreeMap<DevId, Arc<ModCharDev>>> =
    RwSem::new(alloc::collections::BTreeMap::new());

impl CharDevice for ModCharDev {
    fn fops(&self) -> Option<&'static dyn FileOps> {
        Some(&MOD_CHAR_FILE_OPS)
    }

    fn can_poll(&self) -> bool {
        self.ops.can_poll
    }

    fn positional(&self) -> bool {
        self.ops.positional
    }

    fn owner(&self) -> Option<Arc<Module>> {
        self.owner.clone()
    }

    fn prepare_file(self: Arc<Self>, file: &File) -> Result<(), KernelError> {
        let state = try_arc(ModCharFile {
            cdev: self,
            priv_ptr: AtomicPtr::new(core::ptr::null_mut()),
        })?;
        file.private.call_once(|| state);
        Ok(())
    }

    fn read(&self, _file: &File, _to: &mut IovDest<'_>) -> Result<usize, KernelError> {
        Err(KernelError::OperationNotSupported)
    }

    fn write(&self, _file: &File, _from: &mut IovSource<'_>) -> Result<usize, KernelError> {
        Err(KernelError::OperationNotSupported)
    }
}

/// Register a dynamic module character device at `(major, minor)`.
///
/// # Safety
/// `name[..name_len]` must be valid UTF-8; `owner` must be null or valid;
/// `ops` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_register_chardev(
    major: u16,
    minor: u16,
    name: *const u8,
    name_len: usize,
    owner: *const HkModWeak,
    ops: *const HkCharDevOps,
) -> i32 {
    if ops.is_null() {
        return KernelError::InvalidArgument.to_errno_neg();
    }
    // SAFETY: caller contract.
    let ops_val = unsafe { *ops };
    let mut ctx_guard = DropCtx {
        ptr: ops_val.ctx,
        drop_fn: ops_val.drop_ctx,
    };
    // The name has no reader in the kernel; it is still checked, so a
    // module that passes a bad one fails as before
    // SAFETY: caller contract.
    if let Err(e) = unsafe { str_from_raw(name, name_len) } {
        return e.to_errno_neg();
    }
    // SAFETY: caller contract.
    let owner_arc = unsafe { owner_upgrade(owner) };
    ctx_guard.disarm();
    let cdev = match try_arc(ModCharDev {
        ops: ops_val,
        owner: owner_arc,
    }) {
        Ok(a) => a,
        Err(e) => return e.to_errno_neg(),
    };
    let Some(devt) = DevId::try_new(major, u32::from(minor)) else {
        return KernelError::InvalidArgument.to_errno_neg();
    };
    {
        let mut map = MOD_CHARDEVS.write();
        if map.contains_key(&devt) {
            return KernelError::AlreadyExists.to_errno_neg();
        }
        map.insert(devt, cdev.clone());
    }
    if let Err(e) = chardev::register_chardev(devt, cdev) {
        let removed = MOD_CHARDEVS.write().remove(&devt);
        drop(removed);
        return e.to_errno_neg();
    }
    0
}
export_symbol!(hk_register_chardev);

/// Unregister a module character device at `(major, minor)`.
#[unsafe(no_mangle)]
pub extern "C" fn hk_unregister_chardev(major: u16, minor: u16) {
    // Nothing was registered under a number that is no dev_t
    let Some(devt) = DevId::try_new(major, u32::from(minor)) else {
        return;
    };
    let removed = MOD_CHARDEVS.write().remove(&devt);
    drop(removed);
    chardev::unregister_chardev(devt);
}
export_symbol!(hk_unregister_chardev);

/// Store a module per-open private pointer on a `ModCharDev` `File`.
///
/// # Safety
/// `file` must be a valid `*const HkFile` opened on a `ModCharDev`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_file_set_private(file: *const HkFile, priv_ptr: *mut c_void) {
    if file.is_null() {
        return;
    }
    // SAFETY: caller contract.
    let f = unsafe { &*file.cast::<File>() };
    if let Some(st) = f.private_ref::<ModCharFile>() {
        st.priv_ptr.store(priv_ptr, Ordering::Release);
    }
}
export_symbol!(hk_file_set_private);

/// Retrieve the module per-open private pointer stored on a `ModCharDev` `File`.
///
/// # Safety
/// `file` must be a valid `*const HkFile` opened on a `ModCharDev`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_file_get_private(file: *const HkFile) -> *mut c_void {
    if file.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: caller contract.
    let f = unsafe { &*file.cast::<File>() };
    f.private_ref::<ModCharFile>()
        .map_or(core::ptr::null_mut(), |st| {
            st.priv_ptr.load(Ordering::Acquire)
        })
}
export_symbol!(hk_file_get_private);

/// Return `file`'s current offset (`f_pos`).
///
/// # Safety
/// `file` must be a valid `*const HkFile`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_file_pos(file: *const HkFile) -> u64 {
    if file.is_null() {
        return 0;
    }
    // SAFETY: caller contract.
    unsafe { &*file.cast::<File>() }.get_pos()
}
export_symbol!(hk_file_pos);

/// Update `file`'s current offset (`f_pos`).
///
/// # Safety
/// `file` must be a valid `*const HkFile`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_file_set_pos(file: *const HkFile, pos: u64) {
    if !file.is_null() {
        // SAFETY: caller contract.
        unsafe { &*file.cast::<File>() }.set_pos(pos);
    }
}
export_symbol!(hk_file_set_pos);

/// Return `file`'s open flags (`f_flags`).
///
/// # Safety
/// `file` must be a valid `*const HkFile`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_file_flags(file: *const HkFile) -> u32 {
    if file.is_null() {
        return 0;
    }
    // SAFETY: caller contract.
    unsafe { &*file.cast::<File>() }.get_flags()
}
export_symbol!(hk_file_flags);

/// Read `file`'s inode `rdev` (`(major, minor)`). Returns `true` if present
/// and the ABI's 16-bit minor holds it (every module device's does).
///
/// # Safety
/// `file`, `major_out`, and `minor_out` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_file_rdev(
    file: *const HkFile,
    major_out: *mut u16,
    minor_out: *mut u16,
) -> bool {
    if file.is_null() || major_out.is_null() || minor_out.is_null() {
        return false;
    }
    // SAFETY: caller contract.
    let f = unsafe { &*file.cast::<File>() };
    let Some(ino) = f.get_inode() else {
        return false;
    };
    let Ok(minor) = u16::try_from(ino.rdev.minor()) else {
        return false;
    };
    // SAFETY: caller contract.
    unsafe {
        *major_out = ino.rdev.major();
        *minor_out = minor;
    }
    true
}
export_symbol!(hk_file_rdev);

/// Standard `llseek` helper (`generic_llseek`).
///
/// # Safety
/// `file` and `new_pos_out` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_generic_llseek(
    file: *const HkFile,
    size: u64,
    offset: i64,
    whence: i32,
    new_pos_out: *mut u64,
) -> i32 {
    if file.is_null() || new_pos_out.is_null() {
        return KernelError::InvalidArgument.to_errno_neg();
    }
    // SAFETY: caller contract.
    let f = unsafe { &*file.cast::<File>() };
    match generic_llseek(f, size, offset, whence) {
        Ok(pos) => {
            // SAFETY: caller contract.
            unsafe { *new_pos_out = pos };
            0
        }
        Err(e) => e.to_errno_neg(),
    }
}
export_symbol!(hk_generic_llseek);

/// Remaining byte capacity in an `IovDest`.
///
/// # Safety
/// `dst` must be a valid `*const HkIovDest`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_iov_dest_len(dst: *const HkIovDest) -> usize {
    if dst.is_null() {
        return 0;
    }
    // SAFETY: caller contract.
    unsafe { &*dst.cast::<IovDest<'_>>() }.len()
}
export_symbol!(hk_iov_dest_len);

/// Copy `src[..len]` into `dst`, writing the copied byte count to `copied_out`.
///
/// # Safety
/// `dst`, `src[..len]`, and `copied_out` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_iov_dest_copy_to(
    dst: *mut HkIovDest,
    src: *const u8,
    len: usize,
    copied_out: *mut usize,
) -> i32 {
    if dst.is_null() || copied_out.is_null() || (len > 0 && src.is_null()) {
        return KernelError::InvalidArgument.to_errno_neg();
    }
    // SAFETY: caller contract.
    let to = unsafe { &mut *dst.cast::<IovDest<'_>>() };
    let data = if len == 0 {
        &[][..]
    } else {
        // SAFETY: caller contract.
        unsafe { core::slice::from_raw_parts(src, len) }
    };
    match to.copy_to(data) {
        Ok(n) => {
            // SAFETY: caller contract.
            unsafe { *copied_out = n };
            0
        }
        Err(e) => e.to_errno_neg(),
    }
}
export_symbol!(hk_iov_dest_copy_to);

/// Remaining unread bytes in an `IovSource`.
///
/// # Safety
/// `src` must be a valid `*const HkIovSource`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_iov_src_len(src: *const HkIovSource) -> usize {
    if src.is_null() {
        return 0;
    }
    // SAFETY: caller contract.
    unsafe { &*src.cast::<IovSource<'_>>() }.len()
}
export_symbol!(hk_iov_src_len);

/// Copy up to `len` bytes from `src` into `dst[..len]`, writing the copied count
/// to `copied_out`.
///
/// # Safety
/// `src`, `dst[..len]`, and `copied_out` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_iov_src_copy_from(
    src: *mut HkIovSource,
    dst: *mut u8,
    len: usize,
    copied_out: *mut usize,
) -> i32 {
    if src.is_null() || copied_out.is_null() || (len > 0 && dst.is_null()) {
        return KernelError::InvalidArgument.to_errno_neg();
    }
    // SAFETY: caller contract.
    let from = unsafe { &mut *src.cast::<IovSource<'_>>() };
    let out = if len == 0 {
        &mut [][..]
    } else {
        // SAFETY: writable for `len` bytes and the caller's alone (its
        // contract)
        unsafe { out_bytes(dst, len) }
    };
    match from.copy_from(out) {
        Ok(n) => {
            // SAFETY: caller contract.
            unsafe { *copied_out = n };
            0
        }
        Err(e) => e.to_errno_neg(),
    }
}
export_symbol!(hk_iov_src_copy_from);
