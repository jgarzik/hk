//! Generic `File` and `iov_iter` exports for loadable `.ko` modules
//! (`fs/file.rs`, `fs/iov_iter.rs`).

use crate::export_symbol;
use crate::fs::File;
use crate::fs::file::generic_llseek;
use crate::fs::iov_iter::{IovDest, IovSource};
use crate::module::out_bytes;
use crate::util::error::KernelError;

use super::super::drv_abi::*;
use super::super::fs_abi::HkFile;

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
