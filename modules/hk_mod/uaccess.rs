//! User-space memory copy and ioctl helpers for `.ko` modules.

use core::mem::{MaybeUninit, size_of};

use crate::drv_abi::{hk_copy_from_user, hk_copy_to_user};
use crate::err::{ModResult, check};

/// Marker trait for Plain-Old-Data `#[repr(C)]` types safe to copy across user/kernel.
///
/// # Safety
/// Every byte pattern must be valid for `Self`, with no padding left uninitialized
/// when written to user space.
pub unsafe trait Pod: Copy + 'static {}

// SAFETY: primitive integer types are valid for all bit patterns with no padding.
unsafe impl Pod for u8 {}
// SAFETY: primitive integer type.
unsafe impl Pod for i8 {}
// SAFETY: primitive integer type.
unsafe impl Pod for u16 {}
// SAFETY: primitive integer type.
unsafe impl Pod for i16 {}
// SAFETY: primitive integer type.
unsafe impl Pod for u32 {}
// SAFETY: primitive integer type.
unsafe impl Pod for i32 {}
// SAFETY: primitive integer type.
unsafe impl Pod for u64 {}
// SAFETY: primitive integer type.
unsafe impl Pod for i64 {}

/// Copy `dst.len()` bytes from user address `user_src` into `dst`.
pub fn copy_from_user(dst: &mut [u8], user_src: u64) -> ModResult<()> {
    if dst.is_empty() {
        return Ok(());
    }
    // SAFETY: `dst` is writable for `dst.len()` bytes.
    let rc = unsafe { hk_copy_from_user(dst.as_mut_ptr(), user_src, dst.len()) };
    check(rc)
}

/// Copy `src` to user address `user_dst`.
pub fn copy_to_user(user_dst: u64, src: &[u8]) -> ModResult<()> {
    if src.is_empty() {
        return Ok(());
    }
    // SAFETY: `src` is readable for `src.len()` bytes.
    let rc = unsafe { hk_copy_to_user(user_dst, src.as_ptr(), src.len()) };
    check(rc)
}

/// Copy a `Pod` value from user address `user_src`.
pub fn copy_val_from_user<T: Pod>(user_src: u64) -> ModResult<T> {
    let mut val = MaybeUninit::<T>::uninit();
    // SAFETY: `val` is writable for `size_of::<T>()` bytes.
    let rc = unsafe { hk_copy_from_user(val.as_mut_ptr().cast::<u8>(), user_src, size_of::<T>()) };
    check(rc)?;
    // SAFETY: `hk_copy_from_user` initialized all bytes and `T: Pod`.
    Ok(unsafe { val.assume_init() })
}

/// Copy a `Pod` value to user address `user_dst`.
pub fn copy_val_to_user<T: Pod>(user_dst: u64, val: &T) -> ModResult<()> {
    // SAFETY: `val` is readable for `size_of::<T>()` bytes and `T: Pod`.
    let rc = unsafe {
        hk_copy_to_user(
            user_dst,
            core::ptr::from_ref(val).cast::<u8>(),
            size_of::<T>(),
        )
    };
    check(rc)
}

/// Helper for `_IOR` ioctls: compute a `Pod` value and copy it to user `arg`.
pub fn ioctl_read<T: Pod>(arg: u64, f: impl FnOnce() -> ModResult<T>) -> ModResult<i64> {
    let val = f()?;
    copy_val_to_user(arg, &val)?;
    Ok(0)
}

/// Helper for `_IOW` ioctls: copy a `Pod` value from user `arg` and pass to `f`.
pub fn ioctl_write<T: Pod>(arg: u64, f: impl FnOnce(T) -> ModResult<()>) -> ModResult<i64> {
    let val: T = copy_val_from_user(arg)?;
    f(val)?;
    Ok(0)
}
