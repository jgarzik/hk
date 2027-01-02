//! User memory access primitives
//!
//! This module provides safe primitives for copying data between kernel and user space.
//! These functions ensure proper validation of user pointers before access, preventing
//! the kernel from accidentally accessing invalid or kernel memory when handling
//! user-provided pointers.
//!
//! # Security Model
//!
//! In Linux and similar kernels, user pointers must NEVER be dereferenced directly.
//! The `copy_to_user` and `copy_from_user` functions:
//! 1. Validate the user address range is within user space bounds
//! 2. Check the pointer doesn't overflow
//! 3. On x86_64, use SMAP/SMEP protection (if available) via stac/clac instructions
//!
//! # Error Handling
//!
//! Functions return the number of bytes that could NOT be copied (0 = success),
//! following the Linux kernel convention. This allows partial copies to be detected.

use crate::util::kmem::TryReserveExt;
extern crate alloc;

use crate::util::string::cstr;
use core::mem::MaybeUninit;
use core::sync::atomic::Ordering;

use crate::mm::{PAGE_SIZE, offset_in_page, page_align_down};
use crate::util::error::KernelError;
use crate::util::pod::{FromBytes, IntoBytes};

/// Linux pagefault_disable: until `pagefault_enable`, a user access that
/// faults is not resolved (no sleeping fault-in) but fails at once
/// (EFAULT through the copy's fixup). For user reads under a spinlock
/// (futex values). The depth is the current task's (Linux
/// p->pagefault_disabled), so it follows the task to whatever CPU it
/// runs on.
pub fn pagefault_disable() {
    let c = &crate::task::current::current().pagefault_disabled;
    // `pagefault_disabled` is only mutated by `current()` itself.
    crate::sync::Sole::sole_add(c, 1);
    core::sync::atomic::compiler_fence(Ordering::SeqCst);
}

pub fn pagefault_enable() {
    core::sync::atomic::compiler_fence(Ordering::SeqCst);
    let c = &crate::task::current::current().pagefault_disabled;
    debug_assert_ne!(c.load(Ordering::Relaxed), 0, "pagefault_enable underflow");
    // `pagefault_disabled` is only mutated by `current()` itself.
    crate::sync::Sole::sole_add(c, u32::MAX);
}

/// Faults on user addresses must not be resolved here
pub fn pagefault_disabled() -> bool {
    crate::task::current::current()
        .pagefault_disabled
        .load(Ordering::Relaxed)
        != 0
}

/// Linux might_fault: a user access may sleep resolving a fault, unless
/// faults are disabled
#[track_caller]
#[inline]
fn might_fault() {
    // Host tests have no current task
    if !cfg!(test) && !pagefault_disabled() {
        crate::sync::might_sleep();
    }
}

/// Error type for user memory access failures
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UaccessError {
    /// Address is not in valid user space range
    BadAddress,
    /// Address range overflows
    Overflow,
    /// Page fault during access (would block or fail)
    Fault,
    /// A string that must be text is not valid UTF-8
    /// ([`strncpy_from_user_str`])
    Encoding,
    /// No NUL within the string's maximum length
    TooLong,
    /// An exclusive store kept failing ([`cmpxchg_user_u32`] on LL/SC
    /// machines; Linux -EAGAIN): retry
    Again,
    /// Kernel allocation failed while copying a user string
    NoMem,
}

/// Result type for user access operations
pub type UaccessResult<T> = Result<T, UaccessError>;

/// Trait for architecture-specific user memory access
///
/// Architectures implement this trait to provide:
/// - User address space bounds checking (`access_ok`)
/// - SMAP/SMEP or equivalent protection toggling
pub trait UaccessArch {
    /// End of user space (exclusive; Linux TASK_SIZE_MAX)
    const TASK_SIZE: u64;

    /// Check if a user address range is valid
    ///
    /// True if the whole range [addr, addr+size) lies below TASK_SIZE
    /// (Linux `access_ok`: no lower bound; a pointer into an unmapped
    /// low page faults and the copy returns EFAULT).
    fn access_ok(addr: u64, size: usize) -> bool {
        addr.checked_add(size as u64)
            .is_some_and(|end| end <= Self::TASK_SIZE)
    }

    /// The address a user pointer refers to, without the tag the CPU
    /// ignores in it (Linux untagged_addr; arm64 TCR_EL1.TBI0). A
    /// syscall's pointer may have none: `access_ok` takes it as it is.
    fn untagged_addr(addr: u64) -> u64 {
        addr
    }

    /// Enable user memory access (for SMAP-enabled CPUs)
    ///
    /// On x86_64 with SMAP, this executes `stac` to set the AC flag.
    /// Called before accessing user memory.
    ///
    /// # Safety
    /// Must be paired with `user_access_end()`. Failing to call `user_access_end()`
    /// leaves the CPU in a state where user memory access is allowed, which
    /// defeats SMAP protection.
    unsafe fn user_access_begin();

    /// Copy `len` bytes where `src` and/or `dst` is a user address.
    ///
    /// Faults on not-yet-populated user pages are resolved by the page-fault
    /// handler; an unresolvable fault is caught via the arch exception fixup.
    /// Returns the number of bytes NOT copied (0 = success).
    ///
    /// # Safety
    /// The kernel side must be valid for `len` bytes; must be called between
    /// `user_access_begin()`/`user_access_end()`.
    unsafe fn copy_user_raw(dst: *mut u8, src: *const u8, len: usize) -> usize;

    /// Atomically store `new` in the user word at `uaddr` if it holds
    /// `old` (Linux futex_atomic_cmpxchg_inatomic). 0 with the value
    /// found in `*cur` (`old` when `new` was stored); -EFAULT on a fault
    /// the page-fault handler cannot resolve (caught via the arch
    /// exception fixup); -EAGAIN when an exclusive store kept failing
    /// (LL/SC), `*cur` untouched then.
    ///
    /// # Safety
    /// `uaddr` passed `access_ok` for 4 bytes and is 4-byte aligned;
    /// `cur` is valid for a write; must be called between
    /// `user_access_begin()`/`user_access_end()`.
    unsafe fn cmpxchg_user_raw(uaddr: *mut u32, old: u32, new: u32, cur: *mut u32) -> i32;

    /// Disable user memory access (for SMAP-enabled CPUs)
    ///
    /// On x86_64 with SMAP, this executes `clac` to clear the AC flag.
    /// Called after accessing user memory.
    ///
    /// # Safety
    /// Must be paired with a prior `user_access_begin()` call.
    unsafe fn user_access_end();
}

/// The uaccess implementation: the architecture's; host unit tests copy
/// through host memory instead
#[cfg(not(test))]
use crate::arch::Uaccess as Arch;
#[cfg(test)]
use HostUaccess as Arch;

/// Linux access_ok: [addr, addr + size) lies in user space
#[inline]
pub fn access_ok(addr: u64, size: usize) -> bool {
    Arch::access_ok(addr, size)
}

/// A pointer to the user address `addr`, for the arch's copy routines
/// (doc/UNSAFE.md rule 7: where a user address becomes a pointer); they
/// open user access and handle the fault
fn user_ptr<T>(addr: u64) -> *mut T {
    core::ptr::with_exposed_provenance_mut(addr as usize)
}

/// Copy the kernel slice `from` to user address `to`: `Ok(0)` when
/// every byte was copied, `BadAddress` for a range outside user space,
/// `Fault` if a page could not be written
#[track_caller]
pub fn copy_to_user(to: u64, from: &[u8]) -> UaccessResult<usize> {
    might_fault();
    let len = from.len();

    // Validate user address
    if !Arch::access_ok(to, len) {
        return Err(UaccessError::BadAddress);
    }
    if len == 0 {
        return Ok(0);
    }

    // Perform the copy with SMAP protection disabled
    // SAFETY: `to` passed access_ok for `len` bytes (a fault is caught
    // by the fixup and counted); `from` is a kernel slice of `len`
    // bytes; begin/end paired
    let left = unsafe {
        Arch::user_access_begin();
        let left = Arch::copy_user_raw(user_ptr::<u8>(to), from.as_ptr(), len);
        Arch::user_access_end();
        left
    };

    if left != 0 {
        return Err(UaccessError::Fault);
    }
    Ok(0)
}

/// Copy `len` bytes from user address `from` into `to`: `Ok(0)` when
/// every byte was copied, `BadAddress` for a range outside user space,
/// `Overflow` if `to` is shorter than `len`, `Fault` if a page could not
/// be read
#[track_caller]
pub fn copy_from_user(to: &mut [u8], from: u64, len: usize) -> UaccessResult<usize> {
    might_fault();
    // Validate user address
    if !Arch::access_ok(from, len) {
        return Err(UaccessError::BadAddress);
    }

    // Check destination has enough space
    if to.len() < len {
        return Err(UaccessError::Overflow);
    }
    if len == 0 {
        return Ok(0);
    }

    // Perform the copy with SMAP protection disabled
    // SAFETY: `from` passed access_ok for `len` bytes (a fault is caught
    // by the fixup and counted); `to` is a kernel slice of at least
    // `len` bytes (checked above); begin/end paired
    let left = unsafe {
        Arch::user_access_begin();
        let left = Arch::copy_user_raw(to.as_mut_ptr(), user_ptr::<u8>(from), len);
        Arch::user_access_end();
        left
    };

    if left != 0 {
        return Err(UaccessError::Fault);
    }
    Ok(0)
}

/// `copy_to_user` that reports progress (Linux raw_copy_to_user, which
/// returns the bytes not copied): the bytes copied before a fault
/// stopped it, all of `from` on success, 0 for an address outside user
/// space
#[track_caller]
pub fn copy_to_user_some(to: u64, from: &[u8]) -> usize {
    might_fault();
    if !Arch::access_ok(to, from.len()) {
        return 0;
    }
    if from.is_empty() {
        return 0;
    }
    // SAFETY: `to` passed access_ok for the length (a fault is caught by
    // the fixup and counted); `from` is a kernel slice; begin/end paired
    let left = unsafe {
        Arch::user_access_begin();
        let left = Arch::copy_user_raw(user_ptr::<u8>(to), from.as_ptr(), from.len());
        Arch::user_access_end();
        left
    };
    from.len() - left
}

/// `copy_from_user` that reports progress: the bytes copied into the
/// front of `to` before a fault stopped it (see [`copy_to_user_some`])
#[track_caller]
pub fn copy_from_user_some(to: &mut [u8], from: u64) -> usize {
    might_fault();
    if !Arch::access_ok(from, to.len()) {
        return 0;
    }
    if to.is_empty() {
        return 0;
    }
    // SAFETY: as in copy_to_user_some, the other way
    let left = unsafe {
        Arch::user_access_begin();
        let left = Arch::copy_user_raw(to.as_mut_ptr(), user_ptr::<u8>(from), to.len());
        Arch::user_access_end();
        left
    };
    to.len() - left
}

/// [`copy_from_user_some`] for a copy under a lock a fault must not nest
/// under: faults disabled for the copy, missing pages faulted in
/// between tries (as `copy_from_user_atomic`); the bytes copied
#[track_caller]
pub fn copy_from_user_atomic_some(to: &mut [u8], from: u64) -> usize {
    if to.is_empty() || !Arch::access_ok(from, to.len()) {
        return 0;
    }
    let mut done = 0;
    while done < to.len() {
        let Some(src) = from.checked_add(done as u64) else {
            break;
        };
        pagefault_disable();
        let c = copy_from_user_some(&mut to[done..], src);
        pagefault_enable();
        done += c;
        let rest = to.len() - done;
        if rest > 0 && c == 0 {
            let Some(next_src) = from.checked_add(done as u64) else {
                break;
            };
            if fault_in_readable(next_src, rest) == rest {
                break;
            }
        }
    }
    done
}

/// Linux fault_in_readable: fault in every page of [addr, addr + len)
/// for reading (one byte read per page, faults resolved as usual).
/// Returns the bytes from the first page that could not be faulted in
/// to the end (0: all present). Call with no spinlock and no mmap_lock
/// held; i_rwsem may be held (i_rwsem -> mmap_lock).
pub fn fault_in_readable(addr: u64, len: usize) -> usize {
    if len == 0 {
        return 0;
    }
    let Some(end) = addr.checked_add(len as u64) else {
        return len;
    };
    if end > Arch::TASK_SIZE {
        return len;
    }
    let mut a = addr;
    while a < end {
        if get_user::<u8>(a).is_err() {
            return (end - a) as usize;
        }
        let Some(next) = page_align_down(a).checked_add(PAGE_SIZE) else {
            break;
        };
        a = next;
    }
    0
}

/// Linux fault_in_writeable: fault in every page of [addr, addr + len)
/// for writing (a zero stored at the start of each page: the caller
/// overwrites the range). Returns the bytes from the first page that
/// could not be faulted in to the end (0: all present). Call with no
/// spinlock and no mmap_lock held.
#[cfg_attr(
    all(not(test), not(target_arch = "x86_64")),
    expect(dead_code, reason = "used by x86-64 signal frame setup")
)]
pub fn fault_in_writeable(addr: u64, len: usize) -> usize {
    if len == 0 {
        return 0;
    }
    let Some(end) = addr.checked_add(len as u64) else {
        return len;
    };
    if end > Arch::TASK_SIZE {
        return len;
    }
    let mut a = addr;
    while a < end {
        if put_user::<u8>(a, 0).is_err() {
            return (end - a) as usize;
        }
        let Some(next) = page_align_down(a).checked_add(PAGE_SIZE) else {
            break;
        };
        a = next;
    }
    0
}

/// Write a single value to user space
///
/// This is equivalent to Linux's `put_user()` macro: any alignment, as
/// on x86-64 and arm64. `BadAddress` for an address outside user space,
/// `Fault` if the page could not be written.
#[track_caller]
pub fn put_user<T: IntoBytes>(to: u64, value: T) -> UaccessResult<()> {
    might_fault();
    let size = ::core::mem::size_of::<T>();

    // Validate user address
    if !Arch::access_ok(to, size) {
        return Err(UaccessError::BadAddress);
    }

    // Perform the write with SMAP protection disabled
    let src = value.as_bytes();
    // SAFETY: `to` passed access_ok for `size` bytes (a fault is caught
    // and counted); `src` is the value's `size` initialized bytes
    let left = unsafe {
        Arch::user_access_begin();
        let left = Arch::copy_user_raw(user_ptr::<u8>(to), src.as_ptr(), size);
        Arch::user_access_end();
        left
    };

    if left != 0 {
        return Err(UaccessError::Fault);
    }
    Ok(())
}

/// Read a single value from user space
///
/// This is equivalent to Linux's `get_user()` macro: any alignment, as
/// on x86-64 and arm64. `BadAddress` for an address outside user space,
/// `Fault` if the page could not be read.
#[track_caller]
pub fn get_user<T: FromBytes>(from: u64) -> UaccessResult<T> {
    might_fault();
    let size = ::core::mem::size_of::<T>();

    // Validate user address
    if !Arch::access_ok(from, size) {
        return Err(UaccessError::BadAddress);
    }

    // Perform the read with SMAP protection disabled
    let mut value = MaybeUninit::<T>::zeroed();
    // SAFETY: `from` passed access_ok for `size` bytes (a fault is caught
    // and counted); the destination is `value`'s `size` bytes
    let left = unsafe {
        Arch::user_access_begin();
        let left = Arch::copy_user_raw(value.as_mut_ptr().cast::<u8>(), user_ptr::<u8>(from), size);
        Arch::user_access_end();
        left
    };

    if left != 0 {
        return Err(UaccessError::Fault);
    }
    // SAFETY: every byte is set (zeroed, then copied over), and any bit
    // pattern is a valid T (FromBytes)
    Ok(unsafe { value.assume_init() })
}

/// Compare and exchange a u32 in user space (Linux
/// futex_atomic_cmpxchg_inatomic, its faults resolved unless page faults
/// are disabled): the value found, `old` when `new` was stored.
/// BadAddress outside user space or not 4-byte aligned; Fault for an
/// unresolvable fault; Again when an exclusive store kept failing
#[track_caller]
pub fn cmpxchg_user_u32(uaddr: u64, old: u32, new: u32) -> UaccessResult<u32> {
    might_fault();
    if !Arch::access_ok(uaddr, 4) || !uaddr.is_multiple_of(4) {
        return Err(UaccessError::BadAddress);
    }
    let mut cur = 0u32;
    // SAFETY: `uaddr` passed access_ok for 4 bytes and is aligned (a
    // fault is caught by the fixup); `cur` is a local; begin/end paired
    let r = unsafe {
        Arch::user_access_begin();
        let r = Arch::cmpxchg_user_raw(user_ptr::<u32>(uaddr), old, new, &raw mut cur);
        Arch::user_access_end();
        r
    };
    match r {
        0 => Ok(cur),
        r if r == KernelError::WouldBlock.to_errno_neg() => Err(UaccessError::Again),
        _ => Err(UaccessError::Fault),
    }
}

/// Copy a plain-data value from user space; for user structs such as
/// `struct timespec[2]`
pub fn copy_val_from_user<T: FromBytes>(from: u64) -> UaccessResult<T> {
    let mut value = MaybeUninit::<T>::zeroed();
    let size = ::core::mem::size_of::<T>();
    // SAFETY: `value`'s own bytes, all initialized (zeroed)
    let bytes = unsafe { ::core::slice::from_raw_parts_mut(value.as_mut_ptr().cast::<u8>(), size) };
    copy_from_user(bytes, from, size)?;
    // SAFETY: any bit pattern is a valid T (FromBytes)
    Ok(unsafe { value.assume_init() })
}

/// Read a NUL-terminated string from user space: its bytes without the
/// terminator. At most `max_len` bytes are read, the terminator
/// included: `TooLong` if none is found in them; `BadAddress` or `Fault`
/// for an invalid or unmapped address.
#[track_caller]
pub fn strncpy_from_user(from: u64, max_len: usize) -> UaccessResult<alloc::vec::Vec<u8>> {
    might_fault();
    // Names are bytes (Linux getname): any but NUL
    strndup_user_bytes(from, max_len)
}

/// As [`strncpy_from_user`], for strings that are text by definition (key
/// types, filesystem type names): not valid UTF-8 is
/// `UaccessError::Encoding`
#[track_caller]
pub fn strncpy_from_user_str(from: u64, max_len: usize) -> UaccessResult<alloc::string::String> {
    let bytes = strncpy_from_user(from, max_len)?;
    alloc::string::String::from_utf8(bytes).map_err(|_| UaccessError::Encoding)
}

/// Copy a NUL-terminated byte string from user space (Linux
/// `strndup_user` without the UTF-8 assumption of
/// [`strncpy_from_user_str`]): its bytes without the terminator.
///
/// Copies in chunks that never cross a page boundary, so a string that
/// ends just before an unmapped page is read without faulting.
/// `BadAddress` or `Fault` for an invalid or unmapped address, `TooLong`
/// if no NUL is found within `max_len` bytes.
pub fn strndup_user_bytes(from: u64, max_len: usize) -> UaccessResult<alloc::vec::Vec<u8>> {
    let mut out = alloc::vec::Vec::new();
    let mut ptr = from;
    let mut chunk = [0u8; 256];
    while out.len() < max_len {
        let to_page_end = PAGE_SIZE as usize - offset_in_page(ptr);
        let n = chunk.len().min(to_page_end).min(max_len - out.len());
        copy_from_user(&mut chunk[..n], ptr, n)?;
        if let Some(s) = cstr(&chunk[..n]) {
            out.ktry_reserve(s.len()).map_err(|_| UaccessError::NoMem)?;
            out.extend_from_slice(s);
            return Ok(out);
        }
        out.ktry_reserve(n).map_err(|_| UaccessError::NoMem)?;
        out.extend_from_slice(&chunk[..n]);
        ptr = ptr.checked_add(n as u64).ok_or(UaccessError::Overflow)?;
    }
    Err(UaccessError::TooLong)
}

impl From<UaccessError> for crate::util::error::KernelError {
    /// The errno a syscall returns for a failed user access: EFAULT for
    /// a bad or unmapped address, EAGAIN for a contended exclusive
    /// store, EINVAL for text that is not UTF-8, ENAMETOOLONG for a
    /// string without a NUL in its limit (callers with another limit
    /// errno map `TooLong` themselves), ENOMEM if string allocation fails
    fn from(e: UaccessError) -> Self {
        use crate::util::error::KernelError as E;
        match e {
            UaccessError::BadAddress | UaccessError::Overflow | UaccessError::Fault => {
                E::BadAddress
            }
            UaccessError::Again => E::WouldBlock,
            UaccessError::Encoding => E::InvalidArgument,
            UaccessError::TooLong => E::NameTooLong,
            UaccessError::NoMem => E::OutOfMemory,
        }
    }
}

/// A user-space address of a `T` (Linux `T __user *`): never
/// dereferenced, only copied through with the uaccess functions, so a
/// user address cannot be mistaken for a kernel one
#[repr(transparent)]
pub struct UserPtr<T> {
    addr: u64,
    _t: core::marker::PhantomData<fn() -> T>,
}

impl<T> Clone for UserPtr<T> {
    fn clone(&self) -> Self {
        *self
    }
}
impl<T> Copy for UserPtr<T> {}

impl<T> core::fmt::Debug for UserPtr<T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "UserPtr({:#x})", self.addr)
    }
}

impl<T> UserPtr<T> {
    /// The user address `addr` (a syscall argument)
    pub const fn new(addr: u64) -> Self {
        Self {
            addr,
            _t: core::marker::PhantomData,
        }
    }

    pub const fn addr(self) -> u64 {
        self.addr
    }

    pub const fn is_null(self) -> bool {
        self.addr == 0
    }

    /// The `n`th `T` after this one; None on overflow
    pub fn offset(self, n: usize) -> Option<Self> {
        let off = n.checked_mul(core::mem::size_of::<T>())?;
        Some(Self::new(self.addr.checked_add(off as u64)?))
    }

    /// The same address as a `U`
    pub const fn cast<U>(self) -> UserPtr<U> {
        UserPtr::new(self.addr)
    }

    /// Pointer immediately past this `T` header, for UAPI structs with a
    /// trailing flexible array of `U` (e.g. `ethtool_gstrings`, `ethtool_stats`)
    pub fn tail<U>(self) -> UaccessResult<UserPtr<U>> {
        self.offset(1)
            .map(UserPtr::cast)
            .ok_or(UaccessError::Overflow)
    }
}

impl<T: FromBytes> UserPtr<T> {
    /// The `T` at this address, read once
    #[track_caller]
    pub fn read(self) -> UaccessResult<T> {
        get_user::<T>(self.addr)
    }
}

impl<T: IntoBytes> UserPtr<T> {
    /// Store `v` at this address
    #[track_caller]
    pub fn write(self, v: &T) -> UaccessResult<()> {
        copy_to_user(self.addr, v.as_bytes()).map(|_| ())
    }

    /// Store a contiguous slice of `T` starting at this address
    #[track_caller]
    pub fn write_slice(self, slice: &[T]) -> UaccessResult<()> {
        if slice.is_empty() {
            return Ok(());
        }
        copy_to_user(self.addr, crate::util::pod::slice_bytes(slice)).map(|_| ())
    }
}

/// Typed `_IOR`-style ioctl helper: computes `T` and copies it to user space
#[track_caller]
#[inline]
pub fn ioctl_read<T: IntoBytes>(
    arg: u64,
    f: impl FnOnce() -> Result<T, KernelError>,
) -> Result<i64, KernelError> {
    let val = f()?;
    UserPtr::<T>::new(arg).write(&val)?;
    Ok(0)
}

/// Typed `_IOW`-style ioctl helper: copies `T` from user space and invokes `f`
#[track_caller]
#[inline]
pub fn ioctl_write<T: FromBytes>(
    arg: u64,
    f: impl FnOnce(T) -> Result<(), KernelError>,
) -> Result<i64, KernelError> {
    let val = UserPtr::<T>::new(arg).read()?;
    f(val)?;
    Ok(0)
}

/// Typed `_IOWR`-style ioctl helper: copies `T` in, mutates it, and writes back
#[track_caller]
#[inline]
pub fn ioctl_rw<T: FromBytes + IntoBytes>(
    arg: u64,
    f: impl FnOnce(&mut T) -> Result<(), KernelError>,
) -> Result<i64, KernelError> {
    let ptr = UserPtr::<T>::new(arg);
    let mut val = ptr.read()?;
    f(&mut val)?;
    ptr.write(&val)?;
    Ok(0)
}

/// A user buffer of `len` bytes at `addr` (Rust-for-Linux `UserSlice`):
/// read it through one [`UserSliceReader`] or write it through one
/// [`UserSliceWriter`], each moving forward only, so no byte is fetched
/// twice (no double fetch to race against)
pub struct UserSlice {
    addr: u64,
    len: usize,
}

impl UserSlice {
    pub const fn new(addr: u64, len: usize) -> Self {
        Self { addr, len }
    }

    /// Read the buffer front to back
    pub fn reader(self) -> UserSliceReader {
        UserSliceReader::new(self.addr, self.len)
    }

    /// Write the buffer front to back
    pub fn writer(self) -> UserSliceWriter {
        UserSliceWriter::new(self.addr, self.len)
    }
}

/// The reading half of a [`UserSlice`]
pub struct UserSliceReader {
    addr: u64,
    len: usize,
}

impl UserSliceReader {
    pub const fn new(addr: u64, len: usize) -> Self {
        Self { addr, len }
    }

    /// Bytes not read yet
    pub const fn len(&self) -> usize {
        self.len
    }

    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Fill `out` from the buffer and move past it; Overflow if fewer
    /// bytes are left (nothing consumed then)
    #[track_caller]
    pub fn read_slice(&mut self, out: &mut [u8]) -> UaccessResult<()> {
        if out.len() > self.len {
            return Err(UaccessError::Overflow);
        }
        copy_from_user(out, self.addr, out.len())?;
        self.skip(out.len())
    }

    /// The next `T` in the buffer
    #[track_caller]
    pub fn read<T: FromBytes>(&mut self) -> UaccessResult<T> {
        let mut v = T::zeroed();
        // SAFETY: `v`'s own bytes; any bytes written leave a valid T
        // (FromBytes), and `v` is initialized (zeroed)
        let b = unsafe {
            core::slice::from_raw_parts_mut(
                core::ptr::from_mut(&mut v).cast::<u8>(),
                core::mem::size_of::<T>(),
            )
        };
        self.read_slice(b)?;
        Ok(v)
    }

    /// Move past `n` bytes unread
    pub fn skip(&mut self, n: usize) -> UaccessResult<()> {
        if n > self.len {
            return Err(UaccessError::Overflow);
        }
        self.addr = self
            .addr
            .checked_add(n as u64)
            .ok_or(UaccessError::Overflow)?;
        self.len -= n;
        Ok(())
    }
}

/// The writing half of a [`UserSlice`]
pub struct UserSliceWriter {
    addr: u64,
    len: usize,
}

impl UserSliceWriter {
    pub const fn new(addr: u64, len: usize) -> Self {
        Self { addr, len }
    }

    /// Append `data`; Overflow if it does not fit (nothing written then)
    #[track_caller]
    pub fn write_slice(&mut self, data: &[u8]) -> UaccessResult<()> {
        if data.len() > self.len {
            return Err(UaccessError::Overflow);
        }
        copy_to_user(self.addr, data)?;
        self.addr += data.len() as u64;
        self.len -= data.len();
        Ok(())
    }

    /// Append `v`'s bytes (no padding: `IntoBytes`)
    #[track_caller]
    pub fn write<T: IntoBytes>(&mut self, v: &T) -> UaccessResult<()> {
        self.write_slice(v.as_bytes())
    }
}

/// Linux copy_struct_from_user: a size-versioned struct (clone_args,
/// open_how, sched_attr) of `usize` bytes at `src` into `dst`. A shorter
/// user struct leaves `dst`'s tail zero (older ABI); a longer one must
/// be zero past `dst`'s size (newer ABI fields this kernel does not
/// know), else `E2BIG` (`Err(None)`). A failed access is `Err(Some(e))`.
pub fn copy_struct_from_user<T: FromBytes + IntoBytes>(
    src: u64,
    usize: usize,
) -> Result<T, Option<UaccessError>> {
    if !Arch::access_ok(src, usize) {
        return Err(Some(UaccessError::BadAddress));
    }
    let ksize = core::mem::size_of::<T>();
    let mut r = UserSliceReader::new(src, usize);
    let mut v = T::zeroed();
    // SAFETY: `v`'s own initialized bytes; any bytes leave a valid T
    let b =
        unsafe { core::slice::from_raw_parts_mut(core::ptr::from_mut(&mut v).cast::<u8>(), ksize) };
    let n = ksize.min(usize);
    r.read_slice(&mut b[..n]).map_err(Some)?;
    // The rest of a longer user struct must be zero (Linux
    // check_zeroed_user). Yield periodically so a huge IORING_OP_OPENAT2
    // trailing-zero buffer cannot soft-lockup a non-preemptive CPU.
    let mut chunk = [0u8; 256];
    let mut checked = 0usize;
    while !r.is_empty() {
        let n = r.len().min(chunk.len());
        r.read_slice(&mut chunk[..n]).map_err(Some)?;
        if chunk[..n].iter().any(|&b| b != 0) {
            return Err(None);
        }
        checked += n;
        if !cfg!(test) && checked & 0x3fff == 0 && !pagefault_disabled() {
            crate::task::sched::cond_resched();
        }
    }
    Ok(v)
}

/// A uaccess "architecture" over the host's own memory, for host unit
/// tests of code that copies from and to user space. User space is the
/// [`UserMem`] buffers the current thread holds: an address outside them
/// fails `access_ok` (EFAULT), as an address outside user space does on
/// the machine.
#[cfg(test)]
struct HostUaccess;

#[cfg(test)]
std::thread_local! {
    /// The [start, end) of each live [`UserMem`] this thread created
    static USER_WINDOWS: core::cell::RefCell<alloc::vec::Vec<(u64, u64)>> =
        const { core::cell::RefCell::new(alloc::vec::Vec::new()) };
}

#[cfg(test)]
impl UaccessArch for HostUaccess {
    const TASK_SIZE: u64 = u64::MAX;

    /// [addr, addr + size) lies inside one of this thread's [`UserMem`]s
    fn access_ok(addr: u64, size: usize) -> bool {
        let Some(end) = addr.checked_add(size as u64) else {
            return false;
        };
        USER_WINDOWS.with_borrow(|w| w.iter().any(|&(s, e)| s <= addr && end <= e))
    }

    unsafe fn user_access_begin() {}

    unsafe fn copy_user_raw(dst: *mut u8, src: *const u8, len: usize) -> usize {
        // SAFETY: the caller passed the user side through access_ok, so
        // it lies inside a UserMem allocation of this thread, live
        // (deregistered before it is freed) and reached by no reference
        // (UserMem hands out copies only); the kernel side is valid for
        // `len` bytes (the caller); `copy` allows overlap
        unsafe { core::ptr::copy(src, dst, len) };
        0
    }

    unsafe fn cmpxchg_user_raw(uaddr: *mut u32, old: u32, new: u32, cur: *mut u32) -> i32 {
        // SAFETY: `uaddr` passed access_ok for 4 bytes (inside a live
        // UserMem allocation of this thread, as in copy_user_raw) and is
        // aligned (the caller checked)
        let a = unsafe { core::sync::atomic::AtomicU32::from_ptr(uaddr) };
        let v = match a.compare_exchange(old, new, Ordering::SeqCst, Ordering::SeqCst) {
            Ok(v) | Err(v) => v,
        };
        // SAFETY: `cur` is valid for a write (the caller)
        unsafe { cur.write(v) };
        0
    }

    unsafe fn user_access_end() {}
}

/// "User memory" for a host unit test: a zeroed, 16-byte aligned heap
/// buffer that is user space (passes `access_ok`) on the creating thread
/// while it lives. It is read and written only by copy, so the uaccess
/// copies into it never alias a reference.
///
/// # Invariants
/// `ptr` is an allocation of `layout`, owned, registered in this
/// thread's `USER_WINDOWS` until drop. `!Send` (raw pointer): dropped on
/// the thread whose window it removes.
#[cfg(test)]
pub struct UserMem {
    ptr: *mut u8,
    layout: core::alloc::Layout,
}

#[cfg(test)]
impl UserMem {
    /// `len` zero bytes
    pub fn zeroed(len: usize) -> Self {
        let layout = core::alloc::Layout::from_size_align(len.max(1), 16).unwrap();
        // SAFETY: `layout` has a nonzero size
        let ptr = unsafe { std::alloc::alloc_zeroed(layout) };
        assert!(!ptr.is_null());
        let start = ptr.expose_provenance() as u64;
        // INVARIANT: registered until drop
        USER_WINDOWS.with_borrow_mut(|w| w.push((start, start + len as u64)));
        Self { ptr, layout }
    }

    /// `data` followed by `pad` zero bytes (room for the chunked string
    /// readers, which read ahead up to their limit)
    pub fn with(data: &[u8], pad: usize) -> Self {
        let m = Self::zeroed(data.len() + pad);
        m.write(0, data);
        m
    }

    /// The user address of the first byte
    pub fn addr(&self) -> u64 {
        self.ptr.addr() as u64
    }

    /// The user address `off` bytes in
    pub fn at(&self, off: usize) -> u64 {
        self.addr() + off as u64
    }

    /// A copy of `len` bytes from offset `off`
    pub fn read(&self, off: usize, len: usize) -> alloc::vec::Vec<u8> {
        assert!(
            off.checked_add(len)
                .is_some_and(|e| e <= self.layout.size())
        );
        let mut v = alloc::vec![0u8; len];
        // SAFETY: in bounds (asserted) of the owned allocation (type
        // invariant); `v` is a separate buffer
        unsafe { core::ptr::copy_nonoverlapping(self.ptr.add(off), v.as_mut_ptr(), len) };
        v
    }

    /// The `T` at offset `off`
    pub fn get<T: FromBytes>(&self, off: usize) -> T {
        let b = self.read(off, core::mem::size_of::<T>());
        // SAFETY: `b` holds size_of::<T>() bytes; any bit pattern is a
        // valid T (FromBytes); unaligned read
        unsafe { b.as_ptr().cast::<T>().read_unaligned() }
    }

    /// Copy `data` in at offset `off`
    pub fn write(&self, off: usize, data: &[u8]) {
        assert!(
            off.checked_add(data.len())
                .is_some_and(|e| e <= self.layout.size())
        );
        // SAFETY: in bounds (asserted) of the owned allocation (type
        // invariant), which no reference reaches; `data` is elsewhere
        unsafe { core::ptr::copy_nonoverlapping(data.as_ptr(), self.ptr.add(off), data.len()) };
    }
}

#[cfg(test)]
impl Drop for UserMem {
    fn drop(&mut self) {
        let start = self.addr();
        USER_WINDOWS.with_borrow_mut(|w| {
            let i = w.iter().position(|&(s, _)| s == start).unwrap();
            w.swap_remove(i);
        });
        // SAFETY: allocated with `layout` (type invariant), no longer
        // user space, freed once
        unsafe { std::alloc::dealloc(self.ptr, self.layout) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reader_moves_forward_once() {
        let m = UserMem::zeroed(12);
        m.write(0, [1u32, 2, 3].as_bytes());
        let mut r = UserSliceReader::new(m.addr(), 12);
        assert_eq!(r.read::<u32>(), Ok(1));
        assert_eq!(r.read::<u64>(), Ok(2 | (3 << 32)));
        assert!(r.is_empty());
        assert_eq!(r.read::<u8>(), Err(UaccessError::Overflow));
    }

    #[test]
    fn writer_bounds() {
        let m = UserMem::zeroed(6);
        let mut w = UserSliceWriter::new(m.addr(), 6);
        w.write(&0x0403_0201u32).unwrap();
        assert_eq!(w.write(&0u32), Err(UaccessError::Overflow));
        w.write_slice(&[5, 6]).unwrap();
        assert_eq!(m.read(0, 6), [1, 2, 3, 4, 5, 6]);
    }

    #[test]
    fn struct_versions() {
        // Shorter user struct: the tail stays zero
        let m = UserMem::with([7u32].as_bytes(), 0);
        let v = copy_struct_from_user::<[u32; 2]>(m.addr(), 4);
        assert_eq!(v, Ok([7, 0]));
        // Longer with a zero tail: accepted
        let m = UserMem::with([7u32, 8, 0].as_bytes(), 0);
        let v = copy_struct_from_user::<[u32; 2]>(m.addr(), 12);
        assert_eq!(v, Ok([7, 8]));
        // Longer with a nonzero tail: E2BIG
        let m = UserMem::with([7u32, 8, 9].as_bytes(), 0);
        let v = copy_struct_from_user::<[u32; 2]>(m.addr(), 12);
        assert_eq!(v, Err(None));
    }

    #[test]
    fn strings_and_cmpxchg() {
        let s = UserMem::with(b"hello\0world", 64);
        assert_eq!(strndup_user_bytes(s.addr(), 64).unwrap(), b"hello");
        assert_eq!(strndup_user_bytes(s.addr(), 3), Err(UaccessError::TooLong));
        let w = UserMem::with(&5u32.to_ne_bytes(), 0);
        assert_eq!(cmpxchg_user_u32(w.addr(), 5, 9), Ok(5));
        assert_eq!(cmpxchg_user_u32(w.addr(), 5, 1), Ok(9));
        assert_eq!(w.get::<u32>(0), 9);
    }

    #[test]
    fn outside_user_memory_faults() {
        // A kernel (host stack) address is not user space
        let k = [0u8; 8];
        let ka = k.as_ptr().addr() as u64;
        assert_eq!(get_user::<u64>(ka), Err(UaccessError::BadAddress));
        assert_eq!(put_user(ka, 1u64), Err(UaccessError::BadAddress));
        assert_eq!(copy_to_user(ka, &[1]), Err(UaccessError::BadAddress));
        // Straddling the end of user memory, or past it
        let m = UserMem::zeroed(8);
        assert_eq!(get_user::<u64>(m.at(4)), Err(UaccessError::BadAddress));
        assert_eq!(copy_from_user_some(&mut [0; 4], m.at(8)), 0);
        assert_eq!(get_user::<u32>(m.at(4)), Ok(0));
        // Gone once dropped
        let a = m.addr();
        drop(m);
        assert!(!access_ok(a, 1));
        // Another thread's user memory is not this thread's
        let m = UserMem::zeroed(8);
        let a = m.addr();
        assert!(std::thread::spawn(move || !access_ok(a, 8)).join().unwrap());
    }

    #[test]
    fn user_ptr_and_ioctl_helpers() {
        let m = UserMem::zeroed(16);
        let p = UserPtr::<u32>::new(m.addr());
        assert!(!p.is_null());
        assert!(UserPtr::<u32>::new(0).is_null());
        assert!(UserPtr::<u32>::new(u64::MAX).tail::<u32>().is_err());

        assert_eq!(ioctl_read(m.addr(), || Ok(0x1234_5678u32)), Ok(0));
        assert_eq!(p.read(), Ok(0x1234_5678u32));

        assert_eq!(
            ioctl_rw::<u32>(m.addr(), |v| {
                *v += 1;
                Ok(())
            }),
            Ok(0)
        );
        assert_eq!(p.read(), Ok(0x1234_5679u32));

        let mut seen = 0u32;
        assert_eq!(
            ioctl_write::<u32>(m.addr(), |v| {
                seen = v;
                Ok(())
            }),
            Ok(0)
        );
        assert_eq!(seen, 0x1234_5679u32);

        p.tail::<u32>().unwrap().write_slice(&[10, 20, 30]).unwrap();
        assert_eq!(m.get::<u32>(4), 10);
        assert_eq!(m.get::<u32>(8), 20);
        assert_eq!(m.get::<u32>(12), 30);
    }

    #[test]
    fn fault_in_and_atomic_overflow_bounds() {
        // u64::MAX and overflowing ranges must never report 0 ("present")
        assert_eq!(fault_in_readable(u64::MAX, 16), 16);
        assert_eq!(fault_in_writeable(u64::MAX, 16), 16);
        assert_eq!(fault_in_readable(u64::MAX - 4, 16), 16);
        assert_eq!(fault_in_writeable(u64::MAX - 4, 16), 16);
        assert_eq!(fault_in_readable(u64::MAX, 0), 0);
        assert_eq!(fault_in_writeable(u64::MAX, 0), 0);

        // Overflowing address must terminate immediately with 0 bytes copied
        let mut buf = [0u8; 16];
        assert_eq!(copy_from_user_atomic_some(&mut buf, u64::MAX - 4), 0);

        // copy_struct_from_user rejects bad/overflowing lengths upfront
        assert_eq!(
            copy_struct_from_user::<[u32; 2]>(u64::MAX - 4, 16),
            Err(Some(UaccessError::BadAddress))
        );
    }
}
