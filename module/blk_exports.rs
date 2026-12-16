//! Granular `extern "C"` exports for block devices, buffer heads, kernel locks,
//! timekeeping, and credentials (`__ksymtab`).

use alloc::boxed::Box;
use alloc::sync::Arc;
use core::ffi::c_void;

use crate::block::blkdev::{self, BlockDevice};
use crate::export_symbol;
use crate::fs::inode::Inode;
use crate::fs::pageio::buffer::{self, BhRef, BufferHead};
use crate::fs::superblock::SuperBlock;
use crate::sync::Mutex as SleepMutex;
use crate::sync::spin::Mutex as SpinMutex;

use super::fs_abi::{HkBdev, HkBh, HkInode, HkSb, HkSleepMutex, HkSpinLock, HkTimespec};
use super::fs_bridge::with_inode_mmb;

pub(crate) fn err_to_i32(r: Result<(), crate::util::error::KernelError>) -> i32 {
    match r {
        Ok(()) => 0,
        Err(e) => e.to_errno_neg(),
    }
}

/// Convert a borrowed `*const HkSb` back to `&SuperBlock`.
///
/// # Safety
/// `sb` must be a valid non-null pointer to a live `SuperBlock` provided by the kernel.
pub(crate) unsafe fn sb_ref<'a>(sb: *const HkSb) -> &'a SuperBlock {
    // SAFETY: caller contract.
    unsafe { &*sb.cast::<SuperBlock>() }
}

/// Convert a borrowed `*const HkInode` back to `&Inode`.
///
/// # Safety
/// `inode` must be a valid non-null pointer to a live `Inode` provided by the kernel.
pub(crate) unsafe fn inode_ref<'a>(inode: *const HkInode) -> &'a Inode {
    // SAFETY: caller contract.
    unsafe { &*inode.cast::<Inode>() }
}

/// Convert a borrowed `*const HkBdev` back to `&BlockDevice`.
///
/// # Safety
/// `bdev` must be a valid non-null pointer to a live `BlockDevice`.
pub(crate) unsafe fn bdev_ref<'a>(bdev: *const HkBdev) -> &'a BlockDevice {
    // SAFETY: caller contract.
    unsafe { &*bdev.cast::<BlockDevice>() }
}

/// Convert a borrowed `*const HkBh` to `&BufferHead`.
///
/// # Safety
/// `bh` must be a valid non-null pointer to a live `BufferHead` (either inside a
/// `BhRef` owned handle or a borrowed map `BufferHead` during `get_block`).
pub(crate) unsafe fn bh_ref<'a>(bh: *const HkBh) -> &'a BufferHead {
    // SAFETY: caller contract.
    unsafe { &*bh.cast::<BufferHead>() }
}

/// Box an owned `BhRef` into an opaque `*mut HkBh` pointing directly to its `BufferHead`.
///
/// `BhRef` holds a reference count inside `BufferHead` (`get_bh`/`brelse`), so we
/// can convert `BhRef` into raw `*const BufferHead` (forgetting the `BhRef`) and
/// reconstruct it in `hk_brelse` without any heap allocation!
fn bh_into_raw(bh: BhRef) -> *mut HkBh {
    let ptr: *const BufferHead = &raw const *bh;
    core::mem::forget(bh);
    ptr.cast_mut().cast::<HkBh>()
}

// ============================================================================
// Kernel-tracked locks (lockdep + preempt_count aware)
// ============================================================================

/// Allocate a sleeping kernel mutex (`sync::Mutex<()>`).
/// Distinct `class_id` values map to distinct lockdep classes.
#[unsafe(no_mangle)]
pub extern "C" fn hk_sleep_mutex_new(class_id: u32) -> *mut HkSleepMutex {
    let m = match class_id & 7 {
        0 => SleepMutex::new(()),
        1 => SleepMutex::new(()),
        2 => SleepMutex::new(()),
        3 => SleepMutex::new(()),
        4 => SleepMutex::new(()),
        5 => SleepMutex::new(()),
        6 => SleepMutex::new(()),
        _ => SleepMutex::new(()),
    };
    match crate::util::kalloc::try_box(m) {
        Ok(b) => Box::into_raw(b).cast::<HkSleepMutex>(),
        Err(_) => core::ptr::null_mut(),
    }
}
export_symbol!(hk_sleep_mutex_new);

/// Acquire a sleeping kernel mutex.
///
/// # Safety
/// `m` must be a valid pointer returned by `hk_sleep_mutex_new`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_sleep_mutex_lock(m: *mut HkSleepMutex) {
    // SAFETY: caller contract.
    let mtx = unsafe { &*m.cast::<SleepMutex<()>>() };
    mtx.lock_raw();
}
export_symbol!(hk_sleep_mutex_lock);

/// Release a sleeping kernel mutex previously acquired by the current task.
///
/// # Safety
/// `m` must be held by the current task via `hk_sleep_mutex_lock`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_sleep_mutex_unlock(m: *mut HkSleepMutex) {
    // SAFETY: caller contract.
    let mtx = unsafe { &*m.cast::<SleepMutex<()>>() };
    // SAFETY: caller holds `m` via `lock_raw`.
    unsafe { mtx.unlock_raw() };
}
export_symbol!(hk_sleep_mutex_unlock);

/// Free a sleeping kernel mutex.
///
/// # Safety
/// `m` must have been returned by `hk_sleep_mutex_new` and no longer referenced.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_sleep_mutex_free(m: *mut HkSleepMutex) {
    if !m.is_null() {
        // SAFETY: caller contract.
        unsafe { drop(Box::from_raw(m.cast::<SleepMutex<()>>())) };
    }
}
export_symbol!(hk_sleep_mutex_free);

/// Allocate a kernel spinlock (`sync::spin::Mutex<()>`, tracked by lockdep).
/// Distinct `class_id` values map to distinct lockdep classes.
#[unsafe(no_mangle)]
pub extern "C" fn hk_spin_lock_new(class_id: u32) -> *mut HkSpinLock {
    let m = match class_id & 7 {
        0 => SpinMutex::new(()),
        1 => SpinMutex::new(()),
        2 => SpinMutex::new(()),
        3 => SpinMutex::new(()),
        4 => SpinMutex::new(()),
        5 => SpinMutex::new(()),
        6 => SpinMutex::new(()),
        _ => SpinMutex::new(()),
    };
    match crate::util::kalloc::try_box(m) {
        Ok(b) => Box::into_raw(b).cast::<HkSpinLock>(),
        Err(_) => core::ptr::null_mut(),
    }
}
export_symbol!(hk_spin_lock_new);

/// Acquire a kernel spinlock.
///
/// # Safety
/// `l` must be a valid pointer returned by `hk_spin_lock_new`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_spin_lock_acquire(l: *mut HkSpinLock) {
    // SAFETY: caller contract.
    let lock = unsafe { &*l.cast::<SpinMutex<()>>() };
    lock.lock_raw();
}
export_symbol!(hk_spin_lock_acquire);

/// Release a kernel spinlock previously acquired on this CPU.
///
/// # Safety
/// `l` must currently be held on this CPU via `hk_spin_lock_acquire`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_spin_lock_release(l: *mut HkSpinLock) {
    // SAFETY: caller contract.
    let lock = unsafe { &*l.cast::<SpinMutex<()>>() };
    // SAFETY: matches `lock.lock_raw()` above.
    unsafe { lock.unlock_raw() };
}
export_symbol!(hk_spin_lock_release);

/// Free a kernel spinlock.
///
/// # Safety
/// `l` must have been returned by `hk_spin_lock_new` and no longer referenced.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_spin_lock_free(l: *mut HkSpinLock) {
    if !l.is_null() {
        // SAFETY: caller contract.
        unsafe { drop(Box::from_raw(l.cast::<SpinMutex<()>>())) };
    }
}
export_symbol!(hk_spin_lock_free);

// ============================================================================
// Time, scheduler, credentials
// ============================================================================

#[unsafe(no_mangle)]
pub extern "C" fn hk_current_time() -> HkTimespec {
    let ts = crate::time::TIMEKEEPER.current_time();
    HkTimespec {
        sec: ts.sec,
        nsec: i64::from(ts.nsec),
    }
}
export_symbol!(hk_current_time);

#[unsafe(no_mangle)]
pub extern "C" fn hk_cond_resched() {
    crate::task::percpu::cond_resched();
}
export_symbol!(hk_cond_resched);

#[unsafe(no_mangle)]
pub extern "C" fn hk_current_fsuid() -> u32 {
    crate::fs::dac::cred().fsuid
}
export_symbol!(hk_current_fsuid);

#[unsafe(no_mangle)]
pub extern "C" fn hk_current_fsgid() -> u32 {
    crate::fs::dac::cred().fsgid
}
export_symbol!(hk_current_fsgid);

#[unsafe(no_mangle)]
pub extern "C" fn hk_current_umask() -> u16 {
    crate::task::percpu::current_fs().map_or(0o022, |f| f.get_umask())
}
export_symbol!(hk_current_umask);

#[unsafe(no_mangle)]
pub extern "C" fn hk_capable(cap: u32) -> bool {
    crate::task::capable(cap)
}
export_symbol!(hk_capable);

// ============================================================================
// Block device & buffer head exports
// ============================================================================

/// Size of the block device in bytes.
///
/// # Safety
/// `bdev` must be a valid non-null `*const HkBdev`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_bdev_size(bdev: *const HkBdev) -> u64 {
    // SAFETY: caller contract.
    unsafe { bdev_ref(bdev) }.nr_sects() * 512
}
export_symbol!(hk_bdev_size);

/// Logical block size of the block device in bytes.
///
/// # Safety
/// `bdev` must be a valid non-null `*const HkBdev`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_bdev_logical_block_size(bdev: *const HkBdev) -> u32 {
    // SAFETY: caller contract.
    unsafe { bdev_ref(bdev) }.logical_block_size()
}
export_symbol!(hk_bdev_logical_block_size);

/// Whether the block device is read-only.
///
/// # Safety
/// `bdev` must be a valid non-null `*const HkBdev`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_bdev_is_ro(bdev: *const HkBdev) -> bool {
    // SAFETY: caller contract.
    unsafe { bdev_ref(bdev) }.ro()
}
export_symbol!(hk_bdev_is_ro);

/// Issue a `REQ_PREFLUSH` write-cache flush on `bdev`.
///
/// # Safety
/// `bdev` must be a valid non-null `*const HkBdev`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_bdev_issue_flush(bdev: *const HkBdev) -> i32 {
    // SAFETY: caller contract.
    err_to_i32(blkdev::blkdev_issue_flush(unsafe { bdev_ref(bdev) }))
}
export_symbol!(hk_bdev_issue_flush);

/// Write back all dirty buffers cached on `bdev` (Linux `sync_blockdev`).
///
/// # Safety
/// `bdev` must be a valid non-null `*const HkBdev`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_bdev_sync(bdev: *const HkBdev) -> i32 {
    // SAFETY: caller contract.
    err_to_i32(blkdev::sync_blockdev(unsafe { bdev_ref(bdev) }))
}
export_symbol!(hk_bdev_sync);

/// Ensure superblock block size is at least `size` bytes (returns chosen size or 0).
///
/// # Safety
/// `sb` must be a valid non-null `*const HkSb`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_sb_min_blocksize(sb: *const HkSb, size: u32) -> u32 {
    // SAFETY: caller contract.
    blkdev::sb_min_blocksize(unsafe { sb_ref(sb) }, size)
}
export_symbol!(hk_sb_min_blocksize);

/// Set superblock soft block size to `size` bytes (returns `size` or 0 on error).
///
/// # Safety
/// `sb` must be a valid non-null `*const HkSb`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_sb_set_blocksize(sb: *const HkSb, size: u32) -> u32 {
    // SAFETY: caller contract.
    blkdev::sb_set_blocksize(unsafe { sb_ref(sb) }, size)
}
export_symbol!(hk_sb_set_blocksize);

/// Read a block from `sb`'s block device via buffer cache (returns owned `*mut HkBh` or null).
///
/// # Safety
/// `sb` must be a valid non-null `*const HkSb`; `err_out` may be null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_sb_bread(sb: *const HkSb, block: u64, err_out: *mut i32) -> *mut HkBh {
    // SAFETY: caller contract.
    match buffer::sb_bread(unsafe { sb_ref(sb) }, block) {
        Ok(bh) => bh_into_raw(bh),
        Err(e) => {
            if !err_out.is_null() {
                // SAFETY: caller provided valid `err_out`.
                unsafe { *err_out = e.to_errno_neg() };
            }
            core::ptr::null_mut()
        }
    }
}
export_symbol!(hk_sb_bread);

/// Get a buffer head for `block` on `sb` without reading from disk (for full-block overwrite).
///
/// # Safety
/// `sb` must be a valid non-null `*const HkSb`; `err_out` may be null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_sb_getblk(sb: *const HkSb, block: u64, err_out: *mut i32) -> *mut HkBh {
    // SAFETY: caller contract.
    match buffer::sb_getblk(unsafe { sb_ref(sb) }, block) {
        Ok(bh) => bh_into_raw(bh),
        Err(e) => {
            if !err_out.is_null() {
                // SAFETY: caller provided valid `err_out`.
                unsafe { *err_out = e.to_errno_neg() };
            }
            core::ptr::null_mut()
        }
    }
}
export_symbol!(hk_sb_getblk);

/// Read a block of `size` bytes directly from `sb`'s block device (`bdev_bread`).
///
/// # Safety
/// `sb` must be a valid non-null `*const HkSb`; `err_out` may be null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_bdev_bread(
    sb: *const HkSb,
    block: u64,
    size: u32,
    err_out: *mut i32,
) -> *mut HkBh {
    // SAFETY: caller contract.
    let Some(bdev) = unsafe { sb_ref(sb) }.bdev() else {
        if !err_out.is_null() {
            // SAFETY: caller provided valid `err_out`.
            unsafe { *err_out = crate::util::error::KernelError::NoDevice.to_errno_neg() };
        }
        return core::ptr::null_mut();
    };
    match buffer::bread(bdev, block, size as usize) {
        Ok(bh) => bh_into_raw(bh),
        Err(e) => {
            if !err_out.is_null() {
                // SAFETY: caller provided valid `err_out`.
                unsafe { *err_out = e.to_errno_neg() };
            }
            core::ptr::null_mut()
        }
    }
}
export_symbol!(hk_bdev_bread);

/// Get a buffer head of `size` bytes directly from `sb`'s block device (`bdev_getblk`).
///
/// # Safety
/// `sb` must be a valid non-null `*const HkSb`; `err_out` may be null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_bdev_getblk(
    sb: *const HkSb,
    block: u64,
    size: u32,
    err_out: *mut i32,
) -> *mut HkBh {
    // SAFETY: caller contract.
    let Some(bdev) = unsafe { sb_ref(sb) }.bdev() else {
        if !err_out.is_null() {
            // SAFETY: caller provided valid `err_out`.
            unsafe { *err_out = crate::util::error::KernelError::NoDevice.to_errno_neg() };
        }
        return core::ptr::null_mut();
    };
    match buffer::bdev_getblk(bdev, block, size as usize) {
        Ok(bh) => bh_into_raw(bh),
        Err(e) => {
            if !err_out.is_null() {
                // SAFETY: caller provided valid `err_out`.
                unsafe { *err_out = e.to_errno_neg() };
            }
            core::ptr::null_mut()
        }
    }
}
export_symbol!(hk_bdev_getblk);

/// Borrow an `&Arc<BlockDevice>` from a `*const HkBdev` without changing its refcount.
///
/// # Safety
/// `bdev` must point to a live `BlockDevice` allocated inside an `Arc` (such as `sb.bdev()`).
unsafe fn bdev_arc_borrow(bdev: *const HkBdev) -> core::mem::ManuallyDrop<Arc<BlockDevice>> {
    // SAFETY: `BlockDevice` is always heap-allocated inside `Arc<BlockDevice>` and kept alive
    // by the caller's superblock/device reference; `ManuallyDrop` ensures refcount is untouched.
    core::mem::ManuallyDrop::new(unsafe { Arc::from_raw(bdev.cast::<BlockDevice>()) })
}

/// Read a block of `size` bytes directly from a raw `HkBdev` (`bread`).
///
/// # Safety
/// `bdev` must be a valid non-null `*const HkBdev`; `err_out` may be null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_bdev_bread_raw(
    bdev: *const HkBdev,
    block: u64,
    size: u32,
    err_out: *mut i32,
) -> *mut HkBh {
    // SAFETY: caller contract.
    let bd = unsafe { bdev_arc_borrow(bdev) };
    match buffer::bread(&bd, block, size as usize) {
        Ok(bh) => bh_into_raw(bh),
        Err(e) => {
            if !err_out.is_null() {
                // SAFETY: caller provided valid `err_out`.
                unsafe { *err_out = e.to_errno_neg() };
            }
            core::ptr::null_mut()
        }
    }
}
export_symbol!(hk_bdev_bread_raw);

/// Get a buffer head of `size` bytes directly from a raw `HkBdev` (`bdev_getblk`).
///
/// # Safety
/// `bdev` must be a valid non-null `*const HkBdev`; `err_out` may be null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_bdev_getblk_raw(
    bdev: *const HkBdev,
    block: u64,
    size: u32,
    err_out: *mut i32,
) -> *mut HkBh {
    // SAFETY: caller contract.
    let bd = unsafe { bdev_arc_borrow(bdev) };
    match buffer::bdev_getblk(&bd, block, size as usize) {
        Ok(bh) => bh_into_raw(bh),
        Err(e) => {
            if !err_out.is_null() {
                // SAFETY: caller provided valid `err_out`.
                unsafe { *err_out = e.to_errno_neg() };
            }
            core::ptr::null_mut()
        }
    }
}
export_symbol!(hk_bdev_getblk_raw);

/// Look up a cached buffer head on `bdev` without reading from disk (`find_get_block`).
///
/// # Safety
/// `bdev` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_bdev_find_get_block(
    bdev: *const HkBdev,
    block: u64,
    size: u32,
) -> *mut HkBh {
    // SAFETY: caller contract.
    match buffer::find_get_block(unsafe { bdev_ref(bdev) }, block, size as usize) {
        Some(bh) => bh_into_raw(bh),
        None => core::ptr::null_mut(),
    }
}
export_symbol!(hk_bdev_find_get_block);

/// Look up a cached buffer head on `bdev` (nonatomic, `find_get_block_nonatomic`).
///
/// # Safety
/// `bdev` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_bdev_find_get_block_nonatomic(
    bdev: *const HkBdev,
    block: u64,
    size: u32,
) -> *mut HkBh {
    // SAFETY: caller contract.
    match buffer::find_get_block_nonatomic(unsafe { bdev_ref(bdev) }, block, size as usize) {
        Some(bh) => bh_into_raw(bh),
        None => core::ptr::null_mut(),
    }
}
export_symbol!(hk_bdev_find_get_block_nonatomic);

/// Readahead a block on `bdev` (`breadahead`).
///
/// # Safety
/// `bdev` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_bdev_breadahead(bdev: *const HkBdev, block: u64, size: u32) {
    // SAFETY: caller contract.
    let bd = unsafe { bdev_arc_borrow(bdev) };
    buffer::breadahead(&bd, block, size as usize);
}
export_symbol!(hk_bdev_breadahead);

/// Lock a buffer head (`lock_buffer`).
///
/// # Safety
/// `bh` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_bh_lock(bh: *const HkBh) {
    // SAFETY: caller contract.
    buffer::lock_buffer(unsafe { bh_ref(bh) });
}
export_symbol!(hk_bh_lock);

/// Unlock a buffer head (`unlock_buffer`).
///
/// # Safety
/// `bh` must be valid and locked by the current thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_bh_unlock(bh: *const HkBh) {
    // SAFETY: caller contract.
    buffer::unlock_buffer(unsafe { bh_ref(bh) });
}
export_symbol!(hk_bh_unlock);

/// Take an extra reference on a buffer head (`get_bh`).
///
/// # Safety
/// `bh` must be a valid non-null `*const HkBh`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_bh_get(bh: *const HkBh) -> *mut HkBh {
    // SAFETY: caller contract.
    bh_into_raw(buffer::get_bh(unsafe { bh_ref(bh) }))
}
export_symbol!(hk_bh_get);

/// Release an owned buffer head reference (`brelse`).
///
/// # Safety
/// `bh` must have been returned by `hk_sb_bread`/`hk_sb_getblk`/`hk_bdev_bread`/
/// `hk_bdev_getblk`/`hk_bh_get` (or be null).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_brelse(bh: *mut HkBh) {
    if bh.is_null() {
        return;
    }
    // SAFETY: `bh` was produced by `bh_into_raw` (`BhRef` forgotten with its refcount).
    unsafe { buffer::brelse_raw(bh.cast::<BufferHead>()) };
}
export_symbol!(hk_brelse);

/// Drop a buffer head discarding dirty state (`bforget`).
///
/// # Safety
/// Same as `hk_brelse`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_bforget(bh: *mut HkBh) {
    if bh.is_null() {
        return;
    }
    // SAFETY: reconstruct the forgotten `BhRef` and pass to `bforget`.
    let r = unsafe { buffer::bh_from_raw(bh.cast::<BufferHead>()) };
    buffer::bforget(r);
}
export_symbol!(hk_bforget);

/// Copy `len` bytes from `bh` at byte `off` into `dst`.
///
/// # Safety
/// `bh` must be valid; `dst` must be writable for `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_bh_read(bh: *const HkBh, off: usize, dst: *mut u8, len: usize) {
    // SAFETY: caller contract.
    let out = unsafe { core::slice::from_raw_parts_mut(dst, len) };
    // SAFETY: caller contract.
    unsafe { bh_ref(bh) }.read_data(off, out);
}
export_symbol!(hk_bh_read);

/// Copy `len` bytes from `src` into `bh` at byte `off`.
///
/// # Safety
/// `bh` must be valid; `src` must be readable for `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_bh_write(bh: *const HkBh, off: usize, src: *const u8, len: usize) {
    // SAFETY: caller contract.
    let data = unsafe { core::slice::from_raw_parts(src, len) };
    // SAFETY: caller contract.
    unsafe { bh_ref(bh) }.write_data(off, data);
}
export_symbol!(hk_bh_write);

/// Zero `len` bytes of `bh` starting at byte `off`.
///
/// # Safety
/// `bh` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_bh_zero(bh: *const HkBh, off: usize, len: usize) {
    const ZEROS: [u8; 4096] = [0; 4096];
    // SAFETY: caller contract.
    let b = unsafe { bh_ref(bh) };
    let mut pos = 0;
    while pos < len {
        let n = (len - pos).min(ZEROS.len());
        b.write_data(off + pos, &ZEROS[..n]);
        pos += n;
    }
}
export_symbol!(hk_bh_zero);

/// Block number of `bh`.
///
/// # Safety
/// `bh` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_bh_blocknr(bh: *const HkBh) -> u64 {
    // SAFETY: caller contract.
    unsafe { bh_ref(bh) }.blocknr()
}
export_symbol!(hk_bh_blocknr);

/// Byte size of `bh`.
///
/// # Safety
/// `bh` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_bh_size(bh: *const HkBh) -> usize {
    // SAFETY: caller contract.
    unsafe { bh_ref(bh) }.size()
}
export_symbol!(hk_bh_size);

/// Set byte size of a map `bh` during `get_block`.
///
/// # Safety
/// `bh` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_bh_set_size(bh: *const HkBh, size: usize) {
    // SAFETY: caller contract.
    unsafe { bh_ref(bh) }.set_size(size);
}
export_symbol!(hk_bh_set_size);

/// Mark `bh` uptodate (after populating a fresh `getblk` buffer).
///
/// # Safety
/// `bh` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_bh_set_uptodate(bh: *const HkBh) {
    // SAFETY: caller contract.
    unsafe { bh_ref(bh) }.set_uptodate();
}
export_symbol!(hk_bh_set_uptodate);

/// True if `bh` is marked uptodate (`buffer_uptodate`).
///
/// # Safety
/// `bh` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_bh_uptodate(bh: *const HkBh) -> bool {
    // SAFETY: caller contract.
    unsafe { bh_ref(bh) }.uptodate()
}
export_symbol!(hk_bh_uptodate);

/// True if `bh` recorded a write I/O error (`buffer_write_io_error`).
///
/// # Safety
/// `bh` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_bh_write_io_error(bh: *const HkBh) -> bool {
    // SAFETY: caller contract.
    unsafe { bh_ref(bh) }.write_io_error()
}
export_symbol!(hk_bh_write_io_error);

/// Mark `bh` dirty (`mark_buffer_dirty`).
///
/// # Safety
/// `bh` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_bh_mark_dirty(bh: *const HkBh) {
    // SAFETY: caller contract.
    buffer::mark_buffer_dirty(unsafe { bh_ref(bh) });
}
export_symbol!(hk_bh_mark_dirty);

/// Write back a dirty buffer synchronously (`sync_dirty_buffer`).
///
/// # Safety
/// `bh` must be a valid owned `*const HkBh`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_bh_sync_dirty(bh: *const HkBh) -> i32 {
    // SAFETY: take temporary `BhRef` without dropping caller's ref.
    let r = buffer::get_bh(unsafe { bh_ref(bh) });
    err_to_i32(buffer::sync_dirty_buffer(&r))
}
export_symbol!(hk_bh_sync_dirty);

/// Submit a dirty buffer for async write (`write_dirty_buffer`).
///
/// # Safety
/// `bh` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_bh_write_dirty(bh: *const HkBh) {
    // SAFETY: caller contract.
    buffer::write_dirty_buffer(unsafe { bh_ref(bh) });
}
export_symbol!(hk_bh_write_dirty);

/// Wait for any in-flight I/O on `bh` (`wait_on_buffer`).
///
/// # Safety
/// `bh` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_bh_wait(bh: *const HkBh) {
    // SAFETY: caller contract.
    buffer::wait_on_buffer(unsafe { bh_ref(bh) });
}
export_symbol!(hk_bh_wait);

/// Map `bh` to `block` on `sb` during `get_block` (Linux `map_bh` + `set_buffer_new`).
///
/// # Safety
/// `bh` and `sb` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_bh_map(
    bh: *const HkBh,
    sb: *const HkSb,
    block: u64,
    is_new: bool,
) -> i32 {
    // SAFETY: caller contract.
    let b = unsafe { bh_ref(bh) };
    if is_new {
        b.set_new();
    }
    // SAFETY: caller contract.
    err_to_i32(buffer::map_bh(b, unsafe { sb_ref(sb) }, block))
}
export_symbol!(hk_bh_map);

/// Record `bh` as a dirty metadata buffer of `inode` (Linux `mark_buffer_dirty_inode`).
///
/// # Safety
/// `inode` and `bh` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_inode_mmb_dirty(inode: *const HkInode, bh: *const HkBh) -> i32 {
    // SAFETY: caller contract.
    let ino = unsafe { inode_ref(inode) };
    // SAFETY: caller contract.
    let b = unsafe { bh_ref(bh) };
    err_to_i32(with_inode_mmb(ino, |mmb| {
        // SAFETY: `mmb` lives inside `ModuleInodeRcu` which is freed by RCU after eviction.
        unsafe { buffer::mmb_mark_buffer_dirty(b, mmb) };
    }))
}
export_symbol!(hk_inode_mmb_dirty);

/// Sync all dirty metadata buffers recorded on `inode` (`mmb_sync`).
///
/// # Safety
/// `inode` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_inode_mmb_sync(inode: *const HkInode) -> i32 {
    // SAFETY: caller contract.
    let ino = unsafe { inode_ref(inode) };
    match with_inode_mmb(ino, buffer::mmb_sync) {
        Ok(res) => err_to_i32(res),
        Err(e) => e.to_errno_neg(),
    }
}
export_symbol!(hk_inode_mmb_sync);

/// Clear all metadata buffers on `inode` during eviction (`mmb_invalidate`).
///
/// # Safety
/// `inode` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_inode_mmb_invalidate(inode: *const HkInode) {
    // SAFETY: caller contract.
    let ino = unsafe { inode_ref(inode) };
    let _ = with_inode_mmb(ino, buffer::mmb_invalidate);
}
export_symbol!(hk_inode_mmb_invalidate);

/// Clean block device buffer aliases for freed blocks `[block, block + len)`
/// (Linux `clean_bdev_aliases`).
///
/// # Safety
/// `sb` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_clean_bdev_aliases(sb: *const HkSb, block: u64, len: u64) {
    // SAFETY: caller contract.
    if let Some(bdev) = unsafe { sb_ref(sb) }.bdev() {
        buffer::clean_bdev_aliases(bdev, block, len);
    }
}
export_symbol!(hk_clean_bdev_aliases);

/// Run `cb(ctx)` inside a block-layer plug (`blk_plug`).
///
/// # Safety
/// `cb` and `ctx` must be valid to call on the current thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_blk_plug_run(
    cb: extern "C" fn(*mut c_void) -> i32,
    ctx: *mut c_void,
) -> i32 {
    crate::block::plug::blk_plug(|| cb(ctx))
}
export_symbol!(hk_blk_plug_run);
