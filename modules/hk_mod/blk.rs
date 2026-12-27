//! Safe RAII buffer-head (`Bh`) and block-device (`Bdev`) wrappers for `.ko` modules.

use core::ffi::c_void;
use core::mem::ManuallyDrop;

use crate::abi::{
    HkBdev, HkBh, HkMapBh, hk_bdev_bread_raw, hk_bdev_breadahead, hk_bdev_find_get_block,
    hk_bdev_find_get_block_nonatomic, hk_bdev_getblk_raw, hk_bdev_is_ro, hk_bdev_issue_flush,
    hk_bdev_logical_block_size, hk_bdev_size, hk_bdev_sync, hk_bforget, hk_bh_blocknr, hk_bh_get,
    hk_bh_lock, hk_bh_map, hk_bh_mark_dirty, hk_bh_read, hk_bh_set_uptodate, hk_bh_size,
    hk_bh_sync_dirty, hk_bh_unlock, hk_bh_uptodate, hk_bh_wait, hk_bh_write, hk_bh_write_dirty,
    hk_bh_write_io_error, hk_bh_zero, hk_blk_plug_run, hk_brelse, hk_map_bh_set_size,
    hk_map_bh_size,
};
use crate::err::{EIO, ModResult, check};

/// Borrowed handle to a kernel `BlockDevice` (valid while the mounted superblock
/// or journal holds the device open).
#[derive(Clone, Copy)]
pub struct Bdev(*const HkBdev);

// SAFETY: `BlockDevice` is thread-safe in the kernel.
unsafe impl Send for Bdev {}
// SAFETY: `BlockDevice` is thread-safe in the kernel.
unsafe impl Sync for Bdev {}

impl Bdev {
    /// Wrap a non-null kernel `*const HkBdev`.
    ///
    /// # Safety
    /// `ptr` must remain valid for the lifetime of this `Bdev`.
    pub unsafe fn from_raw(ptr: *const HkBdev) -> Self {
        Self(ptr)
    }

    pub fn as_raw(self) -> *const HkBdev {
        self.0
    }

    pub fn size(self) -> u64 {
        // SAFETY: `self.0` is valid per construction invariant.
        unsafe { hk_bdev_size(self.0) }
    }

    pub fn sector_size(self) -> u32 {
        // SAFETY: `self.0` is valid.
        unsafe { hk_bdev_logical_block_size(self.0) }
    }

    pub fn is_ro(self) -> bool {
        // SAFETY: `self.0` is valid.
        unsafe { hk_bdev_is_ro(self.0) }
    }

    pub fn issue_flush(self) -> ModResult<()> {
        // SAFETY: `self.0` is valid.
        check(unsafe { hk_bdev_issue_flush(self.0) })
    }

    pub fn sync(self) -> ModResult<()> {
        // SAFETY: `self.0` is valid.
        check(unsafe { hk_bdev_sync(self.0) })
    }

    pub fn bread(self, block: u64, size: u32) -> ModResult<Bh> {
        let mut err = EIO;
        // SAFETY: `self.0` is valid.
        let p = unsafe { hk_bdev_bread_raw(self.0, block, size, &raw mut err) };
        if p.is_null() { Err(err) } else { Ok(Bh(p)) }
    }

    pub fn getblk(self, block: u64, size: u32) -> ModResult<Bh> {
        let mut err = EIO;
        // SAFETY: `self.0` is valid.
        let p = unsafe { hk_bdev_getblk_raw(self.0, block, size, &raw mut err) };
        if p.is_null() { Err(err) } else { Ok(Bh(p)) }
    }

    pub fn find_get_block(self, block: u64, size: u32) -> Option<Bh> {
        // SAFETY: `self.0` is valid.
        let p = unsafe { hk_bdev_find_get_block(self.0, block, size) };
        (!p.is_null()).then_some(Bh(p))
    }

    pub fn find_get_block_nonatomic(self, block: u64, size: u32) -> Option<Bh> {
        // SAFETY: `self.0` is valid.
        let p = unsafe { hk_bdev_find_get_block_nonatomic(self.0, block, size) };
        (!p.is_null()).then_some(Bh(p))
    }

    pub fn breadahead(self, block: u64, size: u32) {
        // SAFETY: `self.0` is valid.
        unsafe { hk_bdev_breadahead(self.0, block, size) };
    }
}

/// Owned reference to a kernel `BufferHead` (`Drop` calls `hk_brelse`).
pub struct Bh(*mut HkBh);

// SAFETY: `BufferHead` is reference-counted and thread-safe in the kernel.
unsafe impl Send for Bh {}
// SAFETY: `BufferHead` operations are synchronized in the kernel.
unsafe impl Sync for Bh {}

impl Bh {
    /// Take ownership of a non-null `*mut HkBh` returned by `hk_*_bread`/`getblk`.
    ///
    /// # Safety
    /// `ptr` must be a valid non-null owned buffer head handle.
    pub unsafe fn from_raw(ptr: *mut HkBh) -> Self {
        Self(ptr)
    }

    pub fn as_raw(&self) -> *const HkBh {
        self.0
    }

    pub fn ptr_eq(a: &Self, b: &Self) -> bool {
        a.0 == b.0
    }

    pub fn read_data(&self, off: usize, dst: &mut [u8]) {
        // SAFETY: `self.0` is valid and `dst` is writable for `dst.len()` bytes.
        unsafe { hk_bh_read(self.0, off, dst.as_mut_ptr(), dst.len()) };
    }

    pub fn write_data(&self, off: usize, src: &[u8]) {
        // SAFETY: `self.0` is valid and `src` is readable for `src.len()` bytes.
        unsafe { hk_bh_write(self.0, off, src.as_ptr(), src.len()) };
    }

    pub fn zero(&self, off: usize, len: usize) {
        // SAFETY: `self.0` is valid.
        unsafe { hk_bh_zero(self.0, off, len) };
    }

    pub fn blocknr(&self) -> u64 {
        // SAFETY: `self.0` is valid.
        unsafe { hk_bh_blocknr(self.0) }
    }

    pub fn size(&self) -> usize {
        // SAFETY: `self.0` is valid.
        unsafe { hk_bh_size(self.0) }
    }

    pub fn lock(&self) {
        // SAFETY: `self.0` is valid.
        unsafe { hk_bh_lock(self.0) };
    }

    pub fn unlock(&self) {
        // SAFETY: `self.0` is valid and locked by caller.
        unsafe { hk_bh_unlock(self.0) };
    }

    pub fn set_uptodate(&self) {
        // SAFETY: `self.0` is valid.
        unsafe { hk_bh_set_uptodate(self.0) };
    }

    pub fn uptodate(&self) -> bool {
        // SAFETY: `self.0` is valid.
        unsafe { hk_bh_uptodate(self.0) }
    }

    pub fn write_io_error(&self) -> bool {
        // SAFETY: `self.0` is valid.
        unsafe { hk_bh_write_io_error(self.0) }
    }

    pub fn mark_dirty(&self) {
        // SAFETY: `self.0` is valid.
        unsafe { hk_bh_mark_dirty(self.0) };
    }

    pub fn sync_dirty(&self) -> ModResult<()> {
        // SAFETY: `self.0` is valid.
        check(unsafe { hk_bh_sync_dirty(self.0) })
    }

    pub fn write_dirty(&self) {
        // SAFETY: `self.0` is valid.
        unsafe { hk_bh_write_dirty(self.0) };
    }

    pub fn wait(&self) {
        // SAFETY: `self.0` is valid.
        unsafe { hk_bh_wait(self.0) };
    }

    /// Drop this buffer head discarding dirty state (Linux `bforget`).
    pub fn bforget(self) {
        let me = ManuallyDrop::new(self);
        // SAFETY: transfers ownership of `me.0` to `hk_bforget`.
        unsafe { hk_bforget(me.0) };
    }
}

impl Clone for Bh {
    fn clone(&self) -> Self {
        // SAFETY: `self.0` is valid; `hk_bh_get` increments refcount.
        Self(unsafe { hk_bh_get(self.0) })
    }
}

impl Drop for Bh {
    fn drop(&mut self) {
        // SAFETY: `self.0` is owned by this `Bh`.
        unsafe { hk_brelse(self.0) };
    }
}

/// Borrowed block-mapping buffer passed into `get_block` / `get_block_bmap`.
#[derive(Clone, Copy)]
pub struct MapBh(*const HkMapBh);

impl MapBh {
    /// Wrap a borrowed `*const HkMapBh` from a `get_block` callback.
    ///
    /// # Safety
    /// `ptr` must be valid for the duration of the callback.
    pub unsafe fn from_raw(ptr: *const HkMapBh) -> Self {
        Self(ptr)
    }

    pub fn size(self) -> usize {
        // SAFETY: `self.0` is valid.
        unsafe { hk_map_bh_size(self.0) }
    }

    pub fn set_size(self, size: usize) {
        // SAFETY: `self.0` is valid.
        unsafe { hk_map_bh_set_size(self.0, size) };
    }

    pub fn map(self, sb: crate::fs::Sb, block: u64, is_new: bool) -> ModResult<()> {
        // SAFETY: `self.0` and `sb` are valid.
        check(unsafe { hk_bh_map(self.0, sb.as_raw(), block, is_new) })
    }
}

/// Run closure `f` inside a kernel block-layer plug (`blk_plug`).
pub fn blk_plug<R, F: FnOnce() -> ModResult<R>>(f: F) -> ModResult<R> {
    struct Ctx<R, F> {
        f: Option<F>,
        out: Option<R>,
    }
    extern "C" fn tramp<R, F: FnOnce() -> ModResult<R>>(ctx: *mut c_void) -> i32 {
        // SAFETY: `ctx` points to `Ctx<R, F>` on caller's stack for the duration of `hk_blk_plug_run`.
        let c = unsafe { &mut *ctx.cast::<Ctx<R, F>>() };
        match c.f.take().expect("blk_plug called once")() {
            Ok(v) => {
                c.out = Some(v);
                0
            }
            Err(e) => e,
        }
    }
    let mut ctx = Ctx {
        f: Some(f),
        out: None,
    };
    // SAFETY: `tramp` and `&raw mut ctx` are valid for the synchronous call.
    let rc = unsafe { hk_blk_plug_run(tramp::<R, F>, (&raw mut ctx).cast::<c_void>()) };
    if rc == 0 {
        Ok(ctx.out.expect("blk_plug returned 0 without output"))
    } else {
        Err(rc)
    }
}
