//! Safe VFS superblock, inode, dentry, directory, and filesystem registration
//! wrappers for loadable `.ko` filesystems.

use alloc::boxed::Box;
use core::ffi::c_void;
use core::mem::ManuallyDrop;

use crate::abi::{
    HkDentry, HkDirCtx, HkFile, HkFsHandle, HkFsOps, HkInode, HkSb, HkTimespec, hk_bdev_bread,
    hk_bdev_getblk, hk_clean_bdev_aliases, hk_dentry_d_time, hk_dentry_inode, hk_dentry_set_d_time,
    hk_dir_emit, hk_dir_pos, hk_dir_set_pos, hk_file_inode, hk_icache_iget5, hk_icache_insert,
    hk_icache_lookup, hk_icache_lookup_ino, hk_icache_rehash, hk_icache_remove,
    hk_inode_balance_dirty_pages, hk_inode_blkbits, hk_inode_block_truncate_page,
    hk_inode_cont_expand, hk_inode_data, hk_inode_dec_nlink, hk_inode_dio_wait,
    hk_inode_filemap_write_and_wait_range, hk_inode_gen, hk_inode_gid, hk_inode_inc_iversion,
    hk_inode_inc_nlink, hk_inode_ino, hk_inode_is_dirsync, hk_inode_is_sync, hk_inode_iversion,
    hk_inode_mark_dirty, hk_inode_mark_dirty_sync, hk_inode_mmb_dirty, hk_inode_mmb_invalidate,
    hk_inode_mmb_sync, hk_inode_mode, hk_inode_new, hk_inode_nlink, hk_inode_put, hk_inode_rdev,
    hk_inode_ref, hk_inode_remove_privs, hk_inode_sb, hk_inode_set_metadata_writeback,
    hk_inode_set_mode_perm, hk_inode_set_nlink, hk_inode_set_size, hk_inode_set_times,
    hk_inode_set_times_raw, hk_inode_set_uid_gid, hk_inode_size, hk_inode_sync_metadata,
    hk_inode_times, hk_inode_truncate_pagecache, hk_inode_truncate_setsize, hk_inode_uid,
    hk_inode_write_now, hk_name_hash_nocase, hk_register_fs, hk_sb_alloc_ino, hk_sb_bdev,
    hk_sb_blocksize, hk_sb_blocksize_bits, hk_sb_bread, hk_sb_flag_word, hk_sb_flags,
    hk_sb_fs_info, hk_sb_getblk, hk_sb_is_rdonly, hk_sb_min_blocksize, hk_sb_set_blocksize,
    hk_sb_set_fs_info, hk_sb_set_maxbytes, hk_sb_set_root, hk_sb_set_sync_flags,
    hk_sb_sync_filesystem, hk_simple_fsync_noflush, hk_unregister_fs,
};
use crate::blk::{Bdev, Bh};
use crate::err::{EIO, ENOMEM, ModResult, check};

/// Registered filesystem handle (returned by `register_fs`).
pub struct FsHandle(*mut HkFsHandle);

// SAFETY: `FsHandle` is an opaque kernel pointer only passed back to `hk_unregister_fs`.
unsafe impl Send for FsHandle {}
// SAFETY: only accessed during init/exit.
unsafe impl Sync for FsHandle {}

impl FsHandle {
    pub const fn null() -> Self {
        Self(core::ptr::null_mut())
    }

    pub fn is_null(&self) -> bool {
        self.0.is_null()
    }

    pub fn register(ops: &'static HkFsOps) -> ModResult<Self> {
        // SAFETY: `ops` is `'static` inside this module.
        let h = unsafe { hk_register_fs(core::ptr::from_ref(ops)) };
        if h.is_null() {
            Err(ENOMEM)
        } else {
            Ok(Self(h))
        }
    }

    pub fn unregister(&mut self) -> ModResult<()> {
        if self.0.is_null() {
            return Ok(());
        }
        let h = core::mem::replace(&mut self.0, core::ptr::null_mut());
        // SAFETY: `h` came from `hk_register_fs`.
        check(unsafe { hk_unregister_fs(h) })
    }
}

/// Borrowed superblock handle (`&SuperBlock`).
#[derive(Clone, Copy)]
pub struct Sb(*const HkSb);

// SAFETY: kernel `SuperBlock` is thread-safe.
unsafe impl Send for Sb {}
// SAFETY: kernel `SuperBlock` is thread-safe.
unsafe impl Sync for Sb {}

impl Sb {
    /// Wrap a kernel `*const HkSb`.
    ///
    /// # Safety
    /// `ptr` must be valid for the lifetime of this `Sb`.
    pub unsafe fn from_raw(ptr: *const HkSb) -> Self {
        Self(ptr)
    }

    pub fn as_raw(self) -> *const HkSb {
        self.0
    }

    /// Attach a heap-allocated `Box<T>` as `sb`'s filesystem private data.
    pub fn set_data<T: Send + Sync + 'static>(self, data: Box<T>) -> ModResult<()> {
        extern "C" fn drop_box<T>(p: *mut c_void) {
            if !p.is_null() {
                // SAFETY: `p` came from `Box::into_raw` below.
                unsafe { drop(Box::from_raw(p.cast::<T>())) };
            }
        }
        let raw = Box::into_raw(data).cast::<c_void>();
        // SAFETY: `self.0` is valid and `drop_box::<T>` matches `raw`.
        let rc = unsafe { hk_sb_set_fs_info(self.0, raw, Some(drop_box::<T>)) };
        if rc != 0 {
            drop_box::<T>(raw);
            return Err(rc);
        }
        Ok(())
    }

    /// Borrow `sb`'s filesystem private data previously attached via `set_data::<T>`.
    ///
    /// # Safety
    /// `T` must match the exact type passed to `set_data`, and `self` must remain live.
    pub unsafe fn data_ref<'a, T: 'static>(self) -> Option<&'a T> {
        // SAFETY: `self.0` is valid.
        let p = unsafe { hk_sb_fs_info(self.0) };
        if p.is_null() {
            None
        } else {
            // SAFETY: caller guarantees `T` matches and `sb` outlives `'a`.
            Some(unsafe { &*p.cast::<T>() })
        }
    }

    pub fn bdev(self) -> Option<Bdev> {
        // SAFETY: `self.0` is valid.
        let p = unsafe { hk_sb_bdev(self.0) };
        if p.is_null() {
            None
        } else {
            // SAFETY: `s_bdev` stays live until after `put_super`.
            Some(unsafe { Bdev::from_raw(p) })
        }
    }

    pub fn set_root(self, root: OwnedInode) -> ModResult<()> {
        let raw = root.into_raw();
        // SAFETY: transfers ownership of `raw` to `hk_sb_set_root`.
        check(unsafe { hk_sb_set_root(self.0, raw) })
    }

    pub fn alloc_ino(self) -> u64 {
        // SAFETY: `self.0` is valid.
        unsafe { hk_sb_alloc_ino(self.0) }
    }

    pub fn blocksize(self) -> u32 {
        // SAFETY: `self.0` is valid.
        unsafe { hk_sb_blocksize(self.0) }
    }

    pub fn blocksize_bits(self) -> u8 {
        // SAFETY: `self.0` is valid.
        unsafe { hk_sb_blocksize_bits(self.0) }
    }

    pub fn min_blocksize(self, size: u32) -> u32 {
        // SAFETY: `self.0` is valid.
        unsafe { hk_sb_min_blocksize(self.0, size) }
    }

    pub fn set_blocksize(self, size: u32) -> u32 {
        // SAFETY: `self.0` is valid.
        unsafe { hk_sb_set_blocksize(self.0, size) }
    }

    pub fn flags(self) -> u32 {
        // SAFETY: `self.0` is valid.
        unsafe { hk_sb_flags(self.0) }
    }

    pub fn rdonly(self) -> bool {
        // SAFETY: `self.0` is valid.
        unsafe { hk_sb_is_rdonly(self.0) }
    }

    pub fn dirsync(self) -> bool {
        self.flags() & (crate::abi::SB_SYNCHRONOUS | crate::abi::SB_DIRSYNC) != 0
    }

    pub fn set_maxbytes(self, maxbytes: u64) {
        // SAFETY: `self.0` is valid.
        unsafe { hk_sb_set_maxbytes(self.0, maxbytes) };
    }

    pub fn set_sync_flags(self, sync: bool, dirsync: bool) {
        // SAFETY: `self.0` is valid.
        unsafe { hk_sb_set_sync_flags(self.0, sync, dirsync) };
    }

    pub fn bread(self, block: u64) -> ModResult<Bh> {
        let mut err = EIO;
        // SAFETY: `self.0` is valid.
        let p = unsafe { hk_sb_bread(self.0, block, &raw mut err) };
        if p.is_null() {
            Err(err)
        } else {
            // SAFETY: `p` is a non-null owned buffer head from `hk_sb_bread`.
            Ok(unsafe { Bh::from_raw(p) })
        }
    }

    pub fn getblk(self, block: u64) -> ModResult<Bh> {
        let mut err = EIO;
        // SAFETY: `self.0` is valid.
        let p = unsafe { hk_sb_getblk(self.0, block, &raw mut err) };
        if p.is_null() {
            Err(err)
        } else {
            // SAFETY: `p` is a non-null owned buffer head from `hk_sb_getblk`.
            Ok(unsafe { Bh::from_raw(p) })
        }
    }

    pub fn bdev_bread(self, block: u64, size: u32) -> ModResult<Bh> {
        let mut err = EIO;
        // SAFETY: `self.0` is valid.
        let p = unsafe { hk_bdev_bread(self.0, block, size, &raw mut err) };
        if p.is_null() {
            Err(err)
        } else {
            // SAFETY: `p` is a non-null owned buffer head.
            Ok(unsafe { Bh::from_raw(p) })
        }
    }

    pub fn bdev_getblk(self, block: u64, size: u32) -> ModResult<Bh> {
        let mut err = EIO;
        // SAFETY: `self.0` is valid.
        let p = unsafe { hk_bdev_getblk(self.0, block, size, &raw mut err) };
        if p.is_null() {
            Err(err)
        } else {
            // SAFETY: `p` is a non-null owned buffer head.
            Ok(unsafe { Bh::from_raw(p) })
        }
    }

    pub fn clean_bdev_aliases(self, block: u64, len: u64) {
        // SAFETY: `self.0` is valid.
        unsafe { hk_clean_bdev_aliases(self.0, block, len) };
    }

    pub fn sync_filesystem(self) -> ModResult<()> {
        // SAFETY: `self.0` is valid.
        check(unsafe { hk_sb_sync_filesystem(self.0) })
    }

    /// Allocate a new kernel inode with private data `Box<T>`.
    #[expect(clippy::too_many_arguments)]
    pub fn new_inode<T: Send + Sync + 'static>(
        self,
        ino: u64,
        mode: u16,
        uid: u32,
        gid: u32,
        size: u64,
        rdev: u64,
        generation: u32,
        mtime: HkTimespec,
        data: Option<Box<T>>,
        has_aops: bool,
        has_mmb: bool,
    ) -> ModResult<OwnedInode> {
        extern "C" fn drop_box<T>(p: *mut c_void) {
            if !p.is_null() {
                // SAFETY: `p` came from `Box::into_raw` below.
                unsafe { drop(Box::from_raw(p.cast::<T>())) };
            }
        }
        let (raw_data, drop_fn): (*mut c_void, Option<extern "C" fn(*mut c_void)>) = match data {
            Some(b) => (Box::into_raw(b).cast::<c_void>(), Some(drop_box::<T>)),
            None => (core::ptr::null_mut(), None),
        };
        // SAFETY: `self.0` is valid; `hk_inode_new` either attaches `raw_data` or fails before attaching.
        let ptr = unsafe {
            hk_inode_new(
                self.0, ino, mode, uid, gid, size, rdev, generation, mtime, raw_data, drop_fn,
                has_aops, has_mmb,
            )
        };
        if ptr.is_null() {
            if !raw_data.is_null() {
                drop_box::<T>(raw_data);
            }
            return Err(ENOMEM);
        }
        Ok(OwnedInode(ptr))
    }

    pub fn icache_lookup_ino(self, ino: u64) -> Option<OwnedInode> {
        // SAFETY: `self.0` is valid.
        let p = unsafe { hk_icache_lookup_ino(self.0, ino) };
        (!p.is_null()).then_some(OwnedInode(p))
    }

    pub fn icache_lookup<F: Fn(Inode) -> bool>(self, hashval: u64, test: F) -> Option<OwnedInode> {
        extern "C" fn tramp<F: Fn(Inode) -> bool>(i: *const HkInode, ctx: *mut c_void) -> bool {
            // SAFETY: `ctx` points to `&F` on caller's stack; `i` is a valid borrowed inode.
            let f = unsafe { &*ctx.cast::<F>() };
            f(Inode(i))
        }
        // SAFETY: `self.0` is valid and `tramp` only runs synchronously during `hk_icache_lookup`.
        let p = unsafe {
            hk_icache_lookup(
                self.0,
                hashval,
                tramp::<F>,
                core::ptr::from_ref(&test).cast_mut().cast::<c_void>(),
            )
        };
        (!p.is_null()).then_some(OwnedInode(p))
    }

    pub fn icache_iget5<F: Fn(Inode) -> bool>(
        self,
        hashval: u64,
        test: F,
        candidate: OwnedInode,
    ) -> ModResult<OwnedInode> {
        extern "C" fn tramp<F: Fn(Inode) -> bool>(i: *const HkInode, ctx: *mut c_void) -> bool {
            // SAFETY: `ctx` points to `&F` on caller's stack; `i` is a valid borrowed inode.
            let f = unsafe { &*ctx.cast::<F>() };
            f(Inode(i))
        }
        let cand_raw = candidate.into_raw();
        // SAFETY: `self.0` is valid and ownership of `cand_raw` transfers to `hk_icache_iget5`.
        let p = unsafe {
            hk_icache_iget5(
                self.0,
                hashval,
                tramp::<F>,
                core::ptr::from_ref(&test).cast_mut().cast::<c_void>(),
                cand_raw,
            )
        };
        if p.is_null() {
            Err(ENOMEM)
        } else {
            Ok(OwnedInode(p))
        }
    }
}

/// Borrowed kernel inode (`&Inode`).
#[derive(Clone, Copy)]
pub struct Inode(*const HkInode);

// SAFETY: kernel `Inode` is thread-safe.
unsafe impl Send for Inode {}
// SAFETY: kernel `Inode` is thread-safe.
unsafe impl Sync for Inode {}

impl Inode {
    /// Wrap a borrowed `*const HkInode`.
    ///
    /// # Safety
    /// `ptr` must be valid for the lifetime of this `Inode`.
    pub unsafe fn from_raw(ptr: *const HkInode) -> Self {
        Self(ptr)
    }

    pub fn as_raw(self) -> *const HkInode {
        self.0
    }

    /// Borrow `inode`'s private data of type `T`.
    ///
    /// # Safety
    /// `T` must match the exact type passed to `Sb::new_inode::<T>`, and `self` must stay live.
    pub unsafe fn data_ref<'a, T: 'static>(self) -> Option<&'a T> {
        // SAFETY: `self.0` is valid.
        let p = unsafe { hk_inode_data(self.0) };
        if p.is_null() {
            None
        } else {
            // SAFETY: caller guarantees type matches and inode outlives `'a`.
            Some(unsafe { &*p.cast::<T>() })
        }
    }

    pub fn sb(self) -> Sb {
        // SAFETY: every filesystem inode has a live superblock.
        Sb(unsafe { hk_inode_sb(self.0) })
    }

    pub fn ihold(self) -> OwnedInode {
        // SAFETY: `self.0` is a valid live inode.
        OwnedInode(unsafe { hk_inode_ref(self.0) })
    }

    pub fn ino(self) -> u64 {
        // SAFETY: `self.0` is valid.
        unsafe { hk_inode_ino(self.0) }
    }

    pub fn mode(self) -> u16 {
        // SAFETY: `self.0` is valid.
        unsafe { hk_inode_mode(self.0) }
    }

    pub fn is_dir(self) -> bool {
        (self.mode() & crate::abi::S_IFMT) == crate::abi::S_IFDIR
    }

    pub fn is_file(self) -> bool {
        (self.mode() & crate::abi::S_IFMT) == crate::abi::S_IFREG
    }

    pub fn is_symlink(self) -> bool {
        (self.mode() & crate::abi::S_IFMT) == crate::abi::S_IFLNK
    }

    pub fn set_mode_perm(self, perm: u16) {
        // SAFETY: `self.0` is valid.
        unsafe { hk_inode_set_mode_perm(self.0, perm) };
    }

    pub fn uid(self) -> u32 {
        // SAFETY: `self.0` is valid.
        unsafe { hk_inode_uid(self.0) }
    }

    pub fn gid(self) -> u32 {
        // SAFETY: `self.0` is valid.
        unsafe { hk_inode_gid(self.0) }
    }

    pub fn set_uid_gid(self, uid: u32, gid: u32) {
        // SAFETY: `self.0` is valid.
        unsafe { hk_inode_set_uid_gid(self.0, uid, gid) };
    }

    pub fn size(self) -> u64 {
        // SAFETY: `self.0` is valid.
        unsafe { hk_inode_size(self.0) }
    }

    pub fn set_size(self, size: u64) {
        // SAFETY: `self.0` is valid.
        unsafe { hk_inode_set_size(self.0, size) };
    }

    pub fn nlink(self) -> u32 {
        // SAFETY: `self.0` is valid.
        unsafe { hk_inode_nlink(self.0) }
    }

    pub fn set_nlink(self, n: u32) {
        // SAFETY: `self.0` is valid.
        unsafe { hk_inode_set_nlink(self.0, n) };
    }

    pub fn inc_nlink(self) {
        // SAFETY: `self.0` is valid.
        unsafe { hk_inode_inc_nlink(self.0) };
    }

    pub fn dec_nlink(self) {
        // SAFETY: `self.0` is valid.
        unsafe { hk_inode_dec_nlink(self.0) };
    }

    pub fn blkbits(self) -> u32 {
        // SAFETY: `self.0` is valid.
        unsafe { hk_inode_blkbits(self.0) }
    }

    pub fn rdev(self) -> u64 {
        // SAFETY: `self.0` is valid.
        unsafe { hk_inode_rdev(self.0) }
    }

    pub fn generation(self) -> u32 {
        // SAFETY: `self.0` is valid.
        unsafe { hk_inode_gen(self.0) }
    }

    pub fn iversion(self) -> u64 {
        // SAFETY: `self.0` is valid.
        unsafe { hk_inode_iversion(self.0) }
    }

    pub fn inc_iversion(self) {
        // SAFETY: `self.0` is valid.
        unsafe { hk_inode_inc_iversion(self.0) };
    }

    pub fn times(self) -> (HkTimespec, HkTimespec, HkTimespec) {
        let mut a = HkTimespec::default();
        let mut m = HkTimespec::default();
        let mut c = HkTimespec::default();
        // SAFETY: `self.0` and stack out-pointers are valid.
        unsafe { hk_inode_times(self.0, &raw mut a, &raw mut m, &raw mut c) };
        (a, m, c)
    }

    pub fn atime(self) -> HkTimespec {
        self.times().0
    }

    pub fn mtime(self) -> HkTimespec {
        self.times().1
    }

    pub fn ctime(self) -> HkTimespec {
        self.times().2
    }

    pub fn set_times_raw(
        self,
        atime: Option<HkTimespec>,
        mtime: Option<HkTimespec>,
        ctime: Option<HkTimespec>,
    ) {
        // SAFETY: `self.0` is valid.
        unsafe {
            hk_inode_set_times_raw(
                self.0,
                atime.is_some(),
                atime.unwrap_or_default(),
                mtime.is_some(),
                mtime.unwrap_or_default(),
                ctime.is_some(),
                ctime.unwrap_or_default(),
            );
        }
    }

    pub fn set_times(
        self,
        atime: Option<HkTimespec>,
        mtime: Option<HkTimespec>,
        ctime: Option<HkTimespec>,
    ) {
        // SAFETY: `self.0` is valid.
        unsafe {
            hk_inode_set_times(
                self.0,
                atime.is_some(),
                atime.unwrap_or_default(),
                mtime.is_some(),
                mtime.unwrap_or_default(),
                ctime.is_some(),
                ctime.unwrap_or_default(),
            );
        }
    }

    pub fn is_sync(self) -> bool {
        // SAFETY: `self.0` is valid.
        unsafe { hk_inode_is_sync(self.0) }
    }

    pub fn is_dirsync(self) -> bool {
        // SAFETY: `self.0` is valid.
        unsafe { hk_inode_is_dirsync(self.0) }
    }

    pub fn remove_privs(self) {
        // SAFETY: `self.0` is valid.
        unsafe { hk_inode_remove_privs(self.0) };
    }

    pub fn dio_wait(self) {
        // SAFETY: `self.0` is valid.
        unsafe { hk_inode_dio_wait(self.0) };
    }

    pub fn mark_dirty(self) {
        // SAFETY: `self.0` is valid.
        unsafe { hk_inode_mark_dirty(self.0) };
    }

    pub fn mark_dirty_sync(self) {
        // SAFETY: `self.0` is valid.
        unsafe { hk_inode_mark_dirty_sync(self.0) };
    }

    pub fn set_metadata_writeback(self) {
        // SAFETY: `self.0` is valid.
        unsafe { hk_inode_set_metadata_writeback(self.0) };
    }

    pub fn sync_metadata(self, wait: bool) -> ModResult<()> {
        // SAFETY: `self.0` is valid.
        check(unsafe { hk_inode_sync_metadata(self.0, wait) })
    }

    pub fn write_now(self, wait: bool) -> ModResult<()> {
        // SAFETY: `self.0` is valid.
        check(unsafe { hk_inode_write_now(self.0, wait) })
    }

    pub fn truncate_pagecache(self, new_size: u64) {
        // SAFETY: `self.0` is valid.
        unsafe { hk_inode_truncate_pagecache(self.0, new_size) };
    }

    pub fn truncate_setsize(self, new_size: u64) {
        // SAFETY: `self.0` is valid.
        unsafe { hk_inode_truncate_setsize(self.0, new_size) };
    }

    pub fn balance_dirty_pages(self) {
        // SAFETY: `self.0` is valid.
        unsafe { hk_inode_balance_dirty_pages(self.0) };
    }

    pub fn filemap_write_and_wait_range(self, start: u64, end: u64) -> ModResult<()> {
        // SAFETY: `self.0` is valid.
        check(unsafe { hk_inode_filemap_write_and_wait_range(self.0, start, end) })
    }

    pub fn cont_expand(self, size: u64) -> ModResult<()> {
        // SAFETY: `self.0` is valid.
        check(unsafe { hk_inode_cont_expand(self.0, size) })
    }

    pub fn block_truncate_page(self, from: u64) -> ModResult<()> {
        // SAFETY: `self.0` is valid.
        check(unsafe { hk_inode_block_truncate_page(self.0, from) })
    }

    pub fn mmb_dirty(self, bh: &Bh) -> ModResult<()> {
        // SAFETY: `self.0` and `bh` are valid.
        check(unsafe { hk_inode_mmb_dirty(self.0, bh.as_raw()) })
    }

    pub fn mmb_sync(self) -> ModResult<()> {
        // SAFETY: `self.0` is valid.
        check(unsafe { hk_inode_mmb_sync(self.0) })
    }

    pub fn mmb_invalidate(self) {
        // SAFETY: `self.0` is valid.
        unsafe { hk_inode_mmb_invalidate(self.0) };
    }

    pub fn icache_insert(self, hashval: u64) {
        // SAFETY: `self.0` is valid.
        unsafe { hk_icache_insert(self.0, hashval) };
    }

    pub fn icache_remove(self) {
        // SAFETY: `self.0` is valid.
        unsafe { hk_icache_remove(self.0) };
    }

    pub fn icache_rehash(self, hashval: u64) {
        // SAFETY: `self.0` is valid.
        unsafe { hk_icache_rehash(self.0, hashval) };
    }
}

/// Owned reference to a kernel inode (`Drop` calls `hk_inode_put`).
pub struct OwnedInode(*mut HkInode);

// SAFETY: `InodeRef` is `Send + Sync` in the kernel.
unsafe impl Send for OwnedInode {}
// SAFETY: `InodeRef` is `Send + Sync` in the kernel.
unsafe impl Sync for OwnedInode {}

impl OwnedInode {
    /// Take ownership of a non-null `*mut HkInode`.
    ///
    /// # Safety
    /// `ptr` must be an owned `*mut HkInode` from `hk_inode_new`/`hk_inode_ref`/`hk_icache_*`.
    pub unsafe fn from_raw(ptr: *mut HkInode) -> Self {
        Self(ptr)
    }

    pub fn as_inode(&self) -> Inode {
        Inode(self.0)
    }

    pub fn into_raw(self) -> *mut HkInode {
        let me = ManuallyDrop::new(self);
        me.0
    }
}

impl Clone for OwnedInode {
    fn clone(&self) -> Self {
        self.as_inode().ihold()
    }
}

impl Drop for OwnedInode {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: owned by this `OwnedInode`.
            unsafe { hk_inode_put(self.0) };
        }
    }
}

/// Borrowed dentry handle.
#[derive(Clone, Copy)]
pub struct Dentry(*const HkDentry);

impl Dentry {
    /// Wrap a borrowed `*const HkDentry`.
    ///
    /// # Safety
    /// `ptr` must be valid for the lifetime of this `Dentry`.
    pub unsafe fn from_raw(ptr: *const HkDentry) -> Self {
        Self(ptr)
    }

    pub fn d_time(self) -> u64 {
        // SAFETY: `self.0` is valid.
        unsafe { hk_dentry_d_time(self.0) }
    }

    pub fn set_d_time(self, t: u64) {
        // SAFETY: `self.0` is valid.
        unsafe { hk_dentry_set_d_time(self.0, t) };
    }

    pub fn inode(self) -> Option<OwnedInode> {
        // SAFETY: `self.0` is valid.
        let p = unsafe { hk_dentry_inode(self.0) };
        (!p.is_null()).then_some(OwnedInode(p))
    }
}

/// Borrowed open file handle.
#[derive(Clone, Copy)]
pub struct File(*const HkFile);

impl File {
    /// Wrap a borrowed `*const HkFile`.
    ///
    /// # Safety
    /// `ptr` must be valid for the lifetime of this `File`.
    pub unsafe fn from_raw(ptr: *const HkFile) -> Self {
        Self(ptr)
    }

    pub fn as_raw(self) -> *const HkFile {
        self.0
    }

    pub fn inode(self) -> Option<Inode> {
        // SAFETY: `self.0` is valid.
        let p = unsafe { hk_file_inode(self.0) };
        (!p.is_null()).then_some(Inode(p))
    }

    pub fn simple_fsync_noflush(self, start: u64, end: u64, datasync: bool) -> ModResult<()> {
        // SAFETY: `self.0` is valid.
        check(unsafe { hk_simple_fsync_noflush(self.0, start, end, datasync) })
    }
}

/// Borrowed directory iteration context.
pub struct DirCtx(*mut HkDirCtx);

impl DirCtx {
    /// Wrap a borrowed `*mut HkDirCtx`.
    ///
    /// # Safety
    /// `ptr` must be valid for the duration of the `readdir` call.
    pub unsafe fn from_raw(ptr: *mut HkDirCtx) -> Self {
        Self(ptr)
    }

    pub fn pos(&self) -> u64 {
        // SAFETY: `self.0` is valid.
        unsafe { hk_dir_pos(self.0) }
    }

    pub fn set_pos(&mut self, pos: u64) {
        // SAFETY: `self.0` is valid.
        unsafe { hk_dir_set_pos(self.0, pos) };
    }

    pub fn emit_at(&mut self, pos: u64, ino: u64, ftype: u8, name: &[u8]) -> bool {
        // SAFETY: `self.0` and `name` are valid.
        unsafe { hk_dir_emit(self.0, pos, ino, ftype, name.as_ptr(), name.len()) }
    }
}

#[inline]
pub fn sb_flag_word(w: &[u8]) -> bool {
    // SAFETY: `w` is a valid byte slice.
    unsafe { hk_sb_flag_word(w.as_ptr(), w.len()) }
}

#[inline]
pub fn name_hash_nocase(name: &[u8]) -> u64 {
    // SAFETY: `name` is a valid byte slice.
    unsafe { hk_name_hash_nocase(name.as_ptr(), name.len()) }
}
