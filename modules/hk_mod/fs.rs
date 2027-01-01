//! Safe VFS superblock, inode, dentry, directory, and filesystem registration
//! wrappers for loadable `.ko` filesystems.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::ffi::{CStr, c_void};
use core::mem::ManuallyDrop;
use core::sync::atomic::AtomicU64;

use crate::abi::{
    FS_REQUIRES_DEV, HkDentry, HkDentryOps, HkDirCtx, HkExportOps, HkFile, HkFound, HkFsHandle,
    HkFsOps, HkIattr, HkInode, HkInodeAttr, HkMapBh, HkRcuInode, HkSb, HkStatFs, HkTimespec,
    HkVfsPath, HkVfsStat, hk_bdev_bread, hk_bdev_getblk, hk_clean_bdev_aliases, hk_dentry_d_time,
    hk_dentry_inode, hk_dentry_set_d_time, hk_dir_emit, hk_dir_pos, hk_dir_set_pos, hk_file_inode,
    hk_icache_iget5, hk_icache_insert, hk_icache_lookup, hk_icache_lookup_ino, hk_icache_rehash,
    hk_icache_remove, hk_inode_balance_dirty_pages, hk_inode_blkbits, hk_inode_block_truncate_page,
    hk_inode_cont_expand, hk_inode_data, hk_inode_dec_nlink, hk_inode_dio_wait,
    hk_inode_filemap_write_and_wait_range, hk_inode_gen, hk_inode_gid, hk_inode_inc_iversion,
    hk_inode_inc_nlink, hk_inode_ino, hk_inode_is_dirsync, hk_inode_is_sync, hk_inode_iversion,
    hk_inode_mark_dirty, hk_inode_mark_dirty_sync, hk_inode_mmb_dirty, hk_inode_mmb_invalidate,
    hk_inode_mmb_sync, hk_inode_mode, hk_inode_new, hk_inode_nlink, hk_inode_put, hk_inode_rdev,
    hk_inode_ref, hk_inode_remove_privs, hk_inode_sb, hk_inode_set_metadata_writeback,
    hk_inode_set_mode_perm, hk_inode_set_nlink, hk_inode_set_size, hk_inode_set_times_raw,
    hk_inode_set_uid_gid, hk_inode_size, hk_inode_sync_metadata, hk_inode_times,
    hk_inode_truncate_pagecache, hk_inode_truncate_setsize, hk_inode_uid, hk_inode_write_now,
    hk_name_hash_nocase, hk_rcu_inode_gid, hk_rcu_inode_ino, hk_rcu_inode_iversion,
    hk_rcu_inode_mode, hk_rcu_inode_rdev, hk_rcu_inode_uid, hk_register_fs, hk_sb_alloc_ino,
    hk_sb_bdev, hk_sb_blocksize, hk_sb_blocksize_bits, hk_sb_bread, hk_sb_flag_word, hk_sb_flags,
    hk_sb_fs_info, hk_sb_getblk, hk_sb_is_rdonly, hk_sb_min_blocksize, hk_sb_set_blocksize,
    hk_sb_set_fs_info, hk_sb_set_maxbytes, hk_sb_set_root, hk_sb_set_sync_flags, hk_sb_source,
    hk_sb_sync_filesystem, hk_simple_fsync_noflush, hk_unregister_fs, hk_vfs_create,
    hk_vfs_getxattr, hk_vfs_listxattr, hk_vfs_lookup_child, hk_vfs_lookup_path, hk_vfs_mkdir,
    hk_vfs_mknod, hk_vfs_path_clone, hk_vfs_path_put, hk_vfs_path_stat, hk_vfs_read_file,
    hk_vfs_readdir, hk_vfs_readlink, hk_vfs_removexattr, hk_vfs_rename, hk_vfs_rmdir,
    hk_vfs_setattr, hk_vfs_setxattr, hk_vfs_symlink, hk_vfs_unlink, hk_vfs_write_file,
};
use crate::blk::{Bdev, Bh, MapBh};
use crate::err::{ECHILD, EIO, ENOENT, ENOMEM, EOPNOTSUPP, ModResult, check};

/// Borrowed output emitter passed to [`FileSystem::show_options`].
pub struct OptionsEmitter {
    emit: extern "C" fn(*mut c_void, *const u8, usize),
    ctx: *mut c_void,
}

impl OptionsEmitter {
    /// Emit a mount-option fragment (e.g. `",errors=continue"`).
    pub fn emit(&mut self, s: &str) {
        if !s.is_empty() {
            (self.emit)(self.ctx, s.as_ptr(), s.len());
        }
    }
}

/// Safe lookup result returned by [`FileSystem::lookup`].
pub struct Found {
    pub inode: Option<OwnedInode>,
    pub d_time: u64,
}

impl Found {
    /// Negative dentry lookup result (`d_time == 0`).
    pub const fn none() -> Self {
        Self {
            inode: None,
            d_time: 0,
        }
    }

    /// Positive lookup result (`d_time == 0`).
    pub const fn some(inode: OwnedInode) -> Self {
        Self {
            inode: Some(inode),
            d_time: 0,
        }
    }

    /// Lookup result with explicit dentry `d_time` (e.g. vfat negative-dentry validation).
    pub const fn with_d_time(inode: Option<OwnedInode>, d_time: u64) -> Self {
        Self { inode, d_time }
    }
}

/// Result of [`FileSystem::encode_fh`].
pub enum EncodeFhResult {
    /// Encoded `words` u32 words with NFS/exportfs `handle_type`.
    Encoded { handle_type: u16, words: usize },
    /// Output slice was too small; `words_needed` u32 words required.
    TooSmall(usize),
}

/// Safe filesystem operations trait implemented by loadable `.ko` filesystems
/// (`vfat`, `ext4`).
pub trait FileSystem: 'static {
    /// NUL-terminated filesystem type name (e.g. `c"vfat"`, `c"ext4"`).
    const NAME: &'static CStr;
    /// `fs_flags` (`FS_REQUIRES_DEV`).
    const FS_FLAGS: u32 = FS_REQUIRES_DEV;
    /// Whether files support `MAP_SHARED` page cache via `get_block`.
    const MAPS_CACHE: bool = false;
    /// Whether `write_begin` uses `cont_write_begin` with `mmu_private_ptr`.
    const USE_CONT_WRITE: bool = false;
    /// Whether files support `O_DIRECT`.
    const CAN_ODIRECT: bool = false;
    /// Maximum file size in bytes (`0` = kernel default `i64::MAX as u64`).
    const MAX_FILE_SIZE: u64 = 0;

    // Capability flags selecting which optional callbacks are wired into `HkFsOps`
    // (preserving exact `Some` vs `None` kernel fallback behavior).
    const HAS_PUT_SUPER: bool = false;
    const HAS_SYNC_FS: bool = false;
    const HAS_STATFS: bool = false;
    const HAS_REMOUNT: bool = false;
    const HAS_SHOW_OPTIONS: bool = false;
    const HAS_WRITE_INODE: bool = false;
    const HAS_SYNC_INODE_METADATA: bool = false;
    const HAS_EVICT_INODE: bool = false;
    const HAS_GET_BLOCK: bool = false;
    const HAS_GET_BLOCK_BMAP: bool = false;
    const HAS_MMU_PRIVATE: bool = false;
    const HAS_WRITE_FAILED: bool = false;
    const HAS_POST_WRITE: bool = false;
    const HAS_PRE_WRITE: bool = false;
    const HAS_FSYNC: bool = false;
    const HAS_READ_INLINE_PAGE: bool = false;
    const HAS_FILE_IO: bool = false;
    const HAS_LOOKUP: bool = false;
    const HAS_READDIR: bool = false;
    const HAS_CREATE: bool = false;
    const HAS_MKDIR: bool = false;
    const HAS_MKNOD: bool = false;
    const HAS_SYMLINK: bool = false;
    const HAS_READLINK: bool = false;
    const HAS_LINK: bool = false;
    const HAS_UNLINK: bool = false;
    const HAS_RMDIR: bool = false;
    const HAS_RENAME: bool = false;
    const HAS_FALLOCATE: bool = false;
    const HAS_UPDATE_TIME: bool = false;
    const HAS_SETATTR: bool = false;
    const HAS_GETATTR: bool = false;
    const HAS_XATTRS: bool = false;
    const HAS_D_OPS: bool = false;
    const HAS_D_REVALIDATE_RCU: bool = false;
    const HAS_EXPORT_OPS: bool = false;

    fn fill_super(sb: Sb, opts: &[u8]) -> ModResult<()>;

    fn put_super(_sb: Sb) {}
    fn sync_fs(_sb: Sb, _wait: bool) -> ModResult<()> {
        Ok(())
    }
    fn statfs(_sb: Sb) -> ModResult<HkStatFs> {
        Err(EOPNOTSUPP)
    }
    fn remount(_sb: Sb, _ro: bool, _opts: &[u8]) -> ModResult<()> {
        Ok(())
    }
    fn show_options(_sb: Sb, _out: &mut OptionsEmitter) {}
    fn write_inode(_inode: Inode, _sync: bool) -> ModResult<()> {
        Ok(())
    }
    fn sync_inode_metadata(_inode: Inode, _sync: bool) -> ModResult<()> {
        Ok(())
    }
    fn evict_inode(_inode: Inode) {}

    fn get_block(_inode: Inode, _iblock: u64, _bh: MapBh, _create: bool) -> ModResult<()> {
        Err(EOPNOTSUPP)
    }
    fn get_block_bmap(_inode: Inode, _iblock: u64, _bh: MapBh) -> ModResult<()> {
        Err(EOPNOTSUPP)
    }
    fn mmu_private_ptr(_inode: Inode) -> *const AtomicU64 {
        core::ptr::null()
    }
    fn write_failed(_inode: Inode, _to: u64) {}
    fn post_write(_inode: Inode, _start: u64, _end: u64, _is_dio: bool) -> ModResult<()> {
        Ok(())
    }
    fn pre_write(_inode: Inode, _pos: u64, _len: usize) -> ModResult<()> {
        Ok(())
    }
    fn fsync(_file: File, _start: u64, _end: u64, _datasync: bool) -> ModResult<()> {
        Ok(())
    }
    fn read_inline_page(_inode: Inode, _index: u64, _dst: &mut [u8]) -> ModResult<bool> {
        Ok(false)
    }
    fn read_file(_file: File, _pos: u64, _dst: &mut [u8]) -> ModResult<usize> {
        Err(EOPNOTSUPP)
    }
    fn write_file(_file: File, _pos: u64, _src: &[u8]) -> ModResult<usize> {
        Err(EOPNOTSUPP)
    }

    fn lookup(_dir: Inode, _name: &[u8], _flags: u32) -> ModResult<Found> {
        Err(ENOENT)
    }
    fn readdir(_file: File, _ctx: &mut DirCtx) -> ModResult<()> {
        Err(EOPNOTSUPP)
    }
    fn create(_dir: Inode, _name: &[u8], _mode: u16) -> ModResult<OwnedInode> {
        Err(EOPNOTSUPP)
    }
    fn mkdir(_dir: Inode, _name: &[u8], _mode: u16) -> ModResult<OwnedInode> {
        Err(EOPNOTSUPP)
    }
    fn mknod(_dir: Inode, _name: &[u8], _mode: u16, _rdev: u64) -> ModResult<OwnedInode> {
        Err(EOPNOTSUPP)
    }
    fn symlink(_dir: Inode, _name: &[u8], _target: &[u8]) -> ModResult<OwnedInode> {
        Err(EOPNOTSUPP)
    }
    fn readlink(_inode: Inode, _buf: &mut [u8]) -> ModResult<usize> {
        Err(EOPNOTSUPP)
    }
    fn link(_dir: Inode, _name: &[u8], _inode: Inode) -> ModResult<()> {
        Err(EOPNOTSUPP)
    }
    fn unlink(_dir: Inode, _name: &[u8], _dentry: Dentry) -> ModResult<()> {
        Err(EOPNOTSUPP)
    }
    fn rmdir(_dir: Inode, _name: &[u8], _dentry: Dentry) -> ModResult<()> {
        Err(EOPNOTSUPP)
    }
    fn rename(
        _old_dir: Inode,
        _old_name: &[u8],
        _new_dir: Inode,
        _new_name: &[u8],
        _flags: u32,
    ) -> ModResult<()> {
        Err(EOPNOTSUPP)
    }
    fn fallocate(_inode: Inode, _mode: i32, _offset: u64, _len: u64) -> ModResult<()> {
        Err(EOPNOTSUPP)
    }
    fn update_time(_inode: Inode, _what: u32, _now: HkTimespec) {}
    fn setattr(_inode: Inode, _attr: &HkIattr) -> ModResult<()> {
        Err(EOPNOTSUPP)
    }
    fn getattr(_inode: Inode) -> HkInodeAttr {
        HkInodeAttr::default()
    }

    fn getxattr(_inode: Inode, _name: &[u8], _val: &mut [u8]) -> ModResult<usize> {
        Err(EOPNOTSUPP)
    }
    fn setxattr(_inode: Inode, _name: &[u8], _val: &[u8], _flags: u32) -> ModResult<()> {
        Err(EOPNOTSUPP)
    }
    fn listxattr(_inode: Inode, _buf: &mut [u8]) -> ModResult<usize> {
        Err(EOPNOTSUPP)
    }
    fn removexattr(_inode: Inode, _name: &[u8]) -> ModResult<()> {
        Err(EOPNOTSUPP)
    }

    fn d_hash(_parent: Dentry, _name: &[u8]) -> u64 {
        0
    }
    fn d_compare(_dentry: Dentry, _stored: &[u8], _name: &[u8]) -> bool {
        false
    }
    fn d_revalidate(_dir: Inode, _dentry: Dentry, _inode: Option<Inode>, _flags: u32) -> i32 {
        1
    }
    /// RCU-walk dentry revalidation (must not sleep, must not allocate or drop
    /// references; in particular, do NOT call `dentry.inode()`, which acquires
    /// and drops an `OwnedInode` — only lockless `dentry.d_time()` and
    /// `RcuInode` accessors are permitted).
    fn d_revalidate_rcu(
        _dir: RcuInode,
        _dentry: Dentry,
        _inode: Option<RcuInode>,
        _flags: u32,
    ) -> i32 {
        ECHILD
    }

    fn encode_fh(_inode: Inode, _fh: &mut [u32]) -> EncodeFhResult {
        EncodeFhResult::TooSmall(0)
    }
    fn fh_to_inode(_sb: Sb, _fh: &[u32], _fh_type: i32) -> ModResult<Option<OwnedInode>> {
        Ok(None)
    }
}

/// Registered filesystem handle; automatically unregisters on `Drop`.
pub struct FsHandle(*mut HkFsHandle);

// SAFETY: `FsHandle` is an opaque kernel pointer only passed back to `hk_unregister_fs`.
unsafe impl Send for FsHandle {}
// SAFETY: only accessed during init/exit.
unsafe impl Sync for FsHandle {}

impl FsHandle {
    /// Register a filesystem implementing [`FileSystem`], capturing the
    /// currently initializing module as owner.
    pub fn register<F: FileSystem>() -> ModResult<Self> {
        let owner = crate::sync::ModuleOwner::capture()?;
        Self::register_with_owner::<F>(Some(&owner))
    }

    /// Register a filesystem implementing [`FileSystem`] with an explicit
    /// module `owner` handle.
    pub fn register_with_owner<F: FileSystem>(
        owner: Option<&crate::sync::ModuleOwner>,
    ) -> ModResult<Self> {
        #[inline]
        fn slice_ro<'a>(ptr: *const u8, len: usize) -> &'a [u8] {
            if len == 0 || ptr.is_null() {
                &[]
            } else {
                // SAFETY: kernel passes valid readable `ptr[..len]`.
                unsafe { core::slice::from_raw_parts(ptr, len) }
            }
        }

        #[inline]
        fn slice_rw<'a>(ptr: *mut u8, len: usize) -> &'a mut [u8] {
            if len == 0 || ptr.is_null() {
                &mut []
            } else {
                // SAFETY: kernel passes valid writable `ptr[..len]`.
                unsafe { core::slice::from_raw_parts_mut(ptr, len) }
            }
        }

        extern "C" fn tramp_fill_super<F: FileSystem>(
            sb: *const HkSb,
            opts: *const u8,
            opts_len: usize,
        ) -> i32 {
            // SAFETY: kernel passes live `sb`.
            match F::fill_super(unsafe { Sb::from_raw(sb) }, slice_ro(opts, opts_len)) {
                Ok(()) => 0,
                Err(e) => e,
            }
        }

        extern "C" fn tramp_put_super<F: FileSystem>(sb: *const HkSb) {
            // SAFETY: kernel passes live `sb`.
            F::put_super(unsafe { Sb::from_raw(sb) });
        }

        extern "C" fn tramp_sync_fs<F: FileSystem>(sb: *const HkSb, wait: bool) -> i32 {
            // SAFETY: kernel passes live `sb`.
            match F::sync_fs(unsafe { Sb::from_raw(sb) }, wait) {
                Ok(()) => 0,
                Err(e) => e,
            }
        }

        extern "C" fn tramp_statfs<F: FileSystem>(sb: *const HkSb, out: *mut HkStatFs) -> i32 {
            // SAFETY: kernel passes live `sb`.
            match F::statfs(unsafe { Sb::from_raw(sb) }) {
                Ok(s) => {
                    if !out.is_null() {
                        // SAFETY: `out` is writable per kernel contract.
                        unsafe { *out = s };
                    }
                    0
                }
                Err(e) => e,
            }
        }

        extern "C" fn tramp_remount<F: FileSystem>(
            sb: *const HkSb,
            ro: bool,
            opts: *const u8,
            opts_len: usize,
        ) -> i32 {
            // SAFETY: kernel passes live `sb`.
            match F::remount(unsafe { Sb::from_raw(sb) }, ro, slice_ro(opts, opts_len)) {
                Ok(()) => 0,
                Err(e) => e,
            }
        }

        extern "C" fn tramp_show_options<F: FileSystem>(
            sb: *const HkSb,
            emit: extern "C" fn(*mut c_void, *const u8, usize),
            ctx: *mut c_void,
        ) {
            let mut out = OptionsEmitter { emit, ctx };
            // SAFETY: kernel passes live `sb`.
            F::show_options(unsafe { Sb::from_raw(sb) }, &mut out);
        }

        extern "C" fn tramp_write_inode<F: FileSystem>(inode: *const HkInode, sync: bool) -> i32 {
            // SAFETY: kernel passes live `inode`.
            match F::write_inode(unsafe { Inode::from_raw(inode) }, sync) {
                Ok(()) => 0,
                Err(e) => e,
            }
        }

        extern "C" fn tramp_sync_inode_metadata<F: FileSystem>(
            inode: *const HkInode,
            sync: bool,
        ) -> i32 {
            // SAFETY: kernel passes live `inode`.
            match F::sync_inode_metadata(unsafe { Inode::from_raw(inode) }, sync) {
                Ok(()) => 0,
                Err(e) => e,
            }
        }

        extern "C" fn tramp_evict_inode<F: FileSystem>(inode: *const HkInode) {
            // SAFETY: kernel passes live `inode`.
            F::evict_inode(unsafe { Inode::from_raw(inode) });
        }

        extern "C" fn tramp_get_block<F: FileSystem>(
            inode: *const HkInode,
            iblock: u64,
            bh: *const HkMapBh,
            create: bool,
        ) -> i32 {
            // SAFETY: kernel passes live `inode`.
            let inode = unsafe { Inode::from_raw(inode) };
            // SAFETY: kernel passes live `bh`.
            let bh = unsafe { MapBh::from_raw(bh) };
            match F::get_block(inode, iblock, bh, create) {
                Ok(()) => 0,
                Err(e) => e,
            }
        }

        extern "C" fn tramp_get_block_bmap<F: FileSystem>(
            inode: *const HkInode,
            iblock: u64,
            bh: *const HkMapBh,
        ) -> i32 {
            // SAFETY: kernel passes live `inode` and `bh`.
            match F::get_block_bmap(unsafe { Inode::from_raw(inode) }, iblock, unsafe {
                MapBh::from_raw(bh)
            }) {
                Ok(()) => 0,
                Err(e) => e,
            }
        }

        extern "C" fn tramp_mmu_private_ptr<F: FileSystem>(
            inode: *const HkInode,
        ) -> *const AtomicU64 {
            // SAFETY: kernel passes live `inode`.
            F::mmu_private_ptr(unsafe { Inode::from_raw(inode) })
        }

        extern "C" fn tramp_write_failed<F: FileSystem>(inode: *const HkInode, to: u64) {
            // SAFETY: kernel passes live `inode`.
            F::write_failed(unsafe { Inode::from_raw(inode) }, to);
        }

        extern "C" fn tramp_post_write<F: FileSystem>(
            inode: *const HkInode,
            start: u64,
            end: u64,
            is_dio: bool,
        ) -> i32 {
            // SAFETY: kernel passes live `inode`.
            match F::post_write(unsafe { Inode::from_raw(inode) }, start, end, is_dio) {
                Ok(()) => 0,
                Err(e) => e,
            }
        }

        extern "C" fn tramp_pre_write<F: FileSystem>(
            inode: *const HkInode,
            pos: u64,
            len: usize,
        ) -> i32 {
            // SAFETY: kernel passes live `inode`.
            match F::pre_write(unsafe { Inode::from_raw(inode) }, pos, len) {
                Ok(()) => 0,
                Err(e) => e,
            }
        }

        extern "C" fn tramp_fsync<F: FileSystem>(
            file: *const HkFile,
            start: u64,
            end: u64,
            datasync: bool,
        ) -> i32 {
            // SAFETY: kernel passes live `file`.
            match F::fsync(unsafe { File::from_raw(file) }, start, end, datasync) {
                Ok(()) => 0,
                Err(e) => e,
            }
        }

        extern "C" fn tramp_read_inline_page<F: FileSystem>(
            inode: *const HkInode,
            index: u64,
            dst: *mut u8,
            len: usize,
        ) -> i32 {
            // SAFETY: kernel passes live `inode`.
            let inode = unsafe { Inode::from_raw(inode) };
            match F::read_inline_page(inode, index, slice_rw(dst, len)) {
                Ok(true) => 1,
                Ok(false) => 0,
                Err(e) => e,
            }
        }

        extern "C" fn tramp_read_file<F: FileSystem>(
            file: *const HkFile,
            pos: u64,
            dst: *mut u8,
            len: usize,
        ) -> isize {
            // SAFETY: kernel passes live `file`.
            match F::read_file(unsafe { File::from_raw(file) }, pos, slice_rw(dst, len)) {
                Ok(n) => n as isize,
                Err(e) => e as isize,
            }
        }

        extern "C" fn tramp_write_file<F: FileSystem>(
            file: *const HkFile,
            pos: u64,
            src: *const u8,
            len: usize,
        ) -> isize {
            // SAFETY: kernel passes live `file`.
            match F::write_file(unsafe { File::from_raw(file) }, pos, slice_ro(src, len)) {
                Ok(n) => n as isize,
                Err(e) => e as isize,
            }
        }

        extern "C" fn tramp_lookup<F: FileSystem>(
            dir: *const HkInode,
            name: *const u8,
            len: usize,
            flags: u32,
            out: *mut HkFound,
        ) -> i32 {
            // SAFETY: kernel passes live `dir`.
            match F::lookup(unsafe { Inode::from_raw(dir) }, slice_ro(name, len), flags) {
                Ok(found) => {
                    if !out.is_null() {
                        // SAFETY: `out` is writable per kernel contract.
                        unsafe {
                            *out = HkFound {
                                inode: found
                                    .inode
                                    .map_or(core::ptr::null_mut(), OwnedInode::into_raw),
                                d_time: found.d_time,
                            };
                        }
                    }
                    0
                }
                Err(e) => e,
            }
        }

        extern "C" fn tramp_readdir<F: FileSystem>(file: *const HkFile, ctx: *mut HkDirCtx) -> i32 {
            // SAFETY: kernel passes live `ctx`.
            let mut dir_ctx = unsafe { DirCtx::from_raw(ctx) };
            // SAFETY: kernel passes live `file`.
            match F::readdir(unsafe { File::from_raw(file) }, &mut dir_ctx) {
                Ok(()) => 0,
                Err(e) => e,
            }
        }

        extern "C" fn tramp_create<F: FileSystem>(
            dir: *const HkInode,
            name: *const u8,
            len: usize,
            mode: u16,
            err_out: *mut i32,
        ) -> *mut HkInode {
            // SAFETY: kernel passes live `dir`.
            match F::create(unsafe { Inode::from_raw(dir) }, slice_ro(name, len), mode) {
                Ok(i) => i.into_raw(),
                Err(e) => {
                    if !err_out.is_null() {
                        // SAFETY: `err_out` is writable.
                        unsafe { *err_out = e };
                    }
                    core::ptr::null_mut()
                }
            }
        }

        extern "C" fn tramp_mkdir<F: FileSystem>(
            dir: *const HkInode,
            name: *const u8,
            len: usize,
            mode: u16,
            err_out: *mut i32,
        ) -> *mut HkInode {
            // SAFETY: kernel passes live `dir`.
            match F::mkdir(unsafe { Inode::from_raw(dir) }, slice_ro(name, len), mode) {
                Ok(i) => i.into_raw(),
                Err(e) => {
                    if !err_out.is_null() {
                        // SAFETY: `err_out` is writable.
                        unsafe { *err_out = e };
                    }
                    core::ptr::null_mut()
                }
            }
        }

        extern "C" fn tramp_mknod<F: FileSystem>(
            dir: *const HkInode,
            name: *const u8,
            len: usize,
            mode: u16,
            rdev: u64,
            err_out: *mut i32,
        ) -> *mut HkInode {
            // SAFETY: kernel passes live `dir`.
            let dir = unsafe { Inode::from_raw(dir) };
            match F::mknod(dir, slice_ro(name, len), mode, rdev) {
                Ok(i) => i.into_raw(),
                Err(e) => {
                    if !err_out.is_null() {
                        // SAFETY: `err_out` is writable.
                        unsafe { *err_out = e };
                    }
                    core::ptr::null_mut()
                }
            }
        }

        extern "C" fn tramp_symlink<F: FileSystem>(
            dir: *const HkInode,
            name: *const u8,
            len: usize,
            target: *const u8,
            target_len: usize,
            err_out: *mut i32,
        ) -> *mut HkInode {
            // SAFETY: kernel passes live `dir`.
            let dir = unsafe { Inode::from_raw(dir) };
            match F::symlink(dir, slice_ro(name, len), slice_ro(target, target_len)) {
                Ok(i) => i.into_raw(),
                Err(e) => {
                    if !err_out.is_null() {
                        // SAFETY: `err_out` is writable.
                        unsafe { *err_out = e };
                    }
                    core::ptr::null_mut()
                }
            }
        }

        extern "C" fn tramp_readlink<F: FileSystem>(
            inode: *const HkInode,
            buf: *mut u8,
            cap: usize,
        ) -> isize {
            // SAFETY: kernel passes live `inode`.
            match F::readlink(unsafe { Inode::from_raw(inode) }, slice_rw(buf, cap)) {
                Ok(n) => n as isize,
                Err(e) => e as isize,
            }
        }

        extern "C" fn tramp_link<F: FileSystem>(
            dir: *const HkInode,
            name: *const u8,
            len: usize,
            inode: *const HkInode,
        ) -> i32 {
            // SAFETY: kernel passes live `dir`.
            let dir = unsafe { Inode::from_raw(dir) };
            // SAFETY: kernel passes live `inode`.
            let inode = unsafe { Inode::from_raw(inode) };
            match F::link(dir, slice_ro(name, len), inode) {
                Ok(()) => 0,
                Err(e) => e,
            }
        }

        extern "C" fn tramp_unlink<F: FileSystem>(
            dir: *const HkInode,
            name: *const u8,
            len: usize,
            dentry: *const HkDentry,
        ) -> i32 {
            // SAFETY: kernel passes live `dir`.
            let dir = unsafe { Inode::from_raw(dir) };
            // SAFETY: kernel passes live `dentry`.
            let dentry = unsafe { Dentry::from_raw(dentry) };
            match F::unlink(dir, slice_ro(name, len), dentry) {
                Ok(()) => 0,
                Err(e) => e,
            }
        }

        extern "C" fn tramp_rmdir<F: FileSystem>(
            dir: *const HkInode,
            name: *const u8,
            len: usize,
            dentry: *const HkDentry,
        ) -> i32 {
            // SAFETY: kernel passes live `dir`.
            let dir = unsafe { Inode::from_raw(dir) };
            // SAFETY: kernel passes live `dentry`.
            let dentry = unsafe { Dentry::from_raw(dentry) };
            match F::rmdir(dir, slice_ro(name, len), dentry) {
                Ok(()) => 0,
                Err(e) => e,
            }
        }

        extern "C" fn tramp_rename<F: FileSystem>(
            old_dir: *const HkInode,
            old_name: *const u8,
            old_len: usize,
            new_dir: *const HkInode,
            new_name: *const u8,
            new_len: usize,
            flags: u32,
        ) -> i32 {
            // SAFETY: kernel passes live `old_dir`.
            let old_dir = unsafe { Inode::from_raw(old_dir) };
            // SAFETY: kernel passes live `new_dir`.
            let new_dir = unsafe { Inode::from_raw(new_dir) };
            match F::rename(
                old_dir,
                slice_ro(old_name, old_len),
                new_dir,
                slice_ro(new_name, new_len),
                flags,
            ) {
                Ok(()) => 0,
                Err(e) => e,
            }
        }

        extern "C" fn tramp_fallocate<F: FileSystem>(
            inode: *const HkInode,
            mode: i32,
            offset: u64,
            len: u64,
        ) -> i32 {
            // SAFETY: kernel passes live `inode`.
            match F::fallocate(unsafe { Inode::from_raw(inode) }, mode, offset, len) {
                Ok(()) => 0,
                Err(e) => e,
            }
        }

        extern "C" fn tramp_update_time<F: FileSystem>(
            inode: *const HkInode,
            what: u32,
            now: HkTimespec,
        ) {
            // SAFETY: kernel passes live `inode`.
            F::update_time(unsafe { Inode::from_raw(inode) }, what, now);
        }

        extern "C" fn tramp_setattr<F: FileSystem>(
            inode: *const HkInode,
            attr: *const HkIattr,
        ) -> i32 {
            // SAFETY: kernel passes live `inode` and `attr`.
            match F::setattr(unsafe { Inode::from_raw(inode) }, unsafe { &*attr }) {
                Ok(()) => 0,
                Err(e) => e,
            }
        }

        extern "C" fn tramp_getattr<F: FileSystem>(inode: *const HkInode, out: *mut HkInodeAttr) {
            // SAFETY: kernel passes live `inode`.
            let attr = F::getattr(unsafe { Inode::from_raw(inode) });
            if !out.is_null() {
                // SAFETY: `out` is writable per kernel contract.
                unsafe { *out = attr };
            }
        }

        extern "C" fn tramp_getxattr<F: FileSystem>(
            inode: *const HkInode,
            name: *const u8,
            name_len: usize,
            val: *mut u8,
            val_len: usize,
        ) -> isize {
            // SAFETY: kernel passes live `inode`.
            let inode = unsafe { Inode::from_raw(inode) };
            match F::getxattr(inode, slice_ro(name, name_len), slice_rw(val, val_len)) {
                Ok(n) => n as isize,
                Err(e) => e as isize,
            }
        }

        extern "C" fn tramp_setxattr<F: FileSystem>(
            inode: *const HkInode,
            name: *const u8,
            name_len: usize,
            val: *const u8,
            val_len: usize,
            flags: u32,
        ) -> i32 {
            // SAFETY: kernel passes live `inode`.
            let inode = unsafe { Inode::from_raw(inode) };
            match F::setxattr(
                inode,
                slice_ro(name, name_len),
                slice_ro(val, val_len),
                flags,
            ) {
                Ok(()) => 0,
                Err(e) => e,
            }
        }

        extern "C" fn tramp_listxattr<F: FileSystem>(
            inode: *const HkInode,
            buf: *mut u8,
            buf_len: usize,
        ) -> isize {
            // SAFETY: kernel passes live `inode`.
            match F::listxattr(unsafe { Inode::from_raw(inode) }, slice_rw(buf, buf_len)) {
                Ok(n) => n as isize,
                Err(e) => e as isize,
            }
        }

        extern "C" fn tramp_removexattr<F: FileSystem>(
            inode: *const HkInode,
            name: *const u8,
            name_len: usize,
        ) -> i32 {
            // SAFETY: kernel passes live `inode`.
            match F::removexattr(unsafe { Inode::from_raw(inode) }, slice_ro(name, name_len)) {
                Ok(()) => 0,
                Err(e) => e,
            }
        }

        extern "C" fn tramp_d_hash<F: FileSystem>(
            parent: *const HkDentry,
            name: *const u8,
            len: usize,
        ) -> u64 {
            // SAFETY: kernel passes live `parent`.
            F::d_hash(unsafe { Dentry::from_raw(parent) }, slice_ro(name, len))
        }

        extern "C" fn tramp_d_compare<F: FileSystem>(
            dentry: *const HkDentry,
            stored: *const u8,
            stored_len: usize,
            name: *const u8,
            name_len: usize,
        ) -> bool {
            // SAFETY: kernel passes live `dentry`.
            F::d_compare(
                unsafe { Dentry::from_raw(dentry) },
                slice_ro(stored, stored_len),
                slice_ro(name, name_len),
            )
        }

        extern "C" fn tramp_d_revalidate<F: FileSystem>(
            dir: *const HkInode,
            dentry: *const HkDentry,
            inode: *const HkInode,
            flags: u32,
        ) -> i32 {
            // SAFETY: kernel passes live `dir` and `dentry`; `inode` may be null for negative dentries.
            let dir_ref = unsafe { Inode::from_raw(dir) };
            // SAFETY: `dentry` is live.
            let dentry_ref = unsafe { Dentry::from_raw(dentry) };
            let inode_opt = if inode.is_null() {
                None
            } else {
                // SAFETY: non-null `inode` is live.
                Some(unsafe { Inode::from_raw(inode) })
            };
            F::d_revalidate(dir_ref, dentry_ref, inode_opt, flags)
        }

        extern "C" fn tramp_d_revalidate_rcu<F: FileSystem>(
            dir: *const HkRcuInode,
            dentry: *const HkDentry,
            inode: *const HkRcuInode,
            flags: u32,
        ) -> i32 {
            // SAFETY: kernel passes valid RCU-borrowed `dir` and `dentry`; `inode` may be null.
            let dir_ref = unsafe { RcuInode::from_raw(dir) };
            // SAFETY: `dentry` is live under the RCU guard.
            let dentry_ref = unsafe { Dentry::from_raw(dentry) };
            let inode_opt = if inode.is_null() {
                None
            } else {
                // SAFETY: non-null `inode` is valid under the RCU guard.
                Some(unsafe { RcuInode::from_raw(inode) })
            };
            F::d_revalidate_rcu(dir_ref, dentry_ref, inode_opt, flags)
        }

        extern "C" fn tramp_encode_fh<F: FileSystem>(
            inode: *const HkInode,
            fh: *mut u32,
            max_words: usize,
        ) -> i32 {
            let slice = if max_words == 0 || fh.is_null() {
                &mut [][..]
            } else {
                // SAFETY: kernel passes writable `fh[..max_words]`.
                unsafe { core::slice::from_raw_parts_mut(fh, max_words) }
            };
            // SAFETY: kernel passes live `inode`.
            match F::encode_fh(unsafe { Inode::from_raw(inode) }, slice) {
                EncodeFhResult::Encoded { handle_type, words } => {
                    (i32::from(handle_type) << 16) | (words as i32)
                }
                EncodeFhResult::TooSmall(needed) => -(needed as i32),
            }
        }

        extern "C" fn tramp_fh_to_inode<F: FileSystem>(
            sb: *const HkSb,
            fh: *const u32,
            words: usize,
            fh_type: i32,
            err_out: *mut i32,
        ) -> *mut HkInode {
            let slice = if words == 0 || fh.is_null() {
                &[][..]
            } else {
                // SAFETY: kernel passes readable `fh[..words]`.
                unsafe { core::slice::from_raw_parts(fh, words) }
            };
            // SAFETY: kernel passes live `sb`.
            match F::fh_to_inode(unsafe { Sb::from_raw(sb) }, slice, fh_type) {
                Ok(Some(i)) => i.into_raw(),
                Ok(None) => core::ptr::null_mut(),
                Err(e) => {
                    if !err_out.is_null() {
                        // SAFETY: `err_out` is writable.
                        unsafe { *err_out = e };
                    }
                    core::ptr::null_mut()
                }
            }
        }

        let mut ops = HkFsOps::new(
            F::NAME.as_ptr().cast::<u8>(),
            F::FS_FLAGS,
            tramp_fill_super::<F>,
        );
        ops.maps_cache = u8::from(F::MAPS_CACHE);
        ops.use_cont_write = u8::from(F::USE_CONT_WRITE);
        ops.can_odirect = u8::from(F::CAN_ODIRECT);
        ops.max_file_size = F::MAX_FILE_SIZE;
        if F::HAS_PUT_SUPER {
            ops.put_super = Some(tramp_put_super::<F>);
        }
        if F::HAS_SYNC_FS {
            ops.sync_fs = Some(tramp_sync_fs::<F>);
        }
        if F::HAS_STATFS {
            ops.statfs = Some(tramp_statfs::<F>);
        }
        if F::HAS_REMOUNT {
            ops.remount = Some(tramp_remount::<F>);
        }
        if F::HAS_SHOW_OPTIONS {
            ops.show_options = Some(tramp_show_options::<F>);
        }
        if F::HAS_WRITE_INODE {
            ops.write_inode = Some(tramp_write_inode::<F>);
        }
        if F::HAS_SYNC_INODE_METADATA {
            ops.sync_inode_metadata = Some(tramp_sync_inode_metadata::<F>);
        }
        if F::HAS_EVICT_INODE {
            ops.evict_inode = Some(tramp_evict_inode::<F>);
        }
        if F::HAS_GET_BLOCK {
            ops.get_block = Some(tramp_get_block::<F>);
        }
        if F::HAS_GET_BLOCK_BMAP {
            ops.get_block_bmap = Some(tramp_get_block_bmap::<F>);
        }
        if F::HAS_MMU_PRIVATE {
            ops.mmu_private_ptr = Some(tramp_mmu_private_ptr::<F>);
        }
        if F::HAS_WRITE_FAILED {
            ops.write_failed = Some(tramp_write_failed::<F>);
        }
        if F::HAS_POST_WRITE {
            ops.post_write = Some(tramp_post_write::<F>);
        }
        if F::HAS_PRE_WRITE {
            ops.pre_write = Some(tramp_pre_write::<F>);
        }
        if F::HAS_FSYNC {
            ops.fsync = Some(tramp_fsync::<F>);
        }
        if F::HAS_READ_INLINE_PAGE {
            ops.read_inline_page = Some(tramp_read_inline_page::<F>);
        }
        if F::HAS_FILE_IO {
            ops.read_file = Some(tramp_read_file::<F>);
            ops.write_file = Some(tramp_write_file::<F>);
        }
        if F::HAS_LOOKUP {
            ops.lookup = Some(tramp_lookup::<F>);
        }
        if F::HAS_READDIR {
            ops.readdir = Some(tramp_readdir::<F>);
        }
        if F::HAS_CREATE {
            ops.create = Some(tramp_create::<F>);
        }
        if F::HAS_MKDIR {
            ops.mkdir = Some(tramp_mkdir::<F>);
        }
        if F::HAS_MKNOD {
            ops.mknod = Some(tramp_mknod::<F>);
        }
        if F::HAS_SYMLINK {
            ops.symlink = Some(tramp_symlink::<F>);
        }
        if F::HAS_READLINK {
            ops.readlink = Some(tramp_readlink::<F>);
        }
        if F::HAS_LINK {
            ops.link = Some(tramp_link::<F>);
        }
        if F::HAS_UNLINK {
            ops.unlink = Some(tramp_unlink::<F>);
        }
        if F::HAS_RMDIR {
            ops.rmdir = Some(tramp_rmdir::<F>);
        }
        if F::HAS_RENAME {
            ops.rename = Some(tramp_rename::<F>);
        }
        if F::HAS_FALLOCATE {
            ops.fallocate = Some(tramp_fallocate::<F>);
        }
        if F::HAS_UPDATE_TIME {
            ops.update_time = Some(tramp_update_time::<F>);
        }
        if F::HAS_SETATTR {
            ops.setattr = Some(tramp_setattr::<F>);
        }
        if F::HAS_GETATTR {
            ops.getattr = Some(tramp_getattr::<F>);
        }
        if F::HAS_XATTRS {
            ops.getxattr = Some(tramp_getxattr::<F>);
            ops.setxattr = Some(tramp_setxattr::<F>);
            ops.listxattr = Some(tramp_listxattr::<F>);
            ops.removexattr = Some(tramp_removexattr::<F>);
        }
        if F::HAS_D_OPS || F::HAS_D_REVALIDATE_RCU {
            ops.d_ops = HkDentryOps {
                d_hash: F::HAS_D_OPS.then_some(tramp_d_hash::<F>),
                d_compare: F::HAS_D_OPS.then_some(tramp_d_compare::<F>),
                d_revalidate: F::HAS_D_OPS.then_some(tramp_d_revalidate::<F>),
                d_revalidate_rcu: F::HAS_D_REVALIDATE_RCU.then_some(tramp_d_revalidate_rcu::<F>),
            };
        }
        if F::HAS_EXPORT_OPS {
            ops.export_ops = HkExportOps {
                encode_fh: Some(tramp_encode_fh::<F>),
                fh_to_inode: Some(tramp_fh_to_inode::<F>),
            };
        }

        let owner_ptr = owner.map_or(core::ptr::null(), crate::sync::ModuleOwner::as_ptr);
        // SAFETY: `ops.name` is `'static` CStr and all function pointers are static
        // monomorphizations for `F`; `owner_ptr` is null or live; `hk_register_fs`
        // copies `ops` by value.
        let h = unsafe { hk_register_fs(owner_ptr, &raw const ops) };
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

impl Drop for FsHandle {
    fn drop(&mut self) {
        let _ = self.unregister();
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

    /// Copy the mount source string (e.g. `10.0.2.100:/`) from `sb`.
    pub fn source(self) -> ModResult<Vec<u8>> {
        // SAFETY: `self.0` is valid; zero-cap query returns total length.
        let len = unsafe { hk_sb_source(self.0, core::ptr::null_mut(), 0) };
        let mut buf = Vec::new();
        buf.try_reserve_exact(len).map_err(|_| ENOMEM)?;
        buf.resize(len, 0);
        if len > 0 {
            // SAFETY: `self.0` is valid and `buf` has `len` writable bytes.
            unsafe { hk_sb_source(self.0, buf.as_mut_ptr(), len) };
        }
        Ok(buf)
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

/// RCU-borrowed inode handle passed into [`FileSystem::d_revalidate_rcu`].
///
/// Exposes only the drop-glue-free fields (`ino`, `mode`, `uid`, `gid`,
/// `iversion`, `rdev`) that remain valid concurrently with `destroy_inode`.
/// Private module inode data is intentionally not exposed here because
/// `evict_inode` frees it synchronously before the RCU grace period.
#[derive(Clone, Copy)]
pub struct RcuInode(*const HkRcuInode);

impl RcuInode {
    /// Wrap a borrowed `*const HkRcuInode` from a `d_revalidate_rcu` callback.
    ///
    /// # Safety
    /// `ptr` must be valid for the duration of the RCU callback.
    pub unsafe fn from_raw(ptr: *const HkRcuInode) -> Self {
        Self(ptr)
    }

    pub fn ino(self) -> u64 {
        // SAFETY: `self.0` is valid under the RCU guard.
        unsafe { hk_rcu_inode_ino(self.0) }
    }

    pub fn mode(self) -> u16 {
        // SAFETY: `self.0` is valid under the RCU guard.
        unsafe { hk_rcu_inode_mode(self.0) }
    }

    pub fn uid(self) -> u32 {
        // SAFETY: `self.0` is valid under the RCU guard.
        unsafe { hk_rcu_inode_uid(self.0) }
    }

    pub fn gid(self) -> u32 {
        // SAFETY: `self.0` is valid under the RCU guard.
        unsafe { hk_rcu_inode_gid(self.0) }
    }

    pub fn iversion(self) -> u64 {
        // SAFETY: `self.0` is valid under the RCU guard.
        unsafe { hk_rcu_inode_iversion(self.0) }
    }

    pub fn rdev(self) -> u64 {
        // SAFETY: `self.0` is valid under the RCU guard.
        unsafe { hk_rcu_inode_rdev(self.0) }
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

/// Owned handle to a pinned kernel VFS `Path`, for stackable filesystems
/// such as `overlay.ko`.
pub struct VfsPath(*mut HkVfsPath);

// SAFETY: `HkVfsPath` owns a `Box<Path>` (`MountRef` + `DentryRef`), both `Send + Sync`.
unsafe impl Send for VfsPath {}
// SAFETY: all VFS operations synchronize internally through kernel VFS locks.
unsafe impl Sync for VfsPath {}

impl Clone for VfsPath {
    fn clone(&self) -> Self {
        // SAFETY: `self.0` is a live `HkVfsPath`.
        let p = unsafe { hk_vfs_path_clone(self.0) };
        assert!(!p.is_null(), "hk_vfs_path_clone OOM");
        Self(p)
    }
}

impl Drop for VfsPath {
    fn drop(&mut self) {
        // SAFETY: `self.0` is an owned pointer from `hk_vfs_*`.
        unsafe { hk_vfs_path_put(self.0) };
    }
}

impl VfsPath {
    /// Resolve an absolute or relative VFS path string.
    pub fn lookup(path: &[u8], follow: bool) -> ModResult<Self> {
        let mut err = 0i32;
        // SAFETY: `path` is readable; `err` is writable.
        let p = unsafe { hk_vfs_lookup_path(path.as_ptr(), path.len(), follow, &raw mut err) };
        if p.is_null() {
            Err(if err < 0 { err } else { EIO })
        } else {
            Ok(Self(p))
        }
    }

    /// Look up direct child `name` inside directory `self`.
    pub fn lookup_child(&self, name: &[u8]) -> ModResult<Self> {
        let mut err = 0i32;
        // SAFETY: `self.0` is live; `name` readable; `err` writable.
        let p = unsafe { hk_vfs_lookup_child(self.0, name.as_ptr(), name.len(), &raw mut err) };
        if p.is_null() {
            Err(if err < 0 { err } else { ENOENT })
        } else {
            Ok(Self(p))
        }
    }

    /// Query inode metadata of `self`.
    pub fn stat(&self) -> ModResult<HkVfsStat> {
        let mut out = HkVfsStat::default();
        // SAFETY: `self.0` is live and `out` is writable.
        check(unsafe { hk_vfs_path_stat(self.0, &raw mut out) })?;
        Ok(out)
    }

    /// Read bytes from regular file `self` starting at `pos`.
    pub fn read_at(&self, pos: u64, dst: &mut [u8]) -> ModResult<usize> {
        // SAFETY: `self.0` is live; `dst` writable.
        let n = unsafe { hk_vfs_read_file(self.0, pos, dst.as_mut_ptr(), dst.len()) };
        if n < 0 { Err(n as i32) } else { Ok(n as usize) }
    }

    /// Write bytes to regular file `self` starting at `pos`.
    pub fn write_at(&self, pos: u64, src: &[u8], trunc: bool) -> ModResult<usize> {
        // SAFETY: `self.0` is live; `src` readable.
        let n = unsafe { hk_vfs_write_file(self.0, pos, src.as_ptr(), src.len(), trunc) };
        if n < 0 { Err(n as i32) } else { Ok(n as usize) }
    }

    /// Create a regular file child in directory `self`.
    pub fn create(&self, name: &[u8], mode: u16) -> ModResult<Self> {
        let mut err = 0i32;
        // SAFETY: `self.0` is live; `name` readable.
        let p = unsafe { hk_vfs_create(self.0, name.as_ptr(), name.len(), mode, &raw mut err) };
        if p.is_null() {
            Err(if err < 0 { err } else { EIO })
        } else {
            Ok(Self(p))
        }
    }

    /// Create a subdirectory child in directory `self`.
    pub fn mkdir(&self, name: &[u8], mode: u16) -> ModResult<Self> {
        let mut err = 0i32;
        // SAFETY: `self.0` is live; `name` readable.
        let p = unsafe { hk_vfs_mkdir(self.0, name.as_ptr(), name.len(), mode, &raw mut err) };
        if p.is_null() {
            Err(if err < 0 { err } else { EIO })
        } else {
            Ok(Self(p))
        }
    }

    /// Create a special node (such as char(0,0) whiteout) in directory `self`.
    pub fn mknod(&self, name: &[u8], mode: u16, rdev: u64) -> ModResult<Self> {
        let mut err = 0i32;
        // SAFETY: `self.0` is live; `name` readable.
        let p =
            unsafe { hk_vfs_mknod(self.0, name.as_ptr(), name.len(), mode, rdev, &raw mut err) };
        if p.is_null() {
            Err(if err < 0 { err } else { EIO })
        } else {
            Ok(Self(p))
        }
    }

    /// Create a symlink child in directory `self`.
    pub fn symlink(&self, name: &[u8], target: &[u8]) -> ModResult<Self> {
        let mut err = 0i32;
        // SAFETY: `self.0` is live; `name` and `target` readable.
        let p = unsafe {
            hk_vfs_symlink(
                self.0,
                name.as_ptr(),
                name.len(),
                target.as_ptr(),
                target.len(),
                &raw mut err,
            )
        };
        if p.is_null() {
            Err(if err < 0 { err } else { EIO })
        } else {
            Ok(Self(p))
        }
    }

    /// Read symlink target into `buf`.
    pub fn readlink(&self, buf: &mut [u8]) -> ModResult<usize> {
        // SAFETY: `self.0` is live; `buf` writable.
        let n = unsafe { hk_vfs_readlink(self.0, buf.as_mut_ptr(), buf.len()) };
        if n < 0 { Err(n as i32) } else { Ok(n as usize) }
    }

    /// Unlink child `name` from directory `self`.
    pub fn unlink(&self, name: &[u8]) -> ModResult<()> {
        // SAFETY: `self.0` is live; `name` readable.
        check(unsafe { hk_vfs_unlink(self.0, name.as_ptr(), name.len()) })
    }

    /// Remove empty subdirectory `name` from directory `self`.
    pub fn rmdir(&self, name: &[u8]) -> ModResult<()> {
        // SAFETY: `self.0` is live; `name` readable.
        check(unsafe { hk_vfs_rmdir(self.0, name.as_ptr(), name.len()) })
    }

    /// Rename `old_name` in `self` to `new_name` in `new_dir`.
    pub fn rename(
        &self,
        old_name: &[u8],
        new_dir: &VfsPath,
        new_name: &[u8],
        flags: u32,
    ) -> ModResult<()> {
        // SAFETY: both paths and names are valid.
        check(unsafe {
            hk_vfs_rename(
                self.0,
                old_name.as_ptr(),
                old_name.len(),
                new_dir.0,
                new_name.as_ptr(),
                new_name.len(),
                flags,
            )
        })
    }

    /// Apply `attr` to `self`'s inode.
    pub fn setattr(&self, attr: &HkIattr) -> ModResult<()> {
        // SAFETY: `self.0` is live and `attr` is readable.
        check(unsafe { hk_vfs_setattr(self.0, core::ptr::from_ref(attr)) })
    }

    /// Get extended attribute `name` into `val`.
    pub fn getxattr(&self, name: &[u8], val: &mut [u8]) -> ModResult<usize> {
        // SAFETY: `self.0` is live; slices are valid.
        let n = unsafe {
            hk_vfs_getxattr(
                self.0,
                name.as_ptr(),
                name.len(),
                val.as_mut_ptr(),
                val.len(),
            )
        };
        if n < 0 { Err(n as i32) } else { Ok(n as usize) }
    }

    /// Set extended attribute `name` on `self`.
    pub fn setxattr(&self, name: &[u8], val: &[u8], flags: u32) -> ModResult<()> {
        // SAFETY: `self.0` is live; slices are valid.
        check(unsafe {
            hk_vfs_setxattr(
                self.0,
                name.as_ptr(),
                name.len(),
                val.as_ptr(),
                val.len(),
                flags,
            )
        })
    }

    /// List extended attribute names of `self`.
    pub fn listxattr(&self, buf: &mut [u8]) -> ModResult<usize> {
        // SAFETY: `self.0` is live; `buf` writable.
        let n = unsafe { hk_vfs_listxattr(self.0, buf.as_mut_ptr(), buf.len()) };
        if n < 0 { Err(n as i32) } else { Ok(n as usize) }
    }

    /// Remove extended attribute `name` from `self`.
    pub fn removexattr(&self, name: &[u8]) -> ModResult<()> {
        // SAFETY: `self.0` is live; `name` readable.
        check(unsafe { hk_vfs_removexattr(self.0, name.as_ptr(), name.len()) })
    }

    /// Enumerate entries in directory `self`.
    pub fn readdir<F: FnMut(&[u8], u64, u8) -> bool>(&self, mut f: F) -> ModResult<()> {
        extern "C" fn tramp<F: FnMut(&[u8], u64, u8) -> bool>(
            ctx: *mut c_void,
            name: *const u8,
            name_len: usize,
            ino: u64,
            dtype: u8,
        ) -> bool {
            // SAFETY: `ctx` points to our local closure `f` for the duration of `hk_vfs_readdir`.
            let f = unsafe { &mut *ctx.cast::<F>() };
            let slice = if name_len == 0 || name.is_null() {
                &[]
            } else {
                // SAFETY: kernel passes readable `name[..name_len]`.
                unsafe { core::slice::from_raw_parts(name, name_len) }
            };
            f(slice, ino, dtype)
        }
        // SAFETY: `self.0` is live; `tramp::<F>` matches `&mut f`.
        check(unsafe { hk_vfs_readdir(self.0, tramp::<F>, core::ptr::from_mut(&mut f).cast()) })
    }
}
