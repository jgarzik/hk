//! `#[repr(C)]` ABI types shared across the kernel / filesystem `.ko` boundary.
//!
//! `tools/genmodcrc.py` hashes exported kernel symbols from kernel DWARF and
//! stamps `.ko` modules with matching CRCs by symbol name at build time
//! (catching stale `.ko` builds, not declaration drift between separate files).
//! Keep layouts aligned with `modules/hk_mod/abi.rs` until unified into a
//! shared leaf ABI crate.

use core::ffi::c_void;

/// Opaque handle to a kernel `SuperBlock` (`&SuperBlock` borrowed or `Arc` owned per API).
#[repr(C)]
pub struct HkSb {
    _opaque: [u8; 0],
}

/// Opaque handle to a kernel `Inode`.
#[repr(C)]
pub struct HkInode {
    _opaque: [u8; 0],
}

/// Opaque handle to a kernel `Dentry`.
#[repr(C)]
pub struct HkDentry {
    _opaque: [u8; 0],
}

/// Opaque handle to a kernel `File`.
#[repr(C)]
pub struct HkFile {
    _opaque: [u8; 0],
}

/// Opaque handle to a kernel `BlockDevice`.
#[repr(C)]
pub struct HkBdev {
    _opaque: [u8; 0],
}

/// Opaque handle to a kernel `BufferHead` (`BhRef` owned or `&BufferHead` borrowed per API).
#[repr(C)]
pub struct HkBh {
    _opaque: [u8; 0],
}

/// Opaque handle to a kernel `DirContext`.
#[repr(C)]
pub struct HkDirCtx {
    _opaque: [u8; 0],
}

/// Opaque handle to a registered module filesystem.
#[repr(C)]
pub struct HkFsHandle {
    _opaque: [u8; 0],
}

/// Opaque handle to a kernel sleeping `sync::Mutex<()>`.
#[repr(C)]
pub struct HkSleepMutex {
    _opaque: [u8; 0],
}

/// Opaque handle to a kernel `sync::spin::Mutex<()>` (tracked by lockdep).
#[repr(C)]
pub struct HkSpinLock {
    _opaque: [u8; 0],
}

/// Timestamp across the module boundary (matches `crate::time::Timespec`).
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct HkTimespec {
    pub sec: i64,
    pub nsec: i64,
}

/// Filesystem statistics across the module boundary (matches `fs::superblock::StatFs`).
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct HkStatFs {
    pub f_type: i64,
    pub f_bsize: u64,
    pub f_blocks: u64,
    pub f_bfree: u64,
    pub f_bavail: u64,
    pub f_files: u64,
    pub f_ffree: u64,
    pub f_namelen: u64,
    pub f_frsize: u64,
}

/// Inode attribute override output for `getattr`.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct HkInodeAttr {
    pub valid_mask: u32,
    pub _pad: u32,
    pub blocks: u64,
    pub blksize: u32,
    pub _pad2: u32,
}

pub const HK_ATTR_BLOCKS: u32 = 1 << 0;
pub const HK_ATTR_BLKSIZE: u32 = 1 << 1;

/// Lookup result for `lookup_neg`: optional owned `HkInode` + dentry `d_time`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct HkFound {
    pub inode: *mut HkInode,
    pub d_time: u64,
}

/// Time update kind (matches `fs::inode::TimeUpdate`).
pub const HK_TIME_ATIME: u32 = 0;
pub const HK_TIME_MTIME_CTIME: u32 = 1;

/// Dentry operations for filesystems with custom name semantics (e.g. vfat CI).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct HkDentryOps {
    pub d_hash: Option<extern "C" fn(parent: *const HkDentry, name: *const u8, len: usize) -> u64>,
    pub d_compare: Option<
        extern "C" fn(
            dentry: *const HkDentry,
            stored: *const u8,
            stored_len: usize,
            name: *const u8,
            name_len: usize,
        ) -> bool,
    >,
    /// Returns: >0 valid, 0 invalid (drop), <0 negative errno (e.g. -ECHILD in RCU).
    pub d_revalidate: Option<
        extern "C" fn(
            dir: *const HkInode,
            dentry: *const HkDentry,
            inode: *const HkInode,
            lookup_bits: u32,
        ) -> i32,
    >,
}

/// Exportfs (file handle) operations for a filesystem module.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct HkExportOps {
    /// Returns >= 0: `(handle_type << 16) | words_used`; < 0: `-words_needed` if too small.
    pub encode_fh:
        Option<extern "C" fn(inode: *const HkInode, fh: *mut u32, max_words: usize) -> i32>,
    /// Returns owned `*mut HkInode` (null = ESTALE) or sets `*err_out < 0`.
    pub fh_to_inode: Option<
        extern "C" fn(
            sb: *const HkSb,
            fh: *const u32,
            words: usize,
            fh_type: i32,
            err_out: *mut i32,
        ) -> *mut HkInode,
    >,
}

/// Complete filesystem operations descriptor passed to `hk_register_fs`.
///
/// All callbacks return `0` on success or negative Linux errno (`-EINVAL`, etc.),
/// unless documented otherwise. Inode-returning callbacks return an owned
/// `*mut HkInode` (from `hk_inode_new` / `hk_inode_ref` / `hk_icache_*`) on
/// success or null with `*err_out` set to a negative errno.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct HkFsOps {
    /// NUL-terminated filesystem type name (e.g. `"vfat\0"`, `"ext4\0"`).
    pub name: *const u8,
    /// `fs_flags` (`FS_REQUIRES_DEV = 2`).
    pub fs_flags: u32,
    /// If non-zero, files support `O_DIRECT` + `MAP_SHARED` page cache via `get_block`.
    pub maps_cache: u8,
    /// If non-zero, `write_begin` uses `cont_write_begin` with `mmu_private_ptr`.
    pub use_cont_write: u8,
    /// If non-zero, files support `O_DIRECT` (both sync and async `io_uring`).
    pub can_odirect: u8,
    pub _pad: u8,
    /// Maximum file size in bytes (0 = `i64::MAX as u64`).
    pub max_file_size: u64,

    // --- Superblock lifecycle ---
    pub fill_super: extern "C" fn(sb: *const HkSb, opts: *const u8, opts_len: usize) -> i32,
    pub put_super: Option<extern "C" fn(sb: *const HkSb)>,
    pub sync_fs: Option<extern "C" fn(sb: *const HkSb, wait: bool) -> i32>,
    pub statfs: Option<extern "C" fn(sb: *const HkSb, out: *mut HkStatFs) -> i32>,
    pub remount:
        Option<extern "C" fn(sb: *const HkSb, ro: bool, opts: *const u8, opts_len: usize) -> i32>,
    pub show_options: Option<
        extern "C" fn(
            sb: *const HkSb,
            emit: extern "C" fn(*mut c_void, *const u8, usize),
            ctx: *mut c_void,
        ),
    >,
    pub write_inode: Option<extern "C" fn(inode: *const HkInode, sync: bool) -> i32>,
    pub sync_inode_metadata: Option<extern "C" fn(inode: *const HkInode, sync: bool) -> i32>,
    pub evict_inode: Option<extern "C" fn(inode: *const HkInode)>,

    // --- Block mapping & page cache / O_DIRECT hooks ---
    pub get_block: Option<
        extern "C" fn(inode: *const HkInode, iblock: u64, bh: *const HkBh, create: bool) -> i32,
    >,
    /// Optional separate `get_block` for `bmap` (if null, `get_block` with `create=false` is used).
    pub get_block_bmap:
        Option<extern "C" fn(inode: *const HkInode, iblock: u64, bh: *const HkBh) -> i32>,
    /// Return a pointer to this inode's `AtomicU64` `mmu_private` field (for `cont_write_begin` & DIO).
    pub mmu_private_ptr:
        Option<extern "C" fn(inode: *const HkInode) -> *const core::sync::atomic::AtomicU64>,
    pub write_failed: Option<extern "C" fn(inode: *const HkInode, to: u64)>,
    /// Called after `generic_write_end` or DIO write advances file size / dirties file.
    pub post_write:
        Option<extern "C" fn(inode: *const HkInode, start: u64, end: u64, is_dio: bool) -> i32>,
    /// Optional `write_begin` pre-hook (e.g. ext4 starting a jbd2 handle / locking extent tree).
    pub pre_write: Option<extern "C" fn(inode: *const HkInode, pos: u64, len: usize) -> i32>,
    /// Custom `fsync` (if null, uses `simple_fsync_noflush` + `blkdev_issue_flush`).
    pub fsync:
        Option<extern "C" fn(file: *const HkFile, start: u64, end: u64, datasync: bool) -> i32>,
    /// Optional inline page read for files without block mappings (e.g. ext4 `INLINE_DATA`).
    /// Returns: `> 0` if `dst[..len]` was populated, `0` to fall back to `mpage_read_folio`, `< 0` on error.
    pub read_inline_page:
        Option<extern "C" fn(inode: *const HkInode, index: u64, dst: *mut u8, len: usize) -> i32>,

    // --- Directory & inode operations ---
    pub lookup: Option<
        extern "C" fn(dir: *const HkInode, name: *const u8, len: usize, out: *mut HkFound) -> i32,
    >,
    pub readdir: Option<extern "C" fn(file: *const HkFile, ctx: *mut HkDirCtx) -> i32>,
    pub create: Option<
        extern "C" fn(
            dir: *const HkInode,
            name: *const u8,
            len: usize,
            mode: u16,
            err_out: *mut i32,
        ) -> *mut HkInode,
    >,
    pub mkdir: Option<
        extern "C" fn(
            dir: *const HkInode,
            name: *const u8,
            len: usize,
            mode: u16,
            err_out: *mut i32,
        ) -> *mut HkInode,
    >,
    pub mknod: Option<
        extern "C" fn(
            dir: *const HkInode,
            name: *const u8,
            len: usize,
            mode: u16,
            rdev: u64,
            err_out: *mut i32,
        ) -> *mut HkInode,
    >,
    pub symlink: Option<
        extern "C" fn(
            dir: *const HkInode,
            name: *const u8,
            len: usize,
            target: *const u8,
            target_len: usize,
            err_out: *mut i32,
        ) -> *mut HkInode,
    >,
    pub readlink: Option<extern "C" fn(inode: *const HkInode, buf: *mut u8, cap: usize) -> isize>,
    pub link: Option<
        extern "C" fn(
            dir: *const HkInode,
            name: *const u8,
            len: usize,
            inode: *const HkInode,
        ) -> i32,
    >,
    pub unlink: Option<
        extern "C" fn(
            dir: *const HkInode,
            name: *const u8,
            len: usize,
            dentry: *const HkDentry,
        ) -> i32,
    >,
    pub rmdir: Option<
        extern "C" fn(
            dir: *const HkInode,
            name: *const u8,
            len: usize,
            dentry: *const HkDentry,
        ) -> i32,
    >,
    pub rename: Option<
        extern "C" fn(
            old_dir: *const HkInode,
            old_name: *const u8,
            old_len: usize,
            new_dir: *const HkInode,
            new_name: *const u8,
            new_len: usize,
            flags: u32,
        ) -> i32,
    >,
    pub truncate: Option<extern "C" fn(inode: *const HkInode, length: u64) -> i32>,
    pub fallocate:
        Option<extern "C" fn(inode: *const HkInode, mode: i32, offset: u64, len: u64) -> i32>,
    pub update_time: Option<extern "C" fn(inode: *const HkInode, what: u32, now: HkTimespec)>,
    pub setattr: Option<
        extern "C" fn(
            inode: *const HkInode,
            has_a: bool,
            a: HkTimespec,
            has_m: bool,
            m: HkTimespec,
            has_c: bool,
            c: HkTimespec,
        ),
    >,
    pub chmod_ok: Option<extern "C" fn(inode: *const HkInode, perm: u16) -> i32>,
    pub chown_ok: Option<extern "C" fn(inode: *const HkInode) -> i32>,
    pub getattr: Option<extern "C" fn(inode: *const HkInode, out: *mut HkInodeAttr)>,

    // --- Extended attributes ---
    pub getxattr: Option<
        extern "C" fn(
            inode: *const HkInode,
            name: *const u8,
            name_len: usize,
            val: *mut u8,
            val_len: usize,
        ) -> isize,
    >,
    pub setxattr: Option<
        extern "C" fn(
            inode: *const HkInode,
            name: *const u8,
            name_len: usize,
            val: *const u8,
            val_len: usize,
            flags: u32,
        ) -> i32,
    >,
    pub listxattr:
        Option<extern "C" fn(inode: *const HkInode, buf: *mut u8, buf_len: usize) -> isize>,
    pub removexattr:
        Option<extern "C" fn(inode: *const HkInode, name: *const u8, name_len: usize) -> i32>,

    // --- Optional dentry and export ops ---
    pub d_ops: HkDentryOps,
    pub export_ops: HkExportOps,
}
