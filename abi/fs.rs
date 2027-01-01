//! `#[repr(C)]` ABI types and constants shared across the kernel / filesystem
//! `.ko` boundary.

use core::ffi::c_void;
use core::sync::atomic::AtomicU64;

/// Opaque handle to a kernel `SuperBlock` (`&SuperBlock` borrowed or `Arc` owned per API).
#[repr(C)]
pub struct HkSb {
    _opaque: [u8; 0],
}

/// Opaque handle to a kernel `Inode` (ref-counted / live).
#[repr(C)]
pub struct HkInode {
    _opaque: [u8; 0],
}

/// Opaque handle to an RCU-borrowed kernel `Inode` (`RcuInode`) restricted to
/// drop-glue-free fields during `d_revalidate_rcu`.
#[repr(C)]
pub struct HkRcuInode {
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

/// Opaque handle to a kernel page `BufferHead` (`BhRef` owned or `&BufferHead` borrowed per API).
#[repr(C)]
pub struct HkBh {
    _opaque: [u8; 0],
}

/// Opaque handle to a kernel `MapBh` borrowed during `get_block` / `get_block_bmap`.
#[repr(C)]
pub struct HkMapBh {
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

/// Opaque handle to a pinned kernel VFS `Path` (`MountRef` + `DentryRef`),
/// used by stackable filesystems such as `overlay.ko`.
#[repr(C)]
pub struct HkVfsPath {
    _opaque: [u8; 0],
}

/// Metadata snapshot of a kernel VFS path (`hk_vfs_path_stat`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct HkVfsStat {
    pub ino: u64,
    pub size: u64,
    pub rdev: u64,
    pub nlink: u32,
    pub mode: u16,
    pub _pad: u16,
    pub uid: u32,
    pub gid: u32,
    pub atime: HkTimespec,
    pub mtime: HkTimespec,
    pub ctime: HkTimespec,
}

/// Callback invoked for each entry yielded by `hk_vfs_readdir`.
/// Returns `true` to continue iteration or `false` to stop early.
pub type HkVfsReaddirCb =
    extern "C" fn(ctx: *mut c_void, name: *const u8, name_len: usize, ino: u64, dtype: u8) -> bool;

/// Timestamp across the module boundary (matches `kernel::time::Timespec`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HkTimespec {
    pub sec: i64,
    pub nsec: i64,
}

/// Filesystem statistics across the module boundary (matches `fs::superblock::StatFs`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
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
#[derive(Clone, Copy, Debug, Default)]
pub struct HkInodeAttr {
    pub valid_mask: u32,
    pub _pad: u32,
    pub blocks: u64,
    pub blksize: u32,
    pub _pad2: u32,
}

pub const HK_ATTR_BLOCKS: u32 = 1 << 0;
pub const HK_ATTR_BLKSIZE: u32 = 1 << 1;

/// `HkIattr::valid` bitmask flags (Linux `ATTR_*`).
pub const HK_ATTR_MODE: u32 = 1 << 0;
pub const HK_ATTR_UID: u32 = 1 << 1;
pub const HK_ATTR_GID: u32 = 1 << 2;
pub const HK_ATTR_SIZE: u32 = 1 << 3;
pub const HK_ATTR_ATIME: u32 = 1 << 4;
pub const HK_ATTR_MTIME: u32 = 1 << 5;
pub const HK_ATTR_CTIME: u32 = 1 << 6;
pub const HK_ATTR_ATIME_SET: u32 = 1 << 7;
pub const HK_ATTR_MTIME_SET: u32 = 1 << 8;
pub const HK_ATTR_FORCE: u32 = 1 << 9;
pub const HK_ATTR_KILL_SUID: u32 = 1 << 11;
pub const HK_ATTR_KILL_SGID: u32 = 1 << 12;
pub const HK_ATTR_OPEN: u32 = 1 << 15;
pub const HK_ATTR_TOUCH: u32 = 1 << 16;

/// Unified attribute change request across the module boundary (Linux `struct iattr`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct HkIattr {
    pub valid: u32,
    pub mode: u16,
    pub _pad: u16,
    pub uid: u32,
    pub gid: u32,
    pub size: u64,
    pub atime: HkTimespec,
    pub mtime: HkTimespec,
    pub ctime: HkTimespec,
}

/// Lookup result for `lookup`: optional owned `HkInode` + dentry `d_time`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct HkFound {
    pub inode: *mut HkInode,
    pub d_time: u64,
}

impl HkFound {
    /// Empty lookup result (negative dentry).
    pub const fn none() -> Self {
        Self {
            inode: core::ptr::null_mut(),
            d_time: 0,
        }
    }
}

/// `fs_flags` values (match `fs::superblock::fs_flags`).
pub const FS_REQUIRES_DEV: u32 = 2;

/// Time update kind (matches `fs::inode::TimeUpdate`).
pub const HK_TIME_ATIME: u32 = 0;
pub const HK_TIME_MTIME_CTIME: u32 = 1;

/// `LookupBits` values passed to `lookup` and `d_revalidate` (match `fs/dentry.rs`).
pub const LOOKUP_AUTOMOUNT: u32 = 1 << 2;
pub const LOOKUP_RCU: u32 = 1 << 8;
pub const LOOKUP_CREATE: u32 = 1 << 17;
pub const LOOKUP_RENAME_TARGET: u32 = 1 << 19;

/// `rename2` flags.
pub const RENAME_NOREPLACE: u32 = 1 << 0;
pub const RENAME_EXCHANGE: u32 = 1 << 1;
pub const RENAME_WHITEOUT: u32 = 1 << 2;

/// `fallocate` mode flags.
pub const FALLOC_FL_KEEP_SIZE: i32 = 0x01;
pub const FALLOC_FL_PUNCH_HOLE: i32 = 0x02;

/// `setxattr` flags.
pub const XATTR_CREATE: u32 = 0x1;
pub const XATTR_REPLACE: u32 = 0x2;

/// `SB_*` superblock flags.
pub const SB_RDONLY: u32 = 1;
pub const SB_SYNCHRONOUS: u32 = 16;
pub const SB_DIRSYNC: u32 = 128;

/// Directory entry `d_type` constants (`DT_*`).
pub const DT_FIFO: u8 = 1;
pub const DT_CHR: u8 = 2;
pub const DT_DIR: u8 = 4;
pub const DT_BLK: u8 = 6;
pub const DT_REG: u8 = 8;
pub const DT_LNK: u8 = 10;
pub const DT_SOCK: u8 = 12;

/// `S_IFMT` and file type mode bits.
pub const S_IFMT: u16 = 0o170000;
pub const S_IFSOCK: u16 = 0o140000;
pub const S_IFLNK: u16 = 0o120000;
pub const S_IFREG: u16 = 0o100000;
pub const S_IFBLK: u16 = 0o060000;
pub const S_IFDIR: u16 = 0o040000;
pub const S_IFCHR: u16 = 0o020000;
pub const S_IFIFO: u16 = 0o010000;

/// Capability constants.
pub const CAP_SYS_RAWIO: u32 = 17;
pub const CAP_SYS_ADMIN: u32 = 21;
pub const CAP_SYS_RESOURCE: u32 = 24;

/// Kernel page size (4 KiB on both x86-64 and aarch64).
pub const PAGE_SIZE: usize = 4096;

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
    /// Ref-mode revalidation: >0 valid, 0 invalid (drop), <0 negative errno.
    pub d_revalidate: Option<
        extern "C" fn(
            dir: *const HkInode,
            dentry: *const HkDentry,
            inode: *const HkInode,
            lookup_bits: u32,
        ) -> i32,
    >,
    /// RCU-walk revalidation over drop-glue-free `HkRcuInode` handles (never
    /// sleeps): >0 valid, 0 invalid, <0 negative errno (e.g. -ECHILD).
    /// When `None`, the kernel falls back to ref-mode `d_revalidate` with `-ECHILD`.
    pub d_revalidate_rcu: Option<
        extern "C" fn(
            dir: *const HkRcuInode,
            dentry: *const HkDentry,
            inode: *const HkRcuInode,
            lookup_bits: u32,
        ) -> i32,
    >,
}

impl HkDentryOps {
    /// Empty dentry operations table.
    pub const NONE: Self = Self {
        d_hash: None,
        d_compare: None,
        d_revalidate: None,
        d_revalidate_rcu: None,
    };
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

impl HkExportOps {
    /// Empty exportfs operations table.
    pub const NONE: Self = Self {
        encode_fh: None,
        fh_to_inode: None,
    };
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
        extern "C" fn(inode: *const HkInode, iblock: u64, bh: *const HkMapBh, create: bool) -> i32,
    >,
    /// Optional separate `get_block` for `bmap` (if null, `get_block` with `create=false` is used).
    pub get_block_bmap:
        Option<extern "C" fn(inode: *const HkInode, iblock: u64, bh: *const HkMapBh) -> i32>,
    /// Return a pointer to this inode's `AtomicU64` `mmu_private` field (for `cont_write_begin` & DIO).
    pub mmu_private_ptr: Option<extern "C" fn(inode: *const HkInode) -> *const AtomicU64>,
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
    /// Optional direct file read for non-block-device filesystems (`overlay`, `nfs`, `rpc_pipefs`).
    /// Returns bytes read (`>= 0`) or negative errno.
    pub read_file:
        Option<extern "C" fn(file: *const HkFile, pos: u64, dst: *mut u8, len: usize) -> isize>,
    /// Optional direct file write for non-block-device filesystems (`overlay`, `nfs`, `rpc_pipefs`).
    /// Returns bytes written (`>= 0`) or negative errno.
    pub write_file:
        Option<extern "C" fn(file: *const HkFile, pos: u64, src: *const u8, len: usize) -> isize>,

    // --- Directory & inode operations ---
    pub lookup: Option<
        extern "C" fn(
            dir: *const HkInode,
            name: *const u8,
            len: usize,
            flags: u32,
            out: *mut HkFound,
        ) -> i32,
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
    pub fallocate:
        Option<extern "C" fn(inode: *const HkInode, mode: i32, offset: u64, len: u64) -> i32>,
    pub update_time: Option<extern "C" fn(inode: *const HkInode, what: u32, now: HkTimespec)>,
    pub setattr: Option<extern "C" fn(inode: *const HkInode, attr: *const HkIattr) -> i32>,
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

// SAFETY: `HkFsOps` stores immutable static C string & function pointers inside the `.ko`.
unsafe impl Sync for HkFsOps {}
// SAFETY: same immutable static pointers.
unsafe impl Send for HkFsOps {}

impl HkFsOps {
    /// Construct a `HkFsOps` descriptor with all optional callbacks defaulted to `None`.
    pub const fn new(
        name: *const u8,
        fs_flags: u32,
        fill_super: extern "C" fn(sb: *const HkSb, opts: *const u8, opts_len: usize) -> i32,
    ) -> Self {
        Self {
            name,
            fs_flags,
            maps_cache: 0,
            use_cont_write: 0,
            can_odirect: 0,
            _pad: 0,
            max_file_size: 0,
            fill_super,
            put_super: None,
            sync_fs: None,
            statfs: None,
            remount: None,
            show_options: None,
            write_inode: None,
            sync_inode_metadata: None,
            evict_inode: None,
            get_block: None,
            get_block_bmap: None,
            mmu_private_ptr: None,
            write_failed: None,
            post_write: None,
            pre_write: None,
            fsync: None,
            read_inline_page: None,
            read_file: None,
            write_file: None,
            lookup: None,
            readdir: None,
            create: None,
            mkdir: None,
            mknod: None,
            symlink: None,
            readlink: None,
            link: None,
            unlink: None,
            rmdir: None,
            rename: None,
            fallocate: None,
            update_time: None,
            setattr: None,
            getattr: None,
            getxattr: None,
            setxattr: None,
            listxattr: None,
            removexattr: None,
            d_ops: HkDentryOps::NONE,
            export_ops: HkExportOps::NONE,
        }
    }
}
