//! C ABI types, constants, and `extern "C"` kernel imports for loadable
//! filesystem and block modules (`__ksymtab`).
//!
//! All struct layouts and function signatures MUST match `hk-kernel`'s
//! `kernel/module/fs_abi.rs` (note: `tools/genmodcrc.py` stamps module CRCs
//! from kernel `Module.symvers` by symbol name and does not inspect module
//! declarations).

use core::ffi::c_void;
use core::sync::atomic::AtomicU64;

/// Opaque kernel superblock pointer (`&SuperBlock`).
#[repr(C)]
pub struct HkSb {
    _opaque: [u8; 0],
}

/// Opaque kernel inode pointer (`&Inode`).
#[repr(C)]
pub struct HkInode {
    _opaque: [u8; 0],
}

/// Opaque kernel dentry pointer (`&Dentry`).
#[repr(C)]
pub struct HkDentry {
    _opaque: [u8; 0],
}

/// Opaque kernel open file pointer (`&File`).
#[repr(C)]
pub struct HkFile {
    _opaque: [u8; 0],
}

/// Opaque kernel block device pointer (`&BlockDevice`).
#[repr(C)]
pub struct HkBdev {
    _opaque: [u8; 0],
}

/// Opaque kernel buffer head pointer (`&BufferHead`).
#[repr(C)]
pub struct HkBh {
    _opaque: [u8; 0],
}

/// Opaque kernel directory iteration context (`&mut DirContext`).
#[repr(C)]
pub struct HkDirCtx {
    _opaque: [u8; 0],
}

/// Opaque handle returned by `hk_register_fs` and passed to `hk_unregister_fs`.
#[repr(C)]
pub struct HkFsHandle {
    _opaque: [u8; 0],
}

/// Opaque kernel sleeping mutex (`sync::Mutex<()>`).
#[repr(C)]
pub struct HkSleepMutex {
    _opaque: [u8; 0],
}

/// Opaque kernel spinlock (`sync::spin::Mutex<()>`).
#[repr(C)]
pub struct HkSpinLock {
    _opaque: [u8; 0],
}

/// POSIX timespec across the module ABI.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HkTimespec {
    pub sec: i64,
    pub nsec: i64,
}

/// Filesystem statistics (`statfs(2)`).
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

/// Extra attributes returned by `getattr` (must match `module/fs_abi.rs`).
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

/// Lookup result returned by `HkFsOps::lookup` (must match `module/fs_abi.rs`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct HkFound {
    pub inode: *mut HkInode,
    pub d_time: u64,
}

impl HkFound {
    pub const fn none() -> Self {
        Self {
            inode: core::ptr::null_mut(),
            d_time: 0,
        }
    }
}

/// `fs_flags` values (must match `fs::superblock::fs_flags`).
pub const FS_REQUIRES_DEV: u32 = 2;

/// `TimeUpdate` flags for `update_time` (must match `module/fs_abi.rs`).
pub const HK_TIME_ATIME: u32 = 0;
pub const HK_TIME_MTIME_CTIME: u32 = 1;

/// `LookupBits` values passed to `d_revalidate` (must match `fs/dentry.rs`).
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

/// Dentry name operations for a filesystem module.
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
    pub d_revalidate: Option<
        extern "C" fn(
            dir: *const HkInode,
            dentry: *const HkDentry,
            inode: *const HkInode,
            flags: u32,
        ) -> i32,
    >,
}

impl HkDentryOps {
    pub const NONE: Self = Self {
        d_hash: None,
        d_compare: None,
        d_revalidate: None,
    };
}

/// Exportfs (file handle) operations for a filesystem module.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct HkExportOps {
    pub encode_fh:
        Option<extern "C" fn(inode: *const HkInode, fh: *mut u32, max_words: usize) -> i32>,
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
    pub const NONE: Self = Self {
        encode_fh: None,
        fh_to_inode: None,
    };
}

/// Complete filesystem operations descriptor passed to `hk_register_fs`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct HkFsOps {
    pub name: *const u8,
    pub fs_flags: u32,
    pub maps_cache: u8,
    pub use_cont_write: u8,
    pub can_odirect: u8,
    pub _pad: u8,
    pub max_file_size: u64,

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

    pub get_block: Option<
        extern "C" fn(inode: *const HkInode, iblock: u64, bh: *const HkBh, create: bool) -> i32,
    >,
    pub get_block_bmap:
        Option<extern "C" fn(inode: *const HkInode, iblock: u64, bh: *const HkBh) -> i32>,
    pub mmu_private_ptr: Option<extern "C" fn(inode: *const HkInode) -> *const AtomicU64>,
    pub write_failed: Option<extern "C" fn(inode: *const HkInode, to: u64)>,
    pub post_write:
        Option<extern "C" fn(inode: *const HkInode, start: u64, end: u64, is_dio: bool) -> i32>,
    pub pre_write: Option<extern "C" fn(inode: *const HkInode, pos: u64, len: usize) -> i32>,
    pub fsync:
        Option<extern "C" fn(file: *const HkFile, start: u64, end: u64, datasync: bool) -> i32>,
    pub read_inline_page:
        Option<extern "C" fn(inode: *const HkInode, index: u64, dst: *mut u8, len: usize) -> i32>,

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
    pub readlink: Option<extern "C" fn(inode: *const HkInode, buf: *mut u8, len: usize) -> isize>,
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
    pub listxattr: Option<extern "C" fn(inode: *const HkInode, buf: *mut u8, len: usize) -> isize>,
    pub removexattr:
        Option<extern "C" fn(inode: *const HkInode, name: *const u8, name_len: usize) -> i32>,

    pub d_ops: HkDentryOps,
    pub export_ops: HkExportOps,
}

// SAFETY: `HkFsOps` stores immutable static C string & function pointers inside the `.ko`.
unsafe impl Sync for HkFsOps {}
// SAFETY: same immutable static pointers.
unsafe impl Send for HkFsOps {}

impl HkFsOps {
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
            truncate: None,
            fallocate: None,
            update_time: None,
            setattr: None,
            chmod_ok: None,
            chown_ok: None,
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

unsafe extern "C" {
    // --- Locks, time, credentials ---
    pub fn hk_sleep_mutex_new(class_key: u64) -> *mut HkSleepMutex;
    pub fn hk_sleep_mutex_free(m: *mut HkSleepMutex);
    pub fn hk_sleep_mutex_lock(m: *const HkSleepMutex);
    pub fn hk_sleep_mutex_unlock(m: *const HkSleepMutex);

    pub fn hk_spin_lock_new(class_key: u64) -> *mut HkSpinLock;
    pub fn hk_spin_lock_free(l: *mut HkSpinLock);
    pub fn hk_spin_lock_acquire(l: *const HkSpinLock);
    pub fn hk_spin_lock_release(l: *const HkSpinLock);

    pub fn hk_current_time() -> HkTimespec;
    pub fn hk_cond_resched();
    pub fn hk_current_fsuid() -> u32;
    pub fn hk_current_fsgid() -> u32;
    pub fn hk_current_umask() -> u16;
    pub fn hk_capable(cap: u32) -> bool;

    // --- Block device & buffer heads ---
    pub fn hk_bdev_size(bdev: *const HkBdev) -> u64;
    pub fn hk_bdev_logical_block_size(bdev: *const HkBdev) -> u32;
    pub fn hk_bdev_is_ro(bdev: *const HkBdev) -> bool;
    pub fn hk_bdev_issue_flush(bdev: *const HkBdev) -> i32;
    pub fn hk_bdev_sync(bdev: *const HkBdev) -> i32;

    pub fn hk_sb_min_blocksize(sb: *const HkSb, size: u32) -> u32;
    pub fn hk_sb_set_blocksize(sb: *const HkSb, size: u32) -> u32;

    pub fn hk_sb_bread(sb: *const HkSb, block: u64, err_out: *mut i32) -> *mut HkBh;
    pub fn hk_sb_getblk(sb: *const HkSb, block: u64, err_out: *mut i32) -> *mut HkBh;
    pub fn hk_bdev_bread(sb: *const HkSb, block: u64, size: u32, err_out: *mut i32) -> *mut HkBh;
    pub fn hk_bdev_getblk(sb: *const HkSb, block: u64, size: u32, err_out: *mut i32) -> *mut HkBh;
    pub fn hk_bdev_bread_raw(
        bdev: *const HkBdev,
        block: u64,
        size: u32,
        err_out: *mut i32,
    ) -> *mut HkBh;
    pub fn hk_bdev_getblk_raw(
        bdev: *const HkBdev,
        block: u64,
        size: u32,
        err_out: *mut i32,
    ) -> *mut HkBh;
    pub fn hk_bdev_find_get_block(bdev: *const HkBdev, block: u64, size: u32) -> *mut HkBh;
    pub fn hk_bdev_find_get_block_nonatomic(
        bdev: *const HkBdev,
        block: u64,
        size: u32,
    ) -> *mut HkBh;
    pub fn hk_bdev_breadahead(bdev: *const HkBdev, block: u64, size: u32);

    pub fn hk_bh_lock(bh: *const HkBh);
    pub fn hk_bh_unlock(bh: *const HkBh);
    pub fn hk_bh_get(bh: *const HkBh) -> *mut HkBh;
    pub fn hk_brelse(bh: *mut HkBh);
    pub fn hk_bforget(bh: *mut HkBh);
    pub fn hk_bh_read(bh: *const HkBh, off: usize, dst: *mut u8, len: usize);
    pub fn hk_bh_write(bh: *const HkBh, off: usize, src: *const u8, len: usize);
    pub fn hk_bh_zero(bh: *const HkBh, off: usize, len: usize);
    pub fn hk_bh_blocknr(bh: *const HkBh) -> u64;
    pub fn hk_bh_size(bh: *const HkBh) -> usize;
    pub fn hk_bh_set_size(bh: *const HkBh, size: usize);
    pub fn hk_bh_set_uptodate(bh: *const HkBh);
    pub fn hk_bh_uptodate(bh: *const HkBh) -> bool;
    pub fn hk_bh_write_io_error(bh: *const HkBh) -> bool;
    pub fn hk_bh_mark_dirty(bh: *const HkBh);
    pub fn hk_bh_sync_dirty(bh: *const HkBh) -> i32;
    pub fn hk_bh_write_dirty(bh: *const HkBh);
    pub fn hk_bh_wait(bh: *const HkBh);
    pub fn hk_bh_map(bh: *const HkBh, sb: *const HkSb, block: u64, is_new: bool) -> i32;

    pub fn hk_inode_mmb_dirty(inode: *const HkInode, bh: *const HkBh) -> i32;
    pub fn hk_inode_mmb_sync(inode: *const HkInode) -> i32;
    pub fn hk_inode_mmb_invalidate(inode: *const HkInode);
    pub fn hk_clean_bdev_aliases(sb: *const HkSb, block: u64, len: u64);
    pub fn hk_blk_plug_run(cb: extern "C" fn(*mut c_void) -> i32, ctx: *mut c_void) -> i32;

    // --- VFS registration & superblock ---
    pub fn hk_register_fs(ops: *const HkFsOps) -> *mut HkFsHandle;
    pub fn hk_unregister_fs(handle: *mut HkFsHandle) -> i32;

    pub fn hk_sb_set_fs_info(
        sb: *const HkSb,
        data: *mut c_void,
        drop_fn: Option<extern "C" fn(*mut c_void)>,
    ) -> i32;
    pub fn hk_sb_fs_info(sb: *const HkSb) -> *mut c_void;
    pub fn hk_sb_bdev(sb: *const HkSb) -> *const HkBdev;
    pub fn hk_sb_set_root(sb: *const HkSb, root_inode: *mut HkInode) -> i32;
    pub fn hk_sb_alloc_ino(sb: *const HkSb) -> u64;
    pub fn hk_sb_blocksize(sb: *const HkSb) -> u32;
    pub fn hk_sb_blocksize_bits(sb: *const HkSb) -> u8;
    pub fn hk_sb_flags(sb: *const HkSb) -> u32;
    pub fn hk_sb_is_rdonly(sb: *const HkSb) -> bool;
    pub fn hk_sb_set_maxbytes(sb: *const HkSb, maxbytes: u64);
    pub fn hk_sb_set_sync_flags(sb: *const HkSb, sync: bool, dirsync: bool);
    pub fn hk_sb_flag_word(word: *const u8, len: usize) -> bool;
    pub fn hk_sb_sync_filesystem(sb: *const HkSb) -> i32;

    // --- Inode lifecycle & fields ---
    pub fn hk_inode_new(
        sb: *const HkSb,
        ino: u64,
        mode: u16,
        uid: u32,
        gid: u32,
        size: u64,
        rdev: u64,
        generation: u32,
        mtime: HkTimespec,
        data: *mut c_void,
        drop_fn: Option<extern "C" fn(*mut c_void)>,
        has_aops: bool,
        has_mmb: bool,
    ) -> *mut HkInode;
    pub fn hk_inode_ref(inode: *const HkInode) -> *mut HkInode;
    pub fn hk_inode_put(inode: *mut HkInode);
    pub fn hk_inode_data(inode: *const HkInode) -> *mut c_void;
    pub fn hk_inode_sb(inode: *const HkInode) -> *const HkSb;
    pub fn hk_inode_ino(inode: *const HkInode) -> u64;
    pub fn hk_inode_mode(inode: *const HkInode) -> u16;
    pub fn hk_inode_set_mode_perm(inode: *const HkInode, perm: u16);
    pub fn hk_inode_uid(inode: *const HkInode) -> u32;
    pub fn hk_inode_gid(inode: *const HkInode) -> u32;
    pub fn hk_inode_set_uid_gid(inode: *const HkInode, uid: u32, gid: u32);
    pub fn hk_inode_size(inode: *const HkInode) -> u64;
    pub fn hk_inode_set_size(inode: *const HkInode, size: u64);
    pub fn hk_inode_nlink(inode: *const HkInode) -> u32;
    pub fn hk_inode_set_nlink(inode: *const HkInode, n: u32);
    pub fn hk_inode_inc_nlink(inode: *const HkInode);
    pub fn hk_inode_dec_nlink(inode: *const HkInode);
    pub fn hk_inode_blkbits(inode: *const HkInode) -> u32;
    pub fn hk_inode_rdev(inode: *const HkInode) -> u64;
    pub fn hk_inode_gen(inode: *const HkInode) -> u32;
    pub fn hk_inode_iversion(inode: *const HkInode) -> u64;
    pub fn hk_inode_inc_iversion(inode: *const HkInode);
    pub fn hk_inode_times(
        inode: *const HkInode,
        atime: *mut HkTimespec,
        mtime: *mut HkTimespec,
        ctime: *mut HkTimespec,
    );
    pub fn hk_inode_set_times_raw(
        inode: *const HkInode,
        has_a: bool,
        a: HkTimespec,
        has_m: bool,
        m: HkTimespec,
        has_c: bool,
        c: HkTimespec,
    );
    pub fn hk_inode_set_times(
        inode: *const HkInode,
        has_a: bool,
        a: HkTimespec,
        has_m: bool,
        m: HkTimespec,
        has_c: bool,
        c: HkTimespec,
    );
    pub fn hk_inode_is_sync(inode: *const HkInode) -> bool;
    pub fn hk_inode_is_dirsync(inode: *const HkInode) -> bool;
    pub fn hk_inode_remove_privs(inode: *const HkInode);
    pub fn hk_inode_dio_wait(inode: *const HkInode);
    pub fn hk_inode_mark_dirty(inode: *const HkInode);
    pub fn hk_inode_mark_dirty_sync(inode: *const HkInode);
    pub fn hk_inode_set_metadata_writeback(inode: *const HkInode);
    pub fn hk_inode_sync_metadata(inode: *const HkInode, wait: bool) -> i32;
    pub fn hk_inode_write_now(inode: *const HkInode, wait: bool) -> i32;
    pub fn hk_inode_truncate_pagecache(inode: *const HkInode, new_size: u64);
    pub fn hk_inode_truncate_setsize(inode: *const HkInode, new_size: u64);
    pub fn hk_inode_balance_dirty_pages(inode: *const HkInode);
    pub fn hk_inode_filemap_write_and_wait_range(
        inode: *const HkInode,
        start: u64,
        end: u64,
    ) -> i32;
    pub fn hk_inode_cont_expand(inode: *const HkInode, size: u64) -> i32;
    pub fn hk_inode_block_truncate_page(inode: *const HkInode, from: u64) -> i32;

    // --- Inode cache ---
    pub fn hk_icache_lookup(
        sb: *const HkSb,
        hashval: u64,
        test_cb: extern "C" fn(*const HkInode, *mut c_void) -> bool,
        ctx: *mut c_void,
    ) -> *mut HkInode;
    pub fn hk_icache_lookup_ino(sb: *const HkSb, ino: u64) -> *mut HkInode;
    pub fn hk_icache_insert(inode: *const HkInode, hashval: u64);
    pub fn hk_icache_iget5(
        sb: *const HkSb,
        hashval: u64,
        test_cb: extern "C" fn(*const HkInode, *mut c_void) -> bool,
        ctx: *mut c_void,
        candidate: *mut HkInode,
    ) -> *mut HkInode;
    pub fn hk_icache_remove(inode: *const HkInode);
    pub fn hk_icache_rehash(inode: *const HkInode, hashval: u64);

    // --- Dentry, directory, file & misc helpers ---
    pub fn hk_dentry_d_time(dentry: *const HkDentry) -> u64;
    pub fn hk_dentry_set_d_time(dentry: *const HkDentry, t: u64);
    pub fn hk_dentry_inode(dentry: *const HkDentry) -> *mut HkInode;
    pub fn hk_file_inode(file: *const HkFile) -> *const HkInode;
    pub fn hk_dir_pos(ctx: *const HkDirCtx) -> u64;
    pub fn hk_dir_set_pos(ctx: *mut HkDirCtx, pos: u64);
    pub fn hk_dir_emit(
        ctx: *mut HkDirCtx,
        pos: u64,
        ino: u64,
        ftype: u8,
        name: *const u8,
        len: usize,
    ) -> bool;
    pub fn hk_name_hash_nocase(name: *const u8, len: usize) -> u64;
    pub fn hk_simple_fsync_noflush(
        file: *const HkFile,
        start: u64,
        end: u64,
        datasync: bool,
    ) -> i32;
}
