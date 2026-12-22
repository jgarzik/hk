//! File status syscalls (stat, fstat, fstatat, lstat, statfs, fstatfs, statx)

use crate::arch::uapi::{Stat, st_blksize, st_nlink};
use crate::fs::namei::{filename_lookup, getname_maybe_null, user_path_at};
use crate::fs::{Inode, KernelError, LinuxStatFs, LookupFlags};
use crate::uaccess::UserPtr;
use crate::util::error::KernelResult;
use crate::util::pod::FromBytes;

use super::file::flags::{AT_EMPTY_PATH, AT_FDCWD, AT_NO_AUTOMOUNT, AT_SYMLINK_NOFOLLOW};
use super::io::fget_raw;

// =============================================================================
// Stat structure and helpers
// =============================================================================

/// The block device a device node names, if it exists (Linux
/// blkdev_get_no_open by i_rdev in bdev_statx)
fn bdev_of(attr: &super::inode::InodeAttr) -> Option<alloc::sync::Arc<crate::block::BlockDevice>> {
    attr.mode
        .is_blkdev()
        .then(|| crate::block::get_blkdev(attr.rdev))
        .flatten()
}

/// The preferred I/O size: a block device's io_min (Linux bdev_statx),
/// else what the file system's getattr gave
fn blksize(attr: &super::inode::InodeAttr, bdev: Option<&crate::block::BlockDevice>) -> u32 {
    bdev.map_or(attr.blksize, |b| b.io_min())
}

/// Fill a Stat structure from an inode
fn fill_stat(inode: &Inode) -> Result<Stat, KernelError> {
    inode.i_op().getattr_ok(inode)?;
    let attr = inode.i_op().getattr(inode);

    // Get device ID from superblock (filesystem device)
    let st_dev = inode.superblock().map_or(0, |sb| sb.st_dev());

    // Get rdev for device files (char/block device major/minor)
    let st_rdev = if attr.mode.is_device() {
        attr.rdev.to_user()
    } else {
        0
    };

    // Field widths differ per arch (st_nlink, st_*time_nsec)
    Ok(Stat {
        st_dev,
        st_ino: attr.ino,
        st_nlink: st_nlink(attr.nlink),
        st_mode: u32::from(attr.mode.raw()),
        st_uid: attr.uid,
        st_gid: attr.gid,
        st_rdev,
        st_size: attr.size as i64,
        st_blksize: st_blksize(blksize(&attr, bdev_of(&attr).as_deref())),
        st_blocks: attr.blocks as i64,
        st_atime: attr.atime.sec,
        st_atime_nsec: attr.atime.nsec.into(),
        st_mtime: attr.mtime.sec,
        st_mtime_nsec: attr.mtime.nsec.into(),
        st_ctime: attr.ctime.sec,
        st_ctime_nsec: attr.ctime.nsec.into(),
        ..Default::default()
    })
}

// =============================================================================
// stat, fstat, fstatat, lstat syscalls
// =============================================================================

/// sys_stat - get file status by path
#[cfg_attr(
    target_arch = "aarch64",
    expect(dead_code, reason = "x86-64 legacy syscall")
)]
pub fn sys_stat(path_ptr: UserPtr<u8>, statbuf: UserPtr<Stat>) -> KernelResult<()> {
    stat_path(AT_FDCWD, path_ptr, 0, statbuf)
}

/// stat/lstat/fstatat (Linux vfs_fstatat): flags of statx's set, the
/// stat copied out after the lookup
fn stat_path(
    dirfd: i32,
    path_ptr: UserPtr<u8>,
    flags: i32,
    statbuf: UserPtr<Stat>,
) -> KernelResult<()> {
    if flags & !(AT_SYMLINK_NOFOLLOW | AT_NO_AUTOMOUNT | AT_EMPTY_PATH | AT_STATX_SYNC_TYPE) != 0 {
        return Err(KernelError::InvalidArgument);
    }
    let path = getname_maybe_null(path_ptr, flags)?;
    // Linux vfs_fstatat: stat/lstat/newfstatat never trigger automounts on the final component.
    let p = filename_lookup(dirfd, &path, LookupFlags::at(flags | AT_NO_AUTOMOUNT))?;
    let inode = p.get_inode().ok_or(KernelError::NotFound)?;
    Ok(statbuf.write(&fill_stat(&inode)?)?)
}

/// sys_fstat - get file status by file descriptor
///
/// The fd first, the copy last (Linux newfstat: vfs_fstat, cp_new_stat)
pub fn sys_fstat(fd: crate::task::Fd, statbuf: UserPtr<Stat>) -> KernelResult<()> {
    let inode = fget_raw(fd)?.get_inode().ok_or(KernelError::BadFd)?;
    Ok(statbuf.write(&fill_stat(&inode)?)?)
}

/// sys_fstatat - stat/lstat relative to a directory fd (newfstatat)
pub fn sys_fstatat(
    dirfd: i32,
    path_ptr: UserPtr<u8>,
    statbuf: UserPtr<Stat>,
    flags: i32,
) -> KernelResult<()> {
    stat_path(dirfd, path_ptr, flags, statbuf)
}

/// sys_lstat - get file status without following a final symlink
#[cfg_attr(
    target_arch = "aarch64",
    expect(dead_code, reason = "x86-64 legacy syscall")
)]
pub fn sys_lstat(path_ptr: UserPtr<u8>, statbuf: UserPtr<Stat>) -> KernelResult<()> {
    stat_path(AT_FDCWD, path_ptr, AT_SYMLINK_NOFOLLOW, statbuf)
}

// =============================================================================
// statx structures and constants
// =============================================================================

/// Timestamp for statx (16 bytes)
#[repr(C)]
#[derive(Clone, Copy)]
pub struct StatxTimestamp {
    /// Seconds since Unix epoch
    pub tv_sec: i64,
    /// Nanoseconds within the second
    pub tv_nsec: u32,
    /// Reserved for future use
    pub __reserved: i32,
}
crate::pod!(StatxTimestamp {
    tv_sec,
    tv_nsec,
    __reserved
});

impl From<super::inode::Timespec> for StatxTimestamp {
    fn from(t: super::inode::Timespec) -> Self {
        Self {
            tv_sec: t.sec,
            tv_nsec: t.nsec,
            __reserved: 0,
        }
    }
}

/// Extended file status structure (256 bytes)
///
/// This matches the Linux kernel's `struct statx` for x86-64.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Statx {
    /// Bitmask of results returned
    pub stx_mask: u32,
    /// Preferred I/O block size
    pub stx_blksize: u32,
    /// File attributes (STATX_ATTR_*)
    pub stx_attributes: u64,
    /// Number of hard links
    pub stx_nlink: u32,
    /// User ID of owner
    pub stx_uid: u32,
    /// Group ID of owner
    pub stx_gid: u32,
    /// File type and mode
    pub stx_mode: u16,
    /// Padding
    pub __spare0: [u16; 1],
    /// Inode number
    pub stx_ino: u64,
    /// File size in bytes
    pub stx_size: u64,
    /// Number of 512-byte blocks allocated
    pub stx_blocks: u64,
    /// Supported attributes mask
    pub stx_attributes_mask: u64,
    /// Last access time
    pub stx_atime: StatxTimestamp,
    /// Birth/creation time
    pub stx_btime: StatxTimestamp,
    /// Last attribute change time
    pub stx_ctime: StatxTimestamp,
    /// Last data modification time
    pub stx_mtime: StatxTimestamp,
    /// Device major for special files
    pub stx_rdev_major: u32,
    /// Device minor for special files
    pub stx_rdev_minor: u32,
    /// Device major containing file
    pub stx_dev_major: u32,
    /// Device minor containing file
    pub stx_dev_minor: u32,
    /// Mount ID
    pub stx_mnt_id: u64,
    /// Direct I/O memory alignment
    pub stx_dio_mem_align: u32,
    /// Direct I/O offset alignment
    pub stx_dio_offset_align: u32,
    /// Subvolume ID
    pub stx_subvol: u64,
    /// Min atomic write unit in bytes
    pub stx_atomic_write_unit_min: u32,
    /// Max atomic write unit in bytes
    pub stx_atomic_write_unit_max: u32,
    /// Max atomic write segment count
    pub stx_atomic_write_segments_max: u32,
    /// Direct I/O read offset alignment
    pub stx_dio_read_offset_align: u32,
    /// Optimized max atomic write unit
    pub stx_atomic_write_unit_max_opt: u32,
    /// Padding
    pub __spare2: [u32; 1],
    /// Reserved for future use
    pub __spare3: [u64; 8],
}
crate::pod!(Statx {
    stx_mask,
    stx_blksize,
    stx_attributes,
    stx_nlink,
    stx_uid,
    stx_gid,
    stx_mode,
    __spare0,
    stx_ino,
    stx_size,
    stx_blocks,
    stx_attributes_mask,
    stx_atime,
    stx_btime,
    stx_ctime,
    stx_mtime,
    stx_rdev_major,
    stx_rdev_minor,
    stx_dev_major,
    stx_dev_minor,
    stx_mnt_id,
    stx_dio_mem_align,
    stx_dio_offset_align,
    stx_subvol,
    stx_atomic_write_unit_min,
    stx_atomic_write_unit_max,
    stx_atomic_write_segments_max,
    stx_dio_read_offset_align,
    stx_atomic_write_unit_max_opt,
    __spare2,
    __spare3
});

// STATX mask bits - what fields caller wants / kernel provided
/// Want/got stx_mode & S_IFMT
#[expect(dead_code, reason = "Linux uapi constant")]
pub const STATX_TYPE: u32 = 0x0001;
/// Want/got stx_mode & ~S_IFMT
#[expect(dead_code, reason = "Linux uapi constant")]
pub const STATX_MODE: u32 = 0x0002;
/// Want/got stx_nlink
#[expect(dead_code, reason = "Linux uapi constant")]
pub const STATX_NLINK: u32 = 0x0004;
/// Want/got stx_uid
#[expect(dead_code, reason = "Linux uapi constant")]
pub const STATX_UID: u32 = 0x0008;
/// Want/got stx_gid
#[expect(dead_code, reason = "Linux uapi constant")]
pub const STATX_GID: u32 = 0x0010;
/// Want/got stx_atime
#[expect(dead_code, reason = "Linux uapi constant")]
pub const STATX_ATIME: u32 = 0x0020;
/// Want/got stx_mtime
#[expect(dead_code, reason = "Linux uapi constant")]
pub const STATX_MTIME: u32 = 0x0040;
/// Want/got stx_ctime
#[expect(dead_code, reason = "Linux uapi constant")]
pub const STATX_CTIME: u32 = 0x0080;
/// Want/got stx_ino
#[expect(dead_code, reason = "Linux uapi constant")]
pub const STATX_INO: u32 = 0x0100;
/// Want/got stx_size
#[expect(dead_code, reason = "Linux uapi constant")]
pub const STATX_SIZE: u32 = 0x0200;
/// Want/got stx_blocks
#[expect(dead_code, reason = "Linux uapi constant")]
pub const STATX_BLOCKS: u32 = 0x0400;
/// Basic stats - everything in normal stat struct
pub const STATX_BASIC_STATS: u32 = 0x07ff;
/// Want/got stx_btime
#[expect(dead_code, reason = "Linux uapi constant")]
pub const STATX_BTIME: u32 = 0x0800;
/// Got stx_mnt_id
pub const STATX_MNT_ID: u32 = 0x1000;
/// Want/got direct I/O alignment (stx_dio_mem_align,
/// stx_dio_offset_align)
pub const STATX_DIOALIGN: u32 = 0x2000;
/// Got the never-reused mount id in stx_mnt_id
pub const STATX_MNT_ID_UNIQUE: u32 = 0x4000;
/// Path is the root of a mount (stx_attributes / stx_attributes_mask)
pub const STATX_ATTR_MOUNT_ROOT: u64 = 0x0000_2000;

// AT_* flags used by statx
/// Sync as stat (default)
#[expect(dead_code, reason = "Linux uapi constant")]
pub const AT_STATX_SYNC_AS_STAT: i32 = 0x0000;
/// Force sync
pub const AT_STATX_FORCE_SYNC: i32 = 0x2000;
/// Don't sync
pub const AT_STATX_DONT_SYNC: i32 = 0x4000;
/// The sync type bits
const AT_STATX_SYNC_TYPE: i32 = AT_STATX_FORCE_SYNC | AT_STATX_DONT_SYNC;

// =============================================================================
// statfs/fstatfs syscalls
// =============================================================================

/// sys_statfs - get filesystem statistics by path
pub fn sys_statfs(path_ptr: UserPtr<u8>, buf: UserPtr<LinuxStatFs>) -> KernelResult<()> {
    let path = user_path_at(AT_FDCWD, path_ptr, LookupFlags::open(), false)?;
    let sb = path.dentry.superblock().ok_or(KernelError::NotFound)?;
    let st = sb
        .s_op
        .statfs(&sb)?
        .to_linux(sb.st_dev(), st_flags(path.mnt.flags(), &sb));
    Ok(buf.write(&st)?)
}

/// statfs f_flags (Linux calculate_f_flags): ST_VALID, ST_RDONLY and
/// ST_SYNCHRONOUS from the superblock, ST_NOSUID/NODEV/NOEXEC, the
/// atime flags and ST_NOSYMFOLLOW from the mount
fn st_flags(mnt_flags: u32, sb: &super::SuperBlock) -> u64 {
    use super::mount::MNT_NOSYMFOLLOW;
    const ST_SYNCHRONOUS: u64 = 0x10;
    const ST_VALID: u64 = 0x20;
    const ST_NOSYMFOLLOW: u64 = 0x2000;
    // MNT_NOSUID/NODEV/NOEXEC (1, 2, 4) map to ST_NOSUID/NODEV/NOEXEC (2, 4, 8)
    let mnt = u64::from(mnt_flags);
    let mut f = ST_VALID | u64::from(sb.rdonly()) | (mnt & 7) << 1;
    if sb.synchronous() {
        f |= ST_SYNCHRONOUS;
    }
    // MNT_NOATIME/NODIRATIME/RELATIME (8, 0x10, 0x20) map to
    // ST_NOATIME/NODIRATIME/RELATIME (0x400, 0x800, 0x1000)
    f |= (mnt & 0x38) << 7;
    if mnt_flags & MNT_NOSYMFOLLOW != 0 {
        f |= ST_NOSYMFOLLOW;
    }
    f
}

/// sys_fstatfs - get filesystem statistics by file descriptor
///
/// # Arguments
/// * `fd` - File descriptor
/// * `buf` - User pointer to statfs structure to fill
///
/// The fd first, the copy last (Linux fstatfs: fd_statfs, copy_to_user)
pub fn sys_fstatfs(fd: crate::task::Fd, buf: UserPtr<LinuxStatFs>) -> KernelResult<()> {
    let file = fget_raw(fd)?;
    let sb = file.dentry.superblock().ok_or(KernelError::BadFd)?;

    // Get stats
    let statfs = sb.s_op.statfs(&sb)?;
    let linux_statfs = statfs.to_linux(
        sb.st_dev(),
        st_flags(file.f_path().map_or(0, |p| p.mnt.flags()), &sb),
    );

    Ok(buf.write(&linux_statfs)?)
}

// =============================================================================
// statx syscall
// =============================================================================

/// Fill a Statx structure from an inode
fn fill_statx(
    inode: &Inode,
    mask: u32,
    mnt: Option<&super::mount::Mount>,
    is_mnt_root: bool,
) -> Result<Statx, KernelError> {
    inode.i_op().getattr_ok(inode)?;
    let attr = inode.i_op().getattr(inode);
    let sb = inode.superblock();
    let (dev_major, dev_minor) = sb.as_ref().map_or((0, 0), |sb| sb.dev_major_minor());

    let st_rdev = if attr.mode.is_device() {
        attr.rdev.to_user()
    } else {
        0
    };
    let bdev = bdev_of(&attr);

    let mut stx = Statx {
        // Basic stats, and the mount id: the unique one if asked for
        // (Linux vfs_getattr: STATX_MNT_ID_UNIQUE), else the reused one
        stx_mask: STATX_BASIC_STATS
            | if mask & STATX_MNT_ID_UNIQUE != 0 {
                STATX_MNT_ID_UNIQUE
            } else {
                STATX_MNT_ID
            },
        stx_blksize: blksize(&attr, bdev.as_deref()),
        stx_attributes: if is_mnt_root {
            STATX_ATTR_MOUNT_ROOT
        } else {
            0
        },
        stx_nlink: attr.nlink,
        stx_uid: attr.uid,
        stx_gid: attr.gid,
        stx_mode: attr.mode.raw(),
        stx_ino: attr.ino,
        stx_size: attr.size,
        stx_blocks: attr.blocks,
        stx_attributes_mask: if mnt.is_some() {
            STATX_ATTR_MOUNT_ROOT
        } else {
            0
        },
        // Birth time not tracked: stx_btime stays zero
        stx_atime: attr.atime.into(),
        stx_ctime: attr.ctime.into(),
        stx_mtime: attr.mtime.into(),
        stx_rdev_major: ((st_rdev >> 8) & 0xfff) as u32,
        stx_rdev_minor: (st_rdev & 0xff) as u32 | ((st_rdev >> 12) & 0xfff00) as u32,
        stx_dev_major: dev_major,
        stx_dev_minor: dev_minor,
        stx_mnt_id: match mnt {
            Some(m) if mask & STATX_MNT_ID_UNIQUE != 0 => m.mnt_id_unique,
            Some(m) => u64::from(m.mnt_id),
            None => 0,
        },
        ..FromBytes::zeroed()
    };
    // Direct I/O alignment of a block device (Linux bdev_statx)
    if let Some(b) = bdev.filter(|_| mask & STATX_DIOALIGN != 0) {
        stx.stx_dio_mem_align = b.dma_alignment() + 1;
        stx.stx_dio_offset_align = b.logical_block_size();
        stx.stx_mask |= STATX_DIOALIGN;
    }
    Ok(stx)
}

/// sys_statx - get extended file status (Linux do_statx + vfs_statx)
pub fn sys_statx(
    dirfd: i32,
    path_ptr: UserPtr<u8>,
    flags: i32,
    mask: u32,
    buf: UserPtr<Statx>,
) -> KernelResult<()> {
    const STATX_RESERVED: u32 = 0x8000_0000;
    if mask & STATX_RESERVED != 0 || flags & AT_STATX_SYNC_TYPE == AT_STATX_SYNC_TYPE {
        return Err(KernelError::InvalidArgument);
    }
    if flags & !(AT_SYMLINK_NOFOLLOW | AT_NO_AUTOMOUNT | AT_EMPTY_PATH | AT_STATX_SYNC_TYPE) != 0 {
        return Err(KernelError::InvalidArgument);
    }
    let path = getname_maybe_null(path_ptr, flags)?;
    let p = filename_lookup(dirfd, &path, LookupFlags::at(flags))?;
    let inode = p.dentry.get_inode().ok_or(KernelError::NotFound)?;
    let is_mnt_root = super::DentryRef::ptr_eq(&p.dentry, &p.mnt.root);
    Ok(buf.write(&fill_statx(&inode, mask, Some(&p.mnt), is_mnt_root)?)?)
}
