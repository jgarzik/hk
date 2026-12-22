//! Directory syscalls (getdents, getdents64, mkdir, mkdirat, rmdir, mknod, mknodat)

use crate::fs::namei::{
    Last, create_entry, delete_entry, filename_create, filename_parentat, getname,
};
use alloc::vec::Vec;

use crate::fs::{DevId, DirContext, DirEntry, FileType, InodeMode, KernelError, dac};
use crate::task::CAP_MKNOD;
use crate::uaccess::{UserPtr, UserSlice, access_ok};
use crate::util::error::KernelResult;

use super::file::flags::AT_FDCWD;
use super::io::fget;
use super::link::no_op_eperm;
use super::syscall::MAX_RW_COUNT;

/// Linux dirent64 structure for getdents64
#[repr(C, packed)]
struct LinuxDirent64 {
    d_ino: u64,
    d_off: i64,
    d_reclen: u16,
    d_type: u8,
    // d_name follows (variable length, null-terminated)
}

/// Directory entry types (DT_* values)
const DT_FIFO: u8 = 1;
const DT_CHR: u8 = 2;
const DT_DIR: u8 = 4;
const DT_BLK: u8 = 6;
const DT_REG: u8 = 8;
const DT_LNK: u8 = 10;
const DT_SOCK: u8 = 12;

/// d_type of a file type
fn dt(t: FileType) -> u8 {
    match t {
        FileType::Regular => DT_REG,
        FileType::Directory => DT_DIR,
        FileType::Symlink => DT_LNK,
        FileType::CharDev => DT_CHR,
        FileType::BlockDev => DT_BLK,
        FileType::Fifo => DT_FIFO,
        FileType::Socket => DT_SOCK,
    }
}

/// Header size of a linux_dirent64 (name follows)
const DIRENT_HDR: usize = core::mem::size_of::<LinuxDirent64>();

/// Most bytes of records one getdents64 call gathers (a short read is
/// fine: callers loop until 0)
const GETDENTS_CHUNK: usize = 32 * 1024;

/// Record format of a getdents call
#[derive(Clone, Copy, PartialEq, Eq)]
enum Fmt {
    /// struct linux_dirent64 (getdents64)
    Dirent64,
    /// Legacy struct linux_dirent (getdents, x86-64 only): d_ino, d_off,
    /// d_reclen, d_name, then d_type in the record's last byte
    #[cfg_attr(
        target_arch = "aarch64",
        expect(dead_code, reason = "x86-64 legacy syscall")
    )]
    Dirent,
}

/// Offset of d_name in a legacy linux_dirent
const OLD_NAME_OFF: usize = 18;

/// Append one record for `e` to `buf` if it fits in `limit` bytes
/// (Linux filldir64 / filldir)
fn put_dirent(buf: &mut Vec<u8>, limit: usize, e: &DirEntry, d_off: u64, fmt: Fmt) -> bool {
    let name_len = e.name.len().min(255);
    let (name_off, reclen) = match fmt {
        Fmt::Dirent64 => (DIRENT_HDR, (DIRENT_HDR + name_len + 1 + 7) & !7),
        Fmt::Dirent => (OLD_NAME_OFF, (OLD_NAME_OFF + name_len + 2 + 7) & !7),
    };
    if buf.len() + reclen > limit {
        return false;
    }
    let start = buf.len();
    buf.resize(start + reclen, 0);
    let r = &mut buf[start..];
    r[0..8].copy_from_slice(&e.ino.to_ne_bytes());
    r[8..16].copy_from_slice(&d_off.to_ne_bytes());
    r[16..18].copy_from_slice(&(reclen as u16).to_ne_bytes());
    match fmt {
        Fmt::Dirent64 => r[18] = dt(e.file_type),
        Fmt::Dirent => r[reclen - 1] = dt(e.file_type),
    }
    r[name_off..name_off + name_len].copy_from_slice(&e.name[..name_len]);
    true
}

/// sys_getdents64 - get directory entries (Linux getdents64 +
/// iterate_dir): resumes at the file position, which ends up just past
/// the last entry returned (the d_off cookie); 0 at the end. EINVAL if
/// `count` cannot hold the next entry.
pub fn sys_getdents64(fd: crate::task::Fd, dirp: UserPtr<u8>, count: u64) -> KernelResult<usize> {
    getdents(fd, dirp, count, Fmt::Dirent64)
}

/// sys_getdents - legacy getdents with struct linux_dirent (x86-64)
#[cfg_attr(
    target_arch = "aarch64",
    expect(dead_code, reason = "x86-64 legacy syscall")
)]
pub fn sys_getdents(fd: crate::task::Fd, dirp: UserPtr<u8>, count: u64) -> KernelResult<usize> {
    getdents(fd, dirp, count, Fmt::Dirent)
}

/// File systems emit entries while holding their directory locks
/// (spinlocks in hk), so records are gathered into a kernel buffer of
/// at most GETDENTS_CHUNK bytes and copied to user space only after
/// `readdir` returned and every lock is dropped.
fn getdents(fd: crate::task::Fd, dirp: UserPtr<u8>, count: u64, fmt: Fmt) -> KernelResult<usize> {
    // count is an unsigned int (Linux getdents64): the high bits of the
    // register are not part of it
    let count = core::cmp::min(count as u32 as usize, MAX_RW_COUNT);
    if !access_ok(dirp.addr(), count) {
        return Err(KernelError::BadAddress);
    }
    let file = fget(fd)?;
    if !file.is_dir() {
        return Err(KernelError::NotDirectory);
    }

    let _pos = file.pos_lock();
    let limit = count.min(GETDENTS_CHUNK);
    // Sized up front: the actor runs under the directory locks, where
    // growing the buffer would be an atomic allocation
    let mut buf = Vec::with_capacity(limit);
    let mut full = false;
    let mut actor = |e: &DirEntry, d_off: u64| {
        full = !put_dirent(&mut buf, limit, e, d_off, fmt);
        !full
    };
    let mut ctx = DirContext::new(file.get_pos(), &mut actor);
    // Linux iterate_dir: the directory's inode lock, shared
    let dir = file.get_inode();
    let lock = dir.as_ref().map(|d| d.lock_shared());
    let r = file.readdir(&mut ctx);
    drop(lock);
    let pos = ctx.pos;

    if buf.is_empty() {
        r?;
        // The next entry does not fit in `count`
        return if full {
            Err(KernelError::InvalidArgument)
        } else {
            Ok(0)
        };
    }
    UserSlice::new(dirp.addr(), count)
        .writer()
        .write_slice(&buf)?;
    // Entries already gathered win over a later error (Linux)
    file.set_pos(pos);
    Ok(buf.len())
}

/// sys_mkdir - create a directory
///
/// Creates a new directory at the given path.
///
/// # Arguments
/// * `pathname_ptr` - User pointer to path string
/// * `mode` - Permission bits for the new directory
///
#[cfg_attr(
    target_arch = "aarch64",
    expect(dead_code, reason = "x86-64 legacy syscall")
)]
pub fn sys_mkdir(pathname_ptr: UserPtr<u8>, mode: u32) -> KernelResult<()> {
    sys_mkdirat(AT_FDCWD, pathname_ptr, mode)
}

/// sys_mkdirat - create a directory relative to directory fd
///
/// # Arguments
/// * `dirfd` - Directory fd for relative paths, or AT_FDCWD
/// * `pathname_ptr` - User pointer to path string
/// * `mode` - Permission bits for the new directory
///
pub fn sys_mkdirat(dirfd: i32, pathname_ptr: UserPtr<u8>, mode: u32) -> KernelResult<()> {
    let p = filename_create(dirfd, &getname(pathname_ptr, false)?, true)?;
    // vfs_mkdir: permission and sticky bits only, then umask; init_owner
    // adds S_ISGID under a SGID parent
    create_entry(&p, |dir, c| {
        let perm = dac::create_mode(c, dir, (mode & 0o1777) as u16);
        dir.i_op().mkdir(dir, &p.name, InodeMode::directory(perm))
    })
    .map_err(no_op_eperm)?;
    Ok(())
}

/// sys_rmdir - remove an empty directory
#[cfg_attr(
    target_arch = "aarch64",
    expect(dead_code, reason = "x86-64 legacy syscall")
)]
pub fn sys_rmdir(pathname_ptr: UserPtr<u8>) -> KernelResult<()> {
    do_rmdir(AT_FDCWD, &getname(pathname_ptr, false)?)
}

/// rmdir / unlinkat(AT_REMOVEDIR) (Linux do_rmdir): a last name of ".."
/// is ENOTEMPTY, "." EINVAL, "/" EBUSY, then may_delete and the file
/// system's rmdir
pub fn do_rmdir(dirfd: i32, path: &[u8]) -> Result<(), KernelError> {
    let p = filename_parentat(dirfd, path)?;
    match p.last {
        Last::Norm => delete_entry(&p, true),
        Last::DotDot => Err(KernelError::DirectoryNotEmpty),
        Last::Dot => Err(KernelError::InvalidArgument),
        Last::Root => Err(KernelError::Busy),
    }
}

/// sys_mknod - create a special or ordinary file
#[cfg_attr(
    target_arch = "aarch64",
    expect(dead_code, reason = "x86-64 legacy syscall")
)]
pub fn sys_mknod(pathname_ptr: UserPtr<u8>, mode: u32, dev: u64) -> KernelResult<()> {
    sys_mknodat(AT_FDCWD, pathname_ptr, mode, dev)
}

/// sys_mknodat - create a special or ordinary file relative to directory fd
///
/// Device nodes need CAP_MKNOD (checked after the parent's permission,
/// like vfs_mknod). Sockets get an S_IFSOCK inode (connectable only
/// once an AF_UNIX socket binds it, so a mknod'ed one refuses
/// connections); FIFOs open with `FIFO_FOPS` backed by an inode pipe.
pub fn sys_mknodat(dirfd: i32, pathname_ptr: UserPtr<u8>, mode: u32, dev: u64) -> KernelResult<()> {
    const S_IFREG: u32 = 0o100000;
    const S_IFCHR: u32 = 0o020000;
    const S_IFBLK: u32 = 0o060000;
    const S_IFIFO: u32 = 0o010000;
    const S_IFSOCK: u32 = 0o140000;
    const S_IFDIR: u32 = 0o040000;
    const S_IFMT: u32 = 0o170000;

    // may_mknod: file type validity, before the name
    let ty = mode & S_IFMT;
    let is_dev = match ty {
        S_IFREG | 0 | S_IFIFO | S_IFSOCK => false,
        S_IFCHR | S_IFBLK => true,
        S_IFDIR => return Err(KernelError::NotPermitted),
        _ => return Err(KernelError::InvalidArgument),
    };

    let p = filename_create(dirfd, &getname(pathname_ptr, false)?, false)?;
    let name = p.name.as_slice();
    create_entry(&p, |dir, c| {
        if is_dev && !dac::capable(c, CAP_MKNOD) {
            return Err(KernelError::NotPermitted);
        }
        let perm = dac::create_mode(c, dir, (mode & 0o7777) as u16);
        match ty {
            S_IFCHR => dir
                .i_op()
                .mknod(dir, name, InodeMode::chardev(perm), DevId::from_user(dev)),
            S_IFBLK => {
                dir.i_op()
                    .mknod(dir, name, InodeMode::blockdev(perm), DevId::from_user(dev))
            }
            S_IFSOCK => dir
                .i_op()
                .mknod(dir, name, InodeMode::socket(perm), DevId::from_user(0)),
            S_IFIFO => dir
                .i_op()
                .mknod(dir, name, InodeMode::fifo(perm), DevId::from_user(0)),
            _ => dir.i_op().create(dir, name, InodeMode::regular(perm)),
        }
    })
    .map_err(no_op_eperm)?;
    Ok(())
}

/// Create the socket inode an AF_UNIX bind names (Linux unix_bind_bsd:
/// filename_create at AT_FDCWD + vfs_mknod(S_IFSOCK)): `perm` is
/// reduced by the umask, DAC on the parent applies, an existing name is
/// EEXIST; returns the new dentry with its mount (Linux unix_bind_bsd's
/// u->path)
pub fn mknod_sock(path: &[u8], perm: u16) -> Result<super::path_ref::Path, KernelError> {
    let p = filename_create(AT_FDCWD, path, false)?;
    let d = create_entry(&p, |dir, c| {
        let perm = dac::create_mode(c, dir, perm);
        dir.i_op()
            .mknod(dir, &p.name, InodeMode::socket(perm), DevId::from_user(0))
    })
    .map_err(no_op_eperm)?;
    Ok(super::path_ref::Path::new(p.mnt, d))
}

/// Remove the entry `mknod_sock` created when the bind then failed
/// (Linux unix_bind_bsd out_unlink)
pub fn unlink_sock(path: &[u8]) {
    if let Ok(p) = filename_parentat(AT_FDCWD, path) {
        let _ = delete_entry(&p, false);
    }
}
