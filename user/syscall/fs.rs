//! Files, directories, attributes and file system events

use crate::arch::*;
use crate::buf::{Dst, Src};
use crate::types::*;
use core::ffi::CStr;

pub const XATTR_CREATE: i32 = 0x1;
pub const XATTR_REPLACE: i32 = 0x2;
/// Close-on-exec for fanotify fd
pub const FAN_CLOEXEC: u32 = 0x00000001;
/// Non-blocking mode
pub const FAN_NONBLOCK: u32 = 0x00000002;
/// Notification class (default)
pub const FAN_CLASS_NOTIF: u32 = 0x00000000;
/// Add mask to mark
pub const FAN_MARK_ADD: u32 = 0x00000001;
/// Remove mask from mark
pub const FAN_MARK_REMOVE: u32 = 0x00000002;
/// Flush all marks
pub const FAN_MARK_FLUSH: u32 = 0x00000080;
/// Mark mount point
pub const FAN_MARK_MOUNT: u32 = 0x00000010;
/// Mark filesystem
pub const FAN_MARK_FILESYSTEM: u32 = 0x00000100;
/// File was accessed
pub const FAN_ACCESS: u64 = 0x00000001;
/// File was modified
pub const FAN_MODIFY: u64 = 0x00000002;
/// Writable file closed
pub const FAN_CLOSE_WRITE: u64 = 0x00000008;
/// Unwritable file closed
pub const FAN_CLOSE_NOWRITE: u64 = 0x00000010;
/// File was opened
pub const FAN_OPEN: u64 = 0x00000020;

#[inline(always)]
pub fn sys_openat(dirfd: i32, path: &CStr, flags: u32, mode: u32) -> i64 {
    // SAFETY: a live string, which the kernel only reads
    unsafe { syscall!(SYS_OPENAT, dirfd, path, flags, mode) }
}

/// openat2(dirfd, path, how, size)
#[inline(always)]
pub fn sys_openat2(dirfd: i32, path: &CStr, how: impl Src) -> i64 {
    let (ptr, len) = how.raw();
    // SAFETY: `Src`'s contract covers the memory passed; the names are C strings
    unsafe { syscall!(SYS_OPENAT2, dirfd, path, ptr, len) }
}

/// name_to_handle_at(dfd, name, handle, mnt_id, flag)
#[inline(always)]
pub fn sys_name_to_handle_at(
    dfd: i32,
    name: &CStr,
    handle: &mut FileHandle,
    mnt_id: &mut i64,
    flag: i32,
) -> i64 {
    // SAFETY: live references to what the kernel reads and writes; it refuses a
    // `bytes` past MAX_HANDLE_SZ
    unsafe { syscall!(SYS_NAME_TO_HANDLE_AT, dfd, name, handle, mnt_id, flag) }
}

/// open_by_handle_at(mountdirfd, handle, flags)
#[inline(always)]
pub fn sys_open_by_handle_at(mountdirfd: i32, handle: &FileHandle, flags: u32) -> i64 {
    // SAFETY: as in `sys_name_to_handle_at`
    unsafe { syscall!(SYS_OPEN_BY_HANDLE_AT, mountdirfd, handle, flags) }
}

#[inline(always)]
pub fn sys_mknodat(dirfd: i32, pathname: &CStr, mode: u32, dev: u64) -> i64 {
    // SAFETY: a live string, which the kernel only reads
    unsafe { syscall!(SYS_MKNODAT, dirfd, pathname, mode, dev) }
}

#[inline(always)]
pub fn sys_fchownat(dirfd: i32, pathname: &CStr, owner: u32, group: u32, flags: i32) -> i64 {
    // SAFETY: a live string, which the kernel only reads
    unsafe { syscall!(SYS_FCHOWNAT, dirfd, pathname, owner, group, flags) }
}

#[inline(always)]
pub fn sys_readlinkat(dirfd: i32, pathname: &CStr, buf: impl Dst) -> i64 {
    let (ptr, len) = buf.raw();
    // SAFETY: `Dst`'s contract covers the memory passed; the names are C strings
    unsafe { syscall!(SYS_READLINKAT, dirfd, pathname, ptr, len) }
}

/// linkat(olddirfd, oldpath, newdirfd, newpath, flags)
#[inline(always)]
pub fn sys_linkat(olddirfd: i32, oldpath: &CStr, newdirfd: i32, newpath: &CStr, flags: i32) -> i64 {
    // SAFETY: live strings, which the kernel only reads
    unsafe { syscall!(SYS_LINKAT, olddirfd, oldpath, newdirfd, newpath, flags) }
}

/// renameat2(olddirfd, oldpath, newdirfd, newpath, flags)
#[inline(always)]
pub fn sys_renameat2(
    olddirfd: i32,
    oldpath: &CStr,
    newdirfd: i32,
    newpath: &CStr,
    flags: u32,
) -> i64 {
    // SAFETY: live strings, which the kernel only reads
    unsafe { syscall!(SYS_RENAMEAT2, olddirfd, oldpath, newdirfd, newpath, flags) }
}

#[inline(always)]
pub fn sys_ftruncate(fd: i32, length: i64) -> i64 {
    // SAFETY: takes numbers only
    unsafe { syscall!(SYS_FTRUNCATE, fd, length) }
}

#[inline(always)]
pub fn sys_truncate(pathname: &CStr, length: i64) -> i64 {
    // SAFETY: a live string, which the kernel only reads
    unsafe { syscall!(SYS_TRUNCATE, pathname, length) }
}

#[inline(always)]
pub fn sys_fchmod(fd: i32, mode: u32) -> i64 {
    // SAFETY: takes numbers only
    unsafe { syscall!(SYS_FCHMOD, fd, mode) }
}

#[inline(always)]
pub fn sys_fchown(fd: i32, owner: u32, group: u32) -> i64 {
    // SAFETY: takes numbers only
    unsafe { syscall!(SYS_FCHOWN, fd, owner, group) }
}

#[inline(always)]
pub fn sys_umask(mask: u32) -> i64 {
    // SAFETY: takes numbers only
    unsafe { syscall!(SYS_UMASK, mask) }
}

#[inline(always)]
pub fn sys_chroot(pathname: &CStr) -> i64 {
    // SAFETY: a live string, which the kernel only reads
    unsafe { syscall!(SYS_CHROOT, pathname) }
}

/// chdir(pathname)
pub fn sys_chdir(pathname: &CStr) -> i64 {
    // SAFETY: a live string, which the kernel only reads
    unsafe { syscall!(SYS_CHDIR, pathname) }
}

/// fchdir(fd)
pub fn sys_fchdir(fd: i32) -> i64 {
    // SAFETY: takes numbers only
    unsafe { syscall!(SYS_FCHDIR, fd) }
}

/// faccessat(dirfd, pathname, mode, flags) (the syscall has no flags
/// argument: flags other than 0 go through faccessat2 in libc)
pub fn sys_faccessat(dirfd: i32, pathname: &CStr, mode: i32) -> i64 {
    // SAFETY: a live string, which the kernel only reads
    unsafe { syscall!(SYS_FACCESSAT, dirfd, pathname, mode) }
}

#[inline(always)]
pub fn sys_fchmodat2(dirfd: i32, pathname: &CStr, mode: u32, flags: i32) -> i64 {
    // SAFETY: a live string, which the kernel only reads
    unsafe { syscall!(SYS_FCHMODAT2, dirfd, pathname, mode, flags) }
}

#[inline(always)]
pub fn sys_utimensat(
    dirfd: i32,
    pathname: Option<&CStr>,
    times: Option<&[Timespec; 2]>,
    flags: i32,
) -> i64 {
    // SAFETY: live references to what the kernel reads and writes
    unsafe { syscall!(SYS_UTIMENSAT, dirfd, pathname, times, flags) }
}

#[inline(always)]
pub fn sys_sync() -> i64 {
    // SAFETY: takes no arguments
    unsafe { syscall!(SYS_SYNC) }
}

#[inline(always)]
pub fn sys_fsync(fd: i32) -> i64 {
    // SAFETY: takes numbers only
    unsafe { syscall!(SYS_FSYNC, fd) }
}

#[inline(always)]
pub fn sys_fdatasync(fd: i32) -> i64 {
    // SAFETY: takes numbers only
    unsafe { syscall!(SYS_FDATASYNC, fd) }
}

#[inline(always)]
pub fn sys_syncfs(fd: i32) -> i64 {
    // SAFETY: takes numbers only
    unsafe { syscall!(SYS_SYNCFS, fd) }
}

/// getcwd(buf, size)
#[inline(always)]
pub fn sys_getcwd(buf: impl Dst) -> i64 {
    let (ptr, len) = buf.raw();
    // SAFETY: `Dst`'s contract covers the memory passed
    unsafe { syscall!(SYS_GETCWD, ptr, len) }
}

/// fstat(fd, statbuf)
#[inline(always)]
pub fn sys_fstat(fd: i32, statbuf: &mut Stat) -> i64 {
    // SAFETY: live references to what the kernel reads and writes
    unsafe { syscall!(SYS_FSTAT, fd, statbuf) }
}

#[inline(always)]
pub fn sys_flock(fd: i32, operation: i32) -> i64 {
    // SAFETY: takes numbers only
    unsafe { syscall!(SYS_FLOCK, fd, operation) }
}

#[inline(always)]
pub fn sys_fallocate(fd: i32, mode: i32, offset: i64, len: i64) -> i64 {
    // SAFETY: takes numbers only
    unsafe { syscall!(SYS_FALLOCATE, fd, mode, offset, len) }
}

#[inline(always)]
pub fn sys_statfs(pathname: &CStr, buf: &mut LinuxStatFs) -> i64 {
    // SAFETY: live references to what the kernel reads and writes
    unsafe { syscall!(SYS_STATFS, pathname, buf) }
}

#[inline(always)]
pub fn sys_fstatfs(fd: i32, buf: &mut LinuxStatFs) -> i64 {
    // SAFETY: live references to what the kernel reads and writes
    unsafe { syscall!(SYS_FSTATFS, fd, buf) }
}

#[inline(always)]
pub fn sys_statx(dirfd: i32, pathname: &CStr, flags: i32, mask: u32, buf: &mut Statx) -> i64 {
    // SAFETY: live references to what the kernel reads and writes
    unsafe { syscall!(SYS_STATX, dirfd, pathname, flags, mask, buf) }
}

#[inline(always)]
pub fn sys_setxattr(path: &CStr, name: &CStr, value: impl Src, flags: i32) -> i64 {
    let (ptr, len) = value.raw();
    // SAFETY: `Src`'s contract covers the memory passed; the names are C strings
    unsafe { syscall!(SYS_SETXATTR, path, name, ptr, len, flags) }
}

#[inline(always)]
pub fn sys_lsetxattr(path: &CStr, name: &CStr, value: impl Src, flags: i32) -> i64 {
    let (ptr, len) = value.raw();
    // SAFETY: `Src`'s contract covers the memory passed; the names are C strings
    unsafe { syscall!(SYS_LSETXATTR, path, name, ptr, len, flags) }
}

#[inline(always)]
pub fn sys_fsetxattr(fd: i32, name: &CStr, value: impl Src, flags: i32) -> i64 {
    let (ptr, len) = value.raw();
    // SAFETY: `Src`'s contract covers the memory passed; the names are C strings
    unsafe { syscall!(SYS_FSETXATTR, fd, name, ptr, len, flags) }
}

#[inline(always)]
pub fn sys_getxattr(path: &CStr, name: &CStr, value: impl Dst) -> i64 {
    let (ptr, len) = value.raw();
    // SAFETY: `Dst`'s contract covers the memory passed; the names are C strings
    unsafe { syscall!(SYS_GETXATTR, path, name, ptr, len) }
}

#[inline(always)]
pub fn sys_lgetxattr(path: &CStr, name: &CStr, value: impl Dst) -> i64 {
    let (ptr, len) = value.raw();
    // SAFETY: `Dst`'s contract covers the memory passed; the names are C strings
    unsafe { syscall!(SYS_LGETXATTR, path, name, ptr, len) }
}

#[inline(always)]
pub fn sys_fgetxattr(fd: i32, name: &CStr, value: impl Dst) -> i64 {
    let (ptr, len) = value.raw();
    // SAFETY: `Dst`'s contract covers the memory passed; the names are C strings
    unsafe { syscall!(SYS_FGETXATTR, fd, name, ptr, len) }
}

#[inline(always)]
pub fn sys_listxattr(path: &CStr, list: impl Dst) -> i64 {
    let (ptr, len) = list.raw();
    // SAFETY: `Dst`'s contract covers the memory passed; the names are C strings
    unsafe { syscall!(SYS_LISTXATTR, path, ptr, len) }
}

#[inline(always)]
pub fn sys_llistxattr(path: &CStr, list: impl Dst) -> i64 {
    let (ptr, len) = list.raw();
    // SAFETY: `Dst`'s contract covers the memory passed; the names are C strings
    unsafe { syscall!(SYS_LLISTXATTR, path, ptr, len) }
}

#[inline(always)]
pub fn sys_flistxattr(fd: i32, list: impl Dst) -> i64 {
    let (ptr, len) = list.raw();
    // SAFETY: `Dst`'s contract covers the memory passed
    unsafe { syscall!(SYS_FLISTXATTR, fd, ptr, len) }
}

#[inline(always)]
pub fn sys_removexattr(path: &CStr, name: &CStr) -> i64 {
    // SAFETY: live strings, which the kernel only reads
    unsafe { syscall!(SYS_REMOVEXATTR, path, name) }
}

#[inline(always)]
pub fn sys_lremovexattr(path: &CStr, name: &CStr) -> i64 {
    // SAFETY: live strings, which the kernel only reads
    unsafe { syscall!(SYS_LREMOVEXATTR, path, name) }
}

#[inline(always)]
pub fn sys_fremovexattr(fd: i32, name: &CStr) -> i64 {
    // SAFETY: a live string, which the kernel only reads
    unsafe { syscall!(SYS_FREMOVEXATTR, fd, name) }
}

/// inotify_init1(flags) - create inotify instance with flags
#[inline(always)]
pub fn sys_inotify_init1(flags: i32) -> i64 {
    // SAFETY: takes numbers only
    unsafe { syscall!(SYS_INOTIFY_INIT1, flags) }
}

/// inotify_add_watch(fd, pathname, mask) - add watch to inotify instance
#[inline(always)]
pub fn sys_inotify_add_watch(fd: i32, pathname: &CStr, mask: u32) -> i64 {
    // SAFETY: a live string, which the kernel only reads
    unsafe { syscall!(SYS_INOTIFY_ADD_WATCH, fd, pathname, mask) }
}

/// inotify_rm_watch(fd, wd) - remove watch from inotify instance
#[inline(always)]
pub fn sys_inotify_rm_watch(fd: i32, wd: i32) -> i64 {
    // SAFETY: takes numbers only
    unsafe { syscall!(SYS_INOTIFY_RM_WATCH, fd, wd) }
}

/// fanotify_init(flags, event_f_flags) - create fanotify instance
#[inline(always)]
pub fn sys_fanotify_init(flags: u32, event_f_flags: u32) -> i64 {
    // SAFETY: takes numbers only
    unsafe { syscall!(SYS_FANOTIFY_INIT, flags, event_f_flags) }
}

/// fanotify_mark(fd, flags, mask, dirfd, pathname) - add/remove/flush marks
#[inline(always)]
pub fn sys_fanotify_mark(
    fd: i32,
    flags: u32,
    mask: u64,
    dirfd: i32,
    pathname: Option<&CStr>,
) -> i64 {
    // SAFETY: a live string, which the kernel only reads
    unsafe { syscall!(SYS_FANOTIFY_MARK, fd, flags, mask, dirfd, pathname) }
}

/// fadvise64(fd, offset, len, advice) - say how the file will be read
#[inline(always)]
pub fn sys_fadvise64(fd: i32, offset: i64, len: i64, advice: i32) -> i64 {
    // SAFETY: takes numbers only
    unsafe { syscall!(SYS_FADVISE64, fd, offset, len, advice) }
}

pub fn sys_sync_file_range(fd: i32, offset: i64, nbytes: i64, flags: u32) -> i64 {
    // SAFETY: takes numbers only
    unsafe { syscall!(SYS_SYNC_FILE_RANGE, fd, offset, nbytes, flags) }
}

/// readahead(fd, offset, count) - initiate file readahead
#[inline(always)]
pub fn sys_readahead(fd: i32, offset: i64, count: usize) -> i64 {
    // SAFETY: takes numbers only
    unsafe { syscall!(SYS_READAHEAD, fd, offset, count) }
}

/// newfstatat(dirfd, pathname, statbuf, flags)
#[inline(always)]
pub fn sys_fstatat(dirfd: i32, pathname: &CStr, statbuf: &mut Stat, flags: i32) -> i64 {
    // SAFETY: live references to what the kernel reads and writes
    unsafe { syscall!(SYS_NEWFSTATAT, dirfd, pathname, statbuf, flags) }
}

/// mkdirat(dirfd, pathname, mode)
#[inline(always)]
pub fn sys_mkdirat(dirfd: i32, pathname: &CStr, mode: u32) -> i64 {
    // SAFETY: a live string, which the kernel only reads
    unsafe { syscall!(SYS_MKDIRAT, dirfd, pathname, mode) }
}

/// unlinkat(dirfd, pathname, flags)
#[inline(always)]
pub fn sys_unlinkat(dirfd: i32, pathname: &CStr, flags: i32) -> i64 {
    // SAFETY: a live string, which the kernel only reads
    unsafe { syscall!(SYS_UNLINKAT, dirfd, pathname, flags) }
}

/// symlinkat(target, newdirfd, linkpath)
#[inline(always)]
pub fn sys_symlinkat(target: &CStr, newdirfd: i32, linkpath: &CStr) -> i64 {
    // SAFETY: live strings, which the kernel only reads
    unsafe { syscall!(SYS_SYMLINKAT, target, newdirfd, linkpath) }
}

/// fchmodat(dirfd, pathname, mode, flags)
#[inline(always)]
pub fn sys_fchmodat(dirfd: i32, pathname: &CStr, mode: u32, flags: i32) -> i64 {
    // SAFETY: a live string, which the kernel only reads
    unsafe { syscall!(SYS_FCHMODAT, dirfd, pathname, mode, flags) }
}

/// renameat(olddirfd, oldpath, newdirfd, newpath)
#[inline(always)]
pub fn sys_renameat(olddirfd: i32, oldpath: &CStr, newdirfd: i32, newpath: &CStr) -> i64 {
    // SAFETY: live strings, which the kernel only reads
    unsafe { syscall!(SYS_RENAMEAT, olddirfd, oldpath, newdirfd, newpath) }
}
