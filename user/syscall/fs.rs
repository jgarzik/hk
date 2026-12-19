//! Files, directories, attributes and file system events

use crate::arch::*;
use crate::types::*;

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
pub fn sys_openat(dirfd: i32, path: *const u8, flags: u32, mode: u32) -> i64 {
    unsafe { syscall!(SYS_OPENAT, dirfd, path, flags, mode) }
}

/// openat2(dirfd, path, how, size)
#[inline(always)]
pub fn sys_openat2(dirfd: i32, path: *const u8, how: *const u8, size: usize) -> i64 {
    unsafe { syscall!(SYS_OPENAT2, dirfd, path, how, size) }
}

/// name_to_handle_at(dfd, name, handle, mnt_id, flag)
#[inline(always)]
pub fn sys_name_to_handle_at(
    dfd: i32,
    name: *const u8,
    handle: *mut u8,
    mnt_id: *mut u8,
    flag: i32,
) -> i64 {
    unsafe { syscall!(SYS_NAME_TO_HANDLE_AT, dfd, name, handle, mnt_id, flag) }
}

/// open_by_handle_at(mountdirfd, handle, flags)
#[inline(always)]
pub fn sys_open_by_handle_at(mountdirfd: i32, handle: *const u8, flags: u32) -> i64 {
    unsafe { syscall!(SYS_OPEN_BY_HANDLE_AT, mountdirfd, handle, flags) }
}

#[inline(always)]
pub fn sys_mknodat(dirfd: i32, pathname: *const u8, mode: u32, dev: u64) -> i64 {
    unsafe { syscall!(SYS_MKNODAT, dirfd, pathname, mode, dev) }
}

#[inline(always)]
pub fn sys_fchownat(dirfd: i32, pathname: *const u8, owner: u32, group: u32, flags: i32) -> i64 {
    unsafe { syscall!(SYS_FCHOWNAT, dirfd, pathname, owner, group, flags) }
}

#[inline(always)]
pub fn sys_readlinkat(dirfd: i32, pathname: *const u8, buf: *mut u8, bufsiz: u64) -> i64 {
    unsafe { syscall!(SYS_READLINKAT, dirfd, pathname, buf, bufsiz) }
}

/// linkat(olddirfd, oldpath, newdirfd, newpath, flags)
#[inline(always)]
pub fn sys_linkat(
    olddirfd: i32,
    oldpath: *const u8,
    newdirfd: i32,
    newpath: *const u8,
    flags: i32,
) -> i64 {
    unsafe { syscall!(SYS_LINKAT, olddirfd, oldpath, newdirfd, newpath, flags) }
}

/// renameat2(olddirfd, oldpath, newdirfd, newpath, flags)
#[inline(always)]
pub fn sys_renameat2(
    olddirfd: i32,
    oldpath: *const u8,
    newdirfd: i32,
    newpath: *const u8,
    flags: u32,
) -> i64 {
    unsafe { syscall!(SYS_RENAMEAT2, olddirfd, oldpath, newdirfd, newpath, flags) }
}

#[inline(always)]
pub fn sys_ftruncate(fd: i32, length: i64) -> i64 {
    unsafe { syscall!(SYS_FTRUNCATE, fd, length) }
}

#[inline(always)]
pub fn sys_truncate(pathname: *const u8, length: i64) -> i64 {
    unsafe { syscall!(SYS_TRUNCATE, pathname, length) }
}

#[inline(always)]
pub fn sys_fchmod(fd: i32, mode: u32) -> i64 {
    unsafe { syscall!(SYS_FCHMOD, fd, mode) }
}

#[inline(always)]
pub fn sys_fchown(fd: i32, owner: u32, group: u32) -> i64 {
    unsafe { syscall!(SYS_FCHOWN, fd, owner, group) }
}

#[inline(always)]
pub fn sys_umask(mask: u32) -> i64 {
    unsafe { syscall!(SYS_UMASK, mask) }
}

#[inline(always)]
pub fn sys_chroot(pathname: *const u8) -> i64 {
    unsafe { syscall!(SYS_CHROOT, pathname) }
}

/// chdir(pathname)
pub fn sys_chdir(pathname: *const u8) -> i64 {
    unsafe { syscall!(SYS_CHDIR, pathname) }
}

/// fchdir(fd)
pub fn sys_fchdir(fd: i32) -> i64 {
    unsafe { syscall!(SYS_FCHDIR, fd) }
}

/// faccessat(dirfd, pathname, mode, flags) (the syscall has no flags
/// argument: flags other than 0 go through faccessat2 in libc)
pub fn sys_faccessat(dirfd: i32, pathname: *const u8, mode: i32) -> i64 {
    unsafe { syscall!(SYS_FACCESSAT, dirfd, pathname, mode) }
}

#[inline(always)]
pub fn sys_fchmodat2(dirfd: i32, pathname: *const u8, mode: u32, flags: i32) -> i64 {
    unsafe { syscall!(SYS_FCHMODAT2, dirfd, pathname, mode, flags) }
}

#[inline(always)]
pub fn sys_utimensat(dirfd: i32, pathname: *const u8, times: *const Timespec, flags: i32) -> i64 {
    unsafe { syscall!(SYS_UTIMENSAT, dirfd, pathname, times, flags) }
}

#[inline(always)]
pub fn sys_sync() -> i64 {
    unsafe { syscall!(SYS_SYNC) }
}

#[inline(always)]
pub fn sys_fsync(fd: i32) -> i64 {
    unsafe { syscall!(SYS_FSYNC, fd) }
}

#[inline(always)]
pub fn sys_fdatasync(fd: i32) -> i64 {
    unsafe { syscall!(SYS_FDATASYNC, fd) }
}

#[inline(always)]
pub fn sys_syncfs(fd: i32) -> i64 {
    unsafe { syscall!(SYS_SYNCFS, fd) }
}

/// getcwd(buf, size)
#[inline(always)]
pub fn sys_getcwd(buf: *mut u8, size: usize) -> i64 {
    unsafe { syscall!(SYS_GETCWD, buf, size) }
}

/// fstat(fd, statbuf)
#[inline(always)]
pub fn sys_fstat(fd: i32, statbuf: *mut Stat) -> i64 {
    unsafe { syscall!(SYS_FSTAT, fd, statbuf) }
}

#[inline(always)]
pub fn sys_flock(fd: i32, operation: i32) -> i64 {
    unsafe { syscall!(SYS_FLOCK, fd, operation) }
}

#[inline(always)]
pub fn sys_fallocate(fd: i32, mode: i32, offset: i64, len: i64) -> i64 {
    unsafe { syscall!(SYS_FALLOCATE, fd, mode, offset, len) }
}

#[inline(always)]
pub fn sys_statfs(pathname: *const u8, buf: *mut LinuxStatFs) -> i64 {
    unsafe { syscall!(SYS_STATFS, pathname, buf) }
}

#[inline(always)]
pub fn sys_fstatfs(fd: i32, buf: *mut LinuxStatFs) -> i64 {
    unsafe { syscall!(SYS_FSTATFS, fd, buf) }
}

#[inline(always)]
pub fn sys_statx(dirfd: i32, pathname: *const u8, flags: i32, mask: u32, buf: *mut Statx) -> i64 {
    unsafe { syscall!(SYS_STATX, dirfd, pathname, flags, mask, buf) }
}

#[inline(always)]
pub fn sys_setxattr(
    path: *const u8,
    name: *const u8,
    value: *const u8,
    size: usize,
    flags: i32,
) -> i64 {
    unsafe { syscall!(SYS_SETXATTR, path, name, value, size, flags) }
}

#[inline(always)]
pub fn sys_lsetxattr(
    path: *const u8,
    name: *const u8,
    value: *const u8,
    size: usize,
    flags: i32,
) -> i64 {
    unsafe { syscall!(SYS_LSETXATTR, path, name, value, size, flags) }
}

#[inline(always)]
pub fn sys_fsetxattr(fd: i32, name: *const u8, value: *const u8, size: usize, flags: i32) -> i64 {
    unsafe { syscall!(SYS_FSETXATTR, fd, name, value, size, flags) }
}

#[inline(always)]
pub fn sys_getxattr(path: *const u8, name: *const u8, value: *mut u8, size: usize) -> i64 {
    unsafe { syscall!(SYS_GETXATTR, path, name, value, size) }
}

#[inline(always)]
pub fn sys_lgetxattr(path: *const u8, name: *const u8, value: *mut u8, size: usize) -> i64 {
    unsafe { syscall!(SYS_LGETXATTR, path, name, value, size) }
}

#[inline(always)]
pub fn sys_fgetxattr(fd: i32, name: *const u8, value: *mut u8, size: usize) -> i64 {
    unsafe { syscall!(SYS_FGETXATTR, fd, name, value, size) }
}

#[inline(always)]
pub fn sys_listxattr(path: *const u8, list: *mut u8, size: usize) -> i64 {
    unsafe { syscall!(SYS_LISTXATTR, path, list, size) }
}

#[inline(always)]
pub fn sys_llistxattr(path: *const u8, list: *mut u8, size: usize) -> i64 {
    unsafe { syscall!(SYS_LLISTXATTR, path, list, size) }
}

#[inline(always)]
pub fn sys_flistxattr(fd: i32, list: *mut u8, size: usize) -> i64 {
    unsafe { syscall!(SYS_FLISTXATTR, fd, list, size) }
}

#[inline(always)]
pub fn sys_removexattr(path: *const u8, name: *const u8) -> i64 {
    unsafe { syscall!(SYS_REMOVEXATTR, path, name) }
}

#[inline(always)]
pub fn sys_lremovexattr(path: *const u8, name: *const u8) -> i64 {
    unsafe { syscall!(SYS_LREMOVEXATTR, path, name) }
}

#[inline(always)]
pub fn sys_fremovexattr(fd: i32, name: *const u8) -> i64 {
    unsafe { syscall!(SYS_FREMOVEXATTR, fd, name) }
}

/// inotify_init1(flags) - create inotify instance with flags
#[inline(always)]
pub fn sys_inotify_init1(flags: i32) -> i64 {
    unsafe { syscall!(SYS_INOTIFY_INIT1, flags) }
}

/// inotify_add_watch(fd, pathname, mask) - add watch to inotify instance
#[inline(always)]
pub fn sys_inotify_add_watch(fd: i32, pathname: *const u8, mask: u32) -> i64 {
    unsafe { syscall!(SYS_INOTIFY_ADD_WATCH, fd, pathname, mask) }
}

/// inotify_rm_watch(fd, wd) - remove watch from inotify instance
#[inline(always)]
pub fn sys_inotify_rm_watch(fd: i32, wd: i32) -> i64 {
    unsafe { syscall!(SYS_INOTIFY_RM_WATCH, fd, wd) }
}

/// fanotify_init(flags, event_f_flags) - create fanotify instance
#[inline(always)]
pub fn sys_fanotify_init(flags: u32, event_f_flags: u32) -> i64 {
    unsafe { syscall!(SYS_FANOTIFY_INIT, flags, event_f_flags) }
}

/// fanotify_mark(fd, flags, mask, dirfd, pathname) - add/remove/flush marks
#[inline(always)]
pub fn sys_fanotify_mark(fd: i32, flags: u32, mask: u64, dirfd: i32, pathname: *const u8) -> i64 {
    unsafe { syscall!(SYS_FANOTIFY_MARK, fd, flags, mask, dirfd, pathname) }
}

/// readahead(fd, offset, count) - initiate file readahead
#[inline(always)]
pub fn sys_fadvise64(fd: i32, offset: i64, len: i64, advice: i32) -> i64 {
    unsafe { syscall!(SYS_FADVISE64, fd, offset, len, advice) }
}

pub fn sys_sync_file_range(fd: i32, offset: i64, nbytes: i64, flags: u32) -> i64 {
    unsafe { syscall!(SYS_SYNC_FILE_RANGE, fd, offset, nbytes, flags) }
}

pub fn sys_readahead(fd: i32, offset: i64, count: usize) -> i64 {
    unsafe { syscall!(SYS_READAHEAD, fd, offset, count) }
}

/// newfstatat(dirfd, pathname, statbuf, flags)
#[inline(always)]
pub fn sys_fstatat(dirfd: i32, pathname: *const u8, statbuf: *mut Stat, flags: i32) -> i64 {
    unsafe { syscall!(SYS_NEWFSTATAT, dirfd, pathname, statbuf, flags) }
}

/// mkdirat(dirfd, pathname, mode)
#[inline(always)]
pub fn sys_mkdirat(dirfd: i32, pathname: *const u8, mode: u32) -> i64 {
    unsafe { syscall!(SYS_MKDIRAT, dirfd, pathname, mode) }
}

/// unlinkat(dirfd, pathname, flags)
#[inline(always)]
pub fn sys_unlinkat(dirfd: i32, pathname: *const u8, flags: i32) -> i64 {
    unsafe { syscall!(SYS_UNLINKAT, dirfd, pathname, flags) }
}

/// symlinkat(target, newdirfd, linkpath)
#[inline(always)]
pub fn sys_symlinkat(target: *const u8, newdirfd: i32, linkpath: *const u8) -> i64 {
    unsafe { syscall!(SYS_SYMLINKAT, target, newdirfd, linkpath) }
}

/// fchmodat(dirfd, pathname, mode, flags)
#[inline(always)]
pub fn sys_fchmodat(dirfd: i32, pathname: *const u8, mode: u32, flags: i32) -> i64 {
    unsafe { syscall!(SYS_FCHMODAT, dirfd, pathname, mode, flags) }
}

/// renameat(olddirfd, oldpath, newdirfd, newpath)
#[inline(always)]
pub fn sys_renameat(olddirfd: i32, oldpath: *const u8, newdirfd: i32, newpath: *const u8) -> i64 {
    unsafe { syscall!(SYS_RENAMEAT, olddirfd, oldpath, newdirfd, newpath) }
}
