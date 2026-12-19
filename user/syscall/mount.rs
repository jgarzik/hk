//! Mounts, the new mount API and swap

use crate::arch::*;

#[inline(always)]
pub fn sys_mount(
    source: *const u8,
    target: *const u8,
    fstype: *const u8,
    flags: u64,
    data: u64,
) -> i64 {
    unsafe { syscall!(SYS_MOUNT, source, target, fstype, flags, data) }
}

#[inline(always)]
pub fn sys_umount2(target: *const u8, flags: u64) -> i64 {
    unsafe { syscall!(SYS_UMOUNT2, target, flags) }
}

/// pivot_root(new_root, put_old) - change the root filesystem
#[inline(always)]
pub fn sys_pivot_root(new_root: *const u8, put_old: *const u8) -> i64 {
    unsafe { syscall!(SYS_PIVOT_ROOT, new_root, put_old) }
}

/// swapon(path, swapflags) - enable a swap device/file
#[inline(always)]
pub fn sys_swapon(path: *const u8, swapflags: i32) -> i64 {
    unsafe { syscall!(SYS_SWAPON, path, swapflags as u64) }
}

/// swapoff(path) - disable a swap device/file
#[inline(always)]
pub fn sys_swapoff(path: *const u8) -> i64 {
    unsafe { syscall!(SYS_SWAPOFF, path) }
}

pub fn sys_open_tree(dfd: i32, path: *const u8, flags: u32) -> i64 {
    unsafe { syscall!(SYS_OPEN_TREE, dfd as u64, path, flags as u64) }
}

pub fn sys_move_mount(
    from_dfd: i32,
    from_path: *const u8,
    to_dfd: i32,
    to_path: *const u8,
    flags: u32,
) -> i64 {
    unsafe {
        syscall!(
            SYS_MOVE_MOUNT,
            from_dfd as u64,
            from_path,
            to_dfd as u64,
            to_path,
            flags as u64
        )
    }
}

pub fn sys_fsopen(fs_name: *const u8, flags: u32) -> i64 {
    unsafe { syscall!(SYS_FSOPEN, fs_name, flags as u64) }
}

pub fn sys_fsconfig(fd: i32, cmd: u32, key: *const u8, value: *const u8, aux: i32) -> i64 {
    unsafe { syscall!(SYS_FSCONFIG, fd as u64, cmd as u64, key, value, aux as u64) }
}

pub fn sys_fsmount(fs_fd: i32, flags: u32, attr_flags: u32) -> i64 {
    unsafe { syscall!(SYS_FSMOUNT, fs_fd as u64, flags as u64, attr_flags as u64) }
}

pub fn sys_fspick(dfd: i32, path: *const u8, flags: u32) -> i64 {
    unsafe { syscall!(SYS_FSPICK, dfd as u64, path, flags as u64) }
}

pub fn sys_mount_setattr(
    dfd: i32,
    path: *const u8,
    flags: u32,
    uattr: *const u8,
    usize_arg: usize,
) -> i64 {
    unsafe {
        syscall!(
            SYS_MOUNT_SETATTR,
            dfd as u64,
            path,
            flags as u64,
            uattr,
            usize_arg as u64
        )
    }
}

pub fn sys_statmount(req: *const u8, buf: *mut u8, bufsize: usize, flags: u32) -> i64 {
    unsafe { syscall!(SYS_STATMOUNT, req, buf, bufsize as u64, flags as u64) }
}

pub fn sys_listmount(req: *const u8, mnt_ids: *mut u64, nr: usize, flags: u32) -> i64 {
    unsafe { syscall!(SYS_LISTMOUNT, req, mnt_ids, nr as u64, flags as u64) }
}
