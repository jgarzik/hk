//! Mounts, the new mount API and swap

use crate::arch::*;
use crate::buf::Dst;
use crate::types::{MntIdReq, MountAttr};
use core::ffi::CStr;

#[inline(always)]
pub fn sys_mount(
    source: Option<&CStr>,
    target: &CStr,
    fstype: Option<&CStr>,
    flags: u64,
    data: Option<&CStr>,
) -> i64 {
    unsafe { syscall!(SYS_MOUNT, source, target, fstype, flags, data) }
}

#[inline(always)]
pub fn sys_umount2(target: &CStr, flags: u64) -> i64 {
    unsafe { syscall!(SYS_UMOUNT2, target, flags) }
}

/// pivot_root(new_root, put_old) - change the root filesystem
#[inline(always)]
pub fn sys_pivot_root(new_root: &CStr, put_old: &CStr) -> i64 {
    unsafe { syscall!(SYS_PIVOT_ROOT, new_root, put_old) }
}

/// swapon(path, swapflags) - enable a swap device/file
#[inline(always)]
pub fn sys_swapon(path: &CStr, swapflags: i32) -> i64 {
    unsafe { syscall!(SYS_SWAPON, path, swapflags as u64) }
}

/// swapoff(path) - disable a swap device/file
#[inline(always)]
pub fn sys_swapoff(path: &CStr) -> i64 {
    unsafe { syscall!(SYS_SWAPOFF, path) }
}

pub fn sys_open_tree(dfd: i32, path: &CStr, flags: u32) -> i64 {
    unsafe { syscall!(SYS_OPEN_TREE, dfd as u64, path, flags as u64) }
}

pub fn sys_move_mount(
    from_dfd: i32,
    from_path: &CStr,
    to_dfd: i32,
    to_path: &CStr,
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

pub fn sys_fsopen(fs_name: &CStr, flags: u32) -> i64 {
    unsafe { syscall!(SYS_FSOPEN, fs_name, flags as u64) }
}

pub fn sys_fsconfig(fd: i32, cmd: u32, key: Option<&CStr>, value: Option<&CStr>, aux: i32) -> i64 {
    unsafe { syscall!(SYS_FSCONFIG, fd as u64, cmd as u64, key, value, aux as u64) }
}

pub fn sys_fsmount(fs_fd: i32, flags: u32, attr_flags: u32) -> i64 {
    unsafe { syscall!(SYS_FSMOUNT, fs_fd as u64, flags as u64, attr_flags as u64) }
}

pub fn sys_fspick(dfd: i32, path: &CStr, flags: u32) -> i64 {
    unsafe { syscall!(SYS_FSPICK, dfd as u64, path, flags as u64) }
}

pub fn sys_mount_setattr(
    dfd: i32,
    path: Option<&CStr>,
    flags: u32,
    attr: Option<&MountAttr>,
) -> i64 {
    let size = attr.map_or(0, size_of_val);
    // SAFETY: live references to what the kernel reads and writes
    unsafe { syscall!(SYS_MOUNT_SETATTR, dfd, path, flags, attr, size) }
}

pub fn sys_statmount(req: &MntIdReq, buf: impl Dst, flags: u32) -> i64 {
    assert!(req.size as usize <= size_of::<MntIdReq>());
    let (ptr, len) = buf.raw();
    // SAFETY: a live request, and `Dst`'s contract covers the answer
    unsafe { syscall!(SYS_STATMOUNT, req, ptr, len, flags) }
}

pub fn sys_listmount(req: &MntIdReq, ids: &mut [u64], flags: u32) -> i64 {
    assert!(req.size as usize <= size_of::<MntIdReq>());
    // SAFETY: live references to what the kernel reads and writes
    unsafe { syscall!(SYS_LISTMOUNT, req, ids.as_mut_ptr(), ids.len(), flags) }
}
