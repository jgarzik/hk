//! Extended attributes (xattr) syscalls

use alloc::vec::Vec;

use crate::fs::{InodeRef, KernelError, LookupFlags, lookup_path_flags};
use crate::uaccess::{UaccessError, UserPtr, access_ok, copy_to_user, strncpy_from_user};
use crate::util::error::KernelResult;

use super::io::fget;

/// XATTR_CREATE - set value, fail if attr already exists
pub const XATTR_CREATE: u32 = 0x1;
/// XATTR_REPLACE - set value, fail if attr doesn't exist
pub const XATTR_REPLACE: u32 = 0x2;
/// Maximum attribute name length
pub const XATTR_NAME_MAX: usize = 255;
/// Maximum attribute value size (64KB)
pub const XATTR_SIZE_MAX: usize = 65536;

/// Largest listxattr buffer (Linux XATTR_LIST_MAX)
pub const XATTR_LIST_MAX: usize = 65536;

/// errno of a failed xattr inode op: the ones a caller can act on as
/// they are, EACCES as EPERM, anything else EINVAL
fn xattr_err(e: KernelError) -> KernelError {
    match e {
        KernelError::NotFound
        | KernelError::NoData
        | KernelError::AlreadyExists
        | KernelError::Range
        | KernelError::OperationNotSupported
        | KernelError::Io => e,
        KernelError::PermissionDenied => KernelError::NotPermitted,
        // A file system out of xattr space or memory (Linux: ENOSPC,
        // ENOMEM from the handler)
        KernelError::NoSpace | KernelError::OutOfMemory => e,
        _ => KernelError::InvalidArgument,
    }
}

/// An xattr name, any bytes but NUL (Linux import_xattr_name): empty
/// or without a NUL in XATTR_NAME_MAX + 1 bytes is ERANGE, a fault
/// EFAULT
fn xattr_name(ptr: UserPtr<u8>) -> KernelResult<Vec<u8>> {
    match strncpy_from_user(ptr.addr(), XATTR_NAME_MAX + 1) {
        Ok(name) if name.is_empty() => Err(KernelError::Range),
        Ok(name) => Ok(name),
        Err(UaccessError::TooLong) => Err(KernelError::Range),
        Err(_) => Err(KernelError::BadAddress),
    }
}

/// Lookup flags of the path xattr calls (the l* ones do not follow)
fn xattr_lookup(follow: bool) -> LookupFlags {
    LookupFlags {
        follow,
        ..LookupFlags::open()
    }
}

/// Copy xattr value from user space
fn copy_xattr_value_from_user(value_ptr: UserPtr<u8>, size: u64) -> KernelResult<Vec<u8>> {
    use crate::uaccess::copy_from_user;

    // Linux setxattr_copy: E2BIG
    if size > XATTR_SIZE_MAX as u64 {
        return Err(KernelError::ArgListTooLong);
    }

    if size == 0 {
        return Ok(Vec::new());
    }

    // Validate user buffer (EFAULT before ENOMEM)
    if !access_ok(value_ptr.addr(), size as usize) {
        return Err(KernelError::BadAddress);
    }

    // Allocate (ENOMEM, Linux kvmalloc) and copy value from user space
    let mut value = crate::util::kmem::try_vec(size as usize, 0u8)?;
    copy_from_user(&mut value, value_ptr.addr(), size as usize)?;
    Ok(value)
}

/// Linux vfs_setxattr, write access already held: under exclusive
/// `i_rwsem`, validate `security.capability` (header first, then
/// CAP_SETFCAP, matching Linux `cap_convert_nscap`) or run
/// `xattr_permission`, then call the file system's op.
fn setxattr_inode(inode: &InodeRef, name: &[u8], value: &[u8], flags: i32) -> KernelResult<()> {
    let _lock = inode.lock();
    if name == super::dac::XATTR_NAME_CAPS {
        super::dac::validate_vfs_cap_set(value)?;
    } else {
        super::dac::xattr_permission(inode, name, super::dac::MAY_WRITE)?;
    }
    inode
        .i_op()
        .setxattr(inode, name, value, flags as u32)
        .map_err(xattr_err)
}

/// XATTR_CREATE / XATTR_REPLACE only
fn xattr_flags_ok(flags: i32) -> KernelResult<()> {
    if flags as u32 & !(XATTR_CREATE | XATTR_REPLACE) != 0 {
        return Err(KernelError::InvalidArgument);
    }
    Ok(())
}

/// sys_setxattr - set an extended attribute value
///
/// # Arguments
/// * `path_ptr` - User pointer to path string
/// * `name_ptr` - User pointer to attribute name string
/// * `value_ptr` - User pointer to attribute value
/// * `size` - Size of the value
/// * `flags` - XATTR_CREATE or XATTR_REPLACE
pub fn sys_setxattr(
    path_ptr: UserPtr<u8>,
    name_ptr: UserPtr<u8>,
    value_ptr: UserPtr<u8>,
    size: u64,
    flags: i32,
) -> KernelResult<()> {
    do_setxattr(path_ptr, name_ptr, value_ptr, size, flags, true)
}

/// sys_lsetxattr - set an extended attribute value (don't follow symlinks)
pub fn sys_lsetxattr(
    path_ptr: UserPtr<u8>,
    name_ptr: UserPtr<u8>,
    value_ptr: UserPtr<u8>,
    size: u64,
    flags: i32,
) -> KernelResult<()> {
    do_setxattr(path_ptr, name_ptr, value_ptr, size, flags, false)
}

/// Internal helper for setxattr/lsetxattr
fn do_setxattr(
    path_ptr: UserPtr<u8>,
    name_ptr: UserPtr<u8>,
    value_ptr: UserPtr<u8>,
    size: u64,
    flags: i32,
    follow: bool,
) -> KernelResult<()> {
    xattr_flags_ok(flags)?;
    let path = crate::fs::namei::getname(path_ptr, false)?;
    let name = xattr_name(name_ptr)?;
    let value = copy_xattr_value_from_user(value_ptr, size)?;
    let fpath =
        crate::fs::namei::path_lookup(crate::fs::namei::Start::Cwd, &path, xattr_lookup(follow))?;
    let inode = fpath.dentry.get_inode().ok_or(KernelError::NotFound)?;
    // setxattr/removexattr: write access first (EROFS), held across
    let _w = fpath.mnt.want_write()?;
    setxattr_inode(&inode, &name, &value, flags)
}

/// sys_fsetxattr - set an extended attribute value on a file descriptor
pub fn sys_fsetxattr(
    fd: crate::task::Fd,
    name_ptr: UserPtr<u8>,
    value_ptr: UserPtr<u8>,
    size: u64,
    flags: i32,
) -> KernelResult<()> {
    xattr_flags_ok(flags)?;
    let file = fget(fd)?;
    let name = xattr_name(name_ptr)?;
    let value = copy_xattr_value_from_user(value_ptr, size)?;
    let inode = file.get_inode().ok_or(KernelError::BadFd)?;
    // setxattr/removexattr: write access first (EROFS), held across
    let _w = file.want_write()?;
    setxattr_inode(&inode, &name, &value, flags)
}

/// Linux do_getxattr: the permission check, then the value into the
/// `size`-byte user buffer (size 0: only its length); ERANGE from the
/// file system when the buffer is too small
fn getxattr_inode(
    inode: &InodeRef,
    name: &[u8],
    value_ptr: UserPtr<u8>,
    size: u64,
) -> KernelResult<usize> {
    super::dac::xattr_permission(inode, name, super::dac::MAY_READ)?;
    if size == 0 {
        return inode
            .i_op()
            .getxattr(inode, name, &mut [])
            .map_err(xattr_err);
    }
    // A larger buffer is clamped (Linux do_getxattr): no value is longer
    let size = size.min(XATTR_SIZE_MAX as u64) as usize;
    // Allocate kernel buffer (ENOMEM, Linux kvzalloc); the user buffer
    // is only touched by the copy
    let mut value = crate::util::kmem::try_vec(size, 0u8)?;
    let n = inode
        .i_op()
        .getxattr(inode, name, &mut value)
        .map_err(|e| too_big(xattr_err(e), size, XATTR_SIZE_MAX))?;
    copy_out(value_ptr, &value[..n])
}

/// ERANGE for a buffer of the largest size: what the file system has
/// cannot be returned at all (Linux do_getxattr, listxattr: E2BIG)
fn too_big(e: KernelError, size: usize, max: usize) -> KernelError {
    if e == KernelError::Range && size >= max {
        KernelError::ArgListTooLong
    } else {
        e
    }
}

/// The `n` bytes of `buf` to user `ptr`, none touched when `n` is 0
fn copy_out(ptr: UserPtr<u8>, buf: &[u8]) -> KernelResult<usize> {
    if !buf.is_empty() {
        copy_to_user(ptr.addr(), buf)?;
    }
    Ok(buf.len())
}

/// sys_getxattr - get an extended attribute value
///
/// # Arguments
/// * `path_ptr` - User pointer to path string
/// * `name_ptr` - User pointer to attribute name string
/// * `value_ptr` - User pointer to buffer for attribute value
/// * `size` - Size of the buffer (0 to query size needed)
///
/// # Returns
/// Size of attribute value
pub fn sys_getxattr(
    path_ptr: UserPtr<u8>,
    name_ptr: UserPtr<u8>,
    value_ptr: UserPtr<u8>,
    size: u64,
) -> KernelResult<usize> {
    do_getxattr(path_ptr, name_ptr, value_ptr, size, true)
}

/// sys_lgetxattr - get an extended attribute value (don't follow symlinks)
pub fn sys_lgetxattr(
    path_ptr: UserPtr<u8>,
    name_ptr: UserPtr<u8>,
    value_ptr: UserPtr<u8>,
    size: u64,
) -> KernelResult<usize> {
    do_getxattr(path_ptr, name_ptr, value_ptr, size, false)
}

/// Internal helper for getxattr/lgetxattr
fn do_getxattr(
    path_ptr: UserPtr<u8>,
    name_ptr: UserPtr<u8>,
    value_ptr: UserPtr<u8>,
    size: u64,
    follow: bool,
) -> KernelResult<usize> {
    let path = crate::fs::namei::getname(path_ptr, false)?;
    let name = xattr_name(name_ptr)?;
    let dentry = lookup_path_flags(&path, xattr_lookup(follow))?;
    let inode = dentry.get_inode().ok_or(KernelError::NotFound)?;
    getxattr_inode(&inode, &name, value_ptr, size)
}

/// sys_fgetxattr - get an extended attribute value from a file descriptor
pub fn sys_fgetxattr(
    fd: crate::task::Fd,
    name_ptr: UserPtr<u8>,
    value_ptr: UserPtr<u8>,
    size: u64,
) -> KernelResult<usize> {
    let file = fget(fd)?;
    let name = xattr_name(name_ptr)?;
    let inode = file.get_inode().ok_or(KernelError::BadFd)?;
    getxattr_inode(&inode, &name, value_ptr, size)
}

/// Linux listxattr: the NUL-separated names into the `size`-byte user
/// buffer (size 0: only their length)
fn listxattr_inode(inode: &InodeRef, list_ptr: UserPtr<u8>, size: u64) -> KernelResult<usize> {
    if size == 0 {
        return inode.i_op().listxattr(inode, &mut []).map_err(xattr_err);
    }
    // At most XATTR_LIST_MAX (Linux listxattr), a fallible buffer; the
    // user buffer is only touched by the copy
    let size = size.min(XATTR_LIST_MAX as u64) as usize;
    let mut list = crate::util::kmem::try_vec(size, 0u8)?;
    let n = inode
        .i_op()
        .listxattr(inode, &mut list)
        .map_err(|e| too_big(xattr_err(e), size, XATTR_LIST_MAX))?;
    copy_out(list_ptr, &list[..n])
}

/// sys_listxattr - list extended attribute names
///
/// # Arguments
/// * `path_ptr` - User pointer to path string
/// * `list_ptr` - User pointer to buffer for null-separated attribute names
/// * `size` - Size of the buffer (0 to query size needed)
///
/// # Returns
/// Total size of attribute names
pub fn sys_listxattr(
    path_ptr: UserPtr<u8>,
    list_ptr: UserPtr<u8>,
    size: u64,
) -> KernelResult<usize> {
    do_listxattr(path_ptr, list_ptr, size, true)
}

/// sys_llistxattr - list extended attribute names (don't follow symlinks)
pub fn sys_llistxattr(
    path_ptr: UserPtr<u8>,
    list_ptr: UserPtr<u8>,
    size: u64,
) -> KernelResult<usize> {
    do_listxattr(path_ptr, list_ptr, size, false)
}

/// Internal helper for listxattr/llistxattr
fn do_listxattr(
    path_ptr: UserPtr<u8>,
    list_ptr: UserPtr<u8>,
    size: u64,
    follow: bool,
) -> KernelResult<usize> {
    let path = crate::fs::namei::getname(path_ptr, false)?;
    let dentry = lookup_path_flags(&path, xattr_lookup(follow))?;
    let inode = dentry.get_inode().ok_or(KernelError::NotFound)?;
    listxattr_inode(&inode, list_ptr, size)
}

/// sys_flistxattr - list extended attribute names from a file descriptor
pub fn sys_flistxattr(
    fd: crate::task::Fd,
    list_ptr: UserPtr<u8>,
    size: u64,
) -> KernelResult<usize> {
    let inode = fget(fd)?.get_inode().ok_or(KernelError::BadFd)?;
    listxattr_inode(&inode, list_ptr, size)
}

/// Linux vfs_removexattr, write access already held: under exclusive
/// `i_rwsem`, check permission and remove the attribute.
fn removexattr_inode(inode: &InodeRef, name: &[u8]) -> KernelResult<()> {
    let _lock = inode.lock();
    super::dac::xattr_permission(inode, name, super::dac::MAY_WRITE)?;
    inode.i_op().removexattr(inode, name).map_err(xattr_err)
}

/// sys_removexattr - remove an extended attribute
///
/// # Arguments
/// * `path_ptr` - User pointer to path string
/// * `name_ptr` - User pointer to attribute name string
pub fn sys_removexattr(path_ptr: UserPtr<u8>, name_ptr: UserPtr<u8>) -> KernelResult<()> {
    do_removexattr(path_ptr, name_ptr, true)
}

/// sys_lremovexattr - remove an extended attribute (don't follow symlinks)
pub fn sys_lremovexattr(path_ptr: UserPtr<u8>, name_ptr: UserPtr<u8>) -> KernelResult<()> {
    do_removexattr(path_ptr, name_ptr, false)
}

/// Internal helper for removexattr/lremovexattr
fn do_removexattr(path_ptr: UserPtr<u8>, name_ptr: UserPtr<u8>, follow: bool) -> KernelResult<()> {
    let path = crate::fs::namei::getname(path_ptr, false)?;
    let name = xattr_name(name_ptr)?;
    let fpath =
        crate::fs::namei::path_lookup(crate::fs::namei::Start::Cwd, &path, xattr_lookup(follow))?;
    let inode = fpath.dentry.get_inode().ok_or(KernelError::NotFound)?;
    // setxattr/removexattr: write access first (EROFS), held across
    let _w = fpath.mnt.want_write()?;
    removexattr_inode(&inode, &name)
}

/// sys_fremovexattr - remove an extended attribute from a file descriptor
pub fn sys_fremovexattr(fd: crate::task::Fd, name_ptr: UserPtr<u8>) -> KernelResult<()> {
    let file = fget(fd)?;
    let name = xattr_name(name_ptr)?;
    let inode = file.get_inode().ok_or(KernelError::BadFd)?;
    // setxattr/removexattr: write access first (EROFS), held across
    let _w = file.want_write()?;
    removexattr_inode(&inode, &name)
}
