//! Kernel VFS path/file/directory exports for stackable loadable filesystem
//! modules (`overlay.ko`, etc.).

use alloc::boxed::Box;
use core::ffi::c_void;

use crate::export_symbol;
use crate::fs::dentry::{Dentry, LookupBits, d_drop, d_move};
use crate::fs::file::{DirContext, DirEntry, RwFlags, flags as fflags};
use crate::fs::inode::{DevId, FileType, Iattr, InodeMode, InodeRef};
use crate::fs::iov_iter::{IovDest, IovSource};
use crate::fs::namei::{LookupFlags, kern_path, lookup_excl, lookup_one};
use crate::fs::open::file_open_root;
use crate::fs::path_ref::Path;
use crate::util::error::KernelError;
use crate::util::kalloc::try_box;

use super::super::err_to_i32;
use super::super::fs_abi::{
    DT_BLK, DT_CHR, DT_DIR, DT_FIFO, DT_LNK, DT_REG, DT_SOCK, HK_ATTR_ATIME, HK_ATTR_ATIME_SET,
    HK_ATTR_CTIME, HK_ATTR_FORCE, HK_ATTR_GID, HK_ATTR_KILL_SGID, HK_ATTR_KILL_SUID, HK_ATTR_MODE,
    HK_ATTR_MTIME, HK_ATTR_MTIME_SET, HK_ATTR_OPEN, HK_ATTR_SIZE, HK_ATTR_TOUCH, HK_ATTR_UID,
    HkIattr, HkTimespec, HkVfsPath, HkVfsReaddirCb, HkVfsStat,
};
use super::fs_bridge::hk_ts_from;
use super::set_err;

fn slice_ro<'a>(ptr: *const u8, len: usize) -> &'a [u8] {
    if len == 0 || ptr.is_null() {
        &[]
    } else {
        // SAFETY: caller guarantees `ptr[..len]` is readable for the call duration.
        unsafe { core::slice::from_raw_parts(ptr, len) }
    }
}

fn slice_rw<'a>(ptr: *mut u8, len: usize) -> &'a mut [u8] {
    if len == 0 || ptr.is_null() {
        &mut []
    } else {
        // SAFETY: caller guarantees `ptr[..len]` is writable for the call duration.
        unsafe { core::slice::from_raw_parts_mut(ptr, len) }
    }
}

/// Write an errno to `err_out` if non-null.
///
/// # Safety
/// `err_out` must be null or writable.
unsafe fn set_err_opt(err_out: *mut i32, e: KernelError) {
    // SAFETY: caller guarantees `err_out` is null or writable.
    unsafe { set_err(err_out, e) };
}

/// Box `p` as an opaque `*mut HkVfsPath`, storing OOM into `err_out`.
///
/// # Safety
/// `err_out` must be null or writable.
unsafe fn box_path(p: Path, err_out: *mut i32) -> *mut HkVfsPath {
    match try_box(p) {
        Ok(b) => Box::into_raw(b).cast::<HkVfsPath>(),
        Err(e) => {
            // SAFETY: caller guarantees `err_out` is null or writable.
            unsafe { set_err_opt(err_out, e) };
            core::ptr::null_mut()
        }
    }
}

/// Borrow a live `*const HkVfsPath` as `&Path`.
///
/// # Safety
/// `p` must be null or point to a live `Path` allocated by `box_path`.
unsafe fn path_ref<'a>(p: *const HkVfsPath) -> Option<&'a Path> {
    if p.is_null() {
        None
    } else {
        // SAFETY: caller guarantees `p` is a live `HkVfsPath`.
        Some(unsafe { &*p.cast::<Path>() })
    }
}

fn file_type_to_dtype(ft: FileType) -> u8 {
    match ft {
        FileType::Regular => DT_REG,
        FileType::Directory => DT_DIR,
        FileType::Symlink => DT_LNK,
        FileType::CharDev => DT_CHR,
        FileType::BlockDev => DT_BLK,
        FileType::Fifo => DT_FIFO,
        FileType::Socket => DT_SOCK,
    }
}

fn hk_to_iattr(a: &HkIattr) -> Iattr {
    Iattr {
        mode: (a.valid & HK_ATTR_MODE != 0).then_some(a.mode),
        uid: (a.valid & HK_ATTR_UID != 0).then_some(a.uid),
        gid: (a.valid & HK_ATTR_GID != 0).then_some(a.gid),
        size: (a.valid & HK_ATTR_SIZE != 0).then_some(a.size),
        atime: (a.valid & HK_ATTR_ATIME != 0).then(|| hk_ts_from(a.atime)),
        mtime: (a.valid & HK_ATTR_MTIME != 0).then(|| hk_ts_from(a.mtime)),
        ctime: (a.valid & HK_ATTR_CTIME != 0).then(|| hk_ts_from(a.ctime)),
        atime_set: a.valid & HK_ATTR_ATIME_SET != 0,
        mtime_set: a.valid & HK_ATTR_MTIME_SET != 0,
        force: a.valid & HK_ATTR_FORCE != 0,
        kill_suid: a.valid & HK_ATTR_KILL_SUID != 0,
        kill_sgid: a.valid & HK_ATTR_KILL_SGID != 0,
        kill_priv: false,
        open: a.valid & HK_ATTR_OPEN != 0,
        touch: a.valid & HK_ATTR_TOUCH != 0,
    }
}

/// Resolve a VFS path string to a pinned `*mut HkVfsPath`.
///
/// # Safety
/// `path[..len]` must be readable; `err_out` must be null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_vfs_lookup_path(
    path: *const u8,
    len: usize,
    follow: bool,
    err_out: *mut i32,
) -> *mut HkVfsPath {
    let flags = LookupFlags {
        follow,
        ..LookupFlags::open()
    };
    match kern_path(slice_ro(path, len), flags) {
        // SAFETY: `err_out` is null or writable per caller contract.
        Ok(p) => unsafe { box_path(p, err_out) },
        Err(e) => {
            // SAFETY: `err_out` is null or writable per caller contract.
            unsafe { set_err_opt(err_out, e) };
            core::ptr::null_mut()
        }
    }
}
export_symbol!(hk_vfs_lookup_path);

/// Lockdep nesting subclasses for stacked-filesystem underlying inodes
/// (Linux `I_MUTEX_PARENT` / `I_MUTEX_CHILD` beneath overlay's subclass 0).
const STACKED_LOCK: u8 = 2;
const STACKED_LOCK_CHILD: u8 = 3;

/// Look up a single child component `name[..len]` inside directory `parent`.
///
/// # Safety
/// `parent` must be a valid `*const HkVfsPath`; `name[..len]` readable; `err_out` null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_vfs_lookup_child(
    parent: *const HkVfsPath,
    name: *const u8,
    len: usize,
    err_out: *mut i32,
) -> *mut HkVfsPath {
    // SAFETY: caller contract.
    let Some(p) = (unsafe { path_ref(parent) }) else {
        // SAFETY: caller contract.
        unsafe { set_err_opt(err_out, KernelError::InvalidArgument) };
        return core::ptr::null_mut();
    };
    let Some(dir) = p.get_inode() else {
        // SAFETY: caller contract.
        unsafe { set_err_opt(err_out, KernelError::NotFound) };
        return core::ptr::null_mut();
    };
    if !dir.mode().is_dir() {
        // SAFETY: caller contract.
        unsafe { set_err_opt(err_out, KernelError::NotDirectory) };
        return core::ptr::null_mut();
    }
    let _g = dir.lock_shared_nested(STACKED_LOCK);
    match lookup_one(&p.dentry, slice_ro(name, len), LookupBits::empty()) {
        Ok(child) => {
            if child.is_negative() {
                // SAFETY: caller contract.
                unsafe { set_err_opt(err_out, KernelError::NotFound) };
                return core::ptr::null_mut();
            }
            let cp = Path::new(p.mnt.clone(), child);
            // SAFETY: caller contract.
            unsafe { box_path(cp, err_out) }
        }
        Err(e) => {
            // SAFETY: caller contract.
            unsafe { set_err_opt(err_out, e) };
            core::ptr::null_mut()
        }
    }
}
export_symbol!(hk_vfs_lookup_child);

/// Clone an existing `*const HkVfsPath`.
///
/// # Safety
/// `path` must be a valid `*const HkVfsPath`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_vfs_path_clone(path: *const HkVfsPath) -> *mut HkVfsPath {
    // SAFETY: caller contract.
    let Some(p) = (unsafe { path_ref(path) }) else {
        return core::ptr::null_mut();
    };
    // SAFETY: null `err_out` is permitted.
    unsafe { box_path(p.clone(), core::ptr::null_mut()) }
}
export_symbol!(hk_vfs_path_clone);

/// Drop and free an owned `*mut HkVfsPath`.
///
/// # Safety
/// `path` must be null or an owned pointer from `hk_vfs_*`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_vfs_path_put(path: *mut HkVfsPath) {
    if !path.is_null() {
        // SAFETY: caller transfers ownership from `Box::into_raw`.
        drop(unsafe { Box::from_raw(path.cast::<Path>()) });
    }
}
export_symbol!(hk_vfs_path_put);

/// Read inode metadata from `path` into `*out`.
///
/// # Safety
/// `path` must be valid; `out` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_vfs_path_stat(path: *const HkVfsPath, out: *mut HkVfsStat) -> i32 {
    if out.is_null() {
        return KernelError::InvalidArgument.to_errno_neg();
    }
    // SAFETY: caller contract.
    let Some(p) = (unsafe { path_ref(path) }) else {
        return KernelError::InvalidArgument.to_errno_neg();
    };
    let Some(inode) = p.get_inode() else {
        return KernelError::NotFound.to_errno_neg();
    };
    let attr = inode.i_op().getattr(&inode);
    let ts = |t: crate::fs::inode::Timespec| HkTimespec {
        sec: t.sec,
        nsec: i64::from(t.nsec),
    };
    let st = HkVfsStat {
        ino: attr.ino,
        size: attr.size,
        rdev: u64::from(attr.rdev.encode()),
        nlink: attr.nlink,
        mode: attr.mode.raw(),
        _pad: 0,
        uid: attr.uid,
        gid: attr.gid,
        atime: ts(attr.atime),
        mtime: ts(attr.mtime),
        ctime: ts(attr.ctime),
    };
    // SAFETY: `out` is non-null and writable per caller contract.
    unsafe { out.write(st) };
    0
}
export_symbol!(hk_vfs_path_stat);

/// Read bytes from regular file `path` at `pos` into `dst[..len]`.
///
/// # Safety
/// `path` must be valid; `dst[..len]` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_vfs_read_file(
    path: *const HkVfsPath,
    pos: u64,
    dst: *mut u8,
    len: usize,
) -> isize {
    // SAFETY: caller contract.
    let Some(p) = (unsafe { path_ref(path) }) else {
        return KernelError::InvalidArgument.to_errno_neg() as isize;
    };
    let file = match file_open_root(p, fflags::O_RDONLY) {
        Ok(f) => f,
        Err(e) => return e.to_errno_neg() as isize,
    };
    let mut iov = IovDest::kernel(slice_rw(dst, len));
    match file
        .f_op
        .read_iter(&file, &mut iov, Some(pos), RwFlags::empty())
    {
        Ok(n) => n as isize,
        Err(e) => e.to_errno_neg() as isize,
    }
}
export_symbol!(hk_vfs_read_file);

/// Write bytes from `src[..len]` to regular file `path` at `pos`.
///
/// # Safety
/// `path` must be valid; `src[..len]` must be readable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_vfs_write_file(
    path: *const HkVfsPath,
    pos: u64,
    src: *const u8,
    len: usize,
    trunc: bool,
) -> isize {
    // SAFETY: caller contract.
    let Some(p) = (unsafe { path_ref(path) }) else {
        return KernelError::InvalidArgument.to_errno_neg() as isize;
    };
    let mut fl = fflags::O_WRONLY;
    if trunc {
        fl |= fflags::O_TRUNC;
    }
    let file = match file_open_root(p, fl) {
        Ok(f) => f,
        Err(e) => return e.to_errno_neg() as isize,
    };
    let mut iov = IovSource::kernel(slice_ro(src, len));
    match file
        .f_op
        .write_iter(&file, &mut iov, Some(pos), RwFlags::STACKED)
    {
        Ok(n) => n as isize,
        Err(e) => e.to_errno_neg() as isize,
    }
}
export_symbol!(hk_vfs_write_file);

/// Create a new child entry in `dir_p` via `f` and return its boxed path.
///
/// # Safety
/// `err_out` must be null or writable.
unsafe fn create_in_dir(
    dir_p: &Path,
    name: &[u8],
    f: impl FnOnce(&InodeRef) -> Result<InodeRef, KernelError>,
    err_out: *mut i32,
) -> *mut HkVfsPath {
    let res = (|| -> Result<Path, KernelError> {
        let dir = dir_p.get_inode().ok_or(KernelError::NotFound)?;
        if !dir.mode().is_dir() {
            return Err(KernelError::NotDirectory);
        }
        let _w = dir_p.mnt.want_write()?;
        let _g = dir.lock_nested(STACKED_LOCK);
        lookup_excl(&dir_p.dentry, name, LookupBits::CREATE | LookupBits::EXCL)?;
        let d = Dentry::prealloc(&dir_p.dentry, name)?;
        let inode = f(&dir)?;
        let added = Dentry::add(&dir_p.dentry, d, Some(inode));
        Ok(Path::new(dir_p.mnt.clone(), added))
    })();
    match res {
        // SAFETY: caller guarantees `err_out` is null or writable.
        Ok(p) => unsafe { box_path(p, err_out) },
        Err(e) => {
            // SAFETY: caller guarantees `err_out` is null or writable.
            unsafe { set_err_opt(err_out, e) };
            core::ptr::null_mut()
        }
    }
}

/// Create a regular file in directory `dir`.
///
/// # Safety
/// `dir` must be valid; `name[..len]` readable; `err_out` null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_vfs_create(
    dir: *const HkVfsPath,
    name: *const u8,
    len: usize,
    mode: u16,
    err_out: *mut i32,
) -> *mut HkVfsPath {
    // SAFETY: caller contract.
    let Some(p) = (unsafe { path_ref(dir) }) else {
        // SAFETY: caller contract.
        unsafe { set_err_opt(err_out, KernelError::InvalidArgument) };
        return core::ptr::null_mut();
    };
    let nm = slice_ro(name, len);
    let m = InodeMode::regular(mode & 0o7777);
    // SAFETY: caller contract.
    unsafe { create_in_dir(p, nm, |d| d.i_op().create(d, nm, m), err_out) }
}
export_symbol!(hk_vfs_create);

/// Create a subdirectory in `dir`.
///
/// # Safety
/// `dir` must be valid; `name[..len]` readable; `err_out` null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_vfs_mkdir(
    dir: *const HkVfsPath,
    name: *const u8,
    len: usize,
    mode: u16,
    err_out: *mut i32,
) -> *mut HkVfsPath {
    // SAFETY: caller contract.
    let Some(p) = (unsafe { path_ref(dir) }) else {
        // SAFETY: caller contract.
        unsafe { set_err_opt(err_out, KernelError::InvalidArgument) };
        return core::ptr::null_mut();
    };
    let nm = slice_ro(name, len);
    let m = InodeMode::directory(mode & 0o7777);
    // SAFETY: caller contract.
    unsafe { create_in_dir(p, nm, |d| d.i_op().mkdir(d, nm, m), err_out) }
}
export_symbol!(hk_vfs_mkdir);

/// Create a special node (e.g. char(0,0) whiteout) in `dir`.
///
/// # Safety
/// `dir` must be valid; `name[..len]` readable; `err_out` null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_vfs_mknod(
    dir: *const HkVfsPath,
    name: *const u8,
    len: usize,
    mode: u16,
    rdev: u64,
    err_out: *mut i32,
) -> *mut HkVfsPath {
    // SAFETY: caller contract.
    let Some(p) = (unsafe { path_ref(dir) }) else {
        // SAFETY: caller contract.
        unsafe { set_err_opt(err_out, KernelError::InvalidArgument) };
        return core::ptr::null_mut();
    };
    let nm = slice_ro(name, len);
    let m = InodeMode(mode);
    let dev = DevId::decode(rdev as u32);
    // SAFETY: caller contract.
    unsafe { create_in_dir(p, nm, |d| d.i_op().mknod(d, nm, m, dev), err_out) }
}
export_symbol!(hk_vfs_mknod);

/// Create a symlink in `dir`.
///
/// # Safety
/// `dir` must be valid; `name[..len]` and `target[..target_len]` readable; `err_out` null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_vfs_symlink(
    dir: *const HkVfsPath,
    name: *const u8,
    len: usize,
    target: *const u8,
    target_len: usize,
    err_out: *mut i32,
) -> *mut HkVfsPath {
    // SAFETY: caller contract.
    let Some(p) = (unsafe { path_ref(dir) }) else {
        // SAFETY: caller contract.
        unsafe { set_err_opt(err_out, KernelError::InvalidArgument) };
        return core::ptr::null_mut();
    };
    let nm = slice_ro(name, len);
    let tgt = slice_ro(target, target_len);
    // SAFETY: caller contract.
    unsafe { create_in_dir(p, nm, |d| d.i_op().symlink(d, nm, tgt), err_out) }
}
export_symbol!(hk_vfs_symlink);

/// Read symlink target bytes of `path` into `buf[..cap]`.
///
/// # Safety
/// `path` must be valid; `buf[..cap]` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_vfs_readlink(
    path: *const HkVfsPath,
    buf: *mut u8,
    cap: usize,
) -> isize {
    // SAFETY: caller contract.
    let Some(p) = (unsafe { path_ref(path) }) else {
        return KernelError::InvalidArgument.to_errno_neg() as isize;
    };
    let Some(inode) = p.get_inode() else {
        return KernelError::NotFound.to_errno_neg() as isize;
    };
    match inode.i_op().readlink(&inode) {
        Ok(tgt) => {
            let n = tgt.len().min(cap);
            slice_rw(buf, n).copy_from_slice(&tgt[..n]);
            n as isize
        }
        Err(e) => e.to_errno_neg() as isize,
    }
}
export_symbol!(hk_vfs_readlink);

fn remove_in_dir(dir_p: &Path, name: &[u8], is_dir: bool) -> Result<(), KernelError> {
    let dir = dir_p.get_inode().ok_or(KernelError::NotFound)?;
    if !dir.mode().is_dir() {
        return Err(KernelError::NotDirectory);
    }
    let _w = dir_p.mnt.want_write()?;
    let _g = dir.lock_nested(STACKED_LOCK);
    let dentry = lookup_one(&dir_p.dentry, name, LookupBits::empty())?;
    let target = dentry.get_inode().ok_or(KernelError::NotFound)?;
    let _tg = target.lock_nested(STACKED_LOCK_CHILD);
    if is_dir {
        dir.i_op().rmdir(&dir, name, &dentry)?;
    } else {
        dir.i_op().unlink(&dir, name, &dentry)?;
    }
    d_drop(&dentry);
    Ok(())
}

/// Unlink a non-directory entry `name[..len]` from `dir`.
///
/// # Safety
/// `dir` must be valid; `name[..len]` readable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_vfs_unlink(dir: *const HkVfsPath, name: *const u8, len: usize) -> i32 {
    // SAFETY: caller contract.
    let Some(p) = (unsafe { path_ref(dir) }) else {
        return KernelError::InvalidArgument.to_errno_neg();
    };
    err_to_i32(remove_in_dir(p, slice_ro(name, len), false))
}
export_symbol!(hk_vfs_unlink);

/// Remove an empty subdirectory `name[..len]` from `dir`.
///
/// # Safety
/// `dir` must be valid; `name[..len]` readable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_vfs_rmdir(dir: *const HkVfsPath, name: *const u8, len: usize) -> i32 {
    // SAFETY: caller contract.
    let Some(p) = (unsafe { path_ref(dir) }) else {
        return KernelError::InvalidArgument.to_errno_neg();
    };
    err_to_i32(remove_in_dir(p, slice_ro(name, len), true))
}
export_symbol!(hk_vfs_rmdir);

/// Rename an entry from `old_dir/old_name` to `new_dir/new_name`.
///
/// # Safety
/// `old_dir`, `new_dir` must be valid; names readable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_vfs_rename(
    old_dir: *const HkVfsPath,
    old_name: *const u8,
    old_len: usize,
    new_dir: *const HkVfsPath,
    new_name: *const u8,
    new_len: usize,
    flags: u32,
) -> i32 {
    // SAFETY: caller contract.
    let (Some(op), Some(np)) = (unsafe { path_ref(old_dir) }, unsafe { path_ref(new_dir) }) else {
        return KernelError::InvalidArgument.to_errno_neg();
    };
    let (Some(od), Some(nd)) = (op.get_inode(), np.get_inode()) else {
        return KernelError::NotFound.to_errno_neg();
    };
    let _w = match op.mnt.want_write() {
        Ok(w) => w,
        Err(e) => return e.to_errno_neg(),
    };
    let on = slice_ro(old_name, old_len);
    let nn = slice_ro(new_name, new_len);
    let same = core::ptr::eq(&raw const *od, &raw const *nd);
    let (_g1, _g2) = if same {
        (od.lock_nested(STACKED_LOCK), None)
    } else if core::ptr::from_ref(&*od).addr() < core::ptr::from_ref(&*nd).addr() {
        (
            od.lock_nested(STACKED_LOCK),
            Some(nd.lock_nested(STACKED_LOCK_CHILD)),
        )
    } else {
        (
            nd.lock_nested(STACKED_LOCK),
            Some(od.lock_nested(STACKED_LOCK_CHILD)),
        )
    };
    let old_d = match lookup_one(&op.dentry, on, LookupBits::empty()) {
        Ok(d) => d,
        Err(e) => return e.to_errno_neg(),
    };
    let target_d = match lookup_one(&np.dentry, nn, LookupBits::RENAME_TARGET) {
        Ok(d) => Some(d),
        Err(KernelError::NotFound) => None,
        Err(e) => return e.to_errno_neg(),
    };
    let res = od.i_op().rename(&od, on, &nd, nn, flags);
    if res.is_ok() {
        if let Some(td) = target_d {
            d_move(&old_d, &td);
        } else {
            d_drop(&old_d);
        }
    }
    err_to_i32(res)
}
export_symbol!(hk_vfs_rename);

/// Apply `attr` to `path`'s inode.
///
/// # Safety
/// `path` and `attr` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_vfs_setattr(path: *const HkVfsPath, attr: *const HkIattr) -> i32 {
    if attr.is_null() {
        return KernelError::InvalidArgument.to_errno_neg();
    }
    // SAFETY: caller contract.
    let Some(p) = (unsafe { path_ref(path) }) else {
        return KernelError::InvalidArgument.to_errno_neg();
    };
    let Some(inode) = p.get_inode() else {
        return KernelError::NotFound.to_errno_neg();
    };
    let _w = match p.mnt.want_write() {
        Ok(w) => w,
        Err(e) => return e.to_errno_neg(),
    };
    // SAFETY: `attr` is non-null and readable per caller contract.
    let ia = hk_to_iattr(unsafe { &*attr });
    let _g = inode.lock_nested(STACKED_LOCK);
    err_to_i32(inode.i_op().setattr(&inode, &ia))
}
export_symbol!(hk_vfs_setattr);

/// Read xattr `name[..name_len]` from `path` into `val[..val_len]`.
///
/// # Safety
/// `path` must be valid; `name` readable; `val` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_vfs_getxattr(
    path: *const HkVfsPath,
    name: *const u8,
    name_len: usize,
    val: *mut u8,
    val_len: usize,
) -> isize {
    // SAFETY: caller contract.
    let Some(p) = (unsafe { path_ref(path) }) else {
        return KernelError::InvalidArgument.to_errno_neg() as isize;
    };
    let Some(inode) = p.get_inode() else {
        return KernelError::NotFound.to_errno_neg() as isize;
    };
    match inode
        .i_op()
        .getxattr(&inode, slice_ro(name, name_len), slice_rw(val, val_len))
    {
        Ok(n) => n as isize,
        Err(e) => e.to_errno_neg() as isize,
    }
}
export_symbol!(hk_vfs_getxattr);

/// Set xattr `name[..name_len]` on `path`.
///
/// # Safety
/// `path` must be valid; `name` and `val` readable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_vfs_setxattr(
    path: *const HkVfsPath,
    name: *const u8,
    name_len: usize,
    val: *const u8,
    val_len: usize,
    flags: u32,
) -> i32 {
    // SAFETY: caller contract.
    let Some(p) = (unsafe { path_ref(path) }) else {
        return KernelError::InvalidArgument.to_errno_neg();
    };
    let Some(inode) = p.get_inode() else {
        return KernelError::NotFound.to_errno_neg();
    };
    let _w = match p.mnt.want_write() {
        Ok(w) => w,
        Err(e) => return e.to_errno_neg(),
    };
    let _g = inode.lock_nested(STACKED_LOCK);
    err_to_i32(inode.i_op().setxattr(
        &inode,
        slice_ro(name, name_len),
        slice_ro(val, val_len),
        flags,
    ))
}
export_symbol!(hk_vfs_setxattr);

/// List xattr names of `path` into `buf[..buf_len]`.
///
/// # Safety
/// `path` must be valid; `buf` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_vfs_listxattr(
    path: *const HkVfsPath,
    buf: *mut u8,
    buf_len: usize,
) -> isize {
    // SAFETY: caller contract.
    let Some(p) = (unsafe { path_ref(path) }) else {
        return KernelError::InvalidArgument.to_errno_neg() as isize;
    };
    let Some(inode) = p.get_inode() else {
        return KernelError::NotFound.to_errno_neg() as isize;
    };
    match inode.i_op().listxattr(&inode, slice_rw(buf, buf_len)) {
        Ok(n) => n as isize,
        Err(e) => e.to_errno_neg() as isize,
    }
}
export_symbol!(hk_vfs_listxattr);

/// Remove xattr `name[..name_len]` from `path`.
///
/// # Safety
/// `path` must be valid; `name` readable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_vfs_removexattr(
    path: *const HkVfsPath,
    name: *const u8,
    name_len: usize,
) -> i32 {
    // SAFETY: caller contract.
    let Some(p) = (unsafe { path_ref(path) }) else {
        return KernelError::InvalidArgument.to_errno_neg();
    };
    let Some(inode) = p.get_inode() else {
        return KernelError::NotFound.to_errno_neg();
    };
    let _w = match p.mnt.want_write() {
        Ok(w) => w,
        Err(e) => return e.to_errno_neg(),
    };
    let _g = inode.lock_nested(STACKED_LOCK);
    err_to_i32(inode.i_op().removexattr(&inode, slice_ro(name, name_len)))
}
export_symbol!(hk_vfs_removexattr);

/// Enumerate directory entries in `path`, invoking `cb(ctx, name, len, ino, dtype)`.
///
/// # Safety
/// `path` must be a valid directory `HkVfsPath`; `cb` must be valid for `ctx`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_vfs_readdir(
    path: *const HkVfsPath,
    cb: HkVfsReaddirCb,
    ctx: *mut c_void,
) -> i32 {
    // SAFETY: caller contract.
    let Some(p) = (unsafe { path_ref(path) }) else {
        return KernelError::InvalidArgument.to_errno_neg();
    };
    let file = match file_open_root(p, fflags::O_RDONLY | fflags::O_DIRECTORY) {
        Ok(f) => f,
        Err(e) => return e.to_errno_neg(),
    };
    let mut actor = |e: &DirEntry, _off: u64| -> bool {
        cb(
            ctx,
            e.name.as_ptr(),
            e.name.len(),
            e.ino,
            file_type_to_dtype(e.file_type),
        )
    };
    let mut dctx = DirContext::new(0, &mut actor);
    let Some(inode) = file.get_inode() else {
        return KernelError::NotFound.to_errno_neg();
    };
    let _g = inode.lock_shared_nested(STACKED_LOCK);
    err_to_i32(file.f_op.readdir(&file, &mut dctx))
}
export_symbol!(hk_vfs_readdir);
