//! Linux new mount API syscalls (Linux fs/fsopen.c, fs/namespace.c):
//! - `fsopen(2)` (430)
//! - `fsconfig(2)` (431)
//! - `fsmount(2)` (432)
//! - `fspick(2)` (433)
//! - `open_tree(2)` (428)
//! - `move_mount(2)` (429)
//! - `mount_setattr(2)` (442)
//! - `statmount(2)` (457)
//! - `listmount(2)` (458)

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use super::pnode::Prop;
use super::{
    CopyEnt, LockedMp, MNT_ATIME_MASK, MNT_LOCKED, MNT_NOATIME, MNT_NODEV, MNT_NODIRATIME,
    MNT_NOEXEC, MNT_NOSUID, MNT_NOSYMFOLLOW, MNT_NS_INTERNAL, MNT_READONLY, MNT_RELATIME,
    MOUNT_LOCK, Mount, MountRef, NsTree, check_for_nsfs_mounts, check_mnt, copy_plan, copy_tree,
    detach_mnt, graft, has_locked_children, is_path_reachable, lock_mount, may_copy_tree,
    may_propagate, mnt_ns_loop, mount_too_revealing, namespace_lock, namespace_read, touch_mnt_ns,
    walk, where_to_mount,
};
use crate::fs::dentry::{Dentry, DentryRef};
use crate::fs::file::{EMPTY_FOPS, File, FileOps, RwFlags, flags as fflags};
use crate::fs::filesystems::anon_inodes::anon_inode_getfile;
use crate::fs::iov_iter::IovDest;
use crate::fs::namei::{filename_lookup, getname, getname_maybe_null};
use crate::fs::superblock::{
    FsContext, FsTypeRef, SB_DIRSYNC, SB_RDONLY, SB_SYNCHRONOUS, SbActive, find_filesystem,
    reconfigure_super, vfs_get_tree,
};
use crate::fs::{KernelError, LookupFlags, Path};
use crate::sync::Mutex;
use crate::task::fdtable::{fd_install, fget};
use crate::task::{CAP_SYS_ADMIN, capable};
use crate::uaccess::{
    UaccessError, UserPtr, copy_from_user, copy_struct_from_user, copy_to_user, get_user, put_user,
    strncpy_from_user, strncpy_from_user_str,
};
use crate::util::error::KernelResult;
use crate::util::kalloc::try_arc;
use crate::util::pod::IntoBytes;

// Linux UAPI constants & structures (include/uapi/linux/mount.h)

const FSOPEN_CLOEXEC: u32 = 0x0000_0001;

const FSPICK_CLOEXEC: u32 = 0x0000_0001;
const FSPICK_SYMLINK_NOFOLLOW: u32 = 0x0000_0002;
const FSPICK_NO_AUTOMOUNT: u32 = 0x0000_0004;
const FSPICK_EMPTY_PATH: u32 = 0x0000_0008;
const FSPICK_VALID: u32 =
    FSPICK_CLOEXEC | FSPICK_SYMLINK_NOFOLLOW | FSPICK_NO_AUTOMOUNT | FSPICK_EMPTY_PATH;

const FSCONFIG_SET_FLAG: u32 = 0;
const FSCONFIG_SET_STRING: u32 = 1;
const FSCONFIG_SET_BINARY: u32 = 2;
const FSCONFIG_SET_PATH: u32 = 3;
const FSCONFIG_SET_PATH_EMPTY: u32 = 4;
const FSCONFIG_SET_FD: u32 = 5;
const FSCONFIG_CMD_CREATE: u32 = 6;
const FSCONFIG_CMD_RECONFIGURE: u32 = 7;
const FSCONFIG_CMD_CREATE_EXCL: u32 = 8;

const FSMOUNT_CLOEXEC: u32 = 0x0000_0001;

const OPEN_TREE_CLONE: u32 = 0x0000_0001;
const OPEN_TREE_CLOEXEC: u32 = fflags::O_CLOEXEC;
const AT_RECURSIVE: u32 = 0x8000;
const OPEN_TREE_VALID: u32 = OPEN_TREE_CLONE
    | OPEN_TREE_CLOEXEC
    | (fflags::AT_EMPTY_PATH as u32)
    | (fflags::AT_NO_AUTOMOUNT as u32)
    | (fflags::AT_SYMLINK_NOFOLLOW as u32)
    | AT_RECURSIVE;

const MOVE_MOUNT_F_SYMLINKS: u32 = 0x0000_0001;
const MOVE_MOUNT_F_AUTOMOUNTS: u32 = 0x0000_0002;
const MOVE_MOUNT_F_EMPTY_PATH: u32 = 0x0000_0004;
const MOVE_MOUNT_T_SYMLINKS: u32 = 0x0000_0010;
const MOVE_MOUNT_T_AUTOMOUNTS: u32 = 0x0000_0020;
const MOVE_MOUNT_T_EMPTY_PATH: u32 = 0x0000_0040;
const MOVE_MOUNT_SET_GROUP: u32 = 0x0000_0100;
const MOVE_MOUNT_BENEATH: u32 = 0x0000_0200;
const MOVE_MOUNT_MASK: u32 = 0x0000_0377;

const MOUNT_ATTR_RDONLY: u64 = 0x0000_0001;
const MOUNT_ATTR_NOSUID: u64 = 0x0000_0002;
const MOUNT_ATTR_NODEV: u64 = 0x0000_0004;
const MOUNT_ATTR_NOEXEC: u64 = 0x0000_0008;
const MOUNT_ATTR_ATIME_MASK: u64 = 0x0000_0070;
const MOUNT_ATTR_RELATIME: u64 = 0x0000_0000;
const MOUNT_ATTR_NOATIME: u64 = 0x0000_0010;
const MOUNT_ATTR_STRICTATIME: u64 = 0x0000_0020;
const MOUNT_ATTR_NODIRATIME: u64 = 0x0000_0080;
const MOUNT_ATTR_IDMAP: u64 = 0x0010_0000;
const MOUNT_ATTR_NOSYMFOLLOW: u64 = 0x0020_0000;

const MOUNT_ATTR_KNOWN: u64 = MOUNT_ATTR_RDONLY
    | MOUNT_ATTR_NOSUID
    | MOUNT_ATTR_NODEV
    | MOUNT_ATTR_NOEXEC
    | MOUNT_ATTR_ATIME_MASK
    | MOUNT_ATTR_NODIRATIME
    | MOUNT_ATTR_IDMAP
    | MOUNT_ATTR_NOSYMFOLLOW;

const MOUNT_ATTR_FSMOUNT_VALID: u64 = MOUNT_ATTR_RDONLY
    | MOUNT_ATTR_NOSUID
    | MOUNT_ATTR_NODEV
    | MOUNT_ATTR_NOEXEC
    | MOUNT_ATTR_ATIME_MASK
    | MOUNT_ATTR_NODIRATIME
    | MOUNT_ATTR_NOSYMFOLLOW;

use crate::fs::uapi::{MS_PRIVATE, MS_SHARED, MS_SLAVE, MS_UNBINDABLE};

const MOUNT_ATTR_SIZE_VER0: usize = 32;
const MNT_ID_REQ_SIZE_VER0: usize = 24;

const STATMOUNT_SB_BASIC: u64 = 0x0000_0001;
const STATMOUNT_MNT_BASIC: u64 = 0x0000_0002;
const STATMOUNT_PROPAGATE_FROM: u64 = 0x0000_0004;
const STATMOUNT_MNT_ROOT: u64 = 0x0000_0008;
const STATMOUNT_MNT_POINT: u64 = 0x0000_0010;
const STATMOUNT_FS_TYPE: u64 = 0x0000_0020;

const LISTMOUNT_REVERSE: u32 = 0x0000_0001;

const MAX_MOUNT_DATA: usize = crate::mm::PAGE_SIZE as usize;
const MAX_KEY_LEN: usize = 256;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct UserMountAttr {
    attr_set: u64,
    attr_clr: u64,
    propagation: u64,
    userns_fd: u64,
}
crate::pod!(UserMountAttr {
    attr_set,
    attr_clr,
    propagation,
    userns_fd
});

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct UserMntIdReq {
    size: u32,
    spare: u32,
    mnt_id: u64,
    param: u64,
}
crate::pod!(UserMntIdReq {
    size,
    spare,
    mnt_id,
    param
});

#[repr(C)]
#[derive(Clone, Copy)]
struct UserStatMount {
    size: u32,
    __spare1: u32,
    mask: u64,
    sb_dev_major: u32,
    sb_dev_minor: u32,
    sb_magic: u64,
    sb_flags: u32,
    fs_type: u32,
    mnt_id: u64,
    mnt_parent_id: u64,
    mnt_id_old: u32,
    mnt_parent_id_old: u32,
    mnt_attr: u64,
    mnt_propagation: u64,
    mnt_peer_group: u64,
    mnt_master: u64,
    propagate_from: u64,
    mnt_root: u32,
    mnt_point: u32,
    __spare2: [u64; 50],
}
crate::pod!(UserStatMount {
    size,
    __spare1,
    mask,
    sb_dev_major,
    sb_dev_minor,
    sb_magic,
    sb_flags,
    fs_type,
    mnt_id,
    mnt_parent_id,
    mnt_id_old,
    mnt_parent_id_old,
    mnt_attr,
    mnt_propagation,
    mnt_peer_group,
    mnt_master,
    propagate_from,
    mnt_root,
    mnt_point,
    __spare2
});

const _: () = assert!(core::mem::size_of::<UserMountAttr>() == MOUNT_ATTR_SIZE_VER0);
const _: () = assert!(core::mem::size_of::<UserMntIdReq>() == MNT_ID_REQ_SIZE_VER0);
const _: () = assert!(core::mem::size_of::<UserStatMount>() == 512);

impl Default for UserStatMount {
    fn default() -> Self {
        Self {
            size: 0,
            __spare1: 0,
            mask: 0,
            sb_dev_major: 0,
            sb_dev_minor: 0,
            sb_magic: 0,
            sb_flags: 0,
            fs_type: 0,
            mnt_id: 0,
            mnt_parent_id: 0,
            mnt_id_old: 0,
            mnt_parent_id_old: 0,
            mnt_attr: 0,
            mnt_propagation: 0,
            mnt_peer_group: 0,
            mnt_master: 0,
            propagate_from: 0,
            mnt_root: 0,
            mnt_point: 0,
            __spare2: [0; 50],
        }
    }
}

// FsContext anonymous file (Linux fs/fsopen.c `fscontext_fops`)

#[derive(Clone, Copy, PartialEq, Eq)]
enum FcPhase {
    /// Accumulating parameters for `FSCONFIG_CMD_CREATE` / `CREATE_EXCL`.
    Create,
    /// Superblock created; waiting for `fsmount(2)`.
    AwaitingMount,
    /// Reconfiguring an existing mount via `fspick(2)` or post-`fsmount(2)`
    /// `FSCONFIG_CMD_RECONFIGURE`.
    Reconfigure,
    /// Creation failed; context cannot be reused.
    Failed,
}

struct FsContextState {
    phase: FcPhase,
    fs_type: FsTypeRef,
    sb_flags: u32,
    sb_flags_mask: u32,
    source: Option<Vec<u8>>,
    options: Vec<u8>,
    fd_file: Option<(i32, crate::fs::FileRef)>,
    sb: Option<SbActive>,
    mount_root: Option<crate::fs::DentryRef>,
    pick_mnt: Option<MountRef>,
}

struct FsContextFile {
    /// Serializes `fsconfig(2)` and `fsmount(2)` on a single `fscontext` fd
    /// (Linux `fc->uapi_mutex`, above `s_umount` and `NAMESPACE_SEM`).
    state: Mutex<FsContextState>,
}

struct FsContextFileOps;

impl FileOps for FsContextFileOps {
    fn seekable(&self, _file: &File) -> bool {
        false
    }

    fn positional(&self, _file: &File) -> bool {
        false
    }

    fn can_splice_read(&self, _file: &File) -> bool {
        false
    }

    fn can_splice_write(&self, _file: &File) -> bool {
        false
    }

    fn read_iter(
        &self,
        _file: &File,
        _to: &mut IovDest<'_>,
        _at: Option<u64>,
        _flags: RwFlags,
    ) -> Result<usize, KernelError> {
        // Linux fscontext_read: ENODATA when no buffered log messages exist.
        Err(KernelError::NoData)
    }
}

static FSCONTEXT_FOPS: FsContextFileOps = FsContextFileOps;

fn fscontext_of(file: &File) -> Result<&FsContextFile, KernelError> {
    file.private_ref::<FsContextFile>()
        .ok_or(KernelError::InvalidArgument)
}

/// Look up a registered filesystem type, attempting `request_module("fs-<name>")`
/// if not yet loaded (Linux `get_fs_type`).
pub(super) fn find_or_load_filesystem(fstype: &str) -> Result<FsTypeRef, KernelError> {
    if let Some(ft) = find_filesystem(fstype) {
        return Ok(ft);
    }
    if !fstype.is_empty()
        && fstype.len() <= 64
        && fstype
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        let alias = alloc::format!("fs-{fstype}");
        let _ = crate::module::request_module(&alias);
    }
    match find_filesystem(fstype) {
        Some(ft) => Ok(ft),
        None => {
            crate::trace::compat::fstype(fstype);
            Err(KernelError::NoDevice)
        }
    }
}

fn map_uaccess_str(e: UaccessError) -> KernelError {
    match e {
        UaccessError::TooLong => KernelError::NameTooLong,
        _ => KernelError::BadAddress,
    }
}

fn append_option(opts: &mut Vec<u8>, key: &[u8], val: Option<&[u8]>) -> Result<(), KernelError> {
    // Reject delimiters that would silently split one fsconfig parameter into
    // multiple comma-separated mount(2) options.
    if key.iter().any(|&b| b == b',' || b == b'=') || val.is_some_and(|v| v.contains(&b',')) {
        return Err(KernelError::InvalidArgument);
    }
    let extra = usize::from(!opts.is_empty()) + key.len() + val.map_or(0, |v| 1 + v.len());
    if opts.len() + extra > MAX_MOUNT_DATA {
        return Err(KernelError::InvalidArgument);
    }
    opts.try_reserve(extra)
        .map_err(|_| KernelError::OutOfMemory)?;
    if !opts.is_empty() {
        opts.push(b',');
    }
    opts.extend_from_slice(key);
    if let Some(v) = val {
        opts.push(b'=');
        opts.extend_from_slice(v);
    }
    Ok(())
}

/// Parse generic VFS superblock flags handled in `vfs_parse_fs_param` before
/// handing filesystem-specific options to `fc.data`.
fn parse_vfs_flag(st: &mut FsContextState, key: &str) -> bool {
    match key {
        "ro" => {
            st.sb_flags |= SB_RDONLY;
            st.sb_flags_mask |= SB_RDONLY;
            true
        }
        "rw" => {
            st.sb_flags &= !SB_RDONLY;
            st.sb_flags_mask |= SB_RDONLY;
            true
        }
        "sync" => {
            st.sb_flags |= SB_SYNCHRONOUS;
            st.sb_flags_mask |= SB_SYNCHRONOUS;
            true
        }
        "async" => {
            st.sb_flags &= !SB_SYNCHRONOUS;
            st.sb_flags_mask |= SB_SYNCHRONOUS;
            true
        }
        "dirsync" => {
            st.sb_flags |= SB_DIRSYNC;
            st.sb_flags_mask |= SB_DIRSYNC;
            true
        }
        "silent" | "loud" | "mand" | "nomand" | "iversion" | "noiversion" | "lazytime"
        | "nolazytime" | "posixacl" | "acl" | "noacl" => true,
        _ => false,
    }
}

/// Convert Linux `MOUNT_ATTR_*` flags (from `fsmount(2)`) to internal `MNT_*`.
fn fsmount_attr_to_mnt_flags(attr: u64) -> Result<u32, KernelError> {
    if attr & !MOUNT_ATTR_FSMOUNT_VALID != 0 {
        return Err(KernelError::InvalidArgument);
    }
    let atime = attr & MOUNT_ATTR_ATIME_MASK;
    let mut f = match atime {
        MOUNT_ATTR_RELATIME => MNT_RELATIME,
        MOUNT_ATTR_NOATIME => MNT_NOATIME,
        MOUNT_ATTR_STRICTATIME => 0,
        _ => return Err(KernelError::InvalidArgument),
    };
    if attr & MOUNT_ATTR_RDONLY != 0 {
        f |= MNT_READONLY;
    }
    if attr & MOUNT_ATTR_NOSUID != 0 {
        f |= MNT_NOSUID;
    }
    if attr & MOUNT_ATTR_NODEV != 0 {
        f |= MNT_NODEV;
    }
    if attr & MOUNT_ATTR_NOEXEC != 0 {
        f |= MNT_NOEXEC;
    }
    if attr & MOUNT_ATTR_NODIRATIME != 0 {
        f |= MNT_NODIRATIME;
    }
    if attr & MOUNT_ATTR_NOSYMFOLLOW != 0 {
        f |= MNT_NOSYMFOLLOW;
    }
    Ok(f)
}

/// Convert internal `MNT_*` flags to Linux `MOUNT_ATTR_*` for `statmount(2)`.
fn mnt_flags_to_mount_attr(f: u32) -> u64 {
    let mut a = 0u64;
    if f & MNT_READONLY != 0 {
        a |= MOUNT_ATTR_RDONLY;
    }
    if f & MNT_NOSUID != 0 {
        a |= MOUNT_ATTR_NOSUID;
    }
    if f & MNT_NODEV != 0 {
        a |= MOUNT_ATTR_NODEV;
    }
    if f & MNT_NOEXEC != 0 {
        a |= MOUNT_ATTR_NOEXEC;
    }
    if f & MNT_NOATIME != 0 {
        a |= MOUNT_ATTR_NOATIME;
    } else if f & MNT_RELATIME != 0 {
        a |= MOUNT_ATTR_RELATIME;
    } else {
        a |= MOUNT_ATTR_STRICTATIME;
    }
    if f & MNT_NODIRATIME != 0 {
        a |= MOUNT_ATTR_NODIRATIME;
    }
    if f & MNT_NOSYMFOLLOW != 0 {
        a |= MOUNT_ATTR_NOSYMFOLLOW;
    }
    a
}

/// Convert `mount_setattr` `(attr_set, attr_clr)` into internal `(set_bits, clr_bits)`.
fn parse_mount_setattr_bits(attr_set: u64, attr_clr: u64) -> Result<(u32, u32), KernelError> {
    if (attr_set | attr_clr) & !MOUNT_ATTR_KNOWN != 0 {
        return Err(KernelError::InvalidArgument);
    }
    // MOUNT_ATTR_IDMAP is not cleared alone (Linux build_mount_idmapped),
    // and setting it needs idmapped mounts, which hk has none of (BUGS.md)
    if attr_clr & MOUNT_ATTR_IDMAP != 0 {
        return Err(KernelError::InvalidArgument);
    }
    if attr_set & MOUNT_ATTR_IDMAP != 0 {
        return Err(KernelError::OperationNotSupported);
    }

    let clr_atime = attr_clr & MOUNT_ATTR_ATIME_MASK;
    let set_atime = attr_set & MOUNT_ATTR_ATIME_MASK;
    if clr_atime != 0 && clr_atime != MOUNT_ATTR_ATIME_MASK {
        return Err(KernelError::InvalidArgument);
    }
    if clr_atime == 0 && set_atime != 0 {
        return Err(KernelError::InvalidArgument);
    }

    let mut set_bits = 0u32;
    let mut clr_bits = 0u32;
    for (ua, mnt) in [
        (MOUNT_ATTR_RDONLY, MNT_READONLY),
        (MOUNT_ATTR_NOSUID, MNT_NOSUID),
        (MOUNT_ATTR_NODEV, MNT_NODEV),
        (MOUNT_ATTR_NOEXEC, MNT_NOEXEC),
        (MOUNT_ATTR_NODIRATIME, MNT_NODIRATIME),
        (MOUNT_ATTR_NOSYMFOLLOW, MNT_NOSYMFOLLOW),
    ] {
        if attr_clr & ua != 0 {
            clr_bits |= mnt;
        }
        if attr_set & ua != 0 {
            set_bits |= mnt;
        }
    }

    if clr_atime != 0 {
        clr_bits |= MNT_NOATIME | MNT_RELATIME;
        match set_atime {
            MOUNT_ATTR_RELATIME => set_bits |= MNT_RELATIME,
            MOUNT_ATTR_NOATIME => set_bits |= MNT_NOATIME,
            MOUNT_ATTR_STRICTATIME => {}
            _ => return Err(KernelError::InvalidArgument),
        }
    }
    // Keep any untouched bit outside MNT_ATIME_MASK clean.
    let _ = MNT_ATIME_MASK;
    Ok((set_bits, clr_bits))
}

fn parse_propagation(prop: u64) -> Result<Option<Prop>, KernelError> {
    match prop {
        0 => Ok(None),
        MS_SHARED => Ok(Some(Prop::Shared)),
        MS_SLAVE => Ok(Some(Prop::Slave)),
        MS_PRIVATE => Ok(Some(Prop::Private)),
        MS_UNBINDABLE => Ok(Some(Prop::Unbindable)),
        _ => Err(KernelError::InvalidArgument),
    }
}

/// Copy an extensible Linux struct (like `copy_struct_from_user`): read up to
/// `size_of::<T>()` bytes, zero-pad if shorter (caller enforces min size), and
/// verify any trailing bytes beyond `size_of::<T>()` are zero (else `E2BIG`).
fn copy_ext_struct<T: crate::util::pod::FromBytes + crate::util::pod::IntoBytes>(
    ptr: UserPtr<u8>,
    usize_arg: usize,
    min_size: usize,
) -> Result<T, KernelError> {
    if usize_arg < min_size {
        return Err(KernelError::InvalidArgument);
    }
    if usize_arg > 4096 {
        return Err(KernelError::ArgListTooLong);
    }
    if ptr.is_null() {
        return Err(KernelError::BadAddress);
    }
    match copy_struct_from_user::<T>(ptr.addr(), usize_arg) {
        Ok(val) => Ok(val),
        Err(None) => Err(KernelError::ArgListTooLong),
        Err(Some(_)) => Err(KernelError::BadAddress),
    }
}

fn install_opath_fd(path: Path, cloexec: bool) -> KernelResult<i64> {
    let fl = fflags::O_PATH | if cloexec { fflags::O_CLOEXEC } else { 0 };
    let (mnt, dentry) = path.into_parts();
    let file = File::try_alloc(dentry, Some(mnt), fl, &EMPTY_FOPS)?;
    let fd = fd_install(file, if cloexec { fflags::O_CLOEXEC } else { 0 })?;
    Ok(i64::from(fd))
}

// Syscalls

/// `fsopen(const char *fs_name, unsigned int flags)` (syscall 430).
pub fn sys_fsopen(fs_name_ptr: UserPtr<u8>, flags: u32) -> KernelResult<i64> {
    if flags & !FSOPEN_CLOEXEC != 0 {
        return Err(KernelError::InvalidArgument);
    }
    if !capable(CAP_SYS_ADMIN) {
        return Err(KernelError::NotPermitted);
    }
    if fs_name_ptr.is_null() {
        return Err(KernelError::BadAddress);
    }
    let fs_name = match strncpy_from_user_str(fs_name_ptr.addr(), MAX_KEY_LEN) {
        Ok(s) => s,
        Err(UaccessError::Encoding) => return Err(KernelError::NoDevice),
        Err(e) => return Err(map_uaccess_str(e)),
    };
    let fs_type = find_or_load_filesystem(&fs_name)?;

    let fc = try_arc(FsContextFile {
        state: Mutex::new(FsContextState {
            phase: FcPhase::Create,
            fs_type,
            sb_flags: 0,
            sb_flags_mask: 0,
            source: None,
            options: Vec::new(),
            fd_file: None,
            sb: None,
            mount_root: None,
            pick_mnt: None,
        }),
    })?;
    let cloexec = flags & FSOPEN_CLOEXEC != 0;
    let oflags = fflags::O_RDWR | if cloexec { fflags::O_CLOEXEC } else { 0 };
    let file = anon_inode_getfile("fscontext", &FSCONTEXT_FOPS, fc, oflags)?;
    let fd = fd_install(file, if cloexec { fflags::O_CLOEXEC } else { 0 })?;
    Ok(i64::from(fd))
}

/// `fspick(int dfd, const char *path, unsigned int flags)` (syscall 433).
pub fn sys_fspick(dfd: i32, path_ptr: UserPtr<u8>, flags: u32) -> KernelResult<i64> {
    if flags & !FSPICK_VALID != 0 {
        return Err(KernelError::InvalidArgument);
    }
    if !capable(CAP_SYS_ADMIN) {
        return Err(KernelError::NotPermitted);
    }
    let empty_ok = flags & FSPICK_EMPTY_PATH != 0;
    let name = getname(path_ptr, empty_ok)?;
    let lf = LookupFlags {
        follow: flags & FSPICK_SYMLINK_NOFOLLOW == 0,
        no_automount: flags & FSPICK_NO_AUTOMOUNT != 0,
        ..LookupFlags::open()
    };
    let p = filename_lookup(dfd, &name, lf)?;
    if !crate::fs::dentry::DentryRef::ptr_eq(&p.dentry, &p.mnt.root)
        || !crate::fs::mount::check_mnt(&p.mnt)
    {
        return Err(KernelError::InvalidArgument);
    }

    let sb_flags = p.mnt.sb.flags();
    let fs_type = FsTypeRef::from_pinned(p.mnt.sb.fs_type.clone());
    let (pick_mnt, _pick_dentry) = p.into_parts();
    let fc = try_arc(FsContextFile {
        state: Mutex::new(FsContextState {
            phase: FcPhase::Reconfigure,
            fs_type,
            sb_flags,
            sb_flags_mask: 0,
            source: None,
            options: Vec::new(),
            fd_file: None,
            sb: None,
            mount_root: None,
            pick_mnt: Some(pick_mnt),
        }),
    })?;
    let cloexec = flags & FSPICK_CLOEXEC != 0;
    let oflags = fflags::O_RDWR | if cloexec { fflags::O_CLOEXEC } else { 0 };
    let file = anon_inode_getfile("fscontext", &FSCONTEXT_FOPS, fc, oflags)?;
    let fd = fd_install(file, if cloexec { fflags::O_CLOEXEC } else { 0 })?;
    Ok(i64::from(fd))
}

/// `fsconfig(int fd, unsigned int cmd, const char *key, const void *value, int aux)` (syscall 431).
pub fn sys_fsconfig(
    fd: crate::task::Fd,
    cmd: u32,
    key_ptr: UserPtr<u8>,
    val_ptr: UserPtr<u8>,
    aux: i32,
) -> KernelResult<i64> {
    let file = fget(fd)?;
    let fc = fscontext_of(&file)?;

    match cmd {
        FSCONFIG_SET_FLAG => fsconfig_set_flag(fc, key_ptr, val_ptr, aux),
        FSCONFIG_SET_STRING => fsconfig_set_string(fc, key_ptr, val_ptr, aux),
        FSCONFIG_SET_BINARY => fsconfig_set_binary(fc, key_ptr, val_ptr, aux),
        FSCONFIG_SET_PATH | FSCONFIG_SET_PATH_EMPTY => {
            fsconfig_set_path(fc, cmd == FSCONFIG_SET_PATH_EMPTY, key_ptr, val_ptr, aux)
        }
        FSCONFIG_SET_FD => fsconfig_set_fd(fc, key_ptr, val_ptr, aux),
        FSCONFIG_CMD_CREATE | FSCONFIG_CMD_CREATE_EXCL => {
            fsconfig_cmd_create(fc, cmd == FSCONFIG_CMD_CREATE_EXCL, key_ptr, val_ptr, aux)
        }
        FSCONFIG_CMD_RECONFIGURE => fsconfig_cmd_reconfigure(fc, key_ptr, val_ptr, aux),
        _ => Err(KernelError::OperationNotSupported),
    }
}

fn read_fsconfig_key(key_ptr: UserPtr<u8>) -> KernelResult<String> {
    if key_ptr.is_null() {
        return Err(KernelError::InvalidArgument);
    }
    let key = strncpy_from_user_str(key_ptr.addr(), MAX_KEY_LEN).map_err(|e| match e {
        UaccessError::Encoding => KernelError::InvalidArgument,
        _ => map_uaccess_str(e),
    })?;
    if key.is_empty() {
        return Err(KernelError::InvalidArgument);
    }
    Ok(key)
}

fn fsconfig_store_kv(st: &mut FsContextState, key: &str, val: Vec<u8>) -> KernelResult<i64> {
    if !matches!(st.phase, FcPhase::Create | FcPhase::Reconfigure) {
        return Err(KernelError::Busy);
    }
    if key == "source" {
        if st.phase == FcPhase::Create {
            if st.source.is_some() {
                return Err(KernelError::InvalidArgument);
            }
            st.source = Some(val);
        }
        // On reconfigure, Linux ignores "source" (vfs_parse_fs_param_source).
        return Ok(0);
    }
    append_option(&mut st.options, key.as_bytes(), Some(&val))?;
    Ok(0)
}

fn fsconfig_set_flag(
    fc: &FsContextFile,
    key_ptr: UserPtr<u8>,
    val_ptr: UserPtr<u8>,
    aux: i32,
) -> KernelResult<i64> {
    if !val_ptr.is_null() || aux != 0 {
        return Err(KernelError::InvalidArgument);
    }
    let key = read_fsconfig_key(key_ptr)?;
    let mut st = fc.state.lock();
    if !matches!(st.phase, FcPhase::Create | FcPhase::Reconfigure) {
        return Err(KernelError::Busy);
    }
    if !parse_vfs_flag(&mut st, &key) {
        append_option(&mut st.options, key.as_bytes(), None)?;
    }
    Ok(0)
}

fn fsconfig_set_string(
    fc: &FsContextFile,
    key_ptr: UserPtr<u8>,
    val_ptr: UserPtr<u8>,
    aux: i32,
) -> KernelResult<i64> {
    if val_ptr.is_null() || aux != 0 {
        return Err(KernelError::InvalidArgument);
    }
    let key = read_fsconfig_key(key_ptr)?;
    let val = strncpy_from_user(val_ptr.addr(), MAX_MOUNT_DATA).map_err(map_uaccess_str)?;
    fsconfig_store_kv(&mut fc.state.lock(), &key, val)
}

fn fsconfig_set_binary(
    fc: &FsContextFile,
    key_ptr: UserPtr<u8>,
    val_ptr: UserPtr<u8>,
    aux: i32,
) -> KernelResult<i64> {
    if val_ptr.is_null() || aux <= 0 || aux > 1024 * 1024 {
        return Err(KernelError::InvalidArgument);
    }
    let _key = read_fsconfig_key(key_ptr)?;
    let mut buf = Vec::new();
    buf.try_reserve_exact(aux as usize)
        .map_err(|_| KernelError::OutOfMemory)?;
    buf.resize(aux as usize, 0);
    copy_from_user(&mut buf, val_ptr.addr(), aux as usize).map_err(|_| KernelError::BadAddress)?;
    let st = fc.state.lock();
    if !matches!(st.phase, FcPhase::Create | FcPhase::Reconfigure) {
        return Err(KernelError::Busy);
    }
    // No filesystem takes a binary mount parameter
    Err(KernelError::InvalidArgument)
}

fn fsconfig_set_path(
    fc: &FsContextFile,
    empty_ok: bool,
    key_ptr: UserPtr<u8>,
    val_ptr: UserPtr<u8>,
    aux: i32,
) -> KernelResult<i64> {
    if val_ptr.is_null() {
        return Err(KernelError::InvalidArgument);
    }
    let key = read_fsconfig_key(key_ptr)?;
    let raw_path = getname(val_ptr, empty_ok)?;
    let resolved = filename_lookup(aux, &raw_path, LookupFlags::open())?;
    let fs_root = crate::task::current::current_fs()
        .ok_or(KernelError::NotFound)?
        .get_root();
    let (full, _) = crate::fs::dentry::d_path(&resolved, &fs_root);
    fsconfig_store_kv(&mut fc.state.lock(), &key, full)
}

fn fsconfig_set_fd(
    fc: &FsContextFile,
    key_ptr: UserPtr<u8>,
    val_ptr: UserPtr<u8>,
    aux: i32,
) -> KernelResult<i64> {
    if !val_ptr.is_null() || aux < 0 {
        return Err(KernelError::InvalidArgument);
    }
    let key = read_fsconfig_key(key_ptr)?;
    let fd_file = fget(crate::task::Fd::from_raw(aux))?;
    let mut st = fc.state.lock();
    if !matches!(st.phase, FcPhase::Create | FcPhase::Reconfigure) {
        return Err(KernelError::Busy);
    }
    // Only filesystems that explicitly accept an fd parameter (autofs "fd")
    // take FSCONFIG_SET_FD; unknown options must return EINVAL (systemd
    // probes fsconfig support with "adefinitelynotexistingmountoption").
    if st.fs_type.name == "autofs" && key == "fd" {
        let fd_str = alloc::format!("{aux}");
        append_option(&mut st.options, b"fd", Some(fd_str.as_bytes()))?;
        st.fd_file = Some((aux, fd_file));
        return Ok(0);
    }
    Err(KernelError::InvalidArgument)
}

fn fsconfig_cmd_create(
    fc: &FsContextFile,
    excl: bool,
    key_ptr: UserPtr<u8>,
    val_ptr: UserPtr<u8>,
    aux: i32,
) -> KernelResult<i64> {
    if !key_ptr.is_null() || !val_ptr.is_null() || aux != 0 {
        return Err(KernelError::InvalidArgument);
    }
    if !capable(CAP_SYS_ADMIN) {
        return Err(KernelError::NotPermitted);
    }
    let mut st = fc.state.lock();
    if st.phase != FcPhase::Create {
        return Err(KernelError::Busy);
    }
    let source = st.source.as_deref().unwrap_or(b"");
    let ctx = FsContext {
        fs_type: st.fs_type.as_type(),
        sb_flags: st.sb_flags,
        source,
        data: &st.options,
        fd_file: st.fd_file.as_ref().map(|(n, f)| (*n, f)),
    };
    let sb = match vfs_get_tree(&ctx) {
        Ok(locked) => locked.unlock(),
        Err(e) => {
            st.phase = FcPhase::Failed;
            return Err(e);
        }
    };
    if excl && !sb.s_mounts.lock().is_empty() {
        st.phase = FcPhase::Failed;
        drop(sb);
        return Err(KernelError::Busy);
    }
    let mount_root = match sb.s_op.mount_root(&sb) {
        Ok(r) => r,
        Err(e) => {
            st.phase = FcPhase::Failed;
            drop(sb);
            return Err(e);
        }
    };
    st.sb = Some(sb);
    st.mount_root = Some(mount_root);
    st.phase = FcPhase::AwaitingMount;
    Ok(0)
}

fn fsconfig_cmd_reconfigure(
    fc: &FsContextFile,
    key_ptr: UserPtr<u8>,
    val_ptr: UserPtr<u8>,
    aux: i32,
) -> KernelResult<i64> {
    if !key_ptr.is_null() || !val_ptr.is_null() || aux != 0 {
        return Err(KernelError::InvalidArgument);
    }
    if !capable(CAP_SYS_ADMIN) {
        return Err(KernelError::NotPermitted);
    }
    let mut st = fc.state.lock();
    if st.phase != FcPhase::Reconfigure {
        return Err(KernelError::Busy);
    }
    let mnt = st.pick_mnt.clone().ok_or(KernelError::InvalidArgument)?;
    let target_ro = if st.sb_flags_mask & SB_RDONLY != 0 {
        st.sb_flags & SB_RDONLY != 0
    } else {
        mnt.sb.rdonly()
    };
    {
        let _s = mnt.sb.s_umount.write();
        if let Err(e) = reconfigure_super(&mnt.sb, target_ro, &st.options) {
            st.phase = FcPhase::Failed;
            return Err(e);
        }
        if st.sb_flags_mask & (SB_SYNCHRONOUS | SB_DIRSYNC) != 0 {
            let cur = mnt.sb.flags() & (SB_SYNCHRONOUS | SB_DIRSYNC);
            let mask = st.sb_flags_mask & (SB_SYNCHRONOUS | SB_DIRSYNC);
            mnt.sb.set_sync_flags((cur & !mask) | (st.sb_flags & mask));
        }
    }
    touch_mnt_ns(mnt.ns());
    st.options.clear();
    st.sb_flags_mask = 0;
    Ok(0)
}

/// `fsmount(int fs_fd, unsigned int flags, unsigned int attr_flags)` (syscall 432).
pub fn sys_fsmount(fs_fd: crate::task::Fd, flags: u32, attr_flags: u32) -> KernelResult<i64> {
    if flags & !FSMOUNT_CLOEXEC != 0 {
        return Err(KernelError::InvalidArgument);
    }
    if !capable(CAP_SYS_ADMIN) {
        return Err(KernelError::NotPermitted);
    }
    let mut mnt_flags = fsmount_attr_to_mnt_flags(u64::from(attr_flags))?;
    let file = fget(fs_fd)?;
    let fc = fscontext_of(&file)?;

    let (sb, mount_root, devname) = {
        let mut st = fc.state.lock();
        if st.phase != FcPhase::AwaitingMount {
            return Err(KernelError::Busy);
        }
        let sb = st.sb.take().ok_or(KernelError::Busy)?;
        if mount_too_revealing(&sb, &mut mnt_flags) {
            st.sb = Some(sb);
            return Err(KernelError::NotPermitted);
        }
        let mount_root = st.mount_root.take();
        let devname = match st.source.as_deref() {
            Some(s) if !s.is_empty() => s.into(),
            _ => b"none".as_slice().into(),
        };
        (sb, mount_root, devname)
    };

    let mnt = create_detached_mount(sb, mount_root, mnt_flags, devname)?;
    {
        let mut st = fc.state.lock();
        st.sb_flags = mnt.sb.flags();
        st.sb_flags_mask = 0;
        st.options.clear();
        st.pick_mnt = Some(mnt.clone());
        st.phase = FcPhase::Reconfigure;
    }
    let root = mnt.root.clone();
    install_opath_fd(Path::new(mnt, root), flags & FSMOUNT_CLOEXEC != 0)
}

/// `open_tree(int dfd, const char *filename, unsigned int flags)` (syscall 428).
pub fn sys_open_tree(dfd: i32, filename_ptr: UserPtr<u8>, flags: u32) -> KernelResult<i64> {
    if flags & !OPEN_TREE_VALID != 0 {
        return Err(KernelError::InvalidArgument);
    }
    if (flags & (AT_RECURSIVE | OPEN_TREE_CLONE)) == AT_RECURSIVE {
        return Err(KernelError::InvalidArgument);
    }
    let clone = flags & OPEN_TREE_CLONE != 0;
    if clone && !capable(CAP_SYS_ADMIN) {
        return Err(KernelError::NotPermitted);
    }
    let empty_ok = flags & (fflags::AT_EMPTY_PATH as u32) != 0;
    let name = getname(filename_ptr, empty_ok)?;
    let lf = LookupFlags {
        follow: flags & (fflags::AT_SYMLINK_NOFOLLOW as u32) == 0,
        no_automount: flags & (fflags::AT_NO_AUTOMOUNT as u32) != 0,
        ..LookupFlags::open()
    };
    let p = filename_lookup(dfd, &name, lf)?;

    let cloexec = flags & OPEN_TREE_CLOEXEC != 0;
    if !clone {
        return install_opath_fd(p, cloexec);
    }
    let mnt = clone_detached_tree(&p, flags & AT_RECURSIVE != 0)?;
    let root = mnt.root.clone();
    install_opath_fd(Path::new(mnt, root), cloexec)
}

/// `move_mount(int from_dfd, const char *from_pathname, int to_dfd, const char *to_pathname, unsigned int flags)` (syscall 429).
pub fn sys_move_mount(
    from_dfd: i32,
    from_ptr: UserPtr<u8>,
    to_dfd: i32,
    to_ptr: UserPtr<u8>,
    flags: u32,
) -> KernelResult<i64> {
    if flags & !MOVE_MOUNT_MASK != 0 {
        return Err(KernelError::InvalidArgument);
    }
    let set_group = flags & MOVE_MOUNT_SET_GROUP != 0;
    let beneath = flags & MOVE_MOUNT_BENEATH != 0;
    if set_group && beneath {
        return Err(KernelError::InvalidArgument);
    }
    if !capable(CAP_SYS_ADMIN) {
        return Err(KernelError::NotPermitted);
    }

    let from_name = getname(from_ptr, flags & MOVE_MOUNT_F_EMPTY_PATH != 0)?;
    let to_name = getname(to_ptr, flags & MOVE_MOUNT_T_EMPTY_PATH != 0)?;

    let from_lf = LookupFlags {
        follow: flags & MOVE_MOUNT_F_SYMLINKS != 0,
        no_automount: flags & MOVE_MOUNT_F_AUTOMOUNTS == 0,
        ..LookupFlags::open()
    };
    let to_lf = LookupFlags {
        follow: flags & MOVE_MOUNT_T_SYMLINKS != 0,
        no_automount: flags & MOVE_MOUNT_T_AUTOMOUNTS == 0,
        ..LookupFlags::open()
    };

    let from_path = filename_lookup(from_dfd, &from_name, from_lf)?;
    let to_path = filename_lookup(to_dfd, &to_name, to_lf)?;

    if set_group {
        do_set_group(&from_path, &to_path)?;
    } else {
        do_move_mount_api(&from_path, &to_path, beneath)?;
    }
    Ok(0)
}

/// `mount_setattr(int dfd, const char *path, unsigned int flags, struct mount_attr *uattr, size_t usize)` (syscall 442).
pub fn sys_mount_setattr(
    dfd: i32,
    path_ptr: UserPtr<u8>,
    flags: u32,
    uattr_ptr: UserPtr<u8>,
    usize_arg: usize,
) -> KernelResult<i64> {
    const VALID_FLAGS: u32 = (fflags::AT_EMPTY_PATH as u32)
        | (fflags::AT_SYMLINK_NOFOLLOW as u32)
        | (fflags::AT_NO_AUTOMOUNT as u32)
        | AT_RECURSIVE;
    if flags & !VALID_FLAGS != 0 {
        return Err(KernelError::InvalidArgument);
    }
    // Check struct size first (systemd/libmount probes mount_setattr(-1, NULL, 0, NULL, 0)
    // expecting EINVAL/EBADF rather than ENOSYS).
    let attr: UserMountAttr = copy_ext_struct(uattr_ptr, usize_arg, MOUNT_ATTR_SIZE_VER0)?;
    let (set_bits, clr_bits) = parse_mount_setattr_bits(attr.attr_set, attr.attr_clr)?;
    let prop = parse_propagation(attr.propagation)?;

    // Linux wants_mount_setattr(): empty attr struct is a no-op before lookup.
    if attr.attr_set == 0 && attr.attr_clr == 0 && attr.propagation == 0 {
        return Ok(0);
    }

    if !capable(CAP_SYS_ADMIN) {
        return Err(KernelError::NotPermitted);
    }

    let at_flags = (flags & (fflags::AT_EMPTY_PATH as u32)) as i32;
    let name = getname_maybe_null(path_ptr, at_flags)?;
    let lf = LookupFlags {
        follow: flags & (fflags::AT_SYMLINK_NOFOLLOW as u32) == 0,
        no_automount: flags & (fflags::AT_NO_AUTOMOUNT as u32) != 0,
        ..LookupFlags::open()
    };
    let p = filename_lookup(dfd, &name, lf)?;

    do_mount_setattr(&p, set_bits, clr_bits, prop, flags & AT_RECURSIVE != 0)?;
    Ok(0)
}

/// `statmount(const struct mnt_id_req *req, struct statmount *buf, size_t bufsize, unsigned int flags)` (syscall 457).
pub fn sys_statmount(
    req_ptr: UserPtr<u8>,
    buf_ptr: UserPtr<u8>,
    bufsize: usize,
    flags: u32,
) -> KernelResult<i64> {
    if flags != 0 {
        return Err(KernelError::InvalidArgument);
    }
    let ksize = core::mem::size_of::<UserStatMount>();
    if req_ptr.is_null() || buf_ptr.is_null() {
        return Err(KernelError::BadAddress);
    }
    let req_size: u32 = get_user(req_ptr.addr()).map_err(|_| KernelError::BadAddress)?;
    let req: UserMntIdReq = copy_ext_struct(req_ptr, req_size as usize, MNT_ID_REQ_SIZE_VER0)?;
    if req.spare != 0 {
        return Err(KernelError::InvalidArgument);
    }

    let data = statmount_lookup(req.mnt_id)?;
    let req_mask = req.param;

    let mut out = crate::util::kalloc::try_box_with(UserStatMount::default)?;
    let mut got_mask = 0u64;
    let mut strings: Vec<u8> = Vec::new();
    let str_budget = bufsize.saturating_sub(ksize);

    let push_str = |strings: &mut Vec<u8>, bytes: &[u8]| -> Result<u32, KernelError> {
        let off = strings.len();
        let need = bytes.len() + 1;
        if bufsize < ksize || off + need > str_budget {
            return Err(KernelError::Overflow);
        }
        strings
            .try_reserve(need)
            .map_err(|_| KernelError::OutOfMemory)?;
        strings.extend_from_slice(bytes);
        strings.push(0);
        Ok(off as u32)
    };

    if req_mask & STATMOUNT_SB_BASIC != 0 {
        let sb_magic = data.sb.s_op.statfs(&data.sb).map_or(0, |st| st.f_type);
        out.sb_dev_major = data.sb_dev_major;
        out.sb_dev_minor = data.sb_dev_minor;
        out.sb_magic = sb_magic;
        out.sb_flags = data.sb_flags & (SB_RDONLY | SB_SYNCHRONOUS | SB_DIRSYNC);
        got_mask |= STATMOUNT_SB_BASIC;
    }

    if req_mask & STATMOUNT_MNT_BASIC != 0 {
        out.mnt_id = data.mnt_id;
        out.mnt_parent_id = data.mnt_parent_id;
        out.mnt_id_old = data.mnt_id_old;
        out.mnt_parent_id_old = data.mnt_parent_id_old;
        out.mnt_attr = mnt_flags_to_mount_attr(data.mnt_flags);
        out.mnt_propagation = data.mnt_propagation;
        out.mnt_peer_group = data.mnt_peer_group;
        out.mnt_master = data.mnt_master;
        got_mask |= STATMOUNT_MNT_BASIC;
    }

    if req_mask & STATMOUNT_PROPAGATE_FROM != 0 {
        out.propagate_from = data.propagate_from;
        got_mask |= STATMOUNT_PROPAGATE_FROM;
    }

    if req_mask & STATMOUNT_MNT_ROOT != 0 {
        out.mnt_root = push_str(&mut strings, &data.mnt_root)?;
        got_mask |= STATMOUNT_MNT_ROOT;
    }

    if req_mask & STATMOUNT_MNT_POINT != 0 {
        out.mnt_point = push_str(&mut strings, &data.mnt_point)?;
        got_mask |= STATMOUNT_MNT_POINT;
    }

    if req_mask & STATMOUNT_FS_TYPE != 0 {
        out.fs_type = push_str(&mut strings, data.fs_type.name.as_bytes())?;
        got_mask |= STATMOUNT_FS_TYPE;
    }

    out.mask = got_mask;
    out.size = (ksize + strings.len()) as u32;

    if bufsize >= ksize {
        copy_to_user(buf_ptr.addr(), out.as_bytes()).map_err(|_| KernelError::BadAddress)?;
        if !strings.is_empty() {
            let dst = buf_ptr
                .addr()
                .checked_add(ksize as u64)
                .ok_or(KernelError::BadAddress)?;
            copy_to_user(dst, &strings).map_err(|_| KernelError::BadAddress)?;
        }
    } else if bufsize > 0 {
        // Linux copy_statmount_to_user: partial header copy when no strings were
        // requested (e.g. querying `size` and `mask` with a small buffer).
        copy_to_user(buf_ptr.addr(), &out.as_bytes()[..bufsize])
            .map_err(|_| KernelError::BadAddress)?;
    }
    Ok(0)
}

/// `listmount(const struct mnt_id_req *req, u64 *mnt_ids, size_t nr_mnt_ids, unsigned int flags)` (syscall 458).
pub fn sys_listmount(
    req_ptr: UserPtr<u8>,
    mnt_ids_ptr: UserPtr<u64>,
    nr_mnt_ids: usize,
    flags: u32,
) -> KernelResult<i64> {
    if flags & !LISTMOUNT_REVERSE != 0 {
        return Err(KernelError::InvalidArgument);
    }
    if req_ptr.is_null() {
        return Err(KernelError::BadAddress);
    }
    let req_size: u32 = get_user(req_ptr.addr()).map_err(|_| KernelError::BadAddress)?;
    let req: UserMntIdReq = copy_ext_struct(req_ptr, req_size as usize, MNT_ID_REQ_SIZE_VER0)?;
    if req.spare != 0 {
        return Err(KernelError::InvalidArgument);
    }
    if nr_mnt_ids > 0 && mnt_ids_ptr.is_null() {
        return Err(KernelError::BadAddress);
    }
    let cap = nr_mnt_ids.min(4096);
    let ids = listmount_lookup(req.mnt_id, req.param, flags & LISTMOUNT_REVERSE != 0, cap)?;
    for (i, &id) in ids.iter().enumerate() {
        let off = (i * core::mem::size_of::<u64>()) as u64;
        let dst = mnt_ids_ptr
            .addr()
            .checked_add(off)
            .ok_or(KernelError::BadAddress)?;
        put_user(dst, id).map_err(|_| KernelError::BadAddress)?;
    }
    Ok(ids.len() as i64)
}

// Mount-tree helpers for the new mount API syscalls

/// Create a detached anonymous mount of `sb` rooted at `root` (or
/// `sb.s_op.mount_root(&sb)` if `None`) for `fsmount(2)` (Linux
/// `vfs_create_mount` + anonymous mount namespace before `move_mount`).
fn create_detached_mount(
    sb: SbActive,
    root: Option<DentryRef>,
    mnt_flags: u32,
    devname: crate::fs::name::FileName,
) -> Result<MountRef, KernelError> {
    let root = match root {
        Some(r) => r,
        None => sb.s_op.mount_root(&sb)?,
    };
    let mount = Mount::alloc(sb, root, mnt_flags, devname)?;
    mount.set_detached(true);
    Ok(mount)
}

/// Clone `src` (and its submounts if `recursive`) into a detached anonymous
/// mount tree for `open_tree(OPEN_TREE_CLONE)` (Linux `clone_private_mount` /
/// `do_open_tree`).
fn clone_detached_tree(src: &Path, recursive: bool) -> Result<MountRef, KernelError> {
    if mnt_ns_loop(&src.dentry) {
        return Err(KernelError::InvalidArgument);
    }
    let mut ns = namespace_lock();
    if src.mnt.is_unbindable() || (!may_copy_tree(src) && !src.mnt.is_detached()) {
        return Err(KernelError::InvalidArgument);
    }
    if !recursive && has_locked_children(&ns, &src.mnt, &src.dentry) {
        return Err(KernelError::InvalidArgument);
    }
    let plan = if recursive {
        let plan = copy_plan(&ns, &src.mnt, &src.dentry, true)?;
        if plan[1..].iter().any(|e| mnt_ns_loop(&e.src.root)) {
            return Err(KernelError::InvalidArgument);
        }
        plan
    } else {
        alloc::vec![CopyEnt {
            src: src.mnt.clone(),
            parent: 0,
            at: src.dentry.clone(),
        }]
    };
    let t = copy_tree(&mut ns, &plan, crate::fs::mount::pnode::CL_PRIVATE);
    t.set_detached(true);
    Ok(t)
}

/// Lock the parent mountpoint directly beneath the topmost mount on `p` for
/// `move_mount(..., MOVE_MOUNT_BENEATH)` (Linux `do_lock_mount` with `beneath`).
/// Returns `(LockedMp, top_mnt)`.
fn lock_mount_beneath(p: &Path) -> Result<(LockedMp, MountRef), KernelError> {
    loop {
        let (top_mnt, parent, mp_dentry) = {
            // Keep `top` alive until `ml` (`MOUNT_LOCK`) is released so
            // dropping `MountRef`/`DentryRef` never triggers `put_slow` or
            // `dentry_kill` under `MOUNT_LOCK`.
            let top_out;
            let res = {
                let ml = MOUNT_LOCK.read_excl();
                let top = where_to_mount(p, &ml);
                let out = if !DentryRef::ptr_eq(&top.dentry, &top.mnt.root) {
                    Err(KernelError::InvalidArgument)
                } else if let Some(parent) = top.mnt.get_parent_locked(&ml)
                    && let Some(mp_dentry) = top.mnt.get_mountpoint(&*ml)
                {
                    Ok((top.mnt.clone(), parent, mp_dentry))
                } else {
                    Err(KernelError::InvalidArgument)
                };
                top_out = top;
                out
            };
            drop(top_out);
            res?
        };
        let dir = mp_dentry.get_inode().ok_or(KernelError::NotFound)?;
        let lock = dir.lock_arc();
        let ns = namespace_lock();
        let now = where_to_mount(p, &MOUNT_LOCK.read_excl());
        let same = MountRef::ptr_eq(&now.mnt, &top_mnt)
            && now
                .mnt
                .get_parent(&*ns)
                .is_some_and(|cur_p| MountRef::ptr_eq(&cur_p, &parent))
            && now
                .mnt
                .get_mountpoint(&*ns)
                .is_some_and(|cur_d| DentryRef::ptr_eq(&cur_d, &mp_dentry));
        if !same {
            drop(now);
            drop(ns);
            drop(lock);
            continue;
        }
        if top_mnt.flags() & MNT_LOCKED != 0 || !check_mnt(&parent) {
            return Err(KernelError::InvalidArgument);
        }
        if let Some(fs) = crate::task::current::current_fs()
            && MountRef::ptr_eq(&top_mnt, &fs.get_root().mnt)
        {
            return Err(KernelError::InvalidArgument);
        }
        if dir.is_dead() || mp_dentry.cant_mount() || !parent.is_mounted() {
            return Err(KernelError::NotFound);
        }
        return Ok((
            LockedMp {
                ns,
                _dir: lock,
                at: Path::new(parent, mp_dentry),
            },
            top_mnt,
        ));
    }
}

/// True if `p1` is an ancestor of (or equal to) `p2` in the mount tree (Linux `mount_is_ancestor`).
fn mount_is_ancestor(ns: &NsTree, p1: &MountRef, p2: &MountRef) -> bool {
    let mut cur = p2.clone();
    loop {
        if MountRef::ptr_eq(&cur, p1) {
            return true;
        }
        let Some(parent) = cur.get_parent(ns) else {
            return false;
        };
        cur = parent;
    }
}

/// Linux `can_move_mount_beneath`: validate that `from` may be tucked beneath
/// `top_mnt` (which is mounted on `mp = (parent, mp_dentry)`).
fn can_move_mount_beneath(
    ns: &NsTree,
    from: &MountRef,
    top_mnt: &MountRef,
    mp: &Path,
) -> Result<(), KernelError> {
    if mount_is_ancestor(ns, top_mnt, from) {
        return Err(KernelError::InvalidArgument);
    }
    if crate::fs::mount::pnode::propagation_would_overmount(ns, &mp.mnt, top_mnt, &mp.dentry) {
        return Err(KernelError::InvalidArgument);
    }
    if check_mnt(from)
        && crate::fs::mount::pnode::propagation_would_overmount(ns, &mp.mnt, from, &mp.dentry)
    {
        return Err(KernelError::InvalidArgument);
    }
    Ok(())
}

/// Attach a detached mount or move an attached mount for `move_mount(2)`
/// (Linux `do_move_mount`), supporting `MOVE_MOUNT_BENEATH`.
fn do_move_mount_api(from: &Path, to: &Path, beneath: bool) -> Result<(), KernelError> {
    if !DentryRef::ptr_eq(&from.dentry, &from.mnt.root) {
        return Err(KernelError::InvalidArgument);
    }
    let is_dir = |d: &Dentry| d.get_inode().is_some_and(|i| i.mode().is_dir());
    if is_dir(&to.dentry) != is_dir(&from.dentry) {
        return Err(KernelError::InvalidArgument);
    }

    let (mut l, top_mnt) = if beneath {
        let (locked, top) = lock_mount_beneath(to)?;
        (locked, Some(top))
    } else {
        (lock_mount(to)?, None)
    };
    let (ns, mp): (&mut NsTree, _) = (&mut l.ns, &l.at);
    if !check_mnt(&mp.mnt) {
        return Err(KernelError::InvalidArgument);
    }
    if let Some(ref top) = top_mnt {
        can_move_mount_beneath(ns, &from.mnt, top, mp)?;
    }

    let shared = |m: &Mount| crate::fs::mount::pnode::is_shared(ns, m);
    if from.mnt.is_detached() {
        if !check_for_nsfs_mounts(ns, &from.mnt) {
            return Err(KernelError::TooManySymlinks);
        }
        if shared(&mp.mnt) && walk(&from.mnt, &*ns).any(|m| m.is_unbindable()) {
            return Err(KernelError::InvalidArgument);
        }
        if shared(&mp.mnt) {
            may_propagate(ns, &from.mnt, mp)?;
            crate::fs::mount::pnode::invent_group_ids(ns, &from.mnt, true)?;
        }
        from.mnt.set_detached(false);
        let res = graft(ns, from.mnt.clone(), mp);
        if res.is_err() {
            from.mnt.set_detached(true);
        }
        return res;
    }

    // Attached mount move (same rules as MS_MOVE, with optional beneath tucking).
    let parent = from.mnt.get_parent(&*ns);
    if !check_mnt(&from.mnt)
        || parent.is_none()
        || from.mnt.flags() & MNT_LOCKED != 0
        || parent.is_some_and(|p| shared(&p))
    {
        return Err(KernelError::InvalidArgument);
    }
    if shared(&mp.mnt) && walk(&from.mnt, &*ns).any(|m| m.is_unbindable()) {
        return Err(KernelError::InvalidArgument);
    }
    if !check_for_nsfs_mounts(ns, &from.mnt) || is_path_reachable(mp, from) {
        return Err(KernelError::TooManySymlinks);
    }
    if beneath && is_path_reachable(to, from) {
        return Err(KernelError::TooManySymlinks);
    }
    if shared(&mp.mnt) {
        may_propagate(ns, &from.mnt, mp)?;
        crate::fs::mount::pnode::invent_group_ids(ns, &from.mnt, true)?;
    }
    let Some(t) = detach_mnt(ns, &from.mnt) else {
        unreachable!("move_mount: an attached mount off no parent");
    };
    graft(ns, t, mp)
}

/// `move_mount(..., MOVE_MOUNT_SET_GROUP)` (Linux `do_set_group`).
fn do_set_group(from: &Path, to: &Path) -> Result<(), KernelError> {
    let mut ns = namespace_lock();
    if !DentryRef::ptr_eq(&from.dentry, &from.mnt.root)
        || !DentryRef::ptr_eq(&to.dentry, &to.mnt.root)
    {
        return Err(KernelError::InvalidArgument);
    }
    if !check_mnt(&from.mnt) || (!check_mnt(&to.mnt) && !to.mnt.is_detached()) {
        return Err(KernelError::InvalidArgument);
    }
    if !Arc::ptr_eq(&from.mnt.sb, &to.mnt.sb) {
        return Err(KernelError::InvalidArgument);
    }
    if !crate::fs::is_subdir(&to.mnt.root, &from.mnt.root) {
        return Err(KernelError::InvalidArgument);
    }
    if has_locked_children(&ns, &from.mnt, &to.mnt.root) {
        return Err(KernelError::InvalidArgument);
    }
    crate::fs::mount::pnode::set_group(&mut ns, &from.mnt, &to.mnt)?;
    let id = to.mnt.ns();
    if id != 0 && id != MNT_NS_INTERNAL {
        ns.touch(&mut MOUNT_LOCK.write(), id);
    }
    Ok(())
}

/// Apply `mount_setattr(2)` attribute and/or propagation changes to `path.mnt`
/// (and its submounts if `recursive`). Works on both attached mounts in the
/// caller's namespace and detached mounts from `fsmount`/`open_tree`.
fn do_mount_setattr(
    path: &Path,
    set_bits: u32,
    clr_bits: u32,
    prop: Option<crate::fs::mount::pnode::Prop>,
    recursive: bool,
) -> Result<(), KernelError> {
    if !DentryRef::ptr_eq(&path.dentry, &path.mnt.root) {
        return Err(KernelError::InvalidArgument);
    }
    let mut ns = namespace_lock();
    let attached = check_mnt(&path.mnt);
    if !attached && !path.mnt.is_detached() {
        return Err(KernelError::InvalidArgument);
    }
    // Allocate peer group IDs before mutating any flags or propagation (Linux
    // mount_setattr_prepare / change_type) so MS_SHARED actually creates a group.
    if prop == Some(crate::fs::mount::pnode::Prop::Shared) {
        crate::fs::mount::pnode::invent_group_ids(&mut ns, &path.mnt, recursive)?;
    }
    let targets: Vec<MountRef> = if recursive {
        walk(&path.mnt, &*ns).collect()
    } else {
        alloc::vec![path.mnt.clone()]
    };

    // Validate locked flags across all target mounts before mutating any mount.
    let mut new_flags: Vec<(u32, u32)> = Vec::new();
    new_flags
        .try_reserve(targets.len())
        .map_err(|_| KernelError::OutOfMemory)?;
    for m in &targets {
        let old = m.flags();
        let next = (old & !clr_bits) | set_bits;
        if !m.can_change_locked_flags(next) {
            return Err(KernelError::NotPermitted);
        }
        new_flags.push((old, next));
    }

    // Apply flag changes; roll back on EBUSY (active writers on ro transition).
    if set_bits != 0 || clr_bits != 0 {
        for (idx, (m, &(_old, next))) in targets.iter().zip(new_flags.iter()).enumerate() {
            if let Err(e) = m.set_flags(next) {
                for j in 0..idx {
                    let _ = targets[j].set_flags(new_flags[j].0);
                }
                return Err(e);
            }
        }
    }

    if let Some(p) = prop {
        for m in &targets {
            crate::fs::mount::pnode::change_mnt_propagation(&mut ns, m, p);
        }
    }

    if attached {
        let id = path.mnt.ns();
        ns.touch(&mut MOUNT_LOCK.write(), id);
    }
    Ok(())
}

/// Snapshot of mount metadata gathered under `NAMESPACE_SEM` read for `statmount(2)`.
struct StatMountData {
    sb: SbActive,
    sb_dev_major: u32,
    sb_dev_minor: u32,
    sb_flags: u32,
    mnt_id: u64,
    mnt_parent_id: u64,
    mnt_id_old: u32,
    mnt_parent_id_old: u32,
    mnt_flags: u32,
    mnt_propagation: u64,
    mnt_peer_group: u64,
    mnt_master: u64,
    propagate_from: u64,
    fs_type: crate::fs::superblock::FsType,
    mnt_root: Vec<u8>,
    mnt_point: Vec<u8>,
}

/// Look up a visible mount by its unique 64-bit `mnt_id_unique` for `statmount(2)`.
fn statmount_lookup(mnt_id_unique: u64) -> Result<StatMountData, KernelError> {
    let fs = crate::task::current::current_fs().ok_or(KernelError::NotFound)?;
    let root = fs.get_root();
    let ns_obj = crate::ns::current_mnt_ns();
    let g = namespace_read();
    let top = ns_obj.get_root().ok_or(KernelError::NotFound)?;

    let found = walk(&top, &*g).find(|m| m.mnt_id_unique == mnt_id_unique);
    let Some(m) = found else {
        return Err(KernelError::NotFound);
    };
    let (mnt_point, reached) =
        crate::fs::dentry::d_path(&Path::new(m.clone(), m.root.clone()), &root);
    if !reached {
        return Err(KernelError::NotFound);
    }

    let (sb_dev_major, sb_dev_minor) = m.sb.dev_major_minor();
    let (mnt_parent_id, mnt_parent_id_old) = m
        .parent_in(&*g)
        .map_or((m.mnt_id_unique, m.mnt_id), |p| (p.mnt_id_unique, p.mnt_id));
    let (mnt_propagation, mnt_peer_group, mnt_master, propagate_from) =
        crate::fs::mount::pnode::propagation_info(&g, &m, &root);
    let mnt_root =
        m.sb.s_op
            .show_path(&m.root)
            .unwrap_or_else(|| crate::fs::dentry::dentry_path(&m.root).unwrap_or_default());

    Ok(StatMountData {
        sb: m.sb.clone(),
        sb_dev_major,
        sb_dev_minor,
        sb_flags: m.sb.flags(),
        mnt_id: m.mnt_id_unique,
        mnt_parent_id,
        mnt_id_old: m.mnt_id,
        mnt_parent_id_old,
        mnt_flags: m.flags(),
        mnt_propagation,
        mnt_peer_group,
        mnt_master,
        propagate_from,
        fs_type: m.sb.fs_type.clone(),
        mnt_root,
        mnt_point,
    })
}

/// List all visible mounts reachable under `parent_unique` (excluding
/// `parent_unique` itself; when `parent_unique == u64::MAX`, `LSMT_ROOT`,
/// includes the caller's root mount and all reachable descendants), matching
/// Linux `do_listmount`.
fn listmount_lookup(
    parent_unique: u64,
    last_unique: u64,
    reverse: bool,
    max: usize,
) -> Result<Vec<u64>, KernelError> {
    let fs = crate::task::current::current_fs().ok_or(KernelError::NotFound)?;
    let root = fs.get_root();
    let ns_obj = crate::ns::current_mnt_ns();
    let g = namespace_read();
    let top = ns_obj.get_root().ok_or(KernelError::NotFound)?;

    let (parent, orig) = if parent_unique == u64::MAX {
        (root.mnt.clone(), root.clone())
    } else {
        let Some(m) = walk(&top, &*g).find(|m| m.mnt_id_unique == parent_unique) else {
            return Err(KernelError::NotFound);
        };
        let orig = Path::new(m.clone(), m.root.clone());
        let (_, reached) = crate::fs::dentry::d_path(&orig, &root);
        if !reached {
            return Err(KernelError::NotFound);
        }
        (m, orig)
    };

    let mut ids: Vec<u64> = walk(&parent, &*g)
        .filter(|c| {
            if c.mnt_id_unique == parent_unique {
                return false;
            }
            let (_, reached) =
                crate::fs::dentry::d_path(&Path::new(c.clone(), c.root.clone()), &orig);
            reached
        })
        .map(|c| c.mnt_id_unique)
        .collect();

    if reverse {
        ids.sort_unstable_by(|a, b| b.cmp(a));
        if last_unique != 0 {
            ids.retain(|&id| id < last_unique);
        }
    } else {
        ids.sort_unstable();
        if last_unique != 0 {
            ids.retain(|&id| id > last_unique);
        }
    }
    if ids.len() > max {
        ids.truncate(max);
    }
    Ok(ids)
}
