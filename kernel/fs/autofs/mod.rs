//! Linux autofs v5 virtual filesystem and `/dev/autofs` misc control device
//! (Linux `fs/autofs/`).
//!
//! Supports direct, indirect, and offset mounts, v5 daemon wait-queue packets
//! (`autofs_v5_packet`), `AUTOFS_IOC_*` ioctls on mount FDs, and
//! `AUTOFS_DEV_IOCTL_*` ioctls on `/dev/autofs` (major 10, minor 235).

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::any::Any;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicU64, Ordering};

use crate::fs::chardev::{CharDevice, DevId, register_misc_device};
use crate::fs::dac::{MAY_WRITE, generic_permission};
use crate::fs::dentry::{Dentry, DentryOps, DentryRef, d_path};
use crate::fs::file::{DirContext, DirEntry, File, FileOps, FileRef, RwFlags, flags as fflags};
use crate::fs::inode::{
    AsAny, FileType, Found, Inode, InodeData, InodeMode, InodeOps, InodeRef, Timespec,
};
use crate::fs::io::{fd_install, fget};
use crate::fs::iov_iter::{IovDest, IovSource};
use crate::fs::mount::{follow_mount, is_mountpoint_at, open_autofs_mount};
use crate::fs::open::sys_close;
use crate::fs::path_ref::Path;
use crate::fs::superblock::{
    FileSystemType, FsContext, FsInfo, FsNext, FsSupers, SbLocked, SbUmount, StatFs, SuperBlock,
    SuperBlockData, SuperOps, fs_flags, get_tree_nodev, kill_anon_super,
};
use crate::sync::Mutex;
use crate::sync::waitqueue::WaitQueue;
use crate::task::Cred;
use crate::task::percpu::{current_cred, current_fs, current_pgid_vnr, current_pid, current_tid};
use crate::task::{CAP_SYS_ADMIN, capable};
use crate::uaccess::{copy_from_user, copy_to_user, get_user, put_user};
use crate::util::error::KernelError;
use crate::util::kalloc::{arc_nofail, try_arc};
use crate::util::list::WeakList;
use crate::util::pod::IntoBytes;

/// `AUTOFS_SUPER_MAGIC` (Linux `include/uapi/linux/magic.h`).
pub const AUTOFS_SUPER_MAGIC: u64 = 0x0187;

/// Misc device minor number for `/dev/autofs` (Linux `AUTOFS_MINOR`).
const AUTOFS_MINOR: u16 = 235;

/// Autofs protocol v5 constants (`include/uapi/linux/auto_fs.h`).
const AUTOFS_MIN_PROTO_VERSION: u32 = 3;
const AUTOFS_MAX_PROTO_VERSION: u32 = 5;
const AUTOFS_PROTO_VERSION: u32 = 5;
const AUTOFS_PROTO_SUBVERSION: u32 = 5;

const AUTOFS_DEV_IOCTL_VERSION_MAJOR: u32 = 1;
const AUTOFS_DEV_IOCTL_VERSION_MINOR: u32 = 1;

pub const AUTOFS_TYPE_ANY: u32 = 0;
pub const AUTOFS_TYPE_INDIRECT: u32 = 1;
pub const AUTOFS_TYPE_DIRECT: u32 = 2;
pub const AUTOFS_TYPE_OFFSET: u32 = 4;

const AUTOFS_PTYPE_MISSING_INDIRECT: i32 = 3;
const AUTOFS_PTYPE_EXPIRE_INDIRECT: i32 = 4;
const AUTOFS_PTYPE_MISSING_DIRECT: i32 = 5;
const AUTOFS_PTYPE_EXPIRE_DIRECT: i32 = 6;

const AUTOFS_EXP_IMMEDIATE: u32 = 0x01;

// Mount-fd ioctls (`AUTOFS_IOC_*`)
const AUTOFS_IOC_READY: u32 = 0x9360;
const AUTOFS_IOC_FAIL: u32 = 0x9361;
const AUTOFS_IOC_CATATONIC: u32 = 0x9362;
const AUTOFS_IOC_PROTOVER: u32 = 0x8004_9363;
const AUTOFS_IOC_SETTIMEOUT: u32 = 0xc008_9364;
const AUTOFS_IOC_EXPIRE_MULTI: u32 = 0x4004_9366;
const AUTOFS_IOC_PROTOSUBVER: u32 = 0x8004_9367;
const AUTOFS_IOC_ASKUMOUNT: u32 = 0x8004_9370;

// `/dev/autofs` ioctls (`AUTOFS_DEV_IOCTL_*`)
const AUTOFS_DEV_IOCTL_VERSION: u32 = 0xc018_9371;
const AUTOFS_DEV_IOCTL_PROTOVER: u32 = 0xc018_9372;
const AUTOFS_DEV_IOCTL_PROTOSUBVER: u32 = 0xc018_9373;
const AUTOFS_DEV_IOCTL_OPENMOUNT: u32 = 0xc018_9374;
const AUTOFS_DEV_IOCTL_CLOSEMOUNT: u32 = 0xc018_9375;
const AUTOFS_DEV_IOCTL_READY: u32 = 0xc018_9376;
const AUTOFS_DEV_IOCTL_FAIL: u32 = 0xc018_9377;
const AUTOFS_DEV_IOCTL_SETPIPEFD: u32 = 0xc018_9378;
const AUTOFS_DEV_IOCTL_CATATONIC: u32 = 0xc018_9379;
const AUTOFS_DEV_IOCTL_TIMEOUT: u32 = 0xc018_937a;
const AUTOFS_DEV_IOCTL_REQUESTER: u32 = 0xc018_937b;
const AUTOFS_DEV_IOCTL_EXPIRE: u32 = 0xc018_937c;
const AUTOFS_DEV_IOCTL_ASKUMOUNT: u32 = 0xc018_937d;
const AUTOFS_DEV_IOCTL_ISMOUNTPOINT: u32 = 0xc018_937e;

const AUTOFS_DEV_IOCTL_HDR_SIZE: usize = 24;
const MAX_DEV_IOCTL_SIZE: usize = 4096;

/// Linux `struct autofs_v5_packet` (304 bytes on 64-bit).
#[repr(C)]
#[derive(Clone, Copy)]
struct AutofsV5Packet {
    proto_version: i32,
    ptype: i32,
    wait_queue_token: u32,
    dev: u32,
    ino: u64,
    uid: u32,
    gid: u32,
    pid: u32,
    tgid: u32,
    len: u32,
    name: [u8; 256],
    _pad: u32,
}
crate::pod!(AutofsV5Packet {
    proto_version,
    ptype,
    wait_queue_token,
    dev,
    ino,
    uid,
    gid,
    pid,
    tgid,
    len,
    name,
    _pad
});

const _: () = assert!(core::mem::size_of::<AutofsV5Packet>() == 304);

/// Fixed 24-byte header of Linux `struct autofs_dev_ioctl`.
#[repr(C)]
#[derive(Clone, Copy)]
struct AutofsDevIoctlHdr {
    ver_major: u32,
    ver_minor: u32,
    size: u32,
    ioctlfd: i32,
    arg0: u32,
    arg1: u32,
}
crate::pod!(AutofsDevIoctlHdr {
    ver_major,
    ver_minor,
    size,
    ioctlfd,
    arg0,
    arg1
});

const _: () = assert!(core::mem::size_of::<AutofsDevIoctlHdr>() == AUTOFS_DEV_IOCTL_HDR_SIZE);

struct AutofsWaiter {
    token: u32,
    name: Vec<u8>,
    ptype: i32,
    done: AtomicBool,
    status: AtomicI32,
}

struct AutofsState {
    pipefd: i32,
    version: u32,
    sub_version: u32,
    min_proto: u32,
    max_proto: u32,
    autofs_type: u32,
    timeout_secs: u64,
    next_token: u32,
    waiters: Vec<Arc<AutofsWaiter>>,
}

/// Per-superblock state for an autofs mount (Linux `struct autofs_sb_info`).
pub struct AutofsSbInfo {
    /// Protects autofs mount state and wait queue entries (leaf above `wq`).
    state: Mutex<AutofsState>,
    /// Protects the daemon communication pipe `FileRef` (cloned before writing
    /// so no lock is held across pipe I/O).
    pipe: Mutex<Option<FileRef>>,
    /// Daemon process group ID (atomic so `is_oz_mode()` is lock-free / RCU-safe).
    oz_pgrp: AtomicU32,
    /// True once transitioned to catatonic mode (atomic so `is_oz_mode()` is lock-free).
    catatonic: AtomicBool,
    /// Wait queue for threads blocked awaiting daemon `READY`/`FAIL`.
    wq: WaitQueue,
    /// Next inode number for entries created inside an indirect autofs dir.
    next_ino: AtomicU64,
    /// User-encoded device id (`new_encode_dev(major, minor)`).
    dev_user: u32,
}

impl SuperBlockData for AutofsSbInfo {}

impl AutofsSbInfo {
    fn is_oz_mode(&self) -> bool {
        self.catatonic.load(Ordering::Acquire)
            || current_pgid_vnr() == self.oz_pgrp.load(Ordering::Acquire)
    }

    pub fn autofs_type(&self) -> u32 {
        self.state.lock().autofs_type
    }

    fn set_catatonic(&self) {
        // Lock order: `state -> pipe`, keeping `catatonic` and `pipe`
        // consistent with `AUTOFS_DEV_IOCTL_SETPIPEFD` and dropping the
        // old `FileRef` after unlocking.
        let (waiters, old_pipe) = {
            let mut st = self.state.lock();
            self.catatonic.store(true, Ordering::Release);
            let old_pipe = self.pipe.lock().take();
            (core::mem::take(&mut st.waiters), old_pipe)
        };
        drop(old_pipe);
        for w in waiters {
            w.status
                .store(-KernelError::NotFound.errno(), Ordering::Release);
            w.done.store(true, Ordering::Release);
        }
        self.wq.wake_all();
    }

    fn complete_waiter(&self, token: u32, status: i32) -> Result<(), KernelError> {
        let found = {
            let mut st = self.state.lock();
            st.waiters
                .iter()
                .position(|w| w.token == token)
                .map(|pos| st.waiters.remove(pos))
        };
        let Some(w) = found else {
            return Err(KernelError::NotFound);
        };
        w.status.store(status, Ordering::Release);
        w.done.store(true, Ordering::Release);
        self.wq.wake_all();
        Ok(())
    }

    fn send_packet(&self, pkt: &AutofsV5Packet) -> Result<(), KernelError> {
        let pipe = self.pipe.lock().clone();
        let Some(pipe) = pipe else {
            return Err(KernelError::NotFound);
        };
        let bytes = pkt.as_bytes();
        match pipe.write_at(bytes, None, RwFlags::empty(), None) {
            Ok(n) if n == bytes.len() => Ok(()),
            Ok(_) | Err(_) => {
                // Broken pipe: transition mount to catatonic (Linux autofs_catatonic_mode).
                self.set_catatonic();
                Err(KernelError::NotFound)
            }
        }
    }

    fn wait_for_daemon(&self, name: &[u8], ptype: i32, ino: u64) -> Result<(), KernelError> {
        if name.len() > 255 {
            return Err(KernelError::NameTooLong);
        }
        let cred = current_cred();
        let uid = cred.uid;
        let gid = cred.gid;
        let pid = current_tid() as u32;
        let tgid = current_pid() as u32;

        let (waiter, should_send, version) = {
            let mut st = self.state.lock();
            if self.catatonic.load(Ordering::Acquire) {
                return Err(KernelError::NotFound);
            }
            if let Some(existing) = st
                .waiters
                .iter()
                .find(|w| w.ptype == ptype && w.name.as_slice() == name)
            {
                (existing.clone(), false, st.version)
            } else {
                let tok = st.next_token;
                st.next_token = st.next_token.wrapping_add(1).max(1);
                let mut nbuf = Vec::new();
                nbuf.try_reserve_exact(name.len())
                    .map_err(|_| KernelError::OutOfMemory)?;
                nbuf.extend_from_slice(name);
                let w = try_arc(AutofsWaiter {
                    token: tok,
                    name: nbuf,
                    ptype,
                    done: AtomicBool::new(false),
                    status: AtomicI32::new(0),
                })?;
                st.waiters
                    .try_reserve(1)
                    .map_err(|_| KernelError::OutOfMemory)?;
                st.waiters.push(w.clone());
                (w, true, st.version)
            }
        };

        if should_send {
            let mut pkt = AutofsV5Packet {
                proto_version: version as i32,
                ptype,
                wait_queue_token: waiter.token,
                dev: self.dev_user,
                ino,
                uid,
                gid,
                pid,
                tgid,
                len: name.len() as u32,
                name: [0; 256],
                _pad: 0,
            };
            pkt.name[..name.len()].copy_from_slice(name);
            if let Err(e) = self.send_packet(&pkt) {
                let _ = self.complete_waiter(waiter.token, -e.errno());
                return Err(e);
            }
        }

        self.wq
            .wait_event_killable(|| waiter.done.load(Ordering::Acquire))?;

        let st = waiter.status.load(Ordering::Acquire);
        if st == 0 {
            Ok(())
        } else {
            Err(errno_to_kernel_error(st.saturating_neg()))
        }
    }
}

fn errno_to_kernel_error(err: i32) -> KernelError {
    match err {
        1 => KernelError::NotPermitted,
        2 => KernelError::NotFound,
        5 => KernelError::Io,
        12 => KernelError::OutOfMemory,
        13 => KernelError::PermissionDenied,
        16 => KernelError::Busy,
        17 => KernelError::AlreadyExists,
        19 => KernelError::NoDevice,
        20 => KernelError::NotDirectory,
        21 => KernelError::IsDirectory,
        22 => KernelError::InvalidArgument,
        36 => KernelError::NameTooLong,
        95 => KernelError::OperationNotSupported,
        _ => KernelError::NotFound,
    }
}

fn sb_info(sb: &SuperBlock) -> Option<Arc<AutofsSbInfo>> {
    sb.fs_info::<AutofsSbInfo>()
}

fn sbi_of_file(file: &File) -> Result<Arc<AutofsSbInfo>, KernelError> {
    let sb = file
        .dentry
        .superblock()
        .ok_or(KernelError::InvalidArgument)?;
    sb_info(&sb).ok_or(KernelError::InvalidArgument)
}

pub fn sb_autofs_type(sb: &SuperBlock) -> Option<u32> {
    sb_info(sb).map(|s| s.autofs_type())
}

// ============================================================================
// Autofs Inode / Directory / File Operations
// ============================================================================

enum AutofsInodeData {
    Dir {
        children: Mutex<BTreeMap<Vec<u8>, InodeRef>>,
        /// True for placeholder directories created by non-oz indirect lookups
        /// before `autofs_d_manage` wakes the daemon (avoids sleeping under `i_rwsem`).
        pending: AtomicBool,
        /// Per-dentry requester credentials (Linux `autofs_info.{uid, gid}`),
        /// recorded when an automount wait is triggered on this entry.
        req_uid: AtomicU32,
        req_gid: AtomicU32,
        req_set: AtomicBool,
    },
    Symlink(Vec<u8>),
}

impl AsAny for AutofsInodeData {
    fn as_any(&self) -> &dyn Any {
        self
    }
}

impl InodeData for AutofsInodeData {}

fn with_dir_children<R>(
    inode: &Inode,
    f: impl FnOnce(&Mutex<BTreeMap<Vec<u8>, InodeRef>>) -> R,
) -> Result<R, KernelError> {
    let p = inode.get_private().ok_or(KernelError::NotDirectory)?;
    match p.as_any().downcast_ref::<AutofsInodeData>() {
        Some(AutofsInodeData::Dir { children, .. }) => Ok(f(children)),
        _ => Err(KernelError::NotDirectory),
    }
}

fn dir_set_pending(inode: &Inode, on: bool) {
    if let Some(p) = inode.get_private()
        && let Some(AutofsInodeData::Dir { pending, .. }) =
            p.as_any().downcast_ref::<AutofsInodeData>()
    {
        pending.store(on, Ordering::Release);
    }
}

fn dir_is_pending(inode: &Inode) -> bool {
    inode
        .get_private()
        .and_then(|p| match p.as_any().downcast_ref::<AutofsInodeData>() {
            Some(AutofsInodeData::Dir { pending, .. }) => Some(pending.load(Ordering::Acquire)),
            _ => None,
        })
        .unwrap_or(false)
}

fn new_dir_data(pending: bool) -> AutofsInodeData {
    AutofsInodeData::Dir {
        children: Mutex::new(BTreeMap::new()),
        pending: AtomicBool::new(pending),
        req_uid: AtomicU32::new(u32::MAX),
        req_gid: AtomicU32::new(u32::MAX),
        req_set: AtomicBool::new(false),
    }
}

fn dir_set_requester(inode: &Inode, uid: u32, gid: u32) {
    if let Some(p) = inode.get_private()
        && let Some(AutofsInodeData::Dir {
            req_uid,
            req_gid,
            req_set,
            ..
        }) = p.as_any().downcast_ref::<AutofsInodeData>()
    {
        req_uid.store(uid, Ordering::Relaxed);
        req_gid.store(gid, Ordering::Relaxed);
        req_set.store(true, Ordering::Release);
    }
}

fn dir_get_requester(inode: &Inode) -> Option<(u32, u32)> {
    let p = inode.get_private()?;
    match p.as_any().downcast_ref::<AutofsInodeData>() {
        Some(AutofsInodeData::Dir {
            req_uid,
            req_gid,
            req_set,
            ..
        }) if req_set.load(Ordering::Acquire) => Some((
            req_uid.load(Ordering::Relaxed),
            req_gid.load(Ordering::Relaxed),
        )),
        _ => None,
    }
}

fn is_root_inode(sb: &SuperBlock, inode: &Inode) -> bool {
    sb.get_root().and_then(|r| r.get_inode()).is_some_and(|ri| {
        core::ptr::eq(
            core::ptr::from_ref::<Inode>(&ri),
            core::ptr::from_ref(inode),
        )
    })
}

struct AutofsInodeOps;

impl AutofsInodeOps {
    fn lookup_impl(
        &self,
        dir: &Inode,
        name: &[u8],
        may_automount: bool,
    ) -> Result<InodeRef, KernelError> {
        let Some(sb) = dir.superblock() else {
            return Err(KernelError::NotFound);
        };
        let Some(sbi) = sb_info(sb) else {
            return Err(KernelError::NotFound);
        };

        with_dir_children(dir, |children| {
            let mut map = children.lock();
            if let Some(child) = map.get(name) {
                return Ok(child.clone());
            }
            // Indirect mount missing entry: only root children trigger mounts
            // (Linux IS_ROOT(dentry->d_parent)), and only on traversal lookups
            // (not create/unlink/rename lookups which never call d_manage).
            if may_automount
                && sbi.autofs_type() == AUTOFS_TYPE_INDIRECT
                && !sbi.is_oz_mode()
                && is_root_inode(sb, dir)
            {
                let ino = sbi.next_ino.fetch_add(1, Ordering::Relaxed);
                let cred = current_cred();
                let now = crate::time::TIMEKEEPER.current_time();
                let child = Inode::alloc(Inode::new(
                    ino,
                    InodeMode::directory(0o755),
                    cred.fsuid,
                    cred.fsgid,
                    0,
                    now,
                    Some(sb),
                    &AUTOFS_INODE_OPS,
                ))?;
                child.set_private(try_arc(new_dir_data(true))?);
                child.inc_nlink();
                dir.inc_nlink();
                map.insert(name.to_vec(), child.clone());
                return Ok(child);
            }
            Err(KernelError::NotFound)
        })?
    }
}

impl InodeOps for AutofsInodeOps {
    fn lookup(&self, dir: &Inode, name: &[u8]) -> Result<InodeRef, KernelError> {
        self.lookup_impl(dir, name, false)
    }

    fn lookup_for_walk(
        &self,
        dir: &Inode,
        name: &[u8],
        may_automount: bool,
    ) -> Result<Found, KernelError> {
        Ok(Found {
            inode: Some(self.lookup_impl(dir, name, may_automount)?),
            d_time: 0,
        })
    }

    fn permission(&self, inode: &Inode, cred: &Cred, mask: u32) -> Result<(), KernelError> {
        if mask & MAY_WRITE != 0
            && let Some(sb) = inode.superblock()
            && let Some(sbi) = sb_info(sb)
            && !sbi.is_oz_mode()
        {
            return Err(KernelError::PermissionDenied);
        }
        generic_permission(cred, inode, mask)
    }

    fn create(
        &self,
        _dir: &Inode,
        _name: &[u8],
        _mode: InodeMode,
    ) -> Result<InodeRef, KernelError> {
        Err(KernelError::PermissionDenied)
    }

    fn mkdir(&self, dir: &Inode, name: &[u8], mode: InodeMode) -> Result<InodeRef, KernelError> {
        let sb = dir.superblock().ok_or(KernelError::NotFound)?;
        let sbi = sb_info(sb).ok_or(KernelError::NotFound)?;
        if !sbi.is_oz_mode() {
            return Err(KernelError::PermissionDenied);
        }
        with_dir_children(dir, |children| {
            let mut map = children.lock();
            if map.contains_key(name) {
                return Err(KernelError::AlreadyExists);
            }
            let ino = sbi.next_ino.fetch_add(1, Ordering::Relaxed);
            let cred = current_cred();
            let now = crate::time::TIMEKEEPER.current_time();
            let child = Inode::alloc(Inode::new(
                ino,
                InodeMode::directory(mode.perm() & 0o777),
                cred.fsuid,
                cred.fsgid,
                0,
                now,
                Some(sb),
                &AUTOFS_INODE_OPS,
            ))?;
            child.set_private(try_arc(new_dir_data(false))?);
            child.inc_nlink();
            dir.inc_nlink();
            map.insert(name.to_vec(), child.clone());
            Ok(child)
        })?
    }

    fn rmdir(&self, dir: &Inode, name: &[u8], _d: &Dentry) -> Result<(), KernelError> {
        let sb = dir.superblock().ok_or(KernelError::NotFound)?;
        let sbi = sb_info(sb).ok_or(KernelError::NotFound)?;
        if !sbi.is_oz_mode() {
            return Err(KernelError::PermissionDenied);
        }
        with_dir_children(dir, |children| {
            let mut map = children.lock();
            let Some(child) = map.get(name) else {
                return Err(KernelError::NotFound);
            };
            if with_dir_children(child, |sub| !sub.lock().is_empty()).unwrap_or(false) {
                return Err(KernelError::DirectoryNotEmpty);
            }
            map.remove(name);
            dir.dec_nlink();
            Ok(())
        })?
    }

    fn symlink(&self, dir: &Inode, name: &[u8], target: &[u8]) -> Result<InodeRef, KernelError> {
        let sb = dir.superblock().ok_or(KernelError::NotFound)?;
        let sbi = sb_info(sb).ok_or(KernelError::NotFound)?;
        if !sbi.is_oz_mode() {
            return Err(KernelError::PermissionDenied);
        }
        with_dir_children(dir, |children| {
            let mut map = children.lock();
            if map.contains_key(name) {
                return Err(KernelError::AlreadyExists);
            }
            let ino = sbi.next_ino.fetch_add(1, Ordering::Relaxed);
            let cred = current_cred();
            let now = crate::time::TIMEKEEPER.current_time();
            let mut t = Vec::new();
            t.try_reserve_exact(target.len())
                .map_err(|_| KernelError::OutOfMemory)?;
            t.extend_from_slice(target);
            let child = Inode::alloc(Inode::new(
                ino,
                InodeMode::symlink(),
                cred.fsuid,
                cred.fsgid,
                target.len() as u64,
                now,
                Some(sb),
                &AUTOFS_INODE_OPS,
            ))?;
            child.set_private(try_arc(AutofsInodeData::Symlink(t))?);
            map.insert(name.to_vec(), child.clone());
            Ok(child)
        })?
    }

    fn unlink(&self, dir: &Inode, name: &[u8], _d: &Dentry) -> Result<(), KernelError> {
        let sb = dir.superblock().ok_or(KernelError::NotFound)?;
        let sbi = sb_info(sb).ok_or(KernelError::NotFound)?;
        if !sbi.is_oz_mode() {
            return Err(KernelError::PermissionDenied);
        }
        with_dir_children(dir, |children| {
            let mut map = children.lock();
            if map.remove(name).is_none() {
                return Err(KernelError::NotFound);
            }
            Ok(())
        })?
    }

    fn readlink(&self, inode: &Inode) -> Result<Vec<u8>, KernelError> {
        let p = inode.get_private().ok_or(KernelError::InvalidArgument)?;
        match p.as_any().downcast_ref::<AutofsInodeData>() {
            Some(AutofsInodeData::Symlink(target)) => Ok(target.clone()),
            _ => Err(KernelError::InvalidArgument),
        }
    }
}

struct AutofsFileOps;

impl FileOps for AutofsFileOps {
    fn as_any(&self) -> &dyn Any {
        self
    }

    fn readdir(&self, file: &File, ctx: &mut DirContext<'_>) -> Result<(), KernelError> {
        let inode = file.get_inode().ok_or(KernelError::NotFound)?;
        let entries: Vec<(Vec<u8>, u64, FileType)> = with_dir_children(&inode, |children| {
            children
                .lock()
                .iter()
                .filter(|(_, v)| !dir_is_pending(v))
                .map(|(k, v)| {
                    let ft = v.mode().file_type().unwrap_or(FileType::Directory);
                    (k.clone(), v.ino, ft)
                })
                .collect()
        })?;
        for (name, ino, file_type) in entries {
            if !ctx.emit(DirEntry {
                ino,
                file_type,
                name,
            }) {
                break;
            }
        }
        Ok(())
    }

    fn ioctl(&self, file: &File, cmd: u32, arg: u64) -> Result<i64, KernelError> {
        let sbi = sbi_of_file(file)?;
        autofs_root_ioctl(file, &sbi, cmd, arg)
    }
}

fn autofs_root_ioctl(
    file: &File,
    sbi: &AutofsSbInfo,
    cmd: u32,
    arg: u64,
) -> Result<i64, KernelError> {
    if !capable(CAP_SYS_ADMIN) && !sbi.is_oz_mode() {
        return Err(KernelError::PermissionDenied);
    }
    match cmd {
        AUTOFS_IOC_READY => {
            sbi.complete_waiter(arg as u32, 0)?;
            Ok(0)
        }
        AUTOFS_IOC_FAIL => {
            sbi.complete_waiter(arg as u32, -KernelError::NotFound.errno())?;
            Ok(0)
        }
        AUTOFS_IOC_CATATONIC => {
            sbi.set_catatonic();
            Ok(0)
        }
        AUTOFS_IOC_PROTOVER => {
            let v = sbi.state.lock().version;
            put_user(arg, v).map_err(|_| KernelError::BadAddress)?;
            Ok(0)
        }
        AUTOFS_IOC_PROTOSUBVER => {
            let sv = sbi.state.lock().sub_version;
            put_user(arg, sv).map_err(|_| KernelError::BadAddress)?;
            Ok(0)
        }
        AUTOFS_IOC_SETTIMEOUT => {
            let new_t: u64 = get_user(arg).map_err(|_| KernelError::BadAddress)?;
            let old_t = {
                let mut st = sbi.state.lock();
                let old = st.timeout_secs;
                st.timeout_secs = new_t;
                old
            };
            put_user(arg, old_t).map_err(|_| KernelError::BadAddress)?;
            Ok(0)
        }
        AUTOFS_IOC_EXPIRE_MULTI => {
            let how: u32 = get_user(arg).map_err(|_| KernelError::BadAddress)?;
            autofs_do_expire(file, sbi, how)?;
            Ok(0)
        }
        AUTOFS_IOC_ASKUMOUNT => {
            let may_umount: u32 = if let Some(m) = file.mnt() {
                u32::from(!m.has_any_children())
            } else {
                1
            };
            put_user(arg, may_umount).map_err(|_| KernelError::BadAddress)?;
            Ok(0)
        }
        _ => Err(KernelError::NotTty),
    }
}

fn autofs_do_expire(file: &File, sbi: &AutofsSbInfo, how: u32) -> Result<(), KernelError> {
    if how & AUTOFS_EXP_IMMEDIATE == 0 {
        return Err(KernelError::WouldBlock);
    }
    let Some(mnt) = file.mnt() else {
        return Err(KernelError::WouldBlock);
    };
    if sbi.autofs_type() == AUTOFS_TYPE_INDIRECT {
        let Some((name, ino)) = mnt.first_child_mp() else {
            return Err(KernelError::WouldBlock);
        };
        sbi.wait_for_daemon(&name, AUTOFS_PTYPE_EXPIRE_INDIRECT, ino)
    } else {
        if !mnt.has_any_children() {
            return Err(KernelError::WouldBlock);
        }
        let ino = file.get_inode().map_or(1, |i| i.ino);
        sbi.wait_for_daemon(b"", AUTOFS_PTYPE_EXPIRE_DIRECT, ino)
    }
}

/// VFS `d_manage` hook for autofs direct, offset, and indirect dentries.
fn autofs_d_manage(path: &Path, allow_automount: bool, no_xdev: bool) -> Result<(), KernelError> {
    // If a backing filesystem is already mounted on top, let VFS cross straight into it.
    let crossed = follow_mount(path.clone());
    if !crossed.same(path) {
        return Ok(());
    }

    let Some(sb) = path.dentry.superblock() else {
        return Ok(());
    };
    let Some(sbi) = sb_info(&sb) else {
        return Ok(());
    };

    let root_d = sb.get_root();
    let is_root = root_d
        .as_ref()
        .is_some_and(|r| DentryRef::ptr_eq(r, &path.dentry));

    if sbi.autofs_type() == AUTOFS_TYPE_INDIRECT {
        // Indirect root directory and non-root-child dentries are not managed
        // transit points in Linux (fs/autofs/root.c:542): never trigger or EXDEV.
        let parent_is_root = root_d.as_ref().is_some_and(|r| {
            path.dentry
                .get_parent()
                .is_some_and(|pd| DentryRef::ptr_eq(r, &pd))
        });
        if is_root || !parent_is_root {
            return Err(KernelError::IsDirectory);
        }
        let inode = path.dentry.get_inode().ok_or(KernelError::NotFound)?;
        let pending = dir_is_pending(&inode);
        let name = path.dentry.name();
        let cleanup_pending = || {
            if let Some(parent_d) = path.dentry.get_parent()
                && let Some(parent_i) = parent_d.get_inode()
            {
                let _ = with_dir_children(&parent_i, |c| {
                    let mut map = c.lock();
                    if map.get(&name[..]).is_some_and(|cur| {
                        core::ptr::eq(
                            core::ptr::from_ref::<Inode>(cur),
                            core::ptr::from_ref::<Inode>(&inode),
                        )
                    }) {
                        map.remove(&name[..]);
                        parent_i.dec_nlink();
                    }
                });
            }
            let _ = crate::fs::dentry::d_drop(&path.dentry);
        };
        // Root children of an indirect mount have DCACHE_MANAGE_TRANSIT in Linux,
        // so __traverse_mounts returns EXDEV under LOOKUP_NO_XDEV.
        if no_xdev {
            if pending {
                cleanup_pending();
            }
            return Err(KernelError::CrossDevice);
        }
        if !pending || sbi.is_oz_mode() {
            return Err(KernelError::IsDirectory);
        }
        let cred = current_cred();
        dir_set_requester(&inode, cred.uid, cred.gid);
        // Linux follow_automount(): negative (pending) indirect autofs entries
        // always invoke the daemon even under AT_NO_AUTOMOUNT (e.g. lstat),
        // because the daemon must either instantiate them or FAIL(ENOENT).
        match sbi.wait_for_daemon(&name, AUTOFS_PTYPE_MISSING_INDIRECT, inode.ino) {
            Ok(()) => {
                dir_set_pending(&inode, false);
                Ok(())
            }
            Err(e) => {
                cleanup_pending();
                Err(e)
            }
        }
    } else {
        // Direct / offset mount triggers on the root dentry (DCACHE_MANAGE_TRANSIT).
        if !is_root {
            return Err(KernelError::IsDirectory);
        }
        if no_xdev {
            return Err(KernelError::CrossDevice);
        }
        if sbi.is_oz_mode() || !allow_automount {
            return Err(KernelError::IsDirectory);
        }
        let inode = path.dentry.get_inode();
        let ino = inode.as_ref().map_or(1, |i| i.ino);
        if let Some(ref ri) = inode {
            let cred = current_cred();
            dir_set_requester(ri, cred.uid, cred.gid);
        }
        sbi.wait_for_daemon(b"", AUTOFS_PTYPE_MISSING_DIRECT, ino)?;
        Ok(())
    }
}

struct AutofsSuperOps;

impl SuperOps for AutofsSuperOps {
    fn alloc_inode(
        &self,
        _sb: &Arc<SuperBlock>,
        _mode: InodeMode,
        _i_op: &'static dyn InodeOps,
    ) -> Result<InodeRef, KernelError> {
        Err(KernelError::OperationNotSupported)
    }

    fn statfs(&self, _sb: &SuperBlock) -> Result<StatFs, KernelError> {
        Ok(StatFs {
            f_type: AUTOFS_SUPER_MAGIC,
            f_bsize: 4096,
            f_namelen: 255,
            ..StatFs::default()
        })
    }

    fn show_options(&self, sb: &SuperBlock, out: &mut Vec<u8>) {
        let Some(sbi) = sb_info(sb) else {
            return;
        };
        let st = sbi.state.lock();
        let kind = match st.autofs_type {
            AUTOFS_TYPE_DIRECT => "direct",
            AUTOFS_TYPE_OFFSET => "offset",
            _ => "indirect",
        };
        let mut s = String::new();
        let oz_pgrp = sbi.oz_pgrp.load(Ordering::Relaxed);
        let _ = write!(
            s,
            ",fd={},pgrp={},timeout={},minproto={},maxproto={},{}",
            st.pipefd, oz_pgrp, st.timeout_secs, st.min_proto, st.max_proto, kind
        );
        out.extend_from_slice(s.as_bytes());
    }
}

static AUTOFS_INODE_OPS: AutofsInodeOps = AutofsInodeOps;
static AUTOFS_FILE_OPS: AutofsFileOps = AutofsFileOps;
static AUTOFS_SUPER_OPS: AutofsSuperOps = AutofsSuperOps;

static AUTOFS_DOPS: DentryOps = DentryOps {
    d_manage: Some(autofs_d_manage),
    ..DentryOps::NONE
};

// ============================================================================
// Mount Option Parsing & Superblock Lifecycle
// ============================================================================

struct AutofsOpts {
    pipefd: Option<i32>,
    pgrp: u32,
    min_proto: u32,
    max_proto: u32,
    autofs_type: u32,
    uid: u32,
    gid: u32,
}

fn parse_u32_ascii(b: &[u8]) -> Option<u32> {
    core::str::from_utf8(b).ok()?.parse::<u32>().ok()
}

fn parse_i32_ascii(b: &[u8]) -> Option<i32> {
    core::str::from_utf8(b).ok()?.parse::<i32>().ok()
}

fn parse_autofs_opts(data: &[u8]) -> Result<AutofsOpts, KernelError> {
    let cred = current_cred();
    let mut opts = AutofsOpts {
        pipefd: None,
        pgrp: current_pgid_vnr(),
        min_proto: AUTOFS_MIN_PROTO_VERSION,
        max_proto: AUTOFS_MAX_PROTO_VERSION,
        autofs_type: AUTOFS_TYPE_INDIRECT,
        uid: cred.uid,
        gid: cred.gid,
    };

    for kv in data.split(|&b| b == b',').filter(|s| !s.is_empty()) {
        let (k, v) = match kv.iter().position(|&b| b == b'=') {
            Some(i) => (&kv[..i], Some(&kv[i + 1..])),
            None => (kv, None),
        };
        match k {
            b"fd" => {
                let fd = v
                    .and_then(parse_i32_ascii)
                    .ok_or(KernelError::InvalidArgument)?;
                if fd < 0 {
                    return Err(KernelError::InvalidArgument);
                }
                opts.pipefd = Some(fd);
            }
            b"pgrp" => {
                opts.pgrp = v
                    .and_then(parse_u32_ascii)
                    .ok_or(KernelError::InvalidArgument)?;
            }
            b"minproto" => {
                opts.min_proto = v
                    .and_then(parse_u32_ascii)
                    .ok_or(KernelError::InvalidArgument)?;
            }
            b"maxproto" => {
                opts.max_proto = v
                    .and_then(parse_u32_ascii)
                    .ok_or(KernelError::InvalidArgument)?;
            }
            b"uid" => {
                opts.uid = v
                    .and_then(parse_u32_ascii)
                    .ok_or(KernelError::InvalidArgument)?;
            }
            b"gid" => {
                opts.gid = v
                    .and_then(parse_u32_ascii)
                    .ok_or(KernelError::InvalidArgument)?;
            }
            b"direct" if v.is_none() => opts.autofs_type = AUTOFS_TYPE_DIRECT,
            b"indirect" if v.is_none() => opts.autofs_type = AUTOFS_TYPE_INDIRECT,
            b"offset" if v.is_none() => opts.autofs_type = AUTOFS_TYPE_OFFSET,
            b"strictexpire" | b"ignore" if v.is_none() => {}
            _ => return Err(KernelError::InvalidArgument),
        }
    }

    if opts.min_proto > AUTOFS_MAX_PROTO_VERSION || opts.max_proto < AUTOFS_MIN_PROTO_VERSION {
        return Err(KernelError::InvalidArgument);
    }
    if opts.min_proto > opts.max_proto {
        return Err(KernelError::InvalidArgument);
    }
    Ok(opts)
}

fn fill_super(
    sb: &Arc<SuperBlock>,
    data: &[u8],
    fd_file: Option<(i32, &crate::fs::FileRef)>,
) -> Result<(), KernelError> {
    sb.set_d_op(&AUTOFS_DOPS);
    let opts = parse_autofs_opts(data)?;
    let pipefd = opts.pipefd.ok_or(KernelError::InvalidArgument)?;
    let pipe_file = match fd_file {
        Some((n, f)) if n == pipefd => f.clone(),
        _ => fget(pipefd)?,
    };

    let (maj, min) = sb.dev_major_minor();
    let dev_user = DevId::new(maj as u16, min as u16).to_user() as u32;
    let version = opts.max_proto.min(AUTOFS_PROTO_VERSION);

    let sbi = try_arc(AutofsSbInfo {
        state: Mutex::new(AutofsState {
            pipefd,
            version,
            sub_version: AUTOFS_PROTO_SUBVERSION,
            min_proto: opts.min_proto,
            max_proto: opts.max_proto,
            autofs_type: opts.autofs_type,
            timeout_secs: 300,
            next_token: 1,
            waiters: Vec::new(),
        }),
        pipe: Mutex::new(Some(pipe_file)),
        oz_pgrp: AtomicU32::new(opts.pgrp),
        catatonic: AtomicBool::new(false),
        wq: WaitQueue::new(),
        next_ino: AtomicU64::new(2),
        dev_user,
    })?;

    let now: Timespec = crate::time::TIMEKEEPER.current_time();
    let root_inode = Inode::alloc(Inode::new(
        1,
        InodeMode::directory(0o755),
        opts.uid,
        opts.gid,
        0,
        now,
        Some(sb),
        &AUTOFS_INODE_OPS,
    ))?;
    root_inode.set_private(try_arc(new_dir_data(false))?);
    root_inode.inc_nlink();
    let root = DentryRef::new(Dentry::new_root(root_inode, Arc::downgrade(sb)))?;
    if opts.autofs_type == AUTOFS_TYPE_DIRECT || opts.autofs_type == AUTOFS_TYPE_OFFSET {
        root.set_managed(true, true);
    }
    sb.set_root(root);
    sb.set_fs_info(FsInfo::new(sbi)?);
    Ok(())
}

fn autofs_mount(fc: &FsContext<'_>) -> Result<SbLocked, KernelError> {
    get_tree_nodev(fc, &AUTOFS_SUPER_OPS, |sb| {
        fill_super(sb, fc.data, fc.fd_file)
    })
}

fn autofs_kill_sb(sb: &SuperBlock, g: SbUmount<'_>) {
    if let Some(sbi) = sb_info(sb) {
        sbi.set_catatonic();
    }
    kill_anon_super(sb, g);
    sb.kill_fs_info();
}

pub static AUTOFS_TYPE: FileSystemType = FileSystemType {
    name: "autofs",
    fs_flags: fs_flags::FS_PSEUDO,
    mount: autofs_mount,
    kill_sb: autofs_kill_sb,
    file_ops: &AUTOFS_FILE_OPS,
    owner: None,
    next: FsNext::new(None),
    fs_supers: FsSupers::new(WeakList::new()),
};

// ============================================================================
// `/dev/autofs` Misc Character Device (`AUTOFS_DEV_IOCTL_*`)
// ============================================================================

struct AutofsDevCharDevice;

impl CharDevice for AutofsDevCharDevice {
    fn name(&self) -> &str {
        "autofs"
    }

    fn read(&self, _file: &File, _to: &mut IovDest<'_>) -> Result<usize, KernelError> {
        Err(KernelError::InvalidArgument)
    }

    fn write(&self, _file: &File, _from: &mut IovSource<'_>) -> Result<usize, KernelError> {
        Err(KernelError::InvalidArgument)
    }

    fn ioctl(&self, _file: &File, cmd: u32, arg: u64) -> Result<i64, KernelError> {
        autofs_dev_ioctl(cmd, arg)
    }
}

fn autofs_dev_ioctl(cmd: u32, arg: u64) -> Result<i64, KernelError> {
    if !capable(CAP_SYS_ADMIN) {
        return Err(KernelError::NotPermitted);
    }

    let mut hdr: AutofsDevIoctlHdr = get_user(arg).map_err(|_| KernelError::BadAddress)?;
    if hdr.ver_major != AUTOFS_DEV_IOCTL_VERSION_MAJOR {
        return Err(KernelError::InvalidArgument);
    }
    let total_size = hdr.size as usize;
    if !(AUTOFS_DEV_IOCTL_HDR_SIZE..=MAX_DEV_IOCTL_SIZE).contains(&total_size) {
        return Err(KernelError::InvalidArgument);
    }

    let path_len = total_size - AUTOFS_DEV_IOCTL_HDR_SIZE;
    let mut path_bytes = Vec::new();
    if path_len > 0 {
        path_bytes
            .try_reserve_exact(path_len)
            .map_err(|_| KernelError::OutOfMemory)?;
        path_bytes.resize(path_len, 0);
        let path_addr = arg
            .checked_add(AUTOFS_DEV_IOCTL_HDR_SIZE as u64)
            .ok_or(KernelError::BadAddress)?;
        copy_from_user(&mut path_bytes, path_addr, path_len)
            .map_err(|_| KernelError::BadAddress)?;
        if let Some(nul) = path_bytes.iter().position(|&b| b == 0) {
            path_bytes.truncate(nul);
        }
    }

    let mut opened_fd: Option<i32> = None;
    let ret: i64 = match cmd {
        AUTOFS_DEV_IOCTL_VERSION => {
            hdr.ver_major = AUTOFS_DEV_IOCTL_VERSION_MAJOR;
            hdr.ver_minor = AUTOFS_DEV_IOCTL_VERSION_MINOR;
            0
        }
        AUTOFS_DEV_IOCTL_PROTOVER => {
            let f = fget(hdr.ioctlfd)?;
            let sbi = sbi_of_file(&f)?;
            hdr.arg0 = sbi.state.lock().version;
            0
        }
        AUTOFS_DEV_IOCTL_PROTOSUBVER => {
            let f = fget(hdr.ioctlfd)?;
            let sbi = sbi_of_file(&f)?;
            hdr.arg0 = sbi.state.lock().sub_version;
            0
        }
        AUTOFS_DEV_IOCTL_OPENMOUNT => {
            let devid = hdr.arg0;
            let p = open_autofs_mount(devid, &path_bytes)?;
            let (mnt, dentry) = p.into_parts();
            let fl = fflags::O_RDONLY | fflags::O_DIRECTORY | fflags::O_CLOEXEC;
            let file = File::try_alloc(dentry, Some(mnt), fl, &AUTOFS_FILE_OPS)?;
            let fd = fd_install(file, fflags::O_CLOEXEC)?;
            hdr.ioctlfd = fd;
            opened_fd = Some(fd);
            0
        }
        AUTOFS_DEV_IOCTL_CLOSEMOUNT => {
            sys_close(hdr.ioctlfd)?;
            0
        }
        AUTOFS_DEV_IOCTL_READY => {
            let f = fget(hdr.ioctlfd)?;
            let sbi = sbi_of_file(&f)?;
            sbi.complete_waiter(hdr.arg0, 0)?;
            0
        }
        AUTOFS_DEV_IOCTL_FAIL => {
            let f = fget(hdr.ioctlfd)?;
            let sbi = sbi_of_file(&f)?;
            let status = if hdr.arg1 == 0 {
                -KernelError::NotFound.errno()
            } else {
                hdr.arg1 as i32
            };
            sbi.complete_waiter(hdr.arg0, status)?;
            0
        }
        AUTOFS_DEV_IOCTL_SETPIPEFD => {
            let f = fget(hdr.ioctlfd)?;
            let sbi = sbi_of_file(&f)?;
            let new_pipefd = hdr.arg0 as i32;
            let new_pipe = fget(new_pipefd)?;
            // Serialize with `set_catatonic()` under `state -> pipe` and
            // drop any replaced `FileRef` outside the locks.
            let old_pipe = {
                let mut st = sbi.state.lock();
                st.pipefd = new_pipefd;
                let old = sbi.pipe.lock().replace(new_pipe);
                sbi.oz_pgrp.store(current_pgid_vnr(), Ordering::Release);
                sbi.catatonic.store(false, Ordering::Release);
                old
            };
            drop(old_pipe);
            0
        }
        AUTOFS_DEV_IOCTL_CATATONIC => {
            let f = fget(hdr.ioctlfd)?;
            let sbi = sbi_of_file(&f)?;
            sbi.set_catatonic();
            0
        }
        AUTOFS_DEV_IOCTL_TIMEOUT => {
            let f = fget(hdr.ioctlfd)?;
            let sbi = sbi_of_file(&f)?;
            let new_t = u64::from(hdr.arg0) | (u64::from(hdr.arg1) << 32);
            let old_t = {
                let mut st = sbi.state.lock();
                let old = st.timeout_secs;
                st.timeout_secs = new_t;
                old
            };
            hdr.arg0 = old_t as u32;
            hdr.arg1 = (old_t >> 32) as u32;
            0
        }
        AUTOFS_DEV_IOCTL_REQUESTER => {
            let f = fget(hdr.ioctlfd)?;
            let _sbi = sbi_of_file(&f)?;
            hdr.arg0 = u32::MAX;
            hdr.arg1 = u32::MAX;
            let (uid, gid) = lookup_requester_for_path(&f, &path_bytes)?;
            hdr.arg0 = uid;
            hdr.arg1 = gid;
            0
        }
        AUTOFS_DEV_IOCTL_EXPIRE => {
            let f = fget(hdr.ioctlfd)?;
            let sbi = sbi_of_file(&f)?;
            autofs_do_expire(&f, &sbi, hdr.arg0)?;
            0
        }
        AUTOFS_DEV_IOCTL_ASKUMOUNT => {
            let f = fget(hdr.ioctlfd)?;
            let _sbi = sbi_of_file(&f)?;
            let may_umount = f.mnt().map_or(1, |m| u32::from(!m.has_any_children()));
            hdr.arg0 = may_umount;
            0
        }
        AUTOFS_DEV_IOCTL_ISMOUNTPOINT => {
            let req_type = hdr.arg0;
            if let Some((devid, magic)) = is_mountpoint_at(&path_bytes, req_type)? {
                hdr.arg0 = devid;
                hdr.arg1 = magic;
                1
            } else {
                hdr.arg0 = 0;
                hdr.arg1 = 0;
                0
            }
        }
        _ => return Err(KernelError::NotTty),
    };

    // Write back updated 24-byte header (trailing path bytes remain unchanged).
    if copy_to_user(arg, hdr.as_bytes()).is_err() {
        if let Some(fd) = opened_fd {
            let _ = sys_close(fd);
        }
        return Err(KernelError::BadAddress);
    }
    Ok(ret)
}

/// Resolve `req_path` within the autofs mount opened on `file` and return the
/// per-dentry requester `(uid, gid)` recorded when that entry triggered a mount
/// (Linux `autofs_dev_ioctl_requester`).
fn lookup_requester_for_path(file: &File, req_path: &[u8]) -> Result<(u32, u32), KernelError> {
    if req_path.is_empty() {
        return Err(KernelError::InvalidArgument);
    }
    let mnt = file.mnt().ok_or(KernelError::InvalidArgument)?;
    let fs = current_fs().ok_or(KernelError::NotFound)?;
    let root = fs.get_root();
    let (mnt_path, reached) = d_path(&Path::new(mnt.clone(), mnt.root.clone()), &root);
    if !reached {
        return Err(KernelError::NotFound);
    }
    fn trim(b: &[u8]) -> &[u8] {
        let end = b.iter().rposition(|&c| c != b'/').map_or(0, |i| i + 1);
        if end == 0 && !b.is_empty() {
            b"/"
        } else {
            &b[..end]
        }
    }
    let target_path = trim(req_path);
    let base_path = trim(&mnt_path);

    let mut cur = mnt.root.get_inode().ok_or(KernelError::NotFound)?;
    if target_path != base_path {
        let rel = if base_path == b"/" {
            target_path
                .strip_prefix(b"/")
                .ok_or(KernelError::NotFound)?
        } else {
            target_path
                .strip_prefix(base_path)
                .and_then(|rest| rest.strip_prefix(b"/"))
                .ok_or(KernelError::NotFound)?
        };
        for comp in rel.split(|&b| b == b'/').filter(|c| !c.is_empty()) {
            let next = with_dir_children(&cur, |c| c.lock().get(comp).cloned())?;
            cur = next.ok_or(KernelError::NotFound)?;
        }
    }
    dir_get_requester(&cur).ok_or(KernelError::NotFound)
}

/// Register `/dev/autofs` (major 10, minor 235) under `MISC_CLASS`.
pub fn init_autofs_dev() {
    let _ = register_misc_device("autofs", AUTOFS_MINOR, arc_nofail(AutofsDevCharDevice));
}
