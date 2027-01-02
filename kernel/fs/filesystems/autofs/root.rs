//! Autofs directory/inode/file/dentry operations and mount-fd `AUTOFS_IOC_*`
//! ioctls (Linux `fs/autofs/root.c`).

use crate::util::kmem::TryReserveExt;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use crate::fs::dac::{MAY_WRITE, generic_permission};
use crate::fs::dentry::{Dentry, DentryOps, DentryRef};
use crate::fs::file::{DirContext, DirEntry, File, FileOps};
use crate::fs::inode::{FileType, Found, Inode, InodeMode, InodeOps, InodeRef};
use crate::fs::mount::follow_mount;
use crate::fs::path_ref::Path;
use crate::fs::superblock::SuperBlock;
use crate::task::Cred;
use crate::task::current::with_current_cred;
use crate::task::{CAP_SYS_ADMIN, capable};
use crate::uaccess::{get_user, put_user};
use crate::util::error::KernelError;

use super::expire::autofs_do_expire;
use super::waitq::{AUTOFS_PTYPE_MISSING_DIRECT, AUTOFS_PTYPE_MISSING_INDIRECT};
use super::{
    AUTOFS_TYPE_INDIRECT, AutofsInodeData, AutofsSbInfo, dir_is_pending, dir_set_pending,
    dir_set_requester, new_dir_data, sb_info, sbi_of_file, with_dir_children,
};

// Mount-fd ioctls (`AUTOFS_IOC_*`)
const AUTOFS_IOC_READY: u32 = 0x9360;
const AUTOFS_IOC_FAIL: u32 = 0x9361;
const AUTOFS_IOC_CATATONIC: u32 = 0x9362;
const AUTOFS_IOC_PROTOVER: u32 = 0x8004_9363;
const AUTOFS_IOC_SETTIMEOUT: u32 = 0xc008_9364;
const AUTOFS_IOC_EXPIRE_MULTI: u32 = 0x4004_9366;
const AUTOFS_IOC_PROTOSUBVER: u32 = 0x8004_9367;
const AUTOFS_IOC_ASKUMOUNT: u32 = 0x8004_9370;

fn is_root_inode(sb: &SuperBlock, inode: &Inode) -> bool {
    sb.get_root().and_then(|r| r.get_inode()).is_some_and(|ri| {
        core::ptr::eq(
            core::ptr::from_ref::<Inode>(&ri),
            core::ptr::from_ref(inode),
        )
    })
}

pub(super) struct AutofsInodeOps;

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
                let (fsuid, fsgid) = with_current_cred(|c| (c.fsuid.raw(), c.fsgid.raw()));
                let now = crate::fs::inode::current_time();
                let child = Inode::alloc(
                    Inode::new(
                        ino,
                        InodeMode::directory(0o755),
                        fsuid,
                        fsgid,
                        0,
                        now,
                        Some(sb),
                        &AUTOFS_INODE_OPS,
                    )
                    .with_fop(&AUTOFS_FILE_OPS),
                )?;
                child.set_data(new_dir_data(true))?;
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
    fn lookup(
        &self,
        dir: &Inode,
        name: &[u8],
        flags: crate::fs::dentry::LookupBits,
    ) -> Result<Found, KernelError> {
        let may_automount = flags.contains(crate::fs::dentry::LookupBits::AUTOMOUNT);
        Ok(Found::positive(self.lookup_impl(
            dir,
            name,
            may_automount,
        )?))
    }

    fn permission(
        &self,
        inode: crate::fs::inode::PermInode<'_>,
        cred: &Cred,
        mask: u32,
    ) -> Result<(), KernelError> {
        if mask & MAY_WRITE != 0 {
            let crate::fs::inode::PermInode::Ref(inode) = inode else {
                return Err(KernelError::NoChild);
            };
            if let Some(sb) = inode.superblock()
                && let Some(sbi) = sb_info(sb)
                && !sbi.is_oz_mode()
            {
                return Err(KernelError::PermissionDenied);
            }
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
            let (fsuid, fsgid) = with_current_cred(|c| (c.fsuid.raw(), c.fsgid.raw()));
            let now = crate::fs::inode::current_time();
            let child = Inode::alloc(
                Inode::new(
                    ino,
                    InodeMode::directory(mode.perm() & 0o777),
                    fsuid,
                    fsgid,
                    0,
                    now,
                    Some(sb),
                    &AUTOFS_INODE_OPS,
                )
                .with_fop(&AUTOFS_FILE_OPS),
            )?;
            child.set_data(new_dir_data(false))?;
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
            let (fsuid, fsgid) = with_current_cred(|c| (c.fsuid.raw(), c.fsgid.raw()));
            let now = crate::fs::inode::current_time();
            let mut t = Vec::new();
            t.ktry_reserve_exact(target.len())
                .map_err(|_| KernelError::OutOfMemory)?;
            t.extend_from_slice(target);
            let child = Inode::alloc(Inode::new(
                ino,
                InodeMode::symlink(),
                fsuid,
                fsgid,
                target.len() as u64,
                now,
                Some(sb),
                &AUTOFS_INODE_OPS,
            ))?;
            child.set_data(AutofsInodeData::Symlink(t))?;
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
        match inode.data::<AutofsInodeData>() {
            Some(AutofsInodeData::Symlink(target)) => Ok(target.clone()),
            _ => Err(KernelError::InvalidArgument),
        }
    }

    fn evict_inode(&self, inode: &Inode) {
        if let Some(AutofsInodeData::Dir { children, .. }) = inode.data::<AutofsInodeData>() {
            let old = core::mem::take(&mut *children.lock());
            drop(old);
        }
    }
}

pub(super) struct AutofsFileOps;

impl FileOps for AutofsFileOps {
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

    fn ioctl(&self, file: &File, cmd: crate::fs::IoctlCmd, arg: u64) -> Result<i64, KernelError> {
        let sbi = sbi_of_file(file)?;
        autofs_root_ioctl(file, &sbi, cmd.raw(), arg)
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
        let (uid, gid) = with_current_cred(|c| (c.uid.raw(), c.gid.raw()));
        dir_set_requester(&inode, uid, gid);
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
            let (uid, gid) = with_current_cred(|c| (c.uid.raw(), c.gid.raw()));
            dir_set_requester(ri, uid, gid);
        }
        sbi.wait_for_daemon(b"", AUTOFS_PTYPE_MISSING_DIRECT, ino)?;
        Ok(())
    }
}

pub(super) static AUTOFS_INODE_OPS: AutofsInodeOps = AutofsInodeOps;
pub(super) static AUTOFS_FILE_OPS: AutofsFileOps = AutofsFileOps;

pub(super) static AUTOFS_DOPS: DentryOps = DentryOps {
    d_manage: Some(autofs_d_manage),
    ..DentryOps::NONE
};
