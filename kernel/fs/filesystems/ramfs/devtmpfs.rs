//! devtmpfs-lite: device nodes created by the kernel as devices register
//!
//! Linux reference: drivers/base/devtmpfs.c.
//!
//! One internal tmpfs superblock (mode=0755, tmpfs's default limits;
//! Linux internal_fs_type with CONFIG_TMPFS) holds a node for every
//! device passed to [`device_add`]; each mount of "devtmpfs" shows that
//! same superblock (Linux devtmpfs_get_tree): its options are tmpfs's,
//! parsed (EINVAL) and dropped (Linux 6.15+; before, reconfigure_single
//! applied them). A remount reconfigures the superblock (tmpfs's
//! reconfigure). [`init`] runs in driver_init, before any device
//! registers.
//!
//! ## Locking
//!
//! Nodes are made and removed under the devtmpfs root's `i_rwsem`, like any directory
//! operation. Linux hands node updates to the devtmpfsd thread; here they
//! run in the caller (device probe, partition rescan under the disk's
//! `open_mutex`): no path holding a directory `i_rwsem` ever takes
//! `open_mutex` (a block device is opened after the walk), so the order
//! `open_mutex -> i_rwsem` cannot invert (doc/LOCKING.md 3.10).

use spin::Once;

use crate::fs::chardev::DevId;

use crate::fs::KernelError;
use crate::fs::dentry::DentryRef;
use crate::fs::superblock::FileSystemType;

/// The kernel's mount of the internal superblock (Linux devtmpfs.c
/// mnt)
static DEVTMPFS: Once<crate::fs::mount::MountRef> = Once::new();

fn root() -> Option<DentryRef> {
    Some(DEVTMPFS.get()?.root.clone())
}

/// The internal type (Linux internal_fs_type: tmpfs's mount under the
/// name devtmpfs, not registered)
static INTERNAL_TYPE: FileSystemType = FileSystemType {
    name: "devtmpfs",
    fs_flags: 0,
    mount: crate::fs::filesystems::ramfs::tmpfs::tmpfs_mount,
    kill_sb: crate::fs::superblock::kill_anon_super,
    file_ops: &super::TMPFS_FILE_OPS,
    owner: None,
    next: crate::fs::superblock::FsNext::new(None),
    fs_supers: crate::fs::superblock::FsSupers::new(crate::util::list::WeakList::new()),
};

/// A mount: the one internal superblock, another active reference with
/// s_umount held (Linux devtmpfs_get_tree); the options are parsed (a
/// bad one fails the mount) but change nothing on the shared
/// superblock, as Linux 6.15+
fn mount(
    fc: &crate::fs::superblock::FsContext<'_>,
) -> Result<crate::fs::superblock::SbLocked, KernelError> {
    crate::fs::filesystems::ramfs::tmpfs::check_opts(fc.data)?;
    let m = DEVTMPFS.get().ok_or(KernelError::NoDevice)?;
    Ok((*m.sb).clone().lock())
}

/// The devtmpfs filesystem type
pub static DEVTMPFS_TYPE: FileSystemType = FileSystemType {
    name: "devtmpfs",
    fs_flags: 0,
    mount,
    kill_sb: crate::fs::superblock::kill_anon_super,
    file_ops: &super::TMPFS_FILE_OPS,
    owner: None,
    next: crate::fs::superblock::FsNext::new(None),
    fs_supers: crate::fs::superblock::FsSupers::new(crate::util::list::WeakList::new()),
};

/// Create the node `name` for a device (Linux device_add ->
/// devtmpfs_create_node; nothing before devtmpfs is initialized)
/// Walk or create intermediate directories for a slash-separated `name`
/// (e.g. `bus/usb/001/001`, Linux `devtmpfs.c::create_path`), returning
/// `(parent_dentry, leaf_name)`.
fn ensure_parent_dir<'a>(
    root: &DentryRef,
    name: &'a str,
) -> Result<(DentryRef, &'a [u8]), KernelError> {
    let mut cur = root.clone();
    let mut parts = name.split('/').filter(|p| !p.is_empty()).peekable();
    while let Some(seg) = parts.next() {
        if parts.peek().is_none() {
            return Ok((cur, seg.as_bytes()));
        }
        let dir_inode = cur.get_inode().ok_or(KernelError::NoDevice)?;
        let _lock = dir_inode.lock();
        let none = crate::fs::dentry::LookupBits::empty();
        cur = match crate::fs::lookup_one(&cur, seg.as_bytes(), none) {
            Ok(d) => d,
            Err(_) => super::ramfs_create_dir(&cur, seg.as_bytes())?,
        };
    }
    Err(KernelError::InvalidArgument)
}

/// Add a device node under devtmpfs, creating intermediate directories as
/// needed (Linux `device_add` -> `devtmpfs_create_node`).
pub fn device_add(name: &str, dev: DevId, blk: bool, mode: u16) {
    let Some(root) = root() else { return };
    for _ in 0..4 {
        let Ok((parent, leaf)) = ensure_parent_dir(&root, name) else {
            return;
        };
        let Some(dir) = parent.get_inode() else {
            return;
        };
        let lock = dir.lock();
        if dir.is_dead() {
            drop(lock);
            continue;
        }
        let r = if blk {
            super::ramfs_create_blkdev(&parent, leaf, dev, mode)
        } else {
            super::ramfs_create_chrdev(&parent, leaf, dev, mode)
        };
        drop(lock);
        if let Err(e) = r {
            crate::printkln!("devtmpfs: {}: {:?}", name, e);
        }
        return;
    }
}

/// Remove the node `name` and prune emptied intermediate directories back
/// toward the devtmpfs root (Linux `device_del` -> `devtmpfs_delete_node`).
pub fn device_del(name: &str) {
    let Some(r) = root() else { return };
    let none = crate::fs::dentry::LookupBits::empty();
    let mut chain: alloc::vec::Vec<(DentryRef, &[u8])> = alloc::vec::Vec::new();
    let mut cur = r;
    let mut parts = name.split('/').filter(|p| !p.is_empty()).peekable();
    let mut leaf: Option<&[u8]> = None;
    while let Some(seg) = parts.next() {
        if parts.peek().is_none() {
            leaf = Some(seg.as_bytes());
            break;
        }
        let Some(dir) = cur.get_inode() else { return };
        let _lock = dir.lock();
        let Ok(next) = crate::fs::lookup_one(&cur, seg.as_bytes(), none) else {
            return;
        };
        drop(_lock);
        chain.push((cur, seg.as_bytes()));
        cur = next;
    }
    let Some(leaf) = leaf else { return };
    if let Some(dir) = cur.get_inode() {
        let _lock = dir.lock();
        if let Ok(d) = crate::fs::lookup_one(&cur, leaf, none)
            && dir.i_op().unlink(&dir, leaf, &d).is_ok()
        {
            cur.remove_child(leaf);
        }
    }
    // Prune empty intermediate directories (e.g. /dev/bus/usb/001), taking the
    // child inode lock under the parent lock and respecting mountpoints / S_DEAD
    // (Linux `vfs_rmdir`).
    for (parent, seg) in chain.into_iter().rev() {
        let Some(pdir) = parent.get_inode() else {
            break;
        };
        let _plock = pdir.lock();
        let Ok(child) = crate::fs::lookup_one(&parent, seg, none) else {
            break;
        };
        let Some(cdir) = child.get_inode() else {
            break;
        };
        let _clock = cdir.lock();
        if crate::fs::mount::is_local_mountpoint(&child) {
            break;
        }
        if pdir.i_op().rmdir(&pdir, seg, &child).is_ok() {
            crate::fs::dentry::d_drop_tree(&child);
            cdir.set_dead();
            child.dont_mount();
            crate::fs::mount::detach_mounts(&child);
            parent.remove_child(seg);
        } else {
            break;
        }
    }
}

/// Mount the internal superblock (Linux devtmpfs_init, in driver_init:
/// vfs_kern_mount of the internal type)
pub fn init() {
    let fc = crate::fs::superblock::FsContext::new(&INTERNAL_TYPE, b"mode=0755");
    let m = crate::fs::superblock::vfs_get_tree(&fc).and_then(|sb| {
        let sb = sb.unlock();
        let root = sb.get_root().ok_or(KernelError::Io)?;
        crate::fs::mount::Mount::alloc(sb, root, 0, b"devtmpfs".as_slice().into())
    });
    match m {
        Ok(m) => {
            // A kernel mount (Linux vfs_kern_mount)
            m.set_internal();
            DEVTMPFS.call_once(|| m);
        }
        Err(e) => {
            crate::printkln!("devtmpfs: {:?}", e);
            return;
        }
    }
    crate::fs::superblock::register_filesystem(&DEVTMPFS_TYPE).expect("devtmpfs type");
}
