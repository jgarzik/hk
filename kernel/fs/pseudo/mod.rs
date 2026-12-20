//! Pseudo filesystems (Linux init_pseudo + kern_mount): bdev, pipefs,
//! sockfs, anon_inodefs and nsfs
//!
//! Each is one internal superblock and mount, in no mount namespace
//! (mount(2) cannot name them, Linux SB_NOUSER), made at boot in Linux's
//! order (bdev and nsfs in start_kernel, sockfs a core initcall, pipefs
//! and anon_inodefs fs initcalls). The bdev filesystem holds the block
//! devices' inodes (Linux blockdev_superblock: `block::blkdev`). A pipe, socket, anonymous-inode or
//! namespace file's path is that mount and a dentry outside any tree
//! (Linux d_alloc_pseudo), so a /proc/<pid>/fd link jumps to it and an
//! open of it goes by its inode's rules: a pipe joins the pipe (Linux
//! fifo_open on i_pipe), a socket or anonymous inode is ENXIO (Linux
//! sock_no_open, no_open_fops). /proc shows each by its fs's name for it
//! ([`dname`], Linux d_dname).

pub mod nsfs;

use alloc::sync::Arc;
use alloc::vec::Vec;

use super::KernelError;
use super::dentry::{Dentry, DentryOps};
use super::file::{File, FileOps};
use super::inode::{Inode, InodeMode, InodeRef, NULL_INODE_OPS};
use super::mount::{MNT_NODEV, MNT_NOEXEC, Mount, MountRef};
use super::path_ref::Path;
use super::superblock::{FileSystemType, StatFs, SuperBlock, SuperOps, fs_flags};

/// statfs f_type of each (Linux include/uapi/linux/magic.h)
const PIPEFS_MAGIC: u64 = 0x5049_5045;
const SOCKFS_MAGIC: u64 = 0x534F_434B;
const ANON_INODE_FS_MAGIC: u64 = 0x0904_1934;
const NSFS_MAGIC: u64 = 0x6e73_6673;
const BDEVFS_MAGIC: u64 = 0x6264_6576;

/// One pseudo filesystem: its type, statfs magic and kernel mount
pub struct Pseudo {
    ty: FileSystemType,
    ops: PseudoSuperOps,
    d_op: Option<&'static DentryOps>,
    mnt: spin::Once<MountRef>,
}

/// A pseudo filesystem's ->show_path (Linux super_operations.show_path)
type ShowPath = fn(&super::Dentry) -> Option<alloc::vec::Vec<u8>>;

struct PseudoSuperOps {
    magic: u64,
    /// Its ->show_path, if any
    show_path: Option<ShowPath>,
}

impl SuperOps for PseudoSuperOps {
    fn alloc_inode(
        &self,
        _sb: &Arc<SuperBlock>,
        _mode: InodeMode,
        _i_op: &'static dyn super::inode::InodeOps,
    ) -> Result<InodeRef, KernelError> {
        Err(KernelError::NotPermitted)
    }

    fn show_path(&self, root: &super::Dentry) -> Option<alloc::vec::Vec<u8>> {
        self.show_path.and_then(|f| f(root))
    }

    /// Linux simple_statfs
    fn statfs(&self, _sb: &SuperBlock) -> Result<StatFs, KernelError> {
        Ok({
            StatFs {
                f_type: self.magic,
                f_bsize: 4096,
                f_namelen: 255,
                ..StatFs::default()
            }
        })
    }
}

/// The file operations an open of a pseudo inode without its own gets
/// (Linux no_open_fops): ENXIO
struct NoOpen;

impl FileOps for NoOpen {
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }

    fn open(&self, _file: &File) -> Result<(), KernelError> {
        Err(KernelError::NoDeviceOrAddress)
    }
}

static NO_OPEN: NoOpen = NoOpen;

const fn pseudo(name: &'static str, magic: u64, file_ops: &'static dyn FileOps) -> Pseudo {
    with_d_op(name, magic, file_ops, None, None)
}

/// One with dentry operations of its own (Linux init_pseudo's dops)
const fn with_d_op(
    name: &'static str,
    magic: u64,
    file_ops: &'static dyn FileOps,
    d_op: Option<&'static DentryOps>,
    show_path: Option<ShowPath>,
) -> Pseudo {
    Pseudo {
        ty: FileSystemType {
            name,
            fs_flags: fs_flags::FS_PSEUDO,
            mount: pseudo_mount,
            kill_sb: crate::fs::superblock::kill_anon_super,
            file_ops,
            owner: None,
            next: crate::fs::superblock::FsNext::new(None),
            fs_supers: crate::fs::superblock::FsSupers::new(crate::util::list::WeakList::new()),
        },
        ops: PseudoSuperOps { magic, show_path },
        d_op,
        mnt: spin::Once::new(),
    }
}

pub static PIPEFS: Pseudo = pseudo("pipefs", PIPEFS_MAGIC, &NO_OPEN);
pub static SOCKFS: Pseudo = pseudo("sockfs", SOCKFS_MAGIC, &NO_OPEN);
pub static ANON_INODEFS: Pseudo = pseudo("anon_inodefs", ANON_INODE_FS_MAGIC, &NO_OPEN);
pub static NSFS: Pseudo = with_d_op(
    "nsfs",
    NSFS_MAGIC,
    &nsfs::NS_FILE_OPS,
    Some(&nsfs::NS_DENTRY_OPS),
    Some(nsfs::nsfs_show_path),
);
pub static BDEV: Pseudo = pseudo("bdev", BDEVFS_MAGIC, &NO_OPEN);

const ALL: [&Pseudo; 5] = [&PIPEFS, &SOCKFS, &ANON_INODEFS, &NSFS, &BDEV];

/// The pseudo filesystem of type `ty`
fn of_type(ty: &FileSystemType) -> Option<&'static Pseudo> {
    ALL.into_iter().find(|p| core::ptr::eq(&raw const p.ty, ty))
}

/// A superblock with its root, a directory only the kernel uses (Linux
/// init_pseudo: S_IFDIR | 0600, inode 1)
fn pseudo_mount(
    fc: &crate::fs::superblock::FsContext<'_>,
) -> Result<crate::fs::superblock::SbLocked, KernelError> {
    let p = of_type(fc.fs_type).ok_or(KernelError::InvalidArgument)?;
    crate::fs::superblock::get_tree_nodev(fc, &p.ops, pseudo_fill)
}

/// A pseudo superblock's root (Linux pseudo_fs_fill_super), with its
/// dentry operations if it has any (Linux init_pseudo's dops)
fn pseudo_fill(sb: &Arc<SuperBlock>) -> Result<(), KernelError> {
    if let Some(op) = of_type(sb.fs_type).and_then(|p| p.d_op) {
        sb.set_d_op(op);
    }
    let root = Inode::alloc(Inode::new(
        1,
        InodeMode::directory(0o600),
        0,
        0,
        0,
        crate::time::TIMEKEEPER.current_time(),
        Some(sb),
        &NULL_INODE_OPS,
    ))?;
    sb.set_root(crate::fs::DentryRef::new(Dentry::new_root(
        root,
        Arc::downgrade(sb),
    ))?);
    Ok(())
}

impl Pseudo {
    /// Mount it for the kernel (Linux kern_mount: SB_I_NOEXEC and
    /// SB_I_NODEV as mount flags)
    pub fn init(&'static self) -> Result<(), KernelError> {
        let fc = crate::fs::superblock::FsContext::new(&self.ty, b"");
        let sb = crate::fs::superblock::vfs_get_tree(&fc)?.unlock();
        let root = sb.get_root().ok_or(KernelError::Io)?;
        let name = self.ty.name.as_bytes().into();
        let m = Mount::alloc(sb, root, MNT_NOEXEC | MNT_NODEV, name)?;
        // A kernel mount (Linux kern_mount)
        m.set_internal();
        self.mnt.call_once(|| m);
        Ok(())
    }

    /// Its mount (ENODEV before boot made it)
    pub fn mnt(&self) -> Result<MountRef, KernelError> {
        self.mnt.get().cloned().ok_or(KernelError::NoDevice)
    }

    /// Its type
    pub fn fs_type(&self) -> &FileSystemType {
        &self.ty
    }

    /// Its superblock, for the inodes made on it
    pub fn sb(&self) -> Result<Arc<SuperBlock>, KernelError> {
        Ok(Arc::clone(&self.mnt()?.sb))
    }

    /// `inode` is one of its inodes
    pub fn owns(&self, inode: &Inode) -> bool {
        inode
            .superblock()
            .is_some_and(|sb| core::ptr::eq(sb.fs_type, &raw const self.ty))
    }

    /// A dentry `name` for `inode` outside any tree (Linux
    /// d_alloc_pseudo) and its path
    pub fn path(&self, name: &str, inode: InodeRef) -> Result<Path, KernelError> {
        let mnt = self.mnt()?;
        let d = Dentry::new_pseudo(name.as_bytes(), inode, &mnt.sb)?;
        Ok(Path::new(mnt, crate::fs::DentryRef::new(d)?))
    }
}

/// What /proc/<pid>/fd shows for a file on a pseudo filesystem (Linux
/// d_dname: pipefs_dname, sockfs_dname, anon_inodefs_dname, nsfs's
/// ns_dname); None for any other
pub fn dname(dentry: &Dentry) -> Option<Vec<u8>> {
    let sb = dentry.superblock()?;
    let p = of_type(sb.fs_type)?;
    let ino = dentry.get_inode().map_or(0, |i| i.ino);
    Some(match p.ty.name {
        "pipefs" => alloc::format!("pipe:[{ino}]").into_bytes(),
        "sockfs" => alloc::format!("socket:[{ino}]").into_bytes(),
        "anon_inodefs" => [b"anon_inode:".as_slice(), &dentry.name()].concat(),
        _ => dentry.name().to_vec(),
    })
}
