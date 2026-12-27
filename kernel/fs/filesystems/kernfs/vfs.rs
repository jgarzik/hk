//! kernfs VFS glue (Linux fs/kernfs/{inode,dir,file,symlink}.c)
//!
//! Inodes are made on lookup and carry their `KNode`; a cached dentry
//! stays valid until the node is removed. Attribute files follow sysfs
//! seq_file semantics: a read that does not continue where the last one
//! ended (the first, one at offset 0, one after a seek) runs show() into
//! a per-open buffer that continuing reads slice;
//! one write() is one store() of at most `ATTR_MAX` bytes (a longer
//! one is cut to that and reported short, or E2BIG for an attribute
//! with an atomic write length), copied in before the lock. poll()
//! reports POLLERR|POLLPRI once the node was notified since the file
//! last read it. Binary attributes read and write at the file offset,
//! below their size, at most a page per call (Linux
//! kernfs_file_read_iter / kernfs_fop_write_iter).
//!
//! ## Locking
//!
//! `OpenAttr.buf` (sleeping `Mutex`, Linux kernfs_open_file.mutex) is
//! held across show()/store(), under an active reference, and across a
//! read's copy to the caller (it may fault: -> mmap_lock), with no
//! active reference held then.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};

use super::{ATTR_MAX, AttrNode, BinAttr, KNode, KernfsRoot, Kind, SyscallOps};
use crate::fs::KernelError;
use crate::fs::dentry::LookupBits;
use crate::fs::file::{DirContext, DirEntry, File, FileOps, RwFlags, generic_llseek};
use crate::fs::inode::{
    FileType, Found, Iattr, Inode, InodeAttr, InodeMode, InodeOps, InodeRef, setattr_copy,
    setattr_prepare,
};
use crate::fs::iov_iter::{IovDest, IovSource};
use crate::fs::seq_file::SeqFile;
use crate::fs::superblock::SuperBlock;
use crate::io::poll::{DEFAULT_POLLMASK, POLLERR, POLLPRI, PollTable};
use crate::mm::PAGE_SIZE;
use crate::sync::Spinlock;
use crate::util::kalloc::try_arc;
use crate::util::kmem::try_vec;

/// Inode private data: the node
pub struct KfInode(pub Arc<KNode>);

/// A kernfs superblock's identity (Linux `struct kernfs_super_info`):
/// its kernfs hierarchy root (`root`) and namespace tag (`ns`, 0 for untagged).
pub struct KfSuper {
    pub root: Arc<KernfsRoot>,
    pub ns: u64,
}

impl crate::fs::superblock::SuperBlockData for KfSuper {}

/// The namespace of `inode`'s mount
fn sb_ns(inode: &Inode) -> u64 {
    let Some(sb) = inode.superblock() else {
        return 0;
    };
    let g = crate::sync::rcu::read_lock();
    sb.fs_info_rcu::<KfSuper>(&g).map_or(0, |k| k.ns)
}

/// The syscall ops of `inode`'s kernfs hierarchy, if any.
fn sb_syscall_ops(inode: &Inode) -> Option<&'static dyn SyscallOps> {
    let sb = inode.superblock()?;
    let g = crate::sync::rcu::read_lock();
    sb.fs_info_rcu::<KfSuper>(&g)?.root.syscall_ops
}

/// Mount a kernfs hierarchy rooted at `root` for namespace tag `ns` (Linux
/// `kernfs_get_tree`): finds or creates the single shared `SuperBlock` keyed
/// on `(root, ns)` (`kernfs_test_super` / `kernfs_set_super`), and fills it
/// (`kernfs_fill_super`) if new.
pub fn kernfs_get_tree(
    fc: &crate::fs::superblock::FsContext<'_>,
    s_op: &'static dyn crate::fs::superblock::SuperOps,
    root: &Arc<KernfsRoot>,
    ns: u64,
) -> Result<crate::fs::superblock::SbLocked, KernelError> {
    let info = crate::fs::superblock::FsInfo::new(try_arc(KfSuper {
        root: root.clone(),
        ns,
    })?)?;
    let test = |sb: &SuperBlock| {
        let g = crate::sync::rcu::read_lock();
        sb.fs_info_rcu::<KfSuper>(&g)
            .is_some_and(|k| Arc::ptr_eq(&k.root, root) && k.ns == ns)
    };
    let sb = crate::fs::superblock::sget(fc, s_op, Some(&test), &|sb| {
        sb.set_fs_info(info.clone());
        crate::fs::superblock::set_anon_super(sb)
    })?;
    if !sb.has_root() {
        sb.set_d_op(&KERNFS_DOPS);
        let ri = inode(&sb, &root.kn)?;
        sb.set_root(crate::fs::DentryRef::new(
            crate::fs::dentry::Dentry::new_root(ri, Arc::downgrade(&sb)),
        )?);
        sb.set_active();
    }
    Ok(sb)
}

/// Shared kernfs `kill_sb` (Linux `kernfs_kill_sb`): `kill_anon_super`, then
/// release `s_fs_info`.
pub fn kernfs_kill_sb(sb: &SuperBlock, g: crate::fs::superblock::SbUmount<'_>) {
    crate::fs::superblock::kill_anon_super(sb, g);
    sb.kill_fs_info();
}

/// Resolve or instantiate the `DentryRef` for `kn` within `sb` (Linux
/// `kernfs_node_dentry`). Walks `kn`'s ancestors up to `sb`'s root `KNode` and
/// looks up each component down from `sb.get_root()` under the parent's shared
/// `i_rwsem` (never holding two `i_rwsem`s at once and never called under
/// `s_umount`).
pub fn kernfs_node_dentry(
    sb: &Arc<SuperBlock>,
    kn: &Arc<KNode>,
) -> Result<crate::fs::dentry::DentryRef, KernelError> {
    if kn.removed() {
        return Err(KernelError::NotFound);
    }
    let mut dentry = sb.get_root().ok_or(KernelError::InvalidArgument)?;
    let root_inode = dentry.get_inode().ok_or(KernelError::InvalidArgument)?;
    let root_kn = knode(&root_inode).ok_or(KernelError::InvalidArgument)?;
    if Arc::ptr_eq(&root_kn, kn) {
        return Ok(dentry);
    }

    let mut chain = Vec::new();
    let mut cur = kn.clone();
    loop {
        if cur.removed() {
            return Err(KernelError::NotFound);
        }
        let Some(parent) = cur.parent() else {
            return Err(KernelError::NotFound);
        };
        chain.push(cur);
        if Arc::ptr_eq(&parent, &root_kn) {
            break;
        }
        cur = parent;
    }
    chain.reverse();

    for step in chain {
        if step.removed() {
            return Err(KernelError::NotFound);
        }
        let name = step.name_arc();
        let dir = dentry.get_inode().ok_or(KernelError::NotFound)?;
        let next = {
            let _lock = dir.lock_shared();
            crate::fs::namei::lookup_one(&dentry, &name, LookupBits::empty())?
        };
        let next_kn = next
            .get_inode()
            .and_then(|i| knode(&i))
            .ok_or(KernelError::NotFound)?;
        if !Arc::ptr_eq(&next_kn, &step) {
            return Err(KernelError::NotFound);
        }
        dentry = next;
    }

    Ok(dentry)
}

/// The node behind `inode`
pub fn knode(inode: &Inode) -> Option<Arc<KNode>> {
    knode_rcu(inode).map(|k| k.0.clone())
}

/// The node behind `inode`, borrowed (Linux inode->i_private)
fn knode_rcu(inode: &Inode) -> Option<&KfInode> {
    inode.data::<KfInode>()
}

/// A new inode for `kn` on `sb` (Linux kernfs_init_inode)
pub fn inode(sb: &Arc<SuperBlock>, kn: &Arc<KNode>) -> Result<InodeRef, KernelError> {
    let (mode, size) = match &kn.kind {
        Kind::Dir(_) => (InodeMode::directory(kn.mode), 0),
        Kind::Attr(a) => {
            let sz = kn
                .get_active()
                .and_then(|_act| {
                    a.ops().map(|o| {
                        if o.max_show_len().is_some() {
                            ATTR_MAX as u64
                        } else {
                            0
                        }
                    })
                })
                .unwrap_or(0);
            (InodeMode::regular(kn.mode), sz)
        }
        Kind::Bin(b) => {
            let sz = kn
                .get_active()
                .and_then(|_act| b.ops().map(|o| o.size()))
                .unwrap_or(0);
            (InodeMode::regular(kn.mode), sz)
        }
        Kind::Link(_) => (InodeMode::symlink(), 0),
    };
    let now = crate::fs::inode::current_time();
    let mut init = Inode::new(kn.ino, mode, 0, 0, size, now, Some(sb), &KERNFS_IOPS);
    if !mode.is_symlink() {
        init = init.with_fop(&KERNFS_FOPS);
    }
    let i = Inode::alloc(init)?;
    i.set_data(KfInode(kn.clone()))?;
    let saved = *kn.iattr.lock();
    if let Some(a) = saved {
        setattr_copy(&i, &a);
    }
    Ok(i)
}

pub struct KernfsIops;

impl InodeOps for KernfsIops {
    /// A mount point directory (Linux KERNFS_EMPTY_DIR)
    fn is_empty_dir(&self, inode: &Inode) -> bool {
        knode(inode).is_some_and(|k| k.empty)
    }

    /// Linux kernfs_iop_lookup: the node and the directory's revision
    /// read together, the new dentry (negative for no node) stamped
    /// with it (kernfs_set_rev); a node being removed is invisible and
    /// its negative entry stamped with nothing (always stale)
    fn lookup(&self, dir: &Inode, name: &[u8], _flags: LookupBits) -> Result<Found, KernelError> {
        let d = knode(dir).ok_or(KernelError::Io)?;
        let (kn, rev) = d.find_rev(name, sb_ns(dir));
        let Some(kn) = kn else {
            return Ok(Found::negative(rev));
        };
        if kn.removed() {
            return Ok(Found::negative(0));
        }
        let sb = dir.superblock().ok_or(KernelError::Io)?;
        Ok(Found::positive_at(inode(sb, &kn)?, rev))
    }

    /// Linux `kernfs_iop_mkdir`: delegate to `syscall_ops.mkdir` under an
    /// active reference on `dir`'s node, then instantiate the child inode
    /// (unwinding via `rmdir` if inode allocation fails).
    fn mkdir(&self, dir: &Inode, name: &[u8], mode: InodeMode) -> Result<InodeRef, KernelError> {
        let parent_kn = knode(dir).ok_or(KernelError::Io)?;
        let ops = sb_syscall_ops(dir).ok_or(KernelError::NotPermitted)?;
        let _act = parent_kn.get_active().ok_or(KernelError::NoDevice)?;
        ops.mkdir(&parent_kn, name, mode.perm())?;
        let sb = dir.superblock().ok_or(KernelError::Io)?;
        let child_kn = parent_kn
            .find_ns(name, sb_ns(dir))
            .ok_or(KernelError::NotFound)?;
        let i = match inode(sb, &child_kn) {
            Ok(i) => i,
            Err(e) => {
                if let Some(_cact) = child_kn.get_active() {
                    let _ = ops.rmdir(&child_kn);
                }
                return Err(e);
            }
        };
        dir.touch_mc();
        Ok(i)
    }

    /// Linux `kernfs_iop_rmdir`: delegate to `syscall_ops.rmdir` under an
    /// active reference on the victim node (the callback breaks active
    /// protection before removing the node).
    fn rmdir(
        &self,
        dir: &Inode,
        _name: &[u8],
        d: &crate::fs::dentry::Dentry,
    ) -> Result<(), KernelError> {
        let ops = sb_syscall_ops(dir).ok_or(KernelError::NotPermitted)?;
        let victim_inode = d.get_inode().ok_or(KernelError::NotFound)?;
        let kn = knode(&victim_inode).ok_or(KernelError::Io)?;
        let _act = kn.get_active().ok_or(KernelError::NoDevice)?;
        ops.rmdir(&kn)?;
        let now = crate::fs::inode::current_time();
        dir.set_ctime(now);
        dir.set_mtime(now);
        victim_inode.set_ctime(now);
        Ok(())
    }

    /// Linux kernfs_iop_setattr: setattr_prepare + setattr_copy, then the
    /// node keeps the attributes, so an inode made after this one is dropped
    /// shows them too
    fn setattr(&self, inode: &InodeRef, attr: &Iattr) -> Result<(), KernelError> {
        setattr_prepare(inode, attr)?;
        if attr.size.is_some() {
            return Err(KernelError::OperationNotSupported);
        }
        setattr_copy(inode, attr);
        if let Some(kn) = knode(inode) {
            *kn.iattr.lock() = Some(Iattr {
                mode: Some(inode.mode().perm()),
                uid: Some(inode.uid()),
                gid: Some(inode.gid()),
                atime: Some(inode.atime()),
                mtime: Some(inode.mtime()),
                ctime: Some(inode.ctime()),
                ..Iattr::default()
            });
        }
        Ok(())
    }

    fn readlink(&self, inode: &Inode) -> Result<Vec<u8>, KernelError> {
        let kn = knode(inode).ok_or(KernelError::Io)?;
        let Kind::Link(t) = &kn.kind else {
            return Err(KernelError::InvalidArgument);
        };
        let target = t.upgrade().filter(|t| !t.removed());
        let target = target.ok_or(KernelError::NotFound)?;
        let dir = kn.parent().ok_or(KernelError::NotFound)?;
        Ok(dir.rel_path(&target))
    }

    /// st_nlink of a directory: subdirectories + 2
    fn getattr(&self, inode: &Inode) -> InodeAttr {
        let nlink = match knode(inode) {
            Some(kn) if kn.is_dir() => kn.subdirs(sb_ns(inode)) + 2,
            _ => 1,
        };
        InodeAttr {
            nlink,
            ..crate::fs::inode::generic_fillattr(inode)
        }
    }
}

pub static KERNFS_IOPS: KernfsIops = KernfsIops;

/// kernfs's dentry operations (Linux kernfs_dops)
pub static KERNFS_DOPS: crate::fs::dentry::DentryOps = crate::fs::dentry::DentryOps {
    d_revalidate: Some(kernfs_revalidate),
    ..crate::fs::dentry::DentryOps::NONE
};

/// Linux kernfs_dop_revalidate: ECHILD in an RCU walk; a negative
/// dentry is valid while its directory's revision is the one its
/// lookup saw (kernfs_dir_changed); a positive one while its node is
/// active, still the child of `dir`'s node, matches the mount's
/// namespace tag (if tagged), and has the dentry's name (a node's name
/// and namespace tag can change via `rename_ns`, e.g. netdev rename /
/// netns move).
fn kernfs_revalidate(
    dir: &Inode,
    d: &crate::fs::dentry::Dentry,
    inode: Option<&Inode>,
    flags: crate::fs::dentry::LookupBits,
) -> Result<bool, KernelError> {
    if flags.contains(crate::fs::dentry::LookupBits::RCU) {
        return Err(KernelError::NoChild);
    }
    let parent = knode(dir);
    let Some(inode) = inode else {
        return Ok(parent.is_none_or(|p| p.rev() == d.d_time()));
    };
    let Some(kn) = knode(inode) else {
        return Ok(false);
    };
    if kn.removed() {
        return Ok(false);
    }
    if kn.ns() != 0 && kn.ns() != sb_ns(dir) {
        return Ok(false);
    }
    let same_parent = match (kn.parent(), parent) {
        (Some(a), Some(b)) => Arc::ptr_eq(&a, &b),
        (a, b) => a.is_none() && b.is_none(),
    };
    Ok(same_parent && kn.name_eq(&d.name()))
}

/// An open directory: the last entry readdir returned and its hash
/// (spin leaf; Linux keeps the node itself, kernfs_get, in
/// private_data: nothing copied under the lock)
struct OpenDir {
    last: Spinlock<Option<(u32, Arc<KNode>)>>,
}

/// An open attribute (Linux kernfs_open_file)
struct OpenAttr {
    seq: SeqFile,
    /// Node event count seen by the last show() (poll compares)
    event: AtomicU32,
    /// The attribute's, read at open under the active reference (the
    /// write path needs it outside one)
    atomic_write_len: usize,
}

fn attr_of(file: &File) -> Result<(Arc<KNode>, Arc<OpenAttr>), KernelError> {
    let inode = file.get_inode().ok_or(KernelError::BadFd)?;
    let kn = knode(&inode).ok_or(KernelError::Io)?;
    let of = file
        .private_arc::<OpenAttr>()
        .ok_or(KernelError::IsDirectory)?;
    Ok((kn, of))
}

fn attr_node(kn: &KNode) -> &AttrNode {
    match &kn.kind {
        Kind::Attr(a) => a,
        _ => unreachable!("attribute file on a non-attribute node"),
    }
}

impl OpenAttr {
    /// Linux `sysfs_kf_seq_show` / `cgroup_seqfile_show` into a fresh buffer,
    /// truncated only when `ops.max_show_len()` imposes a limit (sysfs).
    fn fill(&self, kn: &KNode, a: &AttrNode) -> Result<Vec<u8>, KernelError> {
        let _act = kn.get_active().ok_or(KernelError::NoDevice)?;
        self.event
            .store(a.event.load(Ordering::Acquire), Ordering::Release);
        let ops = a.ops().ok_or(KernelError::NoDevice)?;
        let mut out = crate::fs::seq_file::try_generate(|m| ops.show(m))?;
        if let Some(limit) = ops.max_show_len() {
            out.truncate(limit);
        }
        Ok(out)
    }
}

pub struct KernfsFops;

/// The node of an open binary attribute; None for any other file.
/// Does NOT clone `Arc<dyn BinAttr>` outside `get_active()` so removal
/// draining cannot be bypassed.
fn bin_of(file: &File) -> Option<Arc<KNode>> {
    let kn = knode(&*file.get_inode()?)?;
    matches!(&kn.kind, Kind::Bin(_)).then_some(kn)
}

/// Bytes of a `len`-byte access at `off` within an attribute of `size`
/// (Linux sysfs_kf_bin_read/write: clipped to the size, EOF past it; a
/// size of 0 is unbounded)
fn bin_len(size: u64, off: u64, len: usize) -> usize {
    match size {
        0 => len,
        s if off >= s => 0,
        s => len.min(usize::try_from(s - off).unwrap_or(usize::MAX)),
    }
}

/// Run a binary attribute access under an active reference, cloning and
/// dropping `Arc<dyn BinAttr>` strictly inside `_act`.
fn bin_io(
    kn: &KNode,
    off: u64,
    len: usize,
    io: impl FnOnce(&dyn BinAttr, usize) -> Result<usize, KernelError>,
) -> Result<usize, KernelError> {
    let _act = kn.get_active().ok_or(KernelError::NoDevice)?;
    let b = match &kn.kind {
        Kind::Bin(bin) => bin.ops().ok_or(KernelError::NoDevice)?,
        _ => return Err(KernelError::NoDevice),
    };
    let size = b.size();
    if size != 0 && off >= size {
        return Ok(0);
    }
    io(&*b, bin_len(size, off, len))
}

/// Linux kernfs_file_read_iter of a binary attribute: at most a page,
/// read into a kernel buffer under an active reference, copied out
/// after it
fn bin_read(kn: &KNode, to: &mut IovDest<'_>, off: u64) -> Result<usize, KernelError> {
    let mut buf = try_vec(to.len().min(PAGE_SIZE as usize), 0u8)?;
    let n = bin_io(kn, off, buf.len(), |b, n| b.read(off, &mut buf[..n]))?;
    to.copy_to(&buf[..n])
}

/// Linux kernfs_fop_write_iter of a binary attribute: at most a page,
/// copied in before the active reference is taken, clipped inside `_act`
fn bin_write(kn: &KNode, from: &mut IovSource<'_>, off: u64) -> Result<usize, KernelError> {
    let mut buf = try_vec(from.len().min(PAGE_SIZE as usize), 0u8)?;
    // Whole or EFAULT (Linux kernfs_fop_write_iter)
    from.copy_from_full(&mut buf)?;
    bin_io(kn, off, buf.len(), |b, n| b.write(off, &buf[..n]))
}

impl KernfsFops {
    /// Read at `off`: an attribute from its show() buffer, filled again
    /// unless this read continues the last; the copy runs under
    /// `OpenAttr.seq` (Linux seq_read_iter under m->lock)
    fn read_at(&self, file: &File, to: &mut IovDest<'_>, off: u64) -> Result<usize, KernelError> {
        if let Some(kn) = bin_of(file) {
            return bin_read(&kn, to, off);
        }
        let (kn, of) = attr_of(file)?;
        let a = attr_node(&kn);
        of.seq.read_at(to, off, || of.fill(&kn, a))
    }

    /// Write at `off` (Linux kernfs_fop_write_iter): one store() from a
    /// kernel copy taken before the lock, of the whole write for an
    /// attribute with an atomic write length (E2BIG past it), else of
    /// at most `ATTR_MAX` bytes of it
    fn write_any(
        &self,
        file: &File,
        from: &mut IovSource<'_>,
        off: u64,
    ) -> Result<usize, KernelError> {
        if let Some(kn) = bin_of(file) {
            return bin_write(&kn, from, off);
        }
        let (kn, of) = attr_of(file)?;
        let len = if of.atomic_write_len == 0 {
            from.len().min(ATTR_MAX)
        } else if from.len() > of.atomic_write_len {
            return Err(KernelError::ArgListTooLong);
        } else {
            from.len()
        };
        if len == 0 {
            return Ok(0);
        }
        let mut data = try_vec(len, 0u8)?;
        // Whole or EFAULT (Linux kernfs_fop_write_iter)
        from.copy_from_full(&mut data)?;
        of.seq.serialize(|| {
            let _act = kn.get_active().ok_or(KernelError::NoDevice)?;
            attr_node(&kn)
                .ops()
                .ok_or(KernelError::NoDevice)?
                .store_node(&kn, &data)
        })
    }
}

impl FileOps for KernfsFops {
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }

    /// Linux kernfs_fop_open: EACCES when the mode refuses the access
    /// (even for root)
    fn open(&self, file: &File) -> Result<(), KernelError> {
        let inode = file.get_inode().ok_or(KernelError::BadFd)?;
        let kn = knode(&inode).ok_or(KernelError::Io)?;
        if kn.is_dir() {
            let od = try_arc(OpenDir {
                last: Spinlock::new(None),
            })?;
            file.private.call_once(|| od);
            return Ok(());
        }
        if !matches!(kn.kind, Kind::Attr(_) | Kind::Bin(_)) {
            return Ok(());
        }
        // The inode's mode as chmod left it, and the node's own (its
        // creation mode stands for has_read/has_write: no write bit, no
        // store)
        let (im, km) = (inode.mode().perm(), kn.mode);
        let refused = |bits: u16| im & bits == 0 || km & bits == 0;
        if (file.is_writable() && refused(0o222)) || (file.is_readable() && refused(0o444)) {
            return Err(KernelError::PermissionDenied);
        }
        if let Kind::Bin(b) = &kn.kind {
            // Linux kernfs_fop_open: ops->open under an active reference
            let _act = kn.get_active().ok_or(KernelError::NoDevice)?;
            return match b.ops() {
                Some(ops) => ops.open(file.is_writable(), file.get_flags()),
                None => Err(KernelError::NoDevice),
            };
        }
        let _act = kn.get_active().ok_or(KernelError::NoDevice)?;
        let a = attr_node(&kn);
        let of = OpenAttr {
            seq: SeqFile::new(),
            event: AtomicU32::new(a.event.load(Ordering::Acquire)),
            atomic_write_len: a.ops().map_or(0, |o| o.atomic_write_len()),
        };
        let of = try_arc(of)?;
        file.private.call_once(|| of);
        Ok(())
    }

    /// No FMODE_NOWAIT: RWF_NOWAIT is EOPNOTSUPP
    fn read_iter(
        &self,
        file: &File,
        to: &mut IovDest<'_>,
        at: Option<u64>,
        rw: RwFlags,
    ) -> Result<usize, KernelError> {
        if rw.nowait() {
            return Err(KernelError::OperationNotSupported);
        }
        file.with_pos(at, |pos| {
            let n = self.read_at(file, to, *pos)?;
            *pos += n as u64;
            Ok(n)
        })
    }

    fn write_iter(
        &self,
        file: &File,
        from: &mut IovSource<'_>,
        at: Option<u64>,
        rw: RwFlags,
    ) -> Result<usize, KernelError> {
        if rw.nowait() {
            return Err(KernelError::OperationNotSupported);
        }
        if from.is_empty() {
            return Ok(0);
        }
        file.with_pos(at, |pos| {
            let n = self.write_any(file, from, *pos)?;
            *pos += n as u64;
            Ok(n)
        })
    }

    /// Linux kernfs_fop_llseek: generic_file_llseek (SEEK_END is
    /// relative to the 4096-byte size), ENODEV once removed
    fn llseek(&self, file: &File, offset: i64, whence: i32) -> Result<u64, KernelError> {
        let inode = file.get_inode().ok_or(KernelError::BadFd)?;
        let kn = knode(&inode).ok_or(KernelError::Io)?;
        let _act = kn.get_active().ok_or(KernelError::NoDevice)?;
        generic_llseek(file, inode.get_size(), offset, whence)
    }

    /// Linux kernfs_fop_readdir: ".", "..", then children by hash
    fn readdir(&self, file: &File, ctx: &mut DirContext<'_>) -> Result<(), KernelError> {
        let inode = file.get_inode().ok_or(KernelError::BadFd)?;
        let kn = knode(&inode).ok_or(KernelError::Io)?;
        if !kn.is_dir() {
            return Err(KernelError::NotDirectory);
        }
        let parent_ino = kn.parent().map_or(kn.ino, |p| p.ino);
        for (at, ino, name) in [(0, kn.ino, &b"."[..]), (1, parent_ino, &b".."[..])] {
            let e = DirEntry {
                ino,
                file_type: FileType::Directory,
                name: name.to_vec(),
            };
            if !ctx.emit_at(at, e) {
                return Ok(());
            }
        }
        let from = ctx.pos.clamp(2, i32::MAX as u64) as u32;
        let od = file.private_arc::<OpenDir>();
        // Continuing right after the last entry this file returned: the
        // rest of its hash too (Linux kernfs_dir_pos with the node kept
        // in private_data), so entries sharing a hash are not skipped
        let last = od
            .as_ref()
            .and_then(|o| o.last.lock().clone())
            .filter(|l| l.0 + 1 == from);
        let start = last.as_ref().map_or(from, |l| l.0);
        for (h, n) in kn.list_from(start, sb_ns(&inode)) {
            if n.removed() {
                continue;
            }
            let name = n.name();
            if let Some((lh, ln)) = &last
                && h == *lh
            {
                if (n.ns(), n.name()) <= (ln.ns(), ln.name()) {
                    continue;
                }
                ctx.pos = u64::from(h);
            }
            let file_type = match n.kind {
                Kind::Dir(_) => FileType::Directory,
                Kind::Attr(_) | Kind::Bin(_) => FileType::Regular,
                Kind::Link(_) => FileType::Symlink,
            };
            let e = DirEntry {
                ino: n.ino,
                file_type,
                name: name.clone(),
            };
            if !ctx.emit_at(u64::from(h), e) {
                return Ok(());
            }
            if let Some(o) = &od {
                // The node it replaces is dropped after the lock
                let old = o.last.lock().replace((h, n.clone()));
                drop(old);
            }
        }
        // Past the last entry (Linux INT_MAX)
        ctx.pos = ctx.pos.max(i32::MAX as u64);
        Ok(())
    }

    /// Linux kernfs_generic_poll
    fn poll<'f>(&'f self, file: &'f File, pt: Option<&mut PollTable<'f>>) -> u16 {
        let Ok((kn, of)) = attr_of(file) else {
            return DEFAULT_POLLMASK;
        };
        let a = attr_node(&kn);
        if let Some(pt) = pt {
            // The queue is the node's, which the registration holds
            pt.poll_wait_owned(&kn, |kn| &attr_node(kn).poll);
        }
        if of.event.load(Ordering::Acquire) != a.event.load(Ordering::Acquire) {
            DEFAULT_POLLMASK | POLLERR | POLLPRI
        } else {
            DEFAULT_POLLMASK
        }
    }

    /// Attributes poll (kernfs_file_fops), directories do not
    /// (kernfs_dir_fops)
    fn f_mode(&self, file: &File) -> crate::fs::FMode {
        if file.get_inode().is_some_and(|i| !i.mode().is_dir()) {
            crate::fs::FMode::CAN_POLL
        } else {
            crate::fs::FMode::empty()
        }
    }
}

pub static KERNFS_FOPS: KernfsFops = KernfsFops;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs::dentry::Dentry;
    use crate::fs::file::flags as fflags;
    use crate::fs::seq_file::SeqBuf;
    use crate::fs::superblock::{FileSystemType, FsContext, SuperOps, fs_flags};

    struct TestSbOps;
    impl SuperOps for TestSbOps {}
    static TEST_SB_OPS: TestSbOps = TestSbOps;
    static TEST_FS_TYPE: FileSystemType = FileSystemType::new_static(
        "kernfs_test",
        fs_flags::FS_PSEUDO,
        |_| Err(KernelError::OperationNotSupported),
        kernfs_kill_sb,
    );

    struct LongAttr {
        len: usize,
        unbounded: bool,
    }

    impl crate::fs::filesystems::kernfs::Attr for LongAttr {
        fn show(&self, out: &mut SeqBuf) -> Result<(), KernelError> {
            let chunk = [b'x'; 256];
            let mut left = self.len;
            while left > 0 {
                let n = left.min(chunk.len());
                let _ = out.write_bytes(&chunk[..n]);
                left -= n;
            }
            Ok(())
        }

        fn max_show_len(&self) -> Option<usize> {
            if self.unbounded {
                None
            } else {
                Some(ATTR_MAX - 1)
            }
        }
    }

    #[test]
    fn bin_len_clips_to_size() {
        assert_eq!(bin_len(4, 0, 10), 4);
        assert_eq!(bin_len(4, 3, 10), 1);
        assert_eq!(bin_len(4, 4, 10), 0);
        // Size 0: no limit (Linux sysfs_kf_bin_read)
        assert_eq!(bin_len(0, 0, 10), 10);
        assert_eq!(bin_len(0, 1 << 40, 10), 10);
    }

    #[test]
    fn sysfs_attr_truncates_at_page_minus_one_and_unbounded_does_not() {
        let root = KernfsRoot::new(None);
        let sysfs_kn = root
            .kn
            .create_file(
                b"sysfs_long",
                0o444,
                Arc::new(LongAttr {
                    len: 5500,
                    unbounded: false,
                }),
            )
            .expect("create sysfs_long");
        let seq_kn = root
            .kn
            .create_file(
                b"seq_long",
                0o444,
                Arc::new(LongAttr {
                    len: 5500,
                    unbounded: true,
                }),
            )
            .expect("create seq_long");
        let sb = kernfs_get_tree(&FsContext::new(&TEST_FS_TYPE, b""), &TEST_SB_OPS, &root, 0)
            .expect("kernfs_get_tree")
            .unlock();

        let read_all = |kn: &Arc<KNode>| -> (u64, Vec<u8>) {
            let ino = inode(&sb, kn).expect("inode");
            let sz = ino.get_size();
            let d = crate::fs::dentry::DentryRef::new(Dentry::new_root(ino, Arc::downgrade(&sb)))
                .expect("dentry");
            let f = File::try_alloc(d, None, fflags::O_RDONLY, &KERNFS_FOPS).expect("alloc file");
            KERNFS_FOPS.open(&f).expect("open");
            let mut out = Vec::new();
            let mut buf = [0u8; 1024];
            loop {
                let mut dst = IovDest::kernel(&mut buf);
                let n = KERNFS_FOPS
                    .read_iter(&f, &mut dst, None, RwFlags::default())
                    .expect("read_iter");
                if n == 0 {
                    break;
                }
                out.extend_from_slice(&buf[..n]);
            }
            (sz, out)
        };

        let (sysfs_sz, sysfs_out) = read_all(&sysfs_kn);
        assert_eq!(sysfs_sz, ATTR_MAX as u64);
        assert_eq!(sysfs_out.len(), ATTR_MAX - 1);

        let (seq_sz, seq_out) = read_all(&seq_kn);
        assert_eq!(seq_sz, 0);
        assert_eq!(seq_out.len(), 5500);
    }
}
