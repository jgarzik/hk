//! Library routines for simple filesystems (Linux fs/libfs.c)
//!
//! For a filesystem whose dentries are its directories (the dcache is
//! the only copy, its positive dentries kept until removed:
//! `SuperOps::d_persistent`, Linux d_make_persistent): an entry is made
//! under its parent's i_rwsem ([`simple_create`]), a subtree removed
//! with [`simple_recursive_removal`], a directory read from the dcache
//! ([`dcache_readdir`]); a lookup of any other name finds nothing
//! (simple_lookup). The filesystem's kernel mount is made by its first
//! user and kept while it has any ([`simple_pin_fs`]).
//!
//! ## Locking
//!
//! A create holds the parent's i_rwsem across the lookup of the name and
//! the new dentry's instantiation (Linux simple_start_creating ..
//! simple_done_creating). A recursive removal holds one directory's
//! i_rwsem at a time on its way down, and on its way up the victim's
//! parent's (taken after the victim's is released, Linux
//! __simple_recursive_removal), across `d_invalidate` (which may take
//! NAMESPACE_SEM) and the callback. `PinnedFs` is a spin leaf (Linux
//! pin_fs_lock): the kernel mount is made and put with it released.
//! `SimpleFsInfo` (mount uid/gid/mode options for tracefs and debugfs)
//! is a spin leaf, thread context only.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write;
use core::sync::atomic::AtomicU32;

use crate::fs::KernelError;
use crate::fs::dentry::{Dentry, DentryOps, DentryRef, LookupBits, d_invalidate};
use crate::fs::file::{DirContext, DirEntry, File, FileOps, RwFlags, generic_llseek};
use crate::fs::fs_parse::{OptSpec, OptVal, UnknownOptPolicy, fs_parse_bytes};
use crate::fs::inode::{FileType, Found, Inode, InodeMode, InodeOps, InodeRef};
use crate::fs::iov_iter::{IovDest, IovSource};
use crate::fs::mount::{Mount, MountRef};
use crate::fs::superblock::{
    FileSystemType, FsContext, FsInfo, SbUmount, StatFs, SuperBlock, SuperBlockData,
    kill_anon_super, vfs_get_tree,
};
use crate::sync::Spinlock;
use crate::util::kalloc::try_arc;

/// Linux `simple_statfs`: report `magic`, `PAGE_SIZE` block size, and
/// `NAME_MAX` (255) filename length for in-memory and pseudo filesystems.
pub fn simple_statfs(magic: u64) -> Result<StatFs, KernelError> {
    Ok(StatFs {
        f_type: magic,
        f_bsize: crate::mm::PAGE_SIZE,
        f_namelen: 255,
        ..StatFs::default()
    })
}

/// The generic fsync of a simple filesystem, with no disk flush (Linux
/// simple_fsync_noflush): bytes [start, end] of the file written and
/// waited for, then its inode's metadata if dirty
/// (sync_inode_metadata with wait) and not only in ways `datasync`
/// may skip (I_DIRTY_SYNC alone: times), or under writeback; then the
/// mapping's writeback error since this file last looked, once
pub fn simple_fsync_noflush(
    file: &File,
    start: u64,
    end: u64,
    datasync: bool,
) -> Result<(), KernelError> {
    use crate::fs::inode::istate::{I_DIRTY_ALL, I_DIRTY_DATASYNC, I_METADATA_WRITEBACK, I_SYNC};
    let inode = file.mapping_inode().ok_or(KernelError::BadFd)?;
    crate::mm::cache::filemap::file_write_and_wait_range(file, start, end)?;
    let st = inode.state();
    let busy = I_SYNC | I_METADATA_WRITEBACK;
    let r = if st & (I_DIRTY_ALL | busy) == 0 || (datasync && st & (I_DIRTY_DATASYNC | busy) == 0) {
        Ok(())
    } else {
        crate::fs::pageio::fs_writeback::sync_inode_metadata(&inode, true)
    };
    // Again, for errors of the buffers just synced
    r.and(file.check_and_advance_wb_err())
}

/// Linux simple_unlink's and simple_link's times: the inode's ctime,
/// the directory's ctime and mtime, all one `now`
pub fn simple_link_times(dir: &Inode, inode: &Inode) {
    let now = crate::fs::inode::current_time();
    inode.set_ctime(now);
    dir.set_ctime(now);
    dir.set_mtime(now);
}

/// Linux simple_rename_timestamp: both directories' ctime and mtime,
/// the moved inode's ctime and the replaced (or exchanged) one's, all
/// one `now`
pub fn simple_rename_timestamp(old_dir: &Inode, new_dir: &Inode, old: &Inode, new: Option<&Inode>) {
    let now = crate::fs::inode::current_time();
    for d in [old_dir, new_dir] {
        d.set_ctime(now);
        d.set_mtime(now);
    }
    old.set_ctime(now);
    if let Some(n) = new {
        n.set_ctime(now);
    }
}

/// Linux lookup_noperm_common: a kernel-made name is one component,
/// not "." or ".." (EACCES)
fn name_ok(name: &[u8]) -> Result<(), KernelError> {
    if name.is_empty() || name == b"." || name == b".." || name.contains(&b'/') {
        return Err(KernelError::PermissionDenied);
    }
    if name.contains(&0) {
        return Err(KernelError::PermissionDenied);
    }
    Ok(())
}

/// Make `name` in `parent` (Linux simple_start_creating, the
/// filesystem's d_instantiate, simple_done_creating): under the
/// parent's i_rwsem, ENOENT in a removed directory, EEXIST if the name
/// is taken, else the inode `make` gives (asked with the directory's)
/// in a new dentry, allocated before it so nothing is half made
pub fn simple_create(
    parent: &DentryRef,
    name: &[u8],
    make: impl FnOnce(&Inode) -> Result<InodeRef, KernelError>,
) -> Result<DentryRef, KernelError> {
    name_ok(name)?;
    let dir = parent.get_inode().ok_or(KernelError::NotFound)?;
    let _g = dir.lock();
    // start_dirop: lookup_one_qstr_excl with LOOKUP_CREATE | LOOKUP_EXCL
    if dir.is_dead() {
        return Err(KernelError::NotFound);
    }
    crate::fs::lookup_excl(parent, name, LookupBits::CREATE | LookupBits::EXCL)?;
    let d = Dentry::prealloc(parent, name)?;
    let inode = make(&dir)?;
    Ok(Dentry::add(parent, d, Some(inode)))
}

/// Remove `dentry` and everything below it (Linux
/// simple_recursive_removal): depth first, each directory marked dead
/// (S_DEAD) as it is entered; on the way up each victim, once its own
/// lock is released, loses its link count and leaves the tree under its
/// parent's lock (d_invalidate, which also detaches what is mounted on
/// it), then `callback` sees it. `dentry`'s parent's times and, for a
/// directory, link count change last. Open files keep their dentries,
/// unhashed.
pub fn simple_recursive_removal(dentry: &DentryRef, callback: Option<&dyn Fn(&DentryRef)>) {
    let mut this = dentry.clone();
    let Some(mut inode) = this.get_inode() else {
        return;
    };
    let mut g = inode.lock_arc();
    loop {
        if inode.mode().is_dir() {
            inode.set_dead();
        }
        if let Some(child) = this.first_positive_child() {
            let Some(ci) = child.get_inode() else {
                continue;
            };
            drop(g);
            (this, inode) = (child, ci);
            g = inode.lock_arc();
            continue;
        }
        // Kill and ascend: the metadata while it is still locked
        inode.touch_c();
        inode.nlink.store(0, core::sync::atomic::Ordering::Relaxed);
        drop(g);
        let Some(parent) = this.get_parent() else {
            return;
        };
        let Some(pi) = parent.get_inode() else {
            return;
        };
        let victim = core::mem::replace(&mut this, parent);
        let was_dir = inode.mode().is_dir();
        inode = pi;
        g = inode.lock_arc();
        if !victim.is_negative() {
            // Lost mounts avoided (Linux: d_invalidate)
            d_invalidate(&victim);
            if let Some(f) = callback {
                f(&victim);
            }
        }
        if DentryRef::ptr_eq(&victim, dentry) {
            inode.touch_mc();
            if was_dir {
                inode.dec_nlink();
            }
            return;
        }
    }
}

/// The reader's cursor of an open directory (Linux file->private_data
/// of dcache_dir_open)
fn cursor(file: &File) -> Result<alloc::sync::Arc<DentryRef>, KernelError> {
    file.private_arc::<DentryRef>().ok_or(KernelError::BadFd)
}

/// Linux dcache_dir_open: the file's cursor, off the list (before the
/// first entry)
pub fn dcache_dir_open(file: &File) -> Result<(), KernelError> {
    let c = try_arc(Dentry::alloc_cursor(&file.dentry)?)?;
    file.private.call_once(|| c);
    Ok(())
}

/// Linux dcache_dir_close: the cursor leaves the children list
pub fn dcache_dir_close(file: &File) {
    if let Ok(c) = cursor(file) {
        file.dentry.cursor_move(&c, None);
    }
}

/// Linux dcache_dir_lseek: SEEK_SET or SEEK_CUR to a position at or
/// past 0 (else EINVAL); a new position puts the cursor after the
/// positive child before it (none for "." and ".."), under the
/// directory's shared lock
pub fn dcache_dir_lseek(file: &File, offset: i64, whence: i32) -> Result<u64, KernelError> {
    use crate::fs::file::seek;
    let off = match whence {
        seek::SEEK_SET => offset,
        seek::SEEK_CUR => offset
            .checked_add(file.get_pos() as i64)
            .ok_or(KernelError::InvalidArgument)?,
        _ => return Err(KernelError::InvalidArgument),
    };
    let off = u64::try_from(off).map_err(|_| KernelError::InvalidArgument)?;
    if off != file.get_pos() {
        let d = &file.dentry;
        let c = cursor(file)?;
        let dir = d.get_inode().ok_or(KernelError::BadFd)?;
        let _l = dir.lock_shared();
        let n = usize::try_from(off.saturating_sub(2)).unwrap_or(usize::MAX);
        let to = (off > 2).then(|| d.scan_positives(&c, true, n)).flatten();
        d.cursor_move(&c, to.as_deref());
        file.set_pos(off);
    }
    Ok(off)
}

/// Linux dcache_readdir: ".", "..", then the directory's positive
/// dentries in the order of its children list, each one position on;
/// the file's cursor keeps its place between calls, so entries removed
/// or added meanwhile shift nothing
pub fn dcache_readdir(file: &File, ctx: &mut DirContext<'_>) -> Result<(), KernelError> {
    dcache_readdir_at(&file.dentry, &*cursor(file)?, ctx)
}

/// [`dcache_readdir`] of directory `d` with the reader's cursor `c`
fn dcache_readdir_at(
    d: &DentryRef,
    c: &DentryRef,
    ctx: &mut DirContext<'_>,
) -> Result<(), KernelError> {
    let inode = d.get_inode().ok_or(KernelError::BadFd)?;
    let up = d.get_parent().and_then(|p| p.get_inode());
    let parent_ino = up.map_or(inode.ino, |p| p.ino);
    for (at, ino, name) in [(0, inode.ino, &b"."[..]), (1, parent_ino, &b".."[..])] {
        let e = DirEntry {
            ino,
            file_type: FileType::Directory,
            name: name.to_vec(),
        };
        if !ctx.emit_at(at, e) {
            return Ok(());
        }
    }
    // From the first child at position 2, else from the cursor
    let mut from_head = ctx.pos == 2;
    loop {
        // Linux scan_positives(cursor, p, 1, next)
        let Some(next) = d.scan_positives(c, from_head, 1) else {
            // The end: the cursor off the list (hlist_del_init)
            d.cursor_move(c, None);
            return Ok(());
        };
        // Positive under the reader's shared lock (no removal meanwhile)
        let Some(ni) = next.get_inode() else {
            return Ok(());
        };
        let e = DirEntry {
            ino: ni.ino,
            file_type: ni.mode().file_type().unwrap_or(FileType::Regular),
            name: next.name().to_vec(),
        };
        if !ctx.emit_at(ctx.pos, e) {
            // The cursor stays just before `next`
            return Ok(());
        }
        d.cursor_move(c, Some(&next));
        from_head = false;
    }
}

/// Copy `from` at `*pos` out to `to` (Linux simple_read_from_buffer):
/// nothing at or past its end; the position moves by what was copied
pub fn simple_read_from_buffer(
    to: &mut IovDest<'_>,
    pos: &mut u64,
    from: &[u8],
) -> Result<usize, KernelError> {
    let at = usize::try_from(*pos).unwrap_or(usize::MAX);
    if at >= from.len() || to.is_empty() {
        return Ok(0);
    }
    let n = to.copy_to(&from[at..])?;
    *pos += n as u64;
    Ok(n)
}

/// A filesystem's kernel mount and how many hold it (Linux
/// simple_pin_fs's `mount` and `count`, under pin_fs_lock)
pub struct PinnedFs(Spinlock<(Option<MountRef>, usize)>);

impl PinnedFs {
    pub const fn new() -> Self {
        Self(Spinlock::new((None, 0)))
    }
}

impl Default for PinnedFs {
    fn default() -> Self {
        Self::new()
    }
}

/// A kernel mount of `ty` (Linux vfs_kern_mount): its superblock's
/// root, in no namespace
fn kern_mount(ty: &'static FileSystemType) -> Result<MountRef, KernelError> {
    let sb = vfs_get_tree(&FsContext::new(ty, b""))?.unlock();
    let root = sb.get_root().ok_or(KernelError::Io)?;
    let m = Mount::alloc(sb, root, 0, ty.name.as_bytes().into())?;
    m.set_internal();
    Ok(m)
}

/// Hold `ty`'s kernel mount, made if no one holds it (Linux
/// simple_pin_fs); a reference to it for the caller's use. The check,
/// the mount's install and the count are one lock section; the lock is
/// dropped only to make the mount, and a racing maker's is put after
/// it. Each hold is given back with [`simple_release_fs`].
pub fn simple_pin_fs(ty: &'static FileSystemType, p: &PinnedFs) -> Result<MountRef, KernelError> {
    let mut made = None;
    let mut g = p.0.lock();
    if g.0.is_none() {
        drop(g);
        made = Some(kern_mount(ty)?);
        g = p.0.lock();
        if g.0.is_none() {
            g.0 = made.take();
        }
    }
    g.1 += 1;
    let m = g.0.clone();
    drop(g);
    drop(made);
    // Installed above if it was not there: always set here
    m.ok_or(KernelError::Io)
}

/// Give back a hold [`simple_pin_fs`] took (Linux simple_release_fs):
/// the last one puts the mount, with the lock released
pub fn simple_release_fs(p: &PinnedFs) {
    let mut g = p.0.lock();
    g.1 = g.1.saturating_sub(1);
    let last = if g.1 == 0 { g.0.take() } else { None };
    drop(g);
    drop(last);
}

// Shared simple pseudo-filesystem file/inode/dentry helpers (tracefs, debugfs)

/// Operations of a kernel-created pseudo-file (shared by `tracefs` and
/// `debugfs`); `read` and `write` move `*pos` as Linux `->read` / `->write`
/// move `*ppos`.
pub trait SimpleFileOps: Send + Sync {
    /// Called on open with whether the file is writable and its open flags.
    fn open(&self, _writable: bool, _flags: u32) -> Result<(), KernelError> {
        Ok(())
    }

    /// Read into `to` at `*pos`.
    fn read(&self, to: &mut IovDest<'_>, pos: &mut u64) -> Result<usize, KernelError>;

    /// Write from `from` at `*pos`; returns the number of bytes consumed.
    fn write(&self, from: &mut IovSource<'_>, pos: &mut u64) -> Result<usize, KernelError>;
}

/// Per-inode private data for simple pseudo-filesystems (`tracefs`, `debugfs`):
/// holds the file's [`SimpleFileOps`] (`None` for directories) plus an
/// atomic filesystem-defined `flags` word (e.g. `tracefs` child / `PERM_SET`
/// bits). RCU-readable via `Inode::data::<SimpleFileData>()`.
pub struct SimpleFileData {
    fops: Option<Arc<dyn SimpleFileOps>>,
    flags: AtomicU32,
}

impl SimpleFileData {
    /// Create private data with `flags == 0`.
    pub fn new(fops: Option<Arc<dyn SimpleFileOps>>) -> Self {
        Self::with_flags(fops, 0)
    }

    /// Create private data with initial filesystem-defined `flags`.
    pub fn with_flags(fops: Option<Arc<dyn SimpleFileOps>>, flags: u32) -> Self {
        Self {
            fops,
            flags: AtomicU32::new(flags),
        }
    }

    /// Per-inode filesystem-defined atomic flags.
    #[inline]
    pub fn flags(&self) -> &AtomicU32 {
        &self.flags
    }
}

fn simple_fops(file: &File) -> Option<Arc<dyn SimpleFileOps>> {
    file.get_inode()?.data::<SimpleFileData>()?.fops.clone()
}

/// Shared [`FileOps`] for simple pseudo-filesystems (`tracefs`, `debugfs`):
/// dispatches regular files to [`SimpleFileData`]'s [`SimpleFileOps`] via
/// [`File::with_pos`] and directories to `dcache_dir_*` / [`dcache_readdir`].
pub struct SimpleFileFops;

impl FileOps for SimpleFileFops {
    fn open(&self, file: &File) -> Result<(), KernelError> {
        match simple_fops(file) {
            Some(f) => f.open(file.is_writable(), file.get_flags()),
            None => dcache_dir_open(file),
        }
    }

    fn release(&self, file: &File) -> Result<(), KernelError> {
        if simple_fops(file).is_none() {
            dcache_dir_close(file);
        }
        Ok(())
    }

    fn llseek(&self, file: &File, offset: i64, whence: i32) -> Result<u64, KernelError> {
        if simple_fops(file).is_none() {
            return dcache_dir_lseek(file, offset, whence);
        }
        let inode = file.get_inode().ok_or(KernelError::BadFd)?;
        generic_llseek(file, inode.get_size(), offset, whence)
    }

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
        let f = simple_fops(file).ok_or(KernelError::IsDirectory)?;
        file.with_pos(at, |pos| f.read(to, pos))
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
        let f = simple_fops(file).ok_or(KernelError::IsDirectory)?;
        file.with_pos(at, |pos| f.write(from, pos))
    }

    fn readdir(&self, file: &File, ctx: &mut DirContext<'_>) -> Result<(), KernelError> {
        dcache_readdir(file, ctx)
    }
}

/// Static [`SimpleFileFops`] instance shared by `tracefs` and `debugfs`.
pub static SIMPLE_FILE_FOPS: SimpleFileFops = SimpleFileFops;

/// Linux `simple_dir_inode_operations`: every entry lives in the dcache, so
/// any lookup miss returns `ENOENT`.
pub struct SimpleInodeOps;

impl InodeOps for SimpleInodeOps {
    fn lookup(&self, _dir: &Inode, _name: &[u8], _flags: LookupBits) -> Result<Found, KernelError> {
        Err(KernelError::NotFound)
    }
}

/// Static [`SimpleInodeOps`] instance (Linux `simple_dir_inode_operations`).
pub static SIMPLE_INODE_OPS: SimpleInodeOps = SimpleInodeOps;

/// Dentry ops for dcache-backed persistent pseudo-filesystems (`tracefs`,
/// `debugfs`, `devpts`): negative dentries are deleted on last put while
/// positive entries stay pinned via `SuperOps::d_persistent`.
pub static SIMPLE_DOPS: DentryOps = DentryOps {
    d_delete: Some(|d| d.is_negative()),
    ..DentryOps::NONE
};

/// Allocate an inode for a simple pseudo-filesystem wired to
/// [`SIMPLE_FILE_FOPS`] and [`SimpleFileData`], initializing directory
/// link count to 2 for `.` (Linux `inc_nlink`).
pub fn simple_new_inode(
    sb: Option<&Arc<SuperBlock>>,
    ino: u64,
    mode: InodeMode,
    (uid, gid): (u32, u32),
    i_op: &'static dyn InodeOps,
    data: SimpleFileData,
) -> Result<InodeRef, KernelError> {
    let now = crate::fs::inode::current_time();
    let inode = Inode::alloc(
        Inode::new(ino, mode, uid, gid, 0, now, sb, i_op).with_fop(&SIMPLE_FILE_FOPS),
    )?;
    inode.set_data(data)?;
    if mode.is_dir() {
        inode.inc_nlink();
    }
    Ok(inode)
}

/// Configuration of a pinned simple pseudo-filesystem (`tracefs`, `debugfs`)
/// passed to [`simple_create_file`], [`simple_create_dir`], and
/// [`simple_create_in`].
pub struct SimpleFs {
    /// Registered filesystem type.
    pub fs_type: &'static FileSystemType,
    /// Kernel mount hold counter.
    pub pin: &'static PinnedFs,
    /// Inode operations attached to newly created entries.
    pub i_op: &'static dyn InodeOps,
    /// Whether child entries inherit `(uid, gid)` from their parent directory
    /// (`true` for `tracefs`, `false` for `debugfs` which uses `0:0`).
    pub inherit_owner: bool,
    /// Initial per-inode flags stored in [`SimpleFileData`] on child entries.
    pub child_flags: u32,
}

/// Create a file or directory `name` under `parent` without pinning `fs`'s
/// kernel mount (for callers that already hold the parent dentry).
pub fn simple_create_in(
    fs: &SimpleFs,
    parent: &DentryRef,
    name: &[u8],
    mode: InodeMode,
    fops: Option<Arc<dyn SimpleFileOps>>,
) -> Result<DentryRef, KernelError> {
    simple_create(parent, name, |dir| {
        let ino = crate::fs::filesystems::anon_inodes::get_next_ino();
        let ids = if fs.inherit_owner {
            (dir.uid(), dir.gid())
        } else {
            (0, 0)
        };
        let data = SimpleFileData::with_flags(fops, fs.child_flags);
        let inode = simple_new_inode(dir.superblock(), ino, mode, ids, fs.i_op, data)?;
        if mode.is_dir() {
            dir.inc_nlink();
        }
        Ok(inode)
    })
}

fn simple_create_pinned(
    fs: &SimpleFs,
    parent: Option<&DentryRef>,
    name: &[u8],
    mode: InodeMode,
    fops: Option<Arc<dyn SimpleFileOps>>,
) -> Result<DentryRef, KernelError> {
    let m = simple_pin_fs(fs.fs_type, fs.pin)?;
    let p = parent.cloned().unwrap_or_else(|| m.root.clone());
    simple_create_in(fs, &p, name, mode, fops).inspect_err(|_| simple_release_fs(fs.pin))
}

/// Pin `fs`'s kernel mount and create a regular file `name` with permissions
/// `perm` and operations `fops` in `parent` (`None`: root). Releases the pin
/// on error (Linux `start_creating` / `failed_creating`).
pub fn simple_create_file(
    fs: &SimpleFs,
    name: &[u8],
    perm: u16,
    parent: Option<&DentryRef>,
    fops: Arc<dyn SimpleFileOps>,
) -> Result<DentryRef, KernelError> {
    simple_create_pinned(fs, parent, name, InodeMode::regular(perm), Some(fops))
}

/// Pin `fs`'s kernel mount and create a directory `name` with permissions
/// `perm` in `parent` (`None`: root). Releases the pin on error.
pub fn simple_create_dir(
    fs: &SimpleFs,
    name: &[u8],
    perm: u16,
    parent: Option<&DentryRef>,
) -> Result<DentryRef, KernelError> {
    simple_create_pinned(fs, parent, name, InodeMode::directory(perm), None)
}

/// Format standard `uid=`/`gid=`/`mode=` mount options for `SuperOps::show_options`,
/// omitting default values (`uid == 0`, `gid == 0`, `mode == default_mode`).
pub fn simple_show_uid_gid_mode(
    out: &mut Vec<u8>,
    uid: u32,
    gid: u32,
    mode: u16,
    default_mode: u16,
) {
    let mut s = alloc::string::String::new();
    if uid != 0 {
        let _ = write!(s, ",uid={uid}");
    }
    if gid != 0 {
        let _ = write!(s, ",gid={gid}");
    }
    if mode != default_mode {
        let _ = write!(s, ",mode={mode:o}");
    }
    out.extend_from_slice(s.as_bytes());
}

/// Parsed `uid=`/`gid=`/`mode=` mount options for simple pseudo-filesystems
/// (`tracefs`, `debugfs`), each set only if specified in mount data.
#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
pub struct SimpleOpts {
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub mode: Option<u16>,
}

const SIMPLE_OPT_SPECS: &[OptSpec] = &[
    OptSpec::u32("uid"),
    OptSpec::u32("gid"),
    OptSpec::octal_mode("mode"),
];

impl SimpleOpts {
    /// Parse `uid=`, `gid=`, and octal `mode=` mount options using `unknown`
    /// policy (`Ignore` for `debugfs`, `Reject` for `tracefs`).
    pub fn parse(data: &[u8], unknown: UnknownOptPolicy) -> Result<Self, KernelError> {
        let mut o = Self::default();
        fs_parse_bytes(data, SIMPLE_OPT_SPECS, unknown, |k, v| {
            match (k, v) {
                ("uid", OptVal::U32(u)) => o.uid = Some(u),
                ("gid", OptVal::U32(g)) => o.gid = Some(g),
                ("mode", OptVal::OctalMode(m)) => o.mode = Some(m),
                _ => return Err(KernelError::InvalidArgument),
            }
            Ok(())
        })?;
        Ok(o)
    }
}

/// Per-superblock stored `(uid, gid, mode)` mount options for simple
/// pseudo-filesystems (`tracefs`, `debugfs`). Spin leaf, thread context only:
/// replaced by mount/remount and read by `show_options`.
pub struct SimpleFsInfo(Spinlock<(u32, u32, u16)>);

impl SuperBlockData for SimpleFsInfo {}

/// Apply only the explicitly specified `uid`/`gid`/`mode` options to `sb`'s
/// root inode.
pub fn simple_apply_root_opts(sb: &SuperBlock, o: &SimpleOpts) -> Result<(), KernelError> {
    let root = sb
        .get_root()
        .and_then(|r| r.get_inode())
        .ok_or(KernelError::Io)?;
    if let Some(m) = o.mode {
        root.set_mode_perm(m);
    }
    if let Some(u) = o.uid {
        root.set_uid(u);
    }
    if let Some(g) = o.gid {
        root.set_gid(g);
    }
    Ok(())
}

/// Parse `uid=`/`gid=`/`mode=` mount options, replace the superblock's
/// [`SimpleFsInfo`] with the new effective values (defaulting omitted fields
/// to `0`/`0`/`default_mode`), apply specified fields to the root inode, and
/// return the parsed [`SimpleOpts`] for any filesystem-specific follow-up.
pub fn simple_remount_opts(
    sb: &SuperBlock,
    data: &[u8],
    unknown: UnknownOptPolicy,
    default_mode: u16,
) -> Result<SimpleOpts, KernelError> {
    let o = SimpleOpts::parse(data, unknown)?;
    let new = (
        o.uid.unwrap_or(0),
        o.gid.unwrap_or(0),
        o.mode.unwrap_or(default_mode),
    );
    if let Some(f) = sb.fs_info::<SimpleFsInfo>() {
        *f.0.lock() = new;
    }
    simple_apply_root_opts(sb, &o)?;
    Ok(o)
}

/// Emit `uid=`/`gid=`/`mode=` options from `sb`'s [`SimpleFsInfo`] for
/// `SuperOps::show_options`.
pub fn simple_show_opts(sb: &SuperBlock, out: &mut Vec<u8>, default_mode: u16) {
    let Some((uid, gid, mode)) = sb.fs_info::<SimpleFsInfo>().map(|f| *f.0.lock()) else {
        return;
    };
    simple_show_uid_gid_mode(out, uid, gid, mode, default_mode);
}

/// Populate a simple pseudo-filesystem superblock (`tracefs`, `debugfs`):
/// attach [`SIMPLE_DOPS`], install default [`SimpleFsInfo`], and create root
/// directory inode 1 with `default_mode` and `i_op`.
pub fn simple_fill_super(
    sb: &Arc<SuperBlock>,
    default_mode: u16,
    i_op: &'static dyn InodeOps,
) -> Result<(), KernelError> {
    sb.set_d_op(&SIMPLE_DOPS);
    let fsi = SimpleFsInfo(Spinlock::new((0, 0, default_mode)));
    sb.set_fs_info(FsInfo::new(try_arc(fsi)?)?);
    let ri = simple_new_inode(
        Some(sb),
        1,
        InodeMode::directory(default_mode),
        (0, 0),
        i_op,
        SimpleFileData::new(None),
    )?;
    sb.set_root(DentryRef::new(Dentry::new_root(ri, Arc::downgrade(sb)))?);
    Ok(())
}

/// Shared `kill_sb` for simple pseudo-filesystems using [`SimpleFsInfo`]:
/// `kill_anon_super` followed by freeing `s_fs_info`.
pub fn simple_kill_sb(sb: &SuperBlock, g: SbUmount<'_>) {
    kill_anon_super(sb, g);
    sb.kill_fs_info();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs::inode::{InodeMode, NULL_INODE_OPS, Timespec};
    use alloc::sync::Weak;
    use alloc::vec::Vec;

    fn inode(ino: u64, mode: InodeMode) -> InodeRef {
        let t = Timespec::from_secs(0);
        let i = Inode::new(ino, mode, 0, 0, 0, t, None, &NULL_INODE_OPS);
        Inode::alloc(i).unwrap()
    }

    /// One readdir call with room for `room` entries from `*pos`: the
    /// names returned, `*pos` moved on
    fn read(d: &DentryRef, c: &DentryRef, pos: &mut u64, room: usize) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        let mut actor = |e: &DirEntry, _: u64| {
            if out.len() == room {
                return false;
            }
            out.push(e.name.clone());
            true
        };
        let mut ctx = DirContext::new(*pos, &mut actor);
        dcache_readdir_at(d, c, &mut ctx).unwrap();
        *pos = ctx.pos;
        out
    }

    /// The reader's cursor keeps its place (Linux dcache_readdir): an
    /// entry already returned that goes between two calls shifts
    /// nothing, so the next call starts at the next entry, neither
    /// repeating nor skipping one; at the end the cursor leaves the
    /// list and a walk of the children never sees it
    #[test]
    fn cursor_keeps_place() {
        let root = DentryRef::new(Dentry::new_root(
            inode(1, InodeMode::directory(0o755)),
            Weak::new(),
        ))
        .unwrap();
        let kids: Vec<DentryRef> = (b'a'..=b'e')
            .map(|c| {
                let i = inode(u64::from(c), InodeMode::regular(0o644));
                Dentry::alloc(&root, &[c], Some(i)).unwrap()
            })
            .collect();
        let cur = Dentry::alloc_cursor(&root).unwrap();
        let mut pos = 0;
        let first = read(&root, &cur, &mut pos, 4);
        assert_eq!(first, [&b"."[..], b"..", b"a", b"b"].map(<[u8]>::to_vec));
        // The cursor sits among the children, not counted as one
        assert_eq!(root.num_children(), 5);
        assert!(root.remove_child(b"a").is_some());
        let rest = read(&root, &cur, &mut pos, 16);
        assert_eq!(rest, [&b"c"[..], b"d", b"e"].map(<[u8]>::to_vec));
        assert_eq!(pos, 7);
        assert!(read(&root, &cur, &mut pos, 16).is_empty());
        // A seek back to the start reads from the first again
        let mut zero = 0;
        let again = read(&root, &cur, &mut zero, 3);
        assert_eq!(again, [&b"."[..], b"..", b"b"].map(<[u8]>::to_vec));
        root.cursor_move(&cur, None);
        drop(kids);
    }

    /// `File::with_pos` uses and updates `f_pos` when `at` is `None`, leaves
    /// `f_pos` untouched for positioned `at: Some`, and leaves `f_pos`
    /// unchanged when the callback returns an error.
    #[test]
    fn file_with_pos_updates_or_preserves_pos() {
        let i = inode(10, InodeMode::regular(0o644));
        let d = DentryRef::new(Dentry::new_root(i, Weak::new())).unwrap();
        let file =
            File::try_alloc(d, None, crate::fs::file::flags::O_RDWR, &SIMPLE_FILE_FOPS).unwrap();

        let n = file
            .with_pos(None, |pos| {
                assert_eq!(*pos, 0);
                *pos += 5;
                Ok(5usize)
            })
            .unwrap();
        assert_eq!((n, file.get_pos()), (5, 5));

        // Positioned I/O does not read or overwrite f_pos
        let n = file
            .with_pos(Some(100), |pos| {
                assert_eq!(*pos, 100);
                *pos += 12;
                Ok(12usize)
            })
            .unwrap();
        assert_eq!((n, file.get_pos()), (12, 5));

        // Errors preserve the prior f_pos even if the closure mutated *pos
        let err: Result<usize, KernelError> = file.with_pos(None, |pos| {
            *pos += 99;
            Err(KernelError::Io)
        });
        assert_eq!(err, Err(KernelError::Io));
        assert_eq!(file.get_pos(), 5);
    }

    /// `SIMPLE_FILE_FOPS` dispatches `open`, sequential/positioned `read_iter`,
    /// `write_iter`, rejects `RWF_NOWAIT`, and returns `EISDIR` on directories.
    #[test]
    fn simple_file_ops_dispatch() {
        use core::sync::atomic::Ordering;

        struct MemSimple {
            opened: AtomicU32,
            data: Spinlock<Vec<u8>>,
        }

        impl SimpleFileOps for MemSimple {
            fn open(&self, writable: bool, _flags: u32) -> Result<(), KernelError> {
                self.opened
                    .fetch_add(if writable { 10 } else { 1 }, Ordering::Relaxed);
                Ok(())
            }

            fn read(&self, to: &mut IovDest<'_>, pos: &mut u64) -> Result<usize, KernelError> {
                let buf = self.data.lock();
                simple_read_from_buffer(to, pos, &buf)
            }

            fn write(&self, from: &mut IovSource<'_>, pos: &mut u64) -> Result<usize, KernelError> {
                let mut tmp = alloc::vec![0u8; from.len()];
                from.copy_from_full(&mut tmp)?;
                let mut buf = self.data.lock();
                buf.clear();
                buf.extend_from_slice(&tmp);
                *pos += tmp.len() as u64;
                Ok(tmp.len())
            }
        }

        let ops = Arc::new(MemSimple {
            opened: AtomicU32::new(0),
            data: Spinlock::new(b"hello world".to_vec()),
        });
        let fi = simple_new_inode(
            None,
            20,
            InodeMode::regular(0o644),
            (0, 0),
            &SIMPLE_INODE_OPS,
            SimpleFileData::new(Some(ops.clone())),
        )
        .unwrap();
        let fd = DentryRef::new(Dentry::new_root(fi, Weak::new())).unwrap();
        let file =
            File::try_alloc(fd, None, crate::fs::file::flags::O_RDWR, &SIMPLE_FILE_FOPS).unwrap();

        SIMPLE_FILE_FOPS.open(&file).unwrap();
        assert_eq!(ops.opened.load(Ordering::Relaxed), 10);

        // Sequential read advances f_pos
        let mut buf = [0u8; 5];
        assert_eq!(file.read(&mut buf).unwrap(), 5);
        assert_eq!(&buf, b"hello");
        assert_eq!(file.get_pos(), 5);

        // Positioned read leaves f_pos unchanged
        let mut pbuf = [0u8; 5];
        assert_eq!(file.pread(&mut pbuf, 6).unwrap(), 5);
        assert_eq!(&pbuf, b"world");
        assert_eq!(file.get_pos(), 5);

        // RWF_NOWAIT is EOPNOTSUPP
        assert_eq!(
            SIMPLE_FILE_FOPS.read_iter(
                &file,
                &mut IovDest::kernel(&mut buf),
                None,
                RwFlags::NOWAIT
            ),
            Err(KernelError::OperationNotSupported)
        );

        // Write updates backing data and advances f_pos
        assert_eq!(file.write(b"rust").unwrap(), 4);
        assert_eq!(file.get_pos(), 9);
        assert_eq!(file.pread(&mut pbuf[..4], 0).unwrap(), 4);
        assert_eq!(&pbuf[..4], b"rust");

        // Directory inode has no SimpleFileOps -> EISDIR on read_iter/write_iter
        let di = simple_new_inode(
            None,
            21,
            InodeMode::directory(0o755),
            (0, 0),
            &SIMPLE_INODE_OPS,
            SimpleFileData::new(None),
        )
        .unwrap();
        let dd = DentryRef::new(Dentry::new_root(di, Weak::new())).unwrap();
        let dfile =
            File::try_alloc(dd, None, crate::fs::file::flags::O_RDWR, &SIMPLE_FILE_FOPS).unwrap();
        assert_eq!(
            SIMPLE_FILE_FOPS.read_iter(
                &dfile,
                &mut IovDest::kernel(&mut buf),
                None,
                RwFlags::empty()
            ),
            Err(KernelError::IsDirectory)
        );
    }

    #[test]
    fn simple_statfs_fields() {
        let st = simple_statfs(0x1234_5678).unwrap();
        assert_eq!(st.f_type, 0x1234_5678);
        assert_eq!(st.f_bsize, crate::mm::PAGE_SIZE);
        assert_eq!(st.f_namelen, 255);
        assert_eq!(st.f_blocks, 0);
    }

    #[test]
    fn simple_opts_parse() {
        let o = SimpleOpts::parse(
            b"uid=5,gid=7,mode=750,bogus,x=y\0",
            UnknownOptPolicy::Ignore,
        )
        .unwrap();
        assert_eq!(
            o,
            SimpleOpts {
                uid: Some(5),
                gid: Some(7),
                mode: Some(0o750),
            }
        );
        assert_eq!(
            SimpleOpts::parse(b"uid=5,bogus", UnknownOptPolicy::Reject),
            Err(KernelError::InvalidArgument)
        );
        assert_eq!(
            SimpleOpts::parse(b"gid=abc", UnknownOptPolicy::Ignore),
            Err(KernelError::InvalidArgument)
        );
        assert_eq!(
            SimpleOpts::parse(b"mode=999", UnknownOptPolicy::Reject),
            Err(KernelError::InvalidArgument)
        );
    }
}
