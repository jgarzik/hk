//! Ramfs - simple in-memory filesystem
//!
//! Ramfs stores file contents entirely in memory, with no limit and no
//! xattrs (Linux fs/ramfs). Its inodes, directories and page-cache files
//! are also tmpfs's (`fs::filesystems::ramfs::tmpfs`), which adds the limits and xattrs.
//!
//! ## Locking Model
//!
//! Directory operations (create, mkdir, unlink, rmdir, symlink, link, rename)
//! are serialized by the VFS layer under the parent directory's i_rwsem
//! (`Inode::lock`). For a rename between two directories the VFS takes
//! both with `lock_rename()`, the ancestor first.
//!
//! `RamfsInodeData.children` is a sleeping `RwSem` (Linux ramfs keeps a
//! directory's entries in the dcache under the directory's i_rwsem,
//! which every change here also holds): taken inside i_rwsem, in thread
//! context, so entries and their names are added under no spin lock.
//! Complex lock ordering is unnecessary since VFS guarantees no
//! concurrent directory modifications.
//!
//! File data is in the page cache (`RamfsAops`), under the page
//! cache's own locks. tmpfs's extended attributes
//! (`RamfsInodeData.xattrs`) are under a `SpinRwLock` leaf.

pub mod cpio;
pub mod devtmpfs;
pub mod tmpfs;

use alloc::collections::BTreeMap;

use crate::fs::name::FileName;
use alloc::sync::Arc;
use alloc::vec::Vec;

use crate::sync::RwSem;
use crate::sync::SpinRwLock;
use core::sync::atomic::Ordering;

use crate::mm::cache::filemap::{self, Aops};

use crate::fs::KernelError;
use crate::fs::dentry::{Dentry, DentryRef};
use crate::fs::file::{DirContext, DirEntry, File, FileOps, RwFlags};
use crate::fs::inode::{
    DevId, FileType, Inode, InodeMode, InodeOps, InodeRef, Timespec, current_time,
};
use crate::fs::iov_iter::{IovDest, IovSource};
use crate::fs::superblock::{FileSystemType, RAMFS_MAGIC, StatFs, SuperBlock, SuperOps};

// Ramfs Address Space Operations

/// Ramfs page I/O: there is no backing store, so a page not in the
/// cache is a hole and reads as zeros (Linux ramfs simple_read_folio)
pub struct RamfsAops;

impl Aops for RamfsAops {
    fn read_folio(
        &self,
        _inode: &Inode,
        page: crate::mm::alloc::page::FolioLock<'_>,
        _index: u64,
    ) -> Result<(), KernelError> {
        page.zero_all();
        filemap::set_uptodate(page.phys_u64());
        Ok(())
    }

    /// The cache is the only copy: nothing to write back
    fn can_dirty(&self) -> bool {
        false
    }
}

/// Page-cache errors of ramfs and tmpfs writes: no memory for a new
/// page is ENOMEM, a full tmpfs ENOSPC (Linux shmem_get_folio_gfp), a
/// sealed one EPERM; a fault on the caller's buffer stays EFAULT
fn page_err(e: KernelError) -> KernelError {
    match e {
        KernelError::OutOfMemory => KernelError::OutOfMemory,
        KernelError::NoSpace => KernelError::NoSpace,
        KernelError::BadAddress => KernelError::BadAddress,
        // A sealed tmpfs file (shmem_write_begin)
        KernelError::NotPermitted => KernelError::NotPermitted,
        _ => KernelError::Io,
    }
}

/// Page-cache errors of ramfs reads (a hole needs a zeroed page): ENOMEM;
/// a fault on the caller's buffer stays EFAULT
fn read_err(e: KernelError) -> KernelError {
    match e {
        KernelError::OutOfMemory | KernelError::NoSpace => KernelError::OutOfMemory,
        KernelError::BadAddress => KernelError::BadAddress,
        _ => KernelError::Io,
    }
}

pub static RAMFS_AOPS: RamfsAops = RamfsAops;

/// tmpfs page I/O: ramfs's, with the write seals (Linux
/// shmem_write_begin: F_SEAL_WRITE / FUTURE_WRITE refuse a write,
/// F_SEAL_GROW one past i_size, EPERM)
pub struct TmpfsAops;

impl Aops for TmpfsAops {
    fn read_folio(
        &self,
        inode: &Inode,
        page: crate::mm::alloc::page::FolioLock<'_>,
        index: u64,
    ) -> Result<(), KernelError> {
        RAMFS_AOPS.read_folio(inode, page, index)
    }

    fn write_begin(
        &self,
        inode: &Inode,
        pos: u64,
        len: usize,
    ) -> Result<crate::mm::alloc::page::LockedFolio, KernelError> {
        use crate::mm::cache::memfd::{F_SEAL_FUTURE_WRITE, F_SEAL_GROW, F_SEAL_WRITE};
        let sl = seals(inode);
        if sl & (F_SEAL_WRITE | F_SEAL_FUTURE_WRITE) != 0
            || (sl & F_SEAL_GROW != 0 && pos + len as u64 > inode.get_size())
        {
            return Err(KernelError::NotPermitted);
        }
        filemap::simple_write_begin(inode, pos, len)
    }

    fn can_dirty(&self) -> bool {
        false
    }
}

static TMPFS_AOPS: TmpfsAops = TmpfsAops;

/// A new regular file's mapping: ramfs is always unevictable (`AS_UNEVICTABLE`),
/// while tmpfs is swappable (`AS_SHMEM`) unless mounted with `noswap`.
fn file_mapping(sb: &SuperBlock, inode: &InodeRef) {
    // tmpfs charges its pages (Linux shmem_inode_acct_blocks)
    if let Some((a, noswap)) = tmpfs::with(sb, |t| (t.page_acct(), t.is_noswap())) {
        if noswap {
            inode.i_mapping().set_flags(filemap::AsFlags::UNEVICTABLE);
        } else {
            inode.i_mapping().set_flags(filemap::AsFlags::SHMEM);
        }
        inode.i_mapping().set_aops(&TMPFS_AOPS, Some(inode));
        inode.i_mapping().set_acct(a);
        // Every tmpfs file starts sealed against sealing (Linux
        // shmem_get_inode); memfd_create may clear it
        inode
            .i_mapping()
            .seals
            .store(crate::mm::cache::memfd::F_SEAL_SEAL, Ordering::Relaxed);
    } else {
        inode.i_mapping().set_flags(filemap::AsFlags::UNEVICTABLE);
        inode.i_mapping().set_aops(&RAMFS_AOPS, None);
    }
}

/// Ramfs inode private data
pub struct RamfsInodeData {
    /// Children (for directories) - maps name to inode
    pub children: RwSem<Children>,

    /// Extended attributes (name -> value) and charged byte total
    pub xattrs: Xattrs,

    /// The superblock's xattr space this inode's attributes are charged
    /// to (set by the first charge), returned when the inode is freed
    /// (Linux shmem_evict_inode)
    xattr_pool: spin::Once<Arc<tmpfs::Acct>>,
}

impl Drop for RamfsInodeData {
    fn drop(&mut self) {
        if let Some(pool) = self.xattr_pool.get() {
            pool.give_ispace(self.xattrs.bytes_mut());
        }
    }
}

/// One extended attribute (Linux struct simple_xattr)
struct Xattr {
    name: Vec<u8>,
    value: Vec<u8>,
}

#[derive(Default)]
struct XattrsInner {
    entries: Vec<Xattr>,
    /// Total charged xattr space accounted to `xattr_pool`, updated under the
    /// `Xattrs` write lock with `saturating_sub` (safe across `nr_inodes=0`).
    bytes: u64,
}

/// An inode's extended attributes, sorted by name (Linux simple_xattrs:
/// an rbtree by name). Everything an attribute needs is allocated
/// before the spin lock (Linux simple_xattr_alloc), and the list grows
/// with it released (`kmem::spare`): nothing allocates under it.
#[derive(Default)]
pub struct Xattrs(SpinRwLock<XattrsInner>);

impl Xattrs {
    fn find(v: &[Xattr], name: &[u8]) -> Result<usize, usize> {
        v.binary_search_by(|x| x.name.as_slice().cmp(name))
    }

    fn bytes_mut(&mut self) -> u64 {
        self.0.get_mut().bytes
    }

    /// `f` on the value of `name`, if it has one
    fn get<R>(&self, name: &[u8], f: impl FnOnce(&[u8]) -> R) -> Option<R> {
        let inner = self.0.read();
        Self::find(&inner.entries, name)
            .ok()
            .map(|i| f(&inner.entries[i].value))
    }

    /// Set `name` to `value` (a copy the caller made): EEXIST with
    /// XATTR_CREATE if it has one, ENODATA with XATTR_REPLACE if not,
    /// ENOMEM; the value replaced (Linux simple_xattr_set). When `charged` is
    /// true, updates `bytes` atomically under the write lock.
    fn set(
        &self,
        name: &[u8],
        value: Vec<u8>,
        flags: u32,
        charged: bool,
        need: u64,
    ) -> Result<Option<Vec<u8>>, KernelError> {
        let new = Xattr {
            name: crate::util::kmem::try_to_vec(name)?,
            value,
        };
        // Whatever is left of `new` and the replaced value are freed
        // after the guard (declared later, dropped first)
        loop {
            let mut inner = self.0.write();
            match Self::find(&inner.entries, name) {
                Ok(_) if flags & XATTR_CREATE != 0 => return Err(KernelError::AlreadyExists),
                Err(_) if flags & XATTR_REPLACE != 0 => return Err(KernelError::NoData),
                Ok(i) => {
                    let old = core::mem::replace(&mut inner.entries[i].value, new.value);
                    if charged {
                        let back = xattr_space(name, old.len());
                        inner.bytes = inner.bytes.saturating_add(need).saturating_sub(back);
                    }
                    return Ok(Some(old));
                }
                Err(i) if inner.entries.len() < inner.entries.capacity() => {
                    inner.entries.insert(i, new);
                    if charged {
                        inner.bytes = inner.bytes.saturating_add(need);
                    }
                    return Ok(None);
                }
                Err(_) => {}
            }
            let cap = inner.entries.capacity();
            drop(inner);
            let bigger = crate::util::kmem::spare(cap)?;
            let old = crate::util::kmem::adopt(&mut self.0.write().entries, bigger);
            drop(old);
        }
    }

    /// Remove `name`: its value, ENODATA if it has none; when `charged` is
    /// true, subtracts its space with `saturating_sub` under the write lock.
    fn remove(&self, name: &[u8], charged: bool) -> Result<Xattr, KernelError> {
        let mut inner = self.0.write();
        let i = Self::find(&inner.entries, name).map_err(|_| KernelError::NoData)?;
        let old = inner.entries.remove(i);
        if charged {
            let n = xattr_space(name, old.value.len());
            inner.bytes = inner.bytes.saturating_sub(n);
        }
        Ok(old)
    }

    /// The names, each NUL-terminated, into `list` (Linux
    /// simple_xattr_list): their length; with an empty `list` only the
    /// length, ERANGE if `list` is too short. `trusted.*` entries are
    /// omitted unless `show_trusted` (caller holds `CAP_SYS_ADMIN`).
    fn list(&self, list: &mut [u8], show_trusted: bool) -> Result<usize, KernelError> {
        let inner = self.0.read();
        let v = &inner.entries;
        let visible = |x: &&Xattr| show_trusted || !x.name.starts_with(b"trusted.");
        let total: usize = v.iter().filter(visible).map(|x| x.name.len() + 1).sum();
        if list.is_empty() {
            return Ok(total);
        }
        if list.len() < total {
            return Err(KernelError::Range);
        }
        let mut off = 0;
        for x in v.iter().filter(visible) {
            list[off..off + x.name.len()].copy_from_slice(&x.name);
            off += x.name.len();
            list[off] = 0;
            off += 1;
        }
        Ok(total)
    }
}

use crate::fs::uapi::{RENAME_EXCHANGE, RENAME_NOREPLACE, XATTR_CREATE, XATTR_REPLACE};

/// Space a user.* attribute takes from its file system (Linux
/// simple_xattr_space: 40 + size + name length)
fn xattr_space(name: &[u8], size: usize) -> u64 {
    (40 + size + name.len()) as u64
}

/// Directory entries with stable readdir positions (Linux
/// simple_offset, as in tmpfs): an entry gets its directory's next
/// position when it is added, so a d_off cookie keeps its meaning while
/// other entries come and go (an `rm -r` that unlinks as it reads sees
/// every entry once). Positions 0 and 1 are "." and "..".
pub struct Children {
    by_name: BTreeMap<FileName, (u64, InodeRef)>,
    by_pos: BTreeMap<u64, FileName>,
    next: u64,
}

impl Children {
    /// Empty directory
    pub const fn new() -> Self {
        Self {
            by_name: BTreeMap::new(),
            by_pos: BTreeMap::new(),
            next: 2,
        }
    }

    /// Inode of entry `name`
    pub fn get(&self, name: &[u8]) -> Option<&InodeRef> {
        self.by_name.get(name).map(|(_, i)| i)
    }

    /// True if entry `name` exists
    pub fn contains_key(&self, name: &[u8]) -> bool {
        self.by_name.contains_key(name)
    }

    /// True if the directory has no entries
    pub fn is_empty(&self) -> bool {
        self.by_name.is_empty()
    }

    /// Add (or replace) entry `name` at the next position
    pub fn insert(&mut self, name: FileName, inode: InodeRef) -> Option<InodeRef> {
        let old = self.remove(&name);
        let pos = self.next;
        self.next += 1;
        self.by_pos.insert(pos, name.clone());
        self.by_name.insert(name, (pos, inode));
        old
    }

    /// Remove entry `name`
    pub fn remove(&mut self, name: &[u8]) -> Option<InodeRef> {
        let (pos, inode) = self.by_name.remove(name)?;
        self.by_pos.remove(&pos);
        Some(inode)
    }

    /// Entries at position `pos` or later, in position order
    pub fn iter_from(&self, pos: u64) -> impl Iterator<Item = (u64, &[u8], &InodeRef)> {
        self.by_pos.range(pos..).filter_map(|(&p, name)| {
            self.by_name
                .get(name)
                .map(|(_, inode)| (p, name.as_bytes(), inode))
        })
    }
}

impl RamfsInodeData {
    /// Create empty file data (the data lives in the inode's mapping)
    pub fn new_file() -> Self {
        Self {
            children: RwSem::new(Children::new()),
            xattrs: Xattrs::default(),
            xattr_pool: spin::Once::new(),
        }
    }

    /// Create directory data
    pub fn new_dir() -> Self {
        Self {
            children: RwSem::new(Children::new()),
            xattrs: Xattrs::default(),
            xattr_pool: spin::Once::new(),
        }
    }

    /// Symlink data (the target is the inode's `i_link`)
    pub fn new_symlink() -> Self {
        Self::new_dir()
    }
}

/// The xattr space of `inode`'s file system (None: not counted)
fn xattr_pool(inode: &Inode) -> Option<Arc<tmpfs::Acct>> {
    let sb = inode.superblock()?;
    tmpfs::with(sb, |t| t.xattr_pool())?
}

/// The inode's file system has xattrs: tmpfs does (Linux
/// CONFIG_TMPFS_XATTR: `user.*`, `security.*`, `trusted.*`), ramfs has
/// no xattr handlers (EOPNOTSUPP)
fn has_xattrs(inode: &Inode) -> bool {
    inode
        .superblock()
        .is_some_and(|sb| tmpfs::with(sb, |_| ()).is_some())
}

/// Namespace supported on tmpfs (Linux `shmem_xattr_handlers`):
/// `security.*` and `trusted.*` on any inode, `user.*` on regular files
/// and directories
fn tmpfs_xattr_ok(inode: &Inode, name: &[u8]) -> bool {
    if name.starts_with(b"security.") || name.starts_with(b"trusted.") {
        return true;
    }
    if name.starts_with(b"user.") {
        let mode = inode.mode();
        return mode.is_file() || mode.is_dir();
    }
    false
}

/// Take one of the file system's inodes (tmpfs: ENOSPC when none is
/// left, Linux shmem_reserve_inode; ramfs counts none)
fn reserve_inode(sb: &SuperBlock) -> Result<(), KernelError> {
    tmpfs::with(sb, |t| t.reserve_inode()).unwrap_or(Ok(()))
}

/// Give one back (Linux shmem_free_inode)
fn free_inode(sb: &SuperBlock) {
    tmpfs::with(sb, |t| t.free_inode());
}

/// `f` on the seals of `inode` if it is a tmpfs regular file (Linux
/// memfd_file_seals_ptr: shmem files only), else None
pub fn with_seals<R>(
    inode: &Inode,
    f: impl FnOnce(&core::sync::atomic::AtomicU32) -> R,
) -> Option<R> {
    (inode.mode().is_file() && inode.i_mapping().charged()).then(|| f(&inode.i_mapping().seals))
}

/// The seals of `inode` (0 for any but a tmpfs file): one load
fn seals(inode: &Inode) -> u32 {
    inode.i_mapping().seals.load(Ordering::Acquire)
}

/// One name of `inode` goes (Linux shmem_unlink): on tmpfs a name
/// beyond the first gives back the inode it took
fn drop_link(inode: &Inode) {
    if inode.get_nlink() > 1
        && !inode.mode().is_dir()
        && let Some(sb) = inode.superblock()
    {
        free_inode(sb);
    }
    inode.dec_nlink();
}

/// fallocate's allocation on tmpfs (Linux shmem_fallocate), the file
/// system's block limit `max` (0: none): the pages of [start, end),
/// ENOSPC at once if more than the whole limit
fn shmem_falloc(inode: &Inode, start: u64, end: u64, max: u64) -> Result<(), KernelError> {
    let ps = crate::mm::PAGE_SIZE;
    let aligned = end.checked_add(ps - 1).ok_or(KernelError::FileTooLarge)?;
    if max != 0 && aligned / ps - start / ps > max {
        return Err(KernelError::NoSpace);
    }
    filemap::falloc_range(inode, start, end)
}

/// Write guards for the source and target directories of a ramfs rename,
/// acquired once when they are the same directory and in pointer-address order
/// when distinct (inside VFS `lock_rename`).
enum RenameDirs<'a> {
    Same(crate::sync::RwSemWriteGuard<'a, Children>),
    Diff {
        old: crate::sync::RwSemWriteGuard<'a, Children>,
        new: crate::sync::RwSemWriteGuard<'a, Children>,
    },
}

impl<'a> RenameDirs<'a> {
    fn lock(old: &'a RamfsInodeData, new: &'a RamfsInodeData) -> Self {
        let old_p = core::ptr::from_ref::<RamfsInodeData>(old) as usize;
        let new_p = core::ptr::from_ref::<RamfsInodeData>(new) as usize;
        if old_p == new_p {
            Self::Same(old.children.write_nested(0))
        } else if old_p < new_p {
            let old = old.children.write_nested(0);
            let new = new.children.write_nested(1);
            Self::Diff { old, new }
        } else {
            let new = new.children.write_nested(0);
            let old = old.children.write_nested(1);
            Self::Diff { old, new }
        }
    }

    fn src(&self) -> &Children {
        match self {
            Self::Same(g) | Self::Diff { old: g, .. } => g,
        }
    }

    fn src_mut(&mut self) -> &mut Children {
        match self {
            Self::Same(g) | Self::Diff { old: g, .. } => g,
        }
    }

    fn dst(&self) -> &Children {
        match self {
            Self::Same(g) | Self::Diff { new: g, .. } => g,
        }
    }

    fn dst_mut(&mut self) -> &mut Children {
        match self {
            Self::Same(g) | Self::Diff { new: g, .. } => g,
        }
    }
}

/// Ramfs inode operations
pub struct RamfsInodeOps;

impl RamfsInodeOps {
    /// Update directory entries for a same- or cross-directory rename,
    /// returning `(source, replaced_or_exchanged_target)` for link-count and
    /// timestamp updates after releasing the directory locks (Linux
    /// `simple_rename` / `simple_rename_exchange`).
    fn rename_entries(
        &self,
        old_dir: &Inode,
        old_name: &[u8],
        new_dir: &InodeRef,
        new_name: &[u8],
        flags: u32,
    ) -> Result<(InodeRef, Option<InodeRef>), KernelError> {
        let noreplace = flags & RENAME_NOREPLACE != 0;
        let exchange = flags & RENAME_EXCHANGE != 0;
        let old_dir_data = old_dir.data::<RamfsInodeData>().ok_or(KernelError::Io)?;
        let new_dir_data = new_dir.data::<RamfsInodeData>().ok_or(KernelError::Io)?;

        let mut dirs = RenameDirs::lock(old_dir_data, new_dir_data);

        let source_inode = dirs
            .src()
            .get(old_name)
            .cloned()
            .ok_or(KernelError::NotFound)?;

        if exchange {
            let target_inode = dirs
                .dst()
                .get(new_name)
                .cloned()
                .ok_or(KernelError::NotFound)?;

            dirs.src_mut().remove(old_name);
            dirs.dst_mut().remove(new_name);
            dirs.src_mut()
                .insert(FileName::from(old_name), target_inode.clone());
            dirs.dst_mut()
                .insert(FileName::from(new_name), source_inode.clone());
            return Ok((source_inode, Some(target_inode)));
        }

        // Validate target BEFORE mutating either directory so NOREPLACE,
        // ENOTEMPTY, or Io errors leave both directories intact.
        if let Some(target) = dirs.dst().get(new_name) {
            if noreplace {
                return Err(KernelError::AlreadyExists);
            }
            if target.mode().is_dir() {
                let target_data = target.data::<RamfsInodeData>().ok_or(KernelError::Io)?;
                if !target_data.children.read_nested(2).is_empty() {
                    return Err(KernelError::DirectoryNotEmpty);
                }
            }
        }

        dirs.src_mut().remove(old_name);
        let old_target = dirs.dst_mut().remove(new_name);
        dirs.dst_mut()
            .insert(FileName::from(new_name), source_inode.clone());

        Ok((source_inode, old_target))
    }

    fn rmdir_entry(&self, dir: &Inode, name: &[u8], _d: &Dentry) -> Result<(), KernelError> {
        let dir_data = dir.data::<RamfsInodeData>().ok_or(KernelError::Io)?;

        // First, look up the target to check it's a directory and empty
        let target_inode = {
            let children = dir_data.children.read();
            children.get(name).cloned().ok_or(KernelError::NotFound)?
        };

        // Must be a directory
        if !target_inode.mode().is_dir() {
            return Err(KernelError::NotDirectory);
        }

        // Check if directory is empty
        let target_data = target_inode
            .data::<RamfsInodeData>()
            .ok_or(KernelError::Io)?;

        if !target_data.children.read().is_empty() {
            return Err(KernelError::DirectoryNotEmpty);
        }

        // Remove from parent directory
        let removed_inode = {
            let mut children = dir_data.children.write();
            children.remove(name).ok_or(KernelError::NotFound)?
        };

        // Linux shmem_rmdir, simple_rmdir: the directory's "." and its
        // ".." in the parent, then simple_unlink's times and link
        removed_inode.dec_nlink();
        dir.dec_nlink();
        crate::fs::libfs::simple_link_times(dir, &removed_inode);
        removed_inode.dec_nlink();

        Ok(())
    }

    /// The link counts a rename of `src` moves (Linux shmem_rename2,
    /// simple_rename, simple_rename_exchange), the entries renamed:
    /// a directory counts in its parent and a replaced directory loses
    /// its own two links, the first with its entry (`drop_link`)
    fn rename_nlink(
        old_dir: &Inode,
        new_dir: &Inode,
        src: &Inode,
        tgt: Option<&Inode>,
        exchange: bool,
    ) {
        let dir = src.mode().is_dir();
        match tgt {
            Some(t) if exchange => {
                if core::ptr::eq(old_dir, new_dir) || dir == t.mode().is_dir() {
                    return;
                }
                let (from, to) = if dir {
                    (old_dir, new_dir)
                } else {
                    (new_dir, old_dir)
                };
                from.dec_nlink();
                to.inc_nlink();
            }
            Some(t) if dir => {
                t.dec_nlink();
                old_dir.dec_nlink();
            }
            None if dir && !core::ptr::eq(old_dir, new_dir) => {
                old_dir.dec_nlink();
                new_dir.inc_nlink();
            }
            _ => {}
        }
    }
}

impl InodeOps for RamfsInodeOps {
    fn lookup(
        &self,
        dir: &Inode,
        name: &[u8],
        _flags: crate::fs::dentry::LookupBits,
    ) -> Result<crate::fs::inode::Found, KernelError> {
        let ramfs_data = dir.data::<RamfsInodeData>().ok_or(KernelError::Io)?;

        ramfs_data
            .children
            .read()
            .get(name)
            .cloned()
            .map(crate::fs::inode::Found::positive)
            .ok_or(KernelError::NotFound)
    }

    fn create(&self, dir: &Inode, name: &[u8], mode: InodeMode) -> Result<InodeRef, KernelError> {
        // Owner from the caller's fs ids (inode_init_owner)
        let (uid, gid, mode) = crate::fs::dac::init_owner(dir, mode);
        add_new(dir, name, Kind::File, mode, uid, gid, current_time()).inspect(|_| dir.touch_mc())
    }

    fn mknod(
        &self,
        dir: &Inode,
        name: &[u8],
        mode: InodeMode,
        rdev: DevId,
    ) -> Result<InodeRef, KernelError> {
        let (uid, gid, mode) = crate::fs::dac::init_owner(dir, mode);
        add_new(dir, name, Kind::Dev(rdev), mode, uid, gid, current_time())
            .inspect(|_| dir.touch_mc())
    }

    /// Linux ramfs_tmpfile, shmem_tmpfile (d_tmpfile drops the link);
    /// on tmpfs it takes an inode like any file
    fn tmpfile(&self, dir: &Inode, mode: InodeMode) -> Result<InodeRef, KernelError> {
        let sb = dir.superblock().ok_or(KernelError::Io)?;
        let (uid, gid, mode) = crate::fs::dac::init_owner(dir, mode);
        let inode = new_inode(sb, Kind::File, mode, uid, gid, current_time())?;
        inode.dec_nlink();
        Ok(inode)
    }

    fn mkdir(&self, dir: &Inode, name: &[u8], mode: InodeMode) -> Result<InodeRef, KernelError> {
        let (uid, gid, mode) = crate::fs::dac::init_owner(dir, mode);
        add_new(dir, name, Kind::Dir, mode, uid, gid, current_time()).inspect(|_| dir.touch_mc())
    }

    fn maps_cache(&self) -> bool {
        true
    }

    /// Linux `shmem_setattr` / `simple_setattr`: enforce `F_SEAL_EXEC` on
    /// mode changes and `F_SEAL_SHRINK` / `F_SEAL_GROW` on size changes.
    fn setattr(&self, inode: &InodeRef, attr: &crate::fs::inode::Iattr) -> Result<(), KernelError> {
        crate::fs::inode::setattr_prepare(inode, attr)?;
        let sl = seals(inode);
        if let Some(perm) = attr.mode
            && sl & crate::mm::cache::memfd::F_SEAL_EXEC != 0
            && (inode.mode().perm() ^ perm) & 0o111 != 0
        {
            return Err(KernelError::NotPermitted);
        }
        if let Some(length) = attr.size {
            if inode.mode().is_dir() {
                return Err(KernelError::IsDirectory);
            }
            let old = inode.get_size();
            if (length < old && sl & crate::mm::cache::memfd::F_SEAL_SHRINK != 0)
                || (length > old && sl & crate::mm::cache::memfd::F_SEAL_GROW != 0)
            {
                return Err(KernelError::NotPermitted);
            }
            filemap::truncate_setsize(inode, length);
        }
        crate::fs::inode::setattr_copy(inode, attr);
        Ok(())
    }

    /// tmpfs gets the inode back (Linux shmem_evict_inode ->
    /// shmem_free_inode); a superblock already gone counts nothing.
    /// Directory children are drained here so child `InodeRef`s drop
    /// synchronously in thread context rather than in `i_callback`.
    fn evict_inode(&self, inode: &Inode) {
        if let Some(d) = inode.data::<RamfsInodeData>() {
            let old = core::mem::replace(&mut *d.children.write(), Children::new());
            drop(old);
        }
        if let Some(sb) = inode.superblock() {
            free_inode(sb);
        }
    }

    /// The target, kept in the inode (Linux shmem_symlink's i_link)
    fn readlink(&self, inode: &Inode) -> Result<Vec<u8>, KernelError> {
        inode
            .i_link()
            .map(<[u8]>::to_vec)
            .ok_or(KernelError::InvalidArgument)
    }

    fn symlink(&self, dir: &Inode, name: &[u8], target: &[u8]) -> Result<InodeRef, KernelError> {
        // S_IFLNK | 0777, the target in the inode (Linux tmpfs keeps a
        // short one there, i_link, a long one in a page; here all, as
        // nothing in hk pages a symlink out)
        let (uid, gid, mode) = crate::fs::dac::init_owner(dir, InodeMode::symlink());
        let kind = Kind::Symlink(FileName::from(target));
        add_new(dir, name, kind, mode, uid, gid, current_time()).inspect(|_| dir.touch_mc())
    }

    fn link(&self, dir: &Inode, name: &[u8], target_inode: &InodeRef) -> Result<(), KernelError> {
        // Cannot hard link directories
        if target_inode.mode().is_dir() {
            return Err(KernelError::PermissionDenied); // EPERM
        }

        let dir_data = dir.data::<RamfsInodeData>().ok_or(KernelError::Io)?;

        // Check if name already exists
        if dir_data.children.read().contains_key(name) {
            return Err(KernelError::AlreadyExists);
        }

        // tmpfs counts each extra name as an inode (Linux shmem_link:
        // tmpfs dentries pin memory until unlinked); an O_TMPFILE file's
        // first name took its inode at creation
        if target_inode.get_nlink() > 0
            && let Some(sb) = dir.superblock()
        {
            reserve_inode(sb)?;
        }
        target_inode.inc_nlink();

        // Add new directory entry pointing to existing inode
        dir_data
            .children
            .write()
            .insert(FileName::from(name), target_inode.clone());
        crate::fs::libfs::simple_link_times(dir, target_inode);
        Ok(())
    }

    /// tmpfs's, as Linux shmem_fallocate: allocate (and charge) the
    /// pages, KEEP_SIZE and PUNCH_HOLE only; the cache is the only copy,
    /// so a hole reads back as zeroes. On success the file counts as
    /// modified (Linux file_modified). ramfs: EOPNOTSUPP.
    fn fallocate(
        &self,
        inode: &InodeRef,
        mode: i32,
        offset: u64,
        len: u64,
    ) -> Result<(), KernelError> {
        use crate::fs::fd::falloc_mode::{FALLOC_FL_KEEP_SIZE, FALLOC_FL_PUNCH_HOLE};
        // ramfs has no fallocate (Linux ramfs_file_operations)
        let max = inode.superblock().and_then(|sb| tmpfs::max_blocks(sb));
        let Some(max) = max else {
            return Err(KernelError::OperationNotSupported);
        };
        if mode & !(FALLOC_FL_KEEP_SIZE | FALLOC_FL_PUNCH_HOLE) != 0 {
            return Err(KernelError::OperationNotSupported);
        }
        let end = offset + len;
        let sl = seals(inode);
        if mode & FALLOC_FL_PUNCH_HOLE != 0 {
            // Linux shmem_fallocate: a write seal keeps the data
            use crate::mm::cache::memfd::{F_SEAL_FUTURE_WRITE, F_SEAL_WRITE};
            if sl & (F_SEAL_WRITE | F_SEAL_FUTURE_WRITE) != 0 {
                return Err(KernelError::NotPermitted);
            }
            // The whole range: pages fallocated with KEEP_SIZE may lie
            // past i_size (Linux shmem_truncate_range ignores it)
            filemap::punch_range(inode, offset, end);
        } else {
            inode.newsize_ok(end)?;
            if sl & crate::mm::cache::memfd::F_SEAL_GROW != 0 && end > inode.get_size() {
                return Err(KernelError::NotPermitted);
            }
            shmem_falloc(inode, offset, end, max)?;
            if mode & FALLOC_FL_KEEP_SIZE == 0 && end > inode.get_size() {
                inode.set_size(end);
            }
        }
        crate::fs::dac::remove_privs(inode);
        let now = current_time();
        inode.set_mtime(now);
        inode.set_ctime(now);
        Ok(())
    }

    fn unlink(&self, dir: &Inode, name: &[u8], _d: &Dentry) -> Result<(), KernelError> {
        let dir_data = dir.data::<RamfsInodeData>().ok_or(KernelError::Io)?;

        // Remove from directory
        let removed_inode = {
            let mut children = dir_data.children.write();
            children.remove(name).ok_or(KernelError::NotFound)?
        };

        // Linux simple_unlink: the times, then the link
        crate::fs::libfs::simple_link_times(dir, &removed_inode);
        // The inode goes with its last reference
        drop_link(&removed_inode);

        Ok(())
    }

    fn rename(
        &self,
        old_dir: &Inode,
        old_name: &[u8],
        new_dir: &InodeRef,
        new_name: &[u8],
        flags: u32,
    ) -> Result<(), KernelError> {
        let noreplace = flags & RENAME_NOREPLACE != 0;
        let exchange = flags & RENAME_EXCHANGE != 0;

        // No whiteouts (Linux simple_rename); NOREPLACE and EXCHANGE are
        // mutually exclusive
        if flags & !(RENAME_NOREPLACE | RENAME_EXCHANGE) != 0 || (noreplace && exchange) {
            return Err(KernelError::InvalidArgument);
        }
        let (src, tgt) = self.rename_entries(old_dir, old_name, new_dir, new_name, flags)?;
        if !exchange && let Some(ref t) = tgt {
            drop_link(t);
        }
        Self::rename_nlink(old_dir, new_dir, &src, tgt.as_deref(), exchange);
        crate::fs::libfs::simple_rename_timestamp(old_dir, new_dir, &src, tgt.as_deref());
        Ok(())
    }

    fn rmdir(&self, dir: &Inode, name: &[u8], d: &Dentry) -> Result<(), KernelError> {
        self.rmdir_entry(dir, name, d)
    }

    // Extended attribute operations

    fn getxattr(&self, inode: &Inode, name: &[u8], value: &mut [u8]) -> Result<usize, KernelError> {
        if !has_xattrs(inode) || !tmpfs_xattr_ok(inode, name) {
            return Err(KernelError::OperationNotSupported);
        }

        let ramfs_data = inode.data::<RamfsInodeData>().ok_or(KernelError::Io)?;

        // An empty buffer asks for the size; ERANGE if it is too short
        ramfs_data
            .xattrs
            .get(name, |a| {
                if value.is_empty() {
                    Ok(a.len())
                } else if value.len() < a.len() {
                    Err(KernelError::Range)
                } else {
                    value[..a.len()].copy_from_slice(a);
                    Ok(a.len())
                }
            })
            .ok_or(KernelError::NoData)?
    }

    fn setxattr(
        &self,
        inode: &Inode,
        name: &[u8],
        value: &[u8],
        flags: u32,
    ) -> Result<(), KernelError> {
        if !has_xattrs(inode) || !tmpfs_xattr_ok(inode, name) {
            return Err(KernelError::OperationNotSupported);
        }

        let ramfs_data = inode.data::<RamfsInodeData>().ok_or(KernelError::Io)?;

        // The value is copied before the lock, fallibly; its space is
        // taken from the file system's first (Linux
        // shmem_xattr_handler_set: ENOSPC), the replaced value's
        // returned after
        let v = crate::util::kmem::try_to_vec(value)?;
        let need = xattr_space(name, value.len());
        let pool = xattr_pool(inode);
        if let Some(p) = &pool {
            p.take_ispace(need)?;
            ramfs_data.xattr_pool.call_once(|| p.clone());
        }
        let r = ramfs_data.xattrs.set(name, v, flags, pool.is_some(), need);
        let back = match &r {
            Ok(old) => old.as_ref().map_or(0, |o| xattr_space(name, o.len())),
            Err(_) => need,
        };
        if let Some(p) = &pool {
            p.give_ispace(back);
        }
        r.map(|_| ())
    }

    fn listxattr(&self, inode: &Inode, list: &mut [u8]) -> Result<usize, KernelError> {
        // No xattrs on ramfs: an empty list (Linux vfs_listxattr with
        // no ->listxattr)
        if !has_xattrs(inode) {
            return Ok(0);
        }
        let ramfs_data = inode.data::<RamfsInodeData>().ok_or(KernelError::Io)?;

        let show_trusted = crate::task::capable(crate::task::CAP_SYS_ADMIN);
        ramfs_data.xattrs.list(list, show_trusted)
    }

    fn removexattr(&self, inode: &Inode, name: &[u8]) -> Result<(), KernelError> {
        if !has_xattrs(inode) || !tmpfs_xattr_ok(inode, name) {
            return Err(KernelError::OperationNotSupported);
        }

        let ramfs_data = inode.data::<RamfsInodeData>().ok_or(KernelError::Io)?;

        let pool = ramfs_data.xattr_pool.get();
        let old = ramfs_data.xattrs.remove(name, pool.is_some())?;
        if let Some(p) = pool {
            let n = xattr_space(name, old.value.len());
            p.give_ispace(n);
        }
        Ok(())
    }
}

/// Static ramfs inode ops
pub static RAMFS_INODE_OPS: RamfsInodeOps = RamfsInodeOps;

/// Ramfs file operations; tmpfs's (Linux shmem) read a hole without
/// caching a page and take O_DIRECT
pub struct RamfsFileOps {
    shmem: bool,
}

impl FileOps for RamfsFileOps {
    /// A tmpfs regular file (Linux shmem_file_open sets
    /// FMODE_CAN_ODIRECT; shmem_dir_operations and ramfs have no such
    /// open, ramfs_aops no ->direct_IO). No poll.
    fn f_mode(&self, file: &File) -> crate::fs::FMode {
        if self.shmem && file.get_inode().is_some_and(|i| i.mode().is_file()) {
            crate::fs::FMode::CAN_ODIRECT
        } else {
            crate::fs::FMode::empty()
        }
    }

    /// Regular files map their data (Linux generic_file_mmap);
    /// directories have no mmap
    fn mmap(
        &self,
        file: &File,
        _req: &crate::fs::MmapReq,
    ) -> Result<crate::fs::MmapSpec, KernelError> {
        match file.get_inode() {
            Some(i) if i.mode().is_dir() => Err(KernelError::NoDevice),
            _ => Ok(crate::fs::MmapSpec::page_cache()),
        }
    }

    /// Straight from the page cache (Linux filemap_read; tmpfs
    /// shmem_file_read_iter). No RWF_NOWAIT
    /// (EOPNOTSUPP): like Linux ramfs/tmpfs, no FMODE_NOWAIT.
    fn read_iter(
        &self,
        file: &File,
        to: &mut IovDest<'_>,
        at: Option<u64>,
        flags: RwFlags,
    ) -> Result<usize, KernelError> {
        if flags.nowait() {
            return Err(KernelError::OperationNotSupported);
        }
        let inode = file.get_inode().ok_or(KernelError::BadFd)?;
        let pos = at.unwrap_or_else(|| file.get_pos());
        let n = if self.shmem {
            filemap::read_iter_holes(&inode, to, pos)
        } else {
            filemap::read_iter(&inode, to, pos)
        }
        .map_err(read_err)?;
        if at.is_none() {
            file.advance_pos(n as u64);
        }
        Ok(n)
    }

    /// Linux generic_file_write_iter; takes i_rwsem via
    /// `generic_file_write_iter`. Out of memory after some bytes is a
    /// short write. No RWF_NOWAIT.
    fn write_iter(
        &self,
        file: &File,
        from: &mut IovSource<'_>,
        at: Option<u64>,
        flags: RwFlags,
    ) -> Result<usize, KernelError> {
        if flags.nowait() {
            return Err(KernelError::OperationNotSupported);
        }
        crate::fs::file::generic_file_write_iter(file, from, at, flags, |inode, from, pos| {
            filemap::write_iter(inode, from, pos).map_err(page_err)
        })
    }

    fn readdir(&self, file: &File, ctx: &mut DirContext<'_>) -> Result<(), KernelError> {
        let inode = file.get_inode().ok_or(KernelError::BadFd)?;
        if !inode.mode().is_dir() {
            return Err(KernelError::NotDirectory);
        }
        let ramfs_data = inode.data::<RamfsInodeData>().ok_or(KernelError::Io)?;

        // Parent directory (use same inode for root)
        let parent_ino = file
            .dentry
            .get_parent()
            .and_then(|p| p.get_inode())
            .map(|i| i.ino)
            .unwrap_or(inode.ino);
        if !ctx.emit_at(0, dot(b".", inode.ino)) || !ctx.emit_at(1, dot(b"..", parent_ino)) {
            return Ok(());
        }

        let children = ramfs_data.children.read();
        for (pos, name, child) in children.iter_from(ctx.pos) {
            let file_type = child.mode().file_type().unwrap_or(FileType::Regular);
            let e = DirEntry {
                ino: child.ino,
                file_type,
                name: name.to_vec(),
            };
            if !ctx.emit_at(pos, e) {
                break;
            }
        }
        Ok(())
    }
}

/// "." or ".." directory entry
fn dot(name: &[u8], ino: u64) -> DirEntry {
    DirEntry {
        ino,
        file_type: FileType::Directory,
        name: name.to_vec(),
    }
}

/// Static ramfs file ops
pub static RAMFS_FILE_OPS: RamfsFileOps = RamfsFileOps { shmem: false };

/// tmpfs file ops (Linux shmem_file_operations: shmem_file_read_iter
/// reads a hole as zeros)
pub static TMPFS_FILE_OPS: RamfsFileOps = RamfsFileOps { shmem: true };

/// Ramfs superblock operations
pub struct RamfsSuperOps;

impl SuperOps for RamfsSuperOps {
    /// Linux ramfs_mknod's d_make_persistent
    fn d_persistent(&self) -> bool {
        true
    }

    fn statfs(&self, _sb: &SuperBlock) -> Result<StatFs, KernelError> {
        Ok({
            StatFs {
                f_type: RAMFS_MAGIC,
                f_bsize: crate::mm::PAGE_SIZE,
                f_namelen: 255,
                ..StatFs::default()
            }
        })
    }
}

/// Static ramfs super ops
pub static RAMFS_SUPER_OPS: RamfsSuperOps = RamfsSuperOps;

/// Mount function for ramfs
pub(crate) fn ramfs_mount(
    fc: &crate::fs::superblock::FsContext<'_>,
) -> Result<crate::fs::superblock::SbLocked, KernelError> {
    let mode = root_mode(fc.data)?;
    crate::fs::superblock::get_tree_nodev(fc, &RAMFS_SUPER_OPS, |sb| fill_root(sb, mode, 0, 0))
}

/// ramfs's, tmpfs's and devtmpfs's dentry operations (Linux
/// simple_dentry_operations, which simple_lookup gives each dentry)
static SIMPLE_DENTRY_OPS: crate::fs::dentry::DentryOps = crate::fs::dentry::DentryOps {
    d_delete: Some(always_delete_dentry),
    ..crate::fs::dentry::DentryOps::NONE
};

/// Linux always_delete_dentry: a dentry goes at its last put; the
/// positive ones are pinned (`d_persistent`, Linux d_make_persistent's
/// reference: they never reach it), so only a negative one does
fn always_delete_dentry(d: &Dentry) -> bool {
    d.is_negative()
}

/// Give a new superblock its root directory (Linux ramfs_fill_super,
/// shmem_fill_super: d_make_root of a new directory inode), its
/// dentries simple_dentry_operations
pub(crate) fn fill_root(
    sb: &Arc<SuperBlock>,
    mode: u16,
    uid: Uid,
    gid: Gid,
) -> Result<(), KernelError> {
    sb.set_d_op(&SIMPLE_DENTRY_OPS);
    let inode = new_inode(
        sb,
        Kind::Dir,
        InodeMode::directory(mode),
        uid,
        gid,
        current_time(),
    )?;
    sb.set_root(crate::fs::DentryRef::new(Dentry::new_root(
        inode,
        Arc::downgrade(sb),
    ))?);
    Ok(())
}

/// ramfs's kill_sb (Linux ramfs_kill_sb): its fs_info (none here, its
/// options unkept), then kill_anon_super
fn ramfs_kill_sb(sb: &SuperBlock, g: crate::fs::superblock::SbUmount<'_>) {
    sb.kill_fs_info();
    crate::fs::superblock::kill_anon_super(sb, g);
}

/// Ramfs filesystem type
pub static RAMFS_TYPE: FileSystemType =
    FileSystemType::new_static("ramfs", 0, ramfs_mount, ramfs_kill_sb);

use crate::fs::inode::{Gid, Uid};

/// What a new ramfs inode is
enum Kind {
    File,
    Dir,
    /// The target, stored inline
    Symlink(FileName),
    /// A device, FIFO or socket node
    Dev(DevId),
}

/// A new inode of `sb` (Linux ramfs_get_inode, shmem_get_inode): on
/// tmpfs one of its inodes is taken first (ENOSPC), given back when the
/// inode goes (`evict_inode`), and it gets a random generation for its
/// file handles (Linux shmem_get_inode's get_random_u32)
fn new_inode(
    sb: &Arc<SuperBlock>,
    kind: Kind,
    mode: InodeMode,
    uid: Uid,
    gid: Gid,
    time: Timespec,
) -> Result<InodeRef, KernelError> {
    reserve_inode(sb)?;
    let (ino, w) = (sb.alloc_ino(), Some(sb));
    let ops = &RAMFS_INODE_OPS;
    let is_tmpfs = tmpfs::with(sb, |_| ()).is_some();
    let f_op: &'static dyn FileOps = if is_tmpfs {
        &TMPFS_FILE_OPS
    } else {
        &RAMFS_FILE_OPS
    };
    let mut i = match &kind {
        Kind::Dev(rdev) => Inode::new_device(ino, mode, uid, gid, *rdev, time, w, ops),
        Kind::Symlink(t) => Inode::new(ino, mode, uid, gid, t.len() as u64, time, w, ops),
        Kind::File | Kind::Dir => Inode::new(ino, mode, uid, gid, 0, time, w, ops).with_fop(f_op),
    };
    if is_tmpfs {
        i.i_generation = crate::random::get_random_u32();
    }
    let inode = Inode::alloc(i).inspect_err(|_| free_inode(sb))?;
    // From here the inode's drop gives the reservation back
    match kind {
        Kind::File => {
            inode.set_data(RamfsInodeData::new_file())?;
            file_mapping(sb, &inode);
        }
        Kind::Dir => {
            inode.set_data(RamfsInodeData::new_dir())?;
            // Two links, the second its "." (Linux ramfs_get_inode,
            // shmem_get_inode)
            inode.inc_nlink();
        }
        Kind::Symlink(t) => {
            // Before the inode is visible (Linux inode_set_cached_link)
            inode.set_link(t.into_vec().into_boxed_slice());
            inode.set_data(RamfsInodeData::new_symlink())?;
        }
        // Devices use the block or char layer, no ramfs data
        Kind::Dev(_) => {}
    }
    Ok(inode)
}

/// A new regular file of `sb` with permissions `perm`, in no directory,
/// owned by the caller's fsuid and fsgid (Linux shmem_get_inode for
/// shmem_file_setup: inode_init_owner with no directory)
pub fn new_file(sb: &Arc<SuperBlock>, perm: u16) -> Result<InodeRef, KernelError> {
    let (fsuid, fsgid) = crate::task::with_current_cred(|c| (c.fsuid.raw(), c.fsgid.raw()));
    let mode = InodeMode::regular(perm);
    new_inode(sb, Kind::File, mode, fsuid, fsgid, current_time())
}

/// Make a new inode and enter it in `dir` as `name` (EEXIST if taken):
/// the common part of create, mkdir, mknod, symlink. The caller holds
/// `dir`'s i_rwsem (or owns a directory nobody else sees yet).
fn add_new(
    dir: &Inode,
    name: &[u8],
    kind: Kind,
    mode: InodeMode,
    uid: Uid,
    gid: Gid,
    time: Timespec,
) -> Result<InodeRef, KernelError> {
    let sb = dir.superblock().ok_or(KernelError::Io)?;
    let dir_data = dir.data::<RamfsInodeData>().ok_or(KernelError::Io)?;
    if dir_data.children.read().contains_key(name) {
        return Err(KernelError::AlreadyExists);
    }
    let is_dir = matches!(kind, Kind::Dir);
    let inode = new_inode(sb, kind, mode, uid, gid, time)?;
    dir_data
        .children
        .write()
        .insert(FileName::from(name), inode.clone());
    if is_dir {
        // Its ".." (Linux ramfs_mkdir, shmem_mkdir)
        dir.inc_nlink();
    }
    Ok(inode)
}

/// `add_new` under the dentry `parent`, with the new child's dentry
fn add_dentry(
    parent: &DentryRef,
    name: &[u8],
    kind: Kind,
    mode: InodeMode,
    uid: Uid,
    gid: Gid,
    time: Timespec,
) -> Result<DentryRef, KernelError> {
    let dir = parent.get_inode().ok_or(KernelError::NotFound)?;
    let inode = add_new(&dir, name, kind, mode, uid, gid, time)?;
    Dentry::alloc(parent, name, Some(inode))
}

/// Linux `ramfs_fs_parameters`.
const OPT_SPECS: &[crate::fs::fs_parse::OptSpec] =
    &[crate::fs::fs_parse::OptSpec::octal_mode("mode")];

/// The root's mode from ramfs options (Linux ramfs_parse_param):
/// `mode=` in octal (fsparam_u32oct: kstrtouint, base 8; EINVAL if it
/// is not that), its permission bits kept; default 0755. Other options
/// are ignored, as Linux ramfs does
fn root_mode(opts: &[u8]) -> Result<u16, KernelError> {
    use crate::fs::fs_parse::{OptVal, UnknownOptPolicy, fs_parse_bytes};

    let mut mode = 0o755;
    fs_parse_bytes(opts, OPT_SPECS, UnknownOptPolicy::Ignore, |k, v| {
        if let ("mode", OptVal::OctalMode(m)) = (k, v) {
            mode = m;
        }
        Ok(())
    })?;
    Ok(mode)
}

/// Create a directory in ramfs with default ownership (root:root, mode 0755)
pub fn ramfs_create_dir(parent: &DentryRef, name: &[u8]) -> Result<DentryRef, KernelError> {
    let mode = InodeMode::directory(0o755);
    add_dentry(parent, name, Kind::Dir, mode, 0, 0, current_time())
}

/// Create a file in ramfs with initial content, ownership, and explicit timestamp
pub fn ramfs_create_file_with_timestamp(
    parent: &DentryRef,
    name: &[u8],
    content: &[u8],
    mode: InodeMode,
    uid: Uid,
    gid: Gid,
    mtime: Timespec,
) -> Result<DentryRef, KernelError> {
    let dir = parent.get_inode().ok_or(KernelError::NotFound)?;
    let dir_data = dir.data::<RamfsInodeData>().ok_or(KernelError::Io)?;
    if dir_data.children.read().contains_key(name) {
        return Err(KernelError::AlreadyExists);
    }
    // Filled before it is entered: a failure leaves no partial file
    let sb = dir.superblock().ok_or(KernelError::Io)?;
    let inode = new_inode(sb, Kind::File, mode, uid, gid, mtime)?;
    fill_pages(&inode, content)?;
    inode.set_size(content.len() as u64);
    dir_data
        .children
        .write()
        .insert(FileName::from(name), inode.clone());
    Dentry::alloc(parent, name, Some(inode))
}

/// Write `content` at offset 0 of a ramfs file's pages
fn fill_pages(inode: &Inode, content: &[u8]) -> Result<(), KernelError> {
    let n = filemap::perform_write(inode, content, 0).map_err(page_err)?;
    if n < content.len() {
        return Err(KernelError::NoSpace);
    }
    Ok(())
}

/// Give an existing (empty) ramfs regular file `content`: the body a
/// hard-linked initramfs entry brings after its first name was made
pub fn ramfs_fill_file(inode: &Inode, content: &[u8]) -> Result<(), KernelError> {
    if inode.data::<RamfsInodeData>().is_none() {
        return Err(KernelError::Io);
    }
    if inode.mode().is_symlink() || inode.mode().is_dir() {
        return Err(KernelError::InvalidArgument);
    }
    fill_pages(inode, content)?;
    inode.set_size(content.len() as u64);
    Ok(())
}

/// Create a directory in ramfs with ownership and explicit timestamp
pub fn ramfs_create_dir_with_timestamp(
    parent: &DentryRef,
    name: &[u8],
    mode: InodeMode,
    uid: Uid,
    gid: Gid,
    mtime: Timespec,
) -> Result<DentryRef, KernelError> {
    add_dentry(parent, name, Kind::Dir, mode, uid, gid, mtime)
}

/// Create nested directory path in ramfs with specified ownership and timestamp.
pub fn ramfs_mkpath_with_timestamp(
    root: &DentryRef,
    path: &[u8],
    uid: Uid,
    gid: Gid,
    mtime: Timespec,
) -> Result<DentryRef, KernelError> {
    let mut current = root.clone();

    for component in path.split(|&c| c == b'/').filter(|s| !s.is_empty()) {
        // An existing component, found by the file system (the dcache
        // may hold a negative dentry or none): must be a directory
        let none = crate::fs::dentry::LookupBits::empty();
        if let Ok(child) = crate::fs::namei::lookup_one(&current, component, none) {
            if child.get_inode().is_some_and(|i| !i.mode().is_dir()) {
                return Err(KernelError::NotDirectory);
            }
            current = child;
        } else {
            // Create the directory with specified ownership and timestamp
            current = ramfs_create_dir_with_timestamp(
                &current,
                component,
                InodeMode::directory(0o755),
                uid,
                gid,
                mtime,
            )?;
        }
    }

    Ok(current)
}

/// Create a symlink in ramfs with ownership and explicit timestamp
pub fn ramfs_create_symlink_with_timestamp(
    parent: &DentryRef,
    name: &[u8],
    target: &[u8],
    uid: Uid,
    gid: Gid,
    mtime: Timespec,
) -> Result<DentryRef, KernelError> {
    let kind = Kind::Symlink(FileName::from(target));
    add_dentry(parent, name, kind, InodeMode::symlink(), uid, gid, mtime)
}

/// Create the block device node `name` (device `rdev`, permissions
/// `mode`, owned by root) in `parent`
pub fn ramfs_create_blkdev(
    parent: &DentryRef,
    name: &[u8],
    rdev: DevId,
    mode: u16,
) -> Result<DentryRef, KernelError> {
    let mode = InodeMode::blockdev(mode);
    add_dentry(parent, name, Kind::Dev(rdev), mode, 0, 0, current_time())
}

/// Create the character device node `name` (device `rdev`, permissions
/// `mode`, owned by root) in `parent`
pub fn ramfs_create_chrdev(
    parent: &DentryRef,
    name: &[u8],
    rdev: DevId,
    mode: u16,
) -> Result<DentryRef, KernelError> {
    let mode = InodeMode::chardev(mode);
    add_dentry(parent, name, Kind::Dev(rdev), mode, 0, 0, current_time())
}

#[cfg(test)]
mod tests {
    use super::root_mode;
    use crate::fs::KernelError;

    /// `mode=` as Linux fsparam_u32oct and ramfs_parse_param:
    /// kstrtouint base 8, then the permission bits kept
    #[test]
    fn root_mode_is_octal() {
        assert_eq!(root_mode(b""), Ok(0o755));
        assert_eq!(root_mode(b"size=1m,mode=1777"), Ok(0o1777));
        assert_eq!(root_mode(b"mode=0700"), Ok(0o700));
        assert_eq!(root_mode(b"mode=+700"), Ok(0o700));
        assert_eq!(root_mode(b"mode=200755"), Ok(0o755));
        for bad in [&b"mode="[..], b"mode", b"mode=8", b"mode=0x1ff", b"mode=-1"] {
            assert_eq!(root_mode(bad), Err(KernelError::InvalidArgument));
        }
        assert_eq!(
            root_mode(b"mode=40000000000"),
            Err(KernelError::InvalidArgument)
        );
    }

    #[test]
    fn unified_rename_same_and_cross_dir() {
        use super::*;
        use crate::fs::dentry::LookupBits;

        let fc = crate::fs::superblock::FsContext::new(&RAMFS_TYPE, b"");
        let sb = ramfs_mount(&fc).unwrap().unlock();
        let root_ino = sb.root.read().clone().unwrap().get_inode().unwrap();
        let ops = &RAMFS_INODE_OPS;

        let lookup_ino = |dir: &Inode, name: &[u8]| -> Option<InodeRef> {
            ops.lookup(dir, name, LookupBits::empty())
                .ok()
                .and_then(|f| f.inode)
        };

        let d1 = ops
            .mkdir(&root_ino, b"d1", InodeMode::directory(0o755))
            .unwrap();
        let d2 = ops
            .mkdir(&root_ino, b"d2", InodeMode::directory(0o755))
            .unwrap();
        let f1 = ops.create(&d1, b"f1", InodeMode::regular(0o644)).unwrap();
        let f2 = ops.create(&d1, b"f2", InodeMode::regular(0o644)).unwrap();
        let sub = ops.mkdir(&d1, b"sub", InodeMode::directory(0o755)).unwrap();
        let nonempty = ops
            .mkdir(&d2, b"nonempty", InodeMode::directory(0o755))
            .unwrap();
        let _child = ops
            .create(&nonempty, b"x", InodeMode::regular(0o644))
            .unwrap();

        // Same-dir RENAME_NOREPLACE fails and leaves both intact.
        assert_eq!(
            ops.rename(&d1, b"f1", &d1, b"f2", RENAME_NOREPLACE),
            Err(KernelError::AlreadyExists)
        );
        assert_eq!(lookup_ino(&d1, b"f1").unwrap().ino, f1.ino);
        assert_eq!(lookup_ino(&d1, b"f2").unwrap().ino, f2.ino);

        // Same-dir RENAME_EXCHANGE swaps f1 and f2.
        ops.rename(&d1, b"f1", &d1, b"f2", RENAME_EXCHANGE).unwrap();
        assert_eq!(lookup_ino(&d1, b"f1").unwrap().ino, f2.ino);
        assert_eq!(lookup_ino(&d1, b"f2").unwrap().ino, f1.ino);

        // Cross-dir rename onto non-empty directory fails with ENOTEMPTY and preserves both.
        assert_eq!(
            ops.rename(&d1, b"sub", &d2, b"nonempty", 0),
            Err(KernelError::DirectoryNotEmpty)
        );
        assert_eq!(lookup_ino(&d1, b"sub").unwrap().ino, sub.ino);
        assert_eq!(lookup_ino(&d2, b"nonempty").unwrap().ino, nonempty.ino);

        // Cross-dir directory move updates parent nlinks (d1: 3->2, d2: 3->4).
        assert_eq!(d1.get_nlink(), 3);
        assert_eq!(d2.get_nlink(), 3);
        ops.rename(&d1, b"sub", &d2, b"sub_moved", 0).unwrap();
        assert!(lookup_ino(&d1, b"sub").is_none());
        assert_eq!(lookup_ino(&d2, b"sub_moved").unwrap().ino, sub.ino);
        assert_eq!(d1.get_nlink(), 2);
        assert_eq!(d2.get_nlink(), 4);

        // Cross-dir RENAME_EXCHANGE between file (d1/f1) and dir (d2/sub_moved) moves nlink back.
        ops.rename(&d1, b"f1", &d2, b"sub_moved", RENAME_EXCHANGE)
            .unwrap();
        assert_eq!(lookup_ino(&d1, b"f1").unwrap().ino, sub.ino);
        assert_eq!(lookup_ino(&d2, b"sub_moved").unwrap().ino, f2.ino);
        assert_eq!(d1.get_nlink(), 3);
        assert_eq!(d2.get_nlink(), 3);

        // Cross-dir replace of file decrements replaced file's nlink to 0.
        assert_eq!(f2.get_nlink(), 1);
        ops.rename(&d1, b"f2", &d2, b"sub_moved", 0).unwrap();
        assert!(lookup_ino(&d1, b"f2").is_none());
        assert_eq!(lookup_ino(&d2, b"sub_moved").unwrap().ino, f1.ino);
        assert_eq!(f2.get_nlink(), 0);
    }
}
