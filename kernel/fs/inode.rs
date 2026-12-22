//! Inode - file/directory object representation
//!
//! Following Linux VFS design, an inode represents a file object
//! independent of its name(s) in the directory tree.

use alloc::boxed::Box;
use alloc::sync::Arc;
use core::mem::ManuallyDrop;
use core::ptr::NonNull;

use crate::sync::rcu::RcuHead;
use crate::sync::{Spinlock, SpinlockGuard};
use crate::util::kalloc::{try_box, try_box_uninit};
use crate::util::list;
use ::core::sync::atomic::{AtomicI64, AtomicU16, AtomicU32, AtomicU64, Ordering};

use crate::sync::RwSem;
use crate::sync::waitqueue::var_waitqueue;

use super::KernelError;
use super::superblock::SuperBlock;

// Re-export device types from chardev module
pub use crate::fs::chardev::DevId;

use crate::task::Cred;
/// Raw filesystem / on-disk user ID (converted at the DAC / `Cred` boundary).
pub type Uid = u32;
/// Raw filesystem / on-disk group ID (converted at the DAC / `Cred` boundary).
pub type Gid = u32;

/// Re-export Timespec from time module
pub use crate::time::Timespec;

/// Unique inode identifier within a filesystem
pub type InodeId = u64;

/// File type bits (matches Linux S_IFMT)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum FileType {
    /// Regular file
    Regular = 0o100000,
    /// Directory
    Directory = 0o040000,
    /// Symbolic link
    Symlink = 0o120000,
    /// Character device
    CharDev = 0o020000,
    /// Block device
    BlockDev = 0o060000,
    /// FIFO (named pipe)
    Fifo = 0o010000,
    /// Socket
    Socket = 0o140000,
}

impl FileType {
    /// Convert from raw mode bits
    pub fn from_mode(mode: u16) -> Option<Self> {
        match mode & 0o170000 {
            0o100000 => Some(FileType::Regular),
            0o040000 => Some(FileType::Directory),
            0o120000 => Some(FileType::Symlink),
            0o020000 => Some(FileType::CharDev),
            0o060000 => Some(FileType::BlockDev),
            0o010000 => Some(FileType::Fifo),
            0o140000 => Some(FileType::Socket),
            _ => None,
        }
    }
}

/// Inode mode (file type + permissions)
#[derive(Debug, Clone, Copy)]
pub struct InodeMode(pub u16);

impl InodeMode {
    /// Create mode for a regular file with given permissions
    pub fn regular(perm: u16) -> Self {
        Self((FileType::Regular as u16) | (perm & 0o7777))
    }

    /// Create mode for a directory with given permissions
    pub fn directory(perm: u16) -> Self {
        Self((FileType::Directory as u16) | (perm & 0o7777))
    }

    /// Create mode for a symlink
    pub fn symlink() -> Self {
        Self((FileType::Symlink as u16) | 0o777)
    }

    /// Get the file type
    pub fn file_type(&self) -> Option<FileType> {
        FileType::from_mode(self.0)
    }

    /// Check if this is a directory
    pub fn is_dir(&self) -> bool {
        self.file_type() == Some(FileType::Directory)
    }

    /// Check if this is a regular file
    pub fn is_file(&self) -> bool {
        self.file_type() == Some(FileType::Regular)
    }

    /// Check if this is a symlink
    pub fn is_symlink(&self) -> bool {
        self.file_type() == Some(FileType::Symlink)
    }

    /// Check if this is a character device
    pub fn is_chrdev(&self) -> bool {
        self.file_type() == Some(FileType::CharDev)
    }

    /// Check if this is a block device
    pub fn is_blkdev(&self) -> bool {
        self.file_type() == Some(FileType::BlockDev)
    }

    /// Check if this is a FIFO (named pipe)
    pub fn is_fifo(&self) -> bool {
        self.file_type() == Some(FileType::Fifo)
    }

    /// Check if this is a socket
    pub fn is_socket(&self) -> bool {
        self.file_type() == Some(FileType::Socket)
    }

    /// Check if this is any device (char or block)
    pub fn is_device(&self) -> bool {
        self.is_chrdev() || self.is_blkdev()
    }

    /// Create mode for a character device with given permissions
    pub fn chardev(perm: u16) -> Self {
        Self((FileType::CharDev as u16) | (perm & 0o7777))
    }

    /// Create mode for a block device with given permissions
    pub fn blockdev(perm: u16) -> Self {
        Self((FileType::BlockDev as u16) | (perm & 0o7777))
    }

    /// Create mode for a FIFO (named pipe) with given permissions
    pub fn fifo(perm: u16) -> Self {
        Self((FileType::Fifo as u16) | (perm & 0o7777))
    }

    /// Create mode for a socket with given permissions
    pub fn socket(perm: u16) -> Self {
        Self((FileType::Socket as u16) | (perm & 0o7777))
    }

    /// Get permission bits (lower 12 bits)
    pub fn perm(&self) -> u16 {
        self.0 & 0o7777
    }

    /// Get raw mode value
    pub fn raw(&self) -> u16 {
        self.0
    }
}

/// What following a symlink gives (Linux ->get_link)
pub enum Link {
    /// The path to walk on with
    Text(alloc::vec::Vec<u8>),
    /// The object a magic link leads to (Linux nd_jump_link)
    Jump(super::Path),
}

/// What a directory's lookup found (Linux ->lookup's d_splice_alias
/// of the dentry it was given, with its d_time / d_fsdata set first)
pub struct Found {
    /// The inode; None: no such name, kept as a negative dentry
    pub inode: Option<InodeRef>,
    /// The new dentry's `d_time`, what the filesystem's d_revalidate
    /// checks (vfat's directory version, kernfs's revision)
    pub d_time: u64,
}

impl Found {
    /// Positive lookup result with `d_time = 0`
    #[inline]
    pub fn positive(inode: InodeRef) -> Self {
        Self {
            inode: Some(inode),
            d_time: 0,
        }
    }

    /// Positive lookup result stamped with `d_time`
    #[inline]
    pub fn positive_at(inode: InodeRef, d_time: u64) -> Self {
        Self {
            inode: Some(inode),
            d_time,
        }
    }

    /// Negative dentry lookup result stamped with `d_time`
    #[inline]
    pub fn negative(d_time: u64) -> Self {
        Self {
            inode: None,
            d_time,
        }
    }
}

/// Attribute change request (Linux `struct iattr`).
///
/// Passed through [`notify_change`] to [`InodeOps::setattr`], unifying chmod,
/// chown, utimes/utimensat, and truncate/`O_TRUNC` onto one VFS interface.
#[derive(Debug, Clone, Copy, Default)]
pub struct Iattr {
    /// New permission bits (lower 12 bits; file type `S_IFMT` is preserved) (`ATTR_MODE`)
    pub mode: Option<u16>,
    /// New owner UID (`ATTR_UID`)
    pub uid: Option<Uid>,
    /// New owner GID (`ATTR_GID`)
    pub gid: Option<Gid>,
    /// New file size (`ATTR_SIZE`)
    pub size: Option<u64>,
    /// New access time (`ATTR_ATIME`)
    pub atime: Option<Timespec>,
    /// New modification time (`ATTR_MTIME`)
    pub mtime: Option<Timespec>,
    /// New status change time (`ATTR_CTIME`)
    pub ctime: Option<Timespec>,
    /// Explicit user-supplied atime (`ATTR_ATIME_SET` / `ATTR_TIMES_SET`)
    pub atime_set: bool,
    /// Explicit user-supplied mtime (`ATTR_MTIME_SET` / `ATTR_TIMES_SET`)
    pub mtime_set: bool,
    /// Touch-style timestamp update (`ATTR_TOUCH`: `utimes(..., NULL)` or both `UTIME_NOW`)
    pub touch: bool,
    /// Clear set-user-ID bit (`ATTR_KILL_SUID`)
    pub kill_suid: bool,
    /// Clear set-group-ID bit (`ATTR_KILL_SGID`)
    pub kill_sgid: bool,
    /// Clear `security.capability` file capabilities (`ATTR_KILL_PRIV`)
    pub kill_priv: bool,
    /// Bypass permission checks in [`setattr_prepare`] (`ATTR_FORCE`)
    pub force: bool,
    /// Attribute change comes from `open(..., O_TRUNC)` (`ATTR_OPEN`)
    pub open: bool,
}

/// Inode operations trait - filesystem-specific behavior
pub trait InodeOps: Send + Sync {
    /// Look up child `name` in directory `dir` (Linux `i_op->lookup`).
    ///
    /// Filesystems that cache negative dentries (vfat, kernfs, cgroupfs, ext4)
    /// return `Ok(Found::negative(d_time))`; filesystems that do not return
    /// `Err(KernelError::NotFound)`. `flags` carries the walk's [`LookupBits`]
    /// (e.g., `LookupBits::AUTOMOUNT` for traversal lookups that may trigger
    /// autofs indirect mounts, `LookupBits::CREATE` / `LookupBits::RENAME_TARGET`).
    fn lookup(
        &self,
        dir: &Inode,
        name: &[u8],
        flags: super::dentry::LookupBits,
    ) -> Result<Found, KernelError>;

    /// A directory that is permanently empty (Linux is_empty_dir_inode:
    /// make_empty_dir_inode's operations), so a mount on it hides
    /// nothing. Default no.
    fn is_empty_dir(&self, _inode: &Inode) -> bool {
        false
    }

    /// Access check for `mask` (MAY_* bits) by `cred` (Linux
    /// ->permission). With MAY_NOT_BLOCK an RCU walk asks, as for
    /// `DentryOps::d_revalidate`'s LOOKUP_RCU. Default: generic_permission (mode bits plus
    /// capability overrides); /proc/sys overrides it with sysctl_perm.
    fn permission(&self, inode: &Inode, cred: &Cred, mask: u32) -> Result<(), KernelError> {
        super::dac::generic_permission(cred, inode, mask)
    }

    /// A time update (Linux ->update_time, else generic_update_time):
    /// atime, or mtime and ctime, become `now`. A filesystem with
    /// coarser times or times of its own on disk overrides it (vfat).
    fn update_time(&self, inode: &Inode, what: TimeUpdate, now: Timespec) {
        generic_update_time(inode, what, now);
    }

    /// Apply attribute changes under exclusive `i_rwsem` (Linux `i_op->setattr`):
    /// handles chmod, chown, utimes/utimensat, and truncate/`O_TRUNC`.
    /// Default: [`simple_setattr`] (`setattr_prepare` + reject size + `setattr_copy`).
    fn setattr(&self, inode: &InodeRef, attr: &Iattr) -> Result<(), KernelError> {
        simple_setattr(inode, attr)
    }

    /// Create a new file in a directory
    fn create(&self, dir: &Inode, name: &[u8], mode: InodeMode) -> Result<InodeRef, KernelError> {
        let _ = (dir, name, mode);
        Err(KernelError::OperationNotSupported)
    }

    /// A new regular file of `dir`'s file system with no name (nlink 0)
    /// for O_TMPFILE (Linux ->tmpfile); default EOPNOTSUPP
    fn tmpfile(&self, dir: &Inode, mode: InodeMode) -> Result<InodeRef, KernelError> {
        let _ = (dir, mode);
        Err(KernelError::OperationNotSupported)
    }

    /// Create a new directory
    fn mkdir(&self, dir: &Inode, name: &[u8], mode: InodeMode) -> Result<InodeRef, KernelError> {
        let _ = (dir, name, mode);
        Err(KernelError::OperationNotSupported)
    }

    /// Create a character or block device node (Linux i_op->mknod)
    fn mknod(
        &self,
        dir: &Inode,
        name: &[u8],
        mode: InodeMode,
        rdev: DevId,
    ) -> Result<InodeRef, KernelError> {
        let _ = (dir, name, mode, rdev);
        Err(KernelError::OperationNotSupported)
    }

    /// Remove file `name`, whose dentry is `d` (Linux ->unlink(dir,
    /// dentry): a file system may stamp the dentry, which the VFS then
    /// makes negative or drops)
    fn unlink(
        &self,
        dir: &Inode,
        name: &[u8],
        d: &super::dentry::Dentry,
    ) -> Result<(), KernelError> {
        let _ = (dir, name, d);
        Err(KernelError::OperationNotSupported)
    }

    /// Remove directory `name`, whose dentry is `d` (Linux ->rmdir, as
    /// [`InodeOps::unlink`])
    fn rmdir(
        &self,
        dir: &Inode,
        name: &[u8],
        d: &super::dentry::Dentry,
    ) -> Result<(), KernelError> {
        let _ = (dir, name, d);
        Err(KernelError::OperationNotSupported)
    }

    /// Read the target of a symbolic link
    fn readlink(&self, inode: &Inode) -> Result<alloc::vec::Vec<u8>, KernelError> {
        let _ = inode;
        Err(KernelError::OperationNotSupported)
    }

    /// Follow symlink `inode` (Linux ->get_link; never asked of one
    /// with an `i_link`): its text, or for a magic link the object it
    /// jumps to (nd_jump_link), which RESOLVE_NO_MAGICLINKS refuses
    /// (ELOOP) and a scoped walk never takes (EXDEV). With `rcu` an RCU
    /// walk asks (Linux get_link with a NULL dentry): `inode` is
    /// borrowed as for `DentryOps::d_revalidate`'s LOOKUP_RCU, nothing may
    /// sleep, and
    /// ECHILD sends the walk to ref mode to ask again. Default: ECHILD
    /// in RCU mode, else the text `readlink` gives; procfs's fd, cwd,
    /// root, exe and namespace links jump.
    fn get_link(&self, inode: &Inode, rcu: bool) -> Result<Link, KernelError> {
        if rcu {
            return Err(KernelError::NoChild);
        }
        Ok(Link::Text(self.readlink(inode)?))
    }

    /// Create a symbolic link
    fn symlink(&self, dir: &Inode, name: &[u8], target: &[u8]) -> Result<InodeRef, KernelError> {
        let _ = (dir, name, target);
        Err(KernelError::OperationNotSupported)
    }

    /// Create a hard link (new directory entry pointing to existing inode)
    fn link(&self, dir: &Inode, name: &[u8], inode: &InodeRef) -> Result<(), KernelError> {
        let _ = (dir, name, inode);
        Err(KernelError::OperationNotSupported)
    }

    /// Rename a file or directory
    ///
    /// Moves the entry named `old_name` from `old_dir` to `new_dir` with name `new_name`.
    /// If `new_name` already exists in `new_dir`, it is replaced (unless flags prevent it).
    ///
    /// # Arguments
    /// * `old_dir` - Source directory inode
    /// * `old_name` - Name of entry to rename
    /// * `new_dir` - Destination directory inode
    /// * `new_name` - New name for the entry
    /// * `flags` - RENAME_* flags (NOREPLACE, EXCHANGE, etc.)
    fn rename(
        &self,
        old_dir: &Inode,
        old_name: &[u8],
        new_dir: &InodeRef,
        new_name: &[u8],
        flags: u32,
    ) -> Result<(), KernelError> {
        let _ = (old_dir, old_name, new_dir, new_name, flags);
        Err(KernelError::OperationNotSupported)
    }

    /// Preallocate or punch a range (Linux f_op->fallocate), called by
    /// sys_fallocate under i_rwsem after vfs_fallocate's checks.
    /// Default: not supported (EOPNOTSUPP), as Linux for a filesystem
    /// without the op.
    fn fallocate(
        &self,
        inode: &InodeRef,
        mode: i32,
        offset: u64,
        len: u64,
    ) -> Result<(), KernelError> {
        let _ = (inode, mode, offset, len);
        Err(KernelError::OperationNotSupported)
    }

    /// MAP_SHARED mappings of the file map its page cache (`i_data`,
    /// `filemap::fault`) rather than private copies
    fn maps_cache(&self) -> bool {
        false
    }

    /// The last reference to the inode is gone (Linux ->evict_inode):
    /// release what the object still owns, e.g. the blocks of an
    /// unlinked file. Called from the inode's teardown (`evict`), where
    /// the last reference goes: a context that may sleep (Linux iput's
    /// might_sleep), so it may do I/O.
    fn evict_inode(&self, inode: &Inode) {
        let _ = inode;
    }

    /// Whether stat may report on the inode at all (the error a Linux
    /// ->getattr returns before filling anything). Default yes; procfs
    /// hides a hidepid=invisible process (ENOENT).
    fn getattr_ok(&self, inode: &Inode) -> Result<(), KernelError> {
        let _ = inode;
        Ok(())
    }

    /// The attributes stat reports (Linux ->getattr); default
    /// `generic_fillattr`
    fn getattr(&self, inode: &Inode) -> InodeAttr {
        generic_fillattr(inode)
    }

    // =========================================================================
    // Extended attribute operations
    // =========================================================================

    /// Get an extended attribute value
    ///
    /// # Arguments
    /// * `inode` - The inode to get the attribute from
    /// * `name` - The attribute name (e.g., "user.foo")
    /// * `value` - Buffer to store the attribute value (empty to query size)
    ///
    /// # Returns
    /// The size of the attribute value on success.
    /// If `value` is empty, returns the size that would be needed.
    fn getxattr(&self, inode: &Inode, name: &[u8], value: &mut [u8]) -> Result<usize, KernelError> {
        let _ = (inode, name, value);
        Err(KernelError::OperationNotSupported)
    }

    /// Set an extended attribute value
    ///
    /// # Arguments
    /// * `inode` - The inode to set the attribute on
    /// * `name` - The attribute name (e.g., "user.foo")
    /// * `value` - The attribute value
    /// * `flags` - XATTR_CREATE (fail if exists) or XATTR_REPLACE (fail if not exists)
    fn setxattr(
        &self,
        inode: &Inode,
        name: &[u8],
        value: &[u8],
        flags: u32,
    ) -> Result<(), KernelError> {
        let _ = (inode, name, value, flags);
        Err(KernelError::OperationNotSupported)
    }

    /// List extended attribute names
    ///
    /// # Arguments
    /// * `inode` - The inode to list attributes from
    /// * `list` - Buffer to store null-separated attribute names (empty to query size)
    ///
    /// # Returns
    /// The total size of all attribute names (including null terminators).
    /// If `list` is empty, returns the size that would be needed.
    fn listxattr(&self, inode: &Inode, list: &mut [u8]) -> Result<usize, KernelError> {
        let _ = (inode, list);
        Err(KernelError::OperationNotSupported)
    }

    /// Remove an extended attribute
    ///
    /// # Arguments
    /// * `inode` - The inode to remove the attribute from
    /// * `name` - The attribute name to remove
    fn removexattr(&self, inode: &Inode, name: &[u8]) -> Result<(), KernelError> {
        let _ = (inode, name);
        Err(KernelError::OperationNotSupported)
    }
}

/// Inode attributes returned by getattr
#[derive(Debug, Clone)]
pub struct InodeAttr {
    pub ino: InodeId,
    pub mode: InodeMode,
    pub uid: Uid,
    pub gid: Gid,
    pub size: u64,
    pub nlink: u32,
    /// Device ID for character/block devices (major/minor)
    pub rdev: DevId,
    /// Last access time
    pub atime: Timespec,
    /// Last modification time
    pub mtime: Timespec,
    /// Last status change time
    pub ctime: Timespec,
    /// Preferred I/O size (Linux kstat.blksize)
    pub blksize: u32,
    /// 512-byte blocks allocated (Linux kstat.blocks)
    pub blocks: u64,
}

/// The attributes as the inode holds them (Linux generic_fillattr);
/// timestamps read lock-free. The block size is the page size, every hk
/// file system's i_blocksize; the blocks are the size's.
pub fn generic_fillattr(inode: &Inode) -> InodeAttr {
    InodeAttr {
        ino: inode.ino,
        mode: inode.mode(),
        uid: inode.uid(),
        gid: inode.gid(),
        size: inode.get_size(),
        nlink: inode.get_nlink(),
        rdev: inode.rdev,
        atime: inode.atime(),
        mtime: inode.mtime(),
        ctime: inode.ctime(),
        blksize: crate::mm::PAGE_SIZE as u32,
        // No hk file system keeps i_blocks: the size's 512-byte blocks
        blocks: inode.get_size().div_ceil(512),
    }
}

/// One inode timestamp (Linux i_{a,m,c}time_sec / _nsec): two atomics,
/// read lock-free; a reader racing a writer can see the new seconds with
/// the old nanoseconds, as on Linux
struct InodeTime {
    sec: AtomicI64,
    nsec: AtomicU32,
}

impl InodeTime {
    fn new(t: Timespec) -> Self {
        Self {
            sec: AtomicI64::new(t.sec),
            nsec: AtomicU32::new(t.nsec),
        }
    }

    fn get(&self) -> Timespec {
        Timespec {
            sec: self.sec.load(Ordering::Relaxed),
            nsec: self.nsec.load(Ordering::Relaxed),
        }
    }

    fn set(&self, t: Timespec) {
        self.sec.store(t.sec, Ordering::Relaxed);
        self.nsec.store(t.nsec, Ordering::Relaxed);
    }
}

/// Bits of `Inode.i_flags`
pub mod iflags {
    /// Append-only file (Linux `S_APPEND`): attribute changes and truncate refused
    pub const S_APPEND: u32 = 1 << 2;
    /// Immutable file (Linux `S_IMMUTABLE`): no writes or attribute changes
    pub const S_IMMUTABLE: u32 = 1 << 3;
    /// A removed directory (Linux S_DEAD): set by rmdir, or a rename
    /// replacing it, under its i_rwsem; mount refuses it
    pub const S_DEAD: u32 = 1 << 4;
    /// An active swap area (Linux S_SWAPFILE)
    pub const S_SWAPFILE: u32 = 1 << 8;
    /// linkat may name it though it has no link (Linux I_LINKABLE, an
    /// i_state bit there)
    pub const I_LINKABLE: u32 = 1 << 16;
}

/// Bits of `Inode.i_state` (Linux i_state, the same values), each set
/// and cleared under `i_lock`
pub mod istate {
    /// Its writeback is running (Linux I_SYNC): set by the writer, which
    /// pins the inode, cleared with a wakeup of its waiters
    /// (`fs_writeback`)
    pub const I_SYNC: u32 = 1 << 1;
    /// Metadata fdatasync may skip is dirty: times (Linux I_DIRTY_SYNC)
    pub const I_DIRTY_SYNC: u32 = 1 << 4;
    /// Metadata the data needs is dirty: size, clusters (Linux
    /// I_DIRTY_DATASYNC)
    pub const I_DIRTY_DATASYNC: u32 = 1 << 5;
    /// A page of its cache is dirty (Linux I_DIRTY_PAGES)
    pub const I_DIRTY_PAGES: u32 = 1 << 6;
    /// The last reference went and the inode is being written back
    /// before its eviction (Linux I_WILL_FREE)
    pub const I_WILL_FREE: u32 = 1 << 7;
    /// The last reference went and the inode is being evicted and freed
    /// (Linux I_FREEING)
    pub const I_FREEING: u32 = 1 << 8;
    /// On a writeback pass's `b_io` or `b_more_io` (Linux
    /// I_SYNC_QUEUED): a dirtying leaves it there for the pass to
    /// requeue
    pub const I_SYNC_QUEUED: u32 = 1 << 17;
    /// Its ->write_inode put metadata in flight that a data-integrity
    /// write must wait for through ->sync_inode_metadata (Linux
    /// I_METADATA_WRITEBACK)
    pub const I_METADATA_WRITEBACK: u32 = 1 << 19;
    /// Linux I_DIRTY_INODE
    pub const I_DIRTY_INODE: u32 = I_DIRTY_SYNC | I_DIRTY_DATASYNC;
    /// Linux I_DIRTY
    pub const I_DIRTY: u32 = I_DIRTY_INODE | I_DIRTY_PAGES;
    /// Linux I_DIRTY_ALL: I_DIRTY, there being no lazytime
    /// (I_DIRTY_TIME)
    pub const I_DIRTY_ALL: u32 = I_DIRTY;
    /// Busy after its superblock's shutdown (no Linux bit: it stands
    /// for the VFS_PTR_POISON generic_shutdown_super stores in i_op,
    /// i_sb and i_mapping): set once, by `sb_poison`, never cleared;
    /// [`super::Inode::i_op`], [`super::Inode::superblock`] and
    /// [`super::Inode::i_mapping`] panic on it
    pub const I_POISON: u32 = 1 << 31;
}

/// A use of a poisoned inode (Linux: a fault on VFS_PTR_POISON)
#[cold]
#[inline(never)]
fn poisoned() -> ! {
    panic!("VFS: poisoned inode");
}

use istate::{I_FREEING, I_WILL_FREE};

/// A counted reference to an inode (Linux an igrab'd or ihold'd
/// `struct inode *`): a clone takes one (ihold), a drop puts it (iput);
/// the last put evicts the inode (Linux iput_final -> evict ->
/// destroy_inode) and frees its memory a grace period later (i_callback)
///
/// # Invariants
/// Holds one of its inode's `i_count` references, which keep it live.
pub struct InodeRef(NonNull<Inode>);

// SAFETY: a counted reference to a Sync inode, usable from any thread
unsafe impl Send for InodeRef {}
// SAFETY: as above; `&InodeRef` only reads the inode
unsafe impl Sync for InodeRef {}

impl InodeRef {
    /// Both are the same inode
    pub fn ptr_eq(a: &Self, b: &Self) -> bool {
        a.0 == b.0
    }

    /// The inode's address (its identity)
    pub fn as_ptr(this: &Self) -> *const Inode {
        this.0.as_ptr()
    }

    /// Its references (Linux icount_read): exact only where none can be
    /// taken or put meanwhile
    #[cfg(test)]
    pub fn count(this: &Self) -> u32 {
        this.i_count.load(Ordering::Acquire)
    }

    /// Give the reference up as a pointer, for [`InodeRef::from_raw`]
    pub fn into_raw(this: Self) -> *const Inode {
        ManuallyDrop::new(this).0.as_ptr()
    }

    /// Take back a reference [`InodeRef::into_raw`] gave up
    ///
    /// # Safety
    /// `p` came from `into_raw`, and is taken back once.
    pub unsafe fn from_raw(p: *const Inode) -> Self {
        // SAFETY: from `into_raw` (the caller), never null
        Self(unsafe { NonNull::new_unchecked(p.cast_mut()) })
    }
}

impl Clone for InodeRef {
    /// ihold: the caller's reference keeps the count above zero
    fn clone(&self) -> Self {
        let n = self.i_count.fetch_add(1, Ordering::Relaxed);
        debug_assert!(n >= 1, "inode: ihold of a dead inode");
        Self(self.0)
    }
}

impl core::ops::Deref for InodeRef {
    type Target = Inode;
    fn deref(&self) -> &Inode {
        // SAFETY: the type invariant keeps the inode live
        unsafe { self.0.as_ref() }
    }
}

impl Drop for InodeRef {
    /// iput
    fn drop(&mut self) {
        // SAFETY: the reference this handle holds, given up once
        unsafe { iput(self.0) };
    }
}

/// Put one unless it is the last (Linux atomic_add_unless(c, -1, 1)):
/// false if the count is one
fn put_unless_last(c: &AtomicU32) -> bool {
    let mut n = c.load(Ordering::Relaxed);
    loop {
        debug_assert!(n >= 1, "inode: iput of a dead inode");
        if n == 1 {
            return false;
        }
        // Release: every access through this reference before it goes
        match c.compare_exchange_weak(n, n - 1, Ordering::Release, Ordering::Relaxed) {
            Ok(_) => return true,
            Err(v) => n = v,
        }
    }
}

/// Take one unless none is left (Linux atomic_add_unless(c, 1, 0))
fn get_unless_zero(c: &AtomicU32) -> bool {
    let mut n = c.load(Ordering::Relaxed);
    while n != 0 {
        // Acquire: what the holders did before (Linux: a full fence)
        match c.compare_exchange_weak(n, n + 1, Ordering::Acquire, Ordering::Relaxed) {
            Ok(_) => return true,
            Err(v) => n = v,
        }
    }
    false
}

/// Put a reference to the inode at `p` (Linux iput): one that is not
/// the last only counts down; the last is dropped under `i_lock`, where
/// a racing [`Inode::igrab`] takes its own, and evicts the inode
/// (`iput_final`). May sleep: the eviction may write the inode back and
/// free its blocks (Linux iput's might_sleep).
///
/// # Safety
/// `p` is an inode the caller holds a reference to, given up here.
unsafe fn iput(p: NonNull<Inode>) {
    crate::sync::might_sleep();
    // SAFETY: the caller's reference keeps it live until it is put
    let i = unsafe { p.as_ref() };
    debug_assert!(
        i.state() & (I_FREEING | I_WILL_FREE) == 0,
        "inode: iput of a freed inode"
    );
    if put_unless_last(&i.i_count) {
        return;
    }
    let l = i.i_lock.lock();
    // AcqRel: every other holder's accesses before the teardown
    if i.i_count.fetch_sub(1, Ordering::AcqRel) != 1 {
        return;
    }
    // SAFETY: the count reached zero under `i_lock`, held: the last put
    unsafe { iput_final(p, l) };
}

/// The last reference to the inode at `p` went, under its `i_lock`
/// (`l`) (Linux iput_final): it is marked I_FREEING under the lock, so
/// no igrab or cache lookup takes a reference from now on, then
/// evicted. One to drop (unlinked or unhashed, Linux
/// inode_generic_drop) is evicted at once; any other is written back
/// first under I_WILL_FREE: with wait once its superblock is shut down
/// (Linux write_inode_now(inode, 1) for one not kept, !SB_ACTIVE);
/// while it is active, where Linux keeps the inode on its LRU for the
/// flusher to write and evicts it clean later, hk, which keeps no
/// unused inode (no LRU, `fs::icache`), writes it as the flusher would
/// (WB_SYNC_NONE: no wait for the metadata) and evicts it.
///
/// # Safety
/// `p`'s count reached zero under `l`, its `i_lock`; called once.
unsafe fn iput_final(p: NonNull<Inode>, l: SpinlockGuard<'_, ILocked>) {
    // SAFETY: live until `evict` queues its free
    let i = unsafe { p.as_ref() };
    let drop = i.get_nlink() == 0 || !i.i_hash_node.is_linked();
    if drop {
        i.set_state(&l, I_FREEING);
        core::mem::drop(l);
    } else {
        i.set_state(&l, I_WILL_FREE);
        core::mem::drop(l);
        let sync = !i.superblock().is_some_and(|sb| sb.active());
        let _ = super::pageio::fs_writeback::write_inode_now(i, sync);
        let l = i.i_lock.lock();
        i.i_state
            .store((i.state() & !I_WILL_FREE) | I_FREEING, Ordering::Release);
        core::mem::drop(l);
    }
    // SAFETY: I_FREEING with no reference left: its one eviction
    unsafe { evict(p) };
}

/// A list of inodes that holds no reference to them (Linux s_inodes,
/// an inode_hashtable chain, wb->b_dirty and b_io: list_heads through
/// the inode): an inode is linked by a holder of a reference and
/// unlinked at the latest by its eviction, which takes the list's lock
/// to do so before its memory can go. So under that lock every linked
/// inode is live memory: a walker reads it and takes a reference with
/// [`Inode::igrab`] (Linux __iget under i_lock), which fails once its
/// last reference went.
///
/// # Invariants
/// Every inode on `list` is live memory; each is unlinked, under the
/// lock that guards the list, before its memory is freed.
pub struct InodeList<A: list::Adapter<Item = Inode>> {
    list: list::List<A>,
}

impl<A: list::Adapter<Item = Inode>> InodeList<A> {
    /// An empty list
    ///
    /// # Safety
    /// The inodes' eviction unlinks each from this list under the lock
    /// that guards it (`evict`), whatever else took it off meanwhile.
    pub const unsafe fn new() -> Self {
        Self {
            list: list::List::new(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.list.is_empty()
    }

    /// Append `inode`, borrowed with no reference (Linux list_move_tail
    /// of an inode found on a list under its lock)
    ///
    /// # Safety
    /// `inode` is unlinked here, and its eviction has not yet unlinked
    /// it under this list's lock, which the caller holds (a reference is
    /// held, or it is not I_FREEING under its `i_lock`).
    pub unsafe fn push_back_unref(&mut self, inode: &Inode) {
        // SAFETY: live and unlinked (the caller)
        unsafe { self.list.push_back(core::ptr::from_ref(inode)) };
    }

    /// The last inode, live while the list is borrowed
    pub fn back(&self) -> Option<&Inode> {
        // SAFETY: linked, so live (type invariant) while the list's lock
        // (the borrow) is held
        self.list.back().map(|p| unsafe { &*p })
    }

    /// Prepend `inode` (Linux list_add / hlist_add_head)
    pub fn push_front(&mut self, inode: &InodeRef) {
        assert!(!A::link(inode).is_linked(), "inode: already listed");
        // SAFETY: a reference is held, so its eviction (which unlinks
        // it under this list's lock, the type's contract) has not run;
        // unlinked (checked under the lock)
        unsafe { self.list.push_front(InodeRef::as_ptr(inode)) };
    }

    /// Unlink `inode` (Linux list_del_init)
    ///
    /// # Safety
    /// `inode` is on this list.
    pub unsafe fn remove(&mut self, inode: &Inode) {
        // SAFETY: on this list (the caller)
        unsafe { self.list.remove(inode) };
    }

    /// The first inode, live while the list is borrowed
    pub fn front(&self) -> Option<&Inode> {
        // SAFETY: linked, so live (type invariant) while the list's lock
        // (the borrow) is held
        self.list.front().map(|p| unsafe { &*p })
    }

    /// The inodes, front to back, live while the list is borrowed
    pub fn iter(&self) -> list::Iter<'_, A> {
        self.list.iter()
    }

    /// The inodes after `inode` (Linux list_for_each_entry_continue)
    ///
    /// # Safety
    /// `inode` is on this list.
    pub unsafe fn iter_after(&self, inode: &Inode) -> impl Iterator<Item = &Inode> + '_ {
        // SAFETY: on this list (the caller)
        let first = unsafe { self.list.next(inode) };
        // SAFETY: each is on this list, which the borrow keeps unchanged
        core::iter::successors(first, move |&p| unsafe { self.list.next(p) })
            // SAFETY: linked, so live (type invariant) while borrowed
            .map(|p| unsafe { &*p })
    }

    /// Move every inode `f` picks to the tail of `to`, in order (Linux
    /// move_expired_inodes' list_move); both under the one lock
    pub fn move_if(&mut self, to: &mut Self, mut f: impl FnMut(&Inode) -> bool) {
        let mut cur = self.list.front();
        while let Some(p) = cur {
            // SAFETY: `p` is on this list; its successor is read before
            // `p` may leave it
            cur = unsafe { self.list.next(p) };
            // SAFETY: linked, so live (type invariant)
            if f(unsafe { &*p }) {
                // SAFETY: on this list, then on none; `to` is under the
                // same lock and eviction contract
                unsafe {
                    self.list.remove(p);
                    to.list.push_back(p);
                }
            }
        }
    }
}

/// A FIFO inode's pipe and its open count (`Inode.i_pipe`)
pub type PipeSlot = Option<(Arc<crate::io::pipe::Pipe>, usize)>;

/// The inode structure - represents a file object (Linux struct inode)
///
/// Made only by [`Inode::alloc`], in place in its own allocation, and
/// held through [`InodeRef`] (Linux i_count). Its last reference tears
/// it down where it goes (`iput`: Linux iput_final -> evict ->
/// destroy_inode), and its memory is freed a grace period later (Linux
/// i_callback), so an RCU reader that reached it with no reference (a
/// dentry's `d_inode`) may read its atomics and fixed fields (`ino`,
/// `i_op`, mode, owner, ...) until its guard ends, after the teardown
/// included. Every field with drop glue is `ManuallyDrop`, dropped by
/// `destroy_inode` and `i_callback` through raw pointers; the others
/// have none (`no_glue` below), so nothing writes a byte a reader reads
/// before the free.
pub struct Inode {
    /// References (Linux i_count, [`InodeRef`]): above zero while it is
    /// held; the last put drops it to zero under `i_lock` and marks it
    /// I_FREEING there, after which none is taken again
    i_count: AtomicU32,
    /// `istate::*` (Linux i_state): written under `i_lock`, read
    /// lock-free
    i_state: AtomicU32,
    /// The deferred free (Linux i_rcu)
    i_rcu: RcuHead,

    /// Inode number (unique within filesystem)
    pub ino: InodeId,

    /// File mode (type + permissions) - atomic for chmod support
    mode: AtomicU16,

    /// Owner user ID - atomic for chown support
    uid: AtomicU32,

    /// Owner group ID - atomic for chown support
    gid: AtomicU32,

    /// File size in bytes (Linux i_size): written under i_rwsem with
    /// Release, read lock-free with Acquire, through `set_size`/`get_size`
    size: AtomicU64,

    /// log2 of its block size (Linux i_blkbits): from its superblock's
    /// s_blocksize_bits at creation; a block device inode's is the
    /// device's soft block size (BLKBSZGET), changed by `set_blocksize`
    /// under i_rwsem and at the first open under the disk's open_mutex,
    /// read lock-free (READ_ONCE)
    i_blkbits: core::sync::atomic::AtomicU8,

    /// Link count (atomic for thread-safe hard link management)
    pub nlink: AtomicU32,

    /// Its generation (Linux i_generation): with the number, tells a
    /// file handle's object from a later one that reuses the number;
    /// set by the filesystem before the inode is shared, then fixed
    pub i_generation: u32,

    /// Change counter (Linux i_version, inode_inc_iversion): bumped by
    /// a filesystem that keeps one when the inode changes (vfat: a
    /// directory's entries, under its i_rwsem), read with no lock
    i_version: AtomicU64,

    /// `iflags::*` bits (Linux i_flags' S_DEAD, S_SWAPFILE, and
    /// i_state's I_LINKABLE): each set or cleared under the lock its
    /// Linux bit is (i_rwsem; swapon/swapoff's), read lock-free; one
    /// word, changed with fetch_or / fetch_and (bits of different
    /// writers share it, Linux inode_set_flags' cmpxchg)
    i_flags: core::sync::atomic::AtomicU32,

    /// Device ID for character/block devices (major/minor)
    /// For non-device files, this is DevId::null()
    pub rdev: DevId,

    /// Last access time
    atime: InodeTime,

    /// Last modification time
    mtime: InodeTime,

    /// Last status change time
    ctime: InodeTime,

    /// Its superblock (Linux i_sb), None for an inode of none: a
    /// passive reference (`Arc`, which keeps only the memory; the
    /// filesystem runs on its active references), valid for the
    /// inode's whole life with the superblock's fields and its
    /// filesystem's data, as Linux's plain pointer: the shutdown evicts
    /// every inode before ->put_super and poisons any left
    /// (`generic_shutdown_super`), so [`Inode::superblock`] panics then
    sb: ManuallyDrop<Option<Arc<SuperBlock>>>,

    /// Inode operations (filesystem-specific; Linux i_op), read through
    /// [`Inode::i_op`]
    i_op: &'static dyn InodeOps,

    /// Default file operations for opens of this inode (Linux `inode->i_fop`),
    /// read through [`Inode::i_fop`].
    i_fop: &'static dyn super::file::FileOps,

    /// Directory operation semaphore (like Linux i_rwsem)
    ///
    /// This lock serializes directory operations: create, mkdir, unlink,
    /// rmdir, link, symlink, rename, and lookup. Following Linux's i_rwsem
    /// pattern, VFS acquires this lock before calling filesystem ops.
    ///
    /// For rename operations involving two directories, use lock_rename()
    /// instead which handles proper lock ordering.
    i_rwsem: RwSem,

    /// Direct I/Os in flight (Linux i_dio_count): `inode_dio_begin` /
    /// `inode_dio_end`, waited for by `inode_dio_wait`
    i_dio_count: AtomicU32,

    /// A FIFO's pipe while it is open, and how many files have it open
    /// (Linux inode->i_pipe and pipe->files)
    pub i_pipe: ManuallyDrop<Spinlock<PipeSlot>>,

    /// The file's page cache (Linux i_data), reached through
    /// [`Inode::i_mapping`]
    i_data: ManuallyDrop<crate::mm::cache::filemap::AddressSpace>,

    /// The inotify watches on it (Linux i_fsnotify_marks)
    pub fsnotify: ManuallyDrop<crate::io::inotify::Marks>,

    /// When it went from clean to dirty, monotonic ns (Linux
    /// dirtied_when): written under its wb's list_lock and `i_lock` as
    /// it is queued on `b_dirty` or requeued, read under the list lock
    /// by a pass (vm.dirty_expire_centisecs)
    pub(crate) dirtied_when: AtomicU64,
    /// On its device's `b_dirty`, `b_io` or `b_more_io` (Linux
    /// i_io_list, under the
    /// wb's list_lock), which hold no reference to it: its eviction takes
    /// it off (Linux evict's inode_io_list_del)
    pub(crate) i_io_list: list::Link,
    /// Which of them (`fs_writeback::ON_*`), changed with the link
    /// under the wb's list_lock
    pub(crate) i_io_on: core::sync::atomic::AtomicU8,
    /// The writeback state it was queued on (Linux inode->i_wb), set
    /// the first time and never changed
    pub(crate) i_wb: ManuallyDrop<spin::Once<Arc<crate::mm::cache::writeback::BdiWriteback>>>,

    /// Writers (> 0) or executions denying them (< 0) (Linux
    /// i_writecount; `get_write_access`, `deny_write`)
    i_writecount: core::sync::atomic::AtomicI32,

    /// Its flock and POSIX locks (Linux i_flctx; `fs::locks`)
    pub i_flctx: ManuallyDrop<super::locks::FileLockCtx>,

    /// The inode cache key it is hashed under (`fs::icache`)
    pub(super) i_hash: AtomicU64,
    /// On its inode-cache bucket (Linux i_hash, under inode_hash_lock;
    /// linked: !inode_unhashed)
    pub(super) i_hash_node: list::Link,
    /// Identity for shared futex keys (Linux i_sequence)
    pub(crate) i_sequence: crate::task::futex::KeySeq,
    /// On its superblock's `s_inodes` (Linux i_sb_list), from
    /// [`Inode::alloc`] to its eviction
    pub(super) i_sb_list: list::Link,
    /// A symlink's target, set before the inode is visible and fixed
    /// from then on (Linux i_link, inode_set_cached_link: tmpfs's
    /// short symlinks, procfs's fixed ones), so an RCU walk follows it
    /// with no reference; freed with the inode's memory, a grace period
    /// after its teardown (Linux ->free_inode: `i_callback`)
    i_link: ManuallyDrop<spin::Once<alloc::boxed::Box<[u8]>>>,
    /// Filesystem-specific private data (Linux `i_private` / container_of
    /// filesystem inode freed in `->free_inode`): set once before the inode
    /// is visible (`Inode::set_data`), borrowed lock-free under both
    /// ref-walks and RCU walks (`Inode::data`), and dropped by `i_callback`
    /// a grace period after teardown, so its `Drop` must be fit for an RCU
    /// callback (no sleeping; any sleeping teardown belongs in
    /// `InodeOps::evict_inode`).
    i_private: ManuallyDrop<spin::Once<Box<dyn core::any::Any + Send + Sync>>>,
    /// Linux i_lock: a spin lock over its dentries and the `i_state`
    /// writes, taken before any d_lock (`fs::dentry`)
    pub(super) i_lock: Spinlock<ILocked>,
}

/// What `Inode.i_lock` guards
pub(super) struct ILocked {
    /// Its dentries (Linux i_dentry): every live dentry whose inode it
    /// is, linked through `Dentry.d_alias`
    pub(super) i_dentry: list::List<super::dentry::AliasA>,
}

crate::adapter!(pub SbInodeA, Inode, i_sb_list);

/// A superblock's inodes (Linux s_inodes under its s_inode_list_lock):
/// an [`InodeList`] through `Inode.i_sb_list`, under its own spin lock,
/// a leaf in thread context only (an inode's last reference never goes
/// in an interrupt handler: pinned pages and files are released in
/// thread context, `PinnedPages`, `fput`; lockdep reports a tracked
/// spin lock taken in one); under it only an inode's `i_lock` (igrab).
/// An inode is linked by `Inode::alloc` and unlinked by its eviction,
/// before ->evict_inode (Linux), which runs while its superblock is (the
/// inode's reference keeps the memory, its shutdown evicts every inode
/// before it ends).
pub type SbInodes = Spinlock<InodeList<SbInodeA>>;

/// A superblock's empty `s_inodes`
#[track_caller]
pub fn sb_inodes() -> SbInodes {
    // SAFETY: an inode's eviction unlinks it under this lock
    // (`sb_list_del`) before its memory goes
    Spinlock::new(unsafe { InodeList::new() })
}

/// List a new inode on its superblock (Linux inode_sb_list_add)
fn sb_list_add(sb: &SuperBlock, inode: &InodeRef) {
    sb.s_inodes.lock().push_front(inode);
}

/// Take an evicted inode off its superblock's list (Linux
/// inode_sb_list_del); one of no superblock is on none
fn sb_list_del(inode: &Inode) {
    let Some(sb) = inode.superblock() else {
        return;
    };
    let mut l = sb.s_inodes.lock();
    // SAFETY: on its superblock's list from `alloc` until here
    unsafe { l.remove(inode) }
}

/// Some inode is still on `sb`'s list (Linux !list_empty(&sb->s_inodes))
pub(super) fn sb_busy(sb: &SuperBlock) -> bool {
    !sb.s_inodes.lock().is_empty()
}

/// Poison every inode still on `sb`'s list, true if there was one
/// (Linux generic_shutdown_super's busy check and, for a busy list,
/// i_op, i_sb and i_mapping set to VFS_PTR_POISON under
/// s_inode_list_lock): one pass under the list's lock, so a later use
/// of one panics (`istate::I_POISON`) instead of reaching what the
/// shutdown released; each bit set under the inode's `i_lock`
pub(super) fn sb_poison(sb: &SuperBlock) -> bool {
    let l = sb.s_inodes.lock();
    for i in l.iter() {
        let g = i.i_lock.lock();
        i.set_state(&g, istate::I_POISON);
    }
    !l.is_empty()
}

/// `f` on each live inode of `sb` until it returns false (Linux
/// drop_pagecache_sb's walk): each taken under the list's lock and
/// held while `f` runs with no lock, released after the next one is
/// taken; allocates nothing. False if `f` stopped the walk.
pub fn for_each_sb_inode(sb: &SuperBlock, f: &mut dyn FnMut(&InodeRef) -> bool) -> bool {
    let mut cur: Option<InodeRef> = None;
    loop {
        let next = {
            let list = sb.s_inodes.lock();
            match &cur {
                // SAFETY: `c` is alive (held), so its eviction has not
                // unlinked it, and nothing else does
                Some(c) => unsafe { list.iter_after(c) }.find_map(Inode::igrab),
                None => list.iter().find_map(Inode::igrab),
            }
        };
        // The previous one goes with the lock released: its last
        // reference's eviction takes it
        drop(cur.take());
        let Some(i) = next else {
            return true;
        };
        if !f(&i) {
            return false;
        }
        cur = Some(i);
    }
}

impl Inode {
    /// A reference to an inode borrowed with none (under an RCU read
    /// guard: a dentry's `d_inode_rcu`; or under the lock of a list it
    /// is on: `InodeList`), unless its last one went and it is being
    /// torn down or freed (Linux igrab: I_FREEING / I_WILL_FREE). A
    /// count above zero is taken lock-free: those bits are set only
    /// once it reached zero, under `i_lock`, which the slow path takes.
    pub fn igrab(&self) -> Option<InodeRef> {
        if !get_unless_zero(&self.i_count) {
            let _l = self.i_lock.lock();
            if self.state() & (I_FREEING | I_WILL_FREE) != 0 {
                return None;
            }
            // Linux __iget
            self.i_count.fetch_add(1, Ordering::Relaxed);
        }
        // INVARIANT: the reference just taken
        Some(InodeRef(NonNull::from(self)))
    }

    /// `istate::*` (Linux inode_state_read_once)
    pub fn state(&self) -> u32 {
        self.i_state.load(Ordering::Acquire)
    }

    /// Panics unless `l` is this inode's `i_lock` data, which is
    /// borrowed only through a guard of it (Rust-for-Linux LockedBy's
    /// owner check): so `l` proves its `i_lock` held
    pub(super) fn assert_locked(&self, l: &ILocked) {
        assert!(
            core::ptr::eq(l, self.i_lock.data_ptr()),
            "inode: another inode's i_lock"
        );
    }

    /// Set `bits` of `i_state`, under `i_lock` (`l`): single writer (Rule 10)
    pub(super) fn set_state(&self, l: &ILocked, bits: u32) {
        self.assert_locked(l);
        let next = self.i_state.load(Ordering::Relaxed) | bits;
        self.i_state.store(next, Ordering::Release);
    }

    /// Clear `bits` of `i_state`, under `i_lock` (`l`): single writer (Rule 10)
    pub(super) fn clear_state(&self, l: &ILocked, bits: u32) {
        self.assert_locked(l);
        let next = self.i_state.load(Ordering::Relaxed) & !bits;
        self.i_state.store(next, Ordering::Release);
    }

    /// The address of `i_state`, keying its waiters' queue (Linux
    /// inode_bit_waitqueue)
    pub(super) fn state_addr(&self) -> usize {
        core::ptr::from_ref(&self.i_state) as usize
    }

    /// A reference to an inode borrowed with none, under its `i_lock`
    /// (`l`) with neither I_FREEING nor I_WILL_FREE set, so its count
    /// is above zero (Linux __iget: those bits are set in the hold that
    /// drops it to zero; its callers test them first). Panics if `l` is
    /// not its `i_lock` or either bit is set.
    pub(super) fn __iget(&self, l: &ILocked) -> InodeRef {
        self.assert_locked(l);
        assert!(
            self.state() & (I_FREEING | I_WILL_FREE) == 0,
            "inode: __iget of a freed inode"
        );
        self.i_count.fetch_add(1, Ordering::Relaxed);
        // INVARIANT: the reference just taken
        InodeRef(NonNull::from(self))
    }

    /// What a new inode starts with (Linux new_inode's caller filling
    /// in i_mode, i_uid, ...), for [`Inode::alloc`]
    ///
    /// # Arguments
    /// * `mtime` - Modification time (atime and ctime are initialized to same value)
    // The inode itself is built in place by `alloc` (it is too large to
    // pass by value)
    #[expect(clippy::too_many_arguments, clippy::new_ret_no_self)]
    pub fn new(
        ino: InodeId,
        mode: InodeMode,
        uid: Uid,
        gid: Gid,
        size: u64,
        mtime: Timespec,
        sb: Option<&Arc<SuperBlock>>,
        i_op: &'static dyn InodeOps,
    ) -> InodeInit {
        InodeInit {
            ino,
            mode,
            uid,
            gid,
            size,
            rdev: DevId::null(),
            mtime,
            sb: sb.cloned(),
            i_op,
            i_fop: default_i_fop(mode),
            i_generation: 0,
        }
    }

    /// A new device inode's start, for [`Inode::alloc`]
    ///
    /// # Arguments
    /// * `rdev` - Device ID (major/minor numbers)
    /// * `mtime` - Modification time
    #[expect(clippy::too_many_arguments)]
    pub fn new_device(
        ino: InodeId,
        mode: InodeMode,
        uid: Uid,
        gid: Gid,
        rdev: DevId,
        mtime: Timespec,
        sb: Option<&Arc<SuperBlock>>,
        i_op: &'static dyn InodeOps,
    ) -> InodeInit {
        InodeInit {
            rdev,
            ..Self::new(ino, mode, uid, gid, 0, mtime, sb, i_op)
        }
    }

    /// Make an inode in place in its own allocation, its one reference
    /// the caller's (Linux alloc_inode: i_count 1), and list it on its
    /// superblock's `s_inodes` (inode_sb_list_add); one with no
    /// superblock stays unlisted. Its memory is freed a grace period
    /// after its last reference's teardown (`i_callback`).
    pub fn alloc(init: InodeInit) -> Result<InodeRef, KernelError> {
        // Linux inode_init_always: i_blkbits = sb->s_blocksize_bits
        let blkbits = init
            .sb
            .as_ref()
            .map_or(crate::mm::alloc::page::PAGE_SHIFT as u8, |s| {
                s.s_blocksize_bits()
            });
        let p = Box::into_raw(try_box_uninit::<Self>()?).cast::<Self>();
        // SAFETY: `p` is the new block, unshared and not yet initialized
        unsafe { Self::init_at(p, init, blkbits) };
        // INVARIANT: `init_at` wrote every field, `i_count` 1: this
        // reference; the block is freed only by `i_callback`
        // SAFETY: from `Box::into_raw`, never null
        let i = InodeRef(unsafe { NonNull::new_unchecked(p) });
        if let Some(sb) = i.superblock() {
            sb_list_add(sb, &i);
        }
        Ok(i)
    }

    /// Write every field of a new inode at `p`, one at a time, so the
    /// inode never sits on the stack whole (it is large; arm64 kernel
    /// stacks are 16 KiB)
    ///
    /// # Safety
    /// `p` is valid for writes of an `Inode`, unshared.
    unsafe fn init_at(p: *mut Self, i: InodeInit, blkbits: u8) {
        // Each field written once, and every field: the pattern names
        // the same list without `..`, so a field missed or named twice
        // fails to build
        macro_rules! init {
            ($($f:ident: $v:expr),* $(,)?) => {
                $(
                    // SAFETY: `p` is valid for writes of an `Inode` (the
                    // caller's contract); a field write drops nothing
                    unsafe { (&raw mut (*p).$f).write($v) };
                )*
                let _ = |i: &Self| {
                    let Self { $($f: _),* } = i;
                };
            };
        }
        let t = i.mtime;
        init! {
            i_count: AtomicU32::new(1),
            i_state: AtomicU32::new(0),
            i_rcu: RcuHead::new(),
            ino: i.ino,
            mode: AtomicU16::new(i.mode.0),
            uid: AtomicU32::new(i.uid),
            gid: AtomicU32::new(i.gid),
            size: AtomicU64::new(i.size),
            i_blkbits: core::sync::atomic::AtomicU8::new(blkbits),
            nlink: AtomicU32::new(1),
            i_generation: i.i_generation,
            i_version: AtomicU64::new(0),
            i_flags: core::sync::atomic::AtomicU32::new(0),
            rdev: i.rdev,
            atime: InodeTime::new(t),
            mtime: InodeTime::new(t),
            ctime: InodeTime::new(t),
            sb: ManuallyDrop::new(i.sb),
            i_op: i.i_op,
            i_fop: i.i_fop,
            i_rwsem: RwSem::new(()),
            i_dio_count: AtomicU32::new(0),
            i_pipe: ManuallyDrop::new(Spinlock::new(None)),
            i_data: ManuallyDrop::new(crate::mm::cache::filemap::AddressSpace::new()),
            fsnotify: ManuallyDrop::new(crate::io::inotify::Marks::default()),
            dirtied_when: AtomicU64::new(0),
            i_io_list: list::Link::new(),
            i_io_on: core::sync::atomic::AtomicU8::new(0),
            i_wb: ManuallyDrop::new(spin::Once::new()),
            i_writecount: core::sync::atomic::AtomicI32::new(0),
            i_flctx: ManuallyDrop::new(super::locks::FileLockCtx::new()),
            i_hash: AtomicU64::new(0),
            i_hash_node: list::Link::new(),
            i_sequence: crate::task::futex::KeySeq::new(),
            i_sb_list: list::Link::new(),
            i_link: ManuallyDrop::new(spin::Once::new()),
            i_private: ManuallyDrop::new(spin::Once::new()),
            i_lock: Spinlock::new(ILocked {
                i_dentry: list::List::new(),
            }),
        }
    }

    /// Give a new symlink its target (Linux inode_set_cached_link),
    /// before the inode is visible to any lookup; once
    pub fn set_link(&self, target: alloc::boxed::Box<[u8]>) {
        let mut t = Some(target);
        self.i_link.call_once(|| t.take().expect("inode: set_link"));
        debug_assert!(t.is_none(), "inode: a symlink's target set twice");
    }

    /// Attach filesystem-specific private data to this inode, once, before
    /// it is visible to any lookup.
    ///
    /// Returns `Err(KernelError::OutOfMemory)` on allocation failure.
    /// Panics if called more than once on the same inode.
    pub fn set_data<T: Send + Sync + 'static>(&self, data: T) -> Result<(), KernelError> {
        let boxed: Box<dyn core::any::Any + Send + Sync> = try_box(data)?;
        let mut d = Some(boxed);
        self.i_private
            .call_once(|| d.take().expect("inode: set_data"));
        assert!(d.is_none(), "inode: private data set twice");
        Ok(())
    }

    /// Borrow this inode's filesystem-specific private data as `&T`, if
    /// present and of type `T`. Lock-free (no lock, no `Arc::clone`) and
    /// safe under both ref-walks and RCU walks: the data is fixed before
    /// publish and freed only in `i_callback` after the RCU grace period.
    #[inline]
    pub fn data<T: Send + Sync + 'static>(&self) -> Option<&T> {
        self.i_private.get()?.downcast_ref::<T>()
    }

    /// Its change counter (Linux inode_query_iversion)
    pub fn iversion(&self) -> u64 {
        self.i_version.load(Ordering::Acquire)
    }

    /// Count a change (Linux inode_inc_iversion)
    pub fn inc_iversion(&self) {
        self.i_version.fetch_add(1, Ordering::AcqRel);
    }

    /// The symlink's target, if it is kept in the inode (Linux
    /// inode->i_link): readable by any borrower of the inode, an RCU
    /// walk's too, since it is fixed and freed only with the memory
    pub fn i_link(&self) -> Option<&[u8]> {
        self.i_link.get().map(|b| &**b)
    }

    fn iflag(&self, f: u32) -> bool {
        self.i_flags.load(Ordering::Acquire) & f != 0
    }

    fn set_iflag(&self, f: u32, on: bool) {
        if on {
            self.i_flags.fetch_or(f, Ordering::Release);
        } else {
            self.i_flags.fetch_and(!f, Ordering::Release);
        }
    }

    /// Immutable inode (Linux `IS_IMMUTABLE`)
    pub fn is_immutable(&self) -> bool {
        self.iflag(iflags::S_IMMUTABLE)
    }

    /// Mark an inode immutable (`S_IMMUTABLE`)
    pub fn set_immutable(&self, on: bool) {
        self.set_iflag(iflags::S_IMMUTABLE, on);
    }

    /// Append-only inode (Linux `IS_APPEND`)
    pub fn is_append(&self) -> bool {
        self.iflag(iflags::S_APPEND)
    }

    /// Mark an inode append-only (`S_APPEND`)
    #[cfg_attr(not(test), expect(dead_code, reason = "S_APPEND setter for chattr/+a"))]
    pub fn set_append(&self, on: bool) {
        self.set_iflag(iflags::S_APPEND, on);
    }

    /// Mark a removed directory dead (caller holds its i_rwsem)
    pub fn set_dead(&self) {
        self.set_iflag(iflags::S_DEAD, true);
    }

    /// Removed directory (Linux IS_DEADDIR)
    pub fn is_dead(&self) -> bool {
        self.iflag(iflags::S_DEAD)
    }

    /// An active swap area (Linux IS_SWAPFILE): writes and truncates are
    /// ETXTBSY
    pub fn is_swapfile(&self) -> bool {
        self.iflag(iflags::S_SWAPFILE)
    }

    /// swapon / swapoff (under the inode's i_rwsem)
    pub fn set_swapfile(&self, on: bool) {
        self.set_iflag(iflags::S_SWAPFILE, on);
    }

    /// An O_TMPFILE file not opened O_EXCL: linkat may give it its first
    /// name though it has no link (Linux I_LINKABLE)
    pub fn is_linkable(&self) -> bool {
        self.iflag(iflags::I_LINKABLE)
    }

    pub fn set_linkable(&self, on: bool) {
        self.set_iflag(iflags::I_LINKABLE, on);
    }

    /// Get file mode (type + permissions)
    pub fn mode(&self) -> InodeMode {
        InodeMode(self.mode.load(Ordering::Acquire))
    }

    /// Set file mode permission bits (preserves file type)
    ///
    /// Only updates the permission bits (lower 12 bits), preserving the
    /// file type bits (S_IFMT). This is what chmod does.
    pub fn set_mode_perm(&self, perm: u16) {
        loop {
            let old = self.mode.load(Ordering::Acquire);
            let file_type = old & 0o170000; // Preserve file type
            let new = file_type | (perm & 0o7777); // Set new permissions
            if self
                .mode
                .compare_exchange_weak(old, new, Ordering::Release, Ordering::Relaxed)
                .is_ok()
            {
                break;
            }
        }
    }

    /// Clear mode bits (set-id removal on write, truncate, chown)
    pub fn clear_mode_bits(&self, bits: u16) {
        self.mode.fetch_and(!(bits & 0o7777), Ordering::AcqRel);
    }

    /// Get owner user ID
    pub fn uid(&self) -> Uid {
        self.uid.load(Ordering::Acquire)
    }

    /// Get owner group ID
    pub fn gid(&self) -> Gid {
        self.gid.load(Ordering::Acquire)
    }

    /// Set owner user ID (for chown)
    pub fn set_uid(&self, uid: Uid) {
        self.uid.store(uid, Ordering::Release);
    }

    /// Set owner group ID (for chown)
    pub fn set_gid(&self, gid: Gid) {
        self.gid.store(gid, Ordering::Release);
    }

    /// Get last access time
    /// (lock-free, like Linux inode_get_*time)
    pub fn atime(&self) -> Timespec {
        self.atime.get()
    }

    /// Get last modification time
    /// (lock-free, like Linux inode_get_*time)
    pub fn mtime(&self) -> Timespec {
        self.mtime.get()
    }

    /// Get last status change time
    /// (lock-free, like Linux inode_get_*time)
    pub fn ctime(&self) -> Timespec {
        self.ctime.get()
    }

    /// Set last access time (for utimensat)
    ///
    /// Writers hold `i_rwsem` exclusive (Linux notify_change / inode_set_*time)
    pub fn set_atime(&self, time: Timespec) {
        self.atime.set(time);
    }

    /// Set last modification time (for utimensat)
    ///
    /// Writers hold `i_rwsem` exclusive (Linux notify_change / inode_set_*time)
    pub fn set_mtime(&self, time: Timespec) {
        self.mtime.set(time);
    }

    /// Set last status change time
    ///
    /// Note: ctime is automatically updated by the kernel, not directly settable by user.
    ///
    /// Writers hold `i_rwsem` exclusive (Linux notify_change / inode_set_*time)
    pub fn set_ctime(&self, time: Timespec) {
        self.ctime.set(time);
    }

    /// mtime and ctime become the current time (Linux
    /// inode_set_mtime_to_ts(inode, inode_set_ctime_current(inode))).
    /// Callers normally hold `i_rwsem` (else a reader may see a mix of
    /// two updates, as on Linux).
    pub fn touch_mc(&self) {
        let now = crate::time::TIMEKEEPER.current_time();
        self.ctime.set(now);
        self.mtime.set(now);
    }

    /// A write changed the file (Linux file_update_time): mtime and ctime
    /// become the current time through its filesystem (->update_time),
    /// unless they are that already (inode_needs_update_time)
    pub fn file_update_time(&self) {
        let now = crate::time::TIMEKEEPER.current_time();
        let same = |t: Timespec| (t.sec, t.nsec) == (now.sec, now.nsec);
        if same(self.mtime()) && same(self.ctime()) {
            return;
        }
        self.i_op().update_time(self, TimeUpdate::CMtime, now);
    }

    /// An access through `mnt` (Linux touch_atime): atime becomes the
    /// current time unless the mount is read-only, noatime (nodiratime
    /// for a directory), or relatime and the atime is newer than mtime
    /// and ctime and under a day old. The update (which a filesystem
    /// may write to its device) holds write access to the mount, and is
    /// skipped if refused (a read-only remount since the check). Linux
    /// takes sb_start_write_trylock first; hk has no freezing. Unlocked,
    /// as Linux.
    pub fn touch_atime(&self, mnt: &super::mount::Mount) {
        let Some(now) = self.atime_update(mnt) else {
            return;
        };
        // Linux mnt_get_write_access, then inode_update_time(S_ATIME)
        if mnt.get_write().is_err() {
            return;
        }
        self.i_op().update_time(self, TimeUpdate::Atime, now);
        mnt.put_write();
    }

    /// An access through `mnt` would change the atime (Linux
    /// atime_needs_update)
    pub fn atime_needs_update(&self, mnt: &super::mount::Mount) -> bool {
        self.atime_update(mnt).is_some()
    }

    /// The new atime an access through `mnt` sets, if any
    fn atime_update(&self, mnt: &super::mount::Mount) -> Option<Timespec> {
        use super::mount::{MNT_NOATIME, MNT_NODIRATIME, MNT_RELATIME};
        let f = mnt.flags();
        if f & MNT_NOATIME != 0
            || (f & MNT_NODIRATIME != 0 && self.mode().is_dir())
            || mnt.is_readonly()
        {
            return None;
        }
        let now = crate::time::TIMEKEEPER.current_time();
        let atime = self.atime();
        let stale = |t: Timespec| (t.sec, t.nsec) >= (atime.sec, atime.nsec);
        let relatime_ok = stale(self.mtime())
            || stale(self.ctime())
            || now.sec.wrapping_sub(atime.sec) >= 24 * 60 * 60;
        if (f & MNT_RELATIME != 0 && !relatime_ok) || (now.sec, now.nsec) == (atime.sec, atime.nsec)
        {
            return None;
        }
        Some(now)
    }

    /// ctime becomes the current time (Linux inode_set_ctime_current).
    /// Callers normally hold `i_rwsem` (else a reader may see a mix of
    /// two updates, as on Linux).
    pub fn touch_c(&self) {
        self.ctime.set(crate::time::TIMEKEEPER.current_time());
    }

    /// Its superblock (Linux inode->i_sb), borrowed: live with its
    /// fields while the inode is (`sb`). Panics on a poisoned inode
    pub fn superblock(&self) -> Option<&Arc<SuperBlock>> {
        self.poison_check();
        self.sb.as_ref()
    }

    /// Its operations (Linux inode->i_op). Panics on a poisoned inode
    pub fn i_op(&self) -> &'static dyn InodeOps {
        self.poison_check();
        self.i_op
    }

    /// Its file operations (Linux `inode->i_fop`). Panics on a poisoned inode.
    pub fn i_fop(&self) -> &'static dyn super::file::FileOps {
        self.poison_check();
        self.i_fop
    }

    /// Its page cache (Linux inode->i_mapping, which is its own
    /// i_data). Panics on a poisoned inode
    pub fn i_mapping(&self) -> &crate::mm::cache::filemap::AddressSpace {
        self.poison_check();
        &self.i_data
    }

    /// Panic if it is poisoned (`istate::I_POISON`): what a use of
    /// Linux's VFS_PTR_POISON in i_op, i_sb or i_mapping does
    #[inline]
    fn poison_check(&self) {
        if self.i_state.load(Ordering::Relaxed) & istate::I_POISON != 0 {
            poisoned();
        }
    }

    /// Its superblock's address, to compare only; null for none
    pub fn sb_ptr(&self) -> *const SuperBlock {
        self.sb.as_ref().map_or(core::ptr::null(), Arc::as_ptr)
    }

    /// Its writes are synchronous (Linux IS_SYNC): a synchronous mount
    /// (SB_SYNCHRONOUS; there is no per-inode S_SYNC, chattr +S)
    pub fn is_sync(&self) -> bool {
        self.superblock().is_some_and(|sb| sb.synchronous())
    }

    /// Largest size this inode's filesystem allows (s_maxbytes)
    pub fn maxbytes(&self) -> u64 {
        self.superblock()
            .map_or(super::superblock::MAX_LFS_FILESIZE, |sb| sb.maxbytes())
    }

    /// Cut a write of `count` bytes at `pos` to the limits (Linux
    /// generic_write_check_limits): RLIMIT_FSIZE (at or past it SIGXFSZ
    /// and EFBIG, else a short write up to it), then s_maxbytes (EFBIG
    /// at or past it, else short)
    pub fn write_limit(&self, pos: u64, count: usize) -> Result<usize, KernelError> {
        use crate::task::rlimit::{RLIM_INFINITY, RLIMIT_FSIZE, rlimit};
        let mut count = count as u64;
        let limit = rlimit(RLIMIT_FSIZE);
        if limit != RLIM_INFINITY {
            if pos >= limit {
                let _ = crate::signal::send_signal(
                    &crate::task::current::current(),
                    crate::signal::SIGXFSZ,
                );
                return Err(KernelError::FileTooLarge);
            }
            count = count.min(limit - pos);
        }
        let max = self.maxbytes();
        if pos >= max {
            return Err(KernelError::FileTooLarge);
        }
        Ok(count.min(max - pos) as usize)
    }

    /// A file may grow to `size` (Linux inode_newsize_ok): past
    /// s_maxbytes is EFBIG, past RLIMIT_FSIZE SIGXFSZ and EFBIG;
    /// shrinking an active swap file is ETXTBSY
    pub fn newsize_ok(&self, size: u64) -> Result<(), KernelError> {
        use crate::task::rlimit::{RLIM_INFINITY, RLIMIT_FSIZE, rlimit};
        if size > self.get_size() {
            // RLIMIT_FSIZE first (SIGXFSZ), then the filesystem's largest
            // file (EFBIG, no signal), in Linux inode_newsize_ok's order
            let limit = rlimit(RLIMIT_FSIZE);
            if limit != RLIM_INFINITY && size > limit {
                let _ = crate::signal::send_signal(
                    &crate::task::current::current(),
                    crate::signal::SIGXFSZ,
                );
                return Err(KernelError::FileTooLarge);
            }
            if size > self.maxbytes() {
                return Err(KernelError::FileTooLarge);
            }
        } else if self.is_swapfile() {
            return Err(KernelError::TextBusy);
        }
        Ok(())
    }

    /// Update file size (Linux i_size_write: smp_store_release). The
    /// caller holds i_rwsem; what the new size covers (page contents)
    /// is visible before the size is
    pub fn set_size(&self, size: u64) {
        self.size.store(size, Ordering::Release);
    }

    /// Get current file size (Linux i_size_read: smp_load_acquire, pairs
    /// with `set_size`): bytes below it are seen as written
    pub fn get_size(&self) -> u64 {
        self.size.load(Ordering::Acquire)
    }

    /// log2 of its block size (Linux READ_ONCE(inode->i_blkbits))
    pub fn blkbits(&self) -> u32 {
        u32::from(self.i_blkbits.load(Ordering::Relaxed))
    }

    /// Its block size in bytes (Linux i_blocksize)
    pub fn blocksize(&self) -> u32 {
        1 << self.blkbits()
    }

    /// Set its block size's log2 (Linux inode->i_blkbits = ...): the
    /// caller holds what its user documents (a block device inode:
    /// i_rwsem or, at the first open, the disk's open_mutex)
    pub fn set_blkbits(&self, bits: u32) {
        debug_assert!((9..=16).contains(&bits));
        self.i_blkbits.store(bits as u8, Ordering::Relaxed);
    }

    /// Get current link count
    pub fn get_nlink(&self) -> u32 {
        self.nlink.load(Ordering::Relaxed)
    }

    /// Increment link count (for hard links)
    pub fn inc_nlink(&self) {
        self.nlink.fetch_add(1, Ordering::Relaxed);
    }

    /// Decrement link count (Linux drop_nlink), returns new value; one
    /// already 0 is a bug (Linux WARN_ON) and stays 0
    pub fn dec_nlink(&self) -> u32 {
        match (self.nlink).try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1)) {
            Ok(n) => n - 1,
            Err(_) => {
                crate::printkln!("WARNING: drop_nlink: inode {} has no link", self.ino);
                0
            }
        }
    }

    // ========================================================================
    // Directory locking (Linux i_rwsem pattern)
    // ========================================================================

    /// Take i_rwsem for writing (Linux inode_lock): directory changes,
    /// truncate, attribute changes; held until the guard drops. For two
    /// directories (rename) use `lock_rename`.
    #[inline]
    #[track_caller]
    pub fn lock(&self) -> InodeLock<'_> {
        self.i_rwsem.down_write();
        InodeLock(self)
    }

    /// Take i_rwsem shared (Linux inode_lock_shared): lookup and readdir
    /// exclude directory changes but not each other
    #[inline]
    #[track_caller]
    pub fn lock_shared(&self) -> InodeLockShared<'_> {
        self.i_rwsem.down_read();
        InodeLockShared(self)
    }
}

/// An inode's i_rwsem held for writing ([`Inode::lock`]); a forgotten
/// guard only leaves it locked (doc/UNSAFE.md rule 9)
#[must_use]
pub struct InodeLock<'a>(&'a Inode);

impl Drop for InodeLock<'_> {
    #[inline]
    fn drop(&mut self) {
        // SAFETY: taken in `Inode::lock`, released once (this drop)
        unsafe { self.0.i_rwsem.up_write() };
    }
}

impl Inode {
    /// A direct I/O on the inode starts (Linux inode_dio_begin)
    pub fn inode_dio_begin(&self) {
        self.i_dio_count.fetch_add(1, Ordering::Relaxed);
    }

    /// A direct I/O on the inode is done, its last bio completed (Linux
    /// inode_dio_end); the last one wakes `inode_dio_wait`. Any context:
    /// the wakeup takes only the wait queue's IrqSpinlock.
    pub fn inode_dio_end(&self) {
        if self.i_dio_count.fetch_sub(1, Ordering::AcqRel) == 1 {
            var_waitqueue(self.dio_key()).wake_all();
        }
    }

    /// Sleep until no direct I/O is in flight (Linux inode_dio_wait).
    /// The caller holds i_rwsem exclusive, so no new one can start on a
    /// filesystem whose direct I/O takes it (vfat) before what it frees.
    pub fn inode_dio_wait(&self) {
        if self.dio_count() != 0 {
            var_waitqueue(self.dio_key()).wait_event(|| self.dio_count() == 0);
        }
    }

    /// Direct I/Os in flight (Linux inode_dio_finished's count)
    pub fn dio_count(&self) -> u32 {
        self.i_dio_count.load(Ordering::Acquire)
    }

    /// `inode_dio_begin` now, `inode_dio_end` when the guard drops
    pub fn dio_guard(&self) -> DioGuard<'_> {
        self.inode_dio_begin();
        DioGuard(self)
    }

    /// The key of the shared wait queue `inode_dio_wait` sleeps on (Linux
    /// wake_up_var(&inode->i_dio_count))
    fn dio_key(&self) -> usize {
        core::ptr::from_ref(&self.i_dio_count) as usize
    }
}

/// A direct I/O counted in `Inode.i_dio_count` until dropped
#[must_use]
pub struct DioGuard<'a>(&'a Inode);

impl Drop for DioGuard<'_> {
    fn drop(&mut self) {
        self.0.inode_dio_end();
    }
}

/// [`InodeLock`] owning its inode reference ([`Inode::lock_arc`])
#[must_use]
pub struct InodeLockArc(InodeRef);

impl Drop for InodeLockArc {
    fn drop(&mut self) {
        // SAFETY: taken in `Inode::lock_arc`, released once (this drop)
        unsafe { self.0.i_rwsem.up_write() };
    }
}

/// An inode's i_rwsem held shared ([`Inode::lock_shared`])
#[must_use]
pub struct InodeLockShared<'a>(&'a Inode);

impl Drop for InodeLockShared<'_> {
    #[inline]
    fn drop(&mut self) {
        // SAFETY: taken in `Inode::lock_shared`, released once
        unsafe { self.0.i_rwsem.up_read() };
    }
}

/// Null inode ops - returns errors for all operations
pub struct NullInodeOps;

impl InodeOps for NullInodeOps {
    fn lookup(
        &self,
        _dir: &Inode,
        _name: &[u8],
        _flags: super::dentry::LookupBits,
    ) -> Result<Found, KernelError> {
        Err(KernelError::OperationNotSupported)
    }
}

/// Static null inode ops instance
pub static NULL_INODE_OPS: NullInodeOps = NullInodeOps;

/// Which times a time update sets (Linux S_ATIME, S_MTIME | S_CTIME)
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TimeUpdate {
    Atime,
    CMtime,
}

/// Validate an attribute change with explicit credentials (Linux
/// `setattr_prepare`, `fs/attr.c`).
///
/// Checks in Linux's exact errno order:
/// 1. `S_IMMUTABLE` -> `EPERM`
/// 2. `S_APPEND` -> `EPERM` (for mode/uid/gid/size/explicit-times/touch)
/// 3. `S_SWAPFILE` on size change -> `ETXTBSY`
/// 4. Unless `attr.force`:
///    a. `ATTR_UID`: owner keeping same uid or `CAP_CHOWN` -> `EPERM`
///    b. `ATTR_GID`: owner keeping same gid / in target group or `CAP_CHOWN` -> `EPERM`
///    c. `ATTR_MODE`: owner or `CAP_FOWNER` -> `EPERM`
///    d. `ATTR_ATIME_SET` / `ATTR_MTIME_SET`: owner or `CAP_FOWNER` -> `EPERM`
///    e. `ATTR_TOUCH`: owner or `CAP_FOWNER`, else `MAY_WRITE` -> `EACCES` / `EROFS`
/// 5. `ATTR_SIZE`: [`Inode::newsize_ok`] (`RLIMIT_FSIZE` -> `SIGXFSZ`+`EFBIG`,
///    `s_maxbytes` -> `EFBIG`, `S_SWAPFILE` -> `ETXTBSY`)
pub fn setattr_prepare_as(c: &Cred, inode: &Inode, attr: &Iattr) -> Result<(), KernelError> {
    if inode.is_immutable() {
        return Err(KernelError::NotPermitted);
    }
    if inode.is_append()
        && (attr.mode.is_some()
            || attr.uid.is_some()
            || attr.gid.is_some()
            || attr.size.is_some()
            || attr.atime_set
            || attr.mtime_set
            || attr.touch)
    {
        return Err(KernelError::NotPermitted);
    }
    if attr.size.is_some() && inode.is_swapfile() {
        return Err(KernelError::TextBusy);
    }

    if !attr.force {
        if let Some(uid) = attr.uid
            && !super::dac::chown_ok(c, inode, uid)
        {
            return Err(KernelError::NotPermitted);
        }
        if let Some(gid) = attr.gid
            && !super::dac::chgrp_ok(c, inode, gid)
        {
            return Err(KernelError::NotPermitted);
        }
        if attr.mode.is_some() && !super::dac::owner_or_capable(c, inode) {
            return Err(KernelError::NotPermitted);
        }
        if (attr.atime_set || attr.mtime_set) && !super::dac::owner_or_capable(c, inode) {
            return Err(KernelError::NotPermitted);
        }
        if attr.touch && !super::dac::owner_or_capable(c, inode) {
            super::dac::permission_as(c, inode, super::dac::MAY_WRITE)?;
        }
    }

    if let Some(size) = attr.size {
        inode.newsize_ok(size)?;
    }
    Ok(())
}

/// Validate an attribute change for the current task (Linux `setattr_prepare`).
pub fn setattr_prepare(inode: &Inode, attr: &Iattr) -> Result<(), KernelError> {
    crate::task::with_current_cred(|c| setattr_prepare_as(c, inode, attr))
}

/// Apply validated attribute fields (`mode`, `uid`, `gid`, `atime`, `mtime`,
/// `ctime`) to `inode` (Linux `setattr_copy`). Does not modify `size` (handled
/// by the filesystem's `setattr` implementation).
pub fn setattr_copy(inode: &Inode, attr: &Iattr) {
    if let Some(uid) = attr.uid {
        inode.set_uid(uid);
    }
    if let Some(gid) = attr.gid {
        inode.set_gid(gid);
    }
    if let Some(atime) = attr.atime {
        inode.set_atime(atime);
    }
    if let Some(mtime) = attr.mtime {
        inode.set_mtime(mtime);
    }
    if let Some(ctime) = attr.ctime {
        inode.set_ctime(ctime);
    }
    if let Some(perm) = attr.mode {
        inode.set_mode_perm(perm);
    }
}

/// Default [`InodeOps::setattr`] implementation (Linux `simple_setattr`):
/// validates via [`setattr_prepare`], rejects size changes with
/// `OperationNotSupported`, and copies the remaining attributes via
/// [`setattr_copy`].
pub fn simple_setattr(inode: &InodeRef, attr: &Iattr) -> Result<(), KernelError> {
    setattr_prepare(inode, attr)?;
    if attr.size.is_some() {
        return Err(KernelError::OperationNotSupported);
    }
    setattr_copy(inode, attr);
    Ok(())
}

/// Apply an attribute change to `inode` through its filesystem's
/// [`InodeOps::setattr`] (Linux `notify_change`, `fs/attr.c`).
///
/// Caller MUST hold `inode.lock()` (exclusive `i_rwsem`).
///
/// Preserves exact Linux semantics:
/// - Checks `S_IMMUTABLE` (`EPERM`), `S_APPEND` (`EPERM`), and `S_SWAPFILE`
///   on size changes (`ETXTBSY`).
/// - Translates `kill_suid` / `kill_sgid` into an implied `mode` update
///   (unless an explicit `mode` was already provided).
/// - Strips `S_ISGID` on explicit `mode` updates when the caller is neither
///   in the target group nor holds `CAP_FSETID` (unless `force`).
/// - Fills `ctime` (and `mtime` when `size` changes) with a single timestamp
///   sampled under `i_rwsem` so timestamps never move backwards.
/// - Dispatches to `inode.i_op().setattr(inode, &attr)`.
/// - On success, strips `security.capability` when `kill_priv` is set and
///   emits `IN_ATTRIB` / `IN_MODIFY` / `IN_ACCESS` inotify events.
pub fn notify_change(inode: &InodeRef, attr: &Iattr) -> Result<(), KernelError> {
    use super::dac::{S_ISGID, S_ISUID, S_IXGRP, in_group_or_capable, kill_fcap};
    use crate::io::inotify::{IN_ACCESS, IN_ATTRIB, IN_MODIFY, notify_inode};

    if inode.is_immutable() {
        return Err(KernelError::NotPermitted);
    }
    if inode.is_append()
        && (attr.mode.is_some()
            || attr.uid.is_some()
            || attr.gid.is_some()
            || attr.size.is_some()
            || attr.atime_set
            || attr.mtime_set
            || attr.touch)
    {
        return Err(KernelError::NotPermitted);
    }
    if attr.size.is_some() && inode.is_swapfile() {
        return Err(KernelError::TextBusy);
    }

    let mut local = *attr;

    // Sample one timestamp under i_rwsem if any field needs current time.
    let size_changed = local.size.is_some_and(|sz| sz != inode.get_size());
    let needs_now = local.touch
        || size_changed
        || (local.ctime.is_none()
            && (local.mode.is_some()
                || local.uid.is_some()
                || local.gid.is_some()
                || local.atime.is_some()
                || local.mtime.is_some()
                || local.kill_suid
                || local.kill_sgid));
    let now = needs_now.then(|| crate::time::TIMEKEEPER.current_time());

    if local.touch
        && let Some(t) = now
    {
        if local.atime.is_none() {
            local.atime = Some(t);
        }
        if local.mtime.is_none() {
            local.mtime = Some(t);
        }
        if local.ctime.is_none() {
            local.ctime = Some(t);
        }
    }

    // Translate ATTR_KILL_SUID / ATTR_KILL_SGID into an explicit mode change
    // when no explicit mode was provided (Linux notify_change).
    if local.mode.is_none() && (local.kill_suid || local.kill_sgid) {
        let p = inode.mode().perm();
        let mut kill = 0u16;
        if local.kill_suid && p & S_ISUID != 0 {
            kill |= S_ISUID;
        }
        if local.kill_sgid
            && p & S_ISGID != 0
            && (p & S_IXGRP != 0
                || !crate::task::with_current_cred(|c| in_group_or_capable(c, inode.gid())))
        {
            kill |= S_ISGID;
        }
        if kill != 0 {
            local.mode = Some(p & !kill);
        }
    } else if let Some(ref mut perm) = local.mode {
        *perm &= 0o7777;
        local.kill_suid = false;
        local.kill_sgid = false;
        let target_gid = local.gid.unwrap_or_else(|| inode.gid());
        if !local.force && !crate::task::with_current_cred(|c| in_group_or_capable(c, target_gid)) {
            *perm &= !S_ISGID;
        }
    }

    if size_changed && let Some(t) = now {
        if local.mtime.is_none() {
            local.mtime = Some(t);
        }
        if local.ctime.is_none() {
            local.ctime = Some(t);
        }
    }
    if local.ctime.is_none()
        && (local.mode.is_some()
            || local.uid.is_some()
            || local.gid.is_some()
            || local.atime.is_some()
            || local.mtime.is_some())
        && let Some(t) = now
    {
        local.ctime = Some(t);
    }

    inode.i_op().setattr(inode, &local)?;

    if local.kill_priv && !inode.mode().is_dir() {
        kill_fcap(inode);
    }

    // Linux fsnotify_change: compute IN_ATTRIB / IN_MODIFY / IN_ACCESS mask
    let mut mask = 0u32;
    if local.uid.is_some() || local.gid.is_some() || local.mode.is_some() {
        mask |= IN_ATTRIB;
    }
    if local.size.is_some() {
        mask |= IN_MODIFY;
    }
    if (local.atime.is_some() && local.mtime.is_some())
        || local.touch
        || local.atime_set
        || local.mtime_set
    {
        mask |= IN_ATTRIB;
    } else if local.atime.is_some() {
        mask |= IN_ACCESS;
    } else if local.mtime.is_some() {
        mask |= IN_MODIFY;
    }
    if mask != 0 {
        notify_inode(inode, mask);
    }
    Ok(())
}

/// Linux generic_update_time: the times `what` names become `now`
pub fn generic_update_time(inode: &Inode, what: TimeUpdate, now: Timespec) {
    match what {
        TimeUpdate::Atime => inode.set_atime(now),
        TimeUpdate::CMtime => {
            inode.set_ctime(now);
            inode.set_mtime(now);
        }
    }
}

/// Write access to an inode, held by a file open for writing and by a
/// truncate (Linux get_write_access / put_write_access)
pub struct InodeWrite(InodeRef);

impl InodeRef {
    /// As [`Inode::lock`], the guard owning a reference to the inode (for
    /// an inode looked up while locking, as `lock_rename` does)
    #[track_caller]
    pub fn lock_arc(&self) -> InodeLockArc {
        self.i_rwsem.down_write();
        InodeLockArc(self.clone())
    }

    /// Take write access (Linux get_write_access): ETXTBSY while the
    /// file is being executed
    pub fn get_write_access(&self) -> Result<InodeWrite, KernelError> {
        let c = &self.i_writecount;
        let mut v = c.load(Ordering::Relaxed);
        loop {
            if v < 0 {
                return Err(KernelError::TextBusy);
            }
            match c.compare_exchange_weak(v, v + 1, Ordering::AcqRel, Ordering::Relaxed) {
                Ok(_) => return Ok(InodeWrite(self.clone())),
                Err(now) => v = now,
            }
        }
    }
}

impl Inode {
    /// Deny writes while executing it (Linux exe_file_deny_write_access
    /// on its inode): ETXTBSY while it is open for writing. Taken and
    /// released through a file ([`super::file::DenyWrite`]).
    pub(super) fn deny_write(&self) -> Result<(), KernelError> {
        let c = &self.i_writecount;
        let mut v = c.load(Ordering::Relaxed);
        loop {
            if v > 0 {
                return Err(KernelError::TextBusy);
            }
            match c.compare_exchange_weak(v, v - 1, Ordering::AcqRel, Ordering::Relaxed) {
                Ok(_) => return Ok(()),
                Err(now) => v = now,
            }
        }
    }

    /// Another denial while one is held (fork's copy of it)
    pub(super) fn deny_write_again(&self) {
        self.i_writecount.fetch_sub(1, Ordering::AcqRel);
    }

    /// Release a denial (Linux exe_file_allow_write_access)
    pub(super) fn allow_write(&self) {
        self.i_writecount.fetch_add(1, Ordering::AcqRel);
    }
}

impl Drop for InodeWrite {
    fn drop(&mut self) {
        self.0.i_writecount.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Default `inode->i_fop` based on file type (Linux `init_special_inode` +
/// `no_open_fops` for non-special inodes until the filesystem sets its own).
fn default_i_fop(mode: InodeMode) -> &'static dyn super::file::FileOps {
    if mode.is_chrdev() {
        &super::file::CHAR_FILE_OPS
    } else if mode.is_blkdev() {
        &super::pageio::blkdev_ops::BLOCK_FILE_OPS
    } else if mode.is_fifo() {
        &crate::io::pipe::FIFO_FOPS
    } else {
        &super::file::NO_OPEN_FOPS
    }
}

/// What a new inode starts with ([`Inode::new`], [`Inode::new_device`]):
/// [`Inode::alloc`] builds the inode from it in place
pub struct InodeInit {
    pub ino: InodeId,
    pub mode: InodeMode,
    pub uid: Uid,
    pub gid: Gid,
    pub size: u64,
    pub rdev: DevId,
    pub mtime: Timespec,
    /// Its superblock, a passive reference the inode keeps (Linux
    /// new_inode(sb)); None for one of no filesystem
    pub sb: Option<Arc<SuperBlock>>,
    pub i_op: &'static dyn InodeOps,
    /// Default file operations (Linux `inode->i_fop`). Special inodes default
    /// to their subsystem ops (`CHAR_FILE_OPS`, `BLOCK_FILE_OPS`, `FIFO_FOPS`);
    /// regular/directory inodes default to `NO_OPEN_FOPS` until set via
    /// [`InodeInit::with_fop`].
    pub i_fop: &'static dyn super::file::FileOps,
    /// Set by the filesystem before [`Inode::alloc`] (Linux
    /// i_generation)
    pub i_generation: u32,
}

impl InodeInit {
    /// Set this inode's file operations (`inode->i_fop`).
    pub fn with_fop(mut self, f_op: &'static dyn super::file::FileOps) -> Self {
        self.i_fop = f_op;
        self
    }
}

/// Linux evict: the inode, I_FREEING with no reference left, leaves the
/// writeback and superblock lists (the lists' contract, `InodeList`),
/// its filesystem releases what it still owns while it is still hashed
/// and it is unhashed, the cache's waiters woken (`icache::evict`);
/// then its fields go (`destroy_inode`) and its memory is freed a grace
/// period later (`i_callback`).
///
/// # Safety
/// `p` is I_FREEING with its count at zero; called once.
unsafe fn evict(p: NonNull<Inode>) {
    {
        // SAFETY: live until the free queued below
        let i = unsafe { p.as_ref() };
        super::pageio::fs_writeback::inode_io_list_del(i);
        sb_list_del(i);
        // Linux evict: inode_wait_for_writeback (a writer holds a
        // reference here, so none is left to wait for)
        drop(super::pageio::fs_writeback::inode_wait_for_writeback(
            i,
            i.i_lock.lock(),
        ));
        super::icache::evict(i);
        if i.superblock().is_some_and(|sb| sb.shut_down()) {
            overlapped();
        }
    }
    // SAFETY: evicted, no borrow of it left here; called once
    unsafe { destroy_inode(p.as_ptr()) };
}

/// An eviction that overlapped its superblock's shutdown: nothing puts
/// an inode during it (LOCKING.md, Inode cache), and Linux has no check
/// (its ->evict_inode would use what put_super freed). Off `s_inodes`
/// before ->evict_inode, the inode was not busy to the shutdown, which
/// then released its filesystem's data (`SuperBlock::kill_fs_info_rcu`)
/// with the eviction maybe still using it: reported once the eviction
/// sees the shutdown done
#[cold]
#[inline(never)]
fn overlapped() -> ! {
    panic!("VFS: inode evicted across its superblock's shutdown");
}

/// Drop the `ManuallyDrop` field at `f`
///
/// # Safety
/// `f` points at a live field, valid for writes, that nothing uses or
/// borrows again.
unsafe fn drop_field<T>(f: *mut ManuallyDrop<T>) {
    // SAFETY: `ManuallyDrop<T>` is `repr(transparent)` over `T`; the
    // caller's contract
    unsafe { core::ptr::drop_in_place(f.cast::<T>()) }
}

/// Release what an evicted inode still holds, synchronously: every
/// field with drop glue (Linux evict's truncate_inode_pages_final, then
/// destroy_inode: __destroy_inode's fsnotify_inode_delete,
/// locks_free_lock_context, inode_detach_wb; ->destroy_inode's
/// filesystem data; the superblock reference last, as Linux reads
/// i_sb->s_op there); then the free is queued (call_rcu(&i_rcu,
/// i_callback)), or done at once where no RCU reader can stand on it
///
/// # Safety
/// `i` is an evicted inode whose count reached zero, not borrowed;
/// called once.
unsafe fn destroy_inode(i: *mut Inode) {
    // SAFETY: (each) a field of `i`, dropped once, unborrowed (the
    // caller's contract)
    unsafe { drop_field(&raw mut (*i).i_data) };
    // SAFETY: as above
    unsafe { drop_field(&raw mut (*i).fsnotify) };
    // SAFETY: as above
    unsafe { drop_field(&raw mut (*i).i_flctx) };
    // SAFETY: as above
    unsafe { drop_field(&raw mut (*i).i_wb) };
    // SAFETY: as above
    unsafe { drop_field(&raw mut (*i).i_pipe) };
    // SAFETY: as above
    unsafe { drop_field(&raw mut (*i).sb) };
    let p = i.cast_const().cast::<()>();
    if crate::sync::rcu::can_queue() {
        // SAFETY: `i_rcu` is in the inode, whose memory nothing frees
        // before `i_callback` runs; `i_callback` only drops fields fit
        // for any context and frees the block
        unsafe { crate::sync::rcu::call_rcu(&(*i).i_rcu, i_callback, p) };
    } else {
        // SAFETY: no reader can stand on it (host tests; early boot,
        // one CPU, no RCU yet)
        unsafe { i_callback(p) };
    }
}

/// (`no_glue`) No field of `Inode` has drop glue, and so neither has
/// `Inode`: nothing but `destroy_inode` and `i_callback` writes an
/// inode before its free, and the free (a `Box<Inode>` dropped) only
/// releases the block. Checked per field, on the field's own type; the
/// pattern names every field (no `..`), so a field added fails to build
/// until it is listed here. One with glue fails the assertion: make it
/// `ManuallyDrop` and drop it in `destroy_inode` (or `i_callback`, for
/// one an RCU reader may read).
const _: () = {
    /// No drop glue in the type `f` points at
    const fn glue_free<T>(_: *const T) -> bool {
        !core::mem::needs_drop::<T>()
    }
    macro_rules! no_glue {
        ($($f:ident),* $(,)?) => {
            let u = core::mem::MaybeUninit::<Inode>::uninit();
            let p = u.as_ptr();
            $(
                // SAFETY: a field place of `u`, named, never read
                let f = unsafe { &raw const (*p).$f };
                assert!(glue_free(f), concat!("Inode.", stringify!($f), " has drop glue"));
            )*
            let _ = |i: &Inode| {
                let Inode { $($f: _),* } = i;
            };
        };
    }
    no_glue!(
        i_count,
        i_state,
        i_rcu,
        ino,
        mode,
        uid,
        gid,
        size,
        i_blkbits,
        nlink,
        i_generation,
        i_version,
        i_flags,
        rdev,
        atime,
        mtime,
        ctime,
        sb,
        i_op,
        i_fop,
        i_rwsem,
        i_dio_count,
        i_pipe,
        i_data,
        fsnotify,
        dirtied_when,
        i_io_list,
        i_io_on,
        i_wb,
        i_writecount,
        i_flctx,
        i_hash,
        i_hash_node,
        i_sequence,
        i_sb_list,
        i_link,
        i_private,
        i_lock,
    );
    assert!(!core::mem::needs_drop::<Inode>());
};

/// The inode's memory, a grace period after its teardown (Linux
/// i_callback -> ->free_inode): a symlink's `i_link` and filesystem
/// private data (`i_private`), then the block
///
/// # Safety
/// `p` is an inode `destroy_inode` tore down, freed once, a grace period
/// after (no RCU reader still on it).
unsafe fn i_callback(p: *const ()) {
    let i = p.cast::<Inode>().cast_mut();
    // SAFETY: the inode's memory, still allocated; its teardown left
    // `i_link` alone and no reader stands on it a grace period later;
    // dropped once, here
    unsafe { drop_field(&raw mut (*i).i_link) };
    // SAFETY: as above
    unsafe { drop_field(&raw mut (*i).i_private) };
    // SAFETY: the block `Inode::alloc` made (`Box::into_raw`), freed
    // once; `Inode` has no drop glue (`no_glue`), so this only frees it
    drop(unsafe { Box::from_raw(i) });
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestOps;

    impl InodeOps for TestOps {
        fn lookup(
            &self,
            _dir: &Inode,
            _name: &[u8],
            _flags: super::super::dentry::LookupBits,
        ) -> Result<Found, KernelError> {
            Err(KernelError::NotFound)
        }
    }

    static TEST_OPS: TestOps = TestOps;

    /// Evictions `CountOps` saw
    static EVICTS: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

    /// Counts its evictions, each checked to run I_FREEING with no
    /// reference to take (Linux evict after iput_final)
    struct CountOps;

    impl InodeOps for CountOps {
        fn lookup(
            &self,
            _dir: &Inode,
            _name: &[u8],
            _flags: super::super::dentry::LookupBits,
        ) -> Result<Found, KernelError> {
            Err(KernelError::NotFound)
        }

        fn evict_inode(&self, inode: &Inode) {
            assert!(inode.state() & I_FREEING != 0);
            assert!(inode.igrab().is_none(), "igrab of a freeing inode");
            EVICTS.fetch_add(1, Ordering::Relaxed);
        }
    }

    static COUNT_OPS: CountOps = CountOps;

    /// ihold and igrab count up, iput down; only the last put evicts,
    /// once, and from then on igrab refuses it
    #[test]
    fn last_iput_evicts_once() {
        let i = Inode::alloc(Inode::new(
            1,
            InodeMode::regular(0o644),
            0,
            0,
            0,
            Timespec::ZERO,
            None,
            &COUNT_OPS,
        ))
        .unwrap();
        assert_eq!(InodeRef::count(&i), 1);
        let held = i.clone();
        let grabbed = i.igrab().unwrap();
        assert!(InodeRef::ptr_eq(&grabbed, &i) && InodeRef::count(&i) == 3);
        drop((held, grabbed));
        assert_eq!(InodeRef::count(&i), 1);
        assert_eq!(i.state(), 0);
        assert_eq!(EVICTS.load(Ordering::Relaxed), 0);
        drop(i);
        assert_eq!(EVICTS.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn dio_count() {
        let i = Inode::alloc(Inode::new(
            1,
            InodeMode::regular(0o644),
            0,
            0,
            0,
            Timespec::ZERO,
            None,
            &TEST_OPS,
        ))
        .unwrap();
        // None in flight: no wait
        i.inode_dio_wait();
        i.inode_dio_begin();
        {
            let _g = i.dio_guard();
            assert_eq!(i.dio_count(), 2);
        }
        assert_eq!(i.dio_count(), 1);
        i.inode_dio_end();
        assert_eq!(i.dio_count(), 0);
        i.inode_dio_wait();
        // The wakeup's queue is the variable's, the same every time
        assert!(core::ptr::eq(
            var_waitqueue(i.dio_key()),
            var_waitqueue(i.dio_key())
        ));
    }

    #[test]
    fn private_data_typed_and_rcu_drop() {
        use core::sync::atomic::AtomicUsize;

        struct Foo {
            val: u64,
            drops: Arc<AtomicUsize>,
        }
        impl Drop for Foo {
            fn drop(&mut self) {
                self.drops.fetch_add(1, Ordering::Relaxed);
            }
        }
        struct Bar;

        let drops = Arc::new(AtomicUsize::new(0));
        let i = Inode::alloc(Inode::new(
            7,
            InodeMode::regular(0o644),
            0,
            0,
            0,
            Timespec::ZERO,
            None,
            &TEST_OPS,
        ))
        .unwrap();

        // Unset slot returns None
        assert!(i.data::<Foo>().is_none());

        // Set once and borrow lock-free
        i.set_data(Foo {
            val: 42,
            drops: drops.clone(),
        })
        .unwrap();
        assert_eq!(i.data::<Foo>().map(|f| f.val), Some(42));
        // Wrong type downcast returns None
        assert!(i.data::<Bar>().is_none());
        assert_eq!(drops.load(Ordering::Relaxed), 0);

        // Dropping the last InodeRef runs i_callback (synchronously in host tests)
        // and frees the private data.
        drop(i);
        assert_eq!(drops.load(Ordering::Relaxed), 1);
    }

    #[test]
    #[should_panic(expected = "private data set twice")]
    fn set_data_twice_panics() {
        let i = Inode::alloc(Inode::new(
            8,
            InodeMode::regular(0o644),
            0,
            0,
            0,
            Timespec::ZERO,
            None,
            &TEST_OPS,
        ))
        .unwrap();
        i.set_data(1u32).unwrap();
        let _ = i.set_data(2u32);
    }

    /// Custom `InodeOps` for testing atomic multi-field `setattr` and
    /// single-hook positive/negative `lookup`.
    struct AttrLookupOps;

    impl InodeOps for AttrLookupOps {
        fn lookup(
            &self,
            dir: &Inode,
            name: &[u8],
            flags: super::super::dentry::LookupBits,
        ) -> Result<Found, KernelError> {
            match name {
                b"hit" => {
                    let child = Inode::alloc(Inode::new(
                        99,
                        InodeMode::regular(0o644),
                        0,
                        0,
                        0,
                        Timespec::ZERO,
                        None,
                        &ATTR_LOOKUP_OPS,
                    ))?;
                    Ok(Found::positive_at(child, dir.iversion()))
                }
                b"auto" if flags.contains(super::super::dentry::LookupBits::AUTOMOUNT) => {
                    let child = Inode::alloc(Inode::new(
                        100,
                        InodeMode::directory(0o755),
                        0,
                        0,
                        0,
                        Timespec::ZERO,
                        None,
                        &ATTR_LOOKUP_OPS,
                    ))?;
                    Ok(Found::positive(child))
                }
                b"neg" => Ok(Found::negative(dir.iversion())),
                _ => Err(KernelError::NotFound),
            }
        }

        fn setattr(&self, inode: &InodeRef, attr: &Iattr) -> Result<(), KernelError> {
            setattr_prepare(inode, attr)?;
            if let Some(sz) = attr.size {
                // Reject sentinel size to verify no partial attribute mutation on error
                if sz == 0xDEAD_BEEF {
                    return Err(KernelError::Io);
                }
                inode.set_size(sz);
            }
            setattr_copy(inode, attr);
            Ok(())
        }
    }

    static ATTR_LOOKUP_OPS: AttrLookupOps = AttrLookupOps;

    /// Verify `setattr_prepare_as` Linux errno order:
    /// immutable/append -> swapfile -> uid/gid/mode/times/touch -> force
    #[test]
    fn setattr_prepare_errno_order() {
        use crate::task::GroupInfo;

        let i = Inode::alloc(Inode::new(
            10,
            InodeMode::regular(0o644),
            1000,
            1000,
            64,
            Timespec::ZERO,
            None,
            &ATTR_LOOKUP_OPS,
        ))
        .unwrap();

        use crate::task::{Gid as CredGid, Uid as CredUid};
        let owner = Cred::new(CredUid::new(1000), CredGid::new(1000));
        let mut other = Cred::new(CredUid::new(2000), CredGid::new(2000));
        let mut owner_in_grp = Cred::new(CredUid::new(1000), CredGid::new(1000));
        owner_in_grp.groups = GroupInfo::new(alloc::vec![CredGid::new(3000)]);

        // Unprivileged non-owner: uid/gid/mode/explicit-times -> EPERM
        assert_eq!(
            setattr_prepare_as(
                &other,
                &i,
                &Iattr {
                    uid: Some(2000),
                    ..Default::default()
                }
            ),
            Err(KernelError::NotPermitted)
        );
        assert_eq!(
            setattr_prepare_as(
                &other,
                &i,
                &Iattr {
                    gid: Some(2000),
                    ..Default::default()
                }
            ),
            Err(KernelError::NotPermitted)
        );
        assert_eq!(
            setattr_prepare_as(
                &other,
                &i,
                &Iattr {
                    mode: Some(0o600),
                    ..Default::default()
                }
            ),
            Err(KernelError::NotPermitted)
        );
        assert_eq!(
            setattr_prepare_as(
                &other,
                &i,
                &Iattr {
                    atime: Some(Timespec::from_secs(1)),
                    atime_set: true,
                    ..Default::default()
                }
            ),
            Err(KernelError::NotPermitted)
        );

        // Touch (utimes NULL): non-owner without write bit -> EACCES; with write bit -> Ok
        assert_eq!(
            setattr_prepare_as(
                &other,
                &i,
                &Iattr {
                    touch: true,
                    ..Default::default()
                }
            ),
            Err(KernelError::PermissionDenied)
        );
        i.set_mode_perm(0o666);
        assert_eq!(
            setattr_prepare_as(
                &other,
                &i,
                &Iattr {
                    touch: true,
                    ..Default::default()
                }
            ),
            Ok(())
        );
        // Explicit mtime_set still requires owner even with 0o666 -> EPERM
        assert_eq!(
            setattr_prepare_as(
                &other,
                &i,
                &Iattr {
                    mtime: Some(Timespec::from_secs(2)),
                    mtime_set: true,
                    ..Default::default()
                }
            ),
            Err(KernelError::NotPermitted)
        );

        // Owner may keep own uid, change to supplementary group, chmod, explicit times
        assert_eq!(
            setattr_prepare_as(
                &owner_in_grp,
                &i,
                &Iattr {
                    uid: Some(1000),
                    gid: Some(3000),
                    mode: Some(0o640),
                    atime: Some(Timespec::from_secs(5)),
                    atime_set: true,
                    ..Default::default()
                }
            ),
            Ok(())
        );
        // Owner cannot chown to another uid without CAP_CHOWN
        assert_eq!(
            setattr_prepare_as(
                &owner,
                &i,
                &Iattr {
                    uid: Some(2000),
                    ..Default::default()
                }
            ),
            Err(KernelError::NotPermitted)
        );
        // Owner cannot chgrp to group they are not in
        assert_eq!(
            setattr_prepare_as(
                &owner,
                &i,
                &Iattr {
                    gid: Some(4000),
                    ..Default::default()
                }
            ),
            Err(KernelError::NotPermitted)
        );

        // Force bypasses ownership checks
        other.fsuid = CredUid::new(2000);
        assert_eq!(
            setattr_prepare_as(
                &other,
                &i,
                &Iattr {
                    mode: Some(0o600),
                    force: true,
                    ..Default::default()
                }
            ),
            Ok(())
        );

        // S_IMMUTABLE beats everything (EPERM), even with force or swapfile
        i.set_swapfile(true);
        i.set_immutable(true);
        assert_eq!(
            setattr_prepare_as(
                &owner,
                &i,
                &Iattr {
                    size: Some(0),
                    force: true,
                    ..Default::default()
                }
            ),
            Err(KernelError::NotPermitted)
        );

        // Without immutable, S_SWAPFILE on size change -> ETXTBSY
        i.set_immutable(false);
        assert_eq!(
            setattr_prepare_as(
                &owner,
                &i,
                &Iattr {
                    size: Some(0),
                    force: true,
                    ..Default::default()
                }
            ),
            Err(KernelError::TextBusy)
        );
        i.set_swapfile(false);

        // S_APPEND refuses mode/uid/gid/size/explicit-times/touch with EPERM
        i.set_append(true);
        assert_eq!(
            setattr_prepare_as(
                &owner,
                &i,
                &Iattr {
                    mode: Some(0o644),
                    ..Default::default()
                }
            ),
            Err(KernelError::NotPermitted)
        );
        assert_eq!(
            setattr_prepare_as(
                &owner,
                &i,
                &Iattr {
                    size: Some(0),
                    ..Default::default()
                }
            ),
            Err(KernelError::NotPermitted)
        );
        assert_eq!(
            setattr_prepare_as(
                &owner,
                &i,
                &Iattr {
                    touch: true,
                    ..Default::default()
                }
            ),
            Err(KernelError::NotPermitted)
        );
    }

    /// Verify `notify_change`: SUID/SGID clearing on chown & truncate, and
    /// atomic multi-field `Iattr` (including no partial updates on failure).
    #[test]
    // notify_change reads current task credentials (unavailable in aarch64 EL0 host tests)
    #[cfg_attr(target_arch = "aarch64", ignore)]
    fn notify_change_suid_sgid_and_multi_field() {
        let i = Inode::alloc(Inode::new(
            11,
            InodeMode::regular(0o6755), // SUID | SGID | rwxr-xr-x
            0,
            0,
            128,
            Timespec::ZERO,
            None,
            &ATTR_LOOKUP_OPS,
        ))
        .unwrap();

        // 1. Chown clears SUID and SGID (since S_IXGRP is set) on regular file
        {
            let _l = i.lock();
            notify_change(
                &i,
                &Iattr {
                    uid: Some(1000),
                    gid: Some(1000),
                    kill_suid: true,
                    kill_sgid: true,
                    ..Default::default()
                },
            )
            .unwrap();
        }
        assert_eq!(i.uid(), 1000);
        assert_eq!(i.gid(), 1000);
        assert_eq!(i.mode().perm(), 0o0755);

        // 2. Truncate with kill_suid/kill_sgid clears set-id bits atomically with size
        i.set_mode_perm(0o6755);
        {
            let _l = i.lock();
            notify_change(
                &i,
                &Iattr {
                    size: Some(32),
                    kill_suid: true,
                    kill_sgid: true,
                    force: true,
                    ..Default::default()
                },
            )
            .unwrap();
        }
        assert_eq!(i.get_size(), 32);
        assert_eq!(i.mode().perm(), 0o0755);

        // 3. Atomic multi-field Iattr applies mode + uid + gid + size + times together
        let t_a = Timespec::from_secs(100);
        let t_m = Timespec::from_secs(200);
        let t_c = Timespec::from_secs(300);
        {
            let _l = i.lock();
            notify_change(
                &i,
                &Iattr {
                    mode: Some(0o640),
                    uid: Some(500),
                    gid: Some(600),
                    size: Some(16),
                    atime: Some(t_a),
                    mtime: Some(t_m),
                    ctime: Some(t_c),
                    ..Default::default()
                },
            )
            .unwrap();
        }
        assert_eq!(i.mode().perm(), 0o640);
        assert_eq!(i.uid(), 500);
        assert_eq!(i.gid(), 600);
        assert_eq!(i.get_size(), 16);
        assert_eq!(i.atime(), t_a);
        assert_eq!(i.mtime(), t_m);
        assert_eq!(i.ctime(), t_c);

        // 4. Failed setattr leaves inode attributes unchanged (no partial mutation)
        {
            let _l = i.lock();
            let err = notify_change(
                &i,
                &Iattr {
                    mode: Some(0o777),
                    uid: Some(42),
                    size: Some(0xDEAD_BEEF),
                    ..Default::default()
                },
            );
            assert_eq!(err, Err(KernelError::Io));
        }
        assert_eq!(i.mode().perm(), 0o640);
        assert_eq!(i.uid(), 500);
        assert_eq!(i.get_size(), 16);
    }

    /// Verify unified single `InodeOps::lookup` returning `Found` for positive,
    /// negative (`d_time`), automount-flagged, and ENOENT lookups.
    #[test]
    fn unified_lookup_positive_negative_and_flags() {
        use super::super::dentry::LookupBits;

        let dir = Inode::alloc(Inode::new(
            12,
            InodeMode::directory(0o755),
            0,
            0,
            0,
            Timespec::ZERO,
            None,
            &ATTR_LOOKUP_OPS,
        ))
        .unwrap();
        dir.inc_iversion();
        dir.inc_iversion();
        assert_eq!(dir.iversion(), 2);

        // Positive entry carries inode and d_time
        let hit = dir
            .i_op()
            .lookup(&dir, b"hit", LookupBits::empty())
            .unwrap();
        assert_eq!(hit.inode.as_ref().map(|i| i.ino), Some(99));
        assert_eq!(hit.d_time, 2);

        // Negative dentry carries None inode and d_time
        let neg = dir
            .i_op()
            .lookup(&dir, b"neg", LookupBits::empty())
            .unwrap();
        assert!(neg.inode.is_none());
        assert_eq!(neg.d_time, 2);

        // LookupBits::AUTOMOUNT distinguishes traversal from create/unlink lookups
        assert!(
            dir.i_op()
                .lookup(&dir, b"auto", LookupBits::empty())
                .is_err()
        );
        let auto = dir
            .i_op()
            .lookup(&dir, b"auto", LookupBits::AUTOMOUNT)
            .unwrap();
        assert_eq!(auto.inode.as_ref().map(|i| i.ino), Some(100));

        // Missing non-cached entry returns ENOENT
        assert!(
            dir.i_op()
                .lookup(&dir, b"missing", LookupBits::empty())
                .is_err()
        );
    }
}
