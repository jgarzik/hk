//! Virtual filesystem and filesystem implementations
//!
//! This module provides the VFS layer and filesystem implementations
//! including CPIO (initramfs), ramfs, and procfs.

// Core VFS objects and path resolution
pub mod dentry;
pub mod file;
pub mod fs_parse;
pub mod fsstruct;
pub mod icache;
pub mod inode;
pub mod libfs;
pub mod mount;
pub mod name;
pub mod namei;
pub mod path_ref;
pub mod seq_file;
pub mod superblock;
pub mod uapi;

// Devices, permissions, file locks, and I/O helpers
pub mod chardev;
pub mod dac;
pub mod exportfs;
pub mod flock;
pub mod ioctl;
pub mod iov_iter;
pub mod locks;
pub mod pageio;
pub mod posix_lock;
pub mod splice;

// Syscall implementation modules
pub mod dir;
pub mod fd;
pub mod fhandle;
pub mod io;
pub mod iov;
pub mod link;
pub mod nav;
pub mod open;
pub mod perm;
pub mod stat;
pub mod syscall;
pub mod xattr;

// Concrete and pseudo filesystem implementations
pub mod filesystems;

// Re-exports for convenience
pub use crate::util::error::KernelError;
use crate::util::error::KernelResult;
pub use dac::{MAY_EXEC, MAY_READ, MAY_WRITE};
pub use dentry::{Dentry, DentryRef, is_subdir};
pub use file::{
    DirContext, DirEntry, DriverPages, FMode, File, FileOps, FileRef, MmapKind, MmapReq, MmapSpec,
    RwFlags, file_count, flags,
};
pub use filesystems::ramfs::{ramfs_create_chrdev, ramfs_create_dir};
pub use fsstruct::{FsStruct, exit_task_fs, get_task_fs, init_task_fs};
pub use inode::{DevId, FileType, Inode, InodeMode, InodeRef};
pub use ioctl::IoctlCmd;
pub use namei::{
    LookupFlags, lookup_excl, lookup_one, lookup_path, lookup_path_at, lookup_path_flags,
};
pub use path_ref::Path;
pub use superblock::{LinuxStatFs, SuperBlock, init_fs_registry};

use alloc::sync::Arc;

/// Open a file for execve (Linux do_open_execat): the walk's search
/// checks, then may_open for MAY_EXEC (x permission; CAP_DAC_OVERRIDE
/// only if some x bit is set; directories and devices EACCES) and a
/// regular file. Kernel-internal callers (init) have root credentials.
///
/// Returns a read-only file, or ENOENT, EACCES, ...
pub fn kernel_open_exec(path: &[u8]) -> KernelResult<FileRef> {
    let p = namei::path_lookup(crate::fs::namei::Start::Cwd, path, LookupFlags::open())?;
    open_exec(p)
}

/// The checks and open of kernel_open_exec on a dentry already looked up
/// (execveat: relative to a dirfd, the dirfd's own file, or a final
/// symlink not followed, which is ELOOP like Linux's may_open)
pub fn open_exec(path: Path) -> KernelResult<FileRef> {
    let dentry = path.dentry.clone();
    let inode = dentry.get_inode().ok_or(KernelError::NotFound)?;
    if inode.mode().is_symlink() {
        return Err(KernelError::TooManySymlinks);
    }
    // may_open: no exec from a noexec mount (path_noexec)
    if inode.mode().is_file() && path.mnt.flags() & mount::MNT_NOEXEC != 0 {
        return Err(KernelError::PermissionDenied);
    }
    crate::task::with_current_cred(|c| dac::may_open(c, &inode, MAY_EXEC, flags::O_RDONLY))?;
    if !inode.mode().is_file() {
        return Err(KernelError::PermissionDenied);
    }
    let f_op = inode.i_fop();
    File::try_alloc(dentry, Some(path.mnt.clone()), flags::O_RDONLY, f_op)
}

// Rename locking helpers (Linux lock_rename pattern from fs/namei.c)

/// Lock two directories for rename operation
///
/// This implements Linux's lock_rename() pattern from fs/namei.c.
///
/// For cross-directory renames, acquires the per-superblock s_vfs_rename_mutex
/// first to prevent tree topology changes during ancestor checks. This matches
/// Linux's lock_rename() which serializes all cross-directory renames on the
/// same filesystem.
///
/// Lock ordering:
/// 1. If cross-directory: acquire SuperBlock.s_vfs_rename_mutex
/// 2. If same directory: single lock only
/// 3. If p1 is ancestor of p2: lock p1 first, then p2
/// 4. If p2 is ancestor of p1: lock p2 first, then p1
/// 5. Otherwise: lock by address order (lower address first)
///
/// Returns the held locks; `trap()` is the parent that is an ancestor
/// of the other, if one is: the source may not move into its own
/// subtree.
pub fn lock_rename(p1: &DentryRef, p2: &DentryRef) -> RenameLock {
    let lock = |d: &DentryRef| d.get_inode().map(|i| i.lock_arc());
    let mut g = RenameLock {
        locks: [None, None],
        sb: None,
    };
    // Same directory - single lock, no need for superblock mutex
    if same_dir(p1, p2) {
        g.locks[0] = lock(p1);
        return g;
    }

    // Cross-directory: the superblock mutex first, so the tree's shape
    // cannot change during the ancestor checks (Linux s_vfs_rename_mutex)
    if let Some(sb) = p1.superblock() {
        sb.s_vfs_rename_mutex.lock_raw(); // released by RenameLock's drop
        g.sb = Some(sb);
    }

    // Ancestor first (parent before child), else by address
    let first_p1 = if is_subdir(p2, p1) {
        true
    } else if is_subdir(p1, p2) {
        false
    } else {
        DentryRef::as_ptr(p1) < DentryRef::as_ptr(p2)
    };
    let (a, b) = if first_p1 { (p1, p2) } else { (p2, p1) };
    g.locks[0] = lock(a);
    g.locks[1] = lock(b);
    g
}

/// The locks of [`lock_rename`]: released in reverse, then the
/// superblock's rename mutex (Linux unlock_rename)
#[must_use]
pub struct RenameLock {
    /// The parents' i_rwsem, in the order taken
    locks: [Option<inode::InodeLockArc>; 2],
    /// Its s_vfs_rename_mutex is held (cross-directory)
    sb: Option<Arc<SuperBlock>>,
}

impl Drop for RenameLock {
    fn drop(&mut self) {
        self.locks[1].take();
        self.locks[0].take();
        if let Some(sb) = self.sb.take() {
            // SAFETY: taken in lock_rename for this guard, released once
            unsafe { sb.s_vfs_rename_mutex.unlock_raw() };
        }
    }
}

/// Same directory for lock_rename: the same dentry, or two dentries of
/// one inode (bind mounts) - its i_rwsem must be taken once
fn same_dir(p1: &DentryRef, p2: &DentryRef) -> bool {
    DentryRef::ptr_eq(p1, p2)
        || matches!((p1.get_inode(), p2.get_inode()), (Some(a), Some(b)) if InodeRef::ptr_eq(&a, &b))
}

/// The non-directories of `a` and `b`, each once, lowest address first
/// (Linux lock_two_nondirectories order)
fn nondirs<'a>(a: Option<&'a InodeRef>, b: Option<&'a InodeRef>) -> [Option<&'a InodeRef>; 2] {
    let nd = |i: Option<&'a InodeRef>| i.filter(|i| !i.mode().is_dir());
    let (a, b) = (nd(a), nd(b));
    match (a, b) {
        (Some(x), Some(y)) if InodeRef::ptr_eq(x, y) => [Some(x), None],
        (Some(x), Some(y)) if InodeRef::as_ptr(y) < InodeRef::as_ptr(x) => [Some(y), Some(x)],
        _ => [a, b],
    }
}

/// Lock two inodes that are not directories, by address (Linux
/// lock_two_nondirectories): a rename's source and target inside the
/// parents' locks, so their link counts do not race a link or unlink in
/// another directory. Directories are skipped: [`lock_rename_children`]
/// orders those.
pub fn lock_two_nondirs<'a>(a: Option<&'a InodeRef>, b: Option<&'a InodeRef>) -> NondirsLock<'a> {
    let [x, y] = nondirs(a, b);
    let first = x.map(|i| i.lock());
    NondirsLock([first, y.map(|i| i.lock())])
}

/// The locks of [`lock_two_nondirs`] and [`lock_rename_children`],
/// released in reverse order
#[must_use]
pub struct NondirsLock<'a>([Option<inode::InodeLock<'a>>; 2]);

/// One of the two inodes a rename moves
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Child {
    Source,
    Target,
}

/// Which of a rename's source and target vfs_rename locks, in order
/// (Linux vfs_rename "Lock children"), given whether the source is a
/// directory, whether the target (if there is one) is, whether the
/// parents differ and whether it is an exchange: a directory that
/// changes parent (its ".." is rewritten: the source of a
/// cross-directory rename, the target of a cross-directory exchange)
/// and a directory that is replaced, then the non-directory. None: two
/// non-directories, locked by address.
fn rename_children(
    is_dir: bool,
    new_is_dir: Option<bool>,
    cross: bool,
    exchange: bool,
) -> Option<[Option<Child>; 2]> {
    let lock_old_subdir = cross;
    let lock_new_subdir = cross || !exchange;
    match (is_dir, new_is_dir) {
        (true, t) => Some([
            lock_old_subdir.then_some(Child::Source),
            t.filter(|&dir| !dir || lock_new_subdir)
                .map(|_| Child::Target),
        ]),
        (false, Some(true)) => Some([
            lock_new_subdir.then_some(Child::Target),
            Some(Child::Source),
        ]),
        (false, _) => None,
    }
}

/// Lock the inodes a rename moves, inside the parents' locks (Linux
/// vfs_rename): as [`rename_children`] orders them, two
/// non-directories as [`lock_two_nondirs`]. `cross`: the parents
/// differ, so the caller's [`lock_rename`] holds s_vfs_rename_mutex,
/// without which two unrelated directories are never locked. The
/// caller has refused a source or target that is an ancestor of a
/// parent (the trap), so neither is a directory already locked.
pub fn lock_rename_children<'a>(
    source: &'a InodeRef,
    target: Option<&'a InodeRef>,
    cross: bool,
    exchange: bool,
) -> NondirsLock<'a> {
    let dir = |i: &InodeRef| i.mode().is_dir();
    let Some(order) = rename_children(dir(source), target.map(dir), cross, exchange) else {
        return lock_two_nondirs(Some(source), target);
    };
    let pick = |c: Option<Child>| match c? {
        Child::Source => Some(source),
        Child::Target => target,
    };
    let first = pick(order[0]).map(|i| i.lock());
    NondirsLock([first, pick(order[1]).map(|i| i.lock())])
}

impl Drop for NondirsLock<'_> {
    fn drop(&mut self) {
        self.0[1].take();
        self.0[0].take();
    }
}

#[cfg(test)]
mod tests {
    use super::Child::{Source, Target};
    use super::rename_children;

    /// Linux vfs_rename's "Lock children" table: `lock_old_subdir` is a
    /// cross-directory rename, `lock_new_subdir` that or no exchange
    #[test]
    fn rename_locks_moved_dirs() {
        let (cross, same, exch, plain) = (true, false, true, false);
        let (dir, file, none) = (Some(true), Some(false), None);
        // A directory moving to another parent is locked: ".." changes
        assert_eq!(
            rename_children(true, none, cross, plain),
            Some([Some(Source), None])
        );
        // ... and before the directory it replaces
        assert_eq!(
            rename_children(true, dir, cross, plain),
            Some([Some(Source), Some(Target)])
        );
        // Within one parent only the replaced directory is
        assert_eq!(rename_children(true, none, same, plain), Some([None, None]));
        assert_eq!(
            rename_children(true, dir, same, plain),
            Some([None, Some(Target)])
        );
        // An exchange within one parent moves neither directory
        assert_eq!(rename_children(true, dir, same, exch), Some([None, None]));
        // Across parents both change their ".."
        assert_eq!(
            rename_children(true, dir, cross, exch),
            Some([Some(Source), Some(Target)])
        );
        // A directory exchanged with a file: the directory first when it
        // changes parent, the file always
        assert_eq!(
            rename_children(true, file, cross, exch),
            Some([Some(Source), Some(Target)])
        );
        assert_eq!(
            rename_children(true, file, same, exch),
            Some([None, Some(Target)])
        );
        assert_eq!(
            rename_children(false, dir, cross, exch),
            Some([Some(Target), Some(Source)])
        );
        assert_eq!(
            rename_children(false, dir, same, exch),
            Some([None, Some(Source)])
        );
        // Two non-directories go by address
        assert_eq!(rename_children(false, file, cross, plain), None);
        assert_eq!(rename_children(false, none, same, plain), None);
        assert_eq!(rename_children(false, file, cross, exch), None);
    }
}
