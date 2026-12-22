//! Global `/proc` directory entry tree (`ProcDirEntry`) and registration API
//! (Linux `fs/proc/generic.c` and `fs/proc/root.c`).
//!
//! Subsystems register static `/proc` files, sequence files, custom files,
//! subdirectories, and fixed symlinks onto the global PDE tree via
//! [`proc_create_single`], [`proc_create_seq`], [`proc_create_file`],
//! [`proc_mkdir`], and [`proc_symlink`]. Every `/proc` mount instantiates
//! inodes on demand from this tree, so entries registered before or after
//! mount are immediately visible to both `lookup` and `readdir` with matching
//! inode numbers.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use spin::Once;

use crate::fs::KernelError;
use crate::fs::dentry::LookupBits;
use crate::fs::file::{DirContext, DirEntry, File, FileOps, RwFlags};
use crate::fs::inode::{FileType, Found, Iattr, Inode, InodeMode, InodeOps, InodeRef, Link};
use crate::fs::iov_iter::{IovDest, IovSource};
use crate::fs::seq_file::{SeqBuf, SeqFile, SeqOps, try_generate};
use crate::fs::superblock::SuperBlock;
use crate::io::poll::{DEFAULT_POLLMASK, PollTable};
use crate::sync::Spinlock;
use crate::util::kalloc::try_arc;

use super::{
    ProcPid, ProcfsInodeData, current_time, opts, pid, pid_ino, proc_setattr, proc_sysctl, set_data,
};

/// Root `/proc` inode number (Linux `PROC_ROOT_INO`).
pub(super) const PROC_ROOT_INO: u64 = 1;

/// Inode slot of `/proc/self` (`pid_ino(0, SELF_INO_SLOT)`).
pub(super) const SELF_INO_SLOT: u64 = 999;

/// First readdir position of PID entries in `/proc` root (Linux
/// `FIRST_PROCESS_ENTRY`): static entries sit below it.
const PID_POS: u64 = 256;

/// Next inode number for registered PDEs (below `1 << 60`, disjoint from
/// `/proc/sys/net` dynamic inodes and `pid_ino`).
static NEXT_PDE_INO: AtomicU64 = AtomicU64::new(PROC_ROOT_INO + 1);

/// Global `/proc` PDE root (Linux `proc_root`).
static PROC_ROOT: Once<Arc<ProcDirEntry>> = Once::new();

/// Operations for a custom `/proc` file registered via [`proc_create_file`]
/// (Linux `struct proc_ops`).
pub trait ProcFileOps: Send + Sync {
    /// Open hook (e.g. attach per-open state or a [`SeqFile`]).
    fn open(&self, _file: &File) -> Result<(), KernelError> {
        Ok(())
    }

    /// Read at `at` (or file position) into `to`.
    fn read_iter(
        &self,
        file: &File,
        to: &mut IovDest<'_>,
        at: Option<u64>,
        rw: RwFlags,
    ) -> Result<usize, KernelError>;

    /// Write from `from` at `at` (or file position); read-only files return `EIO`.
    fn write_iter(
        &self,
        _file: &File,
        _from: &mut IovSource<'_>,
        _at: Option<u64>,
        _rw: RwFlags,
    ) -> Result<usize, KernelError> {
        Err(KernelError::Io)
    }

    /// Poll readiness (default: `DEFAULT_POLLMASK`).
    fn poll(&self, _file: &File, _pt: Option<&mut PollTable<'_>>) -> u16 {
        DEFAULT_POLLMASK
    }
}

/// Single-shot `/proc` file callback writing into a [`SeqBuf`].
pub type SingleShow = fn(&mut SeqBuf) -> Result<(), KernelError>;

/// Single-shot `/proc` file callback returning `Vec<u8>` directly.
pub type SingleVecShow = fn() -> Vec<u8>;

/// What a registered [`ProcDirEntry`] represents.
pub enum PdeKind {
    /// Directory containing registered children (Linux `pde->subdir`).
    Dir {
        children: Spinlock<BTreeMap<String, Arc<ProcDirEntry>>>,
    },
    /// Single-shot generated file writing into a [`SeqBuf`] (`proc_create_single`).
    Single(SingleShow),
    /// Single-shot generated file returning `Vec<u8>` directly.
    SingleVec(SingleVecShow),
    /// Record-oriented sequence file (`proc_create_seq`).
    Seq(&'static dyn SeqOps),
    /// Custom file backed by [`ProcFileOps`] (`proc_create_file`).
    File(&'static dyn ProcFileOps),
    /// Fixed symlink (`proc_symlink`, e.g. `/proc/mounts` -> `self/mounts`).
    Symlink(&'static [u8]),
    /// Global `/proc/sys/...` sysctl file.
    Sysctl(&'static crate::sysctl::Ctl),
    /// Root `/proc/sys/net` dynamic per-namespace sysctl directory.
    SysctlNetRoot,
}

/// One node in the global `/proc` PDE tree (Linux `struct proc_dir_entry`).
pub struct ProcDirEntry {
    pub ino: u64,
    pub mode: InodeMode,
    pub is_root: bool,
    removed: AtomicBool,
    pub kind: PdeKind,
}

impl ProcDirEntry {
    fn new(mode: InodeMode, is_root: bool, kind: PdeKind) -> Result<Arc<Self>, KernelError> {
        let ino = if is_root {
            PROC_ROOT_INO
        } else {
            NEXT_PDE_INO.fetch_add(1, Ordering::Relaxed)
        };
        try_arc(Self {
            ino,
            mode,
            is_root,
            removed: AtomicBool::new(false),
            kind,
        })
    }

    /// True once removed via [`proc_remove`].
    pub fn is_removed(&self) -> bool {
        self.removed.load(Ordering::Acquire)
    }

    /// Directory entry file type for `readdir`.
    pub fn file_type(&self) -> FileType {
        match self.kind {
            PdeKind::Dir { .. } | PdeKind::SysctlNetRoot => FileType::Directory,
            PdeKind::Symlink(_) => FileType::Symlink,
            PdeKind::Single(_)
            | PdeKind::SingleVec(_)
            | PdeKind::Seq(_)
            | PdeKind::File(_)
            | PdeKind::Sysctl(_) => FileType::Regular,
        }
    }

    /// Look up a direct child by name (returns `None` if not a directory or missing).
    pub fn lookup_child(&self, name: &str) -> Option<Arc<Self>> {
        match &self.kind {
            PdeKind::Dir { children } => children.lock().get(name).cloned(),
            _ => None,
        }
    }

    /// Snapshot direct children `(ino, file_type, name)` without holding the lock
    /// across `ctx.emit`.
    pub fn snapshot_children(&self) -> Vec<(u64, FileType, Vec<u8>)> {
        let PdeKind::Dir { children } = &self.kind else {
            return Vec::new();
        };
        let guard = children.lock();
        guard
            .iter()
            .map(|(name, child)| (child.ino, child.file_type(), Vec::from(name.as_bytes())))
            .collect()
    }

    fn insert_child(&self, name: &str, child: Arc<Self>) -> Result<Arc<Self>, KernelError> {
        let PdeKind::Dir { children } = &self.kind else {
            return Err(KernelError::NotDirectory);
        };
        let mut guard = children.lock();
        if guard.contains_key(name) {
            return Err(KernelError::AlreadyExists);
        }
        guard.insert(String::from(name), child.clone());
        Ok(child)
    }
}

/// Return the global `/proc` root PDE (creating it on first access).
pub fn proc_root() -> &'static Arc<ProcDirEntry> {
    PROC_ROOT.call_once(|| {
        ProcDirEntry::new(
            InodeMode::directory(0o555),
            true,
            PdeKind::Dir {
                children: Spinlock::new(BTreeMap::new()),
            },
        )
        .expect("procfs: failed to allocate proc_root")
    })
}

fn parent_or_root(parent: Option<&Arc<ProcDirEntry>>) -> &Arc<ProcDirEntry> {
    parent.unwrap_or_else(|| proc_root())
}

fn register_pde(
    parent: Option<&Arc<ProcDirEntry>>,
    name: &str,
    mode: InodeMode,
    kind: PdeKind,
) -> Result<Arc<ProcDirEntry>, KernelError> {
    if name.is_empty() || name == "." || name == ".." || name.contains('/') {
        return Err(KernelError::InvalidArgument);
    }
    let entry = ProcDirEntry::new(mode, false, kind)?;
    parent_or_root(parent).insert_child(name, entry)
}

/// Register a single-shot `/proc/<name>` file whose `show` writes into a [`SeqBuf`]
/// (Linux `proc_create_single`).
pub fn proc_create_single(
    name: &str,
    mode: u16,
    show: fn(&mut SeqBuf) -> Result<(), KernelError>,
) -> Result<Arc<ProcDirEntry>, KernelError> {
    proc_create_single_in(None, name, mode, show)
}

/// Register a single-shot `/proc` file under `parent` (`None` = `/proc` root).
pub fn proc_create_single_in(
    parent: Option<&Arc<ProcDirEntry>>,
    name: &str,
    mode: u16,
    show: fn(&mut SeqBuf) -> Result<(), KernelError>,
) -> Result<Arc<ProcDirEntry>, KernelError> {
    let mode = if mode == 0 { 0o444 } else { mode };
    register_pde(
        parent,
        name,
        InodeMode::regular(mode),
        PdeKind::Single(show),
    )
}

/// Register a single-shot `/proc` file backed by a `fn() -> Vec<u8>` generator
/// under `parent` (`None` = `/proc` root).
pub fn proc_create_single_fn(
    parent: Option<&Arc<ProcDirEntry>>,
    name: &str,
    mode: u16,
    show: fn() -> Vec<u8>,
) -> Result<Arc<ProcDirEntry>, KernelError> {
    let mode = if mode == 0 { 0o444 } else { mode };
    register_pde(
        parent,
        name,
        InodeMode::regular(mode),
        PdeKind::SingleVec(show),
    )
}

/// Register a record-oriented `/proc/<name>` sequence file backed by [`SeqOps`]
/// (Linux `proc_create_seq`).
pub fn proc_create_seq(
    name: &str,
    mode: u16,
    ops: &'static dyn SeqOps,
) -> Result<Arc<ProcDirEntry>, KernelError> {
    proc_create_seq_in(None, name, mode, ops)
}

/// Register a record-oriented `/proc` sequence file under `parent` (`None` = `/proc` root).
pub fn proc_create_seq_in(
    parent: Option<&Arc<ProcDirEntry>>,
    name: &str,
    mode: u16,
    ops: &'static dyn SeqOps,
) -> Result<Arc<ProcDirEntry>, KernelError> {
    let mode = if mode == 0 { 0o444 } else { mode };
    register_pde(parent, name, InodeMode::regular(mode), PdeKind::Seq(ops))
}

/// Register a custom `/proc/<name>` file backed by [`ProcFileOps`]
/// (Linux `proc_create`).
pub fn proc_create_file(
    name: &str,
    mode: u16,
    ops: &'static dyn ProcFileOps,
) -> Result<Arc<ProcDirEntry>, KernelError> {
    proc_create_file_in(None, name, mode, ops)
}

/// Register a custom `/proc` file under `parent` (`None` = `/proc` root).
pub fn proc_create_file_in(
    parent: Option<&Arc<ProcDirEntry>>,
    name: &str,
    mode: u16,
    ops: &'static dyn ProcFileOps,
) -> Result<Arc<ProcDirEntry>, KernelError> {
    let mode = if mode == 0 { 0o444 } else { mode };
    register_pde(parent, name, InodeMode::regular(mode), PdeKind::File(ops))
}

/// Register a `/proc` subdirectory under `parent` (`None` = `/proc` root)
/// (Linux `proc_mkdir`).
pub fn proc_mkdir(
    name: &str,
    parent: Option<&Arc<ProcDirEntry>>,
) -> Result<Arc<ProcDirEntry>, KernelError> {
    register_pde(
        parent,
        name,
        InodeMode::directory(0o555),
        PdeKind::Dir {
            children: Spinlock::new(BTreeMap::new()),
        },
    )
}

/// Return existing subdirectory `name` under `parent`, or create it if absent.
pub(super) fn proc_mkdir_or_get(
    name: &str,
    parent: Option<&Arc<ProcDirEntry>>,
) -> Result<Arc<ProcDirEntry>, KernelError> {
    let dir = parent_or_root(parent);
    if let Some(existing) = dir.lookup_child(name) {
        return Ok(existing);
    }
    match proc_mkdir(name, parent) {
        Ok(d) => Ok(d),
        Err(KernelError::AlreadyExists) => dir.lookup_child(name).ok_or(KernelError::Io),
        Err(e) => Err(e),
    }
}

/// Register a fixed `/proc/<name>` symlink pointing to `target`
/// (Linux `proc_symlink`).
pub fn proc_symlink(name: &str, target: &'static [u8]) -> Result<Arc<ProcDirEntry>, KernelError> {
    proc_symlink_in(None, name, target)
}

/// Register a fixed `/proc` symlink under `parent` (`None` = `/proc` root).
pub fn proc_symlink_in(
    parent: Option<&Arc<ProcDirEntry>>,
    name: &str,
    target: &'static [u8],
) -> Result<Arc<ProcDirEntry>, KernelError> {
    register_pde(parent, name, InodeMode::symlink(), PdeKind::Symlink(target))
}

/// Register a global `/proc/sys/...` sysctl file under `parent`.
pub(super) fn proc_create_sysctl(
    parent: &Arc<ProcDirEntry>,
    name: &str,
    ctl: &'static crate::sysctl::Ctl,
) -> Result<Arc<ProcDirEntry>, KernelError> {
    register_pde(
        Some(parent),
        name,
        InodeMode::regular(ctl.mode),
        PdeKind::Sysctl(ctl),
    )
}

/// Register `/proc/sys/net` dynamic per-namespace sysctl directory under `parent`.
pub(super) fn proc_create_sysctl_net_root(
    parent: &Arc<ProcDirEntry>,
) -> Result<Arc<ProcDirEntry>, KernelError> {
    register_pde(
        Some(parent),
        "net",
        InodeMode::directory(0o555),
        PdeKind::SysctlNetRoot,
    )
}

/// Unregister `name` from `parent` (`None` = `/proc` root), marking the PDE
/// removed so any cached dentries fail revalidation.
#[cfg_attr(not(test), expect(dead_code, reason = "public procfs removal API"))]
pub fn proc_remove(parent: Option<&Arc<ProcDirEntry>>, name: &str) -> Option<Arc<ProcDirEntry>> {
    let PdeKind::Dir { children } = &parent_or_root(parent).kind else {
        return None;
    };
    let removed = children.lock().remove(name)?;
    removed.removed.store(true, Ordering::Release);
    Some(removed)
}

// ============================================================================
// PDE VFS Instantiation and Operations
// ============================================================================

/// Instantiate a VFS inode for `pde` on superblock `sb` (Linux `proc_get_inode`).
pub(super) fn instantiate_pde(
    sb: Option<&Arc<SuperBlock>>,
    pde: &Arc<ProcDirEntry>,
) -> Result<InodeRef, KernelError> {
    match &pde.kind {
        PdeKind::Dir { .. } => {
            let inode = Inode::alloc(
                Inode::new(
                    pde.ino,
                    pde.mode,
                    0,
                    0,
                    0,
                    current_time(),
                    sb,
                    &PDE_DIR_IOPS,
                )
                .with_fop(&PDE_DIR_FOPS),
            )?;
            set_data(&inode, ProcfsInodeData::Pde(pde.clone()))?;
            Ok(inode)
        }
        PdeKind::Single(_) | PdeKind::SingleVec(_) | PdeKind::Seq(_) | PdeKind::File(_) => {
            let inode = Inode::alloc(
                Inode::new(
                    pde.ino,
                    pde.mode,
                    0,
                    0,
                    0,
                    current_time(),
                    sb,
                    &PDE_FILE_IOPS,
                )
                .with_fop(&PDE_FILE_FOPS),
            )?;
            set_data(&inode, ProcfsInodeData::Pde(pde.clone()))?;
            Ok(inode)
        }
        PdeKind::Symlink(target) => {
            let inode = Inode::alloc(Inode::new(
                pde.ino,
                InodeMode::symlink(),
                0,
                0,
                0,
                current_time(),
                sb,
                &PDE_LINK_IOPS,
            ))?;
            // Keep target in `i_link` for fast RCU symlink traversal (Linux `simple_get_link`).
            inode.set_link(target.to_vec().into_boxed_slice());
            set_data(&inode, ProcfsInodeData::Pde(pde.clone()))?;
            Ok(inode)
        }
        PdeKind::Sysctl(ctl) => {
            let inode = Inode::alloc(
                Inode::new(
                    pde.ino,
                    pde.mode,
                    0,
                    0,
                    0,
                    current_time(),
                    sb,
                    &proc_sysctl::SYSCTL_FILE_IOPS,
                )
                .with_fop(&proc_sysctl::SYSCTL_FILE_FOPS),
            )?;
            set_data(
                &inode,
                ProcfsInodeData::Sysctl(proc_sysctl::SysctlData::File(
                    crate::sysctl::Entry::Global(ctl),
                )),
            )?;
            Ok(inode)
        }
        PdeKind::SysctlNetRoot => {
            let inode = Inode::alloc(
                Inode::new(
                    pde.ino,
                    pde.mode,
                    0,
                    0,
                    0,
                    current_time(),
                    sb,
                    &proc_sysctl::SYSCTL_DIR_IOPS,
                )
                .with_fop(&proc_sysctl::SYSCTL_DIR_FOPS),
            )?;
            set_data(
                &inode,
                ProcfsInodeData::Sysctl(proc_sysctl::SysctlData::Dir {
                    dir: "net",
                    net: None,
                    sel: None,
                }),
            )?;
            Ok(inode)
        }
    }
}

/// Emit `"."` and `".."` directory entries. Returns `false` if the actor stopped early.
pub(super) fn emit_dots(file: &File, inode: &Inode, ctx: &mut DirContext<'_>) -> bool {
    if !ctx.emit(DirEntry {
        ino: inode.ino,
        file_type: FileType::Directory,
        name: Vec::from(b"."),
    }) {
        return false;
    }
    let parent_ino = file
        .dentry
        .get_parent()
        .and_then(|p| p.get_inode())
        .map(|i| i.ino)
        .unwrap_or(inode.ino);
    ctx.emit(DirEntry {
        ino: parent_ino,
        file_type: FileType::Directory,
        name: Vec::from(b".."),
    })
}

/// `/proc/self` symlink inode (resolved at readlink/get_link time to the reader's PID).
fn create_self_link(parent: &Inode) -> Result<InodeRef, KernelError> {
    let inode = Inode::alloc(Inode::new(
        pid_ino(0, SELF_INO_SLOT),
        InodeMode::symlink(),
        0,
        0,
        0,
        current_time(),
        parent.superblock(),
        &PROC_SELF_IOPS,
    ))?;
    set_data(&inode, ProcfsInodeData::SelfLink { opts: None })?;
    Ok(inode)
}

/// Inode operations for `/proc` PDE directories (both root and subdirectories).
pub(super) struct PdeDirIops;

impl InodeOps for PdeDirIops {
    fn lookup(&self, dir: &Inode, name: &[u8], _flags: LookupBits) -> Result<Found, KernelError> {
        let Some(ProcfsInodeData::Pde(pde)) = dir.data::<ProcfsInodeData>() else {
            return Err(KernelError::Io);
        };
        let name = core::str::from_utf8(name).map_err(|_| KernelError::NotFound)?;
        let pidonly = pde.is_root && opts::with(dir, |o| o.pidonly()).unwrap_or(false);

        if !pidonly && let Some(child) = pde.lookup_child(name) {
            return Ok(Found::positive(instantiate_pde(dir.superblock(), &child)?));
        }

        if pde.is_root {
            if name == "self" {
                return Ok(Found::positive(create_self_link(dir)?));
            }
            // Look up a live task by its number in the mount's PID namespace
            // (Linux `proc_pid_lookup`); `hidepid=invisible` hides other users' tasks.
            if let Some(p) = name
                .parse::<u32>()
                .ok()
                .and_then(|nr| crate::task::pid::find_pid(&opts::pid_ns(dir), nr))
                .map(ProcPid)
                && let Some(t) = p.task()
                && opts::with(dir, |o| o.visible(&t)).unwrap_or(true)
            {
                return Ok(Found::positive(pid::create_pid_dir_inode(dir, p, &t)?));
            }
        }

        Err(KernelError::NotFound)
    }

    fn setattr(&self, inode: &InodeRef, attr: &Iattr) -> Result<(), KernelError> {
        proc_setattr(inode, attr)
    }
}

pub(super) static PDE_DIR_IOPS: PdeDirIops = PdeDirIops;

/// File operations for `/proc` PDE directories (both root and subdirectories).
pub(super) struct PdeDirFops;

impl FileOps for PdeDirFops {
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }

    fn read_iter(
        &self,
        _file: &File,
        _to: &mut IovDest<'_>,
        _at: Option<u64>,
        _rw: RwFlags,
    ) -> Result<usize, KernelError> {
        Err(KernelError::IsDirectory)
    }

    fn readdir(&self, file: &File, ctx: &mut DirContext<'_>) -> Result<(), KernelError> {
        let inode = file.get_inode().ok_or(KernelError::BadFd)?;
        let Some(ProcfsInodeData::Pde(pde)) = inode.data::<ProcfsInodeData>() else {
            return Err(KernelError::NotDirectory);
        };
        if !emit_dots(file, &inode, ctx) {
            return Ok(());
        }
        let pidonly = pde.is_root && opts::with(&inode, |o| o.pidonly()).unwrap_or(false);
        if !pidonly {
            for (ino, file_type, name) in pde.snapshot_children() {
                if !ctx.emit(DirEntry {
                    ino,
                    file_type,
                    name,
                }) {
                    return Ok(());
                }
            }
        }
        if pde.is_root {
            if !ctx.emit(DirEntry {
                ino: pid_ino(0, SELF_INO_SLOT),
                file_type: FileType::Symlink,
                name: Vec::from(b"self"),
            }) {
                return Ok(());
            }
            readdir_emit_pids(&inode, ctx)?;
        }
        Ok(())
    }
}

pub(super) static PDE_DIR_FOPS: PdeDirFops = PdeDirFops;

/// Emit PID directory entries for `/proc` root `readdir`: processes visible in
/// the mount's PID namespace, at position `PID_POS + nr` (Linux `proc_pid_readdir`).
fn readdir_emit_pids(root: &Inode, ctx: &mut DirContext<'_>) -> Result<(), KernelError> {
    let ns = opts::pid_ns(root);
    let mut pids = crate::task::tasklist::GlobalTaskTable::collect_tasks(|_, t| {
        if t.task.tid() != t.task.pid || t.task.pid == 0 {
            return None;
        }
        let nr = t.thread_pid()?.nr_in(&ns)?;
        Some((nr, crate::task::tasklist::task_ref(t.task)))
    });
    // O(N log N) in-place heapsort avoids Rust's `small_sort_general` (832 B
    // stack scratch buffer) on `/proc` readdir.
    let n = pids.len();
    let sift_down =
        |arr: &mut [(u32, crate::task::tasklist::TaskRef)], mut root: usize, end: usize| {
            while root * 2 + 1 < end {
                let mut child = root * 2 + 1;
                if child + 1 < end && arr[child].0 < arr[child + 1].0 {
                    child += 1;
                }
                if arr[root].0 < arr[child].0 {
                    arr.swap(root, child);
                    root = child;
                } else {
                    break;
                }
            }
        };
    for start in (0..n / 2).rev() {
        sift_down(&mut pids, start, n);
    }
    for end in (1..n).rev() {
        pids.swap(0, end);
        sift_down(&mut pids, 0, end);
    }

    for (nr, t) in pids
        .into_iter()
        .filter(|(_, t)| opts::with(root, |o| o.visible(t)).unwrap_or(true))
    {
        let e = DirEntry {
            ino: pid_ino(t.tid(), 0),
            file_type: FileType::Directory,
            name: Vec::from(alloc::format!("{nr}").as_bytes()),
        };
        if !ctx.emit_at(PID_POS + u64::from(nr), e) {
            break;
        }
    }
    Ok(())
}

/// Inode operations for registered `/proc` regular files.
pub(super) struct PdeFileIops;

impl InodeOps for PdeFileIops {
    fn lookup(&self, _dir: &Inode, _name: &[u8], _flags: LookupBits) -> Result<Found, KernelError> {
        Err(KernelError::NotDirectory)
    }

    fn setattr(&self, inode: &InodeRef, attr: &Iattr) -> Result<(), KernelError> {
        proc_setattr(inode, attr)
    }
}

pub(super) static PDE_FILE_IOPS: PdeFileIops = PdeFileIops;

/// File operations for registered `/proc` regular files (`Single`, `SingleVec`,
/// `Seq`, `File`), backed by the unified [`SeqFile`].
pub(super) struct PdeFileFops;

impl FileOps for PdeFileFops {
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }

    /// PDE files fail `mmap` with `EIO` (Linux `pde_mmap`).
    fn mmap(
        &self,
        _file: &File,
        _req: &crate::fs::MmapReq,
    ) -> Result<crate::fs::MmapSpec, KernelError> {
        Err(KernelError::Io)
    }

    fn f_mode(&self, _file: &File) -> crate::fs::FMode {
        crate::fs::FMode::CAN_POLL
    }

    fn poll(&self, file: &File, pt: Option<&mut PollTable<'_>>) -> u16 {
        let Some(inode) = file.get_inode() else {
            return DEFAULT_POLLMASK;
        };
        if let Some(ProcfsInodeData::Pde(pde)) = inode.data::<ProcfsInodeData>()
            && let PdeKind::File(ops) = pde.kind
        {
            return ops.poll(file, pt);
        }
        DEFAULT_POLLMASK
    }

    fn open(&self, file: &File) -> Result<(), KernelError> {
        let inode = file.get_inode().ok_or(KernelError::BadFd)?;
        let Some(ProcfsInodeData::Pde(pde)) = inode.data::<ProcfsInodeData>() else {
            return Err(KernelError::Io);
        };
        match pde.kind {
            PdeKind::File(ops) => ops.open(file),
            PdeKind::Single(_) | PdeKind::SingleVec(_) | PdeKind::Seq(_) => {
                let sf = try_arc(SeqFile::new())?;
                file.private.call_once(|| sf);
                Ok(())
            }
            _ => Ok(()),
        }
    }

    fn read_iter(
        &self,
        file: &File,
        to: &mut IovDest<'_>,
        at: Option<u64>,
        rw: RwFlags,
    ) -> Result<usize, KernelError> {
        let inode = file.get_inode().ok_or(KernelError::BadFd)?;
        let Some(ProcfsInodeData::Pde(pde)) = inode.data::<ProcfsInodeData>() else {
            return Err(KernelError::Io);
        };
        if let PdeKind::File(ops) = pde.kind {
            return ops.read_iter(file, to, at, rw);
        }
        let sf = file.private_arc::<SeqFile>().ok_or(KernelError::Io)?;
        sf.read_iter(file, to, at, rw, || match pde.kind {
            PdeKind::Single(show) => try_generate(show),
            PdeKind::SingleVec(show) => Ok(show()),
            PdeKind::Seq(ops) => ops.render(file),
            _ => Err(KernelError::Io),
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
        let inode = file.get_inode().ok_or(KernelError::BadFd)?;
        let Some(ProcfsInodeData::Pde(pde)) = inode.data::<ProcfsInodeData>() else {
            return Err(KernelError::Io);
        };
        match pde.kind {
            PdeKind::File(ops) => ops.write_iter(file, from, at, rw),
            _ => Err(KernelError::Io),
        }
    }
}

pub(super) static PDE_FILE_FOPS: PdeFileFops = PdeFileFops;

/// Inode operations for fixed `/proc` symlinks (`/proc/mounts`, `/proc/net`).
pub(super) struct PdeLinkIops;

impl InodeOps for PdeLinkIops {
    fn lookup(&self, _dir: &Inode, _name: &[u8], _flags: LookupBits) -> Result<Found, KernelError> {
        Err(KernelError::NotDirectory)
    }

    fn readlink(&self, inode: &Inode) -> Result<Vec<u8>, KernelError> {
        let Some(ProcfsInodeData::Pde(pde)) = inode.data::<ProcfsInodeData>() else {
            return Err(KernelError::Io);
        };
        match pde.kind {
            PdeKind::Symlink(target) => Ok(target.to_vec()),
            _ => Err(KernelError::InvalidArgument),
        }
    }

    fn get_link(&self, inode: &Inode, rcu: bool) -> Result<Link, KernelError> {
        if rcu {
            return Err(KernelError::NoChild);
        }
        self.readlink(inode).map(Link::Text)
    }

    fn setattr(&self, inode: &InodeRef, attr: &Iattr) -> Result<(), KernelError> {
        proc_setattr(inode, attr)
    }
}

pub(super) static PDE_LINK_IOPS: PdeLinkIops = PdeLinkIops;

/// Inode operations for `/proc/self` (supports RCU `get_link`).
pub(super) struct ProcSelfIops;

impl InodeOps for ProcSelfIops {
    fn lookup(&self, _dir: &Inode, _name: &[u8], _flags: LookupBits) -> Result<Found, KernelError> {
        Err(KernelError::NotDirectory)
    }

    fn readlink(&self, inode: &Inode) -> Result<Vec<u8>, KernelError> {
        pid::self_link(inode)
    }

    fn get_link(&self, inode: &Inode, rcu: bool) -> Result<Link, KernelError> {
        if rcu {
            return match inode.data::<ProcfsInodeData>() {
                Some(ProcfsInodeData::SelfLink { opts }) => {
                    pid::self_link_rcu(opts.as_deref()).map(Link::Text)
                }
                _ => Err(KernelError::NoChild),
            };
        }
        pid::self_link(inode).map(Link::Text)
    }

    fn setattr(&self, inode: &InodeRef, attr: &Iattr) -> Result<(), KernelError> {
        proc_setattr(inode, attr)
    }
}

pub(super) static PROC_SELF_IOPS: ProcSelfIops = ProcSelfIops;
