//! devpts filesystem (Linux fs/devpts/inode.c)
//!
//! Each mount is an independent Unix98 pty namespace (`get_tree_nodev`;
//! `newinstance` is accepted as a no-op, matching Linux 4.7+). Root contains
//! a `ptmx` char node (5:2, mode `ptmxmode`, default 0000) and one `<N>` char
//! node (136:N) per live pty allocated through that mount's `ptmx` or through
//! `/dev/ptmx` when this filesystem is mounted at sibling `pts`.
//!
//! Positive dentries are persistent in the dcache (`SuperOps::d_persistent`,
//! `fs::libfs`), matching Linux `devpts_pty_new` / `devpts_pty_kill`:
//! directory listing uses `libfs::dcache_readdir` and `lookup` returns
//! `ENOENT` for any name not instantiated in the dcache.
//!
//! ## Locking
//!
//! `PtsFsInfo.opts` (sleeping `Mutex`) protects the mount options. It is
//! a leaf: never held across dcache operations (`simple_create` /
//! `simple_recursive_removal`), never nested with any `Tty` lock or
//! `tty::flip::DYN_TTYS`. The index pool has its own `Ida` lock, and the
//! system-wide count and limits are lone atomics (Linux `pty_count`,
//! `pty_limit`, `pty_reserve`).

use alloc::format;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::fmt::Write;
use core::sync::atomic::{AtomicI32, Ordering};

use crate::fs::KernelError;
use crate::fs::chardev::{DevId, major};
use crate::fs::dentry::{Dentry, DentryRef};
use crate::fs::file::{DirContext, File, FileOps, RwFlags};
use crate::fs::fs_parse::{OptSpec, OptVal, UnknownOptPolicy, fs_parse_bytes};
use crate::fs::inode::{Inode, InodeMode, InodeOps};
use crate::fs::iov_iter::{IovDest, IovSource};
use crate::fs::libfs;
use crate::fs::mount::MountRef;
use crate::fs::namei::{LookupFlags, Start, path_lookup};
use crate::fs::superblock::{
    FileSystemType, StatFs, SuperBlock, SuperBlockData, SuperOps, fs_flags,
};
use crate::sync::Mutex;
use crate::tty::pty::PtyPair;
use crate::util::ida::Ida;
use crate::util::kalloc::try_arc;

/// Linux DEVPTS_SUPER_MAGIC
pub const DEVPTS_SUPER_MAGIC: u64 = 0x1cd1;

/// Linux NR_UNIX98_PTY_MAX: the minors of the pty slave major
const PTY_HARD_MAX: u32 = 1 << crate::fs::chardev::MINORBITS;

/// `kernel.pty.max`: ptys over all mounts (Linux `pty_limit`,
/// NR_UNIX98_PTY_DEFAULT)
static PTY_LIMIT: AtomicI32 = AtomicI32::new(4096);
/// `kernel.pty.reserve`: how many of those only a mount made in the
/// initial mount namespace may use (Linux `pty_reserve`,
/// NR_UNIX98_PTY_RESERVE)
static PTY_RESERVE: AtomicI32 = AtomicI32::new(1024);
/// `kernel.pty.nr`: ptys that hold an index (Linux `pty_count`)
static PTY_COUNT: AtomicI32 = AtomicI32::new(0);

/// `/proc/sys/kernel/pty/{max,reserve,nr}` (Linux pty_table)
pub static PTY_CTLS: &[crate::sysctl::Ctl] = &[
    crate::sysctl::Ctl {
        path: "kernel/pty/max",
        mode: 0o644,
        show: || alloc::vec![i64::from(PTY_LIMIT.load(Ordering::Relaxed))],
        store: |v| store_limit(&PTY_LIMIT, v[0]),
        text: None,
    },
    crate::sysctl::Ctl {
        path: "kernel/pty/reserve",
        mode: 0o644,
        show: || alloc::vec![i64::from(PTY_RESERVE.load(Ordering::Relaxed))],
        store: |v| store_limit(&PTY_RESERVE, v[0]),
        text: None,
    },
    crate::sysctl::Ctl {
        path: "kernel/pty/nr",
        mode: 0o444,
        show: || alloc::vec![i64::from(PTY_COUNT.load(Ordering::Relaxed))],
        store: |_| Err(KernelError::PermissionDenied),
        text: None,
    },
];

/// Store a pty limit: any non-negative int (Linux pty_limit_min,
/// pty_limit_max)
fn store_limit(ctl: &AtomicI32, v: i64) -> Result<(), KernelError> {
    crate::sysctl::range(v, 0, i64::from(i32::MAX))?;
    ctl.store(v as i32, Ordering::Relaxed);
    Ok(())
}

/// Mount options (Linux pts_mount_opts)
#[derive(Clone, Copy)]
struct PtsOpts {
    uid: Option<u32>,
    gid: Option<u32>,
    mode: u16,
    ptmxmode: u16,
    max: u32,
    /// Mounted in the initial mount namespace: its ptys may use
    /// `kernel.pty.reserve`. Set once by the mount; a remount keeps it
    reserve: bool,
}

impl Default for PtsOpts {
    fn default() -> Self {
        Self {
            uid: None,
            gid: None,
            mode: 0o600,
            ptmxmode: 0o000,
            max: PTY_HARD_MAX,
            reserve: false,
        }
    }
}

/// Atomic-context-safe devpts index pool (detached from `SuperBlock` so
/// `pty_free_index` never upgrades/drops `Arc<SuperBlock>` or acquires
/// `SB_LOCK`).
pub struct PtsIda {
    ida: Ida,
}

/// Per-superblock devpts state (Linux pts_fs_info)
struct PtsFsInfo {
    opts: Mutex<PtsOpts>,
    pool: Arc<PtsIda>,
}

impl SuperBlockData for PtsFsInfo {}

/// Inode private data for devpts nodes
enum DevptsInode {
    Root,
    Ptmx,
    /// Slave pty pair and strong reference to the slave `Tty` while
    /// `/dev/pts/<N>` is live; cleared in `evict_inode` so `PtyPair`
    /// (which may hold a `Path`) never drops in an RCU callback.
    Slave(crate::sync::Spinlock<Option<(Arc<PtyPair>, Arc<crate::tty::Tty>)>>),
}

fn with_fsi<R>(sb: &SuperBlock, f: impl FnOnce(&PtsFsInfo) -> R) -> Option<R> {
    sb.fs_info::<PtsFsInfo>().map(|info| f(&info))
}

/// Return the [`PtyPair`] bound to a devpts slave inode, if this inode is one.
pub fn inode_pty(inode: &Inode) -> Option<Arc<PtyPair>> {
    match inode.data::<DevptsInode>()? {
        DevptsInode::Slave(slot) => slot.lock().as_ref().map(|(pair, _)| pair.clone()),
        _ => None,
    }
}

/// Resolve the devpts mount and superblock for an open of `/dev/ptmx` or
/// `<devpts>/ptmx` (Linux devpts_mntget).
pub fn resolve_sb(file: &File) -> Result<(MountRef, Arc<SuperBlock>), KernelError> {
    let sb = file.dentry.superblock().ok_or(KernelError::NoDevice)?;
    if sb.fs_type.name == DEVPTS_TYPE.name {
        let mnt = file.mnt().cloned().ok_or(KernelError::NoDevice)?;
        return Ok((mnt, sb));
    }
    // Opened /dev/ptmx on devtmpfs/ramfs: resolve sibling "pts" mount
    let mnt = file.mnt().cloned().ok_or(KernelError::NoDevice)?;
    let parent = file.dentry.get_parent().ok_or(KernelError::NoDevice)?;
    let path = path_lookup(Start::At(&mnt, &parent), b"pts", LookupFlags::open())
        .map_err(|_| KernelError::NoDevice)?;
    let pts_sb = path.dentry.superblock().ok_or(KernelError::NoDevice)?;
    if pts_sb.fs_type.name != DEVPTS_TYPE.name {
        return Err(KernelError::NoDevice);
    }
    Ok((path.mnt.clone(), pts_sb))
}

/// Allocate a new Unix98 pty index in `sb` (Linux `devpts_new_index`):
/// ENOSPC at the system-wide limit, less the reserve for a mount that
/// may not use it, or with the mount's `max` indices taken. Returns
/// `(idx, Weak<PtsIda>)`; the caller releases `idx` via
/// [`pty_free_index`] once both master and slave are gone.
pub fn pty_alloc_index(sb: &Arc<SuperBlock>) -> Result<(u32, Weak<PtsIda>), KernelError> {
    let info = sb.fs_info::<PtsFsInfo>().ok_or(KernelError::NoDevice)?;
    let opts = *info.opts.lock();
    let held_back = if opts.reserve {
        0
    } else {
        PTY_RESERVE.load(Ordering::Relaxed)
    };
    let limit = PTY_LIMIT.load(Ordering::Relaxed) - held_back;
    if PTY_COUNT.fetch_add(1, Ordering::Relaxed) + 1 >= limit {
        PTY_COUNT.fetch_sub(1, Ordering::Relaxed);
        return Err(KernelError::NoSpace);
    }
    // The lowest free index, as Linux ida_alloc_max(max - 1)
    let idx = if opts.max == 0 {
        PTY_COUNT.fetch_sub(1, Ordering::Relaxed);
        return Err(KernelError::NoSpace);
    } else {
        match info.pool.ida.try_alloc_range(0, opts.max - 1) {
            Ok(i) => i,
            Err(e) => {
                PTY_COUNT.fetch_sub(1, Ordering::Relaxed);
                return Err(e);
            }
        }
    };
    Ok((idx, Arc::downgrade(&info.pool)))
}

/// Free a previously allocated pty index (Linux `devpts_kill_index`).
/// Atomic-context safe: takes only `Ida`'s `IrqSpinlock` leaf and never
/// touches `SuperBlock` / `SB_LOCK`. The pty is uncounted even when its
/// mount's pool is gone.
pub fn pty_free_index(pool: &Weak<PtsIda>, idx: u32) {
    if let Some(pool) = pool.upgrade() {
        pool.ida.free(idx);
    }
    PTY_COUNT.fetch_sub(1, Ordering::Relaxed);
}

/// Device ID for Unix98 pty slave index `idx` (below `PTY_HARD_MAX`):
/// the index is the minor (Linux pts_driver, minor_start 0)
pub fn slave_dev_id(idx: u32) -> DevId {
    DevId::new(major::UNIX98_PTY_SLAVE_MAJOR, idx)
}

/// Create `/dev/pts/<idx>` in `sb` (Linux `devpts_pty_new`).
pub fn pty_create_node(
    sb: &Arc<SuperBlock>,
    idx: u32,
    pair: &Arc<PtyPair>,
    slave: &Arc<crate::tty::Tty>,
) -> Result<DentryRef, KernelError> {
    let info = sb.fs_info::<PtsFsInfo>().ok_or(KernelError::NoDevice)?;
    let root = sb.get_root().ok_or(KernelError::NoDevice)?;
    let (fsuid, fsgid) = crate::task::with_current_cred(|c| (c.fsuid.raw(), c.fsgid.raw()));
    let opts = *info.opts.lock();

    let uid = opts.uid.unwrap_or(fsuid);
    let gid = opts.gid.unwrap_or(fsgid);
    let mode = InodeMode::chardev(opts.mode & 0o777);
    let ino = u64::from(idx) + 3; // 1 = root, 2 = ptmx, 3+ = slaves
    let dev = slave_dev_id(idx);
    let name = format!("{idx}");

    libfs::simple_create(&root, name.as_bytes(), |dir| {
        let now = crate::fs::inode::current_time();
        let inode = Inode::alloc(Inode::new_device(
            ino,
            mode,
            uid,
            gid,
            dev,
            now,
            dir.superblock(),
            &DEVPTS_INODE_OPS,
        ))?;
        inode.set_data(DevptsInode::Slave(crate::sync::Spinlock::new(Some((
            pair.clone(),
            slave.clone(),
        )))))?;
        Ok(inode)
    })
}

/// Remove `/dev/pts/<idx>` from the dcache when the last master closes
/// (Linux `devpts_pty_kill`). The index itself stays reserved until
/// [`pty_free_index`] runs on `PtyPair::drop` (after all slave fds close).
pub fn pty_unlink(dentry: Option<DentryRef>) {
    if let Some(d) = dentry {
        libfs::simple_recursive_removal(&d, None);
    }
}

const OPT_SPECS: &[OptSpec] = &[
    OptSpec::flag("newinstance"),
    OptSpec::u32("uid"),
    OptSpec::u32("gid"),
    OptSpec::octal_mode("mode"),
    OptSpec::octal_mode("ptmxmode"),
    OptSpec::u32("max"),
];

/// Parse devpts mount options (Linux devpts_parse_param)
fn parse_opts(data: &[u8], opts: &mut PtsOpts) -> Result<(), KernelError> {
    fs_parse_bytes(data, OPT_SPECS, UnknownOptPolicy::Reject, |k, v| {
        match (k, v) {
            ("newinstance", OptVal::Flag) => {}
            ("uid", OptVal::U32(u)) => opts.uid = Some(u),
            ("gid", OptVal::U32(g)) => opts.gid = Some(g),
            ("mode", OptVal::OctalMode(m)) => opts.mode = m & 0o777,
            ("ptmxmode", OptVal::OctalMode(m)) => opts.ptmxmode = m & 0o777,
            ("max", OptVal::U32(m)) => {
                if m > PTY_HARD_MAX {
                    return Err(KernelError::InvalidArgument);
                }
                opts.max = m;
            }
            _ => return Err(KernelError::InvalidArgument),
        }
        Ok(())
    })
}

struct DevptsInodeOps;

impl InodeOps for DevptsInodeOps {
    /// Linux simple_lookup: every entry (`ptmx` and live `<N>`) is pinned in
    /// the dcache, so any lookup miss is `ENOENT`.
    fn lookup(
        &self,
        _dir: &Inode,
        _name: &[u8],
        _flags: crate::fs::dentry::LookupBits,
    ) -> Result<crate::fs::inode::Found, KernelError> {
        Err(KernelError::NotFound)
    }

    fn evict_inode(&self, inode: &Inode) {
        if let Some(DevptsInode::Slave(slot)) = inode.data::<DevptsInode>() {
            let refs = slot.lock().take();
            drop(refs);
        }
    }
}

struct DevptsFileOps;

impl FileOps for DevptsFileOps {
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }

    fn open(&self, file: &File) -> Result<(), KernelError> {
        libfs::dcache_dir_open(file)
    }

    fn release(&self, file: &File) -> Result<(), KernelError> {
        libfs::dcache_dir_close(file);
        Ok(())
    }

    fn llseek(&self, file: &File, offset: i64, whence: i32) -> Result<u64, KernelError> {
        libfs::dcache_dir_lseek(file, offset, whence)
    }

    fn read_iter(
        &self,
        _file: &File,
        _to: &mut IovDest<'_>,
        _at: Option<u64>,
        _flags: RwFlags,
    ) -> Result<usize, KernelError> {
        Err(KernelError::IsDirectory)
    }

    fn write_iter(
        &self,
        _file: &File,
        _from: &mut IovSource<'_>,
        _at: Option<u64>,
        _flags: RwFlags,
    ) -> Result<usize, KernelError> {
        Err(KernelError::IsDirectory)
    }

    fn readdir(&self, file: &File, ctx: &mut DirContext<'_>) -> Result<(), KernelError> {
        libfs::dcache_readdir(file, ctx)
    }
}

struct DevptsSuperOps;

impl SuperOps for DevptsSuperOps {
    fn d_persistent(&self) -> bool {
        true
    }

    fn statfs(&self, _sb: &SuperBlock) -> Result<StatFs, KernelError> {
        Ok(StatFs {
            f_type: DEVPTS_SUPER_MAGIC,
            f_bsize: crate::mm::PAGE_SIZE,
            f_namelen: 255,
            ..StatFs::default()
        })
    }

    fn remount(&self, sb: &SuperBlock, _ro: bool, data: &[u8]) -> Result<(), KernelError> {
        let info = sb
            .fs_info::<PtsFsInfo>()
            .ok_or(KernelError::InvalidArgument)?;
        let ptmxmode = {
            let mut cur = info.opts.lock();
            let mut next = *cur;
            parse_opts(data, &mut next)?;
            *cur = next;
            next.ptmxmode
        };
        if let Some(ptmx) = sb
            .get_root()
            .and_then(|r| r.lookup_child(b"ptmx"))
            .and_then(|d| d.get_inode())
        {
            ptmx.set_mode_perm(ptmxmode);
        }
        Ok(())
    }

    fn show_options(&self, sb: &SuperBlock, out: &mut Vec<u8>) {
        let Some(opts) = with_fsi(sb, |info| *info.opts.lock()) else {
            return;
        };
        let mut s = alloc::string::String::new();
        if let Some(u) = opts.uid {
            let _ = write!(s, ",uid={u}");
        }
        if let Some(g) = opts.gid {
            let _ = write!(s, ",gid={g}");
        }
        let _ = write!(s, ",mode={:03o},ptmxmode={:03o}", opts.mode, opts.ptmxmode);
        if opts.max < PTY_HARD_MAX {
            let _ = write!(s, ",max={}", opts.max);
        }
        out.extend_from_slice(s.as_bytes());
    }
}

static DEVPTS_INODE_OPS: DevptsInodeOps = DevptsInodeOps;
static DEVPTS_FILE_OPS: DevptsFileOps = DevptsFileOps;
static DEVPTS_SUPER_OPS: DevptsSuperOps = DevptsSuperOps;

fn fill_super(sb: &Arc<SuperBlock>, data: &[u8]) -> Result<(), KernelError> {
    sb.set_d_op(&libfs::SIMPLE_DOPS);
    let mut opts = PtsOpts::default();
    parse_opts(data, &mut opts)?;
    // Linux devpts_init_fs_context
    opts.reserve = Arc::ptr_eq(&crate::ns::current_mnt_ns(), &crate::ns::INIT_MNT_NS);

    let now = crate::fs::inode::current_time();
    let root_inode = Inode::alloc(
        Inode::new(
            1,
            InodeMode::directory(0o755),
            0,
            0,
            0,
            now,
            Some(sb),
            &DEVPTS_INODE_OPS,
        )
        .with_fop(&DEVPTS_FILE_OPS),
    )?;
    root_inode.set_data(DevptsInode::Root)?;
    root_inode.inc_nlink();
    let root = DentryRef::new(Dentry::new_root(root_inode, Arc::downgrade(sb)))?;
    sb.set_root(root.clone());

    let _ptmx = libfs::simple_create(&root, b"ptmx", |dir| {
        let inode = Inode::alloc(Inode::new_device(
            2,
            InodeMode::chardev(opts.ptmxmode),
            0,
            0,
            DevId::new(major::TTYAUX, 2),
            now,
            dir.superblock(),
            &DEVPTS_INODE_OPS,
        ))?;
        inode.set_data(DevptsInode::Ptmx)?;
        Ok(inode)
    })?;

    let pool = try_arc(PtsIda { ida: Ida::new() })?;
    let info = PtsFsInfo {
        opts: Mutex::new(opts),
        pool,
    };
    sb.set_fs_info(crate::fs::superblock::FsInfo::new(try_arc(info)?)?);
    Ok(())
}

fn mount(
    fc: &crate::fs::superblock::FsContext<'_>,
) -> Result<crate::fs::superblock::SbLocked, KernelError> {
    crate::fs::superblock::get_tree_nodev(fc, &DEVPTS_SUPER_OPS, |sb| fill_super(sb, fc.data))
}

fn kill_sb(sb: &SuperBlock, g: crate::fs::superblock::SbUmount<'_>) {
    crate::fs::superblock::kill_anon_super(sb, g);
    sb.kill_fs_info();
}

pub static DEVPTS_TYPE: FileSystemType =
    FileSystemType::new_static("devpts", fs_flags::FS_PSEUDO, mount, kill_sb);
