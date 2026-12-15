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
//! `PtsFsInfo.lock` (sleeping `Mutex`) protects the per-mount IDA, mount
//! options, and active pty count. It is a leaf: never held across dcache
//! operations (`simple_create` / `simple_recursive_removal`), never nested
//! with any `Tty` lock or `tty::flip::DYN_TTYS`.

use alloc::format;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::fmt::Write;

use crate::fs::KernelError;
use crate::fs::chardev::{DevId, major};
use crate::fs::dentry::{Dentry, DentryOps, DentryRef};
use crate::fs::file::{DirContext, File, FileOps, RwFlags};
use crate::fs::inode::{AsAny, Inode, InodeData, InodeMode, InodeOps, InodeRef};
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

/// Linux NR_UNIX98_PTY_DEFAULT
const PTY_DEFAULT_MAX: u32 = 4096;
/// 8 Unix98 pty slave majors (136..=143) * 65536 minors per u16 DevMinor
const PTY_HARD_MAX: u32 = 8 * 65536;

/// Mount options (Linux pts_mount_opts)
#[derive(Clone, Copy)]
struct PtsOpts {
    uid: Option<u32>,
    gid: Option<u32>,
    mode: u16,
    ptmxmode: u16,
    max: u32,
}

impl Default for PtsOpts {
    fn default() -> Self {
        Self {
            uid: None,
            gid: None,
            mode: 0o600,
            ptmxmode: 0o000,
            max: PTY_DEFAULT_MAX,
        }
    }
}

struct PtsState {
    opts: PtsOpts,
    ida: Ida,
    count: u32,
}

/// Per-superblock devpts state (Linux pts_fs_info)
struct PtsFsInfo {
    lock: Mutex<PtsState>,
}

impl SuperBlockData for PtsFsInfo {}

/// Inode private data for devpts nodes
enum DevptsInode {
    Root,
    Ptmx,
    Slave {
        pair: Arc<PtyPair>,
        /// Strong reference to the slave `Tty` while `/dev/pts/<N>` is live
        _slave: Arc<crate::tty::Tty>,
    },
}

impl AsAny for DevptsInode {
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

impl InodeData for DevptsInode {}

fn with_fsi<R>(sb: &SuperBlock, f: impl FnOnce(&PtsFsInfo) -> R) -> Option<R> {
    sb.fs_info::<PtsFsInfo>().map(|info| f(&info))
}

/// Return the [`PtyPair`] bound to a devpts slave inode, if this inode is one.
pub fn inode_pty(inode: &Inode) -> Option<Arc<PtyPair>> {
    match inode
        .private_rcu()?
        .as_any()
        .downcast_ref::<DevptsInode>()?
    {
        DevptsInode::Slave { pair, .. } => Some(pair.clone()),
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

/// Allocate a new pty index and create `/dev/pts/<N>` in `sb` (Linux
/// devpts_new_index + devpts_pty_new).
pub fn pty_new(
    sb: &Arc<SuperBlock>,
    pair: &Arc<PtyPair>,
    slave: &Arc<crate::tty::Tty>,
) -> Result<(u32, DentryRef), KernelError> {
    let info = sb.fs_info::<PtsFsInfo>().ok_or(KernelError::NoDevice)?;
    let root = sb.get_root().ok_or(KernelError::NoDevice)?;
    let cred = crate::task::current_cred();

    let (idx, opts) = {
        let mut st = info.lock.lock();
        if st.count >= st.opts.max {
            return Err(KernelError::NoSpace);
        }
        let idx = st.ida.try_alloc()?;
        if idx >= st.opts.max {
            st.ida.free(idx);
            return Err(KernelError::NoSpace);
        }
        st.count += 1;
        (idx, st.opts)
    };

    let uid = opts.uid.unwrap_or(cred.fsuid);
    let gid = opts.gid.unwrap_or(cred.fsgid);
    let mode = InodeMode::chardev(opts.mode & 0o777);
    let ino = u64::from(idx) + 3; // 1 = root, 2 = ptmx, 3+ = slaves
    let dev = DevId::new(
        major::UNIX98_PTY_SLAVE_MAJOR + (idx >> 16) as u16,
        (idx & 0xffff) as u16,
    );
    let name = format!("{idx}");

    let created = libfs::simple_create(&root, name.as_bytes(), |dir| {
        let now = crate::time::TIMEKEEPER.current_time();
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
        inode.set_private_rcu(try_arc(DevptsInode::Slave {
            pair: pair.clone(),
            _slave: slave.clone(),
        })?);
        Ok(inode)
    });

    match created {
        Ok(dentry) => Ok((idx, dentry)),
        Err(e) => {
            let mut st = info.lock.lock();
            st.count = st.count.saturating_sub(1);
            st.ida.free(idx);
            Err(e)
        }
    }
}

/// Remove `/dev/pts/<idx>` and free its index when the last master closes
/// (Linux devpts_pty_kill + devpts_kill_index).
pub fn pty_kill(sb: &Weak<SuperBlock>, idx: u32, dentry: Option<DentryRef>) {
    if let Some(d) = dentry {
        libfs::simple_recursive_removal(&d, None);
    }
    let Some(sb) = sb.upgrade() else {
        return;
    };
    with_fsi(&sb, |info| {
        let mut st = info.lock.lock();
        st.count = st.count.saturating_sub(1);
        st.ida.free(idx);
    });
}

/// Parse devpts mount options (Linux devpts_parse_param)
fn parse_opts(data: &[u8], opts: &mut PtsOpts) -> Result<(), KernelError> {
    let num = |v: &[u8], radix: u32| {
        core::str::from_utf8(v)
            .ok()
            .and_then(|s| u32::from_str_radix(s, radix).ok())
            .ok_or(KernelError::InvalidArgument)
    };
    let data = data.split(|&c| c == 0).next().unwrap_or(b"");
    for w in data.split(|&c| c == b',').filter(|w| !w.is_empty()) {
        if w == b"newinstance" || crate::fs::superblock::sb_flag_word(w) {
            continue;
        }
        let (k, v) = match w.iter().position(|&c| c == b'=') {
            Some(i) => (&w[..i], &w[i + 1..]),
            None => return Err(KernelError::InvalidArgument),
        };
        match k {
            b"uid" => opts.uid = Some(num(v, 10)?),
            b"gid" => opts.gid = Some(num(v, 10)?),
            b"mode" => opts.mode = (num(v, 8)? & 0o777) as u16,
            b"ptmxmode" => opts.ptmxmode = (num(v, 8)? & 0o777) as u16,
            b"max" => {
                let m = num(v, 10)?;
                if m > PTY_HARD_MAX {
                    return Err(KernelError::InvalidArgument);
                }
                opts.max = m;
            }
            _ => return Err(KernelError::InvalidArgument),
        }
    }
    Ok(())
}

struct DevptsInodeOps;

impl InodeOps for DevptsInodeOps {
    /// Linux simple_lookup: every entry (`ptmx` and live `<N>`) is pinned in
    /// the dcache, so any lookup miss is `ENOENT`.
    fn lookup(&self, _dir: &Inode, _name: &[u8]) -> Result<InodeRef, KernelError> {
        Err(KernelError::NotFound)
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

    fn can_poll(&self, _file: &File) -> bool {
        false
    }
}

struct DevptsSuperOps;

impl SuperOps for DevptsSuperOps {
    fn d_persistent(&self) -> bool {
        true
    }

    fn alloc_inode(
        &self,
        _sb: &Arc<SuperBlock>,
        _mode: InodeMode,
        _i_op: &'static dyn InodeOps,
    ) -> Result<InodeRef, KernelError> {
        Err(KernelError::OperationNotSupported)
    }

    fn statfs(&self, _sb: &SuperBlock) -> Result<StatFs, KernelError> {
        Ok(StatFs {
            f_type: DEVPTS_SUPER_MAGIC,
            f_bsize: 4096,
            f_namelen: 255,
            ..StatFs::default()
        })
    }

    fn remount(&self, sb: &SuperBlock, data: &[u8]) -> Result<(), KernelError> {
        let info = sb
            .fs_info::<PtsFsInfo>()
            .ok_or(KernelError::InvalidArgument)?;
        let ptmxmode = {
            let mut st = info.lock.lock();
            let mut next = st.opts;
            parse_opts(data, &mut next)?;
            st.opts = next;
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
        let Some(opts) = with_fsi(sb, |info| info.lock.lock().opts) else {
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
        if opts.max != PTY_DEFAULT_MAX {
            let _ = write!(s, ",max={}", opts.max);
        }
        out.extend_from_slice(s.as_bytes());
    }
}

static DEVPTS_INODE_OPS: DevptsInodeOps = DevptsInodeOps;
static DEVPTS_FILE_OPS: DevptsFileOps = DevptsFileOps;
static DEVPTS_SUPER_OPS: DevptsSuperOps = DevptsSuperOps;

static DEVPTS_DOPS: DentryOps = DentryOps {
    d_delete: Some(|d| d.is_negative()),
    ..DentryOps::NONE
};

fn fill_super(sb: &Arc<SuperBlock>, data: &[u8]) -> Result<(), KernelError> {
    sb.set_d_op(&DEVPTS_DOPS);
    let mut opts = PtsOpts::default();
    parse_opts(data, &mut opts)?;

    let now = crate::time::TIMEKEEPER.current_time();
    let root_inode = Inode::alloc(Inode::new(
        1,
        InodeMode::directory(0o755),
        0,
        0,
        0,
        now,
        Some(sb),
        &DEVPTS_INODE_OPS,
    ))?;
    root_inode.set_private_rcu(try_arc(DevptsInode::Root)?);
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
        inode.set_private_rcu(try_arc(DevptsInode::Ptmx)?);
        Ok(inode)
    })?;

    let info = PtsFsInfo {
        lock: Mutex::new(PtsState {
            opts,
            ida: Ida::new(),
            count: 0,
        }),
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

pub static DEVPTS_TYPE: FileSystemType = FileSystemType {
    name: "devpts",
    fs_flags: fs_flags::FS_PSEUDO,
    mount,
    kill_sb,
    file_ops: &DEVPTS_FILE_OPS,
    next: crate::fs::superblock::FsNext::new(None),
    fs_supers: crate::fs::superblock::FsSupers::new(crate::util::list::WeakList::new()),
};
