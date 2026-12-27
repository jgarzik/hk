//! Linux autofs v5 virtual filesystem and `/dev/autofs` misc control device
//! (Linux `fs/autofs/{autofs_i.h,inode.c,init.c}`).
//!
//! Supports direct, indirect, and offset mounts, v5 daemon wait-queue packets
//! (`waitq.rs`), `AUTOFS_IOC_*` ioctls and directory/dentry ops (`root.rs`),
//! expiration (`expire.rs`), and `AUTOFS_DEV_IOCTL_*` ioctls on `/dev/autofs`
//! (`dev_ioctl.rs`, major 10, minor 235).

mod dev_ioctl;
mod expire;
mod root;
mod waitq;

pub use dev_ioctl::init_autofs_dev;

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use crate::fs::dentry::{Dentry, DentryRef};
use crate::fs::file::{File, FileRef};
use crate::fs::inode::{Inode, InodeMode, InodeRef, Timespec};
use crate::fs::superblock::{
    FileSystemType, FsContext, FsInfo, SbLocked, SbUmount, StatFs, SuperBlock, SuperBlockData,
    SuperOps, fs_flags, get_tree_nodev, kill_anon_super,
};
use crate::sync::Mutex;
use crate::sync::waitqueue::WaitQueue;
use crate::task::current::{current_pgid_vnr, with_current_cred};
use crate::task::fdtable::fget;
use crate::util::error::KernelError;
use crate::util::kalloc::try_arc;

use root::{AUTOFS_DOPS, AUTOFS_FILE_OPS, AUTOFS_INODE_OPS};
use waitq::AutofsWaiter;

/// `AUTOFS_SUPER_MAGIC` (Linux `include/uapi/linux/magic.h`).
pub const AUTOFS_SUPER_MAGIC: u64 = 0x0187;

/// Autofs protocol v5 constants (`include/uapi/linux/auto_fs.h`).
const AUTOFS_MIN_PROTO_VERSION: u32 = 3;
const AUTOFS_MAX_PROTO_VERSION: u32 = 5;
const AUTOFS_PROTO_VERSION: u32 = 5;
const AUTOFS_PROTO_SUBVERSION: u32 = 5;

pub const AUTOFS_TYPE_INDIRECT: u32 = 1;
pub const AUTOFS_TYPE_DIRECT: u32 = 2;
pub const AUTOFS_TYPE_OFFSET: u32 = 4;

struct AutofsState {
    pipefd: i32,
    version: u32,
    sub_version: u32,
    min_proto: u32,
    max_proto: u32,
    autofs_type: u32,
    timeout_secs: u64,
    next_token: u32,
    waiters: Vec<Arc<AutofsWaiter>>,
}

/// Per-superblock state for an autofs mount (Linux `struct autofs_sb_info`).
pub struct AutofsSbInfo {
    /// Protects autofs mount state and wait queue entries (leaf above `wq`).
    state: Mutex<AutofsState>,
    /// Protects the daemon communication pipe `FileRef` (cloned before writing
    /// so no lock is held across pipe I/O).
    pipe: Mutex<Option<FileRef>>,
    /// Daemon process group ID (atomic so `is_oz_mode()` is lock-free / RCU-safe).
    oz_pgrp: AtomicU32,
    /// True once transitioned to catatonic mode (atomic so `is_oz_mode()` is lock-free).
    catatonic: AtomicBool,
    /// Wait queue for threads blocked awaiting daemon `READY`/`FAIL`.
    wq: WaitQueue,
    /// Next inode number for entries created inside an indirect autofs dir.
    next_ino: AtomicU64,
    /// User-encoded device id (`new_encode_dev(major, minor)`).
    dev_user: u32,
}

impl SuperBlockData for AutofsSbInfo {}

impl AutofsSbInfo {
    fn is_oz_mode(&self) -> bool {
        self.catatonic.load(Ordering::Acquire)
            || current_pgid_vnr() == self.oz_pgrp.load(Ordering::Acquire)
    }

    pub fn autofs_type(&self) -> u32 {
        self.state.lock().autofs_type
    }
}

fn sb_info(sb: &SuperBlock) -> Option<Arc<AutofsSbInfo>> {
    sb.fs_info::<AutofsSbInfo>()
}

fn sbi_of_file(file: &File) -> Result<Arc<AutofsSbInfo>, KernelError> {
    let sb = file
        .dentry
        .superblock()
        .ok_or(KernelError::InvalidArgument)?;
    sb_info(&sb).ok_or(KernelError::InvalidArgument)
}

pub fn sb_autofs_type(sb: &SuperBlock) -> Option<u32> {
    sb_info(sb).map(|s| s.autofs_type())
}

// Per-inode data shared between superblock init, `root.rs`, and `dev_ioctl.rs`

enum AutofsInodeData {
    Dir {
        children: Mutex<BTreeMap<Vec<u8>, InodeRef>>,
        /// True for placeholder directories created by non-oz indirect lookups
        /// before `autofs_d_manage` wakes the daemon (avoids sleeping under `i_rwsem`).
        pending: AtomicBool,
        /// Per-dentry requester credentials (Linux `autofs_info.{uid, gid}`),
        /// recorded atomically under a leaf spin lock when an automount wait is
        /// triggered on this entry.
        requester: crate::sync::Spinlock<Option<(u32, u32)>>,
    },
    Symlink(Vec<u8>),
}

fn with_dir_children<R>(
    inode: &Inode,
    f: impl FnOnce(&Mutex<BTreeMap<Vec<u8>, InodeRef>>) -> R,
) -> Result<R, KernelError> {
    match inode.data::<AutofsInodeData>() {
        Some(AutofsInodeData::Dir { children, .. }) => Ok(f(children)),
        _ => Err(KernelError::NotDirectory),
    }
}

fn dir_set_pending(inode: &Inode, on: bool) {
    if let Some(AutofsInodeData::Dir { pending, .. }) = inode.data::<AutofsInodeData>() {
        pending.store(on, Ordering::Release);
    }
}

fn dir_is_pending(inode: &Inode) -> bool {
    match inode.data::<AutofsInodeData>() {
        Some(AutofsInodeData::Dir { pending, .. }) => pending.load(Ordering::Acquire),
        _ => false,
    }
}

fn new_dir_data(pending: bool) -> AutofsInodeData {
    AutofsInodeData::Dir {
        children: Mutex::new(BTreeMap::new()),
        pending: AtomicBool::new(pending),
        requester: crate::sync::Spinlock::new(None),
    }
}

fn dir_set_requester(inode: &Inode, uid: u32, gid: u32) {
    if let Some(AutofsInodeData::Dir { requester, .. }) = inode.data::<AutofsInodeData>() {
        *requester.lock() = Some((uid, gid));
    }
}

fn dir_get_requester(inode: &Inode) -> Option<(u32, u32)> {
    match inode.data::<AutofsInodeData>()? {
        AutofsInodeData::Dir { requester, .. } => *requester.lock(),
        _ => None,
    }
}

// Superblock ops, mount option parsing, and lifecycle

struct AutofsSuperOps;

impl SuperOps for AutofsSuperOps {
    fn statfs(&self, _sb: &SuperBlock) -> Result<StatFs, KernelError> {
        crate::fs::libfs::simple_statfs(AUTOFS_SUPER_MAGIC)
    }

    fn show_options(&self, sb: &SuperBlock, out: &mut Vec<u8>) {
        let Some(sbi) = sb_info(sb) else {
            return;
        };
        let st = sbi.state.lock();
        let kind = match st.autofs_type {
            AUTOFS_TYPE_DIRECT => "direct",
            AUTOFS_TYPE_OFFSET => "offset",
            _ => "indirect",
        };
        let mut s = String::new();
        let oz_pgrp = sbi.oz_pgrp.load(Ordering::Relaxed);
        let _ = write!(
            s,
            ",fd={},pgrp={},timeout={},minproto={},maxproto={},{}",
            st.pipefd, oz_pgrp, st.timeout_secs, st.min_proto, st.max_proto, kind
        );
        out.extend_from_slice(s.as_bytes());
    }
}

static AUTOFS_SUPER_OPS: AutofsSuperOps = AutofsSuperOps;

struct AutofsOpts {
    pipefd: Option<i32>,
    pgrp: u32,
    min_proto: u32,
    max_proto: u32,
    autofs_type: u32,
    uid: u32,
    gid: u32,
}

/// Linux `autofs_param_specs`.
const OPT_SPECS: &[crate::fs::fs_parse::OptSpec] = &[
    crate::fs::fs_parse::OptSpec::u32("fd"),
    crate::fs::fs_parse::OptSpec::u32("pgrp"),
    crate::fs::fs_parse::OptSpec::u32("minproto"),
    crate::fs::fs_parse::OptSpec::u32("maxproto"),
    crate::fs::fs_parse::OptSpec::u32("uid"),
    crate::fs::fs_parse::OptSpec::u32("gid"),
    crate::fs::fs_parse::OptSpec::flag("direct"),
    crate::fs::fs_parse::OptSpec::flag("indirect"),
    crate::fs::fs_parse::OptSpec::flag("offset"),
    crate::fs::fs_parse::OptSpec::flag("strictexpire"),
    crate::fs::fs_parse::OptSpec::flag("ignore"),
];

fn parse_autofs_opts(data: &[u8]) -> Result<AutofsOpts, KernelError> {
    use crate::fs::fs_parse::{OptVal, UnknownOptPolicy, fs_parse_bytes};

    let (uid, gid) = with_current_cred(|c| (c.uid.raw(), c.gid.raw()));
    let mut opts = AutofsOpts {
        pipefd: None,
        pgrp: current_pgid_vnr(),
        min_proto: AUTOFS_MIN_PROTO_VERSION,
        max_proto: AUTOFS_MAX_PROTO_VERSION,
        autofs_type: AUTOFS_TYPE_INDIRECT,
        uid,
        gid,
    };

    fs_parse_bytes(data, OPT_SPECS, UnknownOptPolicy::Reject, |k, v| {
        match (k, v) {
            ("fd", OptVal::U32(n)) => {
                // Linux fs_param_is_fd: a u32 no greater than INT_MAX
                let fd = i32::try_from(n).map_err(|_| KernelError::InvalidArgument)?;
                opts.pipefd = Some(fd);
            }
            ("pgrp", OptVal::U32(n)) => opts.pgrp = n,
            ("minproto", OptVal::U32(n)) => opts.min_proto = n,
            ("maxproto", OptVal::U32(n)) => opts.max_proto = n,
            ("uid", OptVal::U32(n)) => opts.uid = n,
            ("gid", OptVal::U32(n)) => opts.gid = n,
            ("direct", OptVal::Flag) => opts.autofs_type = AUTOFS_TYPE_DIRECT,
            ("indirect", OptVal::Flag) => opts.autofs_type = AUTOFS_TYPE_INDIRECT,
            ("offset", OptVal::Flag) => opts.autofs_type = AUTOFS_TYPE_OFFSET,
            ("strictexpire" | "ignore", OptVal::Flag) => {}
            _ => return Err(KernelError::InvalidArgument),
        }
        Ok(())
    })?;

    if opts.min_proto > AUTOFS_MAX_PROTO_VERSION || opts.max_proto < AUTOFS_MIN_PROTO_VERSION {
        return Err(KernelError::InvalidArgument);
    }
    if opts.min_proto > opts.max_proto {
        return Err(KernelError::InvalidArgument);
    }
    Ok(opts)
}

fn fill_super(
    sb: &Arc<SuperBlock>,
    data: &[u8],
    fd_file: Option<(i32, &crate::fs::FileRef)>,
) -> Result<(), KernelError> {
    sb.set_d_op(&AUTOFS_DOPS);
    let opts = parse_autofs_opts(data)?;
    let pipefd = opts.pipefd.ok_or(KernelError::InvalidArgument)?;
    let pipe_file = match fd_file {
        Some((n, f)) if n == pipefd => f.clone(),
        _ => fget(crate::task::Fd::from_raw(pipefd))?,
    };

    let dev_user = sb.dev().to_user();
    let version = opts.max_proto.min(AUTOFS_PROTO_VERSION);

    let sbi = try_arc(AutofsSbInfo {
        state: Mutex::new(AutofsState {
            pipefd,
            version,
            sub_version: AUTOFS_PROTO_SUBVERSION,
            min_proto: opts.min_proto,
            max_proto: opts.max_proto,
            autofs_type: opts.autofs_type,
            timeout_secs: 300,
            next_token: 1,
            waiters: Vec::new(),
        }),
        pipe: Mutex::new(Some(pipe_file)),
        oz_pgrp: AtomicU32::new(opts.pgrp),
        catatonic: AtomicBool::new(false),
        wq: WaitQueue::new(),
        next_ino: AtomicU64::new(2),
        dev_user,
    })?;

    let now: Timespec = crate::fs::inode::current_time();
    let root_inode = Inode::alloc(
        Inode::new(
            1,
            InodeMode::directory(0o755),
            opts.uid,
            opts.gid,
            0,
            now,
            Some(sb),
            &AUTOFS_INODE_OPS,
        )
        .with_fop(&AUTOFS_FILE_OPS),
    )?;
    root_inode.set_data(new_dir_data(false))?;
    root_inode.inc_nlink();
    let root = DentryRef::new(Dentry::new_root(root_inode, Arc::downgrade(sb)))?;
    if opts.autofs_type == AUTOFS_TYPE_DIRECT || opts.autofs_type == AUTOFS_TYPE_OFFSET {
        root.set_managed(true, true);
    }
    sb.set_root(root);
    sb.set_fs_info(FsInfo::new(sbi)?);
    Ok(())
}

fn autofs_mount(fc: &FsContext<'_>) -> Result<SbLocked, KernelError> {
    get_tree_nodev(fc, &AUTOFS_SUPER_OPS, |sb| {
        fill_super(sb, fc.data, fc.fd_file)
    })
}

fn autofs_kill_sb(sb: &SuperBlock, g: SbUmount<'_>) {
    if let Some(sbi) = sb_info(sb) {
        sbi.set_catatonic();
    }
    kill_anon_super(sb, g);
    sb.kill_fs_info();
}

pub static AUTOFS_TYPE: FileSystemType =
    FileSystemType::new_static("autofs", fs_flags::FS_PSEUDO, autofs_mount, autofs_kill_sb);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn autofs_opts_fs_parse() {
        let o = parse_autofs_opts(b"rw,fd=7,pgrp=42,minproto=5,maxproto=5,direct,uid=100,gid=200")
            .unwrap();
        assert_eq!(o.pipefd, Some(7));
        assert_eq!(o.pgrp, 42);
        assert_eq!((o.min_proto, o.max_proto), (5, 5));
        assert_eq!(o.autofs_type, AUTOFS_TYPE_DIRECT);
        assert_eq!((o.uid, o.gid), (100, 200));

        // Reject overflow fd (> INT_MAX), inverted proto range, flag=val, and unknown option.
        for bad in [
            &b"fd=2147483648"[..],
            b"fd",
            b"minproto=5,maxproto=4",
            b"direct=1",
            b"bogus",
        ] {
            assert!(
                parse_autofs_opts(bad).is_err(),
                "expected EINVAL for {bad:?}"
            );
        }
    }
}
