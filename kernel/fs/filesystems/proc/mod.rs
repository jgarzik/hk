//! Procfs - process information pseudo-filesystem
//!
//! Procfs provides a filesystem interface for accessing kernel and process
//! information.
//!
//! ## Architecture
//! - **Global PDE tree (`pde.rs`)**: Linux-style `ProcDirEntry` registration API
//!   (`proc_create_single`, `proc_create_seq`, `proc_create_file`, `proc_mkdir`,
//!   `proc_symlink`) backing `/proc` root and static subdirectories.
//! - **Static `PidEntry` tables (`pid.rs`)**: `TGID_BASE_STUFF` and
//!   `TID_BASE_STUFF` drive BOTH lookup and readdir for `/proc/<pid>` and
//!   `/proc/<pid>/task/<tid>`, so the two cannot disagree.
//! - **`seq_file` (`crate::fs::seq_file`)**: all buffered `/proc` files share
//!   its `SeqBuf`/`SeqOps`/`SeqFile`.
//!
//! ## PID namespaces
//!
//! A procfs mount shows the PID namespace of whoever mounted it (`ProcOpts.pid_ns`,
//! fixed at mount): its process directories are the tasks visible there, named
//! by their numbers there, and the PIDs inside its files are numbered there.
//! Per-PID inode data holds the task's `struct pid` (`ProcPid`), so a reused
//! number never reaches another task, and a reaped task's files read `ESRCH`.

mod array;
mod meminfo;
mod misc;
mod mounts;
mod opts;
mod pde;
mod pid;
mod proc_net;
mod proc_sysctl;
mod stat;
mod task_mmu;

pub use pde::{
    ProcDirEntry, ProcFileOps, proc_create_file, proc_create_seq, proc_create_single, proc_mkdir,
    proc_root, proc_symlink,
};
pub use pid::PidEntry;

use alloc::sync::Arc;
use alloc::vec::Vec;

use spin::Once;

use crate::fs::KernelError;
use crate::fs::dentry::Dentry;
use crate::fs::file::File;
use crate::fs::inode::{Inode, InodeRef};
use crate::fs::superblock::{FileSystemType, PROC_SUPER_MAGIC, StatFs, SuperBlock, SuperOps};
use crate::task::Pid;
use crate::task::tasklist::TaskRef;
use crate::util::kalloc::try_arc;

/// `t` is still in the task list, not reaped (Linux `pid_alive`, lock-free).
fn alive(t: &crate::task::Task) -> bool {
    t.pid_alive()
}

fn task_files(t: &crate::task::Task) -> Option<Arc<crate::task::fdtable::Files>> {
    t.task_lock().files().cloned()
}

pub(crate) fn task_nsproxy(t: &crate::task::Task) -> Option<Arc<crate::ns::NsProxy>> {
    t.task_lock().nsproxy().cloned()
}

pub(super) fn task_mm(t: &crate::task::Task) -> Option<Arc<crate::mm::Mm>> {
    t.task_lock().mm().map(|m| m.arc().clone())
}

/// The task a `/proc` inode belongs to, by its `struct pid` (Linux
/// `proc_inode->pid`): a reused number never redirects an inode or open file
/// to another task.
#[derive(Clone)]
pub struct ProcPid(Arc<crate::task::pid::Pid>);

impl ProcPid {
    /// Pin the task while the pid still names one (Linux `get_pid_task`), `None` once reaped.
    pub fn task(&self) -> Option<TaskRef> {
        crate::task::tasklist::get_pid_task(&self.0)
    }

    /// Root PID number, fixed for inode numbering.
    fn ino(&self) -> u64 {
        u64::from(self.0.nr())
    }
}

/// Inode number for per-PID entries.
///
/// Layout: `(1 << 62) | (pid << 32) | offset`, placing all per-PID inodes
/// above registered PDEs (`< 1 << 60`) and `/proc/sys/net` dynamic inodes (`1 << 60`):
/// - offset 0: `/proc/<pid>` and `/proc/<pid>/task/<tid>`
/// - offset 1: `/proc/<pid>/ns`
/// - offset 2..=9: `/proc/<pid>/ns/<type>`
/// - offset 100+: static [`PidEntry`] slots and `/proc/<pid>/net/*`
/// - `FD_INO + fd`: `/proc/<pid>/fd/<fd>`
/// - `FDINFO_INO + fd`: `/proc/<pid>/fdinfo/<fd>`
pub(super) fn pid_ino(pid: Pid, offset: u64) -> u64 {
    (1 << 62) | (pid << 32) | offset
}

/// Offset base of `/proc/<pid>/fd/<fd>`.
pub(super) const FD_INO: u64 = 1 << 24;
/// Offset base of `/proc/<pid>/fdinfo/<fd>`.
pub(super) const FDINFO_INO: u64 = 2 << 24;

/// The links of `/proc/<pid>/ns` (Linux `proc_ns_operations`, `ns_entries` order).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NamespaceType {
    Net,
    Uts,
    Ipc,
    Pid,
    PidForChildren,
    User,
    Mnt,
    Cgroup,
}

impl NamespaceType {
    /// Its name in `/proc/<pid>/ns`.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Net => "net",
            Self::Uts => "uts",
            Self::Ipc => "ipc",
            Self::Pid => "pid",
            Self::PidForChildren => "pid_for_children",
            Self::User => "user",
            Self::Mnt => "mnt",
            Self::Cgroup => "cgroup",
        }
    }

    /// Parse filename into namespace type.
    pub fn parse(s: &str) -> Option<Self> {
        Self::all().iter().copied().find(|t| t.as_str() == s)
    }

    /// Inode number offset under the process (`pid_ino`, slots `2..=9`).
    pub(super) fn offset(&self) -> u64 {
        2 + Self::all().iter().position(|t| t == self).unwrap_or(0) as u64
    }

    /// Task `t`'s namespace of this type (Linux `ops->get`).
    pub fn get(&self, t: &crate::task::Task) -> Option<crate::ns::NsRef> {
        use crate::ns::NsRef;
        if matches!(self, Self::User) {
            let g = crate::sync::rcu::read_lock();
            return Some(NsRef::User(t.cred_rcu(&g).user_ns()));
        }
        let ns = task_nsproxy(t)?;
        Some(match self {
            Self::Net => NsRef::Net(ns.net_ns.to_net_ref()),
            Self::Uts => NsRef::Uts(ns.uts_ns.passive().clone()),
            Self::Ipc => NsRef::Ipc(ns.ipc_ns.passive().clone()),
            Self::Pid => NsRef::Pid(t.get_pid_ns()),
            Self::PidForChildren => {
                if !crate::task::pidns::has_reaper(&ns.pid_ns) {
                    return None;
                }
                NsRef::Pid(ns.pid_ns.passive().clone())
            }
            Self::User => unreachable!(),
            Self::Mnt => NsRef::Mnt(ns.mnt_ns.passive().clone()),
            Self::Cgroup => NsRef::Cgroup(ns.cgroup_ns.passive().clone()),
        })
    }

    /// All supported namespace types in `/proc/<pid>/ns`.
    pub fn all() -> &'static [NamespaceType] {
        &[
            Self::Net,
            Self::Uts,
            Self::Ipc,
            Self::Pid,
            Self::PidForChildren,
            Self::User,
            Self::Mnt,
            Self::Cgroup,
        ]
    }
}

/// Compact procfs inode private data, set once before the inode is visible and
/// freed in `Inode`'s RCU callback, so both ref-walks and RCU walks borrow it
/// lock-free via `inode.data::<ProcfsInodeData>()`.
///
/// Operations are dispatched via each inode's own `i_op` / `i_fop` and table
/// references (`Arc<ProcDirEntry>`, `&'static PidEntry`) rather than a closed
/// per-entry enum match.
pub enum ProcfsInodeData {
    /// Any registered `/proc` PDE node (root, subdir, single/seq/custom file, fixed symlink).
    Pde(Arc<ProcDirEntry>),
    /// `/proc/self` dynamic symlink (`opts` cached for lock-free RCU `get_link`).
    SelfLink { opts: Option<Arc<opts::ProcOpts>> },
    /// `/proc/<pid>` (`TGID_BASE_STUFF`) or `/proc/<pid>/task/<tid>` (`TID_BASE_STUFF`).
    PidDir {
        pid: ProcPid,
        table: &'static [PidEntry],
        tid_dir: bool,
        opts: Option<Arc<opts::ProcOpts>>,
    },
    /// Any entry instantiated from `TGID_BASE_STUFF` / `TID_BASE_STUFF`
    /// (files, links, and subdirectories `ns`, `fd`, `fdinfo`, `task`, `net`).
    PidItem {
        pid: ProcPid,
        entry: &'static PidEntry,
    },
    /// `/proc/<pid>/fd/<n>` symlink or `/proc/<pid>/fdinfo/<n>` file.
    PidFd { pid: ProcPid, fd: i32 },
    /// `/proc/<pid>/ns/<type>` magic namespace link.
    PidNs {
        pid: ProcPid,
        ns_type: NamespaceType,
    },
    /// `/proc/<pid>/net/<name>` file bound to the task's network namespace.
    NetFile {
        net: Arc<crate::net::NetNamespace>,
        generator: proc_net::NetGen,
    },
    /// `/proc/sys` file or `/proc/sys/net` directory.
    Sysctl(proc_sysctl::SysctlData),
}

impl ProcfsInodeData {
    /// Borrow the `ProcPid` for per-PID inodes (no `Arc::clone`, RCU-safe).
    pub(super) fn pid_ref(&self) -> Option<&ProcPid> {
        match self {
            Self::PidDir { pid, .. }
            | Self::PidItem { pid, .. }
            | Self::PidFd { pid, .. }
            | Self::PidNs { pid, .. } => Some(pid),
            _ => None,
        }
    }

    /// Network namespace id for `/proc/sys/net` `d_compare`.
    pub(super) fn net_id(&self) -> Option<u64> {
        match self {
            Self::Sysctl(s) => s.net_id(),
            _ => None,
        }
    }
}

/// Shared procfs `InodeOps::setattr`: `ftruncate`/`truncate` (and `O_TRUNC`)
/// succeed on regular files without altering `i_size`, matching Linux
/// `proc_setattr` / `proc_sys_setattr` (relied on by `pam_loginuid.so`).
fn proc_setattr(inode: &InodeRef, attr: &crate::fs::inode::Iattr) -> Result<(), KernelError> {
    crate::fs::inode::setattr_prepare(inode, attr)?;
    if attr.size.is_some() && !inode.mode().is_file() {
        return Err(KernelError::InvalidArgument);
    }
    crate::fs::inode::setattr_copy(inode, attr);
    Ok(())
}

/// Procfs-specific subset of [`InodeOps`]: every procfs inode shares
/// [`proc_setattr`] via [`ProcIops`], and non-directory inodes inherit the
/// default `NotDirectory` `lookup`.
pub(super) trait ProcInodeOps: Send + Sync {
    fn lookup(
        &self,
        _dir: &Inode,
        _name: &[u8],
        _flags: crate::fs::dentry::LookupBits,
    ) -> Result<crate::fs::inode::Found, KernelError> {
        Err(KernelError::NotDirectory)
    }

    fn permission(
        &self,
        inode: &Inode,
        cred: &crate::task::Cred,
        mask: u32,
    ) -> Result<(), KernelError> {
        crate::fs::dac::generic_permission(cred, inode, mask)
    }

    fn readlink(&self, _inode: &Inode) -> Result<Vec<u8>, KernelError> {
        Err(KernelError::OperationNotSupported)
    }

    fn get_link(&self, inode: &Inode, rcu: bool) -> Result<crate::fs::inode::Link, KernelError> {
        if rcu {
            return Err(KernelError::NoChild);
        }
        Ok(crate::fs::inode::Link::Text(self.readlink(inode)?))
    }

    fn getattr_ok(&self, _inode: &Inode) -> Result<(), KernelError> {
        Ok(())
    }
}

/// Zero-cost wrapper implementing [`InodeOps`] for any [`ProcInodeOps`] with
/// `setattr` wired to [`proc_setattr`].
pub(super) struct ProcIops<T>(pub(super) T);

impl<T: ProcInodeOps> crate::fs::inode::InodeOps for ProcIops<T> {
    fn lookup(
        &self,
        dir: &Inode,
        name: &[u8],
        flags: crate::fs::dentry::LookupBits,
    ) -> Result<crate::fs::inode::Found, KernelError> {
        self.0.lookup(dir, name, flags)
    }

    fn permission(
        &self,
        inode: &Inode,
        cred: &crate::task::Cred,
        mask: u32,
    ) -> Result<(), KernelError> {
        self.0.permission(inode, cred, mask)
    }

    fn readlink(&self, inode: &Inode) -> Result<Vec<u8>, KernelError> {
        self.0.readlink(inode)
    }

    fn get_link(&self, inode: &Inode, rcu: bool) -> Result<crate::fs::inode::Link, KernelError> {
        self.0.get_link(inode, rcu)
    }

    fn getattr_ok(&self, inode: &Inode) -> Result<(), KernelError> {
        self.0.getattr_ok(inode)
    }

    fn setattr(&self, inode: &InodeRef, attr: &crate::fs::inode::Iattr) -> Result<(), KernelError> {
        proc_setattr(inode, attr)
    }
}

/// Default regular-file procfs `InodeOps` (only `proc_setattr`).
pub(super) struct ProcFileIops;
impl ProcInodeOps for ProcFileIops {}
pub(super) static PROC_FILE_IOPS: ProcIops<ProcFileIops> = ProcIops(ProcFileIops);

/// Attach a new procfs inode's data before the inode is visible, caching the
/// mount's `ProcOpts` on variants that read it in RCU walks (`SelfLink`, `PidDir`).
pub(super) fn set_data(inode: &InodeRef, mut data: ProcfsInodeData) -> Result<(), KernelError> {
    match &mut data {
        ProcfsInodeData::SelfLink { opts } | ProcfsInodeData::PidDir { opts, .. } => {
            *opts = inode
                .superblock()
                .and_then(|sb| sb.fs_info::<opts::ProcOpts>());
        }
        _ => {}
    }
    inode.set_data(data)
}

/// `proc_revalidate` under `LOOKUP_RCU` (Linux `pid_revalidate`,
/// `tid_fd_revalidate`, `proc_sys_revalidate`, `proc_net_d_revalidate`).
fn revalidate_rcu(inode: &Inode) -> Result<bool, KernelError> {
    use ProcfsInodeData as D;
    let d = inode.data::<D>().ok_or(KernelError::NoChild)?;
    match d {
        D::Pde(_) | D::PidFd { .. } | D::Sysctl(_) => Err(KernelError::NoChild),
        D::SelfLink { .. } => Ok(true),
        D::NetFile { .. } => Ok(false),
        D::PidDir { pid, .. } | D::PidItem { pid, .. } | D::PidNs { pid, .. } => {
            let g = crate::sync::rcu::read_lock();
            let Some(t) = pid.0.task(&g) else {
                return Ok(false);
            };
            let (uid, gid) = pid::task_dump_owner(t, inode.mode());
            inode.set_uid(uid);
            inode.set_gid(gid);
            Ok(true)
        }
    }
}

/// `proc_revalidate` in ref mode.
fn revalidate_ref(inode: &Inode) -> bool {
    use ProcfsInodeData as D;
    let Some(d) = inode.data::<D>() else {
        return true;
    };
    match d {
        D::Pde(_) | D::SelfLink { .. } => true,
        D::NetFile { .. } => false,
        D::Sysctl(s) => !s.unregistering(),
        D::PidFd { pid, fd } => {
            let Some(t) = pid.task() else {
                return false;
            };
            let Some(file) =
                task_files(&t).and_then(|f| f.lock().get(crate::task::Fd::from_raw(*fd)))
            else {
                return false;
            };
            pid::fd_update_inode(inode, &file);
            let (uid, gid) = pid::task_dump_owner(&t, inode.mode());
            inode.set_uid(uid);
            inode.set_gid(gid);
            true
        }
        D::PidDir { pid, .. } | D::PidItem { pid, .. } | D::PidNs { pid, .. } => {
            let Some(t) = pid.task() else {
                return false;
            };
            let (uid, gid) = pid::task_dump_owner(&t, inode.mode());
            inode.set_uid(uid);
            inode.set_gid(gid);
            true
        }
    }
}

/// The `struct pid` of a `/proc/<pid>` directory fd (Linux `tgid_pidfd_to_pid`),
/// for `pidfd_send_signal`. Rejects `/proc/<pid>/task/<tid>` (`tid_dir == true`).
pub fn tgid_pidfd_to_pid(file: &File) -> Option<Arc<crate::task::pid::Pid>> {
    let inode = file.get_inode()?;
    match inode.data::<ProcfsInodeData>()? {
        ProcfsInodeData::PidDir {
            pid,
            tid_dir: false,
            ..
        } => Some(pid.0.clone()),
        _ => None,
    }
}

/// A released task's `/proc` entries leave every procfs dcache (Linux `proc_flush_pid`).
pub fn proc_flush_pid(
    t: &crate::task::Task,
    thread: Option<alloc::sync::Arc<crate::task::pid::Pid>>,
) {
    use crate::task::tasklist::TASKLIST;
    let leader = {
        let table = TASKLIST.read();
        if t.tid() == t.pid {
            None
        } else {
            table.get(t.pid).and_then(|l| l.thread_pid())
        }
    };
    let Some(thread) = thread else {
        return;
    };
    let name = |n: u32| alloc::format!("{n}").into_bytes();
    crate::fs::superblock::iterate_supers_type_active(&PROCFS_TYPE, |sb| {
        let ns = opts::sb_pid_ns(sb);
        let (Some(root), Some(tid)) = (sb.get_root(), thread.nr_in(&ns)) else {
            return;
        };
        let flush = |dir: &crate::fs::dentry::DentryRef, n: u32| {
            if let Some(d) = dir.lookup_child(&name(n)) {
                crate::fs::dentry::d_invalidate(&d);
            }
        };
        flush(&root, tid);
        if let Some(pid) = leader.as_ref().and_then(|l| l.nr_in(&ns))
            && let Some(task) = root
                .lookup_child(&name(pid))
                .and_then(|d| d.lookup_child(b"task"))
        {
            flush(&task, tid);
        }
    });
}

// Boot Registration

/// Register `/proc/sys` (global sysctls + `/proc/sys/net`).
fn register_sys() -> Result<(), KernelError> {
    let sys = proc_mkdir("sys", None)?;
    pde::proc_create_sysctl_net_root(&sys)?;
    for ctl in crate::sysctl::tables().iter().flat_map(|t| t.iter()) {
        let (dirs, name) = ctl.path.rsplit_once('/').unwrap_or(("", ctl.path));
        let mut cur = sys.clone();
        for part in dirs.split('/').filter(|p| !p.is_empty()) {
            cur = pde::proc_mkdir_or_get(part, Some(&cur))?;
        }
        pde::proc_create_sysctl(&cur, name, ctl)?;
    }
    Ok(())
}

static PROC_INIT: Once<()> = Once::new();

fn report_err<T>(name: &str, r: Result<T, KernelError>) {
    if let Err(e) = r {
        crate::printkln!("ERR: procfs: {}: {:?}", name, e);
    }
}

/// Initialize the global `/proc` PDE tree and register procfs's own entries
/// (idempotent; called at boot from `mnt_init()` and ensured before any procfs
/// mount). Other subsystems register their own `/proc` entries in their init
/// paths (Linux `proc_create_single`).
pub fn init() {
    PROC_INIT.call_once(|| {
        let _ = proc_root();

        let singles: &[(&str, u16, pde::SingleShow)] = &[
            ("version", 0o444, misc::show_version),
            ("meminfo", 0o444, meminfo::show_meminfo),
            ("uptime", 0o444, misc::show_uptime),
            ("cmdline", 0o444, misc::show_cmdline),
            ("cpuinfo", 0o444, misc::show_cpuinfo),
        ];
        for &(name, mode, show) in singles {
            report_err(name, proc_create_single(name, mode, None, show));
        }

        // Sequence-operations files (`proc_create_seq`).
        report_err("stat", proc_create_seq("stat", 0o444, &stat::STAT_SEQ_OPS));

        // Fixed symlinks (`proc_symlink`).
        report_err("mounts", proc_symlink("mounts", b"self/mounts"));
        report_err("net", proc_symlink("net", b"self/net"));

        report_err("sys", register_sys());
    });
}

// SuperBlock, DentryOps, and Mount

/// Procfs superblock operations.
pub struct ProcfsSuperOps;

impl SuperOps for ProcfsSuperOps {
    fn remount(&self, sb: &SuperBlock, _ro: bool, data: &[u8]) -> Result<(), KernelError> {
        opts::with_sb(sb, |o| o.apply(data)).unwrap_or(Ok(()))
    }

    fn show_options(&self, sb: &SuperBlock, out: &mut Vec<u8>) {
        opts::with_sb(sb, |o| o.show(out));
    }

    fn statfs(&self, _sb: &SuperBlock) -> Result<StatFs, KernelError> {
        crate::fs::libfs::simple_statfs(PROC_SUPER_MAGIC)
    }
}

pub static PROCFS_SUPER_OPS: ProcfsSuperOps = ProcfsSuperOps;

static PROC_DENTRY_OPS: crate::fs::dentry::DentryOps = crate::fs::dentry::DentryOps {
    d_compare: Some(proc_sysctl::compare),
    d_revalidate: Some(proc_revalidate),
    d_delete: Some(proc_d_delete),
    ..crate::fs::dentry::DentryOps::NONE
};

fn proc_d_delete(d: &Dentry) -> bool {
    let Some(inode) = d.get_inode() else {
        return true;
    };
    match inode.data::<ProcfsInodeData>() {
        Some(ProcfsInodeData::Sysctl(s)) => s.unregistering(),
        _ => false,
    }
}

fn proc_revalidate(
    _: &Inode,
    _: &Dentry,
    inode: Option<&Inode>,
    flags: crate::fs::dentry::LookupBits,
) -> Result<bool, KernelError> {
    let Some(inode) = inode else {
        return Ok(false);
    };
    if flags.contains(crate::fs::dentry::LookupBits::RCU) {
        return revalidate_rcu(inode);
    }
    Ok(revalidate_ref(inode))
}

fn proc_kill_sb(sb: &SuperBlock, g: crate::fs::superblock::SbUmount<'_>) {
    crate::fs::superblock::kill_anon_super(sb, g);
    sb.kill_fs_info();
}

fn procfs_mount(
    fc: &crate::fs::superblock::FsContext<'_>,
) -> Result<crate::fs::superblock::SbLocked, KernelError> {
    let opts = crate::fs::superblock::FsInfo::new(try_arc(opts::ProcOpts::new(fc.data)?)?)?;
    crate::fs::superblock::get_tree_nodev(fc, &PROCFS_SUPER_OPS, |sb| {
        sb.set_fs_info(opts);
        procfs_fill(sb)
    })
}

/// Fill a new procfs superblock from the global PDE root (Linux `proc_fill_super`).
fn procfs_fill(sb: &Arc<SuperBlock>) -> Result<(), KernelError> {
    init();
    sb.set_d_op(&PROC_DENTRY_OPS);
    let root_inode = pde::instantiate_pde(Some(sb), proc_root())?;
    let root_dentry = crate::fs::DentryRef::new(Dentry::new_root(root_inode, Arc::downgrade(sb)))?;
    sb.set_root(root_dentry);
    Ok(())
}

/// Procfs filesystem type.
pub static PROCFS_TYPE: FileSystemType = FileSystemType::new_static(
    "proc",
    crate::fs::superblock::fs_flags::FS_PSEUDO
        | crate::fs::superblock::fs_flags::FS_USERNS_MOUNT_RESTRICTED,
    procfs_mount,
    proc_kill_sb,
);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs::dentry::{Dentry, DentryRef, LookupBits};
    use crate::fs::file::{DirContext, DirEntry, File, FileOps, RwFlags, flags};
    use crate::fs::inode::{FileType, InodeOps};
    use crate::fs::iov_iter::IovDest;
    use crate::fs::seq_file::{SeqBuf, SeqFile};
    use alloc::sync::Weak;
    use core::fmt::Write;

    fn test_single_show(m: &mut SeqBuf) -> Result<(), KernelError> {
        let _ = writeln!(m, "hello-from-proc-create-single");
        Ok(())
    }

    /// Global `proc_create_single` registration makes the entry visible to both
    /// `lookup` and `readdir` with matching inode numbers, and readable via
    /// `SeqFile`.
    #[test]
    fn proc_create_single_visible_to_lookup_readdir_and_seq_file() {
        const NAME: &str = "_unit_test_single_entry";
        let entry = proc_create_single(NAME, 0o444, None, test_single_show).unwrap();

        // Lookup through `PDE_DIR_IOPS` on a standalone root inode.
        let root_inode = pde::instantiate_pde(None, proc_root()).unwrap();
        let found = pde::PDE_DIR_IOPS
            .lookup(&root_inode, NAME.as_bytes(), LookupBits::empty())
            .unwrap();
        let child_inode = found.inode.expect("positive lookup");
        assert_eq!(child_inode.ino, entry.ino);
        assert_eq!(child_inode.mode().perm(), 0o444);

        // Readdir snapshot of `proc_root()` contains the exact same name, type, and ino.
        let snap = proc_root().snapshot_children();
        let dir_hit = snap
            .iter()
            .find(|(_, _, n)| n.as_slice() == NAME.as_bytes())
            .expect("registered entry must appear in readdir");
        assert_eq!(dir_hit.0, child_inode.ino);
        assert_eq!(dir_hit.1, FileType::Regular);

        // Readable via `SeqFile` (chunked reads + EOF).
        let sf = SeqFile::new();
        let mut buf = [0u8; 10];
        let mut out = Vec::new();
        let mut pos = 0u64;
        loop {
            let mut dst = IovDest::kernel(&mut buf);
            let n = sf
                .read_at(&mut dst, pos, || {
                    crate::fs::seq_file::try_generate(test_single_show)
                })
                .unwrap();
            if n == 0 {
                break;
            }
            out.extend_from_slice(&buf[..n]);
            pos += n as u64;
        }
        assert_eq!(out, b"hello-from-proc-create-single\n");
    }

    /// End-to-end open + `PDE_FILE_FOPS::read_iter` + `PDE_DIR_FOPS::readdir`
    /// through a VFS `File` backed by `proc_create_single` and `proc_mkdir`.
    #[test]
    fn proc_create_single_file_ops_end_to_end() {
        const DIR_NAME: &str = "_unit_test_dir";
        const FILE_NAME: &str = "greeting";
        let dir = proc_mkdir(DIR_NAME, None).unwrap();
        let file_pde = proc_create_single(FILE_NAME, 0o444, Some(&dir), test_single_show).unwrap();

        let dir_inode = pde::instantiate_pde(None, &dir).unwrap();
        let dir_dentry = DentryRef::new(Dentry::new_root(dir_inode.clone(), Weak::new())).unwrap();
        let dir_file = File::try_alloc(
            dir_dentry.clone(),
            None,
            flags::O_RDONLY,
            &pde::PDE_DIR_FOPS,
        )
        .unwrap();

        let mut names = Vec::new();
        let mut actor = |e: &DirEntry, _: u64| {
            names.push((e.name.clone(), e.ino, e.file_type));
            true
        };
        let mut ctx = DirContext::new(0, &mut actor);
        pde::PDE_DIR_FOPS.readdir(&dir_file, &mut ctx).unwrap();
        let listed = names
            .iter()
            .find(|(n, _, _)| n.as_slice() == FILE_NAME.as_bytes())
            .expect("readdir must list registered file");
        assert_eq!(listed.1, file_pde.ino);
        assert_eq!(listed.2, FileType::Regular);

        let found = pde::PDE_DIR_IOPS
            .lookup(&dir_inode, FILE_NAME.as_bytes(), LookupBits::empty())
            .unwrap()
            .inode
            .unwrap();
        assert_eq!(found.ino, listed.1);

        let file_dentry = Dentry::alloc(&dir_dentry, FILE_NAME.as_bytes(), Some(found)).unwrap();
        let file =
            File::try_alloc(file_dentry, None, flags::O_RDONLY, &pde::PDE_FILE_FOPS).unwrap();
        pde::PDE_FILE_FOPS.open(&file).unwrap();

        let mut all = Vec::new();
        let mut chunk = [0u8; 8];
        loop {
            let mut dst = IovDest::kernel(&mut chunk);
            let n = pde::PDE_FILE_FOPS
                .read_iter(&file, &mut dst, None, RwFlags::empty())
                .unwrap();
            if n == 0 {
                break;
            }
            all.extend_from_slice(&chunk[..n]);
        }
        assert_eq!(all, b"hello-from-proc-create-single\n");
    }
}
