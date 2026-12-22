//! Procfs - process information pseudo-filesystem
//!
//! Procfs provides a filesystem interface for accessing kernel and
//! process information. Content is generated dynamically on read.
//!
//! ## Per-PID Directories
//!
//! Each process has a directory `/proc/<pid>/` containing:
//! - `/proc/<pid>/ns/` - Namespace file descriptors
//! - `/proc/<pid>/ns/uts` - UTS namespace
//! - `/proc/<pid>/ns/mnt` - Mount namespace
//! - `/proc/<pid>/ns/pid` - PID namespace
//! - `/proc/<pid>/ns/user` - User namespace
//!
//! These files can be opened and passed to `setns(2)` to join namespaces.
//!
//! ## Pid namespaces
//!
//! A procfs shows the pid namespace of whoever mounted it (Linux
//! proc_fs_info.pid_ns, `ProcOpts.pid_ns`, fixed at mount): its
//! process directories are the tasks visible there, named by their
//! numbers there, and the pids inside its files are numbered there.
//! Inode data holds the task's struct pid (`ProcPid`, Linux
//! proc_inode->pid), found from the mount's number at lookup; each
//! access pins the task through it once (Linux get_pid_task) and works
//! on that task, never on its number, so a reused number never reaches
//! another task, and a reaped one's files read ESRCH.

mod array;
mod mounts;
mod opts;
mod pid;
mod proc_file;

pub use pid::*;
pub use proc_file::*;
mod proc_net;
mod proc_sysctl;
pub mod seq;
mod task_mmu;

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use crate::sync::Spinlock;

use crate::fs::KernelError;
use crate::fs::dentry::Dentry;
use crate::fs::file::File;
use crate::fs::inode::{Inode, InodeMode, InodeOps, InodeRef, Timespec};
use crate::fs::iov_iter::IovDest;
use crate::fs::superblock::{FileSystemType, PROC_SUPER_MAGIC, StatFs, SuperBlock, SuperOps};
use crate::task::Cred;
use crate::task::Pid;
use crate::task::tasklist::TaskRef;
use crate::util::kalloc::try_arc;

/// Get current timestamp for new inodes
/// Returns current wall-clock time from TIMEKEEPER if available, otherwise zero
fn current_time() -> Timespec {
    use crate::time::TIMEKEEPER;
    TIMEKEEPER.current_time()
}

/// `t` is still in the task list, not reaped (Linux pid_alive, no
/// lock)
fn alive(t: &crate::task::Task) -> bool {
    t.pid_alive()
}

/// Task `t`'s descriptor table, fs struct, namespaces and address space
/// (Linux get_files_struct, get_task_fs..., under task_lock)
fn task_files(t: &crate::task::Task) -> Option<Arc<crate::task::fdtable::Files>> {
    t.task_lock().files().cloned()
}

pub(crate) fn task_nsproxy(t: &crate::task::Task) -> Option<Arc<crate::ns::NsProxy>> {
    t.task_lock().nsproxy().cloned()
}

pub(super) fn task_mm(t: &crate::task::Task) -> Option<Arc<crate::mm::Mm>> {
    t.task_lock().mm().map(|m| m.arc().clone())
}

/// The task a /proc inode belongs to, by its struct pid (Linux
/// proc_inode->pid): a reused number never redirects an inode or an
/// open file to another task
#[derive(Clone)]
pub struct ProcPid(Arc<crate::task::pid::Pid>);

impl ProcPid {
    /// The task, pinned, while the pid names one (Linux get_pid_task,
    /// under RCU), None once it is reaped. Every per-process path works
    /// on this task, never on its number.
    pub fn task(&self) -> Option<TaskRef> {
        crate::task::tasklist::get_pid_task(&self.0)
    }

    /// Its root number, for inode numbers (fixed)
    fn ino(&self) -> u64 {
        u64::from(self.0.nr())
    }
}

/// Inode number for per-PID directories
///
/// We use a simple scheme: PID * 1000 + offset
/// - offset 0: /proc/<pid>
/// - offset 1: /proc/<pid>/ns
/// - offset 2+: /proc/<pid>/ns/<type>
fn pid_ino(pid: Pid, offset: u64) -> u64 {
    // Above every allocated inode: a marker bit, the pid, then a 32-bit
    // offset (fixed entries below 2^24, fd links and fdinfo files at
    // FD_INO / FDINFO_INO plus the fd)
    (1 << 62) | (pid << 32) | offset
}

/// Offset base of /proc/<pid>/fd/<fd>
const FD_INO: u64 = 1 << 24;
/// Offset base of /proc/<pid>/fdinfo/<fd>
const FDINFO_INO: u64 = 2 << 24;

/// A generated file's content (Linux its show()): from the system
/// state alone, or also from the open file (the opener's credentials:
/// Linux file_ns_capable(m->file, ..))
#[derive(Clone, Copy)]
pub enum ContentGenerator {
    Plain(fn() -> Vec<u8>),
    Opener(fn(&File) -> Vec<u8>),
}

/// The links of /proc/<pid>/ns (Linux proc_ns_operations, ns_entries
/// in this order): each names one of the task's namespaces
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NamespaceType {
    /// Network namespace (network stack isolation)
    Net,
    /// UTS namespace (hostname, domainname)
    Uts,
    /// IPC namespace (SysV IPC)
    Ipc,
    /// PID namespace the task is in (Linux task_active_pid_ns)
    Pid,
    /// PID namespace its children go to (Linux pid_ns_for_children)
    PidForChildren,
    /// User namespace (UID/GID mapping)
    User,
    /// Mount namespace (filesystem view)
    Mnt,
    /// Cgroup namespace (cgroup root)
    Cgroup,
}

impl NamespaceType {
    /// Its name in /proc/<pid>/ns (Linux ops->name)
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

    /// Convert from filename to namespace type
    pub fn parse(s: &str) -> Option<Self> {
        Self::all().iter().copied().find(|t| t.as_str() == s)
    }

    /// Its inode number offset under the process (`pid_ino`)
    fn offset(&self) -> u64 {
        2 + Self::all().iter().position(|t| t == self).unwrap_or(0) as u64
    }

    /// Task `t`'s namespace of this type, a new reference (Linux
    /// ops->get): None once it has exited, and for pid_for_children
    /// until that namespace has its init (Linux pidns_for_children_get)
    pub fn get(&self, t: &crate::task::Task) -> Option<crate::ns::NsRef> {
        use crate::ns::NsRef;
        let ns = task_nsproxy(t)?;
        Some(match self {
            Self::Net => NsRef::Net(ns.net_ns.clone()),
            Self::Uts => NsRef::Uts(ns.uts_ns.clone()),
            Self::Ipc => NsRef::Ipc(ns.ipc_ns.clone()),
            Self::Pid => NsRef::Pid(t.get_pid_ns()),
            Self::PidForChildren => {
                if !crate::task::pidns::has_reaper(&ns.pid_ns) {
                    return None;
                }
                NsRef::Pid(ns.pid_ns.clone())
            }
            Self::User => NsRef::User(ns.user_ns.clone()),
            Self::Mnt => NsRef::Mnt(ns.mnt_ns.clone()),
            Self::Cgroup => NsRef::Cgroup(ns.cgroup_ns.clone()),
        })
    }

    /// List of all supported namespace types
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

/// Procfs inode private data, set once before the inode is visible and
/// freed in `Inode`'s RCU callback (`i_callback`), so both ref-walks
/// and RCU walks borrow it lock-free via `inode.data::<ProcfsInodeData>()`.
pub enum ProcfsInodeData {
    /// Directory with static children (built at mount; shared, so a
    /// readdir walks them without holding the spin lock; cleared in
    /// `evict_inode` so child `InodeRef`s drop in thread context).
    Directory {
        children: Spinlock<Option<Arc<BTreeMap<String, InodeRef>>>>,
    },
    /// File with content generator
    File { generator: ContentGenerator },
    /// Per-PID root directory (/proc/<pid>) or thread directory (/proc/<pid>/task/<tid>)
    ///
    /// Children are generated dynamically based on PID. `tid_dir` is true for
    /// `/proc/<pid>/task/<tid>` (Linux `proc_tid_base_operations`, rejected by
    /// `pidfd_send_signal` with `-EBADF`). `opts` caches the mount's options
    /// for lock-free RCU `hidepid=` permission checks past `destroy_inode`.
    PidDirectory {
        pid: ProcPid,
        tid_dir: bool,
        opts: Option<Arc<opts::ProcOpts>>,
    },
    /// Per-PID namespace directory (/proc/<pid>/ns)
    ///
    /// Contains namespace files for setns(2).
    PidNsDirectory { pid: ProcPid },
    /// Namespace file (/proc/<pid>/ns/<type>)
    ///
    /// Can be opened and passed to setns(2) to join a namespace.
    NamespaceFile {
        pid: ProcPid,
        ns_type: NamespaceType,
    },
    /// Thread directory (/proc/<pid>/task): one entry per thread, each
    /// a view of the process directory (per-thread files are a subset)
    PidTaskDirectory { pid: ProcPid },
    /// Per-PID fd directory (/proc/<pid>/fd)
    ///
    /// Contains symlinks to open file descriptors.
    PidFdDirectory { pid: ProcPid },
    /// Per-PID fdinfo directory (/proc/<pid>/fdinfo)
    ///
    /// Contains files with information about open file descriptors.
    PidFdinfoDirectory { pid: ProcPid },
    /// Fd symlink (/proc/<pid>/fd/<n>)
    ///
    /// Symlink to the open file descriptor.
    FdSymlink { pid: ProcPid, fd: i32 },
    /// /proc/self: symlink to the reader's process directory (`opts`
    /// caches the mount's pid namespace for RCU `get_link`).
    SelfLink { opts: Option<Arc<opts::ProcOpts>> },
    /// A symlink with a fixed target (/proc/mounts -> self/mounts)
    FixedLink(&'static [u8]),
    /// Fdinfo file (/proc/<pid>/fdinfo/<n>)
    ///
    /// File containing information about an open file descriptor.
    FdinfoFile { pid: ProcPid, fd: i32 },
    /// Generated per-process file (/proc/<pid>/cgroup, maps, ...)
    PidFile { pid: ProcPid, generator: PidGen },
    /// Per-process symlink (/proc/<pid>/exe, cwd, root)
    PidLink { pid: ProcPid, target: PidLinkKind },
    /// /proc/sys file (readable, maybe writable); a network one bound
    /// to the namespace it was found in
    Sysctl { ctl: crate::sysctl::Entry },
    /// A /proc/sys/net directory (`proc_sysctl`): its path below
    /// /proc/sys, and the namespace it is of (None: the root set's
    /// /proc/sys/net, whose entries are links into the looking-up
    /// task's namespace)
    SysctlDir {
        dir: &'static str,
        net: Option<proc_sysctl::NetDir>,
        /// What a per-device directory (net/ipv4/conf/<name>) stands for
        sel: Option<crate::net::sysctl::Sel>,
    },
    /// Writable per-process file (`/proc/<pid>/{fail-nth,loginuid,oom_score_adj}`)
    PidRw { pid: ProcPid, kind: PidRwKind },
    /// /proc/<pid>/net: the task's network namespace (`proc_net`)
    PidNetDirectory { pid: ProcPid },
    /// A file of /proc/<pid>/net, bound to the namespace it was found
    /// in (a passive reference: Linux PDE's net)
    NetFile {
        net: Arc<crate::net::NetNamespace>,
        generator: proc_net::NetGen,
    },
}

impl ProcfsInodeData {
    /// Create file data with generator
    pub fn new_file(generator: fn() -> Vec<u8>) -> Self {
        Self::File {
            generator: ContentGenerator::Plain(generator),
        }
    }

    /// File data whose generator reads the open file
    pub fn new_opener_file(generator: fn(&File) -> Vec<u8>) -> Self {
        Self::File {
            generator: ContentGenerator::Opener(generator),
        }
    }

    /// Create per-PID directory data (`/proc/<pid>`)
    pub fn new_pid_dir(pid: ProcPid) -> Self {
        Self::PidDirectory {
            pid,
            tid_dir: false,
            opts: None,
        }
    }

    /// Create per-TID directory data (`/proc/<pid>/task/<tid>`)
    pub fn new_tid_dir(pid: ProcPid) -> Self {
        Self::PidDirectory {
            pid,
            tid_dir: true,
            opts: None,
        }
    }

    /// Create per-PID namespace directory data
    pub fn new_pid_ns_dir(pid: ProcPid) -> Self {
        Self::PidNsDirectory { pid }
    }

    /// Create namespace file data
    pub fn new_ns_file(pid: ProcPid, ns_type: NamespaceType) -> Self {
        Self::NamespaceFile { pid, ns_type }
    }

    /// Create per-PID fd directory data
    pub fn new_pid_fd_dir(pid: ProcPid) -> Self {
        Self::PidFdDirectory { pid }
    }

    /// Create per-PID fdinfo directory data
    pub fn new_pid_fdinfo_dir(pid: ProcPid) -> Self {
        Self::PidFdinfoDirectory { pid }
    }

    /// Create fd symlink data
    pub fn new_fd_symlink(pid: ProcPid, fd: i32) -> Self {
        Self::FdSymlink { pid, fd }
    }

    /// Create fdinfo file data
    pub fn new_fdinfo_file(pid: ProcPid, fd: i32) -> Self {
        Self::FdinfoFile { pid, fd }
    }

    /// Create per-process generated file data
    pub fn new_pid_file(pid: ProcPid, generator: PidGen) -> Self {
        Self::PidFile { pid, generator }
    }

    /// Borrow the PID for per-PID entries (no `Arc::clone`, RCU-safe)
    pub fn pid_ref(&self) -> Option<&ProcPid> {
        match self {
            Self::PidDirectory { pid, .. }
            | Self::PidNsDirectory { pid }
            | Self::NamespaceFile { pid, .. }
            | Self::PidFdDirectory { pid }
            | Self::PidTaskDirectory { pid }
            | Self::PidNetDirectory { pid }
            | Self::PidFdinfoDirectory { pid }
            | Self::FdSymlink { pid, .. }
            | Self::FdinfoFile { pid, .. }
            | Self::PidFile { pid, .. }
            | Self::PidRw { pid, .. }
            | Self::PidLink { pid, .. } => Some(pid),
            _ => None,
        }
    }

    /// Borrow the task under an RCU read guard (Linux pid_task under rcu_read_lock)
    fn task_rcu<'g>(
        &'g self,
        g: &'g crate::sync::rcu::RcuReadGuard,
    ) -> Option<&'g crate::task::Task> {
        self.pid_ref()?.0.task(g)
    }

    /// Network namespace id for a `/proc/sys/net` entry (Linux `proc_sys_compare`)
    pub(super) fn net_id(&self) -> Option<u64> {
        match self {
            Self::Sysctl { ctl } => ctl.net_id(),
            Self::SysctlDir { net, .. } => net.as_ref().map(|n| n.id),
            _ => None,
        }
    }
}

/// Procfs inode operations
pub struct ProcfsInodeOps;

impl InodeOps for ProcfsInodeOps {
    /// Targets of /proc/self and /proc/<pid>/fd/<n> (Linux
    /// proc_self_get_link, proc_fd_link + d_path/d_dname)
    fn readlink(&self, inode: &Inode) -> Result<Vec<u8>, KernelError> {
        match inode.data::<ProcfsInodeData>().ok_or(KernelError::Io)? {
            // EACCES once the task is gone (Linux proc_fd_access_allowed)
            ProcfsInodeData::PidLink { pid, target } => {
                let p = pid_link_path(&pid.task().ok_or(KernelError::PermissionDenied)?, *target)?;
                crate::fs::dentry::d_path_link(&p)
            }
            ProcfsInodeData::SelfLink { .. } => self_link(inode),
            ProcfsInodeData::FixedLink(t) => Ok(t.to_vec()),
            ProcfsInodeData::FdSymlink { pid, fd } => fd_link(pid, *fd),
            ProcfsInodeData::NamespaceFile { pid, ns_type } => {
                let ns = task_ns(pid, *ns_type)?;
                Ok(alloc::format!("{}:[{}]", ns.name(), ns.inum()).into_bytes())
            }
            _ => Err(KernelError::InvalidArgument),
        }
    }

    /// The magic links jump (Linux proc_pid_get_link, after
    /// proc_fd_access_allowed: proc_fd_link, proc_cwd_link,
    /// proc_root_link, proc_exe_link; proc_ns_get_link: ns_get_path);
    /// /proc/self and the fixed links are text
    fn get_link(&self, inode: &Inode, rcu: bool) -> Result<crate::fs::inode::Link, KernelError> {
        use crate::fs::inode::Link;
        let data = inode.data::<ProcfsInodeData>();
        // /proc/self in RCU mode (Linux proc_self_get_link, GFP_ATOMIC);
        // the magic links are ECHILD there (proc_pid_get_link,
        // proc_ns_get_link)
        if rcu {
            return match data {
                Some(ProcfsInodeData::SelfLink { opts }) => {
                    self_link_rcu(opts.as_deref()).map(Link::Text)
                }
                _ => Err(KernelError::NoChild),
            };
        }
        let symlink = inode.mode().is_symlink();
        match data.ok_or(KernelError::Io)? {
            ProcfsInodeData::FdSymlink { pid, fd } => Ok(Link::Jump(fd_jump(pid, *fd)?)),
            ProcfsInodeData::PidLink { pid, target } => {
                Ok(Link::Jump(pid_link_path(&link_task(pid)?, *target)?))
            }
            ProcfsInodeData::NamespaceFile { pid, ns_type } if symlink => {
                Ok(Link::Jump(ns_file(pid.clone(), *ns_type)?))
            }
            _ => Ok(Link::Text(self.readlink(inode)?)),
        }
    }

    /// Linux proc_pid_getattr: a process hidepid=invisible hides is
    /// ENOENT to stat too (a dentry looked up by someone else stays
    /// cached), consistent with readdir
    fn getattr_ok(&self, inode: &Inode) -> Result<(), KernelError> {
        match pid_dir_pid(inode) {
            Some(t) if !opts::with(inode, |o| o.visible(&t)).unwrap_or(true) => {
                Err(KernelError::NotFound)
            }
            _ => Ok(()),
        }
    }

    /// /proc/<pid> (Linux proc_pid_permission: ESRCH for a task that is
    /// gone, hidepid=), fd/ (proc_fd_permission: the generic check or
    /// the same thread group), fdinfo/ and its files
    /// (proc_fdinfo_permission: ESRCH, ptrace-read access), /proc/sys
    /// files (proc_sys_permission: never executable, then sysctl_perm:
    /// no capability override of the mode)
    fn permission(&self, inode: &Inode, cred: &Cred, mask: u32) -> Result<(), KernelError> {
        // An RCU walk reads `Inode::data` directly without touching `Inode.sb`
        if mask & crate::fs::dac::MAY_NOT_BLOCK != 0 {
            return permission_rcu(inode, cred, mask);
        }
        match pid_perm(inode) {
            // Linux proc_pid_permission: ESRCH for a task that is gone,
            // then what hidepid= hides
            Some((Perm::PidDir, p)) => {
                let t = p.task().ok_or(KernelError::NoProcess)?;
                opts::with(inode, |o| o.pid_permission(&t)).unwrap_or(Ok(()))?;
            }
            Some((Perm::FdDir, p)) => {
                let same = p
                    .task()
                    .is_some_and(|t| crate::task::ptrace::same_thread_group(&t));
                return proc_fd_permission(inode, cred, mask, same);
            }
            // Linux proc_fdinfo_permission: ESRCH for a task that is
            // gone, EACCES without ptrace-read access
            Some((Perm::Fdinfo, p)) => {
                let t = p.task().ok_or(KernelError::NoProcess)?;
                if !crate::task::ptrace::may_access_task(&t, true) {
                    return Err(KernelError::PermissionDenied);
                }
            }
            None => {}
        }
        // The owner follows the task's identity and dumpability (Linux
        // pid_revalidate -> pid_update_inode)
        if let Some(t) = pid_file_pid(inode) {
            let (uid, gid) = task_dump_owner(&t, inode.mode());
            inode.set_uid(uid);
            inode.set_gid(gid);
        }
        let Some(p) = sysctl_perm_of(inode) else {
            return crate::fs::dac::generic_permission(cred, inode, mask);
        };
        sysctl_permission(inode, p, cred, mask)
    }

    /// A new per-process inode takes the task's owner (Linux
    /// proc_pid_make_inode -> pid_update_inode), so its first permission
    /// check sees it
    fn lookup(
        &self,
        dir: &Inode,
        name: &[u8],
        _flags: crate::fs::dentry::LookupBits,
    ) -> Result<crate::fs::inode::Found, KernelError> {
        let inode = proc_lookup(dir, name)?;
        pid_update_inode(&inode);
        Ok(crate::fs::inode::Found::positive(inode))
    }

    /// Procfs files have no backing storage; `ftruncate`/`truncate` (and
    /// `O_TRUNC`) succeed without altering `i_size`, matching Linux
    /// `proc_nochmod_setattr` / `proc_setattr` / `proc_sys_setattr` ->
    /// `setattr_copy` (relied on by `pam_loginuid.so` before writing
    /// `/proc/self/loginuid`).
    fn setattr(&self, inode: &InodeRef, attr: &crate::fs::inode::Iattr) -> Result<(), KernelError> {
        crate::fs::inode::setattr_prepare(inode, attr)?;
        if attr.size.is_some() && !inode.mode().is_file() {
            return Err(KernelError::InvalidArgument);
        }
        crate::fs::inode::setattr_copy(inode, attr);
        Ok(())
    }

    /// Release static directory children synchronously in thread context so
    /// child `InodeRef`s never drop inside `Inode`'s RCU callback.
    fn evict_inode(&self, inode: &Inode) {
        if let Some(ProcfsInodeData::Directory { children }) = inode.data::<ProcfsInodeData>() {
            let old = children.lock().take();
            drop(old);
        }
    }
}

/// Attach a new procfs inode's data before the inode is visible, caching the
/// mount's `ProcOpts` on variants that read it in RCU walks (`SelfLink`,
/// `PidDirectory`) past `destroy_inode`.
fn set_data(inode: &InodeRef, mut data: ProcfsInodeData) -> Result<(), KernelError> {
    match &mut data {
        ProcfsInodeData::SelfLink { opts } | ProcfsInodeData::PidDirectory { opts, .. } => {
            *opts = inode
                .superblock()
                .and_then(|sb| sb.fs_info::<opts::ProcOpts>());
        }
        _ => {}
    }
    inode.set_data(data)
}

/// [`proc_revalidate`] under LOOKUP_RCU (Linux pid_revalidate:
/// the task under rcu_read_lock, its owner taken over; tid_fd_revalidate,
/// proc_sys_revalidate and proc_misc_d_revalidate are ECHILD;
/// proc_net_d_revalidate is always stale)
fn revalidate_rcu(inode: &Inode) -> Result<bool, KernelError> {
    use ProcfsInodeData as D;
    let d = inode.data::<D>().ok_or(KernelError::NoChild)?;
    match d {
        D::Directory { .. }
        | D::File { .. }
        | D::FixedLink(_)
        | D::FdSymlink { .. }
        | D::FdinfoFile { .. }
        | D::Sysctl { .. }
        | D::SysctlDir { .. } => Err(KernelError::NoChild),
        D::SelfLink { .. } => Ok(true),
        D::NetFile { .. } => Ok(false),
        D::PidDirectory { .. }
        | D::PidNsDirectory { .. }
        | D::NamespaceFile { .. }
        | D::PidTaskDirectory { .. }
        | D::PidFdDirectory { .. }
        | D::PidFdinfoDirectory { .. }
        | D::PidFile { .. }
        | D::PidLink { .. }
        | D::PidRw { .. }
        | D::PidNetDirectory { .. } => {
            let g = crate::sync::rcu::read_lock();
            let Some(t) = d.task_rcu(&g) else {
                return Ok(false);
            };
            let (uid, gid) = task_dump_owner(t, inode.mode());
            inode.set_uid(uid);
            inode.set_gid(gid);
            Ok(true)
        }
    }
}

/// [`InodeOps::permission`] with MAY_NOT_BLOCK: what ref mode checks,
/// directly from `Inode::data::<ProcfsInodeData>()` (Linux proc_pid_permission,
/// proc_fd_permission and proc_sys_permission run there too)
fn permission_rcu(inode: &Inode, cred: &Cred, mask: u32) -> Result<(), KernelError> {
    use ProcfsInodeData as D;
    let d = inode.data::<D>().ok_or(KernelError::NoChild)?;
    let g = crate::sync::rcu::read_lock();
    let t = d.task_rcu(&g);
    match (d, t) {
        (D::PidDirectory { .. } | D::PidFdinfoDirectory { .. } | D::FdinfoFile { .. }, None) => {
            return Err(KernelError::NoProcess);
        }
        (D::PidDirectory { opts, .. }, Some(t)) => {
            let o = opts.as_deref().ok_or(KernelError::NoChild)?;
            o.pid_permission(t)?;
        }
        (D::PidFdDirectory { .. }, t) => {
            let same = t.is_some_and(crate::task::ptrace::same_thread_group);
            drop(g);
            return proc_fd_permission(inode, cred, mask, same);
        }
        (D::PidFdinfoDirectory { .. } | D::FdinfoFile { .. }, Some(t))
            if !crate::task::ptrace::may_access_task(t, true) =>
        {
            return Err(KernelError::PermissionDenied);
        }
        (D::PidFile { .. } | D::PidRw { .. }, Some(t)) => {
            let (uid, gid) = task_dump_owner(t, inode.mode());
            inode.set_uid(uid);
            inode.set_gid(gid);
        }
        (D::Sysctl { .. } | D::SysctlDir { .. }, _) => {
            let p = sysctl_perm(d).ok_or(KernelError::NoChild)?;
            drop(g);
            return sysctl_permission(inode, p, cred, mask);
        }
        _ => {}
    }
    drop(g);
    crate::fs::dac::generic_permission(cred, inode, mask)
}

/// The permission checks of a process's directories and fdinfo files
/// (Linux proc_pid_permission, proc_fd_permission,
/// proc_fdinfo_permission)
#[derive(Clone, Copy)]
enum Perm {
    PidDir,
    FdDir,
    Fdinfo,
}

/// Which of [`Perm`] `inode` has, and its process
fn pid_perm(inode: &Inode) -> Option<(Perm, &ProcPid)> {
    match inode.data::<ProcfsInodeData>()? {
        ProcfsInodeData::PidDirectory { pid, .. } => Some((Perm::PidDir, pid)),
        ProcfsInodeData::PidFdDirectory { pid } => Some((Perm::FdDir, pid)),
        ProcfsInodeData::PidFdinfoDirectory { pid } | ProcfsInodeData::FdinfoFile { pid, .. } => {
            Some((Perm::Fdinfo, pid))
        }
        _ => None,
    }
}

/// fd/ (Linux proc_fd_permission): the generic check, else a thread of
/// the process itself (`same`) may still search it, its owner being
/// root when the process is not dumpable
fn proc_fd_permission(
    inode: &Inode,
    cred: &Cred,
    mask: u32,
    same: bool,
) -> Result<(), KernelError> {
    match crate::fs::dac::generic_permission(cred, inode, mask) {
        Err(_) if same => Ok(()),
        r => r,
    }
}

/// [`proc_revalidate`] of a procfs inode in ref mode
fn revalidate_ref(inode: &Inode) -> bool {
    let Some(d) = inode.data::<ProcfsInodeData>() else {
        return true;
    };
    // A /proc/<pid>/net file is looked up afresh by every walk, so
    // it follows the task's namespace (Linux proc_net_d_revalidate)
    if matches!(d, ProcfsInodeData::NetFile { .. }) {
        return false;
    }
    // A /proc/sys/net entry of a namespace that is going is invalid
    // (Linux proc_sys_revalidate: !unregistering)
    if sysctl_unregistering(d) {
        return false;
    }
    let Some(p) = d.pid_ref() else {
        return true;
    };
    let Some(t) = p.task() else {
        return false;
    };
    let fd = match d {
        ProcfsInodeData::FdSymlink { fd, .. } | ProcfsInodeData::FdinfoFile { fd, .. } => Some(*fd),
        _ => None,
    };
    if let Some(fd) = fd {
        let Some(file) = task_files(&t).and_then(|f| f.lock().get(crate::task::Fd::from_raw(fd)))
        else {
            return false;
        };
        fd_update_inode(inode, &file);
    }
    let (uid, gid) = task_dump_owner(&t, inode.mode());
    inode.set_uid(uid);
    inode.set_gid(gid);
    true
}

/// The owner of a per-process inode follows the task's identity and
/// dumpability (Linux pid_update_inode, task_dump_owner)
fn pid_update_inode(inode: &Inode) {
    if let Some(t) = inode
        .data::<ProcfsInodeData>()
        .and_then(ProcfsInodeData::pid_ref)
        .and_then(ProcPid::task)
    {
        let (uid, gid) = task_dump_owner(&t, inode.mode());
        inode.set_uid(uid);
        inode.set_gid(gid);
    }
}

/// Look up `name` in the /proc directory `dir`
fn proc_lookup(dir: &Inode, name: &[u8]) -> Result<InodeRef, KernelError> {
    // Every /proc name is text: anything else names nothing
    let name = core::str::from_utf8(name).map_err(|_| KernelError::NotFound)?;

    match dir.data::<ProcfsInodeData>().ok_or(KernelError::Io)? {
        // A static child, and whether this is the root (it has "version")
        ProcfsInodeData::Directory { children } => {
            let (child, root) = match children.lock().as_ref() {
                Some(map) => (map.get(name).cloned(), map.contains_key("version")),
                None => (None, false),
            };
            // subset=pid: the root has only "self" and the processes
            let pidonly = root && opts::with(dir, |o| o.pidonly()).unwrap_or(false);
            // First check static children
            if let Some(child) = child.filter(|_| !pidonly) {
                return Ok(child);
            }
            // The root also has self and the processes
            if root {
                if name == "self" {
                    return create_self_link(dir);
                }
                // A task by its number in the mount's pid namespace
                // (Linux proc_pid_lookup); hidepid=invisible: another
                // user's process is not there
                if let Some(p) = name
                    .parse::<u32>()
                    .ok()
                    .and_then(|nr| crate::task::pid::find_pid(&opts::pid_ns(dir), nr))
                    .map(ProcPid)
                    && let Some(t) = p.task()
                    && opts::with(dir, |o| o.visible(&t)).unwrap_or(true)
                {
                    return create_pid_dir_inode(dir, p);
                }
            }

            Err(KernelError::NotFound)
        }
        ProcfsInodeData::PidDirectory { pid, .. } => lookup_pid_entry(dir, pid, name),
        ProcfsInodeData::PidNsDirectory { pid } => lookup_pid_ns_entry(dir, pid, name),
        ProcfsInodeData::PidFdDirectory { pid } => lookup_pid_fd_entry(dir, pid, name),
        ProcfsInodeData::PidTaskDirectory { pid } => {
            // A thread of the process by its number in the mount's
            // namespace (Linux proc_task_lookup)
            let t = pid.task().ok_or(KernelError::NotFound)?;
            let nr: u32 = name.parse().map_err(|_| KernelError::NotFound)?;
            let ns = opts::pid_ns(dir);
            // The thread's own struct pid: its directory describes
            // that thread, not the leader
            let tp = ProcPid(crate::task::pid::find_pid(&ns, nr).ok_or(KernelError::NotFound)?);
            let thread = tp.task().ok_or(KernelError::NotFound)?;
            let mine = group_threads(&t, &ns)
                .iter()
                .any(|&(x, _, _)| core::ptr::eq(x, Arc::as_ptr(&thread)));
            if !mine {
                return Err(KernelError::NotFound);
            }
            create_dir_inode(
                dir,
                pid_ino(thread.tid(), 0),
                ProcfsInodeData::new_tid_dir(tp),
            )
        }
        ProcfsInodeData::PidFdinfoDirectory { pid } => lookup_pid_fdinfo_entry(dir, pid, name),
        ProcfsInodeData::PidNetDirectory { pid } => proc_net::lookup(dir, pid, name),
        ProcfsInodeData::SysctlDir {
            dir: path,
            net,
            sel,
        } => proc_sysctl::lookup(dir, path, net.as_ref(), sel.as_ref(), name),
        ProcfsInodeData::File { .. }
        | ProcfsInodeData::NamespaceFile { .. }
        | ProcfsInodeData::FdSymlink { .. }
        | ProcfsInodeData::PidLink { .. }
        | ProcfsInodeData::SelfLink { .. }
        | ProcfsInodeData::FixedLink(_)
        | ProcfsInodeData::FdinfoFile { .. }
        | ProcfsInodeData::PidFile { .. }
        | ProcfsInodeData::PidRw { .. }
        | ProcfsInodeData::NetFile { .. }
        | ProcfsInodeData::Sysctl { .. } => Err(KernelError::NotDirectory),
    }
}

/// Procfs superblock operations
pub struct ProcfsSuperOps;

impl SuperOps for ProcfsSuperOps {
    /// Linux proc_reconfigure: hidepid=, gid=, subset=
    fn remount(&self, sb: &SuperBlock, _ro: bool, data: &[u8]) -> Result<(), KernelError> {
        opts::with_sb(sb, |o| o.apply(data)).unwrap_or(Ok(()))
    }

    fn show_options(&self, sb: &SuperBlock, out: &mut Vec<u8>) {
        opts::with_sb(sb, |o| o.show(out));
    }

    fn statfs(&self, _sb: &SuperBlock) -> Result<StatFs, KernelError> {
        Ok({
            StatFs {
                f_type: PROC_SUPER_MAGIC,
                f_bsize: 4096,
                f_namelen: 255,
                ..StatFs::default()
            }
        })
    }
}

/// The process of a /proc/<pid> or /proc/<pid>/task/<tid> directory
fn pid_dir_pid(inode: &Inode) -> Option<TaskRef> {
    match inode.data::<ProcfsInodeData>()? {
        ProcfsInodeData::PidDirectory { pid, .. } => pid.task(),
        _ => None,
    }
}

/// The `struct pid` of a `/proc/<pid>` directory fd (Linux
/// `fs/proc/base.c:tgid_pidfd_to_pid`), for `pidfd_send_signal`.
/// Rejects `/proc/<pid>/task/<tid>` (`tid_dir == true`), matching Linux's
/// `file->f_op != &proc_tgid_base_operations` check.
pub fn tgid_pidfd_to_pid(file: &File) -> Option<Arc<crate::task::pid::Pid>> {
    let inode = file.get_inode()?;
    match inode.data::<ProcfsInodeData>()? {
        ProcfsInodeData::PidDirectory {
            pid,
            tid_dir: false,
            ..
        } => Some(pid.0.clone()),
        _ => None,
    }
}

/// `data` from offset `pos` on into `to`
fn copy_from(data: &[u8], to: &mut IovDest<'_>, pos: u64) -> Result<usize, KernelError> {
    match usize::try_from(pos).ok().and_then(|p| data.get(p..)) {
        Some(rest) if !rest.is_empty() => to.copy_to(rest),
        _ => Ok(0),
    }
}

/// Linux seq_read_iter of a single_open file: a read that continues
/// where the last one ended reads the same generation, so chunked reads
/// never mix two (a record torn between them); any other offset, 0
/// included, generates afresh
fn seq_read(
    file: &File,
    po: &ProcOpen,
    to: &mut IovDest<'_>,
    pos: u64,
) -> Result<usize, KernelError> {
    let mut seq = po.seq.lock();
    let stale = !matches!(&*seq, Some(b) if pos != 0 && b.end == pos);
    if stale {
        *seq = Some(SeqBuf {
            data: proc_content(file)?,
            end: pos,
        });
    }
    let b = seq.as_mut().ok_or(KernelError::Io)?;
    let n = copy_from(&b.data, to, pos)?;
    b.end = pos + n as u64;
    Ok(n)
}

/// Static procfs super ops
pub static PROCFS_SUPER_OPS: ProcfsSuperOps = ProcfsSuperOps;

// --- Content generators for procfs files ---

/// Generate /proc/version content
fn gen_version() -> Vec<u8> {
    use alloc::fmt::Write;
    let mut output = alloc::string::String::new();
    let _ = writeln!(
        output,
        "hk version {} (#1 SMP)",
        crate::ns::uts::UTS_RELEASE
    );
    Vec::from(output.as_bytes())
}

/// /proc/modules: empty while hk has no loadable modules
/// /proc/cmdline: the kernel command line (Linux cmdline_proc_show)
fn gen_cmdline() -> Vec<u8> {
    let mut v = Vec::from(crate::cmdline::saved().as_bytes());
    v.push(b'\n');
    v
}

/// Generate /proc/meminfo content (Linux meminfo_proc_show subset:
/// 16-column labels, values in kB). Free memory is the frame
/// allocator's exact count; Buffers is the block devices' caches,
/// Cached the rest of the page cache (ramfs included, as Linux counts
/// tmpfs), Unevictable ramfs's, MemAvailable free beyond the reserves
/// plus the clean evictable cache. Writeback is 0 (writes are synchronous). Shmem is
/// tmpfs's pages (SysV shm and shared anonymous memory included). Slab
/// is the slab caches' pages.
/// /proc/cpuinfo: an entry per online CPU, in the architecture's format
fn gen_cpuinfo() -> Vec<u8> {
    let cpus: Vec<u32> = crate::smp::active_cpus().iter().collect();
    let mut out = String::new();
    crate::arch::show_cpuinfo(&cpus, &mut out);
    out.into_bytes()
}

fn gen_meminfo() -> Vec<u8> {
    use alloc::fmt::Write;
    let fa = &crate::FRAME_ALLOCATOR;
    let total = fa.stats().total_bytes >> 10;
    let free = (fa.free_frames() as u64 * 4096) >> 10;
    let slab = (crate::mm::alloc::slab::slab_bytes() as u64) >> 10;
    let (swap_total, swap_free) = crate::mm::reclaim::swap::swapfile::swap_totals();
    let swap_cached = crate::mm::reclaim::swap::swap_state::total_cached();
    let mut out = String::new();
    use crate::mm::cache::filemap;
    let file = filemap::nr_file_pages() * 4;
    let buffers = crate::block::bdev::nr_blockdev_pages() * 4;
    let dirty = filemap::nr_dirty() * 4;
    let unevict = filemap::nr_unevictable() * 4;
    let shmem = filemap::nr_shmem() * 4;
    let [inact_anon, act_anon, inact_file, act_file] = crate::mm::reclaim::lru::LRUVEC
        .counts()
        .map(|n| (n as u64) * 4);
    let active = act_anon + act_file;
    let inactive = inact_anon + inact_file;
    // What reclaim could free without I/O (Linux si_mem_available,
    // excluding unevictable, dirty, and swap-backed shmem/tmpfs pages),
    // and the free pages that are not kept in reserve
    let reserve = fa.total_reserve() as u64 * 4;
    let cache = file.saturating_sub(unevict + dirty + shmem);
    let avail = (free + cache).saturating_sub(reserve);
    for (label, kb) in [
        ("MemTotal:", total),
        ("MemFree:", free),
        ("MemAvailable:", avail),
        ("Buffers:", buffers),
        ("Cached:", file.saturating_sub(buffers)),
        ("SwapCached:", swap_cached * 4),
        ("Active:", active),
        ("Inactive:", inactive),
        ("Active(anon):", act_anon),
        ("Inactive(anon):", inact_anon),
        ("Active(file):", act_file),
        ("Inactive(file):", inact_file),
        ("Unevictable:", unevict),
        ("SwapTotal:", swap_total * 4),
        ("SwapFree:", swap_free * 4),
        ("Dirty:", dirty),
        ("Writeback:", 0),
        ("Shmem:", shmem),
        ("Slab:", slab),
    ] {
        let _ = writeln!(out, "{label:<16}{kb:>8} kB");
    }
    out.into_bytes()
}

/// /proc/uptime: seconds since boot, and those all CPUs were idle (Linux
/// uptime_proc_show)
fn gen_uptime() -> Vec<u8> {
    use crate::time::{ClockId, TIMEKEEPER};
    let up = TIMEKEEPER.read(ClockId::Monotonic, TIMEKEEPER.get_read_cycles());
    let idle = crate::task::sched::core::total_idle_ticks();
    let (up_cs, idle_cs) = (up.nsec / 10_000_000, idle % 100);
    alloc::format!("{}.{up_cs:02} {}.{idle_cs:02}\n", up.sec, idle / 100).into_bytes()
}

/// Format `/proc/stat` (Linux fs/proc/stat.c show_stat)
fn gen_stat() -> Vec<u8> {
    use core::fmt::Write;
    use core::sync::atomic::Ordering;
    let ncpus = crate::cpu::nr_cpu_ids();
    let (mut tot_user, mut tot_sys, mut tot_idle, mut tot_ctxt) = (0u64, 0u64, 0u64, 0u64);
    let mut unint: i64 = 0;
    let mut per_cpu = String::new();
    for cpu in 0..ncpus {
        let Some(s) = crate::task::sched::core::cpu_sched(cpu) else {
            continue;
        };
        let u = s.user_ticks.load(Ordering::Relaxed);
        let k = s.sys_ticks.load(Ordering::Relaxed);
        let id = s.idle_ticks.load(Ordering::Relaxed);
        tot_user += u;
        tot_sys += k;
        tot_idle += id;
        tot_ctxt += s.nr_switches.load(Ordering::Relaxed);
        unint += s.nr_uninterruptible.load(Ordering::Relaxed);
        let _ = writeln!(per_cpu, "cpu{cpu} {u} 0 {k} {id} 0 0 0 0 0 0");
    }
    let cycles = crate::time::TIMEKEEPER.get_read_cycles();
    let real = crate::time::TIMEKEEPER.read(crate::time::ClockId::Realtime, cycles);
    let mono = crate::time::TIMEKEEPER.read(crate::time::ClockId::Monotonic, cycles);
    let btime = real.sec.saturating_sub(mono.sec).max(0) as u64;
    let mut out = String::new();
    let _ = writeln!(out, "cpu  {tot_user} 0 {tot_sys} {tot_idle} 0 0 0 0 0 0");
    out.push_str(&per_cpu);
    let _ = writeln!(out, "intr 0");
    let _ = writeln!(out, "ctxt {tot_ctxt}");
    let _ = writeln!(out, "btime {btime}");
    let _ = writeln!(out, "processes {}", crate::task::pid::total_forks());
    let _ = writeln!(
        out,
        "procs_running {}",
        crate::task::sched::nr_running_all()
    );
    let _ = writeln!(out, "procs_blocked {}", unint.max(0));
    let _ = writeln!(out, "softirq 0 0 0 0 0 0 0 0 0 0 0");
    out.into_bytes()
}

/// The sysctl behind a /proc/sys inode
fn sysctl_of(inode: &Inode) -> Option<crate::sysctl::Entry> {
    match inode.data::<ProcfsInodeData>()? {
        ProcfsInodeData::Sysctl { ctl } => Some(ctl.clone()),
        _ => None,
    }
}

/// The permission data of a /proc/sys file or /proc/sys/net directory
/// (Linux sysctl_perm's table mode and root; a directory's entry is
/// S_IFDIR 0555)
fn sysctl_perm(d: &ProcfsInodeData) -> Option<crate::sysctl::Perm> {
    match d {
        ProcfsInodeData::Sysctl { ctl } => Some(ctl.perm()),
        ProcfsInodeData::SysctlDir { net, .. } => Some(crate::sysctl::Perm {
            mode: 0o555,
            net: net.is_some(),
        }),
        _ => None,
    }
}

/// [`sysctl_perm`] of `inode`
fn sysctl_perm_of(inode: &Inode) -> Option<crate::sysctl::Perm> {
    sysctl_perm(inode.data::<ProcfsInodeData>()?)
}

/// Linux proc_sys_permission: a /proc/sys file is never executable,
/// then sysctl_perm (no capability override of the mode)
fn sysctl_permission(
    inode: &Inode,
    p: crate::sysctl::Perm,
    cred: &Cred,
    mask: u32,
) -> Result<(), KernelError> {
    if mask & crate::fs::MAY_EXEC != 0 && inode.mode().is_file() {
        return Err(KernelError::PermissionDenied);
    }
    crate::sysctl::permission(p, cred, mask)
}

/// A /proc/sys/net entry whose namespace's teardown started (Linux
/// PROC_I(inode)->sysctl->unregistering: a flag read, no reference)
fn sysctl_unregistering(d: &ProcfsInodeData) -> bool {
    match d {
        ProcfsInodeData::Sysctl { ctl } => ctl.unregistering(),
        ProcfsInodeData::SysctlDir {
            net: Some(n), sel, ..
        } => n.unregistering() || sel.as_ref().is_some_and(|s| s.gone()),
        _ => false,
    }
}

/// A new procfs inode with `data`
fn mk_inode(
    sb: &Arc<SuperBlock>,
    mode: InodeMode,
    data: ProcfsInodeData,
) -> Result<InodeRef, KernelError> {
    let mut init = Inode::new(
        sb.alloc_ino(),
        mode,
        0,
        0,
        0,
        current_time(),
        Some(sb),
        &PROCFS_INODE_OPS,
    );
    if !mode.is_symlink() {
        init = init.with_fop(&PROCFS_FILE_OPS);
    }
    let inode = Inode::alloc(init)?;
    // A fixed symlink's target in the inode (Linux proc_symlink's
    // de->data as i_link, simple_get_link)
    if let ProcfsInodeData::FixedLink(t) = &data {
        inode.set_link(t.to_vec().into_boxed_slice());
    }
    set_data(&inode, data)?;
    Ok(inode)
}

/// A static directory while procfs is built: its inode, linked
/// nowhere yet, and its entries, which become the inode's data in
/// `finish`, before anything can reach it (Linux allocates each
/// proc_dir_entry before proc_register links it under
/// proc_subdir_lock), so nothing is added under the data's lock
struct DirBuild {
    inode: InodeRef,
    files: BTreeMap<String, InodeRef>,
    dirs: BTreeMap<String, DirBuild>,
}

impl DirBuild {
    /// A new empty directory, its inode numbered now
    fn new(sb: &Arc<SuperBlock>) -> Result<Self, KernelError> {
        let inode = Inode::alloc(
            Inode::new(
                sb.alloc_ino(),
                InodeMode::directory(0o555),
                0,
                0,
                0,
                current_time(),
                Some(sb),
                &PROCFS_INODE_OPS,
            )
            .with_fop(&PROCFS_FILE_OPS),
        )?;
        Ok(Self {
            inode,
            files: BTreeMap::new(),
            dirs: BTreeMap::new(),
        })
    }

    /// A new file `name` with `data`
    fn file(
        &mut self,
        sb: &Arc<SuperBlock>,
        name: &str,
        mode: InodeMode,
        data: ProcfsInodeData,
    ) -> Result<(), KernelError> {
        let i = mk_inode(sb, mode, data)?;
        self.files.insert(String::from(name), i);
        Ok(())
    }

    /// Subdirectory `name`, made if missing
    fn dir(&mut self, sb: &Arc<SuperBlock>, name: &str) -> Result<&mut DirBuild, KernelError> {
        use alloc::collections::btree_map::Entry;
        Ok(match self.dirs.entry(String::from(name)) {
            Entry::Occupied(e) => e.into_mut(),
            Entry::Vacant(e) => e.insert(DirBuild::new(sb)?),
        })
    }

    /// The directory's inode, its entries (subdirectories finished
    /// first) now its data
    fn finish(self) -> Result<InodeRef, KernelError> {
        let mut map = self.files;
        for (name, d) in self.dirs {
            map.insert(name, d.finish()?);
        }
        let data = ProcfsInodeData::Directory {
            children: Spinlock::new(Some(try_arc(map)?)),
        };
        set_data(&self.inode, data)?;
        Ok(self.inode)
    }
}

/// /proc/sysvipc (Linux ipc/util.c ipc_init_proc_interface): shm
fn build_sysvipc(sb: &Arc<SuperBlock>, root: &mut DirBuild) -> Result<(), KernelError> {
    root.dir(sb, "sysvipc")?.file(
        sb,
        "shm",
        InodeMode::regular(0o444),
        ProcfsInodeData::new_file(crate::ipc::shm::proc_sysvipc_shm),
    )
}

/// /proc/sys from the global sysctl tables, and the root set's
/// /proc/sys/net (Linux net_sysctl_init: "net" registered outside any
/// namespace, its entries links into the reader's, `proc_sysctl`)
fn build_sys(sb: &Arc<SuperBlock>, root: &mut DirBuild) -> Result<(), KernelError> {
    let sys = root.dir(sb, "sys")?;
    sys.file(
        sb,
        "net",
        InodeMode::directory(0o555),
        ProcfsInodeData::SysctlDir {
            dir: "net",
            net: None,
            sel: None,
        },
    )?;
    for ctl in crate::sysctl::tables().iter().flat_map(|t| t.iter()) {
        let (dirs, name) = ctl.path.rsplit_once('/').unwrap_or(("", ctl.path));
        let mut d = &mut *sys;
        for part in dirs.split('/').filter(|p| !p.is_empty()) {
            d = d.dir(sb, part)?;
        }
        d.file(
            sb,
            name,
            InodeMode::regular(ctl.mode),
            ProcfsInodeData::Sysctl {
                ctl: crate::sysctl::Entry::Global(ctl),
            },
        )?;
    }
    Ok(())
}

/// A released task's /proc entries leave every procfs dcache (Linux
/// proc_flush_pid, d_invalidate): /proc/<tid>, and the process
/// directory with it when the task was its leader,
/// /proc/<pid>/task/<tid> otherwise, each named as that procfs's pid
/// namespace numbers it, with what is mounted on or below them.
/// TASKLIST not held; sleeps (d_invalidate's NAMESPACE_SEM).
pub fn proc_flush_pid(
    t: &crate::task::Task,
    thread: Option<alloc::sync::Arc<crate::task::pid::Pid>>,
) {
    use crate::task::tasklist::TASKLIST;
    // Its struct pid (pinned by the release that cleared it) and its
    // leader's, whose numbers stay readable after they are given back;
    // taken under TASKLIST, dropped after it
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
    // No s_umount (Linux proc_flush_pid takes none): every reap passes
    // here, and must not wait for a procfs mount's fill or shutdown
    crate::fs::superblock::iterate_supers_type_active(&PROCFS_TYPE, |sb| {
        let ns = opts::sb_pid_ns(sb);
        let (Some(root), Some(tid)) = (sb.get_root(), thread.nr_in(&ns)) else {
            return;
        };
        // Linux d_invalidate: what is mounted there goes too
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

/// procfs's kill_sb (Linux proc_kill_sb): kill_anon_super, then its
/// options (the pid namespace reference) go, a grace period on
fn proc_kill_sb(sb: &SuperBlock, g: crate::fs::superblock::SbUmount<'_>) {
    crate::fs::superblock::kill_anon_super(sb, g);
    sb.kill_fs_info();
}

/// Mount function for procfs
fn procfs_mount(
    fc: &crate::fs::superblock::FsContext<'_>,
) -> Result<crate::fs::superblock::SbLocked, KernelError> {
    let opts = crate::fs::superblock::FsInfo::new(try_arc(opts::ProcOpts::new(fc.data)?)?)?;
    crate::fs::superblock::get_tree_nodev(fc, &PROCFS_SUPER_OPS, |sb| {
        sb.set_fs_info(opts);
        procfs_fill(sb)
    })
}

/// procfs's dentry operations (Linux pid_dentry_operations,
/// tid_fd_dentry_operations, proc_sys_dentry_operations,
/// proc_misc_dentry_ops, proc_net_dentry_ops: one set here, told apart
/// by the inode)
static PROC_DENTRY_OPS: crate::fs::dentry::DentryOps = crate::fs::dentry::DentryOps {
    d_compare: Some(proc_sysctl::compare),
    d_revalidate: Some(proc_revalidate),
    d_delete: Some(proc_d_delete),
    ..crate::fs::dentry::DentryOps::NONE
};

/// procfs's d_delete at a dentry's last put: a negative one never
/// stays (Linux: procfs lookups instantiate none, an ENOENT leaves no
/// dentry), nor a /proc/sys/net entry of a namespace that is going
/// (Linux proc_sys_delete: the header's unregistering flag, read with
/// no reference taken)
fn proc_d_delete(d: &Dentry) -> bool {
    let Some(inode) = d.get_inode() else {
        return true;
    };
    inode
        .data::<ProcfsInodeData>()
        .is_some_and(sysctl_unregistering)
}

/// Linux pid_revalidate / tid_fd_revalidate: an entry of a task that
/// is gone, or of an fd no longer open, is invalid, and so is a
/// negative one (pid_revalidate: no inode, 0); a live one takes the
/// task's current owner (pid_update_inode). An RCU walk is answered
/// from what the inode keeps for it, ECHILD where Linux's is
/// (`revalidate_rcu`).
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

/// The static tree (Linux proc_fill_super)
fn procfs_fill(sb: &Arc<SuperBlock>) -> Result<(), KernelError> {
    sb.set_d_op(&PROC_DENTRY_OPS);
    // The static tree, built before it is reachable, in the order its
    // inodes are numbered (the root is 1)
    let mut root = DirBuild::new(sb)?;
    let file = ProcfsInodeData::new_file;
    let ro = InodeMode::regular(0o444);
    root.file(sb, "version", ro, file(gen_version))?;
    // /proc/mounts -> self/mounts (Linux proc_symlink)
    root.file(
        sb,
        "mounts",
        InodeMode::symlink(),
        ProcfsInodeData::FixedLink(b"self/mounts"),
    )?;
    root.file(sb, "meminfo", ro, file(gen_meminfo))?;
    root.file(sb, "uptime", ro, file(gen_uptime))?;
    root.file(
        sb,
        "vmstat",
        ro,
        file(crate::mm::alloc::vmstat::proc_vmstat),
    )?;
    root.file(
        sb,
        "loadavg",
        ro,
        file(crate::task::sched::loadavg::proc_loadavg),
    )?;
    // Linux ioresources_init: /proc/ioports
    root.file(
        sb,
        "ioports",
        ro,
        ProcfsInodeData::new_opener_file(crate::base::resource::proc_ioports),
    )?;

    // /proc/net -> self/net (Linux proc_net_init: proc_symlink)
    root.file(
        sb,
        "net",
        InodeMode::symlink(),
        ProcfsInodeData::FixedLink(b"self/net"),
    )?;

    root.file(
        sb,
        "slabinfo",
        InodeMode::regular(0o400),
        file(crate::mm::alloc::slab::slabinfo),
    )?;
    root.file(
        sb,
        "partitions",
        ro,
        file(crate::block::genhd::proc_partitions),
    )?;
    root.file(sb, "cmdline", ro, file(gen_cmdline))?;
    root.file(
        sb,
        "filesystems",
        ro,
        file(crate::fs::superblock::proc_filesystems),
    )?;
    root.file(sb, "stat", ro, file(gen_stat))?;
    root.file(sb, "cpuinfo", ro, file(gen_cpuinfo))?;
    root.file(sb, "interrupts", ro, file(crate::irq::proc_interrupts))?;
    root.file(sb, "consoles", ro, file(crate::console::proc_consoles))?;
    root.file(sb, "modules", ro, file(crate::module::proc_modules))?;
    root.file(
        sb,
        "swaps",
        ro,
        file(crate::mm::reclaim::swap::swapfile::proc_swaps),
    )?;

    build_sys(sb, &mut root)?;
    build_sysvipc(sb, &mut root)?;
    let root_inode = root.finish()?;

    // Create root dentry
    let root_dentry = crate::fs::DentryRef::new(Dentry::new_root(root_inode, Arc::downgrade(sb)))?;

    // Set root in superblock
    sb.set_root(root_dentry);

    Ok(())
}

/// Procfs filesystem type
pub static PROCFS_TYPE: FileSystemType = FileSystemType {
    name: "proc",
    fs_flags: crate::fs::superblock::fs_flags::FS_PSEUDO
        | crate::fs::superblock::fs_flags::FS_USERNS_MOUNT_RESTRICTED,
    mount: procfs_mount,
    kill_sb: proc_kill_sb,
    owner: None,
    next: crate::fs::superblock::FsNext::new(None),
    fs_supers: crate::fs::superblock::FsSupers::new(crate::util::list::WeakList::new()),
};
