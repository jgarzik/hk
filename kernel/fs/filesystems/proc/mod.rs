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
//!   `/proc/<pid>/task/<tid>`, eliminating lookup/readdir drift and closed-world
//!   enum sprawl.
//! - **Unified `seq_file` (`crate::fs::seq_file`)**: re-exported here as `seq`
//!   so all buffered `/proc` files share one `SeqBuf`/`SeqOps`/`SeqFile`.
//!
//! ## PID namespaces
//!
//! A procfs mount shows the PID namespace of whoever mounted it (`ProcOpts.pid_ns`,
//! fixed at mount): its process directories are the tasks visible there, named
//! by their numbers there, and the PIDs inside its files are numbered there.
//! Per-PID inode data holds the task's `struct pid` (`ProcPid`), so a reused
//! number never reaches another task, and a reaped task's files read `ESRCH`.

mod array;
mod mounts;
mod opts;
mod pde;
mod pid;
mod proc_net;
mod proc_sysctl;
mod task_mmu;

pub use crate::fs::seq_file as seq;
#[cfg_attr(
    not(test),
    expect(unused_imports, reason = "public procfs registration API")
)]
pub use pde::{
    PdeKind, proc_create_file_in, proc_create_seq_in, proc_create_single_in, proc_remove,
    proc_symlink_in,
};
pub use pde::{
    ProcDirEntry, ProcFileOps, proc_create_file, proc_create_seq, proc_create_single,
    proc_create_single_fn, proc_mkdir, proc_root, proc_symlink,
};
pub use pid::{PidEntry, PidFileOps};
#[cfg_attr(
    not(test),
    expect(unused_imports, reason = "public procfs PidEntry table API")
)]
pub use pid::{
    PidEntryKind, PidLinkOps, TGID_BASE_STUFF, TID_BASE_STUFF, emit_table_entries, lookup_in_table,
};

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write;
use core::sync::atomic::Ordering;

use spin::Once;

use crate::fs::KernelError;
use crate::fs::dentry::Dentry;
use crate::fs::file::{File, RwFlags};
use crate::fs::inode::{Inode, InodeRef, Timespec};
use crate::fs::iov_iter::IovDest;
use crate::fs::seq_file::{SeqBuf, SeqFile, SeqOps};
use crate::fs::superblock::{FileSystemType, PROC_SUPER_MAGIC, StatFs, SuperBlock, SuperOps};
use crate::task::Pid;
use crate::task::tasklist::TaskRef;
use crate::util::kalloc::try_arc;

/// Get current wall-clock timestamp for new procfs inodes.
fn current_time() -> Timespec {
    use crate::time::TIMEKEEPER;
    TIMEKEEPER.current_time()
}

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
        let ns = task_nsproxy(t)?;
        Some(match self {
            Self::Net => NsRef::Net(ns.net_ns.clone()),
            Self::Uts => NsRef::Uts(ns.uts_ns.passive().clone()),
            Self::Ipc => NsRef::Ipc(ns.ipc_ns.passive().clone()),
            Self::Pid => NsRef::Pid(t.get_pid_ns()),
            Self::PidForChildren => {
                if !crate::task::pidns::has_reaper(&ns.pid_ns) {
                    return None;
                }
                NsRef::Pid(ns.pid_ns.passive().clone())
            }
            Self::User => NsRef::User(ns.user_ns.clone()),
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
pub(super) fn proc_setattr(
    inode: &InodeRef,
    attr: &crate::fs::inode::Iattr,
) -> Result<(), KernelError> {
    crate::fs::inode::setattr_prepare(inode, attr)?;
    if attr.size.is_some() && !inode.mode().is_file() {
        return Err(KernelError::InvalidArgument);
    }
    crate::fs::inode::setattr_copy(inode, attr);
    Ok(())
}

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
        D::Pde(pde) => !pde.is_removed(),
        D::SelfLink { .. } => true,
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

// ============================================================================
// Built-in `/proc/*` Generators and Boot Registration
// ============================================================================

/// `/proc/version`
fn show_version(m: &mut SeqBuf) -> Result<(), KernelError> {
    let _ = writeln!(m, "hk version {} (#1 SMP)", crate::ns::uts::UTS_RELEASE);
    Ok(())
}

/// `/proc/cmdline` (Linux `cmdline_proc_show`)
fn show_cmdline(m: &mut SeqBuf) -> Result<(), KernelError> {
    let _ = writeln!(m, "{}", crate::cmdline::saved());
    Ok(())
}

/// `/proc/cpuinfo`
fn show_cpuinfo(m: &mut SeqBuf) -> Result<(), KernelError> {
    let cpus: Vec<u32> = crate::smp::active_cpus().iter().collect();
    let mut out = String::new();
    crate::arch::show_cpuinfo(&cpus, &mut out);
    let _ = m.write_str(&out);
    Ok(())
}

/// `/proc/meminfo` (Linux `meminfo_proc_show` subset: 16-column labels, kB values).
fn show_meminfo(m: &mut SeqBuf) -> Result<(), KernelError> {
    let fa = &crate::FRAME_ALLOCATOR;
    let total = fa.stats().total_bytes >> 10;
    let free = (fa.free_frames() as u64 * 4096) >> 10;
    let slab = (crate::mm::alloc::slab::slab_bytes() as u64) >> 10;
    let (swap_total, swap_free) = crate::mm::reclaim::swap::swapfile::swap_totals();
    let swap_cached = crate::mm::reclaim::swap::swap_state::total_cached();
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
        let _ = writeln!(m, "{label:<16}{kb:>8} kB");
    }
    Ok(())
}

/// `/proc/uptime` (Linux `uptime_proc_show`)
fn show_uptime(m: &mut SeqBuf) -> Result<(), KernelError> {
    use crate::time::{ClockId, TIMEKEEPER};
    let up = TIMEKEEPER.read(ClockId::Monotonic, TIMEKEEPER.get_read_cycles());
    let idle = crate::task::sched::core::total_idle_ticks();
    let (up_cs, idle_cs) = (up.nsec / 10_000_000, idle % 100);
    let _ = writeln!(m, "{}.{up_cs:02} {}.{idle_cs:02}", up.sec, idle / 100);
    Ok(())
}

/// `/proc/stat` backed by [`SeqOps`] (`proc_create_seq`):
/// - record `0`: aggregate `cpu  ...` line
/// - records `1..=ncpus`: per-CPU `cpu<N> ...` lines
/// - record `ncpus + 1`: `intr`, `ctxt`, `btime`, `processes`, `procs_running`,
///   `procs_blocked`, `softirq`
struct StatSeqOps;

impl StatSeqOps {
    fn footer_pos() -> u64 {
        u64::from(crate::cpu::nr_cpu_ids()) + 1
    }
}

impl SeqOps for StatSeqOps {
    fn start(&self, pos: u64) -> Result<Option<u64>, KernelError> {
        Ok((pos <= Self::footer_pos()).then_some(pos))
    }

    fn next(&self, pos: u64) -> Result<Option<u64>, KernelError> {
        let footer = Self::footer_pos();
        if pos >= footer {
            return Ok(None);
        }
        let mut next = pos + 1;
        while next < footer {
            let cpu = (next - 1) as u32;
            if crate::task::sched::core::cpu_sched(cpu).is_some() {
                return Ok(Some(next));
            }
            next += 1;
        }
        Ok(Some(footer))
    }

    fn show(&self, m: &mut SeqBuf, pos: u64) -> Result<(), KernelError> {
        let ncpus = crate::cpu::nr_cpu_ids();
        let footer = u64::from(ncpus) + 1;
        if pos == 0 {
            let (mut tot_user, mut tot_sys, mut tot_idle) = (0u64, 0u64, 0u64);
            for cpu in 0..ncpus {
                if let Some(s) = crate::task::sched::core::cpu_sched(cpu) {
                    tot_user += s.user_ticks.load(Ordering::Relaxed);
                    tot_sys += s.sys_ticks.load(Ordering::Relaxed);
                    tot_idle += s.idle_ticks.load(Ordering::Relaxed);
                }
            }
            let _ = writeln!(m, "cpu  {tot_user} 0 {tot_sys} {tot_idle} 0 0 0 0 0 0");
        } else if pos < footer {
            let cpu = (pos - 1) as u32;
            if let Some(s) = crate::task::sched::core::cpu_sched(cpu) {
                let u = s.user_ticks.load(Ordering::Relaxed);
                let k = s.sys_ticks.load(Ordering::Relaxed);
                let id = s.idle_ticks.load(Ordering::Relaxed);
                let _ = writeln!(m, "cpu{cpu} {u} 0 {k} {id} 0 0 0 0 0 0");
            }
        } else {
            let mut tot_ctxt = 0u64;
            let mut unint = 0i64;
            for cpu in 0..ncpus {
                if let Some(s) = crate::task::sched::core::cpu_sched(cpu) {
                    tot_ctxt += s.nr_switches.load(Ordering::Relaxed);
                    unint += s.nr_uninterruptible.load(Ordering::Relaxed);
                }
            }
            let cycles = crate::time::TIMEKEEPER.get_read_cycles();
            let real = crate::time::TIMEKEEPER.read(crate::time::ClockId::Realtime, cycles);
            let mono = crate::time::TIMEKEEPER.read(crate::time::ClockId::Monotonic, cycles);
            let btime = real.sec.saturating_sub(mono.sec).max(0) as u64;
            let _ = writeln!(m, "intr 0");
            let _ = writeln!(m, "ctxt {tot_ctxt}");
            let _ = writeln!(m, "btime {btime}");
            let _ = writeln!(m, "processes {}", crate::task::pid::total_forks());
            let _ = writeln!(m, "procs_running {}", crate::task::sched::nr_running_all());
            let _ = writeln!(m, "procs_blocked {}", unint.max(0));
            let _ = writeln!(m, "softirq 0 0 0 0 0 0 0 0 0 0 0");
        }
        Ok(())
    }
}

static STAT_SEQ_OPS: StatSeqOps = StatSeqOps;

/// `/proc/ioports` backed by [`ProcFileOps`] (`proc_create_file`): reads the
/// opener's credentials from `file` (Linux `file_ns_capable(m->file, ...)`).
struct IoportsProcOps;

impl ProcFileOps for IoportsProcOps {
    fn open(&self, file: &File) -> Result<(), KernelError> {
        let sf = try_arc(SeqFile::new())?;
        file.private.call_once(|| sf);
        Ok(())
    }

    fn read_iter(
        &self,
        file: &File,
        to: &mut IovDest<'_>,
        at: Option<u64>,
        rw: RwFlags,
    ) -> Result<usize, KernelError> {
        let sf = file.private_arc::<SeqFile>().ok_or(KernelError::Io)?;
        sf.read_iter(file, to, at, rw, || {
            Ok(crate::base::resource::proc_ioports(file))
        })
    }
}

static IOPORTS_PROC_OPS: IoportsProcOps = IoportsProcOps;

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

/// Register `/proc/sysvipc/shm`.
fn register_sysvipc() -> Result<(), KernelError> {
    let dir = proc_mkdir("sysvipc", None)?;
    proc_create_single_fn(Some(&dir), "shm", 0o444, crate::ipc::shm::proc_sysvipc_shm)?;
    Ok(())
}

static PROC_INIT: Once<()> = Once::new();

/// Initialize the global `/proc` PDE tree and register all built-in kernel
/// subsystem entries (idempotent; called at boot from `mnt_init()` and ensured
/// before any procfs mount).
pub fn init() {
    PROC_INIT.call_once(|| {
        let _ = proc_root();

        // Single-shot `SeqBuf` files (`proc_create_single`).
        let singles: &[(&str, u16, pde::SingleShow)] = &[
            ("version", 0o444, show_version),
            ("meminfo", 0o444, show_meminfo),
            ("uptime", 0o444, show_uptime),
            ("cmdline", 0o444, show_cmdline),
            ("cpuinfo", 0o444, show_cpuinfo),
        ];
        for &(name, mode, show) in singles {
            let _ = proc_create_single(name, mode, show);
        }

        // Sequence-operations files (`proc_create_seq`).
        let _ = proc_create_seq("stat", 0o444, &STAT_SEQ_OPS);

        // Custom-ops files (`proc_create_file`).
        let _ = proc_create_file("ioports", 0o444, &IOPORTS_PROC_OPS);

        // Fixed symlinks (`proc_symlink`).
        let _ = proc_symlink("mounts", b"self/mounts");
        let _ = proc_symlink("net", b"self/net");

        // Subsystem `fn() -> Vec<u8>` files registered uniformly.
        let subsystem_files: &[(&str, u16, pde::SingleVecShow)] = &[
            ("vmstat", 0o444, crate::mm::alloc::vmstat::proc_vmstat),
            ("loadavg", 0o444, crate::task::sched::loadavg::proc_loadavg),
            ("slabinfo", 0o400, crate::mm::alloc::slab::slabinfo),
            ("partitions", 0o444, crate::block::genhd::proc_partitions),
            (
                "filesystems",
                0o444,
                crate::fs::superblock::proc_filesystems,
            ),
            ("interrupts", 0o444, crate::irq::proc_interrupts),
            ("consoles", 0o444, crate::console::proc_consoles),
            ("modules", 0o444, crate::module::proc_modules),
            (
                "swaps",
                0o444,
                crate::mm::reclaim::swap::swapfile::proc_swaps,
            ),
        ];
        for &(name, mode, show) in subsystem_files {
            let _ = proc_create_single_fn(None, name, mode, show);
        }

        let _ = register_sys();
        let _ = register_sysvipc();
    });
}

// ============================================================================
// SuperBlock, DentryOps, and Mount
// ============================================================================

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
        Ok(StatFs {
            f_type: PROC_SUPER_MAGIC,
            f_bsize: 4096,
            f_namelen: 255,
            ..StatFs::default()
        })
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
        Some(ProcfsInodeData::Pde(p)) => p.is_removed(),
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs::dentry::{Dentry, DentryRef, LookupBits};
    use crate::fs::file::{DirContext, DirEntry, File, FileOps, RwFlags, flags};
    use crate::fs::inode::{FileType, InodeOps};
    use alloc::sync::Weak;

    fn test_single_show(m: &mut SeqBuf) -> Result<(), KernelError> {
        let _ = writeln!(m, "hello-from-proc-create-single");
        Ok(())
    }

    /// Global `proc_create_single` registration makes the entry visible to both
    /// `lookup` and `readdir` with matching inode numbers, and readable via the
    /// unified `SeqFile`.
    #[test]
    fn proc_create_single_visible_to_lookup_readdir_and_seq_file() {
        const NAME: &str = "_unit_test_single_entry";
        let _ = proc_remove(None, NAME);
        let entry = proc_create_single(NAME, 0o444, test_single_show).unwrap();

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

        // Readable via unified `SeqFile` (chunked reads + EOF).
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

        // Cleanup removes it from both lookup and readdir.
        assert!(proc_remove(None, NAME).is_some());
        assert!(entry.is_removed());
        assert_eq!(
            pde::PDE_DIR_IOPS
                .lookup(&root_inode, NAME.as_bytes(), LookupBits::empty())
                .err(),
            Some(KernelError::NotFound)
        );
    }

    /// End-to-end open + `PDE_FILE_FOPS::read_iter` + `PDE_DIR_FOPS::readdir`
    /// through a VFS `File` backed by `proc_create_single` and `proc_mkdir`.
    #[test]
    // `File::new` calls `current_cred()`, which reads an EL1 per-CPU register on aarch64.
    #[cfg_attr(target_arch = "aarch64", ignore)]
    fn proc_create_single_file_ops_end_to_end() {
        const DIR_NAME: &str = "_unit_test_dir";
        const FILE_NAME: &str = "greeting";
        let _ = proc_remove(None, DIR_NAME);

        let dir = proc_mkdir(DIR_NAME, None).unwrap();
        let file_pde =
            proc_create_single_in(Some(&dir), FILE_NAME, 0o444, test_single_show).unwrap();

        let dir_inode = pde::instantiate_pde(None, &dir).unwrap();
        let dir_dentry = DentryRef::new(Dentry::new_root(dir_inode.clone(), Weak::new())).unwrap();
        let dir_file = File::new(
            dir_dentry.clone(),
            None,
            flags::O_RDONLY,
            &pde::PDE_DIR_FOPS,
        );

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
        let file = File::new(file_dentry, None, flags::O_RDONLY, &pde::PDE_FILE_FOPS);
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

        let _ = proc_remove(None, DIR_NAME);
    }
}
