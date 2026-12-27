//! Per-PID `/proc/<pid>/*` and `/proc/<pid>/task/<tid>/*` static tables,
//! operations, and directory handlers (Linux `fs/proc/base.c`).
//!
//! Both `lookup` and `readdir` of `/proc/<pid>` and `/proc/<pid>/task/<tid>`
//! are driven from the same static [`PidEntry`] tables ([`TGID_BASE_STUFF`] and
//! [`TID_BASE_STUFF`]), guaranteeing lookup/readdir parity and identical inode
//! numbers (`pid_ino(tid, entry.ino_slot)`).

use crate::util::kstrtox::{kstrtoint, kstrtouint};
use crate::util::string::{strim, strnlen, until_nul};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use crate::fs::KernelError;
use crate::fs::dentry::LookupBits;
use crate::fs::file::{DirContext, DirEntry, File, FileOps, RwFlags};
use crate::fs::inode::{
    FileType, Found, Iattr, Inode, InodeMode, InodeOps, InodeRef, Link, current_time,
};
use crate::fs::iov_iter::{IovDest, IovSource};
use crate::fs::seq_file::{SeqBuf, SeqFile, copy_slice_at};
use crate::io::poll::{DEFAULT_POLLMASK, POLLERR, POLLIN, POLLPRI, POLLRDNORM, PollTable};
use crate::ns::PidNamespace;
use crate::task::Cred;
use crate::task::Pid;
use crate::task::tasklist::TaskRef;
use crate::util::kalloc::try_arc;

use super::pde::emit_dots;
use super::{
    FD_INO, FDINFO_INO, NamespaceType, ProcPid, ProcfsInodeData, alive, array, mounts, opts,
    pid_ino, proc_net, proc_setattr, set_data, task_files, task_mm, task_mmu, task_nsproxy,
};

// PidEntry Table Model (Linux `fs/proc/base.c`: `struct pid_entry`)

/// Operations for a regular file in `/proc/<pid>/` or `/proc/<pid>/task/<tid>/`.
pub trait PidFileOps: Send + Sync {
    /// Open hook (e.g. attach [`SeqFile`], pin `mm`, or capture `MntView`).
    fn open(&self, file: &File, pid: &ProcPid) -> Result<(), KernelError>;

    /// Read at `at` (or file position) into `to`.
    fn read_iter(
        &self,
        file: &File,
        pid: &ProcPid,
        to: &mut IovDest<'_>,
        at: Option<u64>,
        rw: RwFlags,
    ) -> Result<usize, KernelError>;

    /// Write from `from` at `at` (or file position); read-only files return `EIO`.
    fn write_iter(
        &self,
        _file: &File,
        _pid: &ProcPid,
        from: &mut IovSource<'_>,
        _at: Option<u64>,
        rw: RwFlags,
    ) -> Result<usize, KernelError> {
        if rw.nowait() {
            return Err(KernelError::OperationNotSupported);
        }
        if from.is_empty() {
            return Ok(0);
        }
        Err(KernelError::Io)
    }

    /// Poll readiness (overridden by `mounts`/`mountinfo`).
    fn poll<'f>(&'f self, _file: &'f File, _pt: Option<&mut PollTable<'f>>) -> u16 {
        DEFAULT_POLLMASK
    }

    /// Extra `FMode` bits (`FMode::CAN_POLL` for `mounts`/`mountinfo`).
    fn f_mode(&self) -> crate::fs::FMode {
        crate::fs::FMode::empty()
    }
}

/// Operations for a magic symlink in `/proc/<pid>/` or `/proc/<pid>/task/<tid>/`
/// (`exe`, `cwd`, `root`).
pub trait PidLinkOps: Send + Sync {
    /// Target path for the task (enforces ptrace-read access).
    fn target(&self, task: &TaskRef) -> Result<crate::fs::Path, KernelError>;
}

/// Kind of a static entry in [`TGID_BASE_STUFF`] or [`TID_BASE_STUFF`].
pub enum PidEntryKind {
    /// Regular file (`/proc/<pid>/status`, `maps`, `comm`, ...).
    File { ops: &'static dyn PidFileOps },
    /// Magic symlink (`/proc/<pid>/exe`, `cwd`, `root`).
    Link { ops: &'static dyn PidLinkOps },
    /// Subdirectory (`/proc/<pid>/ns`, `fd`, `fdinfo`, `task`, `net`).
    Dir {
        ops: &'static dyn InodeOps,
        fops: &'static dyn FileOps,
    },
}

/// One static entry in `/proc/<pid>/` or `/proc/<pid>/task/<tid>/`
/// (modeled on Linux `fs/proc/base.c`'s `struct pid_entry`).
pub struct PidEntry {
    pub name: &'static [u8],
    pub mode: u16,
    pub ino_slot: u32,
    pub kind: PidEntryKind,
}

impl PidEntry {
    pub const fn file_type(&self) -> FileType {
        match self.kind {
            PidEntryKind::File { .. } => FileType::Regular,
            PidEntryKind::Link { .. } => FileType::Symlink,
            PidEntryKind::Dir { .. } => FileType::Directory,
        }
    }

    pub fn inode_mode(&self) -> InodeMode {
        match self.kind {
            PidEntryKind::File { .. } => InodeMode::regular(self.mode),
            PidEntryKind::Link { .. } => InodeMode::symlink(),
            PidEntryKind::Dir { .. } => InodeMode::directory(self.mode),
        }
    }
}

// Concrete PidFileOps and PidLinkOps Implementations

/// World-readable generated per-process file (`fn(&TaskRef, &mut SeqBuf) -> Result<(), KernelError>`).
struct PidPubOps(fn(&TaskRef, &mut SeqBuf) -> Result<(), KernelError>);

impl PidFileOps for PidPubOps {
    fn open(&self, file: &File, _pid: &ProcPid) -> Result<(), KernelError> {
        let sf = try_arc(SeqFile::new())?;
        file.private.call_once(|| sf);
        Ok(())
    }

    fn read_iter(
        &self,
        file: &File,
        pid: &ProcPid,
        to: &mut IovDest<'_>,
        at: Option<u64>,
        rw: RwFlags,
    ) -> Result<usize, KernelError> {
        let sf = file.private_arc::<SeqFile>().ok_or(KernelError::Io)?;
        sf.read_iter(file, to, at, rw, || {
            let t = pid.task().ok_or(KernelError::NoProcess)?;
            crate::fs::seq_file::try_generate(|m| (self.0)(&t, m))
        })
    }
}

/// Generated per-process file whose PIDs are formatted in the mount's PID namespace.
struct PidNsOps(fn(&TaskRef, &PidNamespace, &mut SeqBuf) -> Result<(), KernelError>);

impl PidFileOps for PidNsOps {
    fn open(&self, file: &File, _pid: &ProcPid) -> Result<(), KernelError> {
        let sf = try_arc(SeqFile::new())?;
        file.private.call_once(|| sf);
        Ok(())
    }

    fn read_iter(
        &self,
        file: &File,
        pid: &ProcPid,
        to: &mut IovDest<'_>,
        at: Option<u64>,
        rw: RwFlags,
    ) -> Result<usize, KernelError> {
        let sf = file.private_arc::<SeqFile>().ok_or(KernelError::Io)?;
        sf.read_iter(file, to, at, rw, || {
            let t = pid.task().ok_or(KernelError::NoProcess)?;
            let ns = file
                .get_inode()
                .map_or_else(|| crate::ns::INIT_PID_NS.clone(), |i| opts::pid_ns(&i));
            crate::fs::seq_file::try_generate(|m| (self.0)(&t, &ns, m))
        })
    }
}

/// `/proc/<pid>/cmdline` (Linux proc_pid_cmdline_ops): no seq_file,
/// each read copies its window of the task's argument area
struct CmdlineOps;

impl PidFileOps for CmdlineOps {
    fn open(&self, _file: &File, _pid: &ProcPid) -> Result<(), KernelError> {
        Ok(())
    }

    fn read_iter(
        &self,
        file: &File,
        pid: &ProcPid,
        to: &mut IovDest<'_>,
        at: Option<u64>,
        rw: RwFlags,
    ) -> Result<usize, KernelError> {
        if rw.nowait() {
            return Err(KernelError::OperationNotSupported);
        }
        file.with_pos(at, |pos| {
            let t = pid.task().ok_or(KernelError::NoProcess)?;
            let n = array::read_cmdline(&t, to, *pos)?;
            *pos += n as u64;
            Ok(n)
        })
    }
}

/// `/proc/<pid>/environ` (Linux proc_environ_operations): `mm_access`
/// at open pins the `Mm` (so a later setuid exec's is not shown); each
/// read copies its window of that address space's environment, nothing
/// once it has no users
struct EnvironOps;

/// What an open `environ` pinned (Linux file->private_data)
struct EnvironOpen(Option<Arc<crate::mm::Mm>>);

impl PidFileOps for EnvironOps {
    fn open(&self, file: &File, pid: &ProcPid) -> Result<(), KernelError> {
        let mm = match pid.task() {
            Some(t) => mm_access(&t)?,
            None => None,
        };
        let open = try_arc(EnvironOpen(mm))?;
        file.private.call_once(|| open);
        Ok(())
    }

    fn read_iter(
        &self,
        file: &File,
        _pid: &ProcPid,
        to: &mut IovDest<'_>,
        at: Option<u64>,
        rw: RwFlags,
    ) -> Result<usize, KernelError> {
        if rw.nowait() {
            return Err(KernelError::OperationNotSupported);
        }
        let open = file.private_arc::<EnvironOpen>().ok_or(KernelError::Io)?;
        let Some(mm) = open.0.as_ref().and_then(crate::mm::mmget_not_zero) else {
            return Ok(0);
        };
        // The position moves by what was copied, also when the read
        // then fails
        let mut pos = at.unwrap_or_else(|| file.get_pos());
        let r = array::read_environ(&mm, to, &mut pos);
        if at.is_none() {
            file.set_pos(pos);
        }
        r
    }
}

/// Per-open state for address-space files (`maps`, `smaps`, `smaps_rollup`).
struct MmOpen {
    mm: Option<Arc<crate::mm::Mm>>,
    seq: SeqFile,
}

/// Address-space per-process file: checks `mm_access` at open and pins the `Mm`
/// so a subsequent setuid exec cannot leak a newer address space.
struct PidMmOps {
    show: fn(&crate::mm::Mm) -> Result<Vec<u8>, KernelError>,
    /// Return `ESRCH` when the target task has no `mm` (Linux `smaps_rollup_open`
    /// and `show_smaps_rollup` return `-ESRCH`, whereas `maps`/`smaps` read empty).
    no_mm_esrch: bool,
}

impl PidFileOps for PidMmOps {
    fn open(&self, file: &File, pid: &ProcPid) -> Result<(), KernelError> {
        let mm = match pid.task() {
            Some(t) => mm_access(&t)?,
            None => None,
        };
        if self.no_mm_esrch && mm.is_none() {
            return Err(KernelError::NoProcess);
        }
        let open = try_arc(MmOpen {
            mm,
            seq: SeqFile::new(),
        })?;
        file.private.call_once(|| open);
        Ok(())
    }

    fn read_iter(
        &self,
        file: &File,
        pid: &ProcPid,
        to: &mut IovDest<'_>,
        at: Option<u64>,
        rw: RwFlags,
    ) -> Result<usize, KernelError> {
        let open = file.private_arc::<MmOpen>().ok_or(KernelError::Io)?;
        open.seq.read_iter(file, to, at, rw, || {
            let t = pid.task().ok_or(KernelError::NoProcess)?;
            // Pin only `mm_count` at open; read uses the mm while it still has
            // users, else reads empty (or `ESRCH` for `smaps_rollup`); once
            // reaped it is `ESRCH` (Linux `m_start` / `show_smaps_rollup`).
            if !alive(&t) {
                return Err(KernelError::NoProcess);
            }
            let Some(m) = open.mm.as_ref().and_then(crate::mm::mmget_not_zero) else {
                return if self.no_mm_esrch {
                    Err(KernelError::NoProcess)
                } else {
                    Ok(Vec::new())
                };
            };
            (self.show)(&m)
        })
    }
}

/// Per-open state for `/proc/<pid>/{mounts,mountinfo}` (Linux `proc_mounts`).
struct MntOpen {
    view: mounts::MntView,
    seen: AtomicU64,
    seq: SeqFile,
}

/// Mount-table per-process file (`mounts`, `mountinfo`): pins its `MntView` at
/// open (readable even after the task is reaped) and supports `mounts_poll`.
struct PidMntOps(fn(&mounts::MntView) -> Vec<u8>);

impl PidFileOps for PidMntOps {
    fn f_mode(&self) -> crate::fs::FMode {
        crate::fs::FMode::CAN_POLL
    }

    fn open(&self, file: &File, pid: &ProcPid) -> Result<(), KernelError> {
        let t = pid.task().ok_or(KernelError::InvalidArgument)?;
        let view = mounts::task_view(&t)?;
        let seen = AtomicU64::new(view.ns.events.event());
        let open = try_arc(MntOpen {
            view,
            seen,
            seq: SeqFile::new(),
        })?;
        file.private.call_once(|| open);
        Ok(())
    }

    fn read_iter(
        &self,
        file: &File,
        pid: &ProcPid,
        to: &mut IovDest<'_>,
        at: Option<u64>,
        rw: RwFlags,
    ) -> Result<usize, KernelError> {
        let open = file.private_arc::<MntOpen>().ok_or(KernelError::Io)?;
        let _ = pid;
        open.seq
            .read_iter(file, to, at, rw, || Ok((self.0)(&open.view)))
    }

    fn poll<'f>(&'f self, file: &'f File, pt: Option<&mut PollTable<'f>>) -> u16 {
        let Some(open) = file.private_ref::<MntOpen>() else {
            return POLLIN | POLLRDNORM;
        };
        let ev = &open.view.ns.events;
        if let Some(pt) = pt {
            pt.poll_wait(&ev.poll);
        }
        let event = ev.event();
        let mut res = POLLIN | POLLRDNORM;
        if open.seen.swap(event, Ordering::AcqRel) != event {
            res |= POLLERR | POLLPRI;
        }
        res
    }
}

/// Writable per-process file (`fail-nth`, `loginuid`, `oom_score_adj`, `comm`,
/// `uid_map`, `gid_map`, `setgroups`). Reads are unbuffered; writes do not
/// advance `*ppos`, matching Linux `fs/proc/base.c`.
struct PidRwOps {
    read: fn(&TaskRef) -> Vec<u8>,
    write: fn(&TaskRef, &mut IovSource<'_>, u64) -> Result<usize, KernelError>,
}

impl PidFileOps for PidRwOps {
    fn open(&self, _file: &File, _pid: &ProcPid) -> Result<(), KernelError> {
        Ok(())
    }

    fn read_iter(
        &self,
        file: &File,
        pid: &ProcPid,
        to: &mut IovDest<'_>,
        at: Option<u64>,
        rw: RwFlags,
    ) -> Result<usize, KernelError> {
        if rw.nowait() {
            return Err(KernelError::OperationNotSupported);
        }
        file.with_pos(at, |pos| {
            let t = pid.task().ok_or(KernelError::NoProcess)?;
            let data = (self.read)(&t);
            let n = copy_slice_at(&data, to, *pos)?;
            *pos += n as u64;
            Ok(n)
        })
    }

    fn write_iter(
        &self,
        file: &File,
        pid: &ProcPid,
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
        let t = pid.task().ok_or(KernelError::NoProcess)?;
        let pos = at.unwrap_or_else(|| file.get_pos());
        (self.write)(&t, from, pos)
    }
}

struct ExeLinkOps;
impl PidLinkOps for ExeLinkOps {
    fn target(&self, t: &TaskRef) -> Result<crate::fs::Path, KernelError> {
        if !crate::task::ptrace::may_access_task(t, true) {
            return Err(KernelError::PermissionDenied);
        }
        let mm = mm_access(t)?.ok_or(KernelError::NotFound)?;
        let exe = mm.mmap_read_killable()?.exe();
        exe.ok_or(KernelError::NotFound)
    }
}

struct CwdLinkOps;
impl PidLinkOps for CwdLinkOps {
    fn target(&self, t: &TaskRef) -> Result<crate::fs::Path, KernelError> {
        if !crate::task::ptrace::may_access_task(t, true) {
            return Err(KernelError::PermissionDenied);
        }
        let fs = crate::fs::get_task_fs(t).ok_or(KernelError::NotFound)?;
        Ok(fs.get_pwd())
    }
}

struct RootLinkOps;
impl PidLinkOps for RootLinkOps {
    fn target(&self, t: &TaskRef) -> Result<crate::fs::Path, KernelError> {
        if !crate::task::ptrace::may_access_task(t, true) {
            return Err(KernelError::PermissionDenied);
        }
        let fs = crate::fs::get_task_fs(t).ok_or(KernelError::NotFound)?;
        Ok(fs.get_root())
    }
}

// Static PidFileOps / PidLinkOps instances referenced by TGID/TID_BASE_STUFF.
static CGROUP_OPS: PidPubOps = PidPubOps(gen_cgroup_content);
static MAPS_OPS: PidMmOps = PidMmOps {
    show: task_mmu::gen_maps,
    no_mm_esrch: false,
};
static SMAPS_OPS: PidMmOps = PidMmOps {
    show: task_mmu::gen_smaps,
    no_mm_esrch: false,
};
static SMAPS_ROLLUP_OPS: PidMmOps = PidMmOps {
    show: task_mmu::gen_smaps_rollup,
    no_mm_esrch: true,
};
static STATUS_OPS: PidNsOps = PidNsOps(array::gen_status);
static STAT_OPS: PidNsOps = PidNsOps(array::gen_stat);
static CMDLINE_OPS: CmdlineOps = CmdlineOps;
static ENVIRON_OPS: EnvironOps = EnvironOps;
static MOUNTS_OPS: PidMntOps = PidMntOps(mounts::show_mounts);
static MOUNTINFO_OPS: PidMntOps = PidMntOps(mounts::show_mountinfo);
static OOM_SCORE_OPS: PidPubOps = PidPubOps(gen_oom_score);

static FAIL_NTH_OPS: PidRwOps = PidRwOps {
    read: read_fail_nth,
    write: write_fail_nth,
};
static LOGINUID_OPS: PidRwOps = PidRwOps {
    read: read_loginuid,
    write: write_loginuid,
};
static OOM_SCORE_ADJ_OPS: PidRwOps = PidRwOps {
    read: read_oom_score_adj,
    write: write_oom_score_adj,
};
static COMM_OPS: PidRwOps = PidRwOps {
    read: read_comm,
    write: write_comm,
};
static UID_MAP_OPS: PidRwOps = PidRwOps {
    read: read_uid_map,
    write: write_uid_map,
};
static GID_MAP_OPS: PidRwOps = PidRwOps {
    read: read_gid_map,
    write: write_gid_map,
};
static SETGROUPS_OPS: PidRwOps = PidRwOps {
    read: read_setgroups,
    write: write_setgroups,
};

static EXE_LINK_OPS: ExeLinkOps = ExeLinkOps;
static CWD_LINK_OPS: CwdLinkOps = CwdLinkOps;
static ROOT_LINK_OPS: RootLinkOps = RootLinkOps;

// Static `TGID_BASE_STUFF` and `TID_BASE_STUFF` Tables

/// Helper macro defining the entries shared by both `/proc/<pid>` and
/// `/proc/<pid>/task/<tid>`, with optional TGID-only entries spliced in.
macro_rules! pid_base_table {
    ($($extra:expr,)*) => {
        &[
            PidEntry {
                name: b"ns",
                mode: 0o555,
                ino_slot: 1,
                kind: PidEntryKind::Dir {
                    ops: &PID_NS_DIR_IOPS,
                    fops: &PID_NS_DIR_FOPS,
                },
            },
            PidEntry {
                name: b"fd",
                mode: 0o500,
                ino_slot: 100,
                kind: PidEntryKind::Dir {
                    ops: &PID_FD_DIR_IOPS,
                    fops: &PID_FD_DIR_FOPS,
                },
            },
            $($extra,)*
            PidEntry {
                name: b"net",
                mode: 0o555,
                ino_slot: proc_net::NET_DIR_INO,
                kind: PidEntryKind::Dir {
                    ops: &proc_net::NET_DIR_IOPS,
                    fops: &proc_net::NET_DIR_FOPS,
                },
            },
            PidEntry {
                name: b"fdinfo",
                mode: 0o500,
                ino_slot: 101,
                kind: PidEntryKind::Dir {
                    ops: &PID_FDINFO_DIR_IOPS,
                    fops: &PID_FDINFO_DIR_FOPS,
                },
            },
            PidEntry {
                name: b"fail-nth",
                mode: 0o644,
                ino_slot: 113,
                kind: PidEntryKind::File { ops: &FAIL_NTH_OPS },
            },
            PidEntry {
                name: b"loginuid",
                mode: 0o644,
                ino_slot: 114,
                kind: PidEntryKind::File { ops: &LOGINUID_OPS },
            },
            PidEntry {
                name: b"oom_score_adj",
                mode: 0o644,
                ino_slot: 115,
                kind: PidEntryKind::File {
                    ops: &OOM_SCORE_ADJ_OPS,
                },
            },
            PidEntry {
                name: b"comm",
                mode: 0o644,
                ino_slot: 116,
                kind: PidEntryKind::File { ops: &COMM_OPS },
            },
            PidEntry {
                name: b"uid_map",
                mode: 0o644,
                ino_slot: 117,
                kind: PidEntryKind::File { ops: &UID_MAP_OPS },
            },
            PidEntry {
                name: b"gid_map",
                mode: 0o644,
                ino_slot: 118,
                kind: PidEntryKind::File { ops: &GID_MAP_OPS },
            },
            PidEntry {
                name: b"setgroups",
                mode: 0o644,
                ino_slot: 119,
                kind: PidEntryKind::File {
                    ops: &SETGROUPS_OPS,
                },
            },
            PidEntry {
                name: b"exe",
                mode: 0o777,
                ino_slot: 104,
                kind: PidEntryKind::Link { ops: &EXE_LINK_OPS },
            },
            PidEntry {
                name: b"cwd",
                mode: 0o777,
                ino_slot: 111,
                kind: PidEntryKind::Link { ops: &CWD_LINK_OPS },
            },
            PidEntry {
                name: b"root",
                mode: 0o777,
                ino_slot: 112,
                kind: PidEntryKind::Link {
                    ops: &ROOT_LINK_OPS,
                },
            },
            PidEntry {
                name: b"cgroup",
                mode: 0o444,
                ino_slot: 102,
                kind: PidEntryKind::File { ops: &CGROUP_OPS },
            },
            PidEntry {
                name: b"maps",
                mode: 0o444,
                ino_slot: 103,
                kind: PidEntryKind::File { ops: &MAPS_OPS },
            },
            PidEntry {
                name: b"smaps",
                mode: 0o444,
                ino_slot: 122,
                kind: PidEntryKind::File { ops: &SMAPS_OPS },
            },
            PidEntry {
                name: b"smaps_rollup",
                mode: 0o444,
                ino_slot: 123,
                kind: PidEntryKind::File {
                    ops: &SMAPS_ROLLUP_OPS,
                },
            },
            PidEntry {
                name: b"status",
                mode: 0o444,
                ino_slot: 105,
                kind: PidEntryKind::File { ops: &STATUS_OPS },
            },
            PidEntry {
                name: b"stat",
                mode: 0o444,
                ino_slot: 106,
                kind: PidEntryKind::File { ops: &STAT_OPS },
            },
            PidEntry {
                name: b"cmdline",
                mode: 0o444,
                ino_slot: 107,
                kind: PidEntryKind::File { ops: &CMDLINE_OPS },
            },
            PidEntry {
                name: b"environ",
                mode: 0o400,
                ino_slot: 108,
                kind: PidEntryKind::File { ops: &ENVIRON_OPS },
            },
            PidEntry {
                name: b"mounts",
                mode: 0o444,
                ino_slot: 109,
                kind: PidEntryKind::File { ops: &MOUNTS_OPS },
            },
            PidEntry {
                name: b"mountinfo",
                mode: 0o444,
                ino_slot: 110,
                kind: PidEntryKind::File {
                    ops: &MOUNTINFO_OPS,
                },
            },
            PidEntry {
                name: b"oom_score",
                mode: 0o444,
                ino_slot: 121,
                kind: PidEntryKind::File {
                    ops: &OOM_SCORE_OPS,
                },
            },
        ]
    };
}

/// Static entry table for `/proc/<pid>/` (Linux `tgid_base_stuff[]`).
pub static TGID_BASE_STUFF: &[PidEntry] = pid_base_table!(PidEntry {
    name: b"task",
    mode: 0o555,
    ino_slot: 120,
    kind: PidEntryKind::Dir {
        ops: &PID_TASK_DIR_IOPS,
        fops: &PID_TASK_DIR_FOPS,
    },
},);

/// Static entry table for `/proc/<pid>/task/<tid>/` (Linux `tid_base_stuff[]`).
pub static TID_BASE_STUFF: &[PidEntry] = pid_base_table!();

/// Look up `name` in a static `PidEntry` table.
pub fn lookup_in_table(table: &'static [PidEntry], name: &[u8]) -> Option<&'static PidEntry> {
    table.iter().find(|e| e.name == name)
}

/// Emit all entries of `table` into `ctx` for task `tid`.
pub fn emit_table_entries(table: &'static [PidEntry], tid: Pid, ctx: &mut DirContext<'_>) -> bool {
    for entry in table {
        if !ctx.emit(DirEntry {
            ino: pid_ino(tid, u64::from(entry.ino_slot)),
            file_type: entry.file_type(),
            name: Vec::from(entry.name),
        }) {
            return false;
        }
    }
    true
}

// `/proc/<pid>` and `/proc/<pid>/task/<tid>` Directory Ops

/// Create a `/proc/<pid>` directory inode backed by [`TGID_BASE_STUFF`].
pub(super) fn create_pid_dir_inode(
    parent: &Inode,
    pid: ProcPid,
    t: &TaskRef,
) -> Result<InodeRef, KernelError> {
    create_base_dir_inode(parent, pid, t, TGID_BASE_STUFF, false)
}

/// Create a `/proc/<pid>/task/<tid>` directory inode backed by [`TID_BASE_STUFF`].
fn create_tid_dir_inode(
    parent: &Inode,
    pid: ProcPid,
    t: &TaskRef,
) -> Result<InodeRef, KernelError> {
    create_base_dir_inode(parent, pid, t, TID_BASE_STUFF, true)
}

fn create_base_dir_inode(
    parent: &Inode,
    pid: ProcPid,
    t: &TaskRef,
    table: &'static [PidEntry],
    tid_dir: bool,
) -> Result<InodeRef, KernelError> {
    let mode = InodeMode::directory(0o555);
    let (uid, gid) = task_dump_owner(t, mode);
    let inode = Inode::alloc(
        Inode::new(
            pid_ino(pid.ino(), 0),
            mode,
            uid,
            gid,
            0,
            current_time(),
            parent.superblock(),
            &PID_BASE_IOPS,
        )
        .with_fop(&PID_BASE_FOPS),
    )?;
    set_data(
        &inode,
        ProcfsInodeData::PidDir {
            pid,
            table,
            tid_dir,
            opts: None,
        },
    )?;
    Ok(inode)
}

/// Instantiate an inode for `entry` under `/proc/<pid>` or `/proc/<pid>/task/<tid>`.
fn instantiate_pid_entry(
    dir: &Inode,
    p: &ProcPid,
    t: &TaskRef,
    entry: &'static PidEntry,
) -> Result<InodeRef, KernelError> {
    let sb = dir.superblock().ok_or(KernelError::Io)?;
    let mode = entry.inode_mode();
    let ino = pid_ino(t.tid(), u64::from(entry.ino_slot));
    let (uid, gid) = task_dump_owner(t, mode);
    let init = match entry.kind {
        PidEntryKind::File { .. } => Inode::new(
            ino,
            mode,
            uid,
            gid,
            0,
            current_time(),
            Some(sb),
            &PID_FILE_IOPS,
        )
        .with_fop(&PID_FILE_FOPS),
        PidEntryKind::Link { .. } => Inode::new(
            ino,
            mode,
            uid,
            gid,
            0,
            current_time(),
            Some(sb),
            &PID_LINK_IOPS,
        ),
        PidEntryKind::Dir { ops, fops } => {
            Inode::new(ino, mode, uid, gid, 0, current_time(), Some(sb), ops).with_fop(fops)
        }
    };
    let inode = Inode::alloc(init)?;
    set_data(
        &inode,
        ProcfsInodeData::PidItem {
            pid: p.clone(),
            entry,
        },
    )?;
    Ok(inode)
}

/// Inode operations for `/proc/<pid>` and `/proc/<pid>/task/<tid>`.
struct PidBaseIops;

impl InodeOps for PidBaseIops {
    fn lookup(&self, dir: &Inode, name: &[u8], _flags: LookupBits) -> Result<Found, KernelError> {
        let Some(ProcfsInodeData::PidDir { pid, table, .. }) = dir.data::<ProcfsInodeData>() else {
            return Err(KernelError::Io);
        };
        let t = pid.task().ok_or(KernelError::NotFound)?;
        let entry = lookup_in_table(table, name).ok_or(KernelError::NotFound)?;
        Ok(Found::positive(instantiate_pid_entry(dir, pid, &t, entry)?))
    }

    /// Linux `proc_pid_getattr`: a process hidden by `hidepid=invisible` is
    /// `ENOENT` to `stat` too, consistent with `readdir`.
    fn getattr_ok(&self, inode: &Inode) -> Result<(), KernelError> {
        let Some(ProcfsInodeData::PidDir { pid, .. }) = inode.data::<ProcfsInodeData>() else {
            return Ok(());
        };
        match pid.task() {
            Some(t) if !opts::with(inode, |o| o.visible(&t)).unwrap_or(true) => {
                Err(KernelError::NotFound)
            }
            _ => Ok(()),
        }
    }

    /// Linux `proc_pid_permission`: `ESRCH` if gone, then `hidepid=`, then DAC.
    /// Supports RCU (`MAY_NOT_BLOCK`) using cached `opts`.
    fn permission(&self, inode: &Inode, cred: &Cred, mask: u32) -> Result<(), KernelError> {
        let Some(ProcfsInodeData::PidDir { pid, opts, .. }) = inode.data::<ProcfsInodeData>()
        else {
            return Err(KernelError::Io);
        };
        if mask & crate::fs::dac::MAY_NOT_BLOCK != 0 {
            let g = crate::sync::rcu::read_lock();
            let t = pid.0.task(&g).ok_or(KernelError::NoProcess)?;
            let o = opts.as_deref().ok_or(KernelError::NoChild)?;
            o.pid_permission(t)?;
            drop(g);
            return crate::fs::dac::generic_permission(cred, inode, mask);
        }
        let t = pid.task().ok_or(KernelError::NoProcess)?;
        opts::with(inode, |o| o.pid_permission(&t)).unwrap_or(Ok(()))?;
        crate::fs::dac::generic_permission(cred, inode, mask)
    }

    fn setattr(&self, inode: &InodeRef, attr: &Iattr) -> Result<(), KernelError> {
        proc_setattr(inode, attr)
    }
}

static PID_BASE_IOPS: PidBaseIops = PidBaseIops;

/// File operations for `/proc/<pid>` and `/proc/<pid>/task/<tid>`.
struct PidBaseFops;

impl FileOps for PidBaseFops {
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
        let Some(ProcfsInodeData::PidDir { pid, table, .. }) = inode.data::<ProcfsInodeData>()
        else {
            return Err(KernelError::NotDirectory);
        };
        // Reaped task's directory lists nothing, not even `.` (Linux `proc_pident_readdir`: `ENOENT`).
        let t = pid.task().ok_or(KernelError::NotFound)?;
        if !emit_dots(file, &inode, ctx) {
            return Ok(());
        }
        emit_table_entries(table, t.tid(), ctx);
        Ok(())
    }
}

static PID_BASE_FOPS: PidBaseFops = PidBaseFops;

// Per-PID Regular File and Symlink Ops (Dispatched via `&'static PidEntry`)

fn pid_file_entry(inode: &Inode) -> Result<(&ProcPid, &'static dyn PidFileOps), KernelError> {
    match inode.data::<ProcfsInodeData>() {
        Some(ProcfsInodeData::PidItem { pid, entry }) => match entry.kind {
            PidEntryKind::File { ops } => Ok((pid, ops)),
            _ => Err(KernelError::Io),
        },
        _ => Err(KernelError::Io),
    }
}

struct PidFileIops;

impl InodeOps for PidFileIops {
    fn lookup(&self, _dir: &Inode, _name: &[u8], _flags: LookupBits) -> Result<Found, KernelError> {
        Err(KernelError::NotDirectory)
    }

    fn permission(&self, inode: &Inode, cred: &Cred, mask: u32) -> Result<(), KernelError> {
        if let Some(ProcfsInodeData::PidItem { pid, .. }) = inode.data::<ProcfsInodeData>() {
            if mask & crate::fs::dac::MAY_NOT_BLOCK != 0 {
                let g = crate::sync::rcu::read_lock();
                if let Some(t) = pid.0.task(&g) {
                    let (uid, gid) = task_dump_owner(t, inode.mode());
                    inode.set_uid(uid);
                    inode.set_gid(gid);
                }
                drop(g);
            } else if let Some(t) = pid.task() {
                let (uid, gid) = task_dump_owner(&t, inode.mode());
                inode.set_uid(uid);
                inode.set_gid(gid);
            }
        }
        crate::fs::dac::generic_permission(cred, inode, mask)
    }

    fn setattr(&self, inode: &InodeRef, attr: &Iattr) -> Result<(), KernelError> {
        proc_setattr(inode, attr)
    }
}

static PID_FILE_IOPS: PidFileIops = PidFileIops;

struct PidFileFops;

impl FileOps for PidFileFops {
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }

    fn f_mode(&self, file: &File) -> crate::fs::FMode {
        file.get_inode()
            .and_then(|i| pid_file_entry(&i).ok().map(|(_, ops)| ops))
            .map_or(crate::fs::FMode::empty(), PidFileOps::f_mode)
    }

    fn poll<'f>(&'f self, file: &'f File, pt: Option<&mut PollTable<'f>>) -> u16 {
        file.get_inode()
            .and_then(|i| pid_file_entry(&i).ok().map(|(_, ops)| ops))
            .map_or(DEFAULT_POLLMASK, |ops| ops.poll(file, pt))
    }

    fn open(&self, file: &File) -> Result<(), KernelError> {
        let inode = file.get_inode().ok_or(KernelError::BadFd)?;
        let (pid, ops) = pid_file_entry(&inode)?;
        ops.open(file, pid)
    }

    fn read_iter(
        &self,
        file: &File,
        to: &mut IovDest<'_>,
        at: Option<u64>,
        rw: RwFlags,
    ) -> Result<usize, KernelError> {
        let inode = file.get_inode().ok_or(KernelError::BadFd)?;
        let (pid, ops) = pid_file_entry(&inode)?;
        ops.read_iter(file, pid, to, at, rw)
    }

    fn write_iter(
        &self,
        file: &File,
        from: &mut IovSource<'_>,
        at: Option<u64>,
        rw: RwFlags,
    ) -> Result<usize, KernelError> {
        let inode = file.get_inode().ok_or(KernelError::BadFd)?;
        let (pid, ops) = pid_file_entry(&inode)?;
        ops.write_iter(file, pid, from, at, rw)
    }
}

static PID_FILE_FOPS: PidFileFops = PidFileFops;

struct PidLinkIops;

impl InodeOps for PidLinkIops {
    fn lookup(&self, _dir: &Inode, _name: &[u8], _flags: LookupBits) -> Result<Found, KernelError> {
        Err(KernelError::NotDirectory)
    }

    fn readlink(&self, inode: &Inode) -> Result<Vec<u8>, KernelError> {
        let Some(ProcfsInodeData::PidItem { pid, entry }) = inode.data::<ProcfsInodeData>() else {
            return Err(KernelError::Io);
        };
        let PidEntryKind::Link { ops } = entry.kind else {
            return Err(KernelError::InvalidArgument);
        };
        // `EACCES` once the task is gone (Linux `proc_fd_access_allowed`).
        let t = pid.task().ok_or(KernelError::PermissionDenied)?;
        let p = ops.target(&t)?;
        crate::fs::dentry::d_path_link(&p)
    }

    fn get_link(&self, inode: &Inode, rcu: bool) -> Result<Link, KernelError> {
        if rcu {
            return Err(KernelError::NoChild);
        }
        let Some(ProcfsInodeData::PidItem { pid, entry }) = inode.data::<ProcfsInodeData>() else {
            return Err(KernelError::Io);
        };
        let PidEntryKind::Link { ops } = entry.kind else {
            return Err(KernelError::InvalidArgument);
        };
        let t = link_task(pid)?;
        Ok(Link::Jump(ops.target(&t)?))
    }

    fn setattr(&self, inode: &InodeRef, attr: &Iattr) -> Result<(), KernelError> {
        proc_setattr(inode, attr)
    }
}

static PID_LINK_IOPS: PidLinkIops = PidLinkIops;

// `/proc/<pid>/ns` and `/proc/<pid>/ns/<type>`

struct PidNsDirIops;

impl InodeOps for PidNsDirIops {
    fn lookup(&self, dir: &Inode, name: &[u8], _flags: LookupBits) -> Result<Found, KernelError> {
        let name = core::str::from_utf8(name).map_err(|_| KernelError::NotFound)?;
        let p = dir
            .data::<ProcfsInodeData>()
            .and_then(ProcfsInodeData::pid_ref)
            .ok_or(KernelError::Io)?;
        let t = p.task().ok_or(KernelError::NotFound)?;
        let ns_type = NamespaceType::parse(name).ok_or(KernelError::NotFound)?;
        let sb = dir.superblock().ok_or(KernelError::Io)?;
        let mode = InodeMode::symlink();
        let (uid, gid) = task_dump_owner(&t, mode);
        let inode = Inode::alloc(Inode::new(
            pid_ino(t.tid(), ns_type.offset()),
            mode,
            uid,
            gid,
            0,
            current_time(),
            Some(sb),
            &PID_NS_LINK_IOPS,
        ))?;
        set_data(
            &inode,
            ProcfsInodeData::PidNs {
                pid: p.clone(),
                ns_type,
            },
        )?;
        Ok(Found::positive(inode))
    }

    fn setattr(&self, inode: &InodeRef, attr: &Iattr) -> Result<(), KernelError> {
        proc_setattr(inode, attr)
    }
}

static PID_NS_DIR_IOPS: PidNsDirIops = PidNsDirIops;

struct PidNsDirFops;

impl FileOps for PidNsDirFops {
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
        let p = inode
            .data::<ProcfsInodeData>()
            .and_then(ProcfsInodeData::pid_ref)
            .ok_or(KernelError::NotDirectory)?;
        let t = p.task().ok_or(KernelError::NotFound)?;
        if !emit_dots(file, &inode, ctx) {
            return Ok(());
        }
        for ns_type in NamespaceType::all() {
            if !ctx.emit(DirEntry {
                ino: pid_ino(t.tid(), ns_type.offset()),
                file_type: FileType::Symlink,
                name: Vec::from(ns_type.as_str().as_bytes()),
            }) {
                break;
            }
        }
        Ok(())
    }
}

static PID_NS_DIR_FOPS: PidNsDirFops = PidNsDirFops;

struct PidNsLinkIops;

impl InodeOps for PidNsLinkIops {
    fn lookup(&self, _dir: &Inode, _name: &[u8], _flags: LookupBits) -> Result<Found, KernelError> {
        Err(KernelError::NotDirectory)
    }

    fn readlink(&self, inode: &Inode) -> Result<Vec<u8>, KernelError> {
        let Some(ProcfsInodeData::PidNs { pid, ns_type }) = inode.data::<ProcfsInodeData>() else {
            return Err(KernelError::Io);
        };
        let ns = task_ns(pid, *ns_type)?;
        Ok(alloc::format!("{}:[{}]", ns.name(), ns.inum()).into_bytes())
    }

    fn get_link(&self, inode: &Inode, rcu: bool) -> Result<Link, KernelError> {
        if rcu {
            return Err(KernelError::NoChild);
        }
        let Some(ProcfsInodeData::PidNs { pid, ns_type }) = inode.data::<ProcfsInodeData>() else {
            return Err(KernelError::Io);
        };
        if inode.mode().is_symlink() {
            Ok(Link::Jump(ns_file(pid.clone(), *ns_type)?))
        } else {
            self.readlink(inode).map(Link::Text)
        }
    }

    fn setattr(&self, inode: &InodeRef, attr: &Iattr) -> Result<(), KernelError> {
        proc_setattr(inode, attr)
    }
}

static PID_NS_LINK_IOPS: PidNsLinkIops = PidNsLinkIops;

// `/proc/<pid>/fd` and `/proc/<pid>/fd/<n>`

/// Linux `proc_fd_permission`: generic DAC check, else a thread of the same
/// thread group may still search `fd/` even when non-dumpable (owned by root).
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

/// The descriptor an entry of /proc/<pid>/fd or fdinfo names (Linux
/// proc_lookupfd_common: name_to_int)
fn fd_of(name: &[u8]) -> Result<i32, KernelError> {
    crate::fs::name::name_to_int(name)
        .and_then(|n| i32::try_from(n).ok())
        .ok_or(KernelError::NotFound)
}

struct PidFdDirIops;

impl InodeOps for PidFdDirIops {
    fn permission(&self, inode: &Inode, cred: &Cred, mask: u32) -> Result<(), KernelError> {
        let p = inode
            .data::<ProcfsInodeData>()
            .and_then(ProcfsInodeData::pid_ref)
            .ok_or(KernelError::Io)?;
        let same = if mask & crate::fs::dac::MAY_NOT_BLOCK != 0 {
            let g = crate::sync::rcu::read_lock();
            p.0.task(&g)
                .is_some_and(crate::task::ptrace::same_thread_group)
        } else {
            p.task()
                .is_some_and(|t| crate::task::ptrace::same_thread_group(&t))
        };
        proc_fd_permission(inode, cred, mask, same)
    }

    fn lookup(&self, dir: &Inode, name: &[u8], _flags: LookupBits) -> Result<Found, KernelError> {
        let p = dir
            .data::<ProcfsInodeData>()
            .and_then(ProcfsInodeData::pid_ref)
            .ok_or(KernelError::Io)?;
        let t = p.task().ok_or(KernelError::NotFound)?;
        let fd = fd_of(name)?;
        let file = task_files(&t)
            .and_then(|f| f.lock().get(crate::task::Fd::from_raw(fd)))
            .ok_or(KernelError::NotFound)?;
        let sb = dir.superblock().ok_or(KernelError::Io)?;
        let inode = Inode::alloc(Inode::new(
            pid_ino(t.tid(), FD_INO + fd as u64),
            InodeMode::symlink(),
            0,
            0,
            0,
            current_time(),
            Some(sb),
            &PID_FD_LINK_IOPS,
        ))?;
        fd_update_inode(&inode, &file);
        set_data(&inode, ProcfsInodeData::PidFd { pid: p.clone(), fd })?;
        pid_update_inode(&inode);
        Ok(Found::positive(inode))
    }

    fn setattr(&self, inode: &InodeRef, attr: &Iattr) -> Result<(), KernelError> {
        proc_setattr(inode, attr)
    }
}

static PID_FD_DIR_IOPS: PidFdDirIops = PidFdDirIops;

struct PidFdDirFops;

impl FileOps for PidFdDirFops {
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
        let p = inode
            .data::<ProcfsInodeData>()
            .and_then(ProcfsInodeData::pid_ref)
            .ok_or(KernelError::NotDirectory)?;
        let t = p.task().ok_or(KernelError::NotFound)?;
        if !emit_dots(file, &inode, ctx) {
            return Ok(());
        }
        readdir_emit_fds(&t, FD_INO, FileType::Symlink, ctx);
        Ok(())
    }
}

static PID_FD_DIR_FOPS: PidFdDirFops = PidFdDirFops;

struct PidFdLinkIops;

impl InodeOps for PidFdLinkIops {
    fn lookup(&self, _dir: &Inode, _name: &[u8], _flags: LookupBits) -> Result<Found, KernelError> {
        Err(KernelError::NotDirectory)
    }

    fn readlink(&self, inode: &Inode) -> Result<Vec<u8>, KernelError> {
        let Some(ProcfsInodeData::PidFd { pid, fd }) = inode.data::<ProcfsInodeData>() else {
            return Err(KernelError::Io);
        };
        fd_link(pid, *fd)
    }

    fn get_link(&self, inode: &Inode, rcu: bool) -> Result<Link, KernelError> {
        if rcu {
            return Err(KernelError::NoChild);
        }
        let Some(ProcfsInodeData::PidFd { pid, fd }) = inode.data::<ProcfsInodeData>() else {
            return Err(KernelError::Io);
        };
        Ok(Link::Jump(fd_jump(pid, *fd)?))
    }

    fn setattr(&self, inode: &InodeRef, attr: &Iattr) -> Result<(), KernelError> {
        proc_setattr(inode, attr)
    }
}

static PID_FD_LINK_IOPS: PidFdLinkIops = PidFdLinkIops;

// `/proc/<pid>/fdinfo` and `/proc/<pid>/fdinfo/<n>`

/// Linux `proc_fdinfo_permission`: `ESRCH` if gone, `EACCES` without
/// ptrace-read access, then generic DAC. Supports RCU (`MAY_NOT_BLOCK`).
fn proc_fdinfo_permission(inode: &Inode, cred: &Cred, mask: u32) -> Result<(), KernelError> {
    let p = inode
        .data::<ProcfsInodeData>()
        .and_then(ProcfsInodeData::pid_ref)
        .ok_or(KernelError::Io)?;
    if mask & crate::fs::dac::MAY_NOT_BLOCK != 0 {
        let g = crate::sync::rcu::read_lock();
        let t = p.0.task(&g).ok_or(KernelError::NoProcess)?;
        if !crate::task::ptrace::may_access_task(t, true) {
            return Err(KernelError::PermissionDenied);
        }
        drop(g);
    } else {
        let t = p.task().ok_or(KernelError::NoProcess)?;
        if !crate::task::ptrace::may_access_task(&t, true) {
            return Err(KernelError::PermissionDenied);
        }
    }
    crate::fs::dac::generic_permission(cred, inode, mask)
}

struct PidFdinfoDirIops;

impl InodeOps for PidFdinfoDirIops {
    fn permission(&self, inode: &Inode, cred: &Cred, mask: u32) -> Result<(), KernelError> {
        proc_fdinfo_permission(inode, cred, mask)
    }

    fn lookup(&self, dir: &Inode, name: &[u8], _flags: LookupBits) -> Result<Found, KernelError> {
        let p = dir
            .data::<ProcfsInodeData>()
            .and_then(ProcfsInodeData::pid_ref)
            .ok_or(KernelError::Io)?;
        let t = p.task().ok_or(KernelError::NotFound)?;
        let fd = fd_of(name)?;
        let fd_exists =
            task_files(&t).is_some_and(|f| f.lock().get(crate::task::Fd::from_raw(fd)).is_some());
        if !fd_exists {
            return Err(KernelError::NotFound);
        }
        let sb = dir.superblock().ok_or(KernelError::Io)?;
        let mode = InodeMode::regular(0o444);
        let (uid, gid) = task_dump_owner(&t, mode);
        let inode = Inode::alloc(
            Inode::new(
                pid_ino(t.tid(), FDINFO_INO + fd as u64),
                mode,
                uid,
                gid,
                0,
                current_time(),
                Some(sb),
                &PID_FDINFO_FILE_IOPS,
            )
            .with_fop(&PID_FDINFO_FILE_FOPS),
        )?;
        set_data(&inode, ProcfsInodeData::PidFd { pid: p.clone(), fd })?;
        Ok(Found::positive(inode))
    }

    fn setattr(&self, inode: &InodeRef, attr: &Iattr) -> Result<(), KernelError> {
        proc_setattr(inode, attr)
    }
}

static PID_FDINFO_DIR_IOPS: PidFdinfoDirIops = PidFdinfoDirIops;

struct PidFdinfoDirFops;

impl FileOps for PidFdinfoDirFops {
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
        let p = inode
            .data::<ProcfsInodeData>()
            .and_then(ProcfsInodeData::pid_ref)
            .ok_or(KernelError::NotDirectory)?;
        let t = p.task().ok_or(KernelError::NotFound)?;
        if !emit_dots(file, &inode, ctx) {
            return Ok(());
        }
        readdir_emit_fds(&t, FDINFO_INO, FileType::Regular, ctx);
        Ok(())
    }
}

static PID_FDINFO_DIR_FOPS: PidFdinfoDirFops = PidFdinfoDirFops;

struct PidFdinfoFileIops;

impl InodeOps for PidFdinfoFileIops {
    fn lookup(&self, _dir: &Inode, _name: &[u8], _flags: LookupBits) -> Result<Found, KernelError> {
        Err(KernelError::NotDirectory)
    }

    fn permission(&self, inode: &Inode, cred: &Cred, mask: u32) -> Result<(), KernelError> {
        proc_fdinfo_permission(inode, cred, mask)
    }

    fn setattr(&self, inode: &InodeRef, attr: &Iattr) -> Result<(), KernelError> {
        proc_setattr(inode, attr)
    }
}

static PID_FDINFO_FILE_IOPS: PidFdinfoFileIops = PidFdinfoFileIops;

struct PidFdinfoFileFops;

impl FileOps for PidFdinfoFileFops {
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }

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
        let inode = file.get_inode().ok_or(KernelError::BadFd)?;
        let Some(ProcfsInodeData::PidFd { pid, fd }) = inode.data::<ProcfsInodeData>() else {
            return Err(KernelError::Io);
        };
        let sf = file.private_arc::<SeqFile>().ok_or(KernelError::Io)?;
        sf.read_iter(file, to, at, rw, || {
            let t = pid.task().ok_or(KernelError::NoProcess)?;
            Ok(gen_fdinfo_content(&t, *fd, &opts::pid_ns(&inode)))
        })
    }

    fn write_iter(
        &self,
        _file: &File,
        from: &mut IovSource<'_>,
        _at: Option<u64>,
        rw: RwFlags,
    ) -> Result<usize, KernelError> {
        if rw.nowait() {
            return Err(KernelError::OperationNotSupported);
        }
        if from.is_empty() {
            return Ok(0);
        }
        Err(KernelError::Io)
    }
}

static PID_FDINFO_FILE_FOPS: PidFdinfoFileFops = PidFdinfoFileFops;

/// Emit installed descriptor entries for `/proc/<pid>/fd` or `/proc/<pid>/fdinfo`
/// at position `fd + 2` (after `.` and `..`, Linux `proc_readfd_common`).
fn readdir_emit_fds(t: &TaskRef, ino_base: u64, file_type: FileType, ctx: &mut DirContext<'_>) {
    let pid = t.tid();
    let Some(files) = task_files(t) else {
        return;
    };
    let fds = core::iter::successors(files.lock().next_installed(0), |&fd| {
        files.lock().next_installed(fd.index()? + 1)
    });
    for fd in fds {
        let n = fd.raw() as u64;
        let name = alloc::format!("{fd}");
        if !ctx.emit_at(
            n + 2,
            DirEntry {
                ino: pid_ino(pid, ino_base + n),
                file_type,
                name: Vec::from(name.as_bytes()),
            },
        ) {
            break;
        }
    }
}

// `/proc/<pid>/task` Directory Ops

/// Live threads of task `t`'s thread group visible in `ns`; ENOMEM
fn group_threads(
    t: &crate::task::Task,
    ns: &PidNamespace,
) -> Result<Vec<(*const crate::task::Task, crate::task::Tid, u32)>, KernelError> {
    crate::task::tasklist::GlobalTaskTable::collect_group(t, |_, x| {
        if x.is_zombie() {
            return None;
        }
        let nr = x.thread_pid()?.nr_in(ns)?;
        Some((core::ptr::from_ref(x.task), x.task.tid(), nr))
    })
}

struct PidTaskDirIops;

impl InodeOps for PidTaskDirIops {
    fn lookup(&self, dir: &Inode, name: &[u8], _flags: LookupBits) -> Result<Found, KernelError> {
        let p = dir
            .data::<ProcfsInodeData>()
            .and_then(ProcfsInodeData::pid_ref)
            .ok_or(KernelError::Io)?;
        let t = p.task().ok_or(KernelError::NotFound)?;
        let nr = crate::fs::name::name_to_int(name).ok_or(KernelError::NotFound)?;
        let ns = opts::pid_ns(dir);
        let tp = ProcPid(crate::task::pid::find_pid(&ns, nr).ok_or(KernelError::NotFound)?);
        let thread = tp.task().ok_or(KernelError::NotFound)?;
        let mine = group_threads(&t, &ns)?
            .iter()
            .any(|&(x, _, _)| core::ptr::eq(x, Arc::as_ptr(&thread)));
        if !mine {
            return Err(KernelError::NotFound);
        }
        Ok(Found::positive(create_tid_dir_inode(dir, tp, &thread)?))
    }

    fn setattr(&self, inode: &InodeRef, attr: &Iattr) -> Result<(), KernelError> {
        proc_setattr(inode, attr)
    }
}

static PID_TASK_DIR_IOPS: PidTaskDirIops = PidTaskDirIops;

struct PidTaskDirFops;

impl FileOps for PidTaskDirFops {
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
        let p = inode
            .data::<ProcfsInodeData>()
            .and_then(ProcfsInodeData::pid_ref)
            .ok_or(KernelError::NotDirectory)?;
        let t = p.task().ok_or(KernelError::NotFound)?;
        if !emit_dots(file, &inode, ctx) {
            return Ok(());
        }
        for (_, tid, nr) in group_threads(&t, &opts::pid_ns(&inode))? {
            if !ctx.emit(DirEntry {
                ino: pid_ino(tid, 0),
                file_type: FileType::Directory,
                name: Vec::from(alloc::format!("{nr}").as_bytes()),
            }) {
                break;
            }
        }
        Ok(())
    }
}

static PID_TASK_DIR_FOPS: PidTaskDirFops = PidTaskDirFops;

// Shared Per-PID Helpers (Self Link, FD Links, Ownership, Generators, RW)

/// The target of `/proc/self`: reader's PID in the mount's PID namespace.
pub(super) fn self_link(inode: &Inode) -> Result<Vec<u8>, KernelError> {
    let ns = opts::pid_ns(inode);
    match crate::task::pid::nr_ns(crate::task::current::current_pid(), &ns) {
        0 => Err(KernelError::NotFound),
        n => Ok(alloc::format!("{n}").into_bytes()),
    }
}

/// [`self_link`] for an RCU walk (`GFP_ATOMIC`, `ECHILD` on allocation failure).
pub(super) fn self_link_rcu(opts: Option<&opts::ProcOpts>) -> Result<Vec<u8>, KernelError> {
    let ns = opts.ok_or(KernelError::NoChild)?.pid_ns_ref();
    let n = crate::task::pid::nr_ns(crate::task::current::current_pid(), ns);
    if n == 0 {
        return Err(KernelError::NotFound);
    }
    let mut d = [0u8; 10];
    let (mut v, mut k) = (n, d.len());
    while v > 0 {
        k -= 1;
        d[k] = b'0' + (v % 10) as u8;
        v /= 10;
    }
    let mut out = Vec::new();
    let ok = crate::util::kalloc::with_gfp(crate::mm::alloc::page_alloc::Gfp::ATOMIC, || {
        out.try_reserve_exact(d.len() - k).is_ok()
    });
    if !ok {
        return Err(KernelError::NoChild);
    }
    out.extend_from_slice(&d[k..]);
    Ok(out)
}

/// Target of `/proc/<pid>/fd/<fd>`.
fn fd_link(pid: &ProcPid, fd: i32) -> Result<Vec<u8>, KernelError> {
    let t = link_task(pid)?;
    let table = task_files(&t).ok_or(KernelError::NotFound)?;
    let file = table
        .lock()
        .get(crate::task::Fd::from_raw(fd))
        .ok_or(KernelError::NotFound)?;
    let inode = file.get_inode().ok_or(KernelError::NotFound)?;
    if let Some(n) = crate::fs::filesystems::pseudo::dname(&file.dentry) {
        return Ok(n);
    }
    if inode.superblock().is_none() {
        return Ok([b"anon_inode:".as_slice(), &file.dentry.name()].concat());
    }
    match file.f_path() {
        Some(p) => crate::fs::dentry::d_path_link(&p),
        None => Ok(Vec::new()),
    }
}

/// Magic-link jump target for `/proc/<pid>/fd/<fd>`.
fn fd_jump(pid: &ProcPid, fd: i32) -> Result<crate::fs::Path, KernelError> {
    let t = link_task(pid)?;
    let table = task_files(&t).ok_or(KernelError::NotFound)?;
    let file = table
        .lock()
        .get(crate::task::Fd::from_raw(fd))
        .ok_or(KernelError::NotFound)?;
    file.f_path().ok_or(KernelError::NotFound)
}

/// Update an `/proc/<pid>/fd/<n>` symlink's mode bits to reflect file open mode.
pub(super) fn fd_update_inode(inode: &Inode, file: &File) {
    if !inode.mode().is_symlink() {
        return;
    }
    let mut perm = 0;
    if file.is_readable() {
        perm |= 0o500;
    }
    if file.is_writable() {
        perm |= 0o300;
    }
    inode.set_mode_perm(perm);
}

/// Generate `/proc/<pid>/fdinfo/<n>`.
fn gen_fdinfo_content(t: &TaskRef, fd: i32, ns: &PidNamespace) -> Vec<u8> {
    use alloc::fmt::Write;
    let Some(table) = task_files(t) else {
        return Vec::new();
    };
    let fd = crate::task::Fd::from_raw(fd);
    let (file, cloexec) = {
        let t = table.lock();
        match t.get(fd) {
            Some(f) => (f, t.get_fd_flags(fd) & crate::task::FD_CLOEXEC != 0),
            None => return Vec::new(),
        }
    };
    let mut flags = file.get_flags();
    if cloexec {
        flags |= crate::fs::file::flags::O_CLOEXEC;
    }
    let mnt_id = file.f_path().map_or(0, |p| p.mnt.mnt_id);
    let ino = file.get_inode().map_or(0, |i| i.ino);
    let mut out = String::new();
    let _ = write!(
        out,
        "pos:\t{}\nflags:\t0{:o}\nmnt_id:\t{}\nino:\t{}\n",
        file.get_pos(),
        flags,
        mnt_id,
        ino
    );
    crate::task::pidfd::show_fdinfo(&file, ns, &mut out);
    out.into_bytes()
}

/// Task `pid` names if the caller has `PTRACE_MODE_READ_FSCREDS` access.
fn link_task(pid: &ProcPid) -> Result<TaskRef, KernelError> {
    let t = pid.task().ok_or(KernelError::PermissionDenied)?;
    if !crate::task::ptrace::may_access_task(&t, true) {
        return Err(KernelError::PermissionDenied);
    }
    Ok(t)
}

fn task_ns(pid: &ProcPid, ns_type: NamespaceType) -> Result<crate::ns::NsRef, KernelError> {
    let t = link_task(pid)?;
    ns_type.get(&t).ok_or(KernelError::NotFound)
}

fn ns_file(pid: ProcPid, ns_type: NamespaceType) -> Result<crate::fs::Path, KernelError> {
    crate::fs::filesystems::pseudo::nsfs::ns_get_path(task_ns(&pid, ns_type)?)
}

fn gen_oom_score(t: &TaskRef, m: &mut SeqBuf) -> Result<(), KernelError> {
    use core::fmt::Write;
    let score = crate::mm::reclaim::oom_kill::proc_oom_score(t);
    let _ = writeln!(m, "{score}");
    Ok(())
}

fn gen_cgroup_content(t: &TaskRef, m: &mut SeqBuf) -> Result<(), KernelError> {
    let _ = m.write_bytes(b"0::");
    let _ = m.write_bytes(&get_task_cgroup_path(t));
    let _ = m.write_bytes(b"\n");
    Ok(())
}

fn get_task_cgroup_path(t: &TaskRef) -> Vec<u8> {
    use crate::ns::INIT_CGROUP_NS;
    let task_cgroup = t.cgroup.lock().clone();
    let Some(cgroup) = task_cgroup else {
        return Vec::from(b"/".as_slice());
    };
    let cgroup_ns = crate::task::current::current().nsproxy().map_or_else(
        || INIT_CGROUP_NS.clone(),
        |ns| ns.cgroup_ns.passive().clone(),
    );
    cgroup_ns.translate_path(&cgroup)
}

/// Linux `mm_access`: check ptrace-read access and pin `mm` under `exec_update_lock`.
fn mm_access(t: &TaskRef) -> Result<Option<Arc<crate::mm::Mm>>, KernelError> {
    let _g = crate::signal::ExecUpdateRead::lock(t);
    if !crate::task::ptrace::may_access_task(t, true) {
        return Err(KernelError::PermissionDenied);
    }
    Ok(task_mm(t))
}

/// Owner of a `/proc/<pid>` inode of `mode` (Linux `task_dump_owner`, lock-free/RCU-safe).
pub(super) fn task_dump_owner(t: &crate::task::Task, mode: InodeMode) -> (u32, u32) {
    if t.has_flag(crate::task::pf::KTHREAD) {
        return (0, 0);
    }
    let (uid, gid) = {
        let g = crate::sync::rcu::read_lock();
        let c = t.cred_rcu(&g);
        (c.euid.raw(), c.egid.raw())
    };
    if mode.raw() == InodeMode::directory(0o555).raw() {
        return (uid, gid);
    }
    let dumpable = t
        .task_lock()
        .mm()
        .map(|m| m.dumpable() == crate::task::dumpable::SUID_DUMP_USER);
    match dumpable {
        Some(true) => (uid, gid),
        _ => (0, 0),
    }
}

/// Refresh a per-PID inode's owner from its task (Linux `pid_update_inode`).
pub(super) fn pid_update_inode(inode: &Inode) {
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

fn task_user_ns(t: &TaskRef) -> Arc<crate::ns::UserNamespace> {
    task_nsproxy(t)
        .map(|ns| ns.user_ns.clone())
        .unwrap_or_else(|| crate::ns::INIT_USER_NS.clone())
}

// --- Writable `/proc/<pid>/*` read/write handlers ---

fn copy_text_write(from: &mut IovSource<'_>, max_len: usize) -> Result<Vec<u8>, KernelError> {
    let len = from.len();
    if len == 0 || len > max_len {
        return Err(KernelError::InvalidArgument);
    }
    let mut kbuf = crate::util::kmem::try_vec(len, 0u8)?;
    from.copy_from_full(&mut kbuf)?;
    Ok(kbuf)
}

fn copy_num_write<const N: usize>(
    from: &mut IovSource<'_>,
) -> Result<([u8; N], usize, usize), KernelError> {
    let total = from.len();
    let n = total.min(N);
    let mut buf = [0u8; N];
    from.copy_from_full(&mut buf[..n])?;
    Ok((buf, n, total))
}

fn read_fail_nth(t: &TaskRef) -> Vec<u8> {
    let n = t.fail_nth.load(Ordering::Relaxed);
    alloc::format!("{n}\n").into_bytes()
}

fn write_fail_nth(t: &TaskRef, from: &mut IovSource<'_>, _pos: u64) -> Result<usize, KernelError> {
    // Linux proc_fail_nth_write: kstrtouint_from_user, base 0 (copies
    // at most 34 bytes, parses up to NUL, returns original count)
    let (buf, n, total) = copy_num_write::<34>(from)?;
    let val = kstrtouint(until_nul(&buf[..n]), 0)?;
    t.fail_nth.store(val, Ordering::Relaxed);
    Ok(total)
}

fn read_loginuid(t: &TaskRef) -> Vec<u8> {
    // Linux `proc_loginuid_read`: decimal u32 with NO trailing newline.
    let uid = t.loginuid.load(Ordering::Relaxed);
    alloc::format!("{uid}").into_bytes()
}

fn write_loginuid(t: &TaskRef, from: &mut IovSource<'_>, pos: u64) -> Result<usize, KernelError> {
    if t.tid() != crate::task::current::current_tid() {
        return Err(KernelError::NotPermitted);
    }
    if pos != 0 {
        return Err(KernelError::InvalidArgument);
    }
    // Linux proc_loginuid_write: kstrtou32_from_user, base 10
    let (buf, n, total) = copy_num_write::<34>(from)?;
    let uid = kstrtouint(until_nul(&buf[..n]), 10)?;
    let cur = t.loginuid.load(Ordering::Relaxed);
    if cur != u32::MAX && !crate::task::capable(crate::task::CAP_AUDIT_CONTROL) {
        return Err(KernelError::NotPermitted);
    }
    t.loginuid.store(uid, Ordering::Relaxed);
    Ok(total)
}

fn read_oom_score_adj(t: &TaskRef) -> Vec<u8> {
    let adj = crate::signal::get_task_signal_struct(t).map_or(0, |s| s.oom_score_adj());
    alloc::format!("{adj}\n").into_bytes()
}

fn write_oom_score_adj(
    t: &TaskRef,
    from: &mut IovSource<'_>,
    _pos: u64,
) -> Result<usize, KernelError> {
    // Linux oom_score_adj_write (PROC_NUMBUF = 13): caps count to 12,
    // parses kstrtoint(strstrip(buffer), 0), returns capped count
    let (buf, n, _) = copy_num_write::<12>(from)?;
    let val = kstrtoint(strim(until_nul(&buf[..n])), 0)?;
    let val = i16::try_from(val).map_err(|_| KernelError::InvalidArgument)?;
    let sig = crate::signal::get_task_signal_struct(t).ok_or(KernelError::NoProcess)?;
    let priv_ok = crate::task::capable(crate::task::CAP_SYS_RESOURCE);
    sig.set_oom_score_adj(val, priv_ok)?;
    Ok(n)
}

fn read_comm(t: &TaskRef) -> Vec<u8> {
    let comm = t.task_lock().comm();
    let name = until_nul(&comm);
    let mut out = Vec::with_capacity(name.len() + 1);
    out.extend_from_slice(name);
    out.push(b'\n');
    out
}

fn write_comm(t: &TaskRef, from: &mut IovSource<'_>, _pos: u64) -> Result<usize, KernelError> {
    let len = from.len();
    if len == 0 {
        return Ok(0);
    }
    // Linux `comm_write`: any thread in the same thread group may write.
    if t.pid != crate::task::current::current_pid() {
        return Err(KernelError::InvalidArgument);
    }
    let copy_len = len.min(15);
    let mut comm = [0u8; 16];
    from.copy_from(&mut comm[..copy_len])?;
    // Nothing past the name's NUL
    let end = strnlen(&comm);
    comm[end..].fill(0);
    t.task_lock().set_comm(comm);
    Ok(len)
}

fn read_uid_map(t: &TaskRef) -> Vec<u8> {
    task_user_ns(t).format_id_map(&crate::ns::current_user_ns(), false)
}

fn write_uid_map(t: &TaskRef, from: &mut IovSource<'_>, pos: u64) -> Result<usize, KernelError> {
    if pos != 0 {
        return Err(KernelError::InvalidArgument);
    }
    // Linux map_write: count >= PAGE_SIZE is EINVAL; stop at first NUL.
    let kbuf = copy_text_write(from, crate::mm::PAGE_SIZE as usize - 1)?;
    let len = kbuf.len();
    let text = core::str::from_utf8(until_nul(&kbuf)).map_err(|_| KernelError::InvalidArgument)?;
    task_user_ns(t).write_id_map(text, false)?;
    Ok(len)
}

fn read_gid_map(t: &TaskRef) -> Vec<u8> {
    task_user_ns(t).format_id_map(&crate::ns::current_user_ns(), true)
}

fn write_gid_map(t: &TaskRef, from: &mut IovSource<'_>, pos: u64) -> Result<usize, KernelError> {
    if pos != 0 {
        return Err(KernelError::InvalidArgument);
    }
    // Linux map_write: count >= PAGE_SIZE is EINVAL; stop at first NUL.
    let kbuf = copy_text_write(from, crate::mm::PAGE_SIZE as usize - 1)?;
    let len = kbuf.len();
    let text = core::str::from_utf8(until_nul(&kbuf)).map_err(|_| KernelError::InvalidArgument)?;
    task_user_ns(t).write_id_map(text, true)?;
    Ok(len)
}

fn read_setgroups(t: &TaskRef) -> Vec<u8> {
    if task_user_ns(t).setgroups_denied() {
        b"deny\n".to_vec()
    } else {
        b"allow\n".to_vec()
    }
}

fn write_setgroups(t: &TaskRef, from: &mut IovSource<'_>, pos: u64) -> Result<usize, KernelError> {
    if pos != 0 {
        return Err(KernelError::InvalidArgument);
    }
    let kbuf = copy_text_write(from, 32)?;
    let len = kbuf.len();
    let text = core::str::from_utf8(&kbuf)
        .map_err(|_| KernelError::InvalidArgument)?
        .trim_end_matches('\0');
    task_user_ns(t).write_setgroups(text)?;
    Ok(len)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::collections::BTreeSet;

    fn assert_table_invariants(table: &'static [PidEntry], label: &str) {
        let mut names = BTreeSet::new();
        let mut slots = BTreeSet::new();
        for entry in table {
            assert!(!entry.name.is_empty(), "{label}: empty entry name");
            assert!(
                names.insert(entry.name),
                "{label}: duplicate entry name {:?}",
                core::str::from_utf8(entry.name)
            );
            assert_ne!(entry.ino_slot, 0, "{label}: slot 0 is reserved for pid dir");
            assert!(
                slots.insert(entry.ino_slot),
                "{label}: duplicate ino_slot {} on {:?}",
                entry.ino_slot,
                core::str::from_utf8(entry.name)
            );
            // Must not overlap `/proc/<pid>/ns/<type>` offsets (2..=9).
            assert!(
                !(2..=9).contains(&entry.ino_slot),
                "{label}: ino_slot {} overlaps ns/<type> slots",
                entry.ino_slot
            );
        }

        // Verify readdir/lookup parity and exact inode number match.
        let test_tid: Pid = 4242;
        let mut emitted = Vec::new();
        let mut actor = |e: &DirEntry, _next_pos: u64| {
            emitted.push((e.name.clone(), e.ino, e.file_type));
            true
        };
        let mut ctx = DirContext::new(0, &mut actor);
        assert!(emit_table_entries(table, test_tid, &mut ctx));
        assert_eq!(emitted.len(), table.len());

        for (name, ino, file_type) in &emitted {
            let found = lookup_in_table(table, name).unwrap_or_else(|| {
                panic!(
                    "{label}: readdir entry {:?} missing from lookup",
                    core::str::from_utf8(name)
                )
            });
            assert_eq!(
                *ino,
                pid_ino(test_tid, u64::from(found.ino_slot)),
                "{label}: inode mismatch for {:?}",
                core::str::from_utf8(name)
            );
            assert_eq!(
                *file_type,
                found.file_type(),
                "{label}: file_type mismatch for {:?}",
                core::str::from_utf8(name)
            );
        }
    }

    #[test]
    fn tgid_and_tid_tables_unique_and_lookup_matches_readdir() {
        assert_table_invariants(TGID_BASE_STUFF, "TGID_BASE_STUFF");
        assert_table_invariants(TID_BASE_STUFF, "TID_BASE_STUFF");
        // `/proc/<pid>/task` exists in TGID table only, not in `/proc/<pid>/task/<tid>`.
        assert!(lookup_in_table(TGID_BASE_STUFF, b"task").is_some());
        assert!(lookup_in_table(TID_BASE_STUFF, b"task").is_none());
        assert_eq!(TGID_BASE_STUFF.len(), TID_BASE_STUFF.len() + 1);
    }
}
