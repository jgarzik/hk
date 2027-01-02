//! `/proc/<pid>/ns` and `/proc/<pid>/ns/<type>` (Linux `fs/proc/namespaces.c`).

use alloc::vec::Vec;

use crate::fs::KernelError;
use crate::fs::dentry::LookupBits;
use crate::fs::file::{DirContext, DirEntry, File, FileOps};
use crate::fs::inode::{FileType, Found, Inode, InodeMode, Link, current_time};

use super::base::task_dump_owner;
use super::pde::emit_dots;
use super::{ProcInodeOps, ProcIops, ProcPid, ProcfsInodeData, pid_ino, set_data, task_nsproxy};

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
    fn as_str(&self) -> &'static str {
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
    fn parse(s: &str) -> Option<Self> {
        Self::all().iter().copied().find(|t| t.as_str() == s)
    }

    /// Inode number offset under the process (`pid_ino`, slots `2..=9`).
    fn offset(&self) -> u64 {
        2 + Self::all().iter().position(|t| t == self).unwrap_or(0) as u64
    }

    /// Task `t`'s namespace of this type (Linux `ops->get`).
    fn get(&self, t: &crate::task::Task) -> Option<crate::ns::NsRef> {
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
    fn all() -> &'static [NamespaceType] {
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

pub(super) struct PidNsDirIops;

impl ProcInodeOps for PidNsDirIops {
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
}

pub(super) static PID_NS_DIR_IOPS: ProcIops<PidNsDirIops> = ProcIops(PidNsDirIops);

pub(super) struct PidNsDirFops;

impl FileOps for PidNsDirFops {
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

pub(super) static PID_NS_DIR_FOPS: PidNsDirFops = PidNsDirFops;

struct PidNsLinkIops;

impl ProcInodeOps for PidNsLinkIops {
    fn readlink(&self, inode: &Inode) -> Result<Vec<u8>, KernelError> {
        let Some(ProcfsInodeData::PidNs { pid, ns_type }) = inode.data::<ProcfsInodeData>() else {
            return Err(KernelError::Io);
        };
        let ns = task_ns(pid, *ns_type)?;
        crate::fs::filesystems::pseudo::nsfs::format_ns_name_vec(&ns)
    }

    fn get_link(&self, inode: &Inode) -> Result<Link, KernelError> {
        let Some(ProcfsInodeData::PidNs { pid, ns_type }) = inode.data::<ProcfsInodeData>() else {
            return Err(KernelError::Io);
        };
        if inode.mode().is_symlink() {
            Ok(Link::Jump(ns_file(pid.clone(), *ns_type)?))
        } else {
            self.readlink(inode).map(Link::Text)
        }
    }
}

static PID_NS_LINK_IOPS: ProcIops<PidNsLinkIops> = ProcIops(PidNsLinkIops);

fn task_ns(pid: &ProcPid, ns_type: NamespaceType) -> Result<crate::ns::NsRef, KernelError> {
    let t = pid.task().ok_or(KernelError::PermissionDenied)?;
    // Hold exec_update_lock across ptrace check and namespace read
    // (Linux 6650527444da: prevents racing setuid exec privilege elevation).
    let _exec = crate::signal::ExecUpdateRead::lock(&t);
    if !crate::task::ptrace::may_access_task(&t, true) {
        return Err(KernelError::PermissionDenied);
    }
    ns_type.get(&t).ok_or(KernelError::NotFound)
}

fn ns_file(pid: ProcPid, ns_type: NamespaceType) -> Result<crate::fs::Path, KernelError> {
    crate::fs::filesystems::pseudo::nsfs::ns_get_path(task_ns(&pid, ns_type)?)
}
