//! Procfs `FileOps` implementation (`open`, `read`, `write`, `readdir`,
//! `poll`, `mmap`).

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use crate::fs::KernelError;
use crate::fs::file::{DirContext, DirEntry, File, FileOps, RwFlags, WRITE_CHUNK};
use crate::fs::inode::{FileType, Inode, InodeRef};
use crate::fs::iov_iter::{IovDest, IovSource};
use crate::io::poll::{DEFAULT_POLLMASK, POLLIN, POLLRDNORM, PollTable};
use crate::task::Pid;
use crate::task::tasklist::TaskRef;
use crate::util::kalloc::try_arc;

use super::*;

/// Procfs file operations
pub struct ProcfsFileOps;

impl FileOps for ProcfsFileOps {
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }

    /// No procfs file maps (its readers may take the mmap_lock a fault
    /// holds): proc_dir_entry files fail in pde_mmap (EIO), per-process
    /// and sysctl files have no mmap (ENODEV)
    fn mmap(
        &self,
        file: &File,
        _req: &crate::fs::MmapReq,
    ) -> Result<crate::fs::MmapSpec, KernelError> {
        let pde = file.get_inode().is_some_and(|i| {
            matches!(
                i.data::<ProcfsInodeData>(),
                Some(ProcfsInodeData::File { .. } | ProcfsInodeData::NetFile { .. })
            )
        });
        Err(if pde {
            KernelError::Io
        } else {
            KernelError::NoDevice
        })
    }

    /// A mount table is readable, and POLLERR|POLLPRI once after each
    /// change of its namespace's mounts (Linux mounts_poll); the rest
    /// DEFAULT_POLLMASK (vfs_poll)
    fn poll(&self, file: &File, pt: Option<&mut PollTable<'_>>) -> u16 {
        use core::sync::atomic::Ordering;
        if proc_poll(file) != ProcPoll::Mounts {
            return DEFAULT_POLLMASK;
        }
        let Some(po) = proc_open(file) else {
            return POLLIN | POLLRDNORM;
        };
        let Some(MntOpen { view, seen }) = po.mnt.as_ref() else {
            return POLLIN | POLLRDNORM;
        };
        let ev = &view.ns.events;
        if let Some(pt) = pt {
            pt.poll_wait(&ev.poll);
        }
        let event = ev.event();
        let mut res = POLLIN | POLLRDNORM;
        if seen.swap(event, Ordering::AcqRel) != event {
            res |= crate::io::poll::POLLERR | crate::io::poll::POLLPRI;
        }
        res
    }

    fn f_mode(&self, file: &File) -> crate::fs::FMode {
        if proc_poll(file) != ProcPoll::None {
            crate::fs::FMode::CAN_POLL
        } else {
            crate::fs::FMode::empty()
        }
    }

    /// Address-space files check ptrace-read access at open (Linux
    /// proc_mem_open); maps keeps the address
    /// space it was opened on, so a later setuid exec cannot leak
    fn open(&self, file: &File) -> Result<(), KernelError> {
        let inode = file.get_inode().ok_or(KernelError::BadFd)?;
        let mm = match open_check(&inode) {
            Some(OpenCheck::Mm(t)) => mm_access(&t)?,
            None => None,
        };
        // A /proc/<pid>/net file pins its namespace while it lives
        // (Linux seq_open_net: get_proc_net, else ENXIO)
        let net = match net_of(&inode) {
            Some(n) => Some(n.maybe_get().ok_or(KernelError::NoDeviceOrAddress)?),
            None => None,
        };
        let mnt = match proc_poll(file) {
            ProcPoll::Mounts => {
                let view = mnt_view_of(&inode)?;
                let seen = core::sync::atomic::AtomicU64::new(view.ns.events.event());
                Some(MntOpen { view, seen })
            }
            _ => None,
        };
        // A sysctl of a namespace that is going is not opened (Linux
        // proc_sys_open: ENOENT)
        let ctl = sysctl_of(&inode);
        if let Some(e) = &ctl {
            crate::sysctl::open(e)?;
        }
        // A generated file keeps its last generation (seq_file)
        if inode.mode().is_file() && ctl.is_none() && pid_rw_of(&inode).is_none() {
            let po = try_arc(ProcOpen {
                mm,
                mnt,
                net,
                seq: crate::sync::Mutex::new(None),
            })?;
            file.private.call_once(|| po);
        }
        Ok(())
    }

    /// Generate the content and copy it from the offset on (Linux
    /// seq_read_iter / proc_sys_read); no FMODE_NOWAIT: RWF_NOWAIT is
    /// EOPNOTSUPP
    fn read_iter(
        &self,
        file: &File,
        to: &mut IovDest<'_>,
        at: Option<u64>,
        rw: RwFlags,
    ) -> Result<usize, KernelError> {
        if rw.nowait() {
            return Err(KernelError::OperationNotSupported);
        }
        let pos = at.unwrap_or_else(|| file.get_pos());
        // A sysctl read is checked first (Linux proc_sys_call_handler:
        // sysctl_perm MAY_READ); a numeric one reads only from offset 0
        // (do_proc_dointvec: *ppos on a read is EOF), a text one from
        // any (proc_dostring)
        if let Some(c) = file.get_inode().and_then(|i| sysctl_of(&i)) {
            crate::sysctl::call_check(&c, false)?;
            if pos != 0 && !c.is_text() {
                return Ok(0);
            }
        }
        let n = match proc_open(file) {
            Some(po) => seq_read(file, &po, to, pos)?,
            None => {
                let content = proc_content(file)?;
                copy_from(&content, to, pos)?
            }
        };
        if at.is_none() {
            file.advance_pos(n as u64);
        }
        Ok(n)
    }

    /// Writes reach writable `/proc/<pid>/*` files (`PidRw`) and `/proc/sys`
    /// sysctls, at `at` or the file position (Linux proc_sys_write: iocb->ki_pos;
    /// `PidRw` handlers match Linux fs/proc/base.c and do not advance `*ppos`).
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
        if let Some((p, kind)) = pid_rw_of(&inode) {
            let pos = at.unwrap_or_else(|| file.get_pos());
            return write_pid_rw(&p.task().ok_or(KernelError::NoProcess)?, kind, from, pos);
        }
        let ctl = sysctl_of(&inode).ok_or(KernelError::Io)?;
        crate::sysctl::call_check(&ctl, true)?;
        let mut buf = crate::util::kmem::try_vec(from.len().min(WRITE_CHUNK), 0u8)?;
        // Whole or EFAULT (Linux proc_sys_call_handler)
        from.copy_from_full(&mut buf)?;
        let n = crate::sysctl::write(&ctl, &buf, at.unwrap_or_else(|| file.get_pos()))?;
        if at.is_none() {
            file.advance_pos(n as u64);
        }
        Ok(n)
    }

    fn readdir(&self, file: &File, ctx: &mut DirContext<'_>) -> Result<(), KernelError> {
        let inode = file.get_inode().ok_or(KernelError::BadFd)?;

        if !inode.mode().is_dir() {
            return Err(KernelError::NotDirectory);
        }

        // What the directory is, copied out (the static children by a
        // shared reference): entries are emitted, and TASKLIST taken,
        // with the inode data's spin lock released
        enum Dir {
            Static(Arc<BTreeMap<String, InodeRef>>),
            Pid(ProcPid),
            Ns(ProcPid),
            Fd(ProcPid),
            Task(ProcPid),
            Fdinfo(ProcPid),
            Net(ProcPid),
            Sysctl(
                &'static str,
                Option<proc_sysctl::NetDir>,
                Option<crate::net::sysctl::Sel>,
            ),
        }
        let kind = match inode.data::<ProcfsInodeData>().ok_or(KernelError::Io)? {
            ProcfsInodeData::Directory { children } => {
                let Some(map) = children.lock().clone() else {
                    return Err(KernelError::Io);
                };
                Dir::Static(map)
            }
            ProcfsInodeData::PidDirectory { pid, .. } => Dir::Pid(pid.clone()),
            ProcfsInodeData::PidNsDirectory { pid } => Dir::Ns(pid.clone()),
            ProcfsInodeData::PidFdDirectory { pid } => Dir::Fd(pid.clone()),
            ProcfsInodeData::PidTaskDirectory { pid } => Dir::Task(pid.clone()),
            ProcfsInodeData::PidFdinfoDirectory { pid } => Dir::Fdinfo(pid.clone()),
            ProcfsInodeData::PidNetDirectory { pid } => Dir::Net(pid.clone()),
            ProcfsInodeData::SysctlDir { dir, net, sel } => {
                Dir::Sysctl(dir, net.clone(), sel.clone())
            }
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
            | ProcfsInodeData::Sysctl { .. } => return Err(KernelError::NotDirectory),
        };

        // A reaped task's directory lists nothing, not even "." (Linux
        // proc_pident_readdir: ENOENT)
        let task = match &kind {
            Dir::Static(_) | Dir::Sysctl(..) => None,
            Dir::Pid(p) | Dir::Ns(p) | Dir::Fd(p) | Dir::Task(p) | Dir::Fdinfo(p) | Dir::Net(p) => {
                Some(p.task().ok_or(KernelError::NotFound)?)
            }
        };
        let task = task.as_ref();

        // Emit "." and ".."
        let should_continue = ctx.emit(DirEntry {
            ino: inode.ino,
            file_type: FileType::Directory,
            name: Vec::from(b"."),
        });

        if !should_continue {
            return Ok(());
        }

        let parent_ino = file
            .dentry
            .get_parent()
            .and_then(|p| p.get_inode())
            .map(|i| i.ino)
            .unwrap_or(inode.ino);

        let should_continue = ctx.emit(DirEntry {
            ino: parent_ino,
            file_type: FileType::Directory,
            name: Vec::from(b".."),
        });

        if !should_continue {
            return Ok(());
        }

        match kind {
            Dir::Static(children) => {
                let pidonly = children.contains_key("version")
                    && opts::with(&inode, |o| o.pidonly()).unwrap_or(false);
                // Emit static children
                for (name, child_inode) in children.iter().filter(|_| !pidonly) {
                    let file_type = child_inode.mode().file_type().unwrap_or(FileType::Regular);

                    let should_continue = ctx.emit(DirEntry {
                        ino: child_inode.ino,
                        file_type,
                        name: Vec::from(name.as_bytes()),
                    });

                    if !should_continue {
                        return Ok(());
                    }
                }

                // /proc root (has "version"): "self", then the PIDs
                if children.contains_key("version") {
                    let me = DirEntry {
                        ino: pid_ino(0, 999),
                        file_type: FileType::Symlink,
                        name: Vec::from(b"self"),
                    };
                    if !ctx.emit(me) {
                        return Ok(());
                    }
                    readdir_emit_pids(&inode, ctx)?;
                }
            }
            Dir::Pid(_) => readdir_emit_pid_entries(task.map_or(0, |t| t.tid()), ctx)?,
            Dir::Ns(_) => readdir_emit_ns_entries(task.map_or(0, |t| t.tid()), ctx)?,
            Dir::Fd(_) => readdir_emit_fd_entries(task, ctx)?,
            Dir::Task(_) => {
                let Some(t) = task else {
                    return Ok(());
                };
                for (_, tid, nr) in group_threads(t, &opts::pid_ns(&inode)) {
                    let e = DirEntry {
                        ino: pid_ino(tid, 0),
                        file_type: FileType::Directory,
                        name: Vec::from(alloc::format!("{nr}").as_bytes()),
                    };
                    if !ctx.emit(e) {
                        break;
                    }
                }
            }
            Dir::Fdinfo(_) => readdir_emit_fdinfo_entries(task, ctx)?,
            Dir::Net(_) => {
                if let Some(t) = task {
                    proc_net::readdir(t, ctx)?;
                }
            }
            Dir::Sysctl(path, net, sel) => {
                proc_sysctl::readdir(file, &inode, path, net.as_ref(), sel.as_ref(), ctx)?
            }
        }

        Ok(())
    }
}

/// First readdir position of the PID entries in /proc (Linux
/// FIRST_PROCESS_ENTRY): the static entries sit below it
pub(super) const PID_POS: u64 = 256;

/// Emit PID directory entries for /proc readdir: the processes visible
/// in the mount's pid namespace, by their numbers there; a process's
/// position is PID_POS + that number (Linux proc_pid_readdir, next_tgid),
/// stable while others exit
pub(super) fn readdir_emit_pids(root: &Inode, ctx: &mut DirContext<'_>) -> Result<(), KernelError> {
    let ns = opts::pid_ns(root);
    // Each group leader, by its number in ns, gathered with no
    // allocation under TASKLIST (references dropped after it)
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

    // hidepid=invisible: other users' processes are left out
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

/// Emit entries for /proc/<pid>/ directory
pub(super) fn readdir_emit_pid_entries(
    pid: Pid,
    ctx: &mut DirContext<'_>,
) -> Result<(), KernelError> {
    // Emit "ns" subdirectory
    let should_continue = ctx.emit(DirEntry {
        ino: pid_ino(pid, 1),
        file_type: FileType::Directory,
        name: Vec::from(b"ns"),
    });

    if !should_continue {
        return Ok(());
    }

    // Emit "fd" subdirectory
    let should_continue = ctx.emit(DirEntry {
        ino: pid_ino(pid, 100),
        file_type: FileType::Directory,
        name: Vec::from(b"fd"),
    });

    if !should_continue {
        return Ok(());
    }

    if !ctx.emit(DirEntry {
        ino: pid_ino(pid, 120),
        file_type: FileType::Directory,
        name: Vec::from(&b"task"[..]),
    }) {
        return Ok(());
    }

    if !ctx.emit(DirEntry {
        ino: pid_ino(pid, proc_net::NET_DIR_INO),
        file_type: FileType::Directory,
        name: Vec::from(&b"net"[..]),
    }) {
        return Ok(());
    }

    // Emit "fdinfo" subdirectory
    let should_continue = ctx.emit(DirEntry {
        ino: pid_ino(pid, 101),
        file_type: FileType::Directory,
        name: Vec::from(b"fdinfo"),
    });

    if !should_continue {
        return Ok(());
    }

    for (name, off, _) in PID_RW_FILES {
        if !ctx.emit(DirEntry {
            ino: pid_ino(pid, *off),
            file_type: FileType::Regular,
            name: Vec::from(name.as_bytes()),
        }) {
            return Ok(());
        }
    }

    for (name, off, _) in PID_LINKS {
        let more = ctx.emit(DirEntry {
            ino: pid_ino(pid, *off),
            file_type: FileType::Symlink,
            name: Vec::from(name.as_bytes()),
        });
        if !more {
            return Ok(());
        }
    }
    for (name, off, _, _) in PID_FILES {
        let more = ctx.emit(DirEntry {
            ino: pid_ino(pid, *off),
            file_type: FileType::Regular,
            name: Vec::from(name.as_bytes()),
        });
        if !more {
            return Ok(());
        }
    }

    Ok(())
}

/// Emit entries for /proc/<pid>/ns/ directory
pub(super) fn readdir_emit_ns_entries(
    pid: Pid,
    ctx: &mut DirContext<'_>,
) -> Result<(), KernelError> {
    // Emit all namespace files
    for ns_type in NamespaceType::all() {
        let should_continue = ctx.emit(DirEntry {
            ino: pid_ino(pid, ns_type.offset()),
            file_type: FileType::Symlink,
            name: Vec::from(ns_type.as_str().as_bytes()),
        });

        if !should_continue {
            break;
        }
    }

    Ok(())
}

/// Emit entries for /proc/<pid>/fd/ directory
pub(super) fn readdir_emit_fd_entries(
    t: Option<&TaskRef>,
    ctx: &mut DirContext<'_>,
) -> Result<(), KernelError> {
    let Some(t) = t else {
        return Ok(());
    };
    // Its tid only numbers the inodes
    let pid = t.tid();

    let Some(files) = task_files(t) else {
        return Ok(());
    };
    // One descriptor per table lock hold, emitted after it (Linux
    // proc_readfd_common: fget_task_next)
    let fds = core::iter::successors(files.lock().next_installed(0), |&fd| {
        files.lock().next_installed(fd.index()? + 1)
    });

    // Emit all FD symlinks
    for fd in fds {
        let n = fd.raw() as u64;
        let name = alloc::format!("{}", fd);
        // Position fd + 2, after "." and ".." (Linux proc_readfd_common)
        let should_continue = ctx.emit_at(
            n + 2,
            DirEntry {
                ino: pid_ino(pid, FD_INO + n),
                file_type: FileType::Symlink,
                name: Vec::from(name.as_bytes()),
            },
        );

        if !should_continue {
            break;
        }
    }

    Ok(())
}

/// Emit entries for /proc/<pid>/fdinfo/ directory
pub(super) fn readdir_emit_fdinfo_entries(
    t: Option<&TaskRef>,
    ctx: &mut DirContext<'_>,
) -> Result<(), KernelError> {
    let Some(t) = t else {
        return Ok(());
    };
    // Its tid only numbers the inodes
    let pid = t.tid();

    let Some(files) = task_files(t) else {
        return Ok(());
    };
    // One descriptor per table lock hold, emitted after it (Linux
    // proc_readfd_common: fget_task_next)
    let fds = core::iter::successors(files.lock().next_installed(0), |&fd| {
        files.lock().next_installed(fd.index()? + 1)
    });

    // Emit all fdinfo files
    for fd in fds {
        let n = fd.raw() as u64;
        let name = alloc::format!("{}", fd);
        // Position fd + 2, after "." and ".." (Linux proc_readfd_common)
        let should_continue = ctx.emit_at(
            n + 2,
            DirEntry {
                ino: pid_ino(pid, FDINFO_INO + n),
                file_type: FileType::Regular,
                name: Vec::from(name.as_bytes()),
            },
        );

        if !should_continue {
            break;
        }
    }

    Ok(())
}

/// Static procfs file ops
pub static PROCFS_FILE_OPS: ProcfsFileOps = ProcfsFileOps;
