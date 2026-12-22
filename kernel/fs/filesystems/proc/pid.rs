//! Per-PID `/proc/<pid>/*` entry generators, read/write handlers, and open
//! state (Linux `fs/proc/base.c`).

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use crate::fs::KernelError;
use crate::fs::file::File;
use crate::fs::inode::{Inode, InodeMode, InodeRef};
use crate::fs::iov_iter::IovSource;
use crate::ns::PidNamespace;
use crate::task::tasklist::TaskRef;

use super::*;

// ============================================================================
// Per-PID Inode Creation Helpers
// ============================================================================

/// The live threads of task `t`'s process visible in `ns`: each one
/// (its address, only to compare), its tid and its number in `ns`
pub(super) fn group_threads(
    t: &crate::task::Task,
    ns: &PidNamespace,
) -> Vec<(*const crate::task::Task, crate::task::Tid, u32)> {
    crate::task::tasklist::GlobalTaskTable::collect_group(t, |_, x| {
        if x.is_zombie() {
            return None;
        }
        let nr = x.thread_pid()?.nr_in(ns)?;
        Some((core::ptr::from_ref(x.task), x.task.tid(), nr))
    })
}

/// A procfs directory inode (r-xr-xr-x, root) with `data`
pub(super) fn create_dir_inode(
    parent: &Inode,
    ino: u64,
    data: ProcfsInodeData,
) -> Result<InodeRef, KernelError> {
    let sb = parent.superblock().expect("superblock dropped");
    let inode = Inode::alloc(
        Inode::new(
            ino,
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
    set_data(&inode, data)?;
    Ok(inode)
}

/// A procfs file inode (root's) with `mode` and `data`
pub(super) fn create_file_inode(
    parent: &Inode,
    ino: u64,
    mode: InodeMode,
    data: ProcfsInodeData,
) -> Result<InodeRef, KernelError> {
    let sb = parent.superblock().ok_or(KernelError::Io)?;
    let mut init = Inode::new(
        ino,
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
    set_data(&inode, data)?;
    Ok(inode)
}

pub(super) fn create_pid_dir_inode(parent: &Inode, pid: ProcPid) -> Result<InodeRef, KernelError> {
    let sb = parent.superblock().expect("superblock dropped");
    let inode = Inode::alloc(
        Inode::new(
            pid_ino(pid.ino(), 0),
            InodeMode::directory(0o555), // r-xr-xr-x
            0,                           // uid: root
            0,                           // gid: root
            0,
            current_time(),
            Some(sb),
            &PROCFS_INODE_OPS,
        )
        .with_fop(&PROCFS_FILE_OPS),
    )?;
    set_data(&inode, ProcfsInodeData::new_pid_dir(pid))?;
    Ok(inode)
}

/// Look up entries in /proc/<pid>/
pub(super) fn lookup_pid_entry(
    dir: &Inode,
    p: &ProcPid,
    name: &str,
) -> Result<InodeRef, KernelError> {
    // The task, while its pid names one; its tid only numbers inodes
    let t = p.task().ok_or(KernelError::NotFound)?;
    let pid = t.tid();

    match name {
        "ns" => {
            // Create /proc/<pid>/ns directory
            let sb = dir.superblock().ok_or(KernelError::Io)?;
            let inode = Inode::alloc(
                Inode::new(
                    pid_ino(pid, 1),
                    InodeMode::directory(0o555), // r-xr-xr-x
                    0,
                    0,
                    0,
                    current_time(),
                    Some(sb),
                    &PROCFS_INODE_OPS,
                )
                .with_fop(&PROCFS_FILE_OPS),
            )?;
            set_data(&inode, ProcfsInodeData::new_pid_ns_dir(p.clone()))?;
            Ok(inode)
        }
        "fd" => {
            // Create /proc/<pid>/fd directory
            let sb = dir.superblock().ok_or(KernelError::Io)?;
            let inode = Inode::alloc(
                Inode::new(
                    pid_ino(pid, 100),           // offset 100 for fd dir
                    InodeMode::directory(0o500), // dr-x------ (only owner can read)
                    0,
                    0,
                    0,
                    current_time(),
                    Some(sb),
                    &PROCFS_INODE_OPS,
                )
                .with_fop(&PROCFS_FILE_OPS),
            )?;
            set_data(&inode, ProcfsInodeData::new_pid_fd_dir(p.clone()))?;
            Ok(inode)
        }
        "task" => create_dir_inode(
            dir,
            pid_ino(pid, 120),
            ProcfsInodeData::PidTaskDirectory { pid: p.clone() },
        ),
        // Linux tgid_base_stuff / tid_base_stuff DIR("net")
        "net" => create_dir_inode(
            dir,
            pid_ino(pid, proc_net::NET_DIR_INO),
            ProcfsInodeData::PidNetDirectory { pid: p.clone() },
        ),
        "fdinfo" => {
            // Create /proc/<pid>/fdinfo directory
            let sb = dir.superblock().ok_or(KernelError::Io)?;
            let inode = Inode::alloc(
                Inode::new(
                    pid_ino(pid, 101),           // offset 101 for fdinfo dir
                    InodeMode::directory(0o500), // dr-x------ (only owner can read)
                    0,
                    0,
                    0,
                    current_time(),
                    Some(sb),
                    &PROCFS_INODE_OPS,
                )
                .with_fop(&PROCFS_FILE_OPS),
            )?;
            set_data(&inode, ProcfsInodeData::new_pid_fdinfo_dir(p.clone()))?;
            Ok(inode)
        }
        name if PID_LINKS.iter().any(|(n, _, _)| *n == name) => {
            let &(_, off, target) = PID_LINKS
                .iter()
                .find(|(n, _, _)| *n == name)
                .ok_or(KernelError::NotFound)?;
            let sb = dir.superblock().ok_or(KernelError::Io)?;
            let inode = Inode::alloc(Inode::new(
                pid_ino(pid, off),
                InodeMode::symlink(),
                0,
                0,
                0,
                current_time(),
                Some(sb),
                &PROCFS_INODE_OPS,
            ))?;
            set_data(
                &inode,
                ProcfsInodeData::PidLink {
                    pid: p.clone(),
                    target,
                },
            )?;
            Ok(inode)
        }
        name if pid_rw_file(name).is_some() => {
            let (off, kind) = pid_rw_file(name).ok_or(KernelError::NotFound)?;
            let sb = dir.superblock().ok_or(KernelError::Io)?;
            let (uid, gid) = task_dump_owner(&t, InodeMode::regular(0o644));
            let inode = Inode::alloc(
                Inode::new(
                    pid_ino(pid, off),
                    InodeMode::regular(0o644),
                    uid,
                    gid,
                    0,
                    current_time(),
                    Some(sb),
                    &PROCFS_INODE_OPS,
                )
                .with_fop(&PROCFS_FILE_OPS),
            )?;
            set_data(
                &inode,
                ProcfsInodeData::PidRw {
                    pid: p.clone(),
                    kind,
                },
            )?;
            Ok(inode)
        }
        name if pid_file(name).is_some() => {
            let (off, mode, generator) = pid_file(name).ok_or(KernelError::NotFound)?;
            let sb = dir.superblock().ok_or(KernelError::Io)?;
            let (uid, gid) = task_dump_owner(&t, InodeMode::regular(mode));
            let inode = Inode::alloc(
                Inode::new(
                    pid_ino(pid, off),
                    InodeMode::regular(mode),
                    uid,
                    gid,
                    0,
                    current_time(),
                    Some(sb),
                    &PROCFS_INODE_OPS,
                )
                .with_fop(&PROCFS_FILE_OPS),
            )?;
            set_data(&inode, ProcfsInodeData::new_pid_file(p.clone(), generator))?;
            Ok(inode)
        }
        _ => Err(KernelError::NotFound),
    }
}

/// Look up entries in /proc/<pid>/ns/
pub(super) fn lookup_pid_ns_entry(
    dir: &Inode,
    p: &ProcPid,
    name: &str,
) -> Result<InodeRef, KernelError> {
    // The task, while its pid names one; its tid only numbers inodes
    let t = p.task().ok_or(KernelError::NotFound)?;
    let pid = t.tid();

    // Parse namespace type from name
    let ns_type = NamespaceType::parse(name).ok_or(KernelError::NotFound)?;

    // Create namespace file inode
    let sb = dir.superblock().ok_or(KernelError::Io)?;
    let offset = ns_type.offset();

    // A magic link to the namespace (Linux proc_ns_dir_operations:
    // S_IFLNK | 0777)
    let inode = Inode::alloc(Inode::new(
        pid_ino(pid, offset),
        InodeMode::symlink(),
        0,
        0,
        0,
        current_time(),
        Some(sb),
        &PROCFS_INODE_OPS,
    ))?;
    set_data(&inode, ProcfsInodeData::new_ns_file(p.clone(), ns_type))?;
    Ok(inode)
}

/// The target of /proc/self: the reader's process as the mount's pid
/// namespace numbers it, ENOENT if it is not visible there (Linux
/// proc_self_get_link)
pub(super) fn self_link(inode: &Inode) -> Result<Vec<u8>, KernelError> {
    let ns = opts::pid_ns(inode);
    match crate::task::pid::nr_ns(crate::task::current::current_pid(), &ns) {
        0 => Err(KernelError::NotFound),
        n => Ok(alloc::format!("{n}").into_bytes()),
    }
}

/// [`self_link`] for an RCU walk (Linux proc_self_get_link with a NULL
/// dentry): the mount's pid namespace from the RCU-readable data, the
/// text allocated GFP_ATOMIC, ECHILD if that fails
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

/// /proc/self (resolved at readlink time to the reader's pid)
pub(super) fn create_self_link(parent: &Inode) -> Result<InodeRef, KernelError> {
    let sb = parent.superblock().expect("superblock dropped");
    let inode = Inode::alloc(Inode::new(
        pid_ino(0, 999),
        InodeMode::symlink(),
        0,
        0,
        0,
        current_time(),
        Some(sb),
        &PROCFS_INODE_OPS,
    ))?;
    set_data(&inode, ProcfsInodeData::SelfLink { opts: None })?;
    Ok(inode)
}

/// Target of /proc/<pid>/fd/<fd>: `socket:[ino]`, `pipe:[ino]`,
/// `anon_inode:<name>` for the pseudo filesystems' files, else the path; EACCES without ptrace-read access, checked
/// at each read, not only at lookup in fd/ (Linux proc_pid_readlink,
/// proc_fd_access_allowed)
pub(super) fn fd_link(pid: &ProcPid, fd: i32) -> Result<Vec<u8>, KernelError> {
    let t = link_task(pid)?;
    let table = task_files(&t).ok_or(KernelError::NotFound)?;
    let file = table
        .lock()
        .get(crate::task::Fd::from_raw(fd))
        .ok_or(KernelError::NotFound)?;
    let inode = file.get_inode().ok_or(KernelError::NotFound)?;
    // A pipe, socket, anonymous or namespace file: its pseudo fs's name
    // for it (Linux d_dname); a file of no filesystem (an mqueue) by
    // its dentry's name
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

/// /proc/<pid>/fd/<fd> leads to the open file itself, its pseudo fs
/// path for a pipe, socket or anonymous file (Linux proc_fd_link +
/// nd_jump_link), so a deleted or unnamed one (O_TMPFILE, memfd) can be
/// opened again, a pipe joined, and the walk goes on from a directory;
/// EACCES without ptrace-read access, checked at each follow (Linux
/// proc_pid_get_link, proc_fd_access_allowed); ENOENT once the fd is
/// closed
pub(super) fn fd_jump(pid: &ProcPid, fd: i32) -> Result<crate::fs::Path, KernelError> {
    let t = link_task(pid)?;
    let table = task_files(&t).ok_or(KernelError::NotFound)?;
    let file = table
        .lock()
        .get(crate::task::Fd::from_raw(fd))
        .ok_or(KernelError::NotFound)?;
    file.f_path().ok_or(KernelError::NotFound)
}

/// Look up entries in /proc/<pid>/fd/
pub(super) fn lookup_pid_fd_entry(
    dir: &Inode,
    p: &ProcPid,
    name: &str,
) -> Result<InodeRef, KernelError> {
    // The task, while its pid names one; its tid only numbers inodes
    let t = p.task().ok_or(KernelError::NotFound)?;
    let pid = t.tid();

    // Parse fd number from name
    let fd: i32 = name.parse().map_err(|_| KernelError::NotFound)?;
    if fd < 0 {
        return Err(KernelError::NotFound);
    }

    // The file at the fd, if any
    let file = task_files(&t)
        .and_then(|f| f.lock().get(crate::task::Fd::from_raw(fd)))
        .ok_or(KernelError::NotFound)?;

    // Create symlink inode for /proc/<pid>/fd/<n>
    let sb = dir.superblock().ok_or(KernelError::Io)?;
    let inode = Inode::alloc(Inode::new(
        pid_ino(pid, FD_INO + fd as u64), // fd symlinks
        InodeMode::symlink(),
        0,
        0,
        0,
        current_time(),
        Some(sb),
        &PROCFS_INODE_OPS,
    ))?;
    fd_update_inode(&inode, &file);
    set_data(&inode, ProcfsInodeData::new_fd_symlink(p.clone(), fd))?;
    Ok(inode)
}

/// An fd/ link's mode follows the file's access (Linux
/// tid_fd_update_inode): r-x for reading, -wx for writing, none for a
/// path-only file; an fdinfo/ file keeps its own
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

/// Look up entries in /proc/<pid>/fdinfo/
pub(super) fn lookup_pid_fdinfo_entry(
    dir: &Inode,
    p: &ProcPid,
    name: &str,
) -> Result<InodeRef, KernelError> {
    // The task, while its pid names one; its tid only numbers inodes
    let t = p.task().ok_or(KernelError::NotFound)?;
    let pid = t.tid();

    // Parse fd number from name
    let fd: i32 = name.parse().map_err(|_| KernelError::NotFound)?;
    if fd < 0 {
        return Err(KernelError::NotFound);
    }

    // Verify the FD exists for this task
    let fd_exists =
        task_files(&t).is_some_and(|f| f.lock().get(crate::task::Fd::from_raw(fd)).is_some());
    if !fd_exists {
        return Err(KernelError::NotFound);
    }

    // Create regular file inode for /proc/<pid>/fdinfo/<n>
    let sb = dir.superblock().ok_or(KernelError::Io)?;
    let inode = Inode::alloc(
        Inode::new(
            pid_ino(pid, FDINFO_INO + fd as u64), // fdinfo files
            InodeMode::regular(0o444),            // r--r--r--
            0,
            0,
            0,
            current_time(),
            Some(sb),
            &PROCFS_INODE_OPS,
        )
        .with_fop(&PROCFS_FILE_OPS),
    )?;
    set_data(&inode, ProcfsInodeData::new_fdinfo_file(p.clone(), fd))?;
    Ok(inode)
}

/// /proc/<pid>/fdinfo/<n> (Linux seq_show): position, open flags
/// (O_CLOEXEC added for a close-on-exec descriptor) in octal with a
/// leading 0, the mount id, the inode number; then the file's own lines,
/// a pidfd's pids numbered in the mount's pid namespace `ns`
pub(super) fn gen_fdinfo_content(t: &TaskRef, fd: i32, ns: &PidNamespace) -> Vec<u8> {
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

/// The task `pid` names, if the caller may follow or read its fd/ and
/// ns/ links (Linux proc_fd_access_allowed, proc_ns_get_link /
/// proc_ns_readlink): EACCES once it is gone or without
/// PTRACE_MODE_READ_FSCREDS access
pub(super) fn link_task(pid: &ProcPid) -> Result<TaskRef, KernelError> {
    let t = pid.task().ok_or(KernelError::PermissionDenied)?;
    if !crate::task::ptrace::may_access_task(&t, true) {
        return Err(KernelError::PermissionDenied);
    }
    Ok(t)
}

/// The `ns_type` namespace of the task `pid` names (Linux
/// proc_ns_get_link / proc_ns_readlink: EACCES without ptrace-read
/// access, ENOENT if it has none)
pub(super) fn task_ns(
    pid: &ProcPid,
    ns_type: NamespaceType,
) -> Result<crate::ns::NsRef, KernelError> {
    let t = link_task(pid)?;
    ns_type.get(&t).ok_or(KernelError::NotFound)
}

/// Where the /proc link of the `ns_type` namespace of the task `pid`
/// leads: the namespace's nsfs file (Linux ns_get_path)
pub(super) fn ns_file(
    pid: ProcPid,
    ns_type: NamespaceType,
) -> Result<crate::fs::Path, KernelError> {
    crate::fs::filesystems::pseudo::nsfs::ns_get_path(task_ns(&pid, ns_type)?)
}

/// Generate `/proc/<pid>/oom_score` (`0..=1000`, Linux `proc_oom_score`)
pub(super) fn gen_oom_score(t: &TaskRef) -> Vec<u8> {
    let score = crate::mm::reclaim::oom_kill::proc_oom_score(t);
    alloc::format!("{score}\n").into_bytes()
}

/// Generate content for /proc/<pid>/cgroup
///
/// Returns the cgroup membership for the process.
/// For cgroup v2, this is a single line: "0::<path>\n"
/// The path is relative to the task's cgroup namespace root.
pub(super) fn gen_cgroup_content(t: &TaskRef) -> Vec<u8> {
    // cgroup v2 format: "0::<path>", the path's bytes as they are
    // The "0" indicates the unified hierarchy (cgroup v2)
    // The empty string between colons indicates no named controllers
    let mut output = Vec::from(b"0::".as_slice());
    output.extend_from_slice(&get_task_cgroup_path(t));
    output.push(b'\n');
    output
}

/// Generated files in /proc/<pid>/: name, inode offset, generator
/// Access checks a procfs file needs at open
pub(super) enum OpenCheck {
    /// Address-space file of the task: pin its mm
    Mm(TaskRef),
}

/// The open-time check of `inode`, if any
pub(super) fn open_check(inode: &Inode) -> Option<OpenCheck> {
    match inode.data::<ProcfsInodeData>()? {
        ProcfsInodeData::PidFile {
            pid,
            generator: PidGen::Mm(_),
        } => Some(OpenCheck::Mm(pid.task()?)),
        _ => None,
    }
}

/// Content generator of a per-process file
#[derive(Clone, Copy)]
pub enum PidGen {
    /// World-readable content of the process
    Pub(fn(&TaskRef) -> Vec<u8>),
    /// World-readable content with pids in it, numbered in the mount's
    /// pid namespace (Linux proc_pid_ns(inode->i_sb))
    Ns(fn(&TaskRef, &PidNamespace) -> Vec<u8>),
    /// A mount table of the process (mounts, mountinfo): as `Pub`, and
    /// pollable (Linux mounts_poll)
    Mnt(fn(&mounts::MntView) -> Vec<u8>),
    /// Private content of the address space: open needs ptrace-read
    /// access and pins the mm it reads from (Linux proc_mem_open: an
    /// mm_count reference)
    Mm(fn(&crate::mm::Mm) -> Result<Vec<u8>, KernelError>),
}

/// The address space a /proc/<pid>/ file reads, if the caller may
/// (Linux mm_access): EACCES without ptrace-read access
///
/// Decided and taken under the process's exec_update_lock (read), which
/// exec holds for writing while it installs the new mm and
/// dumpability, so the result is never an mm the check did not cover
/// (Linux mm_access)
pub(super) fn mm_access(t: &TaskRef) -> Result<Option<Arc<crate::mm::Mm>>, KernelError> {
    // The check and the mm it covers under the process's
    // exec_update_lock: no exec of it switches mm or dumpability between;
    // check and mm both of that one pinned task
    let _g = crate::signal::ExecUpdateRead::lock(t);
    if !crate::task::ptrace::may_access_task(t, true) {
        return Err(KernelError::PermissionDenied);
    }
    Ok(task_mm(t))
}

/// An open /proc file (Linux seq_file and the proc private data): the
/// address space it was opened on (maps), and what the last read
/// generated
pub(super) struct ProcOpen {
    pub(super) mm: Option<Arc<crate::mm::Mm>>,
    /// The mount namespace a mounts file was opened on and the number
    /// of its change last reported (Linux proc_mounts.ns,
    /// seq_file.poll_event)
    pub(super) mnt: Option<MntOpen>,
    /// The network namespace a /proc/<pid>/net file was opened on
    /// (Linux seq_net_private.net: an active reference)
    pub(super) net: Option<crate::net::NetRef>,
    /// Held across generation and the copy out, which may fault (Linux
    /// seq_file m->lock); under f_pos_lock for read()
    pub(super) seq: crate::sync::Mutex<Option<SeqBuf>>,
}

/// One generation of a file and where the last read of it ended
pub(super) struct SeqBuf {
    pub(super) data: Vec<u8>,
    pub(super) end: u64,
}

pub(super) fn proc_open(file: &File) -> Option<Arc<ProcOpen>> {
    file.private.get()?.clone().downcast::<ProcOpen>().ok()
}

/// The namespace a /proc/<pid>/net inode is bound to
pub(super) fn net_of(inode: &Inode) -> Option<Arc<crate::net::NetNamespace>> {
    match inode.data::<ProcfsInodeData>()? {
        ProcfsInodeData::NetFile { net, .. } => Some(net.clone()),
        _ => None,
    }
}

/// What a /proc/<pid>/mounts file shows, taken at its open (Linux
/// mounts_open_common: EINVAL without the task)
pub(super) fn mnt_view_of(inode: &Inode) -> Result<mounts::MntView, KernelError> {
    let Some(ProcfsInodeData::PidFile { pid, .. }) = inode.data::<ProcfsInodeData>() else {
        return Err(KernelError::InvalidArgument);
    };
    let t = pid.task().ok_or(KernelError::InvalidArgument)?;
    mounts::task_view(&t)
}

/// An open mounts file's view and the change number of its namespace
/// last reported (Linux proc_mounts, seq_file.poll_event)
pub(super) struct MntOpen {
    pub(super) view: mounts::MntView,
    pub(super) seen: core::sync::atomic::AtomicU64,
}

/// The namespace an open /proc/<pid>/net file pinned
pub(super) fn open_net(file: &File) -> Option<crate::net::NetRef> {
    proc_open(file)?.net.clone()
}

/// Content of a per-process file for this open file (or, with none,
/// checked afresh)
pub(super) fn pid_content(
    file: Option<&File>,
    t: &TaskRef,
    g: PidGen,
) -> Result<Vec<u8>, KernelError> {
    match g {
        PidGen::Pub(f) => Ok(f(t)),
        // The namespace and root taken at open (afresh without a file)
        PidGen::Mnt(f) => {
            if let Some(p) = file.and_then(proc_open)
                && let Some(m) = &p.mnt
            {
                return Ok(f(&m.view));
            }
            Ok(f(&mounts::task_view(t)?))
        }
        PidGen::Ns(f) => {
            let ns = file
                .and_then(File::get_inode)
                .map_or_else(|| crate::ns::INIT_PID_NS.clone(), |i| opts::pid_ns(&i));
            Ok(f(t, &ns))
        }
        PidGen::Mm(f) => {
            let mm = match file.and_then(proc_open) {
                Some(p) => p.mm.clone(),
                None => mm_access(t)?,
            };
            // The open file pins only the struct (mm_count); a read uses
            // the address space only while it still has users, else it
            // reads as empty; once the task is reaped it is ESRCH (Linux
            // m_start: get_proc_task, mmget_not_zero)
            if !alive(t) {
                return Err(KernelError::NoProcess);
            }
            let users = mm.as_ref().and_then(crate::mm::mmget_not_zero);
            let Some(m) = users else {
                return Ok(Vec::new());
            };
            // The generator takes the mmap_lock itself, for as long as it
            // needs (a remote read faults with it released)
            f(&m)
        }
    }
}

/// Generated files in /proc/<pid>/: name, inode offset, mode (Linux
/// fs/proc/base.c tgid_base_stuff), generator
pub(super) const PID_FILES: &[(&str, u64, u16, PidGen)] = &[
    ("cgroup", 102, 0o444, PidGen::Pub(gen_cgroup_content)),
    ("maps", 103, 0o444, PidGen::Mm(task_mmu::gen_maps)),
    ("smaps", 122, 0o444, PidGen::Mm(task_mmu::gen_smaps)),
    (
        "smaps_rollup",
        123,
        0o444,
        PidGen::Mm(task_mmu::gen_smaps_rollup),
    ),
    ("status", 105, 0o444, PidGen::Ns(array::gen_status)),
    ("stat", 106, 0o444, PidGen::Ns(array::gen_stat)),
    ("cmdline", 107, 0o444, PidGen::Pub(array::gen_cmdline)),
    ("environ", 108, 0o400, PidGen::Mm(array::gen_environ)),
    ("mounts", 109, 0o444, PidGen::Mnt(mounts::show_mounts)),
    ("mountinfo", 110, 0o444, PidGen::Mnt(mounts::show_mountinfo)),
    ("oom_score", 111, 0o444, PidGen::Pub(gen_oom_score)),
];

/// How a /proc file polls (Linux: which fops it has)
#[derive(PartialEq)]
pub(super) enum ProcPoll {
    /// No poll: proc dirs, per-process files, fdinfo, ns, fail-nth
    None,
    /// DEFAULT_POLLMASK: proc_dir_entry files (proc_reg_poll), sysctls
    /// (proc_sys_poll)
    Default,
    /// mounts, mountinfo (mounts_poll)
    Mounts,
}

pub(super) fn proc_poll(file: &File) -> ProcPoll {
    let Some(inode) = file.get_inode() else {
        return ProcPoll::None;
    };
    match inode.data::<ProcfsInodeData>() {
        Some(
            ProcfsInodeData::File { .. }
            | ProcfsInodeData::NetFile { .. }
            | ProcfsInodeData::Sysctl { .. },
        ) => ProcPoll::Default,
        Some(ProcfsInodeData::PidFile {
            generator: PidGen::Mnt(_),
            ..
        }) => ProcPoll::Mounts,
        _ => ProcPoll::None,
    }
}

/// Kind of writable `/proc/<pid>/*` file
#[derive(Clone, Copy, Debug)]
pub enum PidRwKind {
    FailNth,
    LoginUid,
    OomScoreAdj,
    Comm,
    UidMap,
    GidMap,
    Setgroups,
}

/// Writable per-process files: name, inode offset, kind
pub(super) const PID_RW_FILES: &[(&str, u64, PidRwKind)] = &[
    ("fail-nth", 113, PidRwKind::FailNth),
    ("loginuid", 114, PidRwKind::LoginUid),
    ("oom_score_adj", 115, PidRwKind::OomScoreAdj),
    ("comm", 116, PidRwKind::Comm),
    ("uid_map", 117, PidRwKind::UidMap),
    ("gid_map", 118, PidRwKind::GidMap),
    ("setgroups", 119, PidRwKind::Setgroups),
];

pub(super) fn pid_rw_file(name: &str) -> Option<(u64, PidRwKind)> {
    PID_RW_FILES
        .iter()
        .find(|(n, _, _)| *n == name)
        .map(|&(_, off, kind)| (off, kind))
}

/// The process and kind of a writable `/proc/<pid>/*` inode
pub(super) fn pid_rw_of(inode: &Inode) -> Option<(ProcPid, PidRwKind)> {
    match inode.data::<ProcfsInodeData>()? {
        ProcfsInodeData::PidRw { pid, kind } => Some((pid.clone(), *kind)),
        _ => None,
    }
}

/// Read content of a writable `/proc/<pid>/*` file
pub(super) fn read_pid_rw(t: &TaskRef, kind: PidRwKind) -> Vec<u8> {
    use core::sync::atomic::Ordering;
    match kind {
        PidRwKind::FailNth => {
            let n = t.fail_nth.load(Ordering::Relaxed);
            alloc::format!("{n}\n").into_bytes()
        }
        PidRwKind::LoginUid => {
            // Linux proc_loginuid_read: decimal u32 with NO trailing newline
            let uid = t.loginuid.load(Ordering::Relaxed);
            alloc::format!("{uid}").into_bytes()
        }
        PidRwKind::OomScoreAdj => {
            let adj = crate::signal::get_task_signal_struct(t).map_or(0, |s| s.oom_score_adj());
            alloc::format!("{adj}\n").into_bytes()
        }
        PidRwKind::Comm => {
            let comm = t.task_lock().comm();
            let end = comm.iter().position(|&b| b == 0).unwrap_or(comm.len());
            let mut out = Vec::with_capacity(end + 1);
            out.extend_from_slice(&comm[..end]);
            out.push(b'\n');
            out
        }
        PidRwKind::UidMap => task_user_ns(t).format_id_map(&crate::ns::current_user_ns(), false),
        PidRwKind::GidMap => task_user_ns(t).format_id_map(&crate::ns::current_user_ns(), true),
        PidRwKind::Setgroups => {
            if task_user_ns(t).setgroups_denied() {
                b"deny\n".to_vec()
            } else {
                b"allow\n".to_vec()
            }
        }
    }
}

/// Target task's user namespace (taken safely under `task_lock`)
pub(super) fn task_user_ns(t: &TaskRef) -> Arc<crate::ns::UserNamespace> {
    t.task_lock()
        .nsproxy()
        .map(|ns| ns.user_ns.clone())
        .unwrap_or_else(|| crate::ns::INIT_USER_NS.clone())
}

/// Write handler for writable `/proc/<pid>/*` files
pub(super) fn write_pid_rw(
    t: &TaskRef,
    kind: PidRwKind,
    from: &mut IovSource<'_>,
    pos: u64,
) -> Result<usize, KernelError> {
    use core::sync::atomic::Ordering;
    // Linux proc_loginuid_write checks self-only (EPERM) and *ppos != 0
    // (EINVAL) before touching the user buffer.
    if matches!(kind, PidRwKind::LoginUid) {
        if t.tid() != crate::task::current::current_tid() {
            return Err(KernelError::NotPermitted);
        }
        if pos != 0 {
            return Err(KernelError::InvalidArgument);
        }
    }
    if matches!(
        kind,
        PidRwKind::UidMap | PidRwKind::GidMap | PidRwKind::Setgroups
    ) && pos != 0
    {
        return Err(KernelError::InvalidArgument);
    }
    let len = from.len();
    if matches!(kind, PidRwKind::Comm) {
        if len == 0 {
            return Ok(0);
        }
        // Linux comm_write: any thread in the same thread group may write.
        if t.pid != crate::task::current::current_pid() {
            return Err(KernelError::InvalidArgument);
        }
        // Linux comm_write copies up to TASK_COMM_LEN - 1 (15) bytes without
        // stripping '\n' (stopping only at NUL) and returns the full `len`.
        let copy_len = len.min(15);
        let mut comm = [0u8; 16];
        from.copy_from(&mut comm[..copy_len])?;
        if let Some(nul) = comm[..copy_len].iter().position(|&b| b == 0) {
            comm[nul..].fill(0);
        }
        t.task_lock().set_comm(comm);
        return Ok(len);
    }
    let max_len = match kind {
        PidRwKind::UidMap | PidRwKind::GidMap => crate::mm::PAGE_SIZE as usize,
        _ => 32,
    };
    if len == 0 || len > max_len {
        return Err(KernelError::InvalidArgument);
    }
    let mut kbuf = crate::util::kmem::try_vec(len, 0u8)?;
    from.copy_from_full(&mut kbuf)?;
    let text = core::str::from_utf8(&kbuf)
        .map_err(|_| KernelError::InvalidArgument)?
        .trim_end_matches('\0');
    match kind {
        PidRwKind::FailNth => {
            let text = text.strip_suffix('\n').unwrap_or(text);
            let n = match text.strip_prefix("0x") {
                Some(h) => u32::from_str_radix(h, 16),
                None => text.parse::<u32>(),
            }
            .map_err(|_| KernelError::InvalidArgument)?;
            t.fail_nth.store(n, Ordering::Relaxed);
            Ok(len)
        }
        PidRwKind::LoginUid => {
            // Linux proc_loginuid_write + audit_set_loginuid_perm
            let uid = text
                .strip_suffix('\n')
                .unwrap_or(text)
                .parse::<u32>()
                .map_err(|_| KernelError::InvalidArgument)?;
            let cur = t.loginuid.load(Ordering::Relaxed);
            if cur != u32::MAX && !crate::task::capable(crate::task::CAP_AUDIT_CONTROL) {
                return Err(KernelError::NotPermitted);
            }
            t.loginuid.store(uid, Ordering::Relaxed);
            Ok(len)
        }
        PidRwKind::OomScoreAdj => {
            // Linux oom_score_adj_write + __set_oom_adj
            let val = text
                .trim()
                .parse::<i16>()
                .map_err(|_| KernelError::InvalidArgument)?;
            let sig = crate::signal::get_task_signal_struct(t).ok_or(KernelError::NoProcess)?;
            let priv_ok = crate::task::capable(crate::task::CAP_SYS_RESOURCE);
            sig.set_oom_score_adj(val, priv_ok)?;
            Ok(len)
        }
        PidRwKind::UidMap | PidRwKind::GidMap => {
            task_user_ns(t).write_id_map(text, matches!(kind, PidRwKind::GidMap))?;
            Ok(len)
        }
        PidRwKind::Setgroups => {
            task_user_ns(t).write_setgroups(text)?;
            Ok(len)
        }
        PidRwKind::Comm => unreachable!(),
    }
}

/// What a per-process symlink names (Linux proc_exe_link,
/// proc_cwd_link, proc_root_link)
#[derive(Clone, Copy, Debug)]
pub enum PidLinkKind {
    Exe,
    Cwd,
    Root,
}

/// Per-process symlinks: name, inode offset, what they name
pub(super) const PID_LINKS: &[(&str, u64, PidLinkKind)] = &[
    ("exe", 104, PidLinkKind::Exe),
    ("cwd", 111, PidLinkKind::Cwd),
    ("root", 112, PidLinkKind::Root),
];

pub(super) fn pid_file(name: &str) -> Option<(u64, u16, PidGen)> {
    PID_FILES
        .iter()
        .find(|(n, _, _, _)| *n == name)
        .map(|&(_, off, mode, g)| (off, mode, g))
}

/// Owner of a /proc/<pid> inode of `mode` (Linux task_dump_owner): a
/// kernel thread's are root's; else the task's euid/egid (its
/// credentials read under RCU), but for anything other than a
/// world-readable and -searchable directory root's while it is not
/// dumpable or has no address space (task_lock). No sleeping lock: an
/// RCU walk asks too.
pub(super) fn task_dump_owner(t: &crate::task::Task, mode: InodeMode) -> (u32, u32) {
    if t.has_flag(crate::task::pf::KTHREAD) {
        return (0, 0);
    }
    let (uid, gid) = {
        let g = crate::sync::rcu::read_lock();
        let c = t.cred_rcu(&g);
        (c.euid, c.egid)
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

/// The process a per-process file belongs to
pub(super) fn pid_file_pid(inode: &Inode) -> Option<TaskRef> {
    match inode.data::<ProcfsInodeData>()? {
        ProcfsInodeData::PidFile { pid, .. } | ProcfsInodeData::PidRw { pid, .. } => pid.task(),
        _ => None,
    }
}

/// What /proc/<pid>/cwd, root or exe names: the task's fs pwd or root
/// (ENOENT for a task without one), its executable (through
/// mm_access, so the check and the image it reveals are one:
/// exec_update_lock read; ENOENT for a kernel thread); EACCES without
/// ptrace-read access (Linux proc_fd_access_allowed). readlink shows it
/// as the reader names it, a follow jumps to it. An exec resolving
/// /proc/self/exe (busybox re-execs itself) holds only cred_guard while
/// it walks paths: it takes exec_update for writing later, in
/// exec_replace_image.
pub(super) fn pid_link_path(t: &TaskRef, k: PidLinkKind) -> Result<crate::fs::Path, KernelError> {
    if !crate::task::ptrace::may_access_task(t, true) {
        return Err(KernelError::PermissionDenied);
    }
    match k {
        PidLinkKind::Cwd | PidLinkKind::Root => {
            let fs = crate::fs::get_task_fs(t).ok_or(KernelError::NotFound)?;
            Ok(if matches!(k, PidLinkKind::Root) {
                fs.get_root()
            } else {
                fs.get_pwd()
            })
        }
        PidLinkKind::Exe => {
            let mm = mm_access(t)?.ok_or(KernelError::NotFound)?;
            let exe = mm.mmap_read_killable()?.exe();
            exe.ok_or(KernelError::NotFound)
        }
    }
}

/// The cgroup path of task `t`, seen from the reader's cgroup namespace
pub(super) fn get_task_cgroup_path(t: &TaskRef) -> Vec<u8> {
    use crate::ns::INIT_CGROUP_NS;

    // Get the task's cgroup
    let task_cgroup = t.cgroup.lock().clone();

    let Some(cgroup) = task_cgroup else {
        // Task not in any cgroup - return root
        return Vec::from(b"/".as_slice());
    };

    // Seen from the reader's cgroup namespace (Linux proc_cgroup_show:
    // current->nsproxy->cgroup_ns)
    let cgroup_ns = crate::task::current::current()
        .nsproxy()
        .map_or_else(|| INIT_CGROUP_NS.clone(), |ns| ns.cgroup_ns.clone());
    cgroup_ns.translate_path(&cgroup)
}

/// The content of the procfs file `file` (Linux: its show() / sysctl
/// handler output).
pub(super) fn proc_content(file: &File) -> Result<Vec<u8>, KernelError> {
    let inode = file.get_inode().ok_or(KernelError::BadFd)?;
    // A per-process file of a reaped task reads ESRCH (Linux
    // proc_single_show: get_pid_task fails)
    let task = |p: &ProcPid| p.task().ok_or(KernelError::NoProcess);
    Ok(
        match inode.data::<ProcfsInodeData>().ok_or(KernelError::Io)? {
            // A mounts file shows what its open took, the task gone or not
            // (Linux mounts_open_common pins the namespace and root)
            ProcfsInodeData::PidFile {
                generator: PidGen::Mnt(f),
                ..
            } if proc_open(file).is_some_and(|p| p.mnt.is_some()) => {
                let p = proc_open(file).ok_or(KernelError::Io)?;
                p.mnt.as_ref().map_or_else(Vec::new, |m| f(&m.view))
            }
            ProcfsInodeData::PidFile { pid, generator } => {
                return pid_content(Some(file), &task(pid)?, *generator);
            }
            ProcfsInodeData::File {
                generator: ContentGenerator::Plain(g),
            } => g(),
            ProcfsInodeData::File {
                generator: ContentGenerator::Opener(g),
            } => g(file),
            // A namespace file has no read (Linux ns_file_operations)
            ProcfsInodeData::NamespaceFile { .. } => return Err(KernelError::InvalidArgument),
            ProcfsInodeData::FdinfoFile { pid, fd } => {
                gen_fdinfo_content(&task(pid)?, *fd, &opts::pid_ns(&inode))
            }
            ProcfsInodeData::Sysctl { ctl } => crate::sysctl::read(ctl)?,
            ProcfsInodeData::PidRw { pid, kind } => read_pid_rw(&task(pid)?, *kind),
            // The namespace the open pinned (Linux seq_file_net): every
            // open of a net file pins one or fails with ENXIO
            ProcfsInodeData::NetFile { generator, .. } => {
                let n = open_net(file).ok_or(KernelError::NoDeviceOrAddress)?;
                generator(&n)
            }
            ProcfsInodeData::FdSymlink { .. }
            | ProcfsInodeData::PidLink { .. }
            | ProcfsInodeData::SelfLink { .. }
            | ProcfsInodeData::FixedLink(_) => return Err(KernelError::Io),
            ProcfsInodeData::Directory { .. }
            | ProcfsInodeData::PidDirectory { .. }
            | ProcfsInodeData::PidTaskDirectory { .. }
            | ProcfsInodeData::PidNsDirectory { .. }
            | ProcfsInodeData::PidFdDirectory { .. }
            | ProcfsInodeData::PidNetDirectory { .. }
            | ProcfsInodeData::PidFdinfoDirectory { .. }
            | ProcfsInodeData::SysctlDir { .. } => return Err(KernelError::IsDirectory),
        },
    )
}

/// Static procfs inode ops
pub static PROCFS_INODE_OPS: ProcfsInodeOps = ProcfsInodeOps;
