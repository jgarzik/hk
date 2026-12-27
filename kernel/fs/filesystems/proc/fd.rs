//! `/proc/<pid>/fd` and `/proc/<pid>/fdinfo` (Linux `fs/proc/fd.c`).

use alloc::string::String;
use alloc::vec::Vec;

use crate::fs::KernelError;
use crate::fs::dentry::LookupBits;
use crate::fs::file::{DirContext, DirEntry, File, FileOps, RwFlags};
use crate::fs::inode::{FileType, Found, Inode, InodeMode, Link, current_time};
use crate::fs::iov_iter::{IovDest, IovSource};
use crate::fs::seq_file::SeqFile;
use crate::ns::PidNamespace;
use crate::task::Cred;
use crate::task::tasklist::TaskRef;
use crate::util::kalloc::try_arc;

use super::base::{link_task, pid_update_inode, task_dump_owner};
use super::pde::emit_dots;
use super::{
    FD_INO, FDINFO_INO, ProcInodeOps, ProcIops, ProcPid, ProcfsInodeData, opts, pid_ino, set_data,
    task_files,
};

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

/// The descriptor an entry of `/proc/<pid>/fd` or `fdinfo` names (Linux
/// `proc_lookupfd_common`: `name_to_int`).
fn fd_of(name: &[u8]) -> Result<i32, KernelError> {
    crate::fs::name::name_to_int(name)
        .and_then(|n| i32::try_from(n).ok())
        .ok_or(KernelError::NotFound)
}

pub(super) struct PidFdDirIops;

impl ProcInodeOps for PidFdDirIops {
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
}

pub(super) static PID_FD_DIR_IOPS: ProcIops<PidFdDirIops> = ProcIops(PidFdDirIops);

pub(super) struct PidFdDirFops;

impl FileOps for PidFdDirFops {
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

pub(super) static PID_FD_DIR_FOPS: PidFdDirFops = PidFdDirFops;

struct PidFdLinkIops;

impl ProcInodeOps for PidFdLinkIops {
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
}

static PID_FD_LINK_IOPS: ProcIops<PidFdLinkIops> = ProcIops(PidFdLinkIops);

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

pub(super) struct PidFdinfoDirIops;

impl ProcInodeOps for PidFdinfoDirIops {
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
}

pub(super) static PID_FDINFO_DIR_IOPS: ProcIops<PidFdinfoDirIops> = ProcIops(PidFdinfoDirIops);

pub(super) struct PidFdinfoDirFops;

impl FileOps for PidFdinfoDirFops {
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

pub(super) static PID_FDINFO_DIR_FOPS: PidFdinfoDirFops = PidFdinfoDirFops;

struct PidFdinfoFileIops;

impl ProcInodeOps for PidFdinfoFileIops {
    fn permission(&self, inode: &Inode, cred: &Cred, mask: u32) -> Result<(), KernelError> {
        proc_fdinfo_permission(inode, cred, mask)
    }
}

static PID_FDINFO_FILE_IOPS: ProcIops<PidFdinfoFileIops> = ProcIops(PidFdinfoFileIops);

struct PidFdinfoFileFops;

impl FileOps for PidFdinfoFileFops {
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

/// Update a `/proc/<pid>/fd/<n>` symlink's mode bits to reflect file open mode.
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
