//! Process file descriptor (pidfd) implementation
//!
//! Provides file descriptor-based process references compatible with Linux pidfd API.
//! Pidfds solve the PID reuse race condition by providing a stable reference to a process.
//!
//! ## Architecture
//!
//! ```text
//! User Process
//!     |
//!     v
//! pidfd_open(pid, flags) -> fd
//!     |
//!     v
//! poll(fd)              -> POLLIN when process exits
//! pidfd_send_signal()   -> Send signal via pidfd
//! waitid(P_PIDFD, fd)   -> Wait for process exit
//! ```
//!
//! ## Key Features
//!
//! - Race-free process references (no PID reuse issues)
//! - Poll support for process exit notification
//! - Signal sending via pidfd
//! - Integration with waitid(P_PIDFD)
//! - CLONE_PIDFD support for automatic pidfd creation

use crate::fs::FileRef;
use crate::util::kalloc::try_arc;
use alloc::sync::Arc;

use crate::fs::KernelError;
use crate::fs::file::{File, FileOps, flags};
use crate::io::poll::{POLLHUP, POLLIN, POLLRDNORM, PollTable};
use crate::task::Pid;

/// Pidfd flags (from Linux uapi)
pub mod pidfd_flags {
    /// Non-blocking mode
    pub const PIDFD_NONBLOCK: u32 = 0o4000; // O_NONBLOCK
    /// A thread's pidfd, any thread's (O_EXCL; Linux 6.9)
    pub const PIDFD_THREAD: u32 = 0o200;
}

/// A pidfd (Linux: the file's private data is the struct pid): a
/// reference to its task's `Pid` (a process's leader, or with
/// PIDFD_THREAD any thread), so a recycled number never names another
/// task
pub struct Pidfd {
    pid: Arc<crate::task::pid::Pid>,
    /// Opened with PIDFD_THREAD (Linux f_flags & PIDFD_THREAD): signals
    /// go to the thread by default
    thread: bool,
}

impl Pidfd {
    /// The process's pid
    pub fn pid(&self) -> Pid {
        Pid::from(self.pid.nr())
    }

    /// Its `Pid`
    pub fn pid_ref(&self) -> &Arc<crate::task::pid::Pid> {
        &self.pid
    }

    /// A thread pidfd (PIDFD_THREAD)
    pub fn thread(&self) -> bool {
        self.thread
    }

    /// Readable once its task exited, its whole group if it leads one;
    /// hung up too once it is released (Linux pidfd_poll)
    pub fn poll(&self, pt: Option<&mut PollTable<'_>>) -> u16 {
        if let Some(poll_table) = pt {
            poll_table.poll_wait(&self.pid.wait_pidfd);
        }
        match crate::task::exit::pidfd_exited(&self.pid) {
            None => POLLIN | POLLRDNORM | POLLHUP,
            Some(true) => POLLIN | POLLRDNORM,
            Some(false) => 0,
        }
    }
}

pub struct PidfdFileOps;

static PIDFD_FOPS: PidfdFileOps = PidfdFileOps;

impl FileOps for PidfdFileOps {
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }

    fn f_mode(&self, _file: &File) -> crate::fs::FMode {
        crate::fs::FMode::CAN_POLL
    }

    fn poll(&self, file: &File, pt: Option<&mut PollTable<'_>>) -> u16 {
        let Some(pidfd) = file.private_ref::<Pidfd>() else {
            return crate::io::poll::POLLERR;
        };
        pidfd.poll(pt)
    }

    fn release(&self, _file: &File) -> Result<(), KernelError> {
        Ok(())
    }
}

/// pidfd_open's pidfd for task `pid` (Linux pidfd_prepare): ESRCH
/// once its task is released, ENOENT for a thread that does not lead
/// its group unless PIDFD_THREAD asks for a thread's
pub fn open_pidfd(pid: Pid, file_flags: u32) -> Result<FileRef, KernelError> {
    // The caller's number (Linux pidfd_open: find_get_pid)
    let nr = u32::try_from(pid).map_err(|_| KernelError::NoProcess)?;
    let p = crate::task::pid::find_vpid(nr).ok_or(KernelError::NoProcess)?;
    let thread = file_flags & pidfd_flags::PIDFD_THREAD != 0;
    {
        // Under RCU, no TASKLIST (Linux pidfd_prepare: pid_has_task
        // PIDTYPE_PID, then PIDTYPE_TGID: the task it names leads its
        // group, which a leader's pid names by its tid)
        let g = crate::sync::rcu::read_lock();
        let t = p.task(&g).ok_or(KernelError::NoProcess)?;
        if !thread && t.tid() != t.pid {
            return Err(KernelError::NotFound);
        }
    }
    pidfd_file(p, file_flags)
}

/// A descriptor (O_CLOEXEC) reserved for a new pidfd file of `pid`,
/// installed by the caller once its number is copied out (Linux
/// pidfd_prepare; fd_install, or put_unused_fd + fput)
pub fn pidfd_prepare(
    pid: Arc<crate::task::pid::Pid>,
) -> Result<(crate::task::fdtable::UnusedFd, FileRef), KernelError> {
    let fd = crate::fs::io::get_unused_fd_flags(crate::task::FD_CLOEXEC)?;
    Ok((fd, pidfd_file(pid, 0)?))
}

/// A pidfd file for `pid` (no check that it names a task: clone's
/// child is not listed yet, Linux PIDFD_STALE)
pub fn pidfd_file(
    pid: Arc<crate::task::pid::Pid>,
    file_flags: u32,
) -> Result<FileRef, KernelError> {
    let thread = file_flags & pidfd_flags::PIDFD_THREAD != 0;
    let pidfd = try_arc(Pidfd { pid, thread })?;
    let mut f_flags = flags::O_RDONLY;
    if file_flags & pidfd_flags::PIDFD_NONBLOCK != 0 {
        f_flags |= flags::O_NONBLOCK;
    }

    let file = crate::fs::filesystems::anon_inodes::anon_inode_getfile(
        "[pidfd]",
        &PIDFD_FOPS,
        pidfd,
        f_flags,
    )?;
    Ok(file)
}

/// Get the Pidfd from a File (for syscall implementations)
///
/// Returns the Arc<Pidfd> if the file is a pidfd, None otherwise.
pub fn get_pidfd(file: &File) -> Option<Arc<Pidfd>> {
    file.private_arc::<Pidfd>()
}

/// Get the PID from a pidfd File
///
/// Returns the PID if the file is a pidfd, None otherwise.
pub fn get_pidfd_pid(file: &File) -> Option<Pid> {
    get_pidfd(file).map(|pidfd| pidfd.pid())
}

/// A pidfd's fdinfo lines as a procfs of pid namespace `ns` shows them
/// (Linux pidfd_show_fdinfo): `Pid:` its number there (0 if not visible
/// there, -1 once it names no task), `NSpid:` the same, then, if it is
/// visible, its numbers in each namespace below. False for another file.
pub fn show_fdinfo(
    file: &File,
    ns: &crate::ns::PidNamespace,
    out: &mut alloc::string::String,
) -> bool {
    use core::fmt::Write;
    let Some(pidfd) = get_pidfd(file) else {
        return false;
    };
    let pid = &pidfd.pid;
    let nr = if !pid.has_task() {
        -1
    } else {
        i64::from(pid.nr_ns(ns))
    };
    let _ = write!(out, "Pid:\t{nr}\nNSpid:\t{nr}");
    if nr > 0 {
        for u in pid.numbers().iter().skip(ns.level as usize + 1) {
            let _ = write!(out, "\t{}", u.nr);
        }
    }
    out.push('\n');
    true
}

/// A pidfd's task (Linux pidfd_get_task: get_pid_task, under RCU):
/// from its struct pid, never by number, so a reused number never
/// reaches another process; EBADF for another file, ESRCH once gone
pub fn pidfd_task(file: &File) -> Result<crate::task::tasklist::TaskRef, KernelError> {
    let pidfd = get_pidfd(file).ok_or(KernelError::BadFd)?;
    crate::task::tasklist::get_pid_task(&pidfd.pid).ok_or(KernelError::NoProcess)
}

// ============================================================================
// pidfd syscalls
// ============================================================================

/// sys_pidfd_open - obtain a file descriptor for a process
///
/// # Arguments
/// * `pid` - Process ID to obtain pidfd for
/// * `flags` - PIDFD_NONBLOCK, PIDFD_THREAD (any thread, Linux 6.9)
///
/// # Returns
/// * A file descriptor on success, always close-on-exec (Linux
///   pidfd_prepare's get_unused_fd_flags(O_CLOEXEC))
/// * -EINVAL: Invalid flags or pid
/// * -ESRCH: No such process
/// * -ENOENT: `pid` is a thread that does not lead its process, and no
///   PIDFD_THREAD
pub fn sys_pidfd_open(pid: i32, flags: u32) -> crate::util::error::KernelResult<super::Fd> {
    use pidfd_flags::{PIDFD_NONBLOCK, PIDFD_THREAD};
    let pid = i64::from(pid);
    if flags & !(PIDFD_NONBLOCK | PIDFD_THREAD) != 0 || pid <= 0 {
        return Err(KernelError::InvalidArgument);
    }
    let pidfd_file = open_pidfd(pid as Pid, flags)?;
    crate::fs::io::fd_install(pidfd_file, super::FD_CLOEXEC)
}

/// sys_pidfd_send_signal - send a signal to a process via a pidfd
///
/// # Arguments
/// * `pidfd` - File descriptor referring to the target process
/// * `sig` - Signal number to send
/// * `info` - Optional siginfo_t to send (else kill's, or tkill's to
///   a thread)
/// * `flags` - At most one scope: PIDFD_SIGNAL_THREAD, _THREAD_GROUP,
///   _PROCESS_GROUP (the group whose id is the pidfd's pid); none: the
///   pidfd's own (its thread for a PIDFD_THREAD pidfd, else its process)
///
/// # Returns
/// * 0 on success
/// * -EBADF: Invalid file descriptor
/// * -EINVAL: Invalid signal number or flags
/// * -ESRCH: Process no longer exists
pub fn sys_pidfd_send_signal(
    pidfd: super::Fd,
    sig: i32,
    info: crate::uaccess::UserPtr<crate::signal::SigInfo>,
    flags: u32,
) -> crate::util::error::KernelResult<()> {
    const SCOPES: u32 =
        PIDFD_SIGNAL_THREAD | PIDFD_SIGNAL_THREAD_GROUP | PIDFD_SIGNAL_PROCESS_GROUP;
    if flags & !SCOPES != 0 || flags.count_ones() > 1 {
        return Err(KernelError::InvalidArgument);
    }
    // Resolve target struct pid and default scope (Linux kernel/signal.c:
    // PIDFD_SELF_THREAD / PIDFD_SELF_THREAD_GROUP, pidfd_open fd, or
    // /proc/<pid> directory fd via tgid_pidfd_to_pid).
    let (pid, default_thread) = match pidfd.raw() {
        PIDFD_SELF_THREAD => {
            let nr =
                u32::try_from(super::current::current_tid()).map_err(|_| KernelError::NoProcess)?;
            let p =
                super::pid::find_pid(&crate::ns::INIT_PID_NS, nr).ok_or(KernelError::NoProcess)?;
            (p, true)
        }
        PIDFD_SELF_THREAD_GROUP => {
            let nr =
                u32::try_from(super::current::current_pid()).map_err(|_| KernelError::NoProcess)?;
            let p =
                super::pid::find_pid(&crate::ns::INIT_PID_NS, nr).ok_or(KernelError::NoProcess)?;
            (p, false)
        }
        _ => {
            let file = crate::fs::io::fget(pidfd)?;
            let (p, thread) = if let Some(pfd) = get_pidfd(&file) {
                (pfd.pid_ref().clone(), pfd.thread())
            } else if let Some(p) = crate::fs::filesystems::proc::tgid_pidfd_to_pid(&file) {
                (p, false)
            } else {
                return Err(KernelError::BadFd);
            };
            // Linux access_pidfd_pidns: target must be visible in caller's pid ns
            if p.nr_ns(super::current::current_pid_ns()) == 0 {
                return Err(KernelError::InvalidArgument);
            }
            (p, thread)
        }
    };
    // The scope (Linux do_pidfd_send_signal's pid_type)
    let scope = match flags {
        PIDFD_SIGNAL_THREAD => Scope::Thread,
        PIDFD_SIGNAL_THREAD_GROUP => Scope::Process,
        PIDFD_SIGNAL_PROCESS_GROUP => Scope::Pgrp,
        _ if default_thread => Scope::Thread,
        _ => Scope::Process,
    };
    let info = pidfd_info(info, sig, u64::from(pid.nr()), scope)?;
    // Permission check and send to the pidfd's struct pid itself (Linux
    // kill_pid_info_type, kill_pgrp_info), so a released task's reused
    // number never gets it. Signal 0 (None) is a permission/existence
    // probe; a bad number (a negative one too) is EINVAL once the
    // receiver is found, so it is never sent.
    let sig = crate::signal::syscall::kill_sig(u32::try_from(sig).unwrap_or(u32::MAX));
    let me = crate::signal::syscall::Sender::current();
    let check = |t: &super::Task, s| me.may_kill(t, s);
    match scope {
        Scope::Thread => {
            crate::signal::kill_pid_info_type(&pid, sig, info, crate::signal::PidType::Pid, check)
        }
        Scope::Process => {
            crate::signal::kill_pid_info_type(&pid, sig, info, crate::signal::PidType::Tgid, check)
        }
        Scope::Pgrp => crate::signal::kill_pgrp_info(&pid, sig, info, check),
    }
}

/// pidfd_send_signal's scope flags (include/uapi/linux/pidfd.h)
const PIDFD_SIGNAL_THREAD: u32 = 1 << 0;
const PIDFD_SIGNAL_THREAD_GROUP: u32 = 1 << 1;
const PIDFD_SIGNAL_PROCESS_GROUP: u32 = 1 << 2;
/// Special pidfd sentinels (include/uapi/linux/fcntl.h)
const PIDFD_SELF_THREAD: i32 = -10000;
const PIDFD_SELF_THREAD_GROUP: i32 = -10001;

/// Whom pidfd_send_signal signals (Linux PIDTYPE_PID, _TGID, _PGID)
#[derive(Clone, Copy, PartialEq, Eq)]
enum Scope {
    Thread,
    Process,
    Pgrp,
}

/// The info pidfd_send_signal sends to `pid`'s `scope` (Linux
/// do_pidfd_send_signal): without `uinfo`, kill's (tkill's, SI_TKILL,
/// to a thread: prepare_kill_siginfo); else that siginfo, which must be
/// for `sig`, the number as given (EINVAL), with a code reserved to the
/// kernel only to the caller's own thread or process (EPERM)
fn pidfd_info(
    uinfo: crate::uaccess::UserPtr<crate::signal::SigInfo>,
    sig: i32,
    pid: u64,
    scope: Scope,
) -> crate::util::error::KernelResult<crate::signal::SendInfo> {
    use crate::signal::{SendInfo, SigInfo, Signal, si_code};
    if uinfo.is_null() {
        // Kill's info, none to make for a probe (0), which sends nothing
        let sig = Signal::from_int(sig);
        let Some(sig) = sig.filter(|_| scope == Scope::Thread) else {
            return Ok(SendInfo::User);
        };
        let me = super::pid::vnr(super::current::current_pid()) as i32;
        let uid = crate::task::current_uid().raw();
        return Ok(SendInfo::Info(SigInfo::kill(
            sig,
            si_code::SI_TKILL,
            me,
            uid,
        )));
    }
    let info = SigInfo::copy_from_user(uinfo.addr())?;
    if info.signo != sig {
        return Err(KernelError::InvalidArgument);
    }
    let me = super::current::current_tid();
    if (me != pid || scope == Scope::Pgrp) && crate::signal::syscall::reserved_to_kernel(info.code)
    {
        return Err(KernelError::NotPermitted);
    }
    Ok(SendInfo::Info(info))
}

/// sys_pidfd_getfd - obtain a duplicate of another process's file descriptor
///
/// This syscall duplicates a file descriptor from another process identified
/// by a pidfd. The new fd is allocated in the caller's fd table with O_CLOEXEC set.
///
/// # Arguments
/// * `pidfd` - File descriptor referring to the target process (from pidfd_open)
/// * `targetfd` - File descriptor number in the target process to duplicate
/// * `flags` - Flags (must be 0, reserved for future use)
///
/// # Returns
/// * >= 0: New file descriptor on success
/// * -EBADF: pidfd is not a valid fd or not a pidfd, or targetfd is invalid in target
/// * -ESRCH: Target process doesn't exist or has exited
/// * -EPERM: Permission denied (caller cannot access target's fds)
/// * -EINVAL: flags is non-zero
/// * -EMFILE: Too many open files in caller's process
///
/// # Permission Model
/// Simplified PTRACE_MODE_ATTACH: allow if caller has CAP_SYS_PTRACE or same euid.
pub fn sys_pidfd_getfd(
    pidfd: super::Fd,
    targetfd: super::Fd,
    flags: u32,
) -> crate::util::error::KernelResult<super::Fd> {
    // Validate flags (must be 0)
    if flags != 0 {
        return Err(KernelError::InvalidArgument);
    }
    let pidfd_file = crate::fs::io::fget(pidfd)?;
    let target_file = pidfd_fget(&pidfd_file, targetfd)?;
    // A new fd in the caller's table with FD_CLOEXEC, exec_update
    // dropped (Linux pidfd_getfd: receive_fd after __pidfd_fget)
    crate::fs::io::fd_install(target_file, super::FD_CLOEXEC)
}

/// File `targetfd` of the process `pidfd_file` refers to (Linux
/// __pidfd_fget): looked up under that process's exec_update read lock,
/// with PTRACE_MODE_ATTACH_REALCREDS access
fn pidfd_fget(pidfd_file: &File, targetfd: super::Fd) -> crate::util::error::KernelResult<FileRef> {
    // The pidfd's process itself, while it is still there
    let target = pidfd_task(pidfd_file)?;

    let _exec = crate::signal::ExecUpdateRead::lock(&target);
    if !super::ptrace::may_access_task(&target, false) {
        return Err(KernelError::NotPermitted);
    }

    // Get target's fd table (none: process exiting)
    let target_fd_table = super::fdtable::get_task_fd(&target).ok_or(KernelError::NoProcess)?;
    // Its process still being that task; else its files are gone
    // (Linux fget_task: EBADF)
    let same = pidfd_task(pidfd_file).is_ok_and(|t| alloc::sync::Arc::ptr_eq(&t, &target));
    if !same {
        return Err(KernelError::BadFd);
    }
    target_fd_table
        .lock()
        .get(targetfd)
        .ok_or(KernelError::BadFd)
}
