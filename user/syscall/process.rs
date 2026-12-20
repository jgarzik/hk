//! Processes, credentials, namespaces and tracing

use crate::arch::*;
use crate::arg::{Arg, list_mut, list_ref};
use crate::cmd::{Kind, Prctl, Ptrace, Seccomp};
use crate::types::*;
use core::ffi::{CStr, c_char};
use core::ptr;
use core::sync::atomic::AtomicI32;

#[inline(always)]
pub fn sys_getpid() -> i64 {
    // SAFETY: takes no arguments
    unsafe { syscall!(SYS_GETPID) }
}

#[inline(always)]
pub fn sys_getppid() -> i64 {
    // SAFETY: takes no arguments
    unsafe { syscall!(SYS_GETPPID) }
}

#[inline(always)]
pub fn sys_gettid() -> i64 {
    // SAFETY: takes no arguments
    unsafe { syscall!(SYS_GETTID) }
}

#[inline(always)]
pub fn sys_getpgid(pid: u64) -> i64 {
    // SAFETY: takes numbers only
    unsafe { syscall!(SYS_GETPGID, pid) }
}

#[inline(always)]
pub fn sys_getsid(pid: u64) -> i64 {
    // SAFETY: takes numbers only
    unsafe { syscall!(SYS_GETSID, pid) }
}

#[inline(always)]
pub fn sys_setpgid(pid: u64, pgid: u64) -> i64 {
    // SAFETY: takes numbers only
    unsafe { syscall!(SYS_SETPGID, pid, pgid) }
}

#[inline(always)]
pub fn sys_setsid() -> i64 {
    // SAFETY: takes no arguments
    unsafe { syscall!(SYS_SETSID) }
}

/// The most strings `sys_execve` takes in `argv` or `envp`
pub const EXEC_STRINGS: usize = 95;

/// The NULL-terminated array of pointers execve reads `strings` from
fn vector(strings: &[&CStr]) -> [*const c_char; EXEC_STRINGS + 1] {
    assert!(strings.len() <= EXEC_STRINGS);
    let mut v = [ptr::null(); EXEC_STRINGS + 1];
    for (p, s) in v.iter_mut().zip(strings) {
        *p = s.as_ptr();
    }
    v
}

#[inline(always)]
pub fn sys_execve(pathname: &CStr, argv: &[&CStr], envp: &[&CStr]) -> i64 {
    let (argv, envp) = (vector(argv), vector(envp));
    // SAFETY: live strings and NULL-terminated arrays of them
    unsafe { syscall!(SYS_EXECVE, pathname, argv.as_ptr(), envp.as_ptr()) }
}

/// getgroups(size, list)
#[inline(always)]
pub fn sys_getgroups(list: &mut [u32]) -> i64 {
    // SAFETY: live references to what the kernel reads and writes
    unsafe { syscall!(SYS_GETGROUPS, list.len(), list_mut(list)) }
}

/// setgroups(size, list)
#[inline(always)]
pub fn sys_setgroups(list: &[u32]) -> i64 {
    // SAFETY: live references to what the kernel reads and writes
    unsafe { syscall!(SYS_SETGROUPS, list.len(), list_ref(list)) }
}

/// execveat(dirfd, pathname, argv, envp, flags)
#[inline(always)]
pub fn sys_execveat(
    dirfd: i32,
    pathname: &CStr,
    argv: &[&CStr],
    envp: &[&CStr],
    flags: i32,
) -> i64 {
    let (argv, envp) = (vector(argv), vector(envp));
    // SAFETY: live strings and NULL-terminated arrays of them
    unsafe {
        syscall!(
            SYS_EXECVEAT,
            dirfd,
            pathname,
            argv.as_ptr(),
            envp.as_ptr(),
            flags
        )
    }
}

#[inline(always)]
pub fn sys_exit(status: u64) -> ! {
    // SAFETY: takes numbers only
    unsafe { syscall!(SYS_EXIT, status) };
    loop {
        core::hint::spin_loop();
    }
}

/// exit_group(status) - terminate all threads in the process
#[inline(always)]
pub fn sys_exit_group(status: u64) -> ! {
    // SAFETY: takes numbers only
    unsafe { syscall!(SYS_EXIT_GROUP, status) };
    loop {
        core::hint::spin_loop();
    }
}

#[inline(always)]
pub fn sys_wait4(
    pid: i64,
    wstatus: Option<&mut i32>,
    options: i32,
    rusage: Option<&mut RUsage>,
) -> i64 {
    // SAFETY: live references to what the kernel reads and writes
    unsafe { syscall!(SYS_WAIT4, pid, wstatus, options, rusage) }
}

#[inline(always)]
pub fn sys_waitid(
    idtype: i32,
    id: u64,
    infop: Option<&mut SigInfo>,
    options: i32,
    rusage: Option<&mut RUsage>,
) -> i64 {
    // SAFETY: live references to what the kernel reads and writes
    unsafe { syscall!(SYS_WAITID, idtype, id, infop, options, rusage) }
}

#[inline(always)]
pub fn sys_getuid() -> i64 {
    // SAFETY: takes no arguments
    unsafe { syscall!(SYS_GETUID) }
}

#[inline(always)]
pub fn sys_geteuid() -> i64 {
    // SAFETY: takes no arguments
    unsafe { syscall!(SYS_GETEUID) }
}

#[inline(always)]
pub fn sys_getgid() -> i64 {
    // SAFETY: takes no arguments
    unsafe { syscall!(SYS_GETGID) }
}

#[inline(always)]
pub fn sys_getegid() -> i64 {
    // SAFETY: takes no arguments
    unsafe { syscall!(SYS_GETEGID) }
}

#[inline(always)]
pub fn sys_setuid(uid: u32) -> i64 {
    // SAFETY: takes numbers only
    unsafe { syscall!(SYS_SETUID, uid) }
}

#[inline(always)]
pub fn sys_setgid(gid: u32) -> i64 {
    // SAFETY: takes numbers only
    unsafe { syscall!(SYS_SETGID, gid) }
}

#[inline(always)]
pub fn sys_getresuid(ruid: &mut u32, euid: &mut u32, suid: &mut u32) -> i64 {
    // SAFETY: live references to what the kernel reads and writes
    unsafe { syscall!(SYS_GETRESUID, ruid, euid, suid) }
}

#[inline(always)]
pub fn sys_getresgid(rgid: &mut u32, egid: &mut u32, sgid: &mut u32) -> i64 {
    // SAFETY: live references to what the kernel reads and writes
    unsafe { syscall!(SYS_GETRESGID, rgid, egid, sgid) }
}

#[inline(always)]
pub fn sys_setresuid(ruid: u32, euid: u32, suid: u32) -> i64 {
    // SAFETY: takes numbers only
    unsafe { syscall!(SYS_SETRESUID, ruid, euid, suid) }
}

#[inline(always)]
pub fn sys_setresgid(rgid: u32, egid: u32, sgid: u32) -> i64 {
    // SAFETY: takes numbers only
    unsafe { syscall!(SYS_SETRESGID, rgid, egid, sgid) }
}

#[inline(always)]
pub fn sys_setreuid(ruid: u32, euid: u32) -> i64 {
    // SAFETY: takes numbers only
    unsafe { syscall!(SYS_SETREUID, ruid, euid) }
}

#[inline(always)]
pub fn sys_setregid(rgid: u32, egid: u32) -> i64 {
    // SAFETY: takes numbers only
    unsafe { syscall!(SYS_SETREGID, rgid, egid) }
}

#[inline(always)]
pub fn sys_setfsuid(uid: u32) -> i64 {
    // SAFETY: takes numbers only
    unsafe { syscall!(SYS_SETFSUID, uid) }
}

#[inline(always)]
pub fn sys_setfsgid(gid: u32) -> i64 {
    // SAFETY: takes numbers only
    unsafe { syscall!(SYS_SETFSGID, gid) }
}

/// prctl(option, arg2, arg3, arg4, arg5) - process/thread control
#[inline(always)]
pub fn sys_prctl<K: Kind>(
    option: Prctl<K>,
    arg2: K::Arg<'_>,
    arg3: u64,
    arg4: u64,
    arg5: u64,
) -> i64 {
    // SAFETY: the argument the option takes (`Cmd::new`)
    unsafe { syscall!(SYS_PRCTL, option.nr(), K::reg(arg2), arg3, arg4, arg5) }
}

/// ptrace(request, pid, addr, data)
#[inline(always)]
///
/// `addr` is the tracee's, or no address at all.
pub fn sys_ptrace<K: Kind>(request: Ptrace<K>, pid: i64, addr: u64, data: K::Arg<'_>) -> i64 {
    // SAFETY: the argument the request takes (`Cmd::new`)
    unsafe { syscall!(SYS_PTRACE, request.nr(), pid, addr, K::reg(data)) }
}

/// ptrace with a request that takes more than one argument of its own, or
/// writes to the tracee's memory
///
/// # Safety
/// `addr` and `data` are what the request takes: an address among them is
/// that of live memory of the size it uses, unreferenced if it writes there.
/// Memory written in the tracee is not shared with this process, or
/// unreferenced.
#[inline(always)]
pub unsafe fn sys_ptrace_raw(request: i64, pid: i64, addr: u64, data: u64) -> i64 {
    // SAFETY: the caller's
    unsafe { syscall!(SYS_PTRACE, request, pid, addr, data) }
}

#[inline(always)]
pub fn sys_unshare(flags: u64) -> i64 {
    // SAFETY: takes numbers only
    unsafe { syscall!(SYS_UNSHARE, flags) }
}

#[inline(always)]
pub fn sys_setns(fd: i32, nstype: i32) -> i64 {
    // SAFETY: takes numbers only
    unsafe { syscall!(SYS_SETNS, fd, nstype) }
}

/// listns(2): the ids of the namespaces `req` (struct ns_id_req) asks
/// for, up to `nr` of them, into `ids`
pub fn sys_listns(req: &NsIdReq, ids: &mut [u64], flags: u32) -> i64 {
    assert!(req.size as usize <= size_of::<NsIdReq>());
    // SAFETY: the kernel reads `size` bytes of `req` and writes at most
    // `ids.len()` ids
    unsafe { syscall!(SYS_LISTNS, req, ids.as_mut_ptr(), ids.len(), flags) }
}

#[inline(always)]
pub fn sys_set_tid_address(word: &'static AtomicI32) -> i64 {
    // SAFETY: the kernel stores 0 in the word at the thread's exit
    unsafe { syscall!(SYS_SET_TID_ADDRESS, word.as_ptr()) }
}

/// capget - get capabilities of a process
///
/// Gets the capabilities of the target process specified in the header.
/// Use pid=0 for the calling process.
///
/// For version 3, datap must point to an array of 2 CapUserData structs.
#[inline(always)]
pub fn sys_capget(hdrp: &mut CapUserHeader, datap: Option<&mut [CapUserData; 2]>) -> i64 {
    // SAFETY: live references to what the kernel reads and writes
    unsafe { syscall!(SYS_CAPGET, hdrp, datap) }
}

/// capset - set capabilities of current process
///
/// Sets the capabilities of the current process.
/// The pid in the header must be 0 or the calling process's pid.
///
/// For version 3, datap must point to an array of 2 CapUserData structs.
#[inline(always)]
pub fn sys_capset(hdrp: &CapUserHeader, datap: &[CapUserData; 2]) -> i64 {
    // SAFETY: live references to what the kernel reads and writes
    unsafe { syscall!(SYS_CAPSET, hdrp, datap) }
}

/// Panic unless a child with `flags` has its own copy of the caller's memory
fn own_memory(flags: u64) {
    assert!(flags & (CLONE_VM | CLONE_SETTLS | CLONE_CHILD_CLEARTID) == 0);
}

/// clone(2) without a stack, memory or TLS for the child: a fork
///
/// The kernel stores the child's tid (or pidfd) in `ptid` here and in the
/// child's copy of `ctid`, as `flags` say.
#[inline(always)]
pub fn sys_clone(flags: u64, ptid: Option<&mut i32>, ctid: Option<&mut i32>) -> i64 {
    own_memory(flags);
    // SAFETY: the child has its own copy of everything; live references
    unsafe { clone_raw(flags, 0, ptid.reg(), ctid.reg(), 0) }
}

/// clone3(uargs, size) - create a new process with extended arguments: a
/// fork, as [`sys_clone`]
#[inline(always)]
pub fn sys_clone3(args: &CloneArgs<'_>, size: usize) -> i64 {
    own_memory(args.flags);
    assert!(size <= size_of::<CloneArgs<'_>>());
    // SAFETY: the child has its own copy of everything; `CloneArgs` holds
    // live addresses
    unsafe { syscall!(SYS_CLONE3, args, size) }
}

/// personality(persona) - set process execution domain
///
/// If persona is 0xFFFFFFFF, returns current personality without changing it.
/// Otherwise, sets new personality and returns old value.
#[inline(always)]
pub fn sys_personality(persona: u32) -> i64 {
    // SAFETY: takes numbers only
    unsafe { syscall!(SYS_PERSONALITY, persona) }
}

/// pidfd_open(pid, flags) - create pidfd for a process
///
/// Creates a file descriptor that refers to the process specified by pid.
/// The flags argument is a bit mask of flags that modify the behavior:
/// - 0: Default behavior
/// - O_NONBLOCK (0o4000): Open in non-blocking mode
///
/// Returns the file descriptor on success, or a negative error code on failure.
#[inline(always)]
pub fn sys_pidfd_open(pid: i32, flags: u32) -> i64 {
    // SAFETY: takes numbers only
    unsafe { syscall!(SYS_PIDFD_OPEN, pid, flags) }
}

/// pidfd_send_signal(pidfd, sig, info, flags) - send signal via pidfd
///
/// Sends the signal sig to the process referred to by the pidfd.
/// The info argument is an optional pointer to siginfo_t for queued signals.
/// The flags argument is reserved and must be 0.
///
/// Returns 0 on success, or a negative error code on failure.
#[inline(always)]
pub fn sys_pidfd_send_signal(pidfd: i32, sig: i32, info: Option<&SigInfo>, flags: u32) -> i64 {
    // SAFETY: live references to what the kernel reads and writes
    unsafe { syscall!(SYS_PIDFD_SEND_SIGNAL, pidfd, sig, info, flags) }
}

/// pidfd_getfd(pidfd, targetfd, flags) - obtain duplicate of another process's FD
///
/// This syscall duplicates a file descriptor from the process referred to by pidfd.
/// Currently returns -ENOSYS as it requires PTRACE capabilities.
///
/// Returns the new file descriptor on success, or a negative error code on failure.
#[inline(always)]
pub fn sys_pidfd_getfd(pidfd: i32, targetfd: i32, flags: u32) -> i64 {
    // SAFETY: takes numbers only
    unsafe { syscall!(SYS_PIDFD_GETFD, pidfd, targetfd, flags) }
}

/// kcmp(pid1, pid2, type, idx1, idx2) - compare kernel resources between processes
///
/// Compares kernel resources (file descriptors, memory maps, etc.) between two processes.
/// Used by container runtimes and process inspection tools.
///
/// # Arguments
/// * `pid1` - First process ID
/// * `pid2` - Second process ID
/// * `type_` - Comparison type (KCMP_FILE, KCMP_VM, KCMP_FILES, KCMP_FS, etc.)
/// * `idx1` - First index (fd number for KCMP_FILE, ignored otherwise)
/// * `idx2` - Second index (fd number for KCMP_FILE, ignored otherwise)
///
/// # Returns
/// * 0 if resources are equal (same kernel object)
/// * 1 if first < second (obfuscated pointer comparison)
/// * 2 if first > second
/// * Negative error code on failure (ESRCH, EBADF, EINVAL, EOPNOTSUPP)
#[inline(always)]
pub fn sys_kcmp(pid1: u64, pid2: u64, type_: i32, idx1: u64, idx2: u64) -> i64 {
    // SAFETY: takes numbers only
    unsafe { syscall!(SYS_KCMP, pid1, pid2, type_, idx1, idx2) }
}

/// seccomp(operation, flags, args) - operate on secure computing state
///
/// Controls the seccomp sandboxing mechanism for the calling process.
///
/// # Arguments
/// * `op` - Operation (SECCOMP_SET_MODE_STRICT, SECCOMP_SET_MODE_FILTER, etc.)
/// * `flags` - Flags for the operation
/// * `args` - Arguments (depends on operation, typically filter program pointer)
///
/// # Returns
/// 0 on success, or a negative error code
#[inline(always)]
pub fn sys_seccomp<K: Kind>(op: Seccomp<K>, flags: u32, arg: K::Arg<'_>) -> i64 {
    // SAFETY: the argument the operation takes (`Cmd::new`)
    unsafe { syscall!(SYS_SECCOMP, op.nr(), flags, K::reg(arg)) }
}

/// seccomp(SECCOMP_SET_MODE_FILTER, flags, prog)
#[inline(always)]
pub fn sys_seccomp_filter(flags: u32, prog: &[SockFilter]) -> i64 {
    let fprog = SockFprog::new(prog);
    // SAFETY: the kernel copies the live instructions `fprog` counts
    unsafe { syscall!(SYS_SECCOMP, SECCOMP_SET_MODE_FILTER, flags, &fprog) }
}
