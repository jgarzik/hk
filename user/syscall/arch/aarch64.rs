//! aarch64: the syscall instruction, numbers, structures that differ, and
//! what it has in place of the legacy calls it lacks

use crate::buf::Dst;
use crate::process::sys_clone;
use crate::*;
use core::ffi::CStr;

/// The svc instruction: number in X8, arguments in X0 to X5, result in X0.
/// X1 to X7 are treated as clobbered.
///
/// # Safety
/// - Every argument that `nr` takes as an address names memory the kernel may
///   read or write as that call does, or an address it refuses (`EFAULT`).
/// - The caller accounts for what the call does to its address space, its
///   signal state and its flow of control.
#[inline(always)]
pub unsafe fn syscall6(nr: u64, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> i64 {
    let ret: i64;
    // SAFETY: the kernel's entry convention, with its clobbers; nostack: it
    // does not use the user stack. What the call itself touches is the
    // caller's contract.
    unsafe {
        core::arch::asm!(
            "svc #0",
            in("x8") nr,
            inlateout("x0") a0 => ret,
            inlateout("x1") a1 => _,
            inlateout("x2") a2 => _,
            inlateout("x3") a3 => _,
            inlateout("x4") a4 => _,
            inlateout("x5") a5 => _,
            lateout("x6") _,
            lateout("x7") _,
            options(nostack),
        );
    }
    ret
}

/// Where a signal handler returns to (SA_RESTORER): rt_sigreturn
///
/// # Safety
/// Not to be called: the stack pointer is at the frame the kernel built for
/// the handler.
#[unsafe(naked)]
pub(crate) unsafe extern "C" fn restorer() -> ! {
    core::arch::naked_asm!("mov x8, {nr}", "svc 0", "brk 0", nr = const SYS_RT_SIGRETURN)
}

/// clone(2) of a task that starts on a stack of its own and calls `f(arg)`
/// there; the parent's result
///
/// # Safety
/// - `stack_top` is the 16-byte aligned end of a stack no other task uses as
///   long as the new one lives.
/// - `ptid` and `ctid` are writable where `flags` makes the kernel store to
///   them, `ctid` until the task has exited.
/// - What `flags` shares stays sound with `f` running beside the caller.
#[inline(never)]
pub unsafe fn clone_on(
    flags: u64,
    stack_top: u64,
    ptid: *mut u32,
    ctid: *mut u32,
    f: extern "C" fn(u64) -> !,
    arg: u64,
) -> i64 {
    let ret: i64;
    // SAFETY: the entry convention of `syscall6`; the child, on its empty
    // stack, only calls `f` and never returns here. The rest is the caller's
    // contract.
    unsafe {
        core::arch::asm!(
            "svc 0",
            "cbnz x0, 2f",
            "mov x0, x9",
            "blr x10",
            "brk #0",
            "2:",
            inlateout("x0") flags.cast_signed() => ret,
            in("x1") stack_top,
            in("x2") ptid,
            in("x3") 0u64,
            in("x4") ctid,
            in("x8") SYS_CLONE,
            in("x9") arg,
            in("x10") f,
        );
    }
    ret
}

pub const SYS_IO_SETUP: u64 = 0;
pub const SYS_IO_DESTROY: u64 = 1;
pub const SYS_IO_SUBMIT: u64 = 2;
pub const SYS_IO_CANCEL: u64 = 3;
pub const SYS_IO_GETEVENTS: u64 = 4;
pub const SYS_SETXATTR: u64 = 5;
pub const SYS_LSETXATTR: u64 = 6;
pub const SYS_FSETXATTR: u64 = 7;
pub const SYS_GETXATTR: u64 = 8;
pub const SYS_LGETXATTR: u64 = 9;
pub const SYS_FGETXATTR: u64 = 10;
pub const SYS_LISTXATTR: u64 = 11;
pub const SYS_LLISTXATTR: u64 = 12;
pub const SYS_FLISTXATTR: u64 = 13;
pub const SYS_REMOVEXATTR: u64 = 14;
pub const SYS_LREMOVEXATTR: u64 = 15;
pub const SYS_FREMOVEXATTR: u64 = 16;
pub const SYS_GETCWD: u64 = 17;
pub const SYS_EVENTFD2: u64 = 19;
pub const SYS_EPOLL_CREATE1: u64 = 20;
pub const SYS_EPOLL_CTL: u64 = 21;
pub const SYS_EPOLL_PWAIT: u64 = 22;
pub const SYS_DUP: u64 = 23;
pub const SYS_DUP3: u64 = 24;
pub const SYS_FCNTL: u64 = 25;
pub const SYS_INOTIFY_INIT1: u64 = 26;
pub const SYS_INOTIFY_ADD_WATCH: u64 = 27;
pub const SYS_INOTIFY_RM_WATCH: u64 = 28;
pub const SYS_IOCTL: u64 = 29;
pub const SYS_IOPRIO_SET: u64 = 30;
pub const SYS_IOPRIO_GET: u64 = 31;
pub const SYS_FLOCK: u64 = 32;
pub const SYS_MKNODAT: u64 = 33;
pub const SYS_MKDIRAT: u64 = 34;
pub const SYS_UNLINKAT: u64 = 35;
pub const SYS_SYMLINKAT: u64 = 36;
pub const SYS_LINKAT: u64 = 37;
pub const SYS_RENAMEAT: u64 = 38;
pub const SYS_UMOUNT2: u64 = 39;
pub const SYS_MOUNT: u64 = 40;
pub const SYS_PIVOT_ROOT: u64 = 41;
pub const SYS_STATFS: u64 = 43;
pub const SYS_FSTATFS: u64 = 44;
pub const SYS_TRUNCATE: u64 = 45;
pub const SYS_FTRUNCATE: u64 = 46;
pub const SYS_FALLOCATE: u64 = 47;
pub const SYS_FACCESSAT: u64 = 48;
pub const SYS_CHDIR: u64 = 49;
pub const SYS_FCHDIR: u64 = 50;
pub const SYS_CHROOT: u64 = 51;
pub const SYS_FCHMOD: u64 = 52;
pub const SYS_FCHMODAT: u64 = 53;
pub const SYS_FCHOWNAT: u64 = 54;
pub const SYS_FCHOWN: u64 = 55;
pub const SYS_OPENAT: u64 = 56;
pub const SYS_CLOSE: u64 = 57;
pub const SYS_VHANGUP: u64 = 58;
pub const SYS_PIPE2: u64 = 59;
pub const SYS_GETDENTS64: u64 = 61;
pub const SYS_LSEEK: u64 = 62;
pub const SYS_READ: u64 = 63;
pub const SYS_WRITE: u64 = 64;
pub const SYS_READV: u64 = 65;
pub const SYS_WRITEV: u64 = 66;
pub const SYS_PREAD64: u64 = 67;
pub const SYS_PWRITE64: u64 = 68;
pub const SYS_PREADV: u64 = 69;
pub const SYS_PWRITEV: u64 = 70;
pub const SYS_SENDFILE: u64 = 71;
pub const SYS_PSELECT6: u64 = 72;
pub const SYS_PPOLL: u64 = 73;
pub const SYS_SIGNALFD4: u64 = 74;
pub const SYS_VMSPLICE: u64 = 75;
pub const SYS_SPLICE: u64 = 76;
pub const SYS_TEE: u64 = 77;
pub const SYS_READLINKAT: u64 = 78;
pub const SYS_NEWFSTATAT: u64 = 79;
pub const SYS_FSTAT: u64 = 80;
pub const SYS_SYNC: u64 = 81;
pub const SYS_FSYNC: u64 = 82;
pub const SYS_FDATASYNC: u64 = 83;
pub const SYS_SYNC_FILE_RANGE: u64 = 84;
pub const SYS_TIMERFD_CREATE: u64 = 85;
pub const SYS_TIMERFD_SETTIME: u64 = 86;
pub const SYS_TIMERFD_GETTIME: u64 = 87;
pub const SYS_UTIMENSAT: u64 = 88;
pub const SYS_ACCT: u64 = 89;
pub const SYS_CAPGET: u64 = 90;
pub const SYS_CAPSET: u64 = 91;
pub const SYS_PERSONALITY: u64 = 92;
pub const SYS_EXIT: u64 = 93;
pub const SYS_EXIT_GROUP: u64 = 94;
pub const SYS_WAITID: u64 = 95;
pub const SYS_SET_TID_ADDRESS: u64 = 96;
pub const SYS_UNSHARE: u64 = 97;
pub const SYS_FUTEX: u64 = 98;
pub const SYS_SET_ROBUST_LIST: u64 = 99;
pub const SYS_GET_ROBUST_LIST: u64 = 100;
pub const SYS_NANOSLEEP: u64 = 101;
pub const SYS_GETITIMER: u64 = 102;
pub const SYS_SETITIMER: u64 = 103;
pub const SYS_INIT_MODULE: u64 = 105;
pub const SYS_DELETE_MODULE: u64 = 106;
pub const SYS_TIMER_CREATE: u64 = 107;
pub const SYS_TIMER_GETTIME: u64 = 108;
pub const SYS_TIMER_GETOVERRUN: u64 = 109;
pub const SYS_TIMER_SETTIME: u64 = 110;
pub const SYS_TIMER_DELETE: u64 = 111;
pub const SYS_CLOCK_SETTIME: u64 = 112;
pub const SYS_CLOCK_GETTIME: u64 = 113;
pub const SYS_CLOCK_GETRES: u64 = 114;
pub const SYS_CLOCK_NANOSLEEP: u64 = 115;
pub const SYS_SYSLOG: u64 = 116;
pub const SYS_PTRACE: u64 = 117;
pub const SYS_SCHED_SETPARAM: u64 = 118;
pub const SYS_SCHED_SETSCHEDULER: u64 = 119;
pub const SYS_SCHED_SETATTR: u64 = 274;
pub const SYS_SCHED_GETATTR: u64 = 275;
pub const SYS_SCHED_GETSCHEDULER: u64 = 120;
pub const SYS_SCHED_GETPARAM: u64 = 121;
pub const SYS_SCHED_SETAFFINITY: u64 = 122;
pub const SYS_SCHED_GETAFFINITY: u64 = 123;
pub const SYS_SCHED_YIELD: u64 = 124;
pub const SYS_SCHED_GET_PRIORITY_MAX: u64 = 125;
pub const SYS_SCHED_GET_PRIORITY_MIN: u64 = 126;
pub const SYS_SCHED_RR_GET_INTERVAL: u64 = 127;
pub const SYS_KILL: u64 = 129;
pub const SYS_TKILL: u64 = 130;
pub const SYS_TGKILL: u64 = 131;
pub const SYS_SIGALTSTACK: u64 = 132;
pub const SYS_RT_SIGSUSPEND: u64 = 133;
pub const SYS_RT_SIGACTION: u64 = 134;
pub const SYS_RT_SIGPROCMASK: u64 = 135;
pub const SYS_RT_SIGPENDING: u64 = 136;
pub const SYS_RT_SIGTIMEDWAIT: u64 = 137;
pub const SYS_RT_SIGQUEUEINFO: u64 = 138;
pub const SYS_RT_SIGRETURN: u64 = 139;
pub const SYS_SETPRIORITY: u64 = 140;
pub const SYS_GETPRIORITY: u64 = 141;
pub const SYS_REBOOT: u64 = 142;
pub const SYS_SETREGID: u64 = 143;
pub const SYS_SETGID: u64 = 144;
pub const SYS_SETREUID: u64 = 145;
pub const SYS_SETUID: u64 = 146;
pub const SYS_SETRESUID: u64 = 147;
pub const SYS_GETRESUID: u64 = 148;
pub const SYS_SETRESGID: u64 = 149;
pub const SYS_GETRESGID: u64 = 150;
pub const SYS_SETFSUID: u64 = 151;
pub const SYS_SETFSGID: u64 = 152;
pub const SYS_TIMES: u64 = 153;
pub const SYS_SETPGID: u64 = 154;
pub const SYS_GETPGID: u64 = 155;
pub const SYS_GETSID: u64 = 156;
pub const SYS_SETSID: u64 = 157;
pub const SYS_GETGROUPS: u64 = 158;
pub const SYS_SETGROUPS: u64 = 159;
pub const SYS_UNAME: u64 = 160;
pub const SYS_SETHOSTNAME: u64 = 161;
pub const SYS_SETDOMAINNAME: u64 = 162;
pub const SYS_GETRLIMIT: u64 = 163;
pub const SYS_SETRLIMIT: u64 = 164;
pub const SYS_GETRUSAGE: u64 = 165;
pub const SYS_UMASK: u64 = 166;
pub const SYS_PRCTL: u64 = 167;
pub const SYS_GETCPU: u64 = 168;
pub const SYS_GETTIMEOFDAY: u64 = 169;
pub const SYS_SETTIMEOFDAY: u64 = 170;
pub const SYS_ADJTIMEX: u64 = 171;
pub const SYS_GETPID: u64 = 172;
pub const SYS_GETPPID: u64 = 173;
pub const SYS_GETUID: u64 = 174;
pub const SYS_GETEUID: u64 = 175;
pub const SYS_GETGID: u64 = 176;
pub const SYS_GETEGID: u64 = 177;
pub const SYS_GETTID: u64 = 178;
pub const SYS_SYSINFO: u64 = 179;
pub const SYS_MQ_OPEN: u64 = 180;
pub const SYS_MQ_UNLINK: u64 = 181;
pub const SYS_MQ_TIMEDSEND: u64 = 182;
pub const SYS_MQ_TIMEDRECEIVE: u64 = 183;
pub const SYS_MQ_NOTIFY: u64 = 184;
pub const SYS_MQ_GETSETATTR: u64 = 185;
pub const SYS_MSGGET: u64 = 186;
pub const SYS_MSGCTL: u64 = 187;
pub const SYS_MSGRCV: u64 = 188;
pub const SYS_MSGSND: u64 = 189;
pub const SYS_SEMGET: u64 = 190;
pub const SYS_SEMCTL: u64 = 191;
pub const SYS_SEMTIMEDOP: u64 = 192;
pub const SYS_SEMOP: u64 = 193;
pub const SYS_SHMGET: u64 = 194;
pub const SYS_SHMCTL: u64 = 195;
pub const SYS_SHMAT: u64 = 196;
pub const SYS_SHMDT: u64 = 197;
pub const SYS_SOCKET: u64 = 198;
pub const SYS_SOCKETPAIR: u64 = 199;
pub const SYS_BIND: u64 = 200;
pub const SYS_LISTEN: u64 = 201;
pub const SYS_ACCEPT: u64 = 202;
pub const SYS_CONNECT: u64 = 203;
pub const SYS_GETSOCKNAME: u64 = 204;
pub const SYS_GETPEERNAME: u64 = 205;
pub const SYS_SENDTO: u64 = 206;
pub const SYS_RECVFROM: u64 = 207;
pub const SYS_SETSOCKOPT: u64 = 208;
pub const SYS_GETSOCKOPT: u64 = 209;
pub const SYS_SHUTDOWN: u64 = 210;
pub const SYS_SENDMSG: u64 = 211;
pub const SYS_RECVMSG: u64 = 212;
pub const SYS_READAHEAD: u64 = 213;
pub const SYS_BRK: u64 = 214;
pub const SYS_MUNMAP: u64 = 215;
pub const SYS_MREMAP: u64 = 216;
pub const SYS_ADD_KEY: u64 = 217;
pub const SYS_REQUEST_KEY: u64 = 218;
pub const SYS_KEYCTL: u64 = 219;
pub const SYS_CLONE: u64 = 220;
pub const SYS_EXECVE: u64 = 221;
pub const SYS_MMAP: u64 = 222;
pub const SYS_FADVISE64: u64 = 223;
pub const SYS_SWAPON: u64 = 224;
pub const SYS_SWAPOFF: u64 = 225;
pub const SYS_MPROTECT: u64 = 226;
pub const SYS_MSYNC: u64 = 227;
pub const SYS_MLOCK: u64 = 228;
pub const SYS_MUNLOCK: u64 = 229;
pub const SYS_MLOCKALL: u64 = 230;
pub const SYS_MUNLOCKALL: u64 = 231;
pub const SYS_MINCORE: u64 = 232;
pub const SYS_MADVISE: u64 = 233;
pub const SYS_MBIND: u64 = 235;
pub const SYS_GET_MEMPOLICY: u64 = 236;
pub const SYS_SET_MEMPOLICY: u64 = 237;
pub const SYS_MIGRATE_PAGES: u64 = 238;
pub const SYS_MOVE_PAGES: u64 = 239;
pub const SYS_RT_TGSIGQUEUEINFO: u64 = 240;
pub const SYS_ACCEPT4: u64 = 242;
pub const SYS_RECVMMSG: u64 = 243;
pub const SYS_WAIT4: u64 = 260;
pub const SYS_PRLIMIT64: u64 = 261;
pub const SYS_FANOTIFY_INIT: u64 = 262;
pub const SYS_FANOTIFY_MARK: u64 = 263;
pub const SYS_NAME_TO_HANDLE_AT: u64 = 264;
pub const SYS_OPEN_BY_HANDLE_AT: u64 = 265;
pub const SYS_SYNCFS: u64 = 267;
pub const SYS_SETNS: u64 = 268;
pub const SYS_SENDMMSG: u64 = 269;
pub const SYS_PROCESS_VM_READV: u64 = 270;
pub const SYS_PROCESS_VM_WRITEV: u64 = 271;
pub const SYS_KCMP: u64 = 272;
pub const SYS_FINIT_MODULE: u64 = 273;
pub const SYS_RENAMEAT2: u64 = 276;
pub const SYS_SECCOMP: u64 = 277;
pub const SYS_GETRANDOM: u64 = 278;
pub const SYS_MEMFD_CREATE: u64 = 279;
pub const SYS_BPF: u64 = 280;
pub const SYS_EXECVEAT: u64 = 281;
pub const SYS_MEMBARRIER: u64 = 283;
pub const SYS_MLOCK2: u64 = 284;
pub const SYS_COPY_FILE_RANGE: u64 = 285;
pub const SYS_PREADV2: u64 = 286;
pub const SYS_PWRITEV2: u64 = 287;
pub const SYS_STATX: u64 = 291;
pub const SYS_IO_PGETEVENTS: u64 = 292;
pub const SYS_PIDFD_SEND_SIGNAL: u64 = 424;
pub const SYS_IO_URING_SETUP: u64 = 425;
pub const SYS_IO_URING_ENTER: u64 = 426;
pub const SYS_IO_URING_REGISTER: u64 = 427;
pub const SYS_OPEN_TREE: u64 = 428;
pub const SYS_MOVE_MOUNT: u64 = 429;
pub const SYS_FSOPEN: u64 = 430;
pub const SYS_FSCONFIG: u64 = 431;
pub const SYS_FSMOUNT: u64 = 432;
pub const SYS_FSPICK: u64 = 433;
pub const SYS_PIDFD_OPEN: u64 = 434;
pub const SYS_CLONE3: u64 = 435;
pub const SYS_CLOSE_RANGE: u64 = 436;
pub const SYS_OPENAT2: u64 = 437;
pub const SYS_PIDFD_GETFD: u64 = 438;
pub const SYS_EPOLL_PWAIT2: u64 = 441;
pub const SYS_MOUNT_SETATTR: u64 = 442;
pub const SYS_FUTEX_WAITV: u64 = 449;
pub const SYS_FCHMODAT2: u64 = 452;
pub const SYS_STATMOUNT: u64 = 457;
pub const SYS_LISTMOUNT: u64 = 458;
pub const SYS_LISTNS: u64 = 470;

/// `struct stat` (include/uapi/asm-generic/stat.h, used by arm64)
#[repr(C)]
#[derive(Default)]
pub struct Stat {
    pub st_dev: u64,
    pub st_ino: u64,
    pub st_mode: u32,
    pub st_nlink: u32,
    pub st_uid: u32,
    pub st_gid: u32,
    pub st_rdev: u64,
    pub _pad1: u64,
    pub st_size: i64,
    pub st_blksize: i32,
    pub _pad2: i32,
    pub st_blocks: i64,
    pub st_atime: i64,
    pub st_atime_nsec: i64,
    pub st_mtime: i64,
    pub st_mtime_nsec: i64,
    pub st_ctime: i64,
    pub st_ctime_nsec: i64,
    pub _unused4: u32,
    pub _unused5: u32,
}

impl Stat {
    /// `st_nlink`, whose width the architectures do not share
    pub fn nlink(&self) -> u64 {
        u64::from(self.st_nlink)
    }

    /// `st_blksize`, as [`Self::nlink`]
    pub fn blksize(&self) -> i64 {
        i64::from(self.st_blksize)
    }
}

pub const O_DIRECTORY: u32 = 0o40000;

pub const O_NOFOLLOW: u32 = 0o100000;

pub const O_DIRECT: u32 = 0o200000;

pub const O_LARGEFILE: u32 = 0o400000;

/// `struct epoll_event` (include/uapi/linux/eventpoll.h): not packed on
/// arm64, so 16 bytes with `data` at offset 8.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct EpollEvent {
    /// Event mask (EPOLLIN, EPOLLOUT, etc.)
    pub events: u32,
    /// User data (passed back unchanged)
    pub data: u64,
}

/// `struct semid64_ds` (include/uapi/asm-generic/sembuf.h, used by arm64)
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Semid64Ds {
    pub sem_perm: Ipc64Perm,
    pub sem_otime: i64,
    pub sem_ctime: i64,
    pub sem_nsems: u64,
    pub _unused3: u64,
    pub _unused4: u64,
}

/// open(path, flags, mode) - compatibility wrapper using openat with AT_FDCWD
#[inline(always)]
pub fn sys_open(path: &CStr, flags: u32, mode: u32) -> i64 {
    sys_openat(AT_FDCWD, path, flags, mode)
}

#[inline(always)]
pub fn sys_getpgrp() -> i64 {
    sys_getpgid(0)
}

/// clone(flags, child_stack, parent_tidptr, child_tidptr, tls)
///
/// arm64 selects CONFIG_CLONE_BACKWARDS, so the raw syscall order is
/// (flags, newsp, parent_tidptr, tls, child_tidptr).
///
/// # Safety
/// - The addresses are what `flags` takes: writable, or ones the kernel
///   refuses; `child_tidptr` until the child's exit with CLONE_CHILD_CLEARTID.
/// - With CLONE_VM the child neither returns from the caller's frame nor
///   runs beside the parent on one stack (CLONE_VFORK, or `child_stack` and
///   no use of the frame), and shares memory only as `Sync` types do.
/// - With CLONE_SETTLS, `tls` is one the child can run with, or refused.
#[inline(always)]
pub unsafe fn clone_raw(
    flags: u64,
    child_stack: u64,
    parent_tidptr: u64,
    child_tidptr: u64,
    tls: u64,
) -> i64 {
    // SAFETY: the caller's
    unsafe {
        syscall!(
            SYS_CLONE,
            flags,
            child_stack,
            parent_tidptr,
            tls,
            child_tidptr
        )
    }
}

/// fork() - compatibility wrapper using clone
#[inline(always)]
pub fn sys_fork() -> i64 {
    // SIGCHLD (17) as flags for fork semantics
    sys_clone(17, None, None)
}

/// vfork() - compatibility wrapper using clone with CLONE_VFORK | CLONE_VM
///
/// # Safety
/// The child, which runs on the caller's frame, only execs or exits.
#[inline(always)]
pub unsafe fn sys_vfork() -> i64 {
    const CLONE_VFORK: u64 = 0x00004000;
    const CLONE_VM: u64 = 0x00000100;
    const SIGCHLD: u64 = 17;
    // SAFETY: the caller's
    unsafe { clone_raw(CLONE_VFORK | CLONE_VM | SIGCHLD, 0, 0, 0, 0) }
}

/// pause() - arm64 has no pause syscall; glibc uses ppoll(NULL, 0, NULL, NULL)
#[inline(always)]
pub fn sys_pause() -> i64 {
    sys_ppoll(&mut [], None, None, 0)
}

/// epoll_create(size) - create an epoll instance
/// On aarch64, this is implemented via epoll_create1(0)
#[inline(always)]
pub fn sys_epoll_create(size: i32) -> i64 {
    if size <= 0 {
        return -22; // EINVAL
    }
    sys_epoll_create1(0)
}

/// [`sys_epoll_wait`] with a count the caller makes up
///
/// # Safety
/// `events` has room for `maxevents` events, or the kernel refuses the
/// count or the address.
#[inline(always)]
pub unsafe fn epoll_wait_raw(
    epfd: i32,
    events: *mut EpollEvent,
    maxevents: i32,
    timeout: i32,
) -> i64 {
    // SAFETY: the caller's contract
    unsafe {
        syscall!(
            SYS_EPOLL_PWAIT,
            epfd,
            events,
            maxevents,
            timeout,
            0u64,
            0u64
        )
    }
}

/// epoll_wait(epfd, events, maxevents, timeout) - wait for events
/// On aarch64, this is implemented via epoll_pwait with null sigmask
#[inline(always)]
pub fn sys_epoll_wait(epfd: i32, events: &mut [EpollEvent], timeout: i32) -> i64 {
    sys_epoll_pwait(epfd, events, timeout, None, 0)
}

/// mkdir(pathname, mode) - compatibility wrapper
#[inline(always)]
pub fn sys_mkdir(pathname: &CStr, mode: u32) -> i64 {
    sys_mkdirat(AT_FDCWD, pathname, mode)
}

/// rmdir(pathname) - compatibility wrapper using unlinkat with AT_REMOVEDIR
#[inline(always)]
pub fn sys_rmdir(pathname: &CStr) -> i64 {
    sys_unlinkat(AT_FDCWD, pathname, AT_REMOVEDIR)
}

/// unlink(pathname) - compatibility wrapper
#[inline(always)]
pub fn sys_unlink(pathname: &CStr) -> i64 {
    sys_unlinkat(AT_FDCWD, pathname, 0)
}

/// mknod(pathname, mode, dev) - compatibility wrapper
#[inline(always)]
pub fn sys_mknod(pathname: &CStr, mode: u32, dev: u64) -> i64 {
    sys_mknodat(AT_FDCWD, pathname, mode, dev)
}

/// utimes(pathname, times) - compatibility wrapper (utimensat, as libc
/// calls it)
#[inline(always)]
pub fn sys_utimes(pathname: Option<&CStr>, times: Option<&[Timeval; 2]>) -> i64 {
    sys_futimesat(AT_FDCWD, pathname, times)
}

/// futimesat(dirfd, pathname, times) - compatibility wrapper (utimensat
/// without flags, as Linux do_futimesat: microseconds outside a second
/// are EINVAL, UTIME_NOW and UTIME_OMIT with them)
#[inline(always)]
pub fn sys_futimesat(dirfd: i32, pathname: Option<&CStr>, times: Option<&[Timeval; 2]>) -> i64 {
    const EINVAL: i64 = -22;
    if times.is_some_and(|t| t.iter().any(|v| !(0..1_000_000).contains(&v.tv_usec))) {
        return EINVAL;
    }
    let ts = times.map(|t| {
        [&t[0], &t[1]].map(|v| Timespec {
            tv_sec: v.tv_sec,
            tv_nsec: v.tv_usec * 1000,
        })
    });
    sys_utimensat(dirfd, pathname, ts.as_ref(), 0)
}

/// utime(pathname, times) - compatibility wrapper; `times` is struct
/// utimbuf (actime, modtime)
#[inline(always)]
pub fn sys_utime(pathname: Option<&CStr>, times: Option<&[i64; 2]>) -> i64 {
    let ts = times.map(|t| {
        t.map(|s| Timespec {
            tv_sec: s,
            tv_nsec: 0,
        })
    });
    sys_utimensat(AT_FDCWD, pathname, ts.as_ref(), 0)
}

/// symlink(target, linkpath) - compatibility wrapper
#[inline(always)]
pub fn sys_symlink(target: &CStr, linkpath: &CStr) -> i64 {
    sys_symlinkat(target, AT_FDCWD, linkpath)
}

/// readlink(pathname, buf, bufsiz) - compatibility wrapper
#[inline(always)]
pub fn sys_readlink(pathname: &CStr, buf: impl Dst) -> i64 {
    sys_readlinkat(AT_FDCWD, pathname, buf)
}

/// link(oldpath, newpath) - compatibility wrapper
#[inline(always)]
pub fn sys_link(oldpath: &CStr, newpath: &CStr) -> i64 {
    sys_linkat(AT_FDCWD, oldpath, AT_FDCWD, newpath, 0)
}

/// chmod(pathname, mode) - compatibility wrapper
pub fn sys_chmod(pathname: &CStr, mode: u32) -> i64 {
    sys_fchmodat(AT_FDCWD, pathname, mode, 0)
}

/// chown(pathname, owner, group) - compatibility wrapper
pub fn sys_chown(pathname: &CStr, owner: u32, group: u32) -> i64 {
    sys_fchownat(AT_FDCWD, pathname, owner, group, 0)
}

/// lchown(pathname, owner, group) - compatibility wrapper
pub fn sys_lchown(pathname: &CStr, owner: u32, group: u32) -> i64 {
    sys_fchownat(AT_FDCWD, pathname, owner, group, AT_SYMLINK_NOFOLLOW)
}

/// stat(pathname, statbuf) - compatibility wrapper
pub fn sys_stat(pathname: &CStr, statbuf: &mut Stat) -> i64 {
    sys_fstatat(AT_FDCWD, pathname, statbuf, 0)
}

/// lstat(pathname, statbuf) - compatibility wrapper
pub fn sys_lstat(pathname: &CStr, statbuf: &mut Stat) -> i64 {
    sys_fstatat(AT_FDCWD, pathname, statbuf, AT_SYMLINK_NOFOLLOW)
}

/// rename(oldpath, newpath) - compatibility wrapper
pub fn sys_rename(oldpath: &CStr, newpath: &CStr) -> i64 {
    sys_renameat(AT_FDCWD, oldpath, AT_FDCWD, newpath)
}

/// sys_pipe - wrapper that calls pipe2 with flags=0
#[inline(always)]
pub fn sys_pipe(pipefd: &mut [i32; 2]) -> i64 {
    sys_pipe2(pipefd, 0)
}

/// sys_poll - wrapper that calls ppoll with NULL sigmask
#[inline(always)]
pub fn sys_poll(fds: &mut [PollFd], timeout: i32) -> i64 {
    sys_ppoll(
        fds,
        // Milliseconds to timespec; a negative timeout waits for ever
        (timeout >= 0)
            .then_some(Timespec {
                tv_sec: i64::from(timeout / 1000),
                tv_nsec: i64::from(timeout % 1000) * 1_000_000,
            })
            .as_mut(),
        None,
        0,
    )
}

/// sys_select - wrapper that calls pselect6 with NULL sigmask
#[inline(always)]
pub fn sys_select(
    nfds: i32,
    readfds: Option<&mut [u64]>,
    writefds: Option<&mut [u64]>,
    exceptfds: Option<&mut [u64]>,
    timeout: Option<&mut Timeval>,
) -> i64 {
    sys_pselect6(
        nfds,
        readfds,
        writefds,
        exceptfds,
        timeout
            .map(|tv| Timespec {
                tv_sec: tv.tv_sec,
                tv_nsec: tv.tv_usec * 1000,
            })
            .as_mut(),
    )
}

/// The word at any address, read by an instruction of its own
#[inline(always)]
pub(crate) fn load_word(addr: u64) -> u64 {
    let v;
    // SAFETY: only reads, and a signal is the handler's business
    unsafe {
        core::arch::asm!("ldr {v}, [{a}]", a = in(reg) addr, v = out(reg) v, options(nostack, readonly));
    }
    v
}
