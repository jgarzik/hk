//! x86-64: the syscall instruction, numbers, structures that differ, and
//! the calls only this architecture has or makes by a legacy number

use crate::arg::{list_mut, words};
use crate::buf::Dst;
use crate::cmd::{ArchPrctl, In, Int, Kind, Out};
use crate::types::*;
use core::ffi::CStr;

/// The syscall instruction: number in RAX, arguments in RDI, RSI, RDX, R10,
/// R8 and R9, result in RAX. The kernel clobbers RCX and R11.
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
    // does not use the red zone or the user stack. What the call itself
    // touches is the caller's contract.
    unsafe {
        core::arch::asm!(
            "syscall",
            inlateout("rax") nr => ret,
            in("rdi") a0,
            in("rsi") a1,
            in("rdx") a2,
            in("r10") a3,
            in("r8") a4,
            in("r9") a5,
            lateout("rcx") _,
            lateout("r11") _,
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
    core::arch::naked_asm!("mov rax, {nr}", "syscall", "ud2", nr = const SYS_RT_SIGRETURN)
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
    // stack, only calls `f`, whose frame the call aligns, and never returns
    // here. The rest is the caller's contract.
    unsafe {
        core::arch::asm!(
            "syscall",
            "test rax, rax",
            "jnz 2f",
            "mov rdi, r12",
            "call r13",
            "ud2",
            "2:",
            inlateout("rax") SYS_CLONE => ret,
            in("rdi") flags,
            in("rsi") stack_top,
            in("rdx") ptid,
            in("r10") ctid,
            in("r8") 0u64,
            in("r12") arg,
            in("r13") f,
            lateout("rcx") _,
            lateout("r11") _,
        );
    }
    ret
}

pub const SYS_READ: u64 = 0;
pub const SYS_WRITE: u64 = 1;
pub const SYS_OPEN: u64 = 2;
pub const SYS_CLOSE: u64 = 3;
pub const SYS_STAT: u64 = 4;
pub const SYS_FSTAT: u64 = 5;
pub const SYS_LSTAT: u64 = 6;
pub const SYS_POLL: u64 = 7;
pub const SYS_LSEEK: u64 = 8;
pub const SYS_MMAP: u64 = 9;
pub const SYS_MPROTECT: u64 = 10;
pub const SYS_MUNMAP: u64 = 11;
pub const SYS_BRK: u64 = 12;
pub const SYS_RT_SIGACTION: u64 = 13;
pub const SYS_RT_SIGPROCMASK: u64 = 14;
pub const SYS_RT_SIGRETURN: u64 = 15;
pub const SYS_IOCTL: u64 = 16;
pub const SYS_PREAD64: u64 = 17;
pub const SYS_PWRITE64: u64 = 18;
pub const SYS_READV: u64 = 19;
pub const SYS_WRITEV: u64 = 20;
pub const SYS_PIPE: u64 = 22;
pub const SYS_SELECT: u64 = 23;
pub const SYS_SCHED_YIELD: u64 = 24;
pub const SYS_MREMAP: u64 = 25;
pub const SYS_MSYNC: u64 = 26;
pub const SYS_MINCORE: u64 = 27;
pub const SYS_MADVISE: u64 = 28;
pub const SYS_SHMGET: u64 = 29;
pub const SYS_SHMAT: u64 = 30;
pub const SYS_SHMCTL: u64 = 31;
pub const SYS_DUP: u64 = 32;
pub const SYS_DUP2: u64 = 33;
pub const SYS_PAUSE: u64 = 34;
pub const SYS_NANOSLEEP: u64 = 35;
pub const SYS_GETITIMER: u64 = 36;
pub const SYS_ALARM: u64 = 37;
pub const SYS_SETITIMER: u64 = 38;
pub const SYS_GETPID: u64 = 39;
pub const SYS_SENDFILE: u64 = 40;
pub const SYS_SOCKET: u64 = 41;
pub const SYS_CONNECT: u64 = 42;
pub const SYS_ACCEPT: u64 = 43;
pub const SYS_SENDTO: u64 = 44;
pub const SYS_RECVFROM: u64 = 45;
pub const SYS_SENDMSG: u64 = 46;
pub const SYS_RECVMSG: u64 = 47;
pub const SYS_SHUTDOWN: u64 = 48;
pub const SYS_BIND: u64 = 49;
pub const SYS_LISTEN: u64 = 50;
pub const SYS_GETSOCKNAME: u64 = 51;
pub const SYS_GETPEERNAME: u64 = 52;
pub const SYS_SOCKETPAIR: u64 = 53;
pub const SYS_SETSOCKOPT: u64 = 54;
pub const SYS_GETSOCKOPT: u64 = 55;
pub const SYS_CLONE: u64 = 56;
pub const SYS_FORK: u64 = 57;
pub const SYS_VFORK: u64 = 58;
pub const SYS_EXECVE: u64 = 59;
pub const SYS_EXIT: u64 = 60;
pub const SYS_WAIT4: u64 = 61;
pub const SYS_KILL: u64 = 62;
pub const SYS_UNAME: u64 = 63;
pub const SYS_SEMGET: u64 = 64;
pub const SYS_SEMOP: u64 = 65;
pub const SYS_SEMCTL: u64 = 66;
pub const SYS_SHMDT: u64 = 67;
pub const SYS_MSGGET: u64 = 68;
pub const SYS_MSGSND: u64 = 69;
pub const SYS_MSGRCV: u64 = 70;
pub const SYS_MSGCTL: u64 = 71;
pub const SYS_FCNTL: u64 = 72;
pub const SYS_FLOCK: u64 = 73;
pub const SYS_FSYNC: u64 = 74;
pub const SYS_FDATASYNC: u64 = 75;
pub const SYS_TRUNCATE: u64 = 76;
pub const SYS_FTRUNCATE: u64 = 77;
pub const SYS_GETDENTS: u64 = 78;
pub const SYS_GETCWD: u64 = 79;
pub const SYS_CHDIR: u64 = 80;
pub const SYS_FCHDIR: u64 = 81;
pub const SYS_RENAME: u64 = 82;
pub const SYS_MKDIR: u64 = 83;
pub const SYS_RMDIR: u64 = 84;
pub const SYS_LINK: u64 = 86;
pub const SYS_UNLINK: u64 = 87;
pub const SYS_SYMLINK: u64 = 88;
pub const SYS_READLINK: u64 = 89;
pub const SYS_CHMOD: u64 = 90;
pub const SYS_FCHMOD: u64 = 91;
pub const SYS_CHOWN: u64 = 92;
pub const SYS_FCHOWN: u64 = 93;
pub const SYS_LCHOWN: u64 = 94;
pub const SYS_UMASK: u64 = 95;
pub const SYS_GETTIMEOFDAY: u64 = 96;
pub const SYS_GETRLIMIT: u64 = 97;
pub const SYS_GETRUSAGE: u64 = 98;
pub const SYS_SYSINFO: u64 = 99;
pub const SYS_TIMES: u64 = 100;
pub const SYS_PTRACE: u64 = 101;
pub const SYS_GETUID: u64 = 102;
pub const SYS_SYSLOG: u64 = 103;
pub const SYS_GETGID: u64 = 104;
pub const SYS_SETUID: u64 = 105;
pub const SYS_SETGID: u64 = 106;
pub const SYS_GETEUID: u64 = 107;
pub const SYS_GETEGID: u64 = 108;
pub const SYS_SETPGID: u64 = 109;
pub const SYS_GETPPID: u64 = 110;
pub const SYS_GETPGRP: u64 = 111;
pub const SYS_SETSID: u64 = 112;
pub const SYS_SETREUID: u64 = 113;
pub const SYS_SETREGID: u64 = 114;
pub const SYS_GETGROUPS: u64 = 115;
pub const SYS_SETGROUPS: u64 = 116;
pub const SYS_SETRESUID: u64 = 117;
pub const SYS_GETRESUID: u64 = 118;
pub const SYS_SETRESGID: u64 = 119;
pub const SYS_GETRESGID: u64 = 120;
pub const SYS_GETPGID: u64 = 121;
pub const SYS_SETFSUID: u64 = 122;
pub const SYS_SETFSGID: u64 = 123;
pub const SYS_GETSID: u64 = 124;
pub const SYS_CAPGET: u64 = 125;
pub const SYS_CAPSET: u64 = 126;
pub const SYS_RT_SIGPENDING: u64 = 127;
pub const SYS_RT_SIGTIMEDWAIT: u64 = 128;
pub const SYS_RT_SIGQUEUEINFO: u64 = 129;
pub const SYS_RT_SIGSUSPEND: u64 = 130;
pub const SYS_SIGALTSTACK: u64 = 131;
pub const SYS_UTIME: u64 = 132;
pub const SYS_MKNOD: u64 = 133;
pub const SYS_PERSONALITY: u64 = 135;
pub const SYS_STATFS: u64 = 137;
pub const SYS_FSTATFS: u64 = 138;
pub const SYS_GETPRIORITY: u64 = 140;
pub const SYS_SETPRIORITY: u64 = 141;
pub const SYS_CREAT: u64 = 85;
pub const SYS_SCHED_SETPARAM: u64 = 142;
pub const SYS_SCHED_GETPARAM: u64 = 143;
pub const SYS_SCHED_SETSCHEDULER: u64 = 144;
pub const SYS_SCHED_SETATTR: u64 = 314;
pub const SYS_SCHED_GETATTR: u64 = 315;
pub const SYS_SCHED_GETSCHEDULER: u64 = 145;
pub const SYS_SCHED_GET_PRIORITY_MAX: u64 = 146;
pub const SYS_SCHED_GET_PRIORITY_MIN: u64 = 147;
pub const SYS_SCHED_RR_GET_INTERVAL: u64 = 148;
pub const SYS_MLOCK: u64 = 149;
pub const SYS_MUNLOCK: u64 = 150;
pub const SYS_MLOCKALL: u64 = 151;
pub const SYS_MUNLOCKALL: u64 = 152;
pub const SYS_VHANGUP: u64 = 153;
pub const SYS_PIVOT_ROOT: u64 = 155;
pub const SYS_PRCTL: u64 = 157;
pub const SYS_ARCH_PRCTL: u64 = 158;
pub const SYS_ADJTIMEX: u64 = 159;
pub const SYS_SETRLIMIT: u64 = 160;
pub const SYS_CHROOT: u64 = 161;
pub const SYS_SYNC: u64 = 162;
pub const SYS_ACCT: u64 = 163;
pub const SYS_SETTIMEOFDAY: u64 = 164;
pub const SYS_MOUNT: u64 = 165;
pub const SYS_UMOUNT2: u64 = 166;
pub const SYS_SWAPON: u64 = 167;
pub const SYS_SWAPOFF: u64 = 168;
pub const SYS_REBOOT: u64 = 169;
pub const SYS_SETHOSTNAME: u64 = 170;
pub const SYS_SETDOMAINNAME: u64 = 171;
pub const SYS_IOPL: u64 = 172;
pub const SYS_IOPERM: u64 = 173;
pub const SYS_INIT_MODULE: u64 = 175;
pub const SYS_DELETE_MODULE: u64 = 176;
pub const SYS_GETTID: u64 = 186;
pub const SYS_READAHEAD: u64 = 187;
pub const SYS_SETXATTR: u64 = 188;
pub const SYS_LSETXATTR: u64 = 189;
pub const SYS_FSETXATTR: u64 = 190;
pub const SYS_GETXATTR: u64 = 191;
pub const SYS_LGETXATTR: u64 = 192;
pub const SYS_FGETXATTR: u64 = 193;
pub const SYS_LISTXATTR: u64 = 194;
pub const SYS_LLISTXATTR: u64 = 195;
pub const SYS_FLISTXATTR: u64 = 196;
pub const SYS_REMOVEXATTR: u64 = 197;
pub const SYS_LREMOVEXATTR: u64 = 198;
pub const SYS_FREMOVEXATTR: u64 = 199;
pub const SYS_TKILL: u64 = 200;
pub const SYS_TIME: u64 = 201;
pub const SYS_FUTEX: u64 = 202;
pub const SYS_SCHED_SETAFFINITY: u64 = 203;
pub const SYS_SCHED_GETAFFINITY: u64 = 204;
pub const SYS_IO_SETUP: u64 = 206;
pub const SYS_IO_DESTROY: u64 = 207;
pub const SYS_IO_GETEVENTS: u64 = 208;
pub const SYS_IO_SUBMIT: u64 = 209;
pub const SYS_IO_CANCEL: u64 = 210;
pub const SYS_EPOLL_CREATE: u64 = 213;
pub const SYS_GETDENTS64: u64 = 217;
pub const SYS_SET_TID_ADDRESS: u64 = 218;
pub const SYS_SEMTIMEDOP: u64 = 220;
pub const SYS_FADVISE64: u64 = 221;
pub const SYS_TIMER_CREATE: u64 = 222;
pub const SYS_TIMER_SETTIME: u64 = 223;
pub const SYS_TIMER_GETTIME: u64 = 224;
pub const SYS_TIMER_GETOVERRUN: u64 = 225;
pub const SYS_TIMER_DELETE: u64 = 226;
pub const SYS_CLOCK_SETTIME: u64 = 227;
pub const SYS_CLOCK_GETTIME: u64 = 228;
pub const SYS_CLOCK_GETRES: u64 = 229;
pub const SYS_CLOCK_NANOSLEEP: u64 = 230;
pub const SYS_EXIT_GROUP: u64 = 231;
pub const SYS_EPOLL_WAIT: u64 = 232;
pub const SYS_EPOLL_CTL: u64 = 233;
pub const SYS_TGKILL: u64 = 234;
pub const SYS_UTIMES: u64 = 235;
pub const SYS_MBIND: u64 = 237;
pub const SYS_SET_MEMPOLICY: u64 = 238;
pub const SYS_GET_MEMPOLICY: u64 = 239;
pub const SYS_MQ_OPEN: u64 = 240;
pub const SYS_MQ_UNLINK: u64 = 241;
pub const SYS_MQ_TIMEDSEND: u64 = 242;
pub const SYS_MQ_TIMEDRECEIVE: u64 = 243;
pub const SYS_MQ_NOTIFY: u64 = 244;
pub const SYS_MQ_GETSETATTR: u64 = 245;
pub const SYS_WAITID: u64 = 247;
pub const SYS_ADD_KEY: u64 = 248;
pub const SYS_REQUEST_KEY: u64 = 249;
pub const SYS_KEYCTL: u64 = 250;
pub const SYS_IOPRIO_SET: u64 = 251;
pub const SYS_IOPRIO_GET: u64 = 252;
pub const SYS_INOTIFY_INIT: u64 = 253;
pub const SYS_INOTIFY_ADD_WATCH: u64 = 254;
pub const SYS_INOTIFY_RM_WATCH: u64 = 255;
pub const SYS_MIGRATE_PAGES: u64 = 256;
pub const SYS_OPENAT: u64 = 257;
pub const SYS_MKDIRAT: u64 = 258;
pub const SYS_MKNODAT: u64 = 259;
pub const SYS_FCHOWNAT: u64 = 260;
pub const SYS_FUTIMESAT: u64 = 261;
pub const SYS_NEWFSTATAT: u64 = 262;
pub const SYS_UNLINKAT: u64 = 263;
pub const SYS_RENAMEAT: u64 = 264;
pub const SYS_LINKAT: u64 = 265;
pub const SYS_SYMLINKAT: u64 = 266;
pub const SYS_READLINKAT: u64 = 267;
pub const SYS_FCHMODAT: u64 = 268;
pub const SYS_FACCESSAT: u64 = 269;
pub const SYS_PSELECT6: u64 = 270;
pub const SYS_PPOLL: u64 = 271;
pub const SYS_UNSHARE: u64 = 272;
pub const SYS_SET_ROBUST_LIST: u64 = 273;
pub const SYS_GET_ROBUST_LIST: u64 = 274;
pub const SYS_SPLICE: u64 = 275;
pub const SYS_TEE: u64 = 276;
pub const SYS_SYNC_FILE_RANGE: u64 = 277;
pub const SYS_VMSPLICE: u64 = 278;
pub const SYS_MOVE_PAGES: u64 = 279;
pub const SYS_UTIMENSAT: u64 = 280;
pub const SYS_EPOLL_PWAIT: u64 = 281;
pub const SYS_SIGNALFD: u64 = 282;
pub const SYS_TIMERFD_CREATE: u64 = 283;
pub const SYS_EVENTFD: u64 = 284;
pub const SYS_FALLOCATE: u64 = 285;
pub const SYS_TIMERFD_SETTIME: u64 = 286;
pub const SYS_TIMERFD_GETTIME: u64 = 287;
pub const SYS_ACCEPT4: u64 = 288;
pub const SYS_SIGNALFD4: u64 = 289;
pub const SYS_EVENTFD2: u64 = 290;
pub const SYS_EPOLL_CREATE1: u64 = 291;
pub const SYS_DUP3: u64 = 292;
pub const SYS_PIPE2: u64 = 293;
pub const SYS_INOTIFY_INIT1: u64 = 294;
pub const SYS_PREADV: u64 = 295;
pub const SYS_PWRITEV: u64 = 296;
pub const SYS_RT_TGSIGQUEUEINFO: u64 = 297;
pub const SYS_RECVMMSG: u64 = 299;
pub const SYS_FANOTIFY_INIT: u64 = 300;
pub const SYS_FANOTIFY_MARK: u64 = 301;
pub const SYS_PRLIMIT64: u64 = 302;
pub const SYS_NAME_TO_HANDLE_AT: u64 = 303;
pub const SYS_OPEN_BY_HANDLE_AT: u64 = 304;
pub const SYS_SYNCFS: u64 = 306;
pub const SYS_SENDMMSG: u64 = 307;
pub const SYS_SETNS: u64 = 308;
pub const SYS_GETCPU: u64 = 309;
pub const SYS_PROCESS_VM_READV: u64 = 310;
pub const SYS_PROCESS_VM_WRITEV: u64 = 311;
pub const SYS_KCMP: u64 = 312;
pub const SYS_FINIT_MODULE: u64 = 313;
pub const SYS_RENAMEAT2: u64 = 316;
pub const SYS_SECCOMP: u64 = 317;
pub const SYS_GETRANDOM: u64 = 318;
pub const SYS_MEMFD_CREATE: u64 = 319;
pub const SYS_BPF: u64 = 321;
pub const SYS_EXECVEAT: u64 = 322;
pub const SYS_MEMBARRIER: u64 = 324;
pub const SYS_MLOCK2: u64 = 325;
pub const SYS_COPY_FILE_RANGE: u64 = 326;
pub const SYS_PREADV2: u64 = 327;
pub const SYS_PWRITEV2: u64 = 328;
pub const SYS_STATX: u64 = 332;
pub const SYS_IO_PGETEVENTS: u64 = 333;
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

pub const PR_TSC_ENABLE: i32 = 1;
pub const PR_TSC_SIGSEGV: i32 = 2;

pub const ARCH_SET_GS: i32 = 0x1001;

// SAFETY: numbers and arguments as in Linux
// arch/x86/include/uapi/asm/ptrace-abi.h (`struct user_regs_struct`)
crate::cmds! {
    unsafe Ptrace {
        PTRACE_GETREGS = 12 => Out<[u64; 27]>;
        PTRACE_SETREGS = 13 => In<[u64; 27]>;
    }
}

// SAFETY: numbers and arguments as in Linux arch/x86/include/uapi/asm/prctl.h
crate::cmds! {
    unsafe ArchPrctl {
        ARCH_GET_FS = 0x1003 => Out<u64>;
        ARCH_GET_GS = 0x1004 => Out<u64>;
        ARCH_GET_CPUID = 0x1011 => Int;
        ARCH_SET_CPUID = 0x1012 => Int;
    }
}
pub const ARCH_SET_FS: i32 = 0x1002;

/// `struct stat` (arch/x86/include/uapi/asm/stat.h, x86_64 layout)
#[repr(C)]
#[derive(Default)]
pub struct Stat {
    pub st_dev: u64,
    pub st_ino: u64,
    pub st_nlink: u64,
    pub st_mode: u32,
    pub st_uid: u32,
    pub st_gid: u32,
    pub _pad0: u32,
    pub st_rdev: u64,
    pub st_size: i64,
    pub st_blksize: i64,
    pub st_blocks: i64,
    pub st_atime: i64,
    pub st_atime_nsec: i64,
    pub st_mtime: i64,
    pub st_mtime_nsec: i64,
    pub st_ctime: i64,
    pub st_ctime_nsec: i64,
    pub _unused: [i64; 3],
}

impl Stat {
    /// `st_nlink`, whose width the architectures do not share
    pub fn nlink(&self) -> u64 {
        self.st_nlink
    }

    /// `st_blksize`, as [`Self::nlink`]
    pub fn blksize(&self) -> i64 {
        self.st_blksize
    }
}

pub const O_DIRECT: u32 = 0o40000;

pub const O_LARGEFILE: u32 = 0o100000;

pub const O_DIRECTORY: u32 = 0o200000;

pub const O_NOFOLLOW: u32 = 0o400000;

/// `struct epoll_event` (include/uapi/linux/eventpoll.h): EPOLL_PACKED on
/// x86_64, so 12 bytes with `data` at offset 4.
#[repr(C, packed)]
#[derive(Clone, Copy)]
pub struct EpollEvent {
    /// Event mask (EPOLLIN, EPOLLOUT, etc.)
    pub events: u32,
    /// User data (passed back unchanged)
    pub data: u64,
}

/// `struct semid64_ds` (arch/x86/include/uapi/asm/sembuf.h): x86_64 keeps
/// an unused word after each time field
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Semid64Ds {
    pub sem_perm: Ipc64Perm,
    pub sem_otime: i64,
    pub _unused1: u64,
    pub sem_ctime: i64,
    pub _unused2: u64,
    pub sem_nsems: u64,
    pub _unused3: u64,
    pub _unused4: u64,
}

#[inline(always)]
pub fn sys_open(path: &CStr, flags: u32, mode: u32) -> i64 {
    // SAFETY: a live string, which the kernel only reads
    unsafe { syscall!(SYS_OPEN, path, flags, mode) }
}

#[inline(always)]
pub fn sys_creat(path: &CStr, mode: u32) -> i64 {
    // SAFETY: a live string, which the kernel only reads
    unsafe { syscall!(SYS_CREAT, path, mode) }
}

#[inline(always)]
pub fn sys_dup2(oldfd: i32, newfd: i32) -> i64 {
    // SAFETY: takes numbers only
    unsafe { syscall!(SYS_DUP2, oldfd, newfd) }
}

/// Legacy getdents (struct linux_dirent; x86-64 only)
#[inline(always)]
pub fn sys_getdents(fd: u64, dirp: impl Dst) -> i64 {
    let (ptr, len) = dirp.raw();
    // SAFETY: `Dst`'s contract covers the memory passed
    unsafe { syscall!(SYS_GETDENTS, fd, ptr, len) }
}

#[inline(always)]
pub fn sys_mkdir(pathname: &CStr, mode: u32) -> i64 {
    // SAFETY: a live string, which the kernel only reads
    unsafe { syscall!(SYS_MKDIR, pathname, mode) }
}

#[inline(always)]
pub fn sys_rmdir(pathname: &CStr) -> i64 {
    // SAFETY: a live string, which the kernel only reads
    unsafe { syscall!(SYS_RMDIR, pathname) }
}

#[inline(always)]
pub fn sys_mknod(pathname: &CStr, mode: u32, dev: u64) -> i64 {
    // SAFETY: a live string, which the kernel only reads
    unsafe { syscall!(SYS_MKNOD, pathname, mode, dev) }
}

/// utimes(pathname, times): access and modification time, NULL for
/// `None`
#[inline(always)]
pub fn sys_utimes(pathname: Option<&CStr>, times: Option<&[Timeval; 2]>) -> i64 {
    // SAFETY: live references, which the kernel only reads
    unsafe { syscall!(SYS_UTIMES, pathname, times) }
}

/// futimesat(dirfd, pathname, times): utimes relative to `dirfd`, NULL
/// for `None`
#[inline(always)]
pub fn sys_futimesat(dirfd: i32, pathname: Option<&CStr>, times: Option<&[Timeval; 2]>) -> i64 {
    // SAFETY: live references, which the kernel only reads
    unsafe { syscall!(SYS_FUTIMESAT, dirfd, pathname, times) }
}

/// utime(pathname, times): `times` is struct utimbuf (actime, modtime),
/// NULL for `None`
#[inline(always)]
pub fn sys_utime(pathname: Option<&CStr>, times: Option<&[i64; 2]>) -> i64 {
    // SAFETY: live references, which the kernel only reads
    unsafe { syscall!(SYS_UTIME, pathname, times) }
}

#[inline(always)]
pub fn sys_symlink(target: &CStr, linkpath: &CStr) -> i64 {
    // SAFETY: live strings, which the kernel only reads
    unsafe { syscall!(SYS_SYMLINK, target, linkpath) }
}

#[inline(always)]
pub fn sys_readlink(pathname: &CStr, buf: impl Dst) -> i64 {
    let (ptr, len) = buf.raw();
    // SAFETY: `Dst`'s contract covers the memory passed; the names are C strings
    unsafe { syscall!(SYS_READLINK, pathname, ptr, len) }
}

#[inline(always)]
pub fn sys_link(oldpath: &CStr, newpath: &CStr) -> i64 {
    // SAFETY: live strings, which the kernel only reads
    unsafe { syscall!(SYS_LINK, oldpath, newpath) }
}

#[inline(always)]
pub fn sys_unlink(pathname: &CStr) -> i64 {
    // SAFETY: a live string, which the kernel only reads
    unsafe { syscall!(SYS_UNLINK, pathname) }
}

#[inline(always)]
pub fn sys_rename(oldpath: &CStr, newpath: &CStr) -> i64 {
    // SAFETY: live strings, which the kernel only reads
    unsafe { syscall!(SYS_RENAME, oldpath, newpath) }
}

#[inline(always)]
pub fn sys_chmod(pathname: &CStr, mode: u32) -> i64 {
    // SAFETY: a live string, which the kernel only reads
    unsafe { syscall!(SYS_CHMOD, pathname, mode) }
}

#[inline(always)]
pub fn sys_chown(pathname: &CStr, owner: u32, group: u32) -> i64 {
    // SAFETY: a live string, which the kernel only reads
    unsafe { syscall!(SYS_CHOWN, pathname, owner, group) }
}

#[inline(always)]
pub fn sys_lchown(pathname: &CStr, owner: u32, group: u32) -> i64 {
    // SAFETY: a live string, which the kernel only reads
    unsafe { syscall!(SYS_LCHOWN, pathname, owner, group) }
}

#[inline(always)]
pub fn sys_stat(pathname: &CStr, statbuf: &mut Stat) -> i64 {
    // SAFETY: live references to what the kernel reads and writes
    unsafe { syscall!(SYS_STAT, pathname, statbuf) }
}

#[inline(always)]
pub fn sys_lstat(pathname: &CStr, statbuf: &mut Stat) -> i64 {
    // SAFETY: live references to what the kernel reads and writes
    unsafe { syscall!(SYS_LSTAT, pathname, statbuf) }
}

#[inline(always)]
pub fn sys_getpgrp() -> i64 {
    // SAFETY: takes no arguments
    unsafe { syscall!(SYS_GETPGRP) }
}

/// clone(flags, child_stack, parent_tidptr, child_tidptr, tls)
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
            child_tidptr,
            tls
        )
    }
}

#[inline(always)]
pub fn sys_fork() -> i64 {
    // SAFETY: the child has its own copy of everything
    unsafe { syscall!(SYS_FORK) }
}

/// vfork()
///
/// # Safety
/// The child, which runs on the caller's frame, only execs or exits.
#[inline(always)]
pub unsafe fn sys_vfork() -> i64 {
    // SAFETY: the caller's
    unsafe { syscall!(SYS_VFORK) }
}

/// pause() - sleep until a signal handler runs (always -EINTR)
#[inline(always)]
pub fn sys_pause() -> i64 {
    // SAFETY: takes no arguments
    unsafe { syscall!(SYS_PAUSE) }
}

#[inline(always)]
pub fn sys_time(tloc: Option<&mut i64>) -> i64 {
    // SAFETY: live references to what the kernel reads and writes
    unsafe { syscall!(SYS_TIME, tloc) }
}

/// eventfd(initval) - create eventfd (legacy, x86_64 only)
#[inline(always)]
pub fn sys_eventfd(initval: u32) -> i64 {
    // SAFETY: takes numbers only
    unsafe { syscall!(SYS_EVENTFD, initval) }
}

/// epoll_create(size) - create an epoll instance (size is ignored but must be > 0)
#[inline(always)]
pub fn sys_epoll_create(size: i32) -> i64 {
    // SAFETY: takes numbers only
    unsafe { syscall!(SYS_EPOLL_CREATE, size) }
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
    unsafe { syscall!(SYS_EPOLL_WAIT, epfd, events, maxevents, timeout) }
}

/// epoll_wait(epfd, events, maxevents, timeout) - wait for events
#[inline(always)]
pub fn sys_epoll_wait(epfd: i32, events: &mut [EpollEvent], timeout: i32) -> i64 {
    // SAFETY: live references to what the kernel reads and writes
    unsafe {
        syscall!(
            SYS_EPOLL_WAIT,
            epfd,
            events.as_mut_ptr(),
            events.len(),
            timeout
        )
    }
}

#[inline(always)]
pub fn sys_pipe(pipefd: &mut [i32; 2]) -> i64 {
    // SAFETY: live references to what the kernel reads and writes
    unsafe { syscall!(SYS_PIPE, pipefd) }
}

#[inline(always)]
pub fn sys_poll(fds: &mut [PollFd], timeout: i32) -> i64 {
    // SAFETY: live references to what the kernel reads and writes
    unsafe { syscall!(SYS_POLL, list_mut(fds), fds.len(), timeout) }
}

#[inline(always)]
pub fn sys_select(
    nfds: i32,
    readfds: Option<&mut [u64]>,
    writefds: Option<&mut [u64]>,
    exceptfds: Option<&mut [u64]>,
    timeout: Option<&mut Timeval>,
) -> i64 {
    let sets = [readfds, writefds, exceptfds].map(|s| words(s, nfds));
    // SAFETY: live references to what the kernel reads and writes, of
    // `nfds` bits each
    unsafe { syscall!(SYS_SELECT, nfds, sets[0], sets[1], sets[2], timeout) }
}

#[inline(always)]
pub fn sys_arch_prctl<K: Kind>(code: ArchPrctl<K>, arg: K::Arg<'_>) -> i64 {
    // SAFETY: the argument the code takes (`Cmd::new`)
    unsafe { syscall!(SYS_ARCH_PRCTL, code.nr(), K::reg(arg)) }
}

/// arch_prctl(ARCH_SET_FS or ARCH_SET_GS, base)
///
/// # Safety
/// No live code relies on the old base.
#[inline(always)]
pub unsafe fn sys_arch_prctl_base(code: i32, base: u64) -> i64 {
    // SAFETY: the caller's
    unsafe { syscall!(SYS_ARCH_PRCTL, code, base) }
}

/// inotify_init(void) - legacy, create inotify instance
#[inline(always)]
pub fn sys_inotify_init() -> i64 {
    // SAFETY: takes no arguments
    unsafe { syscall!(SYS_INOTIFY_INIT) }
}

#[inline(always)]
pub fn sys_iopl(level: u32) -> i64 {
    // SAFETY: takes numbers only
    unsafe { syscall!(SYS_IOPL, level) }
}

#[inline(always)]
pub fn sys_ioperm(from: u64, num: u64, turn_on: i32) -> i64 {
    // SAFETY: takes numbers only
    unsafe { syscall!(SYS_IOPERM, from, num, turn_on) }
}

/// alarm(seconds) (x86-64 only)
#[inline(always)]
pub fn sys_alarm(seconds: u32) -> i64 {
    // SAFETY: takes numbers only
    unsafe { syscall!(SYS_ALARM, seconds) }
}

/// The word at any address, read by an instruction of its own
#[inline(always)]
pub(crate) fn load_word(addr: u64) -> u64 {
    let v;
    // SAFETY: only reads, and a signal is the handler's business
    unsafe {
        core::arch::asm!("mov {v}, [{a}]", a = in(reg) addr, v = out(reg) v, options(nostack, readonly));
    }
    v
}
