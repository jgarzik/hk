//! The syscall table, shared by every architecture (Linux
//! sys_call_table): [`Sys`] names a call, each arch maps its numbers
//! to it (`arch::*::syscall::sys_of`).

use crate::task::Fd;
use crate::uaccess::UserPtr;
use crate::util::error::{KernelError, SysRet};

#[inline]
fn fd(raw: u64) -> Fd {
    Fd::from_raw(raw as i32)
}

/// A system call, independent of its per-arch number
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Sys {
    Accept,
    Accept4,
    Acct,
    AddKey,
    Adjtimex,
    Bind,
    Bpf,
    Brk,
    Capget,
    Capset,
    Chdir,
    Chroot,
    ClockGetres,
    ClockGettime,
    ClockNanosleep,
    ClockSettime,
    Clone,
    Clone3,
    Close,
    CloseRange,
    Connect,
    CopyFileRange,
    Dup,
    Dup3,
    EpollCreate1,
    EpollCtl,
    EpollPwait,
    EpollPwait2,
    Eventfd2,
    Execve,
    Execveat,
    Exit,
    ExitGroup,
    Faccessat,
    Faccessat2,
    Fadvise64,
    Fallocate,
    FanotifyInit,
    FanotifyMark,
    Fchdir,
    Fchmod,
    Fchmodat,
    Fchmodat2,
    Fchown,
    Fchownat,
    Fcntl,
    Fdatasync,
    Fgetxattr,
    Flistxattr,
    Flock,
    Fremovexattr,
    Fsetxattr,
    Fstat,
    Fstatfs,
    Fsync,
    Ftruncate,
    Futex,
    FutexWaitv,
    Getcpu,
    Getcwd,
    Getdents64,
    Getegid,
    Geteuid,
    Getgid,
    Getgroups,
    Getitimer,
    Getpeername,
    Getpgid,
    Getpid,
    Getppid,
    Getpriority,
    Getrandom,
    InitModule,
    FinitModule,
    DeleteModule,
    Getresgid,
    Getresuid,
    Getrlimit,
    Getrusage,
    Getsid,
    Getsockname,
    Getsockopt,
    Gettid,
    Gettimeofday,
    Getuid,
    Getxattr,
    GetMempolicy,
    GetRobustList,
    InotifyAddWatch,
    InotifyInit1,
    InotifyRmWatch,
    Ioctl,
    IoprioGet,
    IoprioSet,
    IoCancel,
    IoDestroy,
    IoGetevents,
    IoPgetevents,
    IoSetup,
    IoSubmit,
    IoUringEnter,
    IoUringRegister,
    IoUringSetup,
    Kcmp,
    KexecLoad,
    Keyctl,
    Kill,
    Lgetxattr,
    Linkat,
    Listen,
    Listns,
    Listxattr,
    Llistxattr,
    Lremovexattr,
    Lseek,
    Lsetxattr,
    Madvise,
    Mbind,
    Membarrier,
    MemfdCreate,
    MigratePages,
    Mincore,
    Mkdirat,
    Mknodat,
    Mlock,
    Mlock2,
    Mlockall,
    Mmap,
    Mount,
    OpenTree,
    MoveMount,
    Fsopen,
    Fsconfig,
    Fsmount,
    Fspick,
    MountSetattr,
    Statmount,
    Listmount,
    MovePages,
    Mprotect,
    MqGetsetattr,
    MqNotify,
    MqOpen,
    MqTimedreceive,
    MqTimedsend,
    MqUnlink,
    Mremap,
    Msgctl,
    Msgget,
    Msgrcv,
    Msgsnd,
    Msync,
    Munlock,
    Munlockall,
    Munmap,
    NameToHandleAt,
    Nanosleep,
    Newfstatat,
    OpenByHandleAt,
    Openat,
    Openat2,
    PerfEventOpen,
    Personality,
    PidfdGetfd,
    PidfdOpen,
    PidfdSendSignal,
    Pipe2,
    PivotRoot,
    Ppoll,
    RestartSyscall,
    Prctl,
    Pread64,
    Preadv,
    Preadv2,
    Prlimit64,
    ProcessVmReadv,
    ProcessVmWritev,
    Pselect6,
    Ptrace,
    Pwrite64,
    Pwritev,
    Pwritev2,
    Read,
    Readahead,
    Readlinkat,
    Readv,
    Reboot,
    Recvfrom,
    Recvmmsg,
    Recvmsg,
    Removexattr,
    Renameat,
    Renameat2,
    RequestKey,
    Rseq,
    RtSigaction,
    RtSigpending,
    RtSigprocmask,
    RtSigqueueinfo,
    RtSigsuspend,
    RtSigtimedwait,
    RtTgsigqueueinfo,
    SchedGetaffinity,
    SchedGetparam,
    SchedGetscheduler,
    SchedGetPriorityMax,
    SchedGetPriorityMin,
    SchedRrGetInterval,
    SchedSetaffinity,
    SchedSetparam,
    SchedSetscheduler,
    SchedYield,
    Seccomp,
    Semctl,
    Semget,
    Semop,
    Semtimedop,
    Sendfile,
    Sendmmsg,
    Sendmsg,
    Sendto,
    Setdomainname,
    Setfsgid,
    Setfsuid,
    Setgid,
    Setgroups,
    Sethostname,
    Setitimer,
    Setns,
    Setpgid,
    Setpriority,
    Setregid,
    Setresgid,
    Setresuid,
    Setreuid,
    Setrlimit,
    Setsid,
    Setsockopt,
    Settimeofday,
    Setuid,
    Setxattr,
    SetMempolicy,
    SetRobustList,
    SetTidAddress,
    Shmat,
    Shmctl,
    Shmdt,
    Shmget,
    Shutdown,
    Sigaltstack,
    Signalfd4,
    Socket,
    Socketpair,
    Splice,
    Statfs,
    Statx,
    Swapoff,
    Swapon,
    Symlinkat,
    Sync,
    Syncfs,
    SyncFileRange,
    Sysinfo,
    Syslog,
    Tee,
    Tgkill,
    TimerfdCreate,
    TimerfdGettime,
    TimerfdSettime,
    TimerCreate,
    TimerDelete,
    TimerGetoverrun,
    TimerGettime,
    TimerSettime,
    Times,
    Tkill,
    Truncate,
    Umask,
    Umount2,
    Uname,
    Unlinkat,
    Unshare,
    Utimensat,
    Vhangup,
    Vmsplice,
    Wait4,
    Waitid,
    Write,
    Writev,
}

/// Run `sys` with the raw argument registers `a`; the return register
pub fn dispatch(sys: Sys, a: [u64; 6]) -> u64 {
    match sys {
        Sys::Accept => {
            crate::net::syscall::sys_accept(a[0] as i32, UserPtr::new(a[1]), UserPtr::new(a[2]))
                .ret() as u64
        }
        Sys::Accept4 => crate::net::syscall::sys_accept4(
            a[0] as i32,
            UserPtr::new(a[1]),
            UserPtr::new(a[2]),
            a[3] as i32,
        )
        .ret() as u64,
        Sys::Acct => crate::task::acct::sys_acct(UserPtr::new(a[0])).ret() as u64,
        Sys::AddKey => crate::keys::sys_add_key(
            UserPtr::new(a[0]),
            UserPtr::new(a[1]),
            UserPtr::new(a[2]),
            a[3],
            a[4] as i32,
        )
        .ret() as u64,
        Sys::Adjtimex => crate::time::time_syscall::sys_adjtimex(UserPtr::new(a[0])).ret() as u64,
        Sys::Bind => {
            crate::net::syscall::sys_bind(a[0] as i32, UserPtr::new(a[1]), a[2]).ret() as u64
        }
        Sys::Bpf => crate::bpf::sys_bpf(a[0] as i32, UserPtr::new(a[1]), a[2] as u32).ret() as u64,
        Sys::Brk => crate::mm::vma::syscall::sys_brk(a[0]).ret() as u64,
        Sys::Capget => {
            crate::task::cred::sys_capget(UserPtr::new(a[0]), UserPtr::new(a[1])).ret() as u64
        }
        Sys::Capset => {
            crate::task::cred::sys_capset(UserPtr::new(a[0]), UserPtr::new(a[1])).ret() as u64
        }
        Sys::Chdir => crate::fs::syscall::sys_chdir(UserPtr::new(a[0])).ret() as u64,
        Sys::Chroot => crate::fs::syscall::sys_chroot(UserPtr::new(a[0])).ret() as u64,
        Sys::ClockGetres => {
            crate::time::time_syscall::sys_clock_getres(a[0] as i32, UserPtr::new(a[1])).ret()
                as u64
        }
        Sys::ClockGettime => {
            crate::time::time_syscall::sys_clock_gettime(a[0] as i32, UserPtr::new(a[1])).ret()
                as u64
        }
        Sys::ClockNanosleep => crate::time::time_syscall::sys_clock_nanosleep(
            a[0] as i32,
            a[1] as i32,
            UserPtr::new(a[2]),
            UserPtr::new(a[3]),
        )
        .ret() as u64,
        Sys::ClockSettime => {
            crate::time::time_syscall::sys_clock_settime(a[0] as i32, UserPtr::new(a[1])).ret()
                as u64
        }
        Sys::Clone => {
            let (ctid, tls) = if crate::arch::CLONE_BACKWARDS {
                (a[4], a[3])
            } else {
                (a[3], a[4])
            };
            crate::task::proc::sys_clone(a[0], a[1], UserPtr::new(a[2]), UserPtr::new(ctid), tls)
                .ret() as u64
        }
        Sys::Clone3 => crate::task::proc::sys_clone3(UserPtr::new(a[0]), a[1]).ret() as u64,
        Sys::Close => crate::fs::syscall::sys_close(fd(a[0])).ret() as u64,
        Sys::CloseRange => {
            crate::fs::syscall::sys_close_range(a[0] as u32, a[1] as u32, a[2] as u32).ret() as u64
        }
        Sys::Connect => {
            crate::net::syscall::sys_connect(a[0] as i32, UserPtr::new(a[1]), a[2]).ret() as u64
        }
        Sys::CopyFileRange => crate::fs::splice::sys_copy_file_range(
            fd(a[0]),
            UserPtr::new(a[1]),
            fd(a[2]),
            UserPtr::new(a[3]),
            a[4],
            a[5] as u32,
        )
        .ret() as u64,
        Sys::Dup => crate::fs::syscall::sys_dup(fd(a[0])).ret() as u64,
        Sys::Dup3 => crate::fs::syscall::sys_dup3(fd(a[0]), fd(a[1]), a[2] as u32).ret() as u64,
        Sys::EpollCreate1 => crate::io::epoll::sys_epoll_create1(a[0] as i32).ret() as u64,
        Sys::EpollCtl => {
            crate::io::epoll::sys_epoll_ctl(fd(a[0]), a[1] as i32, fd(a[2]), UserPtr::new(a[3]))
                .ret() as u64
        }
        Sys::EpollPwait => crate::io::epoll::sys_epoll_pwait(
            fd(a[0]),
            UserPtr::new(a[1]),
            a[2] as i32,
            a[3] as i32,
            UserPtr::new(a[4]),
            a[5],
        )
        .ret() as u64,
        Sys::EpollPwait2 => crate::io::epoll::sys_epoll_pwait2(
            fd(a[0]),
            UserPtr::new(a[1]),
            a[2] as i32,
            UserPtr::new(a[3]),
            UserPtr::new(a[4]),
            a[5],
        )
        .ret() as u64,
        Sys::Eventfd2 => crate::io::eventfd::sys_eventfd2(a[0] as u32, a[1] as i32).ret() as u64,
        Sys::Execve => crate::task::exec::sys_execve(
            UserPtr::new(a[0]),
            UserPtr::new(a[1]),
            UserPtr::new(a[2]),
        )
        .ret() as u64,
        Sys::Execveat => crate::task::exec::sys_execveat(
            a[0] as i32,
            UserPtr::new(a[1]),
            UserPtr::new(a[2]),
            UserPtr::new(a[3]),
            a[4] as i32,
        )
        .ret() as u64,
        Sys::Exit => crate::task::proc::sys_exit(a[0] as i32),
        Sys::ExitGroup => crate::task::proc::sys_exit_group(a[0] as i32),
        Sys::Faccessat => {
            crate::fs::syscall::sys_faccessat(a[0] as i32, UserPtr::new(a[1]), a[2] as i32).ret()
                as u64
        }
        Sys::Faccessat2 => crate::fs::syscall::sys_faccessat2(
            a[0] as i32,
            UserPtr::new(a[1]),
            a[2] as i32,
            a[3] as i32,
        )
        .ret() as u64,
        Sys::Fadvise64 => {
            crate::fs::syscall::sys_fadvise64(fd(a[0]), a[1] as i64, a[2] as i64, a[3] as i32).ret()
                as u64
        }
        Sys::Fallocate => {
            crate::fs::fd::sys_fallocate(fd(a[0]), a[1] as i32, a[2] as i64, a[3] as i64).ret()
                as u64
        }
        Sys::FanotifyInit => {
            crate::io::fanotify::sys_fanotify_init(a[0] as u32, a[1] as u32).ret() as u64
        }
        Sys::FanotifyMark => crate::io::fanotify::sys_fanotify_mark(
            fd(a[0]),
            a[1] as u32,
            a[2],
            a[3] as i32,
            UserPtr::new(a[4]),
        )
        .ret() as u64,
        Sys::Fchdir => crate::fs::syscall::sys_fchdir(fd(a[0])).ret() as u64,
        Sys::Fchmod => crate::fs::syscall::sys_fchmod(fd(a[0]), a[1] as u32).ret() as u64,
        Sys::Fchmodat => crate::fs::syscall::sys_fchmodat(
            a[0] as i32,
            UserPtr::new(a[1]),
            a[2] as u32,
            a[3] as i32,
        )
        .ret() as u64,
        Sys::Fchmodat2 => crate::fs::syscall::sys_fchmodat2(
            a[0] as i32,
            UserPtr::new(a[1]),
            a[2] as u32,
            a[3] as i32,
        )
        .ret() as u64,
        Sys::Fchown => {
            crate::fs::syscall::sys_fchown(fd(a[0]), a[1] as u32, a[2] as u32).ret() as u64
        }
        Sys::Fchownat => crate::fs::syscall::sys_fchownat(
            a[0] as i32,
            UserPtr::new(a[1]),
            a[2] as u32,
            a[3] as u32,
            a[4] as i32,
        )
        .ret() as u64,
        Sys::Fcntl => crate::fs::syscall::sys_fcntl(fd(a[0]), a[1] as i32, a[2]).ret() as u64,
        Sys::Fdatasync => crate::fs::syscall::sys_fdatasync(fd(a[0])).ret() as u64,
        Sys::Fgetxattr => crate::fs::syscall::sys_fgetxattr(
            fd(a[0]),
            UserPtr::new(a[1]),
            UserPtr::new(a[2]),
            a[3],
        )
        .ret() as u64,
        Sys::Flistxattr => {
            crate::fs::syscall::sys_flistxattr(fd(a[0]), UserPtr::new(a[1]), a[2]).ret() as u64
        }
        Sys::Flock => crate::fs::flock::sys_flock(fd(a[0]), a[1] as i32).ret() as u64,
        Sys::Fremovexattr => {
            crate::fs::syscall::sys_fremovexattr(fd(a[0]), UserPtr::new(a[1])).ret() as u64
        }
        Sys::Fsetxattr => crate::fs::syscall::sys_fsetxattr(
            fd(a[0]),
            UserPtr::new(a[1]),
            UserPtr::new(a[2]),
            a[3],
            a[4] as i32,
        )
        .ret() as u64,
        Sys::Fstat => crate::fs::syscall::sys_fstat(fd(a[0]), UserPtr::new(a[1])).ret() as u64,
        Sys::Fstatfs => crate::fs::syscall::sys_fstatfs(fd(a[0]), UserPtr::new(a[1])).ret() as u64,
        Sys::Fsync => crate::fs::syscall::sys_fsync(fd(a[0])).ret() as u64,
        Sys::Ftruncate => crate::fs::syscall::sys_ftruncate(fd(a[0]), a[1] as i64).ret() as u64,
        Sys::Futex => crate::task::futex::sys_futex(
            UserPtr::new(a[0]),
            a[1] as u32,
            a[2] as u32,
            a[3],
            UserPtr::new(a[4]),
            a[5] as u32,
        )
        .ret() as u64,
        Sys::FutexWaitv => crate::task::futex::sys_futex_waitv(
            UserPtr::new(a[0]),
            a[1] as u32,
            a[2] as u32,
            UserPtr::new(a[3]),
            a[4] as i32,
        )
        .ret() as u64,
        Sys::Getcpu => crate::task::sched::schedsys::sys_getcpu(
            crate::cpu::this_id(),
            UserPtr::new(a[0]),
            UserPtr::new(a[1]),
        )
        .ret() as u64,
        Sys::Getcwd => crate::fs::syscall::sys_getcwd(UserPtr::new(a[0]), a[1]).ret() as u64,
        Sys::Getdents64 => {
            crate::fs::syscall::sys_getdents64(fd(a[0]), UserPtr::new(a[1]), a[2]).ret() as u64
        }
        Sys::Getegid => {
            crate::task::id::sys_getegid(crate::task::current::current_cred().egid).ret() as u64
        }
        Sys::Geteuid => {
            crate::task::id::sys_geteuid(crate::task::current::current_cred().euid).ret() as u64
        }
        Sys::Getgid => {
            crate::task::id::sys_getgid(crate::task::current::current_cred().gid).ret() as u64
        }
        Sys::Getgroups => {
            crate::task::id::sys_getgroups(a[0] as i32, UserPtr::new(a[1])).ret() as u64
        }
        Sys::Getitimer => {
            crate::time::posix_timer::sys_getitimer(a[0] as i32, UserPtr::new(a[1])).ret() as u64
        }
        Sys::Getpeername => crate::net::syscall::sys_getpeername(
            a[0] as i32,
            UserPtr::new(a[1]),
            UserPtr::new(a[2]),
        )
        .ret() as u64,
        Sys::Getpgid => crate::task::pgrp::sys_getpgid(a[0] as i32).ret() as u64,
        Sys::Getpid => crate::task::id::sys_getpid().ret() as u64,
        Sys::Getppid => crate::task::id::sys_getppid().ret() as u64,
        Sys::Getpriority => {
            crate::task::sched::schedsys::sys_getpriority(a[0] as i32, a[1] as i32).ret() as u64
        }
        Sys::Getrandom => {
            crate::random::sys_getrandom(UserPtr::new(a[0]), a[1] as usize, a[2] as u32).ret()
                as u64
        }
        Sys::InitModule => crate::module::syscall::sys_init_module(
            UserPtr::new(a[0]),
            a[1] as usize,
            UserPtr::new(a[2]),
        )
        .ret() as u64,
        Sys::FinitModule => {
            crate::module::syscall::sys_finit_module(fd(a[0]), UserPtr::new(a[1]), a[2] as u32)
                .ret() as u64
        }
        Sys::DeleteModule => {
            crate::module::syscall::sys_delete_module(UserPtr::new(a[0]), a[1] as u32).ret() as u64
        }
        Sys::Getresgid => crate::task::id::sys_getresgid(
            UserPtr::new(a[0]),
            UserPtr::new(a[1]),
            UserPtr::new(a[2]),
            crate::task::current::current_cred(),
        )
        .ret() as u64,
        Sys::Getresuid => crate::task::id::sys_getresuid(
            UserPtr::new(a[0]),
            UserPtr::new(a[1]),
            UserPtr::new(a[2]),
            crate::task::current::current_cred(),
        )
        .ret() as u64,
        Sys::Getrlimit => {
            crate::task::rlimit::sys_getrlimit(a[0] as u32, UserPtr::new(a[1])).ret() as u64
        }
        Sys::Getrusage => {
            crate::task::rusage::sys_getrusage(a[0] as i32, UserPtr::new(a[1])).ret() as u64
        }
        Sys::Getsid => crate::task::pgrp::sys_getsid(a[0] as i32).ret() as u64,
        Sys::Getsockname => crate::net::syscall::sys_getsockname(
            a[0] as i32,
            UserPtr::new(a[1]),
            UserPtr::new(a[2]),
        )
        .ret() as u64,
        Sys::Getsockopt => crate::net::syscall::sys_getsockopt(
            a[0] as i32,
            a[1] as i32,
            a[2] as i32,
            UserPtr::new(a[3]),
            UserPtr::new(a[4]),
        )
        .ret() as u64,
        Sys::Gettid => crate::task::id::sys_gettid().ret() as u64,
        Sys::Gettimeofday => {
            crate::time::time_syscall::sys_gettimeofday(UserPtr::new(a[0]), UserPtr::new(a[1]))
                .ret() as u64
        }
        Sys::Getuid => {
            crate::task::id::sys_getuid(crate::task::current::current_cred().uid).ret() as u64
        }
        Sys::Getxattr => crate::fs::syscall::sys_getxattr(
            UserPtr::new(a[0]),
            UserPtr::new(a[1]),
            UserPtr::new(a[2]),
            a[3],
        )
        .ret() as u64,
        Sys::GetMempolicy => crate::mm::vma::mempolicy::sys_get_mempolicy(
            UserPtr::new(a[0]),
            UserPtr::new(a[1]),
            a[2],
            a[3],
            a[4],
        )
        .ret() as u64,
        Sys::GetRobustList => crate::task::futex::sys_get_robust_list(
            a[0] as i32,
            UserPtr::new(a[1]),
            UserPtr::new(a[2]),
        )
        .ret() as u64,
        Sys::InotifyAddWatch => {
            crate::io::inotify::sys_inotify_add_watch(fd(a[0]), UserPtr::new(a[1]), a[2] as u32)
                .ret() as u64
        }
        Sys::InotifyInit1 => crate::io::inotify::sys_inotify_init1(a[0] as i32).ret() as u64,
        Sys::InotifyRmWatch => {
            crate::io::inotify::sys_inotify_rm_watch(fd(a[0]), a[1] as i32).ret() as u64
        }
        Sys::Ioctl => crate::fs::syscall::sys_ioctl(fd(a[0]), a[1] as u32, a[2]).ret() as u64,
        Sys::IoprioGet => {
            crate::block::ioprio::sys_ioprio_get(a[0] as i32, a[1] as i32).ret() as u64
        }
        Sys::IoprioSet => {
            crate::block::ioprio::sys_ioprio_set(a[0] as i32, a[1] as i32, a[2] as i32).ret() as u64
        }
        Sys::IoUringEnter => crate::io::io_uring::sys_io_uring_enter(
            a[0] as u32,
            a[1] as u32,
            a[2] as u32,
            a[3] as u32,
            a[4],
            a[5] as usize,
        )
        .ret() as u64,
        Sys::IoUringRegister => {
            crate::io::io_uring::sys_io_uring_register(a[0] as u32, a[1] as u32, a[2], a[3] as u32)
                .ret() as u64
        }
        Sys::IoSetup => crate::io::aio::sys_io_setup(a[0] as u32, UserPtr::new(a[1])).ret() as u64,
        Sys::IoDestroy => crate::io::aio::sys_io_destroy(a[0]).ret() as u64,
        Sys::IoSubmit => crate::io::aio::sys_io_submit(a[0], a[1] as i64, a[2]).ret() as u64,
        Sys::IoCancel => crate::io::aio::sys_io_cancel(a[0], a[1], a[2]).ret() as u64,
        Sys::IoGetevents => {
            crate::io::aio::sys_io_getevents(a[0], a[1] as i64, a[2] as i64, a[3], a[4]).ret()
                as u64
        }
        Sys::IoPgetevents => {
            crate::io::aio::sys_io_pgetevents(a[0], a[1] as i64, a[2] as i64, a[3], a[4], a[5])
                .ret() as u64
        }
        Sys::IoUringSetup => {
            crate::io::io_uring::sys_io_uring_setup(a[0] as u32, UserPtr::new(a[1])).ret() as u64
        }
        Sys::Kcmp => crate::task::kcmp::sys_kcmp(a[0] as i32, a[1] as i32, a[2] as i32, a[3], a[4])
            .ret() as u64,
        Sys::KexecLoad => {
            if !crate::task::capable(crate::task::CAP_SYS_BOOT) {
                KernelError::NotPermitted.sysret() as u64
            } else {
                KernelError::NotImplemented.sysret() as u64
            }
        }
        Sys::Keyctl => crate::keys::sys_keyctl(a[0] as i32, a[1], a[2], a[3], a[4]).ret() as u64,
        Sys::Kill => {
            crate::signal::syscall::sys_kill(i64::from(a[0] as i32), a[1] as u32).ret() as u64
        }
        Sys::Lgetxattr => crate::fs::syscall::sys_lgetxattr(
            UserPtr::new(a[0]),
            UserPtr::new(a[1]),
            UserPtr::new(a[2]),
            a[3],
        )
        .ret() as u64,
        Sys::Linkat => crate::fs::syscall::sys_linkat(
            a[0] as i32,
            UserPtr::new(a[1]),
            a[2] as i32,
            UserPtr::new(a[3]),
            a[4] as i32,
        )
        .ret() as u64,
        Sys::Listen => crate::net::syscall::sys_listen(a[0] as i32, a[1] as i32).ret() as u64,
        Sys::Listxattr => {
            crate::fs::syscall::sys_listxattr(UserPtr::new(a[0]), UserPtr::new(a[1]), a[2]).ret()
                as u64
        }
        Sys::Llistxattr => {
            crate::fs::syscall::sys_llistxattr(UserPtr::new(a[0]), UserPtr::new(a[1]), a[2]).ret()
                as u64
        }
        Sys::Lremovexattr => {
            crate::fs::syscall::sys_lremovexattr(UserPtr::new(a[0]), UserPtr::new(a[1])).ret()
                as u64
        }
        Sys::Lseek => {
            crate::fs::syscall::sys_lseek(fd(a[0]), a[1] as i64, a[2] as i32).ret() as u64
        }
        Sys::Lsetxattr => crate::fs::syscall::sys_lsetxattr(
            UserPtr::new(a[0]),
            UserPtr::new(a[1]),
            UserPtr::new(a[2]),
            a[3],
            a[4] as i32,
        )
        .ret() as u64,
        Sys::Madvise => crate::mm::vma::madvise::sys_madvise(a[0], a[1], a[2] as i32).ret() as u64,
        Sys::Mbind => crate::mm::vma::mempolicy::sys_mbind(
            a[0],
            a[1],
            a[2],
            UserPtr::new(a[3]),
            a[4],
            a[5] as u32,
        )
        .ret() as u64,
        Sys::Membarrier => {
            crate::task::sched::membarrier::sys_membarrier(a[0] as i32, a[1] as u32, a[2] as i32)
                .ret() as u64
        }
        Sys::MemfdCreate => {
            crate::mm::cache::memfd::sys_memfd_create(UserPtr::new(a[0]), a[1] as u32).ret() as u64
        }
        Sys::MigratePages => crate::mm::vma::mempolicy::sys_migrate_pages(
            i64::from(a[0] as i32),
            a[1],
            UserPtr::new(a[2]),
            UserPtr::new(a[3]),
        )
        .ret() as u64,
        Sys::Mincore => {
            crate::mm::vma::syscall::sys_mincore(a[0], a[1], UserPtr::new(a[2])).ret() as u64
        }
        Sys::Mkdirat => {
            crate::fs::syscall::sys_mkdirat(a[0] as i32, UserPtr::new(a[1]), a[2] as u32).ret()
                as u64
        }
        Sys::Mknodat => {
            crate::fs::syscall::sys_mknodat(a[0] as i32, UserPtr::new(a[1]), a[2] as u32, a[3])
                .ret() as u64
        }
        Sys::Mlock => crate::mm::vma::syscall::sys_mlock(a[0], a[1]).ret() as u64,
        Sys::Mlock2 => crate::mm::vma::syscall::sys_mlock2(a[0], a[1], a[2] as i32).ret() as u64,
        Sys::Mlockall => crate::mm::vma::syscall::sys_mlockall(a[0] as i32).ret() as u64,
        Sys::Mmap => crate::mm::vma::syscall::sys_mmap(
            a[0],
            a[1],
            a[2] as u32,
            a[3] as u32,
            a[4] as i32,
            a[5],
        )
        .ret() as u64,
        Sys::Mount => crate::fs::syscall::sys_mount(
            UserPtr::new(a[0]),
            UserPtr::new(a[1]),
            UserPtr::new(a[2]),
            a[3],
            UserPtr::new(a[4]),
        )
        .ret() as u64,
        Sys::MovePages => crate::mm::vma::mempolicy::sys_move_pages(
            i64::from(a[0] as i32),
            a[1],
            UserPtr::new(a[2]),
            UserPtr::new(a[3]),
            UserPtr::new(a[4]),
            a[5] as i32,
        )
        .ret() as u64,
        Sys::Mprotect => {
            crate::mm::vma::syscall::sys_mprotect(a[0], a[1], a[2] as u32).ret() as u64
        }
        Sys::MqGetsetattr => {
            crate::ipc::sys_mq_getsetattr(fd(a[0]), UserPtr::new(a[1]), UserPtr::new(a[2])).ret()
                as u64
        }
        Sys::MqNotify => crate::ipc::sys_mq_notify(fd(a[0]), UserPtr::new(a[1])).ret() as u64,
        Sys::MqOpen => crate::ipc::sys_mq_open(
            UserPtr::new(a[0]),
            a[1] as i32,
            a[2] as u32,
            UserPtr::new(a[3]),
        )
        .ret() as u64,
        Sys::MqTimedreceive => crate::ipc::sys_mq_timedreceive(
            fd(a[0]),
            UserPtr::new(a[1]),
            a[2] as usize,
            UserPtr::new(a[3]),
            UserPtr::new(a[4]),
        )
        .ret() as u64,
        Sys::MqTimedsend => crate::ipc::sys_mq_timedsend(
            fd(a[0]),
            UserPtr::new(a[1]),
            a[2] as usize,
            a[3] as u32,
            UserPtr::new(a[4]),
        )
        .ret() as u64,
        Sys::MqUnlink => crate::ipc::sys_mq_unlink(UserPtr::new(a[0])).ret() as u64,
        Sys::Mremap => {
            crate::mm::vma::syscall::sys_mremap(a[0], a[1], a[2], a[3] as u32, a[4]).ret() as u64
        }
        Sys::Msgctl => {
            crate::ipc::sys_msgctl(a[0] as i32, a[1] as i32, UserPtr::new(a[2])).ret() as u64
        }
        Sys::Msgget => crate::ipc::sys_msgget(a[0] as i32, a[1] as i32).ret() as u64,
        Sys::Msgrcv => crate::ipc::sys_msgrcv(
            a[0] as i32,
            UserPtr::new(a[1]),
            a[2] as usize,
            a[3] as i64,
            a[4] as i32,
        )
        .ret() as u64,
        Sys::Msgsnd => {
            crate::ipc::sys_msgsnd(a[0] as i32, UserPtr::new(a[1]), a[2] as usize, a[3] as i32)
                .ret() as u64
        }
        Sys::Msync => crate::mm::vma::syscall::sys_msync(a[0], a[1], a[2] as i32).ret() as u64,
        Sys::Munlock => crate::mm::vma::syscall::sys_munlock(a[0], a[1]).ret() as u64,
        Sys::Munlockall => crate::mm::vma::syscall::sys_munlockall().ret() as u64,
        Sys::Munmap => crate::mm::vma::syscall::sys_munmap(a[0], a[1]).ret() as u64,
        Sys::Nanosleep => {
            crate::time::time_syscall::sys_nanosleep(UserPtr::new(a[0]), UserPtr::new(a[1])).ret()
                as u64
        }
        Sys::Newfstatat => crate::fs::stat::sys_fstatat(
            a[0] as i32,
            UserPtr::new(a[1]),
            UserPtr::new(a[2]),
            a[3] as i32,
        )
        .ret() as u64,
        Sys::NameToHandleAt => crate::fs::fhandle::sys_name_to_handle_at(
            a[0] as i32,
            UserPtr::new(a[1]),
            a[2],
            a[3],
            a[4] as i32,
        )
        .ret() as u64,
        Sys::OpenByHandleAt => {
            crate::fs::fhandle::sys_open_by_handle_at(a[0] as i32, a[1], a[2] as i32).ret() as u64
        }
        Sys::Openat => crate::fs::syscall::sys_openat(
            a[0] as i32,
            UserPtr::new(a[1]),
            a[2] as u32,
            a[3] as u32,
        )
        .ret() as u64,
        Sys::Openat2 => {
            crate::fs::syscall::sys_openat2(a[0] as i32, UserPtr::new(a[1]), a[2], a[3] as usize)
                .ret() as u64
        }
        Sys::PerfEventOpen => KernelError::OperationNotSupported.sysret() as u64,
        Sys::Personality => crate::task::prctl::sys_personality(a[0] as u32).ret() as u64,
        Sys::PidfdGetfd => {
            crate::task::pidfd::sys_pidfd_getfd(fd(a[0]), fd(a[1]), a[2] as u32).ret() as u64
        }
        Sys::PidfdOpen => {
            crate::task::pidfd::sys_pidfd_open(i64::from(a[0] as i32), a[1] as u32).ret() as u64
        }
        Sys::PidfdSendSignal => crate::task::pidfd::sys_pidfd_send_signal(
            fd(a[0]),
            a[1] as i32,
            UserPtr::new(a[2]),
            a[3] as u32,
        )
        .ret() as u64,
        Sys::Pipe2 => crate::fs::syscall::sys_pipe2(UserPtr::new(a[0]), a[1] as u32).ret() as u64,
        Sys::PivotRoot => {
            crate::fs::syscall::sys_pivot_root(UserPtr::new(a[0]), UserPtr::new(a[1])).ret() as u64
        }
        Sys::RestartSyscall => crate::signal::restart::sys_restart_syscall().ret() as u64,
        Sys::Ppoll => crate::io::poll_sys::sys_ppoll(
            UserPtr::new(a[0]),
            a[1] as u32,
            UserPtr::new(a[2]),
            UserPtr::new(a[3]),
            a[4],
        )
        .ret() as u64,
        Sys::Prctl => {
            crate::task::prctl::sys_prctl(a[0] as i32, a[1], a[2], a[3], a[4]).ret() as u64
        }
        Sys::Pread64 => {
            crate::fs::syscall::sys_pread64(fd(a[0]), UserPtr::new(a[1]), a[2], a[3] as i64).ret()
                as u64
        }
        Sys::Preadv => {
            crate::fs::syscall::sys_preadv(fd(a[0]), UserPtr::new(a[1]), a[2] as i32, a[3] as i64)
                .ret() as u64
        }
        Sys::Preadv2 => crate::fs::syscall::sys_preadv2(
            fd(a[0]),
            UserPtr::new(a[1]),
            a[2] as i32,
            a[3] as i64,
            a[5] as i32,
        )
        .ret() as u64,
        Sys::Prlimit64 => crate::task::rlimit::sys_prlimit64(
            a[0] as i32,
            a[1] as u32,
            UserPtr::new(a[2]),
            UserPtr::new(a[3]),
        )
        .ret() as u64,
        Sys::ProcessVmReadv => crate::task::process_vm::sys_process_vm_readv(
            a[0] as i32,
            UserPtr::new(a[1]),
            a[2],
            UserPtr::new(a[3]),
            a[4],
            a[5],
        )
        .ret() as u64,
        Sys::ProcessVmWritev => crate::task::process_vm::sys_process_vm_writev(
            a[0] as i32,
            UserPtr::new(a[1]),
            a[2],
            UserPtr::new(a[3]),
            a[4],
            a[5],
        )
        .ret() as u64,
        Sys::Pselect6 => crate::io::poll_sys::sys_pselect6(
            a[0] as i32,
            UserPtr::new(a[1]),
            UserPtr::new(a[2]),
            UserPtr::new(a[3]),
            UserPtr::new(a[4]),
            UserPtr::new(a[5]),
        )
        .ret() as u64,
        Sys::Ptrace => {
            crate::task::ptrace::sys_ptrace(a[0] as i64, i64::from(a[1] as i32), a[2], a[3]).ret()
                as u64
        }
        Sys::Pwrite64 => {
            crate::fs::syscall::sys_pwrite64(fd(a[0]), UserPtr::new(a[1]), a[2], a[3] as i64).ret()
                as u64
        }
        Sys::Pwritev => {
            crate::fs::syscall::sys_pwritev(fd(a[0]), UserPtr::new(a[1]), a[2] as i32, a[3] as i64)
                .ret() as u64
        }
        Sys::Pwritev2 => crate::fs::syscall::sys_pwritev2(
            fd(a[0]),
            UserPtr::new(a[1]),
            a[2] as i32,
            a[3] as i64,
            a[5] as i32,
        )
        .ret() as u64,
        Sys::Read => crate::fs::syscall::sys_read(fd(a[0]), UserPtr::new(a[1]), a[2]).ret() as u64,
        Sys::Readahead => {
            crate::fs::syscall::sys_readahead(fd(a[0]), a[1] as i64, a[2] as usize).ret() as u64
        }
        Sys::Readlinkat => crate::fs::syscall::sys_readlinkat(
            a[0] as i32,
            UserPtr::new(a[1]),
            UserPtr::new(a[2]),
            a[3],
        )
        .ret() as u64,
        Sys::Readv => {
            crate::fs::syscall::sys_readv(fd(a[0]), UserPtr::new(a[1]), a[2] as i32).ret() as u64
        }
        Sys::Reboot => {
            crate::power::sys_reboot(a[0] as u32, a[1] as u32, a[2] as u32, a[3]).ret() as u64
        }
        Sys::Recvfrom => crate::net::syscall::sys_recvfrom(
            a[0] as i32,
            UserPtr::new(a[1]),
            a[2],
            a[3] as i32,
            UserPtr::new(a[4]),
            UserPtr::new(a[5]),
        )
        .ret() as u64,
        Sys::Recvmmsg => crate::net::syscall::sys_recvmmsg(
            a[0] as i32,
            UserPtr::new(a[1]),
            a[2] as u32,
            a[3] as i32,
            UserPtr::new(a[4]),
        )
        .ret() as u64,
        Sys::Recvmsg => {
            crate::net::syscall::sys_recvmsg(a[0] as i32, UserPtr::new(a[1]), a[2] as i32).ret()
                as u64
        }
        Sys::Removexattr => {
            crate::fs::syscall::sys_removexattr(UserPtr::new(a[0]), UserPtr::new(a[1])).ret() as u64
        }
        Sys::Renameat => crate::fs::syscall::sys_renameat(
            a[0] as i32,
            UserPtr::new(a[1]),
            a[2] as i32,
            UserPtr::new(a[3]),
        )
        .ret() as u64,
        Sys::Renameat2 => crate::fs::syscall::sys_renameat2(
            a[0] as i32,
            UserPtr::new(a[1]),
            a[2] as i32,
            UserPtr::new(a[3]),
            a[4] as u32,
        )
        .ret() as u64,
        Sys::RequestKey => crate::keys::sys_request_key(
            UserPtr::new(a[0]),
            UserPtr::new(a[1]),
            UserPtr::new(a[2]),
            a[3] as i32,
        )
        .ret() as u64,
        Sys::Rseq => KernelError::NotImplemented.sysret() as u64,
        Sys::RtSigaction => crate::signal::syscall::sys_rt_sigaction(
            a[0] as u32,
            UserPtr::new(a[1]),
            UserPtr::new(a[2]),
            a[3],
        )
        .ret() as u64,
        Sys::RtSigpending => {
            crate::signal::syscall::sys_rt_sigpending(UserPtr::new(a[0]), a[1]).ret() as u64
        }
        Sys::RtSigprocmask => crate::signal::syscall::sys_rt_sigprocmask(
            a[0] as i32,
            UserPtr::new(a[1]),
            UserPtr::new(a[2]),
            a[3],
        )
        .ret() as u64,
        Sys::RtSigqueueinfo => crate::signal::syscall::sys_rt_sigqueueinfo(
            i64::from(a[0] as i32),
            a[1] as u32,
            UserPtr::new(a[2]),
        )
        .ret() as u64,
        Sys::RtSigsuspend => {
            crate::signal::syscall::sys_rt_sigsuspend(UserPtr::new(a[0]), a[1]).ret() as u64
        }
        Sys::RtSigtimedwait => crate::signal::syscall::sys_rt_sigtimedwait(
            UserPtr::new(a[0]),
            UserPtr::new(a[1]),
            UserPtr::new(a[2]),
            a[3],
        )
        .ret() as u64,
        Sys::RtTgsigqueueinfo => crate::signal::syscall::sys_rt_tgsigqueueinfo(
            i64::from(a[0] as i32),
            i64::from(a[1] as i32),
            a[2] as u32,
            UserPtr::new(a[3]),
        )
        .ret() as u64,
        Sys::SchedGetaffinity => crate::task::sched::schedsys::sys_sched_getaffinity(
            i64::from(a[0] as i32),
            u64::from(a[1] as u32),
            UserPtr::new(a[2]),
        )
        .ret() as u64,
        Sys::SchedGetparam => crate::task::sched::schedsys::sys_sched_getparam(
            i64::from(a[0] as i32),
            UserPtr::new(a[1]),
        )
        .ret() as u64,
        Sys::SchedGetscheduler => {
            crate::task::sched::schedsys::sys_sched_getscheduler(i64::from(a[0] as i32)).ret()
                as u64
        }
        Sys::SchedGetPriorityMax => {
            crate::task::sched::schedsys::sys_sched_get_priority_max(a[0] as i32).ret() as u64
        }
        Sys::SchedGetPriorityMin => {
            crate::task::sched::schedsys::sys_sched_get_priority_min(a[0] as i32).ret() as u64
        }
        Sys::SchedRrGetInterval => crate::task::sched::schedsys::sys_sched_rr_get_interval(
            i64::from(a[0] as i32),
            UserPtr::new(a[1]),
        )
        .ret() as u64,
        Sys::SchedSetaffinity => crate::task::sched::schedsys::sys_sched_setaffinity(
            i64::from(a[0] as i32),
            u64::from(a[1] as u32),
            UserPtr::new(a[2]),
        )
        .ret() as u64,
        Sys::SchedSetparam => crate::task::sched::schedsys::sys_sched_setparam(
            i64::from(a[0] as i32),
            UserPtr::new(a[1]),
        )
        .ret() as u64,
        Sys::SchedSetscheduler => crate::task::sched::schedsys::sys_sched_setscheduler(
            i64::from(a[0] as i32),
            a[1] as i32,
            UserPtr::new(a[2]),
        )
        .ret() as u64,
        Sys::SchedYield => {
            crate::task::proc::sys_sched_yield();
            0
        }
        Sys::Seccomp => crate::seccomp::sys_seccomp(a[0], a[1], a[2]).ret() as u64,
        Sys::Semctl => {
            crate::ipc::sys_semctl(a[0] as i32, a[1] as i32, a[2] as i32, a[3]).ret() as u64
        }
        Sys::Semget => crate::ipc::sys_semget(a[0] as i32, a[1] as i32, a[2] as i32).ret() as u64,
        Sys::Semop => {
            crate::ipc::sys_semop(a[0] as i32, UserPtr::new(a[1]), a[2] as usize).ret() as u64
        }
        Sys::Semtimedop => crate::ipc::sys_semtimedop(
            a[0] as i32,
            UserPtr::new(a[1]),
            a[2] as usize,
            UserPtr::new(a[3]),
        )
        .ret() as u64,
        Sys::Sendfile => {
            crate::fs::splice::sys_sendfile64(fd(a[0]), fd(a[1]), UserPtr::new(a[2]), a[3] as usize)
                .ret() as u64
        }
        Sys::Sendmmsg => crate::net::syscall::sys_sendmmsg(
            a[0] as i32,
            UserPtr::new(a[1]),
            a[2] as u32,
            a[3] as i32,
        )
        .ret() as u64,
        Sys::Sendmsg => {
            crate::net::syscall::sys_sendmsg(a[0] as i32, UserPtr::new(a[1]), a[2] as i32).ret()
                as u64
        }
        Sys::Sendto => crate::net::syscall::sys_sendto(
            a[0] as i32,
            UserPtr::new(a[1]),
            a[2],
            a[3] as i32,
            UserPtr::new(a[4]),
            a[5],
        )
        .ret() as u64,
        Sys::Setdomainname => {
            crate::ns::uts::sys_setdomainname(UserPtr::new(a[0]), a[1]).ret() as u64
        }
        Sys::Setfsgid => {
            crate::task::id::sys_setfsgid(a[0] as u32, crate::task::current::current_cred()) as u64
        }
        Sys::Setfsuid => {
            crate::task::id::sys_setfsuid(a[0] as u32, crate::task::current::current_cred()) as u64
        }
        Sys::Setgid => {
            crate::task::id::sys_setgid(a[0] as u32, crate::task::current::current_cred()).ret()
                as u64
        }
        Sys::Setgroups => {
            crate::task::id::sys_setgroups(a[0] as i32, UserPtr::new(a[1])).ret() as u64
        }
        Sys::Sethostname => crate::ns::uts::sys_sethostname(UserPtr::new(a[0]), a[1]).ret() as u64,
        Sys::Setitimer => crate::time::posix_timer::sys_setitimer(
            a[0] as i32,
            UserPtr::new(a[1]),
            UserPtr::new(a[2]),
        )
        .ret() as u64,
        Sys::Setns => crate::ns::sys_setns(fd(a[0]), a[1] as i32).ret() as u64,
        Sys::Listns => crate::ns::listns::sys_listns(a[0], a[1], a[2], a[3] as u32).ret() as u64,
        Sys::OpenTree => {
            crate::fs::mount::mount_api::sys_open_tree(a[0] as i32, UserPtr::new(a[1]), a[2] as u32)
                .ret() as u64
        }
        Sys::MoveMount => crate::fs::mount::mount_api::sys_move_mount(
            a[0] as i32,
            UserPtr::new(a[1]),
            a[2] as i32,
            UserPtr::new(a[3]),
            a[4] as u32,
        )
        .ret() as u64,
        Sys::Fsopen => {
            crate::fs::mount::mount_api::sys_fsopen(UserPtr::new(a[0]), a[1] as u32).ret() as u64
        }
        Sys::Fsconfig => crate::fs::mount::mount_api::sys_fsconfig(
            fd(a[0]),
            a[1] as u32,
            UserPtr::new(a[2]),
            UserPtr::new(a[3]),
            a[4] as i32,
        )
        .ret() as u64,
        Sys::Fsmount => {
            crate::fs::mount::mount_api::sys_fsmount(fd(a[0]), a[1] as u32, a[2] as u32).ret()
                as u64
        }
        Sys::Fspick => {
            crate::fs::mount::mount_api::sys_fspick(a[0] as i32, UserPtr::new(a[1]), a[2] as u32)
                .ret() as u64
        }
        Sys::MountSetattr => crate::fs::mount::mount_api::sys_mount_setattr(
            a[0] as i32,
            UserPtr::new(a[1]),
            a[2] as u32,
            UserPtr::new(a[3]),
            a[4] as usize,
        )
        .ret() as u64,
        Sys::Statmount => crate::fs::mount::mount_api::sys_statmount(
            UserPtr::new(a[0]),
            UserPtr::new(a[1]),
            a[2] as usize,
            a[3] as u32,
        )
        .ret() as u64,
        Sys::Listmount => crate::fs::mount::mount_api::sys_listmount(
            UserPtr::new(a[0]),
            UserPtr::new(a[1]),
            a[2] as usize,
            a[3] as u32,
        )
        .ret() as u64,
        Sys::Setpgid => crate::task::pgrp::sys_setpgid(
            a[0] as i32,
            a[1] as i32,
            crate::task::current::current_pid(),
        )
        .ret() as u64,
        Sys::Setpriority => {
            crate::task::sched::schedsys::sys_setpriority(a[0] as i32, a[1] as i32, a[2] as i32)
                .ret() as u64
        }
        Sys::Setregid => crate::task::id::sys_setregid(
            a[0] as u32,
            a[1] as u32,
            crate::task::current::current_cred(),
        )
        .ret() as u64,
        Sys::Setresgid => crate::task::id::sys_setresgid(
            a[0] as u32,
            a[1] as u32,
            a[2] as u32,
            crate::task::current::current_cred(),
        )
        .ret() as u64,
        Sys::Setresuid => crate::task::id::sys_setresuid(
            a[0] as u32,
            a[1] as u32,
            a[2] as u32,
            crate::task::current::current_cred(),
        )
        .ret() as u64,
        Sys::Setreuid => crate::task::id::sys_setreuid(
            a[0] as u32,
            a[1] as u32,
            crate::task::current::current_cred(),
        )
        .ret() as u64,
        Sys::Setrlimit => {
            crate::task::rlimit::sys_setrlimit(a[0] as u32, UserPtr::new(a[1])).ret() as u64
        }
        Sys::Setsid => {
            crate::task::pgrp::sys_setsid(crate::task::current::current_pid()).ret() as u64
        }
        Sys::Setsockopt => crate::net::syscall::sys_setsockopt(
            a[0] as i32,
            a[1] as i32,
            a[2] as i32,
            UserPtr::new(a[3]),
            a[4] as i32,
        )
        .ret() as u64,
        Sys::Settimeofday => {
            crate::time::time_syscall::sys_settimeofday(UserPtr::new(a[0]), UserPtr::new(a[1]))
                .ret() as u64
        }
        Sys::Setuid => {
            crate::task::id::sys_setuid(a[0] as u32, crate::task::current::current_cred()).ret()
                as u64
        }
        Sys::Setxattr => crate::fs::syscall::sys_setxattr(
            UserPtr::new(a[0]),
            UserPtr::new(a[1]),
            UserPtr::new(a[2]),
            a[3],
            a[4] as i32,
        )
        .ret() as u64,
        Sys::SetMempolicy => {
            crate::mm::vma::mempolicy::sys_set_mempolicy(a[0] as i32, UserPtr::new(a[1]), a[2])
                .ret() as u64
        }
        Sys::SetRobustList => {
            crate::task::futex::sys_set_robust_list(UserPtr::new(a[0]), a[1]).ret() as u64
        }
        Sys::SetTidAddress => {
            crate::task::proc::sys_set_tid_address(UserPtr::new(a[0])).ret() as u64
        }
        Sys::Shmat => crate::ipc::sys_shmat(a[0] as i32, a[1], a[2] as i32).ret() as u64,
        Sys::Shmctl => {
            crate::ipc::sys_shmctl(a[0] as i32, a[1] as i32, UserPtr::new(a[2])).ret() as u64
        }
        Sys::Shmdt => crate::ipc::sys_shmdt(a[0]).ret() as u64,
        Sys::Shmget => crate::ipc::sys_shmget(a[0] as i32, a[1] as usize, a[2] as i32).ret() as u64,
        Sys::Shutdown => crate::net::syscall::sys_shutdown(a[0] as i32, a[1] as i32).ret() as u64,
        Sys::Sigaltstack => {
            crate::signal::syscall::sys_sigaltstack(UserPtr::new(a[0]), UserPtr::new(a[1])).ret()
                as u64
        }
        Sys::Signalfd4 => crate::signal::syscall::sys_signalfd4(
            a[0] as i32,
            UserPtr::new(a[1]),
            a[2],
            a[3] as i32,
        )
        .ret() as u64,
        Sys::Socket => {
            crate::net::syscall::sys_socket(a[0] as i32, a[1] as i32, a[2] as i32).ret() as u64
        }
        Sys::Socketpair => crate::net::syscall::sys_socketpair(
            a[0] as i32,
            a[1] as i32,
            a[2] as i32,
            UserPtr::new(a[3]),
        )
        .ret() as u64,
        Sys::Splice => crate::fs::splice::sys_splice(
            fd(a[0]),
            UserPtr::new(a[1]),
            fd(a[2]),
            UserPtr::new(a[3]),
            a[4] as usize,
            a[5] as u32,
        )
        .ret() as u64,
        Sys::Statfs => {
            crate::fs::syscall::sys_statfs(UserPtr::new(a[0]), UserPtr::new(a[1])).ret() as u64
        }
        Sys::Statx => crate::fs::syscall::sys_statx(
            a[0] as i32,
            UserPtr::new(a[1]),
            a[2] as i32,
            a[3] as u32,
            UserPtr::new(a[4]),
        )
        .ret() as u64,
        Sys::Swapoff => crate::mm::sys_swapoff(UserPtr::new(a[0])).ret() as u64,
        Sys::Swapon => crate::mm::sys_swapon(UserPtr::new(a[0]), a[1] as i32).ret() as u64,
        Sys::Symlinkat => {
            crate::fs::syscall::sys_symlinkat(UserPtr::new(a[0]), a[1] as i32, UserPtr::new(a[2]))
                .ret() as u64
        }
        Sys::Sync => crate::fs::syscall::sys_sync().ret() as u64,
        Sys::Syncfs => crate::fs::syscall::sys_syncfs(fd(a[0])).ret() as u64,
        Sys::SyncFileRange => {
            crate::fs::syscall::sys_sync_file_range(fd(a[0]), a[1] as i64, a[2] as i64, a[3] as u32)
                .ret() as u64
        }
        Sys::Sysinfo => crate::task::rusage::sys_sysinfo(UserPtr::new(a[0])).ret() as u64,
        Sys::Syslog => {
            crate::kmsg::sys_syslog(a[0] as i32, UserPtr::new(a[1]), a[2] as i32).ret() as u64
        }
        Sys::Tee => {
            crate::fs::splice::sys_tee(fd(a[0]), fd(a[1]), a[2] as usize, a[3] as u32).ret() as u64
        }
        Sys::Tgkill => crate::signal::syscall::sys_tgkill(
            i64::from(a[0] as i32),
            i64::from(a[1] as i32),
            a[2] as u32,
        )
        .ret() as u64,
        Sys::TimerfdCreate => {
            crate::time::time_syscall::sys_timerfd_create(a[0] as i32, a[1] as i32).ret() as u64
        }
        Sys::TimerfdGettime => {
            crate::time::time_syscall::sys_timerfd_gettime(fd(a[0]), UserPtr::new(a[1])).ret()
                as u64
        }
        Sys::TimerfdSettime => crate::time::time_syscall::sys_timerfd_settime(
            fd(a[0]),
            a[1] as i32,
            UserPtr::new(a[2]),
            UserPtr::new(a[3]),
        )
        .ret() as u64,
        Sys::TimerCreate => crate::time::posix_timer::sys_timer_create(
            a[0] as i32,
            UserPtr::new(a[1]),
            UserPtr::new(a[2]),
        )
        .ret() as u64,
        Sys::TimerDelete => crate::time::posix_timer::sys_timer_delete(a[0] as i32).ret() as u64,
        Sys::TimerGetoverrun => {
            crate::time::posix_timer::sys_timer_getoverrun(a[0] as i32).ret() as u64
        }
        Sys::TimerGettime => {
            crate::time::posix_timer::sys_timer_gettime(a[0] as i32, UserPtr::new(a[1])).ret()
                as u64
        }
        Sys::TimerSettime => crate::time::posix_timer::sys_timer_settime(
            a[0] as i32,
            a[1] as i32,
            UserPtr::new(a[2]),
            UserPtr::new(a[3]),
        )
        .ret() as u64,
        Sys::Times => crate::task::rusage::sys_times(UserPtr::new(a[0])).ret() as u64,
        Sys::Tkill => {
            crate::signal::syscall::sys_tkill(i64::from(a[0] as i32), a[1] as u32).ret() as u64
        }
        Sys::Truncate => {
            crate::fs::syscall::sys_truncate(UserPtr::new(a[0]), a[1] as i64).ret() as u64
        }
        Sys::Umask => crate::fs::syscall::sys_umask(a[0] as u32).ret() as u64,
        Sys::Umount2 => {
            crate::fs::syscall::sys_umount2(UserPtr::new(a[0]), a[1] as i32).ret() as u64
        }
        Sys::Uname => crate::ns::uts::sys_uname(UserPtr::new(a[0])).ret() as u64,
        Sys::Unlinkat => {
            crate::fs::syscall::sys_unlinkat(a[0] as i32, UserPtr::new(a[1]), a[2] as i32).ret()
                as u64
        }
        Sys::Unshare => crate::ns::sys_unshare(a[0]).ret() as u64,
        Sys::Utimensat => crate::fs::syscall::sys_utimensat(
            a[0] as i32,
            UserPtr::new(a[1]),
            UserPtr::new(a[2]),
            a[3] as i32,
        )
        .ret() as u64,
        Sys::Vhangup => crate::tty::sys_vhangup().ret() as u64,
        Sys::Vmsplice => crate::fs::splice::sys_vmsplice(
            fd(a[0]),
            UserPtr::new(a[1]),
            a[2] as usize,
            a[3] as u32,
        )
        .ret() as u64,
        Sys::Wait4 => crate::task::proc::sys_wait4(
            i64::from(a[0] as i32),
            UserPtr::new(a[1]),
            a[2] as i32,
            UserPtr::new(a[3]),
        )
        .ret() as u64,
        Sys::Waitid => crate::task::proc::sys_waitid(
            a[0] as i32,
            a[1],
            UserPtr::new(a[2]),
            a[3] as i32,
            UserPtr::new(a[4]),
        )
        .ret() as u64,
        Sys::Write => {
            crate::fs::syscall::sys_write(fd(a[0]), UserPtr::new(a[1]), a[2]).ret() as u64
        }
        Sys::Writev => {
            crate::fs::syscall::sys_writev(fd(a[0]), UserPtr::new(a[1]), a[2] as i32).ret() as u64
        }
    }
}
