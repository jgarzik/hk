//! The syscall table, shared by every architecture (Linux `sys_call_table`).
//!
//! One declarative table ([`define_syscalls!`]) defines every architecture-independent
//! syscall: its [`Sys`] variant, its x86-64 and aarch64 Linux ABI numbers, and its
//! typed Rust handler. From that single source of truth the macro generates:
//! - [`Sys`] and its per-arch number accessors (`x86_nr`, `arm64_nr`);
//! - compile-time uniqueness-checked dense lookup tables (`X86_64_SYS_TABLE`,
//!   `AARCH64_SYS_TABLE`) queried through [`sys_of_x86_64`] / [`sys_of_aarch64`]
//!   with Spectre v1 `array_index_nospec` clamping;
//! - [`dispatch`], which unpacks raw argument registers via [`FromReg`] and converts
//!   the handler's return value via [`IntoSysRet`].
//!
//! Only genuinely architecture-specific trap-frame/hardware syscalls (`rt_sigreturn`,
//! and on x86-64 `arch_prctl`/`iopl`/`ioperm`) remain in `arch/*/syscall.rs`.

use crate::task::Fd;
use crate::uaccess::UserPtr;
use crate::util::error::{KernelError, KernelResult, SysRet};

/// Convert a raw 64-bit syscall argument register into a typed handler parameter.
trait FromReg {
    fn from_reg(raw: u64) -> Self;
}

impl FromReg for u64 {
    #[inline(always)]
    fn from_reg(raw: u64) -> Self {
        raw
    }
}

impl FromReg for i64 {
    #[inline(always)]
    fn from_reg(raw: u64) -> Self {
        raw as i64
    }
}

impl FromReg for u32 {
    #[inline(always)]
    fn from_reg(raw: u64) -> Self {
        raw as u32
    }
}

impl FromReg for i32 {
    #[inline(always)]
    fn from_reg(raw: u64) -> Self {
        raw as i32
    }
}

impl FromReg for usize {
    #[inline(always)]
    fn from_reg(raw: u64) -> Self {
        raw as usize
    }
}

impl FromReg for isize {
    #[inline(always)]
    fn from_reg(raw: u64) -> Self {
        raw as isize
    }
}

impl FromReg for u16 {
    #[inline(always)]
    fn from_reg(raw: u64) -> Self {
        raw as u16
    }
}

impl FromReg for u8 {
    #[inline(always)]
    fn from_reg(raw: u64) -> Self {
        raw as u8
    }
}

impl FromReg for Fd {
    #[inline(always)]
    fn from_reg(raw: u64) -> Self {
        Fd::from_raw(raw as i32)
    }
}

impl<T> FromReg for UserPtr<T> {
    #[inline(always)]
    fn from_reg(raw: u64) -> Self {
        UserPtr::new(raw)
    }
}

/// Convert a syscall handler's return value into the raw 64-bit return register.
trait IntoSysRet {
    fn into_sys_ret(self) -> u64;
}

impl IntoSysRet for () {
    #[inline(always)]
    fn into_sys_ret(self) -> u64 {
        0
    }
}

impl IntoSysRet for u64 {
    #[inline(always)]
    fn into_sys_ret(self) -> u64 {
        self
    }
}

impl IntoSysRet for i64 {
    #[inline(always)]
    fn into_sys_ret(self) -> u64 {
        self as u64
    }
}

impl<T> IntoSysRet for KernelResult<T>
where
    KernelResult<T>: SysRet,
{
    #[inline(always)]
    fn into_sys_ret(self) -> u64 {
        self.ret() as u64
    }
}

/// Invoke a typed syscall handler function from raw register arguments `[u64; 6]`.
trait SyscallHandler<Args> {
    fn invoke(self, a: [u64; 6]) -> u64;
}

impl<F, R> SyscallHandler<()> for F
where
    F: FnOnce() -> R,
    R: IntoSysRet,
{
    #[inline(always)]
    fn invoke(self, _a: [u64; 6]) -> u64 {
        self().into_sys_ret()
    }
}

macro_rules! impl_syscall_handler {
    ($(($idx:tt, $ty:ident)),+) => {
        impl<F, R, $($ty: FromReg),+> SyscallHandler<($($ty,)+)> for F
        where
            F: FnOnce($($ty),+) -> R,
            R: IntoSysRet,
        {
            #[inline(always)]
            fn invoke(self, a: [u64; 6]) -> u64 {
                self($($ty::from_reg(a[$idx])),+).into_sys_ret()
            }
        }
    };
}

impl_syscall_handler!((0, A0));
impl_syscall_handler!((0, A0), (1, A1));
impl_syscall_handler!((0, A0), (1, A1), (2, A2));
impl_syscall_handler!((0, A0), (1, A1), (2, A2), (3, A3));
impl_syscall_handler!((0, A0), (1, A1), (2, A2), (3, A3), (4, A4));
impl_syscall_handler!((0, A0), (1, A1), (2, A2), (3, A3), (4, A4), (5, A5));

#[inline(always)]
fn call<Args, H: SyscallHandler<Args>>(handler: H, a: [u64; 6]) -> u64 {
    handler.invoke(a)
}

/// Stub for `perf_event_open(2)` (not implemented; Linux without PMU support returns `EOPNOTSUPP`).
fn sys_perf_event_open() -> KernelResult<()> {
    Err(KernelError::OperationNotSupported)
}

/// Stub for `rseq(2)` (not implemented; glibc falls back when `ENOSYS`).
fn sys_rseq() -> KernelResult<()> {
    Err(KernelError::NotImplemented)
}

/// Compute the dense lookup table length (`max_nr + 1`) at compile time.
const fn table_len(entries: &[(Option<u64>, Sys)]) -> usize {
    let mut max = 0usize;
    let mut has_any = false;
    let mut i = 0;
    while i < entries.len() {
        if let Some(nr) = entries[i].0 {
            let n = nr as usize;
            if !has_any || n > max {
                max = n;
                has_any = true;
            }
        }
        i += 1;
    }
    if has_any { max + 1 } else { 0 }
}

/// Direct syscall handler function pointer (Linux `sys_call_ptr_t`).
pub type SyscallFn = fn([u64; 6]) -> u64;

/// Build a dense `[Option<Sys>; N]` lookup table at compile time, panicking if
/// two rows assign the same syscall number.
const fn build_table<const N: usize>(entries: &[(Option<u64>, Sys)]) -> [Option<Sys>; N] {
    let mut table = [None; N];
    let mut i = 0;
    while i < entries.len() {
        if let Some(nr) = entries[i].0 {
            let idx = nr as usize;
            if table[idx].is_some() {
                panic!("duplicate syscall number in define_syscalls!");
            }
            table[idx] = Some(entries[i].1);
        }
        i += 1;
    }
    table
}

/// Build a dense direct-dispatch `[Option<SyscallFn>; N]` table at compile time.
const fn build_fn_table<const N: usize>(
    entries: &[(Option<u64>, SyscallFn)],
) -> [Option<SyscallFn>; N] {
    let mut table = [None; N];
    let mut i = 0;
    while i < entries.len() {
        if let Some(nr) = entries[i].0 {
            let idx = nr as usize;
            if table[idx].is_some() {
                panic!("duplicate syscall number in define_syscalls!");
            }
            table[idx] = Some(entries[i].1);
        }
        i += 1;
    }
    table
}

/// Look up `nr` in a dense table using Spectre v1 `array_index_nospec` clamping.
#[inline]
fn lookup<T: Copy, const N: usize>(table: &[Option<T>; N], nr: u64) -> Option<T> {
    let idx = usize::try_from(nr).ok()?;
    if idx >= N {
        return None;
    }
    table[crate::util::array_index_nospec(idx, N)]
}

macro_rules! opt_nr {
    (-) => {
        None
    };
    ($nr:literal) => {
        Some($nr)
    };
}

macro_rules! define_syscalls {
    (
        $( $variant:ident => ($x86:tt, $arm64:tt, $handler:path) ),* $(,)?
    ) => {
        /// A system call, independent of its per-arch number.
        #[derive(Clone, Copy, PartialEq, Eq, Debug)]
        pub enum Sys {
            $( $variant, )*
        }

        impl Sys {
            /// Linux x86-64 syscall number for this call, if defined on x86-64.
            #[cfg_attr(
    all(not(test), target_arch = "aarch64"),
    expect(dead_code, reason = "x86-64 syscall numbers; host tests check both tables")
)]
            pub const fn x86_nr(self) -> Option<u64> {
                match self {
                    $( Self::$variant => opt_nr!($x86), )*
                }
            }

            /// Linux aarch64 syscall number for this call, if defined on aarch64.
            #[cfg_attr(
    all(not(test), target_arch = "x86_64"),
    expect(dead_code, reason = "arm64 syscall numbers; host tests check both tables")
)]
            pub const fn arm64_nr(self) -> Option<u64> {
                match self {
                    $( Self::$variant => opt_nr!($arm64), )*
                }
            }
        }

        const X86_64_ENTRIES: &[(Option<u64>, Sys)] = &[
            $( (opt_nr!($x86), Sys::$variant), )*
        ];

        const AARCH64_ENTRIES: &[(Option<u64>, Sys)] = &[
            $( (opt_nr!($arm64), Sys::$variant), )*
        ];

        const X86_64_FN_ENTRIES: &[(Option<u64>, SyscallFn)] = &[
            $( (opt_nr!($x86), |a| call($handler, a)), )*
        ];

        const AARCH64_FN_ENTRIES: &[(Option<u64>, SyscallFn)] = &[
            $( (opt_nr!($arm64), |a| call($handler, a)), )*
        ];

        /// Dense x86-64 syscall lookup table (compile-time uniqueness checked).
        #[cfg_attr(
            not(test),
            expect(dead_code, reason = "verified by host unit tests; runtime uses X86_64_FN_TABLE")
        )]
        pub const X86_64_SYS_TABLE: [Option<Sys>; table_len(X86_64_ENTRIES)] =
            build_table(X86_64_ENTRIES);

        /// Dense aarch64 syscall lookup table (compile-time uniqueness checked).
        #[cfg_attr(
            not(test),
            expect(dead_code, reason = "verified by host unit tests; runtime uses AARCH64_FN_TABLE")
        )]
        pub const AARCH64_SYS_TABLE: [Option<Sys>; table_len(AARCH64_ENTRIES)] =
            build_table(AARCH64_ENTRIES);

        /// Direct-dispatch x86-64 syscall function-pointer table.
        #[cfg_attr(
    all(not(test), target_arch = "aarch64"),
    expect(dead_code, reason = "x86-64 syscall dispatch table")
)]
        static X86_64_FN_TABLE: [Option<SyscallFn>; table_len(X86_64_ENTRIES)] =
            build_fn_table(X86_64_FN_ENTRIES);

        /// Direct-dispatch aarch64 syscall function-pointer table.
        #[cfg_attr(
    all(not(test), target_arch = "x86_64"),
    expect(dead_code, reason = "arm64 syscall dispatch table")
)]
        static AARCH64_FN_TABLE: [Option<SyscallFn>; table_len(AARCH64_ENTRIES)] =
            build_fn_table(AARCH64_FN_ENTRIES);

        /// Direct Spectre-v1-safe x86-64 syscall dispatch in a single table lookup.
        #[cfg_attr(
    all(not(test), target_arch = "aarch64"),
    expect(dead_code, reason = "x86-64 syscall dispatch")
)]
        #[inline]
        pub fn dispatch_x86_64(nr: u64, a: [u64; 6]) -> Option<u64> {
            lookup(&X86_64_FN_TABLE, nr).map(|f| f(a))
        }

        /// Direct Spectre-v1-safe aarch64 syscall dispatch in a single table lookup.
        #[cfg_attr(
    all(not(test), target_arch = "x86_64"),
    expect(dead_code, reason = "arm64 syscall dispatch")
)]
        #[inline]
        pub fn dispatch_aarch64(nr: u64, a: [u64; 6]) -> Option<u64> {
            lookup(&AARCH64_FN_TABLE, nr).map(|f| f(a))
        }

        /// Run `sys` with the raw argument registers `a`; returns the return register value.
        #[cfg_attr(not(test), expect(dead_code, reason = "kept for arch-neutral callers/tests"))]
        pub fn dispatch(sys: Sys, a: [u64; 6]) -> u64 {
            match sys {
                $( Sys::$variant => call($handler, a), )*
            }
        }
    };
}

/// Const helper to extract a required x86-64 syscall number from [`Sys`].
#[cfg_attr(
    all(not(test), target_arch = "aarch64"),
    expect(
        dead_code,
        reason = "x86-64 syscall numbers; host tests check both tables"
    )
)]
pub const fn x86_nr_of(sys: Sys) -> u64 {
    match sys.x86_nr() {
        Some(nr) => nr,
        None => panic!("syscall has no x86-64 number"),
    }
}

/// Const helper to extract a required aarch64 syscall number from [`Sys`].
#[cfg_attr(
    all(not(test), target_arch = "x86_64"),
    expect(
        dead_code,
        reason = "arm64 syscall numbers; host tests check both tables"
    )
)]
pub const fn arm64_nr_of(sys: Sys) -> u64 {
    match sys.arm64_nr() {
        Some(nr) => nr,
        None => panic!("syscall has no aarch64 number"),
    }
}

/// Look up the architecture-independent syscall for x86-64 syscall number `nr`,
/// clamped against Spectre v1 speculative out-of-bounds indexing.
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "verified by host unit tests; runtime uses dispatch_x86_64"
    )
)]
#[inline]
pub fn sys_of_x86_64(nr: u64) -> Option<Sys> {
    lookup(&X86_64_SYS_TABLE, nr)
}

/// Look up the architecture-independent syscall for aarch64 syscall number `nr`,
/// clamped against Spectre v1 speculative out-of-bounds indexing.
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "verified by host unit tests; runtime uses dispatch_aarch64"
    )
)]
#[inline]
pub fn sys_of_aarch64(nr: u64) -> Option<Sys> {
    lookup(&AARCH64_SYS_TABLE, nr)
}

define_syscalls! {
    // Variant              x86  arm64  Handler
    Accept               => ( 43, 202, crate::net::syscall::sys_accept),
    Accept4              => (288, 242, crate::net::syscall::sys_accept4),
    Access               => ( 21,   -, crate::fs::syscall::sys_access),
    Acct                 => (163,  89, crate::task::acct::sys_acct),
    AddKey               => (248, 217, crate::keys::sys_add_key),
    Adjtimex             => (159, 171, crate::time::time_syscall::sys_adjtimex),
    Alarm                => ( 37,   -, crate::time::time_syscall::sys_alarm),
    Bind                 => ( 49, 200, crate::net::syscall::sys_bind),
    Bpf                  => (321, 280, crate::bpf::sys_bpf),
    Brk                  => ( 12, 214, crate::mm::vma::syscall::sys_brk),
    Capget               => (125,  90, crate::task::cred::sys_capget),
    Capset               => (126,  91, crate::task::cred::sys_capset),
    Chdir                => ( 80,  49, crate::fs::syscall::sys_chdir),
    Chmod                => ( 90,   -, crate::fs::syscall::sys_chmod),
    Chown                => ( 92,   -, crate::fs::syscall::sys_chown),
    Chroot               => (161,  51, crate::fs::syscall::sys_chroot),
    ClockGetres          => (229, 114, crate::time::time_syscall::sys_clock_getres),
    ClockGettime         => (228, 113, crate::time::time_syscall::sys_clock_gettime),
    ClockNanosleep       => (230, 115, crate::time::time_syscall::sys_clock_nanosleep),
    ClockSettime         => (227, 112, crate::time::time_syscall::sys_clock_settime),
    Clone                => ( 56, 220, crate::task::fork::sys_clone),
    Clone3               => (435, 435, crate::task::fork::sys_clone3),
    Close                => (  3,  57, crate::fs::syscall::sys_close),
    CloseRange           => (436, 436, crate::fs::syscall::sys_close_range),
    Connect              => ( 42, 203, crate::net::syscall::sys_connect),
    CopyFileRange        => (326, 285, crate::fs::splice::sys_copy_file_range),
    Creat                => ( 85,   -, crate::fs::syscall::sys_creat),
    DeleteModule         => (176, 106, crate::module::syscall::sys_delete_module),
    Dup                  => ( 32,  23, crate::fs::syscall::sys_dup),
    Dup2                 => ( 33,   -, crate::fs::syscall::sys_dup2),
    Dup3                 => (292,  24, crate::fs::syscall::sys_dup3),
    EpollCreate          => (213,   -, crate::io::epoll::sys_epoll_create),
    EpollCreate1         => (291,  20, crate::io::epoll::sys_epoll_create1),
    EpollCtl             => (233,  21, crate::io::epoll::sys_epoll_ctl),
    EpollPwait           => (281,  22, crate::io::epoll::sys_epoll_pwait),
    EpollPwait2          => (441, 441, crate::io::epoll::sys_epoll_pwait2),
    EpollWait            => (232,   -, crate::io::epoll::sys_epoll_wait),
    Eventfd              => (284,   -, crate::io::eventfd::sys_eventfd),
    Eventfd2             => (290,  19, crate::io::eventfd::sys_eventfd2),
    Execve               => ( 59, 221, crate::task::exec::sys_execve),
    Execveat             => (322, 281, crate::task::exec::sys_execveat),
    Exit                 => ( 60,  93, crate::task::exit::sys_exit),
    ExitGroup            => (231,  94, crate::task::exit::sys_exit_group),
    Faccessat            => (269,  48, crate::fs::syscall::sys_faccessat),
    Faccessat2           => (439, 439, crate::fs::syscall::sys_faccessat2),
    Fadvise64            => (221, 223, crate::fs::syscall::sys_fadvise64),
    Fallocate            => (285,  47, crate::fs::fd::sys_fallocate),
    FanotifyInit         => (300, 262, crate::io::fanotify::sys_fanotify_init),
    FanotifyMark         => (301, 263, crate::io::fanotify::sys_fanotify_mark),
    Fchdir               => ( 81,  50, crate::fs::syscall::sys_fchdir),
    Fchmod               => ( 91,  52, crate::fs::syscall::sys_fchmod),
    Fchmodat             => (268,  53, crate::fs::syscall::sys_fchmodat),
    Fchmodat2            => (452, 452, crate::fs::syscall::sys_fchmodat2),
    Fchown               => ( 93,  55, crate::fs::syscall::sys_fchown),
    Fchownat             => (260,  54, crate::fs::syscall::sys_fchownat),
    Fcntl                => ( 72,  25, crate::fs::syscall::sys_fcntl),
    Fdatasync            => ( 75,  83, crate::fs::syscall::sys_fdatasync),
    Fgetxattr            => (193,  10, crate::fs::syscall::sys_fgetxattr),
    FinitModule          => (313, 273, crate::module::syscall::sys_finit_module),
    Flistxattr           => (196,  13, crate::fs::syscall::sys_flistxattr),
    Flock                => ( 73,  32, crate::fs::flock::sys_flock),
    Fork                 => ( 57,   -, crate::task::fork::sys_fork),
    Fremovexattr         => (199,  16, crate::fs::syscall::sys_fremovexattr),
    Fsconfig             => (431, 431, crate::fs::mount::mount_api::sys_fsconfig),
    Fsetxattr            => (190,   7, crate::fs::syscall::sys_fsetxattr),
    Fsmount              => (432, 432, crate::fs::mount::mount_api::sys_fsmount),
    Fsopen               => (430, 430, crate::fs::mount::mount_api::sys_fsopen),
    Fspick               => (433, 433, crate::fs::mount::mount_api::sys_fspick),
    Fstat                => (  5,  80, crate::fs::syscall::sys_fstat),
    Fstatfs              => (138,  44, crate::fs::syscall::sys_fstatfs),
    Fsync                => ( 74,  82, crate::fs::syscall::sys_fsync),
    Ftruncate            => ( 77,  46, crate::fs::syscall::sys_ftruncate),
    Futex                => (202,  98, crate::task::futex::sys_futex),
    Futimesat            => (261,   -, crate::fs::syscall::sys_futimesat),
    FutexWaitv           => (449, 449, crate::task::futex::sys_futex_waitv),
    GetMempolicy         => (239, 236, crate::mm::vma::mempolicy::sys_get_mempolicy),
    GetRobustList        => (274, 100, crate::task::futex::sys_get_robust_list),
    Getcpu               => (309, 168, crate::task::sched::schedsys::sys_getcpu),
    Getcwd               => ( 79,  17, crate::fs::syscall::sys_getcwd),
    Getdents             => ( 78,   -, crate::fs::syscall::sys_getdents),
    Getdents64           => (217,  61, crate::fs::syscall::sys_getdents64),
    Getegid              => (108, 177, crate::task::id::sys_getegid),
    Geteuid              => (107, 175, crate::task::id::sys_geteuid),
    Getgid               => (104, 176, crate::task::id::sys_getgid),
    Getgroups            => (115, 158, crate::task::id::sys_getgroups),
    Getitimer            => ( 36, 102, crate::time::posix_timer::sys_getitimer),
    Getpeername          => ( 52, 205, crate::net::syscall::sys_getpeername),
    Getpgid              => (121, 155, crate::task::pgrp::sys_getpgid),
    Getpgrp              => (111,   -, crate::task::pgrp::sys_getpgrp),
    Getpid               => ( 39, 172, crate::task::id::sys_getpid),
    Getppid              => (110, 173, crate::task::id::sys_getppid),
    Getpriority          => (140, 141, crate::task::sched::schedsys::sys_getpriority),
    Getrandom            => (318, 278, crate::random::sys_getrandom),
    Getresgid            => (120, 150, crate::task::id::sys_getresgid),
    Getresuid            => (118, 148, crate::task::id::sys_getresuid),
    Getrlimit            => ( 97, 163, crate::task::rlimit::sys_getrlimit),
    Getrusage            => ( 98, 165, crate::task::rusage::sys_getrusage),
    Getsid               => (124, 156, crate::task::pgrp::sys_getsid),
    Getsockname          => ( 51, 204, crate::net::syscall::sys_getsockname),
    Getsockopt           => ( 55, 209, crate::net::syscall::sys_getsockopt),
    Gettid               => (186, 178, crate::task::id::sys_gettid),
    Gettimeofday         => ( 96, 169, crate::time::time_syscall::sys_gettimeofday),
    Getuid               => (102, 174, crate::task::id::sys_getuid),
    Getxattr             => (191,   8, crate::fs::syscall::sys_getxattr),
    InitModule           => (175, 105, crate::module::syscall::sys_init_module),
    InotifyAddWatch      => (254,  27, crate::io::inotify::sys_inotify_add_watch),
    InotifyInit          => (253,   -, crate::io::inotify::sys_inotify_init),
    InotifyInit1         => (294,  26, crate::io::inotify::sys_inotify_init1),
    InotifyRmWatch       => (255,  28, crate::io::inotify::sys_inotify_rm_watch),
    IoCancel             => (210,   3, crate::io::aio::sys_io_cancel),
    IoDestroy            => (207,   1, crate::io::aio::sys_io_destroy),
    IoGetevents          => (208,   4, crate::io::aio::sys_io_getevents),
    IoPgetevents         => (333, 292, crate::io::aio::sys_io_pgetevents),
    IoSetup              => (206,   0, crate::io::aio::sys_io_setup),
    IoSubmit             => (209,   2, crate::io::aio::sys_io_submit),
    IoUringEnter         => (426, 426, crate::io::io_uring::sys_io_uring_enter),
    IoUringRegister      => (427, 427, crate::io::io_uring::sys_io_uring_register),
    IoUringSetup         => (425, 425, crate::io::io_uring::sys_io_uring_setup),
    Ioctl                => ( 16,  29, crate::fs::syscall::sys_ioctl),
    IoprioGet            => (252,  31, crate::block::ioprio::sys_ioprio_get),
    IoprioSet            => (251,  30, crate::block::ioprio::sys_ioprio_set),
    Kcmp                 => (312, 272, crate::task::kcmp::sys_kcmp),
    KexecLoad            => (246, 104, crate::power::sys_kexec_load),
    Keyctl               => (250, 219, crate::keys::sys_keyctl),
    Kill                 => ( 62, 129, crate::signal::syscall::sys_kill),
    Lchown               => ( 94,   -, crate::fs::syscall::sys_lchown),
    Lgetxattr            => (192,   9, crate::fs::syscall::sys_lgetxattr),
    Link                 => ( 86,   -, crate::fs::syscall::sys_link),
    Linkat               => (265,  37, crate::fs::syscall::sys_linkat),
    Listen               => ( 50, 201, crate::net::syscall::sys_listen),
    Listmount            => (458, 458, crate::fs::mount::mount_api::sys_listmount),
    Listns               => (470, 470, crate::ns::listns::sys_listns),
    Listxattr            => (194,  11, crate::fs::syscall::sys_listxattr),
    Llistxattr           => (195,  12, crate::fs::syscall::sys_llistxattr),
    Lremovexattr         => (198,  15, crate::fs::syscall::sys_lremovexattr),
    Lseek                => (  8,  62, crate::fs::syscall::sys_lseek),
    Lsetxattr            => (189,   6, crate::fs::syscall::sys_lsetxattr),
    Lstat                => (  6,   -, crate::fs::syscall::sys_lstat),
    Madvise              => ( 28, 233, crate::mm::vma::madvise::sys_madvise),
    Mbind                => (237, 235, crate::mm::vma::mempolicy::sys_mbind),
    Membarrier           => (324, 283, crate::task::sched::membarrier::sys_membarrier),
    MemfdCreate          => (319, 279, crate::mm::cache::memfd::sys_memfd_create),
    MigratePages         => (256, 238, crate::mm::vma::mempolicy::sys_migrate_pages),
    Mincore              => ( 27, 232, crate::mm::vma::mincore::sys_mincore),
    Mkdir                => ( 83,   -, crate::fs::syscall::sys_mkdir),
    Mkdirat              => (258,  34, crate::fs::syscall::sys_mkdirat),
    Mknod                => (133,   -, crate::fs::syscall::sys_mknod),
    Mknodat              => (259,  33, crate::fs::syscall::sys_mknodat),
    Mlock                => (149, 228, crate::mm::vma::mlock::sys_mlock),
    Mlock2               => (325, 284, crate::mm::vma::mlock::sys_mlock2),
    Mlockall             => (151, 230, crate::mm::vma::mlock::sys_mlockall),
    Mmap                 => (  9, 222, crate::mm::vma::syscall::sys_mmap),
    Mount                => (165,  40, crate::fs::syscall::sys_mount),
    MountSetattr         => (442, 442, crate::fs::mount::mount_api::sys_mount_setattr),
    MoveMount            => (429, 429, crate::fs::mount::mount_api::sys_move_mount),
    MovePages            => (279, 239, crate::mm::vma::mempolicy::sys_move_pages),
    Mprotect             => ( 10, 226, crate::mm::vma::mprotect::sys_mprotect),
    MqGetsetattr         => (245, 185, crate::ipc::sys_mq_getsetattr),
    MqNotify             => (244, 184, crate::ipc::sys_mq_notify),
    MqOpen               => (240, 180, crate::ipc::sys_mq_open),
    MqTimedreceive       => (243, 183, crate::ipc::sys_mq_timedreceive),
    MqTimedsend          => (242, 182, crate::ipc::sys_mq_timedsend),
    MqUnlink             => (241, 181, crate::ipc::sys_mq_unlink),
    Mremap               => ( 25, 216, crate::mm::vma::mremap::sys_mremap),
    Msgctl               => ( 71, 187, crate::ipc::sys_msgctl),
    Msgget               => ( 68, 186, crate::ipc::sys_msgget),
    Msgrcv               => ( 70, 188, crate::ipc::sys_msgrcv),
    Msgsnd               => ( 69, 189, crate::ipc::sys_msgsnd),
    Msync                => ( 26, 227, crate::mm::vma::syscall::sys_msync),
    Munlock              => (150, 229, crate::mm::vma::mlock::sys_munlock),
    Munlockall           => (152, 231, crate::mm::vma::mlock::sys_munlockall),
    Munmap               => ( 11, 215, crate::mm::vma::syscall::sys_munmap),
    NameToHandleAt       => (303, 264, crate::fs::fhandle::sys_name_to_handle_at),
    Nanosleep            => ( 35, 101, crate::time::time_syscall::sys_nanosleep),
    Newfstatat           => (262,  79, crate::fs::stat::sys_fstatat),
    Open                 => (  2,   -, crate::fs::syscall::sys_open),
    OpenByHandleAt       => (304, 265, crate::fs::fhandle::sys_open_by_handle_at),
    OpenTree             => (428, 428, crate::fs::mount::mount_api::sys_open_tree),
    Openat               => (257,  56, crate::fs::syscall::sys_openat),
    Openat2              => (437, 437, crate::fs::syscall::sys_openat2),
    Pause                => ( 34,   -, crate::signal::syscall::sys_pause),
    PerfEventOpen        => (298, 241, sys_perf_event_open),
    Personality          => (135,  92, crate::task::prctl::sys_personality),
    PidfdGetfd           => (438, 438, crate::task::pidfd::sys_pidfd_getfd),
    PidfdOpen            => (434, 434, crate::task::pidfd::sys_pidfd_open),
    PidfdSendSignal      => (424, 424, crate::task::pidfd::sys_pidfd_send_signal),
    Pipe                 => ( 22,   -, crate::fs::syscall::sys_pipe),
    Pipe2                => (293,  59, crate::fs::syscall::sys_pipe2),
    PivotRoot            => (155,  41, crate::fs::syscall::sys_pivot_root),
    Poll                 => (  7,   -, crate::io::poll_sys::sys_poll),
    Ppoll                => (271,  73, crate::io::poll_sys::sys_ppoll),
    Prctl                => (157, 167, crate::task::prctl::sys_prctl),
    Pread64              => ( 17,  67, crate::fs::syscall::sys_pread64),
    Preadv               => (295,  69, crate::fs::syscall::sys_preadv),
    Preadv2              => (327, 286, crate::fs::syscall::sys_preadv2),
    Prlimit64            => (302, 261, crate::task::rlimit::sys_prlimit64),
    ProcessVmReadv       => (310, 270, crate::task::process_vm::sys_process_vm_readv),
    ProcessVmWritev      => (311, 271, crate::task::process_vm::sys_process_vm_writev),
    Pselect6             => (270,  72, crate::io::poll_sys::sys_pselect6),
    Ptrace               => (101, 117, crate::task::ptrace::sys_ptrace),
    Pwrite64             => ( 18,  68, crate::fs::syscall::sys_pwrite64),
    Pwritev              => (296,  70, crate::fs::syscall::sys_pwritev),
    Pwritev2             => (328, 287, crate::fs::syscall::sys_pwritev2),
    Read                 => (  0,  63, crate::fs::syscall::sys_read),
    Readahead            => (187, 213, crate::fs::syscall::sys_readahead),
    Readlink             => ( 89,   -, crate::fs::syscall::sys_readlink),
    Readlinkat           => (267,  78, crate::fs::syscall::sys_readlinkat),
    Readv                => ( 19,  65, crate::fs::syscall::sys_readv),
    Reboot               => (169, 142, crate::power::sys_reboot),
    Recvfrom             => ( 45, 207, crate::net::syscall::sys_recvfrom),
    Recvmmsg             => (299, 243, crate::net::syscall::sys_recvmmsg),
    Recvmsg              => ( 47, 212, crate::net::syscall::sys_recvmsg),
    Removexattr          => (197,  14, crate::fs::syscall::sys_removexattr),
    Rename               => ( 82,   -, crate::fs::syscall::sys_rename),
    Renameat             => (264,  38, crate::fs::syscall::sys_renameat),
    Renameat2            => (316, 276, crate::fs::syscall::sys_renameat2),
    RequestKey           => (249, 218, crate::keys::sys_request_key),
    RestartSyscall       => (219, 128, crate::signal::restart::sys_restart_syscall),
    Rmdir                => ( 84,   -, crate::fs::syscall::sys_rmdir),
    Rseq                 => (334, 293, sys_rseq),
    RtSigaction          => ( 13, 134, crate::signal::syscall::sys_rt_sigaction),
    RtSigpending         => (127, 136, crate::signal::syscall::sys_rt_sigpending),
    RtSigprocmask        => ( 14, 135, crate::signal::syscall::sys_rt_sigprocmask),
    RtSigqueueinfo       => (129, 138, crate::signal::syscall::sys_rt_sigqueueinfo),
    RtSigsuspend         => (130, 133, crate::signal::syscall::sys_rt_sigsuspend),
    RtSigtimedwait       => (128, 137, crate::signal::syscall::sys_rt_sigtimedwait),
    RtTgsigqueueinfo     => (297, 240, crate::signal::syscall::sys_rt_tgsigqueueinfo),
    SchedGetPriorityMax  => (146, 125, crate::task::sched::schedsys::sys_sched_get_priority_max),
    SchedGetPriorityMin  => (147, 126, crate::task::sched::schedsys::sys_sched_get_priority_min),
    SchedGetaffinity     => (204, 123, crate::task::sched::schedsys::sys_sched_getaffinity),
    SchedGetattr         => (315, 275, crate::task::sched::schedsys::sys_sched_getattr),
    SchedGetparam        => (143, 121, crate::task::sched::schedsys::sys_sched_getparam),
    SchedGetscheduler    => (145, 120, crate::task::sched::schedsys::sys_sched_getscheduler),
    SchedRrGetInterval   => (148, 127, crate::task::sched::schedsys::sys_sched_rr_get_interval),
    SchedSetaffinity     => (203, 122, crate::task::sched::schedsys::sys_sched_setaffinity),
    SchedSetattr         => (314, 274, crate::task::sched::schedsys::sys_sched_setattr),
    SchedSetparam        => (142, 118, crate::task::sched::schedsys::sys_sched_setparam),
    SchedSetscheduler    => (144, 119, crate::task::sched::schedsys::sys_sched_setscheduler),
    SchedYield           => ( 24, 124, crate::task::sched::schedsys::sys_sched_yield),
    Seccomp              => (317, 277, crate::seccomp::sys_seccomp),
    Select               => ( 23,   -, crate::io::poll_sys::sys_select),
    Semctl               => ( 66, 191, crate::ipc::sys_semctl),
    Semget               => ( 64, 190, crate::ipc::sys_semget),
    Semop                => ( 65, 193, crate::ipc::sys_semop),
    Semtimedop           => (220, 192, crate::ipc::sys_semtimedop),
    Sendfile             => ( 40,  71, crate::fs::splice::sys_sendfile64),
    Sendmmsg             => (307, 269, crate::net::syscall::sys_sendmmsg),
    Sendmsg              => ( 46, 211, crate::net::syscall::sys_sendmsg),
    Sendto               => ( 44, 206, crate::net::syscall::sys_sendto),
    SetMempolicy         => (238, 237, crate::mm::vma::mempolicy::sys_set_mempolicy),
    SetRobustList        => (273,  99, crate::task::futex::sys_set_robust_list),
    SetTidAddress        => (218,  96, crate::task::fork::sys_set_tid_address),
    Setdomainname        => (171, 162, crate::ns::uts::sys_setdomainname),
    Setfsgid             => (123, 152, crate::task::id::sys_setfsgid),
    Setfsuid             => (122, 151, crate::task::id::sys_setfsuid),
    Setgid               => (106, 144, crate::task::id::sys_setgid),
    Setgroups            => (116, 159, crate::task::id::sys_setgroups),
    Sethostname          => (170, 161, crate::ns::uts::sys_sethostname),
    Setitimer            => ( 38, 103, crate::time::posix_timer::sys_setitimer),
    Setns                => (308, 268, crate::ns::sys_setns),
    Setpgid              => (109, 154, crate::task::pgrp::sys_setpgid),
    Setpriority          => (141, 140, crate::task::sched::schedsys::sys_setpriority),
    Setregid             => (114, 143, crate::task::id::sys_setregid),
    Setresgid            => (119, 149, crate::task::id::sys_setresgid),
    Setresuid            => (117, 147, crate::task::id::sys_setresuid),
    Setreuid             => (113, 145, crate::task::id::sys_setreuid),
    Setrlimit            => (160, 164, crate::task::rlimit::sys_setrlimit),
    Setsid               => (112, 157, crate::task::pgrp::sys_setsid),
    Setsockopt           => ( 54, 208, crate::net::syscall::sys_setsockopt),
    Settimeofday         => (164, 170, crate::time::time_syscall::sys_settimeofday),
    Setuid               => (105, 146, crate::task::id::sys_setuid),
    Setxattr             => (188,   5, crate::fs::syscall::sys_setxattr),
    Shmat                => ( 30, 196, crate::ipc::sys_shmat),
    Shmctl               => ( 31, 195, crate::ipc::sys_shmctl),
    Shmdt                => ( 67, 197, crate::ipc::sys_shmdt),
    Shmget               => ( 29, 194, crate::ipc::sys_shmget),
    Shutdown             => ( 48, 210, crate::net::syscall::sys_shutdown),
    Sigaltstack          => (131, 132, crate::signal::syscall::sys_sigaltstack),
    Signalfd             => (282,   -, crate::signal::syscall::sys_signalfd),
    Signalfd4            => (289,  74, crate::signal::syscall::sys_signalfd4),
    Socket               => ( 41, 198, crate::net::syscall::sys_socket),
    Socketpair           => ( 53, 199, crate::net::syscall::sys_socketpair),
    Splice               => (275,  76, crate::fs::splice::sys_splice),
    Stat                 => (  4,   -, crate::fs::syscall::sys_stat),
    Statfs               => (137,  43, crate::fs::syscall::sys_statfs),
    Statmount            => (457, 457, crate::fs::mount::mount_api::sys_statmount),
    Statx                => (332, 291, crate::fs::syscall::sys_statx),
    Swapoff              => (168, 225, crate::mm::sys_swapoff),
    Swapon               => (167, 224, crate::mm::sys_swapon),
    Symlink              => ( 88,   -, crate::fs::syscall::sys_symlink),
    Symlinkat            => (266,  36, crate::fs::syscall::sys_symlinkat),
    Sync                 => (162,  81, crate::fs::syscall::sys_sync),
    SyncFileRange        => (277,  84, crate::fs::syscall::sys_sync_file_range),
    Syncfs               => (306, 267, crate::fs::syscall::sys_syncfs),
    Sysinfo              => ( 99, 179, crate::task::rusage::sys_sysinfo),
    Syslog               => (103, 116, crate::printk::kmsg::sys_syslog),
    Tee                  => (276,  77, crate::fs::splice::sys_tee),
    Tgkill               => (234, 131, crate::signal::syscall::sys_tgkill),
    Time                 => (201,   -, crate::time::time_syscall::sys_time),
    TimerCreate          => (222, 107, crate::time::posix_timer::sys_timer_create),
    TimerDelete          => (226, 111, crate::time::posix_timer::sys_timer_delete),
    TimerGetoverrun      => (225, 109, crate::time::posix_timer::sys_timer_getoverrun),
    TimerGettime         => (224, 108, crate::time::posix_timer::sys_timer_gettime),
    TimerSettime         => (223, 110, crate::time::posix_timer::sys_timer_settime),
    TimerfdCreate        => (283,  85, crate::time::time_syscall::sys_timerfd_create),
    TimerfdGettime       => (287,  87, crate::time::time_syscall::sys_timerfd_gettime),
    TimerfdSettime       => (286,  86, crate::time::time_syscall::sys_timerfd_settime),
    Times                => (100, 153, crate::task::rusage::sys_times),
    Tkill                => (200, 130, crate::signal::syscall::sys_tkill),
    Truncate             => ( 76,  45, crate::fs::syscall::sys_truncate),
    Umask                => ( 95, 166, crate::fs::syscall::sys_umask),
    Umount2              => (166,  39, crate::fs::syscall::sys_umount2),
    Uname                => ( 63, 160, crate::ns::uts::sys_uname),
    Unlink               => ( 87,   -, crate::fs::syscall::sys_unlink),
    Unlinkat             => (263,  35, crate::fs::syscall::sys_unlinkat),
    Unshare              => (272,  97, crate::task::unshare::sys_unshare),
    Utime                => (132,   -, crate::fs::syscall::sys_utime),
    Utimensat            => (280,  88, crate::fs::syscall::sys_utimensat),
    Utimes               => (235,   -, crate::fs::syscall::sys_utimes),
    Vfork                => ( 58,   -, crate::task::fork::sys_vfork),
    Vhangup              => (153,  58, crate::tty::sys_vhangup),
    Vmsplice             => (278,  75, crate::fs::splice::sys_vmsplice),
    Wait4                => ( 61, 260, crate::task::exit::sys_wait4),
    Waitid               => (247,  95, crate::task::exit::sys_waitid),
    Write                => (  1,  64, crate::fs::syscall::sys_write),
    Writev               => ( 20,  66, crate::fs::syscall::sys_writev),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn x86_64_table_parity() {
        let count = X86_64_SYS_TABLE.iter().filter(|e| e.is_some()).count();
        assert_eq!(count, 326);
        assert_eq!(X86_64_SYS_TABLE.len(), 471);

        // Arch-trap-frame/hardware syscalls stay in arch/x86_64/syscall.rs
        for arch_nr in [15, 158, 172, 173] {
            assert_eq!(sys_of_x86_64(arch_nr), None);
        }

        // Round-trip every entry in the dense table
        for (nr, slot) in X86_64_SYS_TABLE.iter().enumerate() {
            assert_eq!(sys_of_x86_64(nr as u64), *slot);
            if let Some(sys) = slot {
                assert_eq!(sys.x86_nr(), Some(nr as u64));
            }
        }

        // Spot-check key low, mid, high, and x86-only legacy syscalls
        let checks = [
            (0, Sys::Read),
            (1, Sys::Write),
            (2, Sys::Open),
            (3, Sys::Close),
            (4, Sys::Stat),
            (6, Sys::Lstat),
            (7, Sys::Poll),
            (9, Sys::Mmap),
            (12, Sys::Brk),
            (13, Sys::RtSigaction),
            (21, Sys::Access),
            (22, Sys::Pipe),
            (23, Sys::Select),
            (33, Sys::Dup2),
            (34, Sys::Pause),
            (37, Sys::Alarm),
            (39, Sys::Getpid),
            (56, Sys::Clone),
            (57, Sys::Fork),
            (58, Sys::Vfork),
            (59, Sys::Execve),
            (60, Sys::Exit),
            (61, Sys::Wait4),
            (62, Sys::Kill),
            (78, Sys::Getdents),
            (101, Sys::Ptrace),
            (102, Sys::Getuid),
            (111, Sys::Getpgrp),
            (157, Sys::Prctl),
            (201, Sys::Time),
            (202, Sys::Futex),
            (213, Sys::EpollCreate),
            (219, Sys::RestartSyscall),
            (231, Sys::ExitGroup),
            (232, Sys::EpollWait),
            (246, Sys::KexecLoad),
            (253, Sys::InotifyInit),
            (257, Sys::Openat),
            (262, Sys::Newfstatat),
            (282, Sys::Signalfd),
            (284, Sys::Eventfd),
            (298, Sys::PerfEventOpen),
            (317, Sys::Seccomp),
            (321, Sys::Bpf),
            (327, Sys::Preadv2),
            (328, Sys::Pwritev2),
            (332, Sys::Statx),
            (334, Sys::Rseq),
            (425, Sys::IoUringSetup),
            (435, Sys::Clone3),
            (452, Sys::Fchmodat2),
            (458, Sys::Listmount),
            (470, Sys::Listns),
        ];
        for (nr, expected) in checks {
            assert_eq!(sys_of_x86_64(nr), Some(expected));
            assert_eq!(x86_nr_of(expected), nr);
        }
    }

    #[test]
    fn aarch64_table_parity() {
        let count = AARCH64_SYS_TABLE.iter().filter(|e| e.is_some()).count();
        assert_eq!(count, 291);
        assert_eq!(AARCH64_SYS_TABLE.len(), 471);

        // rt_sigreturn stays in arch/aarch64/syscall.rs
        assert_eq!(sys_of_aarch64(139), None);

        // Legacy x86-64 syscalls are absent on aarch64
        for legacy in [
            Sys::Open,
            Sys::Stat,
            Sys::Lstat,
            Sys::Poll,
            Sys::Access,
            Sys::Pipe,
            Sys::Select,
            Sys::Dup2,
            Sys::Pause,
            Sys::Alarm,
            Sys::Fork,
            Sys::Vfork,
            Sys::Getdents,
            Sys::Getpgrp,
            Sys::Time,
            Sys::EpollCreate,
            Sys::EpollWait,
            Sys::InotifyInit,
            Sys::Signalfd,
            Sys::Eventfd,
        ] {
            assert_eq!(legacy.arm64_nr(), None);
        }

        // Round-trip every entry in the dense table
        for (nr, slot) in AARCH64_SYS_TABLE.iter().enumerate() {
            assert_eq!(sys_of_aarch64(nr as u64), *slot);
            if let Some(sys) = slot {
                assert_eq!(sys.arm64_nr(), Some(nr as u64));
            }
        }

        // Spot-check key low, mid, and high aarch64 syscalls
        let checks = [
            (0, Sys::IoSetup),
            (5, Sys::Setxattr),
            (17, Sys::Getcwd),
            (19, Sys::Eventfd2),
            (20, Sys::EpollCreate1),
            (25, Sys::Fcntl),
            (56, Sys::Openat),
            (57, Sys::Close),
            (63, Sys::Read),
            (64, Sys::Write),
            (79, Sys::Newfstatat),
            (80, Sys::Fstat),
            (93, Sys::Exit),
            (94, Sys::ExitGroup),
            (98, Sys::Futex),
            (104, Sys::KexecLoad),
            (113, Sys::ClockGettime),
            (117, Sys::Ptrace),
            (128, Sys::RestartSyscall),
            (129, Sys::Kill),
            (134, Sys::RtSigaction),
            (140, Sys::Setpriority),
            (141, Sys::Getpriority),
            (160, Sys::Uname),
            (167, Sys::Prctl),
            (172, Sys::Getpid),
            (174, Sys::Getuid),
            (198, Sys::Socket),
            (214, Sys::Brk),
            (220, Sys::Clone),
            (221, Sys::Execve),
            (222, Sys::Mmap),
            (241, Sys::PerfEventOpen),
            (260, Sys::Wait4),
            (277, Sys::Seccomp),
            (280, Sys::Bpf),
            (286, Sys::Preadv2),
            (287, Sys::Pwritev2),
            (291, Sys::Statx),
            (293, Sys::Rseq),
            (425, Sys::IoUringSetup),
            (435, Sys::Clone3),
            (452, Sys::Fchmodat2),
            (458, Sys::Listmount),
            (470, Sys::Listns),
        ];
        for (nr, expected) in checks {
            assert_eq!(sys_of_aarch64(nr), Some(expected));
            assert_eq!(arm64_nr_of(expected), nr);
        }
    }

    #[test]
    fn out_of_bounds_lookup_returns_none() {
        let oob = [
            X86_64_SYS_TABLE.len() as u64,
            X86_64_SYS_TABLE.len() as u64 + 1,
            AARCH64_SYS_TABLE.len() as u64,
            AARCH64_SYS_TABLE.len() as u64 + 1,
            10_000,
            u64::from(u32::MAX),
            i64::MAX as u64,
            u64::MAX,
        ];
        for nr in oob {
            assert_eq!(sys_of_x86_64(nr), None);
            assert_eq!(sys_of_aarch64(nr), None);
        }
    }

    #[test]
    fn array_index_nospec_clamps_oob() {
        use crate::arch::barrier::array_index_mask_nospec;
        use crate::util::array_index_nospec;

        // In-bounds indices preserve their value
        for &(idx, size) in &[
            (0usize, 1usize),
            (0, 10),
            (5, 10),
            (9, 10),
            (470, 471),
            (usize::MAX - 1, usize::MAX),
        ] {
            assert_eq!(array_index_mask_nospec(idx, size), usize::MAX);
            assert_eq!(array_index_nospec(idx, size), idx);
        }

        // Out-of-bounds indices clamp to 0
        for &(idx, size) in &[
            (0usize, 0usize),
            (1, 0),
            (10, 10),
            (11, 10),
            (471, 471),
            (usize::MAX, 471),
            (usize::MAX, usize::MAX),
        ] {
            assert_eq!(array_index_mask_nospec(idx, size), 0);
            assert_eq!(array_index_nospec(idx, size), 0);
        }
    }

    #[test]
    fn from_reg_conversions() {
        // Upper 32 bits ignored when converting to i32/u32; sign-extension via i64::from
        assert_eq!(i32::from_reg(0x1234_5678_ffff_ffff), -1);
        assert_eq!(i64::from(i32::from_reg(0x1234_5678_ffff_ffff)), -1i64);
        assert_eq!(u32::from_reg(0xdead_beef_0000_002a), 42);
        assert_eq!(Fd::from_reg(0x0000_0000_ffff_fff6).raw(), -10);
        assert_eq!(UserPtr::<u8>::from_reg(0x7fff_0000).addr(), 0x7fff_0000);
    }
}
