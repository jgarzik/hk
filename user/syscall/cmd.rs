//! Commands whose number says what their argument is
//!
//! A command is made once, by `unsafe` code that vouches for its argument;
//! callers can then pass that argument only. An address never passes as an
//! integer: those commands are of kind [`Int`] only if the kernel takes
//! their argument as a number, or ignores it.

use crate::arch::Semid64Ds;
use crate::arg::Arg;
use crate::types::{FOwnerEx, Flock, SigInfo};
use core::ffi::CStr;
use core::marker::PhantomData;

/// The command `nr` of the call `C`, with an argument of kind `K`
pub struct Cmd<C, K> {
    nr: u64,
    kind: PhantomData<fn(C, K)>,
}

impl<C, K> Clone for Cmd<C, K> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<C, K> Copy for Cmd<C, K> {}

impl<C, K> Cmd<C, K> {
    /// # Safety
    /// Every use of the command by this call takes an argument of kind `K`:
    /// the kernel reads or writes no more than its type holds, any value it
    /// writes is a valid one, and it follows no address inside it. A
    /// command the kernel refuses is of any kind.
    pub const unsafe fn new(nr: u64) -> Self {
        Self {
            nr,
            kind: PhantomData,
        }
    }

    pub fn nr(self) -> u64 {
        self.nr
    }
}

/// The calls that take commands; a number means another thing to each
macro_rules! calls {
    ($($tag:ident $name:ident)*) => { $(
        #[doc(hidden)]
        pub struct $tag;
        pub type $name<K> = Cmd<$tag, K>;
    )* };
}

calls! {
    IoctlCall Ioctl
    FcntlCall Fcntl
    PrctlCall Prctl
    ShmCall Shmctl
    SemCall Semctl
    MsgCall Msgctl
    SeccompCall Seccomp
    KeyCall Keyctl
    ArchCall ArchPrctl
    PtraceCall Ptrace
}

/// What a command takes
pub trait Kind {
    type Arg<'a>;
    #[doc(hidden)]
    fn reg(arg: Self::Arg<'_>) -> u64;
}

/// A number, or nothing (0)
pub struct Int;
/// A structure the kernel reads
pub struct In<T>(PhantomData<T>);
/// A structure the kernel writes, or reads and writes
pub struct Out<T>(PhantomData<T>);
/// A string
pub struct Name;

impl Kind for Int {
    type Arg<'a> = u64;
    fn reg(arg: u64) -> u64 {
        arg
    }
}

impl<T: 'static> Kind for In<T> {
    type Arg<'a> = &'a T;
    fn reg(arg: &T) -> u64 {
        Arg::reg(arg)
    }
}

impl<T: 'static> Kind for Out<T> {
    type Arg<'a> = &'a mut T;
    fn reg(arg: &mut T) -> u64 {
        Arg::reg(arg)
    }
}

impl Kind for Name {
    type Arg<'a> = &'a CStr;
    fn reg(arg: &CStr) -> u64 {
        Arg::reg(arg)
    }
}

/// A structure that tells the kernel where more memory is: the command is
/// for [`sys_ioctl_deep`](crate::sys_ioctl_deep), which is `unsafe`
pub struct Deep<T>(PhantomData<T>);

/// Constants for commands. The `unsafe` is the caller's word that every line
/// keeps the contract of [`Cmd::new`].
#[macro_export]
macro_rules! cmds {
    (unsafe $call:ident { $($(#[$m:meta])* $n:ident = $nr:expr => $k:ty;)* }) => {
        $($(#[$m])* pub const $n: $crate::$call<$k> = {
            let nr = $nr;
            // SAFETY: the caller's, at the list
            unsafe { $crate::$call::new(nr) }
        };)*
    };
}

/// `struct ifreq`
pub type IfReq = [u8; 40];

// SAFETY: numbers and arguments as in Linux include/uapi/linux/fcntl.h and
// asm-generic/fcntl.h (the same on both architectures)
cmds! {
    unsafe Fcntl {
        F_DUPFD = 0 => Int;
        F_GETFD = 1 => Int;
        F_SETFD = 2 => Int;
        F_GETFL = 3 => Int;
        F_SETFL = 4 => Int;
        F_GETLK = 5 => Out<Flock>;
        F_SETLK = 6 => In<Flock>;
        F_SETLKW = 7 => In<Flock>;
        F_SETOWN = 8 => Int;
        F_GETOWN = 9 => Int;
        F_SETSIG = 10 => Int;
        F_GETSIG = 11 => Int;
        F_SETOWN_EX = 15 => In<FOwnerEx>;
        F_GETOWN_EX = 16 => Out<FOwnerEx>;
        F_OFD_GETLK = 36 => Out<Flock>;
        F_OFD_SETLK = 37 => In<Flock>;
        F_OFD_SETLKW = 38 => In<Flock>;
        F_DUPFD_CLOEXEC = 1030 => Int;
        F_SETPIPE_SZ = 1031 => Int;
        F_GETPIPE_SZ = 1032 => Int;
        F_ADD_SEALS = 1033 => Int;
        F_GET_SEALS = 1034 => Int;
    }
}

// SAFETY: numbers and second arguments as in Linux include/uapi/linux/prctl.h;
// every later argument is a number
cmds! {
    unsafe Prctl {
        PR_SET_PDEATHSIG = 1 => Int;
        PR_GET_PDEATHSIG = 2 => Out<i32>;
        PR_GET_DUMPABLE = 3 => Int;
        PR_SET_DUMPABLE = 4 => Int;
        PR_GET_KEEPCAPS = 7 => Int;
        PR_SET_KEEPCAPS = 8 => Int;
        PR_SET_NAME = 15 => Name;
        PR_GET_NAME = 16 => Out<[u8; 16]>;
        PR_CAPBSET_READ = 23 => Int;
        PR_CAPBSET_DROP = 24 => Int;
        PR_GET_TSC = 25 => Out<i32>;
        PR_SET_TSC = 26 => Int;
        PR_GET_SECUREBITS = 27 => Int;
        PR_SET_SECUREBITS = 28 => Int;
        PR_SET_TIMERSLACK = 29 => Int;
        PR_GET_TIMERSLACK = 30 => Int;
        PR_SET_CHILD_SUBREAPER = 36 => Int;
        PR_GET_CHILD_SUBREAPER = 37 => Out<i32>;
        PR_SET_NO_NEW_PRIVS = 38 => Int;
        PR_GET_NO_NEW_PRIVS = 39 => Int;
        PR_SET_THP_DISABLE = 41 => Int;
        PR_GET_THP_DISABLE = 42 => Int;
        PR_CAP_AMBIENT = 47 => Int;
        PR_SET_IO_FLUSHER = 57 => Int;
        PR_GET_IO_FLUSHER = 58 => Int;
    }
}

// SAFETY: numbers and arguments as in Linux include/uapi/asm-generic/ioctls.h,
// linux/fs.h, linux/sockios.h, linux/vt.h, linux/kd.h, linux/uinput.h and
// linux/nsfs.h
cmds! {
    unsafe Ioctl {
        FIOCLEX = 0x5451 => Int;
        FIONCLEX = 0x5450 => Int;
        FIONBIO = 0x5421 => In<i32>;
        FIOASYNC = 0x5452 => In<i32>;
        FIONREAD = 0x541b => Out<i32>;
        BLKROSET = 0x125d => In<i32>;
        BLKROGET = 0x125e => Out<i32>;
        BLKRRPART = 0x125f => Int;
        BLKGETSIZE = 0x1260 => Out<u64>;
        BLKFLSBUF = 0x1261 => Int;
        BLKSSZGET = 0x1268 => Out<i32>;
        BLKBSZGET = 0x80081270 => Out<i32>;
        BLKBSZSET = 0x40081271 => In<i32>;
        BLKGETSIZE64 = 0x80081272 => Out<u64>;
        BLKPBSZGET = 0x127b => Out<i32>;
        SIOCOUTQ = 0x5411 => Out<i32>;
        SIOCGIFNAME = 0x8910 => Out<IfReq>;
        SIOCGIFFLAGS = 0x8913 => Out<IfReq>;
        SIOCSIFFLAGS = 0x8914 => Out<IfReq>;
        SIOCGIFADDR = 0x8915 => Out<IfReq>;
        SIOCSIFADDR = 0x8916 => Out<IfReq>;
        SIOCGIFHWADDR = 0x8927 => Out<IfReq>;
        SIOCGIFINDEX = 0x8933 => Out<IfReq>;
        SIOCSIFMTU = 0x8922 => Out<IfReq>;
        TCSBRK = 0x5409 => Int;
        TCFLSH = 0x540b => Int;
        TIOCNOTTY = 0x5422 => Int;
        VT_ACTIVATE = 0x5606 => Int;
        VT_WAITACTIVE = 0x5607 => Int;
        KDGKBMODE = 0x4b44 => Out<i32>;
        UI_DEV_CREATE = 0x5501 => Int;
        UI_DEV_DESTROY = 0x5502 => Int;
        UI_SET_EVBIT = 0x40045564 => Int;
        NS_GET_ID = 0x8008b70d => Out<u64>;
    }
}

/// Commands of shmctl
pub mod shm {
    use super::*;

    /// `struct shmid64_ds`, the same on both architectures
    pub type ShmidDs = [u64; 14];

    // SAFETY: numbers and arguments as in Linux include/uapi/linux/ipc.h,
    // linux/shm.h and asm-generic/shmbuf.h
    cmds! {
        unsafe Shmctl {
            IPC_RMID = 0 => Int;
            IPC_SET = 1 => In<ShmidDs>;
            IPC_STAT = 2 => Out<ShmidDs>;
            IPC_INFO = 3 => Out<[u64; 9]>;
            SHM_STAT = 13 => Out<ShmidDs>;
            SHM_INFO = 14 => Out<[u64; 6]>;
            SHM_STAT_ANY = 15 => Out<ShmidDs>;
        }
    }
}

/// Commands of semctl, without GETALL and SETALL
pub mod sem {
    use super::*;

    // SAFETY: numbers and arguments as in Linux include/uapi/linux/ipc.h and
    // linux/sem.h
    cmds! {
        unsafe Semctl {
            IPC_RMID = 0 => Int;
            IPC_SET = 1 => In<Semid64Ds>;
            IPC_STAT = 2 => Out<Semid64Ds>;
            GETPID = 11 => Int;
            GETVAL = 12 => Int;
            GETNCNT = 14 => Int;
            GETZCNT = 15 => Int;
            SETVAL = 16 => Int;
            SEM_STAT = 18 => Out<Semid64Ds>;
            SEM_STAT_ANY = 20 => Out<Semid64Ds>;
        }
    }
}

/// Commands of msgctl
pub mod msg {
    use super::*;

    /// `struct msqid64_ds`, the same on both architectures
    pub type MsqidDs = [u64; 15];

    // SAFETY: numbers and arguments as in Linux include/uapi/linux/ipc.h and
    // asm-generic/msgbuf.h
    cmds! {
        unsafe Msgctl {
            IPC_RMID = 0 => Int;
            IPC_SET = 1 => In<MsqidDs>;
            IPC_STAT = 2 => Out<MsqidDs>;
        }
    }
}

// SAFETY: numbers and arguments as in Linux include/uapi/linux/seccomp.h
cmds! {
    unsafe Seccomp {
        SECCOMP_SET_MODE_STRICT = 0 => Int;
        SECCOMP_GET_ACTION_AVAIL = 2 => In<u32>;
        SECCOMP_GET_NOTIF_SIZES = 3 => Out<[u16; 3]>;
    }
}

/// A key's payload or description, read out by
/// [`sys_keyctl_get`](crate::sys_keyctl_get)
pub struct Get;

// SAFETY: numbers and arguments as in Linux include/uapi/linux/keyctl.h;
// all arguments of the first group are numbers
cmds! {
    unsafe Keyctl {
        KEYCTL_GET_KEYRING_ID = 0 => Int;
        KEYCTL_REVOKE = 3 => Int;
        KEYCTL_CHOWN = 4 => Int;
        KEYCTL_SETPERM = 5 => Int;
        KEYCTL_CLEAR = 7 => Int;
        KEYCTL_LINK = 8 => Int;
        KEYCTL_UNLINK = 9 => Int;
        KEYCTL_INVALIDATE = 21 => Int;
        KEYCTL_DESCRIBE = 6 => Get;
        KEYCTL_READ = 11 => Get;
    }
}

// SAFETY: numbers and arguments as in Linux include/uapi/linux/ptrace.h. An
// address given beside the argument is one of the tracee's, which these only
// read.
cmds! {
    unsafe Ptrace {
        PTRACE_TRACEME = 0 => Int;
        PTRACE_PEEKTEXT = 1 => Out<u64>;
        PTRACE_PEEKDATA = 2 => Out<u64>;
        PTRACE_CONT = 7 => Int;
        PTRACE_SINGLESTEP = 9 => Int;
        PTRACE_ATTACH = 16 => Int;
        PTRACE_DETACH = 17 => Int;
        PTRACE_SYSCALL = 24 => Int;
        PTRACE_SETOPTIONS = 0x4200 => Int;
        PTRACE_GETEVENTMSG = 0x4201 => Out<u64>;
        PTRACE_GETSIGINFO = 0x4202 => Out<SigInfo>;
        PTRACE_SETSIGINFO = 0x4203 => In<SigInfo>;
        PTRACE_SEIZE = 0x4206 => Int;
        PTRACE_INTERRUPT = 0x4207 => Int;
        PTRACE_LISTEN = 0x4208 => Int;
    }
}
