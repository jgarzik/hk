//! Commands whose number says what their argument is
//!
//! A command is made once, by `unsafe` code that vouches for its argument;
//! callers can then pass that argument only. An address never passes as an
//! integer: those commands are of kind [`Int`] only if the kernel takes
//! their argument as a number, or ignores it.

use crate::arg::Arg;
use crate::types::{FOwnerEx, Flock};
use core::ffi::CStr;
use core::marker::PhantomData;

/// The command `nr`, with an argument of kind `K`
pub struct Cmd<K> {
    nr: u64,
    kind: PhantomData<fn(K)>,
}

impl<K> Clone for Cmd<K> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<K> Copy for Cmd<K> {}

impl<K> Cmd<K> {
    /// # Safety
    /// Every call that knows the command takes an argument of kind `K`: the
    /// kernel reads or writes no more than its type holds, any value it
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

/// Commands of one call, whose numbers and arguments the `SAFETY` comment in
/// front of the list vouches for
macro_rules! cmds {
    ($($n:ident = $nr:literal: $k:ty;)*) => {
        // SAFETY: the comment at the list
        $(pub const $n: Cmd<$k> = unsafe { Cmd::new($nr) };)*
    };
}

// SAFETY: numbers and arguments as in Linux include/uapi/linux/fcntl.h and
// asm-generic/fcntl.h (the same on both architectures)
cmds! {
    F_DUPFD = 0: Int;
    F_GETFD = 1: Int;
    F_SETFD = 2: Int;
    F_GETFL = 3: Int;
    F_SETFL = 4: Int;
    F_GETLK = 5: Out<Flock>;
    F_SETLK = 6: In<Flock>;
    F_SETLKW = 7: In<Flock>;
    F_SETOWN = 8: Int;
    F_GETOWN = 9: Int;
    F_SETSIG = 10: Int;
    F_GETSIG = 11: Int;
    F_SETOWN_EX = 15: In<FOwnerEx>;
    F_GETOWN_EX = 16: Out<FOwnerEx>;
    F_OFD_GETLK = 36: Out<Flock>;
    F_OFD_SETLK = 37: In<Flock>;
    F_OFD_SETLKW = 38: In<Flock>;
    F_DUPFD_CLOEXEC = 1030: Int;
    F_SETPIPE_SZ = 1031: Int;
    F_GETPIPE_SZ = 1032: Int;
    F_ADD_SEALS = 1033: Int;
    F_GET_SEALS = 1034: Int;
}

// SAFETY: numbers and second arguments as in Linux include/uapi/linux/prctl.h;
// every later argument is a number
cmds! {
    PR_SET_PDEATHSIG = 1: Int;
    PR_GET_PDEATHSIG = 2: Out<i32>;
    PR_GET_DUMPABLE = 3: Int;
    PR_SET_DUMPABLE = 4: Int;
    PR_GET_KEEPCAPS = 7: Int;
    PR_SET_KEEPCAPS = 8: Int;
    PR_SET_NAME = 15: Name;
    PR_GET_NAME = 16: Out<[u8; 16]>;
    PR_CAPBSET_READ = 23: Int;
    PR_CAPBSET_DROP = 24: Int;
    PR_GET_TSC = 25: Out<i32>;
    PR_SET_TSC = 26: Int;
    PR_GET_SECUREBITS = 27: Int;
    PR_SET_SECUREBITS = 28: Int;
    PR_SET_TIMERSLACK = 29: Int;
    PR_GET_TIMERSLACK = 30: Int;
    PR_SET_CHILD_SUBREAPER = 36: Int;
    PR_GET_CHILD_SUBREAPER = 37: Out<i32>;
    PR_SET_NO_NEW_PRIVS = 38: Int;
    PR_GET_NO_NEW_PRIVS = 39: Int;
    PR_SET_THP_DISABLE = 41: Int;
    PR_GET_THP_DISABLE = 42: Int;
    PR_CAP_AMBIENT = 47: Int;
    PR_SET_IO_FLUSHER = 57: Int;
    PR_GET_IO_FLUSHER = 58: Int;
}
