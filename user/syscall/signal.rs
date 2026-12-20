//! Signals

use crate::arch::*;
use crate::buf::Src;
use crate::types::*;

/// Size of the kernel's sigset_t, the only one it takes
const SETSIZE: usize = 8;
/// Size of siginfo_t
const INFOSIZE: usize = size_of::<SigInfo>();

/// `struct sigaction` as the kernel has it
///
/// # Invariants
/// `handler` is SIG_DFL, SIG_IGN or a function that takes what the kernel
/// passes under `flags`; `restorer` is 0 or [`restorer`].
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SigAction {
    handler: u64,
    flags: u64,
    restorer: u64,
    mask: u64,
}

/// A handler that takes the signal's siginfo and its ucontext
///
/// Only the kernel calls it, so it may rely on this: `uc` points to the
/// ucontext on this handler's frame, which nothing else refers to and which
/// sigreturn loads.
pub type InfoHandler = unsafe extern "C" fn(sig: i32, info: &SigInfo, uc: *mut u8);

impl SigAction {
    /// SIG_DFL
    pub const DFL: Self = Self::plain(SIG_DFL);
    /// SIG_IGN
    pub const IGN: Self = Self::plain(SIG_IGN);

    const fn plain(handler: u64) -> Self {
        Self {
            handler,
            flags: 0,
            restorer: 0,
            mask: 0,
        }
    }

    /// Run `f`, which returns through the crate's restorer
    pub fn new(f: extern "C" fn(i32), flags: u64) -> Self {
        Self::plain(f as *const () as u64).with(flags | SA_RESTORER)
    }

    /// Run `f` with the signal's information
    pub fn info(f: InfoHandler, flags: u64) -> Self {
        Self::plain(f as *const () as u64).with(flags | SA_SIGINFO | SA_RESTORER)
    }

    /// With these flags too
    #[must_use]
    pub fn with(mut self, flags: u64) -> Self {
        self.flags |= flags;
        if flags & SA_RESTORER != 0 {
            self.restorer = restorer as *const () as u64;
        }
        self
    }

    /// With these signals blocked while the handler runs
    #[must_use]
    pub fn mask(mut self, mask: u64) -> Self {
        self.mask = mask;
        self
    }

    /// Without a restorer: the handler returns to the vDSO's (arm64)
    #[must_use]
    pub fn no_restorer(mut self) -> Self {
        self.flags &= !SA_RESTORER;
        self.restorer = 0;
        self
    }

    /// An action the kernel only stores
    ///
    /// # Safety
    /// The signal does not arrive while this is installed, or `handler` is a
    /// function for it.
    pub const unsafe fn at(handler: u64) -> Self {
        Self::plain(handler)
    }

    /// The handler's address, SIG_DFL or SIG_IGN
    pub fn handler(&self) -> u64 {
        self.handler
    }
}

/// rt_sigaction(sig, act, oact)
#[inline(always)]
pub fn sys_rt_sigaction(sig: u32, act: Option<&SigAction>, old: Option<&mut SigAction>) -> i64 {
    // SAFETY: live references, and a handler that fits (`SigAction`)
    unsafe { syscall!(SYS_RT_SIGACTION, sig, act, old, SETSIZE) }
}

#[inline(always)]
pub fn sys_rt_sigprocmask(how: i32, set: Option<&u64>, old: Option<&mut u64>) -> i64 {
    // SAFETY: live references to what the kernel reads and writes
    unsafe { syscall!(SYS_RT_SIGPROCMASK, how, set, old, SETSIZE) }
}

#[inline(always)]
pub fn sys_rt_sigpending(set: &mut u64) -> i64 {
    // SAFETY: a live reference to what the kernel writes
    unsafe { syscall!(SYS_RT_SIGPENDING, set, SETSIZE) }
}

#[inline(always)]
pub fn sys_rt_sigtimedwait(
    set: &u64,
    info: Option<&mut SigInfo>,
    timeout: Option<&Timespec>,
) -> i64 {
    // SAFETY: live references to what the kernel reads and writes
    unsafe { syscall!(SYS_RT_SIGTIMEDWAIT, set, info, timeout, SETSIZE) }
}

/// `stack_t`
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SigStack {
    pub ss_sp: u64,
    pub ss_flags: i32,
    _pad: i32,
    pub ss_size: u64,
}

impl SigStack {
    pub const fn new(ss_sp: u64, ss_flags: i32, ss_size: u64) -> Self {
        Self {
            ss_sp,
            ss_flags,
            _pad: 0,
            ss_size,
        }
    }
}

/// sigaltstack(ss, NULL)
///
/// # Safety
/// As long as `ss` is installed and not disabled, its memory stays mapped and
/// nothing but the handlers that run on it uses it.
#[inline(always)]
pub unsafe fn sys_sigaltstack(ss: &SigStack) -> i64 {
    // SAFETY: a live reference; the stack is the caller's contract
    unsafe { syscall!(SYS_SIGALTSTACK, ss, 0) }
}

/// sigaltstack(NULL, old)
#[inline(always)]
pub fn sys_sigaltstack_get(old: &mut SigStack) -> i64 {
    // SAFETY: a live reference to what the kernel writes
    unsafe { syscall!(SYS_SIGALTSTACK, 0, old) }
}

#[inline(always)]
pub fn sys_kill(pid: i64, sig: u32) -> i64 {
    // SAFETY: takes numbers only
    unsafe { syscall!(SYS_KILL, pid, sig) }
}

#[inline(always)]
pub fn sys_tgkill(tgid: i64, tid: i64, sig: u32) -> i64 {
    // SAFETY: takes numbers only
    unsafe { syscall!(SYS_TGKILL, tgid, tid, sig) }
}

#[inline(always)]
pub fn sys_tkill(tid: i64, sig: u32) -> i64 {
    // SAFETY: takes numbers only
    unsafe { syscall!(SYS_TKILL, tid, sig) }
}

/// rt_sigqueueinfo(pid, sig, uinfo) - send signal with info to process
#[inline(always)]
pub fn sys_rt_sigqueueinfo(pid: i64, sig: u32, uinfo: impl Src) -> i64 {
    let (ptr, len) = uinfo.raw();
    assert!(len >= INFOSIZE);
    // SAFETY: `uinfo` covers the siginfo_t the kernel reads
    unsafe { syscall!(SYS_RT_SIGQUEUEINFO, pid, sig, ptr) }
}

/// rt_sigsuspend(mask) - wait for signal with temporary mask
#[inline(always)]
pub fn sys_rt_sigsuspend(mask: &u64) -> i64 {
    // SAFETY: a live reference to what the kernel reads
    unsafe { syscall!(SYS_RT_SIGSUSPEND, mask, SETSIZE) }
}

/// rt_tgsigqueueinfo(tgid, tid, sig, uinfo) - send signal with info to thread
#[inline(always)]
pub fn sys_rt_tgsigqueueinfo(tgid: i64, tid: i64, sig: u32, uinfo: impl Src) -> i64 {
    let (ptr, len) = uinfo.raw();
    assert!(len >= INFOSIZE);
    // SAFETY: `uinfo` covers the siginfo_t the kernel reads
    unsafe { syscall!(SYS_RT_TGSIGQUEUEINFO, tgid, tid, sig, ptr) }
}
