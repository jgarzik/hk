//! Threads and other tasks that share this process's memory

use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicU32, Ordering};

use crate::helpers::cas;
use crate::net::sk::now_ms;
use hk_syscall::{
    CLONE_CHILD_CLEARTID, CLONE_FILES, CLONE_FS, CLONE_PARENT_SETTID, CLONE_SIGHAND, CLONE_SYSVSEM,
    CLONE_THREAD, CLONE_VM, FUTEX_WAIT, Timespec, clone_on, sys_futex,
};

#[repr(C, align(16))]
struct Stack<const N: usize>([u8; N]);

/// A stack, and the word that tells whether a task is using it
///
/// # Invariants
/// `tid` is non-zero from before a task starts on `stack` until the kernel
/// clears it at that task's exit (CLONE_CHILD_CLEARTID).
pub struct Thread<const N: usize = 16384> {
    stack: UnsafeCell<Stack<N>>,
    tid: AtomicU32,
}

// SAFETY: the stack is touched only by the one task running on it
unsafe impl<const N: usize> Sync for Thread<N> {}

impl<const N: usize> Thread<N> {
    pub const fn new() -> Self {
        Self {
            stack: UnsafeCell::new(Stack([0; N])),
            tid: AtomicU32::new(0),
        }
    }

    /// Start `f(arg)` as a thread of this process; its tid, or -errno
    pub fn start(&'static self, f: extern "C" fn(u64) -> !, arg: u64) -> i64 {
        self.start_with(THREAD_FLAGS, f, arg, None)
    }

    /// [`Self::start`] with other clone flags, the tid also stored in
    /// `ptid` (CLONE_PARENT_SETTID) if there is one
    ///
    /// Panics if the last task on this stack has not exited.
    pub fn start_with(
        &'static self,
        flags: u64,
        f: extern "C" fn(u64) -> !,
        arg: u64,
        ptid: Option<&'static AtomicU32>,
    ) -> i64 {
        assert!(flags & !(THREAD_FLAGS | 0xff) == 0 && flags & CLONE_VM != 0);
        // No task stores the tid here (no CLONE_CHILD_SETTID), so any
        // value but 0 will do
        assert!(cas(&self.tid, 0, 1) == 0, "the stack is in use");
        let (flags, ptid) = match ptid {
            Some(p) => (flags | CLONE_PARENT_SETTID, p.as_ptr()),
            None => (flags, core::ptr::null_mut()),
        };
        let top = self.stack.get().wrapping_add(1) as u64;
        let flags = flags | CLONE_CHILD_CLEARTID;
        // SAFETY: the stack is static and, by `tid`, no other task's; `f`
        // does not return, and shares memory only as safe code does
        let tid = unsafe { clone_on(flags, top, ptid, self.tid.as_ptr(), f, arg) };
        if tid < 0 {
            self.tid.store(0, Ordering::Release);
        }
        tid
    }

    /// The word the kernel clears and wakes at exit
    pub fn word(&self) -> &AtomicU32 {
        &self.tid
    }

    /// Whether the task has not exited
    pub fn running(&self) -> bool {
        self.tid.load(Ordering::Acquire) != 0
    }

    /// Wait (up to 60 s) for the exit. Bounded by time, not by a count of
    /// yields, which a waiter alone on its CPU runs through at once.
    pub fn join(&self) -> bool {
        let t0 = now_ms();
        loop {
            let v = self.tid.load(Ordering::Acquire);
            if v == 0 {
                return true;
            }
            if now_ms() - t0 > 60_000 {
                return false;
            }
            let ts = Timespec {
                tv_sec: 0,
                tv_nsec: 100_000_000,
            };
            sys_futex(&self.tid, FUTEX_WAIT, v, Some(&ts), None, 0);
        }
    }
}

/// What [`Thread::start`] shares, and all a task may
pub const THREAD_FLAGS: u64 = CLONE_VM
    | CLONE_FS
    | CLONE_FILES
    | CLONE_SIGHAND
    | CLONE_THREAD
    | CLONE_SYSVSEM
    | CLONE_CHILD_CLEARTID;
