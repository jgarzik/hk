//! System calls taken up again after a signal without a handler (Linux
//! struct restart_block and restart_syscall(2)): the user's arguments
//! would start their timeout over, so the wait records its deadline and
//! returns -ERESTART_RESTARTBLOCK, and `do_signal` has restart_syscall
//! run in its place

use crate::time::Deadline;
use crate::uaccess::UserPtr;
use crate::util::error::{KernelError, KernelResult};

/// What restart_syscall(2) goes on with; the task's own, under its
/// siglock
#[derive(Clone, Copy, Default)]
pub enum RestartBlock {
    /// Nothing: EINTR (Linux do_no_restart_syscall)
    #[default]
    None,
    /// poll(2) (Linux do_restart_poll)
    Poll {
        fds: u64,
        nfds: u32,
        deadline: Deadline,
    },
    /// A relative nanosleep until `deadline` on CLOCK_MONOTONIC (Linux
    /// hrtimer_nanosleep_restart)
    Nanosleep { deadline: u64, rem: u64 },
    /// A futex wait with a timeout (Linux futex_wait_restart)
    Futex {
        uaddr: u64,
        val: u32,
        deadline: u64,
        realtime: bool,
        bitset: u32,
        private: bool,
    },
}

fn set(b: RestartBlock) {
    super::with_task_signal_state(&crate::task::current::current(), |s| s.restart_block = b);
}

/// Record `b` for restart_syscall; the error its system call returns
/// (Linux set_restart_fn)
pub fn set_restart(b: RestartBlock) -> KernelError {
    set(b);
    KernelError::RestartBlock
}

/// rt_sigreturn: a wait the handler's frame interrupted is over
pub fn clear() {
    set(RestartBlock::None);
}

/// restart_syscall(2)
pub fn sys_restart_syscall() -> KernelResult<usize> {
    let me = crate::task::current::current();
    let b = super::with_task_signal_state(&me, |s| s.restart_block).unwrap_or_default();
    match b {
        RestartBlock::None => Err(KernelError::Interrupted),
        RestartBlock::Poll {
            fds,
            nfds,
            deadline,
        } => crate::io::poll_sys::poll_until(UserPtr::new(fds), nfds, deadline),
        RestartBlock::Nanosleep { deadline, rem } => {
            crate::time::time_syscall::do_nanosleep(deadline, UserPtr::new(rem)).map(|()| 0)
        }
        RestartBlock::Futex {
            uaddr,
            val,
            deadline,
            realtime,
            bitset,
            private,
        } => crate::task::futex::futex_wait(uaddr, val, Some(deadline), realtime, bitset, private)
            .map(|()| 0),
    }
}
