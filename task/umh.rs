//! Kernel usermode helper execution (Linux `kernel/umh.c`).
//!
//! Spawns a clean user-mode process in the initial namespaces (`INIT_NSPROXY`,
//! `INIT_USER_NS`, `Cred::root()`, init mount namespace root `/`) that calls
//! `do_execve` directly, auto-reaps on exit (no zombie, no `SIGCHLD`), and
//! wakes the caller with its wait status (or negative errno if exec failed).

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicI32, AtomicU8, Ordering};

use crate::sync::spin::Mutex as SpinMutex;
use crate::sync::waitqueue::WaitQueue;
use crate::system_state::{SystemState, system_state};
use crate::task::argstr::ArgStrings;
use crate::task::percpu::{WakeMode, can_sleep, create_umh_task, current, try_to_wake_up};
use crate::util::error::{KernelError, KernelResult};
use crate::util::kalloc::try_arc;
use crate::util::kmem::try_to_vec;

const UMH_PENDING: u8 = 0;
const UMH_WRITING: u8 = 1;
const UMH_READY: u8 = 2;

/// Completion block shared between a usermode helper task and its caller.
pub struct UmhDone {
    state: AtomicU8,
    /// Linux wait status word (>= 0) on normal/signal exit, or negative errno if
    /// `do_execve` failed before entering userspace.
    status: AtomicI32,
    wq: WaitQueue,
}

impl UmhDone {
    fn new() -> Self {
        Self {
            state: AtomicU8::new(UMH_PENDING),
            status: AtomicI32::new(0),
            wq: WaitQueue::new(),
        }
    }

    /// Record completion status (first writer wins) and wake any waiter.
    pub(crate) fn complete(&self, status: i32) {
        if self
            .state
            .compare_exchange(
                UMH_PENDING,
                UMH_WRITING,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
        {
            self.status.store(status, Ordering::Relaxed);
            self.state.store(UMH_READY, Ordering::Release);
            self.wq.wake_all();
        }
    }

    fn wait(&self) -> i32 {
        self.wq
            .wait_event(|| self.state.load(Ordering::Acquire) == UMH_READY);
        self.status.load(Ordering::Relaxed)
    }
}

struct UmhArgs {
    path: Vec<u8>,
    argv: ArgStrings,
    envp: ArgStrings,
}

struct UmhWork {
    args: SpinMutex<Option<UmhArgs>>,
    done: Arc<UmhDone>,
}

/// Spawn `path` with `argv` and `envp` as a root usermode helper in the initial
/// namespaces and wait until it exits (`UMH_WAIT_PROC`).
///
/// Returns `Ok(wait_status)` (>= 0) if the helper executed, or `Err(e)` if
/// spawning or `execve` failed.
pub fn call_usermodehelper(path: &[u8], argv: &[&[u8]], envp: &[&[u8]]) -> KernelResult<i32> {
    if !can_sleep() || system_state() != SystemState::Running {
        return Err(KernelError::Busy);
    }
    let path_vec = try_to_vec(path)?;
    let mut arg_s = ArgStrings::new();
    for a in argv {
        arg_s.push(a)?;
    }
    let mut env_s = ArgStrings::new();
    for e in envp {
        env_s.push(e)?;
    }

    let done = try_arc(UmhDone::new())?;
    let work = try_arc(UmhWork {
        args: SpinMutex::new(Some(UmhArgs {
            path: path_vec,
            argv: arg_s,
            envp: env_s,
        })),
        done: done.clone(),
    })?;
    let task = create_umh_task(
        umh_entry,
        work as Arc<dyn core::any::Any + Send + Sync>,
        done.clone(),
    )?;
    try_to_wake_up(&task, WakeMode::Any);

    let st = done.wait();
    if st < 0 {
        Err(KernelError::from_errno(-st).unwrap_or(KernelError::Io))
    } else {
        Ok(st)
    }
}

/// Kernel entry point for a newly spawned usermode helper task.
fn umh_entry(arg: Arc<dyn core::any::Any + Send + Sync>) {
    let Ok(work) = arg.downcast::<UmhWork>() else {
        return;
    };
    crate::fs::open::attach_dev_null();

    let Some(UmhArgs { path, argv, envp }) = work.args.lock().take() else {
        work.done
            .complete(KernelError::InvalidArgument.to_errno_neg());
        return;
    };
    let done = work.done.clone();
    drop(work);

    let mut frame_alloc = crate::mm::frame_alloc::FrameAllocRef(&crate::FRAME_ALLOCATOR);
    match crate::task::exec::do_execve(path, argv, envp, u64::MAX, &mut frame_alloc) {
        Ok(never) => match never {},
        Err(e) => {
            done.complete(e.to_errno_neg());
        }
    }
}

/// Signal the current task's usermode helper completion if present (called from
/// `task::exit::exit_current`).
pub(crate) fn signal_umh_done(status: i32) {
    if let Some(done) = current().umh_done.get() {
        done.complete(status);
    }
}
