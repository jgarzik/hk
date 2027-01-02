//! Task UAPI constants and flag modules (`clone_flags`, `wait_options`,
//! `dumpable`, `pf`, `tif`).

/// Clone flags for clone() syscall (subset of Linux flags)
///
/// These flags control what resources are shared between parent and child.
pub mod clone_flags {
    /// Return a pidfd for the child process
    pub const CLONE_PIDFD: u64 = 0x00001000;
    /// Unused, refused with CLONE_PIDFD (kept for a later use of it)
    pub const CLONE_DETACHED: u64 = 0x00400000;
    /// Share virtual memory (address space) - creates a thread
    pub const CLONE_VM: u64 = 0x00000100;
    /// Share filesystem info (root, cwd, umask)
    pub const CLONE_FS: u64 = 0x00000200;
    /// Share file descriptor table
    pub const CLONE_FILES: u64 = 0x00000400;
    /// Share signal handlers
    pub const CLONE_SIGHAND: u64 = 0x00000800;
    /// Parent blocks until child exec()s or _exit()s (vfork semantics)
    pub const CLONE_VFORK: u64 = 0x00004000;
    /// Child has same parent as caller (creates sibling, not child)
    pub const CLONE_PARENT: u64 = 0x00008000;
    /// Share thread group (same PID)
    pub const CLONE_THREAD: u64 = 0x00010000;
    /// Share System V semaphore undo list
    pub const CLONE_SYSVSEM: u64 = 0x00040000;
    /// Set thread-local storage pointer for child
    pub const CLONE_SETTLS: u64 = 0x00080000;
    /// Set parent TID at parent_tidptr location
    pub const CLONE_PARENT_SETTID: u64 = 0x00100000;
    /// Set child TID at child_tidptr location (in child's address space)
    pub const CLONE_CHILD_SETTID: u64 = 0x01000000;
    /// Clear child TID at child_tidptr on exit
    pub const CLONE_CHILD_CLEARTID: u64 = 0x00200000;
    /// Share I/O context (ioprio)
    pub const CLONE_IO: u64 = 0x80000000;

    /// Continue tracing child (if parent is being traced)
    pub const CLONE_PTRACE: u64 = 0x00002000;
    /// Prevent forced CLONE_PTRACE by parent's tracer
    pub const CLONE_UNTRACED: u64 = 0x00800000;

    /// Clear signal handlers (reset to SIG_DFL) - Linux 5.5+
    /// Note: SIG_IGN handlers are preserved (intentional Linux behavior)
    pub const CLONE_CLEAR_SIGHAND: u64 = 0x100000000;

    /// Place child in specific cgroup (clone3 only, requires cgroup fd)
    pub const CLONE_INTO_CGROUP: u64 = 0x200000000;

    // Namespace clone flags (re-exported from ns module for convenience)
    pub use crate::ns::{CLONE_NEWNS, CLONE_NEWPID, CLONE_NEWUSER};
}

/// Wait options for waitpid/wait4/waitid
pub mod wait_options {
    /// Return immediately if no child has exited
    pub const WNOHANG: i32 = 1;
    /// Also return if a child has stopped
    pub const WUNTRACED: i32 = 2;
    /// Also return if a child has stopped (POSIX alias for `WUNTRACED`, used by `waitid`)
    pub const WSTOPPED: i32 = 2;
    /// Also return if a stopped child has continued
    pub const WCONTINUED: i32 = 8;

    // waitid-specific options
    /// Wait for children that have terminated
    pub const WEXITED: i32 = 4;
    /// Leave child in waitable state (can be waited for again)
    pub const WNOWAIT: i32 = 0x01000000;
    /// Do not wait on children of other threads in this thread group
    pub const __WNOTHREAD: i32 = 0x20000000;
    /// Wait only for "clone" children (exit_signal != SIGCHLD)
    pub const __WCLONE: i32 = 0x80000000u32 as i32;
    /// Wait for all children regardless of exit_signal
    pub const __WALL: i32 = 0x40000000;

    // idtype_t values for waitid
    /// Wait for any child
    pub const P_ALL: i32 = 0;
    /// Wait for child with specific PID
    pub const P_PID: i32 = 1;
    /// Wait for child in specific process group
    pub const P_PGID: i32 = 2;
    /// Wait for child identified by pidfd
    pub const P_PIDFD: i32 = 3;
}

/// Dumpable flag values for PR_SET_DUMPABLE
pub mod dumpable {
    /// Not dumpable
    pub const SUID_DUMP_DISABLE: u8 = 0;
    /// Dumpable by user (default)
    pub const SUID_DUMP_USER: u8 = 1;
}

/// Task flags (Linux PF_*, `Task.flags`): set by the task itself (or
/// its creator before it runs), read lock-free by anyone
pub mod pf {
    /// Exiting (Linux PF_EXITING): what the task still releases (its
    /// files) does not wait on its behalf, e.g. no SO_LINGER wait in
    /// TCP close
    pub const EXITING: u32 = 0x0000_0004;
    /// PI and robust futex exit cleanup finished (Linux PF_EXITPIDONE):
    /// contending PI waiters must treat the owner as dead (`ESRCH`) rather
    /// than yielding while waiting for exit cleanup.
    pub const EXITPIDONE: u32 = 0x0000_0008;
    /// A real-uid change left the task over RLIMIT_NPROC: its next
    /// execve rechecks (Linux PF_NPROC_EXCEEDED)
    pub const NPROC_EXCEEDED: u32 = 0x0000_1000;
    /// In direct reclaim: its allocations neither reclaim again nor
    /// stop at the watermarks (Linux PF_MEMALLOC)
    pub const MEMALLOC: u32 = 0x0000_0800;
    /// The kswapd kernel reclaim daemon (Linux PF_KSWAPD)
    pub const KSWAPD: u32 = 0x0002_0000;
    /// Its allocations do no I/O to reclaim, so no direct reclaim (Linux
    /// PF_MEMALLOC_NOIO, memalloc_noio_save)
    pub const MEMALLOC_NOIO: u32 = 0x0008_0000;
    /// Throttled only against the device it writes to (Linux
    /// PF_LOCAL_THROTTLE); stored only: hk does not throttle dirtying
    pub const LOCAL_THROTTLE: u32 = 0x0010_0000;
    /// What PR_SET_IO_FLUSHER sets (Linux PR_IO_FLUSHER), inherited by
    /// fork and kept across execve
    pub const IO_FLUSHER: u32 = MEMALLOC_NOIO | LOCAL_THROTTLE;
    /// Forked and not yet exec'd (Linux PF_FORKNOEXEC): its parent may
    /// still move it to another process group (setpgid)
    pub const FORKNOEXEC: u32 = 0x0000_0040;
    /// Kernel thread (Linux PF_KTHREAD)
    pub const KTHREAD: u32 = 0x0020_0000;
    /// An io thread (`create_io_thread`, Linux PF_IO_WORKER): a thread of
    /// a user process that never returns to user mode; no ptrace attach
    pub const IO_WORKER: u32 = 0x0000_0010;
    /// Used a capability (Linux PF_SUPERPRIV, set by ns_capable_common;
    /// not inherited by fork): the process accounting ASU flag
    pub const SUPERPRIV: u32 = 0x0000_0100;
    /// Its CPU affinity is not the user's to change (Linux
    /// PF_NO_SETAFFINITY): every hk kernel thread is bound to its CPU
    pub const NO_SETAFFINITY: u32 = 0x0400_0000;
    /// A cgroup v2 `memory.max` charge failed on this task:
    /// `pagefault_out_of_memory()` settles the cgroup's OOM
    pub const MEMCG_OOM: u32 = 0x0040_0000;
    /// Currently inside `mm::vma::fault::handle_mm_fault`: memcg charge breaches
    /// defer OOM kill/wait to `pagefault_out_of_memory()` after `mmap_lock`
    /// is released (Linux `mem_cgroup_oom_synchronize`).
    pub const IN_PAGEFAULT: u32 = 0x0080_0000;
    /// Inside `util::kalloc::may_fail`: the heap allocations made now
    /// have an error path, so they are not `Gfp::NOFAIL` (Linux says it
    /// in the GFP of each call; hk's heap takes none)
    pub const KMALLOC_MAYFAIL: u32 = 0x0100_0000;
}

/// Thread flags (Linux TIF_*, `Task.thread_flags`): work to do on the way
/// back to user mode, set by anyone, consumed by the task
pub mod tif {
    /// A signal is deliverable under the blocked mask (Linux
    /// TIF_SIGPENDING)
    pub const SIGPENDING: u32 = 1 << 0;
    /// Give up the CPU on the way back to user mode: the slice is used up
    /// or a reschedule IPI arrived (Linux TIF_NEED_RESCHED)
    pub const NEED_RESCHED: u32 = 1 << 1;
    /// Work queued for the return to user mode (Linux TIF_NOTIFY_RESUME)
    pub const NOTIFY_RESUME: u32 = 1 << 2;
    /// A syscall left a temporary mask in place: `saved_sigmask` goes
    /// back on the way out, or into a handler's frame (Linux
    /// TIF_RESTORE_SIGMASK; set and cleared by the task itself)
    pub const RESTORE_SIGMASK: u32 = 1 << 3;
    /// PTRACE_SYSCALL: stop for the tracer at syscall entry and exit
    /// (Linux SYSCALL_WORK_SYSCALL_TRACE; set and cleared by the tracer
    /// while the task is stopped)
    pub const SYSCALL_TRACE: u32 = 1 << 4;
    /// Callbacks are queued (`task_work`): run them on the way back
    /// to user mode; an interruptible sleep ends for it (Linux
    /// TIF_NOTIFY_SIGNAL)
    pub const NOTIFY_SIGNAL: u32 = 1 << 5;
    /// PTRACE_SINGLESTEP on aarch64: MDSCR_EL1.SS on each return to user
    /// mode (Linux TIF_SINGLESTEP; set and cleared by the tracer while
    /// the task is stopped)
    #[cfg_attr(target_arch = "x86_64", expect(dead_code, reason = "aarch64 only"))]
    pub const SINGLESTEP: u32 = 1 << 6;
    /// arm64: this CPU's FP/SIMD registers do not hold the task's user
    /// state; it is loaded on the way back to user mode (Linux
    /// TIF_FOREIGN_FPSTATE; `arch::aarch64::fpsimd`)
    pub const FOREIGN_FPSTATE: u32 = 1 << 7;
}
