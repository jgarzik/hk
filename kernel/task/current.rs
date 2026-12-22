//! Current task accessors (Linux `current`, `current_pt_regs`, etc.)

use ::core::sync::atomic::{AtomicBool, Ordering};
use alloc::sync::Arc;

use crate::arch::CurrentArch;
use crate::arch::PerCpuOps;
use crate::task::tasklist::{GlobalTaskTable, TASKLIST};
use crate::task::{Cred, Pid, Task, Tid};

/// The boot CPU has per-CPU data (`init_bsp`); from then on every CPU
/// running kernel code has its own
pub static PERCPU_UP: AtomicBool = AtomicBool::new(false);

/// The current task of a CPU without per-CPU data: early boot (one CPU,
/// no user code yet) is the boot task, root like Linux init_task;
/// after `init_bsp` it is a bug or a corrupted per-CPU pointer, so fail
/// closed instead of guessing credentials
pub fn no_percpu_task() -> usize {
    if PERCPU_UP.load(Ordering::Acquire) {
        panic!("current task: no per-CPU data");
    }
    0
}

/// The boot task (Linux init_task): current on each CPU until it first
/// switches (per-CPU `curr` 0). Root, tid 0, never in TASKLIST.
pub static INIT_TASK: Task = Task::boot(0);

/// The running task (Linux `current`): a `!Send` handle valid while
/// the task runs (the run queue holds its reference)
pub struct Cur {
    task: &'static Task,
    _not_send: core::marker::PhantomData<*const ()>,
}

impl core::ops::Deref for Cur {
    type Target = Task;
    fn deref(&self) -> &Task {
        self.task
    }
}

impl Cur {
    /// Its credentials, copied (Linux current_cred: an override in
    /// force, `task::override_creds`, else its own)
    pub fn cred(&self) -> Cred {
        // SAFETY: the task itself
        unsafe { self.task.subj_cred() }
    }

    /// A reference to its credentials (as `cred`)
    pub fn cred_arc(&self) -> Arc<Cred> {
        // SAFETY: the task itself
        unsafe { self.task.subj_cred_arc() }
    }

    /// Its address space (an mm_count reference)
    pub fn mm(&self) -> Option<Arc<crate::mm::Mm>> {
        // SAFETY: the task itself
        unsafe { self.task.mm() }.as_ref().map(|m| m.arc().clone())
    }

    /// Its address space (a user reference)
    pub fn mm_ref(&self) -> Option<crate::mm::MmRef> {
        // SAFETY: the task itself
        unsafe { self.task.mm() }.clone()
    }

    /// Its descriptor table
    pub fn files(&self) -> Option<Arc<crate::task::fdtable::Files>> {
        // SAFETY: the task itself
        unsafe { self.task.files() }.clone()
    }

    /// Its filesystem context (Linux current->fs)
    pub fn fs(&self) -> Option<Arc<crate::fs::FsStruct>> {
        // SAFETY: the task itself
        unsafe { self.task.fs() }.clone()
    }

    /// Its namespaces (Linux current->nsproxy)
    pub fn nsproxy(&self) -> Option<Arc<crate::ns::NsProxy>> {
        // SAFETY: the task itself
        unsafe { self.task.nsproxy() }.clone()
    }

    /// Its name (Linux current->comm)
    pub fn comm(&self) -> [u8; 16] {
        // SAFETY: the task itself
        unsafe { self.task.comm() }
    }

    /// Its SysV semaphore undo list (Linux current->sysvsem.undo_list)
    pub fn sysvsem(&self) -> Option<Arc<crate::ipc::sem::SemUndoList>> {
        // SAFETY: the task itself
        unsafe { self.task.sysvsem() }.clone()
    }

    /// Read this task's private fields (`clear_child_tid`, `set_child_tid`,
    /// `tsc_mode`) without any lock.
    pub fn with_private<R>(&self, f: impl FnOnce(&crate::task::TaskPrivate) -> R) -> R {
        // SAFETY: `self` is `Cur` (`!Send`), proving `self.task` is the
        // running task on this CPU; no interrupt handler touches `private`.
        unsafe { self.task.private.with(f) }
    }

    /// Mutate this task's private fields (`clear_child_tid`, `set_child_tid`,
    /// `tsc_mode`) without any lock.
    pub fn with_private_mut<R>(&self, f: impl FnOnce(&mut crate::task::TaskPrivate) -> R) -> R {
        // SAFETY: `self` is `Cur` (`!Send`), proving `self.task` is the
        // running task on this CPU; no interrupt handler touches `private`.
        unsafe { self.task.private.with_mut(f) }
    }

    /// `t` is the running task (Linux `p == current`)
    pub fn is(&self, t: &Task) -> bool {
        core::ptr::eq(self.task, t)
    }

    /// The task is a kernel thread or the boot task (no user context)
    pub fn is_kthread(&self) -> bool {
        self.task.has_flag(crate::task::pf::KTHREAD)
    }
}

/// The running task of this CPU (Linux `current`)
#[inline]
pub fn current() -> Cur {
    let p = CurrentArch::current_task_ptr() as *const Task;
    let task = if p.is_null() {
        &INIT_TASK
    } else {
        // SAFETY: a nonzero `curr` is the task this CPU switched to,
        // kept alive by its run queue until it has switched away for good
        unsafe { &*p }
    };
    Cur {
        task,
        _not_send: core::marker::PhantomData,
    }
}

/// The user registers of task `t` while it is in the kernel (Linux
/// task_pt_regs): the entry frame at the top of its kernel stack
pub fn task_pt_regs(t: &Task) -> *mut <CurrentArch as crate::arch::Arch>::TrapFrame {
    let size = core::mem::size_of::<<CurrentArch as crate::arch::Arch>::TrapFrame>() as u64;
    (t.kstack_top - size) as *mut _
}

/// The current task's user registers (Linux current_pt_regs); only for a
/// task that entered from user mode (not kernel threads). `'static`: the
/// kernel stack outlives every use by the task itself, and `&UserFrame`
/// is `!Send`, so it never leaves the task.
pub fn current_pt_regs() -> &'static crate::arch::UserFrame {
    // SAFETY: the running task's own frame, on its own kernel stack;
    // only the task and a tracer (while it is stopped) access it
    unsafe { crate::arch::UserFrame::from_ptr(task_pt_regs(&current())) }
}

/// Get the current task's process ID
pub fn current_pid() -> Pid {
    current().pid
}

/// The current task's pid namespace (Linux task_active_pid_ns(current)):
/// a creation-time field, read lock-free; it outlives the task's every
/// syscall like `current()` itself
pub fn current_pid_ns() -> &'static crate::ns::PidNamespace {
    current().task.pid_ns()
}

/// Get the current task's thread ID
pub fn current_tid() -> Tid {
    current().tid()
}

/// The current task's parent process as its pid namespace numbers it,
/// 0 for none or one outside it (Linux
/// task_tgid_vnr(rcu_dereference(current->real_parent))): the parent
/// link and the parent's group pid read under RCU, no lock, no
/// reference
pub fn current_ppid_vnr() -> u32 {
    let me = current();
    let g = crate::sync::rcu::read_lock();
    me.task
        .parent(&g)
        .map_or(0, |p| p.tgid_nr_ns(me.task.pid_ns(), &g))
}

/// The current task's process group (root number), 0 for none (Linux
/// pid_nr(task_pgrp(current))), read under RCU
pub fn current_pgid() -> Pid {
    current().task.pgid(&crate::sync::rcu::read_lock())
}

/// The current task's process group as its pid namespace numbers it, 0
/// for none or one outside it (Linux pid_vnr(task_pgrp(current))),
/// read under RCU
pub fn current_pgid_vnr() -> u32 {
    let me = current();
    let g = crate::sync::rcu::read_lock();
    me.task
        .pgrp_rcu(&g)
        .map_or(0, |p| p.nr_ns(me.task.pid_ns()))
}

/// The current task's session (root number), 0 for none (Linux
/// pid_nr(task_session(current))), read under RCU
pub fn current_sid() -> Pid {
    current().task.sid(&crate::sync::rcu::read_lock())
}

/// The current task's session as its pid namespace numbers it, 0 for
/// none or one outside it (Linux pid_vnr(task_session(current))), read
/// under RCU
pub fn current_sid_vnr() -> u32 {
    let me = current();
    let g = crate::sync::rcu::read_lock();
    me.task
        .session_rcu(&g)
        .map_or(0, |p| p.nr_ns(me.task.pid_ns()))
}

/// Get all unique PIDs in the system
///
/// Returns a sorted, deduplicated list of all process IDs.
/// Used by kill(-1, sig) to signal all processes.
pub fn get_all_pids() -> alloc::vec::Vec<Pid> {
    let mut pids = GlobalTaskTable::collect_tasks(|_, t| Some(t.task.pid));
    pids.sort_unstable();
    pids.dedup();
    pids
}

/// Get the current task's FsStruct (filesystem context)
///
/// Returns None if there is no current task or no filesystem context.
pub fn current_fs() -> Option<alloc::sync::Arc<crate::fs::FsStruct>> {
    let me = current();
    if me.tid() == 0 {
        return None;
    }
    me.fs().or_else(|| crate::fs::fsstruct::kthread_fs(&me))
}

/// Get the current task's current working directory
///
/// Returns None if there is no current task or no filesystem context.
pub fn current_cwd() -> Option<crate::fs::Path> {
    current_fs().map(|fs| fs.get_pwd())
}

/// The current task's credentials, copied (Linux current_cred; the
/// boot task's are root)
pub fn current_cred() -> crate::task::Cred {
    current().cred()
}

/// Get the total number of tasks in the system
///
/// This counts all tasks including zombies, used by sysinfo syscall.
/// Acquires TASKLIST lock briefly.
pub fn task_count() -> usize {
    let table = TASKLIST.read();
    table.len()
}

// =============================================================================
// Personality accessors
// =============================================================================

/// Get the current task's personality value
///
/// Default is 0 (PER_LINUX).
pub fn get_current_personality() -> u32 {
    current().personality()
}

/// Set the current task's personality value
pub fn set_current_personality(personality: u32) {
    current().set_personality(personality);
}
