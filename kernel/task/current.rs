//! Current task accessors (Linux `current`, `current_pt_regs`, etc.)

use ::core::sync::atomic::{AtomicBool, Ordering};
use alloc::sync::Arc;

use crate::arch::CurrentArch;
use crate::arch::PerCpuOps;
use crate::task::tasklist::{GlobalTaskTable, TASKLIST};
use crate::task::{Cred, Gid, Pid, Task, Tid, UcountsRef, Uid};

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

/// Zero-clone borrowed view of the current task's subjective credentials (`!Send`).
///
/// While alive, increments the owning [`Task`]'s `cred_borrows` counter so
/// `Task::set_cred` (`commit_creds`), `override_creds`, and dropping a
/// `CredGuard` cannot replace or free the underlying `Cred` (they assert
/// `cred_borrows == 0` before swapping). Safe to nest and safe to hold
/// across blocking calls.
pub struct CredRef<'a> {
    task: &'a Task,
    cred: &'a Cred,
    _not_send: core::marker::PhantomData<*const ()>,
}

impl core::ops::Deref for CredRef<'_> {
    type Target = Cred;

    #[inline]
    fn deref(&self) -> &Cred {
        self.cred
    }
}

impl Drop for CredRef<'_> {
    #[inline]
    fn drop(&mut self) {
        self.task.cred_borrows.fetch_sub(1, Ordering::Release);
    }
}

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
    /// Borrow this task's subjective credentials without cloning (Linux
    /// `current_cred`: an override in force via `task::override_creds`,
    /// else its own credentials).
    #[inline]
    pub fn cred(&self) -> CredRef<'_> {
        let prev = self.task.cred_borrows.fetch_add(1, Ordering::Acquire);
        if prev == u32::MAX {
            self.task.cred_borrows.fetch_sub(1, Ordering::Relaxed);
            panic!("Task::cred_borrows overflow");
        }
        // SAFETY: `self` is `Cur` (`!Send`), proving `self.task` is the
        // running task on this CPU; `cred_borrows > 0` prevents `set_cred`,
        // `override_creds`, and `CredGuard::drop` from swapping or freeing
        // either `cred` or `cred_override` while `CredRef` is live.
        let cred = unsafe { self.task.subj_cred_ref() };
        CredRef {
            task: self.task,
            cred,
            _not_send: core::marker::PhantomData,
        }
    }

    /// A counted reference to its subjective credentials (only for sites
    /// that truly need an owned `Arc<Cred>`, such as `File`, `Sock`, `fork`)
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

#[cfg(test)]
std::thread_local! {
    static TEST_CURRENT_TASK: core::cell::Cell<*const Task> =
        const { core::cell::Cell::new(core::ptr::null()) };
}

/// Restores this host test thread's `current()` override on drop.
#[cfg(test)]
pub(crate) struct TestCurrentGuard {
    prev: *const Task,
    _task: Arc<Task>,
}

#[cfg(test)]
impl Drop for TestCurrentGuard {
    fn drop(&mut self) {
        TEST_CURRENT_TASK.with(|c| c.set(self.prev));
    }
}

/// Override `current()` on the calling host test thread only, keeping parallel
/// tests completely isolated from each other and from `INIT_TASK`.
#[cfg(test)]
pub(crate) fn set_test_current(task: Arc<Task>) -> TestCurrentGuard {
    let ptr = Arc::as_ptr(&task);
    let prev = TEST_CURRENT_TASK.with(|c| c.replace(ptr));
    TestCurrentGuard { prev, _task: task }
}

/// The running task of this CPU (Linux `current`)
#[inline]
pub fn current() -> Cur {
    #[cfg(test)]
    {
        let tp = TEST_CURRENT_TASK.with(core::cell::Cell::get);
        if !tp.is_null() {
            // SAFETY: `TestCurrentGuard` keeps the `Arc<Task>` alive for as
            // long as `TEST_CURRENT_TASK` points to it on this thread, and
            // `Cur` is `!Send`.
            let task = unsafe { &*tp };
            return Cur {
                task,
                _not_send: core::marker::PhantomData,
            };
        }
    }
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

/// Borrow the current task's subjective credentials for the duration of `f`
/// with zero `Cred` or `Arc` cloning.
#[inline]
pub fn with_current_cred<R>(f: impl FnOnce(&Cred) -> R) -> R {
    let me = current();
    let cred = me.cred();
    f(&cred)
}

/// Obtain a counted `Arc<Cred>` for the current task's subjective credentials.
///
/// Prefer [`with_current_cred`] or [`Cur::cred`] unless storing an owned
/// credential reference (e.g. `File::f_cred`, `Sock::cred`, `fork`, `exec`).
#[inline]
pub fn current_cred_arc() -> Arc<Cred> {
    current().cred_arc()
}

/// Current task's real UID (zero-clone).
#[inline]
pub fn current_uid() -> Uid {
    with_current_cred(|c| c.uid)
}

/// Current task's effective UID (zero-clone).
#[inline]
pub fn current_euid() -> Uid {
    with_current_cred(|c| c.euid)
}

/// Current task's real GID (zero-clone).
#[inline]
pub fn current_gid() -> Gid {
    with_current_cred(|c| c.gid)
}

/// Current task's effective GID (zero-clone).
#[inline]
pub fn current_egid() -> Gid {
    with_current_cred(|c| c.egid)
}

/// Current task's filesystem UID (zero-clone).
#[inline]
pub fn current_fsuid() -> Uid {
    with_current_cred(|c| c.fsuid)
}

/// Current task's filesystem GID (zero-clone).
#[inline]
pub fn current_fsgid() -> Gid {
    with_current_cred(|c| c.fsgid)
}

/// Counted reference to the current task's per-user rlimit counters
/// (clones only `UcountsRef`, never `Cred`).
#[inline]
pub fn current_ucounts() -> UcountsRef {
    with_current_cred(|c| c.ucounts.clone())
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
