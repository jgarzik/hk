//! Process creation (Linux `kernel/fork.c`): unified `copy_process` for all
//! task creation paths (idle tasks, kernel threads, usermode helpers, boot
//! init PID 1, and `fork`/`clone`/`clone3`/`create_io_thread`), backed by the
//! RAII [`UnpublishedTask`] unwind guard.

use super::current::{Cur, current, current_pt_regs};
use super::sched::{
    self, TaskContext, attach_asleep, install_boot_init_task, policy_class, set_idle,
    set_kthread_class, wake_up_new_task,
};
use super::tasklist::{TASKLIST, TaskRef, task_ref};
use crate::arch::{ArchPageTable, ContextOps, CpuOps, CurrentArch, SchedArch};
use crate::printkln;
use crate::task::{
    Cred, KthreadClass, NprocCharge, Pid, Task, TaskAlloc, TaskInit, TaskInner, TaskKind, Tid,
};
use crate::util::cpumask::CpuSet;
use crate::util::error::{KernelError, KernelResult};
use crate::util::kalloc::try_arc;
use ::core::sync::atomic::Ordering;
use alloc::sync::Arc;

/// Clear the child TID and wake futex waiters
///
/// Called when a task exits if CLONE_CHILD_CLEARTID was set during clone.
/// This:
/// 1. Gets and clears the clear_child_tid address from the Task struct
/// 2. Writes 0 to that address
/// 3. Calls futex_wake on that address to wake pthread_join waiters
pub(super) fn do_clear_child_tid(me: &Cur) {
    // Get and clear the address from the task's private cell (no TASKLIST)
    let addr = me.with_private_mut(|p| {
        let addr = p.clear_child_tid;
        p.clear_child_tid = 0;
        (addr != 0).then_some(addr)
    });

    if let Some(addr) = addr {
        use crate::uaccess::put_user;

        // Write 0 to the address
        if put_user::<i32>(addr, 0).is_ok() {
            // Wake one waiter, shared (Linux mm_release)
            let _ = crate::task::futex::futex_wake(
                addr,
                1,
                crate::task::futex::futex_op::FUTEX_BITSET_MATCH_ANY,
                false,
            );
        }
    }
}

/// Signal vfork completion (Linux complete_vfork_done; the child, on
/// exec or exit): wakes the parent sleeping in `do_clone` on the
/// completion on its stack, under the child's alloc_lock, which a
/// killed parent takes to withdraw it ([`wait_for_vfork_done`]).
pub fn signal_vfork_done() {
    let me = current();
    let _g = me.task_lock();
    let p = me.vfork_done.swap(core::ptr::null_mut(), Ordering::AcqRel);
    // SAFETY: set by the vforking parent, which leaves the frame that
    // holds it only once this has completed it, or once it has cleared
    // the pointer under this alloc_lock; `Completion` does not touch
    // itself once the waiter can return
    if let Some(c) = unsafe { p.as_ref() } {
        c.complete();
    }
}

/// The vforking parent waits for `child` to exec or exit (Linux
/// wait_for_vfork_done): true if it did. A SIGKILL ends the wait; the
/// completion is then withdrawn under the child's alloc_lock, so the
/// child, which completes it under that lock, does not touch the
/// caller's frame after this returns.
fn wait_for_vfork_done(child: &Task, vfork: &crate::sync::completion::Completion) -> bool {
    if vfork.wait_killable().is_ok() {
        return true;
    }
    let _g = child.task_lock();
    child
        .vfork_done
        .store(core::ptr::null_mut(), Ordering::Release);
    false
}

/// Configuration for creating the boot-time init user task (`PID 1`).
pub struct InitUserConfig {
    /// Process group ID
    pub pgid: Pid,
    /// Session ID
    pub sid: Pid,
    /// Pre-allocated kernel stack top address (boot-owned, never freed)
    pub kstack_top: u64,
    /// Page table for the process
    pub page_table: ArchPageTable,
}

/// Clone configuration for do_clone
pub struct CloneConfig {
    /// Clone flags (CLONE_VM, CLONE_THREAD, etc.)
    pub flags: u64,
    /// Child's user stack top (required for CLONE_VM, 0: the parent's)
    pub child_stack: u64,
    /// User address to store parent TID (CLONE_PARENT_SETTID)
    pub parent_tidptr: u64,
    /// User address to store child TID (CLONE_CHILD_SETTID/CLEARTID)
    pub child_tidptr: u64,
    /// TLS pointer for child (CLONE_SETTLS)
    pub tls: u64,
    /// User address to store pidfd (CLONE_PIDFD)
    pub pidfd_ptr: u64,
    /// Exit signal for child (SIGCHLD for fork; a thread's is
    /// ExitSignal::THREAD whatever this says)
    pub exit_signal: crate::signal::ExitSignal,
    /// Cgroup file descriptor (CLONE_INTO_CGROUP, clone3 only)
    pub cgroup_fd: i32,
    /// clone3 set_tid: the child's number in the innermost
    /// `set_tid_size` levels of its pid namespace, its own first
    pub set_tid: [u32; crate::ns::pid::MAX_PID_NS_LEVEL as usize],
    pub set_tid_size: usize,
    /// An io thread (`create_io_thread`): the child runs this in the
    /// kernel instead of returning to user mode
    pub io_thread: Option<crate::task::IoThreadFn>,
}

impl CloneConfig {
    /// No set_tid
    pub const NO_SET_TID: [u32; crate::ns::pid::MAX_PID_NS_LEVEL as usize] =
        [0; crate::ns::pid::MAX_PID_NS_LEVEL as usize];
}

/// Typed specification for [`copy_process`], unifying idle task, kernel
/// thread, usermode helper, boot init, and `fork`/`clone`/`clone3` creation.
pub enum CopySpec<'a> {
    /// Per-CPU idle thread (`swapper`, TID 0, outside `TASKLIST`).
    Idle { cpu: u32, entry: usize },
    /// Kernel thread (`PF_KTHREAD`, bound to `cpu`, created asleep).
    Kthread {
        cpu: u32,
        name: &'a str,
        entry: usize,
        class: KthreadClass,
    },
    /// Kernel usermode helper (`kworker/umh`, initial namespaces, created
    /// asleep, auto-reaped on exit via `umh_done`).
    Umh {
        work: crate::task::IoThreadFn,
        done: Arc<crate::task::umh::UmhDone>,
    },
    /// Boot-time PID 1 user process (becomes the BSP's current task).
    InitUser(InitUserConfig),
    /// User `fork()` / `clone()` / `clone3()` / `create_io_thread()`.
    Fork { config: &'a CloneConfig, trace: u32 },
}

/// Unattached signal objects carried by [`UnpublishedTask`] until publication.
pub(crate) enum PendingSignal {
    /// Fork/clone signal objects (`ForkSignal` + `ForkDelay`).
    Fork {
        signal: crate::signal::ForkSignal,
        delay: crate::signal::ForkDelay,
    },
    /// Fresh signal objects for boot init PID 1 or a kernel usermode helper.
    Fresh {
        sighand: Arc<crate::signal::SigHand>,
        signal: Arc<crate::signal::SignalStruct>,
        pgrp: Option<Arc<crate::task::pid::Pid>>,
        session: Option<Arc<crate::task::pid::Pid>>,
        unkillable: bool,
    },
}

/// Publication strategy for [`UnpublishedTask::publish`].
pub(crate) enum PublishMode<'a> {
    /// Install as `cpu`'s idle task (outside `TASKLIST`, no PID).
    Idle { cpu: u32 },
    /// Insert into `TASKLIST` and attach asleep (no signal/fs/files).
    Kthread,
    /// Insert into `TASKLIST` with fresh signal/fs/files/ns and attach asleep.
    Umh,
    /// Insert into `TASKLIST` as root PID namespace init and make `cpu`'s
    /// current task.
    InitUser { cpu: u32 },
    /// Insert forked/cloned child into `TASKLIST`, attach signals/ptrace,
    /// install resources and cgroup membership, and return ready for
    /// `wake_up_new_task`.
    Fork {
        parent: &'a Cur,
        flags: u64,
        trace: u32,
        child_init: bool,
        child_tidptr: u64,
        io_thread: Option<crate::task::IoThreadFn>,
    },
}

/// RAII unwind guard for a task being constructed in [`copy_process`].
///
/// Tracks every resource acquired before atomic publication (the unlisted
/// [`Task`] with its kernel stack / `Mm` / `Cred` / `TaskKeyrings`, reserved
/// `Pid` numbers, `Ucount::Nproc` charge, cgroup `pids`/CSS charges,
/// `CLONE_PIDFD` descriptor reservation, `ForkFs`, `Files`, `NsProxy`,
/// `IoContext`, `ForkDelay`, and unattached `SigHand`/`SignalStruct`).
///
/// Dropping an `UnpublishedTask` before [`UnpublishedTask::publish`] succeeds
/// automatically unwinds EVERY acquired resource in reverse-acquisition order
/// (Linux `copy_process` `bad_fork_*` unwinding without manual rollback
/// ladders).
pub(crate) struct UnpublishedTask {
    task: Option<TaskRef>,
    pid: Option<crate::task::pid::NewPid>,
    nproc: Option<NprocCharge>,
    cgroup: Option<crate::cgroup::ForkCg>,
    pidfd: Option<(crate::task::fdtable::UnusedFd, crate::fs::FileRef)>,
    fs: Option<crate::fs::fsstruct::ForkFs>,
    files: Option<Arc<crate::task::fdtable::Files>>,
    nsproxy: Option<Arc<crate::ns::NsProxy>>,
    io_context: Option<Arc<crate::block::ioprio::IoContext>>,
    delay: Option<crate::signal::ForkDelay>,
    signal: Option<PendingSignal>,
    published: bool,
}

impl UnpublishedTask {
    /// Wrap a newly allocated, unshared [`TaskRef`].
    pub(crate) fn new(task: TaskRef) -> Self {
        Self {
            task: Some(task),
            pid: None,
            nproc: None,
            cgroup: None,
            pidfd: None,
            fs: None,
            files: None,
            nsproxy: None,
            io_context: None,
            delay: None,
            signal: None,
            published: false,
        }
    }

    /// Borrow the unpublished task.
    pub(crate) fn task(&self) -> &TaskRef {
        self.task.as_ref().expect("UnpublishedTask: missing task")
    }

    /// Exclusive access to the unpublished, unshared task.
    pub(crate) fn task_mut(&mut self) -> &mut Task {
        Arc::get_mut(self.task.as_mut().expect("UnpublishedTask: missing task"))
            .expect("UnpublishedTask: unlisted task is unshared")
    }

    /// Allocate and attach a kernel stack (`VmStack`); freed automatically
    /// when `self` drops unpublished.
    pub(crate) fn alloc_stack(&mut self) -> KernelResult<u64> {
        let stack = crate::mm::alloc::vmstack::alloc().ok_or(KernelError::OutOfMemory)?;
        let top = stack.top();
        let t = self.task_mut();
        t.kstack_top = top;
        t.se.stack.set(stack);
        Ok(top)
    }

    /// Assign an allocated `Pid` to the unpublished task and arm `NewPid`
    /// rollback until publication.
    pub(crate) fn assign_pid(&mut self, pid: Arc<crate::task::pid::Pid>, is_thread: bool) {
        let tid = Tid::from(pid.nr());
        let new_pid = crate::task::pid::NewPid::new(&pid);
        let t = self.task_mut();
        *t.tid.get_mut() = tid;
        if !is_thread {
            t.pid = tid;
        }
        t.pid_ns = Some(pid.ns().clone());
        t.thread_pid = crate::sync::rcu::RcuLockedArc::new(Some(pid));
        self.pid = Some(new_pid);
    }

    /// Record an already-acquired `NprocCharge`.
    pub(crate) fn set_nproc(&mut self, nproc: NprocCharge) {
        self.nproc = Some(nproc);
    }

    /// Acquire and track a `Ucount::Nproc` charge for `ucounts`.
    pub(crate) fn charge_nproc(&mut self, ucounts: crate::task::UcountsRef) {
        self.nproc = Some(NprocCharge::new(ucounts));
    }

    /// Track a fork signal delay node (unlinked on drop if unpublished).
    pub(crate) fn set_delay(&mut self, delay: crate::signal::ForkDelay) {
        self.delay = Some(delay);
    }

    /// Track a pending descriptor table (installed after publication).
    pub(crate) fn set_files(&mut self, files: Arc<crate::task::fdtable::Files>) {
        self.files = Some(files);
    }

    /// Track a pending filesystem context (shared `users` decremented on drop
    /// if unpublished).
    pub(crate) fn set_fs(&mut self, fs: crate::fs::fsstruct::ForkFs) {
        self.fs = Some(fs);
    }

    /// Borrow the pending `FsStruct`, if any.
    pub(crate) fn fs_ref(&self) -> Option<&crate::fs::FsStruct> {
        self.fs.as_ref().map(|f| f.as_fs())
    }

    /// Track pending signal objects (`Fork` or `Fresh`).
    pub(crate) fn set_signal(&mut self, signal: PendingSignal) {
        self.signal = Some(signal);
    }

    /// Mark the pending fork `SignalStruct` as `SIGNAL_UNKILLABLE` (namespace
    /// init).
    pub(crate) fn set_signal_unkillable(&self) {
        match &self.signal {
            Some(PendingSignal::Fork { signal, .. }) => signal.set_unkillable(),
            Some(PendingSignal::Fresh { signal, .. }) => signal.set_unkillable(),
            None => {}
        }
    }

    /// Track a pending namespace proxy (installed after publication).
    pub(crate) fn set_nsproxy(&mut self, ns: Arc<crate::ns::NsProxy>) {
        self.nsproxy = Some(ns);
    }

    /// Borrow the pending namespace proxy, if any.
    pub(crate) fn nsproxy_ref(&self) -> Option<&Arc<crate::ns::NsProxy>> {
        self.nsproxy.as_ref()
    }

    /// Track a pending I/O context (installed after publication).
    pub(crate) fn set_io_context(&mut self, io: Arc<crate::block::ioprio::IoContext>) {
        self.io_context = Some(io);
    }

    /// Track a reserved `CLONE_PIDFD` slot and file (released on drop if
    /// unpublished).
    pub(crate) fn set_pidfd(
        &mut self,
        fd: crate::task::fdtable::UnusedFd,
        file: crate::fs::FileRef,
    ) {
        self.pidfd = Some((fd, file));
    }

    /// Track cgroup admission and controller charges (cancelled on drop if
    /// unpublished).
    pub(crate) fn set_cgroup(&mut self, cg: crate::cgroup::ForkCg) {
        self.cgroup = Some(cg);
    }

    /// Atomically publish the task into `TASKLIST`, the PID hash, signal
    /// group, cgroup, and run queue (according to `mode`), consuming the
    /// unwind guard.
    ///
    /// If any pre-publication check fails (e.g. dead PID namespace or pending
    /// fatal signal on the forking parent), returns `Err` and `Drop` unwinds
    /// every acquired resource cleanly.
    pub(crate) fn publish(mut self, mode: PublishMode<'_>) -> KernelResult<TaskRef> {
        use crate::task::clone_flags::*;

        if let PublishMode::Idle { cpu } = mode {
            let task = self.task.take().expect("UnpublishedTask: missing task");
            set_idle(cpu, &task);
            self.published = true;
            return Ok(task);
        }

        if let Some(PendingSignal::Fork { ref signal, .. }) = self.signal {
            crate::signal::fork_cpu_watch(self.task(), signal);
        }

        // Critical section under TASKLIST write lock: all fallible checks run
        // BEFORE mutating `self.pid` / `self.signal` / `TASKLIST`, so an error
        // leaves every guard armed for `Drop` to unwind.
        {
            let mut table = TASKLIST.write();
            if !crate::task::pid::ns_adding(self.task().pid_ns()) {
                return Err(KernelError::OutOfMemory);
            }
            if let PublishMode::Fork { parent, .. } = &mode
                && crate::signal::task_fatal_pending(parent)
            {
                return Err(KernelError::Interrupted);
            }

            // --- Point of no return: everything below is infallible ---
            let task = self.task().clone();
            match &mode {
                PublishMode::Idle { .. } => unreachable!(),
                PublishMode::Kthread => {
                    table.insert(task);
                    if let Some(pid) = self.pid.take() {
                        pid.attached();
                    }
                }
                PublishMode::Umh => {
                    table.insert(task.clone());
                    if let Some(pid) = self.pid.take() {
                        pid.attached();
                    }
                    if let Some(PendingSignal::Fresh {
                        sighand,
                        signal,
                        pgrp,
                        session,
                        unkillable,
                    }) = self.signal.take()
                    {
                        crate::signal::init_fresh_signal_locked(
                            &mut table,
                            &task,
                            sighand,
                            signal,
                            [pgrp, session],
                            unkillable,
                        );
                    }
                }
                PublishMode::InitUser { .. } => {
                    table.insert(task.clone());
                    if let Some(pid) = self.pid.take() {
                        pid.attached();
                    }
                    crate::task::pidns::attach_init(&mut table, &task);
                    if let Some(PendingSignal::Fresh {
                        sighand,
                        signal,
                        pgrp,
                        session,
                        unkillable,
                    }) = self.signal.take()
                    {
                        crate::signal::init_fresh_signal_locked(
                            &mut table,
                            &task,
                            sighand,
                            signal,
                            [pgrp, session],
                            unkillable,
                        );
                    }
                }
                PublishMode::Fork {
                    parent,
                    flags,
                    trace,
                    child_init,
                    ..
                } => {
                    if *child_init {
                        crate::task::pidns::attach_init(&mut table, &task);
                    }
                    if flags & (CLONE_PARENT | CLONE_THREAD) != 0 {
                        let cur = table
                            .view(parent)
                            .map(|v| (v.real_parent().map(task_ref), v.parent_exec_id));
                        if let Some((rp, eid)) = cur {
                            task.set_parent(rp.as_deref(), &mut table);
                            table.inner_mut_of(&task).parent_exec_id = eid;
                        }
                    } else if table.view(parent).is_some() {
                        task.set_parent(Some(parent), &mut table);
                    }
                    table.insert(task.clone());
                    if let Some(pid) = self.pid.take() {
                        pid.attached();
                    }
                    if let Some(PendingSignal::Fork { signal, delay }) = self.signal.take() {
                        crate::signal::install_fork_signal(&mut table, &task, signal, delay);
                    }
                    if flags & (CLONE_PTRACE | CLONE_UNTRACED) == CLONE_PTRACE || *trace != 0 {
                        inherit_ptrace_locked(&mut table, parent, &task);
                    }
                    if flags & CLONE_THREAD != 0 {
                        crate::signal::stop::join_group_stop(parent, &task);
                    } else {
                        table.link_child(&task);
                    }
                }
            }
        }

        // Published in TASKLIST: disarm Drop unwind and install remaining
        // resources (all infallible).
        self.published = true;
        let task = self.task.take().expect("UnpublishedTask: missing task");

        if let Some(fs) = self.fs.take() {
            fs.install(&task);
        }
        if let Some(files) = self.files.take() {
            crate::task::fdtable::init_task_fd(&task, files);
        }
        if let Some(ns) = self.nsproxy.take() {
            crate::ns::init_task_ns(&task, ns);
        }
        if let Some(fc) = self.cgroup.take() {
            fc.post_fork(&task);
        }
        if let Some(io) = self.io_context.take() {
            crate::block::ioprio::set_task_io_context(&task, io);
        }
        if let Some((fd, file)) = self.pidfd.take() {
            fd.install(file);
        }
        if let Some(nproc) = self.nproc.take() {
            nproc.keep();
        }

        match mode {
            PublishMode::Idle { .. } => unreachable!(),
            PublishMode::Kthread | PublishMode::Umh => {
                attach_asleep(&task);
            }
            PublishMode::InitUser { cpu } => {
                install_boot_init_task(cpu, &task);
                printkln!("USER_TASK_CREATED: pid={} tid={}", task.pid, task.tid());
            }
            PublishMode::Fork {
                parent,
                flags,
                child_tidptr,
                io_thread,
                ..
            } => {
                if flags & CLONE_THREAD != 0 {
                    crate::signal::zap_new_thread(parent, &task);
                }
                if flags & CLONE_SYSVSEM != 0 {
                    crate::ipc::sem::clone_task_semundo(parent, &task, true);
                }
                install_clone_tid_ptrs(&task, task.tid(), flags, child_tidptr);
                parent.clear_flag(crate::task::pf::NPROC_EXCEEDED);
                if let Some(f) = io_thread {
                    init_io_worker_task(&task, parent.tid(), f);
                }
            }
        }

        Ok(task)
    }
}

impl Drop for UnpublishedTask {
    fn drop(&mut self) {
        if self.published {
            return;
        }
        // Reverse-acquisition unwind order (mirrors Linux copy_process bad_fork_*):
        // 1. Cancel cgroup charges and release cgroup rwsem/mutex before
        //    dropping sleeping resources (FileRef, Mm, NsProxy).
        drop(self.cgroup.take());
        // 2. Release reserved pidfd descriptor slot & file.
        drop(self.pidfd.take());
        // 3. Unhash & free reserved PID numbers from pidmap.
        drop(self.pid.take());
        // 4. Unlink ForkDelay and drop unattached SigHand / SignalStruct.
        drop(self.signal.take());
        drop(self.delay.take());
        // 5. Release unattached task resources (ForkFs decrements shared users).
        drop(self.io_context.take());
        drop(self.nsproxy.take());
        drop(self.files.take());
        drop(self.fs.take());
        // 6. Release RLIMIT_NPROC charge.
        drop(self.nproc.take());
        // 7. Drop the unlisted Task (frees VmStack, MmRef, Cred, Keyrings).
        drop(self.task.take());
    }
}

/// Inherit ptrace state from `parent` onto `child` inside the `TASKLIST`
/// write section that lists `child`.
fn inherit_ptrace_locked(
    table: &mut crate::task::tasklist::GlobalTaskTable,
    parent: &Task,
    child: &TaskRef,
) {
    use crate::task::ptrace::{PT_SEIZED, PT_SINGLESTEP, PT_SYSCALL_TRACE};
    let cur = table
        .view(parent)
        .filter(|v| v.task.ptrace() != 0)
        .and_then(|v| {
            Some((
                v.task.ptrace(),
                v.ptrace_options,
                task_ref(v.tracer()?),
                v.ptracer_cred.clone(),
            ))
        });
    let seized = if let Some((pt, opts, tr, tr_cred)) = cur {
        let pt = pt & !(PT_SYSCALL_TRACE | PT_SINGLESTEP);
        let linked = if let Some(mut c) = table.view_mut(child) {
            c.set_ptrace(pt);
            c.ptrace_options = opts;
            c.ptracer_cred = tr_cred;
            true
        } else {
            false
        };
        linked.then(|| {
            table.set_tracer(child, Some(&tr));
            pt & PT_SEIZED != 0
        })
    } else {
        None
    };
    if let Some(seized) = seized {
        crate::signal::stop::ptrace_init_child(child, seized);
    }
}

/// clone3's set_tid numbers for a child in `ns` (Linux alloc_pid): no
/// more than its levels and each a valid number (EINVAL), and the
/// right to choose them (EPERM: CAP_CHECKPOINT_RESTORE or
/// CAP_SYS_ADMIN, checkpoint_restore_ns_capable); a level with no init
/// yet takes only 1 (EINVAL)
fn check_set_tid(ns: &crate::ns::PidNamespace, set_tid: &[u32]) -> KernelResult<()> {
    if set_tid.len() > ns.level as usize + 1 {
        return Err(KernelError::InvalidArgument);
    }
    let mut level = Some(ns);
    for &nr in set_tid {
        if !(1..crate::task::pid::PID_MAX_LIMIT).contains(&nr) {
            return Err(KernelError::InvalidArgument);
        }
        let l = level.ok_or(KernelError::InvalidArgument)?;
        if nr != 1 && !crate::task::pid::ns_has_init(l) {
            return Err(KernelError::InvalidArgument);
        }
        level = l.parent.as_deref();
        if !crate::task::capable(crate::task::CAP_CHECKPOINT_RESTORE)
            && !crate::task::capable(crate::task::CAP_SYS_ADMIN)
        {
            return Err(KernelError::NotPermitted);
        }
    }
    Ok(())
}

/// The flag combinations clone refuses before any work (Linux
/// copy_process's opening checks): EINVAL
fn clone_flags_ok(config: &CloneConfig, me: &Cur) -> KernelResult<()> {
    use crate::task::clone_flags::*;
    let flags = config.flags;
    // A new mount or user namespace with a shared fs context: its root
    // and cwd would cross namespaces
    if flags & CLONE_FS != 0 && flags & (CLONE_NEWNS | CLONE_NEWUSER) != 0 {
        return Err(KernelError::InvalidArgument);
    }
    // CLONE_VM requires a child stack unless CLONE_VFORK (vfork shares
    // the parent's stack)
    if flags & CLONE_VM != 0
        && config.child_stack == 0
        && flags & CLONE_VFORK == 0
        && config.io_thread.is_none()
    {
        return Err(KernelError::InvalidArgument);
    }
    // A thread group shares its handlers, and handlers are shared only
    // with the memory: every thread of a group names its group's table,
    // whose siglock its thread list is under
    if flags & CLONE_THREAD != 0 && flags & CLONE_SIGHAND == 0 {
        return Err(KernelError::InvalidArgument);
    }
    if flags & CLONE_SIGHAND != 0 && flags & CLONE_VM == 0 {
        return Err(KernelError::InvalidArgument);
    }
    // Handlers shared and reset at once
    if flags & CLONE_SIGHAND != 0 && flags & CLONE_CLEAR_SIGHAND != 0 {
        return Err(KernelError::InvalidArgument);
    }
    // A pid namespace's init cannot make a sibling (CLONE_PARENT with
    // SIGNAL_UNKILLABLE)
    if flags & CLONE_PARENT != 0 && me.signal().is_some_and(|s| s.unkillable()) {
        return Err(KernelError::InvalidArgument);
    }
    // A thread stays in its group's pid namespace: CLONE_THREAD with
    // CLONE_NEWPID or CLONE_NEWUSER, or after an unshare(CLONE_NEWPID)
    if flags & CLONE_THREAD != 0 {
        let for_children = me.nsproxy().map(|ns| Arc::as_ptr(ns.pid_ns.passive()));
        let own: *const crate::ns::PidNamespace = me.pid_ns();
        if flags & (CLONE_NEWPID | CLONE_NEWUSER) != 0 || for_children.is_some_and(|p| p != own) {
            return Err(KernelError::InvalidArgument);
        }
    }
    // CLONE_DETACHED is refused with CLONE_PIDFD
    if flags & CLONE_PIDFD != 0 && flags & CLONE_DETACHED != 0 {
        return Err(KernelError::InvalidArgument);
    }
    Ok(())
}

/// Linux `dup_task_struct`: allocate the unlisted [`Task`] (in-place inside
/// its `Arc` via [`Task::alloc`]) and copy caller-inherited atomic/private
/// fields for [`CopySpec::Fork`], or construct fresh fields for kernel / UMH /
/// init tasks.
#[inline(never)]
fn alloc_task_struct(spec: &CopySpec<'_>) -> KernelResult<UnpublishedTask> {
    use crate::task::clone_flags::*;

    match spec {
        CopySpec::Idle { cpu, .. } => {
            let task = Task::alloc(TaskInit {
                tid: 0,
                pid: 0,
                thread_pid: None,
                kind: TaskKind::KernelThread,
                kstack_top: 0,
                cpu: *cpu,
                cpus: CpuSet::one(*cpu),
                cred: try_arc(Cred::root())?,
                mm: None,
                alloc: TaskAlloc::named(b"swapper"),
                sig: crate::signal::TaskSignalState::new(),
                inner: TaskInner::new(ArchPageTable::kernel_root()),
            })?;
            Ok(UnpublishedTask::new(task))
        }
        CopySpec::Kthread { cpu, name, .. } => {
            let task = Task::alloc(TaskInit {
                tid: 0,
                pid: 0,
                thread_pid: None,
                kind: TaskKind::KernelThread,
                kstack_top: 0,
                cpu: *cpu,
                cpus: CpuSet::one(*cpu),
                cred: try_arc(Cred::root())?,
                mm: None,
                alloc: TaskAlloc::named(name.as_bytes()),
                sig: crate::signal::TaskSignalState::new(),
                inner: TaskInner::new(ArchPageTable::kernel_root()),
            })?;
            Ok(UnpublishedTask::new(task))
        }
        CopySpec::Umh { .. } => {
            let task = Task::alloc(TaskInit {
                tid: 0,
                pid: 0,
                thread_pid: None,
                kind: TaskKind::UserProcess,
                kstack_top: 0,
                cpu: crate::cpu::this_id(),
                cpus: CpuSet::all(),
                cred: try_arc(Cred::root())?,
                mm: None,
                alloc: TaskAlloc::named(b"kworker/umh"),
                sig: crate::signal::TaskSignalState::new(),
                inner: TaskInner {
                    user_ns: Some(crate::ns::NsActive::new_initial(
                        crate::ns::INIT_USER_NS.clone(),
                    )),
                    exit_signal: crate::signal::ExitSignal::NONE,
                    ..TaskInner::new(ArchPageTable::kernel_root())
                },
            })?;
            Ok(UnpublishedTask::new(task))
        }
        CopySpec::InitUser(cfg) => {
            let pgd = cfg.page_table.root_table_phys();
            let mm = crate::mm::mm_alloc(pgd)?;
            let task = Task::alloc(TaskInit {
                tid: 0,
                pid: 0,
                thread_pid: None,
                kind: TaskKind::UserProcess,
                kstack_top: cfg.kstack_top,
                cpu: crate::cpu::this_id(),
                cpus: CpuSet::all(),
                cred: try_arc(Cred::root())?,
                mm: Some(mm),
                alloc: TaskAlloc::named(b"init"),
                sig: crate::signal::TaskSignalState::new(),
                inner: TaskInner {
                    user_ns: Some(crate::ns::NsActive::new_initial(
                        crate::ns::INIT_USER_NS.clone(),
                    )),
                    exit_signal: crate::signal::ExitSignal::SIGCHLD,
                    ..TaskInner::new(pgd)
                },
            })?;
            Ok(UnpublishedTask::new(task))
        }
        CopySpec::Fork { config, .. } => {
            let me = current();
            let (pgd, exec_id, leader_exit) = {
                let table = TASKLIST.read();
                let parent = table.view(&me).ok_or(KernelError::NoProcess)?;
                let leader_exit = table
                    .get(parent.task.pid)
                    .map_or(crate::signal::ExitSignal::NONE, |l| l.exit_signal);
                (parent.pgd, parent.parent_exec_id, leader_exit)
            };
            let inner = TaskInner {
                exit_signal: if config.flags & CLONE_THREAD != 0 {
                    crate::signal::ExitSignal::THREAD
                } else if config.flags & CLONE_PARENT != 0 {
                    leader_exit
                } else {
                    config.exit_signal
                },
                parent_exec_id: if config.flags & (CLONE_PARENT | CLONE_THREAD) != 0 {
                    exec_id
                } else {
                    crate::task::self_exec_id(&me)
                },
                leader: config.flags & CLONE_THREAD == 0,
                ..TaskInner::new(pgd)
            };
            let group_pid = if config.flags & CLONE_THREAD != 0 {
                me.pid
            } else {
                0
            };
            let mempolicy = me.task_lock().mempolicy();
            let task = Task::alloc(TaskInit {
                tid: 0,
                pid: group_pid,
                thread_pid: None,
                kind: TaskKind::UserProcess,
                kstack_top: 0,
                cpu: crate::cpu::this_id(),
                cpus: me.cpus_mask.snapshot(),
                cred: me.cred_arc(),
                mm: None,
                alloc: TaskAlloc {
                    comm: me.comm(),
                    mempolicy,
                },
                sig: crate::signal::TaskSignalState::new(),
                inner,
            })?;
            let mut guard = UnpublishedTask::new(task);
            // Inherit lock-free atomic and private task settings (pdeath_signal
            // and robust_list are never inherited; dumpability lives in the mm)
            {
                let child = guard.task();
                child.set_personality(me.personality());
                if me.no_new_privs() {
                    child.set_no_new_privs();
                }
                child.set_timer_slack_ns(me.timer_slack_ns());
                child.set_thp_disable(me.thp_disable());
                if me.has_flag(crate::task::pf::NPROC_EXCEEDED) {
                    child.set_flag(crate::task::pf::NPROC_EXCEEDED);
                }
                child.set_flag(me.flags() & crate::task::pf::IO_FLUSHER);
                child
                    .loginuid
                    .store(me.loginuid.load(Ordering::Relaxed), Ordering::Relaxed);
            }
            guard.task_mut().private.get_mut().tsc_mode = me.with_private(|p| p.tsc_mode);
            Ok(guard)
        }
    }
}

/// Linux copy_creds: the child's credentials (shared by a thread, else
/// a copy) and keyrings; its RLIMIT_NPROC charge, EAGAIN over the limit
/// unless root or CAP_SYS_RESOURCE/CAP_SYS_ADMIN (Linux copy_process).
/// The charge goes back on any error until `keep`.
fn fork_creds(t: &mut Task, me: &Cur, flags: u64) -> KernelResult<NprocCharge> {
    use crate::task::clone_flags::*;
    let parent_cred = me.cred_arc();
    let mut cred = crate::task::copy_creds(flags, &parent_cred)?;
    if flags & CLONE_NEWUSER != 0 {
        let user_ns = crate::ns::UserNamespace::clone_ns(&parent_cred.user_ns())?;
        Arc::get_mut(&mut cred)
            .expect("CLONE_NEWUSER excludes CLONE_THREAD")
            .user_ns = crate::task::cred::UserNsRef::from_arc(user_ns);
    }
    // Its keyrings, made before it is visible
    let parent_keys = me.keyrings.lock().clone();
    let keys = crate::keys::keyring::fork_keyrings(
        &parent_keys,
        flags & CLONE_THREAD != 0,
        parent_cred.fsuid.raw(),
        parent_cred.fsgid.raw(),
    );
    *t.keyrings.get_mut() = keys;
    // Every task, threads included, is charged to its real uid until
    // it is released
    let nproc = NprocCharge::new(cred.ucounts.clone());
    t.cred = crate::task::TaskCred::new(cred);
    if crate::task::nproc_over(&nproc.ucounts) {
        return Err(KernelError::WouldBlock);
    }
    Ok(nproc)
}

/// Linux sched_fork: the child inherits the policy and priorities;
/// with SCHED_RESET_ON_FORK an rt parent's child is SCHED_NORMAL nice
/// 0, and a negative nice becomes 0
fn sched_fork(t: &Task, me: &Cur) {
    // One setting of the parameters (one load)
    let p = me.se.params();
    let (mut policy, mut prio, mut rt) = (p.policy(), p.static_prio(), p.rt_priority());
    if me.se.reset_on_fork() {
        if crate::task::is_rt_policy(policy) {
            (policy, prio, rt) = (crate::task::SCHED_NORMAL, sched::DEFAULT_PRIO, 0);
        } else if prio < sched::DEFAULT_PRIO {
            prio = sched::DEFAULT_PRIO;
        }
    }
    t.se.set_params(policy_class(policy), policy, prio, rt);
}

/// Linux copy_mm: the child's address space, shared for CLONE_VM, else
/// a copy (dup_mm), and the page table it runs on
fn copy_mm(t: &mut Task, me: &Cur, flags: u64) -> KernelResult<()> {
    let mm = match me.mm_ref() {
        None => return Ok(()),
        Some(pm) if flags & crate::task::clone_flags::CLONE_VM != 0 => pm,
        Some(pm) => {
            let mut pt = ArchPageTable::new_user().ok_or(KernelError::OutOfMemory)?;
            pt.copy_kernel_mappings();
            crate::mm::dup_mm(&pm, pt.root_table_phys())?
        }
    };
    if let Some(inner) = t.inner.get_mut() {
        inner.pgd = mm.pgd();
    }
    *t.mm.get_mut() = Some(mm);
    Ok(())
}

/// Linux copy_thread: the child's user registers, those of the
/// caller's syscall returning 0 on its own stack unless it shares the
/// caller's (fork: child_stack 0), its inherited FP/SIMD state, the
/// context its first switch starts from, and its TLS and GS bases
fn copy_thread(t: &Task, config: &CloneConfig) -> KernelResult<()> {
    use crate::arch::Arch;
    use crate::task::clone_flags::CLONE_SETTLS;
    // A TLS base the register cannot take (Linux set_new_tls ->
    // do_arch_prctl_64)
    if config.flags & CLONE_SETTLS != 0 && !crate::arch::user_tls_ok(config.tls) {
        return Err(KernelError::NotPermitted);
    }
    // The TrapFrame at the top of the child's kernel stack (its
    // pt_regs), the inherited FP/SIMD state below it if the arch keeps
    // that apart (loaded by clone_child_entry before it returns to user
    // mode)
    let trapframe_size = core::mem::size_of::<<CurrentArch as Arch>::TrapFrame>() as u64;
    let trapframe_ptr = t.kstack_top - trapframe_size;
    // Every user register (Linux *childregs = *current_pt_regs()),
    // copied straight onto the child's kernel stack: through this frame
    // it would cost the whole frame, FP/SIMD state included, of stack
    let tf_ptr = crate::util::addr::kstack::<<CurrentArch as Arch>::TrapFrame>(trapframe_ptr);
    // SAFETY: the parent's frame (ours, running) into the TrapFrame slot
    // at the top of the child's new kernel stack, which nothing else
    // reaches before the child runs; plain registers, no drop
    unsafe { core::ptr::copy_nonoverlapping(current_pt_regs().as_ptr(), tf_ptr, 1) };
    // SAFETY: the child's frame, written just above, reached only here
    // until the child runs
    let child_regs = unsafe { crate::arch::UserFrame::from_ptr(tf_ptr) };
    child_regs.set_ret(0);
    if config.child_stack != 0 {
        child_regs.set_sp(config.child_stack);
    }
    // The context its first switch starts from: clone_child_entry, its
    // frame below the TrapFrame and the saved FP state
    // SAFETY: the child's TrapFrame, on its new kernel stack (not run)
    let frame_top = unsafe { CurrentArch::clone_child_fpu(trapframe_ptr) };
    // An io thread starts in the kernel, at its function (Linux
    // copy_thread with args->fn); a user one returns to user mode
    let context = if config.io_thread.is_some() {
        CurrentArch::new_kernel_thread_context(io_thread_entry as *const () as usize, t.kstack_top)
    } else {
        CurrentArch::new_clone_child_context(frame_top)
    };
    // SAFETY: not on a run queue yet
    unsafe { *t.se.ctx() = context };
    // CLONE_SETTLS: its TLS pointer, loaded by clone_child_entry into
    // the arch's register (FS base on x86_64, TPIDR_EL0 on aarch64);
    // else the parent's, as every other user register (Linux
    // copy_thread: fsbase / tpidr_el0) ...
    let tls = if config.flags & CLONE_SETTLS != 0 {
        config.tls
    } else {
        crate::arch::read_user_tls()
    };
    t.tls.store(tls, Ordering::Relaxed);
    // ... and its user GS base (Linux copy_thread: gsbase)
    t.gsbase
        .store(crate::arch::read_user_gsbase(), Ordering::Relaxed);
    Ok(())
}

/// Allocate a `struct pid` for a forked/cloned child in `ns.pid_ns`.
fn alloc_fork_pid(
    ns: &crate::ns::NsProxy,
    config: &CloneConfig,
) -> KernelResult<Arc<crate::task::pid::Pid>> {
    let set_tid = &config.set_tid[..config.set_tid_size];
    check_set_tid(&ns.pid_ns, set_tid)?;
    crate::task::pid::alloc_pid_nr(ns.pid_ns.passive(), set_tid)
}

/// Unified Linux-shaped `copy_process` entry point for ALL task creation:
/// idle tasks, kernel threads, usermode helpers, boot init PID 1, and
/// `fork`/`clone`/`clone3`/`create_io_thread`.
///
/// Every acquired resource is tracked inside an [`UnpublishedTask`] guard; any
/// error at any stage unwinds automatically on drop without manual rollback
/// ladders.
pub fn copy_process(spec: CopySpec<'_>) -> KernelResult<TaskRef> {
    use crate::task::clone_flags::*;

    // 1. Pre-flight validation
    match &spec {
        CopySpec::Kthread { cpu, .. } => {
            if !sched::cpu_has_scheduler(*cpu) {
                return Err(KernelError::InvalidArgument);
            }
        }
        CopySpec::Fork { config, .. } => {
            clone_flags_ok(config, &current())?;
        }
        CopySpec::Idle { .. } | CopySpec::Umh { .. } | CopySpec::InitUser(_) => {}
    }

    // 2. Register fork signal delay before allocating the child
    let fork_delay = if let CopySpec::Fork { config, .. } = &spec {
        Some(crate::signal::fork_signals_begin(
            &current(),
            config.flags & CLONE_THREAD != 0,
        )?)
    } else {
        None
    };

    // 3. Allocate `Task` in place and wrap in RAII unwind guard
    let mut guard = alloc_task_struct(&spec)?;
    if let Some(delay) = fork_delay {
        guard.set_delay(delay);
    }

    // 4. Allocate kernel stack (boot init brings its pre-allocated stack)
    if !matches!(spec, CopySpec::InitUser(_)) {
        guard.alloc_stack()?;
    }
    if matches!(spec, CopySpec::Fork { .. }) {
        // SAFETY: our unpublished child, not yet on a run queue
        unsafe { crate::arch::dup_thread(guard.task()) };
    }

    // 5. Credentials, keyrings, RLIMIT_NPROC charge, and scheduling class
    match &spec {
        CopySpec::Idle { .. } => {
            set_kthread_class(&guard.task().se, KthreadClass::Idle);
        }
        CopySpec::Kthread { class, .. } => {
            set_kthread_class(&guard.task().se, *class);
        }
        CopySpec::Umh { .. } | CopySpec::InitUser(_) => {
            let ucounts = guard.task().ucounts();
            guard.charge_nproc(ucounts);
        }
        CopySpec::Fork { config, .. } => {
            let me = current();
            let nproc = fork_creds(guard.task_mut(), &me, config.flags)?;
            guard.set_nproc(nproc);
            sched_fork(guard.task(), &me);
        }
    }

    // 6. Per-process / shared resources (files, fs, signals, mm, nsproxy, io)
    match &spec {
        CopySpec::Idle { .. } | CopySpec::Kthread { .. } => {}
        CopySpec::Umh { .. } => {
            guard.set_files(crate::task::fdtable::try_create_empty_fd_table()?);
            let fs = crate::fs::FsStruct::new_init_root().ok_or(KernelError::NotFound)?;
            guard.set_fs(crate::fs::fsstruct::ForkFs::owned(fs));
            guard.set_signal(PendingSignal::Fresh {
                sighand: try_arc(crate::signal::SigHand::new())?,
                signal: crate::signal::SignalStruct::alloc()?,
                pgrp: crate::task::pid::find_pgrp(&crate::ns::INIT_PID_NS, 0),
                session: crate::task::pid::find_pgrp(&crate::ns::INIT_PID_NS, 0),
                unkillable: false,
            });
            guard.set_nsproxy(crate::ns::INIT_NSPROXY.clone());
        }
        CopySpec::InitUser(cfg) => {
            guard.set_files(crate::task::fdtable::try_create_empty_fd_table()?);
            if let Some(fs) = crate::fs::FsStruct::new_root() {
                guard.set_fs(crate::fs::fsstruct::ForkFs::owned(fs));
            }
            guard.set_signal(PendingSignal::Fresh {
                sighand: try_arc(crate::signal::SigHand::new())?,
                signal: crate::signal::SignalStruct::alloc()?,
                pgrp: crate::task::pid::find_pgrp(&crate::ns::INIT_PID_NS, cfg.pgid),
                session: crate::task::pid::find_pgrp(&crate::ns::INIT_PID_NS, cfg.sid),
                unkillable: true,
            });
            guard.set_nsproxy(crate::ns::INIT_NSPROXY.clone());
        }
        CopySpec::Fork { config, .. } => {
            let me = current();
            if config.flags & CLONE_SYSVSEM != 0 {
                crate::ipc::sem::get_or_create_undo_list(&me)?;
            }
            guard.set_files(crate::task::fdtable::fork_task_fd(
                config.flags & CLONE_FILES != 0,
            )?);
            if let Some(fs) = crate::fs::fsstruct::fork_fs(config.flags & CLONE_FS != 0)? {
                guard.set_fs(fs);
            }
            let child_signal = crate::signal::fork_signal(
                &me,
                guard.task_mut(),
                config.flags & CLONE_SIGHAND != 0,
                config.flags & CLONE_THREAD != 0,
                config.flags & CLONE_CLEAR_SIGHAND != 0,
                config.flags & (CLONE_VM | CLONE_VFORK) == CLONE_VM,
            )?;
            let t = guard.task_mut();
            if config.child_tidptr != 0 {
                let priv_state = t.private.get_mut();
                if config.flags & CLONE_CHILD_SETTID != 0 && config.flags & CLONE_VM == 0 {
                    priv_state.set_child_tid = config.child_tidptr;
                }
                if config.flags & CLONE_CHILD_CLEARTID != 0 {
                    priv_state.clear_child_tid = config.child_tidptr;
                }
            }
            let delay = guard
                .delay
                .take()
                .expect("copy_process: fork missing ForkDelay");
            guard.set_signal(PendingSignal::Fork {
                signal: child_signal,
                delay,
            });
            copy_mm(guard.task_mut(), &me, config.flags)?;
            let child_user_ns = guard.task().cred_arc().user_ns();
            let child_ns = crate::ns::fork_nsproxy(config.flags, &child_user_ns, guard.fs_ref())?;
            if let Some(inner) = guard.task_mut().inner.get_mut() {
                inner.user_ns = Some(crate::ns::NsActive::new_initial(child_user_ns));
            }
            guard.set_nsproxy(child_ns);
            if let Some(io) = crate::block::ioprio::fork_io(config.flags & CLONE_IO != 0)? {
                guard.set_io_context(io);
            }
        }
    }

    // 7. Execution context (kernel thread entry or user TrapFrame/TLS/FPU)
    match &spec {
        CopySpec::Idle { entry, .. } | CopySpec::Kthread { entry, .. } => {
            let top = guard.task().kstack_top;
            // SAFETY: unpublished task, not on any run queue yet
            unsafe { *guard.task().se.ctx() = TaskContext::new_kernel_thread(*entry, top) };
        }
        CopySpec::Umh { work, done } => {
            let top = guard.task().kstack_top;
            guard.task().io_thread.call_once(|| work.clone());
            guard.task().umh_done.call_once(|| done.clone());
            // SAFETY: unpublished task, not on any run queue yet
            unsafe {
                *guard.task().se.ctx() =
                    TaskContext::new_kernel_thread(io_thread_entry as *const () as usize, top);
            }
        }
        CopySpec::InitUser(_) => {}
        CopySpec::Fork { config, .. } => {
            copy_thread(guard.task(), config)?;
        }
    }

    // 8. PID allocation, CLONE_PIDFD, and cgroup admission
    let child_init = match &spec {
        CopySpec::Idle { .. } => false,
        CopySpec::Kthread { .. } | CopySpec::Umh { .. } => {
            let pid = crate::task::pid::alloc_pid(&crate::ns::INIT_PID_NS)?;
            guard.assign_pid(pid, false);
            false
        }
        CopySpec::InitUser(_) => {
            let pid =
                crate::task::pid::alloc_pid_nr(&crate::ns::INIT_PID_NS, &[1]).inspect_err(|e| {
                    if *e == KernelError::AlreadyExists {
                        printkln!("init: pid 1 taken");
                    }
                })?;
            guard.assign_pid(pid, false);
            true
        }
        CopySpec::Fork { config, .. } => {
            let ns = guard
                .nsproxy_ref()
                .expect("copy_process: fork missing nsproxy");
            let thread_pid = alloc_fork_pid(ns, config)?;
            let is_thread = config.flags & CLONE_THREAD != 0;
            let is_init = !is_thread && thread_pid.is_child_reaper();
            guard.assign_pid(thread_pid.clone(), is_thread);
            if is_init {
                guard.set_signal_unkillable();
            }
            if config.flags & CLONE_PIDFD != 0 {
                let (fd, file) = clone_pidfd(thread_pid, is_thread, config.pidfd_ptr)?;
                guard.set_pidfd(fd, file);
            }
            let into_cgroup = if config.flags & CLONE_INTO_CGROUP != 0 {
                Some(crate::task::cgroup_from_fd(config.cgroup_fd)?)
            } else {
                None
            };
            if let Some(fc) = crate::cgroup::can_fork(into_cgroup)? {
                guard.set_cgroup(fc);
            }
            is_init
        }
    };

    // 9. Atomic publication
    let me = current();
    let mode = match spec {
        CopySpec::Idle { cpu, .. } => PublishMode::Idle { cpu },
        CopySpec::Kthread { .. } => PublishMode::Kthread,
        CopySpec::Umh { .. } => PublishMode::Umh,
        CopySpec::InitUser(_) => PublishMode::InitUser {
            cpu: crate::cpu::this_id(),
        },
        CopySpec::Fork { config, trace } => PublishMode::Fork {
            parent: &me,
            flags: config.flags,
            trace,
            child_init,
            child_tidptr: config.child_tidptr,
            io_thread: config.io_thread.clone(),
        },
    };
    guard.publish(mode)
}

/// Spawn a per-CPU idle task (`swapper`, TID 0, outside `TASKLIST`).
pub(in crate::task) fn spawn_idle(cpu: u32, entry: usize) -> KernelResult<TaskRef> {
    copy_process(CopySpec::Idle { cpu, entry })
}

/// Spawn a kernel thread bound to `cpu`, created asleep (caller wakes via
/// `try_to_wake_up`).
pub fn spawn_kthread(
    cpu: u32,
    name: &str,
    entry: usize,
    class: KthreadClass,
) -> KernelResult<TaskRef> {
    copy_process(CopySpec::Kthread {
        cpu,
        name,
        entry,
        class,
    })
}

/// Spawn a kernel usermode helper task asleep (started via `try_to_wake_up`)
/// running `f(arg)` in kernel mode before `do_execve` in the initial
/// namespaces with root credentials.
pub(crate) fn spawn_umh(
    f: fn(Arc<dyn core::any::Any + Send + Sync>),
    arg: Arc<dyn core::any::Any + Send + Sync>,
    done: Arc<crate::task::umh::UmhDone>,
) -> KernelResult<TaskRef> {
    copy_process(CopySpec::Umh {
        work: (f, arg),
        done,
    })
}

/// Spawn the boot-time init user task (`PID 1`) and install it as the BSP's
/// current task.
pub fn spawn_init_user(config: InitUserConfig) -> KernelResult<TaskRef> {
    copy_process(CopySpec::InitUser(config))
}

/// Create a new thread/process via clone() (Linux kernel_clone): the
/// child made by [`copy_process`], its number stored for
/// CLONE_PARENT_SETTID, then woken; with CLONE_VFORK the caller waits
/// until the child execs or exits. Returns the child's pid as the
/// caller numbers it (the child returns 0 when scheduled).
pub fn do_clone(config: CloneConfig) -> KernelResult<Tid> {
    use crate::task::clone_flags::*;
    use crate::task::ptrace::{self, PTRACE_EVENT_CLONE, PTRACE_EVENT_FORK, PTRACE_EVENT_VFORK};

    // The event a tracer asked to see for this kind of child, which it
    // then traces from birth (Linux kernel_clone: a thread's exit
    // signal is 0, not SIGCHLD, so it is a CLONE)
    let trace = if config.flags & CLONE_UNTRACED != 0 {
        0
    } else {
        let ev = if config.flags & CLONE_VFORK != 0 {
            PTRACE_EVENT_VFORK
        } else if config.exit_signal != crate::signal::ExitSignal::SIGCHLD {
            PTRACE_EVENT_CLONE
        } else {
            PTRACE_EVENT_FORK
        };
        if ptrace::ptrace_event_enabled(ev) {
            ev
        } else {
            0
        }
    };

    let child_task = copy_process(CopySpec::Fork {
        config: &config,
        trace,
    })?;
    let child_tid = child_task.tid();

    // The child's number as the caller sees it, for the return value
    // and CLONE_PARENT_SETTID, taken before it can run and be reaped
    // (Linux kernel_clone: pid_vnr before wake_up_new_task)
    let child_vnr = crate::task::pid::vnr(child_tid);
    if config.flags & CLONE_PARENT_SETTID != 0 && config.parent_tidptr != 0 {
        use crate::uaccess::put_user;
        // A failed write is ignored (Linux kernel_clone: put_user's
        // result is not read)
        let _ = put_user::<i32>(config.parent_tidptr, child_vnr as i32);
    }

    // CLONE_VFORK: the completion must be in place before the child can
    // run (it may exec or exit at once on another CPU; Linux
    // p->vfork_done)
    let vfork = crate::sync::completion::Completion::new();
    if config.flags & CLONE_VFORK != 0 {
        child_task
            .vfork_done
            .store((&raw const vfork).cast_mut(), Ordering::Release);
    }

    // Its struct pid for the tracer's events, taken before it can run,
    // exit and be reaped (Linux kernel_clone: get_task_pid first)
    let pid = (trace != 0 || config.flags & CLONE_VFORK != 0)
        .then(|| {
            TASKLIST
                .read()
                .view(&child_task)
                .and_then(|v| v.thread_pid())
        })
        .flatten();

    // Only a fully set up child becomes runnable (Linux: wake_up_new_task
    // at the end of kernel_clone)
    wake_up_new_task(&child_task);

    // Forked and running: the tracer hears of it (Linux kernel_clone)
    if trace != 0
        && let Some(p) = &pid
    {
        ptrace::ptrace_event_pid(trace, p);
    }

    // CLONE_VFORK: parent sleeps until the child exec()s or _exit()s,
    // then the tracer hears it is done; a parent killed meanwhile goes
    // on to die (Linux kernel_clone: wait_for_vfork_done)
    if config.flags & CLONE_VFORK != 0
        && wait_for_vfork_done(&child_task, &vfork)
        && let Some(p) = &pid
    {
        ptrace::ptrace_event_pid(ptrace::PTRACE_EVENT_VFORK_DONE, p);
    }

    // The child's pid (a new process's pid is its tid), as the caller
    // numbers it
    Ok(Tid::from(child_vnr))
}

/// Write the child TID into shared user memory for `CLONE_CHILD_SETTID | CLONE_VM`.
/// Non-`CLONE_VM` `set_child_tid` and `clear_child_tid` were already stored
/// into the child's `CurrentCell` before listing.
fn install_clone_tid_ptrs(child_task: &TaskRef, child_tid: Tid, flags: u64, child_tidptr: u64) {
    use crate::task::clone_flags::*;
    if child_tidptr == 0 {
        return;
    }
    if flags & (CLONE_CHILD_SETTID | CLONE_VM) == (CLONE_CHILD_SETTID | CLONE_VM) {
        let own = crate::task::pid::nr_ns(child_tid, child_task.pid_ns()) as i32;
        // A failed write is ignored (Linux schedule_tail)
        let _ = crate::uaccess::put_user::<i32>(child_tidptr, own);
    }
}

/// Configure a `PF_IO_WORKER` child thread (blocked signals + comm name).
fn init_io_worker_task(child_task: &TaskRef, current_tid: Tid, func: crate::task::IoThreadFn) {
    child_task.io_thread.call_once(|| func);
    child_task.set_flag(crate::task::pf::IO_WORKER);
    let mut keep = crate::signal::SigSet::new();
    keep.add(crate::signal::SIGKILL);
    keep.add(crate::signal::SIGSTOP);
    crate::signal::with_task_signal_state(child_task, |s| {
        s.blocked = crate::signal::SigSet::from_bits(!keep.bits());
    });
    let mut name = [0u8; 16];
    io_thread_name(&mut name, current_tid);
    child_task.task_lock().set_comm(name);
}

/// CLONE_PIDFD: a close-on-exec descriptor reserved in the caller's
/// table and a pidfd of the child `pid` for it (a thread pidfd for a
/// new thread: Linux PIDFD_THREAD), the number stored at `ptr` (Linux
/// pidfd_prepare, put_user): EMFILE, ENOMEM, EFAULT. Installed once the
/// clone cannot fail; dropped before, the reservation is released.
fn clone_pidfd(
    pid: Arc<crate::task::pid::Pid>,
    thread: bool,
    ptr: u64,
) -> KernelResult<(crate::task::fdtable::UnusedFd, crate::fs::FileRef)> {
    use crate::task::pidfd::pidfd_flags::PIDFD_THREAD;
    let flags = if thread { PIDFD_THREAD } else { 0 };
    let fd = crate::fs::io::get_unused_fd_flags(crate::task::FD_CLOEXEC)?;
    let file = crate::task::pidfd::pidfd_file(pid, flags)?;
    crate::uaccess::put_user::<i32>(ptr, fd.fd().raw()).map_err(|_| KernelError::BadAddress)?;
    Ok((fd, file))
}

/// Start a thread of the current task's process that runs `f(arg)` in
/// the kernel and never returns to user mode (Linux create_io_thread):
/// it shares the mm, files, fs context, signal handlers and I/O context
/// (CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD |
/// CLONE_IO, untraced), is PF_IO_WORKER (no ptrace attach), blocks every
/// signal but SIGKILL and SIGSTOP, shows as `iou-wrk-<creator tid>` in
/// /proc, and exits when `f` returns
pub fn create_io_thread(
    f: fn(Arc<dyn core::any::Any + Send + Sync>),
    arg: Arc<dyn core::any::Any + Send + Sync>,
) -> KernelResult<Tid> {
    use crate::task::clone_flags::*;
    let config = CloneConfig {
        flags: CLONE_VM
            | CLONE_FS
            | CLONE_FILES
            | CLONE_SIGHAND
            | CLONE_THREAD
            | CLONE_IO
            | CLONE_UNTRACED,
        child_stack: 0,
        parent_tidptr: 0,
        child_tidptr: 0,
        tls: 0,
        pidfd_ptr: 0,
        exit_signal: crate::signal::ExitSignal::NONE,
        cgroup_fd: -1,
        set_tid: CloneConfig::NO_SET_TID,
        set_tid_size: 0,
        io_thread: Some((f, arg)),
    };
    do_clone(config)
}

/// First code an io thread or usermode helper runs: its kernel function,
/// then exit.
extern "C" fn io_thread_entry() -> ! {
    // The switch that started it left interrupts disabled
    CurrentArch::enable_interrupts();
    let work = current().io_thread.get().cloned();
    if let Some((f, arg)) = work {
        f(arg);
    }
    crate::task::proc::do_exit(0)
}

/// "iou-wrk-<tid>" (Linux io_wq_worker: "iou-wrk-%d"), cut to 15 bytes
fn io_thread_name(out: &mut [u8; 16], tid: Tid) {
    let mut n = 0;
    for &c in b"iou-wrk-" {
        out[n] = c;
        n += 1;
    }
    let mut digits = [0u8; 20];
    let (mut v, mut k) = (tid, 0);
    loop {
        digits[k] = b'0' + (v % 10) as u8;
        k += 1;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    while k > 0 && n < 15 {
        k -= 1;
        out[n] = digits[k];
        n += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::task::{Ucount, Uid, alloc_ucounts};

    fn make_test_task(cred: Arc<Cred>, name: &[u8]) -> TaskRef {
        Task::alloc(TaskInit {
            tid: 0,
            pid: 0,
            thread_pid: None,
            kind: TaskKind::UserProcess,
            kstack_top: 0,
            cpu: 0,
            cpus: CpuSet::all(),
            cred,
            mm: None,
            alloc: TaskAlloc::named(name),
            sig: crate::signal::TaskSignalState::new(),
            inner: TaskInner::new(0),
        })
        .expect("Task::alloc")
    }

    #[test]
    fn unpublished_task_drop_unwinds_pid_and_ucounts() {
        let ns = &crate::ns::INIT_PID_NS;
        let ucounts = alloc_ucounts(Uid::new(51_001)).expect("alloc_ucounts");
        assert_eq!(ucounts.get(Ucount::Nproc), 0);

        let mut cred = Cred::root();
        cred.uid = Uid::new(51_001);
        cred.ucounts = ucounts.clone();
        let cred = Arc::new(cred);

        let pid = crate::task::pid::alloc_pid(ns).expect("alloc_pid");
        let nr = pid.nr();
        let tid = Tid::from(nr);
        assert!(crate::task::pid::find_pid(ns, nr).is_some());

        let files = crate::task::fdtable::try_create_empty_fd_table().expect("empty fd table");
        let sighand = Arc::new(crate::signal::SigHand::new());
        let signal = crate::signal::SignalStruct::alloc().expect("SignalStruct::alloc");

        {
            let mut guard = UnpublishedTask::new(make_test_task(cred, b"unwind-test"));
            guard.charge_nproc(ucounts.clone());
            guard.set_files(files.clone());
            guard.set_signal(PendingSignal::Fresh {
                sighand,
                signal,
                pgrp: None,
                session: None,
                unkillable: false,
            });
            guard.assign_pid(pid, false);

            assert_eq!(ucounts.get(Ucount::Nproc), 1);
            assert_eq!(guard.task().tid(), tid);
            assert!(TASKLIST.read().get(tid).is_none());
            // Drop `guard` without calling `.publish()`.
        }

        // PID must be unhashed and its bitmap slot freed (re-acquirable).
        assert!(crate::task::pid::find_pid(ns, nr).is_none());
        let reused = crate::task::pid::alloc_pid_nr(ns, &[nr]).expect("pid nr must be reusable");
        assert_eq!(reused.nr(), nr);
        drop(crate::task::pid::NewPid::new(&reused));
        assert!(crate::task::pid::find_pid(ns, nr).is_none());

        // Nproc charge must be unwound cleanly.
        assert_eq!(ucounts.get(Ucount::Nproc), 0);
        // Never listed in TASKLIST.
        assert!(TASKLIST.read().get(tid).is_none());
    }

    #[test]
    fn unpublished_task_publish_commits_resources_cleanly() {
        let ns = &crate::ns::INIT_PID_NS;
        let ucounts = alloc_ucounts(Uid::new(51_002)).expect("alloc_ucounts");
        assert_eq!(ucounts.get(Ucount::Nproc), 0);

        let mut cred = Cred::root();
        cred.uid = Uid::new(51_002);
        cred.ucounts = ucounts.clone();
        let cred = Arc::new(cred);

        let pid = crate::task::pid::alloc_pid(ns).expect("alloc_pid");
        let nr = pid.nr();
        let tid = Tid::from(nr);

        let files = crate::task::fdtable::try_create_empty_fd_table().expect("empty fd table");
        let sighand = Arc::new(crate::signal::SigHand::new());
        let signal = crate::signal::SignalStruct::alloc().expect("SignalStruct::alloc");

        let mut guard = UnpublishedTask::new(make_test_task(cred, b"publish-test"));
        guard.charge_nproc(ucounts.clone());
        guard.set_files(files);
        guard.set_signal(PendingSignal::Fresh {
            sighand,
            signal,
            pgrp: None,
            session: None,
            unkillable: false,
        });
        guard.assign_pid(pid, false);

        let task = guard.publish(PublishMode::Umh).expect("publish Umh");
        assert_eq!(task.tid(), tid);
        assert_eq!(task.pid, tid);
        assert_eq!(ucounts.get(Ucount::Nproc), 1);
        assert_eq!(task.se.state(), sched::SleepState::Uninterruptible as u8);
        assert!(task.task_lock().files().is_some());

        let found_pid = crate::task::pid::find_pid(ns, nr).expect("pid still hashed");
        assert!(found_pid.has_task());
        drop(found_pid);

        {
            let table = TASKLIST.read();
            let view = table.get(tid).expect("task listed in TASKLIST");
            assert!(view.sighand().is_some());
            assert!(view.task.signal().is_some());
        }

        // Clean up global state created by this test.
        crate::task::fdtable::exit_task_fd(&task);
        let removed = TASKLIST.write().remove(tid);
        assert!(removed.is_some());
        drop(removed);
        ucounts.dec(Ucount::Nproc, 1);
        assert_eq!(ucounts.get(Ucount::Nproc), 0);
        assert!(crate::task::pid::find_pid(ns, nr).is_none());

        // Balance `attach_asleep`'s `Arc::into_raw(task.clone())` reference.
        crate::task::sched::detach_asleep(&task);
        drop(task);
    }

    #[test]
    fn unpublished_task_publish_error_unwinds_pid_and_ucounts() {
        let child_ns =
            crate::ns::PidNamespace::clone_ns(&crate::ns::INIT_PID_NS, &crate::ns::INIT_USER_NS)
                .expect("clone_ns");
        let ucounts = alloc_ucounts(Uid::new(51_003)).expect("alloc_ucounts");
        assert_eq!(ucounts.get(Ucount::Nproc), 0);

        let mut cred = Cred::root();
        cred.uid = Uid::new(51_003);
        cred.ucounts = ucounts.clone();
        let cred = Arc::new(cred);

        let pid = crate::task::pid::alloc_pid(&child_ns).expect("alloc_pid in child_ns");
        let root_nr = pid.nr();
        let child_nr = pid.nr_ns(&child_ns);
        assert_eq!(child_nr, 1);

        let mut guard = UnpublishedTask::new(make_test_task(cred, b"fail-pub"));
        guard.charge_nproc(ucounts.clone());
        guard.set_files(crate::task::fdtable::try_create_empty_fd_table().expect("empty fd"));
        guard.set_signal(PendingSignal::Fresh {
            sighand: Arc::new(crate::signal::SigHand::new()),
            signal: crate::signal::SignalStruct::alloc().expect("SignalStruct"),
            pgrp: None,
            session: None,
            unkillable: false,
        });
        guard.assign_pid(pid, false);

        // Kill the child PID namespace before publication so `publish()` fails
        // inside `TASKLIST.write()` with `OutOfMemory`.
        crate::task::pid::disable_pid_allocation(&child_ns);
        let res = guard.publish(PublishMode::Umh);
        assert!(matches!(res, Err(KernelError::OutOfMemory)));

        // Both namespace levels' PIDs and the Nproc charge must be unwound.
        assert!(crate::task::pid::find_pid(&crate::ns::INIT_PID_NS, root_nr).is_none());
        assert!(crate::task::pid::find_pid(&child_ns, child_nr).is_none());
        assert_eq!(ucounts.get(Ucount::Nproc), 0);
        assert!(TASKLIST.read().get(Tid::from(root_nr)).is_none());
    }

    #[test]
    fn task_boot_and_alloc_share_single_initializer_defaults() {
        let boot = Arc::new(Task::boot(0xdead_0000));
        let alloc = make_test_task(Arc::new(Cred::root()), b"worker");

        assert_eq!(boot.kstack_top, 0xdead_0000);
        assert!(boot.started.load(Ordering::Relaxed));
        assert!(!alloc.started.load(Ordering::Relaxed));

        assert_eq!(boot.timer_slack_ns(), alloc.timer_slack_ns());
        assert_eq!(boot.seccomp_mode(), alloc.seccomp_mode());
        assert_eq!(boot.personality(), alloc.personality());
        assert_eq!(boot.no_new_privs(), alloc.no_new_privs());
        assert_eq!(boot.pdeath_signal(), alloc.pdeath_signal());
        assert_eq!(boot.thp_disable(), alloc.thp_disable());
        assert!(boot.has_tif(crate::task::tif::FOREIGN_FPSTATE));
        assert!(alloc.has_tif(crate::task::tif::FOREIGN_FPSTATE));
        assert_eq!(
            boot.loginuid.load(Ordering::Relaxed),
            alloc.loginuid.load(Ordering::Relaxed)
        );
        assert_eq!(
            boot.rx_cpu.load(Ordering::Relaxed),
            alloc.rx_cpu.load(Ordering::Relaxed)
        );
    }

    /// A non-thread fork whose parent had `no_new_privs == false`
    /// during `alloc_task_struct` and then received a TSYNC seccomp filter
    /// (`no_new_privs = true`, `seccomp_mode = FILTER`, filter installed under
    /// `siglock`) before `fork_signal` MUST propagate `no_new_privs = true`
    /// onto the child together with the filter.
    #[test]
    fn fork_signal_inherits_tsync_no_new_privs_atomically() {
        use crate::bpf::classic::{self, Insn};
        use crate::seccomp::{SECCOMP_MODE_FILTER, SECCOMP_RET_ALLOW, SeccompFilter};

        let ns = &crate::ns::INIT_PID_NS;
        let ucounts = alloc_ucounts(Uid::new(51_010)).expect("alloc_ucounts");
        let mut cred = Cred::root();
        cred.uid = Uid::new(51_010);
        cred.ucounts = ucounts.clone();
        let cred = Arc::new(cred);

        let pid = crate::task::pid::alloc_pid(ns).expect("alloc_pid");
        let tid = Tid::from(pid.nr());
        let sighand = Arc::new(crate::signal::SigHand::new());
        let signal = crate::signal::SignalStruct::alloc().expect("SignalStruct::alloc");

        let mut parent_guard = UnpublishedTask::new(make_test_task(cred.clone(), b"tsync-parent"));
        parent_guard.charge_nproc(ucounts.clone());
        parent_guard
            .set_files(crate::task::fdtable::try_create_empty_fd_table().expect("empty fd"));
        parent_guard.set_signal(PendingSignal::Fresh {
            sighand,
            signal,
            pgrp: None,
            session: None,
            unkillable: false,
        });
        parent_guard.assign_pid(pid, false);
        let parent = parent_guard.publish(PublishMode::Umh).expect("publish");

        // Ensure TASKLIST and ucounts are always cleaned up even if assertions fail.
        struct ParentCleanup {
            parent: Option<TaskRef>,
            tid: Tid,
            ucounts: crate::task::UcountsRef,
        }
        impl Drop for ParentCleanup {
            fn drop(&mut self) {
                if let Some(p) = self.parent.take() {
                    crate::task::fdtable::exit_task_fd(&p);
                    let removed = TASKLIST.write().remove(self.tid);
                    drop(removed);
                    self.ucounts.dec(Ucount::Nproc, 1);
                    // Balance `attach_asleep`'s `Arc::into_raw` reference.
                    crate::task::sched::detach_asleep(&p);
                    drop(p);
                }
            }
        }
        let _cleanup = ParentCleanup {
            parent: Some(parent.clone()),
            tid,
            ucounts,
        };

        // 1. Allocate child while parent still has `no_new_privs == false`
        //    (mirroring `alloc_task_struct`).
        assert!(!parent.no_new_privs());
        let mut child_guard = UnpublishedTask::new(make_test_task(cred, b"tsync-child"));
        if parent.no_new_privs() {
            child_guard.task().set_no_new_privs();
        }
        assert!(!child_guard.task().no_new_privs());

        // 2. Simulate sibling TSYNC installing a filter + setting no_new_privs
        //    on `parent` under `parent`'s `siglock`.
        let filter = SeccompFilter::new(
            alloc::vec![Insn {
                code: classic::RET | classic::K,
                jt: 0,
                jf: 0,
                k: SECCOMP_RET_ALLOW,
            }],
            None,
        )
        .expect("SeccompFilter::new");
        {
            let rcu = crate::sync::rcu::read_lock();
            let g = crate::signal::lock_task_sighand(&parent, &rcu).expect("lock_task_sighand");
            // SAFETY: `g` is `parent`'s `siglock` in this test.
            let old = unsafe { parent.seccomp_filter.replace_locked(filter, &g) };
            assert!(old.is_none());
            parent.set_no_new_privs();
            parent
                .seccomp_mode
                .store(SECCOMP_MODE_FILTER, Ordering::Release);
            drop(g);
            drop(rcu);
        }

        // 3. Run non-thread `fork_signal` as `copy_process` step 6 does.
        let child = child_guard.task_mut();
        let _child_signal = crate::signal::fork_signal(&parent, child, false, false, false, false)
            .expect("fork_signal");

        assert_eq!(child.seccomp_mode(), SECCOMP_MODE_FILTER);
        assert!(!child.seccomp_filter.is_none());
        assert!(
            child.no_new_privs(),
            "child inherited seccomp filter without no_new_privs"
        );
    }
}
