//! Process creation (Linux `kernel/fork.c`): unified `copy_process` for all
//! task creation paths (idle tasks, kernel threads, usermode helpers, boot
//! init PID 1, and `fork`/`clone`/`clone3`/`create_io_thread`), backed by the
//! RAII [`UnpublishedTask`] unwind guard.

use super::current::{Cur, current, current_pt_regs};
use super::sched::{
    self, KthreadClass, TaskContext, attach_asleep, install_boot_init_task, policy_class, set_idle,
    set_kthread_class, wake_up_new_task,
};
use super::tasklist::{TASKLIST, TaskRef, task_ref};
use super::ucount::NprocCharge;
use crate::arch::{ArchPageTable, ContextOps, CpuOps, CurrentArch, SchedArch};
use crate::printkln;
use crate::task::{Cred, Pid, Task, TaskAlloc, TaskInit, TaskInner, TaskKind, Tid};
use crate::uaccess::UserPtr;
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
struct CloneConfig {
    /// Clone flags (CLONE_VM, CLONE_THREAD, etc.)
    flags: u64,
    /// Child's user stack top (required for CLONE_VM, 0: the parent's)
    child_stack: u64,
    /// User address to store parent TID (CLONE_PARENT_SETTID)
    parent_tidptr: u64,
    /// User address to store child TID (CLONE_CHILD_SETTID/CLEARTID)
    child_tidptr: u64,
    /// TLS pointer for child (CLONE_SETTLS)
    tls: u64,
    /// User address to store pidfd (CLONE_PIDFD)
    pidfd_ptr: u64,
    /// Exit signal for child (SIGCHLD for fork; a thread's is
    /// ExitSignal::THREAD whatever this says)
    exit_signal: crate::signal::ExitSignal,
    /// Cgroup file descriptor (CLONE_INTO_CGROUP, clone3 only)
    cgroup_fd: i32,
    /// clone3 set_tid: the child's number in the innermost
    /// `set_tid_size` levels of its pid namespace, its own first
    set_tid: [u32; crate::ns::pid::MAX_PID_NS_LEVEL as usize],
    set_tid_size: usize,
    /// An io thread (`create_io_thread`): the child runs this in the
    /// kernel instead of returning to user mode
    io_thread: Option<crate::task::IoThreadFn>,
}

impl CloneConfig {
    /// No set_tid
    const NO_SET_TID: [u32; crate::ns::pid::MAX_PID_NS_LEVEL as usize] =
        [0; crate::ns::pid::MAX_PID_NS_LEVEL as usize];
}

/// Typed specification for [`copy_process`], unifying idle task, kernel
/// thread, usermode helper, boot init, and `fork`/`clone`/`clone3` creation.
enum CopySpec<'a> {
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
enum PendingSignal {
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
enum PublishMode<'a> {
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
struct UnpublishedTask {
    task: Option<TaskRef>,
    pid: Option<crate::task::pid::NewPid>,
    nproc: Option<NprocCharge>,
    cgroup: Option<crate::cgroup::ForkCg>,
    into_cgroup: Option<Arc<crate::cgroup::Cgroup>>,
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
    fn new(task: TaskRef) -> Self {
        Self {
            task: Some(task),
            pid: None,
            nproc: None,
            cgroup: None,
            into_cgroup: None,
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
    fn task(&self) -> &TaskRef {
        self.task.as_ref().expect("UnpublishedTask: missing task")
    }

    /// Exclusive access to the unpublished, unshared task.
    fn task_mut(&mut self) -> &mut Task {
        Arc::get_mut(self.task.as_mut().expect("UnpublishedTask: missing task"))
            .expect("UnpublishedTask: unlisted task is unshared")
    }

    /// Allocate and attach a kernel stack (`VmStack`); freed automatically
    /// when `self` drops unpublished.
    fn alloc_stack(&mut self) -> KernelResult<u64> {
        let stack = crate::mm::alloc::vmstack::alloc().ok_or(KernelError::OutOfMemory)?;
        let top = stack.top();
        let t = self.task_mut();
        t.kstack_top = top;
        t.se.stack.set(stack);
        Ok(top)
    }

    /// Assign an allocated `Pid` to the unpublished task and arm `NewPid`
    /// rollback until publication.
    fn assign_pid(&mut self, pid: Arc<crate::task::pid::Pid>, is_thread: bool) {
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
    fn set_nproc(&mut self, nproc: NprocCharge) {
        self.nproc = Some(nproc);
    }

    /// Acquire and track a `Ucount::Nproc` charge for `ucounts`.
    fn charge_nproc(&mut self, ucounts: crate::task::UcountsRef) {
        self.nproc = Some(NprocCharge::new(ucounts));
    }

    /// Track a fork signal delay node (unlinked on drop if unpublished).
    fn set_delay(&mut self, delay: crate::signal::ForkDelay) {
        self.delay = Some(delay);
    }

    /// Track a pending descriptor table (installed after publication).
    fn set_files(&mut self, files: Arc<crate::task::fdtable::Files>) {
        self.files = Some(files);
    }

    /// Track a pending filesystem context (shared `users` decremented on drop
    /// if unpublished).
    fn set_fs(&mut self, fs: crate::fs::fsstruct::ForkFs) {
        self.fs = Some(fs);
    }

    /// Borrow the pending `FsStruct`, if any.
    fn fs_ref(&self) -> Option<&crate::fs::FsStruct> {
        self.fs.as_ref().map(|f| f.as_fs())
    }

    /// Track pending signal objects (`Fork` or `Fresh`).
    fn set_signal(&mut self, signal: PendingSignal) {
        self.signal = Some(signal);
    }

    /// Mark the pending fork `SignalStruct` as `SIGNAL_UNKILLABLE` (namespace
    /// init).
    fn set_signal_unkillable(&self) {
        match &self.signal {
            Some(PendingSignal::Fork { signal, .. }) => signal.set_unkillable(),
            Some(PendingSignal::Fresh { signal, .. }) => signal.set_unkillable(),
            None => {}
        }
    }

    /// Track a pending namespace proxy (installed after publication).
    fn set_nsproxy(&mut self, ns: Arc<crate::ns::NsProxy>) {
        self.nsproxy = Some(ns);
    }

    /// Borrow the pending namespace proxy, if any.
    fn nsproxy_ref(&self) -> Option<&Arc<crate::ns::NsProxy>> {
        self.nsproxy.as_ref()
    }

    /// Track a pending I/O context (installed after publication).
    fn set_io_context(&mut self, io: Arc<crate::block::ioprio::IoContext>) {
        self.io_context = Some(io);
    }

    /// Track a reserved `CLONE_PIDFD` slot and file (released on drop if
    /// unpublished).
    fn set_pidfd(&mut self, fd: crate::task::fdtable::UnusedFd, file: crate::fs::FileRef) {
        self.pidfd = Some((fd, file));
    }

    /// Track cgroup admission and controller charges (cancelled on drop if
    /// unpublished).
    fn set_cgroup(&mut self, cg: crate::cgroup::ForkCg) {
        self.cgroup = Some(cg);
    }

    /// Atomically publish the task into `TASKLIST`, the PID hash, signal
    /// group, cgroup, and run queue (according to `mode`), consuming the
    /// unwind guard.
    ///
    /// If any pre-publication check fails (e.g. dead PID namespace or pending
    /// fatal signal on the forking parent), returns `Err` and `Drop` unwinds
    /// every acquired resource cleanly.
    fn publish(mut self, mode: PublishMode<'_>) -> KernelResult<TaskRef> {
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
            self.publish_locked(&mut table, &mode)?;
        }

        // Published in TASKLIST: disarm Drop unwind and finish post-publish
        // resources that take locks outside TASKLIST (cgroup, pidfd, nproc).
        self.published = true;
        let task = self.task.take().expect("UnpublishedTask: missing task");
        self.install_post_publish_resources(&task);
        Self::finish_publish(&task, mode);
        Ok(task)
    }

    fn publish_locked(
        &mut self,
        table: &mut crate::task::tasklist::GlobalTaskTable,
        mode: &PublishMode<'_>,
    ) -> KernelResult<()> {
        if !crate::task::pid::ns_adding(self.task().pid_ns()) {
            return Err(KernelError::OutOfMemory);
        }
        if let PublishMode::Fork { parent, .. } = mode
            && crate::signal::task_fatal_pending(parent)
        {
            return Err(KernelError::Interrupted);
        }

        // --- Point of no return: everything below is infallible ---
        // Install per-task resources (fs, files, nsproxy, io_context) BEFORE
        // making the task visible in `TASKLIST`, so concurrent /proc or
        // signal/ptrace readers never observe a published task with missing
        // resources. None of these fields are populated yet, so nothing is
        // dropped under `TASKLIST`.
        let task = self.task().clone();
        self.install_task_resources(&task);
        match mode {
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
                self.attach_fresh_signal_locked(table, &task);
            }
            PublishMode::InitUser { .. } => {
                table.insert(task.clone());
                if let Some(pid) = self.pid.take() {
                    pid.attached();
                }
                crate::task::pidns::attach_init(table, &task);
                self.attach_fresh_signal_locked(table, &task);
            }
            PublishMode::Fork {
                parent,
                flags,
                trace,
                child_init,
                ..
            } => {
                self.publish_fork_locked(table, &task, parent, *flags, *trace, *child_init);
            }
        }
        Ok(())
    }

    fn attach_fresh_signal_locked(
        &mut self,
        table: &mut crate::task::tasklist::GlobalTaskTable,
        task: &TaskRef,
    ) {
        if let Some(PendingSignal::Fresh {
            sighand,
            signal,
            pgrp,
            session,
            unkillable,
        }) = self.signal.take()
        {
            crate::signal::init_fresh_signal_locked(
                table,
                task,
                sighand,
                signal,
                [pgrp, session],
                unkillable,
            );
        }
    }

    fn publish_fork_locked(
        &mut self,
        table: &mut crate::task::tasklist::GlobalTaskTable,
        task: &TaskRef,
        parent: &Task,
        flags: u64,
        trace: u32,
        child_init: bool,
    ) {
        use crate::task::clone_flags::*;
        if child_init {
            crate::task::pidns::attach_init(table, task);
        }
        if flags & (CLONE_PARENT | CLONE_THREAD) != 0 {
            let cur = table
                .view(parent)
                .map(|v| (v.real_parent().map(task_ref), v.parent_exec_id));
            if let Some((rp, eid)) = cur {
                task.set_parent(rp.as_deref(), table);
                table.inner_mut_of(task).parent_exec_id = eid;
            }
        } else if table.view(parent).is_some() {
            task.set_parent(Some(parent), table);
        }
        table.insert(task.clone());
        if let Some(pid) = self.pid.take() {
            pid.attached();
        }
        if let Some(PendingSignal::Fork { signal, delay }) = self.signal.take() {
            crate::signal::install_fork_signal(table, task, signal, delay);
        }
        if flags & (CLONE_PTRACE | CLONE_UNTRACED) == CLONE_PTRACE || trace != 0 {
            inherit_ptrace_locked(table, parent, task);
        }
        if flags & CLONE_THREAD != 0 {
            crate::signal::stop::join_group_stop(parent, task);
        } else {
            table.link_child(task);
        }
    }

    /// Install task-owned resources under `task.task_lock()` before the task
    /// is inserted into `TASKLIST`.
    fn install_task_resources(&mut self, task: &TaskRef) {
        if let Some(fs) = self.fs.take() {
            fs.install(task);
        }
        if let Some(files) = self.files.take() {
            crate::task::fdtable::init_task_fd(task, files);
        }
        if let Some(ns) = self.nsproxy.take() {
            crate::ns::init_task_ns(task, ns);
        }
        if let Some(io) = self.io_context.take() {
            crate::block::ioprio::set_task_io_context(task, io);
        }
    }

    /// Finish resources that must be committed after `TASKLIST` is dropped
    /// (cgroup post-fork hooks, installing the reserved pidfd, keeping nproc).
    fn install_post_publish_resources(&mut self, task: &TaskRef) {
        if let Some(fc) = self.cgroup.take() {
            fc.post_fork(task);
        }
        if let Some((fd, file)) = self.pidfd.take() {
            fd.install(file);
        }
        if let Some(nproc) = self.nproc.take() {
            nproc.keep();
        }
    }

    fn finish_publish(task: &TaskRef, mode: PublishMode<'_>) {
        use crate::task::clone_flags::*;
        match mode {
            PublishMode::Idle { .. } => unreachable!(),
            PublishMode::Kthread | PublishMode::Umh => {
                attach_asleep(task);
            }
            PublishMode::InitUser { cpu } => {
                install_boot_init_task(cpu, task);
                printkln!("USER_TASK_CREATED: pid={} tid={}", task.pid, task.tid());
            }
            PublishMode::Fork {
                parent,
                flags,
                child_tidptr,
                ..
            } => {
                if flags & CLONE_THREAD != 0 {
                    crate::signal::zap_new_thread(parent, task);
                }
                if flags & CLONE_SYSVSEM != 0 {
                    crate::ipc::sem::clone_task_semundo(parent, task, true);
                }
                install_clone_tid_ptrs(task, task.tid(), flags, child_tidptr);
                parent.clear_flag(crate::task::pf::NPROC_EXCEEDED);
            }
        }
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
    // Threads and CLONE_PARENT siblings stay in their parent's pid/user
    // namespaces: reject CLONE_NEWPID or CLONE_NEWUSER, or a pending
    // unshare(CLONE_NEWPID) (Linux copy_process).
    if flags & (CLONE_THREAD | CLONE_PARENT) != 0 {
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
                        crate::ns::init_user_ns().clone(),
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
                        crate::ns::init_user_ns().clone(),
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
    let keys = crate::keys::keyring::fork_keyrings(&parent_keys, flags & CLONE_THREAD != 0);
    *t.keyrings.get_mut() = keys;
    // Every task, threads included, is charged to its real uid until
    // it is released
    let nproc = NprocCharge::new(cred.ucounts.clone());
    t.cred = super::cred::TaskCred::new(cred);
    if super::ucount::nproc_over(&nproc.ucounts) {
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
        if sched::is_rt_policy(policy) {
            (policy, prio, rt) = (sched::SCHED_NORMAL, sched::DEFAULT_PRIO, 0);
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
/// caller's (fork: child_stack 0), its inherited arch thread state
/// (TLS/GS/IOPL/FP/SIMD via `arch::dup_thread`), and the context its
/// first switch starts from.
fn copy_thread(t: &Task, config: &CloneConfig) -> KernelResult<()> {
    use crate::arch::Arch;
    use crate::task::clone_flags::CLONE_SETTLS;
    let tls = (config.flags & CLONE_SETTLS != 0).then_some(config.tls);
    // Validate CLONE_SETTLS and copy arch thread registers / lazy FP state
    // before touching the child's kernel stack.
    // SAFETY: `t` is our unpublished child, not yet on any run queue.
    unsafe { crate::arch::dup_thread(t, tls)? };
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

/// Stage 1 of [`copy_process`]: validate caller arguments before allocating.
fn validate_copy_spec(spec: &CopySpec<'_>) -> KernelResult<()> {
    match spec {
        CopySpec::Kthread { cpu, .. } => {
            if !sched::cpu_has_scheduler(*cpu) {
                return Err(KernelError::InvalidArgument);
            }
        }
        CopySpec::Fork { config, .. } => clone_flags_ok(config, &current())?,
        CopySpec::Idle { .. } | CopySpec::Umh { .. } | CopySpec::InitUser(_) => {}
    }
    Ok(())
}

/// Stage 5 of [`copy_process`]: credentials, keyrings, RLIMIT_NPROC charge, and
/// scheduling class/priority inheritance.
fn setup_creds_and_sched(guard: &mut UnpublishedTask, spec: &CopySpec<'_>) -> KernelResult<()> {
    match spec {
        CopySpec::Idle { .. } => set_kthread_class(&guard.task().se, KthreadClass::Idle),
        CopySpec::Kthread { class, .. } => set_kthread_class(&guard.task().se, *class),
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
    Ok(())
}

/// Stage 6a of [`copy_process`]: initialize fresh resources for UMH or PID 1.
fn init_fresh_resources(
    guard: &mut UnpublishedTask,
    fs: Option<Arc<crate::fs::FsStruct>>,
    pgid: u64,
    sid: u64,
    unkillable: bool,
) -> KernelResult<()> {
    guard.set_files(crate::task::fdtable::try_create_empty_fd_table()?);
    if let Some(fs) = fs {
        guard.set_fs(crate::fs::fsstruct::ForkFs::owned(fs));
    }
    guard.set_signal(PendingSignal::Fresh {
        sighand: try_arc(crate::signal::SigHand::new())?,
        signal: crate::signal::SignalStruct::alloc()?,
        pgrp: crate::task::pid::find_pgrp(crate::ns::init_pid_ns(), pgid),
        session: crate::task::pid::find_pgrp(crate::ns::init_pid_ns(), sid),
        unkillable,
    });
    guard.set_nsproxy(crate::ns::init_nsproxy().clone());
    Ok(())
}

/// Stage 6b of [`copy_process`]: copy or share parent resources for fork/clone.
fn copy_fork_resources(guard: &mut UnpublishedTask, config: &CloneConfig) -> KernelResult<()> {
    use crate::task::clone_flags::*;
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
    if let Some(func) = config.io_thread.clone() {
        init_io_worker_task(t, me.tid(), func);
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
    // Resolve CLONE_INTO_CGROUP before fork_nsproxy so CLONE_NEWCGROUP roots
    // the new cgroup namespace at the target cgroup (Linux ef2c41cf38a7).
    let into_cgroup = if config.flags & CLONE_INTO_CGROUP != 0 {
        Some(crate::cgroup::cgroupfs::cgroup_from_fd(config.cgroup_fd)?)
    } else {
        None
    };
    let child_user_ns = guard.task().cred_arc().user_ns();
    let child_ns = crate::ns::fork_nsproxy(
        config.flags,
        &child_user_ns,
        guard.fs_ref(),
        into_cgroup.as_ref(),
    )?;
    guard.into_cgroup = into_cgroup;
    if let Some(inner) = guard.task_mut().inner.get_mut() {
        inner.user_ns = Some(crate::ns::NsActive::new_initial(child_user_ns));
    }
    guard.set_nsproxy(child_ns);
    if let Some(io) = crate::block::ioprio::fork_io(config.flags & CLONE_IO != 0)? {
        guard.set_io_context(io);
    }
    Ok(())
}

/// Stage 6 of [`copy_process`]: per-process or shared files, fs, signals, mm,
/// nsproxy, and io_context.
fn copy_resources(guard: &mut UnpublishedTask, spec: &CopySpec<'_>) -> KernelResult<()> {
    match spec {
        CopySpec::Idle { .. } | CopySpec::Kthread { .. } => Ok(()),
        CopySpec::Umh { .. } => {
            let fs = crate::fs::FsStruct::new_init_root().ok_or(KernelError::NotFound)?;
            init_fresh_resources(guard, Some(fs), 0, 0, false)
        }
        CopySpec::InitUser(cfg) => init_fresh_resources(
            guard,
            crate::fs::FsStruct::new_root(),
            cfg.pgid,
            cfg.sid,
            true,
        ),
        CopySpec::Fork { config, .. } => copy_fork_resources(guard, config),
    }
}

/// Stage 7 of [`copy_process`]: execution context (kernel thread entry or user
/// TrapFrame/TLS/FPU).
fn setup_exec_context(guard: &mut UnpublishedTask, spec: &CopySpec<'_>) -> KernelResult<()> {
    match spec {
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
        CopySpec::Fork { config, .. } => copy_thread(guard.task(), config)?,
    }
    Ok(())
}

/// Stage 8 of [`copy_process`]: PID allocation, `CLONE_PIDFD`, and cgroup
/// admission. Returns `true` if the new task is a PID namespace's init.
fn assign_pid_and_cgroup(guard: &mut UnpublishedTask, spec: &CopySpec<'_>) -> KernelResult<bool> {
    use crate::task::clone_flags::*;
    match spec {
        CopySpec::Idle { .. } => Ok(false),
        CopySpec::Kthread { .. } => {
            let pid = crate::task::pid::alloc_pid(crate::ns::init_pid_ns())?;
            guard.assign_pid(pid, false);
            Ok(false)
        }
        CopySpec::Umh { .. } => {
            let pid = crate::task::pid::alloc_pid(crate::ns::init_pid_ns())?;
            guard.assign_pid(pid, false);
            if let Some(fc) = crate::cgroup::can_fork_root() {
                guard.set_cgroup(fc);
            }
            Ok(false)
        }
        CopySpec::InitUser(_) => {
            let pid = crate::task::pid::alloc_pid_nr(crate::ns::init_pid_ns(), &[1]).inspect_err(
                |e| {
                    if *e == KernelError::AlreadyExists {
                        printkln!("init: pid 1 taken");
                    }
                },
            )?;
            guard.assign_pid(pid, false);
            if let Some(fc) = crate::cgroup::can_fork_root() {
                guard.set_cgroup(fc);
            }
            Ok(true)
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
            let into_cgroup = guard.into_cgroup.take();
            if let Some(fc) = crate::cgroup::can_fork(into_cgroup, is_thread)? {
                guard.set_cgroup(fc);
            }
            Ok(is_init)
        }
    }
}

/// Unified Linux-shaped `copy_process` entry point for ALL task creation:
/// idle tasks, kernel threads, usermode helpers, boot init PID 1, and
/// `fork`/`clone`/`clone3`/`create_io_thread`.
///
/// Every acquired resource is tracked inside an [`UnpublishedTask`] guard; any
/// error at any stage unwinds automatically on drop without manual rollback
/// ladders.
fn copy_process(spec: CopySpec<'_>) -> KernelResult<TaskRef> {
    use crate::task::clone_flags::CLONE_THREAD;

    validate_copy_spec(&spec)?;

    let fork_delay = if let CopySpec::Fork { config, .. } = &spec {
        Some(crate::signal::fork_signals_begin(
            &current(),
            config.flags & CLONE_THREAD != 0,
        )?)
    } else {
        None
    };

    let mut guard = alloc_task_struct(&spec)?;
    if let Some(delay) = fork_delay {
        guard.set_delay(delay);
    }
    if !matches!(spec, CopySpec::InitUser(_)) {
        guard.alloc_stack()?;
    }

    setup_creds_and_sched(&mut guard, &spec)?;
    copy_resources(&mut guard, &spec)?;
    setup_exec_context(&mut guard, &spec)?;
    let child_init = assign_pid_and_cgroup(&mut guard, &spec)?;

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
fn do_clone(config: CloneConfig) -> KernelResult<Tid> {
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

/// Configure a `PF_IO_WORKER` child thread (blocked signals + comm name)
/// before publication so no concurrent ptrace or signal sender sees it
/// unconfigured.
fn init_io_worker_task(child_task: &mut Task, current_tid: Tid, func: crate::task::IoThreadFn) {
    child_task.io_thread.call_once(|| func);
    child_task.set_flag(crate::task::pf::IO_WORKER);
    let mut keep = crate::signal::SigSet::new();
    keep.add(crate::signal::SIGKILL);
    keep.add(crate::signal::SIGSTOP);
    child_task.sig.get_mut().blocked = crate::signal::SigSet::from_bits(!keep.bits());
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
    let fd = crate::task::fdtable::get_unused_fd_flags(crate::task::FD_CLOEXEC)?;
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
    super::exit::do_exit(0)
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

/// sys_clone - create a new thread or process
///
/// `child_stack` is the child's stack pointer (0: the caller's own
/// value). `parent_tidptr` takes the child's tid
/// (CLONE_PARENT_SETTID) or its pidfd (CLONE_PIDFD). `arg3` and `arg4`
/// are the child tid pointer (CLONE_CHILD_SETTID, CLONE_CHILD_CLEARTID)
/// and the TLS value (CLONE_SETTLS), in the architecture's order
/// (`CLONE_BACKWARDS`).
///
/// The child gets a copy of the caller's user registers (its pt_regs)
/// and returns 0; the caller gets the child's tid.
pub fn sys_clone(
    flags: u64,
    child_stack: u64,
    parent_tidptr: UserPtr<i32>,
    arg3: u64,
    arg4: u64,
) -> KernelResult<i64> {
    let (child_tidptr, tls): (UserPtr<i32>, u64) = if crate::arch::CLONE_BACKWARDS {
        (UserPtr::new(arg4), arg3)
    } else {
        (UserPtr::new(arg3), arg4)
    };
    // Legacy clone() only takes the low 32 flag bits (kernel/fork.c:
    // lower_32_bits(clone_flags)); higher flags such as CLONE_CLEAR_SIGHAND
    // are only reachable through clone3().
    let flags = flags & 0xffff_ffff;

    // exit_signal: the low 8 bits of flags (CSIGNAL), as given (Linux
    // kernel_clone checks no legacy clone's)
    let exit_signal = crate::signal::ExitSignal::csignal(flags as u8);

    // CLONE_PIDFD stores the pidfd at parent_tid (Linux sys_clone: one
    // pointer for both), so CLONE_PARENT_SETTID with it is EINVAL
    // (kernel_clone)
    use super::clone_flags::{CLONE_PARENT_SETTID, CLONE_PIDFD};
    let pidfd_ptr = if flags & CLONE_PIDFD != 0 {
        if flags & CLONE_PARENT_SETTID != 0 {
            return Err(KernelError::InvalidArgument);
        }
        parent_tidptr.addr()
    } else {
        0
    };

    clone(CloneConfig {
        flags: flags & !0xff, // Remove signal bits from flags
        child_stack,
        parent_tidptr: parent_tidptr.addr(),
        child_tidptr: child_tidptr.addr(),
        tls,
        pidfd_ptr,
        exit_signal,
        cgroup_fd: -1, // CLONE_INTO_CGROUP only supported via clone3
        set_tid: CloneConfig::NO_SET_TID,
        set_tid_size: 0,
        io_thread: None,
    })
}

/// Create the task described by `config` (do_clone with the global
/// frame allocator): the child's tid
fn clone(config: CloneConfig) -> KernelResult<i64> {
    Ok(do_clone(config)? as i64)
}

/// sys_fork - create a new process with a copy of the caller's address
/// space. Returns the child's pid to the caller, 0 in the child.
pub fn sys_fork() -> KernelResult<i64> {
    // fork() is clone() with no CLONE_* flags and child_stack = 0 (inherit parent stack)
    clone(CloneConfig {
        flags: 0,       // No sharing flags = fork semantics
        child_stack: 0, // 0 = inherit parent's stack pointer
        parent_tidptr: 0,
        child_tidptr: 0,
        tls: 0,
        pidfd_ptr: 0,
        exit_signal: crate::signal::ExitSignal::SIGCHLD, // fork sends SIGCHLD on exit
        cgroup_fd: -1,
        set_tid: CloneConfig::NO_SET_TID,
        set_tid_size: 0,
        io_thread: None,
    })
}

/// sys_vfork - create a child process and block until it exec()s or _exit()s
///
/// vfork() is similar to fork() but:
/// 1. The child shares the parent's address space (CLONE_VM)
/// 2. The parent is suspended until the child calls exec() or _exit()
///
/// The user-space contract (not a Rust one):
/// The child MUST NOT:
/// - Return from the function containing vfork()
/// - Modify any data except the vfork() return value
/// - Call exit() (only _exit() is safe)
///
/// Returns the child's pid to the caller once the child has exec'd or
/// exited, 0 in the child.
pub fn sys_vfork() -> KernelResult<i64> {
    use super::clone_flags::{CLONE_VFORK, CLONE_VM};

    // vfork() = clone(CLONE_VM | CLONE_VFORK, parent_stack)
    // Child shares address space and parent blocks until child exec()s or _exit()s
    clone(CloneConfig {
        flags: CLONE_VM | CLONE_VFORK,
        child_stack: current_pt_regs().sp(), // the parent's (CLONE_VM needs one)
        parent_tidptr: 0,
        child_tidptr: 0,
        tls: 0,
        pidfd_ptr: 0,
        exit_signal: crate::signal::ExitSignal::SIGCHLD, // vfork sends SIGCHLD on exit
        cgroup_fd: -1,
        set_tid: CloneConfig::NO_SET_TID,
        set_tid_size: 0,
        io_thread: None,
    })
}

/// sys_set_tid_address - Set pointer for thread ID clearing on exit
///
/// Sets the `clear_child_tid` address for the calling thread. When the thread
/// exits:
/// 1. The kernel writes 0 to this address
/// 2. The kernel performs futex(FUTEX_WAKE, 1) on this address
///
/// This mechanism is used by pthread libraries to implement thread joining.
/// The thread library stores a futex here and the parent waits on it.
///
/// Returns the caller's thread ID.
pub fn sys_set_tid_address(tidptr: UserPtr<i32>) -> i64 {
    let me = current();
    me.with_private_mut(|p| p.clear_child_tid = tidptr.addr());
    i64::from(crate::task::pid::vnr(me.tid()))
}

// clone3 syscall - Modern extensible process/thread creation

/// clone_args structure for clone3 syscall (matches Linux struct clone_args)
///
/// The structure is versioned by size, allowing future extensions.
/// Fields are 64-bit aligned as required by Linux ABI.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct CloneArgs {
    /// Clone flags (CLONE_* constants, except CSIGNAL bits)
    pub flags: u64,
    /// File descriptor for pidfd (CLONE_PIDFD)
    pub pidfd: u64,
    /// Address to store child TID in child's memory (CLONE_CHILD_SETTID)
    pub child_tid: u64,
    /// Address to store child TID in parent's memory (CLONE_PARENT_SETTID)
    pub parent_tid: u64,
    /// Exit signal for child (replaces low bits of clone() flags)
    pub exit_signal: u64,
    /// Lowest address of the stack (stack grows down on x86/arm)
    pub stack: u64,
    /// Size of the stack in bytes
    pub stack_size: u64,
    /// TLS pointer for child (CLONE_SETTLS)
    pub tls: u64,
    /// The child's pid in each innermost level (an array of pid_t)
    pub set_tid: u64,
    /// Size of set_tid array
    pub set_tid_size: u64,
    /// The cgroup's directory fd (CLONE_INTO_CGROUP)
    pub cgroup: u64,
}

crate::pod!(CloneArgs {
    flags,
    pidfd,
    child_tid,
    parent_tid,
    exit_signal,
    stack,
    stack_size,
    tls,
    set_tid,
    set_tid_size,
    cgroup,
});

/// Size of clone_args version 0 (flags through tls)
const CLONE_ARGS_SIZE_VER0: usize = 64;
/// Size of clone_args version 2 (adds cgroup)
const CLONE_ARGS_SIZE_VER2: usize = 88;

/// Signal mask for exit signal
const CSIGNAL: u64 = 0x000000ff;

/// sys_clone3 - create a new process or thread from a `struct
/// clone_args` of `size` bytes (versioned by its size). Returns the
/// child's pid or tid to the caller, 0 in the child.
pub fn sys_clone3(uargs: UserPtr<CloneArgs>, size: u64) -> KernelResult<i64> {
    use crate::uaccess::copy_struct_from_user;

    // Linux clone3: more than a page is E2BIG, less than VER0 EINVAL
    if size > crate::mm::PAGE_SIZE {
        return Err(KernelError::ArgListTooLong);
    }
    if size < CLONE_ARGS_SIZE_VER0 as u64 {
        return Err(KernelError::InvalidArgument);
    }
    // A larger struct than this kernel's must be zero past it (E2BIG)
    let args = match copy_struct_from_user::<CloneArgs>(uargs.addr(), size as usize) {
        Ok(a) => a,
        Err(None) => return Err(KernelError::ArgListTooLong),
        Err(Some(_)) => return Err(KernelError::BadAddress),
    };

    // Validate clone3-specific constraints

    // Reject CSIGNAL bits (0x00..=0xff, including unsupported CLONE_NEWTIME),
    // legacy CLONE_DETACHED, and any unknown flag bits (Linux clone3_args_valid).
    const CLONE3_VALID_FLAGS: u64 = super::clone_flags::CLONE_VM
        | super::clone_flags::CLONE_FS
        | super::clone_flags::CLONE_FILES
        | super::clone_flags::CLONE_SIGHAND
        | super::clone_flags::CLONE_PIDFD
        | super::clone_flags::CLONE_PTRACE
        | super::clone_flags::CLONE_VFORK
        | super::clone_flags::CLONE_PARENT
        | super::clone_flags::CLONE_THREAD
        | super::clone_flags::CLONE_SYSVSEM
        | super::clone_flags::CLONE_SETTLS
        | super::clone_flags::CLONE_PARENT_SETTID
        | super::clone_flags::CLONE_CHILD_CLEARTID
        | super::clone_flags::CLONE_UNTRACED
        | super::clone_flags::CLONE_CHILD_SETTID
        | super::clone_flags::CLONE_IO
        | super::clone_flags::CLONE_CLEAR_SIGHAND
        | super::clone_flags::CLONE_INTO_CGROUP
        | crate::ns::CLONE_NS_FLAGS;
    if args.flags & !CLONE3_VALID_FLAGS != 0 {
        return Err(KernelError::InvalidArgument);
    }

    // exit_signal: CSIGNAL bits only, then a signal or 0 (Linux
    // copy_clone_args_from_user, clone3_args_valid: valid_signal)
    if (args.exit_signal & !CSIGNAL) != 0 || args.exit_signal > u64::from(crate::signal::NSIG) {
        return Err(KernelError::InvalidArgument);
    }
    // 0..=NSIG: fits the CSIGNAL byte
    let exit_signal = crate::signal::ExitSignal::csignal(args.exit_signal as u8);

    // CLONE_INTO_CGROUP requires cgroup fd in 0..=i32::MAX and VER2 size
    let cgroup_fd = if (args.flags & super::clone_flags::CLONE_INTO_CGROUP) != 0 {
        if size < CLONE_ARGS_SIZE_VER2 as u64 || args.cgroup > i32::MAX as u64 {
            return Err(KernelError::InvalidArgument);
        }
        args.cgroup as i32
    } else {
        -1
    };

    // set_tid: at most MAX_PID_NS_LEVEL numbers, a pointer exactly
    // when a size (EINVAL), copied in now (EFAULT); checked against the
    // child's namespace at clone (Linux copy_clone_args_from_user)
    let size_ok = args.set_tid_size <= u64::from(crate::ns::pid::MAX_PID_NS_LEVEL);
    if !size_ok || (args.set_tid == 0) != (args.set_tid_size == 0) {
        return Err(KernelError::InvalidArgument);
    }
    let n = args.set_tid_size as usize;
    let mut set_tid = CloneConfig::NO_SET_TID;
    if n > 0 {
        let mut b = [0u8; 4 * crate::ns::pid::MAX_PID_NS_LEVEL as usize];
        crate::uaccess::copy_from_user(&mut b[..n * 4], args.set_tid, n * 4)?;
        for (t, c) in set_tid.iter_mut().zip(b[..n * 4].as_chunks::<4>().0) {
            *t = u32::from_ne_bytes(*c);
        }
    }

    // Validate stack - if stack is provided, stack_size must also be provided
    if args.stack != 0 && args.stack_size == 0 {
        return Err(KernelError::InvalidArgument);
    }
    if args.stack == 0 && args.stack_size != 0 {
        return Err(KernelError::InvalidArgument);
    }

    // The pidfd and the parent's tid cannot share one place (Linux
    // kernel_clone)
    let both = super::clone_flags::CLONE_PIDFD | super::clone_flags::CLONE_PARENT_SETTID;
    if args.flags & both == both && args.pidfd == args.parent_tid {
        return Err(KernelError::InvalidArgument);
    }

    // CLONE_THREAD or CLONE_PARENT cannot have exit_signal
    let clone_thread = super::clone_flags::CLONE_THREAD;
    let clone_parent = super::clone_flags::CLONE_PARENT;
    if (args.flags & (clone_thread | clone_parent)) != 0 && args.exit_signal != 0 {
        return Err(KernelError::InvalidArgument);
    }

    // Calculate actual child stack pointer
    // clone3 provides stack base and size; we need to compute the stack top
    let child_stack = if args.stack != 0 {
        // Stack grows down, so stack top = stack + stack_size
        args.stack.wrapping_add(args.stack_size)
    } else {
        0 // Inherit parent stack (for fork-like behavior)
    };

    clone(CloneConfig {
        flags: args.flags,
        child_stack,
        parent_tidptr: args.parent_tid,
        child_tidptr: args.child_tid,
        tls: args.tls,
        pidfd_ptr: args.pidfd,
        exit_signal,
        cgroup_fd,
        set_tid,
        set_tid_size: n,
        io_thread: None,
    })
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
        let ns = crate::ns::init_pid_ns();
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
        let ns = crate::ns::init_pid_ns();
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
            crate::ns::PidNamespace::clone_ns(crate::ns::init_pid_ns(), crate::ns::init_user_ns())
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
        assert!(crate::task::pid::find_pid(crate::ns::init_pid_ns(), root_nr).is_none());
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

        let ns = crate::ns::init_pid_ns();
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
