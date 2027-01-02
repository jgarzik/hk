//! Per-process `SignalStruct` (mirrors Linux `struct signal_struct`),
//! thread-group exit state, and task signal-group accessors.

use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use crate::sync::IrqSpinlock;
use crate::sync::Spinlock;
use crate::task::Task;
use crate::util::error::KernelError;

use super::*;

// SignalStruct - Per-Process Structure (mirrors Linux signal_struct)

use crate::task::rlimit::{RLIM_NLIMITS, RLimit};

/// Non-CPU-time resource usage counters accumulated across exited threads
/// and reaped children (Linux `signal_struct::{min_flt,maj_flt,inblock,
/// oublock,nvcsw,nivcsw,maxrss}` and `c*` counterparts).
#[derive(Clone, Copy, Default)]
pub struct RusageCounters {
    pub min_flt: u64,
    pub maj_flt: u64,
    pub inblock: u64,
    pub oublock: u64,
    pub nvcsw: u64,
    pub nivcsw: u64,
    /// Peak resident set size in 4 KiB pages
    pub maxrss: u64,
}

impl RusageCounters {
    /// Accumulate `other` into `self` (summing counts and taking peak `maxrss`).
    pub fn accumulate(&mut self, other: Self) {
        self.min_flt = self.min_flt.wrapping_add(other.min_flt);
        self.maj_flt = self.maj_flt.wrapping_add(other.maj_flt);
        self.inblock = self.inblock.wrapping_add(other.inblock);
        self.oublock = self.oublock.wrapping_add(other.oublock);
        self.nvcsw = self.nvcsw.wrapping_add(other.nvcsw);
        self.nivcsw = self.nivcsw.wrapping_add(other.nivcsw);
        self.maxrss = self.maxrss.max(other.maxrss);
    }
}

/// Per-process signal structure (mirrors Linux signal_struct)
///
/// This structure is shared by all threads in a thread group (CLONE_THREAD).
/// It contains:
/// - Resource limits (rlimits)
/// - Future: Process-wide signal state, group exit state, etc.
///
/// Protected by IrqSpinlock for access from interrupt context.
///
/// # Linux Compatibility
///
/// Linux stores rlimits in `signal_struct->rlim[RLIM_NLIMITS]`. We mirror
/// this exactly so that:
/// - Threads share rlimits (because they share SignalStruct via Arc)
/// - Fork creates independent rlimits copies (deep clone)
/// - prlimit64 can modify limits for the whole thread group
pub struct SignalStruct {
    /// Resource limits for this process
    rlim: IrqSpinlock<[RLimit; RLIM_NLIMITS]>,
    /// Linux signal->cred_guard_mutex (sleeping, thread context only,
    /// outermost): held by exec from its first check until the new
    /// image is in place, and by ptrace attach around its decision
    cred_guard: crate::sync::Mutex<()>,
    /// Linux signal->exec_update_lock (sleeping RwSem, thread context
    /// only, just inside cred_guard): exec holds it for writing while it
    /// installs the new mm, name and dumpability; the mm_access checks
    /// (process_vm, /proc/<pid> mm files, stat) for reading around their
    /// decision and the mm they take
    exec_update: crate::sync::RwSem,
    /// Group exit state (Linux SIGNAL_GROUP_EXIT + group_exit_code, and
    /// group_exec_task): 0, GROUP_EXIT | wait status, or GROUP_EXEC |
    /// the exec'ing tid. Changed by compare-and-swap only, no lock.
    group_exit: AtomicU64,
    /// The timer_create timers (Linux signal->posix_timers): spin,
    /// thread context only
    pub posix_timers: Spinlock<crate::time::posix_timer::PosixTimerRegistry>,
    /// The interval timers (Linux signal->real_timer, signal->it[]),
    /// made with the SignalStruct, so setitimer cannot fail
    pub itimers: crate::time::posix_timer::ITimers,
    /// The group leader's struct pid (Linux signal->pids[PIDTYPE_TGID]),
    /// whom ITIMER_REAL signals and by which getppid and /proc number
    /// a parent: set under TASKLIST's write lock when the group's first
    /// task is attached (fork, the global init), cleared there when the
    /// group is released (its leader's `remove`, Linux __unhash_process
    /// detach_pid(PIDTYPE_TGID)), the reference dropped a grace period
    /// later; read under RCU. An exec by another thread keeps it (that
    /// thread takes the leader's pid, exchange_tids).
    pub leader_pid: crate::sync::rcu::RcuLockedArc<
        crate::task::pid::Pid,
        crate::task::tasklist::GlobalTaskTable,
    >,
    /// The group's process group and session (Linux
    /// signal->pids[PIDTYPE_PGID, PIDTYPE_SID]), the only record of
    /// either: set under TASKLIST's write lock when the group's first
    /// task is attached (fork inherits its creator's, the global init
    /// gets the boot ones), replaced there by setpgid and setsid, and
    /// cleared there when the group is released (its leader's `remove`,
    /// Linux __unhash_process detach_pid(PIDTYPE_PGID, PIDTYPE_SID));
    /// the replaced reference dropped a grace period later (Linux
    /// free_pid -> delayed_put_pid); read under TASKLIST or RCU
    pub pgrp: crate::sync::rcu::RcuLockedArc<
        crate::task::pid::Pid,
        crate::task::tasklist::GlobalTaskTable,
    >,
    pub session: crate::sync::rcu::RcuLockedArc<
        crate::task::pid::Pid,
        crate::task::tasklist::GlobalTaskTable,
    >,
    /// Its threads waiting in wait4/waitid (Linux
    /// signal->wait_chldexit): woken by a child's or tracee's exit,
    /// stop or continue notice (`notify::wake_up_parent`, Linux
    /// __wake_up_parent), under TASKLIST as Linux holds tasklist_lock
    pub wait_chldexit: crate::sync::waitqueue::WaitQueue,
    /// Threads not yet exiting (Linux signal->live): +1 at each
    /// CLONE_THREAD, -1 in a thread's exit once its signals are dealt
    /// with (`thread_exiting`); the thread that takes it to 0 is the
    /// group's last (group_dead)
    live: AtomicU32,
    /// Threads that have not entered their exit (Linux
    /// signal->quick_threads): +1 at each CLONE_THREAD, -1 first thing
    /// in a thread's exit, under siglock as `shared`; the thread that
    /// takes it to 0 with no group exit under way makes its status the
    /// group's (`sync_exit`)
    quick: crate::sync::InstanceCell<u32, SigHand>,
    /// CPU time (ns) of the group's threads already gone (Linux
    /// signal->utime, stime, sum_sched_runtime): added when one leaves
    /// the group, under TASKLIST's write lock; read under its read lock
    dead_times: crate::task::TableCell<crate::task::sched::cputime::TaskCputime>,
    /// CPU time (ns) of reaped children and theirs (Linux
    /// signal->cutime/cstime): updated under TASKLIST's write lock and
    /// read under its read lock
    child_times: crate::task::TableCell<(u64, u64)>,
    /// Non-time rusage counters of exited threads in this group, updated
    /// under TASKLIST's write lock and read under its read lock
    dead_rusage: crate::task::TableCell<RusageCounters>,
    /// Non-time rusage counters of reaped children and theirs (Linux
    /// signal->cmin_flt..cmaxrss), updated under TASKLIST's write lock
    child_rusage: crate::task::TableCell<RusageCounters>,
    /// Peak RSS (pages) folded in on `exit_mm` / `exec_replace_image`
    maxrss: AtomicU64,
    /// Process CPU timers' state (Linux signal->cputimer)
    pub cputimer: crate::time::cpu_timer::GroupCputimer,
    /// The group's utime/stime last reported, adjusted (Linux
    /// signal->prev_cputime)
    pub prev_cputime: crate::task::sched::cputime::PrevCputime,
    /// The group's pending signals (Linux signal->shared_pending, and
    /// curr_target, multiprocess): under the siglock of the table its
    /// threads name (the cell's owner, moved with `threads`)
    shared: crate::sync::InstanceCell<GroupPending, SigHand>,
    /// Its threads (Linux signal->thread_head, their `thread_node`), one
    /// strong reference each: changed under TASKLIST's write lock and
    /// the siglock of the table they all name (the cell's owner, moved
    /// by exec's unshare), walked under either (`GlobalTaskTable::
    /// threads`, [`SignalStruct::threads`]). A task joins in the section
    /// that lists it (fork) or names its group (the global init) and
    /// leaves at release (`unhash`)
    pub threads: crate::sync::LockedByBoth<
        crate::util::list::OwnedList<crate::task::ThreadNode>,
        crate::task::tasklist::GlobalTaskTable,
        SigHand,
    >,
    /// Job-control state (Linux signal->flags' stop bits,
    /// group_stop_count, group_exit_code): under the siglock of the
    /// table its threads name, as `shared`
    pub jobctl: crate::sync::InstanceCell<stop::GroupStop, SigHand>,
    /// Interval timers whose signal was ignored, waiting for the action
    /// to stop ignoring it (Linux signal->ignored_posix_timers), one
    /// reference each: under siglock, as `shared`
    ignored_timers: crate::sync::InstanceCell<
        crate::util::list::OwnedList<crate::time::posix_timer::IgnoredAdapter>,
        SigHand,
    >,
    /// PR_SET_CHILD_SUBREAPER (Linux signal->is_child_subreaper): the
    /// process adopts its descendants' orphans; set by any thread via
    /// atomic store, read lock-free by `PR_GET_CHILD_SUBREAPER` and
    /// `find_reaper`. Not inherited by fork.
    subreaper: AtomicBool,
    /// The group is a pid namespace's init and takes no signal whose
    /// action is SIG_DFL from its namespace (Linux SIGNAL_UNKILLABLE):
    /// set before the group is visible, cleared once and for good when
    /// the kernel forces such a signal on it (force_sig_info_to_task).
    /// A monotonic flag no other state is ordered with: an atomic.
    unkillable: AtomicBool,
    /// The process's controlling tty and the group of one a hangup took
    /// (Linux signal->tty, signal->tty_old_pgrp, under siglock): spin
    /// leaf, thread context, under TASKLIST when held
    pub ctty: Spinlock<crate::tty::jobctrl::Ctty>,
    /// Packed `(oom_score_adj: i16, oom_score_adj_min: i16)` in low/high 16 bits
    /// (Linux signal->oom_score_adj, signal->oom_score_adj_min); lock-free atomic.
    oom_score_adj: core::sync::atomic::AtomicU32,
    /// Address space marked as an OOM victim (Linux signal->oom_mm): set by
    /// `mark_oom_victim` under `OOM_LOCK` so concurrent OOMs wait until
    /// `exit_mmap()` finishes freeing pages and sets `MMF_OOM_SKIP`, even
    /// after `SIGKILL` is dequeued and `exit_mm()` drops `mm_users` to 0.
    /// Spin leaf, thread context; read by the page allocator's slowpath
    /// with no other lock held (`oom_kill::current_is_victim`).
    oom_mm: Spinlock<Option<Arc<crate::mm::Mm>>>,
}

const GROUP_EXIT: u64 = 1 << 63;
const GROUP_EXEC: u64 = 1 << 62;

/// Where a thread group is in its exit
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GroupExit {
    /// Running
    None,
    /// Every thread dies with this wait status (Linux SIGNAL_GROUP_EXIT)
    Exit(i32),
    /// Thread `Tid`'s exec ends the others (Linux group_exec_task)
    Exec(Tid),
}

/// A thread group's exec_update_lock held for reading, until dropped
pub struct ExecUpdateRead(
    Option<Arc<SignalStruct>>,
    core::marker::PhantomData<*const ()>,
);

impl ExecUpdateRead {
    /// Take task `t`'s (none once it is reaped or for a task without a
    /// SignalStruct)
    pub fn lock(t: &Task) -> Self {
        let s = t.signal().cloned();
        if let Some(s) = &s {
            s.exec_update.down_read();
        }
        Self(s, core::marker::PhantomData)
    }
}

impl Drop for ExecUpdateRead {
    fn drop(&mut self) {
        if let Some(s) = &self.0 {
            // SAFETY: taken in ExecUpdateRead::lock by this task
            unsafe { s.exec_update.up_read() };
        }
    }
}

impl CredGuard {
    /// Run `f` with this thread group's exec_update_lock held for
    /// writing (exec only, inside its cred_guard)
    pub fn exec_update<R>(&self, f: impl FnOnce() -> R) -> R {
        let Some(s) = &self.0 else {
            return f();
        };
        let _g = s.exec_update.write();
        f()
    }
}

/// A thread group's cred_guard_mutex, held until dropped
pub struct CredGuard(
    Option<Arc<SignalStruct>>,
    core::marker::PhantomData<*const ()>,
);

impl CredGuard {
    /// Take task `t`'s (none once it is reaped or for a task without a
    /// SignalStruct), sleeping interruptibly (Linux prepare_bprm_creds,
    /// ptrace_attach): a thread waiting here while its group's exec
    /// waits in de_thread for it to die must see the SIGKILL. A signal
    /// gives ERESTARTNOINTR (the syscall restarts once the signal is
    /// handled).
    pub fn lock(t: &Task) -> Result<Self, crate::util::error::KernelError> {
        let s = t.signal().cloned();
        if let Some(s) = &s {
            s.cred_guard
                .lock_raw_interruptible()
                .map_err(|_| crate::util::error::KernelError::RestartNoIntr)?;
        }
        Ok(Self(s, core::marker::PhantomData))
    }
}

impl Drop for CredGuard {
    fn drop(&mut self) {
        if let Some(s) = &self.0 {
            // SAFETY: taken in CredGuard::lock by this task
            unsafe { s.cred_guard.unlock_raw() };
        }
    }
}

impl SignalStruct {
    /// A new SignalStruct with the global init's rlimits (Linux
    /// INIT_RLIMITS as fork_init leaves them), its itimers included;
    /// ENOMEM
    pub fn alloc() -> Result<Arc<Self>, KernelError> {
        let a = crate::util::kalloc::try_arc_uninit::<Self>()?;
        Ok(Self::owned(Self::init(a)))
    }

    /// Fill the new block `a` in place (the struct is large: built on
    /// the stack it cost fork ~3 KB of frame on arm64, as Inode::alloc)
    fn init(mut a: Arc<core::mem::MaybeUninit<Self>>) -> Arc<Self> {
        let p = Arc::get_mut(&mut a)
            .expect("SignalStruct: a new Arc is unshared")
            .as_mut_ptr();
        // SAFETY: `p` is the new block, unshared, valid for writes; it
        // stays in this Arc (never moved) and `owned` runs before it is
        // shared (ITimers::new's contract)
        unsafe { Self::init_at(p) };
        // SAFETY: `init_at` wrote every field
        unsafe { a.assume_init() }
    }

    /// Its itimers pointed at it, in its Arc
    fn owned(s: Arc<Self>) -> Arc<Self> {
        s.itimers.own(Arc::as_ptr(&s));
        s
    }

    /// Its group's first task, with pid `pid`, is being attached
    /// (TASKLIST held for writing)
    pub(super) fn set_leader_pid(
        &self,
        table: &mut crate::task::tasklist::GlobalTaskTable,
        pid: Option<Arc<crate::task::pid::Pid>>,
    ) {
        self.leader_pid.replace(pid, table).defer_put();
    }

    /// Write every field of a new SignalStruct at `p`, one at a time,
    /// so it never sits on the stack whole
    ///
    /// # Safety
    /// `p` is valid for writes of a `SignalStruct`, unshared; the value
    /// is never moved after and `owned` runs on it before it is shared
    /// (`ITimers::new`).
    unsafe fn init_at(p: *mut Self) {
        // Each field written once, and every field: the pattern names
        // the same list without `..`, so a field missed or named twice
        // fails to build
        macro_rules! init {
            ($($f:ident: $v:expr),* $(,)?) => {
                $(
                    // SAFETY: `p` is valid for writes of a SignalStruct
                    // (the caller's contract); a field write drops nothing
                    unsafe { (&raw mut (*p).$f).write($v) };
                )*
                let _ = |s: &Self| {
                    let Self { $($f: _),* } = s;
                };
            };
        }
        // SAFETY: the caller's promise (never moved after the write
        // below, `owned` before sharing)
        let itimers = unsafe { crate::time::posix_timer::ITimers::new() };
        init! {
            rlim: IrqSpinlock::new(crate::task::rlimit::init_rlimits()),
            cred_guard: crate::sync::Mutex::new(()),
            exec_update: crate::sync::RwSem::new(()),
            group_exit: AtomicU64::new(0),
            posix_timers: Spinlock::new(crate::time::posix_timer::PosixTimerRegistry::new()),
            itimers: itimers,
            leader_pid: crate::sync::rcu::RcuLockedArc::none(),
            pgrp: crate::sync::rcu::RcuLockedArc::none(),
            session: crate::sync::rcu::RcuLockedArc::none(),
            wait_chldexit: crate::sync::waitqueue::WaitQueue::new(),
            live: AtomicU32::new(1),
            quick: crate::sync::InstanceCell::new(1),
            dead_times: crate::task::TableCell::new(crate::task::sched::cputime::TaskCputime::default()),
            child_times: crate::task::TableCell::new((0, 0)),
            dead_rusage: crate::task::TableCell::new(RusageCounters::default()),
            child_rusage: crate::task::TableCell::new(RusageCounters::default()),
            maxrss: AtomicU64::new(0),
            cputimer: crate::time::cpu_timer::GroupCputimer::new(),
            prev_cputime: crate::task::sched::cputime::PrevCputime::new(),
            shared: crate::sync::InstanceCell::new(GroupPending::new()),
            threads: crate::sync::LockedByBoth::new(crate::util::list::OwnedList::new()),
            jobctl: crate::sync::InstanceCell::new(stop::GroupStop::new()),
            ignored_timers: crate::sync::InstanceCell::new(crate::util::list::OwnedList::new()),
            subreaper: AtomicBool::new(false),
            unkillable: AtomicBool::new(false),
            ctty: Spinlock::new(crate::tty::jobctrl::Ctty::new()),
            oom_score_adj: core::sync::atomic::AtomicU32::new(0),
            oom_mm: Spinlock::new(None),
        }
    }

    /// Current `oom_score_adj` (Linux signal->oom_score_adj, in -1000..=1000)
    pub fn oom_score_adj(&self) -> i16 {
        (self.oom_score_adj.load(Ordering::Relaxed) & 0xffff) as u16 as i16
    }

    /// Record `mm` as this thread group's OOM-victim address space
    /// (Linux `mark_oom_victim` -> `signal->oom_mm`).
    pub fn set_oom_mm(&self, mm: Arc<crate::mm::Mm>) {
        let mut slot = self.oom_mm.lock();
        if slot.is_none() {
            *slot = Some(mm);
        }
    }

    /// The group is an OOM victim (Linux `tsk_is_oom_victim`): whether
    /// its address space has been torn down since (`MMF_OOM_SKIP`), or
    /// still holds its memory. None for a group the OOM killer never
    /// marked. No reference is taken, so a caller under RCU drops none.
    pub fn oom_victim_reaped(&self) -> Option<bool> {
        self.oom_mm.lock().as_ref().map(|m| m.oom_skip())
    }

    /// Update `oom_score_adj` (and `oom_score_adj_min` when `privileged`,
    /// i.e. `CAP_SYS_RESOURCE`), matching Linux `__set_oom_adj`.
    pub fn set_oom_score_adj(
        &self,
        val: i16,
        privileged: bool,
    ) -> Result<(), crate::util::error::KernelError> {
        if !(-1000..=1000).contains(&val) {
            return Err(crate::util::error::KernelError::InvalidArgument);
        }
        let mut cur = self.oom_score_adj.load(Ordering::Relaxed);
        loop {
            let min = ((cur >> 16) & 0xffff) as u16 as i16;
            if val < min && !privileged {
                return Err(crate::util::error::KernelError::PermissionDenied);
            }
            let new_min = if privileged { val } else { min };
            let next = u32::from(val as u16) | (u32::from(new_min as u16) << 16);
            match self.oom_score_adj.compare_exchange_weak(
                cur,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return Ok(()),
                Err(v) => cur = v,
            }
        }
    }

    /// Inherit `(oom_score_adj, oom_score_adj_min)` from parent on fork
    pub fn inherit_oom(&self, parent: &Self) {
        self.oom_score_adj.store(
            parent.oom_score_adj.load(Ordering::Relaxed),
            Ordering::Relaxed,
        );
    }

    /// Its threads, under its table's siglock `g` (Linux for_each_thread
    /// under siglock); panics for another table's
    pub fn threads<'a>(&'a self, g: &'a SigGuard<'_>) -> impl Iterator<Item = &'a Task> + 'a {
        self.threads.access_b(g).iter()
    }

    /// Its pending set, under its table's siglock `g` (Linux
    /// signal->shared_pending under siglock); panics for another
    /// table's
    pub fn shared<'a>(
        &'a self,
        g: &'a SigGuard<'_>,
    ) -> crate::sync::InstanceRefMut<'a, GroupPending> {
        self.shared.borrow_mut(g)
    }

    /// Its ignored interval timers, under its table's siglock `g`
    pub fn ignored_timers<'a>(
        &'a self,
        g: &'a SigGuard<'_>,
    ) -> crate::sync::InstanceRefMut<
        'a,
        crate::util::list::OwnedList<crate::time::posix_timer::IgnoredAdapter>,
    > {
        self.ignored_timers.borrow_mut(g)
    }

    /// Its ignored interval timers, through exclusive access (it is
    /// going: `posix_timer::drop_timers`)
    pub fn ignored_timers_mut(
        &mut self,
    ) -> &mut crate::util::list::OwnedList<crate::time::posix_timer::IgnoredAdapter> {
        self.ignored_timers.get_mut()
    }

    /// Its job-control state, under its table's siglock `g`
    pub fn jobctl<'a>(
        &'a self,
        g: &'a SigGuard<'_>,
    ) -> crate::sync::InstanceRefMut<'a, stop::GroupStop> {
        self.jobctl.borrow_mut(g)
    }

    /// Its siglock-owned state (thread list, pending set, job control)
    /// is table `new`'s from now on, under TASKLIST's write lock and the
    /// old table's siglock `g` (any while it has none: a new group)
    pub(super) fn set_owner(
        &self,
        table: &mut crate::task::tasklist::GlobalTaskTable,
        g: &mut SigGuard<'_>,
        new: &SigHand,
    ) {
        self.threads.set_owner(table, g, new);
        self.shared.set_owner(g, new);
        self.jobctl.set_owner(g, new);
        self.quick.set_owner(g, new);
        self.ignored_timers.set_owner(g, new);
    }

    /// The group is a pid namespace's init, protected from SIG_DFL
    /// signals (Linux SIGNAL_UNKILLABLE)
    pub fn unkillable(&self) -> bool {
        self.unkillable.load(Ordering::Acquire)
    }

    /// Make the group a namespace init's, before it is visible (Linux
    /// copy_process for is_child_reaper; the global init at boot)
    pub fn set_unkillable(&self) {
        self.unkillable.store(true, Ordering::Release);
    }

    /// The kernel forced a SIG_DFL signal on it: protected no more
    /// (Linux force_sig_info_to_task)
    pub(super) fn clear_unkillable(&self) {
        self.unkillable.store(false, Ordering::Release);
    }

    /// The group's wait status becomes `code` whatever ended it (Linux
    /// zap_pid_ns_processes: group_exit_code = pid_ns->reboot)
    pub fn set_exit_code(&self, code: i32) {
        self.group_exit
            .store(GROUP_EXIT | u64::from(code as u32), Ordering::Release);
    }

    /// The process is a child subreaper (lock-free)
    pub fn subreaper(&self) -> bool {
        self.subreaper.load(Ordering::Acquire)
    }

    /// Make the process a child subreaper or not (Linux PR_SET_CHILD_SUBREAPER)
    pub fn set_subreaper(&self, on: bool) {
        self.subreaper.store(on, Ordering::Release);
    }

    /// A thread leaving the group takes its CPU time here (Linux
    /// __exit_signal), TASKLIST held for writing.
    pub fn add_dead_times(
        &self,
        table: &mut crate::task::tasklist::GlobalTaskTable,
        t: crate::task::sched::cputime::TaskCputime,
    ) {
        let d = self.dead_times.access_mut(table);
        *d = *d + t;
    }

    /// The CPU time of the group's threads already gone (TASKLIST held)
    pub fn dead_times(
        &self,
        table: &crate::task::tasklist::GlobalTaskTable,
    ) -> crate::task::sched::cputime::TaskCputime {
        *self.dead_times.access(table)
    }

    /// A reaped child's own and its children's (utime, stime) (Linux
    /// wait_task_zombie: psig->cutime += ...), TASKLIST held for writing.
    pub fn add_child_times(
        &self,
        table: &mut crate::task::tasklist::GlobalTaskTable,
        (u, s): (u64, u64),
    ) {
        let c = self.child_times.access_mut(table);
        c.0 = c.0.wrapping_add(u);
        c.1 = c.1.wrapping_add(s);
    }

    /// (cutime, cstime), TASKLIST held
    pub fn child_times(&self, table: &crate::task::tasklist::GlobalTaskTable) -> (u64, u64) {
        *self.child_times.access(table)
    }

    /// Fold an address space's peak RSS (pages) into the group's `maxrss`
    /// (called on `exit_mm` and `exec_replace_image`).
    pub fn record_maxrss(&self, pages: u64) {
        self.maxrss.fetch_max(pages, Ordering::Relaxed);
    }

    /// Peak RSS (pages) recorded across exited/exec'd `Mm`s.
    pub fn maxrss(&self) -> u64 {
        self.maxrss.load(Ordering::Relaxed)
    }

    /// Fold a departing thread's rusage counters into the group's dead
    /// totals, under TASKLIST's write lock.
    pub fn add_dead_rusage(
        &self,
        table: &mut crate::task::tasklist::GlobalTaskTable,
        c: RusageCounters,
    ) {
        self.dead_rusage.access_mut(table).accumulate(c);
    }

    /// Dead threads' rusage counters, TASKLIST held.
    pub fn dead_rusage(&self, table: &crate::task::tasklist::GlobalTaskTable) -> RusageCounters {
        let mut r = *self.dead_rusage.access(table);
        r.maxrss = r.maxrss.max(self.maxrss());
        r
    }

    /// Fold a reaped child's rusage counters into the reaper's child totals,
    /// under TASKLIST's write lock.
    pub fn add_child_rusage(
        &self,
        table: &mut crate::task::tasklist::GlobalTaskTable,
        c: RusageCounters,
    ) {
        self.child_rusage.access_mut(table).accumulate(c);
    }

    /// Reaped children's rusage counters, TASKLIST held.
    pub fn child_rusage(&self, table: &crate::task::tasklist::GlobalTaskTable) -> RusageCounters {
        *self.child_rusage.access(table)
    }

    /// Its threads that have not started exiting, the caller included if
    /// it has not (Linux atomic_read(&signal->live))
    pub fn live(&self) -> u32 {
        self.live.load(Ordering::Acquire)
    }

    /// A thread joins the group (CLONE_THREAD), under its table's
    /// siglock `g` (Linux copy_process: quick_threads++ and
    /// atomic_inc(&signal->live) under siglock)
    pub fn thread_added(&self, g: &SigGuard<'_>) {
        *self.quick.borrow_mut(g) += 1;
        self.live.fetch_add(1, Ordering::AcqRel);
    }

    /// Thread `me` enters its exit with wait status `code` (Linux
    /// synchronize_group_exit, the first step of do_exit): under
    /// siglock, the last one in with no group exit under way makes its
    /// status the group's and ends a group stop, so everything after in
    /// its exit sees the group exiting and a fatal signal starts
    /// nothing.
    pub fn sync_exit(&self, me: &Task, code: Option<i32>) {
        let rcu = crate::sync::rcu::read_lock();
        let Some(g) = lock_task_sighand(me, &rcu) else {
            return;
        };
        let mut q = self.quick.borrow_mut(&g);
        *q -= 1;
        if *q == 0
            && let Some(c) = code
            && self.start_exit(&g, c, true)
        {
            stop::end_for_kill(&mut self.jobctl(&g));
        }
    }

    /// A thread is past its exit's signal work; true if it was the
    /// group's last live one (Linux do_exit: group_dead =
    /// atomic_dec_and_test(&signal->live))
    pub fn thread_exiting(&self) -> bool {
        self.live.fetch_sub(1, Ordering::AcqRel) == 1
    }

    /// The group's exit state
    pub fn group_exit(&self) -> GroupExit {
        let v = self.group_exit.load(Ordering::Acquire);
        if v & GROUP_EXIT != 0 {
            GroupExit::Exit(v as u32 as i32)
        } else if v & GROUP_EXEC != 0 {
            GroupExit::Exec(v & !GROUP_EXEC)
        } else {
            GroupExit::None
        }
    }

    /// Start a group exit with wait status `code`: false if one is under
    /// way. A fatal signal (`over_exec`) also overrides an exec's
    /// de_thread (Linux complete_signal), exit_group does not. Under its
    /// table's siglock `g` (Linux sets SIGNAL_GROUP_EXIT under siglock),
    /// so a stop signal or SIGCONT whose effects are applied under it
    /// either sees the exit or comes before it (`prepare_signal`).
    pub(super) fn start_exit(&self, g: &SigGuard<'_>, code: i32, over_exec: bool) -> bool {
        // The owner check (panics for another table's guard)
        let _ = self.threads(g);
        let mut cur = self.group_exit.load(Ordering::Acquire);
        loop {
            if cur & GROUP_EXIT != 0 || (cur & GROUP_EXEC != 0 && !over_exec) {
                return false;
            }
            let new = GROUP_EXIT | u64::from(code as u32);
            match self
                .group_exit
                .compare_exchange(cur, new, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return true,
                Err(v) => cur = v,
            }
        }
    }

    /// Start task `t`'s exec ending the other threads (de_thread) under its
    /// table's siglock `g`: false if the group is exiting or another thread is
    /// exec'ing.
    pub(super) fn start_exec_locked(&self, g: &SigGuard<'_>, t: &Task) -> bool {
        let _ = self.threads(g);
        let v = GROUP_EXEC | t.tid();
        self.group_exit
            .compare_exchange(0, v, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    /// Task `t`'s de_thread is over (unless a fatal signal took over), under
    /// its table's siglock `g`.
    pub(super) fn end_exec_locked(&self, g: &SigGuard<'_>, t: &Task) {
        let _ = self.threads(g);
        let _ = self.group_exit.compare_exchange(
            GROUP_EXEC | t.tid(),
            0,
            Ordering::AcqRel,
            Ordering::Acquire,
        );
    }

    /// Get a resource limit
    pub fn get_rlimit(&self, resource: u32) -> Option<RLimit> {
        if resource as usize >= RLIM_NLIMITS {
            return None;
        }
        let rlim = self.rlim.lock();
        Some(rlim[resource as usize])
    }

    /// Set a limit's soft value with no checks (kernel-internal, Linux
    /// writing signal->rlim directly: acct lifts RLIMIT_FSIZE around its
    /// write); the old value
    pub fn swap_rlimit_cur(&self, resource: u32, cur: u64) -> u64 {
        let mut rlim = self.rlim.lock();
        core::mem::replace(&mut rlim[resource as usize].rlim_cur, cur)
    }

    /// Set a soft limit (RLIMIT_CPU's moves up as SIGXCPU is sent)
    pub fn set_rlimit_cur(&self, resource: u32, cur: u64) {
        if let Some(r) = self.rlim.lock().get_mut(resource as usize) {
            r.rlim_cur = cur;
        }
    }

    /// Set a resource limit (Linux do_prlimit's update): EINVAL for a
    /// bad resource or cur above max; raising the hard limit needs
    /// CAP_SYS_RESOURCE (EPERM). The old value, the decision and the
    /// store are one hold of `rlim`, as Linux under task_lock, so a
    /// racing change cannot slip a raise past the check (capable()
    /// takes no lock: a credential reference and a task flag). Returns
    /// the limit replaced.
    pub fn set_rlimit(&self, resource: u32, new: RLimit) -> Result<RLimit, KernelError> {
        let r = resource as usize;
        if r >= RLIM_NLIMITS || new.rlim_cur > new.rlim_max {
            return Err(KernelError::InvalidArgument);
        }
        let mut rlim = self.rlim.lock();
        let old = rlim[r];
        if new.rlim_max > old.rlim_max && !crate::task::capable(crate::task::CAP_SYS_RESOURCE) {
            return Err(KernelError::NotPermitted);
        }
        rlim[r] = new;
        Ok(old)
    }

    /// Deep clone for fork (without CLONE_THREAD): allocated first,
    /// then the limits copied under `rlim` (Linux copy_signal: the
    /// zeroed signal_struct, then the memcpy of rlim under task_lock),
    /// so the leaf lock is held across no allocation. Timers and the
    /// subreaper flag are not inherited.
    pub fn deep_clone(self: &Arc<Self>) -> Result<Arc<Self>, KernelError> {
        let new = Self::alloc()?;
        let lim = *self.rlim.lock();
        *new.rlim.lock() = lim;
        Ok(new)
    }
}

/// ITIMER_REAL's callback reaches the SignalStruct by its address: it
/// is waited out before any field goes (Linux cancels real_timer at the
/// group's exit, `exit_itimers`, before the struct is freed); timers
/// and ignored-list entries left by a racing last exit go with it
/// (`posix_timer::drop_timers`, no siglock: nothing else reaches it)
impl Drop for SignalStruct {
    fn drop(&mut self) {
        crate::time::posix_timer::drop_timers(self);
    }
}

// Task.signal field accessors (SignalStruct - shared by thread group)

/// The calling process's signal struct (Linux current->signal); None
/// for a kernel thread without one
pub fn current_signal() -> Option<Arc<SignalStruct>> {
    crate::task::current::current().signal().cloned()
}

/// `f` on the calling process's signal struct, borrowed: no reference
/// taken (Linux reads current->signal in place)
pub fn with_current_signal<R>(f: impl FnOnce(&SignalStruct) -> R) -> Option<R> {
    crate::task::current::current().signal().map(|s| f(s))
}

/// A new task's signal struct for fork/clone, and whether it is the
/// parent's; ENOMEM
///
/// If `share_signal` is true (CLONE_THREAD), share the Arc<SignalStruct>
/// (`install_fork_signal` counts the new thread live). Otherwise, deep
/// clone the signal struct.
pub(super) fn fork_signal_struct(
    parent: &Task,
    share_signal: bool,
) -> Result<(Arc<SignalStruct>, bool), KernelError> {
    match parent.signal() {
        // CLONE_THREAD: share the same SignalStruct
        Some(s) if share_signal => Ok((s.clone(), true)),
        // Fork: deep clone
        Some(s) => Ok((s.deep_clone()?, false)),
        None => Ok((SignalStruct::alloc()?, false)),
    }
}
