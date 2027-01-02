//! Signal state inheritance and multiprocess fork delay (Linux
//! `kernel/fork.c`: `copy_sighand`, `copy_signal`, `copy_seccomp`,
//! `init_signals`, `multiprocess_signals`).

use alloc::boxed::Box;
use alloc::sync::Arc;

use crate::task::Task;
use crate::task::tasklist::{GlobalTaskTable, TASKLIST};
use crate::util::error::{KernelError, KernelResult};
use crate::util::kalloc::try_arc;

use super::group::fork_signal_struct;
use super::{
    AltStack, SigGuard, SigHand, SigPending, SigSet, SignalStruct, TaskSignalState,
    lock_sighand_in, lock_task_sighand, restart, sig_of,
};

/// A fork's set of delayed signals (Linux struct multiprocess_signals),
/// on its group's `GroupPending.multiprocess`
pub(super) struct DelayNode {
    /// Changed under the group's `SignalStruct.shared`
    pub(super) signal: core::cell::Cell<SigSet>,
    link: crate::util::list::Link,
}

// SAFETY: `DelayNode` is private to `signal` and `signal` is only read or
// written while holding the owning group's `SignalStruct.shared` (`siglock`).
unsafe impl Sync for DelayNode {}

crate::adapter!(pub(super) DelayLink, DelayNode, link);

/// A fork in progress (Linux copy_process's `delayed`): signals sent to
/// the forking process as one of several (`PidType::Pgid`) after its
/// start are recorded for the child, which gets them pending at its
/// attach, so they appear sent after the fork ([`fork_signals_begin`])
pub struct ForkDelay {
    /// The forking process's group, while `node` is on its list
    group: Option<Arc<SignalStruct>>,
    node: Box<DelayNode>,
}

impl ForkDelay {
    /// Host-test helper: unlink and collect delayed signals under a caller-held
    /// `SigGuard` (avoids depending on `current()`).
    #[cfg(test)]
    pub(super) fn take_locked(&mut self, g: &SigGuard<'_>) -> SigSet {
        let Some(grp) = self.group.take() else {
            return SigSet::EMPTY;
        };
        let mut gp = grp.shared(g);
        let s = self.node.signal.get();
        // SAFETY: `self.node` was linked on `gp.multiprocess` by `fork_signals_begin`.
        unsafe { gp.multiprocess.remove(core::ptr::from_ref(&*self.node)) };
        s
    }

    /// The signals delayed so far, the node off the list (TASKLIST
    /// held for writing: the child's attach)
    fn take(&mut self) -> SigSet {
        let Some(grp) = self.group.take() else {
            return SigSet::EMPTY;
        };
        // Under the forking task's siglock (Linux copy_process, and its
        // failure path: hlist_del_init(&delayed.node) under siglock); its
        // group keeps that table while it lives
        let me = crate::task::current::current();
        let rcu = crate::sync::rcu::read_lock();
        let g = lock_task_sighand(&me, &rcu).expect("a forking task names a table");
        let mut gp = grp.shared(&g);
        // SAFETY: linked by fork_signals_begin, still (`group` was set)
        unsafe { gp.multiprocess.remove(&raw const *self.node) };
        self.node.signal.get()
    }
}

impl Drop for ForkDelay {
    /// A failed fork's node leaves the list before it is freed
    fn drop(&mut self) {
        let _ = self.take();
    }
}

/// A fork starts (Linux copy_process): a new process's fork records the
/// multiprocess signals sent to the caller's group from now on; then a
/// signal the caller must handle first is ERESTARTNOINTR (Linux
/// recalc_sigpending, task_sigpending), so the fork restarts after it
/// and the signal comes before the fork. ENOMEM.
pub fn fork_signals_begin(me: &Task, thread: bool) -> KernelResult<ForkDelay> {
    let node = crate::util::kalloc::try_box(DelayNode {
        signal: core::cell::Cell::new(SigSet::EMPTY),
        link: crate::util::list::Link::new(),
    })?;
    let mut d = ForkDelay { group: None, node };
    // Linux copy_process: the caller's siglock across both
    let rcu = crate::sync::rcu::read_lock();
    let Some(sg) = lock_task_sighand(me, &rcu) else {
        return Ok(d);
    };
    let s = me.sig.borrow(&sg);
    if !thread && let Some(g) = me.signal() {
        let mut gp = g.shared(&sg);
        // SAFETY: boxed (it never moves), and ForkDelay unlinks it
        // (`take`) before the box is freed
        unsafe { gp.multiprocess.push_back(&raw const *d.node) };
        d.group = Some(g.clone());
    }
    let pending = s.has_deliverable_signals(&sg, me);
    me.set_sigpending(pending);
    drop(s);
    drop(sg);
    if pending {
        return Err(KernelError::RestartNoIntr);
    }
    Ok(d)
}

/// Initialize signal handlers and `SignalStruct` for a freshly created
/// process (boot init PID 1 or a kernel usermode helper) under an existing
/// `TASKLIST` write hold, so concurrent walkers never observe a
/// half-initialized `UserProcess` without `sighand`.
pub fn init_fresh_signal_locked(
    table: &mut GlobalTaskTable,
    t: &Task,
    sighand: Arc<SigHand>,
    s: Arc<SignalStruct>,
    pids: [Option<Arc<crate::task::pid::Pid>>; 2],
    unkillable: bool,
) {
    if unkillable {
        // Namespace / global init (Linux init_signals: SIGNAL_UNKILLABLE)
        s.set_unkillable();
    }
    let state = TaskSignalState::new();
    if table.view(t).is_some() {
        sighand.get(table);
        let mut g = SigGuard::lock(&sighand);
        s.set_owner(table, &mut g, &sighand);
        let me = crate::task::tasklist::task_ref(t);
        s.threads.access_mut(table, &mut g).push_back(me);
        t.sig.set_owner(&mut g, &sighand);
        *sig_of(t, &g) = state;
        t.set_sigpending(false);
        drop(g);
        t.sighand.replace(Some(sighand), table).defer_put();
    }
    let pid = table.view(t).and_then(|v| v.thread_pid());
    s.set_leader_pid(table, pid);
    if table.view(t).is_some() {
        let [pg, ses] = pids;
        s.pgrp.replace(pg, table).defer_put();
        s.session.replace(ses, table).defer_put();
        t.set_signal(&s);
        table.attach_pids(t);
    }
}

/// A child's shared signal objects, built by `fork_signal` before the
/// child exists and attached by `install_fork_signal`
pub struct ForkSignal {
    sighand: Arc<SigHand>,
    signal: Arc<SignalStruct>,
    /// CLONE_THREAD
    share_signal: bool,
    /// `signal` is the parent's: the child is one more live thread
    joined: bool,
}

/// Seccomp state snapshotted atomically from a parent under its `siglock`
/// (Linux `copy_seccomp`): `no_new_privs`, `seccomp_mode`, and
/// `seccomp_filter` must be read together so a child can never inherit a
/// TSYNC-installed filter without `no_new_privs`.
struct ForkSeccomp {
    mode: u8,
    filter: Option<Arc<crate::seccomp::SeccompFilter>>,
    no_new_privs: bool,
}

impl ForkSeccomp {
    const fn disabled() -> Self {
        Self {
            mode: crate::seccomp::SECCOMP_MODE_DISABLED,
            filter: None,
            no_new_privs: false,
        }
    }

    fn snapshot(parent: &Task, g: &SigGuard<'_>) -> Self {
        // SAFETY: caller holds `parent`'s `siglock` (`g`).
        let filter = unsafe { parent.seccomp_filter.clone_locked(g) };
        Self {
            mode: parent.seccomp_mode(),
            filter,
            no_new_privs: parent.no_new_privs(),
        }
    }

    /// Apply `no_new_privs` and `seccomp_mode` onto `child`. Sets
    /// `no_new_privs` before releasing `seccomp_mode` so no reader can observe
    /// a filter mode without `no_new_privs`.
    fn apply_task_flags(&self, child: &Task) {
        if self.no_new_privs {
            child.set_no_new_privs();
        }
        child
            .seccomp_mode
            .store(self.mode, core::sync::atomic::Ordering::Release);
    }
}

/// Build a child's signal state for fork/clone, or ENOMEM (Linux
/// copy_sighand, copy_signal, copy_seccomp): installs its per-task signal
/// state and seccomp flags (`no_new_privs`, `seccomp_mode`, `seccomp_filter`)
/// onto `child` and returns its shared objects (`ForkSignal`).
///
/// If `share_sighand` is true (CLONE_SIGHAND), share the Arc<SigHand>.
/// Otherwise, deep clone the signal handlers.
///
/// If `share_pending` is true (CLONE_THREAD), share the thread-group pending.
///
/// If `clear_sighand` is true (CLONE_CLEAR_SIGHAND), reset all handlers to default
/// after cloning (except SIG_IGN handlers which are preserved).
///
/// The child inherits the alternate stack unless `reset_sas` (Linux
/// copy_process: a CLONE_VM child without CLONE_VFORK runs on the same
/// memory at once, so it starts without one).
pub fn fork_signal(
    parent: &Task,
    child: &mut Task,
    share_sighand: bool,
    share_pending: bool,
    clear_sighand: bool,
    reset_sas: bool,
) -> Result<ForkSignal, KernelError> {
    // Get parent's sighand and signal_state
    // The parent's blocked mask, seccomp state and shared set (no queued
    // info is copied: a child starts with nothing pending)
    let (parent_sighand, parent_state) = {
        let table = TASKLIST.read();
        let parent = table.view(parent);
        (
            parent.and_then(|p| p.sighand()),
            parent.and_then(|p| {
                let g = lock_sighand_in(p.task, &table)?;
                let s = sig_of(p.task, &g);
                // For CLONE_THREAD (`share_pending`), seccomp state is
                // inherited under the shared siglock in `install_fork_signal`
                // as the child joins `signal.threads` so it is serialized
                // with any concurrent TSYNC (and avoids dropping a filter
                // under siglock). For non-thread fork, snapshot
                // `(no_new_privs, seccomp_mode, seccomp_filter)` atomically
                // under `siglock` so a TSYNC filter is never inherited without
                // `no_new_privs`.
                let seccomp = if share_pending {
                    ForkSeccomp::disabled()
                } else {
                    ForkSeccomp::snapshot(p.task, &g)
                };
                Some((s.blocked, s.trap, s.altstack, seccomp))
            }),
        )
    };

    let child_sighand = if share_sighand {
        // CLONE_SIGHAND: share the same SigHand
        match parent_sighand {
            Some(sh) => sh,
            None => try_arc(SigHand::new())?,
        }
    } else {
        // Fork: deep clone handlers
        let sighand = match parent_sighand {
            Some(sh) => sh.deep_clone()?,
            None => try_arc(SigHand::new())?,
        };

        // CLONE_CLEAR_SIGHAND: reset handlers to default (except SIG_IGN)
        if clear_sighand {
            sighand.flush_handlers();
        }

        sighand
    };

    // Clone or share SignalStruct (contains rlimits and the shared
    // pending set): CLONE_THREAD shares it
    let (signal, joined) = fork_signal_struct(parent, share_pending)?;

    // Clone per-task signal state and apply seccomp state onto `child`.
    let (child_state, mut seccomp) = match parent_state {
        Some((blocked, trap, altstack, seccomp)) => (
            TaskSignalState {
                blocked, // Inherit blocked mask
                saved_sigmask: SigSet::EMPTY,
                restart_block: restart::RestartBlock::None,
                pending: SigPending::new(), // Fresh private pending
                altstack: if reset_sas { AltStack::new() } else { altstack },
                real_blocked: SigSet::EMPTY,
                // The thread struct is copied (Linux arch_dup_task_struct)
                trap,
                // In no ptrace stop: the parent, running fork, is in none
                jobctl: 0,
                ptrace_code: 0,
                last_siginfo: None,
            },
            seccomp,
        ),
        None => (TaskSignalState::new(), ForkSeccomp::disabled()),
    };
    *child.sig.get_mut() = child_state;
    child.seccomp_filter.set_mut(seccomp.filter.take());
    seccomp.apply_task_flags(child);
    let fork = ForkSignal {
        sighand: child_sighand,
        signal,
        share_signal: share_pending,
        joined,
    };
    Ok(fork)
}

impl ForkSignal {
    /// The new process is its pid namespace's init (Linux
    /// copy_process: SIGNAL_UNKILLABLE for is_child_reaper), set
    /// before it is visible
    pub fn set_unkillable(&self) {
        self.signal.set_unkillable();
    }
}

/// Before TASKLIST: an inherited finite RLIMIT_CPU is watched from the
/// start (Linux posix_cpu_timers_init_group)
pub fn fork_cpu_watch(child: &Task, f: &ForkSignal) {
    if !f.share_signal {
        crate::time::cpu_timer::rlimit_cpu_changed(&f.signal, child.tid());
    }
}

/// Attach new task `child`'s shared signal objects in the TASKLIST
/// write section (`table`) that lists it, before anyone can find it
/// (Linux copy_process: copy_sighand / copy_signal before, the group's
/// pending set under tasklist_lock and siglock).
/// The multiprocess signals the fork recorded (`delay`) become the new
/// process's pending signals, in the same TASKLIST hold that makes it
/// reachable by a send (Linux copy_process: shared_pending.signal =
/// delayed.signal under siglock and tasklist_lock), and its first
/// return to user mode looks for them (Linux schedule_tail:
/// calculate_sigpending).
pub fn install_fork_signal(
    table: &mut GlobalTaskTable,
    child: &Task,
    f: ForkSignal,
    mut delay: ForkDelay,
) {
    // The parent's siglock taken and dropped before the child's (one
    // table for a thread)
    let delayed = delay.take();
    if table.view(child).is_some() {
        f.sighand.get(table);
        // On its group's thread list, under TASKLIST's write lock and
        // its table's siglock (Linux copy_process: list_add_tail_rcu of
        // thread_node; a new group's list starts with its leader); a
        // thread shares its group's table (CLONE_THREAD needs
        // CLONE_SIGHAND), the list's owner
        let mut g = SigGuard::lock(&f.sighand);
        if f.joined {
            // CLONE_THREAD: one more live thread
            f.signal.thread_added(&g);
        }
        if !f.share_signal {
            f.signal.set_owner(table, &mut g, &f.sighand);
            // The multiprocess signals the fork recorded
            if delayed.any() {
                let mut gp = f.signal.shared(&g);
                gp.pending.signal = gp.pending.signal.union(&delayed);
            }
        }
        let c = crate::task::tasklist::task_ref(child);
        f.signal.threads.access_mut(table, &mut g).push_back(c);
        // Its own state, set up unseen, is the table's from now on
        child.sig.set_owner(&mut g, &f.sighand);
        if !f.share_signal && delayed.any() {
            let s = sig_of(child, &g);
            super::recalc_sigpending_tsk(&g, child, &s);
        }
        // CLONE_THREAD: inherit parent's seccomp mode/filter/no_new_privs
        // under the shared siglock as the child joins `signal.threads`,
        // serializing with any concurrent TSYNC (Linux copy_seccomp).
        if f.share_signal {
            let me = crate::task::current::current();
            let mut sc = ForkSeccomp::snapshot(&me, &g);
            debug_assert!(child.seccomp_filter.is_none());
            if let Some(filter) = sc.filter.take() {
                // SAFETY: `g` is the shared `SigHand`'s `siglock` (just set
                // as `child.sig`'s owner above) and `child` is not yet runnable.
                let old = unsafe { child.seccomp_filter.replace_locked(filter, &g) };
                debug_assert!(old.is_none());
            }
            sc.apply_task_flags(child);
        }
        drop(g);
        // Not named before (the child is new): nothing to retire
        child.sighand.replace(Some(f.sighand), table).defer_put();
    }
    // A new process: the child leads it, in its parent's process group
    // and session and with its parent's controlling tty (Linux
    // copy_process, under tasklist_lock)
    let me = crate::task::current::current();
    if !f.share_signal {
        let pid = table.view(child).and_then(|c| c.thread_pid());
        f.signal.set_leader_pid(table, pid);
        if table.view(&me).is_some() {
            table.inherit_pids(&f.signal, &me);
        }
        if let Some(ps) = me.signal().cloned() {
            // One ctty lock at a time: it is a leaf
            let tty = ps.ctty.lock().tty();
            f.signal.ctty.lock().inherit(tty);
            f.signal.inherit_oom(&ps);
        }
    }
    if table.view(child).is_some() {
        child.set_signal(&f.signal);
        // A new leader joins its group's and session's lists (Linux
        // copy_process: attach_pid PIDTYPE_PGID, PIDTYPE_SID)
        table.attach_pids(child);
    }
}
