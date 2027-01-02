//! Process exit and wait (Linux kernel/exit.c): exit_current and the
//! reparenting, notification and release of a dying task, and the
//! wait family's zombie, stop and continue reports.

use super::current::{current, current_pgid, current_pid, current_pid_ns, current_tid};
use super::fork::{do_clear_child_tid, signal_vfork_done};
use super::rusage::{
    Rusage, put_rusage, rusage_both, rusage_both_raw, rusage_from, task_rusage_counters,
};
use super::sched::do_task_dead;
use super::tasklist::{GlobalTaskTable, TASKLIST, TaskRef, TaskView, task_ref};
use crate::signal::SigInfo;
use crate::signal::notify::{Told, Zombie, notify};
use crate::task::{ExitState, Pid, Task, Tid};
use crate::uaccess::UserPtr;
use crate::util::error::{KernelError, KernelResult};
use alloc::sync::Arc;

/// A thread of group `tgid` other than those in `but` will still
/// report its leader when it leaves (Linux thread_group_empty is
/// false): any listed thread, a traced zombie too until its tracer
/// releases it
pub fn group_pending(table: &GlobalTaskTable, tgid: Pid, but: &[Tid]) -> bool {
    table.threads(tgid).any(|u| !but.contains(&u.task.tid()))
}

/// Whether `child`'s exit_signal makes it eligible under `wflags`
/// (Linux kernel/exit.c eligible_child): __WALL waits for all children;
/// otherwise "clone" children (exit_signal != SIGCHLD) are waited for only
/// with __WCLONE, and normal children only without it.
fn wait_eligible(exit_signal: crate::signal::ExitSignal, wflags: i32) -> bool {
    use super::wait_options::{__WALL, __WCLONE};
    if wflags & __WALL != 0 {
        return true;
    }
    let is_clone = exit_signal != crate::signal::ExitSignal::SIGCHLD;
    is_clone == (wflags & __WCLONE != 0)
}

/// Reap a zombie child `target_pid` names: its report, with its CPU
/// times (for wait's rusage) and real uid (waitid's si_uid)
pub fn reap_zombie_child_times(
    parent_pid: Pid,
    target_pid: i64,
    wflags: i32,
) -> Option<WaitReport> {
    let (report, done) = {
        let mut table = TASKLIST.write();
        let w = Wait {
            parent_pid,
            target_pid,
            wflags,
            pgid: current_pgid(),
            ns: crate::task::pid::current_pid_ns(),
        };
        wait_zombie(&mut table, &w)?
    };
    done.finish();
    Some(report)
}

/// A reaped zombie's tid (a leader's: its pid; reported in the
/// waiter's namespace), wait status, resource usage, and real uid.
pub struct WaitReport {
    pub pid: Pid,
    pub status: i32,
    pub rusage: Rusage,
    pub uid: u32,
}

/// What a wait4/waitid asks for: the waiting process, wait4's pid,
/// the flags, the caller's process group
struct Wait {
    parent_pid: Pid,
    target_pid: i64,
    wflags: i32,
    pgid: Pid,
    /// The waiter's pid namespace, which numbers the report
    ns: &'static crate::ns::PidNamespace,
}

/// Zombie `t` is one `w` reaps (Linux wait_consider_task): never a
/// leader with threads left (delay_group_leader); its tracer any task
/// it traces, __WCLONE or not (eligible_child: traced by us); its real
/// parent an untraced leader by the __WALL/__WCLONE rule (a zombie
/// ptracee is visible only to its ptracer)
fn reapable(table: &GlobalTaskTable, t: &TaskView<'_>, w: &Wait) -> bool {
    if !t.is_zombie() || !wait_match(t, w.target_pid, w.pgid) {
        return false;
    }
    if t.leader && group_pending(table, t.task.pid, &[t.task.tid()]) {
        return false;
    }
    if tracee_of(t, w.parent_pid) {
        return true;
    }
    t.leader
        && t.task.ptrace() == 0
        && t.ppid() == w.parent_pid
        && wait_eligible(t.exit_signal, w.wflags)
}

/// How [`wait_zombie`] releases the zombie it reaps
#[derive(Clone, Copy, PartialEq, Eq)]
enum Reap {
    /// A traced thread (Linux EXIT_DEAD, release_task)
    Thread,
    /// A leader traced from outside its real parent's process: its
    /// tracer is done, its real parent told (Linux EXIT_TRACE)
    Traced,
    /// A leader its real parent's process reaps (Linux EXIT_DEAD)
    Child,
}

/// [`Reap`] of zombie `z`
fn reap_kind(z: &TaskView<'_>) -> Reap {
    if !z.leader {
        Reap::Thread
    } else if ptrace_reparented(z) {
        Reap::Traced
    } else {
        Reap::Child
    }
}

/// `t` is traced by a task outside its real parent's process (Linux
/// ptrace_reparented)
fn ptrace_reparented(t: &TaskView<'_>) -> bool {
    t.tracer().is_some_and(|tr| tr.pid != t.ppid())
}

/// [`reap_zombie_child_times`]'s TASKLIST write section: the zombie
/// `w` finds is reported and, unless WNOWAIT, released, a traced
/// thread as by [`unhash_thread`]
fn wait_zombie(table: &mut GlobalTaskTable, w: &Wait) -> Option<(WaitReport, Unhashed)> {
    let found = {
        let tb: &GlobalTaskTable = table;
        tb.find(|t| reapable(tb, t, w))
            .map(|z| (zombie_report(tb, &z), reap_kind(&z)))
    };
    let ((raw_report, times, counters), kind) = found?;
    // Numbered for the waiter while the zombie is still listed (Linux
    // wait_task_zombie: task_pid_vnr)
    let tid = raw_report.pid;
    let report = WaitReport {
        pid: Pid::from(crate::task::pid::nr_ns(tid, w.ns)),
        ..raw_report
    };
    // WNOWAIT (waitid): report the zombie, leave it waitable
    if w.wflags & super::wait_options::WNOWAIT != 0 {
        return Some((report, Unhashed::default()));
    }
    if kind == Reap::Traced {
        // Its real parent is told now, as if it had never been traced
        // (Linux wait_task_zombie: EXIT_TRACE, ptrace_unlink,
        // do_notify_parent); the tracer's process gets no child times
        let z = Zombie::Detached(tid);
        let ptracer_cred = table
            .task(tid)
            .and_then(|t| crate::task::ptrace::ptrace_unlink(table, &t));
        let (told, gone) = tell(table, Some(z));
        let done = Unhashed {
            thread: None,
            told,
            gone,
            ptracer_cred,
        };
        return Some((report, done));
    }
    if kind == Reap::Thread {
        // A traced thread: its tracer releases it (Linux
        // wait_task_zombie: EXIT_DEAD, then release_task)
        let z = table
            .get(tid)
            .and_then(|t| thread_teller(table, t.task.pid, tid));
        return Some((report, unhash_thread(table, tid, z)));
    }
    // The reaper's cutime/cstime and child rusage counters (Linux
    // wait_task_zombie: psig->cutime += ..., psig->cmin_flt += ..., cmaxrss = max)
    if let Some(s) = current().signal().cloned() {
        s.add_child_times(table, times);
        s.add_child_rusage(table, counters);
    }
    let gone = reap_locked(table, tid);
    Some((
        report,
        Unhashed {
            gone,
            ..Unhashed::default()
        },
    ))
}

/// Zombie `z`'s wait report, plus raw times and counters for folding into
/// the reaper's child totals: a leader's includes its group and reaped
/// children (Linux `RUSAGE_BOTH`); a thread's is its own.
fn zombie_report(
    table: &GlobalTaskTable,
    z: &TaskView<'_>,
) -> (WaitReport, (u64, u64), crate::signal::RusageCounters) {
    let own = z.exit_code();
    let (times, counters) = if z.leader {
        rusage_both_raw(table, z.task.pid)
    } else {
        (
            crate::task::sched::cputime::task_cputime_adjusted(z.task),
            task_rusage_counters(z.task),
        )
    };
    // Linux wait_task_zombie: task_uid(p)
    let uid = z.task.cred_rcu(&crate::sync::rcu::read_lock()).uid.raw();
    (
        WaitReport {
            pid: z.task.tid(),
            status: group_status(z, own),
            rusage: rusage_from(times, counters),
            uid,
        },
        times,
        counters,
    )
}

/// The wait status a zombie leader reports (Linux wait_task_zombie):
/// the group's exit status after a group exit, else its own
fn group_status(t: &TaskView<'_>, own: i32) -> i32 {
    match t.task.signal().map(|s| s.group_exit()) {
        Some(crate::signal::GroupExit::Exit(code)) => code,
        _ => own,
    }
}

/// A ptrace stop of a task traced by the group `tracer_pid`, matching
/// `target_pid` (wait4's pid: > 0 that tid, -1 any, 0 the caller's
/// process group, < -1 that group), not yet reported: its tid (as the
/// caller numbers it), the stop's code and its real uid. Reported once unless
/// `wnowait` (Linux wait_task_stopped with ptrace: exit_code cleared
/// under siglock), with its process's CPU time ([`rusage_both`]). The
/// tracees are walked under the read lock, each stop read and its code
/// taken under the tracee's siglock.
fn wait_traced(tracer_pid: Pid, target_pid: i64, wnowait: bool) -> Option<(Tid, u32, u32, Rusage)> {
    let table = TASKLIST.read();
    let pgid = current_pgid();
    let (tid, pid, code, uid) = table.iter().find_map(|t| {
        if !(tracee_of(&t, tracer_pid) && wait_match(&t, target_pid, pgid)) {
            return None;
        }
        let g = crate::signal::lock_sighand_in(t.task, &table)?;
        let mut s = crate::signal::sig_of(t.task, &g);
        // Not one its tracer listens in (Linux task_stopped_code:
        // JOBCTL_LISTENING)
        if !s.traced() || s.jobctl & crate::signal::jobctl::LISTENING != 0 || s.ptrace_code == 0 {
            return None;
        }
        let code = s.ptrace_code;
        if !wnowait {
            s.ptrace_code = 0;
        }
        // Linux wait_task_stopped: task_uid(p)
        let uid = t.task.cred_rcu(&crate::sync::rcu::read_lock()).uid.raw();
        Some((t.task.tid(), t.task.pid, code, uid))
    })?;
    let ru = rusage_both(&table, pid);
    // The tracee as the tracer numbers it (Linux wait_task_stopped:
    // task_pid_vnr)
    Some((
        Tid::from(crate::task::pid::nr_ns(tid, current_pid_ns())),
        code,
        uid,
        ru,
    ))
}

/// A job-control change a wait reports (Linux wait_task_stopped
/// without ptrace, wait_task_continued)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum JobReport {
    /// The group stop completed, with this signal
    Stopped(u32),
    /// SIGCONT continued it
    Continued,
}

/// A child of the group `parent_pid` (or a task it traces, for
/// WCONTINUED) matching `target_pid`, stopped (WUNTRACED/WSTOPPED in
/// `wflags`) or continued (WCONTINUED) since a wait last reported it:
/// its tid as the caller numbers it, the report and its real uid; the
/// report taken unless WNOWAIT (Linux wait_consider_task: a child its
/// own process traces shows its ptrace stops instead of the group's; a
/// reapable zombie none), with its process's CPU time
/// ([`rusage_both`]). The tasks are walked under TASKLIST's read lock,
/// each group's state read under its `SignalStruct.jobctl`.
fn wait_jobctl(
    parent_pid: Pid,
    target_pid: i64,
    wflags: i32,
) -> Option<(Tid, JobReport, u32, Rusage)> {
    use super::wait_options::{WCONTINUED, WNOWAIT, WUNTRACED};
    if wflags & (WUNTRACED | WCONTINUED) == 0 {
        return None;
    }
    let wnowait = wflags & WNOWAIT != 0;
    let table = TASKLIST.read();
    let pgid = current_pgid();
    let (tid, pid, r, uid) = table.iter().find_map(|t| {
        let child = t.leader && t.ppid() == parent_pid && wait_eligible(t.exit_signal, wflags);
        let traced = tracee_of(&t, parent_pid);
        if !(child || traced) || !wait_match(&t, target_pid, pgid) {
            return None;
        }
        if t.is_zombie() && !group_pending(&table, t.task.pid, &[t.task.tid()]) {
            return None;
        }
        let s = t.task.signal()?;
        let uid = t.cred_arc().uid.raw();
        // Under its siglock (Linux wait_task_stopped/continued)
        let g = crate::signal::lock_sighand_in(t.task, &table)?;
        if child
            && !traced
            && wflags & WUNTRACED != 0
            && let Some(code) = crate::signal::stop::take_stopped(&g, s, wnowait)
        {
            return Some((t.task.tid(), t.task.pid, JobReport::Stopped(code), uid));
        }
        (wflags & WCONTINUED != 0 && crate::signal::stop::take_continued(&g, s, wnowait))
            .then(|| (t.task.tid(), t.task.pid, JobReport::Continued, uid))
    })?;
    let ru = rusage_both(&table, pid);
    Some((
        Tid::from(crate::task::pid::nr_ns(tid, current_pid_ns())),
        r,
        uid,
        ru,
    ))
}

/// `t` is what wait4's `target_pid` names (`pgid`: the caller's group)
fn wait_match(t: &TaskView<'_>, target_pid: i64, pgid: Pid) -> bool {
    match target_pid {
        -1 => true,
        0 => t.pgid() == pgid,
        p if p < -1 => t.pgid() == p.unsigned_abs(),
        p => t.task.tid() == p as u64,
    }
}

/// `t` is traced by a thread of group `tracer_pid`
fn tracee_of(t: &TaskView<'_>, tracer_pid: Pid) -> bool {
    t.task.ptrace() != 0 && t.tracer().is_some_and(|tr| tr.pid == tracer_pid)
}

/// The group `tracer_pid` traces a task matching `target_pid` (so a
/// wait for it is not ECHILD)
fn has_tracees(tracer_pid: Pid, target_pid: i64) -> bool {
    let table = TASKLIST.read();
    let pgid = current_pgid();
    table
        .iter()
        .any(|t| tracee_of(&t, tracer_pid) && wait_match(&t, target_pid, pgid))
}

/// `parent_pid` has a child that `target_pid` names, as wait4 reads it
/// (> 0 that child, -1 any, 0 any in the caller's process group) and
/// that `wflags` lets it wait for
pub fn has_children(parent_pid: Pid, target_pid: i64, wflags: i32) -> bool {
    let table = TASKLIST.read();
    let pgid = current_pgid();

    table.iter().any(|t| {
        // Must be a child of the parent (a thread-group leader)
        if t.ppid() != parent_pid || !t.leader {
            return false;
        }

        if !wait_eligible(t.exit_signal, wflags) {
            return false;
        }

        wait_match(&t, target_pid, pgid)
    })
}

/// The current task is exiting (Linux current->flags & PF_EXITING)
pub fn current_exiting() -> bool {
    current().has_flag(crate::task::pf::EXITING)
}

/// Hand the current task's children to a new parent before it dies
/// (Linux forget_original_parent): another live thread of its group,
/// else a live thread of the nearest PR_SET_CHILD_SUBREAPER ancestor
/// process in its pid namespace, else that namespace's init. Its
/// tracees are detached first (exit_ptrace), while it is still the
/// real parent of those that are its children: a zombie one is then
/// released or told to it as Linux __ptrace_detach does, before any
/// is handed on. A dying namespace init then kills and reaps the rest
/// of its namespace (find_child_reaper).
#[inline(never)]
fn forget_original_parent() {
    crate::task::ptrace::exit_ptrace();
    let me = task_ref(&current());
    crate::task::pidns::find_child_reaper(&me);
    // Entries a pdeath stop signal or SIGCONT flushes: dropped at the
    // end, with no lock held
    let mut gone = crate::signal::SigPending::new();
    while let Some((told, reaped)) = reparent_children(&me, &mut gone) {
        told.finish();
        release(reaped);
    }
}

/// Each thread of the adopted child process `pid` gets its
/// pdeath_signal, from the exiting task (Linux forget_original_parent's
/// reparent loop: group_send_sig_info under tasklist_lock): sent in
/// place under the caller's TASKLIST hold, nothing allocated but each
/// signal's queue entry
fn pdeath_signals(table: &GlobalTaskTable, pid: Pid, gone: &mut crate::signal::SigPending) {
    use crate::signal::{PidType, SendInfo, send_sig_info_in};
    for t in table.threads(pid) {
        if let Some(sig) = t.task.pdeath_signal() {
            let _ = send_sig_info_in(t.task, sig, SendInfo::User, PidType::Tgid, gone);
        }
    }
}

/// Hand `me`'s children to their new parent ([`find_reaper`]), each
/// child's threads sent their pdeath_signal as it moves, all in one
/// TASKLIST write section as in Linux. A zombie whose group is gone
/// moving to another process tells its new parent in that section
/// (Linux reparent_leader); one such move ends the pass, and what the
/// caller finishes with the lock dropped is returned (the notice, and
/// the zombie if its new parent ignores it). None once no child is
/// left.
fn reparent_children(
    me: &TaskRef,
    gone: &mut crate::signal::SigPending,
) -> Option<(Told, Option<Reaped>)> {
    let mut table = TASKLIST.write();
    if table.view(me).is_none_or(|t| t.children.is_empty()) {
        return None;
    }
    let reaper = find_reaper(&table, me)?;
    if Arc::ptr_eq(&reaper, me) {
        return None;
    }
    let other = reaper.pid != me.pid;
    loop {
        let c = table
            .view(me)
            .and_then(|t| t.children.front().map(task_ref))?;
        let tells = other && leader_waits(&table, c.pid);
        table.adopt(&c, &reaper, other);
        pdeath_signals(&table, c.pid, gone);
        let told = tells.then(|| notify(&table, Zombie::Leader(c.pid)));
        // The child's group may have lost its last link to the session
        // (Linux reparent_leader: kill_orphaned_pgrp(p, father))
        if other {
            crate::task::pgrp::kill_orphaned_pgrp(&table, &c, Some(&**me), gone);
        }
        if let Some(told) = told {
            let reaped = if told.autoreap {
                reap_locked(&mut table, c.pid)
            } else {
                None
            };
            return Some((told, reaped));
        }
    }
}

/// `me`'s children's new parent (Linux find_new_reaper): another live
/// thread of its group, else a live thread of the nearest ancestor
/// process in its pid namespace that is a child subreaper, else that
/// namespace's init (its child reaper).
/// Unlike Linux, every ancestor is checked, with no has_child_subreaper
/// shortcut: that flag is set on every descendant of a subreaper (fork,
/// walk_process_tree), and an orphan only moves up, so the walk finds
/// the same reaper.
fn find_reaper(table: &GlobalTaskTable, me: &TaskRef) -> Option<TaskRef> {
    if let Some(t) = live_thread(table, me.pid) {
        return Some(t);
    }
    let v = table.view(me)?;
    let level = v.thread_pid_ref().map(|p| p.level);
    let mut p = v.real_parent();
    while let Some(t) = p {
        // An ancestor gone from the list, or in another pid namespace,
        // ends the walk: the namespace's init adopts (Linux
        // find_new_reaper ends at the child_reaper, by
        // task_pid(reaper)->level)
        let Some(v) = table.view(t) else { break };
        if v.thread_pid_ref().map(|p| p.level) != level {
            break;
        }
        if v.task.signal().is_some_and(|s| s.subreaper())
            && let Some(r) = live_thread(table, t.pid)
        {
            return Some(r);
        }
        p = v.real_parent();
    }
    crate::task::pidns::child_reaper(table, me.pid_ns())
}

/// A thread of process `pid` that has not started exiting (Linux
/// find_alive_thread: !PF_EXITING)
pub(crate) fn live_thread(table: &GlobalTaskTable, pid: Pid) -> Option<TaskRef> {
    table
        .threads(pid)
        .find(crate::signal::task_live)
        .map(|t| task_ref(t.task))
}

/// The exiting task becomes a zombie with wait status `status` and
/// tells its parent or tracer in the same TASKLIST write section (Linux
/// exit_notify: EXIT_ZOMBIE and do_notify_parent under tasklist_lock),
/// so a wait never reaps it before its signal is pending: a traced task
/// its tracer; a leader with no other thread left to report it
/// (thread_group_empty) its parent. An untraced non-leader thread
/// leaves the task list in that section (Linux autoreaps it), and if it
/// was the last of a group whose leader is a zombie, the leader tells
/// there. A child the parent does not wait for is released at once
/// (autoreap).
// Not inlined: its send path's stack is used only for the call, not
// added to exit_current's frame for the rest of the exit
#[inline(never)]
fn exit_notify(tid: Tid, status: i32, group_dead: bool) {
    // Entries a SIGCONT to an orphaned group flushes: dropped with no
    // lock held
    let mut gone = crate::signal::SigPending::new();
    let done = {
        let mut table = TASKLIST.write();
        // Its process's exit may orphan its group (Linux exit_notify:
        // kill_orphaned_pgrp(tsk->group_leader, NULL) when group_dead)
        if group_dead && let Some(leader) = table.get(current().pid).map(|v| v.task) {
            crate::task::pgrp::kill_orphaned_pgrp(&table, leader, None, &mut gone);
        }
        exit_locked(&mut table, tid, status)
    };
    drop(gone);
    if let Some(done) = done {
        done.finish();
    }
    // An exec in its group waits for it to leave or, as the leader, to
    // be a zombie (Linux exit_notify: notify_count < 0 ->
    // wake_up_process(group_exec_task))
    if let Some(s) = current().signal() {
        wake_exec(s);
    }
}

/// The thread of `sig`'s group whose exec waits for the others
/// (de_thread) rechecks (Linux wake_up_process(sig->group_exec_task)
/// from __exit_signal and exit_notify). TASKLIST not held.
fn wake_exec(sig: &crate::signal::SignalStruct) {
    if let crate::signal::GroupExit::Exec(tid) = sig.group_exit()
        && let Some(t) = TASKLIST.read().task(tid)
    {
        crate::task::sched::try_to_wake_up(&t, crate::task::sched::WakeMode::Any);
    }
}

/// [`exit_notify`]'s TASKLIST write section for task `tid`
fn exit_locked(table: &mut GlobalTaskTable, tid: Tid, status: i32) -> Option<Unhashed> {
    let t = table.get(tid)?;
    let (pid, traced, leader, is_umh) = (
        t.task.pid,
        t.task.ptrace() != 0,
        t.leader,
        t.task.umh_done.get().is_some(),
    );
    // A traced task stays for its tracer, a leader for its parent; an
    // untraced thread goes now
    let stays = traced || leader;
    let teller = if stays {
        (traced || !group_pending(table, pid, &[tid])).then_some(Zombie::Exiting(tid))
    } else {
        thread_teller(table, pid, tid)
    };
    if let Some(mut t) = table.get_mut(tid) {
        t.exit_state = ExitState::Zombie(status);
    }
    if !stays {
        // An untraced thread's pidfd pollers (Linux exit_notify:
        // do_notify_pidfd for an untraced sub-thread); its removal
        // wakes them again
        notify_pidfd(table, tid);
        return Some(unhash_thread(table, tid, teller));
    }
    if is_umh && !traced {
        // Kernel usermode helper: auto-reap cleanly with no parent signal or zombie.
        let gone = reap_locked(table, tid);
        return Some(Unhashed {
            thread: None,
            told: None,
            gone,
            ptracer_cred: None,
        });
    }
    let (told, gone) = tell(table, teller);
    Some(Unhashed {
        thread: None,
        told,
        gone,
        ptracer_cred: None,
    })
}

/// What a TASKLIST write section that released zombies leaves for
/// after the lock (Linux release_task's work past tasklist_lock): the
/// thread it took out of the list, its leader's notice, the leader it
/// autoreaped, and any detached `ptracer_cred`
#[derive(Default)]
struct Unhashed {
    /// The thread and its struct pid, pinned before the release cleared
    /// it (Linux release_task: get_pid(task_pid(p)) for proc_flush_pid)
    thread: Option<(TaskRef, Option<Arc<crate::task::pid::Pid>>)>,
    told: Option<Told>,
    gone: Option<Reaped>,
    ptracer_cred: Option<Arc<crate::task::Cred>>,
}

impl Unhashed {
    /// Release what the section took and wake whoever waits (TASKLIST
    /// not held): an exec (de_thread) waiting for the thread
    fn finish(self) {
        if let Some((t, pid)) = self.thread {
            crate::fs::filesystems::proc::proc_flush_pid(&t, pid);
            crate::cgroup::release_task(&t);
            if let Some(s) = t.signal() {
                wake_exec(s);
            }
            drop(t);
        }
        if let Some(t) = self.told {
            t.finish();
        }
        release(self.gone);
    }
}

/// Zombie `z`'s notice, if any, its queue entry made in this section
/// (GFP_ATOMIC, Linux do_notify_parent); a zombie its parent does not
/// wait for is taken out of the list (autoreap)
fn tell(table: &mut GlobalTaskTable, z: Option<Zombie>) -> (Option<Told>, Option<Reaped>) {
    let Some(z) = z else {
        return (None, None);
    };
    let told = notify(table, z);
    let gone = if told.autoreap {
        reap_locked(table, z.tid())
    } else {
        None
    };
    (Some(told), gone)
}

/// Thread `tid` (not a leader) leaves the task list (Linux
/// release_task); `z`, from [`thread_teller`] in this section, is its
/// zombie leader's notice if it was the last thread
fn unhash_thread(table: &mut GlobalTaskTable, tid: Tid, z: Option<Zombie>) -> Unhashed {
    let pid = table.get(tid).and_then(|v| v.thread_pid());
    let thread = table.remove(tid).map(|t| (t, pid));
    let (told, gone) = tell(table, z);
    Unhashed {
        thread,
        told,
        gone,
        ptracer_cred: None,
    }
}

/// The notice thread `tid` of process `pid` leaving the list sends:
/// its zombie leader's, if it is the last thread but the leader
fn thread_teller(table: &GlobalTaskTable, pid: Pid, tid: Tid) -> Option<Zombie> {
    last_thread(table, pid, tid).then_some(Zombie::Leader(pid))
}

/// The exiting tracer `me`'s zombie tracees are detached, one per
/// TASKLIST write section, leaders first (Linux exit_ptrace ->
/// __ptrace_detach, its dead list released after the lock): a thread
/// is released, the last of its group telling its zombie leader's
/// parent (release_task); a leader with no thread left tells its real
/// parent as if never traced, or, if that is `me`'s own process, is
/// released if that process does not wait for children
pub fn detach_zombies(me: &Task) {
    loop {
        let done = detach_zombie(&mut TASKLIST.write(), me);
        let Some(done) = done else {
            break;
        };
        done.finish();
    }
}

/// [`detach_zombies`]'s TASKLIST write section for one zombie `me`
/// traces
fn detach_zombie(table: &mut GlobalTaskTable, me: &Task) -> Option<Unhashed> {
    let (tid, pid, leader, ppid) = traced_zombie(table, me)?;
    let (z, dead) = if !leader {
        (thread_teller(table, pid, tid), true)
    } else if group_pending(table, pid, &[pid]) {
        (None, false)
    } else if ppid != me.pid {
        (Some(Zombie::Detached(tid)), false)
    } else {
        (None, crate::signal::notify::ignoring_children(table, me))
    };
    let ptracer_cred = table
        .task(tid)
        .and_then(|t| crate::task::ptrace::ptrace_unlink(table, &t));
    if !leader {
        let mut u = unhash_thread(table, tid, z);
        u.ptracer_cred = ptracer_cred;
        return Some(u);
    }
    let (told, mut gone) = tell(table, z);
    if dead {
        gone = reap_locked(table, tid);
    }
    Some(Unhashed {
        thread: None,
        told,
        gone,
        ptracer_cred,
    })
}

/// A zombie `me` traces, a leader first: its tid, pid, whether it
/// leads, its real parent's pid
fn traced_zombie(table: &GlobalTaskTable, me: &Task) -> Option<(Tid, Pid, bool, Pid)> {
    table
        .ptraced(me)
        .find(|t| t.is_zombie() && t.leader)
        .or_else(|| table.ptraced(me).find(|t| t.is_zombie()))
        .map(|t| (t.task.tid(), t.task.pid, t.leader, t.ppid()))
}

/// Wake the pidfd pollers of zombie `tid` (Linux do_notify_pidfd,
/// under tasklist_lock): it exited, so a poll may now see it readable
/// ([`pidfd_exited`])
pub fn notify_pidfd(table: &GlobalTaskTable, tid: Tid) {
    if let Some(p) = table.get(tid).and_then(|t| t.thread_pid()) {
        p.wait_pidfd.wake_poll(u32::from(
            crate::io::poll::POLLIN | crate::io::poll::POLLRDNORM,
        ));
    }
}

/// What a pidfd poll sees of the task `pid` names (Linux pidfd_poll,
/// with TASKLIST's read lock for its RCU read side): None once it is
/// released; Some(true) once it is a zombie, unless it leads a group
/// with another thread still listed (delay_group_leader: a thread
/// still running or exiting, or a traced zombie its tracer has not
/// reaped)
pub fn pidfd_exited(pid: &crate::task::pid::Pid) -> Option<bool> {
    let table = TASKLIST.read();
    let tid = table.pid_tid(pid)?;
    let t = table.get(tid)?;
    let delayed = t.leader && group_pending(&table, t.task.pid, &[tid]);
    Some(t.is_zombie() && !delayed)
}

/// Thread `tid` of process `pid` is the last but its zombie leader:
/// its removal leaves the leader with no thread to wait for (Linux
/// release_task: thread_group_empty and the leader's EXIT_ZOMBIE)
fn last_thread(table: &GlobalTaskTable, pid: Pid, tid: Tid) -> bool {
    table
        .get(pid)
        .is_some_and(|l| l.leader && l.is_zombie() && !group_pending(table, pid, &[pid, tid]))
}

/// Process `pid`'s leader is an untraced zombie with no other thread
/// left: a new parent is told of it (Linux reparent_leader: !ptrace,
/// EXIT_ZOMBIE, thread_group_empty); a traced one is its tracer's
fn leader_waits(table: &GlobalTaskTable, pid: Pid) -> bool {
    table.get(pid).is_some_and(|l| {
        l.leader && l.task.ptrace() == 0 && l.is_zombie() && !group_pending(table, pid, &[pid])
    })
}

/// A zombie leader no one will wait for, taken out of the task list
/// under TASKLIST (Linux EXIT_DEAD, then release_task after the lock)
struct Reaped {
    t: TaskRef,
    /// Its parent, which rechecks once it is gone
    parent: Option<TaskRef>,
    /// Its struct pid, pinned for proc_flush_pid
    pid: Option<Arc<crate::task::pid::Pid>>,
    ucounts: crate::task::UcountsRef,
}

/// Take zombie `tid` out of the task list for [`release`]
fn reap_locked(table: &mut GlobalTaskTable, tid: Tid) -> Option<Reaped> {
    let (ucounts, pid, parent) = match table.get(tid) {
        Some(t) if t.is_zombie() => (t.ucounts(), t.thread_pid(), t.real_parent().map(task_ref)),
        _ => return None,
    };
    table.remove(tid).map(|t| Reaped {
        t,
        parent,
        pid,
        ucounts,
    })
}

/// Release a zombie leader [`reap_locked`] took (Linux release_task of
/// an autoreaped child): its RLIMIT_NPROC charge dropped, its parent's
/// waiters recheck (it was their child until now: Linux marks it
/// EXIT_DEAD, which wait skips, in the section that notified them); its
/// run queue keeps it if it still runs. TASKLIST not held.
fn release(gone: Option<Reaped>) {
    let Some(Reaped {
        t,
        parent,
        pid,
        ucounts,
    }) = gone
    else {
        return;
    };
    crate::fs::filesystems::proc::proc_flush_pid(&t, pid);
    crate::cgroup::release_task(&t);
    ucounts.dec(crate::task::Ucount::Nproc, 1);
    drop(t);
    if let Some(p) = parent {
        crate::signal::notify::wake_up_parent(&p);
    }
}

/// Exit the current task and switch to another
///
/// This function never returns. The current task is removed from the
/// run queue (but kept in TASKLIST as zombie), and execution switches
/// to the next available task (typically idle if no others).
///
/// With a `status`, the task becomes a zombie carrying it once everything
/// it owned is released (Linux exit_notify after exit_mm/exit_files): a
/// parent's wait never sees it, and never removes it, while it still
/// runs on its resources.
pub fn exit_current(status: Option<i32>) -> ! {
    let tid = current_tid();
    let mut group_dead = false;

    // Release the task's resources first, without the rq lock: these paths
    // take sleeping-context locks and may wake other tasks (futex CLEARTID,
    // robust futexes), which needs this CPU's rq lock.
    if tid != 0 {
        // One fewer thread not exiting; the group's last makes its
        // status the group's before anything else, so the steps below
        // see a group that is exiting (Linux do_exit:
        // synchronize_group_exit)
        if let Some(s) = current().signal() {
            s.sync_exit(&current(), status);
        }
        // A tracer that asked sees the exit first, the exit code its
        // message (Linux do_exit: ptrace_event(PTRACE_EVENT_EXIT))
        crate::task::ptrace::ptrace_event(
            crate::task::ptrace::PTRACE_EVENT_EXIT,
            u64::from(status.unwrap_or(0) as u32),
        );
        // Its io_uring requests end first, so none outlives the task
        // (Linux do_exit: io_uring_files_cancel, which runs the task's
        // callbacks as it waits)
        crate::io::io_uring::task_cancel(false);
        crate::task::task_work::exit_signal_task_work();
        // PF_EXITING, set under the group lock and Task.sig, then the
        // group signals this thread would have taken go to another
        // (Linux exit_signals)
        crate::signal::exit_signals();

        // Exactly one thread, the one taking the group's live count to
        // zero, does the group-level exit work (Linux do_exit:
        // group_dead = atomic_dec_and_test(&signal->live))
        group_dead = current().signal().is_none_or(|s| s.thread_exiting());

        // Nothing reaps orphans or keeps userspace going without the
        // global init: its death is fatal, and loud (Linux do_exit:
        // is_global_init when group_dead), not a silent idle machine
        if group_dead
            && current_pid() == 1
            && let Some(st) = status
        {
            panic!("Attempted to kill init! exitcode={:#010x}", st);
        }

        // The group's last thread writes the accounting record while the
        // task still has its mm, files and identity (Linux acct_process
        // when group_dead, before exit_mm/exit_files)
        if let Some(st) = status
            && group_dead
        {
            crate::task::acct::write_acct_record(st);
        }

        // A non-leader thread is released at exit (Linux autoreaps it):
        // its RLIMIT_NPROC charge goes now; a process's when it is reaped
        {
            let me = current();
            if me.pid_alive() && me.tid() != me.pid {
                me.ucounts().dec(crate::task::Ucount::Nproc, 1);
            }
        }

        // Clean up filesystem context for exiting task
        crate::fs::exit_task_fs(&current());

        // Clean up FD table for exiting task
        crate::task::fdtable::exit_task_fd(&current());
        // POSIX locks went as the last user of the descriptor table
        // closed its descriptors (exit_task_fd; Linux close_files ->
        // filp_flush -> locks_remove_posix)
        if group_dead {
            // A session leader's session loses its controlling tty
            // (Linux do_exit -> disassociate_ctty(1))
            crate::tty::jobctrl::disassociate_ctty(true);
        }

        // Clean up SysV semaphore undo list for exiting task
        // This may apply undo operations if this is the last holder
        // MUST be done BEFORE exit_task_ns() since exit_sem needs IPC namespace
        crate::ipc::sem::exit_sem(&current());

        // Clean up I/O context for exiting task
        crate::block::ioprio::remove_task_io_context(&current());
        current().task_frag.release();

        // Clean up namespace context for exiting task
        crate::ns::exit_task_ns(&current());

        // Clean up seccomp state for exiting task
        crate::seccomp::exit_seccomp(&current());

        // Release task keyring references (and key quota) in thread context
        crate::keys::keyring::exit_keyrings(&current());

        // The group's last thread deletes its timers (Linux exit_itimers
        // when group_dead)
        if group_dead && let Some(sig) = current().signal() {
            crate::time::posix_timer::exit_itimers(sig);
        }

        // Release contended PI futexes first (handing off with OWNER_DIED),
        // then walk the user robust list for uncontended PI and non-PI futexes,
        // and mark PI/robust exit done so contending PI lockers wake up.
        crate::task::futex::exit_pi_state_list(&current());
        crate::task::futex::exit_robust_list(&current());
        current().set_flag(crate::task::pf::EXITPIDONE);
        crate::task::futex::wake_pi_exit_waiters();

        // Handle CLONE_CHILD_CLEARTID: write 0 and wake futex waiters
        // This must be done before switching away since we need to be in
        // the task's address space to write to user memory
        do_clear_child_tid(&current());

        // Signal vfork completion if parent is waiting
        // This must be done after CLEARTID but before we switch away
        signal_vfork_done();
        crate::task::umh::signal_umh_done(status.unwrap_or(0));
    }

    // Leave the address space (Linux exit_mm, after mm_release above has
    // used it for the robust list and CLEARTID): the last user tears it
    // down
    if tid != 0 {
        crate::mm::exit_mm();
        // The files its descriptors, address space and the rest held
        // are released now, before a parent can see it exited; then no
        // callback can be queued on it any more, and a file it still
        // drops goes to the delayed list (Linux do_exit: exit_mm,
        // exit_files, exit_fs, exit_task_namespaces, then
        // exit_task_work)
        crate::task::task_work::exit_task_work();
        forget_original_parent();
        // Out of its cgroup while still running, before it is a zombie
        // a waiting parent may reap at once (Linux do_exit: cgroup_exit
        // before exit_notify); TASKLIST is not held
        crate::cgroup::detach_task(&current());
    }
    if let Some(st) = status {
        exit_notify(tid, st, group_dead);
    }

    do_task_dead()
}

/// sys_exit - terminate the calling thread; the low 8 bits of `status`
/// are reported to the parent. Never returns: the task becomes a zombie
/// and the scheduler switches away.
pub fn sys_exit(status: i32) -> u64 {
    do_exit((status & 0xff) << 8)
}

/// sys_exit_group - terminate every thread of the process (Linux
/// do_group_exit)
pub fn sys_exit_group(status: i32) -> u64 {
    crate::signal::do_group_exit((status & 0xff) << 8)
}

/// Terminate the current task with a Linux wait status word
///
/// `(code << 8)` for a normal exit, the signal number (| 0x80 if a core was
/// dumped) for a signal death, exactly what wait4 reports.
pub fn do_exit(wait_status: i32) -> ! {
    // Release everything, become a zombie carrying the status for
    // wait4/waitid, switch away (never returns)
    exit_current(Some(wait_status));
}

/// sys_wait4 - wait for a child to change state
///
/// `pid` > 0 names one child, -1 any child, 0 any child of the caller's
/// process group, < -1 any child of group `-pid`. The status goes to
/// `wstatus` and the child's resource usage to `rusage`, each if not
/// NULL. Returns the child's pid, or 0 with WNOHANG when none is ready;
/// ECHILD if no child matches.
pub fn sys_wait4(
    pid: i32,
    wstatus: UserPtr<i32>,
    options: i32,
    rusage: UserPtr<Rusage>,
) -> KernelResult<i64> {
    use super::wait_options::{__WALL, __WCLONE, __WNOTHREAD, WCONTINUED, WNOHANG, WUNTRACED};
    let pid = i64::from(pid);

    // Linux kernel_wait4: WEXITED/WNOWAIT and the like are waitid-only
    let valid = WNOHANG | WUNTRACED | WCONTINUED | __WNOTHREAD | __WCLONE | __WALL;
    if options & !valid != 0 {
        return Err(KernelError::InvalidArgument);
    }

    // Its negation names no group (Linux kernel_wait4)
    if pid == i64::from(i32::MIN) {
        return Err(KernelError::NoProcess);
    }
    let current_pid = current_pid();
    let pid = wait_target(pid).ok_or(KernelError::NoChild)?;

    use super::sched::{SleepState, schedule};
    use crate::signal::signal_pending;
    use crate::sync::waitqueue::WaitEntry;

    // Sleep on the group's wait_chldexit until a matching child is
    // reportable (Linux do_wait)
    let sig = current().signal().cloned().ok_or(KernelError::NoChild)?;
    let wq = &sig.wait_chldexit;
    enum Wait4Hit {
        None,
        Report {
            pid: i64,
            status: i32,
            rusage: Rusage,
        },
    }
    let w = core::pin::pin!(WaitEntry::new());
    let hit = loop {
        wq.prepare_to_wait(w.as_ref(), SleepState::Interruptible);

        // A tracee's ptrace stop: (code << 8) | 0x7f (Linux
        // wait_task_stopped)
        if let Some((tid, code, _, ru)) = wait_traced(current_pid, pid, false) {
            break Ok(Wait4Hit::Report {
                pid: tid as i64,
                status: ((code as i32) << 8) | 0x7f,
                rusage: ru,
            });
        }
        if let Some(rep) = reap_zombie_child_times(current_pid, pid, options) {
            // The zombie holds the Linux wait status word; the child's
            // and its children's rusage (Linux getrusage(RUSAGE_BOTH))
            break Ok(Wait4Hit::Report {
                pid: rep.pid as i64,
                status: rep.status,
                rusage: rep.rusage,
            });
        }
        // A group stop (WUNTRACED): (sig << 8) | 0x7f; a continue
        // (WCONTINUED): 0xffff; the child's rusage either way (Linux
        // wait_task_stopped, wait_task_continued: getrusage(p,
        // RUSAGE_BOTH))
        if let Some((tid, r, _, ru)) = wait_jobctl(current_pid, pid, options) {
            let status = match r {
                JobReport::Stopped(code) => ((code as i32) << 8) | 0x7f,
                JobReport::Continued => 0xffff,
            };
            break Ok(Wait4Hit::Report {
                pid: tid as i64,
                status,
                rusage: ru,
            });
        }

        // No zombie child found - check if we have any children at all
        if !has_children(current_pid, pid, options) && !has_tracees(current_pid, pid) {
            break Err(KernelError::NoChild);
        }

        // If WNOHANG, return 0 (no child ready)
        if options & WNOHANG != 0 {
            break Ok(Wait4Hit::None);
        }

        if signal_pending() {
            break Err(KernelError::RestartSys);
        }
        schedule();
    };
    // Finish wait (back to Running & unqueued) BEFORE faulting usercopy.
    wq.finish_wait(w.as_ref());
    match hit? {
        Wait4Hit::None => Ok(0),
        Wait4Hit::Report {
            pid,
            status,
            rusage: ru,
        } => {
            put_status(wstatus, status)?;
            put_wait_rusage(rusage, &ru)?;
            Ok(pid)
        }
    }
}

/// Store wait4's status word, if asked for
fn put_status(wstatus: UserPtr<i32>, st: i32) -> KernelResult<()> {
    if !wstatus.is_null() {
        wstatus.write(&st)?;
    }
    Ok(())
}

/// Store a reported child's resource usage, if asked for
fn put_wait_rusage(rusage: UserPtr<Rusage>, ru: &Rusage) -> KernelResult<()> {
    if !rusage.is_null() {
        put_rusage(rusage, ru)?;
    }
    Ok(())
}

/// wait4's `pid` (> 0 a child, < -1 a group, 0 the caller's group, -1
/// any) with the caller's numbers made root ones: None if it names a
/// pid the caller does not see, which no child matches (Linux
/// find_get_pid: NULL, so ECHILD)
fn wait_target(pid: i64) -> Option<i64> {
    use crate::task::pid::from_vnr;
    let root = |nr: u64| from_vnr(nr).and_then(|r| i64::try_from(r).ok());
    match pid {
        -1 | 0 => Some(pid),
        p if p > 0 => root(p as u64),
        p => root(p.unsigned_abs()).map(|r| -r),
    }
}

/// The siginfo bytes waitid writes: si_signo through si_status
const WAITID_INFO: usize = 28;

/// Write the siginfo fields waitid fills (Linux kernel_waitid's
/// unsafe_put_user: si_signo through si_status, the rest untouched)
fn put_waitid_info(infop: UserPtr<SigInfo>, info: &SigInfo) -> KernelResult<()> {
    use crate::util::pod::IntoBytes;
    if infop.is_null() {
        return Ok(());
    }
    let head = &info.as_bytes()[..WAITID_INFO];
    crate::uaccess::copy_to_user(infop.addr(), head)?;
    Ok(())
}

/// SIGCHLD info for waitid: `code` (CLD_*), the child, its real uid
/// `kuid` as the caller's user namespace numbers it (Linux
/// wait_task_zombie, wait_task_stopped: from_kuid_munged of task_uid)
/// and its status
fn chld_info(code: i32, pid: i32, kuid: u32, status: i32) -> crate::signal::SigInfo {
    let fields = crate::signal::SigFields::Chld {
        pid,
        uid: crate::ns::current_user_ns().from_kuid_munged(kuid),
        status,
        utime: 0,
        stime: 0,
    };
    crate::signal::SigInfo::new(crate::signal::SIGCHLD, code, fields)
}

/// sys_waitid - wait for a child to change state, reported as a
/// siginfo
///
/// `idtype` and `id` name the children: P_PID one child, P_PGID a
/// process group's (0: the caller's), P_ALL any, P_PIDFD the process of
/// pidfd `id`. `options` are WEXITED, WSTOPPED, WCONTINUED, WNOHANG and
/// WNOWAIT. `infop` and `rusage` (Linux kernel/exit.c: waitid takes 5
/// arguments) are filled if not NULL. Returns 0, also with WNOHANG when
/// no child is ready; ECHILD if no child matches.
pub fn sys_waitid(
    idtype: i32,
    id: u64,
    infop: UserPtr<SigInfo>,
    options: i32,
    rusage: UserPtr<Rusage>,
) -> KernelResult<i64> {
    use super::sched::{SleepState, schedule};
    use super::wait_options::{
        __WALL, __WCLONE, __WNOTHREAD, WCONTINUED, WEXITED, WNOHANG, WNOWAIT, WSTOPPED,
    };
    use crate::signal::signal_pending;
    use crate::sync::waitqueue::WaitEntry;

    const VALID_OPTIONS: i32 =
        WNOHANG | WNOWAIT | WEXITED | WSTOPPED | WCONTINUED | __WNOTHREAD | __WCLONE | __WALL;

    if !infop.is_null() && !crate::uaccess::access_ok(infop.addr(), WAITID_INFO) {
        return Err(KernelError::BadAddress);
    }
    if options & !VALID_OPTIONS != 0 || options & (WEXITED | WSTOPPED | WCONTINUED) == 0 {
        return Err(KernelError::InvalidArgument);
    }

    let current_pid = current_pid();
    let (wait_pid, nohang) = waitid_resolve_target(idtype, id, options & WNOHANG != 0)?;

    let sig = current().signal().cloned().ok_or(KernelError::NoChild)?;
    let wq = &sig.wait_chldexit;
    let w = core::pin::pin!(WaitEntry::new());
    let result = loop {
        wq.prepare_to_wait(w.as_ref(), SleepState::Interruptible);

        if let Some(found) = waitid_try_collect(current_pid, wait_pid, options) {
            break Ok(Some(found));
        }
        if !has_children(current_pid, wait_pid, options) && !has_tracees(current_pid, wait_pid) {
            break Err(KernelError::NoChild);
        }
        if nohang {
            break Ok(None);
        }
        if signal_pending() {
            break Err(KernelError::RestartSys);
        }
        schedule();
    };
    // Finish wait (back to Running & unqueued) BEFORE faulting usercopy.
    wq.finish_wait(w.as_ref());
    match result? {
        Some((info, ru)) => {
            put_wait_rusage(rusage, &ru)?;
            put_waitid_info(infop, &info)?;
            Ok(0)
        }
        None => {
            put_waitid_info(infop, &SigInfo::default())?;
            if options & WNOHANG == 0 {
                return Err(KernelError::WouldBlock);
            }
            Ok(0)
        }
    }
}

/// Resolve `waitid(idtype, id)` to a root-namespace wait target and effective
/// non-blocking flag (Linux `kernel_waitid_prepare`: O_NONBLOCK on a pidfd
/// implies non-blocking wait).
fn waitid_resolve_target(idtype: i32, id: u64, mut nohang: bool) -> KernelResult<(i64, bool)> {
    use super::wait_options::{P_ALL, P_PGID, P_PID, P_PIDFD};
    let upid = id as i32;
    let raw = match idtype {
        P_ALL => -1,
        P_PID => {
            if upid <= 0 {
                return Err(KernelError::InvalidArgument);
            }
            i64::from(upid)
        }
        P_PGID => {
            if upid < 0 {
                return Err(KernelError::InvalidArgument);
            }
            if upid == 0 { 0 } else { -i64::from(upid) }
        }
        P_PIDFD => {
            if upid < 0 {
                return Err(KernelError::InvalidArgument);
            }
            let file = crate::task::fdtable::fget(super::Fd::from_raw(upid))?;
            let pid = crate::task::pidfd::get_pidfd_pid(&file).ok_or(KernelError::BadFd)?;
            nohang |= file.get_flags() & crate::fs::file::flags::O_NONBLOCK != 0;
            return Ok((pid as i64, nohang));
        }
        _ => return Err(KernelError::InvalidArgument),
    };
    let target = wait_target(raw).ok_or(KernelError::NoChild)?;
    Ok((target, nohang))
}

/// Poll for a reportable traced, zombie, or job-control child event.
fn waitid_try_collect(current_pid: Pid, wait_pid: i64, options: i32) -> Option<(SigInfo, Rusage)> {
    use super::wait_options::{WEXITED, WNOWAIT};
    use crate::signal::si_code;

    if let Some((tid, code, uid, ru)) = wait_traced(current_pid, wait_pid, options & WNOWAIT != 0) {
        return Some((
            chld_info(si_code::CLD_TRAPPED, tid as i32, uid, code as i32),
            ru,
        ));
    }

    if options & WEXITED != 0
        && let Some(rep) = reap_zombie_child_times(current_pid, wait_pid, options)
    {
        let termsig = rep.status & 0x7f;
        let (code, status) = if termsig == 0 {
            (si_code::CLD_EXITED, (rep.status >> 8) & 0xff)
        } else if rep.status & 0x80 != 0 {
            (si_code::CLD_DUMPED, termsig)
        } else {
            (si_code::CLD_KILLED, termsig)
        };
        return Some((chld_info(code, rep.pid as i32, rep.uid, status), rep.rusage));
    }

    if let Some((tid, r, uid, ru)) = wait_jobctl(current_pid, wait_pid, options) {
        let (code, status) = match r {
            JobReport::Stopped(c) => (si_code::CLD_STOPPED, c as i32),
            JobReport::Continued => (si_code::CLD_CONTINUED, crate::signal::SIGCONT.nr() as i32),
        };
        return Some((chld_info(code, tid as i32, uid, status), ru));
    }
    None
}
