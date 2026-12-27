//! Process groups and sessions (Linux kernel/sys.c): the syscalls,
//! the setpgid/setsid moves under TASKLIST, and group lookups. Syscalls:
//! - getpgid, setpgid (process group ID)
//! - getsid, setsid (session ID)

use crate::util::error::{KernelError, KernelResult};

use super::Pid;
use super::tasklist::{GlobalTaskTable, TASKLIST, vpid_task};
use alloc::sync::Arc;

/// sys_getpgid - the process group ID of process `pid` (0: the
/// caller)
pub fn sys_getpgid(pid: i32) -> KernelResult<i64> {
    if pid < 0 {
        return Err(KernelError::NoProcess);
    }
    // Its own: read under RCU, no lock (Linux task_pgrp(current))
    if pid == 0 {
        return Ok(i64::from(super::current::current_pgid_vnr()));
    }
    // The caller's number (Linux find_task_by_vpid, under RCU);
    // reported in the caller's namespace, 0 for a group outside it
    // (Linux pid_vnr(task_pgrp(p)))
    let pgid = vpid_pgrp_vnr(pid as u64, false).ok_or(KernelError::NoProcess)?;
    Ok(i64::from(pgid))
}

/// sys_getpgrp - legacy x86-64 alias for `getpgid(0)`
pub fn sys_getpgrp() -> KernelResult<i64> {
    sys_getpgid(0)
}

/// sys_getsid - the session ID of process `pid` (0: the caller). As in
/// Linux, a process of another session may be queried (no EPERM).
pub fn sys_getsid(pid: i32) -> KernelResult<i64> {
    if pid < 0 {
        return Err(KernelError::NoProcess);
    }
    // Its own: read under RCU, no lock (Linux task_session(current))
    if pid == 0 {
        return Ok(i64::from(super::current::current_sid_vnr()));
    }
    let sid = vpid_pgrp_vnr(pid as u64, true).ok_or(KernelError::NoProcess)?;
    Ok(i64::from(sid))
}

/// sys_setpgid - set process group ID
///
/// Sets the process group ID of the process specified by pid to pgid.
/// If pid is 0, the calling process's PID is used.
/// If pgid is 0, the PID is used as the new PGID (creating a new process group).
///
/// - Only the caller's own process or a child of it (same session, not
///   yet exec'd: EPERM, EACCES; anything else ESRCH)
/// - Cannot change PGID of session leader
/// - Target PGID must exist in same session, or pgid==pid (new group)
pub fn sys_setpgid(pid: i32, pgid: i32) -> KernelResult<()> {
    let caller_pid = super::current::current_pid();
    // Linux: a negative pgid is EINVAL, a negative pid names no task
    if pgid < 0 {
        return Err(KernelError::InvalidArgument);
    }
    if pid < 0 {
        return Err(KernelError::NoProcess);
    }
    // The caller's numbers (Linux find_task_by_vpid, find_vpid): a
    // process it does not see is ESRCH, a group EPERM (none of its
    // session)
    let target_pid =
        super::pid::from_vnr_or(pid as Pid, caller_pid).ok_or(KernelError::NoProcess)?;
    let new_pgid = if pgid == 0 || pgid == pid {
        target_pid
    } else {
        super::pid::from_vnr(pgid as Pid).ok_or(KernelError::NotPermitted)?
    };
    set_task_pgid(caller_pid, target_pid, new_pgid)
}

/// sys_setsid - create session and set process group ID
///
/// Creates a new session if the calling process is not a process group leader.
/// Upon return, the calling process will be:
/// - The session leader of the new session
/// - The process group leader of a new process group
/// - Have no controlling terminal
///
/// Returns the session ID (the caller's pid); EPERM if the caller is a
/// session leader or a process group with its id exists.
pub fn sys_setsid() -> KernelResult<i64> {
    let new_sid = create_session(super::current::current_pid())?;
    Ok(i64::from(super::pid::vnr(new_sid)))
}

/// Is group `pg` orphaned: no member has a parent in another group of
/// its session (Linux will_become_orphaned_pgrp(pg, NULL); processes
/// that exited, every thread of them, and children of the global init
/// do not count)
pub fn pgrp_orphaned(pg: &crate::task::pid::Pid) -> bool {
    orphaned_in(&TASKLIST.read(), pg, None)
}

/// Two struct pids are one
fn same_pid(a: Option<&crate::task::pid::Pid>, b: &crate::task::pid::Pid) -> bool {
    a.is_some_and(|a| core::ptr::eq(a, b))
}

/// [`pgrp_orphaned`] under the caller's TASKLIST hold, not counting
/// member `ignored` (Linux will_become_orphaned_pgrp)
fn orphaned_in(
    table: &crate::task::tasklist::GlobalTaskTable,
    pg: &crate::task::pid::Pid,
    ignored: Option<&crate::task::Task>,
) -> bool {
    !table.pgrp(pg).any(|m| {
        // A process is gone once its leader has exited and no other
        // thread is left (Linux: exit_state and thread_group_empty); a
        // zombie leader with live threads still counts
        let gone = m.is_zombie() && table.threads(m.task.pid).nth(1).is_none();
        if ignored.is_some_and(|i| core::ptr::eq(i, m.task)) || gone {
            return false;
        }
        let Some(parent) = m.real_parent() else {
            return false;
        };
        if parent.pid == 1 {
            return false;
        }
        let Some(p) = table.view(parent) else {
            return false;
        };
        let Some(ms) = m.session() else {
            return false;
        };
        !same_pid(p.pgrp(), pg) && same_pid(p.session(), ms)
    })
}

/// A process of group `pg` is in a completed group stop (Linux
/// has_stopped_jobs)
fn has_stopped_jobs(
    table: &crate::task::tasklist::GlobalTaskTable,
    pg: &crate::task::pid::Pid,
) -> bool {
    table
        .pgrp(pg)
        .any(|m| crate::signal::stop::group_stopped(m.task, table))
}

/// An exit may have orphaned the group of process `tsk` (its leader):
/// if it did, and the group has stopped jobs, every process of it gets
/// SIGHUP, then SIGCONT (Linux kill_orphaned_pgrp), under the caller's
/// TASKLIST hold; flushed entries go to `gone`.
///
/// `father` None: `tsk` exits, and was the group's only member with a
/// parent in another group of the session. Some: `tsk` is a child the
/// exiting `father` hands on, and `father` was that only link.
pub fn kill_orphaned_pgrp(
    table: &crate::task::tasklist::GlobalTaskTable,
    tsk: &crate::task::Task,
    father: Option<&crate::task::Task>,
    gone: &mut crate::signal::SigPending,
) {
    use crate::signal::{SIGCONT, SIGHUP, kill_pgrp_in};
    let Some(v) = table.view(tsk) else {
        return;
    };
    let (Some(pg), Some(ses)) = (v.pgrp(), v.session()) else {
        return;
    };
    let (parent, ignored) = match father {
        Some(f) => (Some(f), None),
        None => (v.real_parent(), Some(tsk)),
    };
    let Some(p) = parent.and_then(|p| table.view(p)) else {
        return;
    };
    if !same_pid(p.pgrp(), pg)
        && same_pid(p.session(), ses)
        && orphaned_in(table, pg, ignored)
        && has_stopped_jobs(table, pg)
    {
        kill_pgrp_in(table, pg, SIGHUP, gone);
        kill_pgrp_in(table, pg, SIGCONT, gone);
    }
}

/// The group (`session`: the session) of the task the caller numbers
/// `nr`, as the caller numbers it, 0 if outside its namespace (Linux
/// getpgid, getsid with a pid: under rcu_read_lock, find_task_by_vpid,
/// pid_vnr(task_pgrp(p)) / task_session); no TASKLIST. None (ESRCH)
/// if no task has that number or its group is gone (a released
/// leader); a kernel thread is in none, 0 (Linux init_struct_pid).
pub fn vpid_pgrp_vnr(nr: u64, session: bool) -> Option<u32> {
    let g = crate::sync::rcu::read_lock();
    let t = vpid_task(nr, &g)?;
    let p = if session {
        t.session_rcu(&g)
    } else {
        t.pgrp_rcu(&g)
    };
    match p {
        Some(p) => Some(p.nr_ns(crate::task::pid::current_pid_ns())),
        None if t.has_flag(crate::task::pf::KTHREAD) => Some(0),
        None => None,
    }
}

/// Move process `target_pid` (every thread) to group `new_pgid`
///
/// Returns Ok(()) on success, Err(errno) on failure.
/// Error codes:
/// - ESRCH (3): Process not found
/// - EPERM (1): a session leader, another session, or no group
///   `new_pgid` in the caller's session
pub fn set_task_pgid(caller_pid: Pid, target_pid: Pid, new_pgid: Pid) -> KernelResult<()> {
    // Found before TASKLIST (the pid hash's lock is not nested in it)
    let target = crate::task::pid::find_pgrp(crate::ns::init_pid_ns(), new_pgid);
    let mut table = TASKLIST.write();
    // The caller's session, in the write section that changes the
    // group (Linux sys_setpgid: task_session(group_leader))
    let caller_sid = table.get(caller_pid).map_or(0, |l| l.sid());
    setpgid_who(&table, caller_pid, target_pid, caller_sid)?;
    let pg = setpgid_target(&table, target_pid, new_pgid, target.as_ref(), caller_sid)?;
    let old = table.change_pids(target_pid, &pg, None);
    drop(table);
    drop(old);
    Ok(())
}

/// Process `pid` is the caller's own (`caller_pid`, its group leader)
/// or a child of the caller's process in its session that has not
/// exec'd (Linux sys_setpgid: ESRCH, EPERM, EACCES)
fn setpgid_who(
    table: &GlobalTaskTable,
    caller_pid: Pid,
    pid: Pid,
    caller_sid: Pid,
) -> KernelResult<()> {
    if pid == caller_pid {
        return Ok(());
    }
    let p = table.get(pid).ok_or(KernelError::NoProcess)?;
    let child = p
        .real_parent()
        .is_some_and(|parent| parent.pid == caller_pid);
    if !child {
        return Err(KernelError::NoProcess);
    }
    if p.sid() != caller_sid {
        return Err(KernelError::NotPermitted);
    }
    if !p.task.has_flag(crate::task::pf::FORKNOEXEC) {
        return Err(KernelError::PermissionDenied);
    }
    Ok(())
}

/// The group process `pid` moves to (Linux sys_setpgid's checks): not
/// a session leader, in the caller's session; `pgid` is its own pid (a
/// new group) or a group of that session
fn setpgid_target(
    table: &GlobalTaskTable,
    pid: Pid,
    pgid: Pid,
    target: Option<&Arc<crate::task::pid::Pid>>,
    caller_sid: Pid,
) -> KernelResult<Arc<crate::task::pid::Pid>> {
    let l = table.get(pid).ok_or(KernelError::NoProcess)?;
    let sid = l.sid();
    if pid == sid || sid != caller_sid {
        return Err(KernelError::NotPermitted);
    }
    if pgid == pid {
        return l.thread_pid().ok_or(KernelError::NoProcess);
    }
    let pg = target.ok_or(KernelError::NotPermitted)?;
    match table.pgrp(pg).next() {
        Some(g) if g.sid() == caller_sid => Ok(pg.clone()),
        _ => Err(KernelError::NotPermitted), // no such group in the caller's session
    }
}

/// Create a new session for the current process
///
/// Returns the new session ID; EPERM if a session leader already, or a process group with the
///   caller's pid as id exists
pub fn create_session(caller_pid: Pid) -> KernelResult<Pid> {
    let mut table = TASKLIST.write();
    let pid = {
        let l = table.get(caller_pid).ok_or(KernelError::NoProcess)?;
        let pid = l.thread_pid().ok_or(KernelError::NoProcess)?;
        // A session leader already, or a process group with the
        // caller's id exists (Linux ksys_setsid)
        if l.sid() == caller_pid || table.pgrp(&pid).next().is_some() {
            return Err(KernelError::NotPermitted);
        }
        pid
    };
    // The whole process: pid becomes sid and pgid, with no controlling
    // tty (Linux ksys_setsid: proc_clear_tty); drop displaced Arc<Tty> outside TASKLIST
    let old = table.change_pids(caller_pid, &pid, Some(&pid));
    let old_tty = table
        .get(caller_pid)
        .and_then(|l| l.task.signal())
        .and_then(|s| crate::tty::jobctrl::proc_take_tty(s));
    drop(table);
    drop((old, old_tty));
    Ok(caller_pid)
}
