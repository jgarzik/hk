//! unshare(2) (Linux kernel/fork.c: ksys_unshare, check_unshare_flags,
//! unshare_fs; fs/file.c: unshare_fd; kernel/nsproxy.c:
//! unshare_nsproxy_namespaces)
//!
//! Everything new is made before anything changes, so a failure leaves
//! the task as it was; the task itself then switches to it.

use alloc::sync::Arc;

use super::clone_flags::{
    CLONE_FILES, CLONE_FS, CLONE_NEWNS, CLONE_NEWUSER, CLONE_SIGHAND, CLONE_SYSVSEM, CLONE_THREAD,
    CLONE_VM,
};
use super::current::{Cur, current};
use super::tasklist::{TASKLIST, for_each_task_rcu, thread_group_empty};
use crate::fs::FsStruct;
use crate::ns::{CLONE_NEWIPC, CLONE_NS_FLAGS};
use crate::task::Task;
use crate::util::error::{KernelError, KernelResult};

/// What unshare takes (Linux check_unshare_flags' mask; no time
/// namespaces here)
const UNSHARE_FLAGS: u64 = CLONE_THREAD
    | CLONE_FS
    | CLONE_SIGHAND
    | CLONE_VM
    | CLONE_FILES
    | CLONE_SYSVSEM
    | CLONE_NS_FLAGS;

/// unshare(2): stop sharing the parts of the caller's context `flags`
/// name (CLONE_FILES, CLONE_FS, CLONE_SYSVSEM), or move it to new
/// namespaces (CLONE_NEW*). CLONE_THREAD, CLONE_SIGHAND and CLONE_VM
/// succeed only when there is nothing to unshare. EINVAL for another
/// flag or a thread group, handler table or address space that is
/// shared; EPERM, ENOMEM, EMFILE, ENOSPC from what is made.
pub fn sys_unshare(flags: u64) -> KernelResult<()> {
    let flags = implied(flags);
    check_unshare_flags(flags)?;
    let new_fs = unshare_fs(flags)?;
    let new_fd = if flags & CLONE_FILES != 0 {
        super::fdtable::unshare_fd()?
    } else {
        None
    };
    let new_cred = unshare_userns(flags)?;
    let user_ns = new_cred
        .as_ref()
        .map(|c| c.user_ns())
        .unwrap_or_else(crate::ns::current_user_ns);
    let new_ns = crate::ns::unshare_nsproxy(flags, &user_ns, new_fs.as_deref())?;

    let me = current();
    // A new ipc namespace also leaves the undo list: the old
    // namespace's arrays are unreachable from it
    if flags & (CLONE_NEWIPC | CLONE_SYSVSEM) != 0 {
        // As exit does (Linux exit_sem): its adjustments are applied
        // if this task was the last sharing the list
        crate::ipc::sem::exit_sem(&me);
    }
    if let Some(ns) = new_ns {
        crate::ns::switch_task_namespaces(&me, ns);
    }
    if let Some(cred) = new_cred {
        super::cred::commit_creds(cred);
    }
    if let Some(fs) = new_fs {
        crate::fs::init_task_fs(&me, fs);
    }
    if let Some(fd) = new_fd {
        super::fdtable::init_task_fd(&me, fd);
    }
    Ok(())
}

/// Prepare credentials with a newly cloned user namespace for `CLONE_NEWUSER`
/// (Linux `unshare_userns`).
fn unshare_userns(flags: u64) -> KernelResult<Option<super::cred::PreparedCred>> {
    if flags & CLONE_NEWUSER == 0 {
        return Ok(None);
    }
    let mut cred = super::cred::prepare_creds()?;
    let new_user_ns = crate::ns::UserNamespace::clone_ns(&cred.user_ns())?;
    cred.user_ns = super::cred::UserNsRef::from_arc(new_user_ns);
    Ok(Some(cred))
}

/// `flags` with the flags they imply: a user namespace is not shared
/// across a thread group or an fs context; an address space is not
/// unshared without its handlers, nor handlers without the signal
/// queues (the thread group); a mount namespace takes the fs context
fn implied(mut flags: u64) -> u64 {
    if flags & CLONE_NEWUSER != 0 {
        flags |= CLONE_THREAD | CLONE_FS;
    }
    if flags & CLONE_VM != 0 {
        flags |= CLONE_SIGHAND;
    }
    if flags & CLONE_SIGHAND != 0 {
        flags |= CLONE_THREAD;
    }
    if flags & CLONE_NEWNS != 0 {
        flags |= CLONE_FS;
    }
    flags
}

/// Linux check_unshare_flags: EINVAL for a flag unshare does not take;
/// a thread group, handler table or address space cannot be unshared,
/// so their flags pass only when the caller shares none
fn check_unshare_flags(flags: u64) -> KernelResult<()> {
    let me = current();
    let shared = flags & !UNSHARE_FLAGS != 0
        || flags & (CLONE_THREAD | CLONE_SIGHAND | CLONE_VM) != 0 && !thread_group_empty(&me)
        || flags & (CLONE_SIGHAND | CLONE_VM) != 0 && sighand_shared(&me)
        || flags & CLONE_VM != 0 && !single_threaded(&me);
    if shared {
        return Err(KernelError::InvalidArgument);
    }
    Ok(())
}

/// Another task names `t`'s handler table (Linux sighand->count > 1)
fn sighand_shared(t: &Task) -> bool {
    let table = TASKLIST.read();
    table
        .view(t)
        .and_then(|v| v.sighand())
        .is_some_and(|s| s.users(&table) > 1)
}

/// No other task uses the caller's address space (Linux
/// current_is_single_threaded): its group has one live thread, and no
/// other process was cloned with CLONE_VM from it. The count of users
/// alone does not tell: a /proc reader holds one for a moment.
fn single_threaded(me: &Cur) -> bool {
    let Some(mm) = me.mm() else {
        return true;
    };
    if crate::signal::get_task_signal_struct(me).is_some_and(|s| s.live() != 1) {
        return false;
    }
    if mm.users() == 1 {
        return true;
    }
    let g = crate::sync::rcu::read_lock();
    !for_each_task_rcu(&g).any(|t| {
        t.pid != me.pid
            && t.task_lock()
                .mm()
                .is_some_and(|m| Arc::ptr_eq(m.arc(), &mm))
    })
}

/// A private copy of the caller's fs context if CLONE_FS asks for one
/// and it is shared, or a new mount namespace will move it (Linux
/// unshare_fs); ENOMEM
fn unshare_fs(flags: u64) -> KernelResult<Option<Arc<FsStruct>>> {
    if flags & CLONE_FS == 0 {
        return Ok(None);
    }
    let Some(fs) = current().fs() else {
        return Ok(None);
    };
    // Unlocked, as in Linux: at worst a copy nobody needed
    if flags & CLONE_NEWNS == 0 && fs.users.load(core::sync::atomic::Ordering::SeqCst) == 1 {
        return Ok(None);
    }
    fs.copy().map(Some)
}
