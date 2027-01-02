//! Seccomp syscall handlers
//!
//! This module implements the seccomp(2) syscall and prctl(2) integration.

use crate::uaccess::UserPtr;
use crate::util::error::{KernelError, KernelResult};

use super::filter::{SeccompFilter, SockFprog, prepare_filter_from_user, read_fprog};
use super::{
    SECCOMP_FILTER_FLAG_LOG, SECCOMP_FILTER_FLAG_SPEC_ALLOW, SECCOMP_FILTER_FLAG_TSYNC,
    SECCOMP_FILTER_FLAG_TSYNC_ESRCH, SECCOMP_GET_ACTION_AVAIL, SECCOMP_GET_NOTIF_SIZES,
    SECCOMP_MODE_DISABLED, SECCOMP_MODE_FILTER, SECCOMP_MODE_STRICT, SECCOMP_RET_ALLOW,
    SECCOMP_RET_ERRNO, SECCOMP_RET_KILL_PROCESS, SECCOMP_RET_KILL_THREAD, SECCOMP_RET_LOG,
    SECCOMP_RET_TRACE, SECCOMP_RET_TRAP, SECCOMP_RET_USER_NOTIF, SECCOMP_SET_MODE_FILTER,
    SECCOMP_SET_MODE_STRICT,
};

/// seccomp(op, flags, args)
pub fn sys_seccomp(op: u64, flags: u64, args: u64) -> KernelResult<i64> {
    // Both unsigned int in Linux: the high bits are dropped
    let flags = u64::from(flags as u32);
    match op as u32 {
        SECCOMP_SET_MODE_STRICT => {
            if flags != 0 || args != 0 {
                return Err(KernelError::InvalidArgument);
            }
            set_seccomp_strict().map(|()| 0)
        }
        SECCOMP_SET_MODE_FILTER => {
            // No user notification: NEW_LISTENER and WAIT_KILLABLE_RECV
            // (which needs it) are unknown, so EINVAL as Linux's checks
            // of the pairs would be. SPEC_ALLOW asks to skip speculation
            // mitigations hk does not apply per task
            let known_flags = SECCOMP_FILTER_FLAG_LOG
                | SECCOMP_FILTER_FLAG_TSYNC
                | SECCOMP_FILTER_FLAG_SPEC_ALLOW
                | SECCOMP_FILTER_FLAG_TSYNC_ESRCH;
            let f = flags as u32;
            if f & !known_flags != 0 {
                return Err(KernelError::InvalidArgument);
            }
            let tsync = f & SECCOMP_FILTER_FLAG_TSYNC != 0;
            let log = f & SECCOMP_FILTER_FLAG_LOG != 0;
            let r = set_seccomp_filter(UserPtr::new(args), tsync, log)?;
            // Linux seccomp_set_mode_filter: a thread TSYNC cannot
            // cover is ESRCH, not its tid, with TSYNC_ESRCH
            if r > 0 && f & SECCOMP_FILTER_FLAG_TSYNC_ESRCH != 0 {
                return Err(KernelError::NoProcess);
            }
            Ok(r)
        }
        SECCOMP_GET_ACTION_AVAIL => {
            if flags != 0 {
                return Err(KernelError::InvalidArgument);
            }
            get_action_avail(UserPtr::new(args)).map(|()| 0)
        }
        SECCOMP_GET_NOTIF_SIZES => {
            if flags != 0 {
                return Err(KernelError::InvalidArgument);
            }
            get_notif_sizes(UserPtr::new(args)).map(|()| 0)
        }
        _ => Err(KernelError::InvalidArgument),
    }
}

/// The user notification structures' sizes (Linux
/// seccomp_get_notif_sizes): struct seccomp_notif, seccomp_notif_resp
/// and seccomp_data
fn get_notif_sizes(to: UserPtr<[u16; 3]>) -> KernelResult<()> {
    to.write(&[80, 24, 64])?;
    Ok(())
}

/// Enable STRICT seccomp mode
fn set_seccomp_strict() -> KernelResult<()> {
    let me = crate::task::current::current();
    let rcu = crate::sync::rcu::read_lock();
    let _g = crate::signal::lock_task_sighand(&me, &rcu).ok_or(KernelError::NoProcess)?;
    // Can only enable seccomp, not change modes once enabled; serialized
    // with any sibling's TSYNC by the group's siglock.
    if me.seccomp_mode() != SECCOMP_MODE_DISABLED {
        return Err(KernelError::InvalidArgument);
    }
    me.seccomp_mode
        .store(SECCOMP_MODE_STRICT, core::sync::atomic::Ordering::Release);
    Ok(())
}

/// Enable FILTER seccomp mode with a BPF program; `tsync` puts it on
/// every thread of the group (Linux SECCOMP_FILTER_FLAG_TSYNC): 0, or
/// with TSYNC the tid of a thread that cannot take it
fn set_seccomp_filter(fprog: UserPtr<SockFprog>, tsync: bool, log: bool) -> KernelResult<i64> {
    let cur = crate::task::current::current();
    let tid = cur.tid();

    // The sock_fprog is copied in and its length checked before the
    // caller's privilege (Linux seccomp_prepare_user_filter, then
    // seccomp_prepare_filter): EFAULT for a NULL program, EINVAL for an
    // empty or too long one, then EACCES without no_new_privs or
    // CAP_SYS_ADMIN.
    let prog = read_fprog(fprog.addr())?;
    if !cur.no_new_privs() && !crate::task::capable(crate::task::CAP_SYS_ADMIN) {
        return Err(KernelError::PermissionDenied);
    }

    // Capture, validate, and convert the user instruction array once
    // before acquiring CredGuard or entering the TSYNC retry loop.
    let prepared = prepare_filter_from_user(&prog)?;

    // TSYNC holds the group's cred_guard (Linux: killable) so no exec
    // changes the threads meanwhile
    let _guard = if tsync {
        Some(crate::signal::CredGuard::lock(&cur)?)
    } else {
        None
    };

    // The filter stacks on the thread's current one. It is built without
    // holding siglock, so another thread's TSYNC may replace the current
    // one meanwhile: then attach again on that one, reusing `prepared`
    // without re-reading user memory (Linux installs under sighand->siglock).
    loop {
        let existing_filter = {
            let rcu = crate::sync::rcu::read_lock();
            let g = crate::signal::lock_task_sighand(&cur, &rcu).ok_or(KernelError::NoProcess)?;
            let mode = cur.seccomp_mode();
            if mode != SECCOMP_MODE_DISABLED && mode != SECCOMP_MODE_FILTER {
                return Err(KernelError::InvalidArgument);
            }
            // SAFETY: `g` is `cur`'s `siglock`.
            unsafe { cur.seccomp_filter.clone_locked(&g) }
        };
        let new_filter = SeccompFilter::attach(&prepared, existing_filter.clone(), log)?;

        let rcu = crate::sync::rcu::read_lock();
        let g = crate::signal::lock_task_sighand(&cur, &rcu).ok_or(KernelError::NoProcess)?;
        let cur_mode = cur.seccomp_mode();
        if cur_mode != SECCOMP_MODE_DISABLED && cur_mode != SECCOMP_MODE_FILTER {
            return Err(KernelError::InvalidArgument);
        }
        let expected_ptr = existing_filter
            .as_deref()
            .map_or(core::ptr::null(), core::ptr::from_ref);
        if !core::ptr::eq(cur.seccomp_filter.as_ptr(), expected_ptr) {
            drop(g);
            drop(rcu);
            drop(new_filter);
            continue;
        }

        let nnp = cur.no_new_privs();
        if tsync && let Some(group) = cur.signal() {
            // Linux seccomp_can_sync_threads: every other live thread's
            // filter is ours or one ours stacks on; else that thread's tid
            // in the caller's PID namespace (ESRCH if not visible).
            // Exiting threads have PF_EXITING set under this same siglock.
            for t in group.threads(&g) {
                if t.tid() == tid || t.has_flag(crate::task::pf::EXITING) {
                    continue;
                }
                let mode = t.seccomp_mode();
                // SAFETY: `t` belongs to `group.threads(&g)`, so `g` is
                // `t`'s shared `siglock`.
                let t_filter = unsafe { t.seccomp_filter.borrow_locked(&g) };
                let ok = (mode == SECCOMP_MODE_DISABLED || mode == SECCOMP_MODE_FILTER)
                    && SeccompFilter::is_ancestor_of(t_filter, existing_filter.as_deref());
                if !ok {
                    let vnr = t.pid_nr_ns(cur.pid_ns(), &rcu);
                    // `return` drops the iterator, `g`, and `rcu` before
                    // dropping `new_filter` (reverse declaration order).
                    if vnr == 0 {
                        return Err(KernelError::NoProcess);
                    }
                    return Ok(i64::from(vnr));
                }
            }
        }

        // Filter before mode: syscall entry reads seccomp_mode (Acquire)
        // then borrows seccomp_filter (Acquire) lock-free. Every replaced
        // filter is `existing_filter` or an ancestor of it, which
        // `new_filter`'s `prev` chain keeps strongly referenced, so
        // dropping `old` under siglock never deallocates or invalidates a
        // concurrent sibling's `borrow_current`.
        // SAFETY: `g` is `cur`'s `siglock`; `new_filter` stacks on `cur`'s
        // verified current filter.
        let old = unsafe { cur.seccomp_filter.replace_locked(new_filter.clone(), &g) };
        debug_assert!(
            old.as_ref()
                .is_none_or(|f| alloc::sync::Arc::strong_count(f) >= 2)
        );
        drop(old);
        cur.seccomp_mode
            .store(SECCOMP_MODE_FILTER, core::sync::atomic::Ordering::Release);

        if tsync && let Some(group) = cur.signal() {
            // Walk the group's thread list in place under siglock
            // (Linux seccomp_sync_threads: nothing allocated).
            for t in group.threads(&g) {
                if t.tid() == tid || t.has_flag(crate::task::pf::EXITING) {
                    continue;
                }
                if nnp {
                    t.set_no_new_privs();
                }
                // SAFETY: `g` is the group's shared `siglock` (owning `t`),
                // and we verified under this hold that `t`'s current filter
                // is an ancestor of `existing_filter` (retained by
                // `new_filter`'s `prev` chain).
                let old = unsafe { t.seccomp_filter.replace_locked(new_filter.clone(), &g) };
                debug_assert!(
                    old.as_ref()
                        .is_none_or(|f| alloc::sync::Arc::strong_count(f) >= 2)
                );
                drop(old);
                t.seccomp_mode
                    .store(SECCOMP_MODE_FILTER, core::sync::atomic::Ordering::Release);
            }
        }

        drop(g);
        drop(rcu);
        return Ok(0);
    }
}

/// Whether the u32 action at `uaction` is one a filter may return
/// (Linux seccomp_get_action_avail): EFAULT, EOPNOTSUPP if unknown.
/// USER_NOTIF is known: with no listener it is ENOSYS, as in Linux.
fn get_action_avail(uaction: UserPtr<u32>) -> KernelResult<()> {
    match uaction.read()? {
        SECCOMP_RET_KILL_PROCESS
        | SECCOMP_RET_KILL_THREAD
        | SECCOMP_RET_TRAP
        | SECCOMP_RET_ERRNO
        | SECCOMP_RET_USER_NOTIF
        | SECCOMP_RET_TRACE
        | SECCOMP_RET_LOG
        | SECCOMP_RET_ALLOW => Ok(()),
        _ => Err(KernelError::OperationNotSupported),
    }
}

/// prctl(PR_GET_SECCOMP) handler
///
/// Returns the current seccomp mode.
pub fn prctl_get_seccomp() -> i64 {
    i64::from(crate::task::current::current().seccomp_mode())
}

/// prctl(PR_SET_SECCOMP) handler: `mode` is SECCOMP_MODE_STRICT or
/// SECCOMP_MODE_FILTER, `filter` the program of the latter
pub fn prctl_set_seccomp(mode: u64, filter: UserPtr<SockFprog>) -> KernelResult<i64> {
    match mode {
        m if m == u64::from(SECCOMP_MODE_STRICT) => set_seccomp_strict().map(|()| 0),
        m if m == u64::from(SECCOMP_MODE_FILTER) => set_seccomp_filter(filter, false, false),
        _ => Err(KernelError::InvalidArgument),
    }
}
