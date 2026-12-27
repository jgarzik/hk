//! Task identity and credential syscalls
//!
//! This module contains syscalls for process/thread identity and credentials:
//! - getpid, gettid, getppid (process/thread IDs)
//! - getuid, geteuid, getgid, getegid (user/group IDs)
//! - setuid, setgid, setreuid, setregid (set user/group IDs)
//! - setresuid, setresgid, getresuid, getresgid (real/effective/saved IDs)
//! - setfsuid, setfsgid (filesystem user/group IDs)
//! - getgroups, setgroups (supplementary groups)

use super::cred::{
    Gid, GroupInfo, Uid, commit_creds, prepare_creds, transition_setfsgid, transition_setfsuid,
    transition_setgid, transition_setregid, transition_setresgid, transition_setresuid,
    transition_setreuid, transition_setuid,
};
use super::current::{
    current_cred_arc, current_egid, current_euid, current_fsgid, current_fsuid, current_gid,
    current_uid, with_current_cred,
};
use super::{CAP_SETGID, CAP_SETUID, NGROUPS_MAX, capable, set_cred_ucounts};
use crate::uaccess::UserPtr;
use crate::util::error::{KernelError, KernelResult};

/// sys_getpid: the caller's process id in its pid namespace (Linux
/// `task_tgid_vnr(current)`)
pub fn sys_getpid() -> i64 {
    i64::from(super::pid::vnr(super::current::current_pid()))
}

/// sys_gettid: the caller's thread id in its pid namespace (Linux
/// `task_pid_vnr(current)`)
pub fn sys_gettid() -> i64 {
    i64::from(super::pid::vnr(super::current::current_tid()))
}

/// sys_getppid: the parent process's id in the caller's pid namespace,
/// 0 for init or a parent outside it (Linux
/// `task_tgid_vnr(current->real_parent)`)
pub fn sys_getppid() -> i64 {
    i64::from(super::current::current_ppid_vnr())
}

/// sys_getuid - get real user ID
pub fn sys_getuid() -> i64 {
    i64::from(current_uid().raw())
}

/// sys_geteuid - get effective user ID
pub fn sys_geteuid() -> i64 {
    i64::from(current_euid().raw())
}

/// sys_getgid - get real group ID
pub fn sys_getgid() -> i64 {
    i64::from(current_gid().raw())
}

/// sys_getegid - get effective group ID
pub fn sys_getegid() -> i64 {
    i64::from(current_egid().raw())
}

/// sys_getresuid - get real, effective, and saved user IDs
pub fn sys_getresuid(
    ruid_ptr: UserPtr<u32>,
    euid_ptr: UserPtr<u32>,
    suid_ptr: UserPtr<u32>,
) -> KernelResult<()> {
    use crate::uaccess::put_user;
    let (uid, euid, suid) = with_current_cred(|c| (c.uid.raw(), c.euid.raw(), c.suid.raw()));
    put_user::<u32>(ruid_ptr.addr(), uid)?;
    put_user::<u32>(euid_ptr.addr(), euid)?;
    put_user::<u32>(suid_ptr.addr(), suid)?;
    Ok(())
}

/// sys_getresgid - get real, effective, and saved group IDs
pub fn sys_getresgid(
    rgid_ptr: UserPtr<u32>,
    egid_ptr: UserPtr<u32>,
    sgid_ptr: UserPtr<u32>,
) -> KernelResult<()> {
    use crate::uaccess::put_user;
    let (gid, egid, sgid) = with_current_cred(|c| (c.gid.raw(), c.egid.raw(), c.sgid.raw()));
    put_user::<u32>(rgid_ptr.addr(), gid)?;
    put_user::<u32>(egid_ptr.addr(), egid)?;
    put_user::<u32>(sgid_ptr.addr(), sgid)?;
    Ok(())
}

/// sys_setuid - set user identity (Linux-compatible)
pub fn sys_setuid(uid: u32) -> KernelResult<()> {
    let uid = Uid::from_opt(uid).ok_or(KernelError::InvalidArgument)?;
    let mut new = prepare_creds()?;
    with_current_cred(|old| transition_setuid(old, &mut new, uid, || capable(CAP_SETUID)))?;
    set_cred_ucounts(&mut new)?;
    commit_creds(new);
    Ok(())
}

/// sys_setgid - set group identity (Linux-compatible)
pub fn sys_setgid(gid: u32) -> KernelResult<()> {
    let gid = Gid::from_opt(gid).ok_or(KernelError::InvalidArgument)?;
    let mut new = prepare_creds()?;
    with_current_cred(|old| transition_setgid(old, &mut new, gid, || capable(CAP_SETGID)))?;
    commit_creds(new);
    Ok(())
}

/// sys_setresuid - set real, effective, and saved user IDs
pub fn sys_setresuid(ruid: u32, euid: u32, suid: u32) -> KernelResult<()> {
    let mut new = prepare_creds()?;
    with_current_cred(|old| {
        transition_setresuid(
            old,
            &mut new,
            Uid::from_opt(ruid),
            Uid::from_opt(euid),
            Uid::from_opt(suid),
            || capable(CAP_SETUID),
        )
    })?;
    set_cred_ucounts(&mut new)?;
    commit_creds(new);
    Ok(())
}

/// sys_setresgid - set real, effective, and saved group IDs
pub fn sys_setresgid(rgid: u32, egid: u32, sgid: u32) -> KernelResult<()> {
    let mut new = prepare_creds()?;
    with_current_cred(|old| {
        transition_setresgid(
            old,
            &mut new,
            Gid::from_opt(rgid),
            Gid::from_opt(egid),
            Gid::from_opt(sgid),
            || capable(CAP_SETGID),
        )
    })?;
    commit_creds(new);
    Ok(())
}

/// sys_setreuid - set real and effective user IDs
pub fn sys_setreuid(ruid: u32, euid: u32) -> KernelResult<()> {
    let mut new = prepare_creds()?;
    with_current_cred(|old| {
        transition_setreuid(
            old,
            &mut new,
            Uid::from_opt(ruid),
            Uid::from_opt(euid),
            || capable(CAP_SETUID),
        )
    })?;
    set_cred_ucounts(&mut new)?;
    commit_creds(new);
    Ok(())
}

/// sys_setregid - set real and effective group IDs
pub fn sys_setregid(rgid: u32, egid: u32) -> KernelResult<()> {
    let mut new = prepare_creds()?;
    with_current_cred(|old| {
        transition_setregid(
            old,
            &mut new,
            Gid::from_opt(rgid),
            Gid::from_opt(egid),
            || capable(CAP_SETGID),
        )
    })?;
    commit_creds(new);
    Ok(())
}

/// sys_setfsuid - set filesystem UID (always returns previous fsuid)
pub fn sys_setfsuid(uid: u32) -> i64 {
    let old_fsuid = current_fsuid();
    let target = Uid::new(uid);
    if !target.is_valid() {
        return i64::from(old_fsuid.raw());
    }
    let Ok(mut new) = prepare_creds() else {
        return i64::from(old_fsuid.raw());
    };
    let changed =
        with_current_cred(|old| transition_setfsuid(old, &mut new, target, || capable(CAP_SETUID)));
    if changed {
        commit_creds(new);
    }
    i64::from(old_fsuid.raw())
}

/// sys_setfsgid - set filesystem GID (always returns previous fsgid)
pub fn sys_setfsgid(gid: u32) -> i64 {
    let old_fsgid = current_fsgid();
    let target = Gid::new(gid);
    if !target.is_valid() {
        return i64::from(old_fsgid.raw());
    }
    let Ok(mut new) = prepare_creds() else {
        return i64::from(old_fsgid.raw());
    };
    let changed =
        with_current_cred(|old| transition_setfsgid(old, &mut new, target, || capable(CAP_SETGID)));
    if changed {
        commit_creds(new);
    }
    i64::from(old_fsgid.raw())
}

/// getgroups(size, list) (Linux `kernel/groups.c`): the supplementary
/// groups; size 0 asks for the count only, a smaller nonzero size is
/// EINVAL. The list is copied out of the credentials a piece at a time
/// (Linux groups_to_user): nothing is allocated.
pub fn sys_getgroups(size: i32, list: UserPtr<u32>) -> KernelResult<i64> {
    if size < 0 {
        return Err(KernelError::InvalidArgument);
    }
    // A reference of its own: user memory is written with no borrow of
    // the task's credentials held
    let cred = current_cred_arc();
    let groups = cred.groups.as_slice();
    if size == 0 {
        return Ok(groups.len() as i64);
    }
    if (size as usize) < groups.len() {
        return Err(KernelError::InvalidArgument);
    }
    const CHUNK: usize = 64;
    let mut buf = [0u8; CHUNK * 4];
    for (i, part) in groups.chunks(CHUNK).enumerate() {
        let bytes = &mut buf[..part.len() * 4];
        for (b, g) in bytes.as_chunks_mut::<4>().0.iter_mut().zip(part) {
            *b = g.raw().to_ne_bytes();
        }
        let at = list
            .offset(i * CHUNK)
            .ok_or(KernelError::BadAddress)?
            .addr();
        crate::uaccess::copy_to_user(at, bytes)?;
    }
    Ok(groups.len() as i64)
}

/// setgroups(size, list) (Linux `kernel/groups.c`): replace the
/// supplementary groups; `CAP_SETGID` (`EPERM`), at most `NGROUPS_MAX`
/// and no invalid gid `-1` (`EINVAL`)
pub fn sys_setgroups(size: i32, list: UserPtr<u32>) -> KernelResult<()> {
    if !capable(CAP_SETGID) || !crate::ns::current_user_ns().may_setgroups() {
        return Err(KernelError::NotPermitted);
    }
    if size < 0 || size as usize > NGROUPS_MAX {
        return Err(KernelError::InvalidArgument);
    }
    let n = size as usize;
    let mut bytes = crate::util::kmem::try_vec(n * 4, 0u8)?;
    if n > 0 {
        crate::uaccess::copy_from_user(&mut bytes, list.addr(), n * 4)?;
    }
    let mut gids = alloc::vec::Vec::new();
    gids.try_reserve_exact(n)
        .map_err(|_| KernelError::OutOfMemory)?;
    for chunk in bytes.as_chunks::<4>().0 {
        let g = Gid::from_opt(u32::from_ne_bytes(*chunk)).ok_or(KernelError::InvalidArgument)?;
        gids.push(g);
    }
    let mut new = prepare_creds()?;
    new.groups = GroupInfo::new(gids);
    commit_creds(new);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::task::current::set_test_current;
    use crate::task::{Cred, Task, TaskAlloc, TaskInit, TaskInner, TaskKind};
    use crate::util::cpumask::CpuSet;
    use alloc::sync::Arc;

    fn make_root_task() -> Arc<Task> {
        Task::alloc(TaskInit {
            tid: 0,
            pid: 0,
            thread_pid: None,
            kind: TaskKind::UserProcess,
            kstack_top: 0,
            cpu: 0,
            cpus: CpuSet::all(),
            cred: Arc::new(Cred::root()),
            mm: None,
            alloc: TaskAlloc::named(b"id-test"),
            sig: crate::signal::TaskSignalState::new(),
            inner: TaskInner::new(0),
        })
        .expect("Task::alloc")
    }

    /// `setuid(-1)` and `setgid(-1)` must return `EINVAL` even for
    /// a privileged (root) caller, while `setre*`/`setres*`/`setfs*` keep
    /// `-1` as their "leave unchanged / query" sentinel.
    #[test]
    fn setuid_and_setgid_reject_invalid_sentinel_for_root() {
        let _cur = set_test_current(make_root_task());

        assert_eq!(sys_setuid(u32::MAX), Err(KernelError::InvalidArgument));
        assert_eq!(sys_setgid(u32::MAX), Err(KernelError::InvalidArgument));

        // `-1` remains valid as "no-op / query" for setre*, setres*, setfs*.
        assert_eq!(sys_setreuid(u32::MAX, u32::MAX), Ok(()));
        assert_eq!(sys_setregid(u32::MAX, u32::MAX), Ok(()));
        assert_eq!(sys_setresuid(u32::MAX, u32::MAX, u32::MAX), Ok(()));
        assert_eq!(sys_setresgid(u32::MAX, u32::MAX, u32::MAX), Ok(()));
        assert_eq!(sys_setfsuid(u32::MAX), 0);
        assert_eq!(sys_setfsgid(u32::MAX), 0);
    }
}
