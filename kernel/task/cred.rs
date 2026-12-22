//! Credential switches (Linux kernel/cred.c): commit_creds' publish and
//! the current task's id setters the set*id syscalls build on.

use super::current::{current, current_cred, current_pid};
use super::tasklist::TASKLIST;
use crate::ns::Namespace;
use crate::task::{Cred, KernelCap, Task};
use crate::uaccess::UserPtr;
use crate::util::error::{KernelError, KernelResult};
use crate::util::kalloc::try_arc;
use alloc::sync::Arc;

/// commit_creds' switch (Linux kernel/cred.c commit_creds): the new set
/// is published under no lock (rcu_assign_pointer), the old one dropped
/// a grace period later (put_cred_rcu); others read it under RCU
pub fn commit_creds_impl(new: alloc::sync::Arc<Cred>) {
    let me = current();
    if me.tid() == 0 {
        return; // The boot task keeps its static root credentials
    }
    // Its own credentials, not an override in force (Linux commit_creds
    // replaces real_cred and cred together)
    let old = Task::cred(&me);

    // Changing euid/egid/fsuid/fsgid makes the task non-dumpable
    // (suid_dumpable, default 0), so a less-privileged identity can't ptrace
    // or core-dump state obtained under the old one (Linux kernel/cred.c
    // commit_creds)
    let gains_caps = new.cap_permitted.0 & !old.cap_permitted.0 != 0;
    let ids_changed = old.euid != new.euid
        || old.egid != new.egid
        || old.fsuid != new.fsuid
        || old.fsgid != new.fsgid
        || gains_caps;
    drop(old);
    if ids_changed {
        // SAFETY: the task itself
        if let Some(mm) = unsafe { Task::mm(&me) } {
            // On the mm: every thread sharing it (Linux set_dumpable(
            // task->mm))
            mm.set_dumpable(crate::task::dumpable::SUID_DUMP_DISABLE);
        }
        // Its parent no longer signals it at death (Linux commit_creds:
        // pdeath_signal = 0 before the new set is published); a
        // TaskInner field, written under TASKLIST
        if let Some(mut t) = TASKLIST.write().view_mut(&me) {
            t.pdeath_signal = None;
        }
    }
    // SAFETY: the task itself
    unsafe { me.set_cred(new) };
}

/// Task `t` (the caller itself) moves to user namespace `new` (Linux
/// commit_creds -> switch_cred_namespaces when the user namespace
/// changes): the active reference its credentials hold moves, under
/// TASKLIST, as `TaskInner.user_ns` is written; the old namespace is
/// dropped after it
pub fn switch_cred_namespaces(t: &Task, new: &Arc<crate::ns::UserNamespace>) {
    let old = {
        let mut table = TASKLIST.write();
        let Some(mut v) = table.view_mut(t) else {
            return;
        };
        if v.user_ns.as_ref().is_some_and(|u| Arc::ptr_eq(u, new)) {
            return;
        }
        new.active_get();
        let old = v.user_ns.replace(new.clone());
        if let Some(o) = &old {
            o.active_put();
        }
        old
    };
    drop(old);
}

/// Update current task's UID (all fields: uid, suid, euid, fsuid)
///
/// Called by sys_setuid when privileged (euid==0) changes UID.
/// Sets real, saved, effective, and filesystem UID - permanently drops root.
/// This matches Linux setuid() semantics for privileged callers.
///
/// Uses Linux prepare_creds/commit_creds pattern to ensure credentials
/// are persisted to TASKLIST for context switch.
pub fn set_current_uid_all(uid: crate::task::Uid) -> Result<(), KernelError> {
    let mut new_cred = crate::task::prepare_creds();
    new_cred.uid = uid;
    new_cred.suid = uid;
    new_cred.euid = uid;
    new_cred.fsuid = uid;
    commit_uid_change(new_cred)
}

/// Commit a uid change after the Linux capability fixup
/// (cap_task_fix_setuid / cap_emulate_setxuid)
fn commit_uid_change(mut new_cred: crate::task::Cred) -> Result<(), KernelError> {
    let old = current_cred();
    crate::task::cap_fix_setuid(&old, &mut new_cred);
    // The new real uid's counters (Linux __sys_setuid et al.:
    // set_cred_ucounts before commit_creds): EAGAIN without them
    crate::task::set_cred_ucounts(&mut new_cred)?;
    crate::task::commit_creds(try_arc(new_cred)?);
    Ok(())
}

/// Update current task's effective UID only (euid and fsuid)
///
/// Called by sys_setuid for non-root privilege drop.
/// Sets effective and filesystem UID, leaving real UID unchanged.
///
/// Uses Linux prepare_creds/commit_creds pattern to ensure credentials
/// are persisted to TASKLIST for context switch.
pub fn set_current_euid(euid: crate::task::Uid) -> Result<(), KernelError> {
    let mut new_cred = crate::task::prepare_creds();
    new_cred.euid = euid;
    new_cred.fsuid = euid; // fsuid follows euid
    commit_uid_change(new_cred)
}

/// Update current task's GID (all fields: gid, sgid, egid, fsgid)
///
/// Called by sys_setgid when privileged (euid==0) changes GID.
/// Sets real, saved, effective, and filesystem GID.
/// This matches Linux setgid() semantics for privileged callers.
///
/// Uses Linux prepare_creds/commit_creds pattern to ensure credentials
/// are persisted to TASKLIST for context switch.
pub fn set_current_gid_all(gid: crate::task::Gid) -> Result<(), KernelError> {
    let mut new_cred = crate::task::prepare_creds();
    new_cred.gid = gid;
    new_cred.sgid = gid;
    new_cred.egid = gid;
    new_cred.fsgid = gid;
    crate::task::commit_creds(try_arc(new_cred)?);
    Ok(())
}

/// Update current task's effective GID only (egid and fsgid)
///
/// Called by sys_setgid for non-root privilege drop.
/// Sets effective and filesystem GID, leaving real GID unchanged.
///
/// Uses Linux prepare_creds/commit_creds pattern to ensure credentials
/// are persisted to TASKLIST for context switch.
pub fn set_current_egid(egid: crate::task::Gid) -> Result<(), KernelError> {
    let mut new_cred = crate::task::prepare_creds();
    new_cred.egid = egid;
    new_cred.fsgid = egid; // fsgid follows egid
    crate::task::commit_creds(try_arc(new_cred)?);
    Ok(())
}

/// Update current task's real, effective, and saved UIDs selectively
///
/// Called by sys_setresuid. Each field is only updated if Some.
/// When euid changes, fsuid follows (Linux semantics).
///
/// Uses Linux prepare_creds/commit_creds pattern to ensure credentials
/// are persisted to TASKLIST for context switch.
pub fn set_current_resuid(
    ruid: Option<crate::task::Uid>,
    euid: Option<crate::task::Uid>,
    suid: Option<crate::task::Uid>,
) -> Result<(), KernelError> {
    let mut new_cred = crate::task::prepare_creds();
    if let Some(uid) = ruid {
        new_cred.uid = uid;
    }
    if let Some(uid) = euid {
        new_cred.euid = uid;
        new_cred.fsuid = uid; // fsuid follows euid
    }
    if let Some(uid) = suid {
        new_cred.suid = uid;
    }
    commit_uid_change(new_cred)
}

/// Update current task's real, effective, and saved GIDs selectively
///
/// Called by sys_setresgid. Each field is only updated if Some.
/// When egid changes, fsgid follows (Linux semantics).
///
/// Uses Linux prepare_creds/commit_creds pattern to ensure credentials
/// are persisted to TASKLIST for context switch.
pub fn set_current_resgid(
    rgid: Option<crate::task::Gid>,
    egid: Option<crate::task::Gid>,
    sgid: Option<crate::task::Gid>,
) -> Result<(), KernelError> {
    let mut new_cred = crate::task::prepare_creds();
    if let Some(gid) = rgid {
        new_cred.gid = gid;
    }
    if let Some(gid) = egid {
        new_cred.egid = gid;
        new_cred.fsgid = gid; // fsgid follows egid
    }
    if let Some(gid) = sgid {
        new_cred.sgid = gid;
    }
    crate::task::commit_creds(try_arc(new_cred)?);
    Ok(())
}

/// Update current task's real and effective UIDs (setreuid semantics)
///
/// Called by sys_setreuid. Each field is only updated if Some.
/// Also updates suid if new_suid is Some.
/// fsuid always follows euid (set to new euid value).
///
/// Uses Linux prepare_creds/commit_creds pattern to ensure credentials
/// are persisted to TASKLIST for context switch.
pub fn set_current_reuid(
    ruid: Option<crate::task::Uid>,
    euid: Option<crate::task::Uid>,
    new_suid: Option<crate::task::Uid>,
) -> Result<(), KernelError> {
    let mut new_cred = crate::task::prepare_creds();
    if let Some(uid) = ruid {
        new_cred.uid = uid;
    }
    if let Some(uid) = euid {
        new_cred.euid = uid;
        new_cred.fsuid = uid; // fsuid always follows euid
    }
    if let Some(uid) = new_suid {
        new_cred.suid = uid;
    }
    commit_uid_change(new_cred)
}

/// Update current task's real and effective GIDs (setregid semantics)
///
/// Called by sys_setregid. Each field is only updated if Some.
/// Also updates sgid if new_sgid is Some.
/// fsgid always follows egid (set to new egid value).
///
/// Uses Linux prepare_creds/commit_creds pattern to ensure credentials
/// are persisted to TASKLIST for context switch.
pub fn set_current_regid(
    rgid: Option<crate::task::Gid>,
    egid: Option<crate::task::Gid>,
    new_sgid: Option<crate::task::Gid>,
) -> Result<(), KernelError> {
    let mut new_cred = crate::task::prepare_creds();
    if let Some(gid) = rgid {
        new_cred.gid = gid;
    }
    if let Some(gid) = egid {
        new_cred.egid = gid;
        new_cred.fsgid = gid; // fsgid always follows egid
    }
    if let Some(gid) = new_sgid {
        new_cred.sgid = gid;
    }
    crate::task::commit_creds(try_arc(new_cred)?);
    Ok(())
}

/// Set current task's filesystem UID directly
///
/// Called by sys_setfsuid. Does NOT auto-update when euid changes elsewhere.
///
/// Uses Linux prepare_creds/commit_creds pattern to ensure credentials
/// are persisted to TASKLIST for context switch.
pub fn set_current_fsuid(fsuid: crate::task::Uid) -> Result<(), KernelError> {
    let mut new_cred = crate::task::prepare_creds();
    new_cred.fsuid = fsuid;
    crate::task::cap_fix_setfsuid(&current_cred(), &mut new_cred);
    crate::task::commit_creds(try_arc(new_cred)?);
    Ok(())
}

/// Set current task's filesystem GID directly
///
/// Called by sys_setfsgid. Does NOT auto-update when egid changes elsewhere.
///
/// Uses Linux prepare_creds/commit_creds pattern to ensure credentials
/// are persisted to TASKLIST for context switch.
pub fn set_current_fsgid(fsgid: crate::task::Gid) -> Result<(), KernelError> {
    let mut new_cred = crate::task::prepare_creds();
    new_cred.fsgid = fsgid;
    crate::task::commit_creds(try_arc(new_cred)?);
    Ok(())
}

// =============================================================================
// Capability syscalls (capget, capset)
// =============================================================================

// Linux capability version constants (for syscall ABI)
/// Legacy 32-bit capability version
pub const _LINUX_CAPABILITY_VERSION_1: u32 = 0x19980330;
/// Deprecated 64-bit capability version
pub const _LINUX_CAPABILITY_VERSION_2: u32 = 0x20071026;
/// Current 64-bit capability version
pub const _LINUX_CAPABILITY_VERSION_3: u32 = 0x20080522;
/// Number of u32s per capability set in version 3
pub const _LINUX_CAPABILITY_U32S_3: usize = 2;

/// User-space capability header (for syscall ABI)
///
/// Matches Linux's `struct __user_cap_header_struct`
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct CapUserHeader {
    pub version: u32,
    pub pid: i32,
}
crate::pod!(CapUserHeader { version, pid });

/// User-space capability data (for syscall ABI)
///
/// Matches Linux's `struct __user_cap_data_struct`
/// Note: For version 3, userspace provides an array of 2 of these
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct CapUserData {
    pub effective: u32,
    pub permitted: u32,
    pub inheritable: u32,
}
crate::pod!(CapUserData {
    effective,
    permitted,
    inheritable
});

/// Validate capability header version and return number of u32s to copy
///
/// If the version is invalid, writes the current version back to the header
/// and returns EINVAL.
fn cap_validate_magic(header: UserPtr<CapUserHeader>) -> KernelResult<(usize, i32)> {
    use crate::uaccess::{get_user, put_user};

    if header.is_null() {
        return Err(KernelError::BadAddress);
    }
    let hdr: CapUserHeader = get_user::<CapUserHeader>(header.addr())?;
    match hdr.version {
        // Legacy 32-bit version - only 1 u32 per set
        _LINUX_CAPABILITY_VERSION_1 => Ok((1, hdr.pid)),
        // 64-bit versions - 2 u32s per set
        _LINUX_CAPABILITY_VERSION_2 | _LINUX_CAPABILITY_VERSION_3 => {
            Ok((_LINUX_CAPABILITY_U32S_3, hdr.pid))
        }
        _ => {
            // Invalid version - write current version back and return EINVAL
            let current_version = CapUserHeader {
                version: _LINUX_CAPABILITY_VERSION_3,
                pid: 0,
            };
            let _ = put_user::<CapUserHeader>(header.addr(), current_version);
            Err(KernelError::InvalidArgument)
        }
    }
}

/// sys_capget - get capabilities of a process
///
/// Gets the capabilities of the target process. The target can be:
/// - 0: current process
/// - current pid: current process
/// - other pid: that process (requires appropriate permissions)
///
/// If dataptr is NULL and the version is valid, returns 0 (version query).
/// Otherwise, copies capability data to userspace.
pub fn sys_capget(header: UserPtr<CapUserHeader>, data: UserPtr<CapUserData>) -> KernelResult<()> {
    use crate::uaccess::put_user;

    // Validate version and get number of u32s to copy
    let (tocopy, pid) = match cap_validate_magic(header) {
        Ok(r) => r,
        // If dataptr is NULL and we got EINVAL, this is a version query
        Err(KernelError::InvalidArgument) if data.is_null() => return Ok(()),
        Err(e) => return Err(e),
    };

    // If dataptr is NULL, this is just a version query (already validated)
    if data.is_null() {
        return Ok(());
    }

    // Get current pid
    let current_pid = super::pid::vnr(current_pid()) as i32;

    // Determine which credentials to read
    let cred = if pid == 0 || pid == current_pid {
        // Query our own capabilities
        super::current_cred()
    } else if pid < 0 {
        return Err(KernelError::InvalidArgument);
    } else {
        // Query another process's capabilities
        // For now, only support querying current process
        // Full implementation would use find_task_by_vpid and RCU
        return Err(KernelError::NoProcess);
    };

    // Build capability data arrays
    // Linux uses 2 CapUserData structs for 64-bit capability representation
    let mut kdata = [CapUserData::default(); 2];
    kdata[0].effective = cred.cap_effective.low();
    kdata[1].effective = cred.cap_effective.high();
    kdata[0].permitted = cred.cap_permitted.low();
    kdata[1].permitted = cred.cap_permitted.high();
    kdata[0].inheritable = cred.cap_inheritable.low();
    kdata[1].inheritable = cred.cap_inheritable.high();

    // Copy to user space
    for (i, item) in kdata.iter().enumerate().take(tocopy) {
        let dst = data.offset(i).ok_or(KernelError::BadAddress)?;
        put_user::<CapUserData>(dst.addr(), *item)?;
    }
    Ok(())
}

/// sys_capset - set capabilities of current process
///
/// Sets the capabilities of the current process. The pid in the header
/// must be 0 or the current process's pid.
///
/// Restrictions:
/// - I (inheritable): raised bits must be subset of old permitted
/// - P (permitted): raised bits must be subset of old permitted
/// - E (effective): must be subset of new permitted
pub fn sys_capset(header: UserPtr<CapUserHeader>, data: UserPtr<CapUserData>) -> KernelResult<()> {
    use crate::uaccess::get_user;

    // Validate version and get number of u32s to copy
    let (tocopy, pid) = cap_validate_magic(header)?;

    // Get current pid
    let current_pid = super::pid::vnr(current_pid()) as i32;

    // May only affect current process (Linux restriction since kernel 2.6.27)
    if pid != 0 && pid != current_pid {
        return Err(KernelError::NotPermitted);
    }

    // Read capability data from user space
    let mut kdata = [CapUserData::default(); 2];
    for (i, item) in kdata.iter_mut().enumerate().take(tocopy) {
        let src = data.offset(i).ok_or(KernelError::BadAddress)?;
        *item = get_user::<CapUserData>(src.addr())?;
    }

    // Combine 32-bit values into 64-bit capabilities, masking invalid bits
    // (Linux `sys_capset` / `CAP_VALID_MASK`)
    let mask = super::CAP_FULL_SET;
    let effective = KernelCap::from_u32s(kdata[0].effective, kdata[1].effective).intersect(&mask);
    let permitted = KernelCap::from_u32s(kdata[0].permitted, kdata[1].permitted).intersect(&mask);
    let inheritable =
        KernelCap::from_u32s(kdata[0].inheritable, kdata[1].inheritable).intersect(&mask);

    // Get current credentials
    let old_cred = super::current_cred();

    // Validate capability changes (Linux `security/commoncap.c` `cap_capset`):
    // 1. Without CAP_SETPCAP, new pI must be subset of old pI | old pP
    // 2. Always, new pI must be subset of old pI | old bset
    // 3. New pP must be subset of old pP
    // 4. New pE must be subset of new pP
    if !super::capable(super::CAP_SETPCAP)
        && !inheritable.is_subset(&old_cred.cap_inheritable.union(&old_cred.cap_permitted))
    {
        return Err(KernelError::NotPermitted);
    }
    if !inheritable.is_subset(&old_cred.cap_inheritable.union(&old_cred.cap_bset))
        || !permitted.is_subset(&old_cred.cap_permitted)
        || !effective.is_subset(&permitted)
    {
        return Err(KernelError::NotPermitted);
    }

    // Create new credentials with updated capabilities and preserve the
    // ambient invariant: pA' = pA & pP' & pI'
    let mut new_cred = old_cred;
    new_cred.cap_effective = effective;
    new_cred.cap_permitted = permitted;
    new_cred.cap_inheritable = inheritable;
    new_cred.cap_ambient = new_cred
        .cap_ambient
        .intersect(&permitted.intersect(&inheritable));
    super::commit_creds(try_arc(new_cred)?);
    Ok(())
}
