//! Keyring syscall implementations
//!
//! This module implements the three keyring syscalls:
//! - add_key: Create a new key and add it to a keyring
//! - request_key: Search for a key, optionally requesting construction
//! - keyctl: Multiplex control operations on keys

use crate::task::current;
use crate::uaccess::{UserPtr, UserSlice, strncpy_from_user_str};
use crate::util::error::{KernelError, KernelResult};

use super::key::{KEY_DEFAULT_PERM, Key};
use super::keyring::{keyring_link, resolve_special_keyring, search_process_keyrings};
use super::types::get_key_type;
use super::{alloc_key, register_key};

/// Maximum type name length (Linux `key_get_type_from_user`: 32 bytes).
pub(super) const MAX_TYPE_LEN: usize = 32;
/// Maximum description length
pub(super) const MAX_DESC_LEN: usize = 4096;
/// Maximum payload size (1MB - 1)
const MAX_PAYLOAD_SIZE: usize = 1024 * 1024 - 1;

/// Copy a NUL-terminated string from user space, preserving `ENOMEM` and
/// `EINVAL` (over-long) instead of collapsing them to `EFAULT`.
pub(super) fn user_str(p: UserPtr<u8>, max: usize) -> KernelResult<alloc::string::String> {
    strncpy_from_user_str(p.addr(), max).map_err(|e| match e {
        crate::uaccess::UaccessError::NoMem => KernelError::OutOfMemory,
        crate::uaccess::UaccessError::TooLong => KernelError::InvalidArgument,
        _ => KernelError::BadAddress,
    })
}

/// add_key(type, description, payload, plen, keyring): a new key of
/// `type` linked into `keyring`; its serial
pub fn sys_add_key(
    type_ptr: UserPtr<u8>,
    desc_ptr: UserPtr<u8>,
    payload_ptr: UserPtr<u8>,
    plen: u64,
    keyring: i32,
) -> KernelResult<i32> {
    if plen > MAX_PAYLOAD_SIZE as u64 {
        return Err(KernelError::InvalidArgument);
    }
    let type_name = user_str(type_ptr, MAX_TYPE_LEN)?;
    if type_name.starts_with('.') {
        return Err(KernelError::NotPermitted);
    }
    let description = user_str(desc_ptr, MAX_DESC_LEN)?;
    let payload = if plen > 0 {
        let mut buf = crate::util::kmem::try_vec(plen as usize, 0u8)?;
        UserSlice::new(payload_ptr.addr(), buf.len())
            .reader()
            .read_slice(&mut buf)?;
        buf
    } else {
        alloc::vec::Vec::new()
    };
    let key_type = get_key_type(&type_name).ok_or(KernelError::NoDevice)?;
    if description.is_empty() && type_name != "keyring" {
        return Err(KernelError::InvalidArgument);
    }
    key_type.preparse(&payload)?;

    let (uid, gid, fsuid, fsgid) = current::with_current_cred(|cred| {
        (
            cred.uid.raw(),
            cred.gid.raw(),
            cred.fsuid.raw(),
            cred.fsgid.raw(),
        )
    });
    // Resolve destination keyring (create if needed for special IDs)
    let dest_keyring = resolve_special_keyring(keyring, true, &current::current(), uid, gid)?;
    super::keyctl::validate_key(&dest_keyring, false)?;
    if !dest_keyring.is_keyring() {
        return Err(KernelError::NotDirectory);
    }
    // WRITE on the destination keyring (Linux key_create_or_update ->
    // lookup_user_key KEY_NEED_WRITE)
    if !super::key::check_key_permission(&dest_keyring, super::key::KEY_NEED_WRITE) {
        return Err(KernelError::PermissionDenied);
    }

    // A key of this type and description already in the keyring is
    // updated when the type can be, and is the key returned (Linux
    // __key_create_or_update -> find_key_to_update, __key_update: WRITE
    // on that key, possessed if the keyring's reference is). Otherwise
    // the new key's link displaces it.
    if key_type.can_update()
        && let Some(key) = dest_keyring.find_to_update(&type_name, &description)
    {
        let old = super::key::KeyRef {
            key,
            possessed: dest_keyring.possessed,
        };
        if !super::key::check_key_permission(&old, super::key::KEY_NEED_WRITE) {
            return Err(KernelError::PermissionDenied);
        }
        key_type.update(&old, &payload)?;
        return Ok(old.serial);
    }

    // Charge the user's key quota (Linux key_alloc), EDQUOT past it
    let charge = description.len() + 1 + payload.len();
    super::key_user_charge(fsuid, charge)?;

    // Owned by the fsuid and fsgid (Linux key_create_or_update ->
    // key_alloc); ENOMEM returns the charge
    let key = alloc_key(|serial| {
        let key = Key::new(
            serial,
            key_type,
            description,
            fsuid,
            fsgid,
            KEY_DEFAULT_PERM,
        );
        // Record the charge so a later failure (or invalidate) returns it
        key.set_quota(fsuid, charge);
        key
    })
    .inspect_err(|_| super::key_user_uncharge(fsuid, charge))?;
    let serial = key.serial;
    key_type.instantiate(&key, &payload)?;
    register_key(&key);
    // Link to destination keyring; on failure the key is freed here
    keyring_link(&dest_keyring.key, &key)?;
    Ok(serial)
}

/// request_key(type, description, callout_info, dest_keyring): the
/// serial of a key the caller's keyrings hold, linked into
/// `dest_keyring` if non-zero; ENOKEY if there is none (no upcall)
pub fn sys_request_key(
    type_ptr: UserPtr<u8>,
    desc_ptr: UserPtr<u8>,
    callout_info_ptr: UserPtr<u8>,
    dest_keyring: i32,
) -> KernelResult<i32> {
    let type_name = user_str(type_ptr, MAX_TYPE_LEN)?;
    if type_name.starts_with('.') {
        return Err(KernelError::NotPermitted);
    }
    let description = user_str(desc_ptr, MAX_DESC_LEN)?;
    if !callout_info_ptr.is_null() {
        let _ = user_str(callout_info_ptr, MAX_DESC_LEN)?;
    }
    let (uid, gid) = current::with_current_cred(|cred| (cred.uid.raw(), cred.gid.raw()));
    let me = current::current();
    // The destination first: made if it is a special keyring not there
    // yet, WRITE on it (Linux request_key: lookup_user_key
    // KEY_LOOKUP_CREATE, KEY_NEED_WRITE), its error the call's
    let dest = super::keyctl::dest_keyring(dest_keyring, &me, uid, gid)?;
    let key = search_process_keyrings(&type_name, &description, &me)?;
    super::keyctl::validate_key(&key, false)?;
    super::keyctl::link_found(dest.as_deref(), &key)?;
    Ok(key.serial)
}

/// keyctl(cmd, arg2, arg3, arg4, arg5): the KEYCTL_* operations
pub fn sys_keyctl(cmd: i32, arg2: u64, arg3: u64, arg4: u64, arg5: u64) -> KernelResult<i64> {
    use super::keyctl::*;
    use super::*;
    let ptr = UserPtr::<u8>::new;
    let done = |r: KernelResult<()>| r.map(|()| 0);
    let serial = |r: KernelResult<i32>| r.map(i64::from);
    let size = |r: KernelResult<usize>| r.map(|n| n as i64);
    match cmd {
        KEYCTL_GET_KEYRING_ID => serial(keyctl_get_keyring_id(arg2 as i32, (arg3 as i32) != 0)),
        KEYCTL_JOIN_SESSION_KEYRING => serial(keyctl_join_session_keyring(ptr(arg2))),
        KEYCTL_UPDATE => done(keyctl_update(arg2 as i32, ptr(arg3), arg4 as usize)),
        KEYCTL_REVOKE => done(keyctl_revoke(arg2 as i32)),
        KEYCTL_CHOWN => done(keyctl_chown(arg2 as i32, arg3 as i32, arg4 as i32)),
        KEYCTL_SETPERM => done(keyctl_setperm(arg2 as i32, arg3 as u32)),
        KEYCTL_DESCRIBE => size(keyctl_describe(arg2 as i32, ptr(arg3), arg4 as usize)),
        KEYCTL_CLEAR => done(keyctl_clear(arg2 as i32)),
        KEYCTL_LINK => done(keyctl_link(arg2 as i32, arg3 as i32)),
        KEYCTL_UNLINK => done(keyctl_unlink(arg2 as i32, arg3 as i32)),
        KEYCTL_SEARCH => serial(keyctl_search(
            arg2 as i32,
            ptr(arg3),
            ptr(arg4),
            arg5 as i32,
        )),
        KEYCTL_READ => size(keyctl_read(arg2 as i32, ptr(arg3), arg4 as usize)),
        KEYCTL_INVALIDATE => done(keyctl_invalidate(arg2 as i32)),
        _ => Err(KernelError::OperationNotSupported),
    }
}
