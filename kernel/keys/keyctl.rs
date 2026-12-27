//! Keyctl subcommand implementations
//!
//! This module implements the various KEYCTL_* operations for the keyctl syscall.

use alloc::sync::Arc;

use crate::task::current;
use crate::uaccess::{UserPtr, UserSlice};
use crate::util::error::{KernelError, KernelResult};

use super::key::{
    KEY_NEED_LINK, KEY_NEED_READ, KEY_NEED_SEARCH, KEY_NEED_SETATTR, KEY_NEED_VIEW, KEY_NEED_WRITE,
    Key, KeyRef, check_key_permission,
};
use super::keyring::{join_session_keyring, keyring_link, keyring_unlink, resolve_special_keyring};
use super::remove_key;
use super::syscall::{MAX_DESC_LEN, MAX_TYPE_LEN, user_str};

/// The caller's real uid and gid (the user keyrings belong to the real
/// uid, Linux cred->user)
fn current_cred() -> (u32, u32) {
    current::with_current_cred(|cred| (cred.uid.raw(), cred.gid.raw()))
}

/// The key `serial` names, possessed or not (Linux lookup_user_key): a
/// special keyring id (optionally created) or a positive key serial;
/// ENOKEY
fn find_key_create(serial: i32, create: bool) -> KernelResult<KeyRef> {
    let (uid, gid) = current_cred();
    resolve_special_keyring(serial, create, &current::current(), uid, gid)
}

/// The key `serial` names: a special keyring id (not created) or a
/// key serial; ENOKEY
fn find_key(serial: i32) -> KernelResult<KeyRef> {
    find_key_create(serial, false)
}

/// [`find_key_create`] for a keyring: ENOTDIR for another key
fn find_keyring_create(serial: i32, create: bool) -> KernelResult<KeyRef> {
    let keyring = find_key_create(serial, create)?;
    if !keyring.is_keyring() {
        return Err(KernelError::NotDirectory);
    }
    Ok(keyring)
}

/// [`find_key`] for a keyring: ENOTDIR for another key
fn find_keyring(serial: i32) -> KernelResult<KeyRef> {
    find_keyring_create(serial, false)
}

/// `key` grants `perm` to the caller, who holds it possessed or not as
/// its lookup found, else EACCES
fn need(key: &KeyRef, perm: u32) -> KernelResult<()> {
    if check_key_permission(key, perm) {
        Ok(())
    } else {
        Err(KernelError::PermissionDenied)
    }
}

/// KEYCTL_GET_KEYRING_ID: the serial of special keyring `special_id`,
/// created first if `create`; SEARCH on it (Linux
/// keyctl_get_keyring_ID: lookup_user_key KEY_NEED_SEARCH)
pub fn keyctl_get_keyring_id(special_id: i32, create: bool) -> KernelResult<i32> {
    let key = find_key_create(special_id, create)?;
    need(&key, KEY_NEED_SEARCH)?;
    Ok(key.serial)
}

/// KEYCTL_JOIN_SESSION_KEYRING: join a named session keyring (creating it if
/// absent) or create a fresh anonymous session keyring when `name_ptr` is null
pub fn keyctl_join_session_keyring(name_ptr: UserPtr<u8>) -> KernelResult<i32> {
    let name = if name_ptr.is_null() {
        None
    } else {
        Some(user_str(name_ptr, MAX_DESC_LEN)?)
    };
    let (uid, gid) = current_cred();
    join_session_keyring(name.as_deref(), &current::current(), uid, gid)
}

/// KEYCTL_UPDATE: a new payload of `plen` bytes for key `key_serial`
pub fn keyctl_update(key_serial: i32, payload_ptr: UserPtr<u8>, plen: usize) -> KernelResult<()> {
    let key = find_key(key_serial)?;
    need(&key, KEY_NEED_WRITE)?;
    if key.is_revoked() {
        return Err(KernelError::KeyRevoked);
    }
    // At most a page (Linux keyctl_update)
    if plen > crate::mm::PAGE_SIZE as usize {
        return Err(KernelError::InvalidArgument);
    }
    let payload = if plen > 0 && !payload_ptr.is_null() {
        let mut buf = crate::util::kmem::try_vec(plen, 0u8)?;
        UserSlice::new(payload_ptr.addr(), plen)
            .reader()
            .read_slice(&mut buf)?;
        buf
    } else {
        alloc::vec::Vec::new()
    };
    key.key_type().update(&key, &payload)
}

/// KEYCTL_REVOKE: revoke key `key_serial`: WRITE on it, or failing that
/// SETATTR (Linux keyctl_revoke_key)
pub fn keyctl_revoke(key_serial: i32) -> KernelResult<()> {
    let key = find_key(key_serial)?;
    need(&key, KEY_NEED_WRITE).or_else(|_| need(&key, KEY_NEED_SETATTR))?;
    key.revoke();
    Ok(())
}

/// KEYCTL_CHOWN: a new owner and/or group for key `key_serial` (-1
/// leaves an id alone, Linux keyctl_chown_key)
pub fn keyctl_chown(key_serial: i32, new_uid: i32, new_gid: i32) -> KernelResult<()> {
    let uid = (new_uid != -1).then_some(new_uid as u32);
    let gid = (new_gid != -1).then_some(new_gid as u32);
    if uid.is_none() && gid.is_none() {
        return Ok(());
    }
    let key = find_key_create(key_serial, true)?;
    need(&key, KEY_NEED_SETATTR)?;
    // Another owner, or a group the caller is not in, takes
    // CAP_SYS_ADMIN (EACCES); decided under the key's lock
    let me = current::current();
    let cred = me.cred();
    key.chown(uid, gid, |cur_uid, cur_gid| {
        let privileged = uid.is_some_and(|u| u != cur_uid)
            || gid.is_some_and(|g| g != cur_gid && !crate::fs::dac::in_group(&cred, g));
        if privileged && !crate::task::capable(crate::task::CAP_SYS_ADMIN) {
            return Err(KernelError::PermissionDenied);
        }
        Ok(())
    })
}

/// KEYCTL_SETPERM: a new permission mask for key `key_serial`
pub fn keyctl_setperm(key_serial: i32, perm: u32) -> KernelResult<()> {
    // Linux keyctl_setperm_key: only the four permission bytes
    use super::key::{KEY_GRP_ALL, KEY_OTH_ALL, KEY_POS_ALL, KEY_USR_ALL};
    if perm & !(KEY_POS_ALL | KEY_USR_ALL | KEY_GRP_ALL | KEY_OTH_ALL) != 0 {
        return Err(KernelError::InvalidArgument);
    }
    let key = find_key_create(key_serial, true)?;
    need(&key, KEY_NEED_SETATTR)?;
    // The owner (fsuid) or CAP_SYS_ADMIN, else EACCES; decided under
    // the key's lock
    let fsuid = current::current_fsuid().raw();
    key.setperm(perm, |owner| {
        if owner != fsuid && !crate::task::capable(crate::task::CAP_SYS_ADMIN) {
            return Err(KernelError::PermissionDenied);
        }
        Ok(())
    })
}

/// KEYCTL_DESCRIBE: "type;uid;gid;perm;description" into `buffer`
/// (truncated, NUL-terminated if room); its full size with the NUL
pub fn keyctl_describe(key_serial: i32, buffer: UserPtr<u8>, buflen: usize) -> KernelResult<usize> {
    let key = find_key(key_serial)?;
    need(&key, KEY_NEED_VIEW)?;
    let desc = key.key_type().describe(&key);
    let desc_bytes = desc.as_bytes();
    let total_len = desc_bytes.len() + 1;
    // No buffer: just the size needed
    if buflen == 0 || buffer.is_null() {
        return Ok(total_len);
    }
    let copy_len = desc_bytes.len().min(buflen - 1);
    let mut w = UserSlice::new(buffer.addr(), buflen).writer();
    if copy_len > 0 {
        w.write_slice(&desc_bytes[..copy_len])?;
    }
    if copy_len < buflen {
        w.write_slice(&[0u8])?;
    }
    Ok(total_len)
}

/// KEYCTL_CLEAR: unlink every key from keyring `keyring_serial`
pub fn keyctl_clear(keyring_serial: i32) -> KernelResult<()> {
    let keyring = find_keyring_create(keyring_serial, true)?;
    need(&keyring, KEY_NEED_WRITE)?;
    keyring.keyring_clear()
}

/// KEYCTL_LINK: link key `key_serial` into keyring `keyring_serial`
pub fn keyctl_link(key_serial: i32, keyring_serial: i32) -> KernelResult<()> {
    let key = find_key_create(key_serial, true)?;
    let keyring = find_keyring_create(keyring_serial, true)?;
    // WRITE on the keyring, and LINK on the key being linked (Linux
    // lookup_user_key: KEY_NEED_LINK), else any user could link another
    // user's key into its own keyring and then possess it
    need(&keyring, KEY_NEED_WRITE)?;
    need(&key, KEY_NEED_LINK)?;
    keyring_link(&keyring, &key.key)
}

/// KEYCTL_UNLINK: unlink key `key_serial` from keyring `keyring_serial`
pub fn keyctl_unlink(key_serial: i32, keyring_serial: i32) -> KernelResult<()> {
    let key = find_key(key_serial)?;
    let keyring = find_keyring(keyring_serial)?;
    need(&keyring, KEY_NEED_WRITE)?;
    keyring_unlink(&keyring, &key)
}

/// KEYCTL_SEARCH: the serial of a key of `type` and `description` that
/// keyring `keyring_serial` reaches, linked into `dest_keyring` if
/// non-zero
pub fn keyctl_search(
    keyring_serial: i32,
    type_ptr: UserPtr<u8>,
    desc_ptr: UserPtr<u8>,
    dest_keyring: i32,
) -> KernelResult<i32> {
    let (uid, gid) = current_cred();
    let type_name = user_str(type_ptr, MAX_TYPE_LEN)?;
    let description = user_str(desc_ptr, MAX_DESC_LEN)?;
    let keyring = find_keyring(keyring_serial)?;
    match keyring.state() {
        super::KeyState::Dead => return Err(KernelError::NoKey),
        super::KeyState::Revoked => return Err(KernelError::KeyRevoked),
        _ => {}
    }
    // SEARCH on the keyring being searched (Linux lookup_user_key
    // KEY_NEED_SEARCH)
    need(&keyring, KEY_NEED_SEARCH)?;
    let dest = self::dest_keyring(dest_keyring, &current::current(), uid, gid)?;
    let key = keyring.keyring_search_recursive(keyring.possessed, &type_name, &description)?;
    if key.is_revoked() {
        return Err(KernelError::KeyRevoked);
    }
    link_found(dest.as_deref(), &key)?;
    Ok(key.serial)
}

/// The keyring a search links what it finds into, none for id 0: a
/// special keyring is made if it is not there yet, and the caller needs
/// WRITE on it (Linux keyctl_keyring_search and request_key:
/// lookup_user_key KEY_LOOKUP_CREATE, KEY_NEED_WRITE), before the search
pub(super) fn dest_keyring(
    id: i32,
    t: &crate::task::Task,
    uid: u32,
    gid: u32,
) -> KernelResult<Option<Arc<Key>>> {
    if id == 0 {
        return Ok(None);
    }
    let dest = resolve_special_keyring(id, true, t, uid, gid)?;
    need(&dest, KEY_NEED_WRITE)?;
    Ok(Some(dest.key))
}

/// Link the key a search found into its destination: LINK on the key,
/// possessed as the search found it (EACCES), and the link's own error
/// (ENOTDIR for a destination that is no keyring) is the search's
/// (Linux keyctl_keyring_search, request_key_and_link)
pub(super) fn link_found(dest: Option<&Key>, key: &KeyRef) -> KernelResult<()> {
    let Some(dest) = dest else {
        return Ok(());
    };
    need(key, KEY_NEED_LINK)?;
    keyring_link(dest, &key.key)
}

/// KEYCTL_READ: key `key_serial`'s payload into `buffer`, truncated;
/// the payload's full size
pub fn keyctl_read(key_serial: i32, buffer: UserPtr<u8>, buflen: usize) -> KernelResult<usize> {
    // Linux keyctl_read_key maps every lookup_user_key error to ENOKEY.
    let key = find_key(key_serial).map_err(|_| KernelError::NoKey)?;
    // READ on it, or it is possessed: the search of the caller's
    // keyrings finds it (Linux keyctl_read_key: is_key_possessed)
    if !key.possessed {
        need(&key, KEY_NEED_READ)?;
    }
    if key.is_revoked() {
        return Err(KernelError::KeyRevoked);
    }
    // Sized first: query mode returns just that; the read goes to a
    // buffer no larger than the payload (Linux keyctl_read_key sizes
    // it by the key)
    let need = key.key_type().read(&key, &mut [])?;
    if buflen == 0 || buffer.is_null() {
        return Ok(need);
    }
    let mut kbuf = crate::util::kmem::try_vec(buflen.min(need), 0u8)?;
    let actual_len = key.key_type().read(&key, &mut kbuf)?;
    // The payload may have grown since it was sized: copy only what
    // the buffer holds
    let copy_len = actual_len.min(kbuf.len());
    if copy_len > 0 {
        UserSlice::new(buffer.addr(), copy_len)
            .writer()
            .write_slice(&kbuf[..copy_len])?;
    }
    Ok(actual_len)
}

/// KEYCTL_INVALIDATE: make key `key_serial` unfindable and unlink it
/// everywhere
pub fn keyctl_invalidate(key_serial: i32) -> KernelResult<()> {
    let key = find_key(key_serial)?;
    let serial = key.serial;
    // SEARCH (Linux keyctl_invalidate_key; its CAP_SYS_ADMIN override is
    // for keys flagged KEY_FLAG_ROOT_CAN_INVAL, which nothing here sets)
    need(&key, KEY_NEED_SEARCH)?;
    key.invalidate();
    if key.is_keyring() {
        let _ = key.keyring_clear();
    }
    // Lookups no longer find it, and no keyring links it: it is freed
    // with its last reference (Linux: the key GC unlinks invalidated keys)
    remove_key(&key);
    crate::keys::unlink_everywhere(serial);
    Ok(())
}
