//! Per-process keyring management
//!
//! Each process has access to several keyrings:
//! - Thread keyring: per-thread, cleared on exec
//! - Process keyring: shared by all threads in a process
//! - Session keyring: inherited from parent, shared with children
//! - User keyring: shared by all processes of a user
//!
//! This module manages the per-task keyring references and provides
//! functions to resolve special keyring IDs to actual key serials.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;

use crate::task::Task;
use crate::util::error::KernelError;

use super::key::{
    ANON_SESSION_KEYRING_PERM, KEYRING_DEFAULT_PERM, Key, KeyPerm, KeyRef, KeySerial,
    SESSION_KEYRING_PERM, USER_KEYRING_PERM,
};
use super::types::keyring_key_type;
use super::{
    KEY_SPEC_PROCESS_KEYRING, KEY_SPEC_REQKEY_AUTH_KEY, KEY_SPEC_REQUESTOR_KEYRING,
    KEY_SPEC_SESSION_KEYRING, KEY_SPEC_THREAD_KEYRING, KEY_SPEC_USER_KEYRING,
    KEY_SPEC_USER_SESSION_KEYRING,
};
use super::{alloc_key, alloc_key_nofail, lookup_key, register_key};

/// Per-task keyrings (Linux cred->thread/process/session_keyring): the
/// task holds a reference to each
#[derive(Clone, Default)]
pub struct TaskKeyrings {
    /// Thread keyring (KEY_SPEC_THREAD_KEYRING = -1)
    pub thread_keyring: Option<Arc<Key>>,
    /// Process keyring (KEY_SPEC_PROCESS_KEYRING = -2) - shared by all threads
    pub process_keyring: Option<Arc<Key>>,
    /// Session keyring (KEY_SPEC_SESSION_KEYRING = -3) - inherited from parent
    pub session_keyring: Option<Arc<Key>>,
}

impl TaskKeyrings {
    pub const fn new() -> Self {
        Self {
            thread_keyring: None,
            process_keyring: None,
            session_keyring: None,
        }
    }
}

/// Per-user keyring tracking (Linux key_user_keyring_mutex, a sleeping
/// lock: a keyring is created under it)
static USER_KEYRINGS: crate::sync::Mutex<BTreeMap<u32, UserKeyrings>> =
    crate::sync::Mutex::new(BTreeMap::new());

/// Serializes named session keyring lookup and creation in
/// `join_session_keyring` (Linux keyring_name_lock, sleeping)
static KEYRING_NAME_LOCK: crate::sync::Mutex<()> = crate::sync::Mutex::new(());

/// Per-user keyrings, which live as long as the system (Linux keeps them
/// with the user namespace's key_user)
#[derive(Clone, Default)]
struct UserKeyrings {
    /// User keyring (KEY_SPEC_USER_KEYRING = -4)
    user_keyring: Option<Arc<Key>>,
    /// User session keyring (KEY_SPEC_USER_SESSION_KEYRING = -5)
    user_session_keyring: Option<Arc<Key>>,
}

/// The keyrings of task `t` (`Task.keyrings`, Linux cred keyrings)
pub fn get_task_keyrings(t: &Task) -> TaskKeyrings {
    t.keyrings.lock().clone()
}

/// Set the keyrings of task `t`; the old ones are dropped after the
/// task's lock
pub fn set_task_keyrings(t: &Task, keyrings: TaskKeyrings) {
    let old = core::mem::replace(&mut *t.keyrings.lock(), keyrings);
    drop(old);
}

/// The keyrings of a new task (Linux copy_creds): the session keyring
/// always; the process keyring only for a thread of the same process;
/// a thread keyring of its own for a thread whose creator has one
pub fn fork_keyrings(parent: &TaskKeyrings, thread: bool, uid: u32, gid: u32) -> TaskKeyrings {
    TaskKeyrings {
        session_keyring: parent.session_keyring.clone(),
        process_keyring: parent.process_keyring.clone().filter(|_| thread),
        // Linux copy_creds can fail here; do_clone cannot yet
        thread_keyring: (thread && parent.thread_keyring.is_some()).then(|| {
            let k = alloc_key_nofail(|s| keyring_key(s, "_tid", uid, gid));
            publish_keyring(&k);
            k
        }),
    }
}

/// At exec's point of no return (Linux prepare_exec_creds): `t`'s
/// thread and process keyrings go, the session keyring stays
pub fn exec_keyrings(t: &Task) {
    let mut k = get_task_keyrings(t);
    k.thread_keyring = None;
    k.process_keyring = None;
    set_task_keyrings(t, k);
}

/// Create a new keyring with explicit permissions
fn create_keyring_perm(
    description: &str,
    uid: u32,
    gid: u32,
    perm: KeyPerm,
) -> Result<Arc<Key>, KernelError> {
    let key = alloc_key(|s| keyring_key_perm(s, description, uid, gid, perm))?;
    publish_keyring(&key);
    Ok(key)
}

/// A new keyring with `serial`, not yet registered
fn keyring_key(serial: KeySerial, description: &str, uid: u32, gid: u32) -> Key {
    keyring_key_perm(serial, description, uid, gid, KEYRING_DEFAULT_PERM)
}

fn keyring_key_perm(
    serial: KeySerial,
    description: &str,
    uid: u32,
    gid: u32,
    perm: KeyPerm,
) -> Key {
    Key::new(
        serial,
        keyring_key_type(),
        String::from(description),
        uid,
        gid,
        perm,
    )
}

/// Instantiate and register a new keyring
fn publish_keyring(key: &Arc<Key>) {
    // Mark as instantiated since keyrings don't need payload
    let _ = key.instantiate(alloc::vec![]);
    register_key(key);
}

/// The live keyring in `slot`, if any
fn live(slot: &Option<Arc<Key>>) -> Option<Arc<Key>> {
    slot.as_ref()
        .filter(|k| k.state() != super::KeyState::Dead)
        .cloned()
}

/// Look up or create both `_uid.<uid>` and `_uid_ses.<uid>` for `uid`,
/// linking `_uid.<uid>` into `_uid_ses.<uid>` (Linux
/// `look_up_user_keyrings`). Always creates both regardless of
/// `KEY_LOOKUP_CREATE`.
fn look_up_user_keyrings(uid: u32) -> Result<(Arc<Key>, Arc<Key>), KernelError> {
    let mut users = USER_KEYRINGS.lock();
    let entry = users.entry(uid).or_default();
    let mut created = false;
    let uid_kr = if let Some(k) = live(&entry.user_keyring) {
        k
    } else {
        let name = alloc::format!("_uid.{uid}");
        let k = create_keyring_perm(&name, uid, u32::MAX, USER_KEYRING_PERM)?;
        drop(entry.user_keyring.replace(k.clone()));
        created = true;
        k
    };
    let ses_kr = if let Some(k) = live(&entry.user_session_keyring) {
        k
    } else {
        let name = alloc::format!("_uid_ses.{uid}");
        let k = create_keyring_perm(&name, uid, u32::MAX, USER_KEYRING_PERM)?;
        drop(entry.user_session_keyring.replace(k.clone()));
        created = true;
        k
    };
    if created {
        keyring_link(&ses_kr, &uid_kr)?;
    }
    Ok((uid_kr, ses_kr))
}

/// Non-creating lookup of `uid`'s live user-session keyring (Linux
/// `get_user_session_keyring_rcu`).
fn get_user_session_keyring(uid: u32) -> Option<Arc<Key>> {
    USER_KEYRINGS
        .lock()
        .get(&uid)
        .and_then(|u| live(&u.user_session_keyring))
}

/// Join or create a session keyring for task `t` (Linux
/// join_session_keyring):
/// - `name = None`: create a fresh anonymous `"_ses"` keyring and install it.
/// - `name = Some(desc)`: search for an existing live non-revoked keyring with
///   description `desc` that the caller has non-possessor SEARCH permission on;
///   if already joined to that exact keyring, return 0 (Linux quirk); otherwise
///   install the found or newly created keyring and return its serial.
pub fn join_session_keyring(
    name: Option<&str>,
    t: &Task,
    uid: u32,
    gid: u32,
) -> Result<KeySerial, KernelError> {
    let keyring = match name {
        None => create_keyring_perm("_ses", uid, gid, ANON_SESSION_KEYRING_PERM)?,
        Some(desc) => {
            if desc.is_empty() {
                return Err(KernelError::InvalidArgument);
            }
            if desc.starts_with('.') {
                return Err(KernelError::NotPermitted);
            }
            let _guard = KEYRING_NAME_LOCK.lock();
            if let Some(found) = find_keyring_by_name(desc) {
                found
            } else {
                create_keyring_perm(desc, uid, gid, SESSION_KEYRING_PERM)?
            }
        }
    };
    let mut keys = t.keyrings.lock();
    if keys
        .session_keyring
        .as_ref()
        .is_some_and(|cur| Arc::ptr_eq(cur, &keyring))
    {
        return Ok(0);
    }
    let serial = keyring.serial;
    let old = keys.session_keyring.replace(keyring);
    drop(keys);
    drop(old);
    Ok(serial)
}

/// Search registered live keyrings for a non-revoked keyring named `desc`
/// that the current task has non-possessor SEARCH permission on (Linux
/// find_keyring_by_name -> key_task_permission(make_key_ref(k, 0), ...)).
/// Walks `KEY_DATABASE` one key per read hold so no spin lock is held across
/// permission checks.
fn find_keyring_by_name(desc: &str) -> Option<Arc<Key>> {
    use super::key::{KEY_NEED_SEARCH, check_key_permission_unpossessed};
    let mut from = 0;
    while let Some(k) = super::next_key(from) {
        if k.is_keyring()
            && k.is_instantiated()
            && !k.is_revoked()
            && k.description == desc
            && check_key_permission_unpossessed(&k, KEY_NEED_SEARCH)
        {
            return Some(k);
        }
        match k.serial.checked_add(1) {
            Some(s) => from = s,
            None => break,
        }
    }
    None
}

/// The key `id` names for task `t`, with whether `t` possesses it
/// (Linux lookup_user_key): a special keyring, made if `create` and it
/// is not there, is possessed whatever its permissions; a key named by
/// its serial only if the search of `t`'s keyrings finds it
/// (`possessed`)
pub fn resolve_special_keyring(
    id: i32,
    create: bool,
    t: &Task,
    uid: u32,
    gid: u32,
) -> Result<KeyRef, KernelError> {
    if id > 0 {
        let key = lookup_key(id).ok_or(KernelError::NoKey)?;
        let possessed = possessed(&key, t);
        return Ok(KeyRef { key, possessed });
    }
    let key = special_keyring(id, create, t, uid, gid)?;
    Ok(KeyRef {
        key,
        possessed: true,
    })
}

/// Task `t`'s keyring with the KEY_SPEC_* id `special_id`, optionally
/// creating it
fn special_keyring(
    special_id: i32,
    create: bool,
    t: &Task,
    uid: u32,
    gid: u32,
) -> Result<Arc<Key>, KernelError> {
    // A task's keyring is made with its keyrings unlocked, then
    // installed if the slot is still empty (Linux install_*_keyring:
    // keyring_alloc, then commit_creds); the replaced or spare key is
    // dropped after the lock
    let task_slot = |pick: fn(&mut TaskKeyrings) -> &mut Option<Arc<Key>>, name, perm| {
        if let Some(k) = live(pick(&mut t.keyrings.lock())) {
            return Ok(k);
        }
        if !create {
            return Err(KernelError::NoKey);
        }
        let new = create_keyring_perm(name, uid, gid, perm)?;
        let (k, spare) = {
            let mut keys = t.keyrings.lock();
            let slot = pick(&mut keys);
            match live(slot) {
                Some(k) => (k, Some(new)),
                None => (new.clone(), slot.replace(new)),
            }
        };
        drop(spare);
        Ok(k)
    };
    match special_id {
        KEY_SPEC_THREAD_KEYRING => {
            task_slot(|k| &mut k.thread_keyring, "_tid", KEYRING_DEFAULT_PERM)
        }
        KEY_SPEC_PROCESS_KEYRING => {
            task_slot(|k| &mut k.process_keyring, "_pid", KEYRING_DEFAULT_PERM)
        }
        KEY_SPEC_SESSION_KEYRING => {
            if let Some(k) = live(&t.keyrings.lock().session_keyring) {
                return Ok(k);
            }
            let (_, user_ses) = look_up_user_keyrings(uid)?;
            if !create {
                return Ok(user_ses);
            }
            task_slot(
                |k| &mut k.session_keyring,
                "_ses",
                ANON_SESSION_KEYRING_PERM,
            )
        }
        KEY_SPEC_USER_KEYRING => Ok(look_up_user_keyrings(uid)?.0),
        KEY_SPEC_USER_SESSION_KEYRING => Ok(look_up_user_keyrings(uid)?.1),
        KEY_SPEC_REQKEY_AUTH_KEY | KEY_SPEC_REQUESTOR_KEYRING => Err(KernelError::NoKey),
        // Invalid special ID (0, KEY_SPEC_GROUP_KEYRING, unknown negative IDs)
        _ => Err(KernelError::InvalidArgument),
    }
}

/// Link a key to a keyring
pub fn keyring_link(keyring: &Key, key: &Arc<Key>) -> Result<(), KernelError> {
    keyring.keyring_add(key)
}

/// Unlink a key from a keyring
pub fn keyring_unlink(keyring: &Key, key: &Key) -> Result<(), KernelError> {
    keyring.keyring_remove(key.serial)
}

/// Whether task `t` possesses `key`, named by its serial (Linux
/// lookup_user_key: search_process_keyrings_rcu finds it): the search
/// of its thread, process or session keyring (the user-session keyring
/// when there is no session keyring) finds it, which needs SEARCH on
/// that keyring, on the key and on every keyring on the way
fn possessed(key: &Key, t: &Task) -> bool {
    let k = get_task_keyrings(t);
    let session = live(&k.session_keyring)
        .or_else(|| get_user_session_keyring(crate::task::current_uid().raw()));
    [live(&k.thread_keyring), live(&k.process_keyring), session]
        .into_iter()
        .flatten()
        .any(|r| r.keyring_finds(key))
}

/// Search task `t`'s thread, process and session keyrings (falling back
/// to the user-session keyring when no session keyring is installed),
/// each one possessed, for a key (Linux `search_cred_keyrings_rcu`).
/// Priority: found > searchable miss (`NoKey`) > permission/revoked error.
pub fn search_process_keyrings(
    type_name: &str,
    description: &str,
    t: &Task,
) -> Result<KeyRef, KernelError> {
    let k = get_task_keyrings(t);
    let session = live(&k.session_keyring)
        .or_else(|| get_user_session_keyring(crate::task::current_uid().raw()));
    let mut saw_miss = false;
    let mut other_err = None;
    for r in [live(&k.thread_keyring), live(&k.process_keyring), session]
        .into_iter()
        .flatten()
    {
        match r.keyring_search_recursive(true, type_name, description) {
            Ok(found) => return Ok(found),
            Err(KernelError::NoKey) => saw_miss = true,
            Err(e) => other_err = Some(e),
        }
    }
    if saw_miss {
        Err(KernelError::NoKey)
    } else if let Some(e) = other_err {
        Err(e)
    } else {
        Err(KernelError::NoKey)
    }
}
