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

use alloc::string::String;
use alloc::sync::Arc;
use core::fmt::Write as _;

use crate::task::Task;
use crate::util::error::KernelError;
use crate::util::kmem::KVec;
use crate::util::rbtree::{RbTree, RbTreeNodeReservation};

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
use super::{alloc_key, lookup_key, register_key};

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
/// lock: a keyring is created under it). Uses `RbTree` with pre-allocated
/// reservations so lookup/insert is fallible and never panics on OOM.
static USER_KEYRINGS: crate::sync::Mutex<RbTree<u32, UserKeyrings>> =
    crate::sync::Mutex::new(RbTree::new());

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
fn get_task_keyrings(t: &Task) -> TaskKeyrings {
    t.keyrings.lock().clone()
}

/// Set the keyrings of task `t`; the old ones are dropped after the
/// task's lock
fn set_task_keyrings(t: &Task, keyrings: TaskKeyrings) {
    let old = core::mem::replace(&mut *t.keyrings.lock(), keyrings);
    drop(old);
}

/// The keyrings of a new task (Linux copy_creds): the session keyring
/// always; the process keyring only for a thread of the same process;
/// thread keyring is always NULL (created lazily on demand).
pub fn fork_keyrings(parent: &TaskKeyrings, thread: bool) -> TaskKeyrings {
    TaskKeyrings {
        session_keyring: parent.session_keyring.clone(),
        process_keyring: parent.process_keyring.clone().filter(|_| thread),
        thread_keyring: None,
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

/// Release all task keyring references in `do_exit` (thread context) so
/// quota is returned before the parent's `wait4` returns and `Key::drop`
/// never runs in RCU teardown.
pub fn exit_keyrings(t: &Task) {
    set_task_keyrings(t, TaskKeyrings::new());
}

/// Allocate a `String` copy of `s` fallibly (`ENOMEM` on OOM).
fn try_string(s: &str) -> Result<String, KernelError> {
    let bytes = crate::util::kmem::try_to_vec(s.as_bytes())?;
    String::from_utf8(bytes).map_err(|_| KernelError::InvalidArgument)
}

/// Format `"<prefix><uid>"` fallibly for `_uid.<uid>` / `_uid_ses.<uid>`.
fn try_uid_name(prefix: &str, uid: u32) -> Result<String, KernelError> {
    let mut buf = KVec::try_with_capacity(prefix.len() + 12)?;
    struct W<'a>(&'a mut KVec<u8>);
    impl core::fmt::Write for W<'_> {
        fn write_str(&mut self, s: &str) -> core::fmt::Result {
            self.0
                .try_extend_from_slice(s.as_bytes())
                .map_err(|_| core::fmt::Error)
        }
    }
    if write!(W(&mut buf), "{prefix}{uid}").is_err() {
        return Err(KernelError::OutOfMemory);
    }
    String::from_utf8(buf.into_vec()).map_err(|_| KernelError::InvalidArgument)
}

/// Create a new keyring with explicit permissions, charging `uid`'s key quota
/// (`KEY_ALLOC_IN_QUOTA`) so special and session keyrings cannot bypass quota.
fn create_keyring_perm(
    description: &str,
    uid: u32,
    gid: u32,
    perm: KeyPerm,
) -> Result<Arc<Key>, KernelError> {
    let desc = try_string(description)?;
    let charge = desc.len() + 1;
    super::key_user_charge(uid, charge)?;
    let key = alloc_key(|s| {
        let key = Key::new(s, keyring_key_type(), desc, uid, gid, perm);
        key.set_quota(uid, charge);
        key
    })
    .inspect_err(|_| super::key_user_uncharge(uid, charge))?;
    publish_keyring(&key);
    Ok(key)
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
/// `KEY_LOOKUP_CREATE`. Commits new slots only after linking succeeds so
/// an `ENOMEM` cannot leave `_uid.<uid>` permanently unlinked.
fn look_up_user_keyrings(uid: u32) -> Result<(Arc<Key>, Arc<Key>), KernelError> {
    let users = USER_KEYRINGS.lock();
    if let Some(entry) = users.get(&uid)
        && let (Some(u), Some(s)) = (live(&entry.user_keyring), live(&entry.user_session_keyring))
    {
        return Ok((u, s));
    }
    let need_node = users.get(&uid).is_none();
    drop(users);

    let spare = if need_node {
        Some(RbTreeNodeReservation::new()?)
    } else {
        None
    };

    let mut users = USER_KEYRINGS.lock();
    if let Some(node) = spare
        && users.get(&uid).is_none()
    {
        let old = users.insert(node.into_node(uid, UserKeyrings::default()));
        debug_assert!(old.is_none());
    }
    let entry = users
        .get_mut(&uid)
        .expect("look_up_user_keyrings: entry present");
    let existing_uid = live(&entry.user_keyring);
    let existing_ses = live(&entry.user_session_keyring);
    let created = existing_uid.is_none() || existing_ses.is_none();

    let uid_kr = match existing_uid {
        Some(k) => k,
        None => {
            let name = try_uid_name("_uid.", uid)?;
            create_keyring_perm(&name, uid, u32::MAX, USER_KEYRING_PERM)?
        }
    };
    let ses_kr = match existing_ses {
        Some(k) => k,
        None => {
            let name = try_uid_name("_uid_ses.", uid)?;
            create_keyring_perm(&name, uid, u32::MAX, USER_KEYRING_PERM)?
        }
    };
    if created {
        keyring_link(&ses_kr, &uid_kr)?;
    }
    let old_u = entry.user_keyring.replace(uid_kr.clone());
    let old_s = entry.user_session_keyring.replace(ses_kr.clone());
    drop(users);
    drop(old_u);
    drop(old_s);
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
/// Priority: found > revoked (`EKEYREVOKED`) > searchable miss (`ENOKEY`)
/// > permission error (`EACCES`).
pub fn search_process_keyrings(
    type_name: &str,
    description: &str,
    t: &Task,
) -> Result<KeyRef, KernelError> {
    let k = get_task_keyrings(t);
    let session = live(&k.session_keyring)
        .or_else(|| get_user_session_keyring(crate::task::current_uid().raw()));
    let mut saw_revoked = false;
    let mut saw_miss = false;
    let mut other_err = None;
    for r in [live(&k.thread_keyring), live(&k.process_keyring), session]
        .into_iter()
        .flatten()
    {
        match r.keyring_search_recursive(true, type_name, description) {
            Ok(found) => return Ok(found),
            Err(KernelError::KeyRevoked) => saw_revoked = true,
            Err(KernelError::NoKey) => saw_miss = true,
            Err(e) => other_err = Some(e),
        }
    }
    if saw_revoked {
        Err(KernelError::KeyRevoked)
    } else if saw_miss {
        Err(KernelError::NoKey)
    } else if let Some(e) = other_err {
        Err(e)
    } else {
        Err(KernelError::NoKey)
    }
}
