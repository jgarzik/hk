//! Core key structure and related types
//!
//! This module defines the Key struct which represents a security key
//! in the Linux keyring subsystem.

use crate::sync::RwSem;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};

use crate::util::error::KernelError;

use super::types::KeyType;

/// Key serial number type (positive i32, >= 3)
pub type KeySerial = i32;

/// Key permission mask (Linux ABI compatible)
pub type KeyPerm = u32;

// Key permission bits (Linux ABI compatible)

// Possessor permissions (bits 24-29)
/// Possessor can change key attributes
pub const KEY_POS_SETATTR: u32 = 0x20000000;
/// All possessor permissions
pub const KEY_POS_ALL: u32 = 0x3f000000;

// User (owner) permissions (bits 16-21)
/// Owner can view key attributes
pub const KEY_USR_VIEW: u32 = 0x00010000;
/// Owner can read key payload
pub const KEY_USR_READ: u32 = 0x00020000;
/// Owner can link key to keyring
pub const KEY_USR_LINK: u32 = 0x00100000;
/// All owner permissions
pub const KEY_USR_ALL: u32 = 0x003f0000;

// Group permissions (bits 8-13)
/// All group permissions
pub const KEY_GRP_ALL: u32 = 0x00003f00;

// Other permissions (bits 0-5)
/// All other permissions
pub const KEY_OTH_ALL: u32 = 0x0000003f;

// Permission checking constants

/// Need VIEW permission
pub const KEY_NEED_VIEW: u32 = 0x01;
/// Need READ permission
pub const KEY_NEED_READ: u32 = 0x02;
/// Need WRITE permission
pub const KEY_NEED_WRITE: u32 = 0x04;
/// Need SEARCH permission
pub const KEY_NEED_SEARCH: u32 = 0x08;
/// Need LINK permission
pub const KEY_NEED_LINK: u32 = 0x10;
/// Need SETATTR permission
pub const KEY_NEED_SETATTR: u32 = 0x20;

/// Deepest a keyring search or reachability walk goes (Linux
/// KEYRING_SEARCH_MAX_DEPTH): bounds recursion over nested keyrings
pub(crate) const KEYRING_SEARCH_MAX_DEPTH: u32 = 6;

/// Serializes linking keyrings into keyrings, from the cycle check to
/// the link (Linux keyring_serialise_link_lock; sleeping, above
/// `Key.keyring_keys`)
static KEYRING_LINK: crate::sync::Mutex<()> = crate::sync::Mutex::new(());

/// Key state enumeration
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum KeyState {
    /// Key is being constructed
    Uninstantiated = 0,
    /// Key is valid and usable
    Instantiated = 1,
    /// Key has been revoked
    Revoked = 2,
    /// Key is dead (to be garbage collected)
    Dead = 3,
}

impl From<u32> for KeyState {
    fn from(value: u32) -> Self {
        match value {
            0 => KeyState::Uninstantiated,
            1 => KeyState::Instantiated,
            2 => KeyState::Revoked,
            3 => KeyState::Dead,
            _ => KeyState::Dead,
        }
    }
}

/// Core key structure
///
/// Represents a key in the Linux keyring subsystem. Keys can be:
/// - Regular keys: contain a payload (e.g., "user" type)
/// - Keyrings: contain links to other keys (e.g., "keyring" type)
pub struct Key {
    /// Unique serial number (positive, >= 3)
    pub serial: KeySerial,

    /// Key type name (e.g., "user", "keyring")
    pub type_name: String,

    /// Key description (user-visible identifier)
    pub description: String,

    /// Key payload (type-specific data) - None for keyrings; a sleeping
    /// lock (Linux key->sem, an rw_semaphore)
    payload: RwSem<Option<Vec<u8>>>,

    /// Owner UID and GID (Linux key->uid/gid: changed under key->sem,
    /// here the payload lock, by KEYCTL_CHOWN; read lock-free by the
    /// permission checks and describe)
    uid: AtomicU32,
    gid: AtomicU32,

    /// Permission mask
    perm: AtomicU32,

    /// State (uninstantiated, instantiated, revoked, dead)
    state: AtomicU32,

    /// For keyrings: the linked keys (Linux keyring links hold a
    /// reference: a key lives while linked or otherwise referenced, and
    /// is freed with the last; cycle checks keep links acyclic). An
    /// unlinked key is dropped after the lock is released. A sleeping
    /// lock (Linux keyring edits under key->sem)
    keyring_keys: RwSem<Vec<Arc<Key>>>,

    /// Key type reference for polymorphic operations
    key_type: Arc<dyn KeyType>,

    /// The user charged for this key and the bytes charged (Linux
    /// key_user quota). 0 bytes: not charged (internal keys). Set once
    /// at creation, returned in `Drop`.
    quota_uid: AtomicU32,
    quota_bytes: core::sync::atomic::AtomicUsize,
}

impl Key {
    /// A new key, to be placed in an `Arc` (fallibly or not)
    pub fn new(
        serial: KeySerial,
        key_type: Arc<dyn KeyType>,
        description: String,
        uid: u32,
        gid: u32,
        perm: KeyPerm,
    ) -> Self {
        Self {
            serial,
            type_name: String::from(key_type.name()),
            description,
            payload: RwSem::new(None),
            uid: AtomicU32::new(uid),
            gid: AtomicU32::new(gid),
            perm: AtomicU32::new(perm),
            state: AtomicU32::new(KeyState::Uninstantiated as u32),
            keyring_keys: RwSem::new(Vec::new()),
            key_type,
            quota_uid: AtomicU32::new(0),
            quota_bytes: core::sync::atomic::AtomicUsize::new(0),
        }
    }

    /// Record that `bytes` were charged to `uid`'s key quota, so the
    /// charge is returned when the key is freed
    pub fn set_quota(&self, uid: u32, bytes: usize) {
        self.quota_uid.store(uid, Ordering::Relaxed);
        self.quota_bytes.store(bytes, Ordering::Relaxed);
    }

    /// Give an uninstantiated key its payload (Linux
    /// __key_instantiate_and_link): under the payload lock (key->sem),
    /// and only from Uninstantiated (EBUSY otherwise), so a revoked or
    /// invalidated key is never brought back
    pub fn instantiate(&self, data: Vec<u8>) -> Result<(), KernelError> {
        let mut payload = self.payload.write();
        if self.state() != KeyState::Uninstantiated {
            return Err(KernelError::Busy);
        }
        *payload = Some(data);
        self.state
            .store(KeyState::Instantiated as u32, Ordering::Release);
        Ok(())
    }

    /// Replace the payload (Linux key_update under key->sem): a key
    /// revoked or invalidated meanwhile is refused under the same lock
    /// (EKEYREVOKED), never revived
    pub fn update(&self, data: Vec<u8>) -> Result<(), KernelError> {
        let mut payload = self.payload.write();
        match self.state() {
            KeyState::Revoked | KeyState::Dead => return Err(KernelError::KeyRevoked),
            _ => {}
        }
        // The charge follows the payload's size (Linux user_update ->
        // key_payload_reserve: EDQUOT)
        let old = self.quota_bytes.load(Ordering::Relaxed);
        if old > 0 {
            let new = self.description.len() + 1 + data.len();
            super::key_user_resize(self.quota_uid.load(Ordering::Relaxed), old, new)?;
            self.quota_bytes.store(new, Ordering::Relaxed);
        }
        *payload = Some(data);
        self.state
            .store(KeyState::Instantiated as u32, Ordering::Release);
        Ok(())
    }

    /// Copy the key's payload into `dst` without allocating, returning the
    /// full payload length.
    pub fn read_payload_into(&self, dst: &mut [u8]) -> usize {
        let payload = self.payload.read();
        let Some(data) = payload.as_ref() else {
            return 0;
        };
        let len = dst.len().min(data.len());
        if len > 0 {
            dst[..len].copy_from_slice(&data[..len]);
        }
        data.len()
    }

    /// Get the key's current state
    pub fn state(&self) -> KeyState {
        KeyState::from(self.state.load(Ordering::Acquire))
    }

    /// Check if key is instantiated (valid)
    pub fn is_instantiated(&self) -> bool {
        self.state() == KeyState::Instantiated
    }

    /// Check if key is revoked
    pub fn is_revoked(&self) -> bool {
        self.state() == KeyState::Revoked
    }

    /// Revoke the key (Linux key_revoke, under key->sem): an
    /// invalidated key stays dead
    pub fn revoke(&self) {
        let _sem = self.payload.write();
        if self.state() != KeyState::Dead {
            self.state
                .store(KeyState::Revoked as u32, Ordering::Release);
        }
    }

    /// Invalidate the key (mark as dead; Linux key_invalidate, under
    /// key->sem)
    pub fn invalidate(&self) {
        let _sem = self.payload.write();
        self.state.store(KeyState::Dead as u32, Ordering::Release);
    }

    /// Check if this key is a keyring
    pub fn is_keyring(&self) -> bool {
        self.type_name == "keyring"
    }

    /// Owner UID
    pub fn uid(&self) -> u32 {
        self.uid.load(Ordering::Relaxed)
    }

    /// Owner GID
    pub fn gid(&self) -> u32 {
        self.gid.load(Ordering::Relaxed)
    }

    /// Change the owner and/or group (Linux keyctl_chown_key, under
    /// key->sem: the payload lock): `allow` decides on the owner and
    /// group as they are in that hold, so a racing chown cannot change
    /// what the decision was about
    pub fn chown(
        &self,
        uid: Option<u32>,
        gid: Option<u32>,
        allow: impl FnOnce(u32, u32) -> Result<(), KernelError>,
    ) -> Result<(), KernelError> {
        let _sem = self.payload.write();
        allow(self.uid(), self.gid())?;
        if let Some(u) = uid.filter(|&u| u != self.uid()) {
            self.move_quota(u)?;
            self.uid.store(u, Ordering::Relaxed);
        }
        if let Some(g) = gid {
            self.gid.store(g, Ordering::Relaxed);
        }
        Ok(())
    }

    /// The key's quota charge moves to its new owner `uid` (Linux
    /// keyctl_chown_key "transfer the quota burden to the new user"):
    /// EDQUOT if that user is at its limit, and nothing moves. Under the
    /// payload lock (key->sem), which every change of the charge holds.
    fn move_quota(&self, uid: u32) -> Result<(), KernelError> {
        let bytes = self.quota_bytes.load(Ordering::Relaxed);
        if bytes == 0 {
            return Ok(());
        }
        super::key_user_charge(uid, bytes)?;
        super::key_user_uncharge(self.quota_uid.load(Ordering::Relaxed), bytes);
        self.quota_uid.store(uid, Ordering::Relaxed);
        Ok(())
    }

    /// Whether the search of this keyring, one the caller possesses,
    /// finds `key` (Linux keyring_search_rcu as lookup_user_key runs it):
    /// the keyring itself, or a key linked in it or in a nested keyring
    /// at most KEYRING_SEARCH_MAX_DEPTH levels down. The search needs
    /// SEARCH on this keyring, on each nested keyring it enters and on
    /// `key`; all are possessed as it goes, so the possessor bits count.
    pub(crate) fn keyring_finds(&self, key: &Key) -> bool {
        self.is_keyring()
            && may(self, true, KEY_NEED_SEARCH)
            && (self.serial == key.serial
                || (may(key, true, KEY_NEED_SEARCH)
                    && self.finds(key.serial, KEYRING_SEARCH_MAX_DEPTH)))
    }

    /// `serial` is linked in this keyring, or in a nested one the caller
    /// may search, at most `depth` levels down; a keyring's own links
    /// before its nested keyrings (Linux search_nested_keyrings). Revoked
    /// and invalidated keyrings are never descended into.
    fn finds(&self, serial: KeySerial, depth: u32) -> bool {
        if !self.is_instantiated() {
            return false;
        }
        let links = self.links();
        if links.iter().any(|k| k.serial == serial) {
            return true;
        }
        depth != 0
            && links
                .iter()
                .filter(|k| k.is_keyring() && k.is_instantiated() && may(k, true, KEY_NEED_SEARCH))
                .any(|k| k.finds(serial, depth - 1))
    }

    /// Whether `serial` is this keyring or reachable from it through
    /// nested keyrings, at most `depth` levels down, whatever their
    /// permissions (Linux keyring_detect_cycle:
    /// KEYRING_SEARCH_NO_CHECK_PERM); a keyring past `depth` is ELOOP
    /// when `too_deep` (KEYRING_SEARCH_DETECT_TOO_DEEP), else not
    /// searched. Each keyring's own links are matched before any nested
    /// keyring is entered, as Linux search_nested_keyrings does.
    fn reaches(&self, serial: KeySerial, depth: u32, too_deep: bool) -> Result<bool, KernelError> {
        if self.serial == serial {
            return Ok(true);
        }
        if !self.is_keyring() {
            return Ok(false);
        }
        let links = self.links();
        if links.iter().any(|k| k.serial == serial) {
            return Ok(true);
        }
        for k in links.iter().filter(|k| k.is_keyring()) {
            if depth == 0 {
                if too_deep {
                    return Err(KernelError::TooManySymlinks);
                }
                continue;
            }
            if k.reaches(serial, depth - 1, too_deep)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// The live keys linked in this keyring
    pub(crate) fn links(&self) -> Vec<Arc<Key>> {
        let keys = self.keyring_keys.read();
        keys.iter()
            .filter(|k| k.state() != KeyState::Dead)
            .cloned()
            .collect()
    }

    /// Get the permission mask
    pub fn perm(&self) -> KeyPerm {
        self.perm.load(Ordering::Relaxed)
    }

    /// Set the permission mask (Linux keyctl_setperm_key, under
    /// key->sem): `allow` decides on the owner as it is in that hold,
    /// so the old owner's change cannot land after a chown
    pub fn setperm(
        &self,
        perm: KeyPerm,
        allow: impl FnOnce(u32) -> Result<(), KernelError>,
    ) -> Result<(), KernelError> {
        let _sem = self.payload.write();
        allow(self.uid())?;
        self.perm.store(perm, Ordering::Relaxed);
        Ok(())
    }

    /// Get the key type
    pub fn key_type(&self) -> &Arc<dyn KeyType> {
        &self.key_type
    }

    // Keyring-specific operations

    /// Link `key` into this keyring (if this is a keyring)
    pub fn keyring_add(&self, key: &Arc<Key>) -> Result<(), KernelError> {
        if !self.is_keyring() {
            return Err(KernelError::NotDirectory);
        }

        if key.serial == self.serial {
            return Err(KernelError::Deadlock);
        }
        // A keyring may not be linked into one it already reaches (Linux
        // keyring_detect_cycle: EDEADLK; past the search depth ELOOP), or
        // a search would recurse without end and the links would hold
        // each other. Links of keyrings are serialized from the check to
        // the link (Linux keyring_serialise_link_lock), else two links in
        // opposite directions could both pass the check.
        let _serial = key.is_keyring().then(|| KEYRING_LINK.lock());
        if key.is_keyring() {
            match key.reaches(self.serial, KEYRING_SEARCH_MAX_DEPTH, true) {
                Ok(false) => {}
                Ok(true) => return Err(KernelError::Deadlock),
                Err(e) => return Err(e),
            }
        }

        let displaced = {
            let mut keys = self.keyring_keys.write();
            if keys.iter().any(|k| k.serial == key.serial) {
                return Ok(()); // Already linked, success
            }
            // A keyring holds one key of a type and description: the
            // link takes the place of the one there (Linux __key_link:
            // assoc_array_insert replaces the object with the same
            // index key)
            let same = keys
                .iter()
                .position(|k| k.type_name == key.type_name && k.description == key.description);
            match same {
                Some(i) => Some(core::mem::replace(&mut keys[i], key.clone())),
                None => {
                    crate::util::kmem::try_reserve(&mut keys, 1)?;
                    keys.push(key.clone());
                    None
                }
            }
        };
        // The displaced link's reference goes after the lock (it may be
        // the last)
        drop(displaced);
        Ok(())
    }

    /// The key of `type_name` and `description` linked in this keyring
    /// that add_key updates in place of making another (Linux
    /// find_key_to_update): not a revoked or invalidated one
    pub fn find_to_update(&self, type_name: &str, description: &str) -> Option<Arc<Key>> {
        self.keyring_keys
            .read()
            .iter()
            .find(|k| k.type_name == type_name && k.description == description)
            .filter(|k| !matches!(k.state(), KeyState::Revoked | KeyState::Dead))
            .cloned()
    }

    /// Unlink the key `key_serial` from this keyring
    pub fn keyring_remove(&self, key_serial: KeySerial) -> Result<(), KernelError> {
        if !self.is_keyring() {
            return Err(KernelError::NotDirectory);
        }
        let gone = {
            let mut keys = self.keyring_keys.write();
            let pos = keys.iter().position(|k| k.serial == key_serial);
            pos.map(|i| keys.remove(i))
        };
        // The link's reference goes after the lock (it may be the last)
        match gone {
            Some(k) => {
                drop(k);
                Ok(())
            }
            None => Err(KernelError::NotFound),
        }
    }

    /// Unlink every key from this keyring
    pub fn keyring_clear(&self) -> Result<(), KernelError> {
        if !self.is_keyring() {
            return Err(KernelError::NotDirectory);
        }
        let gone = core::mem::take(&mut *self.keyring_keys.write());
        drop(gone);
        Ok(())
    }

    /// Write live linked key serials into `dst` (as `i32` native-endian
    /// bytes) without allocating, returning the full byte length needed.
    pub fn read_keyring_serials(&self, dst: &mut [u8]) -> usize {
        let keys = self.keyring_keys.read();
        let count = keys.iter().filter(|k| k.state() != KeyState::Dead).count();
        let needed = count * 4;
        if !dst.is_empty() && dst.len() >= needed {
            let mut off = 0;
            for k in keys.iter().filter(|k| k.state() != KeyState::Dead) {
                dst[off..off + 4].copy_from_slice(&k.serial.to_ne_bytes());
                off += 4;
            }
        }
        needed
    }

    /// Search this keyring, held by a reference that is `possessed` or
    /// not, and the nested keyrings the caller may search (Linux
    /// keyring_search_rcu, search_nested_keyrings). What the search
    /// meets has the possession of that reference, the key it returns
    /// too (Linux ctx->possessed). Revoked and dead keyrings are never
    /// searched. EACCES without SEARCH on this keyring; a nested keyring
    /// or a match without SEARCH is skipped; ENOKEY if nothing is found,
    /// EKEYREVOKED if a revoked match was seen, EACCES if only skipped
    /// keys matched.
    pub fn keyring_search_recursive(
        &self,
        possessed: bool,
        type_name: &str,
        description: &str,
    ) -> Result<KeyRef, KernelError> {
        match self.state() {
            KeyState::Dead => return Err(KernelError::NoKey),
            KeyState::Revoked => return Err(KernelError::KeyRevoked),
            KeyState::Uninstantiated => return Err(KernelError::NoKey),
            KeyState::Instantiated => {}
        }
        if !may(self, possessed, KEY_NEED_SEARCH) {
            return Err(KernelError::PermissionDenied);
        }
        let mut denied = false;
        let mut revoked = false;
        let s = Search {
            possessed,
            type_name,
            description,
        };
        match self.search_depth(&s, KEYRING_SEARCH_MAX_DEPTH, &mut denied, &mut revoked) {
            Some(key) => Ok(KeyRef { key, possessed }),
            None if revoked => Err(KernelError::KeyRevoked),
            None if denied => Err(KernelError::PermissionDenied),
            None => Err(KernelError::NoKey),
        }
    }

    /// At most `depth` nested keyrings deep (Linux KEYRING_SEARCH_MAX_DEPTH);
    /// a keyring's own keys before its nested keyrings
    fn search_depth(
        &self,
        s: &Search<'_>,
        depth: u32,
        denied: &mut bool,
        revoked: &mut bool,
    ) -> Option<Arc<Key>> {
        if !self.is_keyring() || !self.is_instantiated() {
            return None;
        }
        let links = self.links();
        for key in links
            .iter()
            .filter(|k| k.type_name == s.type_name && k.description == s.description)
        {
            if key.is_revoked() {
                *revoked = true;
                continue;
            }
            if !key.is_instantiated() {
                continue;
            }
            if may(key, s.possessed, KEY_NEED_SEARCH) {
                return Some(key.clone());
            }
            *denied = true;
        }
        if depth == 0 {
            return None;
        }
        links
            .iter()
            .filter(|k| {
                k.is_keyring() && k.is_instantiated() && may(k, s.possessed, KEY_NEED_SEARCH)
            })
            .find_map(|k| k.search_depth(s, depth - 1, denied, revoked))
    }
}

/// What a keyring search looks for, and whether the reference it began
/// with is possessed (Linux keyring_search_context)
struct Search<'a> {
    possessed: bool,
    type_name: &'a str,
    description: &'a str,
}

/// A key as a lookup returned it: with whether the caller possesses it
/// (Linux key_ref_t). A keyring named by its KEY_SPEC_* id is
/// possessed; a key named by its serial if the search of the caller's
/// keyrings finds it (lookup_user_key); what a keyring search or
/// add_key's update finds has the possession of the keyring's reference
/// (keyring_search_rcu, find_key_to_update).
pub struct KeyRef {
    pub key: Arc<Key>,
    pub possessed: bool,
}

impl core::ops::Deref for KeyRef {
    type Target = Key;

    fn deref(&self) -> &Key {
        &self.key
    }
}

/// Check only the owner/group/other class bits of `key` without possessor
/// bits (Linux `key_task_permission(make_key_ref(key, 0), ...)`), used by
/// `find_keyring_by_name` where possession is not granted by lookup.
pub fn check_key_permission_unpossessed(key: &Key, needed: u32) -> bool {
    may(key, false, needed)
}

/// The bits of `key`'s mask for the current task's class (Linux
/// key_task_permission): the owner's by the fsuid, the group's by the
/// fsgid or a supplementary group (only if the key grants any group
/// bits), else other's
fn class_perm(key: &Key) -> KeyPerm {
    let me = crate::task::current::current();
    let c = me.cred();
    let perm = key.perm();
    let gid = key.gid();
    if key.uid() == c.fsuid.raw() {
        perm >> 16
    } else if gid != u32::MAX && perm & KEY_GRP_ALL != 0 && crate::fs::dac::in_group(&c, gid) {
        perm >> 8
    } else {
        perm
    }
}

/// Whether the current task may do `needed` (KEY_NEED_* bits) to `key`
/// (Linux key_task_permission): its class's bits, and if it holds the
/// key `possessed` the possessor's too. No root bypass: privileged
/// operations check their own capability.
fn may(key: &Key, possessed: bool, needed: u32) -> bool {
    let mut perm = class_perm(key);
    if possessed {
        perm |= key.perm() >> 24;
    }
    perm & needed & 0xff == needed
}

/// Whether the current task may do `needed` to the key `k` refers to,
/// possessed or not as the lookup that returned `k` found (Linux
/// key_task_permission on a key_ref_t)
pub fn check_key_permission(k: &KeyRef, needed: u32) -> bool {
    may(k, k.possessed, needed)
}

/// Default permissions for keys and keyrings created by `add_key`
/// (Linux `__key_create_or_update` with `KEY_PERM_UNDEF`): possessor
/// gets all rights, owner gets VIEW only.
pub const KEY_DEFAULT_PERM: KeyPerm = KEY_POS_ALL | KEY_USR_VIEW;

/// Default permissions for thread and process keyrings (Linux
/// `install_thread_keyring_to_cred` / `install_process_keyring_to_cred`).
pub const KEYRING_DEFAULT_PERM: KeyPerm = KEY_POS_ALL | KEY_USR_VIEW;

/// Default permissions for anonymous session keyrings (`_ses`, Linux
/// `install_session_keyring_to_cred`): possessor gets all rights; owner
/// gets VIEW and READ (no LINK, no SEARCH).
pub const ANON_SESSION_KEYRING_PERM: KeyPerm = KEY_POS_ALL | KEY_USR_VIEW | KEY_USR_READ;

/// Default permissions for named session keyrings created by
/// `KEYCTL_JOIN_SESSION_KEYRING` (Linux `join_session_keyring`):
/// possessor has all rights; owner has VIEW|READ|LINK (no SEARCH unless
/// explicitly granted via KEYCTL_SETPERM).
pub const SESSION_KEYRING_PERM: KeyPerm = KEY_POS_ALL | KEY_USR_VIEW | KEY_USR_READ | KEY_USR_LINK;

/// Default permissions for `_uid.<uid>` and `_uid_ses.<uid>` keyrings
/// (Linux `look_up_user_keyrings`): possessor gets all except SETATTR;
/// owner gets all rights.
pub const USER_KEYRING_PERM: KeyPerm = (KEY_POS_ALL & !KEY_POS_SETATTR) | KEY_USR_ALL;

impl Drop for Key {
    /// The last link and reference went (Linux key_put -> key GC): the
    /// key leaves the registry and its quota charge is returned
    fn drop(&mut self) {
        // The keyrings this one alone held are freed here in a loop, not
        // by nested drops (a chain of linked keyrings may be as deep as
        // the key quota allows: Linux's key GC is iterative too)
        let mut stack = core::mem::take(self.keyring_keys.get_mut());
        while let Some(k) = stack.pop() {
            // Its entry names its Arc's address, not the one it is moved
            // to: removed here (its own Drop then finds no entry)
            let at = Arc::as_ptr(&k);
            if let Some(mut key) = Arc::into_inner(k) {
                super::remove_entry(key.serial, at);
                stack.append(key.keyring_keys.get_mut());
            }
        }
        super::remove_key(self);
        let bytes = self.quota_bytes.load(Ordering::Relaxed);
        if bytes > 0 {
            super::key_user_uncharge(self.quota_uid.load(Ordering::Relaxed), bytes);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A chain of linked keyrings deeper than any stack drops in a loop
    #[test]
    fn deep_keyring_chain_drops() {
        let ty = super::super::types::keyring_key_type();
        let make = |n: i32| {
            Arc::new(Key::new(
                n,
                ty.clone(),
                alloc::string::String::from("k"),
                0,
                0,
                0,
            ))
        };
        let top = make(1);
        let mut cur = top.clone();
        for n in 2..200_000 {
            let next = make(n);
            cur.keyring_keys.write().push(next.clone());
            cur = next;
        }
        drop(cur);
        drop(top);
    }

    /// KEYCTL_CHOWN moves the key's quota charge to its new owner
    /// (Linux keyctl_chown_key); a new owner at its limit is EDQUOT and
    /// the key stays where it was
    #[test]
    fn chown_moves_quota() {
        use super::super::{KEY_USERS, key_user_charge, key_user_uncharge};
        // Uids no other test charges
        let (a, b, full) = (0x7001_0001, 0x7001_0002, 0x7001_0003);
        let used = |uid: u32| {
            let users = KEY_USERS.read();
            users.get(&uid).map_or((0, 0), |u| (u.nkeys, u.nbytes))
        };
        key_user_charge(a, 10).unwrap();
        let key = Key::new(
            1,
            super::super::types::user_key_type(),
            alloc::string::String::from("q"),
            a,
            0,
            0,
        );
        key.set_quota(a, 10);

        while key_user_charge(full, 1).is_ok() {}
        let at_limit = used(full);
        assert_eq!(
            key.chown(Some(full), None, |_, _| Ok(())),
            Err(KernelError::QuotaExceeded)
        );
        assert_eq!((key.uid(), used(a), used(full)), (a, (1, 10), at_limit));

        key.chown(Some(b), None, |_, _| Ok(())).unwrap();
        assert_eq!((key.uid(), used(a), used(b)), (b, (0, 0), (1, 10)));
        // The charge is returned to the owner it moved to
        drop(key);
        assert_eq!(used(b), (0, 0));
        for _ in 0..at_limit.0 {
            key_user_uncharge(full, 1);
        }
    }

    /// A keyring's children freed with it leave the serial tree too:
    /// they are torn down after being moved out of their Arc, at another
    /// address than the one their entry names
    #[test]
    fn freed_children_leave_serial_tree() {
        let ty = super::super::types::keyring_key_type();
        let make = || {
            super::super::alloc_key(|serial| {
                Key::new(
                    serial,
                    ty.clone(),
                    alloc::string::String::from("k"),
                    0,
                    0,
                    0,
                )
            })
            .unwrap()
        };
        let parent = make();
        let child = make();
        let grandchild = make();
        super::super::register_key(&parent);
        super::super::register_key(&child);
        super::super::register_key(&grandchild);
        let serials = [child.serial, grandchild.serial];
        child.keyring_keys.write().push(grandchild);
        parent.keyring_keys.write().push(child);
        drop(parent);
        for s in serials {
            let listed = super::super::KEY_DATABASE.read().get(&s).is_some();
            assert!(!listed, "serial {} left in the tree", s);
        }
    }
}
