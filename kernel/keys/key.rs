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
const KEY_POS_SETATTR: u32 = 0x20000000;
/// All possessor permissions
pub const KEY_POS_ALL: u32 = 0x3f000000;

// User (owner) permissions (bits 16-21)
/// Owner can view key attributes
const KEY_USR_VIEW: u32 = 0x00010000;
/// Owner can read key payload
const KEY_USR_READ: u32 = 0x00020000;
/// Owner can link key to keyring
const KEY_USR_LINK: u32 = 0x00100000;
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
const KEYRING_SEARCH_MAX_DEPTH: u32 = 6;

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
    pub type_name: &'static str,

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
    key_type: &'static dyn KeyType,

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
        key_type: &'static dyn KeyType,
        description: String,
        uid: u32,
        gid: u32,
        perm: KeyPerm,
    ) -> Self {
        Self {
            serial,
            type_name: key_type.name(),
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
            KeyState::Revoked => return Err(KernelError::KeyRevoked),
            KeyState::Dead => return Err(KernelError::NoKey),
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
        if let Some(mut prev) = payload.replace(data) {
            zeroize_bytes(&mut prev);
        }
        self.state
            .store(KeyState::Instantiated as u32, Ordering::Release);
        Ok(())
    }

    /// Copy the key's payload into `dst` under the payload read lock,
    /// rejecting revoked/dead keys atomically with the read, returning
    /// `(total_len, bytes_written)`.
    pub fn read_payload_into(&self, dst: &mut [u8]) -> Result<(usize, usize), KernelError> {
        let payload = self.payload.read();
        match self.state() {
            KeyState::Dead => return Err(KernelError::NoKey),
            KeyState::Revoked => return Err(KernelError::KeyRevoked),
            _ => {}
        }
        let Some(data) = payload.as_ref() else {
            return Ok((0, 0));
        };
        let len = dst.len().min(data.len());
        if len > 0 {
            dst[..len].copy_from_slice(&data[..len]);
        }
        Ok((data.len(), len))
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

    /// Release payload bytes and return the payload portion of quota while
    /// holding `self.payload.write()`.
    fn release_payload_locked(&self, payload: &mut Option<Vec<u8>>) {
        if let Some(mut prev) = payload.take() {
            zeroize_bytes(&mut prev);
        }
        let old = self.quota_bytes.load(Ordering::Relaxed);
        let base = self.description.len() + 1;
        if old > base {
            let _ = super::key_user_resize(self.quota_uid.load(Ordering::Relaxed), old, base);
            self.quota_bytes.store(base, Ordering::Relaxed);
        }
    }

    /// Revoke the key (Linux `key_revoke` + `user_revoke`): an invalidated
    /// key stays dead; user payloads are zeroized and uncharged immediately.
    /// Keyring links are kept until clear/invalidate/drop so revoking a
    /// keyring stops possession/search immediately (EKEYREVOKED) without
    /// synchronously evicting singly-linked children from KEY_DATABASE.
    pub fn revoke(&self) {
        let mut payload = self.payload.write();
        if self.state() != KeyState::Dead {
            self.state
                .store(KeyState::Revoked as u32, Ordering::Release);
        }
        self.release_payload_locked(&mut payload);
    }

    /// Invalidate the key (mark as dead; Linux `key_invalidate`, under
    /// `key->sem`), releasing payload and clearing keyring links.
    pub fn invalidate(&self) {
        {
            let mut payload = self.payload.write();
            self.state.store(KeyState::Dead as u32, Ordering::Release);
            self.release_payload_locked(&mut payload);
        }
        if self.is_keyring() {
            let _ = self.keyring_clear();
        }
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
        if !self.is_keyring() || !may(self, true, KEY_NEED_SEARCH) {
            return false;
        }
        if self.serial == key.serial {
            return true;
        }
        if !may(key, true, KEY_NEED_SEARCH) {
            return false;
        }
        let mut seen = DagMemo::new();
        self.finds(key.serial, KEYRING_SEARCH_MAX_DEPTH, &mut seen)
            .unwrap_or(false)
    }

    /// `serial` is linked in this keyring, or in a nested one the caller
    /// may search, at most `depth` levels down; a keyring's own links
    /// before its nested keyrings (Linux search_nested_keyrings). Revoked
    /// and invalidated keyrings are never descended into.
    fn finds(
        &self,
        serial: KeySerial,
        depth: u32,
        seen: &mut DagMemo,
    ) -> Result<bool, KernelError> {
        if !self.is_instantiated() {
            return Ok(false);
        }
        if !seen.visit_at_least(self.serial, depth)? {
            return Ok(false);
        }
        let links = self.try_links()?;
        if links.iter().any(|k| k.serial == serial) {
            return Ok(true);
        }
        if depth == 0 {
            return Ok(false);
        }
        for k in links
            .iter()
            .filter(|k| k.is_keyring() && k.is_instantiated() && may(k, true, KEY_NEED_SEARCH))
        {
            if k.finds(serial, depth - 1, seen)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Whether `serial` is this keyring or reachable from it through
    /// nested keyrings, at most `depth` levels down, whatever their
    /// permissions (Linux keyring_detect_cycle:
    /// KEYRING_SEARCH_NO_CHECK_PERM); a keyring past `depth` is ELOOP
    /// when `too_deep` (KEYRING_SEARCH_DETECT_TOO_DEEP), else not
    /// searched. Each keyring's own links are matched before any nested
    /// keyring is entered, as Linux search_nested_keyrings does.
    fn reaches(
        &self,
        serial: KeySerial,
        depth: u32,
        too_deep: bool,
        seen: &mut DagMemo,
    ) -> Result<bool, KernelError> {
        if self.serial == serial {
            return Ok(true);
        }
        if !self.is_keyring() {
            return Ok(false);
        }
        // When `too_deep` is set, a smaller remaining `depth` can trigger ELOOP
        // even if a larger `depth` succeeded, so memoize exact `(serial, depth)`.
        if !seen.visit_exact(self.serial, depth)? {
            return Ok(false);
        }
        let links = self.try_links()?;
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
            if k.reaches(serial, depth - 1, too_deep, seen)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// The live keys linked in this keyring, allocated fallibly.
    pub(crate) fn try_links(&self) -> Result<Vec<Arc<Key>>, KernelError> {
        let keys = self.keyring_keys.read();
        let mut out = crate::util::kmem::KVec::try_with_capacity(keys.len())?;
        for k in keys.iter().filter(|k| k.state() != KeyState::Dead) {
            out.try_push(k.clone())?;
        }
        Ok(out.into_vec())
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
    pub fn key_type(&self) -> &'static dyn KeyType {
        self.key_type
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
        let serial_guard = key.is_keyring().then(|| KEYRING_LINK.lock());
        if key.is_keyring() {
            let mut seen = DagMemo::new();
            match key.reaches(self.serial, KEYRING_SEARCH_MAX_DEPTH, true, &mut seen) {
                Ok(false) => {}
                Ok(true) => return Err(KernelError::Deadlock),
                Err(e) => return Err(e),
            }
        }

        let displaced = {
            let mut keys = self.keyring_keys.write();
            match self.state() {
                KeyState::Dead => return Err(KernelError::NoKey),
                KeyState::Revoked => return Err(KernelError::KeyRevoked),
                _ => {}
            }
            match key.state() {
                KeyState::Dead => return Err(KernelError::NoKey),
                KeyState::Revoked => return Err(KernelError::KeyRevoked),
                _ => {}
            }
            if keys.iter().any(|k| Arc::ptr_eq(k, key)) {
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
        // Release KEYRING_LINK before dropping `displaced` so KEYRING_LINK
        // never nests KEY_DATABASE -> KEY_USERS on last-ref drop.
        drop(serial_guard);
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

    /// Unlink the exact `Arc<Key>` `target` from this keyring (used by
    /// invalidation so serial reuse can never unlink a newer key).
    pub fn keyring_remove_ptr(&self, target: &Arc<Key>) -> Result<(), KernelError> {
        if !self.is_keyring() {
            return Err(KernelError::NotDirectory);
        }
        let gone = {
            let mut keys = self.keyring_keys.write();
            let pos = keys.iter().position(|k| Arc::ptr_eq(k, target));
            pos.map(|i| keys.remove(i))
        };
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
    /// bytes) in a single read-lock pass, returning `(total_bytes, written_bytes)`.
    /// Partial reads write as many complete 4-byte serials as fit in `dst`.
    pub fn read_keyring_serials(&self, dst: &mut [u8]) -> Result<(usize, usize), KernelError> {
        let keys = self.keyring_keys.read();
        match self.state() {
            KeyState::Dead => return Err(KernelError::NoKey),
            KeyState::Revoked => return Err(KernelError::KeyRevoked),
            _ => {}
        }
        let mut total = 0usize;
        let mut written = 0usize;
        for k in keys.iter().filter(|k| k.state() != KeyState::Dead) {
            total += 4;
            if written + 4 <= dst.len() {
                dst[written..written + 4].copy_from_slice(&k.serial.to_ne_bytes());
                written += 4;
            }
        }
        Ok((total, written))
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
        if !self.is_instantiated() {
            return Err(KernelError::NoKey);
        }
        if !may(self, possessed, KEY_NEED_SEARCH) {
            return Err(KernelError::PermissionDenied);
        }
        let mut denied = false;
        let mut revoked = false;
        let mut seen = DagMemo::new();
        let s = Search {
            possessed,
            type_name,
            description,
        };
        match self.search_depth(
            &s,
            KEYRING_SEARCH_MAX_DEPTH,
            &mut denied,
            &mut revoked,
            &mut seen,
        )? {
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
        seen: &mut DagMemo,
    ) -> Result<Option<Arc<Key>>, KernelError> {
        if !self.is_keyring() || !self.is_instantiated() {
            return Ok(None);
        }
        if !seen.visit_at_least(self.serial, depth)? {
            return Ok(None);
        }
        let links = self.try_links()?;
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
                return Ok(Some(key.clone()));
            }
            *denied = true;
        }
        if depth == 0 {
            return Ok(None);
        }
        for k in links.iter().filter(|k| {
            k.is_keyring() && k.is_instantiated() && may(k, s.possessed, KEY_NEED_SEARCH)
        }) {
            if let Some(found) = k.search_depth(s, depth - 1, denied, revoked, seen)? {
                return Ok(Some(found));
            }
        }
        Ok(None)
    }
}

/// Overwrite secret key bytes with zeros before release so payload bytes do
/// not linger in freed slab/heap memory.
fn zeroize_bytes(buf: &mut [u8]) {
    buf.fill(0);
    core::hint::black_box(buf.as_ptr());
    core::sync::atomic::compiler_fence(Ordering::SeqCst);
}

/// Fallible memo table preventing exponential DFS blowup on diamond keyring DAGs.
/// Periodically yields and checks for fatal signals on large graphs.
struct DagMemo {
    visited: crate::util::kmem::KVec<(KeySerial, u32)>,
    steps: usize,
}

impl DagMemo {
    const fn new() -> Self {
        Self {
            visited: crate::util::kmem::KVec::new(),
            steps: 0,
        }
    }

    fn tick(&mut self) -> Result<(), KernelError> {
        self.steps += 1;
        if self.steps & 63 == 0 {
            if crate::signal::fatal_signal_pending() {
                return Err(KernelError::Interrupted);
            }
            crate::task::sched::cond_resched();
        }
        Ok(())
    }

    /// Record `(serial, depth)` when no prior visit already explored `serial`
    /// with at least `depth` remaining levels. Returns `false` if already covered.
    fn visit_at_least(&mut self, serial: KeySerial, depth: u32) -> Result<bool, KernelError> {
        self.tick()?;
        for (s, max_d) in self.visited.iter_mut() {
            if *s == serial {
                if *max_d >= depth {
                    return Ok(false);
                }
                *max_d = depth;
                return Ok(true);
            }
        }
        self.visited.try_push((serial, depth))?;
        Ok(true)
    }

    /// Record exact `(serial, depth)` (preserves exact `ELOOP` depth semantics).
    fn visit_exact(&mut self, serial: KeySerial, depth: u32) -> Result<bool, KernelError> {
        self.tick()?;
        if self.visited.contains(&(serial, depth)) {
            return Ok(false);
        }
        self.visited.try_push((serial, depth))?;
        Ok(true)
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
fn class_perm(key: &Key, raw_perm: KeyPerm) -> KeyPerm {
    let me = crate::task::current::current();
    let c = me.cred();
    let gid = key.gid();
    if key.uid() == c.fsuid.raw() {
        raw_perm >> 16
    } else if gid != u32::MAX && raw_perm & KEY_GRP_ALL != 0 && crate::fs::dac::in_group(&c, gid) {
        raw_perm >> 8
    } else {
        raw_perm
    }
}

/// Whether the current task may do `needed` (KEY_NEED_* bits) to `key`
/// (Linux key_task_permission): its class's bits, and if it holds the
/// key `possessed` the possessor's too (from a single atomic load of
/// `key.perm()`). No root bypass: privileged operations check their own
/// capability.
fn may(key: &Key, possessed: bool, needed: u32) -> bool {
    let raw_perm = key.perm();
    let mut perm = class_perm(key, raw_perm);
    if possessed {
        perm |= raw_perm >> 24;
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
        if let Some(mut data) = self.payload.get_mut().take() {
            zeroize_bytes(&mut data);
        }
        // The keyrings this one alone held are freed here in a loop, not
        // by nested drops (a chain of linked keyrings may be as deep as
        // the key quota allows: Linux's key GC is iterative too). Use
        // fallible reserve so Drop never panics under OOM.
        let mut stack = core::mem::take(self.keyring_keys.get_mut());
        while let Some(k) = stack.pop() {
            // Its entry names its Arc's address, not the one it is moved
            // to: removed here (its own Drop then finds no entry)
            let at = Arc::as_ptr(&k);
            if let Some(mut key) = Arc::into_inner(k) {
                super::remove_entry(key.serial, at);
                if let Some(mut data) = key.payload.get_mut().take() {
                    zeroize_bytes(&mut data);
                }
                let children = core::mem::take(key.keyring_keys.get_mut());
                if crate::util::kmem::TryReserveExt::ktry_reserve(&mut stack, children.len())
                    .is_ok()
                {
                    stack.extend(children);
                } else {
                    for child in children {
                        drop(child);
                    }
                }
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
        let make = |n: i32| Arc::new(Key::new(n, ty, alloc::string::String::from("k"), 0, 0, 0));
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
                Key::new(serial, ty, alloc::string::String::from("k"), 0, 0, 0)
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

    #[test]
    fn ring2_partial_read_revoke_dead_link_and_dag_memo() {
        let kr_ty = super::super::types::keyring_key_type();
        let u_ty = super::super::types::user_key_type();
        let mk_kr = |s: i32, name: &str| {
            let k = Arc::new(Key::new(s, kr_ty, String::from(name), 0, 0, KEY_POS_ALL));
            k.instantiate(Vec::new()).unwrap();
            k
        };
        let mk_u = |s: i32, name: &str, data: &[u8]| {
            let k = Arc::new(Key::new(s, u_ty, String::from(name), 0, 0, KEY_POS_ALL));
            k.instantiate(data.to_vec()).unwrap();
            k
        };

        // 1. Partial keyring read writes complete 4-byte serials up to dst.len().
        let ring = mk_kr(100, "r");
        let k1 = mk_u(101, "a", b"one");
        let k2 = mk_u(102, "b", b"two");
        let k3 = mk_u(103, "c", b"three");
        ring.keyring_add(&k1).unwrap();
        ring.keyring_add(&k2).unwrap();
        ring.keyring_add(&k3).unwrap();
        let mut partial = [0u8; 6];
        let (total, written) = ring.read_keyring_serials(&mut partial).unwrap();
        assert_eq!((total, written), (12, 4));
        assert_eq!(i32::from_ne_bytes(partial[..4].try_into().unwrap()), 101);

        // 2. Revoking a keyring rejects new links/reads; dead key rejected.
        let dead = mk_u(104, "d", b"dead");
        dead.invalidate();
        assert_eq!(ring.keyring_add(&dead), Err(KernelError::NoKey));
        ring.revoke();
        assert_eq!(ring.keyring_add(&k1), Err(KernelError::KeyRevoked));
        assert_eq!(
            ring.read_keyring_serials(&mut partial),
            Err(KernelError::KeyRevoked)
        );
        // Invalidation clears keyring links immediately.
        ring.invalidate();
        assert!(ring.try_links().unwrap().is_empty());

        // 3. Revoking a user key releases payload bytes back to quota.
        let uid = 0x7002_0001;
        let charge = "secret".len() + 1 + 100;
        super::super::key_user_charge(uid, charge).unwrap();
        let sk = Arc::new(Key::new(
            105,
            u_ty,
            String::from("secret"),
            uid,
            0,
            KEY_POS_ALL,
        ));
        sk.set_quota(uid, charge);
        sk.instantiate(vec![0xaa; 100]).unwrap();
        sk.revoke();
        let used_after_revoke = super::super::KEY_USERS
            .read()
            .get(&uid)
            .map(|u| (u.nkeys, u.nbytes))
            .unwrap();
        assert_eq!(used_after_revoke, (1, "secret".len() + 1));
        drop(sk);
        assert_eq!(
            super::super::KEY_USERS
                .read()
                .get(&uid)
                .map(|u| (u.nkeys, u.nbytes))
                .unwrap(),
            (0, 0)
        );

        // 4. Diamond keyring DAG (6 layers x 4 nodes) completes immediately via DagMemo.
        let mut layers: Vec<Vec<Arc<Key>>> = Vec::new();
        let mut next_s = 200;
        for l in 0..6 {
            let mut layer = Vec::new();
            for j in 0..4 {
                layer.push(mk_kr(next_s, &alloc::format!("d_{l}_{j}")));
                next_s += 1;
            }
            layers.push(layer);
        }
        for l in 0..5 {
            for parent in &layers[l] {
                for child in &layers[l + 1] {
                    parent.keyring_add(child).unwrap();
                }
            }
        }
        let mut memo = DagMemo::new();
        assert!(
            !layers[0][0]
                .reaches(999_999, KEYRING_SEARCH_MAX_DEPTH, true, &mut memo)
                .unwrap()
        );
        assert!(memo.steps < 200);
    }
}
