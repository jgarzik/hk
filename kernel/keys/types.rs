//! Key type trait and built-in key types
//!
//! This module defines the KeyType trait for pluggable key types and provides
//! implementations for the built-in "user" and "keyring" key types.

use alloc::string::String;
use core::fmt::Write as _;

use crate::util::error::KernelError;
use crate::util::kmem::KVec;

use super::key::Key;

/// Maximum payload length for `"user"` keys (Linux `user_preparse`: 32767 bytes).
pub const USER_MAX_PAYLOAD: usize = 32767;

/// Format `"type;uid;gid;perm;description"` fallibly, translating UID/GID
/// through the caller's user namespace and rendering `u32::MAX` (`INVALID_GID`
/// / `INVALID_UID`) as `-1` to match Linux `user_describe` / `keyring_describe`.
fn format_describe(type_name: &str, key: &Key) -> Result<String, KernelError> {
    let ns = crate::ns::current_user_ns();
    let raw_uid = key.uid();
    let raw_gid = key.gid();
    let uid: i64 = if raw_uid == u32::MAX {
        -1
    } else {
        i64::from(ns.from_kuid_munged(raw_uid))
    };
    let gid: i64 = if raw_gid == u32::MAX {
        -1
    } else {
        i64::from(ns.from_kgid_munged(raw_gid))
    };
    let perm = key.perm();
    let cap = type_name
        .len()
        .saturating_add(key.description.len())
        .saturating_add(48);
    let mut buf = KVec::try_with_capacity(cap)?;
    struct KVecWriter<'a>(&'a mut KVec<u8>, bool);
    impl core::fmt::Write for KVecWriter<'_> {
        fn write_str(&mut self, s: &str) -> core::fmt::Result {
            if self.0.try_extend_from_slice(s.as_bytes()).is_err() {
                self.1 = true;
                return Err(core::fmt::Error);
            }
            Ok(())
        }
    }
    let mut w = KVecWriter(&mut buf, false);
    if write!(w, "{type_name};{uid};{gid};{perm:08x};{}", key.description).is_err() {
        return Err(KernelError::OutOfMemory);
    }
    String::from_utf8(buf.into_vec()).map_err(|_| KernelError::InvalidArgument)
}

/// Trait for pluggable key types
///
/// Each key type defines how payloads are stored, read, and updated.
pub trait KeyType: Send + Sync {
    /// Get the type name (e.g., "user", "keyring")
    fn name(&self) -> &'static str;

    /// Validate payload dimensions before charging quota or allocating a key
    /// (Linux `key_type.preparse`).
    fn preparse(&self, data: &[u8]) -> Result<(), KernelError>;

    /// Instantiate a key with the given payload
    fn instantiate(&self, key: &Key, data: &[u8]) -> Result<(), KernelError>;

    /// Read the key's payload into `buffer`, returning `(total_len, written)`.
    fn read(&self, key: &Key, buffer: &mut [u8]) -> Result<(usize, usize), KernelError>;

    /// Update the key's payload
    fn update(&self, key: &Key, data: &[u8]) -> Result<(), KernelError>;

    /// Whether the type has an update operation (Linux `key_type.update`
    /// set): add_key then updates a key already in the keyring instead
    /// of making another
    fn can_update(&self) -> bool;

    /// Get the key's description string for KEYCTL_DESCRIBE
    ///
    /// Format: "type;uid;gid;perm;description"
    fn describe(&self, key: &Key) -> Result<String, KernelError>;
}

// Built-in "user" key type

/// The "user" key type stores arbitrary binary data
///
/// This is the most common key type, used for storing passwords, tokens,
/// encryption keys, and other security-related data.
struct UserKeyType;

impl KeyType for UserKeyType {
    fn name(&self) -> &'static str {
        "user"
    }

    fn preparse(&self, data: &[u8]) -> Result<(), KernelError> {
        if data.is_empty() || data.len() > USER_MAX_PAYLOAD {
            return Err(KernelError::InvalidArgument);
        }
        Ok(())
    }

    fn instantiate(&self, key: &Key, data: &[u8]) -> Result<(), KernelError> {
        self.preparse(data)?;
        key.instantiate(crate::util::kmem::try_to_vec(data)?)
    }

    fn read(&self, key: &Key, buffer: &mut [u8]) -> Result<(usize, usize), KernelError> {
        key.read_payload_into(buffer)
    }

    fn update(&self, key: &Key, data: &[u8]) -> Result<(), KernelError> {
        self.preparse(data)?;
        key.update(crate::util::kmem::try_to_vec(data)?)
    }

    fn can_update(&self) -> bool {
        true
    }

    fn describe(&self, key: &Key) -> Result<String, KernelError> {
        format_describe("user", key)
    }
}

static USER_KEY_TYPE: UserKeyType = UserKeyType;

/// Get a reference to the "user" key type
pub fn user_key_type() -> &'static dyn KeyType {
    &USER_KEY_TYPE
}

// Built-in "keyring" key type

/// The "keyring" key type is a container for other keys
///
/// Keyrings can contain links to other keys (including other keyrings),
/// allowing hierarchical organization of keys.
struct KeyringKeyType;

impl KeyType for KeyringKeyType {
    fn name(&self) -> &'static str {
        "keyring"
    }

    fn preparse(&self, data: &[u8]) -> Result<(), KernelError> {
        if !data.is_empty() {
            return Err(KernelError::InvalidArgument);
        }
        Ok(())
    }

    fn instantiate(&self, key: &Key, data: &[u8]) -> Result<(), KernelError> {
        self.preparse(data)?;
        key.instantiate(alloc::vec::Vec::new())
    }

    fn read(&self, key: &Key, buffer: &mut [u8]) -> Result<(usize, usize), KernelError> {
        key.read_keyring_serials(buffer)
    }

    fn update(&self, _key: &Key, _data: &[u8]) -> Result<(), KernelError> {
        // Keyrings cannot be updated via KEYCTL_UPDATE
        Err(KernelError::OperationNotSupported)
    }

    fn can_update(&self) -> bool {
        false
    }

    fn describe(&self, key: &Key) -> Result<String, KernelError> {
        format_describe("keyring", key)
    }
}

static KEYRING_KEY_TYPE: KeyringKeyType = KeyringKeyType;

/// Get a reference to the "keyring" key type
pub fn keyring_key_type() -> &'static dyn KeyType {
    &KEYRING_KEY_TYPE
}

// Key type registry

/// Look up a key type by name
pub fn get_key_type(name: &str) -> Option<&'static dyn KeyType> {
    match name {
        "user" => Some(user_key_type()),
        "keyring" => Some(keyring_key_type()),
        _ => None,
    }
}
