//! Safe firmware loading wrappers (`request_firmware`, `release_firmware`)
//! for loadable `.ko` driver modules.

use core::ops::Deref;

use crate::drv_abi::{
    HkFirmware, hk_firmware_data, hk_firmware_request_nowarn, hk_firmware_size,
    hk_release_firmware, hk_request_firmware,
};
use crate::err::{ENOENT, ModResult};

/// Owned firmware image loaded from `/lib/firmware`; released on `Drop`.
pub struct Firmware {
    raw: *mut HkFirmware,
}

// SAFETY: `HkFirmware` holds an immutable refcounted kernel `Firmware` buffer.
unsafe impl Send for Firmware {}
// SAFETY: immutable bytes; shared reads across threads are sound.
unsafe impl Sync for Firmware {}

impl Firmware {
    /// Load firmware `name` from `/lib/firmware` (logs a message on `-ENOENT`).
    pub fn request(name: &str) -> ModResult<Self> {
        let mut err = ENOENT;
        // SAFETY: `name` is valid UTF-8 for `name.len()` bytes; `err` is writable.
        let raw = unsafe { hk_request_firmware(name.as_ptr(), name.len(), &raw mut err) };
        if raw.is_null() {
            return Err(err);
        }
        Ok(Self { raw })
    }

    /// Load optional firmware `name` without logging when absent.
    pub fn request_nowarn(name: &str) -> ModResult<Self> {
        let mut err = ENOENT;
        // SAFETY: `name` is valid UTF-8 for `name.len()` bytes; `err` is writable.
        let raw = unsafe { hk_firmware_request_nowarn(name.as_ptr(), name.len(), &raw mut err) };
        if raw.is_null() {
            return Err(err);
        }
        Ok(Self { raw })
    }

    /// Immutable firmware payload bytes.
    pub fn data(&self) -> &[u8] {
        // SAFETY: `self.raw` is a live `HkFirmware` handle.
        let len = unsafe { hk_firmware_size(self.raw) };
        if len == 0 {
            return &[];
        }
        // SAFETY: `self.raw` is live and `len > 0`; pointer stays valid until `Drop`.
        let ptr = unsafe { hk_firmware_data(self.raw) };
        if ptr.is_null() {
            return &[];
        }
        // SAFETY: `hk_firmware_data` returns a slice of `len` readable bytes owned by `self`.
        unsafe { core::slice::from_raw_parts(ptr, len) }
    }

    /// Byte length of the firmware payload.
    pub fn len(&self) -> usize {
        // SAFETY: `self.raw` is a live `HkFirmware` handle.
        unsafe { hk_firmware_size(self.raw) }
    }

    /// True if the firmware image is empty.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl Deref for Firmware {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        self.data()
    }
}

impl AsRef<[u8]> for Firmware {
    fn as_ref(&self) -> &[u8] {
        self.data()
    }
}

impl Drop for Firmware {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            // SAFETY: `self.raw` came from `hk_request_firmware` / `hk_firmware_request_nowarn`.
            unsafe { hk_release_firmware(self.raw) };
        }
    }
}

/// Request firmware `name` from `/lib/firmware` (Linux `request_firmware`).
pub fn request_firmware(name: &str) -> ModResult<Firmware> {
    Firmware::request(name)
}

/// Request optional firmware `name` without warning on `-ENOENT`
/// (Linux `firmware_request_nowarn`).
pub fn firmware_request_nowarn(name: &str) -> ModResult<Firmware> {
    Firmware::request_nowarn(name)
}

/// Release a loaded firmware image (Linux `release_firmware`).
pub fn release_firmware(fw: Firmware) {
    drop(fw);
}
