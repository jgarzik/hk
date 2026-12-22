//! Safe dynamic TTY and console wrappers for `.ko` modules (e.g. `ftdi_sio.ko`).

use crate::dev::DeviceRef;
use crate::drv_abi::{
    HkConsoleHandle, HkTtyHandle, HkTtyOps, hk_console_defer_kick, hk_console_register_tty,
    hk_console_unregister, hk_tty_create, hk_tty_destroy, hk_tty_flush_flip, hk_tty_hangup,
    hk_tty_write_wakeup,
};
use crate::err::{ENOMEM, ModResult};
use crate::sync::ModuleOwner;

pub use crate::drv_abi::{
    HK_CON_BOOT, HK_CON_CONSDEV, HK_CON_ENABLED, HK_CON_PRINTBUFFER, HkTtyTermios,
};

/// Standard wakeup threshold for TTY write buffers (Linux `WAKEUP_CHARS`).
pub const WAKEUP_CHARS: usize = 256;

/// Dynamic TTY handle (`Arc<Tty>` + chardev + `/sys/class/tty/<name>`).
pub struct TtyHandle {
    raw: *mut HkTtyHandle,
}

// SAFETY: `Tty` is internally synchronized in the kernel.
unsafe impl Send for TtyHandle {}
// SAFETY: same as Send.
unsafe impl Sync for TtyHandle {}

impl TtyHandle {
    /// Allocate and register a dynamic TTY.
    ///
    /// # Safety
    /// All callbacks in `ops` must be sound for the TTY's lifetime.
    pub unsafe fn create_raw(
        name: &str,
        major: u16,
        minor: u16,
        parent: Option<&DeviceRef>,
        owner: Option<&ModuleOwner>,
        serial_termios: bool,
        ops: HkTtyOps,
    ) -> ModResult<Self> {
        let parent_ptr = parent.map_or(core::ptr::null(), DeviceRef::as_ptr);
        let owner_ptr = owner.map_or(core::ptr::null(), ModuleOwner::as_ptr);
        let mut err = ENOMEM;
        // SAFETY: caller contract.
        let raw = unsafe {
            hk_tty_create(
                name.as_ptr(),
                name.len(),
                major,
                minor,
                parent_ptr,
                owner_ptr,
                serial_termios,
                &raw const ops,
                &raw mut err,
            )
        };
        if raw.is_null() {
            return Err(err);
        }
        Ok(Self { raw })
    }

    pub fn hangup(&self) {
        // SAFETY: `self.raw` is live.
        unsafe { hk_tty_hangup(self.raw) };
    }

    pub fn write_wakeup(&self) {
        // SAFETY: `self.raw` is live.
        unsafe { hk_tty_write_wakeup(self.raw) };
    }

    pub fn flush_flip(&self) {
        // SAFETY: `self.raw` is live.
        unsafe { hk_tty_flush_flip(self.raw) };
    }

    /// Register this TTY as a kernel console (`register_console`).
    pub fn register_console(&self, flags: u16) -> ModResult<ConsoleHandle> {
        // SAFETY: `self.raw` is live.
        let raw = unsafe { hk_console_register_tty(self.raw, flags) };
        if raw.is_null() {
            return Err(ENOMEM);
        }
        Ok(ConsoleHandle { raw })
    }
}

impl Drop for TtyHandle {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            // SAFETY: `self.raw` came from `hk_tty_create`.
            unsafe { hk_tty_destroy(self.raw) };
        }
    }
}

/// Registered dynamic console handle; unregisters synchronously on `Drop`.
pub struct ConsoleHandle {
    raw: *mut HkConsoleHandle,
}

// SAFETY: console registration/unregistration is synchronized in the kernel.
unsafe impl Send for ConsoleHandle {}
// SAFETY: same as Send.
unsafe impl Sync for ConsoleHandle {}

impl Drop for ConsoleHandle {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            // SAFETY: `self.raw` came from `hk_console_register_tty`.
            unsafe { hk_console_unregister(self.raw) };
        }
    }
}

/// Request a deferred `console_kick()` on the next scheduler tick (IRQ/atomic-safe).
#[inline]
pub fn console_defer_kick() {
    // SAFETY: kernel export with no preconditions.
    unsafe { hk_console_defer_kick() };
}
