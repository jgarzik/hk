//! Safe dynamic TTY and console wrappers for `.ko` modules (e.g. `ftdi_sio.ko`).

use alloc::boxed::Box;
use core::ffi::c_void;

use crate::dev::DeviceRef;
use crate::drv_abi::{
    HkConsoleHandle, HkTtyHandle, HkTtyOps, hk_console_defer_kick, hk_console_register_tty,
    hk_console_unregister, hk_tty_create, hk_tty_destroy, hk_tty_flush_flip, hk_tty_hangup,
    hk_tty_write_wakeup,
};
use crate::err::{ENOMEM, ModResult};
use crate::sync::ModuleOwner;
use crate::try_box;

pub use crate::drv_abi::{
    HK_CON_BOOT, HK_CON_CONSDEV, HK_CON_ENABLED, HK_CON_PRINTBUFFER, HkTtyTermios,
};

/// Standard wakeup threshold for TTY write buffers (Linux `WAKEUP_CHARS`).
pub use crate::drv_abi::HK_TTY_WAKEUP_CHARS as WAKEUP_CHARS;

/// Safe dynamic TTY and console callbacks implemented by `.ko` TTY drivers.
pub trait TtyOps: Send + Sync + 'static {
    /// Set to `true` when implementing [`set_termios`](Self::set_termios) so the
    /// kernel invokes it instead of preserving the old hardware line settings.
    const HAS_SET_TERMIOS: bool = false;

    /// Queue up to `data.len()` bytes for transmission, returning bytes accepted.
    fn write(&self, data: &[u8]) -> ModResult<usize>;

    fn stop(&self) {}
    fn start(&self) {}
    fn send_xchar(&self, _ch: u8) {}

    fn write_room(&self) -> usize {
        usize::MAX
    }

    fn chars_in_buffer(&self) -> usize {
        0
    }

    fn flush_buffer(&self) {}
    fn shutdown(&self, _down: bool, _drop_dtr: bool) {}

    fn activate(&self, _admin: bool) -> ModResult<bool> {
        Ok(true)
    }

    /// Apply hardware line settings (thread context under `Tty.ldata`).
    fn set_termios(&self, _new: &mut HkTtyTermios, _old: &HkTtyTermios) {}

    /// Write console output (any context, under console `OUTPUT_LOCK`).
    fn console_write(&self, _data: &[u8]) {}

    /// Drain queued console output from timer tick.
    fn console_kick(&self) {}
}

/// Dynamic TTY handle (`Arc<Tty>` + chardev + `/sys/class/tty/<name>`).
pub struct TtyHandle {
    raw: *mut HkTtyHandle,
}

// SAFETY: `Tty` is internally synchronized in the kernel.
unsafe impl Send for TtyHandle {}
// SAFETY: same as Send.
unsafe impl Sync for TtyHandle {}

impl TtyHandle {
    /// Allocate and register a dynamic TTY backed by safe [`TtyOps`].
    pub fn register<T: TtyOps>(
        name: &str,
        major: u16,
        minor: u16,
        parent: Option<&DeviceRef>,
        owner: Option<&ModuleOwner>,
        serial_termios: bool,
        ops: T,
    ) -> ModResult<Self> {
        /// # Safety
        /// Invoked by kernel TTY core with `ctx` = `Box<T>`, readable `data[..len]`,
        /// and writable `written_out`.
        unsafe extern "C" fn tramp_write<T: TtyOps>(
            ctx: *mut c_void,
            data: *const u8,
            len: usize,
            written_out: *mut usize,
        ) -> i32 {
            // SAFETY: `ctx` points to live `T` owned by `ModTtyDriver`.
            let ops = unsafe { &*ctx.cast::<T>() };
            let slice = if len == 0 || data.is_null() {
                &[][..]
            } else {
                // SAFETY: kernel provides readable `data[..len]`.
                unsafe { core::slice::from_raw_parts(data, len) }
            };
            match ops.write(slice) {
                Ok(n) => {
                    if !written_out.is_null() {
                        // SAFETY: `written_out` is writable per caller contract.
                        unsafe { *written_out = n };
                    }
                    0
                }
                Err(e) => e,
            }
        }

        /// # Safety
        /// Invoked by kernel TTY core with live `ctx` = `Box<T>`.
        unsafe extern "C" fn tramp_stop<T: TtyOps>(ctx: *mut c_void) {
            // SAFETY: `ctx` points to live `T`.
            unsafe { &*ctx.cast::<T>() }.stop();
        }

        /// # Safety
        /// Invoked by kernel TTY core with live `ctx` = `Box<T>`.
        unsafe extern "C" fn tramp_start<T: TtyOps>(ctx: *mut c_void) {
            // SAFETY: `ctx` points to live `T`.
            unsafe { &*ctx.cast::<T>() }.start();
        }

        /// # Safety
        /// Invoked by kernel TTY core with live `ctx` = `Box<T>`.
        unsafe extern "C" fn tramp_send_xchar<T: TtyOps>(ctx: *mut c_void, ch: u8) {
            // SAFETY: `ctx` points to live `T`.
            unsafe { &*ctx.cast::<T>() }.send_xchar(ch);
        }

        /// # Safety
        /// Invoked by kernel TTY core with live `ctx` = `Box<T>`.
        unsafe extern "C" fn tramp_write_room<T: TtyOps>(ctx: *mut c_void) -> usize {
            // SAFETY: `ctx` points to live `T`.
            unsafe { &*ctx.cast::<T>() }.write_room()
        }

        /// # Safety
        /// Invoked by kernel TTY core with live `ctx` = `Box<T>`.
        unsafe extern "C" fn tramp_chars_in_buffer<T: TtyOps>(ctx: *mut c_void) -> usize {
            // SAFETY: `ctx` points to live `T`.
            unsafe { &*ctx.cast::<T>() }.chars_in_buffer()
        }

        /// # Safety
        /// Invoked by kernel TTY core with live `ctx` = `Box<T>`.
        unsafe extern "C" fn tramp_flush_buffer<T: TtyOps>(ctx: *mut c_void) {
            // SAFETY: `ctx` points to live `T`.
            unsafe { &*ctx.cast::<T>() }.flush_buffer();
        }

        /// # Safety
        /// Invoked by kernel TTY core with live `ctx` = `Box<T>`.
        unsafe extern "C" fn tramp_shutdown<T: TtyOps>(
            ctx: *mut c_void,
            down: bool,
            drop_dtr: bool,
        ) {
            // SAFETY: `ctx` points to live `T`.
            unsafe { &*ctx.cast::<T>() }.shutdown(down, drop_dtr);
        }

        /// # Safety
        /// Invoked by kernel TTY core with live `ctx` = `Box<T>` and writable `up_out`.
        unsafe extern "C" fn tramp_activate<T: TtyOps>(
            ctx: *mut c_void,
            admin: bool,
            up_out: *mut bool,
        ) -> i32 {
            // SAFETY: `ctx` points to live `T`.
            match unsafe { &*ctx.cast::<T>() }.activate(admin) {
                Ok(up) => {
                    if !up_out.is_null() {
                        // SAFETY: `up_out` is writable per caller contract.
                        unsafe { *up_out = up };
                    }
                    0
                }
                Err(e) => e,
            }
        }

        /// # Safety
        /// Invoked by kernel TTY core with live `ctx` = `Box<T>`, writable `new`, readable `old`.
        unsafe extern "C" fn tramp_set_termios<T: TtyOps>(
            ctx: *mut c_void,
            new: *mut HkTtyTermios,
            old: *const HkTtyTermios,
        ) {
            if new.is_null() || old.is_null() {
                return;
            }
            // SAFETY: `ctx`, `new`, and `old` are valid per caller contract.
            let ops = unsafe { &*ctx.cast::<T>() };
            // SAFETY: `new` is writable.
            let new_ref = unsafe { &mut *new };
            // SAFETY: `old` is readable.
            let old_ref = unsafe { &*old };
            ops.set_termios(new_ref, old_ref);
        }

        /// # Safety
        /// Invoked by kernel console core with live `ctx` = `Box<T>` and readable `data[..len]`.
        unsafe extern "C" fn tramp_console_write<T: TtyOps>(
            ctx: *mut c_void,
            data: *const u8,
            len: usize,
        ) {
            // SAFETY: `ctx` points to live `T`.
            let ops = unsafe { &*ctx.cast::<T>() };
            let slice = if len == 0 || data.is_null() {
                &[][..]
            } else {
                // SAFETY: kernel provides readable `data[..len]`.
                unsafe { core::slice::from_raw_parts(data, len) }
            };
            ops.console_write(slice);
        }

        /// # Safety
        /// Invoked by kernel timer tick with live `ctx` = `Box<T>`.
        unsafe extern "C" fn tramp_console_kick<T: TtyOps>(ctx: *mut c_void) {
            // SAFETY: `ctx` points to live `T`.
            unsafe { &*ctx.cast::<T>() }.console_kick();
        }

        /// # Safety
        /// Invoked once on teardown with `ctx` from `Box::into_raw(T)`.
        unsafe extern "C" fn tramp_drop_ctx<T: TtyOps>(ctx: *mut c_void) {
            if !ctx.is_null() {
                // SAFETY: matches `Box::into_raw` below.
                unsafe { drop(Box::from_raw(ctx.cast::<T>())) };
            }
        }

        let boxed = try_box(ops)?;
        let raw_ops = HkTtyOps {
            ctx: Box::into_raw(boxed).cast::<c_void>(),
            write: tramp_write::<T>,
            stop: Some(tramp_stop::<T>),
            start: Some(tramp_start::<T>),
            send_xchar: Some(tramp_send_xchar::<T>),
            write_room: Some(tramp_write_room::<T>),
            chars_in_buffer: Some(tramp_chars_in_buffer::<T>),
            flush_buffer: Some(tramp_flush_buffer::<T>),
            shutdown: Some(tramp_shutdown::<T>),
            activate: Some(tramp_activate::<T>),
            set_termios: T::HAS_SET_TERMIOS.then_some(
                tramp_set_termios::<T>
                    as unsafe extern "C" fn(*mut c_void, *mut HkTtyTermios, *const HkTtyTermios),
            ),
            console_write: Some(tramp_console_write::<T>),
            console_kick: Some(tramp_console_kick::<T>),
            drop_ctx: Some(tramp_drop_ctx::<T>),
        };
        let parent_ptr = parent.map_or(core::ptr::null(), DeviceRef::as_ptr);
        let owner_ptr = owner.map_or(core::ptr::null(), ModuleOwner::as_ptr);
        let mut err = ENOMEM;
        // SAFETY: `raw_ops` callbacks match `T`; `hk_tty_create` invokes `drop_ctx` on error.
        let raw = unsafe {
            hk_tty_create(
                name.as_ptr(),
                name.len(),
                major,
                minor,
                parent_ptr,
                owner_ptr,
                serial_termios,
                &raw const raw_ops,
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
