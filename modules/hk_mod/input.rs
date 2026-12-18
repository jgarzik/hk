//! Safe input device builder and handle wrappers backed by `hk_input_*`.

use alloc::boxed::Box;
use core::ffi::c_void;

use crate::drv_abi::{
    HK_INPUT_BIT_ABS, HK_INPUT_BIT_EV, HK_INPUT_BIT_KEY, HK_INPUT_BIT_LED, HK_INPUT_BIT_MSC,
    HK_INPUT_BIT_PROP, HK_INPUT_BIT_REL, HK_INPUT_BIT_SND, HK_INPUT_BIT_SW, HkInputAbsInfo,
    HkInputBuilder, HkInputDev, HkInputDevOps, HkInputId, hk_input_builder_free,
    hk_input_builder_new, hk_input_builder_set_abs, hk_input_builder_set_bit,
    hk_input_builder_set_keymap, hk_input_builder_set_ops, hk_input_event, hk_input_lookup_keycode,
    hk_input_put, hk_input_register, hk_input_sync, hk_input_unregister,
};
use crate::err::{ENOMEM, ModResult};
use crate::try_box;

/// Linux input event codes shared by loadable input `.ko` drivers.
pub mod codes {
    pub const EV_SYN: u16 = 0x00;
    pub const EV_KEY: u16 = 0x01;
    pub const EV_REL: u16 = 0x02;
    pub const EV_ABS: u16 = 0x03;
    pub const EV_MSC: u16 = 0x04;
    pub const EV_SW: u16 = 0x05;
    pub const EV_LED: u16 = 0x11;
    pub const EV_SND: u16 = 0x12;
    pub const EV_REP: u16 = 0x14;
    pub const EV_FF: u16 = 0x15;
    pub const EV_PWR: u16 = 0x16;
    pub const EV_FF_STATUS: u16 = 0x17;

    pub const SYN_REPORT: u16 = 0;

    pub const MSC_RAW: u16 = 0x03;
    pub const MSC_SCAN: u16 = 0x04;

    pub const LED_NUML: u16 = 0x00;
    pub const LED_CAPSL: u16 = 0x01;
    pub const LED_SCROLLL: u16 = 0x02;
    pub const LED_COMPOSE: u16 = 0x03;
    pub const LED_KANA: u16 = 0x04;

    pub const SND_CLICK: u16 = 0x00;
    pub const SND_BELL: u16 = 0x01;
    pub const SND_TONE: u16 = 0x02;

    pub const BUS_PCI: u16 = 0x01;
    pub const BUS_USB: u16 = 0x03;
    pub const BUS_VIRTUAL: u16 = 0x06;
    pub const BUS_ISA: u16 = 0x10;
    pub const BUS_I8042: u16 = 0x11;
}

/// Optional callbacks implemented by a loadable input driver.
pub trait InputDevOps: Send + Sync + 'static {
    /// Device-directed event (`EV_LED`, `EV_SND`, `EV_REP`).
    /// Runs under `InputDev.event_lock` (`IrqSpinlock`) — MUST NOT sleep or allocate.
    fn event(&self, _type_: u16, _code: u16, _value: i32) -> i32 {
        0
    }

    /// First consumer opened the device (called under `InputDev.mutex`).
    fn open(&self) -> i32 {
        0
    }

    /// Last consumer closed the device (called under `InputDev.mutex`).
    fn close(&self) {}
}

/// Builder for a loadable input device before registration.
pub struct InputDevBuilder {
    raw: *mut HkInputBuilder,
}

// SAFETY: builder owns its kernel-side `ModInputBuilder` exclusively.
unsafe impl Send for InputDevBuilder {}

impl InputDevBuilder {
    /// Allocate a new input device builder with metadata and bus/vendor/product IDs.
    pub fn try_new(name: &str, phys: &str, uniq: &str, id: HkInputId) -> ModResult<Self> {
        let mut err = ENOMEM;
        // SAFETY: string slices and `id` are valid for the duration of the call.
        let raw = unsafe {
            hk_input_builder_new(
                name.as_ptr(),
                name.len(),
                phys.as_ptr(),
                phys.len(),
                uniq.as_ptr(),
                uniq.len(),
                &raw const id,
                &raw mut err,
            )
        };
        if raw.is_null() {
            Err(err)
        } else {
            Ok(Self { raw })
        }
    }

    pub fn set_evbit(&mut self, bit: u16) {
        // SAFETY: `self.raw` is exclusively owned.
        unsafe { hk_input_builder_set_bit(self.raw, HK_INPUT_BIT_EV, bit) };
    }

    pub fn set_keybit(&mut self, bit: u16) {
        // SAFETY: `self.raw` is exclusively owned.
        unsafe { hk_input_builder_set_bit(self.raw, HK_INPUT_BIT_KEY, bit) };
    }

    pub fn set_relbit(&mut self, bit: u16) {
        // SAFETY: `self.raw` is exclusively owned.
        unsafe { hk_input_builder_set_bit(self.raw, HK_INPUT_BIT_REL, bit) };
    }

    pub fn set_absbit(&mut self, bit: u16) {
        // SAFETY: `self.raw` is exclusively owned.
        unsafe { hk_input_builder_set_bit(self.raw, HK_INPUT_BIT_ABS, bit) };
    }

    pub fn set_mscbit(&mut self, bit: u16) {
        // SAFETY: `self.raw` is exclusively owned.
        unsafe { hk_input_builder_set_bit(self.raw, HK_INPUT_BIT_MSC, bit) };
    }

    pub fn set_ledbit(&mut self, bit: u16) {
        // SAFETY: `self.raw` is exclusively owned.
        unsafe { hk_input_builder_set_bit(self.raw, HK_INPUT_BIT_LED, bit) };
    }

    pub fn set_sndbit(&mut self, bit: u16) {
        // SAFETY: `self.raw` is exclusively owned.
        unsafe { hk_input_builder_set_bit(self.raw, HK_INPUT_BIT_SND, bit) };
    }

    pub fn set_swbit(&mut self, bit: u16) {
        // SAFETY: `self.raw` is exclusively owned.
        unsafe { hk_input_builder_set_bit(self.raw, HK_INPUT_BIT_SW, bit) };
    }

    pub fn set_propbit(&mut self, bit: u16) {
        // SAFETY: `self.raw` is exclusively owned.
        unsafe { hk_input_builder_set_bit(self.raw, HK_INPUT_BIT_PROP, bit) };
    }

    pub fn set_abs(&mut self, axis: u16, info: HkInputAbsInfo) {
        // SAFETY: `self.raw` is exclusively owned and `info` is valid.
        unsafe { hk_input_builder_set_abs(self.raw, axis, &raw const info) };
    }

    pub fn set_keymap(&mut self, map: &[u16]) -> ModResult<()> {
        // SAFETY: `self.raw` is exclusively owned and `map` is readable.
        let rc = unsafe { hk_input_builder_set_keymap(self.raw, map.as_ptr(), map.len()) };
        if rc == 0 { Ok(()) } else { Err(rc) }
    }

    pub fn set_ops<T: InputDevOps>(&mut self, ops: T) -> ModResult<()> {
        /// # Safety
        /// Invoked by kernel `ModInputDevOps::event` with a valid `Box<T>` pointer.
        unsafe extern "C" fn ev_tramp<T: InputDevOps>(
            ctx: *mut c_void,
            type_: u16,
            code: u16,
            value: i32,
        ) -> i32 {
            // SAFETY: `ctx` is a live `Box<T>` owned by `ModInputDevOps`.
            unsafe { &*ctx.cast::<T>() }.event(type_, code, value)
        }
        /// # Safety
        /// Invoked by kernel `ModInputDevOps::open` with a valid `Box<T>` pointer.
        unsafe extern "C" fn open_tramp<T: InputDevOps>(ctx: *mut c_void) -> i32 {
            // SAFETY: `ctx` is a live `Box<T>` owned by `ModInputDevOps`.
            unsafe { &*ctx.cast::<T>() }.open()
        }
        /// # Safety
        /// Invoked by kernel `ModInputDevOps::close` with a valid `Box<T>` pointer.
        unsafe extern "C" fn close_tramp<T: InputDevOps>(ctx: *mut c_void) {
            // SAFETY: `ctx` is a live `Box<T>` owned by `ModInputDevOps`.
            unsafe { &*ctx.cast::<T>() }.close();
        }
        /// # Safety
        /// Invoked once by kernel `ModInputDevOps` teardown with the `Box<T>` pointer.
        unsafe extern "C" fn drop_tramp<T: InputDevOps>(ctx: *mut c_void) {
            if !ctx.is_null() {
                // SAFETY: `ctx` came from `Box::into_raw`.
                drop(unsafe { Box::from_raw(ctx.cast::<T>()) });
            }
        }
        let boxed = try_box(ops)?;
        let raw_ops = HkInputDevOps {
            ctx: Box::into_raw(boxed).cast::<c_void>(),
            event: Some(ev_tramp::<T>),
            open: Some(open_tramp::<T>),
            close: Some(close_tramp::<T>),
            drop_ctx: Some(drop_tramp::<T>),
        };
        // SAFETY: `hk_input_builder_set_ops` unconditionally takes ownership of `raw_ops.ctx`.
        let rc = unsafe { hk_input_builder_set_ops(self.raw, &raw const raw_ops) };
        if rc == 0 { Ok(()) } else { Err(rc) }
    }

    /// Consume the builder and register the input device with the kernel input core.
    pub fn register(mut self) -> ModResult<InputDev> {
        let raw = core::mem::replace(&mut self.raw, core::ptr::null_mut());
        let mut err = ENOMEM;
        // SAFETY: `hk_input_register` unconditionally consumes `raw`.
        let dev = unsafe { hk_input_register(raw, &raw mut err) };
        if dev.is_null() {
            Err(err)
        } else {
            Ok(InputDev { raw: dev })
        }
    }
}

impl Drop for InputDevBuilder {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            // SAFETY: `self.raw` was not consumed by `register()`.
            unsafe { hk_input_builder_free(self.raw) };
        }
    }
}

/// Owned handle to a registered kernel `InputDev`.
///
/// Dropping unregisters the device (if not already unregistered) and detaches
/// driver callbacks synchronously before releasing the handle.
pub struct InputDev {
    raw: *mut HkInputDev,
}

// SAFETY: kernel-side `ModInputHandle` is thread-safe and IRQ-safe for event reporting.
unsafe impl Send for InputDev {}
// SAFETY: same as Send.
unsafe impl Sync for InputDev {}

impl InputDev {
    /// Report an input event (IRQ-safe).
    #[inline]
    pub fn event(&self, type_: u16, code: u16, value: i32) {
        // SAFETY: `self.raw` is valid for the lifetime of `&self`.
        unsafe { hk_input_event(self.raw, type_, code, value) };
    }

    /// Emit `EV_SYN / SYN_REPORT` (IRQ-safe).
    #[inline]
    pub fn sync(&self) {
        // SAFETY: `self.raw` is valid for the lifetime of `&self`.
        unsafe { hk_input_sync(self.raw) };
    }

    /// Look up the live keycode at scancode `index` (IRQ-safe).
    #[inline]
    pub fn lookup_keycode(&self, index: usize) -> u16 {
        // SAFETY: `self.raw` is valid for the lifetime of `&self`.
        unsafe { hk_input_lookup_keycode(self.raw, index) }
    }

    /// Explicitly unregister and detach callbacks before dropping (idempotent).
    pub fn unregister(&self) {
        // SAFETY: `self.raw` is valid for the lifetime of `&self`.
        unsafe { hk_input_unregister(self.raw) };
    }
}

impl Drop for InputDev {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            // SAFETY: `self.raw` is an owned pointer from `hk_input_register`.
            unsafe { hk_input_put(self.raw) };
        }
    }
}
