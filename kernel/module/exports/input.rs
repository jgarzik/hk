//! Input device (`input/`) exports for loadable `.ko` modules.

use crate::util::kmem::TryReserveExt;
use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;

use crate::export_symbol;
use crate::input::codes::{ABS_CNT, EV_SYN, InputAbsInfo, InputId, SYN_REPORT};
use crate::input::{
    InputDev, InputDevConfig, InputDevOps, alloc_absinfo_box, input_event, input_register_device,
    input_unregister_device,
};
use crate::util::error::KernelError;
use crate::util::kalloc::{try_arc, try_box};

use super::super::drv_abi::*;
use super::{errno_to_err, set_err, str_from_raw};

// Input device C-ABI (`usbhid.ko`, `virtio_input.ko`, `atkbd.ko`, `pcspkr.ko`)

struct ModInputDevOps {
    ops: crate::sync::IrqSpinlock<Option<HkInputDevOps>>,
}

// SAFETY: module warrants input ops context is Send + Sync.
unsafe impl Send for ModInputDevOps {}
// SAFETY: same as Send.
unsafe impl Sync for ModInputDevOps {}

impl ModInputDevOps {
    fn new(ops: HkInputDevOps) -> Self {
        Self {
            ops: crate::sync::IrqSpinlock::new(Some(ops)),
        }
    }

    /// Synchronously detach module callbacks and run `drop_ctx` while the `.ko`
    /// is still live. Caller must invoke after `input_unregister_device(dev)`.
    fn detach(&self, dev: &InputDev) {
        let old = {
            let _m = dev.mutex.lock();
            let _e = dev.event_lock.lock();
            self.ops.lock().take()
        };
        if let Some(o) = old
            && let Some(f) = o.drop_ctx
        {
            // SAFETY: matches `o.ctx`; serialized past all `open`/`close`/`event` calls.
            unsafe { f(o.ctx) };
        }
    }
}

impl InputDevOps for ModInputDevOps {
    fn event(&self, _dev: &InputDev, type_: u16, code: u16, value: i32) -> Result<(), KernelError> {
        // Serialized with `detach()` via `dev.event_lock`; drop `self.ops` before
        // invoking the module callback so `ModInputDevOps.ops` stays a leaf lock.
        let cb = self.ops.lock().and_then(|o| o.event.map(|f| (o.ctx, f)));
        let Some((ctx, f)) = cb else {
            return Ok(());
        };
        // SAFETY: runs under `InputDev.event_lock`; module warrants callback is IRQ-safe.
        let rc = unsafe { f(ctx, type_, code, value) };
        if rc == 0 {
            Ok(())
        } else {
            Err(errno_to_err(rc))
        }
    }

    fn open(&self, _dev: &InputDev) -> Result<(), KernelError> {
        // Serialized with `detach()` via `dev.mutex`.
        let cb = self.ops.lock().and_then(|o| o.open.map(|f| (o.ctx, f)));
        let Some((ctx, f)) = cb else {
            return Ok(());
        };
        // SAFETY: runs under `InputDev.mutex`; module callback contract.
        let rc = unsafe { f(ctx) };
        if rc == 0 {
            Ok(())
        } else {
            Err(errno_to_err(rc))
        }
    }

    fn close(&self, _dev: &InputDev) {
        // Serialized with `detach()` via `dev.mutex`.
        let cb = self.ops.lock().and_then(|o| o.close.map(|f| (o.ctx, f)));
        if let Some((ctx, f)) = cb {
            // SAFETY: runs under `InputDev.mutex`; module callback contract.
            unsafe { f(ctx) };
        }
    }
}

impl Drop for ModInputDevOps {
    fn drop(&mut self) {
        let old = self.ops.lock().take();
        if let Some(o) = old
            && let Some(f) = o.drop_ctx
        {
            // SAFETY: only reached before `detach()` (builder error/abort path while `.ko` is live).
            unsafe { f(o.ctx) };
        }
    }
}

struct ModInputBuilder {
    cfg: InputDevConfig,
    mod_ops: Option<Arc<ModInputDevOps>>,
}

struct ModInputHandle {
    dev: Arc<InputDev>,
    mod_ops: Option<Arc<ModInputDevOps>>,
    /// Serializes unregister + `ops.detach()` so concurrent `hk_input_unregister`
    /// waits until teardown finishes instead of returning early while `drop_ctx`
    /// is still running.
    unregistered: crate::sync::Mutex<bool>,
}

/// Allocate an input device configuration builder before registration.
///
/// # Safety
/// `name[..name_len]`, `phys[..phys_len]`, and `uniq[..uniq_len]` must be valid UTF-8
/// when non-empty; `id` must be valid or null.
/// `err_out` must be null or valid for a write of an `i32`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_input_builder_new(
    name: *const u8,
    name_len: usize,
    phys: *const u8,
    phys_len: usize,
    uniq: *const u8,
    uniq_len: usize,
    id: *const HkInputId,
    err_out: *mut i32,
) -> *mut HkInputBuilder {
    // SAFETY: caller contract.
    let name_str = match unsafe { str_from_raw(name, name_len) } {
        Ok(s) => s,
        Err(e) => {
            // SAFETY: `err_out` is null or writable (the caller's contract)
            unsafe { set_err(err_out, e) };
            return core::ptr::null_mut();
        }
    };
    let phys_str = if phys_len == 0 {
        ""
    } else {
        // SAFETY: caller contract.
        match unsafe { str_from_raw(phys, phys_len) } {
            Ok(s) => s,
            Err(e) => {
                // SAFETY: `err_out` is null or writable (the caller's contract)
                unsafe { set_err(err_out, e) };
                return core::ptr::null_mut();
            }
        }
    };
    let uniq_str = if uniq_len == 0 {
        ""
    } else {
        // SAFETY: caller contract.
        match unsafe { str_from_raw(uniq, uniq_len) } {
            Ok(s) => s,
            Err(e) => {
                // SAFETY: `err_out` is null or writable (the caller's contract)
                unsafe { set_err(err_out, e) };
                return core::ptr::null_mut();
            }
        }
    };
    let mut name_owned = String::new();
    if name_owned.ktry_reserve(name_str.len()).is_err() {
        // SAFETY: `err_out` is null or writable (the caller's contract)
        unsafe { set_err(err_out, KernelError::OutOfMemory) };
        return core::ptr::null_mut();
    }
    name_owned.push_str(name_str);

    let mut phys_owned = String::new();
    if phys_owned.ktry_reserve(phys_str.len()).is_err() {
        // SAFETY: `err_out` is null or writable (the caller's contract)
        unsafe { set_err(err_out, KernelError::OutOfMemory) };
        return core::ptr::null_mut();
    }
    phys_owned.push_str(phys_str);

    let mut uniq_owned = String::new();
    if uniq_owned.ktry_reserve(uniq_str.len()).is_err() {
        // SAFETY: `err_out` is null or writable (the caller's contract)
        unsafe { set_err(err_out, KernelError::OutOfMemory) };
        return core::ptr::null_mut();
    }
    uniq_owned.push_str(uniq_str);

    let dev_id = if id.is_null() {
        InputId::default()
    } else {
        // SAFETY: caller contract.
        let i = unsafe { *id };
        InputId {
            bustype: i.bustype,
            vendor: i.vendor,
            product: i.product,
            version: i.version,
        }
    };
    let builder = ModInputBuilder {
        cfg: InputDevConfig {
            name: name_owned,
            phys: phys_owned,
            uniq: uniq_owned,
            id: dev_id,
            ..InputDevConfig::default()
        },
        mod_ops: None,
    };
    match try_box(builder) {
        Ok(b) => Box::into_raw(b).cast::<HkInputBuilder>(),
        Err(e) => {
            // SAFETY: `err_out` is null or writable (the caller's contract)
            unsafe { set_err(err_out, e) };
            core::ptr::null_mut()
        }
    }
}
export_symbol!(hk_input_builder_new);

/// Set capability bit `bit` in bitmap `kind` (`HK_INPUT_BIT_*`) on `builder`.
///
/// # Safety
/// `builder` must be an exclusively owned pointer returned by `hk_input_builder_new`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_input_builder_set_bit(
    builder: *mut HkInputBuilder,
    kind: u32,
    bit: u16,
) {
    if builder.is_null() {
        return;
    }
    // SAFETY: caller contract.
    let cfg = &mut unsafe { &mut *builder.cast::<ModInputBuilder>() }.cfg;
    let b = usize::from(bit);
    match kind {
        HK_INPUT_BIT_EV => cfg.caps.evbit.set(b),
        HK_INPUT_BIT_KEY => cfg.caps.keybit.set(b),
        HK_INPUT_BIT_REL => cfg.caps.relbit.set(b),
        HK_INPUT_BIT_ABS => cfg.caps.absbit.set(b),
        HK_INPUT_BIT_MSC => cfg.caps.mscbit.set(b),
        HK_INPUT_BIT_LED => cfg.caps.ledbit.set(b),
        HK_INPUT_BIT_SND => cfg.caps.sndbit.set(b),
        HK_INPUT_BIT_SW => cfg.caps.swbit.set(b),
        HK_INPUT_BIT_PROP => cfg.caps.propbit.set(b),
        _ => {}
    }
}
export_symbol!(hk_input_builder_set_bit);

/// Configure absolute axis `axis` parameters on `builder`.
///
/// # Safety
/// `builder` and `info` must be valid pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_input_builder_set_abs(
    builder: *mut HkInputBuilder,
    axis: u16,
    info: *const HkInputAbsInfo,
) {
    if builder.is_null() || info.is_null() || usize::from(axis) >= ABS_CNT {
        return;
    }
    // SAFETY: caller contract.
    let cfg = &mut unsafe { &mut *builder.cast::<ModInputBuilder>() }.cfg;
    // SAFETY: caller contract.
    let i = unsafe { *info };
    if cfg.absinfo.is_none() {
        let Ok(b) = alloc_absinfo_box() else {
            return;
        };
        cfg.absinfo = Some(b);
    }
    if let Some(ref mut arr) = cfg.absinfo {
        arr[usize::from(axis)] = InputAbsInfo {
            value: i.value,
            minimum: i.minimum,
            maximum: i.maximum,
            fuzz: i.fuzz,
            flat: i.flat,
            resolution: i.resolution,
        };
    }
}
export_symbol!(hk_input_builder_set_abs);

/// Copy a scancode-to-keycode lookup table (`map[..len]`) into `builder`.
///
/// # Safety
/// `builder` must be valid; `map[..len]` must be readable when `len > 0`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_input_builder_set_keymap(
    builder: *mut HkInputBuilder,
    map: *const u16,
    len: usize,
) -> i32 {
    if builder.is_null() || (len > 0 && map.is_null()) {
        return KernelError::InvalidArgument.to_errno_neg();
    }
    // SAFETY: caller contract.
    let cfg = &mut unsafe { &mut *builder.cast::<ModInputBuilder>() }.cfg;
    let mut v = alloc::vec::Vec::new();
    if v.ktry_reserve_exact(len).is_err() {
        return KernelError::OutOfMemory.to_errno_neg();
    }
    if len > 0 {
        // SAFETY: caller contract.
        v.extend_from_slice(unsafe { core::slice::from_raw_parts(map, len) });
    }
    cfg.keycode_map = v;
    0
}
export_symbol!(hk_input_builder_set_keymap);

/// Attach driver callbacks (`ops`) to `builder`.
///
/// Unconditionally takes ownership of `ops.ctx` (invoking `ops.drop_ctx` on error).
///
/// # Safety
/// `builder` and `ops` must be valid pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_input_builder_set_ops(
    builder: *mut HkInputBuilder,
    ops: *const HkInputDevOps,
) -> i32 {
    if ops.is_null() {
        return KernelError::InvalidArgument.to_errno_neg();
    }
    // SAFETY: caller contract.
    let o = unsafe { *ops };
    let wrapped = ModInputDevOps::new(o);
    if builder.is_null() {
        drop(wrapped);
        return KernelError::InvalidArgument.to_errno_neg();
    }
    let concrete = match try_arc(wrapped) {
        Ok(a) => a,
        Err(e) => return e.to_errno_neg(),
    };
    let dyn_ops: Arc<dyn InputDevOps> = Arc::clone(&concrete) as Arc<dyn InputDevOps>;
    // SAFETY: caller contract.
    let b = unsafe { &mut *builder.cast::<ModInputBuilder>() };
    b.cfg.ops = Some(dyn_ops);
    b.mod_ops = Some(concrete);
    0
}
export_symbol!(hk_input_builder_set_ops);

/// Free an unregistered `HkInputBuilder`.
///
/// # Safety
/// `builder` must be null or an owned pointer returned by `hk_input_builder_new`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_input_builder_free(builder: *mut HkInputBuilder) {
    if !builder.is_null() {
        // SAFETY: caller contract.
        drop(unsafe { Box::from_raw(builder.cast::<ModInputBuilder>()) });
    }
}
export_symbol!(hk_input_builder_free);

/// Helper kept out-of-line so `ModInputBuilder` / `InputDevConfig` (~296 B) are
/// popped off the kernel stack before `input_register_device()` runs sysfs/uevent.
#[inline(never)]
fn build_input_handle(
    mut b: Box<ModInputBuilder>,
) -> Result<(Arc<InputDev>, Box<ModInputHandle>), KernelError> {
    let mod_ops = b.mod_ops.take();
    let cfg = core::mem::take(&mut b.cfg);
    drop(b);
    let dev = InputDev::try_new(cfg)?;
    let handle = try_box(ModInputHandle {
        dev: Arc::clone(&dev),
        mod_ops,
        unregistered: crate::sync::Mutex::new(false),
    })?;
    Ok((dev, handle))
}

/// Construct and register an [`InputDev`] from `builder`.
///
/// Unconditionally consumes `builder` (even on error). Returns an owned
/// `*mut HkInputDev` (release with `hk_input_unregister` + `hk_input_put`).
///
/// # Safety
/// `builder` must be an owned pointer returned by `hk_input_builder_new`;
/// must be called in sleepable thread context.
/// `err_out` must be null or valid for a write of an `i32`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_input_register(
    builder: *mut HkInputBuilder,
    err_out: *mut i32,
) -> *mut HkInputDev {
    if builder.is_null() {
        // SAFETY: `err_out` is null or writable (the caller's contract)
        unsafe { set_err(err_out, KernelError::InvalidArgument) };
        return core::ptr::null_mut();
    }
    // SAFETY: caller transfers ownership of `builder`.
    let boxed = unsafe { Box::from_raw(builder.cast::<ModInputBuilder>()) };
    let (dev, handle) = match build_input_handle(boxed) {
        Ok(pair) => pair,
        Err(e) => {
            // SAFETY: `err_out` is null or writable (the caller's contract)
            unsafe { set_err(err_out, e) };
            return core::ptr::null_mut();
        }
    };
    if let Err(e) = input_register_device(dev) {
        // SAFETY: `err_out` is null or writable (the caller's contract)
        unsafe { set_err(err_out, e) };
        return core::ptr::null_mut();
    }
    Box::into_raw(handle).cast::<HkInputDev>()
}
export_symbol!(hk_input_register);

/// Unregister `dev` from the input core and detach module callbacks synchronously.
/// Idempotent; does NOT free the handle (call `hk_input_put` afterward).
///
/// # Safety
/// `dev` must be a valid pointer returned by `hk_input_register`; must be called
/// in sleepable thread context.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_input_unregister(dev: *const HkInputDev) {
    if dev.is_null() {
        return;
    }
    // SAFETY: caller contract.
    let h = unsafe { &*dev.cast::<ModInputHandle>() };
    let mut done = h.unregistered.lock();
    if *done {
        return;
    }
    input_unregister_device(&h.dev);
    if let Some(ref ops) = h.mod_ops {
        ops.detach(&h.dev);
    }
    *done = true;
}
export_symbol!(hk_input_unregister);

/// Release the driver's `HkInputDev` handle returned by `hk_input_register`.
/// Automatically unregisters first if `hk_input_unregister` was not yet called.
///
/// # Safety
/// `dev` must be null or an owned pointer returned by `hk_input_register`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_input_put(dev: *mut HkInputDev) {
    if !dev.is_null() {
        // SAFETY: caller contract.
        let h = unsafe { Box::from_raw(dev.cast::<ModInputHandle>()) };
        {
            let mut done = h.unregistered.lock();
            if !*done {
                input_unregister_device(&h.dev);
                if let Some(ref ops) = h.mod_ops {
                    ops.detach(&h.dev);
                }
                *done = true;
            }
        }
        drop(h);
    }
}
export_symbol!(hk_input_put);

/// Report an input event on `dev` (IRQ-safe).
///
/// # Safety
/// `dev` must be a valid `*const HkInputDev`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_input_event(dev: *const HkInputDev, type_: u16, code: u16, value: i32) {
    if dev.is_null() {
        return;
    }
    // SAFETY: caller contract.
    let h = unsafe { &*dev.cast::<ModInputHandle>() };
    input_event(&h.dev, type_, code, value);
}
export_symbol!(hk_input_event);

/// Emit `EV_SYN / SYN_REPORT` on `dev` (IRQ-safe).
///
/// # Safety
/// `dev` must be a valid `*const HkInputDev`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_input_sync(dev: *const HkInputDev) {
    if dev.is_null() {
        return;
    }
    // SAFETY: caller contract.
    let h = unsafe { &*dev.cast::<ModInputHandle>() };
    input_event(&h.dev, EV_SYN, SYN_REPORT, 0);
}
export_symbol!(hk_input_sync);

/// Look up the live keycode at `index` in `dev`'s scancode map (IRQ-safe).
/// Returns `0` (`KEY_RESERVED`) if `index` is out of bounds.
///
/// # Safety
/// `dev` must be a valid `*const HkInputDev`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_input_lookup_keycode(dev: *const HkInputDev, index: usize) -> u16 {
    if dev.is_null() {
        return 0;
    }
    // SAFETY: caller contract.
    let h = unsafe { &*dev.cast::<ModInputHandle>() };
    let st = h.dev.event_lock.lock();
    st.keycode_map.get(index).copied().unwrap_or(0)
}
export_symbol!(hk_input_lookup_keycode);
