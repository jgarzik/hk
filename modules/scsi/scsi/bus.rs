//! The `scsi` bus and its drivers, the classes' device nodes, the `sg`
//! hooks (Linux `drivers/scsi/scsi_sysfs.c`)

use alloc::boxed::Box;
use alloc::format;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::ffi::c_void;

use hk_mod::dev::{UeventEnv, device_name_raw, driver_ctx_raw};
use hk_mod::drv_abi::{
    HkBus, HkClass, HkDevice, HkDriver, HkDriverOps, HkUeventEnv, hk_device_data,
    hk_driver_register, hk_driver_unregister,
};
use hk_mod::err::{EBUSY, EINVAL, ENODEV};
use hk_mod::try_box;
use hk_scsi_abi::HkScsiSgOps;

use crate::device::ScsiDevice;
use crate::globals;
use crate::host::ScsiHostDev;

/// Tagged device-data stored on every device registered on `SCSI_BUS`.
pub(crate) enum ScsiBusData {
    Host(Arc<ScsiHostDev>),
    Device(Arc<ScsiDevice>),
}

/// # Safety
/// Invoked by kernel when a `SCSI_BUS` device drops; `ptr` came from `Box::into_raw`.
pub(crate) unsafe extern "C" fn drop_bus_data(ptr: *mut c_void) {
    if !ptr.is_null() {
        // SAFETY: `ptr` came from `Box::into_raw(try_box(ScsiBusData::...))`.
        unsafe { drop(Box::from_raw(ptr.cast::<ScsiBusData>())) };
    }
}

pub(crate) fn sdev_from_hk_device(dev: *const HkDevice) -> Option<Arc<ScsiDevice>> {
    if dev.is_null() {
        return None;
    }
    // SAFETY: `dev` is a live `HkDevice`.
    let raw = unsafe { hk_device_data(dev) };
    if raw.is_null() {
        return None;
    }
    // SAFETY: every `SCSI_BUS` device stores `Box<ScsiBusData>` as its `data`.
    match unsafe { &*raw.cast::<ScsiBusData>() } {
        ScsiBusData::Device(s) => Some(s.clone()),
        ScsiBusData::Host(_) => None,
    }
}

pub(crate) fn shost_from_hk_device(dev: *const HkDevice) -> Option<Arc<ScsiHostDev>> {
    if dev.is_null() {
        return None;
    }
    // SAFETY: `dev` is a live `HkDevice`.
    let raw = unsafe { hk_device_data(dev) };
    if raw.is_null() {
        return None;
    }
    // SAFETY: `SCSI_HOST_CLASS` and `scsi_host` devices store `Box<ScsiBusData>`.
    match unsafe { &*raw.cast::<ScsiBusData>() } {
        ScsiBusData::Host(h) => Some(h.clone()),
        ScsiBusData::Device(_) => None,
    }
}

pub(crate) struct ScsiDrvCtx {
    types: Vec<u8>,
    match_any: bool,
    inner: HkDriverOps,
}

/// # Safety
/// Invoked by `base/dd.rs` during `driver_probe_device` with `ctx` pointing to `ScsiDrvCtx`.
pub(crate) unsafe extern "C" fn scsi_drv_probe(
    ctx: *mut c_void,
    dev: *const HkDevice,
    bound_out: *mut *mut c_void,
) -> i32 {
    // SAFETY: `ctx` is a live `Box<ScsiDrvCtx>`.
    let drv = unsafe { &*ctx.cast::<ScsiDrvCtx>() };
    // SAFETY: forward to inner driver's `probe`.
    unsafe { (drv.inner.probe)(drv.inner.ctx, dev, bound_out) }
}

/// # Safety
/// Invoked once when the SCSI driver unregisters.
pub(crate) unsafe extern "C" fn scsi_drv_drop_ctx(ctx: *mut c_void) {
    if !ctx.is_null() {
        // SAFETY: `ctx` came from `Box::into_raw(try_box(ScsiDrvCtx))`.
        let drv = unsafe { Box::from_raw(ctx.cast::<ScsiDrvCtx>()) };
        if let Some(f) = drv.inner.drop_ctx {
            // SAFETY: matches `drv.inner.ctx`.
            unsafe { f(drv.inner.ctx) };
        }
    }
}

/// # Safety
/// Invoked by kernel `BusType::matches` for `SCSI_BUS`.
pub(crate) unsafe extern "C" fn scsi_bus_match(
    _ctx: *mut c_void,
    dev: *const HkDevice,
    drv: *const HkDriver,
) -> bool {
    let Some(sdev) = sdev_from_hk_device(dev) else {
        return false;
    };
    if sdev.inq_periph_qual != 0 {
        return false;
    }
    // SAFETY: `drv` is a live `SCSI_BUS` driver.
    let dctx = unsafe { driver_ctx_raw(drv) };
    if dctx.is_null() {
        return false;
    }
    // SAFETY: every driver registered via `hk_scsi_driver_register` stores `ScsiDrvCtx`.
    let scsi_drv = unsafe { &*dctx.cast::<ScsiDrvCtx>() };
    scsi_drv.match_any || scsi_drv.types.contains(&sdev.dev_type)
}

/// # Safety
/// Invoked by kernel `BusType::uevent` for `SCSI_BUS`.
pub(crate) unsafe extern "C" fn scsi_bus_uevent(
    _ctx: *mut c_void,
    dev: *const HkDevice,
    env: *mut HkUeventEnv,
) {
    let Some(sdev) = sdev_from_hk_device(dev) else {
        return;
    };
    // SAFETY: `env` is live for this callback.
    let mut e = unsafe { UeventEnv::from_raw(env) };
    let modalias = format!("MODALIAS=scsi:t-0x{:02x}", sdev.dev_type);
    e.add(&modalias);
}

/// # Safety
/// Invoked by kernel `Class::devnode` for `scsi_generic` (`/dev/sgN`, mode `0o660`).
pub(crate) unsafe extern "C" fn sg_devnode(
    _ctx: *mut c_void,
    dev: *const HkDevice,
    buf: *mut u8,
    cap: usize,
    len_out: *mut usize,
    mode_out: *mut u16,
) -> bool {
    // SAFETY: `dev` is live.
    let name = unsafe { device_name_raw(dev) };
    let bytes = name.as_bytes();
    let n = bytes.len().min(cap);
    if n > 0 && !buf.is_null() {
        // SAFETY: `buf` is writable for `cap` bytes.
        unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), buf, n) };
    }
    // SAFETY: `len_out` and `mode_out` are writable.
    unsafe {
        *len_out = n;
        *mode_out = 0o660;
    }
    true
}

#[unsafe(no_mangle)]
pub extern "C" fn hk_scsi_bus() -> *const HkBus {
    globals().map_or(core::ptr::null(), |g| g.bus.as_ptr())
}
hk_mod::export_symbol!(hk_scsi_bus);

#[unsafe(no_mangle)]
pub extern "C" fn hk_scsi_disk_class() -> *const HkClass {
    globals().map_or(core::ptr::null(), |g| g.disk_class.as_ptr())
}
hk_mod::export_symbol!(hk_scsi_disk_class);

#[unsafe(no_mangle)]
pub extern "C" fn hk_scsi_generic_class() -> *const HkClass {
    globals().map_or(core::ptr::null(), |g| g.generic_class.as_ptr())
}
hk_mod::export_symbol!(hk_scsi_generic_class);

/// Register a SCSI upper-level driver (e.g. `sd`) on `SCSI_BUS`.
///
/// # Safety
/// `name`, optional `mod_name`, `types[..type_count]`, and `ops` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_scsi_driver_register(
    name: *const u8,
    name_len: usize,
    mod_name: *const u8,
    mod_name_len: usize,
    types: *const u8,
    type_count: usize,
    match_any: bool,
    ops: *const HkDriverOps,
) -> *mut HkDriver {
    let drop_inner = |o: &HkDriverOps| {
        if let Some(f) = o.drop_ctx {
            // SAFETY: registration failed before ownership passed to `hk_driver_register`.
            unsafe { f(o.ctx) };
        }
    };
    if ops.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: caller contract.
    let inner = unsafe { *ops };
    let Some(g) = globals() else {
        drop_inner(&inner);
        return core::ptr::null_mut();
    };
    if type_count > 0 && types.is_null() {
        drop_inner(&inner);
        return core::ptr::null_mut();
    }
    if name.is_null() || name_len == 0 {
        drop_inner(&inner);
        return core::ptr::null_mut();
    }
    // SAFETY: caller contract.
    if core::str::from_utf8(unsafe { core::slice::from_raw_parts(name, name_len) }).is_err() {
        drop_inner(&inner);
        return core::ptr::null_mut();
    }
    if !mod_name.is_null() && mod_name_len > 0 {
        // SAFETY: caller contract.
        let mslice = unsafe { core::slice::from_raw_parts(mod_name, mod_name_len) };
        if core::str::from_utf8(mslice).is_err() {
            drop_inner(&inner);
            return core::ptr::null_mut();
        }
    }
    let mut type_vec = Vec::new();
    if type_vec.try_reserve_exact(type_count).is_err() {
        drop_inner(&inner);
        return core::ptr::null_mut();
    }
    if type_count > 0 {
        // SAFETY: caller contract.
        let slice = unsafe { core::slice::from_raw_parts(types, type_count) };
        type_vec.extend_from_slice(slice);
    }
    let Ok(ctx_box) = try_box(ScsiDrvCtx {
        types: type_vec,
        match_any,
        inner,
    }) else {
        drop_inner(&inner);
        return core::ptr::null_mut();
    };
    let wrapped = HkDriverOps {
        ctx: Box::into_raw(ctx_box).cast::<c_void>(),
        probe: scsi_drv_probe,
        remove: inner.remove,
        shutdown: inner.shutdown,
        drop_bound: inner.drop_bound,
        drop_ctx: Some(scsi_drv_drop_ctx),
    };
    // SAFETY: `name` and `mod_name` are verified UTF-8, `g.bus` is non-null, so
    // `hk_driver_register` unconditionally takes ownership of `wrapped.ctx` (dropping
    // it via `scsi_drv_drop_ctx` either on registration error or on unregister).
    unsafe {
        hk_driver_register(
            name,
            name_len,
            g.bus.as_ptr(),
            mod_name,
            mod_name_len,
            &raw const wrapped,
        )
    }
}
hk_mod::export_symbol!(hk_scsi_driver_register);

/// Unregister a SCSI upper-level driver registered by `hk_scsi_driver_register`.
///
/// # Safety
/// `drv` must be null or a pointer returned by `hk_scsi_driver_register`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_scsi_driver_unregister(drv: *mut HkDriver) {
    if !drv.is_null() {
        // SAFETY: caller contract.
        unsafe { hk_driver_unregister(drv) };
    }
}
hk_mod::export_symbol!(hk_scsi_driver_unregister);

/// Register the `sg` class-interface callbacks and retroactively attach to
/// every live `ScsiDevice` across all registered hosts.
///
/// # Safety
/// `ops` must be valid and its callbacks must remain live until `hk_scsi_unregister_sg_ops`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_scsi_register_sg_ops(ops: *const HkScsiSgOps) -> i32 {
    let Some(g) = globals() else {
        return ENODEV;
    };
    if ops.is_null() {
        return EINVAL;
    }
    // SAFETY: caller contract.
    let ops_val = unsafe { *ops };
    {
        let mut slot = g.sg_ops.lock();
        if slot.is_some() {
            return EBUSY;
        }
        *slot = Some(ops_val);
    }
    // Snapshot live hosts so we never hold `live_hosts` across `shost.scan`.
    let hosts: Vec<Arc<ScsiHostDev>> = g
        .live_hosts
        .lock()
        .iter()
        .filter_map(Weak::upgrade)
        .collect();
    for shost in hosts {
        let scan = shost.scan.lock();
        if scan.removed {
            continue;
        }
        for sdev in scan.devices.values() {
            sdev.attach_sg_with(&ops_val);
        }
    }
    0
}
hk_mod::export_symbol!(hk_scsi_register_sg_ops);

/// Unregister the `sg` class-interface callbacks and detach `/dev/sgN` from
/// every live `ScsiDevice` across all registered hosts.
#[unsafe(no_mangle)]
pub extern "C" fn hk_scsi_unregister_sg_ops() {
    let Some(g) = globals() else {
        return;
    };
    *g.sg_ops.lock() = None;
    let hosts: Vec<Arc<ScsiHostDev>> = g
        .live_hosts
        .lock()
        .iter()
        .filter_map(Weak::upgrade)
        .collect();
    for shost in hosts {
        let scan = shost.scan.lock();
        for sdev in scan.devices.values() {
            sdev.detach_sg();
        }
    }
}
hk_mod::export_symbol!(hk_scsi_unregister_sg_ops);
