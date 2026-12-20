//! The `scsi` bus (Linux `drivers/scsi/scsi_sysfs.c`)

use alloc::boxed::Box;
use alloc::format;
use alloc::sync::Arc;
use core::ffi::c_void;

use hk_mod::dev::UeventEnv;
use hk_mod::drv_abi::{HkDevice, HkDriver, HkUeventEnv, hk_device_data};

use crate::device::ScsiDevice;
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

/// Any device that is there, whatever its type: a driver's probe says
/// ENODEV to those it does not drive (Linux scsi_bus_match)
///
/// # Safety
/// Invoked by kernel `BusType::matches` for `SCSI_BUS`.
pub(crate) unsafe extern "C" fn scsi_bus_match(
    _ctx: *mut c_void,
    dev: *const HkDevice,
    _drv: *const HkDriver,
) -> bool {
    sdev_from_hk_device(dev).is_some_and(|s| s.inq_periph_qual == 0)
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
