//! The `scsi` bus (Linux `drivers/scsi/scsi_sysfs.c`)

use alloc::format;
use alloc::sync::Arc;

use hk_mod::dev::{BusOps, DeviceRef, DriverRef, UeventEnv};

use crate::device::ScsiDevice;
use crate::host::ScsiHostDev;

/// Tagged device-data stored on every device registered on `SCSI_BUS`.
pub(crate) enum ScsiBusData {
    Host(Arc<ScsiHostDev>),
    Device(Arc<ScsiDevice>),
}

pub(crate) fn sdev_from_device(dev: &DeviceRef) -> Option<Arc<ScsiDevice>> {
    // SAFETY: every `SCSI_BUS` device stores `ScsiBusData` via `DeviceBuilder::data`.
    match unsafe { dev.data_ref::<ScsiBusData>() }? {
        ScsiBusData::Device(s) => Some(s.clone()),
        ScsiBusData::Host(_) => None,
    }
}

pub(crate) fn shost_from_device(dev: &DeviceRef) -> Option<Arc<ScsiHostDev>> {
    // SAFETY: `SCSI_HOST_CLASS` and `scsi_host` devices store `ScsiBusData`.
    match unsafe { dev.data_ref::<ScsiBusData>() }? {
        ScsiBusData::Host(h) => Some(h.clone()),
        ScsiBusData::Device(_) => None,
    }
}

/// Safe `BusOps` for `/sys/bus/scsi`.
pub(crate) struct ScsiBus;

impl BusOps for ScsiBus {
    /// Any device that is there, whatever its type: a driver's probe says
    /// ENODEV to those it does not drive (Linux scsi_bus_match)
    fn matches(&self, dev: &DeviceRef, _drv: &DriverRef) -> bool {
        sdev_from_device(dev).is_some_and(|s| s.inq_periph_qual == 0)
    }

    fn uevent(&self, dev: &DeviceRef, env: &mut UeventEnv) {
        let Some(sdev) = sdev_from_device(dev) else {
            return;
        };
        let modalias = format!("MODALIAS=scsi:t-0x{:02x}", sdev.dev_type);
        env.add(&modalias);
    }
}
