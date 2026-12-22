//! Driver binding (Linux drivers/base/dd.c)
//!
//! Probing runs under the device lock: the `driver` link and the
//! driver's link to the device exist during probe (Linux
//! driver_sysfs_add) and go if it fails; a successful bind sends the
//! "bind" uevent, a release "unbind".

use alloc::sync::Arc;

use super::core::Device;
use super::driver::Driver;
use super::uevent::{Action, uevent};
use crate::fs::KernelError;

/// Bind `dev` to `drv` (Linux driver_probe_device + really_probe):
/// EBUSY if bound already; the probe's error otherwise
pub fn driver_probe_device(drv: &Arc<Driver>, dev: &Arc<Device>) -> Result<(), KernelError> {
    let _probe_guard = drv.enter_probe().ok_or(KernelError::NoDevice)?;
    let Some(drv_dir) = drv.try_dir() else {
        return Err(KernelError::NoDevice);
    };
    let _g = dev.lock.lock();
    if *_g {
        return Err(KernelError::NoDevice);
    }
    if dev.driver().is_some() {
        return Err(KernelError::Busy);
    }
    let name = dev.name();
    let name = name.as_bytes();
    drv_dir.create_link(name, dev.kobj())?;
    if let Err(e) = dev.kobj().create_link(b"driver", &drv_dir) {
        drv_dir.remove_child(name);
        return Err(e);
    }
    dev.set_driver(Some(drv.clone()));
    match drv.probe(dev) {
        Ok(b) => {
            dev.set_bound(Some(b.into()));
            drop(_g);
            drop(_probe_guard);
            uevent(dev, Action::Bind);
            Ok(())
        }
        Err(e) => {
            dev.set_driver(None);
            dev.kobj().remove_child(b"driver");
            drv_dir.remove_child(name);
            // The driver does not want the device (Linux call_driver_probe)
            if !matches!(e, KernelError::NoDevice | KernelError::NoDeviceOrAddress) {
                crate::printkln!("{} {}: probe failed: {:?}", drv.name, dev.name(), e);
            }
            Err(e)
        }
    }
}

/// Try every driver of the device's bus (Linux device_attach): true if
/// one bound it
pub fn device_attach(dev: &Arc<Device>) -> bool {
    let Some(ref bus) = dev.bus else {
        return false;
    };
    if dev.driver().is_some() {
        return true;
    }
    for guard in bus.drivers_probing() {
        let drv = &guard.0;
        if bus.matches(dev, drv) && driver_probe_device(drv, dev).is_ok() {
            return true;
        }
    }
    false
}

/// Probe every unbound device of the driver's bus it matches (Linux
/// driver_attach)
pub fn driver_attach(drv: &Arc<Driver>) {
    for dev in drv.bus.devices() {
        if dev.driver().is_none() && drv.bus.matches(&dev, drv) {
            let _ = driver_probe_device(drv, &dev);
        }
    }
}

/// Unbind `dev` from its driver (Linux device_release_driver): the
/// driver's state is dropped, links go, "unbind" is sent
pub fn device_release_driver(dev: &Arc<Device>) {
    let g = dev.lock.lock();
    let Some(drv) = dev.driver() else { return };
    if let Some(b) = dev.set_bound(None) {
        b.remove();
    }
    dev.kobj().remove_child(b"driver");
    if let Some(drv_dir) = drv.try_dir() {
        drv_dir.remove_child(dev.name().as_bytes());
    }
    // Clear `dev.driver` last inside `dev.lock` so a concurrent
    // `Driver::unregister` scanning `bus.devices()` always serializes on
    // `dev.lock` until we are done touching `drv`.
    dev.set_driver(None);
    drop(g);
    drop(drv);
    uevent(dev, Action::Unbind);
}
