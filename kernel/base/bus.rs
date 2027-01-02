//! Buses (Linux drivers/base/bus.c): /sys/bus/<bus>/{devices,drivers,
//! drivers_autoprobe,drivers_probe,uevent}; a device added to a bus is
//! matched against the bus's drivers, a registered driver against its
//! unbound devices (Linux bus_probe_device, driver_attach).

use crate::util::kmem::TryReserveExt;
use alloc::boxed::Box;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::fmt::Write;
use core::sync::atomic::{AtomicBool, Ordering};

use spin::Once;

use super::core::{DevBus, Device};
use super::driver::Driver;
use crate::fs::KernelError;
use crate::fs::filesystems::kernfs::sysfs;
use crate::fs::filesystems::kernfs::{Attr, KNode};
use crate::fs::seq_file::SeqBuf;
use crate::module::Module;
use crate::sync::Mutex as SleepMutex;
use crate::sync::Spinlock;
use crate::util::kalloc::{try_arc, try_arc_str};
use crate::util::klist::{Klist, KlistIter};
use crate::util::kstrtox::sscanf_uint;
use crate::util::string::until_nul;

static BUS_DIR: Once<Arc<KNode>> = Once::new();
static SYSTEM_DIR: Once<Arc<KNode>> = Once::new();

/// Linux buses_init: /sys/bus, /sys/devices/system
pub fn buses_init() {
    BUS_DIR.call_once(|| sysfs::top_dir(b"bus"));
    SYSTEM_DIR.call_once(|| {
        sysfs::top_dir(b"devices")
            .create_dir(b"system", 0o755)
            .expect("/sys/devices/system")
    });
}

/// /sys/devices/system (Linux system_kset)
pub fn system_dir() -> &'static Arc<KNode> {
    SYSTEM_DIR.get().expect("buses_init")
}

/// Bus-specific callbacks (Linux `bus_type->match`, `uevent`, `drv_groups`).
pub trait BusOps: Send + Sync {
    /// Does `drv` handle `dev` (Linux `bus->match`)?
    fn matches(&self, dev: &Arc<Device>, drv: &Arc<Driver>) -> bool;

    /// Bus variables of a device's uevents (Linux `bus->uevent`).
    fn uevent(&self, _dev: &Arc<Device>, _env: &mut Vec<Vec<u8>>) {}

    /// Bus files of each driver directory (Linux `bus->drv_groups`).
    fn drv_attrs(&self, _drv: &Arc<Driver>, _dir: &Arc<KNode>) {}
}

/// Hex numbers of a sysfs write, as Linux sscanf("%x %x ...") reads
/// them: at most `max`, stopping at the first field that starts with
/// no hex digit; each is narrowed to 32 bits
pub fn hex_fields(data: &[u8], max: usize) -> Vec<u32> {
    let mut out = Vec::new();
    let mut s = until_nul(data);
    while out.len() < max
        && let Some((v, rest)) = sscanf_uint(s, 16)
    {
        out.push(v as u32);
        s = rest;
    }
    out
}

/// A bus's registered state (Linux struct subsys_private)
struct BusPriv {
    dir: Arc<KNode>,
    devices_dir: Arc<KNode>,
    drivers_dir: Arc<KNode>,
}

/// A bus type (Linux struct bus_type)
pub struct BusType {
    pub name: Arc<str>,
    ops: Box<dyn BusOps>,
    /// Owning `.ko` module (declared after `ops` so `ops` drops before module text unmaps).
    _owner: Option<Arc<Module>>,
    p: Spinlock<Option<BusPriv>>,
    /// Probe new devices and drivers (drivers_autoprobe)
    autoprobe: AtomicBool,
    /// Devices in registration order (Linux klist_devices), walked while
    /// devices come and go
    devices: Klist<DevBus>,
    /// Registered drivers (Linux klist_drivers); snapshot cloned on walk so
    /// drivers can safely register and unregister concurrently.
    drivers: SleepMutex<Vec<Arc<Driver>>>,
}

/// RAII registration guard for a [`BusType`]; dropping unregisters `/sys/bus/<name>`.
pub struct BusReg(Option<Arc<BusType>>);

impl BusReg {
    /// Borrow the registered bus.
    pub fn bus(&self) -> &Arc<BusType> {
        self.0.as_ref().expect("BusReg active")
    }

    /// Transfer registration ownership into a raw `*mut BusType` for FFI handles.
    pub fn into_raw(mut self) -> *mut BusType {
        Arc::into_raw(self.0.take().expect("BusReg active")).cast_mut()
    }

    /// Reclaim a `BusReg` previously converted with [`Self::into_raw`].
    ///
    /// # Safety
    /// `ptr` must have been returned by [`Self::into_raw`] and not yet reclaimed.
    pub unsafe fn from_raw(ptr: *mut BusType) -> Self {
        // SAFETY: caller guarantees `ptr` came from `BusReg::into_raw`.
        Self(Some(unsafe { Arc::from_raw(ptr) }))
    }
}

impl Drop for BusReg {
    fn drop(&mut self) {
        if let Some(bus) = self.0.take() {
            bus.unregister();
        }
    }
}

/// drivers_autoprobe (Linux bus_attr_drivers_autoprobe)
struct Autoprobe(Weak<BusType>);

impl Attr for Autoprobe {
    fn show(&self, out: &mut SeqBuf) -> Result<(), KernelError> {
        let bus = self.0.upgrade().ok_or(KernelError::NoDevice)?;
        let _ = writeln!(out, "{}", u8::from(bus.autoprobe.load(Ordering::Acquire)));
        Ok(())
    }

    /// Linux drivers_autoprobe_store: "0" disables, anything else enables
    fn store(&self, data: &[u8]) -> Result<usize, KernelError> {
        let bus = self.0.upgrade().ok_or(KernelError::NoDevice)?;
        let on = data.first() != Some(&b'0');
        bus.autoprobe.store(on, Ordering::Release);
        Ok(data.len())
    }
}

/// drivers_probe: attach the named device (Linux bind_store's sibling)
struct DriversProbe(Weak<BusType>);

impl Attr for DriversProbe {
    fn show(&self, _out: &mut SeqBuf) -> Result<(), KernelError> {
        Err(KernelError::Io)
    }

    /// Linux drivers_probe_store: ENODEV if no such device or no driver
    /// takes it
    fn store(&self, data: &[u8]) -> Result<usize, KernelError> {
        let bus = self.0.upgrade().ok_or(KernelError::NoDevice)?;
        let name = trim(data);
        let dev = bus.find_device(name).ok_or(KernelError::NoDevice)?;
        if !super::dd::device_attach(&dev) {
            return Err(KernelError::NoDevice);
        }
        Ok(data.len())
    }
}

/// The bus's own uevent file (Linux bus_uevent_store; write-only)
struct BusUevent(Weak<BusType>);

impl Attr for BusUevent {
    fn show(&self, _out: &mut SeqBuf) -> Result<(), KernelError> {
        Err(KernelError::Io)
    }

    /// Linux bus_uevent_store: a synthetic event of the bus object
    /// (SUBSYSTEM=bus)
    fn store(&self, data: &[u8]) -> Result<usize, KernelError> {
        let bus = self.0.upgrade().ok_or(KernelError::NoDevice)?;
        let dir = bus.try_dir().ok_or(KernelError::NoDevice)?;
        super::uevent::synth_kobj(&dir.path(), b"bus", data)?;
        Ok(data.len())
    }
}

/// A sysfs-written name: one trailing newline dropped
pub fn trim(data: &[u8]) -> &[u8] {
    data.strip_suffix(b"\n").unwrap_or(data)
}

impl BusType {
    /// Allocate and register a bus under `/sys/bus/<name>` (Linux `bus_register`).
    pub fn register(
        name: &str,
        ops: Box<dyn BusOps>,
        owner: Option<Arc<Module>>,
    ) -> Result<BusReg, KernelError> {
        let name = try_arc_str(name)?;
        let bus = try_arc(Self {
            name,
            ops,
            _owner: owner,
            p: Spinlock::new(None),
            autoprobe: AtomicBool::new(true),
            devices: Klist::new(),
            drivers: SleepMutex::new(Vec::new()),
        })?;
        bus.try_register()?;
        Ok(BusReg(Some(bus)))
    }

    /// Match `dev` against `drv` using this bus's match policy.
    pub fn matches(&self, dev: &Arc<Device>, drv: &Arc<Driver>) -> bool {
        self.ops.matches(dev, drv)
    }

    /// Append bus-specific uevent variables for `dev`.
    pub fn uevent(&self, dev: &Arc<Device>, env: &mut Vec<Vec<u8>>) {
        self.ops.uevent(dev, env);
    }

    /// Populate bus-specific attributes on a driver's sysfs directory.
    pub(super) fn drv_attrs(&self, drv: &Arc<Driver>, dir: &Arc<KNode>) {
        self.ops.drv_attrs(drv, dir);
    }

    /// /sys/bus/<name> (if still registered)
    pub fn try_dir(&self) -> Option<Arc<KNode>> {
        self.p.lock().as_ref().map(|p| p.dir.clone())
    }

    pub(super) fn try_drivers_dir(&self) -> Option<Arc<KNode>> {
        self.p.lock().as_ref().map(|p| p.drivers_dir.clone())
    }

    fn try_register(self: &Arc<Self>) -> Result<(), KernelError> {
        if self.p.lock().is_some() {
            return Ok(());
        }
        let root = BUS_DIR.get().expect("buses_init");
        let dir = root.create_dir(self.name.as_bytes(), 0o755)?;
        let weak = Arc::downgrade(self);
        let make = (|| -> Result<BusPriv, KernelError> {
            dir.create_file(b"uevent", 0o200, try_arc(BusUevent(weak.clone()))?)?;
            let devices_dir = dir.create_dir(b"devices", 0o755)?;
            let drivers_dir = dir.create_dir(b"drivers", 0o755)?;
            dir.create_file(
                b"drivers_probe",
                0o200,
                try_arc(DriversProbe(weak.clone()))?,
            )?;
            dir.create_file(b"drivers_autoprobe", 0o644, try_arc(Autoprobe(weak))?)?;
            Ok(BusPriv {
                dir: dir.clone(),
                devices_dir,
                drivers_dir,
            })
        })();
        match make {
            Ok(priv_state) => {
                *self.p.lock() = Some(priv_state);
                Ok(())
            }
            Err(e) => {
                dir.remove();
                Err(e)
            }
        }
    }

    /// Linux bus_unregister: remove `/sys/bus/<name>` after all devices and
    /// drivers on the bus have been removed.
    pub fn unregister(&self) {
        let prev = self.p.lock().take();
        if let Some(priv_state) = prev {
            priv_state.dir.remove();
        }
    }

    pub fn autoprobe(&self) -> bool {
        self.autoprobe.load(Ordering::Acquire)
    }

    /// Linux bus_add_device: links, then the bus list
    pub(super) fn add_device(&self, dev: &Arc<Device>) -> Result<(), KernelError> {
        let (dir, devs) = {
            let g = self.p.lock();
            let p = g.as_ref().ok_or(KernelError::NoDevice)?;
            (p.dir.clone(), p.devices_dir.clone())
        };
        dev.kobj().create_link(b"subsystem", &dir)?;
        devs.create_link(dev.name().as_bytes(), dev.kobj())?;
        self.devices.add_tail(dev.clone());
        Ok(())
    }

    /// Linux bus_remove_device
    pub(super) fn remove_device(&self, dev: &Device) {
        let devs = self.p.lock().as_ref().map(|p| p.devices_dir.clone());
        if let Some(devs) = devs {
            devs.remove_child(dev.name().as_bytes());
        }
        self.devices.del(dev);
    }

    /// Linux bus_add_driver: append driver if not already registered
    pub(super) fn add_driver(&self, drv: Arc<Driver>) -> Result<(), KernelError> {
        let mut l = self.drivers.lock();
        if !l.iter().any(|d| Arc::ptr_eq(d, &drv)) {
            l.ktry_reserve(1)?;
            l.push(drv);
        }
        Ok(())
    }

    /// Remove `drv` from the bus's driver list (Linux bus_remove_driver)
    pub(super) fn remove_driver(&self, drv: &Driver) {
        let removed = {
            let mut l = self.drivers.lock();
            l.iter()
                .position(|d| core::ptr::eq(Arc::as_ptr(d), drv))
                .map(|pos| l.remove(pos))
        };
        drop(removed);
    }

    /// The bus's devices, each held while the walker uses it, the lock
    /// taken only to step (Linux bus_for_each_dev)
    pub fn devices(&self) -> KlistIter<'_, DevBus> {
        self.devices.iter()
    }

    /// Snapshot of the bus's currently registered drivers, each holding an active
    /// `ProbeGuard` acquired under `self.drivers` so concurrent `Driver::unregister`
    /// waits for in-flight probes before unbinding.
    pub(super) fn drivers_probing(&self) -> Vec<super::driver::ProbeGuard> {
        let l = self.drivers.lock();
        let mut out = Vec::new();
        if out.ktry_reserve_exact(l.len()).is_err() {
            return out;
        }
        for d in l.iter() {
            if let Some(g) = d.enter_probe() {
                out.push(g);
            }
        }
        out
    }

    /// Linux bus_find_device_by_name
    pub fn find_device(&self, name: &[u8]) -> Option<Arc<Device>> {
        self.devices.find(|d| d.name().as_bytes() == name)
    }
}

#[cfg(test)]
mod tests {
    use super::hex_fields;

    /// As Linux sscanf("%x %x ..."): a 0x prefix, a number ends at the
    /// first byte that is no hex digit and the scan at the first field
    /// with none, no sign, wrapping to 32 bits
    #[test]
    fn hex_fields_as_sscanf() {
        assert_eq!(hex_fields(b"1af4 0x1000\n", 7), [0x1af4, 0x1000]);
        assert_eq!(hex_fields(b"  1 2 3", 2), [1, 2]);
        assert_eq!(hex_fields(b"12zz 5", 7), [0x12]);
        assert_eq!(hex_fields(b"1ffffffff 2", 7), [0xffff_ffff, 2]);
        assert_eq!(hex_fields(b"+10", 7), []);
        assert_eq!(hex_fields(b"1 -2", 7), [1]);
        assert_eq!(hex_fields(b"", 7), []);
    }
}
