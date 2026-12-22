//! Buses (Linux drivers/base/bus.c): /sys/bus/<bus>/{devices,drivers,
//! drivers_autoprobe,drivers_probe,uevent}; a device added to a bus is
//! matched against the bus's drivers, a registered driver against its
//! unbound devices (Linux bus_probe_device, driver_attach).

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write;
use core::sync::atomic::{AtomicBool, Ordering};

use spin::Once;

use super::core::{DevBus, Device};
use super::driver::Driver;
use crate::fs::KernelError;
use crate::fs::filesystems::kernfs::sysfs;
use crate::fs::filesystems::kernfs::{Attr, KNode, SysBuf};
use crate::sync::Mutex as SleepMutex;
use crate::sync::Spinlock;
use crate::util::kalloc::{arc_nofail, try_box};
use crate::util::klist::{Klist, KlistIter};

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

/// Adds a bus's variables to a device's uevent environment
pub type UeventFn = fn(&Device, &mut Vec<Vec<u8>>);

/// Adds a bus's files to a driver's directory (Linux bus->drv_groups)
pub type DrvAttrsFn = fn(&'static Driver, &Arc<KNode>);

/// Hex numbers of a sysfs write, as sscanf("%x %x ...") reads them:
/// at most `max`, stopping at the first that does not parse
pub fn hex_fields(data: &[u8], max: usize) -> Vec<u32> {
    let mut out = Vec::new();
    for w in data
        .split(|c| c.is_ascii_whitespace())
        .filter(|w| !w.is_empty())
    {
        if out.len() == max {
            break;
        }
        let w = w
            .strip_prefix(b"0x")
            .or_else(|| w.strip_prefix(b"0X"))
            .unwrap_or(w);
        let Ok(t) = core::str::from_utf8(w) else {
            break;
        };
        let Ok(v) = u32::from_str_radix(t, 16) else {
            break;
        };
        out.push(v);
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
    pub name: &'static str,
    /// Does `drv` handle `dev` (Linux bus->match)
    pub matches: fn(&Device, &'static Driver) -> bool,
    /// Bus variables of a device's uevents (Linux bus->uevent)
    pub uevent: Option<UeventFn>,
    /// Bus files of each driver directory (Linux bus->drv_groups)
    pub drv_attrs: Option<DrvAttrsFn>,
    /// Opaque context for dynamically registered (`.ko`) buses
    pub priv_ctx: usize,
    p: Spinlock<Option<BusPriv>>,
    /// Probe new devices and drivers (drivers_autoprobe)
    autoprobe: AtomicBool,
    /// Devices in registration order (Linux klist_devices), walked while
    /// devices come and go
    devices: Klist<DevBus>,
    /// Registered drivers (Linux klist_drivers); snapshot cloned on walk so
    /// drivers can safely register and unregister concurrently.
    drivers: SleepMutex<Vec<&'static Driver>>,
}

/// drivers_autoprobe (Linux bus_attr_drivers_autoprobe)
struct Autoprobe(&'static BusType);

impl Attr for Autoprobe {
    fn show(&self, out: &mut SysBuf) -> Result<(), KernelError> {
        let _ = writeln!(
            out,
            "{}",
            u8::from(self.0.autoprobe.load(Ordering::Acquire))
        );
        Ok(())
    }

    /// Linux drivers_autoprobe_store: "0" disables, anything else enables
    fn store(&self, data: &[u8]) -> Result<usize, KernelError> {
        let on = data.first() != Some(&b'0');
        self.0.autoprobe.store(on, Ordering::Release);
        Ok(data.len())
    }
}

/// drivers_probe: attach the named device (Linux bind_store's sibling)
struct DriversProbe(&'static BusType);

impl Attr for DriversProbe {
    fn show(&self, _out: &mut SysBuf) -> Result<(), KernelError> {
        Err(KernelError::Io)
    }

    /// Linux drivers_probe_store: ENODEV if no such device or no driver
    /// takes it
    fn store(&self, data: &[u8]) -> Result<usize, KernelError> {
        let name = trim(data);
        let dev = self.0.find_device(name).ok_or(KernelError::NoDevice)?;
        if !super::dd::device_attach(&dev) {
            return Err(KernelError::NoDevice);
        }
        Ok(data.len())
    }
}

/// The bus's own uevent file (Linux bus_uevent_store; write-only)
struct BusUevent(&'static BusType);

impl Attr for BusUevent {
    fn show(&self, _out: &mut SysBuf) -> Result<(), KernelError> {
        Err(KernelError::Io)
    }

    /// Linux bus_uevent_store: a synthetic event of the bus object
    /// (SUBSYSTEM=bus)
    fn store(&self, data: &[u8]) -> Result<usize, KernelError> {
        super::uevent::synth_kobj(&self.0.dir().path(), b"bus", data)?;
        Ok(data.len())
    }
}

/// A sysfs-written name: one trailing newline dropped
pub fn trim(data: &[u8]) -> &[u8] {
    data.strip_suffix(b"\n").unwrap_or(data)
}

impl BusType {
    pub const fn new(
        name: &'static str,
        matches: fn(&Device, &'static Driver) -> bool,
        uevent: Option<UeventFn>,
    ) -> Self {
        Self::with_drv_attrs(name, matches, uevent, None)
    }

    /// A bus whose driver directories get `drv_attrs`' files
    pub const fn with_drv_attrs(
        name: &'static str,
        matches: fn(&Device, &'static Driver) -> bool,
        uevent: Option<UeventFn>,
        drv_attrs: Option<DrvAttrsFn>,
    ) -> Self {
        Self {
            name,
            matches,
            uevent,
            drv_attrs,
            priv_ctx: 0,
            p: Spinlock::new(None),
            autoprobe: AtomicBool::new(true),
            devices: Klist::new(),
            drivers: SleepMutex::new(Vec::new()),
        }
    }

    /// Dynamically allocate and register a bus (for loadable `.ko` bus modules).
    /// Must be paired with [`BusType::unregister_dynamic`] once all devices and
    /// drivers on the bus have been removed.
    pub fn register_dynamic(
        name: String,
        matches: fn(&Device, &'static Driver) -> bool,
        uevent: Option<UeventFn>,
        drv_attrs: Option<DrvAttrsFn>,
        priv_ctx: usize,
    ) -> Result<&'static Self, KernelError> {
        let name_box: Box<str> = name.into_boxed_str();
        let name_static: &'static str = Box::leak(name_box);
        let bus_box = match try_box(Self {
            name: name_static,
            matches,
            uevent,
            drv_attrs,
            priv_ctx,
            p: Spinlock::new(None),
            autoprobe: AtomicBool::new(true),
            devices: Klist::new(),
            drivers: SleepMutex::new(Vec::new()),
        }) {
            Ok(b) => b,
            Err(e) => {
                // SAFETY: `name_static` was freshly leaked above and never published.
                unsafe { drop(Box::from_raw(core::ptr::from_ref(name_static).cast_mut())) };
                return Err(e);
            }
        };
        let bus: &'static Self = Box::leak(bus_box);
        if let Err(e) = bus.try_register() {
            // SAFETY: `bus` and `name_static` were just leaked above and never published.
            unsafe {
                drop(Box::from_raw(core::ptr::from_ref(bus).cast_mut()));
                drop(Box::from_raw(core::ptr::from_ref(name_static).cast_mut()));
            }
            return Err(e);
        }
        Ok(bus)
    }

    /// Unregister and free a bus previously created with [`BusType::register_dynamic`].
    ///
    /// # Safety
    /// Caller must ensure no devices, drivers, or external references to `bus` remain.
    pub unsafe fn unregister_dynamic(bus: &'static Self) {
        bus.unregister();
        let name_ptr = core::ptr::from_ref(bus.name).cast_mut();
        // SAFETY: `bus` and `name_ptr` were allocated via `Box::leak` in `register_dynamic`
        // and no references remain after `unregister()`.
        unsafe {
            drop(Box::from_raw(core::ptr::from_ref(bus).cast_mut()));
            drop(Box::from_raw(name_ptr));
        }
    }

    /// /sys/bus/<name> (the target of `subsystem` links)
    pub fn dir(&self) -> Arc<KNode> {
        self.p.lock().as_ref().expect("bus registered").dir.clone()
    }

    pub(super) fn drivers_dir(&self) -> Arc<KNode> {
        self.p
            .lock()
            .as_ref()
            .expect("bus registered")
            .drivers_dir
            .clone()
    }

    fn devices_dir(&self) -> Arc<KNode> {
        self.p
            .lock()
            .as_ref()
            .expect("bus registered")
            .devices_dir
            .clone()
    }

    /// Fallible `bus_register` used by dynamic buses.
    pub fn try_register(&'static self) -> Result<(), KernelError> {
        if self.p.lock().is_some() {
            return Ok(());
        }
        let root = BUS_DIR.get().expect("buses_init");
        let dir = root.create_dir(self.name.as_bytes(), 0o755)?;
        let make = (|| -> Result<BusPriv, KernelError> {
            dir.create_file(b"uevent", 0o200, arc_nofail(BusUevent(self)))?;
            let devices_dir = dir.create_dir(b"devices", 0o755)?;
            let drivers_dir = dir.create_dir(b"drivers", 0o755)?;
            dir.create_file(b"drivers_probe", 0o200, arc_nofail(DriversProbe(self)))?;
            dir.create_file(b"drivers_autoprobe", 0o644, arc_nofail(Autoprobe(self)))?;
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

    /// Linux bus_register
    pub fn register(&'static self) {
        self.try_register().expect("bus_register");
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
        let dir = self.dir();
        let devs = self.devices_dir();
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
    pub(super) fn add_driver(&self, drv: &'static Driver) {
        let mut l = self.drivers.lock();
        if !l.iter().any(|&d| core::ptr::eq(d, drv)) {
            l.push(drv);
        }
    }

    /// Remove `drv` from the bus's driver list (Linux bus_remove_driver)
    pub(super) fn remove_driver(&self, drv: &'static Driver) {
        let mut l = self.drivers.lock();
        if let Some(pos) = l.iter().position(|&d| core::ptr::eq(d, drv)) {
            l.remove(pos);
        }
    }

    /// The bus's devices, each held while the walker uses it, the lock
    /// taken only to step (Linux bus_for_each_dev)
    pub fn devices(&self) -> KlistIter<'_, DevBus> {
        self.devices.iter()
    }

    /// Snapshot of the bus's currently registered drivers, each holding an active
    /// `ProbeGuard` acquired under `self.drivers` so concurrent `Driver::unregister`
    /// cannot free a driver while `device_attach` matches or probes it.
    pub(super) fn drivers_probing(&self) -> Vec<super::driver::ProbeGuard<'static>> {
        let l = self.drivers.lock();
        let mut out = Vec::new();
        if out.try_reserve_exact(l.len()).is_err() {
            return out;
        }
        for &d in l.iter() {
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
