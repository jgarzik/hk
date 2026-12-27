//! Drivers (Linux drivers/base/driver.c, bus.c driver half, module.c):
//! /sys/bus/<bus>/drivers/<drv>/{bind,unbind,uevent,module}, and the
//! built-in module's /sys/module/<mod>/drivers/<bus>:<drv> link (when
//! the bus names the module).

use alloc::boxed::Box;
use alloc::format;
use alloc::sync::{Arc, Weak};
use core::any::Any;

use spin::Once;

use super::bus::{BusType, trim};
use super::core::Device;
use crate::fs::KernelError;
use crate::fs::filesystems::kernfs::sysfs;
use crate::fs::filesystems::kernfs::{Attr, KNode};
use crate::fs::seq_file::SeqBuf;
use crate::module::Module;
use crate::sync::Spinlock;
use crate::sync::waitqueue::WaitQueue;
use crate::util::kalloc::{try_arc, try_arc_str};

/// A driver's id table, of its bus's type (`platform::Names`,
/// `pci::PciIds`, ...); the bus's match downcasts it
pub type Ids = Arc<dyn Any + Send + Sync>;

/// A driver's per-device state, kept while bound (Linux drvdata plus
/// the driver's remove/shutdown callbacks)
pub trait Bound: Send + Sync {
    fn as_any(&self) -> &dyn Any;

    /// Quiesce the device before power-off (Linux ->shutdown)
    fn shutdown(&self) {}

    /// Release the device: the driver is unbound (Linux ->remove)
    fn remove(&self) {}
}

/// Driver operations (Linux `device_driver->probe`).
pub trait DriverOps: Send + Sync {
    /// Probe and bind `dev`, returning per-device state.
    fn probe(&self, dev: &Arc<Device>) -> Result<Box<dyn Bound>, KernelError>;

    /// Optional downcast hook for subsystem-specific metadata (e.g., module driver context).
    fn as_any(&self) -> Option<&dyn Any> {
        None
    }
}

/// Plain probe callback function pointer for built-in drivers.
pub type ProbeFn = fn(&Arc<Device>) -> Result<Box<dyn Bound>, KernelError>;

/// Simple [`DriverOps`] adapter wrapping a plain probe function pointer.
pub struct FnDriverOps(pub ProbeFn);

impl DriverOps for FnDriverOps {
    fn probe(&self, dev: &Arc<Device>) -> Result<Box<dyn Bound>, KernelError> {
        (self.0)(dev)
    }
}

pub(super) struct ProbeGate {
    active: usize,
    dying: bool,
}

/// RAII probe-active guard; keeps the driver alive and wakes `Driver::unregister`
/// when the last in-flight probe finishes.
pub(super) struct ProbeGuard(pub(super) Arc<Driver>);

impl Drop for ProbeGuard {
    fn drop(&mut self) {
        let wake = {
            let mut g = self.0.probe_gate.lock();
            g.active -= 1;
            g.dying && g.active == 0
        };
        if wake {
            self.0.unreg_wait.wake_all();
        }
    }
}

/// A driver (Linux struct device_driver)
pub struct Driver {
    pub name: Arc<str>,
    pub bus: Arc<BusType>,
    /// Built-in or `.ko` module name, for `/sys/module/<mod>/drivers/<bus>:<drv>`
    pub mod_name: Option<Arc<str>>,
    pub ids: Ids,
    ops: Box<dyn DriverOps>,
    /// Owning `.ko` module (declared after `ops` so `ops` drops before module text unmaps).
    _owner: Option<Arc<Module>>,
    dir: Spinlock<Option<Arc<KNode>>>,
    /// Counts active `driver_probe_device` calls; `unregister` sets `dying`
    /// and waits for `active == 0` without holding any lock across `probe()`.
    probe_gate: Spinlock<ProbeGate>,
    unreg_wait: WaitQueue,
}

/// RAII registration guard for a [`Driver`]; dropping unregisters and unbinds all devices.
pub struct DriverReg(Option<Arc<Driver>>);

impl DriverReg {
    /// Borrow the registered driver.
    pub fn driver(&self) -> &Arc<Driver> {
        self.0.as_ref().expect("DriverReg active")
    }

    /// Transfer registration ownership into a raw `*mut Driver` for FFI handles.
    pub fn into_raw(mut self) -> *mut Driver {
        Arc::into_raw(self.0.take().expect("DriverReg active")).cast_mut()
    }

    /// Reclaim a `DriverReg` previously converted with [`Self::into_raw`].
    ///
    /// # Safety
    /// `ptr` must have been returned by [`Self::into_raw`] and not yet reclaimed.
    pub unsafe fn from_raw(ptr: *mut Driver) -> Self {
        // SAFETY: caller guarantees `ptr` came from `DriverReg::into_raw`.
        Self(Some(unsafe { Arc::from_raw(ptr) }))
    }
}

impl Drop for DriverReg {
    fn drop(&mut self) {
        if let Some(drv) = self.0.take() {
            drv.unregister();
        }
    }
}

static MODULE_DIR: Once<Arc<KNode>> = Once::new();

/// Linux param_sysfs_init: /sys/module
pub fn module_init() {
    MODULE_DIR.call_once(|| sysfs::top_dir(b"module"));
}

/// bind: attach the named device (Linux bind_store)
struct BindAttr(Weak<Driver>);

impl Attr for BindAttr {
    fn show(&self, _out: &mut SeqBuf) -> Result<(), KernelError> {
        Err(KernelError::Io)
    }

    fn store(&self, data: &[u8]) -> Result<usize, KernelError> {
        let drv = self.0.upgrade().ok_or(KernelError::NoDevice)?;
        let dev = drv
            .bus
            .find_device(trim(data))
            .ok_or(KernelError::NoDevice)?;
        if !drv.bus.matches(&dev, &drv) {
            return Err(KernelError::NoDevice);
        }
        super::dd::driver_probe_device(&drv, &dev)?;
        Ok(data.len())
    }
}

/// unbind: detach the named device (Linux unbind_store)
struct UnbindAttr(Weak<Driver>);

impl Attr for UnbindAttr {
    fn show(&self, _out: &mut SeqBuf) -> Result<(), KernelError> {
        Err(KernelError::Io)
    }

    fn store(&self, data: &[u8]) -> Result<usize, KernelError> {
        let drv = self.0.upgrade().ok_or(KernelError::NoDevice)?;
        let dev = drv
            .bus
            .find_device(trim(data))
            .ok_or(KernelError::NoDevice)?;
        if !dev.driver().is_some_and(|d| Arc::ptr_eq(&d, &drv)) {
            return Err(KernelError::NoDevice);
        }
        super::dd::device_release_driver(&dev);
        Ok(data.len())
    }
}

/// A driver's uevent file: synthetic events of the driver object
/// (Linux driver_uevent_store; SUBSYSTEM=drivers)
struct DriverUevent(Weak<Driver>);

impl Attr for DriverUevent {
    fn show(&self, _out: &mut SeqBuf) -> Result<(), KernelError> {
        Err(KernelError::Io)
    }

    fn store(&self, data: &[u8]) -> Result<usize, KernelError> {
        let drv = self.0.upgrade().ok_or(KernelError::NoDevice)?;
        let dir = drv.try_dir().ok_or(KernelError::NoDevice)?;
        let path = dir.path();
        super::uevent::synth_kobj(&path, b"drivers", data)?;
        Ok(data.len())
    }
}

impl Driver {
    /// Allocate and register a driver on `bus` (Linux `driver_register`):
    /// creates its sysfs directory and module link, then probes every matching
    /// unbound device on the bus if `autoprobe` is enabled.
    pub fn register(
        name: &str,
        bus: Arc<BusType>,
        mod_name: Option<&str>,
        ids: Ids,
        ops: Box<dyn DriverOps>,
        owner: Option<Arc<Module>>,
    ) -> Result<DriverReg, KernelError> {
        let name = try_arc_str(name)?;
        let mod_name = match mod_name {
            Some(m) => Some(try_arc_str(m)?),
            None => None,
        };
        let drv = try_arc(Self {
            name,
            bus,
            mod_name,
            ids,
            ops,
            _owner: owner,
            dir: Spinlock::new(None),
            probe_gate: Spinlock::new(ProbeGate {
                active: 0,
                dying: false,
            }),
            unreg_wait: WaitQueue::new(),
        })?;
        drv.try_register()?;
        Ok(DriverReg(Some(drv)))
    }

    pub(super) fn enter_probe(self: &Arc<Self>) -> Option<ProbeGuard> {
        let mut g = self.probe_gate.lock();
        if g.dying {
            return None;
        }
        g.active += 1;
        Some(ProbeGuard(self.clone()))
    }

    /// Borrow this driver's operations implementation.
    pub fn ops(&self) -> &dyn DriverOps {
        &*self.ops
    }

    /// Invoke this driver's probe callback on `dev`.
    pub(super) fn probe(&self, dev: &Arc<Device>) -> Result<Box<dyn Bound>, KernelError> {
        self.ops.probe(dev)
    }

    pub(super) fn try_dir(&self) -> Option<Arc<KNode>> {
        self.dir.lock().clone()
    }

    fn try_register(self: &Arc<Self>) -> Result<(), KernelError> {
        let drivers_dir = self.bus.try_drivers_dir().ok_or(KernelError::NoDevice)?;
        let dir = drivers_dir.create_dir(self.name.as_bytes(), 0o755)?;
        let weak = Arc::downgrade(self);
        let make = (|| -> Result<(), KernelError> {
            dir.create_file(b"uevent", 0o200, try_arc(DriverUevent(weak.clone()))?)?;
            dir.create_file(b"bind", 0o200, try_arc(BindAttr(weak.clone()))?)?;
            dir.create_file(b"unbind", 0o200, try_arc(UnbindAttr(weak))?)?;
            self.bus.drv_attrs(self, &dir);
            Ok(())
        })();
        if let Err(e) = make {
            dir.remove();
            return Err(e);
        }
        *self.dir.lock() = Some(dir.clone());
        self.add_module_links(&dir);
        if let Err(e) = self.bus.add_driver(self.clone()) {
            self.remove_module_links();
            let prev = self.dir.lock().take();
            if let Some(d) = prev {
                d.remove();
            }
            return Err(e);
        }
        if self.bus.autoprobe() {
            super::dd::driver_attach(self);
        }
        Ok(())
    }

    /// Linux driver_unregister: remove from bus, tear down sysfs/module links
    /// (draining active bind/unbind/new_id writers), drain concurrent probes,
    /// and unbind every remaining bound device.
    pub fn unregister(&self) {
        self.bus.remove_driver(self);
        self.remove_module_links();
        let dir = self.dir.lock().take();
        if let Some(d) = dir {
            d.remove();
        }
        {
            let mut g = self.probe_gate.lock();
            g.dying = true;
        }
        self.unreg_wait
            .wait_event(|| self.probe_gate.lock().active == 0);
        for dev in self.bus.devices() {
            if dev
                .driver()
                .is_some_and(|d| core::ptr::eq(Arc::as_ptr(&d), self))
            {
                super::dd::device_release_driver(&dev);
            }
        }
    }

    fn remove_module_links(&self) {
        let (Some(mods), Some(name)) = (MODULE_DIR.get(), self.mod_name.as_deref()) else {
            return;
        };
        if let Some(m) = mods.find(name.as_bytes())
            && let Some(drvs) = m.find(b"drivers")
        {
            let key = format!("{}:{}", self.bus.name, self.name);
            drvs.remove_child(key.as_bytes());
        }
    }

    /// Linux module_add_driver for a built-in or loadable driver
    fn add_module_links(&self, dir: &Arc<KNode>) {
        let (Some(mods), Some(name)) = (MODULE_DIR.get(), self.mod_name.as_deref()) else {
            return;
        };
        let m = match mods.find(name.as_bytes()) {
            Some(m) => m,
            None => match mods.create_dir(name.as_bytes(), 0o755) {
                Ok(m) => m,
                Err(_) => return,
            },
        };
        let _ = dir.create_link(b"module", &m);
        let drivers = match m.find(b"drivers") {
            Some(d) => d,
            None => match m.create_dir(b"drivers", 0o755) {
                Ok(d) => d,
                Err(_) => return,
            },
        };
        let link = format!("{}:{}", self.bus.name, self.name);
        let _ = drivers.create_link(link.as_bytes(), dir);
    }
}
