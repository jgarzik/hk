//! Drivers (Linux drivers/base/driver.c, bus.c driver half, module.c):
//! /sys/bus/<bus>/drivers/<drv>/{bind,unbind,uevent,module}, and the
//! built-in module's /sys/module/<mod>/drivers/<bus>:<drv> link (when
//! the bus names the module).

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use core::any::Any;

use spin::Once;

use super::bus::{BusType, trim};
use super::core::Device;
use crate::fs::KernelError;
use crate::fs::filesystems::kernfs::sysfs;
use crate::fs::filesystems::kernfs::{Attr, KNode, SysBuf};
use crate::sync::Spinlock;
use crate::sync::waitqueue::WaitQueue;
use crate::util::kalloc::{arc_nofail, try_box};

/// A driver's id table, of its bus's type (`platform::Names`,
/// `pci::PciIds`, ...); the bus's match downcasts it
pub type Ids = &'static (dyn Any + Send + Sync);

/// A driver's per-device state, kept while bound (Linux drvdata plus
/// the driver's remove/shutdown callbacks)
pub trait Bound: Send + Sync {
    fn as_any(&self) -> &dyn Any;

    /// Quiesce the device before power-off (Linux ->shutdown)
    fn shutdown(&self) {}

    /// Release the device: the driver is unbound (Linux ->remove)
    fn remove(&self) {}
}

pub type ProbeFn = fn(&Arc<Device>) -> Result<Box<dyn Bound>, KernelError>;

pub(super) struct ProbeGate {
    active: usize,
    dying: bool,
}

/// RAII probe-active guard; wakes `Driver::unregister` when the last in-flight
/// probe finishes.
pub(super) struct ProbeGuard<'a>(pub(super) &'a Driver);

impl Drop for ProbeGuard<'_> {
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
    pub name: &'static str,
    pub bus: &'static BusType,
    /// Built-in or `.ko` module name, for `/sys/module/<mod>/drivers/<bus>:<drv>`
    pub mod_name: Option<&'static str>,
    pub ids: Ids,
    pub probe: ProbeFn,
    /// Opaque context for dynamically registered (`.ko`) drivers
    pub priv_ctx: usize,
    dir: Spinlock<Option<Arc<KNode>>>,
    /// Counts active `driver_probe_device` calls; `unregister` sets `dying`
    /// and waits for `active == 0` without holding any lock across `probe()`.
    probe_gate: Spinlock<ProbeGate>,
    unreg_wait: WaitQueue,
}

static MODULE_DIR: Once<Arc<KNode>> = Once::new();

/// Linux param_sysfs_init: /sys/module
pub fn module_init() {
    MODULE_DIR.call_once(|| sysfs::top_dir(b"module"));
}

/// bind: attach the named device (Linux bind_store)
struct BindAttr(&'static Driver);

impl Attr for BindAttr {
    fn show(&self, _out: &mut SysBuf) -> Result<(), KernelError> {
        Err(KernelError::Io)
    }

    fn store(&self, data: &[u8]) -> Result<usize, KernelError> {
        let drv = self.0;
        let dev = drv
            .bus
            .find_device(trim(data))
            .ok_or(KernelError::NoDevice)?;
        if !(drv.bus.matches)(&dev, drv) {
            return Err(KernelError::NoDevice);
        }
        super::dd::driver_probe_device(drv, &dev)?;
        Ok(data.len())
    }
}

/// unbind: detach the named device (Linux unbind_store)
struct UnbindAttr(&'static Driver);

impl Attr for UnbindAttr {
    fn show(&self, _out: &mut SysBuf) -> Result<(), KernelError> {
        Err(KernelError::Io)
    }

    fn store(&self, data: &[u8]) -> Result<usize, KernelError> {
        let drv = self.0;
        let dev = drv
            .bus
            .find_device(trim(data))
            .ok_or(KernelError::NoDevice)?;
        if !dev.driver().is_some_and(|d| core::ptr::eq(d, drv)) {
            return Err(KernelError::NoDevice);
        }
        super::dd::device_release_driver(&dev);
        Ok(data.len())
    }
}

/// A driver's uevent file: synthetic events of the driver object
/// (Linux driver_uevent_store; SUBSYSTEM=drivers)
struct DriverUevent(&'static Driver);

impl Attr for DriverUevent {
    fn show(&self, _out: &mut SysBuf) -> Result<(), KernelError> {
        Err(KernelError::Io)
    }

    fn store(&self, data: &[u8]) -> Result<usize, KernelError> {
        let path = self.0.dir().path();
        super::uevent::synth_kobj(&path, b"drivers", data)?;
        Ok(data.len())
    }
}

impl Driver {
    pub const fn new(
        name: &'static str,
        bus: &'static BusType,
        mod_name: Option<&'static str>,
        ids: Ids,
        probe: ProbeFn,
    ) -> Self {
        Self {
            name,
            bus,
            mod_name,
            ids,
            probe,
            priv_ctx: 0,
            dir: Spinlock::new(None),
            probe_gate: Spinlock::new(ProbeGate {
                active: 0,
                dying: false,
            }),
            unreg_wait: WaitQueue::new(),
        }
    }

    pub(super) fn enter_probe(&self) -> Option<ProbeGuard<'_>> {
        let mut g = self.probe_gate.lock();
        if g.dying {
            return None;
        }
        g.active += 1;
        Some(ProbeGuard(self))
    }

    /// Dynamically allocate and register a driver (for loadable `.ko` modules).
    /// Must be paired with [`Driver::unregister_dynamic`] in module `exit()`.
    pub fn register_dynamic(
        name: String,
        bus: &'static BusType,
        mod_name: Option<String>,
        ids: Ids,
        probe: ProbeFn,
        priv_ctx: usize,
    ) -> Result<&'static Self, KernelError> {
        let name_static: &'static str = Box::leak(name.into_boxed_str());
        let mod_static: Option<&'static str> = mod_name.map(|s| &*Box::leak(s.into_boxed_str()));
        let drv_box = match try_box(Self {
            name: name_static,
            bus,
            mod_name: mod_static,
            ids,
            probe,
            priv_ctx,
            dir: Spinlock::new(None),
            probe_gate: Spinlock::new(ProbeGate {
                active: 0,
                dying: false,
            }),
            unreg_wait: WaitQueue::new(),
        }) {
            Ok(b) => b,
            Err(e) => {
                // SAFETY: freshly leaked above, never published.
                unsafe {
                    drop(Box::from_raw(core::ptr::from_ref(name_static).cast_mut()));
                    if let Some(m) = mod_static {
                        drop(Box::from_raw(core::ptr::from_ref(m).cast_mut()));
                    }
                }
                return Err(e);
            }
        };
        let drv: &'static Self = Box::leak(drv_box);
        if let Err(e) = drv.try_register() {
            // SAFETY: freshly leaked above; `try_register` rolled back sysfs.
            unsafe {
                drop(Box::from_raw(core::ptr::from_ref(drv).cast_mut()));
                drop(Box::from_raw(core::ptr::from_ref(name_static).cast_mut()));
                if let Some(m) = mod_static {
                    drop(Box::from_raw(core::ptr::from_ref(m).cast_mut()));
                }
            }
            return Err(e);
        }
        Ok(drv)
    }

    /// Unregister and free a driver previously created with [`Driver::register_dynamic`].
    ///
    /// # Safety
    /// Caller must only call once on a handle from `register_dynamic`.
    pub unsafe fn unregister_dynamic(drv: &'static Self) {
        drv.unregister();
        let name_ptr = core::ptr::from_ref(drv.name).cast_mut();
        let mod_ptr = drv.mod_name.map(|m| core::ptr::from_ref(m).cast_mut());
        // SAFETY: `unregister()` has drained all probes, unbound all devices,
        // and removed the sysfs directory (which waits out active kernfs ops).
        unsafe {
            drop(Box::from_raw(core::ptr::from_ref(drv).cast_mut()));
            drop(Box::from_raw(name_ptr));
            if let Some(m) = mod_ptr {
                drop(Box::from_raw(m));
            }
        }
    }

    /// /sys/bus/<bus>/drivers/<name>
    pub fn dir(&self) -> Arc<KNode> {
        self.dir.lock().as_ref().expect("driver registered").clone()
    }

    pub(super) fn try_dir(&self) -> Option<Arc<KNode>> {
        self.dir.lock().clone()
    }

    /// Fallible `driver_register` used by dynamic drivers.
    pub fn try_register(&'static self) -> Result<(), KernelError> {
        let dir = self
            .bus
            .drivers_dir()
            .create_dir(self.name.as_bytes(), 0o755)?;
        let make = (|| -> Result<(), KernelError> {
            dir.create_file(b"uevent", 0o200, arc_nofail(DriverUevent(self)))?;
            dir.create_file(b"bind", 0o200, arc_nofail(BindAttr(self)))?;
            dir.create_file(b"unbind", 0o200, arc_nofail(UnbindAttr(self)))?;
            if let Some(f) = self.bus.drv_attrs {
                f(self, &dir);
            }
            Ok(())
        })();
        if let Err(e) = make {
            dir.remove();
            return Err(e);
        }
        *self.dir.lock() = Some(dir.clone());
        self.add_module_links(&dir);
        self.bus.add_driver(self);
        if self.bus.autoprobe() {
            super::dd::driver_attach(self);
        }
        Ok(())
    }

    /// Linux driver_register: the driver's directory and module link,
    /// then every matching unbound device of the bus is probed
    pub fn register(&'static self) {
        self.try_register().expect("driver_register");
    }

    /// Linux driver_unregister: remove from bus, tear down sysfs/module links
    /// (draining active bind/unbind/new_id writers), drain concurrent probes,
    /// and unbind every remaining bound device.
    pub fn unregister(&'static self) {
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
            if dev.driver().is_some_and(|d| core::ptr::eq(d, self)) {
                super::dd::device_release_driver(&dev);
            }
        }
    }

    fn remove_module_links(&self) {
        let (Some(mods), Some(name)) = (MODULE_DIR.get(), self.mod_name) else {
            return;
        };
        if let Some(m) = mods.find(name.as_bytes())
            && let Some(drvs) = m.find(b"drivers")
        {
            let key = format!("{}:{}", self.bus.name, self.name);
            drvs.remove_child(key.as_bytes());
        }
    }

    /// Linux module_add_driver for a built-in driver
    fn add_module_links(&self, dir: &Arc<KNode>) {
        let (Some(mods), Some(name)) = (MODULE_DIR.get(), self.mod_name) else {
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
