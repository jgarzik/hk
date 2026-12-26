//! Device model (Linux drivers/base): devices, classes, and their
//! sysfs presence under /sys/{devices,class,dev}

pub mod amba;
pub mod bus;
pub mod class;
pub mod core;
pub mod cpu;
pub mod dd;
pub mod driver;
pub mod firmware;
pub mod node;
pub mod platform;
pub mod resource;
pub mod uevent;

pub use class::{Class, ClassOps, ClassReg, NoopClassOps};
pub use core::{DevNode, Device, DeviceInfo, device_create, device_shutdown};
pub use driver::{Bound, Driver, DriverReg, FnDriverOps};

/// Linux driver_init: the core directories, before any device
/// registers (devtmpfs is initialized just before, by the caller)
pub fn driver_init() {
    core::devices_init();
    bus::buses_init();
    class::classes_init();
    crate::fs::filesystems::kernfs::sysfs::top_dir(b"firmware");
    crate::fs::filesystems::kernfs::sysfs::top_dir(b"hypervisor");
    platform::platform_bus_init();
    cpu::cpu_dev_init();
    driver::module_init();
}

/// Linux topology_init (a subsys initcall): the CPU devices, then the
/// NUMA nodes linked to them
pub fn topology_init() {
    cpu::register_cpus();
    node::node_dev_init();
}

#[cfg(test)]
mod tests {
    use super::bus::{BusOps, BusType};
    use super::driver::DriverOps;
    use super::*;
    use crate::util::error::KernelError;
    use crate::util::kalloc::{try_arc, try_box};
    use ::core::any::Any;
    use ::core::sync::atomic::{AtomicUsize, Ordering};
    use alloc::boxed::Box;
    use alloc::sync::Arc;

    struct TestBusOps {
        drops: Arc<AtomicUsize>,
    }

    impl Drop for TestBusOps {
        fn drop(&mut self) {
            self.drops.fetch_add(1, Ordering::Relaxed);
        }
    }

    impl BusOps for TestBusOps {
        fn matches(&self, _dev: &Arc<Device>, _drv: &Arc<Driver>) -> bool {
            true
        }
    }

    struct TestClassOps {
        drops: Arc<AtomicUsize>,
    }

    impl Drop for TestClassOps {
        fn drop(&mut self) {
            self.drops.fetch_add(1, Ordering::Relaxed);
        }
    }

    impl ClassOps for TestClassOps {}

    struct TestBound {
        removed: Arc<AtomicUsize>,
    }

    impl Bound for TestBound {
        fn as_any(&self) -> &dyn Any {
            self
        }

        fn remove(&self) {
            self.removed.fetch_add(1, Ordering::Relaxed);
        }
    }

    struct TestDriverOps {
        probed: Arc<AtomicUsize>,
        removed: Arc<AtomicUsize>,
        drops: Arc<AtomicUsize>,
    }

    impl Drop for TestDriverOps {
        fn drop(&mut self) {
            self.drops.fetch_add(1, Ordering::Relaxed);
        }
    }

    impl DriverOps for TestDriverOps {
        fn probe(&self, _dev: &Arc<Device>) -> Result<Box<dyn Bound>, KernelError> {
            self.probed.fetch_add(1, Ordering::Relaxed);
            Ok(try_box(TestBound {
                removed: self.removed.clone(),
            })?)
        }
    }

    fn init_base_for_test() {
        core::devices_init();
        bus::buses_init();
        class::classes_init();
        driver::module_init();
    }

    #[test]
    fn dynamic_bus_class_driver_raii_and_safe_outliving_arc() {
        init_base_for_test();

        let bus_drops = try_arc(AtomicUsize::new(0)).unwrap();
        let bus_reg = BusType::register(
            "test_dyn_bus",
            try_box(TestBusOps {
                drops: bus_drops.clone(),
            })
            .unwrap(),
            None,
        )
        .expect("register dynamic bus");

        // Duplicate bus registration fails cleanly and drops the rejected BusOps.
        let dup_bus_drops = try_arc(AtomicUsize::new(0)).unwrap();
        let dup_bus = BusType::register(
            "test_dyn_bus",
            try_box(TestBusOps {
                drops: dup_bus_drops.clone(),
            })
            .unwrap(),
            None,
        );
        assert!(matches!(dup_bus, Err(KernelError::AlreadyExists)));
        assert_eq!(dup_bus_drops.load(Ordering::Relaxed), 1);

        let cls_drops = try_arc(AtomicUsize::new(0)).unwrap();
        let cls_reg = Class::register(
            "test_dyn_class",
            try_box(TestClassOps {
                drops: cls_drops.clone(),
            })
            .unwrap(),
            false,
            None,
        )
        .expect("register dynamic class");

        // Duplicate class registration fails cleanly and drops the rejected ClassOps.
        let dup_cls_drops = try_arc(AtomicUsize::new(0)).unwrap();
        let dup_cls = Class::register(
            "test_dyn_class",
            try_box(TestClassOps {
                drops: dup_cls_drops.clone(),
            })
            .unwrap(),
            false,
            None,
        );
        assert!(matches!(dup_cls, Err(KernelError::AlreadyExists)));
        assert_eq!(dup_cls_drops.load(Ordering::Relaxed), 1);

        let dev = device_create(DeviceInfo {
            bus: Some(bus_reg.bus().clone()),
            ..DeviceInfo::named("test_dyn_dev0")
        })
        .expect("create bus device");

        let cdev = device_create(DeviceInfo {
            class: Some(cls_reg.class().clone()),
            ..DeviceInfo::named("test_dyn_cdev0")
        })
        .expect("create class device");

        let probed = try_arc(AtomicUsize::new(0)).unwrap();
        let removed = try_arc(AtomicUsize::new(0)).unwrap();
        let drv_drops = try_arc(AtomicUsize::new(0)).unwrap();
        let drv_reg = Driver::register(
            "test_dyn_drv",
            bus_reg.bus().clone(),
            None,
            try_arc(()).unwrap(),
            try_box(TestDriverOps {
                probed: probed.clone(),
                removed: removed.clone(),
                drops: drv_drops.clone(),
            })
            .unwrap(),
            None,
        )
        .expect("register dynamic driver");
        assert_eq!(probed.load(Ordering::Relaxed), 1);

        // Duplicate driver registration fails cleanly and drops the rejected DriverOps.
        let dup_drv_drops = try_arc(AtomicUsize::new(0)).unwrap();
        let dup_drv = Driver::register(
            "test_dyn_drv",
            bus_reg.bus().clone(),
            None,
            try_arc(()).unwrap(),
            try_box(TestDriverOps {
                probed: probed.clone(),
                removed: removed.clone(),
                drops: dup_drv_drops.clone(),
            })
            .unwrap(),
            None,
        );
        assert!(matches!(dup_drv, Err(KernelError::AlreadyExists)));
        assert_eq!(dup_drv_drops.load(Ordering::Relaxed), 1);

        // Capture `Option<Arc<Driver>>` from `Device::driver()` and hold it past `DriverReg` drop.
        let held_drv = dev.driver().expect("device bound to driver");
        assert_eq!(&*held_drv.name, "test_dyn_drv");

        drop(drv_reg);
        assert_eq!(removed.load(Ordering::Relaxed), 1);
        assert!(dev.driver().is_none());
        // `held_drv` is still alive and safe to access — no UAF!
        assert_eq!(&*held_drv.name, "test_dyn_drv");
        assert_eq!(drv_drops.load(Ordering::Relaxed), 0);

        drop(held_drv);
        assert_eq!(drv_drops.load(Ordering::Relaxed), 1);

        // Drop `BusReg` and `ClassReg` while `dev` / `cdev` still hold `Arc<BusType>` / `Arc<Class>`.
        drop(bus_reg);
        drop(cls_reg);
        assert_eq!(bus_drops.load(Ordering::Relaxed), 0);
        assert_eq!(cls_drops.load(Ordering::Relaxed), 0);
        assert_eq!(dev.subsystem(), Some("test_dyn_bus"));
        assert_eq!(cdev.subsystem(), Some("test_dyn_class"));

        // `del()` and dropping the devices safely releases the last `Arc<BusType>` / `Arc<Class>`.
        dev.del();
        cdev.del();
        drop(dev);
        drop(cdev);
        assert_eq!(bus_drops.load(Ordering::Relaxed), 1);
        assert_eq!(cls_drops.load(Ordering::Relaxed), 1);
    }
}
