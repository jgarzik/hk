//! Device classes (Linux drivers/base/class.c): /sys/class/<name>
//! holds a link to each device of the class.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;

use spin::Once;

use super::core::{DevNode, Device};
use crate::fs::KernelError;
use crate::fs::filesystems::kernfs::KNode;
use crate::fs::filesystems::kernfs::sysfs;
use crate::sync::Spinlock;
use crate::util::kalloc::try_box;

static CLASS_DIR: Once<Arc<KNode>> = Once::new();

/// Linux classes_init: /sys/class
pub fn classes_init() {
    CLASS_DIR.call_once(|| sysfs::top_dir(b"class"));
}

/// A device class (Linux struct class)
pub struct Class {
    pub name: &'static str,
    /// Device node name and mode (Linux class->devnode)
    pub devnode: Option<fn(&Device) -> Option<DevNode>>,
    /// Devices are block devices (/sys/dev/block)
    pub blk: bool,
    /// Class variables of a device's uevents (Linux class->dev_uevent
    /// and device_type->uevent)
    pub uevent: Option<super::bus::UeventFn>,
    /// Opaque context for dynamically registered (`.ko`) classes
    pub priv_ctx: usize,
    dir: Spinlock<Option<Arc<KNode>>>,
}

impl Class {
    pub const fn new(name: &'static str, devnode: Option<fn(&Device) -> Option<DevNode>>) -> Self {
        Self {
            name,
            devnode,
            blk: false,
            uevent: None,
            priv_ctx: 0,
            dir: Spinlock::new(None),
        }
    }

    /// A class whose devices' uevents get `uevent`'s variables
    pub const fn with_uevent(name: &'static str, uevent: super::bus::UeventFn) -> Self {
        Self {
            name,
            devnode: None,
            blk: false,
            uevent: Some(uevent),
            priv_ctx: 0,
            dir: Spinlock::new(None),
        }
    }

    /// A class with both a devnode callback and a uevent callback
    pub const fn with_devnode_and_uevent(
        name: &'static str,
        devnode: fn(&Device) -> Option<DevNode>,
        uevent: super::bus::UeventFn,
    ) -> Self {
        Self {
            name,
            devnode: Some(devnode),
            blk: false,
            uevent: Some(uevent),
            priv_ctx: 0,
            dir: Spinlock::new(None),
        }
    }

    /// A class of block devices
    pub const fn block(name: &'static str, uevent: Option<super::bus::UeventFn>) -> Self {
        Self {
            name,
            devnode: None,
            blk: true,
            uevent,
            priv_ctx: 0,
            dir: Spinlock::new(None),
        }
    }

    /// Dynamically allocate and register a class (for loadable `.ko` modules).
    pub fn register_dynamic(
        name: String,
        devnode: Option<fn(&Device) -> Option<DevNode>>,
        blk: bool,
        uevent: Option<super::bus::UeventFn>,
        priv_ctx: usize,
    ) -> Result<&'static Self, KernelError> {
        let name_box: Box<str> = name.into_boxed_str();
        let name_static: &'static str = Box::leak(name_box);
        let cls_box = match try_box(Self {
            name: name_static,
            devnode,
            blk,
            uevent,
            priv_ctx,
            dir: Spinlock::new(None),
        }) {
            Ok(b) => b,
            Err(e) => {
                // SAFETY: `name_static` was freshly leaked above and never published.
                unsafe { drop(Box::from_raw(core::ptr::from_ref(name_static).cast_mut())) };
                return Err(e);
            }
        };
        let cls: &'static Self = Box::leak(cls_box);
        let c = CLASS_DIR.get().expect("classes_init");
        match c.create_dir(cls.name.as_bytes(), 0o755) {
            Ok(d) => {
                *cls.dir.lock() = Some(d);
                Ok(cls)
            }
            Err(e) => {
                // SAFETY: `cls` and `name_static` were just leaked above and never published.
                unsafe {
                    drop(Box::from_raw(core::ptr::from_ref(cls).cast_mut()));
                    drop(Box::from_raw(core::ptr::from_ref(name_static).cast_mut()));
                }
                Err(e)
            }
        }
    }

    /// Unregister and free a class previously created with [`Class::register_dynamic`].
    ///
    /// # Safety
    /// Caller must ensure no devices or external references to `cls` remain.
    pub unsafe fn unregister_dynamic(cls: &'static Self) {
        cls.unregister();
        let name_ptr = core::ptr::from_ref(cls.name).cast_mut();
        // SAFETY: `cls` and `name_ptr` were allocated via `Box::leak` in `register_dynamic`.
        unsafe {
            drop(Box::from_raw(core::ptr::from_ref(cls).cast_mut()));
            drop(Box::from_raw(name_ptr));
        }
    }

    /// Linux class_register: /sys/class/<name>
    pub fn register(&'static self) {
        let _ = self.dir();
    }

    /// Linux class_unregister: remove `/sys/class/<name>`
    pub fn unregister(&self) {
        let prev = self.dir.lock().take();
        if let Some(d) = prev {
            d.remove();
        }
    }

    pub fn dir(&self) -> Arc<KNode> {
        if let Some(d) = self.dir.lock().clone() {
            return d;
        }
        let c = CLASS_DIR.get().expect("classes_init");
        let created = c
            .create_dir(self.name.as_bytes(), 0o755)
            .expect("class directory");
        let mut g = self.dir.lock();
        if let Some(existing) = g.clone() {
            drop(g);
            return existing;
        }
        *g = Some(created.clone());
        created
    }
}
