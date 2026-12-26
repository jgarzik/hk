//! Device classes (Linux drivers/base/class.c): /sys/class/<name>
//! holds a link to each device of the class.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;

use spin::Once;

use super::core::{DevNode, Device};
use crate::fs::KernelError;
use crate::fs::filesystems::kernfs::KNode;
use crate::fs::filesystems::kernfs::sysfs;
use crate::module::Module;
use crate::sync::Spinlock;
use crate::util::kalloc::{try_arc, try_arc_str};

static CLASS_DIR: Once<Arc<KNode>> = Once::new();

/// Linux classes_init: /sys/class
pub fn classes_init() {
    CLASS_DIR.call_once(|| sysfs::top_dir(b"class"));
}

/// Class-specific callbacks (Linux `class->devnode`, `class->dev_uevent`).
pub trait ClassOps: Send + Sync {
    /// Device node name and mode (Linux `class->devnode`).
    fn devnode(&self, _dev: &Arc<Device>) -> Option<DevNode> {
        None
    }

    /// Class variables of a device's uevents (Linux `class->dev_uevent`).
    fn uevent(&self, _dev: &Arc<Device>, _env: &mut Vec<Vec<u8>>) {}
}

/// Default no-op [`ClassOps`] for classes without custom `devnode` or `uevent`.
pub struct NoopClassOps;

impl ClassOps for NoopClassOps {}

/// A device class (Linux struct class)
pub struct Class {
    pub name: Arc<str>,
    ops: Box<dyn ClassOps>,
    /// Devices are block devices (/sys/dev/block)
    pub blk: bool,
    /// Owning `.ko` module (declared after `ops` so `ops` drops before module text unmaps).
    _owner: Option<Arc<Module>>,
    dir: Spinlock<Option<Arc<KNode>>>,
}

/// RAII registration guard for a [`Class`]; dropping unregisters `/sys/class/<name>`.
pub struct ClassReg(Option<Arc<Class>>);

impl ClassReg {
    /// Borrow the registered class.
    pub fn class(&self) -> &Arc<Class> {
        self.0.as_ref().expect("ClassReg active")
    }

    /// Transfer registration ownership into a raw `*mut Class` for FFI handles.
    pub fn into_raw(mut self) -> *mut Class {
        Arc::into_raw(self.0.take().expect("ClassReg active")).cast_mut()
    }

    /// Reclaim a `ClassReg` previously converted with [`Self::into_raw`].
    ///
    /// # Safety
    /// `ptr` must have been returned by [`Self::into_raw`] and not yet reclaimed.
    pub unsafe fn from_raw(ptr: *mut Class) -> Self {
        // SAFETY: caller guarantees `ptr` came from `ClassReg::into_raw`.
        Self(Some(unsafe { Arc::from_raw(ptr) }))
    }
}

impl Drop for ClassReg {
    fn drop(&mut self) {
        if let Some(cls) = self.0.take() {
            cls.unregister();
        }
    }
}

impl Class {
    /// Allocate and register a class under `/sys/class/<name>` (Linux `class_register`).
    pub fn register(
        name: &str,
        ops: Box<dyn ClassOps>,
        blk: bool,
        owner: Option<Arc<Module>>,
    ) -> Result<ClassReg, KernelError> {
        let name = try_arc_str(name)?;
        let root = CLASS_DIR.get().expect("classes_init");
        let dir = root.create_dir(name.as_bytes(), 0o755)?;
        let cls = match try_arc(Self {
            name,
            ops,
            blk,
            _owner: owner,
            dir: Spinlock::new(Some(dir.clone())),
        }) {
            Ok(c) => c,
            Err(e) => {
                dir.remove();
                return Err(e);
            }
        };
        Ok(ClassReg(Some(cls)))
    }

    /// Linux class_unregister: remove `/sys/class/<name>`
    pub fn unregister(&self) {
        let prev = self.dir.lock().take();
        if let Some(d) = prev {
            d.remove();
        }
    }

    /// `/sys/class/<name>` if still registered.
    pub fn try_dir(&self) -> Option<Arc<KNode>> {
        self.dir.lock().clone()
    }

    /// Compute the devtmpfs node name and mode for `dev` (Linux `class->devnode`).
    pub fn devnode(&self, dev: &Arc<Device>) -> Option<DevNode> {
        self.ops.devnode(dev)
    }

    /// Append class-specific uevent variables for `dev`.
    pub fn uevent(&self, dev: &Arc<Device>, env: &mut Vec<Vec<u8>>) {
        self.ops.uevent(dev, env);
    }
}
