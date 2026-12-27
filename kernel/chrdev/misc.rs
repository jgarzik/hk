//! Miscellaneous character device class (Linux `drivers/char/misc.c`):
//! major 10 (`MISC_MAJOR`), `/sys/class/misc`, and [`register_misc_device`].

use alloc::sync::Arc;
use spin::Once;

use crate::base::{Class, ClassOps, ClassReg, DevNode, Device, DeviceInfo, device_create};
use crate::fs::chardev::{CharDevice, DevId, DevMinor, major, register_chardev};
use crate::util::error::KernelError;
use crate::util::kalloc::box_nofail;

struct MiscClassOps;

impl ClassOps for MiscClassOps {
    fn devnode(&self, d: &Arc<Device>) -> Option<DevNode> {
        misc_devnode(d)
    }
}

/// The misc class (Linux drivers/char/misc.c misc_class)
static MISC_CLASS: Once<ClassReg> = Once::new();

fn misc_class() -> &'static Arc<Class> {
    MISC_CLASS.get().expect("register_builtin_chardevs").class()
}

fn misc_devnode(d: &Device) -> Option<DevNode> {
    let minor = d.devt?.minor();
    let mode = match minor {
        // /dev/autofs (Linux AUTOFS_MINOR = 235)
        235 => 0o600,
        _ => 0o660,
    };
    Some(DevNode {
        name: alloc::string::String::from(&*d.name()),
        mode,
    })
}

/// Register a miscellaneous character device (major 10, Linux `misc_register`),
/// creating both `/dev/<name>` and `/sys/class/misc/<name>`.
pub fn register_misc_device(
    name: &str,
    minor: DevMinor,
    dev: Arc<dyn CharDevice>,
) -> Result<(), KernelError> {
    let devt = DevId::new(major::MISC, minor);
    register_chardev(devt, dev)?;
    let _ = device_create(DeviceInfo {
        class: Some(misc_class().clone()),
        devt: Some(devt),
        ..DeviceInfo::named(name)
    });
    Ok(())
}

/// Register `/sys/class/misc`.
pub(super) fn init() {
    MISC_CLASS.call_once(|| {
        Class::register("misc", box_nofail(MiscClassOps), false, None).expect("misc class")
    });
}
