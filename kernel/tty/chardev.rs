//! Unified TTY character-device node, open policies, and `/sys/class/tty`.
//!
//! Every TTY character device (`/dev/ttyS*`, `/dev/ttyAMA*`, `/dev/ttyUSB*`,
//! `/dev/tty`, `/dev/console`, `/dev/ptmx`, `/dev/pts/*`, `/dev/tty0`,
//! `/dev/tty1..63`) shares ONE [`CharDevice`] implementation via
//! [`TtyCharNode<P>`], parameterized only by its [`TtyOpenPolicy`].

use alloc::sync::Arc;

use crate::base::{Class, DevNode, Device, DeviceInfo, device_create};
use crate::fs::File;
use crate::fs::chardev::{CharDevice, DevId};
use crate::fs::iov_iter::{IovDest, IovSource};
use crate::io::poll::{POLLERR, PollTable};
use crate::util::error::KernelError;
use crate::util::kalloc::arc_nofail;

use super::console::{set_console_active, show_cons_active};
use super::core::Tty;
use super::redirect::{Redirect, Via};
use super::{jobctrl, pty, vt};

/// Policy defining how a TTY character device node resolves and opens its target
/// [`Tty`] (and reports its device name and owning module).
pub trait TtyOpenPolicy: Send + Sync {
    /// Character device name reported by `CharDevice::name`.
    fn name(&self) -> &str;

    /// Owning loadable module, if this device node belongs to a `.ko`.
    fn owner(&self) -> Option<Arc<crate::module::Module>> {
        None
    }

    /// Resolve the target [`Tty`] and attach `file` via [`Redirect::open`].
    fn open_tty(&self, file: &File) -> Result<(), KernelError>;
}

/// Generic TTY character device node implementing [`CharDevice`] once for all
/// TTY open policies.
pub struct TtyCharNode<P>(pub P);

impl<P: TtyOpenPolicy> CharDevice for TtyCharNode<P> {
    fn name(&self) -> &str {
        self.0.name()
    }

    fn can_poll(&self) -> bool {
        true
    }

    fn owner(&self) -> Option<Arc<crate::module::Module>> {
        self.0.owner()
    }

    fn open(&self, file: &File) -> Result<(), KernelError> {
        self.0.open_tty(file)
    }

    fn release(&self, file: &File) {
        Redirect::release(file);
    }

    fn read(&self, file: &File, to: &mut IovDest<'_>) -> Result<usize, KernelError> {
        let tty = Redirect::tty(file)?;
        CharDevice::read(&*tty, file, to)
    }

    fn write(&self, file: &File, from: &mut IovSource<'_>) -> Result<usize, KernelError> {
        let tty = Redirect::tty(file)?;
        CharDevice::write(&*tty, file, from)
    }

    fn ioctl(&self, file: &File, cmd: crate::fs::IoctlCmd, arg: u64) -> Result<i64, KernelError> {
        let tty = Redirect::tty(file)?;
        CharDevice::ioctl(&*tty, file, cmd, arg)
    }

    fn fasync(&self, file: &File, fd: i32, on: bool) -> Option<Result<(), KernelError>> {
        match Redirect::tty(file) {
            Ok(t) => CharDevice::fasync(&*t, file, fd, on),
            Err(e) => Some(Err(e)),
        }
    }

    fn poll(&self, file: &File, pt: Option<&mut PollTable<'_>>) -> u16 {
        match Redirect::tty(file) {
            Ok(t) => CharDevice::poll(&*t, file, pt),
            Err(_) => POLLERR,
        }
    }
}

/// Open policy for a fixed [`Arc<Tty>`] device node (`ttyS*`, `ttyAMA*`, `ttyUSB*`).
pub struct DirectTty(pub Arc<Tty>);

impl TtyOpenPolicy for DirectTty {
    fn name(&self) -> &str {
        self.0.name()
    }

    fn owner(&self) -> Option<Arc<crate::module::Module>> {
        self.0.owner()
    }

    fn open_tty(&self, file: &File) -> Result<(), KernelError> {
        Redirect::open(file, self.0.clone(), Via::Node)
    }
}

/// Wrap a fixed [`Arc<Tty>`] as a [`TtyCharNode`].
pub fn tty_chardev(tty: Arc<Tty>) -> TtyCharNode<DirectTty> {
    TtyCharNode(DirectTty(tty))
}

/// `/dev/tty` (5, 0): the caller's controlling terminal (Linux `tty_open_current_tty`).
///
/// Open fails with `ENXIO` without one; the file then works on that tty even
/// once the session gives it up.
struct CurrentTtyPolicy;

impl TtyOpenPolicy for CurrentTtyPolicy {
    fn name(&self) -> &str {
        "tty"
    }

    fn open_tty(&self, file: &File) -> Result<(), KernelError> {
        let tty = jobctrl::current_tty().ok_or(KernelError::NoDeviceOrAddress)?;
        Redirect::open(file, tty, Via::Current)
    }
}

/// `/dev/console` (5, 1): the tty of the first enabled console that has one
/// (Linux `console_device`).
///
/// Opening `/dev/console` never makes the target a controlling tty, and a
/// hangup leaves `/dev/console` files open (`Via::Console`).
struct ConsolePolicy;

impl TtyOpenPolicy for ConsolePolicy {
    fn name(&self) -> &str {
        "console"
    }

    fn open_tty(&self, file: &File) -> Result<(), KernelError> {
        let tty = crate::console::console_device().ok_or(KernelError::NoDevice)?;
        Redirect::open(file, tty, Via::Console)
    }
}

/// Initialize TTY character devices in the chardev registry.
///
/// Registers serial TTYs for the current architecture, `/dev/tty`,
/// `/dev/console`, `/dev/ptmx`, `/sys/class/tty`, and virtual terminals.
/// Called from `chr_dev_init()` after heap and workqueues are available.
pub fn init_tty_chardevs() {
    use crate::fs::chardev::{major, register_chardev};

    crate::console::init_null_console();
    vt::con_init();
    for tty in crate::arch::serial_ttys() {
        let _ = register_chardev(tty.dev(), arc_nofail(tty_chardev(tty.clone())));
    }

    // Register /dev/tty (major 5, minor 0) - controlling terminal
    let _ = register_chardev(
        DevId::new(major::TTYAUX, 0),
        arc_nofail(TtyCharNode(CurrentTtyPolicy)),
    );

    // Register /dev/console (major 5, minor 1) - kernel console
    let _ = register_chardev(
        DevId::new(major::TTYAUX, 1),
        arc_nofail(TtyCharNode(ConsolePolicy)),
    );

    // Register /dev/ptmx (major 5, minor 2) - Unix98 pty multiplexer
    let _ = register_chardev(
        DevId::new(major::TTYAUX, 2),
        arc_nofail(TtyCharNode(pty::PtmxPolicy)),
    );

    TTY_CLASS.call_once(|| {
        Class::register(
            "tty",
            crate::util::kalloc::box_nofail(TtyClassOps),
            false,
            None,
        )
        .expect("tty class")
    });
    for (name, minor) in [("tty", 0), ("console", 1), ("ptmx", 2)] {
        let d = device_create(DeviceInfo {
            class: Some(tty_class().clone()),
            devt: Some(DevId::new(major::TTYAUX, minor)),
            ..DeviceInfo::named(name)
        });
        if minor == 1
            && let Ok(d) = d
            && let Ok(a) = d.create_file(
                b"active",
                0o444,
                crate::fs::filesystems::kernfs::show(show_cons_active),
            )
        {
            set_console_active(a);
        }
    }
    vt::vty_init();
}

/// The class device of a port's tty, below the port's device (Linux
/// `tty_port_register_device`).
pub fn tty_register_device(tty: &Arc<Tty>, parent: &Arc<Device>) -> Option<Arc<Device>> {
    device_create(DeviceInfo {
        parent: Some(parent),
        class: Some(tty_class().clone()),
        devt: Some(tty.dev()),
        ..DeviceInfo::named(tty.name())
    })
    .ok()
}

struct TtyClassOps;

impl crate::base::ClassOps for TtyClassOps {
    fn devnode(&self, d: &Device) -> Option<DevNode> {
        tty_devnode(d)
    }
}

/// The tty class (Linux `tty_class`).
static TTY_CLASS: spin::Once<crate::base::ClassReg> = spin::Once::new();

/// Borrow the registered `/sys/class/tty` class.
pub fn tty_class() -> &'static Arc<Class> {
    TTY_CLASS.get().expect("init_tty_chardevs").class()
}

/// Linux `tty_devnode`: `/dev/tty` and `/dev/ptmx` are 0666.
fn tty_devnode(d: &Device) -> Option<DevNode> {
    let dt = d.devt?;
    if dt.major() == crate::fs::chardev::major::TTYAUX && (dt.minor() == 0 || dt.minor() == 2) {
        return Some(DevNode {
            name: alloc::string::String::from(&*d.name()),
            mode: 0o666,
        });
    }
    None
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use crate::tty::TtyDriver;
    use alloc::vec::Vec;
    use std::sync::Mutex;

    struct EchoDrv {
        written: Mutex<Vec<u8>>,
    }

    impl TtyDriver for EchoDrv {
        fn write(&self, _tty: &Tty, data: &[u8]) -> Result<usize, KernelError> {
            self.written.lock().unwrap().extend_from_slice(data);
            Ok(data.len())
        }
        fn send_xchar(&self, _tty: &Tty, _ch: u8) {}
        fn console_write(&self, _data: &[u8]) {}
    }

    #[test]
    fn tty_char_node_direct_policy_metadata_and_poll_unopened() {
        let drv = Arc::new(EchoDrv {
            written: Mutex::new(Vec::new()),
        });
        let tty = Tty::new_arc("ttyTest0", DevId::new(4, 90), drv);
        let node = tty_chardev(tty);
        assert_eq!(node.name(), "ttyTest0");
        assert!(node.can_poll());
        assert!(node.owner().is_none());

        let console_node = TtyCharNode(ConsolePolicy);
        assert_eq!(console_node.name(), "console");
        assert!(console_node.can_poll());

        let cur_node = TtyCharNode(CurrentTtyPolicy);
        assert_eq!(cur_node.name(), "tty");
        assert!(cur_node.can_poll());
    }
}
