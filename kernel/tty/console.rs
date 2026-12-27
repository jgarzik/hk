//! TTY-backed kernel console adapter and `/sys/class/tty/console/active`.

use alloc::sync::Arc;

use crate::fs::filesystems::kernfs::KNode;
use crate::fs::seq_file::SeqBuf;
use crate::printk::console::ConsoleDriver;

use super::core::Tty;

/// Wrapper implementing [`ConsoleDriver`] for an [`Arc<Tty>`] (used by loadable
/// module TTY consoles such as `ttyUSB0` and unit tests).
pub struct TtyConsole(pub Arc<Tty>);

impl ConsoleDriver for TtyConsole {
    fn name(&self) -> &str {
        self.0.name()
    }

    fn write(&self, data: &[u8]) {
        self.0.driver.console_write(data);
    }

    fn flush(&self) {
        self.0.driver.flush();
    }

    fn kick(&self) {
        self.0.driver.console_kick();
    }

    fn tty(&self) -> Option<Arc<Tty>> {
        Some(self.0.clone())
    }
}

/// `/sys/class/tty/console/active` (`spin::Once`, set at boot).
static CONS_ACTIVE: spin::Once<Arc<KNode>> = spin::Once::new();

/// Record `/sys/class/tty/console/active` during `init_tty_chardevs`.
pub(super) fn set_console_active(node: Arc<KNode>) {
    CONS_ACTIVE.call_once(|| node);
}

/// Linux `show_cons_active`: the enabled consoles' ttys, last registered first.
pub(super) fn show_cons_active(out: &mut SeqBuf) {
    let ttys = crate::printk::console::console_ttys();
    let mut first = true;
    for t in ttys.iter().rev().flatten() {
        if !first {
            let _ = out.write_bytes(b" ");
        }
        let _ = out.write_bytes(t.name().as_bytes());
        first = false;
    }
    let _ = out.write_bytes(b"\n");
}

/// The console list changed: wake pollers of `console/active` (Linux
/// `sysfs_notify` in `register_console`/`unregister_console`).
pub fn console_active_changed() {
    if let Some(a) = CONS_ACTIVE.get() {
        a.notify();
    }
}
