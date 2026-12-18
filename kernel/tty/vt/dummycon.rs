//! Dummy console renderer (`dummycon`, Linux `drivers/video/console/dummycon.c`).
//!
//! Provides an 80x25 off-screen VT backend when no VGA or framebuffer renderer
//! is attached (such as headless arm64 QEMU virt, matching Linux `DUMMY_CONSOLE=y`).

use super::consw::Consw;
use super::vc::VcState;

/// Default dummycon columns (Linux `CONFIG_DUMMY_CONSOLE_COLUMNS`).
pub const DUMMY_COLS: usize = 80;
/// Default dummycon rows (Linux `CONFIG_DUMMY_CONSOLE_ROWS`).
pub const DUMMY_ROWS: usize = 25;

/// Headless no-op console renderer.
pub struct DummyCon;

/// Global dummy console driver instance.
pub static DUMMY_CON: DummyCon = DummyCon;

impl Consw for DummyCon {
    fn name(&self) -> &'static str {
        "dummy device"
    }

    fn con_init(&self, vc: &mut VcState, init: bool) {
        vc.can_do_color = true;
        if init {
            vc.cols = DUMMY_COLS;
            vc.rows = DUMMY_ROWS;
        }
    }
}
