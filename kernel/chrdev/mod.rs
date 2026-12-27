//! Built-in character device drivers (Linux `drivers/char/`).
//!
//! - [`mem`]: `/dev/null`, `/dev/zero`, `/dev/full`, `/dev/random`,
//!   `/dev/urandom`, `/dev/kmsg`, and `/sys/class/mem` (Linux `drivers/char/mem.c`)
//! - [`misc`]: `/sys/class/misc` and `register_misc_device` (Linux `drivers/char/misc.c`)

pub mod mem;
pub mod misc;

/// Register the built-in character devices, `/sys/class/mem`, `/sys/class/misc`,
/// and `/dev/autofs` (Linux `chr_dev_init`).
pub fn register_builtin_chardevs() {
    mem::init();
    misc::init();
    crate::fs::filesystems::autofs::init_autofs_dev();
}
