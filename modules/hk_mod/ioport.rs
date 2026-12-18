//! Safe x86 I/O port helpers backed by `hk_ioport_inb` / `hk_ioport_outb`.
//!
//! On non-x86 architectures `inb` returns `0xff` and `outb` is a no-op.

use crate::drv_abi::{hk_ioport_inb, hk_ioport_outb};

/// Read one byte from x86 I/O port `port`.
#[inline]
pub fn inb(port: u16) -> u8 {
    // SAFETY: kernel-exported port I/O helper.
    unsafe { hk_ioport_inb(port) }
}

/// Write one byte to x86 I/O port `port`.
#[inline]
pub fn outb(port: u16, val: u8) {
    // SAFETY: kernel-exported port I/O helper.
    unsafe { hk_ioport_outb(port, val) }
}
