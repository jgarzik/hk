//! x86 I/O ports, backed by `hk_ioport_inb` / `hk_ioport_outb`.
//!
//! A port write can reach anything, so a driver owns its ports as a
//! [`PortRange`], made once by an `unsafe` constructor (as the kernel's
//! own `PortRange` is); its reads and writes are safe and stay inside
//! the range. On non-x86 architectures a read gives `0xff` and a write
//! does nothing.

use crate::drv_abi::{hk_ioport_inb, hk_ioport_outb};

/// A run of I/O ports its maker owns (what Linux request_region
/// grants); registers are offsets into it
#[derive(Clone, Copy)]
pub struct PortRange {
    base: u16,
    len: u16,
}

impl PortRange {
    /// Ports `base..base + len`
    ///
    /// # Safety
    /// The ports are one device's registers and the caller is that
    /// device's driver: every access through the range is the
    /// driver's own.
    pub const unsafe fn new(base: u16, len: u16) -> Self {
        assert!(base as u32 + len as u32 <= 0x1_0000);
        Self { base, len }
    }

    /// The port of the byte register at `off`
    #[inline]
    fn port(self, off: u16) -> u16 {
        assert!(off < self.len, "port {off:#x} outside its range");
        self.base + off
    }

    /// Read the byte register at `off`
    #[inline]
    pub fn inb(self, off: u16) -> u8 {
        // SAFETY: a port of the range (checked), which `new`'s caller
        // owns
        unsafe { hk_ioport_inb(self.port(off)) }
    }

    /// Write the byte register at `off`
    #[inline]
    pub fn outb(self, off: u16, val: u8) {
        // SAFETY: as `inb`
        unsafe { hk_ioport_outb(self.port(off), val) }
    }
}
