//! x86-64 I/O port access
//!
//! A port write can reach anything (PCI configuration, the interrupt
//! controllers, a DMA controller), so the IN and OUT instructions are
//! `unsafe` fns. A driver owns its ports as a [`PortRange`], made once
//! by an `unsafe` constructor as an MMIO window is (`mm::pgtable::mmio::IoMem`);
//! its reads and writes are safe and stay inside the range.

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
    /// driver's own. A range whose registers can break memory safety
    /// (PCI configuration) stays private to the code that upholds it.
    pub const unsafe fn new(base: u16, len: u16) -> Self {
        assert!(base as u32 + len as u32 <= 0x1_0000);
        Self { base, len }
    }

    /// The port of the `width`-byte register at `off`
    #[inline]
    fn port(self, off: u16, width: u16) -> u16 {
        assert!(
            off < self.len && width <= self.len - off,
            "port {off:#x}+{width} outside its range"
        );
        self.base + off
    }

    /// Read the byte register at `off`
    #[inline]
    pub fn inb(self, off: u16) -> u8 {
        // SAFETY: a port of the range (checked), which `new`'s caller owns
        unsafe { inb(self.port(off, 1)) }
    }

    /// Write the byte register at `off`
    #[inline]
    pub fn outb(self, off: u16, value: u8) {
        // SAFETY: as `inb`
        unsafe { outb(self.port(off, 1), value) }
    }

    /// Read the 16-bit register at `off`
    #[inline]
    pub fn inw(self, off: u16) -> u16 {
        // SAFETY: as `inb`
        unsafe { inw(self.port(off, 2)) }
    }

    /// Write the 16-bit register at `off`
    #[inline]
    pub fn outw(self, off: u16, value: u16) {
        // SAFETY: as `inb`
        unsafe { outw(self.port(off, 2), value) }
    }

    /// Read the 32-bit register at `off`
    #[inline]
    pub fn inl(self, off: u16) -> u32 {
        // SAFETY: as `inb`
        unsafe { inl(self.port(off, 4)) }
    }

    /// Write the 32-bit register at `off`
    #[inline]
    pub fn outl(self, off: u16, value: u32) {
        // SAFETY: as `inb`
        unsafe { outl(self.port(off, 4), value) }
    }
}

/// Write a byte to an I/O port
///
/// # Safety
/// `port` belongs to a device the caller drives, and the access does
/// not break memory safety (see [`PortRange::new`]).
#[inline]
pub unsafe fn outb(port: u16, value: u8) {
    // SAFETY: the caller's port (its contract); one write of one byte
    unsafe {
        ::core::arch::asm!(
            "out dx, al",
            in("dx") port,
            in("al") value,
            options(nostack, preserves_flags)
        );
    }
}

/// Read a byte from an I/O port
///
/// # Safety
/// `port` belongs to a device the caller drives, and the access does
/// not break memory safety (see [`PortRange::new`]).
#[inline]
pub unsafe fn inb(port: u16) -> u8 {
    let value: u8;
    // SAFETY: the caller's port (its contract); one read of one byte
    unsafe {
        ::core::arch::asm!(
            "in al, dx",
            in("dx") port,
            out("al") value,
            options(nostack, preserves_flags)
        );
    }
    value
}

/// Write a 16-bit word to an I/O port
///
/// # Safety
/// `port` belongs to a device the caller drives, and the access does
/// not break memory safety (see [`PortRange::new`]).
#[inline]
pub unsafe fn outw(port: u16, value: u16) {
    // SAFETY: the caller's port (its contract); one write of 16 bits
    unsafe {
        ::core::arch::asm!(
            "out dx, ax",
            in("dx") port,
            in("ax") value,
            options(nostack, preserves_flags)
        );
    }
}

/// Read a 16-bit word from an I/O port
///
/// # Safety
/// `port` belongs to a device the caller drives, and the access does
/// not break memory safety (see [`PortRange::new`]).
#[inline]
pub unsafe fn inw(port: u16) -> u16 {
    let value: u16;
    // SAFETY: the caller's port (its contract); one read of 16 bits
    unsafe {
        ::core::arch::asm!(
            "in ax, dx",
            in("dx") port,
            out("ax") value,
            options(nostack, preserves_flags)
        );
    }
    value
}

/// Write a 32-bit dword to an I/O port
///
/// # Safety
/// `port` belongs to a device the caller drives, and the access does
/// not break memory safety (see [`PortRange::new`]).
#[inline]
pub unsafe fn outl(port: u16, value: u32) {
    // SAFETY: the caller's port (its contract); one write of 32 bits
    unsafe {
        ::core::arch::asm!(
            "out dx, eax",
            in("dx") port,
            in("eax") value,
            options(nostack, preserves_flags)
        );
    }
}

/// Read a 32-bit dword from an I/O port
///
/// # Safety
/// `port` belongs to a device the caller drives, and the access does
/// not break memory safety (see [`PortRange::new`]).
#[inline]
pub unsafe fn inl(port: u16) -> u32 {
    let value: u32;
    // SAFETY: the caller's port (its contract); one read of 32 bits
    unsafe {
        ::core::arch::asm!(
            "in eax, dx",
            in("dx") port,
            out("eax") value,
            options(nostack, preserves_flags)
        );
    }
    value
}

/// Small delay by doing I/O to unused port
#[inline]
pub fn io_wait() {
    // SAFETY: port 0x80 is the POST code latch: a write to it does
    // nothing but take the bus cycle (Linux native_io_delay)
    unsafe { outb(0x80, 0) };
}

#[cfg(test)]
mod tests {
    use super::PortRange;

    /// A UART's eight ports
    fn uart() -> PortRange {
        // SAFETY: no port is accessed: only `port` is called
        unsafe { PortRange::new(0x3f8, 8) }
    }

    #[test]
    fn registers_inside_the_range() {
        assert_eq!(uart().port(0, 1), 0x3f8);
        assert_eq!(uart().port(7, 1), 0x3ff);
        assert_eq!(uart().port(4, 4), 0x3fc);
    }

    #[test]
    #[should_panic(expected = "outside its range")]
    fn byte_past_the_end() {
        uart().port(8, 1);
    }

    #[test]
    #[should_panic(expected = "outside its range")]
    fn word_across_the_end() {
        uart().port(7, 2);
    }
}
