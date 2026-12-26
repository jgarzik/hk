//! PCI configuration access through I/O ports CF8/CFC (PCI Local Bus
//! configuration mechanism #1; Linux arch/x86/pci/direct.c)
//!
//! Locking: `PCI_LOCK` (Linux pci_lock), an `IrqSpinlock` leaf around
//! each address/data pair.

use super::io::PortRange;
use crate::hw::pci::PciConfigAccess;

/// PCI configuration address port (CF8, 32 bits wide) and data port
/// (CFC..CFF). Private: configuration writes reach BARs and bus
/// mastering, and only `PciConfigAccess` hands them out
// SAFETY: the conf1 ports; this file is their only user (a byte write
// to CF9 is the chipset's reset control, `power.rs`, which the address
// port's 32-bit accesses do not touch)
const CONF1: PortRange = unsafe { PortRange::new(0x0CF8, 8) };
const PCI_CONFIG_ADDR: u16 = 0;
const PCI_CONFIG_DATA: u16 = 4;

/// The port I/O accessor (installed by `hw::pci::init_config`)
pub static PORT_IO: PortIoConfigAccess = PortIoConfigAccess;

/// Port I/O based PCI config access (x86 legacy)
///
/// Uses CF8/CFC port I/O mechanism for PCI configuration space access.
pub struct PortIoConfigAccess;

impl PortIoConfigAccess {
    /// Encode BDF + offset into config address
    #[inline]
    fn encode_addr(bus: u8, dev: u8, func: u8, offset: u8) -> u32 {
        0x8000_0000
            | (u32::from(bus) << 16)
            | (u32::from(dev) << 11)
            | (u32::from(func) << 8)
            | (u32::from(offset) & 0xFC)
    }
}

/// Serializes the CF8 address / CFC data pair (Linux pci_lock): another
/// CPU's access between the two would redirect this one
static PCI_LOCK: crate::sync::IrqSpinlock<()> = crate::sync::IrqSpinlock::new(());

impl PortIoConfigAccess {
    /// Select the register; the data port then reads/writes it, at
    /// CFC + the offset's low bits for a byte or word (returned as the
    /// offset into `CONF1`)
    fn select(bus: u8, dev: u8, func: u8, offset: u8) -> u16 {
        CONF1.outl(PCI_CONFIG_ADDR, Self::encode_addr(bus, dev, func, offset));
        PCI_CONFIG_DATA + u16::from(offset & 3)
    }
}

impl PciConfigAccess for PortIoConfigAccess {
    fn read32(&self, bus: u8, dev: u8, func: u8, offset: u8) -> u32 {
        let _g = PCI_LOCK.lock();
        CONF1.inl(Self::select(bus, dev, func, offset & 0xFC))
    }

    fn write32(&self, bus: u8, dev: u8, func: u8, offset: u8, val: u32) {
        let _g = PCI_LOCK.lock();
        CONF1.outl(Self::select(bus, dev, func, offset & 0xFC), val);
    }

    fn read16(&self, bus: u8, dev: u8, func: u8, offset: u8) -> u16 {
        let _g = PCI_LOCK.lock();
        CONF1.inw(Self::select(bus, dev, func, offset & 0xFE))
    }

    fn read8(&self, bus: u8, dev: u8, func: u8, offset: u8) -> u8 {
        let _g = PCI_LOCK.lock();
        CONF1.inb(Self::select(bus, dev, func, offset))
    }

    fn write16(&self, bus: u8, dev: u8, func: u8, offset: u8, val: u16) {
        let _g = PCI_LOCK.lock();
        CONF1.outw(Self::select(bus, dev, func, offset & 0xFE), val);
    }

    fn write8(&self, bus: u8, dev: u8, func: u8, offset: u8, val: u8) {
        let _g = PCI_LOCK.lock();
        CONF1.outb(Self::select(bus, dev, func, offset), val);
    }
}
