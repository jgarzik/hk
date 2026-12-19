//! Loadable AHCI 1.x SATA driver (`ahci.ko`, Linux `drivers/ata/ahci.c` and
//! `libahci.c`).
//!
//! Binds PCI class `01:06:01` (QEMU ICH9 `8086:2922`, Intel Lynx Point
//! `8086:8c02`, and any AHCI 1.x HBA) and is an HBA driver of `ata.ko`:
//! `pci.rs` the PCI driver, `ctrl.rs` the controller, `port.rs` a port and
//! its commands, `regs.rs` registers and memory layouts.

#![cfg_attr(not(test), no_std)]

#[cfg(not(test))]
mod ctrl;
#[cfg(not(test))]
mod dma;
#[cfg(not(test))]
mod pci;
#[cfg(not(test))]
mod port;
pub mod regs;

use hk_ata_abi::ata_err_flags;

use crate::regs::{hflags, port_cmd, port_irq};

pub const PCI_VENDOR_INTEL: u16 = 0x8086;
pub const PCI_CLASS_STORAGE_SATA_AHCI: u32 = 0x010601;
pub const AHCI_PCI_BAR_STANDARD: u32 = 5;
/// Intel ICH/PCH Port Control and Status (PCS) 6-port PCI config offset.
pub const INTEL_PCS_6_REG: u8 = 0x92;

/// Determine controller quirk flags from PCI `(vendor, device)` IDs
/// (matching Linux `drivers/ata/ahci.c` `ahci_pci_tbl`).
pub const fn pci_quirk_flags(vendor: u16, device: u16) -> u32 {
    if vendor == PCI_VENDOR_INTEL {
        match device {
            // Intel Lynx Point (8c02/8c03, Dell OptiPlex 3020) & PCH 8/9/100/200 series
            0x8c02 | 0x8c03 | 0x8c82 | 0x8c83 | 0x9c02 | 0x9c03 | 0x9c82 | 0x9c83 | 0xa102
            | 0xa103 | 0xa182 | 0xa202 | 0xa282 => hflags::INTEL_PCS_QUIRK,
            _ => hflags::NONE,
        }
    } else if vendor == 0x197b {
        // JMicron 36x controllers report spurious IF_ERR on device errors
        hflags::IGN_IRQ_IF_ERR
    } else if vendor == 0x144d && matches!(device, 0x1600 | 0xa800) {
        // Samsung SSDs in MacBooks: NCQ times out with MSI
        hflags::NO_MSI
    } else {
        hflags::NONE
    }
}

/// Whether to ask for an interrupt vector per port (Linux ahci_init_irq)
pub const fn wants_port_irqs(nr_ports: usize, ctrl_hflags: u32) -> bool {
    nr_ports > 1 && (ctrl_hflags & hflags::NO_MSI) == 0
}

/// Map AHCI `PxIS` error bits to `hk-ata-abi` error flags, applying controller
/// quirks (`AHCI_HFLAG_IGN_IRQ_IF_ERR`).
pub const fn classify_port_irq_error(mut px_is: u32, ctrl_hflags: u32) -> u32 {
    if (ctrl_hflags & hflags::IGN_IRQ_IF_ERR) != 0 {
        px_is &= !port_irq::IF_ERR;
    }
    let mut flags = ata_err_flags::OK;
    if (px_is & port_irq::TF_ERR) != 0 {
        flags |= ata_err_flags::DEV;
    }
    if (px_is & (port_irq::HBUS_ERR | port_irq::HBUS_DATA_ERR)) != 0 {
        flags |= ata_err_flags::HBUS;
    }
    if (px_is & (port_irq::IF_ERR | port_irq::UNK_FIS | port_irq::BAD_PMP)) != 0 {
        flags |= ata_err_flags::IF_ERR;
    }
    if (px_is & (port_irq::CONNECT | port_irq::PHYRDY)) != 0 {
        flags |= ata_err_flags::LINK_DOWN;
    }
    if flags == ata_err_flags::OK && (px_is & port_irq::ERROR) != 0 {
        flags = ata_err_flags::DEV;
    }
    flags
}

/// Whether a port whose `PxCMD` reads `px_cmd` does no DMA: its command and
/// FIS engines are off and have stopped, or the device is gone (all ones)
pub const fn port_dma_idle(px_cmd: u32) -> bool {
    const ON: u32 = port_cmd::ST | port_cmd::CR | port_cmd::FRE | port_cmd::FR;
    px_cmd == u32::MAX || px_cmd & ON == 0
}

/// Compute the controller's DMA mask from `HOST_CAP.S64A` and quirk flags.
pub const fn ahci_dma_mask(cap_val: u32, ctrl_hflags: u32) -> u64 {
    if (cap_val & crate::regs::cap::S64A) != 0 && (ctrl_hflags & hflags::ONLY_32BIT) == 0 {
        u64::MAX
    } else {
        0xFFFF_FFFFu64
    }
}

/// Round a transfer byte length up to AHCI's even-byte PRDT requirement,
/// returning `None` on `usize` overflow.
pub const fn prdt_even_len(byte_len: usize) -> Option<usize> {
    match byte_len.checked_add(1) {
        Some(v) => Some(v & !1),
        None => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::regs::cap;

    #[test]
    fn pci_quirks() {
        // QEMU ICH9 AHCI
        assert_eq!(pci_quirk_flags(PCI_VENDOR_INTEL, 0x2922), hflags::NONE);
        // Intel Lynx Point (Dell OptiPlex 3020)
        assert_eq!(
            pci_quirk_flags(PCI_VENDOR_INTEL, 0x8c02),
            hflags::INTEL_PCS_QUIRK
        );
        // Samsung in MacBooks
        assert_eq!(pci_quirk_flags(0x144d, 0xa800), hflags::NO_MSI);
        // JMicron
        assert_eq!(pci_quirk_flags(0x197b, 0x2363), hflags::IGN_IRQ_IF_ERR);
    }

    #[test]
    fn port_dma() {
        assert!(port_dma_idle(0));
        assert!(port_dma_idle(port_cmd::POD | port_cmd::SUD));
        for on in [port_cmd::ST, port_cmd::CR, port_cmd::FRE, port_cmd::FR] {
            assert!(!port_dma_idle(port_cmd::POD | on));
        }
        // Unplugged
        assert!(port_dma_idle(u32::MAX));
    }

    #[test]
    fn port_irqs() {
        assert!(wants_port_irqs(6, hflags::NONE));
        assert!(!wants_port_irqs(1, hflags::NONE));
        assert!(!wants_port_irqs(6, hflags::NO_MSI));
    }

    #[test]
    fn ahci_helpers() {
        assert_eq!(ahci_dma_mask(cap::S64A, hflags::NONE), u64::MAX);
        assert_eq!(ahci_dma_mask(cap::S64A, hflags::ONLY_32BIT), 0xFFFF_FFFFu64);
        assert_eq!(ahci_dma_mask(0, hflags::NONE), u64::from(u32::MAX));

        assert_eq!(prdt_even_len(0), Some(0));
        assert_eq!(prdt_even_len(1), Some(2));
        assert_eq!(prdt_even_len(512), Some(512));
        assert_eq!(prdt_even_len(513), Some(514));
        assert_eq!(prdt_even_len(usize::MAX), None);

        assert_eq!(
            classify_port_irq_error(port_irq::TF_ERR, hflags::NONE),
            ata_err_flags::DEV
        );
        assert_eq!(
            classify_port_irq_error(port_irq::TF_ERR | port_irq::IF_ERR, hflags::IGN_IRQ_IF_ERR),
            ata_err_flags::DEV
        );
        assert_eq!(
            classify_port_irq_error(port_irq::HBUS_ERR, hflags::NONE),
            ata_err_flags::HBUS
        );
        assert_eq!(
            classify_port_irq_error(port_irq::CONNECT, hflags::NONE),
            ata_err_flags::LINK_DOWN
        );
    }
}
