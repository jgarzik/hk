//! Loadable Generic AHCI 1.x SATA HBA Library (`libahci.ko`, Linux
//! `drivers/ata/libahci.c`).
//!
//! Implements AHCI 1.0–1.3.1 host controller initialization (BIOS/OS handoff
//! `BOHC`, HBA reset, `GHC_AE`/`GHC_IE`, `CAP`/`PI` discovery), per-port
//! coherent DMA (`PxCLB`, `PxFB`, Command Table + PRDT scatter-gather),
//! COMRESET / PHY link detection, IRQ-driven command submission with timeout
//! and `TFES` engine-kick recovery, and clean `rmmod` stop-engine teardown.

#![cfg_attr(not(test), no_std)]

#[cfg(not(test))]
mod ctrl;
#[cfg(not(test))]
mod dma;
#[cfg(not(test))]
mod port;

use hk_ata_abi::ahci::{hflags, port_irq};
use hk_ata_abi::ata_err_flags;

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

/// Compute the controller's DMA mask from `HOST_CAP.S64A` and quirk flags.
pub const fn ahci_dma_mask(cap_val: u32, ctrl_hflags: u32) -> u64 {
    if (cap_val & hk_ata_abi::ahci::cap::S64A) != 0 && (ctrl_hflags & hflags::ONLY_32BIT) == 0 {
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

#[cfg(not(test))]
mod ko {
    extern "C" fn libahci_init() -> i32 {
        hk_mod::printkln!("libahci: generic AHCI 1.x library initialized");
        0
    }

    extern "C" fn libahci_exit() {
        hk_mod::printkln!("libahci: unloaded");
    }

    hk_mod::define_module! {
        name: "libahci",
        license: "MIT",
        description: "Generic AHCI 1.x SATA Host Bus Adapter library",
        init: libahci_init,
        exit: Some(libahci_exit),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hk_ata_abi::ahci::cap;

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
