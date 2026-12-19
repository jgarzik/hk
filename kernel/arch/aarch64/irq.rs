//! Device IRQ lines of the GICv3: shared peripheral interrupts and ITS LPIs
//! (`crate::irq` keeps the handler table)
//!
//! ARM GIC interrupt number ranges:
//! - SGI (Software Generated Interrupts): 0-15 (used for IPIs)
//! - PPI (Private Peripheral Interrupts): 16-31 (per-CPU, e.g., timer)
//! - SPI (Shared Peripheral Interrupts): 32-1019 (shared across CPUs)
//! - LPI (Locality-specific Peripheral Interrupts via GICv3 ITS): kernel IRQs
//!   from 1024, above every SPI, mapped 1-to-1 to hardware LPI INTIDs from
//!   8192

use super::{Aarch64Arch, gic, gic_its};
use crate::arch::IrqChipOps;

impl IrqChipOps for Aarch64Arch {
    const FIRST_IRQ: u32 = 32;
    const NR_IRQS: usize =
        (gic_its::FIRST_LPI_IRQ - Self::FIRST_IRQ) as usize + gic_its::NR_LPI_IRQS;

    fn irq_unmask(irq: u32) {
        if irq < gic_its::FIRST_LPI_IRQ {
            gic::enable_spi(irq);
        } else {
            gic_its::set_lpi_enabled(irq, true);
        }
    }

    fn irq_mask(irq: u32) {
        if irq < gic_its::FIRST_LPI_IRQ {
            gic::disable_spi(irq);
        } else {
            gic_its::set_lpi_enabled(irq, false);
        }
    }

    /// The host bridge's DT `interrupt-map`, else the QEMU virt swizzle
    fn pci_intx_irq(bus: u8, device: u8, function: u8, pin: u8, _line: u8) -> Option<u32> {
        super::pci_irq::intx_to_intid(bus, device, function, pin)
    }

    /// Allocate one GICv3 ITS LPI aimed at `cpu` (default DeviceID 0); `None`
    /// when no ITS node is present in the DTB.
    fn msi_alloc(cpu: u32) -> Option<(u32, crate::irq::MsiMsg)> {
        let mut irq = [0u32; 1];
        let msg = gic_its::alloc_msi(0, cpu, 1, &mut irq)?;
        Some((irq[0], msg))
    }

    /// Allocate `count` contiguous GICv3 ITS LPIs for PCI Requester ID `dev_id`
    /// aimed at `cpu`; `None` when no ITS is active (graceful INTx fallback).
    fn msi_alloc_dev(
        dev_id: u32,
        cpu: u32,
        count: usize,
        irqs_out: &mut [u32],
    ) -> Option<crate::irq::MsiMsg> {
        gic_its::alloc_msi(dev_id, cpu, count, irqs_out)
    }

    fn msi_free(irq: u32) {
        gic_its::free_msi(irq);
    }

    fn irq_chip(irq: u32) -> crate::irq::ChipInfo {
        // LPIs are edge triggered, SPIs as the device tree says
        let (name, hwirq, flow) = match irq.checked_sub(gic_its::FIRST_LPI_IRQ) {
            Some(i) => ("ITS-MSI", gic_its::LPI_BASE_INTID + i, " Edge"),
            None if gic::is_edge(irq) => ("GICv3", irq, " Edge"),
            None => ("GICv3", irq, " Level"),
        };
        crate::irq::ChipInfo { name, hwirq, flow }
    }
}
