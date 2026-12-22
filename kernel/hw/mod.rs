//! Hardware: early platform/bus/console support that touches chips directly
//! (PCI, ACPI, MMIO, DMA, early serial). Hardware device drivers live
//! unconditionally in loadable `.ko` modules under `modules/`.

#[cfg_attr(
    all(not(test), not(target_arch = "x86_64")),
    expect(dead_code, reason = "ACPI is x86-64 only")
)]
pub mod acpi;
pub mod dma;
pub mod mmio;
pub mod pci;
#[cfg(target_arch = "x86_64")]
pub mod serial;
pub mod swiotlb;
