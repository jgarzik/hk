//! Hardware: early platform/bus/console support that touches chips directly
//! (PCI, ACPI, MMIO, DMA, early serial). Hardware device drivers live
//! unconditionally in loadable `.ko` modules under `modules/`.

pub mod dma;
pub mod mmio;
pub mod pci;
pub mod swiotlb;
