//! Loadable NVMe PCIe Host Driver (`nvme.ko`, Linux
//! `drivers/nvme/host/{core.c,pci.c}`).
//!
//! Protocol types, register definitions, Identify parsers, and PRP builders live
//! in `regs`, `proto`, and `prp` so they are unit-tested on the host.

#![cfg_attr(not(test), no_std)]

extern crate alloc;

#[cfg(not(test))]
mod driver;
pub mod proto;
pub mod prp;
pub mod regs;

/// PCI class/subclass/prog-if for NVMe (`01:08:02`, `PCI_CLASS_STORAGE_EXPRESS`).
pub const PCI_CLASS_STORAGE_NVME: u32 = 0x010802;

#[cfg(test)]
mod tests;
