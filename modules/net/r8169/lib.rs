//! Loadable Realtek PCIe/PCI Gigabit Ethernet Driver (`r8169.ko`, Linux
//! `drivers/net/ethernet/realtek/r8169_main.c`).
//!
//! Targets RTL8168g/8111g (Dell OptiPlex 3020) and the broader RTL8169/8168/8101
//! family.

#![cfg_attr(not(test), no_std)]

extern crate alloc;

pub mod desc;
pub mod fw;
pub mod regs;
