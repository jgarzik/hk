//! Kernel page-table primitives behind `mm::pgtable::ioremap` (Linux
//! arch/arm64/include/asm/pgtable.h): TTBR1 descriptors, and the
//! permanent device window over physical 0-1GB (`kmap::map_io`)

use core::arch::asm;
use core::sync::atomic::AtomicU64;

use crate::arch::IoremapOps;

use super::Aarch64Arch;
use super::paging::{
    AF, AP_EL1_RO, AP_EL1_RW, ATTR_IDX_DEVICE, ATTR_IDX_NORMAL, ATTR_IDX_NORMAL_NC, IO_BASE,
    IO_SIZE, PXN, PageTableEntry, SH_INNER, UXN, io_va,
};

impl IoremapOps for Aarch64Arch {
    const PROT_KERNEL: u64 = AF | SH_INNER | ATTR_IDX_NORMAL | AP_EL1_RW | PXN | UXN;
    const PROT_KERNEL_RO: u64 = AF | SH_INNER | ATTR_IDX_NORMAL | AP_EL1_RO | PXN | UXN;
    const PROT_KERNEL_ROX: u64 = AF | SH_INNER | ATTR_IDX_NORMAL | AP_EL1_RO | UXN;
    const PROT_DEVICE: u64 = AF | SH_INNER | ATTR_IDX_DEVICE | AP_EL1_RW | PXN | UXN;
    /// Normal Non-Cacheable (MT_NORMAL_NC, MAIR Attr2 = 0x44) for write-combining MMIO
    const PROT_WC: u64 = AF | SH_INNER | ATTR_IDX_NORMAL_NC | AP_EL1_RW | PXN | UXN;
    const FLUSH_NEW: bool = true;

    fn pte_present(e: u64) -> bool {
        PageTableEntry(e).is_valid()
    }

    fn pte_is_table(e: u64) -> bool {
        PageTableEntry(e).is_table()
    }

    fn pte_addr(e: u64) -> u64 {
        PageTableEntry(e).addr()
    }

    fn mk_table(t: u64) -> u64 {
        let mut n = PageTableEntry::empty();
        n.set_table(t);
        n.0
    }

    fn mk_pte(pa: u64, prot: u64) -> u64 {
        let mut n = PageTableEntry::empty();
        n.set_page(pa, prot);
        n.0
    }

    /// Clean the entry to the point of unification, then a barrier
    fn sync_pte(e: &AtomicU64) {
        let addr = e.as_ptr().addr();
        // SAFETY: a cache clean by VA of a live table entry, and a
        // barrier: no Rust-visible memory changes (nostack: no stack use)
        unsafe { asm!("dc cvau, {}", "dsb ish", in(reg) addr, options(nostack)) };
    }

    fn sync_icache(va: *const u8, len: usize) {
        super::cache::clean_inval_pou(va, len);
    }

    /// The device window maps physical 0-1GB
    fn io_window(phys: u64, size: u64) -> Option<u64> {
        (phys + size <= IO_SIZE).then(|| io_va(phys))
    }

    fn in_io_window(va: u64) -> bool {
        (IO_BASE..IO_BASE + IO_SIZE).contains(&va)
    }

    fn verify_wc_attrs() -> Result<(), (&'static str, u64)> {
        let mair: u64;
        // SAFETY: reading MAIR_EL1 at EL1 has no side effects.
        unsafe { asm!("mrs {}, mair_el1", out(reg) mair, options(nostack)) };
        if ((mair >> 16) & 0xff) != 0x44 {
            return Err(("ioremap_wc_mair", mair));
        }
        Ok(())
    }
}
