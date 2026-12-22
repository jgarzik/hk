//! Kernel page-table primitives behind `mm::pgtable::ioremap` (Linux
//! arch/x86/include/asm/pgtable_types.h): 4-level entries, MMIO
//! uncached (PCD|PWT)

use crate::arch::IoremapOps;

use super::X86_64Arch;
use super::paging::{
    PAGE_CACHE_DISABLE, PAGE_HUGE, PAGE_NO_EXECUTE, PAGE_PRESENT, PAGE_WRITABLE,
    PAGE_WRITE_THROUGH, PTE_ADDR_MASK,
};

impl IoremapOps for X86_64Arch {
    const PROT_KERNEL: u64 = PAGE_PRESENT | PAGE_WRITABLE | PAGE_NO_EXECUTE;
    const PROT_KERNEL_RO: u64 = PAGE_PRESENT | PAGE_NO_EXECUTE;
    const PROT_KERNEL_ROX: u64 = PAGE_PRESENT;
    const PROT_DEVICE: u64 =
        PAGE_PRESENT | PAGE_WRITABLE | PAGE_NO_EXECUTE | PAGE_CACHE_DISABLE | PAGE_WRITE_THROUGH;
    /// PAT index 1 (PWT=1, PCD=0, PAT=0) -> Write-Combining (programmed by `cpu::init_pat`)
    const PROT_WC: u64 = PAGE_PRESENT | PAGE_WRITABLE | PAGE_NO_EXECUTE | PAGE_WRITE_THROUGH;
    /// x86 caches no not-present entry
    const FLUSH_NEW: bool = false;

    fn pte_present(e: u64) -> bool {
        e & PAGE_PRESENT != 0
    }

    fn pte_is_table(e: u64) -> bool {
        e & (PAGE_PRESENT | PAGE_HUGE) == PAGE_PRESENT
    }

    fn pte_addr(e: u64) -> u64 {
        e & PTE_ADDR_MASK
    }

    fn mk_table(t: u64) -> u64 {
        t | PAGE_PRESENT | PAGE_WRITABLE
    }

    fn mk_pte(pa: u64, prot: u64) -> u64 {
        (pa & PTE_ADDR_MASK) | prot
    }

    fn verify_wc_attrs() -> Result<(), (&'static str, u64)> {
        let pat = super::msr::rdmsr(0x277);
        if ((pat >> 8) & 0xff) != 0x01 || ((pat >> 24) & 0xff) != 0x00 {
            return Err(("ioremap_wc_pat", pat));
        }
        Ok(())
    }
}
