//! Kernel page table (swapper_pg_dir): direct map, kernel image, vmalloc
//!
//! Linux x86-64 4-level layout (Documentation/arch/x86/x86_64/mm.rst):
//!
//! ```text
//! 0000000000000000 - 00007fffffffefff  user space (TASK_SIZE)
//! ffff888000000000 - ...               direct map of RAM (PAGE_OFFSET)
//! ffffc90000000000 - ffffc9003fffffff  vmalloc/ioremap window
//! ffffc90040000000 - ffffc9005fffffff  kernel stacks (mm::alloc::vmstack)
//! ffffc90100000000 - ffffc904ffffffff  vmalloc allocations (mm::alloc::vmalloc)
//! ffffffff80000000 - ...               kernel image (__START_KERNEL_map)
//! ```
//!
//! The kernel half (PML4 entries 256-511) is built once here and every
//! address space links the same lower-level tables (`copy_kernel_mappings`
//! copies the PML4 entries). No kernel PML4 entry is added after boot:
//! the vmalloc PDPT is preallocated, so ioremap's PD/PT changes are seen by
//! every address space (Linux: preallocate_vmalloc_pages).

use crate::arch::KmapOps;
use crate::mm::alloc::memblock::MEMBLOCK;
use crate::mm::pgtable::swapper::{
    idx, image_range, map_image, map_ram, next, swapper, swapper_phys,
};

use super::X86_64Arch;
use super::multiboot2::{self, MEMORY_AVAILABLE};
use super::paging::{
    KERNEL_MAP, PAGE_HUGE, PAGE_OFFSET, PAGE_WRITABLE, PTE_ADDR_MASK, VMALLOC_START, VMEMMAP_START,
    VMSTACK_START, phys_to_virt_table,
};

/// The first megabyte: BIOS data, EBDA, VGA memory, the AP trampoline
const LOW_MEM: u64 = 1 << 20;

impl KmapOps for X86_64Arch {
    const KIMAGE_OFFSET: u64 = KERNEL_MAP;
    const PAGE_OFFSET: u64 = PAGE_OFFSET;
    const DIRECT_SPAN: u64 = VMALLOC_START - PAGE_OFFSET;
    const DIRECT_LOW: u64 = LOW_MEM;
    const DIRECT_PAGE_GRANULAR: bool = false;

    /// CPUID 0x80000001 EDX.Page1GB
    fn gb_pages() -> bool {
        super::cpu::cpuid(0x8000_0001, 0).3 & (1 << 26) != 0
    }

    fn mk_block(pa: u64, prot: u64) -> u64 {
        (pa & PTE_ADDR_MASK) | prot | PAGE_HUGE
    }

    fn pte_kwrite(e: u64) -> bool {
        e & PAGE_WRITABLE != 0
    }
}

unsafe extern "C" {
    static boot_pml4: u8;
}

/// Tell memblock the RAM, and what of it is in use (Linux
/// e820__memblock_setup). On the boot tables, which reach the boot
/// loader's memory map.
fn memblock_init() {
    let mut mb = MEMBLOCK.lock();
    multiboot2::for_each_region(|base, len, kind| {
        if kind == MEMORY_AVAILABLE {
            mb.add(base, len);
        }
    });
    // Linux reserves it all too (arch/x86/realmode)
    mb.reserve(0, LOW_MEM);
    let (start, end) = image_range();
    mb.reserve(start, end - start);
    multiboot2::boot_ranges(|_, s, e| mb.reserve(s, e.saturating_sub(s)));
    // It may be in RAM; before the first allocation, as all in use
    if let Some(fb) = multiboot2::get_framebuffer() {
        mb.reserve(fb.phys_addr, fb.size);
    }
}

/// Build the kernel page table and switch to it, dropping the boot
/// identity map. Runs first thing on the BSP, on the boot tables.
///
/// # Safety
/// Once, on the BSP, before anything uses the direct map past 4GB.
pub unsafe fn init() {
    memblock_init();
    // SAFETY: once on the BSP (this fn's contract): the swapper is a
    // boot table nothing else reaches yet. The CR3 write switches to
    // it: it maps the running image (nostack: no stack use; memory
    // ordering kept, no nomem). Nothing but the page-table code uses
    // the direct map until it is complete.
    unsafe {
        map_image();
        next(swapper(), idx(VMALLOC_START, 39));
        next(swapper(), idx(VMEMMAP_START, 39));
        core::arch::asm!("mov cr3, {}", in(reg) swapper_phys(), options(nostack));
        map_ram();
    }
    MEMBLOCK.lock().allow_resize();
}

/// Page table for the AP trampoline: the boot table's identity map of
/// low memory plus the kernel half (the trampoline enables paging at
/// its low physical address, then jumps to the high-half entry).
/// `VMSTACK_START` shares the preallocated `VMALLOC_START` PDPT in the
/// kernel half, so AP `vmstack` boot stacks are mapped before `ap_entry`
/// switches CR3 to `swapper`.
pub fn trampoline_pgd() -> u64 {
    const {
        assert!(idx(VMSTACK_START, 39) == idx(VMALLOC_START, 39));
        assert!(idx(VMSTACK_START, 39) >= 256);
    }
    let phys = &raw const boot_pml4 as u64;
    // SAFETY: the boot PML4 (a linker symbol, reached through the
    // direct map) is used only by AP startup, which this precedes; the
    // swapper's kernel half is read only
    unsafe {
        let boot = phys_to_virt_table(phys);
        let top = swapper().cast_const();
        for i in 256..512 {
            *(*boot).entry_mut(i) = *(*top).entry(i);
        }
    }
    phys
}
