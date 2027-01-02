//! Kernel page table (TTBR1, swapper_pg_dir): linear map, image, devices
//!
//! Linux arm64 48-bit layout (Documentation/arch/arm64/memory.rst):
//!
//! ```text
//! 0000000000000000 - 0000ffffffffffff  user space (TTBR0, per process)
//! ffff000000000000 - ...               linear map of RAM (PAGE_OFFSET)
//! ffff800040100000 - ...               kernel image (KIMAGE_OFFSET + phys)
//! ffff800100000000 - ffff80013fffffff  vmalloc/ioremap window
//! ffff800140000000 - ffff80015fffffff  kernel stacks (mm::alloc::vmstack)
//! ffff800200000000 - ffff80023fffffff  device window (physical 0-1GB)
//! ffff800400000000 - ffff8007ffffffff  vmalloc allocations (mm::alloc::vmalloc)
//! ```
//!
//! boot.S enables the MMU on coarse boot tables (the image in 2MB
//! blocks, in TTBR0 as an identity map and in TTBR1 at both its
//! addresses; the DTB and the device window in TTBR1). `init` builds the final
//! TTBR1 tables once the heap exists (the DTB parser needs it) and
//! leaves TTBR0 with an empty table; user page tables only ever hold
//! user mappings.

use core::arch::asm;

use crate::arch::KmapOps;
use crate::mm::pgtable::swapper::{
    idx, map_image, map_ram, next, pa_symbol, swapper, swapper_phys,
};

use super::Aarch64Arch;
use super::paging::{
    AF, AP_EL1_RW, AP_RDONLY, ATTR_IDX_DEVICE, IO_BASE, IO_SIZE, KIMAGE_OFFSET, PAGE_OFFSET, PXN,
    PageTableEntry, RawPageTable, UXN, VMEMMAP_START,
};

const SZ_1G: u64 = 1 << 30;

/// RAM assumed when the DTB has no memory node (QEMU virt, -m 512M)
const DEFAULT_RAM: (u64, u64) = (0x4000_0000, 512 << 20);

impl KmapOps for Aarch64Arch {
    const KIMAGE_OFFSET: u64 = KIMAGE_OFFSET;
    const PAGE_OFFSET: u64 = PAGE_OFFSET;
    const DIRECT_SPAN: u64 = KIMAGE_OFFSET - PAGE_OFFSET;
    const DIRECT_LOW: u64 = 0;
    const DIRECT_PAGE_GRANULAR: bool = true;

    fn gb_pages() -> bool {
        true
    }

    fn mk_block(pa: u64, prot: u64) -> u64 {
        let mut n = PageTableEntry::empty();
        n.set_block(pa, prot);
        n.0
    }

    fn pte_kwrite(e: u64) -> bool {
        e & AP_RDONLY == 0
    }

    fn kmap_sync() {
        // SAFETY: barriers only (nostack): the walker sees the entry
        // before the first access
        unsafe { asm!("dsb ishst", "isb", options(nostack)) };
    }
}

/// Empty TTBR0 root for kernel threads (Linux: reserved_pg_dir)
static RESERVED: RawPageTable = RawPageTable::new();

unsafe extern "C" {
    fn __replace_ttbr1(ttbr1: u64, ttbr0: u64);
}

/// Image virtual address of a physical address inside the image
pub fn kimage_va(pa: u64) -> u64 {
    pa + KIMAGE_OFFSET
}

/// Physical address of the empty TTBR0 root
pub fn reserved_phys() -> u64 {
    pa_symbol(&raw const RESERVED as u64)
}

/// Tell memblock the RAM, and what of it is in use (Linux
/// arm64_memblock_init): before the linear map, which leaves the no-map
/// ranges out
fn memblock_init() {
    use super::dtb;
    use crate::mm::alloc::memblock::MEMBLOCK;
    let add = |base, size| MEMBLOCK.lock().add(base, size);
    if !dtb::for_each_memory(add) {
        add(DEFAULT_RAM.0, DEFAULT_RAM.1);
    }
    let (start, end) = crate::mm::pgtable::swapper::image_range();
    let initrd = dtb::extract_initramfs();
    let framebuffer = dtb::extract_simple_framebuffer();
    let mut mb = MEMBLOCK.lock();
    mb.reserve(start, end - start);
    if let Some(n) = dtb::total_size() {
        mb.reserve(dtb::boot_phys(), n as u64);
    }
    if let Some(i) = initrd {
        mb.reserve(i.start, i.end.saturating_sub(i.start));
    }
    dtb::for_each_firmware_reserved(|r| {
        let (base, end) = (r.base, r.base.saturating_add(r.size));
        if !r.nomap {
            mb.reserve(base, r.size);
            return;
        }
        match mb.mark_nomap(base, r.size) {
            Ok(()) => crate::printkln!("MEM: {base:#x}-{end:#x} no-map"),
            Err(e) => crate::printkln!("MEM: {base:#x}-{end:#x} cannot be no-map: {e:?}"),
        }
    });
    // In RAM, maybe in a no-map range, which would be refused if this
    // came first; and before the first allocation, as all in use
    if let Some(fb) = framebuffer {
        mb.reserve(fb.phys_addr, fb.size);
    }
}

/// Device window: one 1GB Device-nGnRnE block over physical 0-1GB
///
/// # Safety
/// As [`next`] for `root`.
unsafe fn map_io(root: *mut RawPageTable) {
    let attrs = AF | ATTR_IDX_DEVICE | AP_EL1_RW | PXN | UXN;
    // SAFETY: tables of `root`, which this CPU alone changes, no CPU
    // being on them yet (the caller's guarantee)
    unsafe {
        let l1 = next(root, idx(IO_BASE, 39));
        (*l1).entry_mut(idx(IO_BASE, 30)).set_block(0, attrs);
    }
    const { assert!(IO_SIZE == SZ_1G) };
}

/// Build the final TTBR1 tables and switch to them (TTBR0 gets the
/// empty table): every RAM range of the DTB goes to memblock and, except
/// what is no-map, into the linear map. Runs on the BSP, on the boot tables.
///
/// # Safety
/// Once, on the BSP, before SMP and before any user address space.
pub unsafe fn init() {
    memblock_init();
    // SAFETY: once on the BSP before SMP (this fn's contract): the
    // swapper is a boot table nothing else reaches yet, and the
    // map_* calls get it. The barrier only orders the table writes
    // (nostack). `__replace_ttbr1` is the asm routine at that linker
    // symbol with this C signature, run through its physical
    // (identity-mapped) address; the tables it installs map the
    // running image. Nothing but the page-table code uses the linear
    // map until it is complete.
    unsafe {
        let root = swapper();
        map_image();
        map_io(root);
        // vmemmap's top-level entry (filled by `map_page`)
        next(root, idx(VMEMMAP_START, 39));
        // Table writes must reach memory before the walker uses them
        asm!("dsb ishst", options(nostack));
        // The switch runs from the identity map (TTBR0), so no TTBR1
        // translation is live while TTBR1 changes (Linux:
        // cpu_replace_ttbr1)
        let f: unsafe extern "C" fn(u64, u64) =
            core::mem::transmute(pa_symbol(__replace_ttbr1 as *const () as u64));
        f(swapper_phys(), reserved_phys());
    }
    drop_idmap();
    // SAFETY: once, on the table just installed
    unsafe { map_ram() };
    crate::mm::alloc::memblock::MEMBLOCK.lock().allow_resize();
}

/// Leave the boot identity map on this CPU (APs, after reaching the
/// high half): TTBR0 gets the empty table
pub fn drop_idmap() {
    // SAFETY: TTBR0 gets the empty reserved table (the kernel runs from
    // TTBR1), then this CPU's TLB is flushed; it changes how memory is
    // reached, so no nomem (nostack: no stack use)
    unsafe {
        asm!(
            "msr ttbr0_el1, {}",
            "isb",
            "tlbi vmalle1",
            "dsb nsh",
            "isb",
            in(reg) reserved_phys(),
            options(nostack)
        );
    }
}
