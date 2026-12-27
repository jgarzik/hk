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
//! boot.S enables the MMU on coarse boot tables (1GB blocks: an identity
//! map of the kernel's RAM gigabyte in TTBR0, the first RAM gigabyte,
//! the image and the device window in TTBR1). `init` builds the final
//! TTBR1 tables once the heap exists (the DTB parser needs it) and
//! leaves TTBR0 with an empty table; user page tables only ever hold
//! user mappings. Boot-time tables come from a static pool.

use core::arch::asm;

use crate::arch::KmapOps;
use crate::mm::pgtable::swapper::{
    descend, ent, idx, next, pa_symbol, set_direct_end, swapper, swapper_phys,
};

use super::Aarch64Arch;
use super::paging::{
    AF, AP_EL1_RO, AP_EL1_RW, ATTR_IDX_DEVICE, ATTR_IDX_NORMAL, IO_BASE, IO_SIZE, KIMAGE_OFFSET,
    PAGE_OFFSET, PXN, PageTableEntry, RawPageTable, SH_INNER, UXN, VMEMMAP_START,
};
use crate::mm::PAGE_SIZE;

/// Page-table pages for the boot-built kernel tables
const POOL_PAGES: usize = 48;

const SZ_2M: u64 = 2 << 20;
const SZ_1G: u64 = 1 << 30;

/// RAM assumed when the DTB has no memory node (QEMU virt, -m 512M)
const DEFAULT_RAM: (u64, u64) = (0x4000_0000, 512 << 20);

impl KmapOps for Aarch64Arch {
    const KIMAGE_OFFSET: u64 = KIMAGE_OFFSET;
    const POOL_PAGES: usize = POOL_PAGES;

    fn mk_pmd(pa: u64, prot: u64) -> u64 {
        let mut n = PageTableEntry::empty();
        n.set_block(pa, prot);
        n.0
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
    static _text: u8;
    static _etext: u8;
    static _sdata: u8;
    static __kernel_start: u8;
    static __kernel_end: u8;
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

/// End of the RAM the boot tables linear-map (boot.S
/// create_boot_tables), all an early allocation can be reached in
const BOOT_MAP_END: u64 = 5 * SZ_1G;

/// The largest of 1GB, 2MB and 4KB that maps `p` without passing `end`
/// (Linux alloc_init_pud, alloc_init_cont_pmd)
fn block_size(p: u64, end: u64) -> u64 {
    [SZ_1G, SZ_2M]
        .into_iter()
        .find(|&sz| p.is_multiple_of(sz) && end - p >= sz)
        .unwrap_or(PAGE_SIZE)
}

/// A zeroed page-table page: from the pool, then from memblock (the
/// firmware decides how many ranges, and so tables, there are)
fn table_page() -> u64 {
    if let Some(pa) = crate::mm::pgtable::swapper::try_pool_page() {
        return pa;
    }
    let pa = crate::mm::alloc::memblock::alloc(PAGE_SIZE, PAGE_SIZE);
    // SAFETY: a fresh memblock frame below `BOOT_MAP_END`, which the boot
    // tables linear-map
    unsafe { core::ptr::write_bytes(crate::arch::phys_to_virt(pa), 0, PAGE_SIZE as usize) };
    pa
}

/// Linear-map RAM [p, end), exactly: what lies beside it may be no-map
/// (normal memory, never executable; Linux __map_memblock)
///
/// # Safety
/// `root` is a boot page table, during single-CPU early boot; [p, end)
/// is RAM, page aligned.
unsafe fn map_linear(root: *mut RawPageTable, mut p: u64, end: u64) {
    let attrs = AF | SH_INNER | ATTR_IDX_NORMAL | AP_EL1_RW | PXN | UXN;
    let mut table = table_page;
    while p < end {
        let va = PAGE_OFFSET + p;
        let size = block_size(p, end);
        // SAFETY: `root` and the tables `descend` returns are boot tables
        // (this fn's contract, `descend`'s), single CPU
        unsafe {
            let l1 = descend(ent(root, idx(va, 39)), &mut table);
            if size == SZ_1G {
                (*l1).entry_mut(idx(va, 30)).set_block(p, attrs);
            } else {
                let l2 = descend(ent(l1, idx(va, 30)), &mut table);
                if size == SZ_2M {
                    (*l2).entry_mut(idx(va, 21)).set_block(p, attrs);
                } else {
                    let l3 = descend(ent(l2, idx(va, 21)), &mut table);
                    (*l3).entry_mut(idx(va, 12)).set_page(p, attrs);
                }
            }
        }
        p += size;
    }
}

/// Tell memblock the RAM, and what of it is in use (Linux
/// arm64_memblock_init): before the linear map, which leaves the no-map
/// ranges out
fn memblock_init() {
    use super::dtb;
    use crate::mm::alloc::memblock::{self, MEMBLOCK};
    if !dtb::for_each_memory(memblock::add) {
        memblock::add(DEFAULT_RAM.0, DEFAULT_RAM.1);
    }
    let (start, end) = crate::mm::pgtable::swapper::image_range();
    let initrd = dtb::extract_initramfs();
    let mut mb = MEMBLOCK.lock();
    mb.set_limit(BOOT_MAP_END);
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
}

/// Map the kernel image with 4KB pages: text read-only executable,
/// rodata and the per-CPU template read-only (the template is only the
/// pristine image areas are copied from, after CPU 0's copy is made),
/// data and bss writable, neither executable (W^X)
///
/// # Safety
/// As [`next`] for `root`.
unsafe fn map_image(root: *mut RawPageTable) {
    let normal = AF | SH_INNER | ATTR_IDX_NORMAL | UXN;
    let text = &raw const _text as u64;
    let etext = &raw const _etext as u64;
    let sdata = &raw const _sdata as u64;
    let mut va = &raw const __kernel_start as u64;
    let end = &raw const __kernel_end as u64;
    while va < end {
        let attrs = if (text..etext).contains(&va) {
            normal | AP_EL1_RO
        } else if va >= sdata {
            normal | AP_EL1_RW | PXN
        } else {
            normal | AP_EL1_RO | PXN
        };
        // SAFETY: as in `map_linear`
        unsafe {
            let l1 = next(root, idx(va, 39));
            let l2 = next(l1, idx(va, 30));
            let l3 = next(l2, idx(va, 21));
            (*l3).entry_mut(idx(va, 12)).set_page(pa_symbol(va), attrs);
        }
        va += PAGE_SIZE;
    }
}

/// Device window: one 1GB Device-nGnRnE block over physical 0-1GB
///
/// # Safety
/// As [`next`] for `root`.
unsafe fn map_io(root: *mut RawPageTable) {
    let attrs = AF | ATTR_IDX_DEVICE | AP_EL1_RW | PXN | UXN;
    // SAFETY: as in `map_linear`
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
    use crate::mm::alloc::memblock::MEMBLOCK;
    memblock_init();
    // The lock is dropped for `map_linear`, which allocates tables
    let next_ram = |from| MEMBLOCK.lock().next_mapped(from);
    // SAFETY: once on the BSP before SMP (this fn's contract): the
    // swapper is a boot table nothing else reaches yet, and the
    // map_* calls get it. The barrier only orders the table writes
    // (nostack). `__replace_ttbr1` is the asm routine at that linker
    // symbol with this C signature, run through its physical
    // (identity-mapped) address; the tables it installs map the
    // running image and the linear map
    unsafe {
        let root = swapper();
        map_image(root);
        map_io(root);
        // vmemmap's top-level entry (filled by `map_page`)
        next(root, idx(VMEMMAP_START, 39));
        // Last: it may use up the pool, and only it can go on without
        let mut end = 0;
        while let Some(r) = next_ram(end) {
            map_linear(root, r.base, r.end);
            end = r.end;
        }
        set_direct_end(end);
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

#[cfg(test)]
mod tests {
    use super::*;

    /// A range is covered exactly, by the largest blocks that fit
    #[test]
    fn blocks_of_a_range() {
        let sizes = |mut p: u64, end: u64| {
            let mut v: Vec<(u64, usize)> = Vec::new();
            while p < end {
                let sz = block_size(p, end);
                match v.last_mut() {
                    Some((s, n)) if *s == sz => *n += 1,
                    _ => v.push((sz, 1)),
                }
                p += sz;
            }
            assert_eq!(p, end);
            v
        };
        assert_eq!(sizes(SZ_1G, 3 * SZ_1G), [(SZ_1G, 2)]);
        assert_eq!(
            sizes(SZ_1G - SZ_2M - 0x1000, 2 * SZ_1G + SZ_2M + 0x2000),
            [(0x1000, 1), (SZ_2M, 1), (SZ_1G, 1), (SZ_2M, 1), (0x1000, 2)]
        );
        assert_eq!(sizes(SZ_2M - 0x1000, SZ_2M + 0x1000), [(0x1000, 2)]);
        assert_eq!(sizes(SZ_2M, 2 * SZ_2M - 0x1000), [(0x1000, 511)]);
    }
}
