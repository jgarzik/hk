//! SPARSEMEM vmemmap: per-section `struct page` mapping and PFN/physical lookup
//! (Linux `mm/sparse.c`, `mm/sparse-vmemmap.c`).

use core::sync::atomic::{AtomicU64, Ordering};

use super::page::Page;
use crate::mm::addr::{Pfn, PhysAddr};
use crate::mm::{PAGE_SHIFT, PAGE_SIZE};

/// Pfns per memory section (128MB, Linux `SECTION_SIZE_BITS` 27)
pub(in crate::mm::alloc) const SECTION_PFNS: u64 = 1 << (27 - PAGE_SHIFT);

/// Physical address bits the memory map covers (Linux x86-64
/// `MAX_PHYSMEM_BITS` 46)
const MAX_PHYS_BITS: u32 = 46;

const NR_SECTIONS: usize = 1 << (MAX_PHYS_BITS - 27);

/// Sections whose struct pages are mapped (set at boot, read lock-free)
static SECTIONS: [AtomicU64; NR_SECTIONS / 64] = [const { AtomicU64::new(0) }; NR_SECTIONS / 64];

/// Last pfn + 1 the memory map covers
const MAX_PFN: u64 = 1 << (MAX_PHYS_BITS - PAGE_SHIFT);

/// The pfn has a struct page (Linux `pfn_valid`)
#[inline]
pub fn pfn_valid(pfn: Pfn) -> bool {
    let sec = (pfn.as_u64() / SECTION_PFNS) as usize;
    sec < NR_SECTIONS && SECTIONS[sec / 64].load(Ordering::Acquire) & (1 << (sec % 64)) != 0
}

/// The struct page of `pfn`, which must be valid (checked: one bitmap
/// test keeps this safe fn from reading unmapped memory)
#[inline]
pub fn pfn_to_page(pfn: Pfn) -> &'static Page {
    assert!(pfn_valid(pfn), "pfn_to_page: invalid pfn {pfn:#x}");
    let at = crate::arch::paging::VMEMMAP_START + pfn.as_u64() * 64;
    // SAFETY: the memory map of a valid pfn's section is mapped for good
    unsafe { &*crate::util::addr::fixed::<Page>(at as usize).cast_const() }
}

/// The pfn of a struct page of the memory map (Linux `page_to_pfn`)
#[inline]
pub fn page_to_pfn(pg: &Page) -> Pfn {
    Pfn::new((core::ptr::from_ref(pg) as u64 - crate::arch::paging::VMEMMAP_START) / 64)
}

/// The struct page of the frame at `phys`, if it has one
#[inline]
pub fn phys_to_page(phys: PhysAddr) -> Option<&'static Page> {
    #[cfg(test)]
    if let Some(pg) = super::folio::test_mem::phys_to_page(phys) {
        return Some(pg);
    }
    let pfn = phys.pfn();
    pfn_valid(pfn).then(|| pfn_to_page(pfn))
}

/// Bytes of one section's struct pages: one 2MB block
const SECTION_MAP: u64 = SECTION_PFNS * 64;
const _: () = assert!(SECTION_MAP == 2 << 20 && core::mem::size_of::<Page>() == 64);

/// Fill the `len` bytes of fresh boot memory at `pa` with struct pages
fn init_pages(pa: u64, len: u64) {
    let p = crate::arch::phys_to_virt(pa).cast::<Page>();
    for i in 0..(len as usize / core::mem::size_of::<Page>()) {
        // SAFETY: fresh memory for that many struct pages
        unsafe { p.add(i).write(Page::new()) };
    }
}

/// A zeroed boot frame for the memory map's page tables
fn zeroed_frame() -> u64 {
    let pa = crate::mm::alloc::memblock::alloc(PAGE_SIZE, PAGE_SIZE);
    // SAFETY: a fresh memblock frame, reached through the direct map
    unsafe { core::ptr::write_bytes(crate::arch::phys_to_virt(pa), 0, PAGE_SIZE as usize) };
    pa
}

/// The first section after `after` (from 0 for None) that holds RAM of
/// the sorted `ranges` (Linux `for_each_present_section_nr`)
fn next_section(ranges: &[crate::mm::alloc::memblock::Range], after: Option<u64>) -> Option<u64> {
    let from = after.map_or(0, |s| s + 1);
    ranges.iter().find_map(|r| {
        let first = (r.base >> PAGE_SHIFT) / SECTION_PFNS;
        let last = (r.end >> PAGE_SHIFT).min(MAX_PFN).div_ceil(SECTION_PFNS);
        let sec = first.max(from);
        (sec < last).then_some(sec)
    })
}

/// The next RAM section of memblock after `after` (the lock is dropped
/// before the caller allocates from memblock)
fn next_ram_section(after: Option<u64>) -> Option<u64> {
    next_section(
        crate::mm::alloc::memblock::MEMBLOCK.lock().memory.ranges(),
        after,
    )
}

/// Map and initialize the struct pages of every section holding RAM
/// (Linux `sparse_init` + `memmap_init`): every page starts reserved; the
/// page allocator frees what memblock left free. Boot CPU, before SMP
/// and before memblock's free ranges are handed out.
pub fn vmemmap_init() {
    let mut cur = None;
    while let Some(sec) = next_ram_section(cur) {
        cur = Some(sec);
        let va = crate::arch::paging::VMEMMAP_START + sec * SECTION_MAP;
        // One 2MB block per section if memblock has one, else 4KB pages
        // (Linux vmemmap_populate_hugepages, falling back to
        // vmemmap_populate_basepages)
        let block = crate::mm::alloc::memblock::MEMBLOCK
            .lock()
            .alloc(SECTION_MAP, SECTION_MAP);
        if let Some(pa) = block {
            init_pages(pa, SECTION_MAP);
            // SAFETY: boot CPU, before SMP; the vmemmap range is unused
            unsafe { crate::mm::pgtable::swapper::map_pmd(va, pa, &mut zeroed_frame) };
        } else {
            for off in (0..SECTION_MAP).step_by(PAGE_SIZE as usize) {
                let pa = crate::mm::alloc::memblock::alloc(PAGE_SIZE, PAGE_SIZE);
                init_pages(pa, PAGE_SIZE);
                // SAFETY: as above
                unsafe { crate::mm::pgtable::swapper::map_page(va + off, pa, &mut zeroed_frame) };
            }
        }
        let s = sec as usize;
        SECTIONS[s / 64].fetch_or(1 << (s % 64), Ordering::Release);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every RAM section is visited once, ascending, however many there
    /// are (40GB: 320 sections; a fixed 256-entry list panicked)
    #[test]
    fn sections_of_large_memory() {
        use crate::mm::alloc::memblock::Range;
        const GB: u64 = 1 << 30;
        let ranges = [
            Range {
                base: 0x1000,
                end: 0x9f000,
            },
            Range {
                base: 1 << 20,
                end: 3 * GB,
            },
            Range {
                base: 4 * GB,
                end: 41 * GB + 4096,
            },
        ];
        let mut secs = alloc::vec::Vec::new();
        let mut cur = None;
        while let Some(s) = next_section(&ranges, cur) {
            secs.push(s);
            cur = Some(s);
        }
        // 0..24 (3GB), 32..328 (4GB..41GB) and the page past 41GB
        let want: alloc::vec::Vec<u64> = (0..24).chain(32..329).collect();
        assert_eq!(secs, want);
    }

    #[test]
    fn no_struct_page_without_memory_map() {
        assert!(!pfn_valid(Pfn::new(MAX_PFN)));
        assert!(phys_to_page(PhysAddr::new(0x1000)).is_none());
    }
}
