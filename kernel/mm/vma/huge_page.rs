//! Transparent Huge Page (THP) support
//!
//! Provides 2MB huge page allocation and mapping for anonymous mappings.
//! This module contains cross-platform utilities used by both x86-64 and aarch64
//! page fault handlers.

use crate::mm::pgtable::Pmd;
use crate::mm::pgtable::ptl::PtLock;
use crate::mm::{PAGE_SHIFT, PAGE_SIZE};
use crate::util::error::KernelError;

/// 2MB huge page size
pub const HUGE_PAGE_SIZE: u64 = 2 * 1024 * 1024;

/// 2MB alignment mask (for addr & HUGE_PAGE_MASK == offset within huge page)
pub const HUGE_PAGE_MASK: u64 = HUGE_PAGE_SIZE - 1;

/// Number of 4KB pages in a 2MB huge page
pub const PAGES_PER_HUGE_PAGE: usize = 512;

/// Round down to 2MB boundary
#[inline]
pub fn huge_page_align_down(addr: u64) -> u64 {
    addr & !HUGE_PAGE_MASK
}

/// Round up to 2MB boundary
#[inline]
pub fn huge_page_align_up(addr: u64) -> u64 {
    (addr + HUGE_PAGE_MASK) & !HUGE_PAGE_MASK
}

/// Check if a range can potentially use huge pages
///
/// Returns true if the range is large enough and properly aligned
/// for at least one huge page mapping.
#[inline]
pub fn can_use_huge_pages(start: u64, end: u64) -> bool {
    // Range must be at least 2MB
    if end - start < HUGE_PAGE_SIZE {
        return false;
    }

    // Check if there's at least one 2MB-aligned region within the range
    let aligned_start = huge_page_align_up(start);
    aligned_start + HUGE_PAGE_SIZE <= end
}

/// A 2MB entry in the middle of a split (Linux pmdp_invalidate's
/// invalid-but-not-none entry): invalid to the MMU on both arches (bit
/// 0 clear), neither a block nor a table to software. Lockless walkers
/// that meet it wait for the split, which holds the page_table_lock
/// from writing it until the PTE table replaces it, rather than taking
/// the slot for empty and missing the 4KB entries about to appear.
pub const PMD_SPLITTING: u64 = 0b10;

/// The value of the 2MB-level entry `pmd` once no split is under way
pub fn pmd_settled(pmd: &core::sync::atomic::AtomicU64) -> u64 {
    use core::sync::atomic::Ordering;
    loop {
        let v = pmd.load(Ordering::Acquire);
        if v != PMD_SPLITTING {
            return v;
        }
        core::hint::spin_loop();
    }
}

/// Keep the page table `pt` for the split of the 2MB entry `pmd`
/// (Linux pgtable_trans_huge_deposit), its page_table_lock `l` held: a
/// split then never needs memory. The deposits of one PMD table are a
/// list headed in its page's `private` (pfn + 1), linked through the
/// deposited pages' `next`.
pub fn deposit(pmd: &Pmd<'_>, l: &PtLock<'_>, pt: u64) {
    assert_eq!(l.pgd(), pmd.pgd(), "page_table_lock of another mm");
    let head = pmd.table_page().as_pgtable();
    let ptp = crate::mm::alloc::sparse::phys_to_page(crate::mm::PhysAddr::new(pt))
        .expect("page table outside RAM")
        .as_pgtable();
    ptp.set_deposit_next(head.deposit_head());
    head.set_deposit_head((pt >> PAGE_SHIFT) + 1);
}

/// Take back a table deposited for a 2MB entry of the PMD table holding
/// `pmd` (Linux pgtable_trans_huge_withdraw), its page_table_lock `l`
/// held
pub fn withdraw(pmd: &Pmd<'_>, l: &PtLock<'_>) -> Option<u64> {
    assert_eq!(l.pgd(), pmd.pgd(), "page_table_lock of another mm");
    let head = pmd.table_page().as_pgtable();
    let v = head.deposit_head();
    if v == 0 {
        return None;
    }
    let pt = (v - 1) << PAGE_SHIFT;
    let ptp = crate::mm::alloc::sparse::phys_to_page(crate::mm::PhysAddr::new(pt))
        .expect("page table outside RAM")
        .as_pgtable();
    head.set_deposit_head(ptp.take_deposit_next());
    Some(pt)
}

/// Free every table deposited on the PMD table `table`, which is being
/// freed with its address space (Linux zap_deposited_table at exit)
pub fn free_deposits(table: u64) {
    let Some(tp) = crate::mm::alloc::sparse::phys_to_page(crate::mm::PhysAddr::new(table)) else {
        return;
    };
    let mut v = tp.as_pgtable().take_deposit_head();
    while v != 0 {
        let pt = (v - 1) << PAGE_SHIFT;
        let ptp = crate::mm::alloc::sparse::phys_to_page(crate::mm::PhysAddr::new(pt))
            .expect("page table outside RAM")
            .as_pgtable();
        v = ptp.take_deposit_next();
        // SAFETY: `pt` was a deposited page-table frame detached from its
        // PMD deposit list and is no longer referenced anywhere.
        drop(unsafe { crate::mm::alloc::folio::OwnedFrame::from_raw_u64(pt) });
    }
}

/// Split the 2MB page of the entry `pmd` of `mm` into 512 4KB entries (Linux
/// __split_huge_pmd_locked), mm lock held; takes the page_table_lock
/// (a racing fault may split or map at the same time). The page table
/// is the one deposited when the page was mapped (`deposit`), so the
/// split does not fail for memory. Then break before
/// make (Linux pmdp_invalidate): the 2MB entry becomes `PMD_SPLITTING`
/// and is flushed on every CPU before the table replaces it, so no CPU
/// caches a 2MB and a 4KB translation of one address at once (ARM ARM
/// D8.16, Intel SDM 4.10.2.3); accessed/dirty bits set until then are
/// kept. Each 4KB frame gets the head's reference count.
///
/// Ok once `pmd` maps no 2MB page: split here, or split or unmapped by
/// another (Linux __split_huge_pmd returns nothing). ENOMEM only when
/// the page had no deposit and no table could be allocated; a caller
/// never has to look at the entry again to tell the two apart.
pub fn split_huge_pmd(mm: &crate::mm::Mm, pmd: Pmd<'_>) -> Result<(), KernelError> {
    assert_eq!(mm.pgd(), pmd.pgd(), "2MB entry of another mm");
    if !pmd.huge() {
        return Ok(());
    }
    // The table deposited when the 2MB page was mapped: a split never
    // fails for memory (Linux __split_huge_pmd). Without one, one is
    // allocated with no spin lock held (the allocation may reclaim)
    let mut spare: Option<crate::mm::alloc::folio::OwnedFrame> = None;
    let (l, pt) = loop {
        let l = crate::mm::pgtable::ptl::pt_lock(mm);
        if !pmd.huge() {
            drop(l);
            return Ok(());
        }
        if let Some(pt) = withdraw(&pmd, &l).or_else(|| {
            spare
                .take()
                .map(crate::mm::alloc::folio::OwnedFrame::into_raw_u64)
        }) {
            break (l, pt);
        }
        drop(l);
        let frame = crate::FRAME_ALLOCATOR.alloc_frame();
        spare = Some(frame.ok_or(KernelError::OutOfMemory)?);
    };
    let Some(old) = clear_huge(&pmd, &l, PMD_SPLITTING) else {
        deposit(&pmd, &l, pt);
        drop(l);
        return Ok(());
    };
    // All levels (Linux flush_pmd_tlb_range): a table replaces the block
    flush_huge(mm, pmd.addr());
    // The hardware may have set accessed/dirty until the clear: `old`
    // is the value cleared
    // SAFETY: `pt` is the withdrawn deposit or the spare, ours and in
    // no table yet
    let base = unsafe { crate::mm::pgtable::split_table(pt, old) };
    // The 512 pages are separate pages (refcounts, rmap) before any walker
    // can see them: a zap waiting out PMD_SPLITTING frees them through
    // the table the moment it appears (Linux __split_huge_pmd_locked:
    // pmd_populate last)
    crate::FRAME_ALLOCATOR.split_huge(base);
    let add_lru = split_rmap_locked(base);
    // SAFETY: `pt`, ours, filled by `split_table`, handed to the tables
    unsafe { pmd.populate(&l, pt) };
    // Release `Mm.page_table_lock` before adding all 512 split pages to the LRU.
    drop(l);
    if add_lru {
        for i in 0..PAGES_PER_HUGE_PAGE as u64 {
            crate::mm::reclaim::lru::lru_add(base + i * PAGE_SIZE);
        }
    }
    Ok(())
}

/// The 512 pages of a split anonymous 2MB page each take the head's
/// mapping (an AnonVma reference each), their own index and one
/// mapping (Linux `__split_huge_page_tail`). Returns `true` if the
/// caller should enqueue the 512 pages onto the LRU after dropping
/// `Mm.page_table_lock`.
fn split_rmap_locked(base: u64) -> bool {
    use crate::mm::alloc::sparse::phys_to_page;
    let Some(head) = phys_to_page(crate::mm::PhysAddr::new(base)) else {
        return false;
    };
    let maps = head.mapcount();
    for i in 1..PAGES_PER_HUGE_PAGE as u64 {
        if let Some(pg) = phys_to_page(crate::mm::PhysAddr::new(base + i * PAGE_SIZE)) {
            pg.set_mapcount(maps);
        }
    }
    // SAFETY: the 2MB page is mapped by the entry being split, under
    // the page-table lock the caller holds: not freed meanwhile
    let Some(av) = (unsafe { head.get_anon_vma() }) else {
        return false;
    };
    let index = head.index();
    for i in 1..PAGES_PER_HUGE_PAGE as u64 {
        if let Some(pg) = phys_to_page(crate::mm::PhysAddr::new(base + i * PAGE_SIZE)) {
            pg.set_anon_mapping(&av);
            pg.set_index(index + i);
        }
    }
    true
}

/// Clear the 2MB page entry `pmd` of `mm` (Linux zap_huge_pmd), under
/// the page_table_lock; the caller flushes it (`Gather`) before
/// releasing the returned frame, which still holds the mapping's
/// reference.
pub fn take_huge_pmd(mm: &crate::mm::Mm, pmd: Pmd<'_>) -> Option<u64> {
    use crate::arch::paging;
    let l = crate::mm::pgtable::ptl::pt_lock(mm);
    let old = clear_huge(&pmd, &l, 0)?;
    // Its deposited table goes too (Linux zap_deposited_table)
    if let Some(pt) = withdraw(&pmd, &l) {
        drop(l);
        // SAFETY: `pt` was withdrawn from this cleared huge PMD's deposit list
        // and was never installed into a page table.
        drop(unsafe { crate::mm::alloc::folio::OwnedFrame::from_raw_u64(pt) });
    }
    Some(paging::pte_addr(old) & !HUGE_PAGE_MASK)
}

/// Replace a 2MB page entry with `with` (0, or `PMD_SPLITTING`),
/// its page_table_lock `l` held (Linux pmdp_huge_get_and_clear,
/// pmdp_invalidate): the value replaced, None if it maps no 2MB page.
/// An exchange, not a compare-and-swap: the MMU may set the
/// accessed/dirty bits at any time, but only software turns a 2MB entry
/// into something else, and every software writer of one holds the
/// page_table_lock or the mmap_lock for writing (excluding the caller).
fn clear_huge(pmd: &Pmd<'_>, l: &PtLock<'_>, with: u64) -> Option<u64> {
    if !pmd.huge() {
        return None;
    }
    let old = pmd.swap(l, with);
    debug_assert!(crate::arch::paging::pmd_huge(old));
    Some(old)
}

/// Flush the 2MB page translation at `va` of `mm`, paging-structure
/// caches too
fn flush_huge(mm: &crate::mm::Mm, va: u64) {
    use crate::mm::pgtable::tlb::{PMD_SHIFT, flush_tlb_mm_range};
    let base = huge_page_align_down(va);
    flush_tlb_mm_range(mm, base, base + HUGE_PAGE_SIZE, PMD_SHIFT, true);
}
