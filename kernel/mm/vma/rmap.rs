//! Map counts, and the reverse mapping of anonymous pages (Linux
//! mm/rmap.c)
//!
//! Every user page table entry that maps an allocator page counts in its
//! map count, whatever the page: anonymous, page cache or a driver's.
//! Whoever installs the entry adds one (`page_add_anon_rmap`,
//! `page_add_file_rmap`) under its PTE lock, and whoever removes it takes
//! one off (`page_remove_rmap`) before dropping the entry's reference.
//!
//! An anonymous page records its AnonVma (`Page.mapping`, a reference
//! held until the page is freed, so a walker holding a page reference
//! can always reach it) and its linear index (`Page.index`). See
//! `anon_vma` for the chains.

use alloc::sync::Arc;
use core::sync::atomic::Ordering;

use crate::mm::PhysAddr;
use crate::mm::alloc::sparse::phys_to_page;
use crate::mm::pgtable::PteTable;
use crate::mm::vma::anon_vma::{AnonVma, AvcSnapshot};

/// A PTE now maps the new anonymous page `phys` of `anon_vma` at the
/// linear index `index` (Linux folio_add_new_anon_rmap)
pub fn page_add_anon_rmap(phys: u64, anon_vma: &Arc<AnonVma>, index: u64) {
    if let Some(page) = phys_to_page(PhysAddr::new(phys)) {
        page.set_anon_mapping(anon_vma);
        page.set_index(index);
        page.inc_mapcount();
    }
}

/// A PTE now maps `phys`, a page off the anonymous reverse map: the page
/// cache's, a driver's, or one only its page table knows (Linux
/// folio_add_file_rmap_pte)
pub fn page_add_file_rmap(phys: u64) {
    if let Some(page) = phys_to_page(PhysAddr::new(phys)) {
        page.inc_mapcount();
    }
}

/// A PTE stopped mapping `phys` (Linux folio_remove_rmap_pte): an
/// anonymous page's mapping stays until the page is freed
pub fn page_remove_rmap(phys: u64) {
    if let Some(page) = phys_to_page(PhysAddr::new(phys)) {
        page.dec_mapcount();
    }
}

/// `rmap_walk`'s visitor: (mm, live VMA snapshot, address, PTE table, PTE
/// value) -> go on
type RmapOne<'f> =
    dyn FnMut(&Arc<crate::mm::Mm>, &AvcSnapshot, u64, &PteTable<'_>, u64) -> bool + 'f;

/// Each PTE mapping the anonymous page `phys` (Linux rmap_walk_anon):
/// `f(mm, live VMA snapshot, address, PTE table, PTE value)` with that
/// table's PTE lock held (the `PteTable`), the AnonVma chain held for
/// reading (so no table of a VMA in the chain is freed meanwhile); `f`
/// returns false to stop the walk, and so does `rmap_walk`. Sleeps
/// (the chain lock): thread context, no spinlock held.
///
/// # Safety
/// The caller holds a reference on the page: its mapping stays until
/// it is freed.
unsafe fn rmap_walk(phys: u64, f: &mut RmapOne<'_>) -> bool {
    use crate::arch::paging;
    let Some(pg) = phys_to_page(PhysAddr::new(phys)).filter(|p| p.is_anon()) else {
        return true;
    };
    // SAFETY: the caller's reference keeps the page from being freed
    let Some(av) = (unsafe { pg.get_anon_vma() }) else {
        return true;
    };
    let index = pg.index();
    // Reclaim (PF_MEMALLOC) only tries: the allocating task may hold
    // this chain for writing (Linux rmap_walk_anon with rwc->try_lock)
    let reclaiming = crate::task::current::current().has_flag(crate::task::pf::MEMALLOC);
    let Some(chain) = av.read_for(reclaiming) else {
        return false;
    };
    for (avc, snap, tables) in chain.entries() {
        let Some(addr) = snap.address(index) else {
            continue;
        };
        let Some(mm) = avc.mm.upgrade() else {
            continue;
        };
        let Some(ptep) = tables.pte(addr) else {
            continue;
        };
        let t = ptep.lock();
        let pte = t.get(addr);
        if paging::pte_present(pte)
            && paging::pte_addr(pte) == phys
            && !f(&mm, &snap, addr, &t, pte)
        {
            return false;
        }
    }
    true
}

/// Result of attempting to unmap all PTEs referencing a folio (Linux `try_to_unmap`)
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum UnmapResult {
    /// All PTEs mapping the folio were cleared/replaced (`mapcount == 0`)
    Unmapped,
    /// At least one mapping is `VM_LOCKED` or the folio is DMA-pinned
    Unevictable,
    /// Could not complete unmap (chain lock contention, swap failure, or racing map)
    Busy,
}

/// Replace every PTE mapping the locked swap-cache page `phys` by the
/// swap entry `e` (Linux try_to_unmap_one): each swap PTE takes a slot
/// reference, each PTE's page reference goes (the caller holds its own).
/// Stops at a memory-locked VMA or DMA-pinned page.
///
/// # Safety
/// The caller holds a reference on the page `phys` (reclaim: its
/// isolation reference).
pub unsafe fn try_to_unmap(phys: u64, e: crate::mm::SwapEntry) -> UnmapResult {
    let mut unevictable = false;
    let walk: &mut RmapOne<'_> = &mut |mm, avc, addr, t, pte| {
        // Pinned since reclaim checked (under this PTE lock, which a pin
        // takes): keep it mapped
        if avc.locked || crate::mm::vma::gup::maybe_dma_pinned(phys) {
            unevictable = true;
            return false;
        }
        if !crate::mm::reclaim::swap::swapfile::swap_duplicate(e) {
            return false;
        }
        // On the list swapoff walks before its PTE names the slot (Linux
        // try_to_unmap_one)
        crate::mm::prepare_for_swap_entries(mm);
        if !unmap_one(t.entry(addr), pte, phys, e) {
            crate::mm::reclaim::swap::swapfile::swap_free(e);
            return true;
        }
        // No longer mapped: a swap-in decides again whose it is
        if let Some(pg) = phys_to_page(PhysAddr::new(phys)) {
            pg.clear_flag(crate::mm::alloc::page::PageFlags::ANON_EXCL);
        }
        crate::mm::pgtable::tlb::flush_tlb_page(mm, addr);
        mm.add_rss(-1);
        mm.add_swap(1);
        page_remove_rmap(phys);
        crate::FRAME_ALLOCATOR.decref(phys);
        true
    };
    // SAFETY: the caller's reference (this function's contract)
    unsafe { rmap_walk(phys, walk) };
    if phys_to_page(PhysAddr::new(phys)).is_some_and(|p| p.mapcount() == 0) {
        UnmapResult::Unmapped
    } else if unevictable {
        UnmapResult::Unevictable
    } else {
        UnmapResult::Busy
    }
}

/// Atomically clear the accessed/young bit on PTE `p` mapping `phys` (PTE lock
/// held). Returns true if the young bit was set.
pub(super) fn clear_young_one(p: &core::sync::atomic::AtomicU64, pte: u64, phys: u64) -> bool {
    use crate::arch::paging;
    let mut cur = pte;
    loop {
        if !paging::pte_present(cur) || paging::pte_addr(cur) != phys || !paging::pte_young(cur) {
            return false;
        }
        match p.compare_exchange(
            cur,
            paging::pte_mkold(cur),
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => return true,
            Err(now) => cur = now,
        }
    }
}

/// Outcome of checking PTE + page reference history (Linux `enum folio_references`)
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FolioRef {
    /// No recent PTE access: eligible for immediate reclaim
    Reclaim,
    /// First PTE access (e.g. instantiating fault): clear young, mark
    /// `PG_REFERENCED`, and rotate on the inactive list for a second chance
    Keep,
    /// Accessed more than once: promote to active list
    Activate,
    /// Mapped in a `VM_LOCKED` VMA: unevictable
    Unevictable,
}

/// Linux `folio_check_references`: distinguish one-shot instantiating faults
/// (rotate on inactive with `PG_REFERENCED` set) from genuinely hot pages
/// (second access promotes to active), `VM_LOCKED` mappings (unevictable),
/// and cold pages (no PTE refs -> reclaim).
pub fn check_references(
    pg: &crate::mm::alloc::page::Page,
    referenced_ptes: usize,
    vm_locked: bool,
) -> FolioRef {
    if vm_locked {
        return FolioRef::Unevictable;
    }
    let referenced_folio = pg.test_clear_referenced();
    if referenced_ptes > 0 {
        pg.set_referenced();
        if referenced_folio || referenced_ptes > 1 {
            return FolioRef::Activate;
        }
        return FolioRef::Keep;
    }
    FolioRef::Reclaim
}

/// Test and clear accessed bits across all PTEs mapping anonymous page `phys`
/// (Linux `folio_referenced` for anon pages). Returns `(referenced_ptes, vm_locked)`.
///
/// # Safety
/// The caller holds a reference on the page `phys` (reclaim: its
/// isolation reference).
pub unsafe fn folio_referenced_anon(phys: u64) -> (usize, bool) {
    let mut referenced = 0usize;
    let mut locked = false;
    let walk: &mut RmapOne<'_> = &mut |mm, avc, addr, t, pte| {
        if avc.locked {
            locked = true;
            return false;
        }
        if clear_young_one(t.entry(addr), pte, phys) {
            crate::mm::pgtable::tlb::flush_tlb_young(mm, addr);
            referenced += 1;
        }
        true
    };
    // SAFETY: the caller's reference (this function's contract)
    let walked = unsafe { rmap_walk(phys, walk) };
    if !walked && !locked {
        // Chain lock was contended under PF_MEMALLOC: treat as referenced so
        // reclaim leaves it active rather than evicting blindly.
        referenced += 1;
    }
    (referenced, locked)
}

/// Test and clear accessed bits across all PTEs mapping page-cache page
/// `(m, index, phys)` via `m.i_mmap` (Linux `folio_referenced` for file pages).
/// Returns `(referenced_ptes, vm_locked, vm_exec)`.
pub fn folio_referenced_file(
    m: &crate::mm::cache::filemap::AddressSpace,
    index: u64,
    phys: u64,
) -> (usize, bool, bool) {
    use crate::arch::paging;
    let mut referenced = 0usize;
    let mut locked = false;
    let mut exec = false;
    let reclaiming = crate::task::current::current().has_flag(crate::task::pf::MEMALLOC);
    let Some(chain) = m.i_mmap.read_for(reclaiming) else {
        return (1, false, false);
    };
    for (avc, snap, tables) in chain.entries() {
        let Some(addr) = snap.address(index) else {
            continue;
        };
        let Some(mm) = avc.mm.upgrade() else {
            continue;
        };
        let Some(ptep) = tables.pte(addr) else {
            continue;
        };
        let t = ptep.lock();
        let pte = t.get(addr);
        if !paging::pte_present(pte) || paging::pte_addr(pte) != phys {
            continue;
        }
        if snap.locked {
            locked = true;
            break;
        }
        if clear_young_one(t.entry(addr), pte, phys) {
            crate::mm::pgtable::tlb::flush_tlb_young(&mm, addr);
            referenced += 1;
            if snap.exec {
                exec = true;
            }
        }
    }
    (referenced, locked, exec)
}

/// Unmap every PTE mapping page-cache page `(m, index, phys)` via `m.i_mmap`
/// (Linux `try_to_unmap` for file/shmem pages). Preserves hardware dirty bit
/// into the page's `PG_DIRTY` flag before clearing the PTE.
pub fn try_to_unmap_file(
    m: &crate::mm::cache::filemap::AddressSpace,
    index: u64,
    phys: u64,
) -> UnmapResult {
    use crate::arch::paging;
    let reclaiming = crate::task::current::current().has_flag(crate::task::pf::MEMALLOC);
    let Some(chain) = m.i_mmap.read_for(reclaiming) else {
        return UnmapResult::Busy;
    };
    let mut dirtied = false;
    let mut status = UnmapResult::Unmapped;
    for (avc, snap, tables) in chain.entries() {
        let Some(addr) = snap.address(index) else {
            continue;
        };
        let Some(mm) = avc.mm.upgrade() else {
            continue;
        };
        let Some(ptep) = tables.pte(addr) else {
            continue;
        };
        let mut decref = false;
        let t = ptep.lock();
        let p = t.entry(addr);
        let mut cur = p.load(Ordering::Acquire);
        loop {
            if !paging::pte_present(cur) || paging::pte_addr(cur) != phys {
                break;
            }
            if snap.locked || crate::mm::vma::gup::maybe_dma_pinned(phys) {
                status = UnmapResult::Unevictable;
                break;
            }
            match p.compare_exchange(cur, 0, Ordering::AcqRel, Ordering::Acquire) {
                Ok(old) => {
                    if paging::pte_dirty(old) {
                        dirtied = true;
                    }
                    crate::mm::pgtable::tlb::flush_tlb_page(&mm, addr);
                    mm.add_rss(-1);
                    page_remove_rmap(phys);
                    decref = true;
                    break;
                }
                Err(now) => cur = now,
            }
        }
        drop(t);
        if decref {
            crate::FRAME_ALLOCATOR.decref(phys);
        }
        if status != UnmapResult::Unmapped {
            break;
        }
    }
    drop(chain);
    if dirtied {
        crate::mm::cache::filemap::dirty_page(m, phys);
    }
    if status == UnmapResult::Unmapped
        && !phys_to_page(crate::mm::PhysAddr::new(phys)).is_some_and(|p| p.mapcount() == 0)
    {
        return UnmapResult::Busy;
    }
    status
}

/// Swap the entry `p` (last seen as `pte`) from mapping `phys` to the
/// swap entry `e`, its PTE lock held. Only the MMU changes it meanwhile
/// (accessed/dirty bits): retry with those; false if it no longer maps
/// `phys` (never overwrite what some other writer stored)
fn unmap_one(
    p: &core::sync::atomic::AtomicU64,
    pte: u64,
    phys: u64,
    e: crate::mm::SwapEntry,
) -> bool {
    use crate::arch::paging;
    let mut cur = pte;
    loop {
        if !paging::pte_present(cur) || paging::pte_addr(cur) != phys {
            return false;
        }
        match p.compare_exchange(cur, e.to_pte(), Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return true,
            Err(now) => cur = now,
        }
    }
}
