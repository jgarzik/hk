//! Page-cache truncation, invalidation, hole punching, and mapping unmap
//! (Linux `mm/truncate.c`)

use core::sync::atomic::Ordering;

use super::filemap::{
    AS_SHMEM, AS_UNEVICTABLE, AddressSpace, PAGE_SIZE, count_file, filemap_release_folio,
    find_get_range, folio_private, page, page_dirty, put_page, remove, test_clear_dirty, uptodate,
    writeback,
};
use super::shmem::{find_get_or_swapin, xa_is_swap, xa_to_swap};
use crate::FRAME_ALLOCATOR;
use crate::fs::inode::Inode;
use crate::mm::PhysAddr;
use crate::mm::alloc::page::{Folio, FolioLock, PG_DIRTY, PG_WRITEBACK};
use crate::mm::reclaim::swap::swap_entry::SwapEntry;
use crate::util::error::KernelError;

/// Bytes [offset, offset + len) of the locked folio are truncated
/// (Linux folio_invalidate)
pub(super) fn folio_invalidate(m: &AddressSpace, page: &FolioLock<'_>, offset: usize, len: usize) {
    m.aops().invalidate_folio(m, page, offset, len);
}

/// Truncate the locked `lock` out of `m` (Linux
/// truncate_inode_folio: truncate_cleanup_folio, then
/// filemap_remove_folio): its private data invalidated whole first; a
/// page whose data stays busy leaves the cache with it
fn truncate_folio(m: &AddressSpace, lock: &FolioLock<'_>) {
    let phys = lock.phys_u64();
    if page(phys).mapping.load(Ordering::Acquire) != m.key() {
        return;
    }
    if folio_private(phys).is_some() {
        folio_invalidate(m, lock, 0, PAGE_SIZE);
    }
    remove(m, phys);
}

/// Remove the pages from index `from` on (Linux
/// truncate_inode_pages_range): each is locked first, so a writer or
/// reader holding it finishes
pub fn truncate_from(m: &AddressSpace, from: u64) {
    truncate_pages(m, from, u64::MAX);
}

/// Remove the pages (and swapped-out shmem entries) with index in
/// `[from, last]`, as `truncate_from`
pub(super) fn truncate_pages(m: &AddressSpace, from: u64, last: u64) {
    let mut at = from;
    while at <= last {
        enum Found {
            Page(u64, Folio),
            Swap(u64, SwapEntry),
        }
        let next = {
            let mut pages = m.i_pages.lock();
            match pages.find(at, last, None) {
                Some((index, v)) if xa_is_swap(v) => {
                    let old = pages.erase(index);
                    debug_assert_eq!(old, v);
                    crate::sync::Sole::sole_add(&m.swapped, u64::MAX);
                    Some(Found::Swap(index, xa_to_swap(v)))
                }
                Some((index, p)) if FRAME_ALLOCATOR.incref(p) => {
                    // SAFETY: `p` came from `i_pages` (a live page-cache frame)
                    // and we just acquired one reference via `incref`.
                    Some(Found::Page(index, unsafe {
                        Folio::from_raw(PhysAddr::new(p))
                    }))
                }
                Some((index, _)) => {
                    // Page refcount already 0 (being freed); advance past it
                    drop(pages);
                    match index.checked_add(1) {
                        Some(i) => {
                            at = i;
                            continue;
                        }
                        None => return,
                    }
                }
                None => None,
            }
        };
        let index = match next {
            Some(Found::Swap(index, e)) => {
                crate::mm::reclaim::swap::swapfile::swap_free(e);
                m.uncharge(1);
                index
            }
            Some(Found::Page(index, folio)) => {
                let locked = folio.lock_owned();
                let still_ours = page(locked.phys_u64()).mapping.load(Ordering::Acquire) == m.key();
                if still_ours {
                    truncate_folio(m, locked.as_lock());
                }
                drop(locked);
                if !still_ours {
                    // A racing shmem_swapin failure may have restored a swap
                    // entry at `index`: re-check `index` rather than skipping it.
                    at = index;
                    continue;
                }
                index
            }
            None => return,
        };
        match index.checked_add(1) {
            Some(i) => at = i,
            None => return,
        }
    }
}

/// Drop every page of a mapping nobody else can reach any more (Linux
/// truncate_inode_pages_final, from eviction): every page locked and
/// truncated, as Linux, so a holder of a page's lock
/// (`folio_mark_dirty_lock`) keeps the mapping and its inode until it
/// unlocks. A page whose buffers stay busy (a reference held elsewhere)
/// leaves with them. Nothing adds a page meanwhile (no reference is
/// left): the tree is empty after, and its nodes go.
pub(super) fn truncate_final(m: &AddressSpace) {
    truncate_pages(m, 0, u64::MAX);
    debug_assert_eq!(m.nrpages(), 0, "filemap: a page added in teardown");
    debug_assert_eq!(m.swapped(), 0, "filemap: a swap entry left in teardown");
    count_file(m, -(m.nrpages() as i64));
    m.uncharge(m.nrpages() + m.swapped());
    // Drain any residual swap entries without heap allocation under i_pages.lock()
    let mut next = 0u64;
    let mut done = false;
    while !done {
        let swap = {
            let mut pages = m.i_pages.lock();
            let mut found = None;
            while let Some((idx, v)) = pages.find(next, u64::MAX, None) {
                if idx == u64::MAX {
                    done = true;
                } else {
                    next = idx + 1;
                }
                if xa_is_swap(v) {
                    pages.erase(idx);
                    found = Some(xa_to_swap(v));
                    break;
                }
                if done {
                    break;
                }
            }
            found
        };
        match swap {
            Some(e) => {
                let _ = crate::mm::reclaim::swap::swapfile::swap_free(e);
            }
            None => break,
        }
    }
    {
        let mut pages = m.i_pages.lock();
        pages.destroy(&mut |v| {
            if !xa_is_swap(v) {
                let pg = page(v);
                pg.mapping.store(0, Ordering::Release);
                test_clear_dirty(pg);
                put_page(v);
            }
        });
    }
    m.nrpages.store(0, Ordering::Relaxed);
    m.swapped.store(0, Ordering::Relaxed);
}

/// Drop the pages of `inode` with index in [first, last], unmapping them
/// from every mapping first (Linux invalidate_inode_pages2_range): EBUSY
/// if one could not go, the others still do. Sleeps (page locks).
pub fn invalidate_pages2(inode: &Inode, first: u64, last: u64) -> Result<(), KernelError> {
    let m = inode.i_mapping();
    if m.nrpages() == 0 {
        return Ok(());
    }
    let (mut ret, mut unmapped, mut at) = (Ok(()), false, first);
    while at <= last {
        let Some((index, folio)) = find_get_range(m, at, last) else {
            break;
        };
        // A mapped file: the rest of the range is unmapped at once first
        // (Linux: at the first mapped folio)
        if !unmapped && !m.i_mmap.is_empty() {
            unmap_pages(m, index, last);
            unmapped = true;
        }
        let locked = folio.lock_owned();
        let phys = locked.phys_u64();
        if page(phys).mapping.load(Ordering::Acquire) == m.key()
            && let Err(e) = unmap_invalidate(m, phys, index)
        {
            ret = Err(e);
        }
        drop(locked);
        match index.checked_add(1) {
            Some(n) => at = n,
            None => break,
        }
    }
    ret
}

/// Drop the locked page `phys`, index `index` of `m`, unmapped first
/// (Linux folio_unmap_invalidate): EBUSY if its private data stays (a
/// dirty or busy buffer) or it is dirty (no ->launder_folio). Unmapped
/// again under the page lock: a fault maps a file page under it, so
/// none can have mapped it since.
fn unmap_invalidate(m: &AddressSpace, phys: u64, index: u64) -> Result<(), KernelError> {
    if !m.i_mmap.is_empty() {
        unmap_pages(m, index, index);
    }
    if !filemap_release_folio(m, phys) || page_dirty(phys) {
        return Err(KernelError::Busy);
    }
    remove(m, phys);
    Ok(())
}

/// Drop the clean, unmapped, unused pages of `inode` with index in
/// [first, last] (Linux invalidate_mapping_pages: best effort; dirty,
/// locked, mapped or otherwise referenced pages stay)
pub fn invalidate_clean(inode: &Inode, first: u64, last: u64) -> u64 {
    let m = inode.i_mapping();
    // The cache is the only copy of an unevictable or shmem mapping's data
    // (ramfs and tmpfs/shmem have no backing filesystem to re-read from)
    if m.has_flag(AS_UNEVICTABLE | AS_SHMEM) {
        return 0;
    }
    let mut freed = 0;
    let mut at = first;
    while at <= last {
        let Some((index, folio)) = find_get_range(m, at, last) else {
            return freed;
        };
        if let Ok(locked) = folio.try_lock_owned()
            && evict_folio(m, locked.phys_u64())
        {
            freed += 1;
        }
        match index.checked_add(1) {
            Some(n) => at = n,
            None => return freed,
        }
    }
    freed
}

/// Drop the locked page `phys` of `m` if clean and used by nobody
/// else (Linux mapping_evict_folio): its private data released first
fn evict_folio(m: &AddressSpace, phys: u64) -> bool {
    let pg = page(phys);
    if pg.mapping.load(Ordering::Acquire) != m.key()
        || pg.flags.load(Ordering::Acquire) & (PG_DIRTY | PG_WRITEBACK) != 0
    {
        return false;
    }
    // The cache's reference, ours, and the private data's: no PTE or
    // user holds it
    let private = u32::from(folio_private(phys).is_some());
    if FRAME_ALLOCATOR.refcount(phys) > 2 + private {
        return false;
    }
    if !filemap_release_folio(m, phys) {
        return false;
    }
    // Atomically verify mapping, clean state, and freeze the cache's reference
    // (`2 -> 1`, leaving the caller's reference for `put_page`) under
    // `i_pages.lock()` (Linux `__remove_mapping`), closing any race with
    // concurrent `find_get`.
    let index = pg.index.load(Ordering::Relaxed);
    let evicted = {
        let mut pages = m.i_pages.lock();
        if pg.mapping.load(Ordering::Acquire) == m.key()
            && !page_dirty(phys)
            && !writeback(phys)
            && pg
                .refcount
                .compare_exchange(2, 1, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
        {
            let old = pages.erase(index);
            debug_assert_eq!(old, phys);
            pg.mapping.store(0, Ordering::Release);
            crate::sync::Sole::sole_add(&m.nrpages, u64::MAX);
            true
        } else {
            false
        }
    };
    if !evicted {
        return false;
    }
    count_file(m, -1);
    m.uncharge(1);
    true
}

/// Drop every page of `inode` (Linux kill_bdev / truncate_inode_pages
/// from 0), after `write_and_wait` if they must reach the disk
pub fn invalidate(inode: &Inode) {
    // Unmapped first and again after (Linux truncate_inode_pages unmaps
    // a mapped folio): no mapping keeps an orphaned page whose writes
    // would reach nothing
    unmap_mapping_range(inode.i_mapping(), 0);
    truncate_from(inode.i_mapping(), 0);
    unmap_mapping_range(inode.i_mapping(), 0);
}

/// Unmap the file's pages from index `from` on in every mapping of it
/// (Linux unmap_mapping_range with even_cows: private copies too, so
/// they go SIGBUS with the file). The chain held for reading keeps each
/// VMA's page tables (an unmap unlinks the VMA first). Sleeps.
pub fn unmap_mapping_range(m: &AddressSpace, from: u64) {
    unmap_pages(m, from, u64::MAX);
}

/// `unmap_mapping_range` of the pages with index in [from, last]
pub fn unmap_pages(m: &AddressSpace, from: u64, last: u64) {
    let chain = m.i_mmap.read();
    for (avc, snap, t) in chain.entries() {
        let pages = (snap.end - snap.start) / PAGE_SIZE as u64;
        if snap.pgoff + pages <= from || snap.pgoff > last {
            continue;
        }
        let Some(mm) = avc.mm.upgrade() else {
            continue;
        };
        let page_addr = |i: u64| {
            snap.start.saturating_add(
                i.saturating_sub(snap.pgoff)
                    .saturating_mul(PAGE_SIZE as u64),
            )
        };
        let start = page_addr(from);
        let end = page_addr(last.saturating_add(1)).min(snap.end);
        let mut tlb = crate::mm::pgtable::gather::Gather::new(&mm);
        crate::mm::vma::memory::zap_range(&mut tlb, t, start, end);
    }
}

/// Set i_size and drop the cache beyond it (Linux truncate_setsize):
/// `truncate_pagecache` when it shrinks. The caller holds i_rwsem.
pub fn truncate_setsize(inode: &Inode, size: u64) {
    let old = inode.get_size();
    inode.set_size(size);
    if size < old {
        truncate_pagecache(inode, size);
    }
}

/// Drop the cache beyond byte `size` (Linux truncate_pagecache):
/// mappings of the pages past it are zapped (before and after, catching
/// a fault that raced), the pages removed, and the partial last page
/// zeroed past it. The caller holds i_rwsem.
pub fn truncate_pagecache(inode: &Inode, size: u64) {
    let m = inode.i_mapping();
    let from = size.div_ceil(PAGE_SIZE as u64);
    unmap_mapping_range(m, from);
    truncate_from(m, from);
    unmap_mapping_range(m, from);
    let off = (size % PAGE_SIZE as u64) as usize;
    if off != 0
        && let Ok(Some(folio)) = crate::mm::memalloc_scope(crate::task::pf::MEMALLOC, || {
            find_get_or_swapin(m, size / PAGE_SIZE as u64, &mut false)
        })
    {
        let locked = folio.lock_owned();
        let phys = locked.phys_u64();
        if uptodate(phys) {
            locked.zero_from(off);
        }
        // Linux truncate_inode_partial_folio: the private data past the
        // size goes too
        if page(phys).mapping.load(Ordering::Acquire) == m.key() && folio_private(phys).is_some() {
            folio_invalidate(m, locked.as_lock(), off, PAGE_SIZE - off);
        }
    }
}

/// Zero bytes [start, end) of a file whose cache is its only copy
/// (Linux shmem_truncate_range for a punched hole, with
/// truncate_pagecache_range): whole pages are unmapped and dropped (they
/// read back as zeroes), the partial pages at either edge zeroed in
/// place. The caller holds i_rwsem.
pub fn punch_range(inode: &Inode, start: u64, end: u64) {
    if start >= end {
        return;
    }
    let m = inode.i_mapping();
    let ps = PAGE_SIZE as u64;
    let (first, past) = (start.div_ceil(ps), end / ps);
    if first < past {
        unmap_pages(m, first, past - 1);
        truncate_pages(m, first, past - 1);
        unmap_pages(m, first, past - 1);
    }
    let zero = |index: u64, from: u64, to: u64| {
        if let Ok(Some(folio)) = crate::mm::memalloc_scope(crate::task::pf::MEMALLOC, || {
            find_get_or_swapin(m, index, &mut false)
        }) {
            let locked = folio.lock_owned();
            if uptodate(locked.phys_u64()) {
                locked.zero_range(from as usize, (to - from) as usize);
            }
        }
    };
    let (si, ei) = (start / ps, end / ps);
    if si == ei {
        zero(si, start % ps, end % ps);
        return;
    }
    if !start.is_multiple_of(ps) {
        zero(si, start % ps, ps);
    }
    if !end.is_multiple_of(ps) {
        zero(ei, 0, end % ps);
    }
}
