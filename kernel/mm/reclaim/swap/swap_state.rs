//! The swap cache (Linux mm/swap_state.c)
//!
//! A page being written to a swap slot, or read back from one, sits in
//! its device's swap cache (`SwapInfo.cache`, an xarray by slot) with
//! `PG_SWAPCACHE` set and the entry in `Page.private`; the cache holds
//! a page reference and the slot's SWAP_HAS_CACHE count. Every swap PTE
//! of the slot then finds that one page: tasks sharing a slot after
//! fork share the page again, and a page reclaimed while still clean
//! needs no second write.
//!
//! Locking: the cache's `IrqSpinlock` (Linux i_pages xa_lock_irq) is a
//! leaf over the xarray; under it only the allocator is taken (index
//! nodes). A lookup takes its page reference under it with
//! get_page_unless_zero, so it never revives a page reclaim froze
//! (refcount 0) to delete it. Adding and deleting a page happen with the
//! page locked (`folio::lock_page`); the slot count (`SwapInfo.map`) is
//! updated after the cache lock is dropped, never under it.

use alloc::sync::Arc;
use core::sync::atomic::Ordering;

use super::swap_entry::SwapEntry;
use super::swapfile::{
    SwapInfo, get_swap_device, swap_count, swap_read_page, swapcache_clear, swapcache_prepare,
};
use crate::FRAME_ALLOCATOR;
use crate::mm::alloc::folio::{Folio, LockedFolio, PageGuard};
use crate::mm::alloc::page::PageFlags;
use crate::mm::alloc::sparse::phys_to_page;
use crate::mm::vma::fault::VmFault;
use crate::util::error::KernelError;

/// The swap-cache folio of `e`, with a reference (Linux
/// swap_cache_get_folio)
pub fn lookup(e: SwapEntry) -> Option<Folio> {
    let si = get_swap_device(e)?;
    let cache = si.cache.lock();
    let page = cache.load(e.offset());
    (page != 0 && FRAME_ALLOCATOR.incref(page)).then(|| {
        // SAFETY: `page` came from the swap cache with a fresh owned reference
        // acquired via `incref`.
        unsafe { Folio::from_raw(crate::mm::PhysAddr::new(page)) }
    })
}

/// The page holds `e` in the swap cache
fn holds(phys: u64, e: SwapEntry) -> bool {
    phys_to_page(crate::mm::PhysAddr::new(phys))
        .is_some_and(|pg| pg.is_swapcache() && pg.swap_private() == e.raw())
}

/// Put the locked page `phys` in the swap cache for `e`, whose slot
/// already counts SWAP_HAS_CACHE (Linux add_to_swap_cache); the cache
/// takes a page reference. False if out of memory for index nodes.
pub fn add(e: SwapEntry, phys: u64) -> bool {
    let (Some(si), Some(pg)) = (
        get_swap_device(e),
        phys_to_page(crate::mm::PhysAddr::new(phys)),
    ) else {
        return false;
    };
    if !FRAME_ALLOCATOR.incref(phys) {
        return false;
    }
    pg.set_swap_private(e.raw());
    pg.set_flag(PageFlags::SWAPCACHE);
    // No index node allocated under the IRQ-safe lock (Linux
    // add_to_swap_cache: xas_nomem with the lock dropped)
    let stored =
        crate::util::xarray::store_nomem(|| si.cache.lock(), e.offset(), phys, |_| Ok(()), ());
    debug_assert!(stored.is_err() || stored == Ok(0));
    if stored.is_err() {
        unhash(pg);
        FRAME_ALLOCATOR.decref(phys);
        return false;
    }
    si.cached.fetch_add(1, Ordering::Relaxed);
    true
}

fn unhash(pg: &crate::mm::alloc::page::Page) {
    pg.clear_flag(PageFlags::SWAPCACHE);
    pg.clear_swap_private();
}

/// Take the locked page `phys` out of the swap cache of `e` (Linux
/// delete_from_swap_cache): its SWAP_HAS_CACHE count and the cache's
/// page reference go
pub fn delete(e: SwapEntry, phys: u64) {
    if let Some(si) = get_swap_device(e) {
        let old = si.cache.lock().erase(e.offset());
        debug_assert_eq!(old, phys);
        si.cached.fetch_sub(1, Ordering::Relaxed);
    }
    if let Some(pg) = phys_to_page(crate::mm::PhysAddr::new(phys)) {
        unhash(pg);
    }
    swapcache_clear(e);
    FRAME_ALLOCATOR.decref(phys);
}

/// Delete the locked page `phys`, with `expected` references (the
/// cache's included) and no other, from the swap cache, leaving it
/// unreferenced (Linux __remove_mapping: folio_ref_freeze under the
/// cache lock, so no lookup can take a reference meanwhile). The caller
/// frees the frozen page. False if someone else holds a reference.
pub fn delete_frozen(e: SwapEntry, phys: u64, expected: u32) -> bool {
    let (Some(si), Some(pg)) = (
        get_swap_device(e),
        phys_to_page(crate::mm::PhysAddr::new(phys)),
    ) else {
        return false;
    };
    {
        let mut cache = si.cache.lock();
        if !pg.try_freeze_refcount(expected, 0) {
            return false;
        }
        cache.erase(e.offset());
    }
    si.cached.fetch_sub(1, Ordering::Relaxed);
    unhash(pg);
    swapcache_clear(e);
    true
}

/// The swap entry of a swap-cache page
pub fn entry_of(phys: u64) -> Option<SwapEntry> {
    let pg = phys_to_page(crate::mm::PhysAddr::new(phys))?;
    pg.is_swapcache()
        .then(|| SwapEntry::from_raw(pg.swap_private()))
}

/// Drop the locked page `phys` from the swap cache if no swap PTE needs
/// its slot any more (Linux folio_free_swap): true if it was
pub fn try_free_swap(phys: u64) -> bool {
    match entry_of(phys) {
        Some(e) if swap_count(e) == 0 => {
            delete(e, phys);
            true
        }
        _ => false,
    }
}

/// A page whose last mapping went (zap after the TLB flush, Linux
/// free_swap_cache): drop it from the swap cache if nothing else needs
/// it there. Never sleeps (trylock).
pub fn free_swap_cache(phys: u64) {
    let pa = crate::mm::PhysAddr::new(phys);
    let unmapped = phys_to_page(pa).is_some_and(|pg| pg.is_swapcache() && pg.mapcount() == 0);
    if unmapped && let Some(_guard) = PageGuard::try_lock(pa) {
        try_free_swap(phys);
    }
}

/// The last swap PTE of `e` went and its slot still has a cache page:
/// drop the page if it is unmapped (Linux __try_to_reclaim_swap with
/// TTRS_UNMAPPED). Never sleeps.
pub fn try_reclaim_swap(e: SwapEntry) {
    let Some(folio) = lookup(e) else {
        return;
    };
    let phys = folio.phys_u64();
    if let Some(_guard) = PageGuard::try_lock(folio.phys()) {
        let unmapped = phys_to_page(folio.phys()).is_some_and(|pg| pg.mapcount() == 0);
        if unmapped && holds(phys, e) {
            try_free_swap(phys);
        }
    }
}

/// The page of swap entry `e` for a fault (Linux do_swap_page +
/// swapin), locked and with a reference: the swap-cache page if there
/// is one, else a new page read from the slot into the cache. Sleeps
/// (page lock, I/O): mmap_lock held for reading, no spinlock. `Retry`
/// if the slot was freed meanwhile (the PTE changed). `major` is set if
/// the page was not in the cache (Linux VM_FAULT_MAJOR).
pub fn read_swap_page(e: SwapEntry, major: &mut bool) -> Result<LockedFolio, VmFault> {
    loop {
        if let Some(folio) = lookup(e) {
            let phys = folio.phys_u64();
            let locked = folio.lock_owned();
            if holds(phys, e) {
                return Ok(locked);
            }
            continue;
        }
        *major = true;
        match swapcache_prepare(e) {
            Ok(()) => return read_new(e),
            // Another task is reading it in: sleep until its page
            // shows up or its claim goes (Linux: the racer sleeps on
            // the locked folio)
            Err(true) => super::swapfile::swap_wait(e).wait_event(|| settled(e)),
            Err(false) => return Err(VmFault::Retry),
        }
    }
}

/// A claim on `e` settled: its page is in the swap cache, or nobody
/// holds SWAP_HAS_CACHE any more
fn settled(e: SwapEntry) -> bool {
    if lookup(e).is_some() {
        return true;
    }
    !super::swapfile::swapcache_busy(e)
}

/// Read `e`, whose slot this task claimed (SWAP_HAS_CACHE), into a new
/// locked swap-cache page
fn read_new(e: SwapEntry) -> Result<LockedFolio, VmFault> {
    let Some(frame) =
        crate::mm::vma::fault::alloc_user_charged(crate::mm::memcontrol::ChargeKind::Anon)
    else {
        swapcache_clear(e);
        return Err(VmFault::Oom);
    };
    let pa = frame.into_raw();
    let phys = pa.as_u64();
    // SAFETY: `frame` is a freshly allocated user anon frame with our refcount.
    let folio = unsafe { Folio::from_raw(pa) };
    let locked = folio
        .try_lock_owned()
        .ok()
        .expect("freshly allocated page unlocked");
    if !add(e, phys) {
        swapcache_clear(e);
        return Err(VmFault::Oom);
    }
    // Racers waiting on the claim find the (locked) page now
    super::swapfile::swap_wait(e).wake_all();
    if swap_read_page(e, phys).is_err() {
        delete(e, phys);
        return Err(VmFault::Bus);
    }
    // Mark swap-backed BEFORE adding to the LRU (Linux folio_set_swapbacked in
    // __read_swap_cache_async): `PG_ANON` is not set until `map_swap_page` runs,
    // so without `PG_SWAPBACKED` this page would land on `InactiveFile`.
    if let Some(pg) = phys_to_page(pa) {
        pg.set_flag(PageFlags::SWAPBACKED);
    }
    crate::mm::reclaim::lru::lru_add(phys);
    Ok(locked)
}

/// swapoff: bring every page of `si` back into memory (Linux
/// try_to_unuse): every tmpfs page and every swap PTE of the device in
/// every address space is brought in, then the cache pages left are
/// dropped, pass after pass until no slot is in use. There is no bound
/// on the passes: an address space that could not be taken as a user
/// is freeing its swap in its teardown, at its own pace, and reclaim
/// may put a page back behind a pass. ENOMEM if a page cannot be read,
/// EINTR if a signal is pending while slots are still in use.
pub fn try_to_unuse(si: &Arc<SwapInfo>) -> Result<(), KernelError> {
    while si.inuse.load(Ordering::Acquire) != 0 {
        if crate::sync::waitqueue::signal_pending() {
            return Err(KernelError::Interrupted);
        }
        crate::mm::cache::filemap::unuse_shmem(si.swap_type)?;
        unuse_mms(si.swap_type)?;
        drop_cache(si);
        crate::task::sched::cond_resched();
    }
    Ok(())
}

/// Fault in the swap PTEs of type `ty` in every address space that may
/// have some (Linux try_to_unuse's walk of init_mm.mmlist): each one
/// still in use is taken as a user under the list's lock, which is
/// dropped for the faults; a user keeps it listed, so the walk goes on
/// from it. The previous one's user goes with the lock released (its
/// last drop takes the lock to unlink it). A pending signal ends the
/// walk early (the caller returns EINTR).
fn unuse_mms(ty: u8) -> Result<(), KernelError> {
    let mut l = crate::mm::mmlist().lock();
    let mut cur = l.front();
    let mut prev = None;
    while let Some(mm) = cur {
        if crate::sync::waitqueue::signal_pending() {
            break;
        }
        let Some(user) = crate::mm::mmget_not_zero(&mm) else {
            cur = l.next(&mm);
            continue;
        };
        drop(l);
        drop(prev.take());
        unuse_mm(&user, ty)?;
        prev = Some(user);
        l = crate::mm::mmlist().lock();
        cur = l.next(&mm);
    }
    drop(l);
    drop(prev);
    Ok(())
}

/// Fault in the swap PTEs of type `ty` in `mm`
fn unuse_mm(mm: &crate::mm::Mm, ty: u8) -> Result<(), KernelError> {
    let map = mm.mmap_read_killable()?;
    let t = crate::mm::pgtable::PgTables::new(mm, &map);
    for vma in map.iter().filter(|v| v.has_anon_vma()) {
        let (mut addr, vma_end) = vma.range();
        while addr < vma_end {
            match crate::mm::vma::memory::next_swap_pte(t, addr, vma_end, ty) {
                Some(a) => {
                    crate::mm::vma::fault::unuse_pte(mm, t, vma, a)
                        .map_err(|_| KernelError::OutOfMemory)?;
                    addr = a + crate::mm::PAGE_SIZE;
                }
                None => break,
            }
        }
    }
    Ok(())
}

/// Drop the cache pages of `si` no swap PTE needs (swapoff)
fn drop_cache(si: &SwapInfo) {
    // One slot per lock hold, from the last one found (Linux
    // try_to_unuse walks the slots; nothing collected under the lock)
    let last = si.max.saturating_sub(1);
    let mut from = 0;
    loop {
        // The guard ends with this statement: the body takes the lock
        let found = si.cache.lock().find(from, last, None);
        let Some((off, _)) = found else {
            break;
        };
        from = off + 1;
        let e = SwapEntry::new(si.swap_type, off);
        if let Some(folio) = lookup(e) {
            let phys = folio.phys_u64();
            let _guard = folio.lock();
            if holds(phys, e) {
                try_free_swap(phys);
            }
        }
    }
}

/// Free the cache's index of a device swapoff emptied
pub fn destroy_cache(si: &SwapInfo) {
    // Empty by now (every slot free): only index nodes are left
    si.cache.lock().destroy(&mut |_| {});
}

/// Pages in every swap cache (meminfo SwapCached)
pub fn total_cached() -> u64 {
    super::swapfile::SWAP_INFO
        .read()
        .dev
        .iter()
        .flatten()
        .map(|si| si.cached.load(Ordering::Relaxed))
        .sum()
}
