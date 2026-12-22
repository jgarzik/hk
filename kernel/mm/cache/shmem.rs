//! Shmem / tmpfs swap-in, swap-out, fallocate, and swapoff (`shmem_unuse`)
//! (Linux `mm/shmem.c`)

use core::sync::atomic::Ordering;

use super::filemap::{
    AS_SHMEM, AddressSpace, Lookup, PAGE_SIZE, count_file, find_get, grab, lookup_entry, page,
    put_page, remove, set_uptodate, uptodate,
};
use crate::FRAME_ALLOCATOR;
use crate::fs::inode::Inode;
use crate::mm::PhysAddr;
use crate::mm::alloc::page::{Folio, LockedFolio, PG_LOCKED, PG_SWAPBACKED};
use crate::mm::reclaim::swap::swap_entry::SwapEntry;
use crate::util::error::KernelError;

/// Encode a `SwapEntry` as an `i_pages` XArray value (bit 0 = 1; physical
/// page addresses are 4 KiB-aligned so bit 0 is always 0).
#[inline]
pub(super) fn xa_mk_swap(e: SwapEntry) -> u64 {
    debug_assert!(e.is_valid());
    (e.raw() << 1) | 1
}

/// True if an `i_pages` XArray entry encodes a swapped-out shmem page
#[inline]
pub(super) fn xa_is_swap(v: u64) -> bool {
    v & 1 != 0
}

/// Decode a swap entry stored in `i_pages`
#[inline]
pub(super) fn xa_to_swap(v: u64) -> SwapEntry {
    debug_assert!(xa_is_swap(v));
    SwapEntry::from_raw(v >> 1)
}

/// Swap in a shmem page whose swap entry `e` sits at `m.i_pages[index]`
/// (Linux `shmem_swapin_folio`).
///
/// Inserts a locked, not-yet-uptodate frame into `i_pages` before starting
/// swap I/O so concurrent readers/faults wait on the page lock instead of
/// issuing duplicate swap reads. On success, returns `Ok(Some(locked))`,
/// or `Ok(None)` if the slot changed before we installed the frame (caller
/// should retry).
pub(super) fn shmem_swapin(
    m: &AddressSpace,
    index: u64,
    e: SwapEntry,
) -> Result<Option<LockedFolio>, KernelError> {
    let kind = if m.has_flag(AS_SHMEM) {
        crate::mm::memcontrol::ChargeKind::Shmem
    } else {
        crate::mm::memcontrol::ChargeKind::File
    };
    let phys = crate::mm::vma::fault::alloc_user_charged(kind).ok_or(KernelError::OutOfMemory)?;
    let pg = page(phys);
    pg.flags
        .fetch_or(PG_LOCKED | PG_SWAPBACKED, Ordering::Acquire);
    pg.index.store(index, Ordering::Relaxed);
    pg.mapping.store(m.key(), Ordering::Release);
    FRAME_ALLOCATOR.incref(phys);

    let installed = {
        let mut pages = m.i_pages.lock();
        if pages.load(index) == xa_mk_swap(e) {
            let old = pages.store(index, phys, &mut || None);
            debug_assert_eq!(old, Some(xa_mk_swap(e)));
            crate::sync::Sole::sole_add(&m.nrpages, 1);
            crate::sync::Sole::sole_add(&m.swapped, u64::MAX);
            true
        } else {
            false
        }
    };
    if !installed {
        pg.mapping.store(0, Ordering::Release);
        pg.flags
            .fetch_and(!(PG_LOCKED | PG_SWAPBACKED), Ordering::Release);
        // Drop cache ref + our alloc ref
        put_page(phys);
        put_page(phys);
        return Ok(None);
    }

    // SAFETY: `phys` is a freshly allocated shmem frame with our refcount and
    // `PG_LOCKED` set above before publication in `i_pages`.
    let locked = unsafe { LockedFolio::from_locked_raw(PhysAddr::new(phys)) };

    // Read the page from swap with only the page lock held (I/O sleeps).
    if crate::mm::reclaim::swap::swapfile::swap_read_page(e, phys).is_err() {
        let restored = {
            let mut pages = m.i_pages.lock();
            if pg.mapping.load(Ordering::Acquire) == m.key() {
                let old = pages.store(index, xa_mk_swap(e), &mut || None);
                debug_assert_eq!(old, Some(phys));
                pg.mapping.store(0, Ordering::Release);
                crate::sync::Sole::sole_add(&m.nrpages, u64::MAX);
                crate::sync::Sole::sole_add(&m.swapped, 1);
                true
            } else {
                false
            }
        };
        drop(locked);
        if restored {
            put_page(phys);
        }
        return Err(KernelError::Io);
    }

    set_uptodate(phys);
    count_file(m, 1);
    crate::mm::reclaim::lru::lru_add(phys);
    // Free the swap slot now that the data is safely resident in RAM
    crate::mm::reclaim::swap::swapfile::swap_free(e);
    Ok(Some(locked))
}

/// Like `find_get`, but transparently swaps in a swapped-out shmem page
/// (returning an unlocked uptodate folio, or `None` for a hole);
/// `swapped` is set if it was swapped out.
pub(super) fn find_get_or_swapin(
    m: &AddressSpace,
    index: u64,
    swapped: &mut bool,
) -> Result<Option<Folio>, KernelError> {
    loop {
        match lookup_entry(m, index) {
            Lookup::None => return Ok(None),
            Lookup::Page(f) => return Ok(Some(f)),
            Lookup::Swap(e) => {
                *swapped = true;
                let _inv = m.invalidate_lock.read();
                if let Some(locked) = shmem_swapin(m, index, e)? {
                    return Ok(Some(locked.unlock()));
                }
            }
        }
    }
}

/// Allocate the pages of bytes [start, end) of a file whose cache is
/// its only copy (Linux shmem_fallocate, SGP_FALLOC): each new page is
/// charged and cached locked, then left unlocked and not uptodate (it
/// reads as zeros: `read_folio` fills it), so a failure can remove just
/// those again; a page left so by an earlier fallocate is zeroed and
/// made uptodate now, so that undo cannot take it. A fatal signal stops
/// it (EINTR). The caller holds i_rwsem.
pub fn falloc_range(inode: &Inode, start: u64, end: u64) -> Result<(), KernelError> {
    let m = inode.i_mapping();
    let ps = PAGE_SIZE as u64;
    let (first, past) = (start / ps, end.div_ceil(ps));
    for index in first..past {
        let r = if crate::signal::fatal_signal_pending() {
            Err(KernelError::Interrupted)
        } else {
            falloc_page(m, index)
        };
        if let Err(e) = r {
            if index > first {
                undo_falloc(m, first, index - 1);
            }
            return Err(e);
        }
    }
    Ok(())
}

/// One page of `falloc_range`
fn falloc_page(m: &AddressSpace, index: u64) -> Result<(), KernelError> {
    let old = match lookup_entry(m, index) {
        Lookup::Swap(_) => return Ok(()),
        Lookup::Page(f) => Some(f),
        Lookup::None => None,
    };
    let had_old = old.is_some();
    let locked = match old {
        Some(f) => f.lock_owned(),
        None => grab(m, index)?,
    };
    let phys = locked.phys_u64();
    if had_old && !uptodate(phys) {
        locked.zero_all();
        set_uptodate(phys);
    }
    Ok(())
}

/// Remove the pages with index in [first, last] that are not uptodate:
/// those a failed `falloc_range` added (Linux shmem_undo_range,
/// unfalloc)
fn undo_falloc(m: &AddressSpace, first: u64, last: u64) {
    for index in first..=last {
        if let Some(folio) = find_get(m, index) {
            let locked = folio.lock_owned();
            let phys = locked.phys_u64();
            if !uptodate(phys) {
                remove(m, phys);
            }
        }
    }
}

/// Allocate a swap slot, write the unmapped locked shmem page `phys` to swap,
/// and acquire the XArray swap-slot reference (`SWAP_HAS_CACHE | 1`) in
/// preparation for `filemap::remove_mapping(..., Some(e))` (Linux
/// `shmem_writeout`).
///
/// Called by `vmscan::shrink_folio_list` after locking, reference checking,
/// and unmapping via `i_mmap`. Returns `None` if another holder holds a
/// refcount (`> 2`), swap space is full, or swap I/O fails.
pub fn shmem_pageout(phys: u64) -> Option<SwapEntry> {
    let pg = page(phys);
    // Fast-fail before allocating swap / doing I/O if another reader holds a ref
    if pg.refcount.load(Ordering::Acquire) > 2 {
        return None;
    }

    let e = crate::mm::reclaim::swap::swapfile::get_swap_page()?;

    if crate::mm::reclaim::swap::swapfile::swap_write_page(e, phys).is_err() {
        crate::mm::reclaim::swap::swapfile::swapcache_clear(e);
        return None;
    }

    // Take the shmem XArray's swap-slot reference (count becomes SWAP_HAS_CACHE | 1)
    // before installing `xa_mk_swap(e)`. Keeping SWAP_HAS_CACHE across the
    // `i_pages` lock ensures that even if a racing `shmem_swapin` frees count 1
    // immediately, our `swapcache_clear(e)` drops the slot cleanly to 0.
    if !crate::mm::reclaim::swap::swapfile::swap_duplicate(e) {
        crate::mm::reclaim::swap::swapfile::swapcache_clear(e);
        return None;
    }

    Some(e)
}

/// `swapoff`: swap back in every shmem page residing on swap device `ty`
/// (Linux `shmem_unuse`).
pub fn unuse_shmem(ty: u8) -> Result<(), KernelError> {
    let mut err: Result<(), KernelError> = Ok(());
    crate::fs::superblock::iterate_supers(|sb| {
        if err.is_err() {
            return;
        }
        crate::fs::inode::for_each_sb_inode(sb, &mut |inode| {
            let m = inode.i_mapping();
            if m.swapped() == 0 {
                return true;
            }
            if let Err(e) = unuse_shmem_mapping(m, ty) {
                err = Err(e);
                return false;
            }
            true
        });
    });
    err
}

fn unuse_shmem_mapping(m: &AddressSpace, ty: u8) -> Result<(), KernelError> {
    let mut at = 0u64;
    loop {
        if crate::signal::fatal_signal_pending() {
            return Err(KernelError::Interrupted);
        }
        let found = {
            let pages = m.i_pages.lock();
            pages.find(at, u64::MAX, None)
        };
        let Some((index, v)) = found else {
            return Ok(());
        };
        if xa_is_swap(v) {
            let e = xa_to_swap(v);
            if e.swap_type() == ty {
                let _inv = m.invalidate_lock.read();
                let _ = shmem_swapin(m, index, e)?;
            }
        }
        match index.checked_add(1) {
            Some(next) => at = next,
            None => return Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xa_swap_encoding_roundtrips_and_disjoint_from_phys() {
        for ty in [0u8, 1, 7, 31] {
            for off in [1u64, 42, 0x12345, (1u64 << 32) - 1] {
                let e = SwapEntry::new(ty, off);
                let enc = xa_mk_swap(e);
                assert_ne!(enc, 0);
                assert!(xa_is_swap(enc));
                let dec = xa_to_swap(enc);
                assert_eq!(dec.swap_type(), ty);
                assert_eq!(dec.offset(), off);
            }
        }
        // Physical page addresses are 4 KiB-aligned, so bit 0 is always 0
        for pfn in [1u64, 16, 0x10_0000] {
            assert!(!xa_is_swap(pfn << 12));
        }
    }
}
