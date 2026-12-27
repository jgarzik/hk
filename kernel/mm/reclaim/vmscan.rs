//! Page reclaim and kswapd (Linux mm/vmscan.c)
//!
//! Manages 4-list LRU reclaim (`InactiveFile`/`ActiveFile` and
//! `InactiveAnon`/`ActiveAnon`), PTE accessed-bit aging, priority scan
//! scaling (`DEF_PRIORITY = 12` down to `0`), dirty file writeback via
//! `Aops::writepage`, anonymous swapout, slab shrinkers (`shrink_slab`),
//! `vm.swappiness`, and the background `kswapd0` kernel daemon.
//!
//! Callers:
//! - `kswapd0` (`wakeup_kswapd`, `balance_pgdat`): wakes when an allocation
//!   finds no zone it may use above `Wmark::Low` and reclaims until one is
//!   above `Wmark::High`.
//! - Direct reclaim (`try_to_free_pages`): allocator slowpath scans from
//!   `DEF_PRIORITY` down to `0` until `nr_to_reclaim` pages are freed.
//!   Reclaim for an allocation that only ZONE_DMA32 can serve takes pages
//!   of that zone only (`ScanControl.highest`).
//! - `MADV_PAGEOUT` (`reclaim_pages`): direct swapout of isolated pages.
//!
//! Reclaim takes no `mmap_lock` (the caller may hold one for reading) and
//! uses trylock on `AnonVmaRoot.rwsem`, `i_mmap`, page locks, and
//! `s_umount` under `PF_MEMALLOC`.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use super::lru::{self, Lru};
use super::swap::swap_entry::SwapEntry;
use super::swap::swap_state;
use super::swap::swapfile::get_swap_page;
use crate::FRAME_ALLOCATOR;
use crate::fs::inode::{Inode, InodeRef};
use crate::mm::PhysAddr;
use crate::mm::alloc::folio::{FolioLock, PageGuard};
use crate::mm::alloc::page::{Page, PageFlags};
use crate::mm::alloc::page_alloc::Wmark;
use crate::mm::alloc::pgdat::ZoneType;
use crate::mm::alloc::sparse::phys_to_page;
use crate::mm::cache::filemap::{self, AddressSpace, AsFlags};
use crate::mm::cache::{shmem, truncate};
use crate::mm::vma::rmap::{FolioRef, UnmapResult};
use crate::sync::waitqueue::WaitQueue;
use crate::util::error::KernelError;
use crate::util::xarray::{MARK_DIRTY, MARK_WRITEBACK};

/// Pages direct reclaim targets per pass (Linux SWAP_CLUSTER_MAX)
pub const SWAP_CLUSTER_MAX: usize = 32;

/// Starting scan priority (Linux `DEF_PRIORITY`: scans `len >> 12` first,
/// escalating down to `0` = full scan)
pub const DEF_PRIORITY: usize = 12;

/// `vm.swappiness` (0..=200, default 60, Linux `vm_swappiness`)
static SWAPPINESS: AtomicU64 = AtomicU64::new(60);

/// Current `vm.swappiness` setting
fn swappiness() -> u64 {
    SWAPPINESS.load(Ordering::Relaxed)
}

/// Update `vm.swappiness` (0..=200)
fn set_swappiness(v: u64) {
    SWAPPINESS.store(v.min(200), Ordering::Relaxed);
}

/// /proc/sys/vm files of page reclaim
pub static VMSCAN_CTLS: &[crate::sysctl::Ctl] = &[crate::sysctl::Ctl::ints(
    "vm/swappiness",
    0o644,
    || alloc::vec![swappiness() as i64],
    |v| {
        crate::sysctl::range(v[0], 0, 200)?;
        set_swappiness(v[0] as u64);
        Ok(())
    },
)];

/// Unified outcome of attempting to reclaim one isolated folio
/// (Linux `shrink_folio_list`)
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum ReclaimFate {
    /// Detached from mapping / swap cache, refcount frozen `2 -> 0`, and freed
    Reclaimed,
    /// Promote to the active LRU list (`ActiveAnon` / `ActiveFile`)
    Activate,
    /// Return to the inactive LRU list (`InactiveAnon` / `InactiveFile`)
    Keep,
    /// Unevictable (`AS_UNEVICTABLE`, `VM_LOCKED`, or DMA-pinned): kept on
    /// the active list (hk uses 4 LRU lists)
    Unevictable,
}

/// Per-batch options controlling `shrink_folio_list`
#[derive(Clone, Copy, Debug)]
struct ReclaimOpts {
    /// May start I/O (swap allocation/writeout or dirty file writeback)
    io: bool,
    /// Ignore PTE accessed bits and `PG_REFERENCED` (`MADV_PAGEOUT`)
    ignore_references: bool,
    /// May invoke filesystem `->writepage` (true only for `kswapd0`)
    may_writepage: bool,
}

/// Classification of an isolated, locked folio inside `shrink_folio_list`
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum FolioKind {
    /// Anonymous user folio (`PG_ANON`)
    Anon,
    /// Regular page-cache file folio (evictable, non-shmem)
    File { index: u64 },
    /// Tmpfs / shmem folio (`AS_SHMEM`, swap-backed)
    Shmem { index: u64 },
}

/// A classified, locked folio: what the steps of `shrink_folio_list`
/// after the classification are told about it (Linux passes the folio,
/// which carries its mapping and index)
struct Victim<'a, 'p, I> {
    phys: u64,
    pg: &'a Page,
    kind: FolioKind,
    /// The host inode (None for an anonymous folio)
    inode: Option<&'p I>,
}

/// Operations backing the unified `shrink_folio_list` state machine.
/// Monomorphized over zero-sized `KernelReclaimOps` in production (zero
/// runtime overhead) and over an in-memory harness in host unit tests.
trait ReclaimOps<'a> {
    type InodePin;
    type UmountPin<'u>
    where
        Self::InodePin: 'u;
    type Lock;

    /// Look up the `Page` descriptor for physical address `phys`
    fn page(&self, phys: u64) -> Option<&'a Page>;

    /// Try to acquire `PG_locked` without sleeping (Linux `folio_trylock`)
    fn try_lock(&self, phys: u64) -> Option<Self::Lock>;

    /// True if a device may be DMA-pinning `phys` (`maybe_dma_pinned`)
    fn maybe_dma_pinned(&self, phys: u64) -> bool;

    /// Classify the locked folio and pin its host inode into `inode_pin`
    /// (which outlives `lock` so `PG_locked` always unlocks before `iput`).
    fn classify_and_grab(
        &mut self,
        phys: u64,
        pg: &'a Page,
        lock: &Self::Lock,
        inode_pin: &mut Option<Self::InodePin>,
    ) -> Result<FolioKind, ReclaimFate>;

    /// Try to take the superblock's `s_umount` read lock for a regular file
    /// folio (borrowing from `inode_pin` so it drops after `lock` and before
    /// `inode_pin`).
    fn trylock_super<'u>(
        &self,
        inode_pin: &'u Self::InodePin,
    ) -> Result<Option<Self::UmountPin<'u>>, ReclaimFate>;

    /// Test and clear PTE accessed bits; returns `(referenced_ptes, vm_locked)`.
    fn folio_referenced(&mut self, f: &Victim<'a, '_, Self::InodePin>) -> (usize, bool);

    /// Allocate a swap slot and insert an anonymous folio into the swap cache
    /// if not already cached (Linux `add_to_swap`).
    fn add_to_swap(&mut self, phys: u64, pg: &'a Page, io: bool) -> Result<SwapEntry, ReclaimFate>;

    /// Unmap all PTEs referencing this folio (Linux `try_to_unmap`).
    fn try_to_unmap(
        &mut self,
        f: &Victim<'a, '_, Self::InodePin>,
        anon_swap: Option<SwapEntry>,
    ) -> UnmapResult;

    /// Kind-specific writeout/swapout step after unmapping:
    /// - Anon: write dirty swap-cache folio to `anon_swap`
    /// - File: write dirty file folio via `Aops::writepage` (`kswapd0` only)
    /// - Shmem: allocate swap slot, write folio, duplicate slot ref
    fn pageout(
        &mut self,
        f: &Victim<'a, '_, Self::InodePin>,
        lock: &Self::Lock,
        anon_swap: Option<SwapEntry>,
        opts: ReclaimOpts,
    ) -> Result<Option<SwapEntry>, ReclaimFate>;

    /// Shared mapping removal and refcount freeze (`2 -> 0`, Linux
    /// `__remove_mapping`).
    fn remove_mapping(
        &mut self,
        f: &Victim<'a, '_, Self::InodePin>,
        swap: Option<SwapEntry>,
    ) -> bool;

    /// Unlock a refcount-frozen folio without waking waiters and free its
    /// frame (uncharging memcg via `page_alloc::release`).
    fn unlock_and_free_frozen(&mut self, phys: u64, lock: Self::Lock);

    /// Return an un-reclaimed isolated folio to LRU list `list` and drop its
    /// isolation reference.
    fn putback(&mut self, phys: u64, list: Lru);
}

/// Classification of a locked non-anonymous page-cache folio for reclaim.
enum ReclaimMapping {
    /// Regular page-cache file folio (`inode` pinned via `igrab`)
    File { inode: InodeRef, index: u64 },
    /// Tmpfs / shmem folio (`AS_SHMEM`, `inode` pinned via `igrab`)
    Shmem { inode: InodeRef, index: u64 },
    /// Mapping is marked `AS_UNEVICTABLE` (ramfs, `noswap` tmpfs)
    Unevictable,
    /// Not ready for reclaim (not uptodate, detached from mapping, or inode dying)
    NotReady,
}

/// Test whether an isolated active file page was recently referenced (used by
/// `vmscan::shrink_active_list` for `ActiveFile`). Locks the page via trylock
/// to safely read its `AddressSpace`.
fn active_file_referenced(phys: u64) -> bool {
    let Some(_guard) = PageGuard::try_lock(PhysAddr::new(phys)) else {
        return true;
    };
    let pg = filemap::page(phys);
    // Match Linux shrink_active_list: clear PTE young bits and PG_REFERENCED;
    // keep active ONLY unevictable, VM_LOCKED, or referenced executable file
    // code pages (VM_EXEC && !AS_SHMEM). All other active pages demote to
    // inactive so active lists actually drain under memory pressure.
    let _ = pg.test_clear_referenced();
    // SAFETY: page lock is held across the borrow of `m`.
    match unsafe { filemap::locked_mapping(phys) } {
        Some(m) => {
            if m.has_flag(AsFlags::UNEVICTABLE) {
                true
            } else {
                let index = pg.index();
                let (refs, locked, exec) =
                    crate::mm::vma::rmap::folio_referenced_file(m, index, phys);
                locked || (!m.has_flag(AsFlags::SHMEM) && refs > 0 && exec)
            }
        }
        None => false,
    }
}

/// Classify a locked non-anonymous page-cache folio and pin its host inode via
/// `host_igrab` for `vmscan::shrink_folio_list`.
///
/// The returned `InodeRef` MUST be stored in a binding that outlives `_lock`
/// so `PG_locked` always unlocks before a final `iput`.
fn classify_reclaim_folio(phys: u64, _lock: &FolioLock<'_>) -> ReclaimMapping {
    // Never reclaim or swap out a `!PG_UPTODATE` page (e.g. an unzeroed
    // `fallocate` placeholder), or subsequent `shmem_swapin()` would mark
    // stale RAM uptodate.
    if !filemap::uptodate(phys) {
        return ReclaimMapping::NotReady;
    }
    // SAFETY: `_lock` proves `PG_locked` is held across this call; `m` is only
    // borrowed locally to inspect flags and call `host_igrab`.
    let Some(m) = (unsafe { filemap::locked_mapping(phys) }) else {
        return ReclaimMapping::NotReady;
    };
    if m.has_flag(AsFlags::UNEVICTABLE) {
        return ReclaimMapping::Unevictable;
    }
    let is_shmem = m.has_flag(AsFlags::SHMEM);
    let Some(inode) = filemap::host_igrab(m) else {
        return ReclaimMapping::NotReady;
    };
    let index = filemap::page(phys).index();
    if is_shmem {
        ReclaimMapping::Shmem { inode, index }
    } else {
        ReclaimMapping::File { inode, index }
    }
}

/// Write back one unmapped, locked, dirty file page during reclaim (Linux
/// `pageout` file branch). Caller holds `PG_locked` and `s_umount` read lock
/// and has already unmapped all PTEs via `try_to_unmap_file`.
fn reclaim_writepage(inode: &Inode, lock: &FolioLock<'_>, index: u64) -> Result<(), KernelError> {
    let m = inode.i_mapping();
    let phys = lock.phys_u64();
    let pg = filemap::page(phys);
    {
        let mut pages = m.i_pages.lock();
        pages.clear_mark(index, MARK_DIRTY);
        pages.set_mark(index, MARK_WRITEBACK);
    }
    // `try_to_unmap_file()` already unmapped every PTE under the page lock,
    // so no blocking `mkclean()` (`i_mmap.read()`) is needed here.
    let write_res = if filemap::test_clear_dirty(pg) {
        m.aops().writepage(inode, lock, index)
    } else {
        Ok(())
    };
    m.i_pages.lock().clear_mark(index, MARK_WRITEBACK);
    if let Err(e) = write_res {
        filemap::mapping_set_error(inode, e);
        return Err(e);
    }
    Ok(())
}

/// Remove a locked, unmapped file or shmem folio from `m.i_pages` by
/// atomically freezing its refcount `2 -> 0` under `m.i_pages.lock()`
/// (Linux `__remove_mapping`).
///
/// - `swap == None` (regular file): releases private buffers via
///   `filemap_release_folio`, verifies clean & not under writeback, erases the
///   XArray entry, decrements `nrpages` / `NR_FILE_PAGES`, and uncharges
///   `PageAcct`.
/// - `swap == Some(e)` (shmem): replaces the XArray entry with `xa_mk_swap(e)`,
///   decrements `nrpages`, increments `swapped`, clears `SWAP_HAS_CACHE`
///   (keeping tmpfs `used_blocks` charged while swapped), and decrements
///   `NR_FILE_PAGES` / `NR_SHMEM`. On freeze failure, releases both the XArray
///   swap reference and `SWAP_HAS_CACHE`.
///
/// Returns `true` if frozen and detached (caller unlocks frozen and calls
/// `FRAME_ALLOCATOR.free_frozen`).
fn remove_mapping(m: &AddressSpace, phys: u64, index: u64, swap: Option<SwapEntry>) -> bool {
    let pg = filemap::page(phys);
    if swap.is_none() && !filemap::filemap_release_folio(m, phys) {
        return false;
    }

    let frozen = {
        let mut pages = m.i_pages.lock();
        let state_ok = pg.mapping_key() == m.key()
            && pages.load(index) == phys
            && (swap.is_some() || (!filemap::page_dirty(phys) && !filemap::writeback(phys)));
        if state_ok && pg.try_freeze_refcount(2, 0) {
            match swap {
                Some(e) => {
                    let old = pages.store(index, shmem::xa_mk_swap(e), None);
                    debug_assert_eq!(old, Some(phys));
                    crate::sync::Sole::sole_add(&m.swapped, 1);
                }
                None => {
                    let old = pages.erase(index);
                    debug_assert_eq!(old, phys);
                }
            }
            pg.clear_mapping_key();
            crate::sync::Sole::sole_add(&m.nrpages, u64::MAX);
            true
        } else {
            false
        }
    };

    match (swap, frozen) {
        (Some(e), true) => {
            super::swap::swapfile::swapcache_clear(e);
            // Swapped shmem pages leave RAM (NR_FILE_PAGES / NR_SHMEM decrease),
            // while tmpfs `used_blocks` remains charged until truncated/evicted.
            filemap::count_file(m, -1);
        }
        (Some(e), false) => {
            super::swap::swapfile::swap_free(e);
            super::swap::swapfile::swapcache_clear(e);
        }
        (None, true) => {
            filemap::count_file(m, -1);
            m.uncharge(1);
        }
        (None, false) => {}
    }
    frozen
}

/// Drop up to `nr` clean, unmapped page-cache pages (fallback helper)
fn shrink_cache(nr: usize) -> usize {
    let mut freed = 0;
    filemap::for_each_cache_inode(true, &mut |inode| {
        freed += truncate::invalidate_clean(inode, 0, u64::MAX) as usize;
        freed < nr
    });
    freed
}

/// Production reclaim backend (zero-sized: fully inlined by monomorphization)
struct KernelReclaimOps;

impl ReclaimOps<'static> for KernelReclaimOps {
    type InodePin = InodeRef;
    type UmountPin<'u> = crate::sync::RwSemReadGuard<'u, ()>;
    type Lock = FolioLock<'static>;

    #[inline]
    fn page(&self, phys: u64) -> Option<&'static Page> {
        phys_to_page(PhysAddr::new(phys))
    }

    #[inline]
    fn try_lock(&self, phys: u64) -> Option<Self::Lock> {
        let guard = PageGuard::try_lock(PhysAddr::new(phys))?;
        // SAFETY: `phys` is an isolated user/page-cache frame held by `vmscan`
        // and locked by `guard` for the duration of `shrink_one_folio_with`.
        Some(unsafe { FolioLock::from_locked_guard(guard) })
    }

    #[inline]
    fn maybe_dma_pinned(&self, phys: u64) -> bool {
        crate::mm::vma::gup::maybe_dma_pinned(phys)
    }

    fn classify_and_grab(
        &mut self,
        phys: u64,
        pg: &'static Page,
        lock: &Self::Lock,
        inode_pin: &mut Option<Self::InodePin>,
    ) -> Result<FolioKind, ReclaimFate> {
        if pg.is_anon() {
            return Ok(FolioKind::Anon);
        }
        match classify_reclaim_folio(phys, lock) {
            ReclaimMapping::File { inode, index } => {
                *inode_pin = Some(inode);
                Ok(FolioKind::File { index })
            }
            ReclaimMapping::Shmem { inode, index } => {
                *inode_pin = Some(inode);
                Ok(FolioKind::Shmem { index })
            }
            ReclaimMapping::Unevictable => Err(ReclaimFate::Unevictable),
            ReclaimMapping::NotReady => Err(ReclaimFate::Keep),
        }
    }

    fn trylock_super<'u>(
        &self,
        inode_pin: &'u Self::InodePin,
    ) -> Result<Option<Self::UmountPin<'u>>, ReclaimFate> {
        match inode_pin.superblock() {
            Some(sb) => match crate::fs::superblock::super_trylock_shared(sb) {
                Some(g) => Ok(Some(g)),
                None => Err(ReclaimFate::Keep),
            },
            None => Ok(None),
        }
    }

    fn folio_referenced(&mut self, f: &Victim<'static, '_, InodeRef>) -> (usize, bool) {
        let phys = f.phys;
        if f.pg.mapcount() == 0 {
            return (0, false);
        }
        match f.kind {
            // SAFETY: a `Victim` is an isolated folio: `shrink_folio_list`
            // holds its isolation reference until it is freed or put back
            FolioKind::Anon => unsafe { crate::mm::vma::rmap::folio_referenced_anon(phys) },
            FolioKind::File { index } | FolioKind::Shmem { index } => {
                let Some(inode) = f.inode else {
                    return (0, false);
                };
                let (refs, locked, _exec) =
                    crate::mm::vma::rmap::folio_referenced_file(inode.i_mapping(), index, phys);
                (refs, locked)
            }
        }
    }

    fn add_to_swap(
        &mut self,
        phys: u64,
        pg: &'static Page,
        io: bool,
    ) -> Result<SwapEntry, ReclaimFate> {
        if !pg.is_swapcache() {
            if !io {
                return Err(ReclaimFate::Keep);
            }
            let Some(e) = get_swap_page() else {
                return Err(ReclaimFate::Activate);
            };
            if !swap_state::add(e, phys) {
                super::swap::swapfile::swapcache_clear(e);
                return Err(ReclaimFate::Activate);
            }
            pg.set_flag(PageFlags::DIRTY);
        }
        swap_state::entry_of(phys).ok_or(ReclaimFate::Activate)
    }

    fn try_to_unmap(
        &mut self,
        f: &Victim<'static, '_, InodeRef>,
        anon_swap: Option<SwapEntry>,
    ) -> UnmapResult {
        let phys = f.phys;
        if f.pg.mapcount() == 0 {
            return UnmapResult::Unmapped;
        }
        match f.kind {
            FolioKind::Anon => {
                let Some(e) = anon_swap else {
                    return UnmapResult::Busy;
                };
                // SAFETY: a `Victim` is an isolated folio:
                // `shrink_folio_list` holds its isolation reference
                // until it is freed or put back
                unsafe { crate::mm::vma::rmap::try_to_unmap(phys, e) }
            }
            FolioKind::File { index } | FolioKind::Shmem { index } => {
                let Some(inode) = f.inode else {
                    return UnmapResult::Busy;
                };
                crate::mm::vma::rmap::try_to_unmap_file(inode.i_mapping(), index, phys)
            }
        }
    }

    fn pageout(
        &mut self,
        f: &Victim<'static, '_, InodeRef>,
        lock: &Self::Lock,
        anon_swap: Option<SwapEntry>,
        opts: ReclaimOpts,
    ) -> Result<Option<SwapEntry>, ReclaimFate> {
        let (phys, pg) = (f.phys, f.pg);
        match f.kind {
            FolioKind::Anon => {
                let Some(e) = anon_swap else {
                    return Err(ReclaimFate::Activate);
                };
                // Written only if changed since the slot last held it (a page
                // read back from swap is mapped read-only while in swap cache)
                if pg.is_dirty() {
                    if !opts.io {
                        return Err(ReclaimFate::Keep);
                    }
                    pg.clear_flag(PageFlags::DIRTY);
                    if super::swap::swapfile::swap_write_page(e, phys).is_err() {
                        pg.set_flag(PageFlags::DIRTY);
                        return Err(ReclaimFate::Activate);
                    }
                }
                Ok(Some(e))
            }
            FolioKind::File { index } => {
                let Some(inode) = f.inode else {
                    return Err(ReclaimFate::Keep);
                };
                // Dirty file writeback from reclaim (Linux shrink_folio_list):
                // ONLY kswapd (`opts.may_writepage`) may call FS `->writepage`;
                // direct reclaim never issues FS writeback (avoids deadlocks
                // on filesystem locks and deep stack recursion).
                if filemap::page_dirty(phys) {
                    if !opts.io || !opts.may_writepage || !inode.i_mapping().aops().can_dirty() {
                        return Err(ReclaimFate::Activate);
                    }
                    if reclaim_writepage(inode, lock, index).is_err() {
                        return Err(ReclaimFate::Activate);
                    }
                }
                Ok(None)
            }
            FolioKind::Shmem { .. } => {
                let Some(e) = shmem::shmem_pageout(phys) else {
                    return Err(ReclaimFate::Keep);
                };
                Ok(Some(e))
            }
        }
    }

    fn remove_mapping(
        &mut self,
        f: &Victim<'static, '_, InodeRef>,
        swap: Option<SwapEntry>,
    ) -> bool {
        let phys = f.phys;
        match f.kind {
            FolioKind::Anon => swap.is_some_and(|e| swap_state::delete_frozen(e, phys, 2)),
            FolioKind::File { index } => f
                .inode
                .is_some_and(|inode| remove_mapping(inode.i_mapping(), phys, index, None)),
            FolioKind::Shmem { index } => f.inode.is_some_and(|inode| {
                swap.is_some_and(|e| remove_mapping(inode.i_mapping(), phys, index, Some(e)))
            }),
        }
    }

    #[inline]
    fn unlock_and_free_frozen(&mut self, phys: u64, lock: Self::Lock) {
        lock.unlock_frozen();
        FRAME_ALLOCATOR.free_frozen(phys);
    }

    #[inline]
    fn putback(&mut self, phys: u64, list: Lru) {
        lru::putback(phys, list, false);
    }
}

/// Reclaim one isolated folio through the unified Linux-shaped pipeline
/// (anon, regular file, and shmem):
/// 1. Trylock folio + DMA pin & writeback checks.
/// 2. Classify kind + grab host inode / `s_umount` (with drop order strictly
///    `PG_locked` -> `s_umount` -> `iput`).
/// 3. Reference/accessed check (`check_references`), honoring
///    `opts.ignore_references` uniformly for anon, shmem, AND file pages.
/// 4. Unmap from all page tables (`try_to_unmap`, allocating anon swap first).
/// 5. Kind-specific writeout/swapout (`pageout`).
/// 6. Shared `remove_mapping` (refcount freeze `2 -> 0`) + `unlock_frozen` + free.
fn shrink_one_folio_with<'a, O: ReclaimOps<'a>>(
    phys: u64,
    opts: ReclaimOpts,
    ops: &mut O,
) -> ReclaimFate {
    let Some(pg) = ops.page(phys) else {
        return ReclaimFate::Activate;
    };

    // Declare `inode_pin` first, `_umount_pin` second, and `lock` third so
    // Rust's reverse drop order ALWAYS unlocks `PG_locked` first, releases
    // `s_umount` second, and runs `iput` last — even on every early return.
    let mut inode_pin: Option<O::InodePin> = None;
    let mut _umount_pin: Option<O::UmountPin<'_>> = None;
    let Some(lock) = ops.try_lock(phys) else {
        return ReclaimFate::Keep;
    };

    // Step 1: DMA pin and writeback checks (common across all folio kinds)
    if ops.maybe_dma_pinned(phys) {
        return ReclaimFate::Unevictable;
    }
    if pg.is_writeback() {
        return ReclaimFate::Keep;
    }

    // Step 2: Classify kind and acquire mapping/inode pin + `s_umount` (file)
    let kind = match ops.classify_and_grab(phys, pg, &lock, &mut inode_pin) {
        Ok(k) => k,
        Err(fate) => return fate,
    };
    if matches!(kind, FolioKind::File { .. })
        && let Some(ip) = inode_pin.as_ref()
    {
        match ops.trylock_super(ip) {
            Ok(g) => _umount_pin = g,
            Err(fate) => return fate,
        }
    }

    // Shmem always requires swap I/O to leave RAM; bail before touching PTEs
    if matches!(kind, FolioKind::Shmem { .. }) && !opts.io {
        return ReclaimFate::Keep;
    }

    // Step 3: Reference/accessed check — honors `opts.ignore_references`
    // uniformly for anon, shmem, AND file pages (Linux `folio_check_references`)
    let f = Victim {
        phys,
        pg,
        kind,
        inode: inode_pin.as_ref(),
    };
    if !opts.ignore_references {
        let (refs, vm_locked) = ops.folio_referenced(&f);
        match crate::mm::vma::rmap::check_references(pg, refs, vm_locked) {
            FolioRef::Unevictable => return ReclaimFate::Unevictable,
            FolioRef::Activate => return ReclaimFate::Activate,
            FolioRef::Keep => return ReclaimFate::Keep,
            FolioRef::Reclaim => {}
        }
    }

    // Step 4a: Anon needs a swap slot before unmapping so PTEs become swap PTEs
    let anon_swap = if matches!(kind, FolioKind::Anon) {
        match ops.add_to_swap(phys, pg, opts.io) {
            Ok(e) => Some(e),
            Err(fate) => return fate,
        }
    } else {
        None
    };

    // Step 4b: Unmap from all page tables via reverse map (`try_to_unmap`)
    match ops.try_to_unmap(&f, anon_swap) {
        UnmapResult::Unmapped => {}
        UnmapResult::Unevictable => return ReclaimFate::Unevictable,
        UnmapResult::Busy => return ReclaimFate::Activate,
    }

    // Step 5: Kind-specific writeout/swapout
    let remove_swap = match ops.pageout(&f, &lock, anon_swap, opts) {
        Ok(s) => s,
        Err(fate) => return fate,
    };

    // Step 6: Shared `remove_mapping` (refcount freeze 2 -> 0) + free
    if !ops.remove_mapping(&f, remove_swap) {
        return ReclaimFate::Keep;
    }
    ops.unlock_and_free_frozen(phys, lock);
    ReclaimFate::Reclaimed
}

/// Reclaim isolated anonymous, shmem, or file folios (each holding an
/// isolation reference, Linux `shrink_folio_list`): returns the number freed;
/// folios kept are returned to their appropriate active/inactive LRU list.
fn shrink_folio_list_with<'a, O: ReclaimOps<'a>>(
    pages: Vec<u64>,
    opts: ReclaimOpts,
    ops: &mut O,
) -> usize {
    let mut freed = 0;
    for phys in pages {
        let anon_lru = ops
            .page(phys)
            .is_some_and(|pg| pg.is_anon() || pg.is_swapbacked());
        match shrink_one_folio_with(phys, opts, ops) {
            ReclaimFate::Reclaimed => freed += 1,
            ReclaimFate::Activate | ReclaimFate::Unevictable => {
                let l = if anon_lru {
                    Lru::ActiveAnon
                } else {
                    Lru::ActiveFile
                };
                ops.putback(phys, l);
            }
            ReclaimFate::Keep => {
                let l = if anon_lru {
                    Lru::InactiveAnon
                } else {
                    Lru::InactiveFile
                };
                ops.putback(phys, l);
            }
        }
    }
    freed
}

/// Production entry point for `shrink_folio_list`
fn shrink_folio_list(pages: Vec<u64>, opts: ReclaimOpts) -> usize {
    shrink_folio_list_with(pages, opts, &mut KernelReclaimOps)
}

/// The reclaiming task may start I/O: not under PF_MEMALLOC_NOIO
/// (Linux current_gfp_context clearing __GFP_IO and __GFP_FS)
fn may_io() -> bool {
    #[cfg(not(test))]
    {
        !crate::task::current::current().has_flag(crate::task::pf::MEMALLOC_NOIO)
    }
    #[cfg(test)]
    true
}

/// Reclaim the isolated pages of MADV_PAGEOUT (Linux `reclaim_pages`):
/// ignores accessed bits uniformly for anon, shmem, and file pages because
/// the caller explicitly requested pageout.
pub fn reclaim_pages(pages: Vec<u64>) -> usize {
    shrink_folio_list(
        pages,
        ReclaimOpts {
            io: may_io(),
            ignore_references: true,
            may_writepage: false,
        },
    )
}

/// What a reclaim pass may take (Linux `struct scan_control`)
struct ScanControl<'a> {
    /// Target number of pages to reclaim (Linux `nr_to_reclaim`)
    nr_to_reclaim: usize,
    /// Cumulative pages reclaimed across priority passes (Linux `nr_reclaimed`)
    nr_reclaimed: usize,
    /// May start I/O (`may_io`)
    io: bool,
    /// May invoke filesystem `->writepage` (true only for `kswapd0`)
    may_writepage: bool,
    /// Highest zone to take pages from (Linux `reclaim_idx`)
    highest: ZoneType,
    /// Target memcg slot bitmask (`None` = global reclaim, `Some` = memcg reclaim)
    target_memcg: Option<&'a [u64; crate::mm::memcontrol::MEMCG_SLOT_WORDS]>,
}

impl ScanControl<'_> {
    /// True when reclaiming globally (not scoped to a single memory cgroup)
    #[inline]
    fn is_global(&self) -> bool {
        self.target_memcg.is_none()
    }

    /// Reclaim options derived from this `ScanControl`
    #[inline]
    fn reclaim_opts(&self) -> ReclaimOpts {
        ReclaimOpts {
            io: self.io,
            ignore_references: false,
            may_writepage: self.may_writepage,
        }
    }

    /// Up to `nr` pages of list `l` this pass may take, each with a
    /// reference
    fn isolate(&self, l: Lru, nr: usize) -> Vec<u64> {
        let mut pages = Vec::new();
        if pages.try_reserve(nr).is_ok() {
            lru::isolate_tail(l, self.highest, nr, &mut pages, |p| {
                self.target_memcg
                    .is_none_or(|m| crate::mm::memcontrol::page_matches_slot_mask(p, m))
            });
        }
        pages
    }

    /// Pages on list `l` in the zones this pass may take from
    fn len(&self, l: Lru) -> usize {
        lru::LRUVEC.len_to(l, self.highest)
    }
}

/// Age up to `nr` pages from `active_list` (`ActiveAnon` or `ActiveFile`):
/// matches Linux `shrink_active_list` — anon pages are always deactivated
/// after clearing their PTE accessed bits (except `VM_LOCKED`), while active
/// file pages stay active only when referenced in an executable (`VM_EXEC`)
/// mapping (or `VM_LOCKED` / `AS_UNEVICTABLE`).
fn shrink_active_list(active_list: Lru, nr: usize, sc: &ScanControl<'_>) {
    if nr == 0 {
        return;
    }
    let inactive_list = match active_list {
        Lru::ActiveAnon => Lru::InactiveAnon,
        Lru::ActiveFile => Lru::InactiveFile,
        _ => return,
    };
    for phys in sc.isolate(active_list, nr) {
        let keep_active = match active_list {
            Lru::ActiveAnon => {
                if let Some(pg) = phys_to_page(crate::mm::PhysAddr::new(phys))
                    && pg.is_anon()
                {
                    // SAFETY: isolated above with a reference
                    // (`ScanControl::isolate`), held until the putback
                    let (_refs, locked) =
                        unsafe { crate::mm::vma::rmap::folio_referenced_anon(phys) };
                    let _ = pg.test_clear_referenced();
                    locked
                } else {
                    active_file_referenced(phys)
                }
            }
            Lru::ActiveFile => active_file_referenced(phys),
            _ => false,
        };
        if keep_active {
            lru::putback(phys, active_list, false);
        } else {
            lru::putback(phys, inactive_list, false);
        }
    }
}

/// Scan up to `nr` pages from `inactive_list` (`InactiveAnon` or
/// `InactiveFile`), aging the matching active list first if inactive is low.
fn shrink_inactive_list(inactive_list: Lru, nr: usize, sc: &ScanControl<'_>) -> usize {
    if nr == 0 {
        return 0;
    }
    let active_list = match inactive_list {
        Lru::InactiveAnon => Lru::ActiveAnon,
        Lru::InactiveFile => Lru::ActiveFile,
        _ => return 0,
    };
    let inactive_len = sc.len(inactive_list);
    let active_len = sc.len(active_list);
    if active_len > 0 && (!sc.is_global() || inactive_len < nr || inactive_len * 2 < active_len) {
        shrink_active_list(active_list, nr, sc);
    }
    let pages = sc.isolate(inactive_list, nr);
    if pages.is_empty() {
        return 0;
    }
    shrink_folio_list(pages, sc.reclaim_opts())
}

/// Compute scan targets `(file_scan, anon_scan)` at `priority` using
/// `vm.swappiness` (Linux `get_scan_count`).
fn scan_targets(priority: usize, can_swap: bool, sc: &ScanControl<'_>) -> (usize, usize) {
    let file_len = sc.len(Lru::InactiveFile) + sc.len(Lru::ActiveFile);
    let anon_len = sc.len(Lru::InactiveAnon) + sc.len(Lru::ActiveAnon);
    let swappiness = swappiness() as usize;

    let scale = |len: usize| -> usize {
        if len == 0 {
            return 0;
        }
        let s = len >> priority;
        if s > 0 {
            s
        } else if priority <= 4 {
            len.min(SWAP_CLUSTER_MAX)
        } else {
            0
        }
    };

    if !can_swap || anon_len == 0 {
        return (scale(file_len), 0);
    }
    if file_len == 0 {
        return (0, scale(anon_len));
    }
    // Emergency full scan at priority 0: never let swappiness throttle
    // anon scanning below a full pass of the list before OOM.
    if priority == 0 {
        return (scale(file_len), scale(anon_len));
    }
    if swappiness == 0 && priority > 2 {
        return (scale(file_len), 0);
    }

    // Balance anon vs file proportion using swappiness / 200 (Linux default 60/200)
    let anon_prio = swappiness.clamp(1, 200);
    let file_prio = 200usize.saturating_sub(anon_prio).max(1);
    let total_prio = anon_prio + file_prio;

    let base_file = scale(file_len);
    let base_anon = scale(anon_len);
    let file_scan = (base_file.saturating_mul(file_prio) / total_prio)
        .max(usize::from(base_file > 0 && priority <= 4));
    let anon_scan = (base_anon.saturating_mul(anon_prio) / total_prio)
        .max(usize::from(base_anon > 0 && priority <= 4));
    (file_scan, anon_scan)
}

/// One priority pass over file LRU, anon LRU, and (for global reclaim)
/// registered slab shrinkers (Linux `shrink_node` / `shrink_lruvec`).
fn shrink_at_priority(priority: usize, nr_to_reclaim: usize, sc: &ScanControl<'_>) -> usize {
    lru::lru_add_drain_all();
    let (swap_total, swap_free) = super::swap::swapfile::swap_totals();
    let can_swap = swap_total > 0 && swap_free > 0;
    let (mut file_scan, mut anon_scan) = scan_targets(priority, can_swap, sc);
    let mut freed = 0usize;

    while (file_scan > 0 || anon_scan > 0) && freed < nr_to_reclaim {
        if file_scan > 0 {
            let chunk = file_scan.min(SWAP_CLUSTER_MAX);
            file_scan -= chunk;
            freed += shrink_inactive_list(Lru::InactiveFile, chunk, sc);
            if freed >= nr_to_reclaim {
                break;
            }
        }
        if anon_scan > 0 {
            let chunk = anon_scan.min(SWAP_CLUSTER_MAX);
            anon_scan -= chunk;
            freed += shrink_inactive_list(Lru::InactiveAnon, chunk, sc);
        }
    }

    // Run global slab/object shrinkers only during global reclaim (never let a
    // single memcg's memory.max breach thrash global dcache/slab caches).
    if sc.is_global() {
        // Objects are freed in any zone; only pages the caller can use
        // are progress
        let before = FRAME_ALLOCATOR.free_frames_to(sc.highest);
        let _ = crate::mm::reclaim::shrinker::shrink_slab(priority, sc.io);
        freed += FRAME_ALLOCATOR
            .free_frames_to(sc.highest)
            .saturating_sub(before);
    }
    freed
}

/// Shared priority reclaim loop for global and memcg direct reclaim
/// (Linux `do_try_to_free_pages`): scans from `DEF_PRIORITY` down to `0`
/// until `sc.nr_reclaimed >= sc.nr_to_reclaim`, running one extra priority-0
/// pass if the first pass only cleared initial-fault accessed bits.
fn do_try_to_free_pages_with(
    sc: &mut ScanControl<'_>,
    mut shrink_pass: impl FnMut(usize, usize, &ScanControl<'_>) -> usize,
    mut fallback_cache: impl FnMut(usize) -> usize,
) -> usize {
    for priority in (0..=DEF_PRIORITY).rev() {
        let remaining = sc.nr_to_reclaim.saturating_sub(sc.nr_reclaimed);
        sc.nr_reclaimed += shrink_pass(priority, remaining, sc);
        if sc.nr_reclaimed >= sc.nr_to_reclaim {
            break;
        }
    }
    // If all inactive pages had fresh initial-fault accessed bits cleared on
    // the first pass (second-chance rotation), run one more priority-0 pass
    // to reclaim the newly aged pages before giving up to OOM.
    if sc.nr_reclaimed == 0 {
        sc.nr_reclaimed += shrink_pass(0, sc.nr_to_reclaim, sc);
    }
    if sc.is_global() {
        // Fallback: if priority reclaim freed nothing, drop any remaining clean
        // unmapped file-cache pages not yet drained from per-CPU batches (of
        // any zone, so only if any will do).
        if sc.nr_reclaimed == 0 && sc.highest == ZoneType::Normal {
            sc.nr_reclaimed += fallback_cache(sc.nr_to_reclaim);
        }
        if sc.nr_reclaimed > 0 {
            reset_kswapd_failures();
        }
    }
    sc.nr_reclaimed
}

/// Shared direct-reclaim priority loop (Linux `do_try_to_free_pages`),
/// parameterized by `sc.target_memcg` (`None` = global, `Some` = memcg).
fn do_try_to_free_pages(sc: &mut ScanControl<'_>) -> usize {
    do_try_to_free_pages_with(sc, shrink_at_priority, shrink_cache)
}

/// Direct reclaim (Linux `try_to_free_pages`): scans from `DEF_PRIORITY`
/// down to `0`, balancing file LRU, anon LRU, and slab shrinkers until at
/// least `nr` pages are freed, for an allocation that may use zones up to
/// `highest`. Returns the number of pages freed.
pub fn try_to_free_pages(nr: usize, highest: ZoneType) -> usize {
    let mut sc = ScanControl {
        nr_to_reclaim: nr,
        nr_reclaimed: 0,
        io: may_io(),
        may_writepage: false,
        highest,
        target_memcg: None,
    };
    do_try_to_free_pages(&mut sc)
}

/// Memcg-scoped direct reclaim (Linux `try_to_free_mem_cgroup_pages`):
/// reclaims only LRU pages charged to slots set in `mask`, leaving all other
/// cgroups' pages untouched in place.
pub fn try_to_free_memcg_pages(
    nr: usize,
    mask: &[u64; crate::mm::memcontrol::MEMCG_SLOT_WORDS],
) -> usize {
    let mut sc = ScanControl {
        nr_to_reclaim: nr,
        nr_reclaimed: 0,
        io: may_io(),
        may_writepage: false,
        highest: ZoneType::Normal,
        target_memcg: Some(mask),
    };
    do_try_to_free_pages(&mut sc)
}

// kswapd0 background reclaim daemon (Linux mm/vmscan.c kswapd)

/// Wait queue `kswapd0` sleeps on between watermarks (`IrqSpinlock` inside,
/// so `wake_one()` is IRQ- and atomic-context safe).
static KSWAPD_WAIT: WaitQueue = WaitQueue::new();
/// True while `kswapd0` is spawned and running
static KSWAPD_STARTED: AtomicBool = AtomicBool::new(false);
/// Highest zone the allocations that woke `kswapd0` may use, as
/// `ZoneType` + 1; 0: nobody asked since it last looked (Linux
/// `pgdat->kswapd_highest_zoneidx`). A lone word: wakers raise it, `kswapd0`
/// takes it with a swap and sleeps only while it is 0.
static KSWAPD_HIGHEST: AtomicU32 = AtomicU32::new(0);
/// Consecutive no-progress runs (Linux `pgdat->kswapd_failures`). Once this
/// reaches `MAX_RECLAIM_RETRIES`, `wakeup_kswapd()` stops waking `kswapd0`
/// until page frees or direct reclaim make progress.
static KSWAPD_FAILURES: AtomicU32 = AtomicU32::new(0);
/// Maximum consecutive no-progress reclaim rounds before backoff (Linux `MAX_RECLAIM_RETRIES`)
pub(crate) const MAX_RECLAIM_RETRIES: u32 = 16;

/// Clear `kswapd_failures` after memory is freed or direct reclaim succeeds
/// (Linux `zone->zone_pgdat->kswapd_failures = 0`). Lock-free fast path.
#[inline]
pub fn reset_kswapd_failures() {
    if KSWAPD_FAILURES.load(Ordering::Relaxed) != 0 {
        KSWAPD_FAILURES.store(0, Ordering::Relaxed);
    }
}

/// Wake `kswapd0` to reclaim for allocations that may use zones up to
/// `highest`, unless one of those zones is above `Wmark::High` (Linux
/// `wakeup_kswapd`). IRQ-safe and atomic-context safe (takes only
/// `KSWAPD_WAIT`'s `IrqSpinlock`; must not be called while holding allocator
/// or scheduler run-queue locks).
pub fn wakeup_kswapd(highest: ZoneType) {
    if !KSWAPD_STARTED.load(Ordering::Acquire)
        || KSWAPD_FAILURES.load(Ordering::Relaxed) >= MAX_RECLAIM_RETRIES
        || FRAME_ALLOCATOR.watermark_ok(Wmark::High, highest)
    {
        return;
    }
    // Whoever raises it from 0 wakes kswapd0, which rechecks it once
    // queued on KSWAPD_WAIT: no request is lost
    if KSWAPD_HIGHEST.fetch_max(highest as u32 + 1, Ordering::SeqCst) == 0 {
        KSWAPD_WAIT.wake_one();
    }
}

/// Spawn the `kswapd0` background reclaim kernel thread (called once during boot)
pub fn start_kswapd() {
    #[cfg(not(test))]
    {
        if KSWAPD_STARTED
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        if let Err(e) = crate::task::kthread::kthread_run("kswapd0", None, kswapd_main) {
            KSWAPD_STARTED.store(false, Ordering::Release);
            crate::printkln!("mm: failed to spawn kswapd0: {:?}", e);
        }
    }
}

/// `kswapd0` main loop (Linux `kswapd`): sleeps until an allocation finds
/// no zone it may use above `Wmark::Low`, then balances the node for it.
#[cfg(not(test))]
fn kswapd_main() {
    // Mark as PF_MEMALLOC | PF_KSWAPD so kswapd's own allocations never
    // recurse into direct reclaim and can dip into reserves.
    let cur = crate::task::current::current();
    cur.set_flag(crate::task::pf::MEMALLOC | crate::task::pf::KSWAPD);

    let mut highest = ZoneType::Normal;
    loop {
        // After a run without progress too: the next request tries again,
        // MAX_RECLAIM_RETRIES times at most, so kswapd0 does not burn CPU
        // when all memory is pinned/unevictable with no swap.
        if balance_pgdat(highest) {
            KSWAPD_FAILURES.store(0, Ordering::Relaxed);
        } else {
            KSWAPD_FAILURES.fetch_add(1, Ordering::Relaxed);
        }
        KSWAPD_WAIT.wait_event(|| KSWAPD_HIGHEST.load(Ordering::SeqCst) != 0);
        highest = match KSWAPD_HIGHEST.swap(0, Ordering::SeqCst) {
            1 => ZoneType::Dma32,
            _ => ZoneType::Normal,
        };
    }
}

/// Reclaim, from `DEF_PRIORITY` down to `0`, until a zone that allocations
/// up to `highest` may use is above `Wmark::High` (Linux `balance_pgdat`);
/// false if the node is short of that and nothing could be freed.
#[cfg(not(test))]
fn balance_pgdat(highest: ZoneType) -> bool {
    let sc = ScanControl {
        nr_to_reclaim: SWAP_CLUSTER_MAX,
        nr_reclaimed: 0,
        io: true,
        may_writepage: true,
        highest,
        target_memcg: None,
    };
    loop {
        let mut made_progress = false;
        for priority in (0..=DEF_PRIORITY).rev() {
            if FRAME_ALLOCATOR.watermark_ok(Wmark::High, highest) {
                return true;
            }
            made_progress |= shrink_at_priority(priority, SWAP_CLUSTER_MAX, &sc) > 0;
            crate::task::sched::cond_resched();
        }
        // If all inactive pages only had their initial accessed bits cleared
        // on the first pass (second-chance aging), run one more priority-0
        // pass before deciding nothing is reclaimable.
        if !made_progress
            && !FRAME_ALLOCATOR.watermark_ok(Wmark::Low, highest)
            && shrink_at_priority(0, SWAP_CLUSTER_MAX, &sc) > 0
        {
            made_progress = true;
        }
        if !made_progress {
            return FRAME_ALLOCATOR.watermark_ok(Wmark::High, highest);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mm::memcontrol::{ChargeKind, MemoryState};
    use alloc::sync::Arc;
    use alloc::vec;

    #[test]
    fn swappiness_clamped() {
        let orig = swappiness();
        set_swappiness(0);
        assert_eq!(swappiness(), 0);
        set_swappiness(500);
        assert_eq!(swappiness(), 200);
        set_swappiness(orig);
    }

    /// Simulated folio metadata for the in-memory `ReclaimOps` test harness
    #[derive(Clone, Copy)]
    struct MockFolioMeta {
        kind: MockKind,
        charge_kind: ChargeKind,
        uptodate: bool,
        unevictable_as: bool,
        dma_pinned: bool,
        referenced_ptes: usize,
        vm_locked: bool,
        unmapped: bool,
        writepage_calls: usize,
        swap_writes: usize,
        freed: bool,
        putback_list: Option<Lru>,
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum MockKind {
        Anon,
        File,
        Shmem,
    }

    impl MockFolioMeta {
        fn new(kind: MockKind) -> Self {
            let charge_kind = match kind {
                MockKind::Anon => ChargeKind::Anon,
                MockKind::File => ChargeKind::File,
                MockKind::Shmem => ChargeKind::Shmem,
            };
            Self {
                kind,
                charge_kind,
                uptodate: true,
                unevictable_as: false,
                dma_pinned: false,
                referenced_ptes: 0,
                vm_locked: false,
                unmapped: false,
                writepage_calls: 0,
                swap_writes: 0,
                freed: false,
                putback_list: None,
            }
        }
    }

    /// RAII lock guard for `TestReclaimOps` mirroring `FolioLock` (no `unsafe`)
    struct TestLock<'a> {
        page: &'a Page,
        armed: bool,
    }

    impl TestLock<'_> {
        fn unlock_frozen(mut self) {
            self.armed = false;
            self.page.unlock();
        }
    }

    impl Drop for TestLock<'_> {
        fn drop(&mut self) {
            if self.armed {
                self.page.unlock();
            }
        }
    }

    /// In-memory `ReclaimOps` exercising the real unified `shrink_folio_list_with`
    /// pipeline against real `Page` structs, `rmap::check_references`, refcount
    /// freeze `2 -> 0`, and `memcontrol::MemoryState` accounting.
    struct TestReclaimOps<'a> {
        pages: &'a [Page],
        meta: Vec<MockFolioMeta>,
        memcg: Arc<MemoryState>,
        next_swap_off: u64,
    }

    impl<'a> TestReclaimOps<'a> {
        fn new(pages: &'a [Page], meta: Vec<MockFolioMeta>, memcg: Arc<MemoryState>) -> Self {
            assert_eq!(pages.len(), meta.len());
            Self {
                pages,
                meta,
                memcg,
                next_swap_off: 1,
            }
        }

        fn idx(phys: u64) -> usize {
            (phys >> crate::mm::PAGE_SHIFT) as usize
        }

        fn phys(idx: usize) -> u64 {
            (idx as u64) << crate::mm::PAGE_SHIFT
        }
    }

    impl<'a> ReclaimOps<'a> for TestReclaimOps<'a> {
        type InodePin = usize;
        type UmountPin<'u> = ();
        type Lock = TestLock<'a>;

        fn page(&self, phys: u64) -> Option<&'a Page> {
            self.pages.get(Self::idx(phys))
        }

        fn try_lock(&self, phys: u64) -> Option<Self::Lock> {
            let pg = self.page(phys)?;
            pg.try_lock().then(|| TestLock {
                page: pg,
                armed: true,
            })
        }

        fn maybe_dma_pinned(&self, phys: u64) -> bool {
            self.meta[Self::idx(phys)].dma_pinned
        }

        fn classify_and_grab(
            &mut self,
            phys: u64,
            pg: &'a Page,
            _lock: &Self::Lock,
            inode_pin: &mut Option<Self::InodePin>,
        ) -> Result<FolioKind, ReclaimFate> {
            if pg.is_anon() {
                return Ok(FolioKind::Anon);
            }
            let idx = Self::idx(phys);
            let m = &self.meta[idx];
            if !m.uptodate {
                return Err(ReclaimFate::Keep);
            }
            if m.unevictable_as {
                return Err(ReclaimFate::Unevictable);
            }
            *inode_pin = Some(idx);
            match m.kind {
                MockKind::File => Ok(FolioKind::File { index: idx as u64 }),
                MockKind::Shmem => Ok(FolioKind::Shmem { index: idx as u64 }),
                MockKind::Anon => unreachable!(),
            }
        }

        fn trylock_super<'u>(
            &self,
            _inode_pin: &'u Self::InodePin,
        ) -> Result<Option<Self::UmountPin<'u>>, ReclaimFate> {
            Ok(Some(()))
        }

        fn folio_referenced(&mut self, f: &Victim<'a, '_, Self::InodePin>) -> (usize, bool) {
            let m = &mut self.meta[Self::idx(f.phys)];
            let refs = core::mem::take(&mut m.referenced_ptes);
            (refs, m.vm_locked)
        }

        fn add_to_swap(
            &mut self,
            phys: u64,
            pg: &'a Page,
            io: bool,
        ) -> Result<SwapEntry, ReclaimFate> {
            if !pg.is_swapcache() {
                if !io {
                    return Err(ReclaimFate::Keep);
                }
                let e = SwapEntry::new(0, self.next_swap_off);
                self.next_swap_off += 1;
                pg.set_swap_private(e.raw());
                pg.set_flag(PageFlags::SWAPCACHE | PageFlags::DIRTY);
                return Ok(e);
            }
            Ok(SwapEntry::from_raw(pg.swap_private()))
        }

        fn try_to_unmap(
            &mut self,
            f: &Victim<'a, '_, Self::InodePin>,
            _anon_swap: Option<SwapEntry>,
        ) -> UnmapResult {
            let pg = f.pg;
            let m = &mut self.meta[Self::idx(f.phys)];
            if m.vm_locked || m.dma_pinned {
                return UnmapResult::Unevictable;
            }
            if pg.mapcount() > 0 {
                pg.set_mapcount(0);
                m.unmapped = true;
            }
            UnmapResult::Unmapped
        }

        fn pageout(
            &mut self,
            f: &Victim<'a, '_, Self::InodePin>,
            _lock: &Self::Lock,
            anon_swap: Option<SwapEntry>,
            opts: ReclaimOpts,
        ) -> Result<Option<SwapEntry>, ReclaimFate> {
            let pg = f.pg;
            let m = &mut self.meta[Self::idx(f.phys)];
            match f.kind {
                FolioKind::Anon => {
                    let e = anon_swap.ok_or(ReclaimFate::Activate)?;
                    if pg.is_dirty() {
                        if !opts.io {
                            return Err(ReclaimFate::Keep);
                        }
                        pg.clear_flag(PageFlags::DIRTY);
                        m.swap_writes += 1;
                    }
                    Ok(Some(e))
                }
                FolioKind::File { .. } => {
                    if pg.is_dirty() {
                        if !opts.io || !opts.may_writepage {
                            return Err(ReclaimFate::Activate);
                        }
                        pg.clear_flag(PageFlags::DIRTY);
                        m.writepage_calls += 1;
                    }
                    Ok(None)
                }
                FolioKind::Shmem { .. } => {
                    if pg.refcount() > 2 {
                        return Err(ReclaimFate::Keep);
                    }
                    let e = SwapEntry::new(0, self.next_swap_off);
                    self.next_swap_off += 1;
                    m.swap_writes += 1;
                    Ok(Some(e))
                }
            }
        }

        fn remove_mapping(
            &mut self,
            f: &Victim<'a, '_, Self::InodePin>,
            swap: Option<SwapEntry>,
        ) -> bool {
            let phys = f.phys;
            let pg = &self.pages[Self::idx(phys)];
            let state_ok = match f.kind {
                FolioKind::Anon => swap.is_some(),
                FolioKind::File { .. } => !pg.is_dirty() && swap.is_none(),
                FolioKind::Shmem { .. } => swap.is_some(),
            };
            if !state_ok {
                return false;
            }
            pg.try_freeze_refcount(2, 0)
        }

        fn unlock_and_free_frozen(&mut self, phys: u64, lock: Self::Lock) {
            let idx = Self::idx(phys);
            lock.unlock_frozen();
            let pg = &self.pages[idx];
            assert_eq!(pg.refcount(), 0);
            self.meta[idx].freed = true;
            self.memcg.uncharge_for_test(1, self.meta[idx].charge_kind);
        }

        fn putback(&mut self, phys: u64, list: Lru) {
            let idx = Self::idx(phys);
            self.meta[idx].putback_list = Some(list);
            // Drop the isolation reference (mirrors `lru::putback` -> `decref`)
            self.pages[idx].dec_refcount_for_test();
        }
    }

    fn init_page(kind: MockKind, refcount: u32, mapcount: u32, extra_flags: PageFlags) -> Page {
        let p = Page::new();
        let base_flags = match kind {
            MockKind::Anon => PageFlags::ANON | PageFlags::SWAPBACKED,
            MockKind::File => PageFlags::empty(),
            MockKind::Shmem => PageFlags::SWAPBACKED,
        };
        p.store_flags_for_test(base_flags | extra_flags);
        p.set_refcount_for_test(refcount);
        p.set_mapcount(mapcount);
        p
    }

    /// `MADV_PAGEOUT` and a referenced clean file page:
    /// - With `ignore_references = false`, a recently-referenced clean file page
    ///   is kept (`InactiveFile` on first access) or activated (`ActiveFile`
    ///   when `PG_REFERENCED` is already set).
    /// - With `ignore_references = true` (`MADV_PAGEOUT`), the same referenced
    ///   clean file page is unmapped and reclaimed (`refcount 2 -> 0`, memcg
    ///   uncharged, not returned to any LRU list).
    /// - A `VM_LOCKED` file page remains unevictable even under
    ///   `ignore_references = true`.
    #[test]
    fn madv_pageout_reclaims_referenced_clean_file_page() {
        let memcg = MemoryState::new_for_test(1, None);
        assert!(memcg.charge_for_test(4, ChargeKind::File).is_ok());

        let pages = [
            // 0: clean file page, PG_REFERENCED + accessed PTE (hot -> Activate under normal reclaim)
            init_page(MockKind::File, 2, 1, PageFlags::REFERENCED),
            // 1: clean file page, first PTE access (!PG_REFERENCED -> Keep under normal reclaim)
            init_page(MockKind::File, 2, 1, PageFlags::empty()),
            // 2: clean file page, PG_REFERENCED + accessed PTE (reclaimed under MADV_PAGEOUT)
            init_page(MockKind::File, 2, 1, PageFlags::REFERENCED),
            // 3: clean file page, VM_LOCKED (unevictable even under MADV_PAGEOUT)
            init_page(MockKind::File, 2, 1, PageFlags::REFERENCED),
        ];

        let mut meta = vec![
            MockFolioMeta::new(MockKind::File),
            MockFolioMeta::new(MockKind::File),
            MockFolioMeta::new(MockKind::File),
            MockFolioMeta::new(MockKind::File),
        ];
        meta[0].referenced_ptes = 1;
        meta[1].referenced_ptes = 1;
        meta[2].referenced_ptes = 1;
        meta[3].referenced_ptes = 1;
        meta[3].vm_locked = true;

        let mut ops = TestReclaimOps::new(&pages, meta, memcg.clone());

        // Normal reclaim (`ignore_references = false`) on pages 0 and 1
        let normal_opts = ReclaimOpts {
            io: true,
            ignore_references: false,
            may_writepage: false,
        };
        let freed_normal = shrink_folio_list_with(
            vec![TestReclaimOps::phys(0), TestReclaimOps::phys(1)],
            normal_opts,
            &mut ops,
        );
        assert_eq!(freed_normal, 0);
        // Page 0: activated to ActiveFile, unlocked, isolation ref dropped (2 -> 1)
        assert!(!ops.meta[0].freed);
        assert_eq!(ops.meta[0].putback_list, Some(Lru::ActiveFile));
        assert!(!pages[0].is_locked());
        assert!(pages[0].is_referenced());
        assert_eq!(pages[0].refcount(), 1);
        // Page 1: second-chance keep on InactiveFile with PG_REFERENCED now set
        assert!(!ops.meta[1].freed);
        assert_eq!(ops.meta[1].putback_list, Some(Lru::InactiveFile));
        assert!(!pages[1].is_locked());
        assert!(pages[1].is_referenced());
        assert_eq!(pages[1].refcount(), 1);
        assert_eq!(memcg.kind_bytes(ChargeKind::File), 4 * 4096);

        // MADV_PAGEOUT (`ignore_references = true`) on pages 2 and 3
        let pageout_opts = ReclaimOpts {
            io: true,
            ignore_references: true,
            may_writepage: false,
        };
        let freed_pageout = shrink_folio_list_with(
            vec![TestReclaimOps::phys(2), TestReclaimOps::phys(3)],
            pageout_opts,
            &mut ops,
        );
        assert_eq!(freed_pageout, 1);
        // Page 2: reclaimed despite PG_REFERENCED and accessed PTE!
        assert!(ops.meta[2].freed);
        assert!(ops.meta[2].unmapped);
        assert_eq!(ops.meta[2].putback_list, None);
        assert!(!pages[2].is_locked());
        assert_eq!(pages[2].refcount(), 0);
        assert_eq!(pages[2].mapcount(), 0);
        // Page 3: VM_LOCKED stays unevictable on ActiveFile even with ignore_references
        assert!(!ops.meta[3].freed);
        assert!(!ops.meta[3].unmapped);
        assert_eq!(ops.meta[3].putback_list, Some(Lru::ActiveFile));
        assert!(!pages[3].is_locked());
        assert_eq!(pages[3].refcount(), 1);
        // Exactly 1 page uncharged from memcg
        assert_eq!(memcg.kind_bytes(ChargeKind::File), 3 * 4096);
        assert_eq!(memcg.current(), 3 * 4096);
    }

    /// Unified `shrink_folio_list` handles anon, clean/dirty file, and shmem
    /// folios through the single pipeline with exact refcount, lock, memcg,
    /// and LRU state across Reclaimed, Keep, Activate, and Unevictable fates.
    #[test]
    fn unified_shrink_folio_list_all_kinds_and_fates() {
        let memcg = MemoryState::new_for_test(2, None);
        // 4 anon, 6 file, 4 shmem = 14 pages
        assert!(memcg.charge_for_test(4, ChargeKind::Anon).is_ok());
        assert!(memcg.charge_for_test(6, ChargeKind::File).is_ok());
        assert!(memcg.charge_for_test(4, ChargeKind::Shmem).is_ok());

        let pages = [
            // 0: cold anon (io=true) -> Reclaimed
            init_page(MockKind::Anon, 2, 1, PageFlags::empty()),
            // 1: clean swapcache anon (io=false) -> Reclaimed without I/O
            init_page(MockKind::Anon, 2, 1, PageFlags::SWAPCACHE),
            // 2: non-swapcache anon (io=false) -> Keep (InactiveAnon)
            init_page(MockKind::Anon, 2, 1, PageFlags::empty()),
            // 3: DMA-pinned anon -> Unevictable (ActiveAnon)
            init_page(MockKind::Anon, 2, 1, PageFlags::empty()),
            // 4: cold clean file -> Reclaimed
            init_page(MockKind::File, 2, 1, PageFlags::empty()),
            // 5: dirty file, may_writepage=false -> Activate (ActiveFile)
            init_page(MockKind::File, 2, 0, PageFlags::DIRTY),
            // 6: dirty file, may_writepage=true -> writepage + Reclaimed
            init_page(MockKind::File, 2, 0, PageFlags::DIRTY),
            // 7: AS_UNEVICTABLE file -> Unevictable (ActiveFile)
            init_page(MockKind::File, 2, 0, PageFlags::empty()),
            // 8: clean file with extra ref (refcount=3 -> freeze fails -> Keep)
            init_page(MockKind::File, 3, 0, PageFlags::empty()),
            // 9: cold shmem (io=true) -> Reclaimed
            init_page(MockKind::Shmem, 2, 1, PageFlags::empty()),
            // 10: shmem (io=false) -> Keep (InactiveAnon), not unmapped
            init_page(MockKind::Shmem, 2, 1, PageFlags::empty()),
            // 11: AS_UNEVICTABLE (noswap) shmem -> Unevictable (ActiveAnon)
            init_page(MockKind::Shmem, 2, 1, PageFlags::empty()),
            // 12: already PG_LOCKED shmem -> Keep (InactiveAnon), lock stays held
            init_page(MockKind::Shmem, 2, 1, PageFlags::LOCKED),
            // 13: PG_WRITEBACK file -> Keep (InactiveFile), unlocked cleanly
            init_page(MockKind::File, 2, 0, PageFlags::WRITEBACK),
        ];
        pages[1].set_swap_private(SwapEntry::new(0, 99).raw());

        let mut meta = vec![
            MockFolioMeta::new(MockKind::Anon),
            MockFolioMeta::new(MockKind::Anon),
            MockFolioMeta::new(MockKind::Anon),
            MockFolioMeta::new(MockKind::Anon),
            MockFolioMeta::new(MockKind::File),
            MockFolioMeta::new(MockKind::File),
            MockFolioMeta::new(MockKind::File),
            MockFolioMeta::new(MockKind::File),
            MockFolioMeta::new(MockKind::File),
            MockFolioMeta::new(MockKind::Shmem),
            MockFolioMeta::new(MockKind::Shmem),
            MockFolioMeta::new(MockKind::Shmem),
            MockFolioMeta::new(MockKind::Shmem),
            MockFolioMeta::new(MockKind::File),
        ];
        meta[3].dma_pinned = true;
        meta[7].unevictable_as = true;
        meta[11].unevictable_as = true;

        let mut ops = TestReclaimOps::new(&pages, meta, memcg.clone());

        // Pass 1: direct reclaim (`io=true, may_writepage=false`)
        let freed_direct = shrink_folio_list_with(
            vec![
                TestReclaimOps::phys(0),
                TestReclaimOps::phys(3),
                TestReclaimOps::phys(4),
                TestReclaimOps::phys(5),
                TestReclaimOps::phys(7),
                TestReclaimOps::phys(8),
                TestReclaimOps::phys(9),
                TestReclaimOps::phys(11),
                TestReclaimOps::phys(12),
                TestReclaimOps::phys(13),
            ],
            ReclaimOpts {
                io: true,
                ignore_references: false,
                may_writepage: false,
            },
            &mut ops,
        );
        // Freed: 0 (anon), 4 (clean file), 9 (shmem) = 3
        assert_eq!(freed_direct, 3);

        // Pass 2: NOIO reclaim (`io=false`) on clean swapcache anon (1), non-swapcache anon (2), shmem (10)
        let freed_noio = shrink_folio_list_with(
            vec![
                TestReclaimOps::phys(1),
                TestReclaimOps::phys(2),
                TestReclaimOps::phys(10),
            ],
            ReclaimOpts {
                io: false,
                ignore_references: false,
                may_writepage: false,
            },
            &mut ops,
        );
        // Freed: 1 (clean swapcache anon) = 1
        assert_eq!(freed_noio, 1);

        // Pass 3: kswapd reclaim (`io=true, may_writepage=true`) on dirty file (6)
        let freed_kswapd = shrink_folio_list_with(
            vec![TestReclaimOps::phys(6)],
            ReclaimOpts {
                io: true,
                ignore_references: false,
                may_writepage: true,
            },
            &mut ops,
        );
        assert_eq!(freed_kswapd, 1);

        // Verify per-page outcomes
        assert!(ops.meta[0].freed && ops.meta[0].swap_writes == 1 && ops.meta[0].unmapped);
        assert!(ops.meta[1].freed && ops.meta[1].swap_writes == 0 && ops.meta[1].unmapped);
        assert!(!ops.meta[2].freed && ops.meta[2].putback_list == Some(Lru::InactiveAnon));
        assert!(!ops.meta[3].freed && ops.meta[3].putback_list == Some(Lru::ActiveAnon));

        assert!(ops.meta[4].freed && ops.meta[4].unmapped);
        assert!(
            !ops.meta[5].freed
                && ops.meta[5].putback_list == Some(Lru::ActiveFile)
                && ops.meta[5].writepage_calls == 0
                && pages[5].is_dirty()
        );
        assert!(ops.meta[6].freed && ops.meta[6].writepage_calls == 1 && !pages[6].is_dirty());
        assert!(!ops.meta[7].freed && ops.meta[7].putback_list == Some(Lru::ActiveFile));
        assert!(
            !ops.meta[8].freed
                && ops.meta[8].putback_list == Some(Lru::InactiveFile)
                && pages[8].refcount() == 2
        );

        assert!(ops.meta[9].freed && ops.meta[9].swap_writes == 1 && ops.meta[9].unmapped);
        assert!(
            !ops.meta[10].freed
                && ops.meta[10].putback_list == Some(Lru::InactiveAnon)
                && !ops.meta[10].unmapped
        );
        assert!(!ops.meta[11].freed && ops.meta[11].putback_list == Some(Lru::ActiveAnon));
        assert!(
            !ops.meta[12].freed
                && ops.meta[12].putback_list == Some(Lru::InactiveAnon)
                && pages[12].is_locked()
        );
        assert!(
            !ops.meta[13].freed
                && ops.meta[13].putback_list == Some(Lru::InactiveFile)
                && !pages[13].is_locked()
        );

        // Every page other than the externally-locked page 12 must be unlocked
        for (i, pg) in pages.iter().enumerate() {
            if i != 12 {
                assert!(!pg.is_locked(), "page {i} left locked");
            }
        }

        // Exact memcg accounting after reclaim:
        // Anon: 4 - 2 (pages 0, 1) = 2
        // File: 6 - 2 (pages 4, 6) = 4
        // Shmem: 4 - 1 (page 9) = 3
        assert_eq!(memcg.kind_bytes(ChargeKind::Anon), 2 * 4096);
        assert_eq!(memcg.kind_bytes(ChargeKind::File), 4 * 4096);
        assert_eq!(memcg.kind_bytes(ChargeKind::Shmem), 3 * 4096);
        assert_eq!(memcg.current(), 9 * 4096);
    }

    /// Unified `do_try_to_free_pages` priority loop drives both global and
    /// memcg reclaim: stops early at `nr_to_reclaim`, retries priority 0 on
    /// second-chance empty pass, and restricts global cache fallback to global
    /// `ZoneType::Normal` reclaim.
    #[test]
    fn unified_do_try_to_free_pages_priority_loop() {
        // 1. Early exit once `nr_reclaimed >= nr_to_reclaim`
        let mut sc = ScanControl {
            nr_to_reclaim: 10,
            nr_reclaimed: 0,
            io: true,
            may_writepage: false,
            highest: ZoneType::Normal,
            target_memcg: None,
        };
        let mut seen_prios = Vec::new();
        let mut fallback_calls = 0usize;
        let freed = do_try_to_free_pages_with(
            &mut sc,
            |prio, remaining, _| {
                seen_prios.push((prio, remaining));
                if prio == 10 {
                    4
                } else if prio == 9 {
                    6
                } else {
                    0
                }
            },
            |_| {
                fallback_calls += 1;
                0
            },
        );
        assert_eq!(freed, 10);
        assert_eq!(sc.nr_reclaimed, 10);
        assert_eq!(seen_prios, vec![(12, 10), (11, 10), (10, 10), (9, 6)]);
        assert_eq!(fallback_calls, 0);

        // 2. Global empty pass triggers second-chance priority-0 retry, then
        //    falls back to `shrink_cache` on ZoneType::Normal
        let mut sc_global = ScanControl {
            nr_to_reclaim: 8,
            nr_reclaimed: 0,
            io: true,
            may_writepage: false,
            highest: ZoneType::Normal,
            target_memcg: None,
        };
        let mut global_prios = Vec::new();
        let mut global_fallback = 0usize;
        let freed_g = do_try_to_free_pages_with(
            &mut sc_global,
            |prio, _, _| {
                global_prios.push(prio);
                0
            },
            |nr| {
                global_fallback += 1;
                nr.min(3)
            },
        );
        assert_eq!(freed_g, 3);
        assert_eq!(global_fallback, 1);
        // DEF_PRIORITY..=0 (13 passes) + 1 second-chance prio-0 pass = 14 passes
        assert_eq!(global_prios.len(), DEF_PRIORITY + 2);
        assert_eq!(global_prios[0], DEF_PRIORITY);
        assert_eq!(global_prios[DEF_PRIORITY], 0);
        assert_eq!(global_prios[DEF_PRIORITY + 1], 0);

        // 3. Memcg empty pass runs the SAME priority loop + second-chance prio-0
        //    retry, but NEVER invokes global `shrink_cache` fallback
        let mask = [1u64 << 1; crate::mm::memcontrol::MEMCG_SLOT_WORDS];
        let mut sc_memcg = ScanControl {
            nr_to_reclaim: 8,
            nr_reclaimed: 0,
            io: true,
            may_writepage: false,
            highest: ZoneType::Normal,
            target_memcg: Some(&mask),
        };
        let mut memcg_prios = Vec::new();
        let mut memcg_fallback = 0usize;
        let freed_m = do_try_to_free_pages_with(
            &mut sc_memcg,
            |prio, _, s| {
                assert!(!s.is_global());
                memcg_prios.push(prio);
                // Simulate second-chance reclaim succeeding on the extra prio-0 pass
                if memcg_prios.len() == DEF_PRIORITY + 2 {
                    5
                } else {
                    0
                }
            },
            |_| {
                memcg_fallback += 1;
                99
            },
        );
        assert_eq!(freed_m, 5);
        assert_eq!(memcg_prios.len(), DEF_PRIORITY + 2);
        assert_eq!(memcg_fallback, 0);
    }
}
