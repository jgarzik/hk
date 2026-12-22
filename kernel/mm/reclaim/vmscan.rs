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
use super::swap::swap_state;
use super::swap::swapfile::get_swap_page;
use crate::FRAME_ALLOCATOR;
use crate::mm::alloc::page::{PG_DIRTY, PageGuard, phys_to_page};
use crate::mm::alloc::page_alloc::Wmark;
use crate::mm::alloc::pgdat::ZoneType;
use crate::mm::cache::filemap::FileReclaim;
use crate::sync::waitqueue::WaitQueue;

/// Pages direct reclaim targets per pass (Linux SWAP_CLUSTER_MAX)
pub const SWAP_CLUSTER_MAX: usize = 32;

/// Starting scan priority (Linux `DEF_PRIORITY`: scans `len >> 12` first,
/// escalating down to `0` = full scan)
pub const DEF_PRIORITY: usize = 12;

/// `vm.swappiness` (0..=200, default 60, Linux `vm_swappiness`)
static SWAPPINESS: AtomicU64 = AtomicU64::new(60);

/// Current `vm.swappiness` setting
pub fn swappiness() -> u64 {
    SWAPPINESS.load(Ordering::Relaxed)
}

/// Update `vm.swappiness` (0..=200)
pub fn set_swappiness(v: u64) {
    SWAPPINESS.store(v.min(200), Ordering::Relaxed);
}

/// What became of an anonymous page `shrink_anon_page` looked at
enum Fate {
    /// Freed
    Freed,
    /// Back to the LRU (`active`: promote to `ActiveAnon`, else `InactiveAnon`)
    Keep { active: bool },
}

/// Reclaim isolated anonymous or file pages (each holding an isolation
/// reference, Linux `shrink_folio_list`): returns the number freed; pages
/// kept are returned to their appropriate active/inactive list.
/// `ignore_references`: true for `MADV_PAGEOUT` (force reclaim even if young).
fn shrink_folio_list_opts(pages: Vec<u64>, ignore_references: bool) -> usize {
    let io = may_io();
    let mut freed = 0;
    for phys in pages {
        let (is_anon, is_shmem) = phys_to_page(crate::mm::PhysAddr::new(phys))
            .map(|p| (p.is_anon(), p.is_swapbacked()))
            .unwrap_or((false, false));
        if is_anon {
            match shrink_anon_page(phys, io, ignore_references) {
                Fate::Freed => freed += 1,
                Fate::Keep { active } => {
                    let l = if active {
                        Lru::ActiveAnon
                    } else {
                        Lru::InactiveAnon
                    };
                    lru::putback(phys, l, false);
                }
            }
        } else if is_shmem {
            match crate::mm::cache::filemap::reclaim_shmem_page(phys, io, ignore_references) {
                FileReclaim::Freed => freed += 1,
                FileReclaim::Keep { active } => {
                    let l = if active {
                        Lru::ActiveAnon
                    } else {
                        Lru::InactiveAnon
                    };
                    lru::putback(phys, l, false);
                }
            }
        } else {
            match crate::mm::cache::filemap::reclaim_file_page(phys, io) {
                FileReclaim::Freed => freed += 1,
                FileReclaim::Keep { active } => {
                    let l = if active {
                        Lru::ActiveFile
                    } else {
                        Lru::InactiveFile
                    };
                    lru::putback(phys, l, false);
                }
            }
        }
    }
    freed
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

/// Reclaim one isolated anonymous page (`io`: may write to swap)
fn shrink_anon_page(phys: u64, io: bool, ignore_references: bool) -> Fate {
    let pa = crate::mm::PhysAddr::new(phys);
    let Some(pg) = phys_to_page(pa) else {
        return Fate::Keep { active: true };
    };
    if !pg.is_anon() {
        return Fate::Keep { active: false };
    }
    let Some(guard) = PageGuard::try_lock(pa) else {
        return Fate::Keep { active: false };
    };
    // A device may be reading or writing it (Linux: try_to_unmap fails
    // for a maybe-pinned page, folio_try_share_anon_rmap_pte)
    if crate::mm::vma::gup::maybe_dma_pinned(phys) {
        return Fate::Keep { active: true };
    }
    if !ignore_references {
        let (refs, vm_locked) = crate::mm::vma::rmap::folio_referenced_anon(phys);
        match crate::mm::vma::rmap::check_references(pg, refs, vm_locked) {
            crate::mm::vma::rmap::FolioRef::Activate => {
                return Fate::Keep { active: true };
            }
            crate::mm::vma::rmap::FolioRef::Keep => {
                return Fate::Keep { active: false };
            }
            crate::mm::vma::rmap::FolioRef::Reclaim => {}
        }
    }
    pageout(guard, io)
}

/// Swap out the locked anonymous page `guard` (isolation reference held).
/// Without `io` (Linux no __GFP_IO) only a clean swap-cache page is freed: no
/// slot is taken and nothing is written.
fn pageout(guard: PageGuard, io: bool) -> Fate {
    let pa = guard.phys();
    let phys = pa.as_u64();
    let Some(pg) = phys_to_page(pa) else {
        return Fate::Keep { active: true };
    };
    // A slot and a swap-cache place (Linux add_to_swap)
    if !pg.is_swapcache() {
        if !io {
            return Fate::Keep { active: false };
        }
        let Some(e) = get_swap_page() else {
            return Fate::Keep { active: true };
        };
        if !swap_state::add(e, phys) {
            super::swap::swapfile::swapcache_clear(e);
            return Fate::Keep { active: true };
        }
        pg.set_flag(PG_DIRTY);
    }
    let Some(e) = swap_state::entry_of(phys) else {
        return Fate::Keep { active: true };
    };
    if pg.mapcount() > 0 && !crate::mm::vma::rmap::try_to_unmap(phys, e) {
        return Fate::Keep { active: true };
    }
    // Written only if changed since the slot last held it (a page read
    // back from swap is mapped read-only while it stays in the cache)
    if pg.is_dirty() {
        if !io {
            return Fate::Keep { active: false };
        }
        pg.clear_flag(PG_DIRTY);
        if super::swap::swapfile::swap_write_page(e, phys).is_err() {
            pg.set_flag(PG_DIRTY);
            return Fate::Keep { active: true };
        }
    }
    // Ours and the cache's references only (Linux __remove_mapping):
    // freeze them and free the page; the slot stays for its swap PTEs
    if !swap_state::delete_frozen(e, phys, 2) {
        return Fate::Keep { active: false };
    }
    guard.unlock_frozen();
    FRAME_ALLOCATOR.free_frozen(phys);
    Fate::Freed
}

/// Reclaim the isolated pages of MADV_PAGEOUT (Linux reclaim_pages):
/// ignores accessed bits because the caller explicitly requested pageout.
pub fn reclaim_pages(pages: Vec<u64>) -> usize {
    shrink_folio_list_opts(pages, true)
}

/// What a reclaim pass may take (Linux struct scan_control)
#[derive(Clone, Copy)]
struct ScanControl<'a> {
    /// May start I/O (`may_io`)
    io: bool,
    /// Highest zone to take pages from (Linux reclaim_idx)
    highest: ZoneType,
    /// Only pages charged to these memcg slots
    memcg_mask: Option<&'a [u64; crate::mm::memcontrol::MEMCG_SLOT_WORDS]>,
}

impl ScanControl<'_> {
    /// Up to `nr` pages of list `l` this pass may take, each with a
    /// reference
    fn isolate(&self, l: Lru, nr: usize) -> Vec<u64> {
        let mut pages = Vec::new();
        if pages.try_reserve(nr).is_ok() {
            lru::isolate_tail(l, self.highest, nr, &mut pages, |p| {
                self.memcg_mask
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
                    let (_refs, locked) = crate::mm::vma::rmap::folio_referenced_anon(phys);
                    let _ = pg.test_clear_referenced();
                    locked
                } else {
                    crate::mm::cache::filemap::active_file_referenced(phys)
                }
            }
            Lru::ActiveFile => crate::mm::cache::filemap::active_file_referenced(phys),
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
    if active_len > 0
        && (sc.memcg_mask.is_some() || inactive_len < nr || inactive_len * 2 < active_len)
    {
        shrink_active_list(active_list, nr, sc);
    }
    let pages = sc.isolate(inactive_list, nr);
    if pages.is_empty() {
        return 0;
    }
    shrink_folio_list_opts(pages, false)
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
    if sc.memcg_mask.is_none() {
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

/// Direct reclaim (Linux `try_to_free_pages`): scans from `DEF_PRIORITY`
/// down to `0`, balancing file LRU, anon LRU, and slab shrinkers until at
/// least `nr` pages are freed, for an allocation that may use zones up to
/// `highest`. Returns the number of pages freed.
pub fn try_to_free_pages(nr: usize, highest: ZoneType) -> usize {
    let sc = ScanControl {
        io: may_io(),
        highest,
        memcg_mask: None,
    };
    let mut total_freed = 0usize;
    for priority in (0..=DEF_PRIORITY).rev() {
        total_freed += shrink_at_priority(priority, nr.saturating_sub(total_freed), &sc);
        if total_freed >= nr {
            break;
        }
    }
    // If all inactive pages had fresh initial-fault accessed bits cleared on
    // the first pass (second-chance rotation), run one more priority-0 pass
    // to reclaim the newly aged pages before giving up to OOM.
    if total_freed == 0 {
        total_freed += shrink_at_priority(0, nr, &sc);
    }
    // Fallback: if priority reclaim freed nothing, drop any remaining clean
    // unmapped file-cache pages not yet drained from per-CPU batches (of
    // any zone, so only if any will do).
    if total_freed == 0 && highest == ZoneType::Normal {
        total_freed += crate::mm::cache::filemap::shrink_cache(nr);
    }
    if total_freed > 0 {
        reset_kswapd_failures();
    }
    total_freed
}

/// Memcg-scoped direct reclaim (Linux `try_to_free_mem_cgroup_pages`):
/// reclaims only LRU pages charged to slots set in `mask`, leaving all other
/// cgroups' pages untouched in place.
pub fn try_to_free_memcg_pages(
    nr: usize,
    mask: &[u64; crate::mm::memcontrol::MEMCG_SLOT_WORDS],
) -> usize {
    let sc = ScanControl {
        io: may_io(),
        highest: ZoneType::Normal,
        memcg_mask: Some(mask),
    };
    let mut total_freed = 0usize;
    for priority in (0..=DEF_PRIORITY).rev() {
        total_freed += shrink_at_priority(priority, nr.saturating_sub(total_freed), &sc);
        if total_freed >= nr {
            break;
        }
    }
    if total_freed == 0 {
        total_freed += shrink_at_priority(0, nr, &sc);
    }
    total_freed
}

// ============================================================================
// kswapd0 background reclaim daemon (Linux mm/vmscan.c kswapd)
// ============================================================================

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
/// Maximum consecutive no-progress kswapd runs before backoff (Linux `MAX_RECLAIM_RETRIES`)
const MAX_RECLAIM_RETRIES: u32 = 16;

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
        io: true,
        highest,
        memcg_mask: None,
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

    #[test]
    fn swappiness_clamped() {
        let orig = swappiness();
        set_swappiness(0);
        assert_eq!(swappiness(), 0);
        set_swappiness(500);
        assert_eq!(swappiness(), 200);
        set_swappiness(orig);
    }
}
