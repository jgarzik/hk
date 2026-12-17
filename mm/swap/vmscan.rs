//! Page reclaim and kswapd (Linux mm/vmscan.c)
//!
//! Manages 4-list LRU reclaim (`InactiveFile`/`ActiveFile` and
//! `InactiveAnon`/`ActiveAnon`), PTE accessed-bit aging, priority scan
//! scaling (`DEF_PRIORITY = 12` down to `0`), dirty file writeback via
//! `Aops::writepage`, anonymous swapout, slab shrinkers (`shrink_slab`),
//! `vm.swappiness`, and the background `kswapd0` kernel daemon.
//!
//! Callers:
//! - `kswapd0` (`wakeup_kswapd`, `balance_pgdat`): wakes when free pages
//!   drop below `Wmark::Low` and reclaims until `Wmark::High` is restored.
//! - Direct reclaim (`try_to_free_pages`): allocator slowpath scans from
//!   `DEF_PRIORITY` down to `0` until `nr_to_reclaim` pages are freed.
//! - `MADV_PAGEOUT` (`reclaim_pages`): direct swapout of isolated pages.
//!
//! Reclaim takes no `mmap_lock` (the caller may hold one for reading) and
//! uses trylock on `AnonVmaRoot.rwsem`, `i_mmap`, page locks, and
//! `s_umount` under `PF_MEMALLOC`.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use super::lru::{self, Lru};
use super::swap_state;
use super::swapfile::get_swap_page;
use crate::FRAME_ALLOCATOR;
use crate::mm::filemap::FileReclaim;
use crate::mm::page::{PG_DIRTY, phys_to_page, trylock_page, unlock_page};
use crate::mm::page_alloc::Wmark;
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
pub fn shrink_folio_list(pages: Vec<u64>) -> usize {
    shrink_folio_list_opts(pages, false)
}

fn shrink_folio_list_opts(pages: Vec<u64>, ignore_references: bool) -> usize {
    let io = may_io();
    let mut freed = 0;
    for phys in pages {
        let (is_anon, is_shmem) = phys_to_page(phys)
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
            match crate::mm::filemap::reclaim_shmem_page(phys, io, ignore_references) {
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
            match crate::mm::filemap::reclaim_file_page(phys, io) {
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
        !crate::task::percpu::current().has_flag(crate::task::pf::MEMALLOC_NOIO)
    }
    #[cfg(test)]
    true
}

/// Reclaim one isolated anonymous page (`io`: may write to swap)
fn shrink_anon_page(phys: u64, io: bool, ignore_references: bool) -> Fate {
    let Some(pg) = phys_to_page(phys) else {
        return Fate::Keep { active: true };
    };
    if !pg.is_anon() || !trylock_page(phys) {
        return Fate::Keep { active: false };
    }
    // A device may be reading or writing it (Linux: try_to_unmap fails
    // for a maybe-pinned page, folio_try_share_anon_rmap_pte)
    if crate::mm::gup::maybe_dma_pinned(phys) {
        unlock_page(phys);
        return Fate::Keep { active: true };
    }
    if !ignore_references {
        let (refs, vm_locked) = crate::mm::rmap::folio_referenced_anon(phys);
        match crate::mm::rmap::check_references(pg, refs, vm_locked) {
            crate::mm::rmap::FolioRef::Activate => {
                unlock_page(phys);
                return Fate::Keep { active: true };
            }
            crate::mm::rmap::FolioRef::Keep => {
                unlock_page(phys);
                return Fate::Keep { active: false };
            }
            crate::mm::rmap::FolioRef::Reclaim => {}
        }
    }
    let fate = pageout(phys, io);
    if !matches!(fate, Fate::Freed) {
        unlock_page(phys);
    }
    fate
}

/// Swap out the locked anonymous page `phys` (isolation reference held).
/// Without `io` (Linux no __GFP_IO) only a clean swap-cache page is freed: no
/// slot is taken and nothing is written.
fn pageout(phys: u64, io: bool) -> Fate {
    let Some(pg) = phys_to_page(phys) else {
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
            super::swapfile::swapcache_clear(e);
            return Fate::Keep { active: true };
        }
        pg.set_flag(PG_DIRTY);
    }
    let Some(e) = swap_state::entry_of(phys) else {
        return Fate::Keep { active: true };
    };
    if pg.mapcount() > 0 && !crate::mm::rmap::try_to_unmap(phys, e) {
        return Fate::Keep { active: true };
    }
    // Written only if changed since the slot last held it (a page read
    // back from swap is mapped read-only while it stays in the cache)
    if pg.is_dirty() {
        if !io {
            return Fate::Keep { active: false };
        }
        pg.clear_flag(PG_DIRTY);
        if super::swapfile::swap_write_page(e, phys).is_err() {
            pg.set_flag(PG_DIRTY);
            return Fate::Keep { active: true };
        }
    }
    // Ours and the cache's references only (Linux __remove_mapping):
    // freeze them and free the page; the slot stays for its swap PTEs
    if !swap_state::delete_frozen(e, phys, 2) {
        return Fate::Keep { active: false };
    }
    pg.unlock();
    FRAME_ALLOCATOR.free_frozen(phys);
    Fate::Freed
}

/// Reclaim the isolated pages of MADV_PAGEOUT (Linux reclaim_pages):
/// ignores accessed bits because the caller explicitly requested pageout.
pub fn reclaim_pages(pages: Vec<u64>) -> usize {
    shrink_folio_list_opts(pages, true)
}

/// Age up to `nr` pages from `active_list` (`ActiveAnon` or `ActiveFile`):
/// referenced pages rotate back to the head of the active list; unreferenced
/// pages demote to the head of the corresponding inactive list
/// (Linux `shrink_active_list`).
fn shrink_active_list(active_list: Lru, nr: usize) {
    if nr == 0 {
        return;
    }
    let inactive_list = match active_list {
        Lru::ActiveAnon => Lru::InactiveAnon,
        Lru::ActiveFile => Lru::InactiveFile,
        _ => return,
    };
    let mut pages = Vec::new();
    if pages.try_reserve(nr).is_err() {
        return;
    }
    lru::isolate_tail(active_list, nr, &mut pages);
    for phys in pages {
        let keep_active = match active_list {
            Lru::ActiveAnon => {
                if let Some(pg) = phys_to_page(phys)
                    && pg.is_anon()
                {
                    let (refs, locked) = crate::mm::rmap::folio_referenced_anon(phys);
                    locked || refs > 0 || pg.test_clear_referenced()
                } else {
                    crate::mm::filemap::active_file_referenced(phys)
                }
            }
            Lru::ActiveFile => crate::mm::filemap::active_file_referenced(phys),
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
fn shrink_inactive_list(inactive_list: Lru, nr: usize) -> usize {
    if nr == 0 {
        return 0;
    }
    let active_list = match inactive_list {
        Lru::InactiveAnon => Lru::ActiveAnon,
        Lru::InactiveFile => Lru::ActiveFile,
        _ => return 0,
    };
    let inactive_len = lru::LRUVEC.len(inactive_list);
    let active_len = lru::LRUVEC.len(active_list);
    if active_len > 0 && (inactive_len < nr || inactive_len * 2 < active_len) {
        shrink_active_list(active_list, nr);
    }
    let mut pages = Vec::new();
    if pages.try_reserve(nr).is_err() {
        return 0;
    }
    lru::isolate_tail(inactive_list, nr, &mut pages);
    if pages.is_empty() {
        return 0;
    }
    shrink_folio_list_opts(pages, false)
}

/// Compute scan targets `(file_scan, anon_scan)` at `priority` using
/// `vm.swappiness` (Linux `get_scan_count`).
fn scan_targets(priority: usize, can_swap: bool) -> (usize, usize) {
    let file_len = lru::LRUVEC.len(Lru::InactiveFile) + lru::LRUVEC.len(Lru::ActiveFile);
    let anon_len = lru::LRUVEC.len(Lru::InactiveAnon) + lru::LRUVEC.len(Lru::ActiveAnon);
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

/// One priority pass over file LRU, anon LRU, and registered slab shrinkers
/// (Linux `shrink_node` / `shrink_lruvec`).
fn shrink_at_priority(priority: usize, nr_to_reclaim: usize, io: bool) -> usize {
    lru::lru_add_drain_all();
    let (swap_total, swap_free) = super::swapfile::swap_totals();
    let can_swap = swap_total > 0 && swap_free > 0;
    let (mut file_scan, mut anon_scan) = scan_targets(priority, can_swap);
    let mut freed = 0usize;

    while (file_scan > 0 || anon_scan > 0) && freed < nr_to_reclaim {
        if file_scan > 0 {
            let chunk = file_scan.min(SWAP_CLUSTER_MAX);
            file_scan -= chunk;
            freed += shrink_inactive_list(Lru::InactiveFile, chunk);
            if freed >= nr_to_reclaim {
                break;
            }
        }
        if anon_scan > 0 {
            let chunk = anon_scan.min(SWAP_CLUSTER_MAX);
            anon_scan -= chunk;
            freed += shrink_inactive_list(Lru::InactiveAnon, chunk);
        }
    }

    // Run registered slab/object shrinkers (dcache LRU, empty slabs, bh_lrus)
    // and credit any reclaimed pages so callers observe slab-only progress.
    let free_before = FRAME_ALLOCATOR.stats().free_bytes / crate::mm::PAGE_SIZE;
    let _ = crate::mm::shrinker::shrink_slab(priority, io);
    let free_after = FRAME_ALLOCATOR.stats().free_bytes / crate::mm::PAGE_SIZE;
    freed = freed.saturating_add(free_after.saturating_sub(free_before) as usize);
    freed
}

/// Direct reclaim (Linux `try_to_free_pages`): scans from `DEF_PRIORITY`
/// down to `0`, balancing file LRU, anon LRU, and slab shrinkers until at
/// least `nr` pages are freed. Returns the number of pages freed.
pub fn try_to_free_pages(nr: usize) -> usize {
    let io = may_io();
    let mut total_freed = 0usize;
    for priority in (0..=DEF_PRIORITY).rev() {
        total_freed += shrink_at_priority(priority, nr.saturating_sub(total_freed), io);
        if total_freed >= nr {
            break;
        }
    }
    // If all inactive pages had fresh initial-fault accessed bits cleared on
    // the first pass (second-chance rotation), run one more priority-0 pass
    // to reclaim the newly aged pages before giving up to OOM.
    if total_freed == 0 {
        total_freed += shrink_at_priority(0, nr, io);
    }
    // Fallback: if priority reclaim freed nothing, drop any remaining clean
    // unmapped file-cache pages not yet drained from per-CPU batches.
    if total_freed == 0 {
        total_freed += crate::mm::filemap::shrink_cache(nr);
    }
    total_freed
}

// ============================================================================
// kswapd0 background reclaim daemon (Linux mm/vmscan.c kswapd)
// ============================================================================

/// Wait queue `kswapd0` sleeps on between watermarks
static KSWAPD_WAIT: WaitQueue = WaitQueue::new();
/// True while `kswapd0` is spawned and running
static KSWAPD_STARTED: AtomicBool = AtomicBool::new(false);
/// True while `kswapd0` is asleep on `KSWAPD_WAIT`
static KSWAPD_SLEEPING: AtomicBool = AtomicBool::new(false);
/// Requested target order from callers waking `kswapd0`
static KSWAPD_ORDER: AtomicU32 = AtomicU32::new(0);

/// Wake `kswapd0` to reclaim up to `Wmark::High` (Linux `wakeup_kswapd`).
/// Must not be called while holding allocator spinlocks or in atomic/IRQ
/// context (takes `KSWAPD_WAIT` lock only when `kswapd0` is asleep).
pub fn wakeup_kswapd(order: u32) {
    if !KSWAPD_STARTED.load(Ordering::Acquire) {
        return;
    }
    let _ = KSWAPD_ORDER.fetch_max(order, Ordering::Relaxed);
    // Full barrier pairs with kswapd_main's store(SLEEPING=true) + fence +
    // below_watermark(Low) check so a wakeup cannot be lost on weak memory
    // architectures (ARM64).
    core::sync::atomic::fence(Ordering::SeqCst);
    if KSWAPD_SLEEPING.swap(false, Ordering::SeqCst) {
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
        if let Err(e) = crate::task::kthread::kthread_run("kswapd0", kswapd_main, 0, None) {
            KSWAPD_STARTED.store(false, Ordering::Release);
            crate::printkln!("mm: failed to spawn kswapd0: {:?}", e);
        }
    }
}

/// `kswapd0` main loop (Linux `kswapd` -> `balance_pgdat`):
/// sleeps until free memory drops below `Wmark::Low`, then reclaims from
/// `DEF_PRIORITY` down to `0` until `Wmark::High` is restored.
#[cfg(not(test))]
fn kswapd_main(_arg: usize) {
    // Mark as PF_MEMALLOC | PF_KSWAPD so kswapd's own allocations never
    // recurse into direct reclaim and can dip into reserves.
    let cur = crate::task::percpu::current();
    cur.set_flag(crate::task::pf::MEMALLOC | crate::task::pf::KSWAPD);

    loop {
        if !FRAME_ALLOCATOR.below_watermark(Wmark::High) {
            KSWAPD_SLEEPING.store(true, Ordering::SeqCst);
            // Full barrier pairs with wakeup_kswapd() so we cannot observe
            // above-Low after a waiter missed our SLEEPING=true store.
            core::sync::atomic::fence(Ordering::SeqCst);
            if !FRAME_ALLOCATOR.below_watermark(Wmark::Low)
                && KSWAPD_SLEEPING.load(Ordering::SeqCst)
            {
                KSWAPD_WAIT.wait_event(|| !KSWAPD_SLEEPING.load(Ordering::SeqCst));
                continue;
            }
            KSWAPD_SLEEPING.store(false, Ordering::SeqCst);
        }

        let _order = KSWAPD_ORDER.swap(0, Ordering::AcqRel);
        let mut made_progress = false;
        for priority in (0..=DEF_PRIORITY).rev() {
            if !FRAME_ALLOCATOR.below_watermark(Wmark::High) {
                break;
            }
            let freed = shrink_at_priority(priority, SWAP_CLUSTER_MAX, true);
            if freed > 0 {
                made_progress = true;
            }
            crate::task::percpu::cond_resched();
        }
        // If all inactive pages only had their initial accessed bits cleared
        // on the first pass (second-chance aging), run one more priority-0
        // pass before deciding nothing is reclaimable.
        if !made_progress
            && FRAME_ALLOCATOR.below_watermark(Wmark::Low)
            && shrink_at_priority(0, SWAP_CLUSTER_MAX, true) > 0
        {
            made_progress = true;
        }
        // If even the second priority-0 pass freed nothing, sleep until the
        // next wakeup so kswapd0 never busy-spins when memory is pinned.
        if !made_progress {
            KSWAPD_SLEEPING.store(true, Ordering::SeqCst);
            core::sync::atomic::fence(Ordering::SeqCst);
            KSWAPD_WAIT.wait_event(|| !KSWAPD_SLEEPING.load(Ordering::SeqCst));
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
