//! LRU lists of reclaimable pages (Linux mm/swap.c, the lruvec)
//!
//! One lruvec (one node) with Linux's four reclaimable lists:
//! `InactiveAnon`, `ActiveAnon`, `InactiveFile`, `ActiveFile`. A page on a
//! list has `PG_LRU` (and `PG_ACTIVE` on an active list; `PG_ANON` chooses
//! anon vs file) and is linked through its struct page (`next`/`prev`,
//! pfn + 1), owned by the list while `PG_LRU` is set. New pages go to
//! the head; reclaim takes from the tail (the oldest).
//!
//! A page reaches the lists through a per-CPU batch (Linux
//! cpu_fbatches.lru_add): the batch holds a reference on each page, and
//! a full batch moves to the lists under one lock hold. The lists hold
//! no reference: a page freed while on a list leaves it on its way to
//! the allocator (`page_freed`). Reclaim isolates pages it takes a
//! reference on (get_page_unless_zero), so it never takes a page being
//! freed.
//!
//! Locking: `Lruvec.lock` (Linux lruvec->lru_lock) is an `IrqSpinlock`
//! (pages are freed in any context); a batch's lock (`IrqSpinlock`, one
//! per CPU) is never held with it. Neither is held while a page
//! reference is dropped. Order: PTE lock -> batch lock | lru_lock;
//! nothing is taken under lru_lock.

use core::sync::atomic::{AtomicUsize, Ordering};

use crate::FRAME_ALLOCATOR;
use crate::mm::alloc::page::{PG_ACTIVE, PG_LRU, PG_LRU_ANON, Page, pfn_to_page, phys_to_page};
use crate::mm::alloc::pgdat::{NR_ZONES, ZoneType};
use crate::sync::IrqSpinlock;

/// The four reclaimable LRU lists (Linux enum lru_list)
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Lru {
    InactiveAnon = 0,
    ActiveAnon = 1,
    InactiveFile = 2,
    ActiveFile = 3,
}

impl Lru {
    /// True if this is an active list
    #[inline]
    pub const fn is_active(self) -> bool {
        matches!(self, Lru::ActiveAnon | Lru::ActiveFile)
    }

    /// True if this is an anonymous list
    #[inline]
    pub const fn is_anon(self) -> bool {
        matches!(self, Lru::InactiveAnon | Lru::ActiveAnon)
    }
}

const NR_LRU: usize = 4;

/// List heads and tails, pfn + 1 (0: empty)
struct Lists {
    head: [u64; NR_LRU],
    tail: [u64; NR_LRU],
}

/// The pages of the machine, by recency (Linux struct lruvec)
pub struct Lruvec {
    lock: IrqSpinlock<Lists>,
    /// Pages on each list, by the zone they are in (Linux
    /// mem_cgroup_per_node.lru_zone_size; written under `lock`)
    nr: [[AtomicUsize; NR_ZONES]; NR_LRU],
}

/// The one lruvec
pub static LRUVEC: Lruvec = Lruvec::new();

fn page(pfn: u64) -> &'static Page {
    pfn_to_page(crate::mm::Pfn::new(pfn))
}

#[inline]
fn is_anon_lru(pg: &Page) -> bool {
    pg.is_anon() || pg.is_swapbacked()
}

fn list_of(pg: &Page) -> Lru {
    match (
        pg.flags.load(Ordering::Relaxed) & PG_LRU_ANON != 0,
        pg.is_active(),
    ) {
        (true, true) => Lru::ActiveAnon,
        (true, false) => Lru::InactiveAnon,
        (false, true) => Lru::ActiveFile,
        (false, false) => Lru::InactiveFile,
    }
}

impl Lruvec {
    const fn new() -> Self {
        Self {
            lock: IrqSpinlock::new(Lists {
                head: [0; NR_LRU],
                tail: [0; NR_LRU],
            }),
            nr: [const { [const { AtomicUsize::new(0) }; NR_ZONES] }; NR_LRU],
        }
    }

    /// Link `pfn` at the head (or tail) of list `l` (Linux
    /// lruvec_add_folio), lock held
    fn add(&self, ls: &mut Lists, pfn: u64, l: Lru, tail: bool) {
        let pg = page(pfn);
        let i = l as usize;
        if tail {
            pg.next.store(0, Ordering::Relaxed);
            pg.prev.store(ls.tail[i], Ordering::Relaxed);
            match ls.tail[i] {
                0 => ls.head[i] = pfn + 1,
                t => page(t - 1).next.store(pfn + 1, Ordering::Relaxed),
            }
            ls.tail[i] = pfn + 1;
        } else {
            pg.prev.store(0, Ordering::Relaxed);
            pg.next.store(ls.head[i], Ordering::Relaxed);
            match ls.head[i] {
                0 => ls.tail[i] = pfn + 1,
                h => page(h - 1).prev.store(pfn + 1, Ordering::Relaxed),
            }
            ls.head[i] = pfn + 1;
        }
        pg.set_flag(PG_LRU);
        if l.is_anon() {
            pg.set_flag(PG_LRU_ANON);
        } else {
            pg.clear_flag(PG_LRU_ANON);
        }
        if l.is_active() {
            pg.set_flag(PG_ACTIVE);
        } else {
            pg.clear_flag(PG_ACTIVE);
        }
        // Under `self.lock`: single writer (Rule 10)
        crate::sync::Sole::sole_add(&self.nr[i][ZoneType::of(pfn) as usize], 1);
    }

    /// Unlink `pfn` from its list (Linux lruvec_del_folio), lock held
    fn del(&self, ls: &mut Lists, pfn: u64) {
        let pg = page(pfn);
        let i = list_of(pg) as usize;
        let (next, prev) = (
            pg.next.load(Ordering::Relaxed),
            pg.prev.load(Ordering::Relaxed),
        );
        match prev {
            0 => ls.head[i] = next,
            p => page(p - 1).next.store(next, Ordering::Relaxed),
        }
        match next {
            0 => ls.tail[i] = prev,
            n => page(n - 1).prev.store(prev, Ordering::Relaxed),
        }
        pg.next.store(0, Ordering::Relaxed);
        pg.prev.store(0, Ordering::Relaxed);
        pg.clear_flag(PG_LRU | PG_ACTIVE | PG_LRU_ANON);
        // Under `self.lock`: single writer (Rule 10)
        crate::sync::Sole::sole_add(&self.nr[i][ZoneType::of(pfn) as usize], usize::MAX);
    }

    /// Pages on list `l`
    pub fn len(&self, l: Lru) -> usize {
        self.len_to(l, ZoneType::Normal)
    }

    /// Pages on list `l` in zones up to `highest` (Linux
    /// lruvec_lru_size)
    pub fn len_to(&self, l: Lru, highest: ZoneType) -> usize {
        self.nr[l as usize][..=highest as usize]
            .iter()
            .map(|n| n.load(Ordering::Relaxed))
            .sum()
    }

    /// Snapshot `[InactiveAnon, ActiveAnon, InactiveFile, ActiveFile]` counts
    pub fn counts(&self) -> [usize; NR_LRU] {
        [
            self.len(Lru::InactiveAnon),
            self.len(Lru::ActiveAnon),
            self.len(Lru::InactiveFile),
            self.len(Lru::ActiveFile),
        ]
    }
}

// ============================================================================
// Per-CPU add batches (Linux folio_batch, cpu_fbatches)
// ============================================================================

/// Pages a batch holds (Linux PAGEVEC_SIZE)
const BATCH: usize = 15;

struct Batch {
    n: usize,
    pfn: [u64; BATCH],
}

crate::percpu! {
    static BATCHES: IrqSpinlock<Batch> = IrqSpinlock::new(Batch {
    n: 0,
    pfn: [0; BATCH],
});
}

/// Move pages to the head of their inactive list (`InactiveAnon` if `PG_ANON`,
/// else `InactiveFile`), then drop the batch's references (after the lock)
fn add_all(pfns: &[u64]) {
    {
        let mut ls = LRUVEC.lock.lock();
        for &pfn in pfns {
            let pg = page(pfn);
            // Never freed meanwhile (the batch holds a reference); one
            // already on a list (added twice) stays where it is
            if !pg.is_on_lru() {
                let l = if is_anon_lru(pg) {
                    Lru::InactiveAnon
                } else {
                    Lru::InactiveFile
                };
                LRUVEC.add(&mut ls, pfn, l, false);
            }
        }
    }
    for &pfn in pfns {
        FRAME_ALLOCATOR.decref(pfn << 12);
    }
}

/// Enqueue a reclaimable page (`InactiveAnon` for anon, `InactiveFile` for
/// file) onto the LRU through this CPU's batch (Linux folio_add_lru); huge
/// pages stay off (not reclaimed whole).
pub fn lru_add(phys: u64) {
    let Some(pg) = phys_to_page(crate::mm::PhysAddr::new(phys)) else {
        return;
    };
    if pg.is_on_lru() || pg.flags.load(Ordering::Relaxed) & crate::mm::alloc::page::PG_HEAD != 0 {
        return;
    }
    if !FRAME_ALLOCATOR.incref(phys) {
        return;
    }
    let pfn = phys >> 12;
    let Some(cpu) = crate::mm::alloc::page_alloc::this_cpu() else {
        add_all(&[pfn]);
        return;
    };
    let full = {
        let mut b = BATCHES.get(cpu as u32).lock();
        let n = b.n;
        b.pfn[n] = pfn;
        b.n += 1;
        (b.n == BATCH).then(|| take(&mut b))
    };
    if let Some((pfns, n)) = full {
        add_all(&pfns[..n]);
    }
}

/// Add a page-cache file page to `InactiveFile` (Linux folio_add_lru)
#[inline]
pub fn lru_add_file(phys: u64) {
    lru_add(phys);
}

/// Record a cache/read access on `phys` (Linux folio_mark_accessed):
/// - inactive + unreferenced -> set `PG_REFERENCED`
/// - inactive + referenced -> promote to active list, clear `PG_REFERENCED`
/// - active -> set `PG_REFERENCED`
pub fn mark_page_accessed(phys: u64) {
    let Some(pg) = phys_to_page(crate::mm::PhysAddr::new(phys)) else {
        return;
    };
    if !pg.is_active() {
        if pg.test_clear_referenced() {
            if isolate(phys) {
                let target = if is_anon_lru(pg) {
                    Lru::ActiveAnon
                } else {
                    Lru::ActiveFile
                };
                putback(phys, target, false);
            }
        } else {
            pg.set_referenced();
        }
    } else if !pg.is_referenced() {
        pg.set_referenced();
    }
}

fn take(b: &mut Batch) -> ([u64; BATCH], usize) {
    let n = core::mem::take(&mut b.n);
    (b.pfn, n)
}

/// Move one CPU's batch to the lists (Linux lru_add_drain_cpu)
fn drain_cpu(b: &IrqSpinlock<Batch>) {
    let (pfns, n) = take(&mut b.lock());
    add_all(&pfns[..n]);
}

/// Move this CPU's add batch to the lists (Linux lru_add_drain)
pub fn lru_add_drain_local() {
    if let Some(cpu) = crate::mm::alloc::page_alloc::this_cpu() {
        drain_cpu(BATCHES.get(cpu as u32));
    }
}

/// Move every CPU's batch to the lists (Linux lru_add_drain_all, which
/// asks each CPU; hk drains them from here under their locks): reclaim
/// and MADV_PAGEOUT see every page
pub fn lru_add_drain_all() {
    for (_, b) in BATCHES.for_each_possible() {
        drain_cpu(b);
    }
}

// ============================================================================
// Isolation and putback (reclaim)
// ============================================================================

/// The page at `pfn` is being freed (its count reached 0): off its
/// list (Linux __page_cache_release), before the allocator reuses its
/// links
pub fn page_freed(pfn: u64) {
    if page(pfn).is_on_lru() {
        let mut ls = LRUVEC.lock.lock();
        // Isolation clears PG_LRU under the lock: test it again
        if page(pfn).is_on_lru() {
            LRUVEC.del(&mut ls, pfn);
        }
    }
}

/// Take the page at `phys` off the LRU for reclaim, with a reference
/// (Linux folio_isolate_lru); false if not on a list (or being freed)
pub fn isolate(phys: u64) -> bool {
    let pfn = phys >> 12;
    if !phys_to_page(crate::mm::PhysAddr::new(phys)).is_some_and(|p| p.is_on_lru()) {
        return false;
    }
    let mut ls = LRUVEC.lock.lock();
    if !page(pfn).is_on_lru() || !FRAME_ALLOCATOR.incref(phys) {
        return false;
    }
    LRUVEC.del(&mut ls, pfn);
    true
}

/// Pages of too high a zone one isolation passes over at most, interrupts
/// off (Linux SWAP_CLUSTER_MAX_SKIPPED)
const MAX_SKIPPED: usize = super::vmscan::SWAP_CLUSTER_MAX << 10;

/// `Lruvec::isolate_tail` of the machine's lists
pub fn isolate_tail(
    l: Lru,
    highest: ZoneType,
    nr: usize,
    out: &mut alloc::vec::Vec<u64>,
    pred: impl FnMut(u64) -> bool,
) {
    LRUVEC.isolate_tail(l, highest, nr, out, pred);
}

impl Lruvec {
    /// Up to `nr` pages in zones up to `highest` from the tail of list
    /// `l`, each with a reference (Linux isolate_lru_folios): pages being
    /// freed are skipped. Only those matching `pred(phys)` are taken
    /// (memcg reclaim: other cgroups' pages stay untouched in place); it
    /// must be lock-free (runs under `lock`).
    ///
    /// A page of a higher zone moves to the head of the list, so the next
    /// call starts past it (Linux puts the skipped folios back there).
    fn isolate_tail(
        &self,
        l: Lru,
        highest: ZoneType,
        nr: usize,
        out: &mut alloc::vec::Vec<u64>,
        mut pred: impl FnMut(u64) -> bool,
    ) {
        let mut ls = self.lock.lock();
        // Never grow `out` under the IrqSpinlock: bound by pre-reserved capacity.
        let limit = nr.min(out.capacity());
        // Never further than the pages here now: skipped ones move in front
        let mut skip = self.len(l).min(MAX_SKIPPED);
        let mut cur = ls.tail[l as usize];
        let mut scanned = 0;
        while cur != 0 && out.len() < limit && scanned < 4 * nr {
            let pfn = cur - 1;
            cur = page(pfn).prev.load(Ordering::Relaxed);
            if ZoneType::of(pfn) > highest {
                if skip == 0 {
                    break;
                }
                skip -= 1;
                self.del(&mut ls, pfn);
                self.add(&mut ls, pfn, l, false);
                continue;
            }
            scanned += 1;
            let phys = pfn << 12;
            if pred(phys) && FRAME_ALLOCATOR.incref(phys) {
                self.del(&mut ls, pfn);
                out.push(phys);
            }
        }
    }
}

/// Isolation by zone, on lists of its own: None, or what failed. With no
/// RAM above 4GB every page is taken whatever the zone.
pub fn selftest() -> Option<&'static str> {
    use crate::mm::alloc::page_alloc::Gfp;
    const L: Lru = Lru::InactiveFile;
    let v = Lruvec::new();
    // Tail first: a page of any zone, then one below 4GB, and so on
    let mut pages = alloc::vec::Vec::new();
    for i in 0..8 {
        let gfp = match i % 2 {
            0 => Gfp::KERNEL,
            _ => Gfp::KERNEL.with(Gfp::DMA32),
        };
        let Some(p) = FRAME_ALLOCATOR.alloc_gfp(gfp) else {
            break;
        };
        v.add(&mut v.lock.lock(), p >> 12, L, false);
        pages.push(p);
    }
    let dma32 = |p: &&u64| ZoneType::of(**p >> 12) == ZoneType::Dma32;
    let want: alloc::vec::Vec<u64> = pages.iter().filter(dma32).copied().collect();
    // Filled under the lists' lock: no growing then
    let mut got = alloc::vec::Vec::with_capacity(8);
    let counted = v.len_to(L, ZoneType::Dma32) == want.len() && v.len(L) == pages.len();
    v.isolate_tail(L, ZoneType::Dma32, 2, &mut got, |_| true);
    v.isolate_tail(L, ZoneType::Dma32, 8, &mut got, |_| true);
    let low = got == want && v.len_to(L, ZoneType::Dma32) == 0;
    v.isolate_tail(L, ZoneType::Normal, 8, &mut got, |_| true);
    let all = got.len() == pages.len() && v.len(L) == 0;
    got.iter().chain(&pages).for_each(|&p| {
        FRAME_ALLOCATOR.decref(p);
    });
    match (pages.len() == 8 && counted, low, all) {
        (false, ..) => Some("lru_zone_count"),
        (_, false, _) => Some("lru_isolate_dma32"),
        (_, _, false) => Some("lru_isolate_all"),
        _ => None,
    }
}

/// Return an isolated page to list `l` (head; the tail with `tail`) and
/// drop the isolation reference (Linux folio_putback_lru)
pub fn putback(phys: u64, l: Lru, tail: bool) {
    {
        let mut ls = LRUVEC.lock.lock();
        let pfn = phys >> 12;
        if let Some(pg) = phys_to_page(crate::mm::PhysAddr::new(phys)) {
            debug_assert!(!pg.is_on_lru(), "lru::putback on page already on LRU");
            if !pg.is_on_lru() {
                LRUVEC.add(&mut ls, pfn, l, tail);
            }
        }
    }
    FRAME_ALLOCATOR.decref(phys);
}

/// Move an LRU page to the tail of its inactive list, next for reclaim
/// (Linux folio_deactivate, MADV_COLD)
pub fn deactivate(phys: u64) {
    let Some(pg) = phys_to_page(crate::mm::PhysAddr::new(phys)) else {
        return;
    };
    if isolate(phys) {
        let target = if is_anon_lru(pg) {
            Lru::InactiveAnon
        } else {
            Lru::InactiveFile
        };
        putback(phys, target, true);
    }
}
