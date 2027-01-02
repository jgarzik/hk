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
use crate::mm::PAGE_SHIFT;
use crate::mm::alloc::page::Page;
use crate::mm::alloc::pgdat::{NR_ZONES, ZoneType};
use crate::mm::alloc::sparse::{pfn_to_page, phys_to_page};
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
    match (pg.as_lru().is_lru_anon(), pg.is_active()) {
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
        let lru = page(pfn).as_lru();
        let i = l as usize;
        if tail {
            lru.set_next(0);
            lru.set_prev(ls.tail[i]);
            match ls.tail[i] {
                0 => ls.head[i] = pfn + 1,
                t => page(t - 1).as_lru().set_next(pfn + 1),
            }
            ls.tail[i] = pfn + 1;
        } else {
            lru.set_prev(0);
            lru.set_next(ls.head[i]);
            match ls.head[i] {
                0 => ls.tail[i] = pfn + 1,
                h => page(h - 1).as_lru().set_prev(pfn + 1),
            }
            ls.head[i] = pfn + 1;
        }
        lru.mark_on_lru(l.is_anon(), l.is_active());
        // Under `self.lock`: single writer (Rule 10)
        crate::sync::Sole::sole_add(&self.nr[i][ZoneType::of(pfn) as usize], 1);
    }

    /// Unlink `pfn` from its list (Linux lruvec_del_folio), lock held
    fn del(&self, ls: &mut Lists, pfn: u64) {
        let pg = page(pfn);
        let lru = pg.as_lru();
        let i = list_of(pg) as usize;
        let (next, prev) = (lru.next(), lru.prev());
        match prev {
            0 => ls.head[i] = next,
            p => page(p - 1).as_lru().set_next(next),
        }
        match next {
            0 => ls.tail[i] = prev,
            n => page(n - 1).as_lru().set_prev(prev),
        }
        lru.clear_links();
        lru.clear_lru_flags();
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

// Per-CPU add batches (Linux folio_batch, cpu_fbatches)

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
        FRAME_ALLOCATOR.decref(pfn << PAGE_SHIFT);
    }
}

/// Enqueue a reclaimable page (`InactiveAnon` for anon, `InactiveFile` for
/// file) onto the LRU through this CPU's batch (Linux folio_add_lru); huge
/// pages stay off (not reclaimed whole).
pub fn lru_add(phys: u64) {
    let Some(pg) = phys_to_page(crate::mm::PhysAddr::new(phys)) else {
        return;
    };
    if pg.is_on_lru() || pg.is_head() {
        return;
    }
    if !FRAME_ALLOCATOR.incref(phys) {
        return;
    }
    let pfn = phys >> PAGE_SHIFT;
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

// Isolation and putback (reclaim)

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
    let pfn = phys >> PAGE_SHIFT;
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

/// Maximum foreign-cgroup pages skipped in a single IRQ-off `LRUVEC.lock`
/// hold before dropping the lock and re-enabling interrupts.
const FOREIGN_LOCK_CHUNK: usize = 256;

/// Maximum total foreign-cgroup pages skipped in one `isolate_tail` call.
const MAX_FOREIGN_PER_CALL: usize = 4096;

/// `Lruvec::isolate_tail` of the machine's lists
pub fn isolate_tail(
    l: Lru,
    highest: ZoneType,
    nr: usize,
    cursor: &mut u64,
    out: &mut alloc::vec::Vec<u64>,
    pred: impl FnMut(u64) -> bool,
) {
    LRUVEC.isolate_tail(l, highest, nr, cursor, out, pred);
}

impl Lruvec {
    /// Up to `nr` pages in zones up to `highest` from the tail of list
    /// `l` (resuming from `*cursor` across batches), each with a reference
    /// (Linux `isolate_lru_folios`): pages being freed are skipped. Only those
    /// matching `pred(phys)` are taken (memcg reclaim: other cgroups' pages
    /// stay untouched in place); `pred` must be lock-free (runs under `lock`).
    ///
    /// Drops `self.lock` (re-enabling IRQs) every [`FOREIGN_LOCK_CHUNK`]
    /// foreign-cgroup pages skipped so memcg reclaim never stalls interrupts
    /// on large global page caches, and updates `*cursor` so subsequent
    /// batches continue where the previous batch stopped.
    fn isolate_tail(
        &self,
        l: Lru,
        highest: ZoneType,
        nr: usize,
        cursor: &mut u64,
        out: &mut alloc::vec::Vec<u64>,
        mut pred: impl FnMut(u64) -> bool,
    ) {
        let limit = out.len().saturating_add(nr).min(out.capacity());
        let max_scan = nr.saturating_mul(4);
        let mut scanned = 0usize;
        let mut zone_skip = self.len(l).min(MAX_SKIPPED);
        let mut foreign_rem = self.len(l).min(MAX_FOREIGN_PER_CALL);

        while out.len() < limit && scanned < max_scan {
            let mut ls = self.lock.lock();
            let mut cur = if *cursor != 0 {
                let pfn = *cursor - 1;
                let pg = page(pfn);
                if pg.is_on_lru() && list_of(pg) == l {
                    *cursor
                } else {
                    ls.tail[l as usize]
                }
            } else {
                ls.tail[l as usize]
            };

            let mut chunk_foreign = 0usize;
            let mut hit_chunk_limit = false;
            while cur != 0 && out.len() < limit && scanned < max_scan {
                let pfn = cur - 1;
                cur = page(pfn).as_lru().prev();
                if ZoneType::of(pfn) > highest {
                    if zone_skip == 0 {
                        break;
                    }
                    zone_skip -= 1;
                    self.del(&mut ls, pfn);
                    self.add(&mut ls, pfn, l, false);
                    continue;
                }
                let phys = pfn << PAGE_SHIFT;
                if !pred(phys) {
                    if foreign_rem == 0 {
                        break;
                    }
                    foreign_rem -= 1;
                    chunk_foreign += 1;
                    if chunk_foreign >= FOREIGN_LOCK_CHUNK {
                        hit_chunk_limit = true;
                        break;
                    }
                    continue;
                }
                scanned += 1;
                if FRAME_ALLOCATOR.incref(phys) {
                    self.del(&mut ls, pfn);
                    out.push(phys);
                }
            }
            *cursor = cur;
            drop(ls);

            if !hit_chunk_limit || cur == 0 || foreign_rem == 0 {
                break;
            }
            if !crate::sync::in_atomic() {
                crate::task::sched::cond_resched();
            }
        }
    }
}

/// Isolation by zone, on lists of its own. With no RAM above 4GB every page is
/// taken whatever the zone.
pub fn selftest() -> crate::selftest::TestResult {
    use crate::mm::alloc::folio::Folio;
    use crate::mm::alloc::page_alloc::Gfp;
    const L: Lru = Lru::InactiveFile;
    let v = Lruvec::new();
    // Tail first: a page of any zone, then one below 4GB, and so on
    let mut pages: alloc::vec::Vec<Folio> = alloc::vec::Vec::new();
    for i in 0..8 {
        let gfp = match i % 2 {
            0 => Gfp::KERNEL,
            _ => Gfp::KERNEL | Gfp::DMA32,
        };
        let Some(folio) = FRAME_ALLOCATOR.alloc_folio(0, gfp) else {
            break;
        };
        v.add(&mut v.lock.lock(), folio.phys_u64() >> PAGE_SHIFT, L, false);
        pages.push(folio);
    }
    let dma32 = |p: &&Folio| ZoneType::of(p.phys_u64() >> PAGE_SHIFT) == ZoneType::Dma32;
    let want: alloc::vec::Vec<u64> = pages.iter().filter(dma32).map(Folio::phys_u64).collect();
    // Filled under the lists' lock: no growing then
    let mut got = alloc::vec::Vec::with_capacity(8);
    let counted = v.len_to(L, ZoneType::Dma32) == want.len() && v.len(L) == pages.len();
    let mut cur = 0u64;
    v.isolate_tail(L, ZoneType::Dma32, 2, &mut cur, &mut got, |_| true);
    cur = 0;
    v.isolate_tail(L, ZoneType::Dma32, 8, &mut cur, &mut got, |_| true);
    let low = got == want && v.len_to(L, ZoneType::Dma32) == 0;
    cur = 0;
    v.isolate_tail(L, ZoneType::Normal, 8, &mut cur, &mut got, |_| true);
    let all = got.len() == pages.len() && v.len(L) == 0;
    for &p in &got {
        FRAME_ALLOCATOR.decref(p);
    }
    match (pages.len() == 8 && counted, low, all) {
        (false, ..) => Err(("lru_zone_count", pages.len() as u64)),
        (_, false, _) => Err(("lru_isolate_dma32", 0)),
        (_, _, false) => Err(("lru_isolate_all", 0)),
        _ => Ok(()),
    }
}

/// Return an isolated page to list `l` (head; the tail with `tail`) and
/// drop the isolation reference (Linux folio_putback_lru)
pub fn putback(phys: u64, l: Lru, tail: bool) {
    {
        let mut ls = LRUVEC.lock.lock();
        let pfn = phys >> PAGE_SHIFT;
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
