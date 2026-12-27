//! The memory node: its zones and the allocation policy over them
//! (Linux struct pglist_data and the zonelist half of mm/page_alloc.c)
//!
//! One node holds all RAM in two zones, split at 4GB (Linux ZONE_DMA32
//! and ZONE_NORMAL; there is no ZONE_DMA, no supported device needs RAM
//! below 16MB). Either may be empty: a small machine has no RAM above
//! 4GB, and then every page is in ZONE_DMA32.
//!
//! An allocation names the highest zone it may use (`Gfp::zone_type`,
//! Linux gfp_zone) and takes from that one first, then from the ones
//! below (the zonelist). RAM below 4GB is all a 32-bit device can reach,
//! so one that could use ZONE_NORMAL leaves `lowmem_reserve` more pages
//! free there: on a large machine the page cache never takes the last
//! of it.
//!
//! Watermarks are per zone, each zone's share of `min_free_kbytes` by
//! its size. The node is balanced for a class of allocations when one
//! zone they may use is above its high watermark plus that reserve
//! (Linux pgdat_balanced): kswapd sleeps then.
//!
//! Locking: `min_kb`'s lock serializes the writers of the zones'
//! watermarks and reserves (Linux setup_per_zone_wmarks' static lock);
//! order `min_kb` -> `Zone.lock`. `drain_lock` is only ever tried.

use super::page_alloc::{Gfp, MAX_ORDER, Pcp, Wmark, Zone, min_free_kbytes};
use crate::sync::IrqSpinlock;

/// First pfn a 32-bit device cannot address (Linux MAX_DMA32_PFN)
pub const MAX_DMA32_PFN: u64 = 1 << (32 - 12);

/// Number of zones (Linux MAX_NR_ZONES)
pub const NR_ZONES: usize = 2;

/// Free pages the next zone up needs for each page reserved in
/// ZONE_DMA32 (Linux sysctl_lowmem_reserve_ratio's default)
const DMA32_RESERVE_RATIO: usize = 256;

/// The zones, lowest first (Linux enum zone_type)
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ZoneType {
    /// RAM below 4GB
    Dma32 = 0,
    /// The rest
    Normal = 1,
}

impl ZoneType {
    /// The zone `pfn` is in
    #[inline]
    pub const fn of(pfn: u64) -> Self {
        if pfn < MAX_DMA32_PFN {
            ZoneType::Dma32
        } else {
            ZoneType::Normal
        }
    }
}

impl Gfp {
    /// The highest zone the allocation may use (Linux gfp_zone)
    pub const fn zone_type(self) -> ZoneType {
        if self.contains(Gfp::DMA32) {
            ZoneType::Dma32
        } else {
            ZoneType::Normal
        }
    }
}

/// The memory node (Linux pg_data_t)
pub struct Pgdat {
    /// Its zones, by `ZoneType`
    zones: [Zone; NR_ZONES],
    /// vm.min_free_kbytes; under its lock the zones' watermarks and
    /// reserves are written
    min_kb: IrqSpinlock<usize>,
    /// Serializes draining every CPU's lists (Linux pcpu_drain_mutex,
    /// taken with mutex_trylock: a drain that finds one running returns)
    drain_lock: crate::sync::Mutex<()>,
}

impl Pgdat {
    /// A node whose zones keep their per-CPU lists in `dma32` and
    /// `normal`
    pub const fn new(
        dma32: &'static crate::cpu::PerCpu<Pcp>,
        normal: &'static crate::cpu::PerCpu<Pcp>,
    ) -> Self {
        Self {
            zones: [Zone::new(dma32), Zone::new(normal)],
            min_kb: IrqSpinlock::new(0),
            drain_lock: crate::sync::Mutex::new(()),
        }
    }

    /// Span pfns [start, end) as `Zone::init`, each zone its part
    pub fn init(&self, map: usize, start: u64, end: u64, sections: bool) {
        let split = MAX_DMA32_PFN.clamp(start, end);
        self.zones[0].init(map, start, split, sections);
        self.zones[1].init(map, split, end, sections);
    }

    /// The zone whose pfn range holds `pfn` (`Zone::valid` tells whether
    /// the pfn is in its span and has a struct page)
    #[inline]
    pub fn zone(&self, pfn: u64) -> &Zone {
        &self.zones[ZoneType::of(pfn) as usize]
    }

    /// The zones that have pages, up to `highest`, lowest first
    fn zones_to(&self, highest: ZoneType) -> impl DoubleEndedIterator<Item = &Zone> {
        self.zones[..=highest as usize]
            .iter()
            .filter(|z| z.managed() > 0)
    }

    fn sum(&self, f: impl Fn(&Zone) -> usize) -> usize {
        self.zones.iter().map(f).sum()
    }

    // Allocation

    /// Allocate 2^order pages; refcount 1 on the first (every page with
    /// `__GFP_COMP`: tails point at the head). The first attempt stops
    /// at the low watermarks; past them kswapd is woken and `gfp` says
    /// how far down the next goes. On failure an allocation from thread
    /// context (`Gfp::RECLAIM`) drains the per-CPU lists, reclaims and
    /// tries again, and when reclaim frees nothing the OOM killer runs
    /// and it tries again (Linux __alloc_pages_slowpath; with
    /// `Gfp::NORETRY` one round of reclaim is all, with `Gfp::NOFAIL`
    /// it goes on until it has its pages); atomic and
    /// opportunistic ones (a huge page the fault can do without) fail
    /// at once.
    #[track_caller]
    pub fn alloc_pages(&self, order: u32, gfp: Gfp) -> Option<u64> {
        if gfp.contains(Gfp::RECLAIM) {
            crate::sync::might_alloc_pages(order);
        }
        if order > MAX_ORDER {
            return None;
        }
        // Linux prepare_alloc_pages
        if crate::mm::alloc::fault_inject::should_fail_alloc_page(gfp, order) {
            return None;
        }
        self.alloc_pages_with(order, gfp, &mut KernelPgdatOps)
    }

    /// Core allocator fastpath + slowpath parameterized over [`PgdatOps`].
    fn alloc_pages_with(&self, order: u32, gfp: Gfp, ops: &mut impl PgdatOps) -> Option<u64> {
        self.get_page_from_freelist(order, gfp, false, ops)
            .or_else(|| self.slowpath(order, gfp, ops))
    }

    /// The allocation failed its first attempt (Linux
    /// __alloc_pages_slowpath)
    fn slowpath(&self, order: u32, gfp: Gfp, ops: &mut impl PgdatOps) -> Option<u64> {
        // Allocations in an interrupt handler never drain or reclaim,
        // whatever their flags: one there must pass `Gfp::ATOMIC`
        debug_assert!(
            !(gfp.contains(Gfp::RECLAIM) && ops.in_interrupt()),
            "Gfp::RECLAIM allocation in interrupt context"
        );
        // Outside allocator locks; IRQ-safe, so atomic, softirq and IRQ
        // allocations wake it too, as in Linux
        ops.wakeup_kswapd(gfp.zone_type());
        if let Some(p) = self.get_page_from_freelist(order, gfp, true, ops) {
            return Some(p);
        }
        // "Lacking direct_reclaim we can't do anything to reclaim
        // memory, we disregard these unreasonable nofail requests and
        // still return NULL"
        if !gfp.contains(Gfp::RECLAIM) || ops.in_interrupt() {
            return None;
        }
        let nofail = gfp.contains(Gfp::NOFAIL);
        if !ops.may_direct_reclaim() {
            // A drain already running elsewhere is making progress:
            // retry once either way
            self.drain_all();
            if let Some(p) = self.get_page_from_freelist(order, gfp, true, ops) {
                return Some(p);
            }
            // Reclaim itself (PF_MEMALLOC, which had the whole reserve
            // just now: "Avoid recursion of direct reclaim", then
            // nopage), or a caller that cannot wait
            if !nofail || !ops.can_wait() {
                return None;
            }
            // Reclaim, with no error path: "PF_MEMALLOC request from
            // this context is rather bizarre because we cannot reclaim
            // anything and only can loop waiting for somebody to do a
            // work for us"
            ops.warn_memalloc_wait(order);
        }
        // "Do not loop if specifically requested": the caller has a
        // fallback, which beats waiting and killing
        let noretry = gfp.contains(Gfp::NORETRY);
        loop {
            // What this round's attempts may take from the reserves
            // (Linux: alloc_flags, set at "retry")
            let oom_reserves = matches!(ops.reserves(), Reserves::Oom);
            match self.reclaim_oom(order, gfp, noretry, ops) {
                MayOom::Page(p) => return Some(p),
                // "Retry as long as the OOM killer is making progress",
                // but an OOM victim that had its reserves this round
                // does not go round again ("Avoid allocations with no
                // watermarks from looping endlessly")
                MayOom::Progress if !oom_reserves => continue,
                MayOom::Progress | MayOom::NoProgress => {}
            }
            // Linux "nopage:"
            if !nofail {
                return None;
            }
            // "Make sure that __GFP_NOFAIL request doesn't leak out and
            // make sure we always retry", helped by half of the minimum
            // reserve (Linux ALLOC_MIN_RESERVE) and no more, which
            // "could deplete whole memory reserves which would just
            // make the situation worse"
            if let Some(p) = self.rmqueue_above(order, gfp, |z| Some(z.wmark(Wmark::Min) / 2)) {
                return Some(p);
            }
            // cond_resched, then Linux "retry:": "Ensure kswapd doesn't
            // accidentally go to sleep as long as we loop". For reclaim
            // itself kswapd and tasks that exit are the somebody: the
            // round's attempt (`reclaim_oom`) is at the whole reserve
            ops.yield_now();
            ops.wakeup_kswapd(gfp.zone_type());
        }
    }

    /// One round of the slowpath for a caller that may sleep: reclaim,
    /// and when that fails the OOM killer. No progress with
    /// `Gfp::NORETRY` (reclaim once, no kill) and for reclaim itself
    /// (PF_MEMALLOC: one more attempt, at the whole reserve).
    fn reclaim_oom(&self, order: u32, gfp: Gfp, noretry: bool, ops: &mut impl PgdatOps) -> MayOom {
        let page = if ops.may_direct_reclaim() {
            let rounds = if noretry {
                1
            } else {
                crate::mm::reclaim::vmscan::MAX_RECLAIM_RETRIES as usize
            };
            self.reclaim_retry(order, gfp, rounds, ops)
        } else {
            self.drain_all();
            self.get_page_from_freelist(order, gfp, true, ops)
        };
        match page {
            Some(p) => MayOom::Page(p),
            None if noretry || !ops.may_direct_reclaim() => MayOom::NoProgress,
            // "Reclaim has failed us, start killing things"
            None => self.may_oom(order, gfp, ops),
        }
    }

    /// Linux order: reclaim, drain, retry (should_reclaim_retry): allow up
    /// to 2 zero-progress rounds while aging clears initial PTE accessed
    /// bits before giving up, at most `rounds` total rounds.
    fn reclaim_retry(
        &self,
        order: u32,
        gfp: Gfp,
        rounds: usize,
        ops: &mut impl PgdatOps,
    ) -> Option<u64> {
        let mut no_progress = 0usize;
        for _ in 0..rounds {
            let freed = ops.direct_reclaim(gfp.zone_type());
            self.drain_all();
            if let Some(p) = self.get_page_from_freelist(order, gfp, true, ops) {
                return Some(p);
            }
            if freed < 1 << order {
                no_progress += 1;
                if no_progress >= 2 {
                    break;
                }
            } else {
                no_progress = 0;
            }
        }
        None
    }

    /// Reclaim has failed: kill for memory (Linux __alloc_pages_may_oom,
    /// in its order). Under the OOM lock, taken only if free (whoever
    /// holds it is making progress for us: a tick of sleep, and
    /// progress): one more attempt above the high watermark, which a
    /// kill that ran meanwhile satisfies; then the OOM killer, unless
    /// it would not help (an order above [`COSTLY_ORDER`], a
    /// ZONE_DMA32-only allocation: no progress). It kills, finds a kill
    /// under way, or ends the system (nothing to kill): progress. For
    /// `Gfp::NOFAIL` one attempt at the whole reserve follows, still
    /// under the lock ("Help non-failing allocations by giving them
    /// access to memory reserves"), so that no other allocator kills
    /// again for what this one is about to take. Only with the lock
    /// released does the caller sleep its tick, in which the victim
    /// gets the CPU (Linux sleeps it in should_reclaim_retry), and go
    /// round again. A victim that cannot die (it waits for a lock this
    /// caller holds, say) does not hold the caller for ever:
    /// `oom_reaper` takes its memory, or gives up on it, and the next
    /// round finds memory or the next victim.
    fn may_oom(&self, order: u32, gfp: Gfp, ops: &mut impl PgdatOps) -> MayOom {
        let Some(held) = ops.oom_trylock() else {
            ops.sleep_tick();
            return MayOom::Progress;
        };
        if let Some(p) = self.rmqueue_above(order, gfp, |z| Some(z.wmark(Wmark::High))) {
            return MayOom::Page(p);
        }
        // "The OOM killer will not help higher order allocs" and "does
        // not needlessly kill tasks for lowmem"
        if order > COSTLY_ORDER || gfp.zone_type() != ZoneType::Normal {
            return MayOom::NoProgress;
        }
        // "Exhausted what can be done so it's blame time"
        ops.out_of_memory(&held);
        if gfp.contains(Gfp::NOFAIL)
            && let Some(p) = self.rmqueue_above(order, gfp, |_| None)
        {
            return MayOom::Page(p);
        }
        drop(held);
        ops.sleep_tick();
        MayOom::Progress
    }

    /// One attempt from each zone `gfp` may use, highest first, that
    /// leaves the zone `mark` pages and its lowmem reserve free; `None`
    /// takes whatever the zone has (Linux get_page_from_freelist with
    /// the watermark its alloc_flags name; ALLOC_NO_WATERMARKS)
    fn rmqueue_above(
        &self,
        order: u32,
        gfp: Gfp,
        mark: impl Fn(&Zone) -> Option<usize>,
    ) -> Option<u64> {
        let highest = gfp.zone_type();
        self.zones_to(highest).rev().find_map(|z| {
            mark(z)
                .is_none_or(|m| z.watermark_ok(order, m + z.lowmem_reserve(highest)))
                .then(|| z.rmqueue(order, gfp))
                .flatten()
        })
    }

    /// One attempt from each zone `gfp` may use, highest first (Linux
    /// get_page_from_freelist): above the low watermark, or (`slow`)
    /// above the mark `gfp` stops at, lowered by the reserves the
    /// current task may use ([`PgdatOps::reserves`]): none for a task that
    /// frees memory (Linux ALLOC_NO_WATERMARKS), half of the minimum for an
    /// OOM victim (Linux ALLOC_OOM)
    fn get_page_from_freelist(
        &self,
        order: u32,
        gfp: Gfp,
        slow: bool,
        ops: &impl PgdatOps,
    ) -> Option<u64> {
        if !slow {
            return self.rmqueue_above(order, gfp, |z| Some(z.wmark(Wmark::Low)));
        }
        // Whatever the GFP says of sleeping: "if (unlikely(gfp_mask &
        // __GFP_NOMEMALLOC)) return 0", else by the task
        let reserves = if gfp.contains(Gfp::NOMEMALLOC) {
            Reserves::None
        } else {
            ops.reserves()
        };
        self.rmqueue_above(order, gfp, |z| match reserves {
            Reserves::NoMarks => None,
            // Or the GFP's own mark where that is lower (atomic): Linux
            // tries "the adjusted alloc_flags" before the reserves'
            Reserves::Oom => Some((z.wmark(Wmark::Min) / 2).min(z.alloc_mark(gfp))),
            Reserves::None => Some(z.alloc_mark(gfp)),
        })
    }

    /// Give every CPU's lists back to the buddy lists (Linux
    /// drain_all_pages(NULL), `Zone::drain_lists`)
    ///
    /// One drain at a time (Linux pcpu_drain_mutex, taken with trylock):
    /// a caller that finds one running returns at once, never waits
    /// (it may hold spinlocks, or have interrupted the drainer); false
    /// then.
    pub fn drain_all(&self) -> bool {
        let Some(_g) = self.drain_lock.try_lock() else {
            return false;
        };
        self.zones.iter().for_each(Zone::drain_lists);
        true
    }

    // Watermarks

    /// Hand the free pfns [start, end) to their zones (`Zone::free_range`):
    /// the pages handed over
    pub fn free_range(&self, start: u64, end: u64) -> usize {
        let n = self.sum(|z| z.free_range(start, end));
        // Linux adjust_managed_page_count
        self.setup_lowmem_reserve(&self.min_kb.lock());
        n
    }

    /// Every boot memory range is in its zone: size the per-CPU lists
    /// and set the watermarks
    pub fn init_done(&self) {
        self.zones.iter().for_each(Zone::setup_pcp);
        self.set_min_free_kb(None);
    }

    /// Set vm.min_free_kbytes (None: the formula's value) and the zones'
    /// watermarks from it, each zone's share by its size (Linux
    /// __setup_per_zone_wmarks)
    pub fn set_min_free_kb(&self, kb: Option<usize>) {
        let mut cur = self.min_kb.lock();
        let managed = self.managed();
        *cur = kb.unwrap_or_else(|| min_free_kbytes(managed));
        let min = cur.div_ceil(4);
        for z in &self.zones {
            z.set_wmarks(min * z.managed() / managed.max(1));
        }
    }

    /// What ZONE_DMA32 keeps from allocations that could use
    /// ZONE_NORMAL: a part of the latter's size, nothing if there is no
    /// such zone (Linux setup_per_zone_lowmem_reserve), under `min_kb`'s
    /// lock
    fn setup_lowmem_reserve(&self, _kb: &usize) {
        let pages = self.zones[ZoneType::Normal as usize].managed() / DMA32_RESERVE_RATIO;
        self.zones[ZoneType::Dma32 as usize].set_lowmem_reserve(ZoneType::Normal, pages);
    }

    /// vm.min_free_kbytes
    pub fn min_free_kb(&self) -> usize {
        *self.min_kb.lock()
    }

    /// A zone that allocations up to `highest` may use has more than
    /// watermark `w` free, beyond what it keeps from them (Linux
    /// pgdat_balanced, at `Wmark::High`); true if no such zone has pages:
    /// nothing reclaim does would help
    pub fn watermark_ok(&self, w: Wmark, highest: ZoneType) -> bool {
        let mut none = true;
        self.zones_to(highest).any(|z| {
            none = false;
            z.nr_free() > z.wmark(w) + z.lowmem_reserve(highest)
        }) || none
    }

    /// Free pages above the high watermarks (Linux nr_free_zone_pages)
    pub fn buffer_pages(&self) -> usize {
        self.sum(|z| z.free_pages_all().saturating_sub(z.wmark(Wmark::High)))
    }

    /// Free pages user data never gets: each zone's high watermark and
    /// reserve (Linux totalreserve_pages)
    pub fn total_reserve(&self) -> usize {
        self.sum(|z| (z.lowmem_reserve(ZoneType::Normal) + z.wmark(Wmark::High)).min(z.managed()))
    }

    /// Pages handed to the zones
    pub fn managed(&self) -> usize {
        self.sum(Zone::managed)
    }

    /// Free pages, per-CPU lists included
    pub fn free_pages_all(&self) -> usize {
        self.sum(Zone::free_pages_all)
    }

    /// Those that allocations up to `highest` may use
    pub fn free_pages_to(&self, highest: ZoneType) -> usize {
        self.zones_to(highest).map(Zone::free_pages_all).sum()
    }

    /// Drop the watermarks (tests that exhaust a node)
    #[cfg(test)]
    pub fn clear_wmarks(&self) {
        self.zones.iter().for_each(Zone::clear_wmarks);
    }
}

/// The largest order the OOM killer is run for (Linux
/// PAGE_ALLOC_COSTLY_ORDER)
const COSTLY_ORDER: u32 = 3;

/// What the OOM step of the slowpath came to (`Pgdat::may_oom`)
enum MayOom {
    /// The attempt under the OOM lock got a block
    Page(u64),
    /// A kill made, or one under way (Linux did_some_progress)
    Progress,
    /// Nothing to kill for this allocation
    NoProgress,
}

/// The reserves below the watermarks the current task may use (Linux
/// __gfp_pfmemalloc_flags)
#[derive(Clone, Copy)]
enum Reserves {
    /// None: the watermark of its `Gfp`
    None,
    /// An OOM victim, any thread of it: half of the minimum, to exit
    /// (Linux ALLOC_OOM, oom_reserves_allowed)
    Oom,
    /// A task that frees memory (PF_MEMALLOC: reclaim, `kswapd0`): all
    /// of it (Linux ALLOC_NO_WATERMARKS)
    NoMarks,
}

/// Kernel environment seam for the page allocator slowpath (matching
/// `vmscan::ReclaimOps`). Monomorphized over zero-sized [`KernelPgdatOps`] in
/// production and over an in-memory mock in host unit tests.
trait PgdatOps {
    type OomGuard;

    fn in_interrupt(&self) -> bool;
    fn may_direct_reclaim(&self) -> bool;
    fn can_wait(&self) -> bool;
    fn reserves(&self) -> Reserves;
    fn wakeup_kswapd(&mut self, highest: ZoneType);
    fn direct_reclaim(&mut self, highest: ZoneType) -> usize;
    fn warn_memalloc_wait(&mut self, order: u32);
    fn yield_now(&mut self);
    fn sleep_tick(&mut self);
    fn oom_trylock(&mut self) -> Option<Self::OomGuard>;
    fn out_of_memory(&mut self, guard: &Self::OomGuard);
}

/// Production page-allocator slowpath backend (zero-sized: fully inlined).
struct KernelPgdatOps;

impl PgdatOps for KernelPgdatOps {
    type OomGuard = crate::mm::reclaim::oom_kill::OomLock;

    #[inline]
    fn in_interrupt(&self) -> bool {
        crate::sync::in_interrupt()
    }

    #[inline]
    fn may_direct_reclaim(&self) -> bool {
        #[cfg(not(test))]
        {
            crate::task::sched::can_sleep()
                && !crate::sync::in_atomic()
                && !crate::task::current::current().has_flag(crate::task::pf::MEMALLOC)
        }
        #[cfg(test)]
        {
            false
        }
    }

    #[inline]
    fn can_wait(&self) -> bool {
        #[cfg(not(test))]
        {
            crate::task::sched::can_sleep() && !crate::sync::in_atomic()
        }
        #[cfg(test)]
        {
            false
        }
    }

    #[inline]
    fn reserves(&self) -> Reserves {
        #[cfg(not(test))]
        {
            // "if (!in_interrupt())": a handler is not the task it interrupted
            if crate::sync::in_interrupt() || !crate::task::sched::can_sleep() {
                return Reserves::None;
            }
            if crate::task::current::current().has_flag(crate::task::pf::MEMALLOC) {
                Reserves::NoMarks
            } else if crate::mm::reclaim::oom_kill::current_is_victim() {
                Reserves::Oom
            } else {
                Reserves::None
            }
        }
        #[cfg(test)]
        {
            Reserves::None
        }
    }

    #[inline]
    fn wakeup_kswapd(&mut self, highest: ZoneType) {
        #[cfg(not(test))]
        crate::mm::reclaim::vmscan::wakeup_kswapd(highest);
        #[cfg(test)]
        let _ = highest;
    }

    #[inline]
    fn direct_reclaim(&mut self, highest: ZoneType) -> usize {
        #[cfg(not(test))]
        {
            // Allocations made while reclaiming do not reclaim again
            // (Linux __perform_reclaim: memalloc_noreclaim_save)
            crate::mm::memalloc_scope(crate::task::pf::MEMALLOC, || {
                use crate::mm::reclaim::vmscan::{SWAP_CLUSTER_MAX, try_to_free_pages};
                try_to_free_pages(SWAP_CLUSTER_MAX, highest)
            })
        }
        #[cfg(test)]
        {
            let _ = highest;
            0
        }
    }

    #[inline]
    fn warn_memalloc_wait(&mut self, order: u32) {
        #[cfg(not(test))]
        {
            use core::sync::atomic::{AtomicBool, Ordering};
            static WARNED: AtomicBool = AtomicBool::new(false);
            if !WARNED.swap(true, Ordering::Relaxed) {
                crate::printkln!(
                    "page_alloc: order-{} allocation with no error path in reclaim (PF_MEMALLOC) waits for memory",
                    order
                );
            }
        }
        #[cfg(test)]
        let _ = order;
    }

    #[inline]
    fn yield_now(&mut self) {
        #[cfg(not(test))]
        crate::task::sched::yield_now();
    }

    #[inline]
    fn sleep_tick(&mut self) {
        #[cfg(not(test))]
        {
            use crate::task::sched::{get_ticks, sleep_current_until};
            sleep_current_until(get_ticks() + 1);
        }
    }

    #[inline]
    fn oom_trylock(&mut self) -> Option<Self::OomGuard> {
        crate::mm::reclaim::oom_kill::oom_trylock()
    }

    #[inline]
    fn out_of_memory(&mut self, guard: &Self::OomGuard) {
        crate::mm::reclaim::oom_kill::out_of_memory(
            guard,
            crate::mm::reclaim::oom_kill::OomScope::System,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mm::alloc::page_alloc::tests::{TestNode, node};
    use ZoneType::{Dma32, Normal};

    const DMA32: Gfp = Gfp::KERNEL.union(Gfp::DMA32);

    struct TestPgdatOps<'a> {
        node: Option<&'a Pgdat>,
        in_interrupt: bool,
        may_direct_reclaim: bool,
        can_wait: bool,
        reserves: Reserves,
        oom_lock_busy_times: usize,
        reclaim_returns: Vec<usize>,
        reclaim_free_pfns: Vec<u64>,
        oom_free_pfns: Vec<u64>,
        yield_free_pfns: Vec<u64>,
        kswapd_wakeups: usize,
        reclaim_calls: usize,
        oom_calls: usize,
        warned_orders: Vec<u32>,
        yields: usize,
        sleeps: usize,
    }

    impl<'a> TestPgdatOps<'a> {
        fn with_reserves(reserves: Reserves) -> Self {
            Self {
                node: None,
                in_interrupt: false,
                may_direct_reclaim: false,
                can_wait: false,
                reserves,
                oom_lock_busy_times: 0,
                reclaim_returns: Vec::new(),
                reclaim_free_pfns: Vec::new(),
                oom_free_pfns: Vec::new(),
                yield_free_pfns: Vec::new(),
                kswapd_wakeups: 0,
                reclaim_calls: 0,
                oom_calls: 0,
                warned_orders: Vec::new(),
                yields: 0,
                sleeps: 0,
            }
        }

        fn for_node(node: &'a Pgdat) -> Self {
            let mut ops = Self::with_reserves(Reserves::None);
            ops.node = Some(node);
            ops.may_direct_reclaim = true;
            ops.can_wait = true;
            ops
        }
    }

    impl PgdatOps for TestPgdatOps<'_> {
        type OomGuard = ();

        fn in_interrupt(&self) -> bool {
            self.in_interrupt
        }
        fn may_direct_reclaim(&self) -> bool {
            self.may_direct_reclaim
        }
        fn can_wait(&self) -> bool {
            self.can_wait
        }
        fn reserves(&self) -> Reserves {
            self.reserves
        }
        fn wakeup_kswapd(&mut self, _highest: ZoneType) {
            self.kswapd_wakeups += 1;
        }
        fn direct_reclaim(&mut self, _highest: ZoneType) -> usize {
            self.reclaim_calls += 1;
            if let Some(pfn) = self.reclaim_free_pfns.pop() {
                if let Some(n) = self.node {
                    n.zone(pfn).free_pages(pfn, 0);
                }
                return 1;
            }
            if !self.reclaim_returns.is_empty() {
                self.reclaim_returns.remove(0)
            } else {
                0
            }
        }
        fn warn_memalloc_wait(&mut self, order: u32) {
            self.warned_orders.push(order);
        }
        fn yield_now(&mut self) {
            self.yields += 1;
            if let Some(pfn) = self.yield_free_pfns.pop()
                && let Some(n) = self.node
            {
                n.zone(pfn).free_pages(pfn, 0);
            }
        }
        fn sleep_tick(&mut self) {
            self.sleeps += 1;
        }
        fn oom_trylock(&mut self) -> Option<()> {
            if self.oom_lock_busy_times > 0 {
                self.oom_lock_busy_times -= 1;
                None
            } else {
                Some(())
            }
        }
        fn out_of_memory(&mut self, _guard: &()) {
            self.oom_calls += 1;
            if let Some(n) = self.node {
                for pfn in self.oom_free_pfns.drain(..) {
                    n.zone(pfn).free_pages(pfn, 0);
                }
            }
        }
    }

    /// `low` free pages below 4GB, `high` above
    fn split_node(low: u64, high: u64) -> TestNode {
        let t = node(MAX_DMA32_PFN - low, (low + high) as usize);
        assert_eq!(
            t.n.free_range(MAX_DMA32_PFN - low, MAX_DMA32_PFN + high),
            (low + high) as usize
        );
        t
    }

    /// Every page `gfp` gets, order 0: pfns below 4GB, and above
    fn take_all_with(n: &Pgdat, gfp: Gfp, ops: &mut impl PgdatOps) -> (usize, usize) {
        let got: Vec<u64> = core::iter::from_fn(|| n.alloc_pages_with(0, gfp, ops)).collect();
        let low = got.iter().filter(|&&p| p < MAX_DMA32_PFN).count();
        (low, got.len() - low)
    }

    /// Every page `gfp` gets, order 0: pfns below 4GB, and above
    fn take_all(n: &Pgdat, gfp: Gfp) -> (usize, usize) {
        take_all_with(n, gfp, &mut KernelPgdatOps)
    }

    /// An allocation that can use any RAM takes it above 4GB while there
    /// is some, then below (Linux's zonelist order)
    #[test]
    fn normal_first_then_dma32() {
        let t = split_node(64, 128);
        for _ in 0..128 {
            assert!(t.n.alloc_pages(0, Gfp::KERNEL).unwrap() >= MAX_DMA32_PFN);
        }
        for _ in 0..64 {
            assert!(t.n.alloc_pages(0, Gfp::KERNEL).unwrap() < MAX_DMA32_PFN);
        }
        assert_eq!(t.n.alloc_pages(0, Gfp::KERNEL), None);
    }

    /// `Gfp::DMA32` only ever gets pages below 4GB, whatever is free above
    #[test]
    fn dma32_stays_below_4gb() {
        let t = split_node(64, 1024);
        assert_eq!(take_all(&t.n, DMA32), (64, 0));
        assert_eq!(t.n.alloc_pages(3, DMA32), None);
        assert_eq!(t.n.free_pages_all(), 1024);
        assert!(t.n.alloc_pages(0, Gfp::KERNEL).is_some());
    }

    /// What a 32-bit allocation can use does not grow when memory above
    /// 4GB is freed (kswapd0 took that for progress)
    #[test]
    fn free_pages_above_do_not_help_dma32() {
        let t = split_node(64, 128);
        let high = t.n.alloc_pages(0, Gfp::KERNEL).unwrap();
        let low = t.n.alloc_pages(0, DMA32).unwrap();
        let free = || (t.n.free_pages_to(Dma32), t.n.free_pages_to(Normal));
        assert_eq!(free(), (63, 190));
        t.n.zone(high).free_pages(high, 0);
        assert_eq!(free(), (63, 191));
        t.n.zone(low).free_pages(low, 0);
        assert_eq!(free(), (64, 192));
    }

    /// `Gfp::NOFAIL` is retried only for a caller that can wait ("we
    /// disregard these unreasonable nofail requests and still return
    /// NULL"): the host build never can, so the allocation comes back
    /// instead of going round for ever, and injection leaves it alone
    #[test]
    fn nofail_fails_where_it_cannot_wait() {
        use crate::mm::alloc::fault_inject::{fail_nth, set_fail_nth};
        let t = split_node(0, 256);
        // What fail_page_alloc takes by default: order 1 and up, of a
        // caller that cannot wait
        set_fail_nth(1);
        assert!(t.n.alloc_pages(1, Gfp::ATOMIC | Gfp::NOFAIL).is_some());
        assert_eq!(fail_nth(), 1, "fail_page_alloc took a NOFAIL allocation");
        assert!(t.n.alloc_pages(1, Gfp::ATOMIC).is_none());
        assert_eq!(fail_nth(), 0);
        while t.n.alloc_pages(0, Gfp::KERNEL).is_some() {}
        assert!(t.n.alloc_pages(0, Gfp::KERNEL | Gfp::NOFAIL).is_none());
    }

    /// A task that frees memory has the whole reserve whatever its GFP
    /// (Linux __gfp_pfmemalloc_flags: PF_MEMALLOC outside interrupts
    /// is ALLOC_NO_WATERMARKS), an atomic allocation's included; one
    /// that says `Gfp::NOMEMALLOC` (an opportunistic huge page) has
    /// none of it
    #[test]
    fn memalloc_has_the_reserve_for_any_gfp() {
        let t = split_node(0, 4096);
        t.n.set_min_free_kb(Some(1024));
        while t.n.alloc_pages(0, Gfp::ATOMIC).is_some() {}
        let left = t.n.free_pages_all();
        assert!(left > 0, "an atomic allocation emptied the node");
        let mut ops = TestPgdatOps::with_reserves(Reserves::NoMarks);
        let light = t.n.alloc_pages_with(0, Gfp::TRANSHUGE_LIGHT, &mut ops);
        let got = take_all_with(&t.n, Gfp::ATOMIC, &mut ops).1;
        assert_eq!(light, None);
        assert_eq!(got, left);
    }

    /// An OOM victim's reserves never leave it with less than its GFP
    /// alone would (Linux tries "the adjusted alloc_flags" first): an
    /// atomic allocation of a victim still goes as far down as anyone's
    #[test]
    fn victim_keeps_what_its_gfp_gives() {
        let t = split_node(0, 4096);
        t.n.set_min_free_kb(Some(1024));
        while t.n.alloc_pages(0, Gfp::KERNEL).is_some() {}
        let plain = take_all(&t.n, Gfp::ATOMIC).1;
        assert!(plain > 0);
        let u = split_node(0, 4096);
        u.n.set_min_free_kb(Some(1024));
        while u.n.alloc_pages(0, Gfp::KERNEL).is_some() {}
        let mut ops = TestPgdatOps::with_reserves(Reserves::Oom);
        let victim = take_all_with(&u.n, Gfp::ATOMIC, &mut ops).1;
        assert_eq!(victim, plain);
    }

    /// The reserves below the minimum watermark go in the steps Linux
    /// gives them out in: none to a plain allocation, half to an OOM
    /// victim (ALLOC_OOM), all to reclaim (ALLOC_NO_WATERMARKS)
    #[test]
    fn reserves_in_steps() {
        let t = split_node(0, 4096);
        t.n.set_min_free_kb(Some(1024));
        let min = t.n.zone(MAX_DMA32_PFN).wmark(Wmark::Min);
        assert!(min >= 64, "min watermark {min}");
        let half = |z: &Zone| Some(z.wmark(Wmark::Min) / 2);
        let drain = |mark: &dyn Fn(&Zone) -> Option<usize>| {
            core::iter::from_fn(|| t.n.rmqueue_above(0, Gfp::KERNEL, mark)).count()
        };
        while t.n.alloc_pages(0, Gfp::KERNEL).is_some() {}
        let left = t.n.free_pages_all();
        assert!(left >= min, "{left} free, min {min}");
        // Nothing more above the minimum, about half of it below
        assert_eq!(drain(&|z| Some(z.wmark(Wmark::Min))), 0);
        let got = drain(&half);
        assert!(got > 0 && got < left, "{got} of {left}");
        assert!(t.n.free_pages_all() >= min / 2);
        assert_eq!(drain(&half), 0);
        // The rest only without watermarks
        assert_eq!(drain(&|_| None), left - got);
        assert_eq!(t.n.free_pages_all(), 0);
    }

    /// A large block the zone above has in pieces only comes from below
    #[test]
    fn falls_back_for_a_large_block() {
        let t = split_node(1024, 1024);
        let held: Vec<u64> = (0..4)
            .map(|_| t.n.alloc_pages(8, Gfp::KERNEL).unwrap())
            .collect();
        held.iter().for_each(|&p| {
            assert!(p >= MAX_DMA32_PFN);
            // Give all but one page back
            t.n.zone(p).split_block(p, 8);
            (1..256).for_each(|i| t.n.zone(p).free_pages(p + i, 0));
        });
        assert!(t.n.alloc_pages(9, Gfp::KERNEL).unwrap() < MAX_DMA32_PFN);
    }

    /// Allocations that could use ZONE_NORMAL leave `lowmem_reserve`
    /// pages below 4GB, which `Gfp::DMA32` may take
    #[test]
    fn lowmem_reserve_kept_for_dma32() {
        let t = split_node(1024, 64 * 256);
        assert_eq!(t.n.zone(0).lowmem_reserve(Normal), 64);
        assert_eq!(t.n.zone(0).lowmem_reserve(Dma32), 0);
        assert_eq!(t.n.total_reserve(), 64);
        assert_eq!(t.n.zone(MAX_DMA32_PFN).lowmem_reserve(Normal), 0);
        assert_eq!(take_all(&t.n, Gfp::KERNEL), (1024 - 64, 64 * 256));
        assert_eq!(take_all(&t.n, DMA32), (64, 0));
    }

    /// The reserve follows the size of the zone above (reserved boot
    /// memory given up later), and is nothing without one
    #[test]
    fn lowmem_reserve_follows_managed() {
        let t = node(MAX_DMA32_PFN - 512, 512 + 1024);
        t.n.free_range(MAX_DMA32_PFN - 512, MAX_DMA32_PFN);
        assert_eq!(t.n.zone(0).lowmem_reserve(Normal), 0);
        t.n.free_range(MAX_DMA32_PFN, MAX_DMA32_PFN + 512);
        assert_eq!(t.n.zone(0).lowmem_reserve(Normal), 2);
        t.n.free_range(MAX_DMA32_PFN + 512, MAX_DMA32_PFN + 1024);
        assert_eq!(t.n.zone(0).lowmem_reserve(Normal), 4);
    }

    /// A zone with no page: everything works with the other, and an
    /// allocation that could only use the empty one fails
    #[test]
    fn a_zone_may_be_empty() {
        // 512MB: no RAM above 4GB
        let t = node(0x1000, 4096);
        t.n.free_range(0x1000, 0x2000);
        t.n.init_done();
        assert!(t.n.alloc_pages(0, Gfp::KERNEL).is_some());
        assert!(t.n.alloc_pages(0, DMA32).is_some());
        assert_eq!(t.n.zone(MAX_DMA32_PFN).wmark(Wmark::High), 0);
        assert!(t.n.watermark_ok(Wmark::High, Normal));
        assert_eq!(t.n.total_reserve(), t.n.zone(0).wmark(Wmark::High));
        // RAM only above 4GB
        let t = node(MAX_DMA32_PFN, 4096);
        t.n.free_range(MAX_DMA32_PFN, MAX_DMA32_PFN + 4096);
        t.n.init_done();
        assert!(t.n.alloc_pages(0, Gfp::KERNEL).is_some());
        assert_eq!(t.n.alloc_pages(0, DMA32), None);
        // Nothing for kswapd to do about it
        assert!(t.n.watermark_ok(Wmark::High, Dma32));
        assert_eq!(
            t.n.buffer_pages(),
            t.n.free_pages_all() - t.n.zone(MAX_DMA32_PFN).wmark(Wmark::High)
        );
    }

    /// min_free_kbytes is split by zone size, and reads back as set
    #[test]
    fn watermarks_split_by_size() {
        let t = split_node(4096, 3 * 4096);
        t.n.set_min_free_kb(Some(400 * 4));
        let (d, n) = (t.n.zone(0), t.n.zone(MAX_DMA32_PFN));
        assert_eq!((d.wmark(Wmark::Min), n.wmark(Wmark::Min)), (100, 300));
        assert_eq!((d.wmark(Wmark::Low), n.wmark(Wmark::Low)), (125, 375));
        assert_eq!((d.wmark(Wmark::High), n.wmark(Wmark::High)), (150, 450));
        assert_eq!(t.n.min_free_kb(), 1600);
        t.n.set_min_free_kb(None);
        assert_eq!(t.n.min_free_kb(), min_free_kbytes(4 * 4096));
    }

    /// Balance is per class: RAM below 4GB that is free but reserved
    /// does not balance the node for ZONE_NORMAL users, and free RAM
    /// above does not for a 32-bit device's (Linux pgdat_balanced)
    #[test]
    fn balance_is_per_class() {
        let t = split_node(2048, 1024 * 256);
        t.n.set_min_free_kb(Some(0));
        let (d, n) = (t.n.zone(0), t.n.zone(MAX_DMA32_PFN));
        let reserve = d.lowmem_reserve(Normal);
        assert_eq!(reserve, 1024);
        // ZONE_DMA32 short, ZONE_NORMAL not
        while d.nr_free() > d.wmark(Wmark::High) {
            t.n.alloc_pages(0, DMA32 | Gfp::HIGH).unwrap();
        }
        assert!(!t.n.watermark_ok(Wmark::High, Dma32));
        assert!(t.n.watermark_ok(Wmark::High, Normal));
        // ZONE_NORMAL short, ZONE_DMA32 down to its reserve
        let t = split_node(2048, 1024 * 256);
        t.n.set_min_free_kb(Some(0));
        let (d, n2) = (t.n.zone(0), t.n.zone(MAX_DMA32_PFN));
        assert_eq!(n.managed(), n2.managed());
        while t.n.alloc_pages(0, Gfp::KERNEL).is_some() {}
        assert!(d.nr_free() >= reserve);
        assert!(!t.n.watermark_ok(Wmark::High, Normal));
        assert!(t.n.watermark_ok(Wmark::High, Dma32));
    }

    /// Frees of both sides of 4GB never merge into one block, and pages
    /// go back to their own zone
    #[test]
    fn zones_never_mix() {
        let t = split_node(1024, 1024);
        let a = t.n.alloc_pages(10, DMA32).unwrap();
        let b = t.n.alloc_pages(10, Gfp::KERNEL).unwrap();
        t.n.zone(a).free_pages(a, 10);
        t.n.zone(b).free_pages(b, 10);
        for pfn in [0, MAX_DMA32_PFN] {
            assert_eq!(t.n.zone(pfn).nr_free(), 1024);
            assert_eq!(t.n.zone(pfn).nr_blocks()[10], 1);
            assert_eq!(t.n.zone(pfn).nr_bad(), 0);
        }
    }

    /// A drain that finds one running returns at once (never waits)
    #[test]
    fn nested_drain_returns_at_once() {
        let t = split_node(64, 64);
        let g = t.n.drain_lock.try_lock().unwrap();
        assert!(!t.n.drain_all());
        drop(g);
        assert!(t.n.drain_all());
        assert!(t.n.drain_lock.try_lock().is_some());
    }

    /// `reclaim_retry`: 2 zero-progress rounds stop early, progress resets
    /// the counter, and `Gfp::NORETRY` caps reclaim at 1 round without OOM.
    #[test]
    fn slowpath_reclaim_retry_and_noretry() {
        let t = split_node(0, 64);
        let held: Vec<u64> = core::iter::from_fn(|| t.n.alloc_pages(0, Gfp::KERNEL)).collect();
        assert_eq!(held.len(), 64);

        // Two zero-progress rounds stop reclaim_retry even with rounds=16.
        let mut ops = TestPgdatOps::for_node(&t.n);
        assert_eq!(t.n.reclaim_retry(0, Gfp::KERNEL, 16, &mut ops), None);
        assert_eq!(ops.reclaim_calls, 2);

        // Progress on round 2 resets the zero-progress counter (0, 1, 0, 0 -> 4 calls).
        let mut ops = TestPgdatOps::for_node(&t.n);
        ops.reclaim_returns = alloc::vec![0, 1, 0, 0, 1];
        assert_eq!(t.n.reclaim_retry(0, Gfp::KERNEL, 16, &mut ops), None);
        assert_eq!(ops.reclaim_calls, 4);

        // Gfp::NORETRY runs 1 reclaim pass and returns None without invoking OOM.
        let mut ops = TestPgdatOps::for_node(&t.n);
        assert_eq!(
            t.n.alloc_pages_with(0, Gfp::KERNEL | Gfp::NORETRY, &mut ops),
            None
        );
        assert_eq!(ops.reclaim_calls, 1);
        assert_eq!(ops.oom_calls, 0);
        assert!(ops.kswapd_wakeups >= 1);
    }

    /// `may_oom`: contended OOM lock sleeps and retries, costly/DMA32 skip OOM,
    /// OOM freeing memory satisfies the next round, and `Gfp::NOFAIL` taps
    /// reserves under the OOM lock.
    #[test]
    fn slowpath_may_oom_and_nofail_memalloc_wait() {
        // 1. Contended OOM lock -> sleeps once and retries; next round runs OOM
        //    which frees a page -> allocation succeeds.
        let t = split_node(0, 64);
        let held: Vec<u64> = core::iter::from_fn(|| t.n.alloc_pages(0, Gfp::KERNEL)).collect();
        let mut ops = TestPgdatOps::for_node(&t.n);
        ops.oom_lock_busy_times = 1;
        ops.oom_free_pfns = alloc::vec![held[0]];
        let got = t.n.alloc_pages_with(0, Gfp::KERNEL, &mut ops);
        assert_eq!(got, Some(held[0]));
        assert_eq!(ops.oom_calls, 1);
        assert_eq!(ops.sleeps, 2);

        // 2. Costly order (> COSTLY_ORDER) and DMA32 return NoProgress without OOM.
        let mut ops = TestPgdatOps::for_node(&t.n);
        assert_eq!(
            t.n.alloc_pages_with(COSTLY_ORDER + 1, Gfp::KERNEL, &mut ops),
            None
        );
        assert_eq!(ops.oom_calls, 0);
        assert_eq!(t.n.alloc_pages_with(0, DMA32, &mut ops), None);
        assert_eq!(ops.oom_calls, 0);

        // 3. Gfp::NOFAIL takes the below-min reserve directly under OOM lock.
        let u = split_node(0, 1024);
        u.n.set_min_free_kb(Some(256));
        while u.n.alloc_pages(0, Gfp::KERNEL).is_some() {}
        let mut ops = TestPgdatOps::for_node(&u.n);
        assert!(
            u.n.alloc_pages_with(0, Gfp::KERNEL | Gfp::NOFAIL, &mut ops)
                .is_some()
        );
        assert_eq!(ops.oom_calls, 1);

        // 4. PF_MEMALLOC (cannot direct-reclaim) + Gfp::NOFAIL emits warn_memalloc_wait
        //    and loops via yield_now until memory is freed.
        let v = split_node(0, 32);
        let held_v: Vec<u64> = core::iter::from_fn(|| v.n.alloc_pages(0, Gfp::KERNEL)).collect();
        let mut ops = TestPgdatOps::for_node(&v.n);
        ops.may_direct_reclaim = false;
        ops.reserves = Reserves::NoMarks;
        ops.yield_free_pfns = alloc::vec![held_v[0]];
        let got = v.n.alloc_pages_with(0, Gfp::KERNEL | Gfp::NOFAIL, &mut ops);
        assert_eq!(got, Some(held_v[0]));
        assert_eq!(ops.warned_orders, alloc::vec![0]);
        assert_eq!(ops.yields, 1);
    }
}
