//! Buddy page allocator with per-CPU page lists (Linux mm/page_alloc.c)
//!
//! A `Zone` manages one range of physical memory: RAM below 4GB
//! (ZONE_DMA32) or the rest (ZONE_NORMAL). This file is its mechanism;
//! which zone an allocation comes from, the retries and reclaim are the
//! node's (`mm::alloc::pgdat`). Free memory sits in power-of-two blocks of 2^0..2^MAX_ORDER pages on
//! per-order free lists threaded through struct page (`next`/`prev`);
//! a freed block merges with its free buddy. Order-0 pages go through a
//! per-CPU list first (Linux per_cpu_pages): allocation and free touch
//! only this CPU's list, with interrupts off, and move `batch` pages to
//! or from the buddy lists when it runs empty or past `high`.
//!
//! Locking: each per-CPU list has its own lock (`IrqSpinlock`; Linux
//! pcp->lock), taken by its CPU for every use and by another CPU only to
//! drain the list when an allocation fails (Linux drain_all_pages);
//! `Zone.lock` (`IrqSpinlock`, leaf) guards the buddy lists and is taken
//! under it (Linux order: pcp -> zone->lock). No CPU holds two per-CPU
//! list locks at once. Both are IRQ-safe, so pages may be freed or
//! allocated in interrupt context. Nothing is freed back into another subsystem under either:
//! a page's struct page is reset (`free_prepare`) and its mapping
//! released before any allocator lock is taken.
//!
//! Reference counts live in struct page (`refcount`): an allocation
//! starts at 1, the page is freed when it drops to 0. Compound pages
//! (`__GFP_COMP`, 2MB huge pages) count on the head; tails point to it.
//!
//! Frees are checked (Linux bad_page): freeing a reserved page, a page
//! on a free list or an unreferenced one (a double free), are reported
//! and refused, so a page is never on a free list twice; a reference
//! is never taken on a free page (`get` fails: get_page_unless_zero); an allocated block found referenced is
//! leaked. Every pfn from outside is checked against the zone and the
//! memory map's sections before its struct page is touched.

use core::sync::atomic::{AtomicUsize, Ordering};

use super::pgdat::{NR_ZONES, ZoneType};
use crate::mm::alloc::page::{PG_BUDDY, PG_HEAD, PG_RESERVED, PG_TAIL, Page, put_mapping};
use crate::sync::IrqSpinlock;

/// Largest block order (2^10 pages = 4MB, Linux MAX_PAGE_ORDER)
pub const MAX_ORDER: u32 = 10;

const ORDERS: usize = MAX_ORDER as usize + 1;

// The largest block never crosses a memory section (pfn_valid unit)
const _: () = assert!(crate::mm::alloc::page::SECTION_PFNS >= 1 << MAX_ORDER);

// ============================================================================
// GFP flags
// ============================================================================

/// Allocation flags (Linux gfp_t subset)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Gfp(pub u32);

impl Gfp {
    /// May use part of the reserves (Linux __GFP_HIGH)
    pub const HIGH: Gfp = Gfp(1 << 0);
    /// Zero the pages
    pub const ZERO: Gfp = Gfp(1 << 1);
    /// A compound page (head counts for all)
    pub const COMP: Gfp = Gfp(1 << 2);
    /// The caller may sleep (Linux __GFP_DIRECT_RECLAIM): direct reclaim
    /// runs when it really can (`may_direct_reclaim`: no spin lock,
    /// interrupts on, not reclaim itself; clean pages only under
    /// PF_MEMALLOC_NOIO)
    pub const RECLAIM: Gfp = Gfp(1 << 3);
    /// For user space (Linux __GFP_HARDWALL)
    pub const HARDWALL: Gfp = Gfp(1 << 4);
    /// Movable user data (Linux __GFP_MOVABLE)
    pub const MOVABLE: Gfp = Gfp(1 << 5);
    /// Failure is expected; do not report it
    pub const NOWARN: Gfp = Gfp(1 << 6);
    /// The caller cannot handle a failure (Linux __GFP_NOFAIL): the
    /// heap's own page refills, which back its infallible allocations
    /// (failing them panics). Consulted only by fault injection
    /// (`fault_inject`); the allocator does not retry for it.
    pub const NOFAIL: Gfp = Gfp(1 << 7);
    /// User data, highmem on 32-bit (Linux __GFP_HIGHMEM, part of
    /// GFP_HIGHUSER): a 64-bit kernel has no highmem zone, so only
    /// fault injection (fail_page_alloc's ignore-gfp-highmem) reads it
    pub const HIGHMEM: Gfp = Gfp(1 << 8);
    /// Only memory a 32-bit device reaches: ZONE_DMA32 (Linux
    /// __GFP_DMA32); without it any zone will do
    pub const DMA32: Gfp = Gfp(1 << 9);
    /// Kernel allocation from thread context
    pub const KERNEL: Gfp = Gfp::RECLAIM;
    /// Cannot sleep, may dip into reserves (interrupt context)
    pub const ATOMIC: Gfp = Gfp::HIGH;
    /// Cannot sleep, no reserves
    pub const NOWAIT: Gfp = Gfp(0);
    /// User memory the kernel needs to address
    pub const USER: Gfp = Gfp(Gfp::KERNEL.0 | Gfp::HARDWALL.0);
    /// User page data (anonymous memory, page cache)
    pub const HIGHUSER_MOVABLE: Gfp = Gfp(Gfp::USER.0 | Gfp::HIGHMEM.0 | Gfp::MOVABLE.0);
    /// User page data for a caller that may reclaim (a page fault with
    /// only the mmap_lock held)
    /// An opportunistic huge page for user data (Linux
    /// GFP_TRANSHUGE_LIGHT): never drains or reclaims, the fault falls
    /// back to 4KB pages
    pub const TRANSHUGE_LIGHT: Gfp =
        Gfp(Gfp::HARDWALL.0 | Gfp::HIGHMEM.0 | Gfp::MOVABLE.0 | Gfp::NOWARN.0);

    pub const fn has(self, f: Gfp) -> bool {
        self.0 & f.0 == f.0
    }

    pub const fn with(self, f: Gfp) -> Gfp {
        Gfp(self.0 | f.0)
    }

    /// User data: kept above the kernel's reserve
    pub const fn user(self) -> bool {
        self.has(Gfp::HARDWALL)
    }
}

// ============================================================================
// Watermarks
// ============================================================================

/// Zone watermarks (Linux enum zone_watermarks)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wmark {
    Min = 0,
    Low = 1,
    High = 2,
}

/// Linux min_free_kbytes for `managed` pages: sqrt(lowmem kB * 16),
/// clamped to [128, 262144] (init_per_zone_wmark_min)
pub fn min_free_kbytes(managed: usize) -> usize {
    let kb = managed * 4 * 16;
    kb.isqrt().clamp(128, 262_144)
}

/// The watermark an allocation must leave free, in pages (Linux
/// gfp_to_alloc_flags + __zone_watermark_ok):
/// - User data (`gfp.user()`) stops at `Wmark::Low` (fastpath and slowpath),
///   leaving `Low - Min` exclusively for `GFP_KERNEL` allocations (such as
///   `/proc/meminfo` reads or OOM unwind) whose Rust heap cannot trigger OOM
///   inside `kmalloc` (matching `OOM_PIPE_RESERVE`).
/// - `GFP_KERNEL` stops at `Wmark::Min` (`min_free_kbytes`).
/// - `__GFP_HIGH` stops at half of `Min`, atomic (`__GFP_HIGH` without
///   `RECLAIM`) a quarter lower still.
pub(super) fn alloc_mark(wmark: &[AtomicUsize; 3], gfp: Gfp) -> usize {
    if gfp.user() {
        return wmark[Wmark::Low as usize].load(Ordering::Relaxed);
    }
    let mut min = wmark[Wmark::Min as usize].load(Ordering::Relaxed);
    if gfp.has(Gfp::HIGH) {
        min -= min / 2;
        if !gfp.has(Gfp::RECLAIM) {
            min -= min / 4;
        }
    }
    min
}

// ============================================================================
// Per-CPU page lists
// ============================================================================

/// One CPU's order-0 page list (Linux per_cpu_pages): a zone's are a
/// per-CPU variable (Linux zone->per_cpu_pageset, alloc_percpu)
pub struct Pcp {
    /// First page (pfn + 1, 0 = empty), linked through `Page.next`
    /// (under `lock`)
    lock: IrqSpinlock<u64>,
    /// Pages on the list (written under `lock`, read lock-free for
    /// statistics and to skip empty lists when draining)
    count: AtomicUsize,
}

impl Pcp {
    pub const fn new() -> Self {
        Self {
            lock: IrqSpinlock::new(0),
            count: AtomicUsize::new(0),
        }
    }
}

#[cfg(test)]
std::thread_local! {
    /// The CPU a host test thread plays
    pub static TEST_CPU: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

/// This CPU; None before its per-CPU data exists (a CPU coming up, or
/// the boot CPU early), when per-CPU caches must not be used: the
/// caller takes the shared slow path instead. Host tests play CPU 0
/// unless they set `TEST_CPU`.
pub fn this_cpu() -> Option<usize> {
    #[cfg(not(test))]
    {
        crate::cpu::try_this_id().map(|c| c as usize)
    }
    #[cfg(test)]
    Some(TEST_CPU.with(|c| c.get()))
}

// ============================================================================
// Zone
// ============================================================================

/// Buddy free lists (under `Zone.lock`)
struct FreeArea {
    /// First free block of each order (pfn + 1, 0 = none)
    head: [u64; ORDERS],
    /// Blocks on each list
    nr: [usize; ORDERS],
}

/// Where a zone's struct pages are and what it spans: set once at boot
/// (`Zone::init`), before any allocation (Linux zone_start_pfn and
/// spanned_pages, from free_area_init)
#[derive(Clone, Copy)]
struct Span {
    /// Address of pfn 0's struct page: page(pfn) = map + pfn * 64 (the
    /// vmemmap; host tests point it at their own array)
    map: usize,
    /// Pfns [start, end) the zone spans (holes are reserved pages)
    start: u64,
    end: u64,
    /// Check every pfn against the memory map's sections (the vmemmap
    /// backs only sections with RAM; host tests back the whole span)
    sections: bool,
}

/// The per-CPU lists' refill/drain size and limit (Linux pcp->batch,
/// pcp->high): set once at boot (`Zone::setup_pcp`)
#[derive(Clone, Copy)]
struct PcpSize {
    batch: usize,
    high: usize,
}

/// A range of physical memory managed as one pool (Linux struct zone).
/// It may hold no page at all (`managed` 0: no RAM above, or below, 4GB)
pub struct Zone {
    /// Its struct pages and pfns, set once (`init`)
    span: spin::Once<Span>,
    /// Buddy free lists (zone->lock)
    lock: IrqSpinlock<FreeArea>,
    /// Pages on the buddy lists (written under `lock`, read lock-free;
    /// Linux NR_FREE_PAGES)
    nr_free: AtomicUsize,
    /// Pages handed to the zone (Linux managed_pages): at boot and as
    /// reserved boot memory is given up later, under `lock`; read
    /// lock-free (statistics, list sizing)
    managed: AtomicUsize,
    /// Bad page states seen (double frees, busy pages on a free list);
    /// such pages are leaked, never handed out twice
    bad: AtomicUsize,
    /// Watermarks in pages (Wmark order)
    wmark: [AtomicUsize; 3],
    /// Pages an allocation that could use a higher zone must leave here
    /// on top of its watermark, by the highest zone it may use (Linux
    /// lowmem_reserve): written under `Pgdat.min_kb`'s lock, each a word
    /// of its own read lock-free
    lowmem_reserve: [AtomicUsize; NR_ZONES],
    /// The per-CPU lists' sizes, set once at the end of boot
    /// (`setup_pcp`); until then no CPU uses its list (Linux
    /// boot_pageset's high 0, batch 1 come to the same)
    pcp_size: spin::Once<PcpSize>,
    /// The per-CPU lists, each in its CPU's per-CPU area
    pcp: &'static crate::cpu::PerCpu<Pcp>,
}

impl Zone {
    pub const fn new(pcp: &'static crate::cpu::PerCpu<Pcp>) -> Self {
        Self {
            span: spin::Once::new(),
            lock: IrqSpinlock::new(FreeArea {
                head: [0; ORDERS],
                nr: [0; ORDERS],
            }),
            nr_free: AtomicUsize::new(0),
            managed: AtomicUsize::new(0),
            bad: AtomicUsize::new(0),
            wmark: [const { AtomicUsize::new(0) }; 3],
            lowmem_reserve: [const { AtomicUsize::new(0) }; NR_ZONES],
            pcp_size: spin::Once::new(),
            pcp,
        }
    }

    /// Span pfns [start, end), struct pages at `map` + pfn * 64 (only
    /// for valid pfns when `sections`: the vmemmap); every page is
    /// reserved until `free_range` (boot, before any allocation)
    pub fn init(&self, map: usize, start: u64, end: u64, sections: bool) {
        assert!(!self.span.is_completed(), "zone: spanned twice");
        self.span.call_once(|| Span {
            map,
            start,
            end,
            sections,
        });
    }

    fn span(&self) -> &Span {
        self.span.get().expect("zone not initialized")
    }

    /// The struct page of `pfn` (inside the span)
    #[inline]
    pub fn page(&self, pfn: u64) -> &Page {
        let at = self.span().map.wrapping_add(pfn as usize * 64);
        // SAFETY: `init` mapped struct pages for the whole span's RAM
        // sections; callers pass pfns of pages they own or buddies of
        // them (same section)
        unsafe { &*(at as *const Page) }
    }

    /// The pfn is inside the zone
    #[inline]
    pub fn spans(&self, pfn: u64) -> bool {
        self.span
            .get()
            .is_some_and(|s| (s.start..s.end).contains(&pfn))
    }

    /// The pfn is inside the zone and has a struct page (a hole between
    /// RAM sections has none): check before `page` on any pfn not known
    /// to be ours
    #[inline]
    pub fn valid(&self, pfn: u64) -> bool {
        self.spans(pfn)
            && (!self.span().sections
                || crate::mm::alloc::page::pfn_valid(crate::mm::Pfn::new(pfn)))
    }

    /// A page in a state it must not be in (Linux bad_page): reported
    /// once per page and leaked
    fn bad_page(&self, pfn: u64, why: &str) {
        self.bad.fetch_add(1, Ordering::Relaxed);
        #[cfg(not(test))]
        crate::printkln!("BUG: Bad page state: pfn {:#x}: {}", pfn, why);
        #[cfg(test)]
        let _ = (pfn, why);
    }

    /// Bad page states seen
    #[cfg(test)]
    pub fn nr_bad(&self) -> usize {
        self.bad.load(Ordering::Relaxed)
    }

    // ------------------------------------------------------------------
    // Buddy lists (under `lock`)
    // ------------------------------------------------------------------

    fn list_add(&self, fa: &mut FreeArea, pfn: u64, order: u32) {
        let pg = self.page(pfn);
        let o = order as usize;
        let old = fa.head[o];
        pg.next.store(old, Ordering::Relaxed);
        pg.prev.store(0, Ordering::Relaxed);
        if old != 0 {
            self.page(old - 1).prev.store(pfn + 1, Ordering::Relaxed);
        }
        fa.head[o] = pfn + 1;
        fa.nr[o] += 1;
        pg.order.store(order as u16, Ordering::Relaxed);
        pg.flags.store(PG_BUDDY, Ordering::Relaxed);
    }

    fn list_del(&self, fa: &mut FreeArea, pfn: u64, order: u32) {
        let pg = self.page(pfn);
        let (next, prev) = (
            pg.next.load(Ordering::Relaxed),
            pg.prev.load(Ordering::Relaxed),
        );
        if prev != 0 {
            self.page(prev - 1).next.store(next, Ordering::Relaxed);
        } else {
            fa.head[order as usize] = next;
        }
        if next != 0 {
            self.page(next - 1).prev.store(prev, Ordering::Relaxed);
        }
        fa.nr[order as usize] -= 1;
        pg.flags.store(0, Ordering::Relaxed);
    }

    /// Free block [pfn, pfn + 2^order): merge with free buddies (Linux
    /// __free_one_page)
    fn free_one(&self, fa: &mut FreeArea, mut pfn: u64, mut order: u32) {
        // Under the zone lock (`fa`): a load and a store, read lock-free
        // for watermarks (Linux NR_FREE_PAGES via __mod_zone_page_state)
        crate::sync::Sole::sole_add(&self.nr_free, 1 << order);
        while order < MAX_ORDER {
            // A buddy is in the same 2^MAX_ORDER block, so in the same
            // memory section; outside the zone it is never merged
            let buddy = pfn ^ (1 << order);
            if !self.valid(buddy) {
                break;
            }
            let b = self.page(buddy);
            if b.flags.load(Ordering::Relaxed) != PG_BUDDY
                || u32::from(b.order.load(Ordering::Relaxed)) != order
            {
                break;
            }
            self.list_del(fa, buddy, order);
            pfn &= !(1 << order);
            order += 1;
        }
        self.list_add(fa, pfn, order);
    }

    /// Take a block of `order`, splitting a larger one (Linux
    /// __rmqueue_smallest + expand)
    fn take(&self, fa: &mut FreeArea, order: u32) -> Option<u64> {
        let found = (order..=MAX_ORDER).find(|&o| fa.head[o as usize] != 0)?;
        let pfn = fa.head[found as usize] - 1;
        self.list_del(fa, pfn, found);
        let mut o = found;
        while o > order {
            o -= 1;
            self.list_add(fa, pfn + (1 << o), o);
        }
        // Under the zone lock, as in `free_one`
        crate::sync::Sole::sole_add(&self.nr_free, (1usize << order).wrapping_neg());
        Some(pfn)
    }

    // ------------------------------------------------------------------
    // Per-CPU lists (this CPU, interrupts off)
    // ------------------------------------------------------------------

    /// This CPU's list and the lists' sizes (None: no per-CPU data
    /// yet, or the lists not sized yet)
    fn pcp(&self) -> Option<(&Pcp, PcpSize)> {
        let size = *self.pcp_size.get()?;
        this_cpu().map(|c| (self.pcp.get(c as u32), size))
    }

    fn pcp_push(&self, p: &Pcp, head: &mut u64, pfn: u64) {
        self.page(pfn).next.store(*head, Ordering::Relaxed);
        *head = pfn + 1;
        // Under `p.lock` (`head`): Linux pcp->count++
        crate::sync::Sole::sole_add(&p.count, 1);
    }

    fn pcp_pop(&self, p: &Pcp, head: &mut u64) -> Option<u64> {
        let pfn = head.checked_sub(1)?;
        *head = self.page(pfn).next.load(Ordering::Relaxed);
        // Under `p.lock`: Linux pcp->count--
        crate::sync::Sole::sole_add(&p.count, usize::MAX);
        Some(pfn)
    }

    /// Order-0 page from this CPU's list, refilled with `batch` pages
    /// from the buddy lists when empty (Linux rmqueue_pcplist)
    fn pcp_alloc(&self) -> Option<u64> {
        let Some((p, size)) = self.pcp() else {
            return self.take(&mut self.lock.lock(), 0);
        };
        let mut head = p.lock.lock();
        if *head == 0 {
            let mut fa = self.lock.lock();
            for _ in 0..size.batch {
                match self.take(&mut fa, 0) {
                    Some(pfn) => self.pcp_push(p, &mut head, pfn),
                    None => break,
                }
            }
        }
        self.pcp_pop(p, &mut head)
    }

    /// Order-0 page onto this CPU's list; past `high`, `batch` pages go
    /// back to the buddy lists (Linux free_unref_page)
    fn pcp_free(&self, pfn: u64) {
        let Some((p, size)) = self.pcp() else {
            self.free_one(&mut self.lock.lock(), pfn, 0);
            return;
        };
        let mut head = p.lock.lock();
        self.pcp_push(p, &mut head, pfn);
        if p.count.load(Ordering::Relaxed) > size.high {
            let mut fa = self.lock.lock();
            for _ in 0..size.batch {
                match self.pcp_pop(p, &mut head) {
                    Some(pfn) => self.free_one(&mut fa, pfn, 0),
                    None => break,
                }
            }
        }
    }

    /// Give every CPU's list back to the buddy lists (Linux
    /// drain_all_pages, which drains each CPU's list under its pcp->lock
    /// from the calling CPU): pages there are invisible to watermarks
    /// and buddy merging. One list lock at a time. `Pgdat::drain_all`
    /// lets one drain run at a time.
    pub(super) fn drain_lists(&self) {
        for (_, p) in self.pcp.for_each_possible() {
            if p.count.load(Ordering::Relaxed) == 0 {
                continue;
            }
            let mut head = p.lock.lock();
            let mut fa = self.lock.lock();
            while let Some(pfn) = self.pcp_pop(p, &mut head) {
                self.free_one(&mut fa, pfn, 0);
            }
        }
    }

    // ------------------------------------------------------------------
    // Allocation
    // ------------------------------------------------------------------

    /// Take a block from the per-CPU (order 0) or buddy lists, refcount 1
    /// on the first page (every page with `__GFP_COMP`: tails point at
    /// the head), whatever the watermarks say (Linux rmqueue and
    /// prep_new_page)
    pub(super) fn rmqueue(&self, order: u32, gfp: Gfp) -> Option<u64> {
        loop {
            let pfn = if order == 0 {
                self.pcp_alloc()?
            } else {
                let mut fa = self.lock.lock();
                self.take(&mut fa, order)?
            };
            // A free block must be unreferenced (Linux check_new_page);
            // one that is not stays out of circulation
            if self.page(pfn).refcount.load(Ordering::Relaxed) != 0 {
                self.bad_page(pfn, "allocating a referenced page");
                continue;
            }
            self.prep_new(pfn, order, gfp);
            return Some(pfn);
        }
    }

    /// Set up the struct pages of a fresh block (Linux prep_new_page)
    fn prep_new(&self, pfn: u64, order: u32, gfp: Gfp) {
        let head = self.page(pfn);
        head.refcount.store(1, Ordering::Relaxed);
        if gfp.has(Gfp::COMP) && order > 0 {
            head.order.store(order as u16, Ordering::Relaxed);
            head.flags.store(PG_HEAD, Ordering::Relaxed);
            for i in 1..1u64 << order {
                let t = self.page(pfn + i);
                t.private.store(pfn, Ordering::Relaxed);
                t.flags.store(PG_TAIL, Ordering::Relaxed);
            }
        }
        if gfp.has(Gfp::ZERO) {
            let len = 4096usize << order;
            // SAFETY: the block is ours, reached through the direct map
            unsafe { core::ptr::write_bytes(crate::arch::phys_to_virt(pfn << 12), 0, len) };
        }
    }

    /// Free 2^order pages at `pfn` whatever their counts say (Linux
    /// __free_pages_ok). The block must be allocated: a reserved page,
    /// one on a free list or an unreferenced one (a double free) is
    /// refused and reported, never put on a free list twice.
    pub fn free_pages(&self, pfn: u64, order: u32) {
        if order > MAX_ORDER || !self.valid(pfn) || !self.valid(pfn + (1 << order) - 1) {
            return;
        }
        let pg = self.page(pfn);
        if pg.flags.load(Ordering::Relaxed) & (PG_RESERVED | PG_BUDDY) != 0 {
            self.bad_page(pfn, "freeing a free or reserved page");
            return;
        }
        if pg.refcount.swap(0, Ordering::AcqRel) == 0 {
            self.bad_page(pfn, "double free");
            return;
        }
        self.release(pfn, order);
    }

    /// Free an order-0 page whose count its owner froze to 0 (Linux
    /// free_unref_page after folio_ref_freeze: reclaim)
    pub fn free_frozen(&self, pfn: u64) {
        if !self.valid(pfn) || self.page(pfn).refcount.load(Ordering::Acquire) != 0 {
            self.bad_page(pfn, "freeing a referenced frozen page");
            return;
        }
        self.release(pfn, 0);
    }

    /// Reset an unreferenced block's struct pages and put it on a free
    /// list
    fn release(&self, pfn: u64, order: u32) {
        // No allocator lock is held yet: a page leaves the LRU (Linux
        // __page_cache_release), a released mapping may free an AnonVma
        // (slab)
        #[cfg(not(test))]
        if order == 0 && self.span().sections {
            crate::mm::reclaim::lru::page_freed(pfn);
        }
        // Uncharge memcg before returning frames to the buddy/pcp lists
        // (no allocator lock held; IRQ-safe lock-free atomic decrement).
        let head_memcg = self.page(pfn).memcg_id.swap(0, Ordering::AcqRel);
        if head_memcg != 0 {
            crate::mm::memcontrol::uncharge_page_tag(head_memcg, 1u64 << order);
        }
        for i in 0..1u64 << order {
            let pg = self.page(pfn + i);
            pg.refcount.store(0, Ordering::Relaxed);
            pg.private.store(0, Ordering::Relaxed);
            if i > 0 {
                let tail_memcg = pg.memcg_id.swap(0, Ordering::AcqRel);
                if tail_memcg != 0 {
                    crate::mm::memcontrol::uncharge_page_tag(tail_memcg, 1);
                }
            }
            put_mapping(pg.free_prepare());
        }
        if order == 0 {
            self.pcp_free(pfn);
        } else {
            let mut fa = self.lock.lock();
            self.free_one(&mut fa, pfn, order);
        }
        #[cfg(not(test))]
        crate::mm::reclaim::vmscan::reset_kswapd_failures();
    }

    /// Order of the block a page heads: its compound order, else 0
    fn order_of(&self, pfn: u64) -> u32 {
        let pg = self.page(pfn);
        if pg.flags.load(Ordering::Relaxed) & PG_HEAD != 0 {
            u32::from(pg.order.load(Ordering::Relaxed))
        } else {
            0
        }
    }

    // ------------------------------------------------------------------
    // Reference counts
    // ------------------------------------------------------------------

    /// Take a reference unless the page is free (Linux
    /// get_page_unless_zero): false, and no reference, if its count is
    /// (or drops to) 0 meanwhile; a saturated count stays saturated
    pub fn get(&self, pfn: u64) -> bool {
        let rc = &self.page(pfn).refcount;
        let mut c = rc.load(Ordering::Relaxed);
        loop {
            match c {
                0 => return false,
                u32::MAX => return true,
                _ => {}
            }
            match rc.compare_exchange_weak(c, c + 1, Ordering::AcqRel, Ordering::Relaxed) {
                Ok(_) => return true,
                Err(cur) => c = cur,
            }
        }
    }

    /// Drop a reference, freeing the page (its compound block) with the
    /// last one; true if freed. A saturated count is sticky: more
    /// references than it can count were taken, so the page is never
    /// freed (leaked instead of freed while still in use); a zero count
    /// (free page) is left alone.
    pub fn put(&self, pfn: u64) -> bool {
        let rc = &self.page(pfn).refcount;
        let mut c = rc.load(Ordering::Relaxed);
        loop {
            if c == 0 || c == u32::MAX {
                return false;
            }
            match rc.compare_exchange_weak(c, c - 1, Ordering::AcqRel, Ordering::Relaxed) {
                Ok(_) => break,
                Err(cur) => c = cur,
            }
        }
        if c != 1 {
            return false;
        }
        self.release(pfn, self.order_of(pfn));
        true
    }

    /// Take `n` references at once (a pin) unless the page is free or
    /// the count would come near saturation (Linux try_grab_folio's
    /// overflow check)
    pub fn get_n(&self, pfn: u64, n: u32) -> bool {
        let rc = &self.page(pfn).refcount;
        let mut c = rc.load(Ordering::Relaxed);
        loop {
            if c == 0 || c >= u32::MAX / 2 {
                return false;
            }
            match rc.compare_exchange_weak(c, c + n, Ordering::AcqRel, Ordering::Relaxed) {
                Ok(_) => return true,
                Err(cur) => c = cur,
            }
        }
    }

    /// Drop `n` references at once, freeing the page with the last (as
    /// `put`); true if freed
    pub fn put_n(&self, pfn: u64, n: u32) -> bool {
        let rc = &self.page(pfn).refcount;
        let mut c = rc.load(Ordering::Relaxed);
        loop {
            if c == 0 || c == u32::MAX {
                return false;
            }
            debug_assert!(c >= n, "put_n: {n} of {c} references");
            let left = c.saturating_sub(n);
            match rc.compare_exchange_weak(c, left, Ordering::AcqRel, Ordering::Relaxed) {
                Ok(_) if left == 0 => break,
                Ok(_) => return false,
                Err(cur) => c = cur,
            }
        }
        self.release(pfn, self.order_of(pfn));
        true
    }

    /// Current reference count
    pub fn count(&self, pfn: u64) -> u32 {
        self.page(pfn).refcount.load(Ordering::Relaxed)
    }

    /// Turn a compound page into independent pages, each with the head's
    /// count (a split 2MB mapping: every PTE releases its own page)
    pub fn split(&self, pfn: u64) {
        let head = self.page(pfn);
        if head.flags.load(Ordering::Relaxed) & PG_HEAD == 0 {
            return;
        }
        let order = u32::from(head.order.load(Ordering::Relaxed));
        let count = head.refcount.load(Ordering::Relaxed);
        let head_memcg = head.memcg_id.load(Ordering::Relaxed);
        // Preserve per-page anon/swap flags on tail frames (Linux __split_huge_page_tail)
        let inherit_flags = head.flags.load(Ordering::Relaxed)
            & (super::page::PG_ANON_EXCL | super::page::PG_SWAPBACKED);
        for i in 1..1u64 << order {
            let t = self.page(pfn + i);
            t.flags.store(inherit_flags, Ordering::Relaxed);
            t.private.store(0, Ordering::Relaxed);
            t.refcount.store(count, Ordering::Relaxed);
            t.memcg_id.store(head_memcg, Ordering::Relaxed);
        }
        head.clear_flag(PG_HEAD);
        head.order.store(0, Ordering::Relaxed);
    }

    /// Order-n block split into 2^order order-0 pages of count 1 (Linux
    /// split_page)
    pub fn split_block(&self, pfn: u64, order: u32) {
        for i in 1..1u64 << order {
            self.page(pfn + i).refcount.store(1, Ordering::Relaxed);
        }
    }

    // ------------------------------------------------------------------
    // Boot and statistics
    // ------------------------------------------------------------------

    /// Hand the free pfns [start, end) to the buddy lists (boot, Linux
    /// memblock_free_all; or reserved boot memory given up later, Linux
    /// free_reserved_area), in the largest aligned blocks that fit: the
    /// pages handed over
    pub fn free_range(&self, mut start: u64, end: u64) -> usize {
        let s = self.span();
        start = start.max(s.start);
        let end = end.min(s.end);
        let mut fa = self.lock.lock();
        let mut freed = 0;
        while start < end {
            let fit = 63 - (end - start).leading_zeros();
            let order = start.trailing_zeros().min(fit).min(MAX_ORDER);
            if !self.valid(start) || !self.valid(start + (1 << order) - 1) {
                start += 1 << order;
                continue;
            }
            for i in 0..1u64 << order {
                let pg = self.page(start + i);
                pg.flags.fetch_and(!PG_RESERVED, Ordering::Relaxed);
                pg.refcount.store(0, Ordering::Relaxed);
            }
            // Under the zone lock: a load and a store
            crate::sync::Sole::sole_add(&self.managed, 1 << order);
            self.free_one(&mut fa, start, order);
            freed += 1 << order;
            start += 1 << order;
        }
        freed
    }

    /// Size the per-CPU lists from the zone size (Linux zone_batchsize:
    /// managed / 1024 capped at 1MB, / 4, rounded to 2^n - 1; high = 4
    /// batches)
    pub fn setup_pcp(&self) {
        let b = (self.managed() / 1024).min(256) / 4;
        let x = (b + b / 2).max(2);
        let batch = (1usize << (usize::BITS - 1 - x.leading_zeros())) - 1;
        self.size_pcp(batch, 4 * batch);
    }

    /// Give the per-CPU lists their sizes (once): CPUs use them from
    /// here on
    fn size_pcp(&self, batch: usize, high: usize) {
        assert!(!self.pcp_size.is_completed(), "zone: lists sized twice");
        self.pcp_size.call_once(|| PcpSize { batch, high });
    }

    /// Set the watermarks from `min`, the zone's share of
    /// min_free_kbytes in pages (Linux __setup_per_zone_wmarks): low and
    /// high add max(min / 4, managed * watermark_scale_factor / 10000)
    /// once and twice (scale factor 10)
    ///
    /// Under the zone lock, as Linux; the allocator reads them lock-free
    /// (each a word of its own)
    pub(super) fn set_wmarks(&self, min: usize) {
        let _z = self.lock.lock();
        let step = (min / 4).max(self.managed() * 10 / 10_000);
        for (w, v) in self.wmark.iter().zip([min, min + step, min + 2 * step]) {
            w.store(v, Ordering::Relaxed);
        }
    }

    /// Pages an allocation that may use zones up to `highest` leaves
    /// here on top of its watermark (Linux lowmem_reserve)
    pub(super) fn lowmem_reserve(&self, highest: ZoneType) -> usize {
        self.lowmem_reserve[highest as usize].load(Ordering::Relaxed)
    }

    /// Set the reserve (under `Pgdat.min_kb`'s lock)
    pub(super) fn set_lowmem_reserve(&self, highest: ZoneType, pages: usize) {
        self.lowmem_reserve[highest as usize].store(pages, Ordering::Relaxed);
    }

    /// Drop the watermarks (tests that exhaust a zone)
    #[cfg(test)]
    pub fn clear_wmarks(&self) {
        self.wmark
            .iter()
            .for_each(|w| w.store(0, Ordering::Relaxed));
    }

    /// A watermark, in pages
    pub fn wmark(&self, w: Wmark) -> usize {
        self.wmark[w as usize].load(Ordering::Relaxed)
    }

    /// The watermark `gfp` stops at in this zone
    pub(super) fn alloc_mark(&self, gfp: Gfp) -> usize {
        alloc_mark(&self.wmark, gfp)
    }

    /// Taking 2^order pages leaves more than `mark` free (Linux
    /// zone_watermark_ok): the buddy lists' free pages and this CPU's
    /// list (an order-0 refill moves `batch` pages there at once; not
    /// counting them failed the next 30 allocations, each then
    /// reclaiming); other CPUs' lists are not counted, as in Linux
    pub(super) fn watermark_ok(&self, order: u32, mark: usize) -> bool {
        let local = self
            .pcp()
            .map_or(0, |(p, _)| p.count.load(Ordering::Relaxed));
        let free = (self.nr_free() + local) as isize - (1isize << order) + 1;
        free > mark as isize
    }

    /// Pages handed to the zone at boot
    pub fn managed(&self) -> usize {
        self.managed.load(Ordering::Relaxed)
    }

    /// Pages on the buddy lists (what watermarks are checked against)
    pub fn nr_free(&self) -> usize {
        self.nr_free.load(Ordering::Relaxed)
    }

    /// Free pages, per-CPU lists included
    pub fn free_pages_all(&self) -> usize {
        let pcp: usize = self
            .pcp
            .for_each_possible()
            .map(|(_, p)| p.count.load(Ordering::Relaxed))
            .sum();
        self.nr_free() + pcp
    }

    /// Blocks on each buddy list (tests, diagnostics)
    #[cfg(test)]
    pub fn nr_blocks(&self) -> [usize; ORDERS] {
        self.lock.lock().nr
    }
}

#[cfg(test)]
pub(crate) mod tests;
