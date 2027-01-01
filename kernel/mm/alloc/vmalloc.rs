//! Large kernel allocations: virtually contiguous, backed by single
//! pages (Linux mm/vmalloc.c vmalloc/vfree, and kvmalloc's fallback)
//!
//! The heap (`mm::alloc::heap`) comes here for an allocation the slab cannot
//! serve: one larger than its biggest page order, or a multi-page one
//! whose pages it could not find contiguous. Each allocation gets a
//! page-aligned range of `VMALLOC_AREA` (`arch::paging`), its pages
//! mapped one by one, and an unmapped guard page after it, so an
//! overrun faults instead of corrupting the next area. The memory is
//! not physically contiguous: no `virt_to_phys`, no DMA (both assert).
//!
//! A freed range's pages are unmapped (this CPU's TLB flushed) and freed
//! at once, but the range is reused only after one flush of the whole
//! area on every CPU (Linux's lazy purge), done by an allocation once
//! `LAZY_MAX_PAGES` wait for it or no clean range fits. The bitmaps are
//! static (1.5 MiB): never copy one onto a kernel stack.
//!
//! Context: allocating may flush every CPU's TLB, so it needs a context
//! that may sleep (`sync::in_atomic` false; otherwise it fails, and the
//! heap's caller sees an ordinary allocation failure). Freeing works
//! anywhere: from an interrupt handler the area goes on a lock-free
//! list kept in its own first bytes and is freed by the next allocation
//! (Linux vfree_atomic).
//!
//! Ownership: the pages of a range are mapped and unmapped only through
//! its [`VmArea`] (Linux vm_struct), which only the range's allocator
//! (this file's `VMAP`, `mm::alloc::vmstack`'s `VMAP`) makes.
//!
//! Locking: `LazyVmap` pairs a spin-leaf bitmap lock (`map`, thread
//! context; bitmap updates only: no mapping, flush or allocation under it)
//! with a sleeping purge mutex (`flush`, keeping one purge at a time).
//! Each `LazyVmap` instance (`vmalloc`, `vmstack`, `module::mem`) gets its
//! own named lockdep classes; mapping takes `ioremap::KTABLES` and the
//! frame allocator outside both.

use core::sync::atomic::{AtomicPtr, Ordering};

use crate::arch::paging::{VMALLOC_AREA, VMALLOC_AREA_SIZE};
use crate::mm::PAGE_SIZE;
use crate::sync::Spinlock;
use crate::sync::lockdep::Class;
use crate::util::bitmap;

/// Pages in the area
const PAGES: usize = (VMALLOC_AREA_SIZE / PAGE_SIZE) as usize;
const WORDS: usize = PAGES / 64;
/// Freed pages that may wait for a purge (Linux lazy_max_pages: 32 MiB)
const LAZY_MAX_PAGES: usize = (32 << 20) / PAGE_SIZE as usize;

/// Page bookkeeping over `W`-word bitmaps: `used` pages belong to an
/// allocation (or its guard page); dirty pages were freed since the last
/// purge and may still be cached in some CPU's TLB. Frees go to
/// `dirty[cur]`; a purge flips `cur`, flushes, then cleans the other
/// bitmap, so pages freed during the flush wait for the next purge and
/// no bitmap is ever copied (they are far too big for a kernel stack).
pub(crate) struct Map<const W: usize> {
    used: [u64; W],
    dirty: [[u64; W]; 2],
    cur: usize,
    nr_dirty: [usize; 2],
    /// Where the next search starts (next fit)
    hint: usize,
}

impl<const W: usize> Map<W> {
    const TOTAL: usize = W * 64;

    pub(crate) const fn new() -> Self {
        Self {
            used: [0; W],
            dirty: [[0; W]; 2],
            cur: 0,
            nr_dirty: [0; 2],
            hint: 0,
        }
    }

    /// New map with index 0 permanently reserved (e.g. `vmstack` guard gap
    /// below slot 1).
    const fn new_reserved_first() -> Self {
        let mut used = [0; W];
        if W > 0 {
            used[0] = 1;
        }
        Self {
            used,
            dirty: [[0; W]; 2],
            cur: 0,
            nr_dirty: [0; 2],
            hint: 0,
        }
    }

    /// Clear all bookkeeping back to an empty map (used by `ioremap::init`).
    pub(crate) fn reset(&mut self) {
        self.used.fill(0);
        self.dirty[0].fill(0);
        self.dirty[1].fill(0);
        self.cur = 0;
        self.nr_dirty = [0; 2];
        self.hint = 0;
    }

    fn busy_word(&self, w: usize) -> u64 {
        self.used[w] | self.dirty[0][w] | self.dirty[1][w]
    }

    fn busy(&self, p: usize) -> bool {
        self.busy_word(p / 64) & (1 << (p % 64)) != 0
    }

    /// Units waiting for a purge
    pub(crate) fn nr_dirty(&self) -> usize {
        self.nr_dirty[0] + self.nr_dirty[1]
    }

    /// `n` contiguous clean free units, searching from `hint` and
    /// wrapping once; marked used
    pub(crate) fn take(&mut self, n: usize) -> Option<usize> {
        let total = Self::TOTAL;
        if n == 0 || n > total {
            return None;
        }
        let mut start = if self.hint + n <= total { self.hint } else { 0 };
        let mut wrapped = start == 0;
        loop {
            match self.run_from(start, n, total) {
                Ok(p) => {
                    self.set_used(p, n, true);
                    self.hint = p + n;
                    return Some(p);
                }
                Err(next) if next + n <= total => start = next,
                Err(_) if !wrapped => {
                    wrapped = true;
                    start = 0;
                }
                Err(_) => return None,
            }
        }
    }

    /// Lowest `n` contiguous clean free units, searching from index 0;
    /// marked used (used by `vmstack` so page tables stay packed low).
    fn take_lowest(&mut self, n: usize) -> Option<usize> {
        let total = Self::TOTAL;
        if n == 0 || n > total {
            return None;
        }
        if n == 1 {
            let w = (0..W).find(|&w| self.busy_word(w) != u64::MAX)?;
            let bit = (!self.busy_word(w)).trailing_zeros() as usize;
            self.used[w] |= 1 << bit;
            return Some(w * 64 + bit);
        }
        let mut start = 0;
        loop {
            match self.run_from(start, n, total) {
                Ok(p) => {
                    self.set_used(p, n, true);
                    return Some(p);
                }
                Err(next) if next + n <= total => start = next,
                Err(_) => return None,
            }
        }
    }

    /// A free run of `n` at `start`, or where to look next
    fn run_from(&self, start: usize, n: usize, total: usize) -> Result<usize, usize> {
        let mut p = start;
        // Skip whole busy words
        while p < total && p.is_multiple_of(64) && self.busy_word(p / 64) == u64::MAX {
            p += 64;
        }
        while p < total && self.busy(p) {
            p += 1;
        }
        if p + n > total {
            return Err(total);
        }
        match (p..p + n).find(|&q| self.busy(q)) {
            None => Ok(p),
            Some(q) => Err(q + 1),
        }
    }

    fn set_used(&mut self, p: usize, n: usize, used: bool) {
        if used {
            bitmap::set(&mut self.used, p, n);
        } else {
            bitmap::clear(&mut self.used, p, n);
        }
    }

    /// Free `n` units at `p`: dirty until a purge
    pub(crate) fn put(&mut self, p: usize, n: usize) {
        self.set_used(p, n, false);
        let c = self.cur;
        bitmap::set(&mut self.dirty[c], p, n);
        self.nr_dirty[c] += n;
    }

    /// Free `n` already-flushed units at `p` immediately back to clean
    /// (used by `ioremap`, which flushes every CPU before freeing); out-of-range
    /// indices are ignored and `hint` moves back to `p` if lower.
    pub(crate) fn put_clean(&mut self, p: usize, n: usize) {
        if p >= Self::TOTAL {
            return;
        }
        self.set_used(p, n.min(Self::TOTAL - p), false);
        self.hint = self.hint.min(p);
    }

    /// Start a purge: later frees go to the other bitmap; the units
    /// dirty now are the ones the flush will cover
    fn begin_purge(&mut self) -> usize {
        let old = self.cur;
        self.cur ^= 1;
        old
    }

    /// The flush is done: the units dirty at `begin_purge` are clean
    fn end_purge(&mut self, old: usize) {
        self.dirty[old].fill(0);
        self.nr_dirty[old] = 0;
    }

    #[cfg(test)]
    pub(crate) fn set_hint(&mut self, hint: usize) {
        self.hint = hint;
    }
}

/// Bitmap-backed virtual address window with lazy cross-CPU TLB purge
/// (shared by `vmalloc`, `vmstack`, and `module::mem`).
///
/// Each unit covers `granule` bytes starting at `base`. Freed units stay
/// dirty until `lazy_max` units accumulate or no clean range fits, at which
/// point one flusher under `flush` (sleeping `Mutex`) flips the double
/// dirty bitmap, calls `flush_tlb_kernel_range(base, end)`, and clears the
/// flushed half.
pub(crate) struct LazyVmap<const W: usize> {
    base: u64,
    granule: u64,
    lazy_max: usize,
    lowest_first: bool,
    map: Spinlock<Map<W>>,
    flush: crate::sync::Mutex<()>,
}

impl<const W: usize> LazyVmap<W> {
    /// Construct a static `LazyVmap` with distinct named lockdep classes
    /// (`(name, 0)` for `map`, `(name, 1)` for `flush`).
    pub(crate) const fn new(
        name: &'static str,
        base: u64,
        granule: u64,
        lazy_max: usize,
        lowest_first: bool,
        reserve_first: bool,
    ) -> Self {
        let map = if reserve_first {
            Map::new_reserved_first()
        } else {
            Map::new()
        };
        Self {
            base,
            granule,
            lazy_max,
            lowest_first,
            map: Spinlock::new_with_class(map, Class::from_named(name, 0)),
            flush: crate::sync::Mutex::new_with_class((), Class::from_named(name, 1)),
        }
    }

    /// Exclusive end address of the window.
    #[inline]
    pub(crate) const fn end(&self) -> u64 {
        self.base + (W * 64) as u64 * self.granule
    }

    /// Virtual address of unit index `idx`.
    #[inline]
    pub(crate) const fn va(&self, idx: usize) -> u64 {
        self.base + idx as u64 * self.granule
    }

    /// Unit index of virtual address `va` inside this window.
    #[inline]
    pub(crate) const fn index(&self, va: u64) -> usize {
        ((va - self.base) / self.granule) as usize
    }

    /// True if `va` lies within `[base, end)`.
    #[inline]
    pub(crate) fn contains(&self, va: u64) -> bool {
        (self.base..self.end()).contains(&va)
    }

    fn take_from(&self, m: &mut Map<W>, n: usize) -> Option<usize> {
        if self.lowest_first {
            m.take_lowest(n)
        } else {
            m.take(n)
        }
    }

    /// Allocate `n` contiguous clean units, purging dirty units across all
    /// CPUs first when `nr_dirty >= lazy_max` or no clean run fits.
    pub(crate) fn take(&self, n: usize) -> Option<usize> {
        {
            let mut m = self.map.lock();
            if m.nr_dirty() < self.lazy_max
                && let Some(p) = self.take_from(&mut m, n)
            {
                return Some(p);
            }
            if m.nr_dirty() == 0 {
                return None;
            }
        }
        let _one = self.flush.lock();
        let old = {
            let mut m = self.map.lock();
            if m.nr_dirty() < self.lazy_max
                && let Some(p) = self.take_from(&mut m, n)
            {
                return Some(p);
            }
            if m.nr_dirty() == 0 {
                return self.take_from(&mut m, n);
            }
            m.begin_purge()
        };
        crate::mm::pgtable::tlb::flush_tlb_kernel_range(self.base, self.end());
        let mut m = self.map.lock();
        m.end_purge(old);
        self.take_from(&mut m, n)
    }

    /// Allocate `n` contiguous clean units and return their base virtual address.
    pub(crate) fn take_va(&self, n: usize) -> Option<u64> {
        self.take(n).map(|i| self.va(i))
    }

    /// Mark `n` units starting at `idx` dirty until the next purge.
    pub(crate) fn put(&self, idx: usize, n: usize) {
        self.map.lock().put(idx, n);
    }

    /// Mark `n` units starting at `va` dirty until the next purge.
    pub(crate) fn put_va(&self, va: u64, n: usize) {
        self.put(self.index(va), n);
    }
}

/// A range of the vmalloc area or the kernel-stack area that its holder
/// alone maps and unmaps (Linux vm_struct): unmapping a page another
/// owner uses would free memory still in use
///
/// # Invariants
///
/// [base, base + pages * PAGE_SIZE) is a page-aligned range of the
/// vmalloc window that its allocator handed to this holder alone, and
/// no other `VmArea` of it exists.
pub(crate) struct VmArea {
    base: u64,
    pages: usize,
}

impl VmArea {
    /// The range of `pages` pages at `base`
    ///
    /// # Safety
    ///
    /// The range is page-aligned, in `VMALLOC_AREA` or the kernel-stack
    /// area, handed by its allocator to the caller alone (not freed
    /// back), and no other `VmArea` of it lives.
    pub(crate) unsafe fn new(base: u64, pages: usize) -> Self {
        debug_assert!(base.is_multiple_of(PAGE_SIZE));
        // INVARIANT: the caller's guarantee
        Self { base, pages }
    }

    /// The first address
    pub(crate) fn base(&self) -> u64 {
        self.base
    }

    /// Its size in pages
    pub(crate) fn pages(&self) -> usize {
        self.pages
    }

    /// Page `i`'s address
    fn va(&self, i: usize) -> u64 {
        assert!(i < self.pages, "page {i} outside the area");
        self.base + i as u64 * PAGE_SIZE
    }

    /// Map the frame `pa` at page `i` (unmapped); false if a page table
    /// could not be allocated
    ///
    /// # Safety
    ///
    /// `pa` is a free frame the caller owns, handed to the area (freed
    /// by whoever unmaps it).
    #[must_use]
    pub(crate) unsafe fn map(&mut self, i: usize, pa: u64) -> bool {
        // SAFETY: a page of this area, held alone (type invariant), the
        // only map of page `i` before its unmap; `pa` as the caller
        // guarantees
        unsafe { crate::mm::pgtable::ioremap::vmap_page(self.va(i), pa) }.is_ok()
    }

    /// Unmap page `i`, flushing this CPU's TLB entry: the frame it
    /// mapped, for the caller to free (other CPUs are flushed before the
    /// range is handed out again)
    pub(crate) fn unmap(&mut self, i: usize) -> Option<u64> {
        let va = self.va(i);
        // SAFETY: a page of this area, held alone (type invariant):
        // only its holder uses it, and a reference into it was made by
        // `unsafe` code bound to keep the mapping
        let pa = unsafe { crate::mm::pgtable::ioremap::vunmap_page(va) }?;
        crate::arch::tlb::local_flush_one(va);
        Some(pa)
    }

    /// Unmap and free the first `pages` pages of this area; this CPU's
    /// stale TLB entries go now, other CPUs' before the range is reused.
    pub(crate) fn unmap_and_free(&mut self, pages: usize) {
        for i in 0..pages {
            if let Some(pa) = self.unmap(i) {
                crate::FRAME_ALLOCATOR.free(pa);
            }
        }
    }
}

static VMAP: LazyVmap<WORDS> = LazyVmap::new(
    "vmalloc",
    VMALLOC_AREA,
    PAGE_SIZE,
    LAZY_MAX_PAGES,
    false,
    false,
);

/// Areas freed from interrupt handlers, waiting for thread context
/// (a Treiber stack threaded through the areas' own first bytes)
static DEFERRED: AtomicPtr<Deferred> = AtomicPtr::new(core::ptr::null_mut());

/// The head of a deferred area: its page count and the next one
struct Deferred {
    next: *mut Deferred,
    pages: usize,
}

/// `va` lies in the vmalloc area
pub fn contains(va: u64) -> bool {
    VMAP.contains(va)
}

/// Free the areas interrupt handlers left
fn drain_deferred() {
    let mut d = DEFERRED.swap(core::ptr::null_mut(), Ordering::Acquire);
    while !d.is_null() {
        // SAFETY: `d` heads an area pushed by `free` that nothing else
        // uses; read before the area is unmapped
        let Deferred { next, pages } = unsafe { d.read() };
        // SAFETY: the block of `alloc` that `free` was given: ours alone
        // and unused (free's contract)
        release(unsafe { VmArea::new(d as u64, pages) });
        d = next;
    }
}

/// The one thread of early boot: interrupts are off until the scheduler
/// starts, but it is no atomic context (Linux start_kernel, whose large
/// hash tables come from vmalloc too)
fn early_boot() -> bool {
    use crate::system_state::{SystemState, system_state};
    system_state() == SystemState::Booting
        && crate::arch::preempt_count() == 0
        && !crate::sync::in_interrupt()
}

/// `size` bytes, page-aligned, from a context that may sleep or early
/// boot; null if the area or memory is exhausted or the context is
/// atomic. With
/// `Gfp::NOFAIL` in `gfp` (the heap's allocations that have no error
/// path) only an atomic context gets null: the pages are NOFAIL, and
/// the area and the page tables are tried again a tick later until
/// they are had (Linux __vmalloc_node_range, __vmalloc_area_node).
pub fn alloc(size: usize, gfp: crate::mm::alloc::page_alloc::Gfp) -> *mut u8 {
    use crate::mm::alloc::page_alloc::Gfp;
    let boot = early_boot();
    if size == 0 || crate::sync::in_atomic() && !boot {
        return core::ptr::null_mut();
    }
    // No one frees memory during boot: waiting would not help
    let nofail = gfp.contains(Gfp::NOFAIL) && !boot;
    let pages = size.div_ceil(PAGE_SIZE as usize);
    // More than the machine has, or than the area holds: no wait makes
    // it fit (Linux __vmalloc_node_range: "exceeds total pages")
    let ram = crate::FRAME_ALLOCATOR.stats().total_bytes / PAGE_SIZE;
    if pages as u64 > ram || pages >= PAGES {
        return core::ptr::null_mut();
    }
    // One more for the guard page. Each round first puts back what
    // interrupt handlers freed meanwhile (`free`): with the area full,
    // theirs may be the only room there will be
    let p = loop {
        drain_deferred();
        match VMAP.take(pages + 1) {
            Some(p) => break p,
            None if nofail => wait_tick(),
            None => return core::ptr::null_mut(),
        }
    };
    // SAFETY: the pages (and guard page) just taken from VMAP, ours
    // alone until put back
    let mut area = unsafe { VmArea::new(VMAP.va(p), pages) };
    // The heap's large blocks (its only user), as its slab pages:
    // one GFP rule for both (GFP_KERNEL here, where the caller may
    // sleep; reclaim's reserves are the page allocator's to give)
    let gfp = crate::mm::alloc::slab::heap_gfp() | Gfp::HEAP | gfp;
    for i in 0..pages {
        loop {
            let ok = crate::FRAME_ALLOCATOR.alloc_gfp(gfp).is_some_and(|pa| {
                // SAFETY: a fresh frame, ours, handed to the area
                let mapped = unsafe { area.map(i, pa) };
                if !mapped {
                    crate::FRAME_ALLOCATOR.free(pa);
                }
                mapped
            });
            if ok {
                break;
            }
            if !nofail {
                area.unmap_and_free(i);
                VMAP.put(p, pages + 1);
                return core::ptr::null_mut();
            }
            wait_tick();
        }
    }
    crate::util::addr::vmalloc(area.base())
}

/// Sleep a tick before a `Gfp::NOFAIL` step is tried again (Linux
/// schedule_timeout_uninterruptible(1))
fn wait_tick() {
    use crate::task::sched::{get_ticks, sleep_current_until};
    sleep_current_until(get_ticks() + 1);
}

/// Zeroed pages, virtually contiguous in the vmalloc area, that user
/// space may map too (Linux vzalloc pages mapped by vmalloc_to_page +
/// vm_insert_page, as af_packet's alloc_one_pg_vec_page fallback)
///
/// Each frame holds one reference owned by the area (a user mapping
/// takes its own, `incref`): dropping it unmaps the range and drops
/// those references, so a frame still mapped by user space lives on.
/// Made and dropped in thread context (`new` refuses atomic context;
/// the drop unmaps under `ioremap::KTABLES`).
///
/// # Invariants
/// `frames[i]` is mapped at page `i` of `area`, with one reference
/// owned by this value.
pub struct VmUser {
    area: VmArea,
    frames: alloc::vec::Vec<u64>,
}

impl VmUser {
    /// `pages` zeroed pages; None out of memory, area or in atomic
    /// context
    pub fn new(pages: usize) -> Option<Self> {
        if crate::sync::in_atomic() || pages == 0 {
            return None;
        }
        let mut frames = crate::util::kmem::KVec::try_with_capacity(pages).ok()?;
        drain_deferred();
        let p = VMAP.take(pages + 1)?;
        // SAFETY: the pages (and guard page) just taken from VMAP, ours
        // alone until put back
        let area = unsafe { VmArea::new(VMAP.va(p), pages) };
        let mut v = Self {
            area,
            frames: alloc::vec::Vec::new(),
        };
        for i in 0..pages {
            let Some(pa) =
                crate::FRAME_ALLOCATOR.alloc_gfp(crate::mm::alloc::page_alloc::Gfp::KERNEL)
            else {
                v.frames = frames.into_vec();
                return None;
            };
            // SAFETY: a fresh frame of ours, not yet shared
            unsafe { crate::mm::alloc::folio::clear_page(crate::mm::PhysAddr::new(pa)) };
            // SAFETY: a fresh frame, ours, handed to the area
            if !unsafe { v.area.map(i, pa) } {
                crate::FRAME_ALLOCATOR.free(pa);
                v.frames = frames.into_vec();
                return None;
            }
            // Room reserved above: no allocation
            let _ = frames.try_push(pa);
        }
        // INVARIANT: every page mapped with its fresh frame
        v.frames = frames.into_vec();
        Some(v)
    }

    /// The first page, to the kernel (as `alloc`'s pointer)
    pub fn base(&self) -> *mut u8 {
        crate::util::addr::vmalloc(self.area.base())
    }

    /// The frame of page `i` (None past the end)
    pub fn frame(&self, i: usize) -> Option<u64> {
        self.frames.get(i).copied()
    }
}

impl Drop for VmUser {
    fn drop(&mut self) {
        crate::sync::might_sleep();
        // Only the pages mapped so far (a failed `new` maps fewer)
        for i in 0..self.frames.len() {
            if let Some(pa) = self.area.unmap(i) {
                crate::FRAME_ALLOCATOR.decref(pa);
            }
        }
        VMAP.put_va(self.area.base(), self.area.pages() + 1);
    }
}

/// Unmap and free the block `area`, and give its range (and guard page)
/// back
fn release(mut area: VmArea) {
    let pages = area.pages();
    area.unmap_and_free(pages);
    VMAP.put_va(area.base(), pages + 1);
}

/// Free `size` bytes at `ptr` (from `alloc(size)`), from any context
///
/// # Safety
///
/// `ptr` was returned by `alloc(size)`, is not used afterwards, and is
/// freed once.
pub unsafe fn free(ptr: *mut u8, size: usize) {
    debug_assert!(contains(ptr as u64) && (ptr as u64).is_multiple_of(PAGE_SIZE));
    let pages = size.div_ceil(PAGE_SIZE as usize);
    if !crate::sync::in_interrupt() {
        // SAFETY: the block of `alloc(size)`, ours alone and unused (the
        // caller's guarantee)
        release(unsafe { VmArea::new(ptr as u64, pages) });
        return;
    }
    // Interrupt handler: KTABLES is thread-context only
    let d = ptr.cast::<Deferred>();
    let mut head = DEFERRED.load(Ordering::Relaxed);
    loop {
        // SAFETY: the area is still mapped and ours (freed by the caller)
        unsafe { d.write(Deferred { next: head, pages }) };
        match DEFERRED.compare_exchange_weak(head, d, Ordering::Release, Ordering::Relaxed) {
            Ok(_) => return,
            Err(h) => head = h,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn take_and_wrap() {
        let mut m: Map<2> = Map::new();
        let a = m.take(10).unwrap();
        let b = m.take(60).unwrap();
        assert_eq!((a, b), (0, 10));
        assert!(m.take(60).is_none()); // 58 left
        m.put(a, 10);
        // The clean pages above are used first; the freed ones are dirty
        assert_eq!(m.take(58), Some(70));
        assert!(m.take(10).is_none());
        let old = m.begin_purge();
        // Freed during the flush: still dirty after it
        m.put(70, 1);
        m.end_purge(old);
        assert_eq!(m.nr_dirty(), 1);
        // After the purge the search wraps to them
        assert_eq!(m.take(10), Some(0));
        assert!(m.take(1).is_none());
        let old = m.begin_purge();
        m.end_purge(old);
        assert_eq!(m.take(1), Some(70));
    }

    #[test]
    fn runs_skip_busy_words() {
        let mut m: Map<4> = Map::new();
        assert_eq!(m.take(130), Some(0));
        assert_eq!(m.take(3), Some(130));
        m.put(0, 130);
        let old = m.begin_purge();
        m.end_purge(old);
        // From the hint (133) the rest fits 123; 200 does not fit
        assert!(m.take(200).is_none());
        assert_eq!(m.take(123), Some(133));
        assert_eq!(m.take(130), Some(0));
    }

    #[test]
    fn take_lowest_and_reserved_first() {
        let mut m: Map<2> = Map::new_reserved_first();
        assert_eq!(m.take_lowest(1), Some(1));
        assert_eq!(m.take_lowest(1), Some(2));
        // Slot 1 freed: dirty, so not reused before a purge
        m.put(1, 1);
        assert_eq!(m.take_lowest(1), Some(3));
        assert_eq!(m.nr_dirty(), 1);
        let old = m.begin_purge();
        m.end_purge(old);
        assert_eq!(m.nr_dirty(), 0);
        assert_eq!(m.take_lowest(1), Some(1));
        for i in 4..64 {
            assert_eq!(m.take_lowest(1), Some(i));
        }
        assert_eq!(m.take_lowest(1), Some(64));
    }

    #[test]
    fn put_clean_reuses_immediately_without_purge() {
        let mut m: Map<2> = Map::new();
        assert_eq!(m.take(3), Some(0));
        assert_eq!(m.take(5), Some(3));
        m.put_clean(0, 3);
        assert_eq!(m.nr_dirty(), 0);
        assert_eq!(m.take(2), Some(0));
        assert_eq!(m.take(2), Some(8));
    }
}
