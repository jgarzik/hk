//! Physical frame allocator API
//!
//! The kernel's interface to the page allocator (`mm::alloc::page_alloc`): frames
//! are physical addresses, reference counts live in each frame's struct
//! page. A frame is allocated with count 1, `incref`/`decref` share and
//! release it (the last reference frees it), `free` releases it whatever
//! the count. 2MB huge pages are compound pages counted on the head.
//! Everything here is IRQ-safe (per-CPU lists with interrupts off, the
//! zone lock an `IrqSpinlock` leaf).

use crate::mm::PhysAddr;
use crate::mm::alloc::page::{Folio, OwnedFrame};
use crate::mm::alloc::page_alloc::{Gfp, Pcp, Wmark, Zone};
use crate::mm::alloc::pgdat::{Pgdat, ZoneType};

/// Page/frame size (4KB)
pub const FRAME_SIZE: usize = 4096;

/// Order of a 2MB huge page (512 frames)
pub(in crate::mm) const HUGE_ORDER: u32 = 9;

/// The frame allocator: the node that holds all RAM
pub struct FrameAllocator {
    node: Pgdat,
}

fn pfn(frame: u64) -> u64 {
    frame / FRAME_SIZE as u64
}

fn phys(pfn: u64) -> u64 {
    pfn * FRAME_SIZE as u64
}

crate::percpu! {
    /// ZONE_DMA32's per-CPU page lists (Linux zone->per_cpu_pageset):
    /// `FRAME_ALLOCATOR`'s
    pub static DMA32_PCP: Pcp = Pcp::new();
}

crate::percpu! {
    /// ZONE_NORMAL's per-CPU page lists: `FRAME_ALLOCATOR`'s
    pub static NORMAL_PCP: Pcp = Pcp::new();
}

impl FrameAllocator {
    /// An allocator whose zones keep their per-CPU page lists in `dma32`
    /// and `normal`, its own (Linux: each zone's per_cpu_pageset)
    pub const fn new(
        dma32: &'static crate::cpu::PerCpu<Pcp>,
        normal: &'static crate::cpu::PerCpu<Pcp>,
    ) -> Self {
        Self {
            node: Pgdat::new(dma32, normal),
        }
    }

    /// An allocator with per-CPU lists of its own (host tests)
    #[cfg(test)]
    pub(crate) fn new_test() -> Self {
        use crate::mm::alloc::page_alloc::tests::test_pcp;
        Self::new(test_pcp(), test_pcp())
    }

    /// Span the physical range [base, base + size) with struct pages at
    /// `map` + pfn * 64 (the vmemmap); every frame starts in use
    #[cfg(test)]
    pub fn init_at(&self, map: usize, base: u64, size: u64) {
        self.node.init(map, pfn(base), pfn(base + size), false);
    }

    /// Clear zone watermarks for host unit tests
    #[cfg(test)]
    pub(crate) fn clear_wmarks_for_test(&self) {
        self.node.clear_wmarks();
    }

    /// Span [base, base + size) of the vmemmap (boot): only pfns of
    /// RAM sections have struct pages
    pub fn init(&self, base: u64, size: u64) {
        let map = crate::arch::paging::VMEMMAP_START as usize;
        self.node.init(map, pfn(base), pfn(base + size), true);
    }

    /// Hand the free RAM [start, end) to the allocator (boot, from
    /// memblock); frames outside the span are ignored
    pub fn free_range(&self, start: u64, end: u64) {
        self.free_reserved(start, end);
    }

    /// Give the whole pages of reserved boot memory [start, end) to the
    /// allocator after boot (Linux free_reserved_area): they count in
    /// the total from then on. Nothing may use them any more. The
    /// number of pages freed.
    pub fn free_reserved(&self, start: u64, end: u64) -> usize {
        let (first, past) = (start.div_ceil(FRAME_SIZE as u64), pfn(end));
        if first >= past {
            return 0;
        }
        self.node.free_range(first, past)
    }

    /// Boot is done handing out free memory: set the watermarks and
    /// size the per-CPU lists
    pub fn init_done(&self) {
        self.node.init_done();
    }

    /// A frame that the allocator handed out (not reserved): its zone
    /// and pfn
    fn ours(&self, frame: u64) -> Option<(&Zone, u64)> {
        let p = pfn(frame);
        let z = self.node.zone(p);
        let ok = frame.is_multiple_of(FRAME_SIZE as u64) && z.valid(p) && !z.page(p).is_reserved();
        ok.then_some((z, p))
    }

    /// Zone and head pfn of an allocated 2MB huge page
    fn huge(&self, frame: u64) -> Option<(&Zone, u64)> {
        let (z, p) = self.ours(frame)?;
        let pg = z.page(p);
        (pg.is_head() && pg.compound_order() == HUGE_ORDER).then_some((z, p))
    }

    // =========================================================================
    // First-class OwnedFrame / Folio allocation API
    // =========================================================================

    /// Allocate a single uniquely-owned 4 KiB kernel frame (`Gfp::KERNEL`).
    #[track_caller]
    pub fn alloc_frame(&self) -> Option<OwnedFrame> {
        self.alloc_frame_gfp(Gfp::KERNEL)
    }

    /// Allocate a single uniquely-owned 4 KiB frame with `gfp`.
    #[track_caller]
    pub fn alloc_frame_gfp(&self, gfp: Gfp) -> Option<OwnedFrame> {
        let phys = self.alloc_gfp(gfp)?;
        // SAFETY: freshly allocated, page-aligned, exclusively owned RAM frame
        // with refcount 1 and no aliases or mappings.
        Some(unsafe { OwnedFrame::from_raw(PhysAddr::new(phys)) })
    }

    /// Allocate a single uniquely-owned, zero-filled 4 KiB kernel frame
    /// (`Gfp::KERNEL | Gfp::ZERO`).
    #[track_caller]
    pub fn alloc_zeroed_frame(&self) -> Option<OwnedFrame> {
        self.alloc_frame_gfp(Gfp::KERNEL.with(Gfp::ZERO))
    }

    /// Allocate a uniquely-owned contiguous block of `2^order` frames with `gfp`.
    #[track_caller]
    pub fn alloc_order(&self, order: u32, gfp: Gfp) -> Option<OwnedFrame> {
        let phys = self.alloc_pages(order, gfp)?;
        // SAFETY: freshly allocated, `(4096 << order)`-aligned, exclusively
        // owned contiguous block of `2^order` RAM frames with refcount 1.
        Some(unsafe { OwnedFrame::from_raw_order(PhysAddr::new(phys), order) })
    }

    /// Allocate a refcounted [`Folio`] of `2^order` frames (`Gfp::COMP` set
    /// automatically when `order > 0` so refcounts live on the head page).
    #[track_caller]
    pub fn alloc_folio(&self, order: u32, gfp: Gfp) -> Option<Folio> {
        let flags = if order > 0 { gfp.with(Gfp::COMP) } else { gfp };
        let phys = self.alloc_pages(order, flags)?;
        // SAFETY: freshly allocated, page-aligned RAM frame (or compound head
        // for `order > 0`) with refcount 1 owned by the returned `Folio`.
        Some(unsafe { Folio::from_raw(PhysAddr::new(phys)) })
    }

    /// Allocate a frame with `gfp`
    #[track_caller]
    pub(in crate::mm::alloc) fn alloc_gfp(&self, gfp: Gfp) -> Option<u64> {
        self.node.alloc_pages(0, gfp).map(phys)
    }

    /// Allocate 2^order contiguous frames (count 1 on the first)
    #[track_caller]
    pub(in crate::mm::alloc) fn alloc_pages(&self, order: u32, gfp: Gfp) -> Option<u64> {
        self.node.alloc_pages(order, gfp).map(phys)
    }

    /// Free what `alloc_pages(order)` returned
    pub(in crate::mm::alloc) fn free_pages(&self, frame: u64, order: u32) {
        if let Some((z, p)) = self.ours(frame) {
            z.free_pages(p, order);
        }
    }

    /// Allocate a kernel frame
    #[track_caller]
    pub(in crate::mm::alloc) fn alloc(&self) -> Option<u64> {
        self.alloc_gfp(Gfp::KERNEL)
    }

    /// Free a frame whatever its count (its owner is done with it)
    pub(in crate::mm::alloc) fn free(&self, frame: u64) {
        if let Some((z, p)) = self.ours(frame) {
            z.free_pages(p, 0);
        }
    }

    /// Free a frame its owner froze to count 0 (reclaim)
    pub(in crate::mm) fn free_frozen(&self, frame: u64) {
        if let Some((z, p)) = self.ours(frame) {
            z.free_frozen(p);
        }
    }

    /// Take a reference (sharing the frame) unless it is free (Linux
    /// get_page_unless_zero); true for frames the allocator does not
    /// manage (nothing to count)
    pub(in crate::mm) fn incref(&self, frame: u64) -> bool {
        self.ours(frame).is_none_or(|(z, p)| z.get(p))
    }

    /// Drop a reference; true if that freed the frame
    pub(in crate::mm) fn decref(&self, frame: u64) -> bool {
        self.ours(frame).is_some_and(|(z, p)| z.put(p))
    }

    /// Take `n` references at once (a pin, `mm::vma::gup`) unless the frame
    /// is free or its count near saturation; false for frames the
    /// allocator does not manage
    pub(in crate::mm) fn get_refs(&self, frame: u64, n: u32) -> bool {
        self.ours(frame).is_some_and(|(z, p)| z.get_n(p, n))
    }

    /// Drop `n` references at once; true if that freed the frame
    pub(in crate::mm::alloc) fn put_refs(&self, frame: u64, n: u32) -> bool {
        self.ours(frame).is_some_and(|(z, p)| z.put_n(p, n))
    }

    /// References to the frame (0 for frames the allocator does not
    /// manage, such as MMIO)
    pub(in crate::mm) fn refcount(&self, frame: u64) -> u32 {
        self.ours(frame).map_or(0, |(z, p)| z.count(p))
    }

    // =========================================================================
    // Typed PhysAddr wrappers
    // =========================================================================

    /// Drop `n` references at once, by typed [`PhysAddr`](crate::mm::PhysAddr).
    #[inline]
    pub(in crate::mm) fn put_refs_phys(&self, frame: crate::mm::PhysAddr, n: u32) -> bool {
        self.put_refs(frame.as_u64(), n)
    }

    /// Allocate `n` physically contiguous frames (aligned to `n` rounded up to
    /// a power of two), each with refcount 1, returning the typed physical
    /// base address (Linux `alloc_pages_exact`). Must be paired with
    /// [`Self::free_contig_phys`].
    #[track_caller]
    pub fn alloc_contig_phys(&self, n: usize, gfp: Gfp) -> Option<PhysAddr> {
        self.alloc_contig_gfp(n, gfp).map(PhysAddr::new)
    }

    /// Free `n` contiguous frames previously allocated by
    /// [`Self::alloc_contig_phys`].
    ///
    /// # Safety
    /// - `first` must be the base address returned by a matching
    ///   `alloc_contig_phys(n, ..)` call on this allocator.
    /// - No CPU, device DMA, or page-table references to any of the `n` frames
    ///   may remain.
    pub unsafe fn free_contig_phys(&self, first: PhysAddr, n: usize) {
        let base = first.as_u64();
        for i in 0..n {
            self.free(base + (i * FRAME_SIZE) as u64);
        }
    }

    // =========================================================================
    // Huge Page Support (2MB = 512 frames)
    // =========================================================================

    /// Allocate a 2MB-aligned compound huge page with `gfp`
    #[cfg(test)]
    pub(in crate::mm::alloc) fn alloc_huge_gfp(&self, gfp: Gfp) -> Option<u64> {
        self.node
            .alloc_pages(HUGE_ORDER, gfp.with(Gfp::COMP))
            .map(phys)
    }

    /// Allocate a 2MB huge page for user data, if one is free at once
    /// (no drain: the fault falls back to 4KB pages)
    #[cfg(test)]
    pub(in crate::mm::alloc) fn alloc_huge(&self) -> Option<u64> {
        self.alloc_huge_gfp(Gfp::TRANSHUGE_LIGHT)
    }

    /// Free a 2MB huge page whatever its count
    #[cfg(test)]
    pub(in crate::mm::alloc) fn free_huge(&self, frame: u64) {
        if let Some((z, p)) = self.huge(frame) {
            z.free_pages(p, HUGE_ORDER);
        }
    }

    /// A huge page was split into 512 4KB mappings: every frame now
    /// carries the head's count, so each is released by its own PTE
    pub(in crate::mm) fn split_huge(&self, frame: u64) {
        if let Some((z, p)) = self.huge(frame) {
            z.split(p);
        }
    }

    /// Take a reference on a huge page unless it is free
    #[cfg(test)]
    pub(in crate::mm::alloc) fn incref_huge(&self, frame: u64) -> bool {
        self.huge(frame).is_some_and(|(z, p)| z.get(p))
    }

    /// Drop a reference on a huge page; true if that freed it
    pub(in crate::mm) fn decref_huge(&self, frame: u64) -> bool {
        self.huge(frame).is_some_and(|(z, p)| z.put(p))
    }

    /// References to a huge page (0 if `frame` heads none)
    pub(in crate::mm) fn refcount_huge(&self, frame: u64) -> u32 {
        self.huge(frame).map_or(0, |(z, p)| z.count(p))
    }

    /// `frame` heads an allocated 2MB huge page
    #[cfg(test)]
    pub(in crate::mm::alloc) fn is_huge_page(&self, frame: u64) -> bool {
        self.refcount_huge(frame) > 0
    }

    // =========================================================================
    // Contiguous runs and statistics
    // =========================================================================

    /// Allocate `n` physically contiguous frames (aligned to n rounded
    /// up to a power of two), each with count 1 and freed one by one:
    /// kernel stacks and multi-frame DMA buffers (Linux
    /// alloc_pages_exact)
    pub(in crate::mm) fn alloc_contig(&self, n: usize) -> Option<u64> {
        self.alloc_contig_gfp(n, Gfp::KERNEL)
    }

    /// `alloc_contig` with `gfp`
    pub(in crate::mm::alloc) fn alloc_contig_gfp(&self, n: usize, gfp: Gfp) -> Option<u64> {
        if n == 0 {
            return None;
        }
        let order = n.next_power_of_two().trailing_zeros();
        let p = self.node.alloc_pages(order, gfp)?;
        let z = self.node.zone(p);
        z.split_block(p, order);
        for i in n as u64..1 << order {
            z.free_pages(p + i, 0);
        }
        Some(phys(p))
    }

    /// Free frames now (per-CPU lists included)
    pub fn free_frames(&self) -> usize {
        self.node.free_pages_all()
    }

    /// Free pages that allocations up to `highest` may use
    pub fn free_frames_to(&self, highest: ZoneType) -> usize {
        self.node.free_pages_to(highest)
    }

    /// Free pages above the high watermark (Linux nr_free_buffer_pages,
    /// which sizes the network memory limits)
    pub fn buffer_pages(&self) -> usize {
        self.node.buffer_pages()
    }

    /// Free pages user data never gets (Linux totalreserve_pages)
    pub fn total_reserve(&self) -> usize {
        self.node.total_reserve()
    }

    /// A zone that allocations up to `highest` may use is above its
    /// watermark `w` (`Pgdat::watermark_ok`)
    pub fn watermark_ok(&self, w: Wmark, highest: ZoneType) -> bool {
        self.node.watermark_ok(w, highest)
    }

    /// vm.min_free_kbytes
    pub fn min_free_kbytes(&self) -> usize {
        self.node.min_free_kb()
    }

    /// Set vm.min_free_kbytes and the watermarks from it
    pub fn set_min_free_kbytes(&self, kb: usize) {
        self.node.set_min_free_kb(Some(kb));
    }

    /// Total (managed) and free memory
    pub fn stats(&self) -> MemoryStats {
        MemoryStats {
            total_bytes: (self.node.managed() * FRAME_SIZE) as u64,
            free_bytes: (self.free_frames() * FRAME_SIZE) as u64,
        }
    }
}

/// Memory statistics from frame allocator
#[derive(Debug, Clone, Copy)]
pub struct MemoryStats {
    /// Total memory in bytes
    pub total_bytes: u64,
    /// Free memory in bytes
    pub free_bytes: u64,
}

/// /proc/sys/vm files of the page allocator and reclaim subsystem
pub static VM_CTLS: &[crate::sysctl::Ctl] = &[
    crate::sysctl::Ctl {
        path: "vm/min_free_kbytes",
        mode: 0o644,
        show: || alloc::vec![crate::FRAME_ALLOCATOR.min_free_kbytes() as i64],
        store: |v| {
            crate::sysctl::range(v[0], 0, i64::from(i32::MAX))?;
            crate::FRAME_ALLOCATOR.set_min_free_kbytes(v[0] as usize);
            Ok(())
        },
        text: None,
    },
    crate::sysctl::Ctl {
        path: "vm/swappiness",
        mode: 0o644,
        show: || alloc::vec![crate::mm::reclaim::vmscan::swappiness() as i64],
        store: |v| {
            crate::sysctl::range(v[0], 0, 200)?;
            crate::mm::reclaim::vmscan::set_swappiness(v[0] as u64);
            Ok(())
        },
        text: None,
    },
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mm::alloc::page::Page;

    const BASE: u64 = 0x4020_0000; // 2MB aligned

    /// An allocator over `n` frames at BASE (frame 0 kept reserved),
    /// struct pages in a host array
    fn fa(n: usize) -> (FrameAllocator, Vec<Page>) {
        let map: Vec<Page> = (0..n).map(|_| Page::new()).collect();
        let a = FrameAllocator::new_test();
        let base = (map.as_ptr() as usize).wrapping_sub(pfn(BASE) as usize * 64);
        a.init_at(base, BASE, (n * FRAME_SIZE) as u64);
        a.free_range(pa(1), pa(n));
        a.init_done();
        a.node.clear_wmarks();
        (a, map)
    }

    fn pa(i: usize) -> u64 {
        BASE + (i * FRAME_SIZE) as u64
    }

    #[test]
    fn unfreed_frames_are_never_handed_out() {
        let (a, _m) = fa(1000);
        assert_eq!(a.free_frames(), 999);
        let mut got = Vec::new();
        while let Some(f) = a.alloc() {
            assert!(f >= pa(1) && f < pa(1000), "{f:#x}");
            got.push(f);
        }
        assert_eq!(got.len(), 999);
        // A reserved frame is never freed into the allocator
        a.free(pa(0));
        assert_eq!(a.alloc(), None);
    }

    #[test]
    fn out_of_range_ops_are_noops() {
        let (a, _m) = fa(128);
        let free = a.free_frames();
        let bad = [
            0,
            BASE - FRAME_SIZE as u64,
            pa(0),
            pa(128),
            pa(1 << 30),
            u64::MAX & !4095,
            pa(5) + 8,
        ];
        for f in bad {
            a.free(f);
            a.incref(f);
            assert!(!a.decref(f));
            assert_eq!(a.refcount(f), 0);
            a.free_huge(f);
            a.incref_huge(f);
            assert!(!a.decref_huge(f));
            assert!(!a.is_huge_page(f));
        }
        assert_eq!(a.free_frames(), free);
    }

    #[test]
    fn refcounts_share_and_free() {
        let (a, _m) = fa(64);
        let f = a.alloc().unwrap();
        assert_eq!(a.refcount(f), 1);
        a.incref(f);
        assert!(!a.decref(f));
        assert!(a.decref(f));
        assert_eq!(a.refcount(f), 0);
        assert_eq!(a.free_frames(), 63);
    }

    #[test]
    fn contig_runs_free_one_by_one() {
        let (a, _m) = fa(64);
        let f = a.alloc_contig(3).unwrap();
        assert!(f.is_multiple_of(4 * FRAME_SIZE as u64));
        assert_eq!(a.free_frames(), 60);
        for i in 0..3 {
            assert_eq!(a.refcount(f + i * FRAME_SIZE as u64), 1);
            a.free(f + i * FRAME_SIZE as u64);
        }
        assert_eq!(a.free_frames(), 63);
        assert_eq!(a.alloc_contig(1000), None);
    }

    #[test]
    fn huge_pages_aligned_and_split() {
        // 1100 frames: one full 2MB run (frames 512..1023)
        let (a, _m) = fa(1100);
        let h = a.alloc_huge().expect("huge");
        assert_eq!(h, pa(512));
        assert!(a.is_huge_page(h));
        assert_eq!(a.alloc_huge(), None);
        assert!(a.decref_huge(h));
        let h = a.alloc_huge().unwrap();
        let free = a.free_frames();
        a.split_huge(h);
        assert!(!a.is_huge_page(h));
        assert_eq!(a.refcount(pa(1023)), 1);
        // A shared (forked) tail frame survives one put
        a.incref(pa(600));
        assert!(!a.decref(pa(600)));
        for i in 512..1024 {
            assert!(a.decref(pa(i)), "frame {i}");
        }
        assert_eq!(a.free_frames(), free + 512);
    }
}
