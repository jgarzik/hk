use super::*;
use core::alloc::Layout;
use core::mem::offset_of;
use core::sync::atomic::{AtomicUsize, Ordering};

/// Counts coherent allocations/frees and streaming maps/unmaps
struct CountOps {
    allocs: AtomicUsize,
    frees: AtomicUsize,
    maps: AtomicUsize,
    unmaps: AtomicUsize,
    syncs_cpu: AtomicUsize,
    syncs_dev: AtomicUsize,
}

impl CountOps {
    const fn new() -> Self {
        Self {
            allocs: AtomicUsize::new(0),
            frees: AtomicUsize::new(0),
            maps: AtomicUsize::new(0),
            unmaps: AtomicUsize::new(0),
            syncs_cpu: AtomicUsize::new(0),
            syncs_dev: AtomicUsize::new(0),
        }
    }
}

impl DmaOps for CountOps {
    fn alloc_coherent(
        &self,
        _: &DmaConfig,
        size: usize,
        align: usize,
        _: Gfp,
    ) -> Option<DmaCoherent> {
        if size == 0 {
            return None;
        }
        let layout = Layout::from_size_align(size, align.max(16)).ok()?;
        // SAFETY: non-zero `layout` allocated via global allocator for test backing.
        let ptr = unsafe { alloc::alloc::alloc_zeroed(layout) };
        if ptr.is_null() {
            return None;
        }
        self.allocs.fetch_add(1, Ordering::Relaxed);
        Some(DmaCoherent {
            cpu_addr: ptr,
            dma_addr: DmaAddr(ptr as u64),
            size,
        })
    }

    fn free_coherent(&self, alloc: DmaCoherent) {
        self.frees.fetch_add(1, Ordering::Relaxed);
        let layout = Layout::from_size_align(alloc.size, FRAME_SIZE).unwrap();
        // SAFETY: matches `alloc_zeroed` layout in `alloc_coherent` (`DmaBox::alloc_in` uses FRAME_SIZE).
        unsafe { alloc::alloc::dealloc(alloc.cpu_addr, layout) };
    }

    unsafe fn map_single(
        &self,
        cfg: &DmaConfig,
        cpu_addr: *const u8,
        size: usize,
        _: DmaDirection,
    ) -> Option<DmaAddr> {
        if size == 0 {
            return None;
        }
        let addr = cpu_addr as u64;
        if addr.checked_add((size - 1) as u64)? > cfg.dma_mask {
            return None;
        }
        self.maps.fetch_add(1, Ordering::Relaxed);
        Some(DmaAddr(addr))
    }

    fn unmap_single(&self, _: &DmaConfig, _: DmaAddr, _: usize, _: DmaDirection) {
        self.unmaps.fetch_add(1, Ordering::Relaxed);
    }

    unsafe fn map_sg(
        &self,
        _: &DmaConfig,
        _: &[(*const u8, usize)],
        _: DmaDirection,
    ) -> Option<DmaSgList> {
        None
    }

    fn unmap_sg(&self, _: &DmaConfig, _: DmaSgList) {}

    fn sync_for_cpu(&self, _: &DmaConfig, _: DmaAddr, _: usize, _: DmaDirection) {
        self.syncs_cpu.fetch_add(1, Ordering::Relaxed);
    }

    fn sync_for_device(&self, _: &DmaConfig, _: DmaAddr, _: usize, _: DmaDirection) {
        self.syncs_dev.fetch_add(1, Ordering::Relaxed);
    }

    fn max_mapping_size(&self, _: &DmaConfig) -> usize {
        usize::MAX
    }

    fn name(&self) -> &'static str {
        "count"
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TestDesc {
    addr: u64,
    len: u32,
    flags: u16,
    status: u16,
}
crate::pod!(TestDesc {
    addr,
    len,
    flags,
    status
});

#[test]
fn dma_addr_checked_arithmetic() {
    assert!(!DmaAddr::INVALID.is_valid());
    assert_eq!(DmaAddr::INVALID.raw(), 0);
    assert_eq!(DmaAddr::INVALID.add(16), None);
    assert_eq!(DmaAddr::INVALID.offset(16), None);
    assert!(dma_mapping_error(DmaAddr::INVALID));

    let a = DmaAddr(0x1000);
    assert!(a.is_valid());
    assert!(!dma_mapping_error(a));
    assert_eq!(a.raw(), 0x1000);
    assert_eq!(a.as_u64(), 0x1000);
    assert_eq!(a.add(0x40), Some(DmaAddr(0x1040)));
    assert_eq!(a.offset(0x80), Some(DmaAddr(0x1080)));
    assert_eq!(DmaAddr(0x1080).checked_sub(a), Some(0x80));
    assert_eq!(a.checked_sub(DmaAddr(0x1080)), None);
    assert_eq!(DmaAddr(u64::MAX).add(1), None);
}

#[test]
fn dma_box_frees_on_drop_and_copies() {
    static OPS: CountOps = CountOps::new();
    let b = DmaBox::alloc_in(&OPS, &DmaConfig::default(), 64, Gfp::ATOMIC).unwrap();
    assert_eq!(b.size(), 64);
    assert_eq!(b.dma_addr_at(0), Some(b.dma_addr()));
    assert_eq!(b.dma_addr_at(63), b.dma_addr().offset(63));
    assert_eq!(b.dma_addr_at(64), None);

    let src: [u8; 23] = core::array::from_fn(|i| (i as u8).wrapping_mul(5).wrapping_add(1));
    b.copy_from_slice(3, &src);
    let mut out = [0u8; 23];
    b.copy_to_slice(3, &mut out);
    assert_eq!(out, src);

    b.write_volatile::<u32>(32, 0xCAFE_BABE);
    assert_eq!(b.read_volatile::<u32>(32), 0xCAFE_BABE);
    b.zero_range(3, 23);
    b.copy_to_slice(3, &mut out);
    assert_eq!(out, [0u8; 23]);

    assert_eq!(OPS.frees.load(Ordering::Relaxed), 0);
    drop(b);
    assert_eq!(OPS.allocs.load(Ordering::Relaxed), 1);
    assert_eq!(OPS.frees.load(Ordering::Relaxed), 1);
}

#[test]
fn dma_ring_read_write_fields_and_addrs() {
    static OPS: CountOps = CountOps::new();
    assert!(DmaRing::<TestDesc>::alloc_in(&OPS, &DmaConfig::default(), 0, Gfp::KERNEL).is_none());

    let ring = DmaRing::<TestDesc>::alloc_in(&OPS, &DmaConfig::default(), 8, Gfp::KERNEL).unwrap();
    assert_eq!(ring.len(), 8);
    assert!(!ring.is_empty());
    assert_eq!(ring.byte_len(), 8 * 16);
    assert_eq!(ring.dma_addr_of(0), Some(ring.dma_addr()));
    assert_eq!(ring.dma_addr_of(3), ring.dma_addr().offset(3 * 16));
    assert_eq!(ring.dma_addr_of(8), None);
    assert_eq!(ring.index_of(ring.dma_addr_of(5).unwrap()), Some(5));
    assert_eq!(ring.index_of_raw(ring.dma_addr().raw() + 4), None);
    assert_eq!(ring.index_of_raw(ring.dma_addr().raw() + 8 * 16), None);

    let d = TestDesc {
        addr: 0xDEAD_BEEF_0000,
        len: 512,
        flags: 0x0003,
        status: 0x0001,
    };
    ring.write(2, d);
    assert_eq!(ring.read(2), d);
    assert_eq!(ring.try_read(8), None);
    assert!(!ring.try_write(8, d));

    ring.write_field::<u16>(2, offset_of!(TestDesc, status), 0x00FF);
    assert_eq!(
        ring.read_field::<u16>(2, offset_of!(TestDesc, status)),
        0x00FF
    );
    ring.sync_for_device();
    ring.sync_for_cpu();
    ring.sync();

    ring.clear();
    assert_eq!(
        ring.read(2),
        TestDesc {
            addr: 0,
            len: 0,
            flags: 0,
            status: 0,
        }
    );

    drop(ring);
    assert_eq!(OPS.allocs.load(Ordering::Relaxed), 1);
    assert_eq!(OPS.frees.load(Ordering::Relaxed), 1);
}

#[test]
fn dma_mapping_unmaps_on_drop() {
    static OPS: CountOps = CountOps::new();
    let buf = [0x5Au8; 32];
    // SAFETY: `buf` stays allocated across the lifetime of `m`.
    let m = unsafe {
        DmaMapping::map_in(
            &OPS,
            DmaConfig::new_64bit(),
            buf.as_ptr(),
            buf.len(),
            DmaDirection::ToDevice,
        )
    }
    .unwrap();
    assert!(m.dma_addr().is_valid());
    assert_eq!(m.size(), 32);
    assert_eq!(m.direction(), DmaDirection::ToDevice);
    m.sync_for_device();
    m.sync_for_cpu();
    assert_eq!(OPS.maps.load(Ordering::Relaxed), 1);
    assert_eq!(OPS.unmaps.load(Ordering::Relaxed), 0);
    assert_eq!(OPS.syncs_dev.load(Ordering::Relaxed), 1);
    assert_eq!(OPS.syncs_cpu.load(Ordering::Relaxed), 1);
    m.unmap();
    assert_eq!(OPS.unmaps.load(Ordering::Relaxed), 1);
}

/// Direct ops over 4MB of RAM either side of 4GB (leaked)
fn split_ops() -> DirectDmaOps {
    use crate::mm::page::Page;
    const PAGES: u64 = 1024;
    const LOW: u64 = (1 << 32) - PAGES * FRAME_SIZE as u64;
    let map = Vec::leak((0..2 * PAGES).map(|_| Page::new()).collect());
    let fa: &'static FrameAllocator =
        alloc::boxed::Box::leak(alloc::boxed::Box::new(FrameAllocator::new_test()));
    let map = (map.as_ptr() as usize).wrapping_sub((LOW >> 12) as usize * size_of::<Page>());
    let size = 2 * PAGES * FRAME_SIZE as u64;
    fa.init_at(map, LOW, size);
    fa.free_range(LOW, LOW + size);
    DirectDmaOps::new(fa)
}

/// Coherent memory comes from where the device reaches it: below 4GB
/// for a 32-bit one (even with RAM free above), from above otherwise
#[test]
fn coherent_frames_honour_the_mask() {
    use dma_mask::{DMA_BIT_MASK_32, DMA_BIT_MASK_64};
    let ops = split_ops();
    for n in [1, 4, 5] {
        let end = (n * FRAME_SIZE) as u64;
        let p = ops.alloc_frames(DMA_BIT_MASK_32, n, Gfp::KERNEL).unwrap();
        assert!(p + end <= 1 << 32, "{n} frames at {p:#x}");
        let q = ops.alloc_frames(DMA_BIT_MASK_64, n, Gfp::KERNEL).unwrap();
        assert!(q >= 1 << 32, "{n} frames at {q:#x}");
        ops.free_frames(p, n);
        ops.free_frames(q, n);
    }
    assert_eq!(ops.frame_alloc.free_frames(), 2048);
}

/// A mask between 32 and 64 bits: the frames found first may be out
/// of reach, then those below 4GB are taken (Linux's GFP_DMA32
/// retry); a mask no RAM satisfies fails, and leaks nothing
#[test]
fn coherent_frames_retry_below_4gb() {
    let ops = split_ops();
    // Reaches the first page above 4GB only
    let mask = (1 << 32) + FRAME_SIZE as u64 - 1;
    let p = ops.alloc_frames(mask, 2, Gfp::KERNEL).unwrap();
    assert!(p < 1 << 32);
    ops.free_frames(p, 2);
    assert_eq!(
        ops.alloc_frames(dma_mask::DMA_BIT_MASK_24, 1, Gfp::KERNEL),
        None
    );
    assert_eq!(ops.frame_alloc.free_frames(), 2048);
    // ZONE_DMA32 exhausted: no fallback to memory out of reach
    while ops
        .alloc_frames(dma_mask::DMA_BIT_MASK_32, 1, Gfp::KERNEL)
        .is_some()
    {}
    assert_eq!(ops.frame_alloc.free_frames(), 1024);
}
