use super::*;
use alloc::vec::Vec;
use core::mem::size_of;

/// Direct ops over 4MB of RAM either side of 4GB (leaked)
fn split_ops() -> DirectDmaOps {
    use crate::mm::alloc::page::Page;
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
        assert!(
            p.as_u64() + end <= 1 << 32,
            "{n} frames at {:#x}",
            p.as_u64()
        );
        let q = ops.alloc_frames(DMA_BIT_MASK_64, n, Gfp::KERNEL).unwrap();
        assert!(q.as_u64() >= 1 << 32, "{n} frames at {:#x}", q.as_u64());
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
    assert!(p.as_u64() < 1 << 32);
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
