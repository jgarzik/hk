//! Memory barriers for device I/O (Linux arch/arm64/include/asm/barrier.h)

/// Order CPU writes to coherent DMA memory (outer shareable, stores)
#[inline(always)]
pub fn dma_wmb() {
    // SAFETY: outer-shareable store barrier; does not touch stack or flags.
    unsafe { core::arch::asm!("dmb oshst", options(nostack, preserves_flags)) };
}

/// Order CPU reads of coherent DMA memory (outer shareable, loads)
#[inline(always)]
pub fn dma_rmb() {
    // SAFETY: outer-shareable load barrier; does not touch stack or flags.
    unsafe { core::arch::asm!("dmb oshld", options(nostack, preserves_flags)) };
}

/// Order normal-memory writes before a following MMIO write (doorbell)
#[inline(always)]
pub fn wmb() {
    // SAFETY: data synchronization store barrier; does not touch stack or flags.
    unsafe { core::arch::asm!("dsb st", options(nostack, preserves_flags)) };
}

/// Serialize this CPU's instruction stream (Linux sync_core): an ISB is
/// context synchronizing, so code modified by another CPU (made visible
/// by its cache maintenance) is fetched afresh after it
#[inline]
pub fn sync_core() {
    // SAFETY: a barrier; no memory or register effects
    unsafe { core::arch::asm!("isb", options(nostack, preserves_flags)) };
}

/// Spectre v1 branchless array-index mask (Linux `array_index_mask_nospec`,
/// `arch/arm64/include/asm/barrier.h`).
///
/// Returns `usize::MAX` (`!0`) if `index < size`, or `0` if `index >= size`,
/// using `cmp` + `sbc` followed by `csdb` (`hint #20`) so speculative
/// execution cannot consume an out-of-bounds index.
#[inline(always)]
pub fn array_index_mask_nospec(index: usize, size: usize) -> usize {
    let mask: usize;
    // SAFETY: `cmp` sets NZCV, `sbc` computes `0 - 0 - !C` into `mask`
    // (`!0` when `index < size`, `0` otherwise), and `hint #20` (`csdb`)
    // is a pure speculation barrier; no memory or stack is touched. `nomem`
    // is intentionally omitted to prevent compiler load hoisting.
    unsafe {
        core::arch::asm!(
            "cmp {index}, {size}",
            "sbc {mask}, xzr, xzr",
            "hint #20",
            index = in(reg) index,
            size = in(reg) size,
            mask = lateout(reg) mask,
            options(nostack),
        );
    }
    mask
}
