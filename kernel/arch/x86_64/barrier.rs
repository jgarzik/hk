//! Memory barriers for device I/O (Linux asm/barrier.h, x86-64)
//!
//! x86 is TSO and uncached MMIO stores are not reordered with earlier
//! stores, so the DMA barriers only need to stop the compiler.

use core::sync::atomic::{Ordering, compiler_fence, fence};

use crate::hw::dma::DmaDirection;

/// Order CPU writes to coherent DMA memory (e.g. descriptor fields before
/// the field that hands it to the device)
#[inline(always)]
pub fn dma_wmb() {
    compiler_fence(Ordering::SeqCst);
}

/// Order CPU reads of coherent DMA memory (e.g. a descriptor's status
/// before the data it covers)
#[inline(always)]
pub fn dma_rmb() {
    compiler_fence(Ordering::SeqCst);
}

/// Order normal-memory writes before a following MMIO write (doorbell)
#[inline(always)]
pub fn wmb() {
    // SAFETY: store fence orders memory writes; does not touch stack or flags.
    unsafe { core::arch::asm!("sfence", options(nostack, preserves_flags)) };
}

/// Serialize this CPU's instruction stream (Linux sync_core): CPUID is
/// architecturally serializing, so code modified by another CPU is
/// fetched afresh after it
#[inline]
pub fn sync_core() {
    // SAFETY: CPUID leaf 0 has no side effects; rbx is preserved by hand
    unsafe {
        core::arch::asm!(
            "mov {t}, rbx",
            "cpuid",
            "mov rbx, {t}",
            t = out(reg) _,
            inout("eax") 0u32 => _,
            out("ecx") _,
            out("edx") _,
            options(nostack, preserves_flags)
        );
    }
}

/// Spectre v1 branchless array-index mask (Linux `array_index_mask_nospec`,
/// `arch/x86/include/asm/barrier.h`).
///
/// Returns `usize::MAX` (`!0`) if `index < size`, or `0` if `index >= size`,
/// using `cmp` + `sbb` with no conditional branch so speculative execution
/// cannot bypass the bounds check.
#[inline(always)]
pub fn array_index_mask_nospec(index: usize, size: usize) -> usize {
    let mask: usize;
    // SAFETY: `cmp` + `sbb` only reads `index`/`size`, clobbers arithmetic
    // flags, and writes `mask`; it touches no memory or stack. `nomem` is
    // intentionally omitted so the compiler cannot hoist the dependent load
    // ahead of the mask.
    unsafe {
        core::arch::asm!(
            "cmp {index}, {size}",
            "sbb {mask}, {mask}",
            index = in(reg) index,
            size = in(reg) size,
            mask = lateout(reg) mask,
            options(nostack),
        );
    }
    mask
}

/// Caches are coherent with DMA: a full fence orders the CPU's accesses
/// around a sync
impl crate::arch::DmaSyncOps for super::X86_64Arch {
    fn dma_sync_for_cpu(_va: *const u8, _size: usize, _dir: DmaDirection) {
        fence(Ordering::SeqCst);
    }

    fn dma_sync_for_device(_va: *const u8, _size: usize, _dir: DmaDirection) {
        fence(Ordering::SeqCst);
    }
}
