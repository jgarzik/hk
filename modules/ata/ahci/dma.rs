//! Volatile access to the coherent memory shared with the HBA

use core::ptr::{read_volatile, write_volatile};

/// Write bytes into device-accessible coherent DMA memory via volatile stores
/// without forming Rust references into shared DMA memory.
///
/// # Safety
/// `[dst, dst + src.len())` must lie inside a live coherent DMA allocation.
#[inline]
pub(crate) unsafe fn dma_write_bytes(dst: *mut u8, src: &[u8]) {
    for (i, &b) in src.iter().enumerate() {
        // SAFETY: caller warrants `dst.add(i)` is valid writable DMA memory.
        unsafe { write_volatile(dst.add(i), b) };
    }
}

/// Zero bytes in device-accessible coherent DMA memory via volatile stores.
///
/// # Safety
/// `[dst, dst + len)` must lie inside a live coherent DMA allocation.
#[inline]
pub(crate) unsafe fn dma_zero_bytes(dst: *mut u8, len: usize) {
    for i in 0..len {
        // SAFETY: caller warrants `dst.add(i)` is valid writable DMA memory.
        unsafe { write_volatile(dst.add(i), 0u8) };
    }
}

/// Read bytes from device-accessible coherent DMA memory via volatile loads.
///
/// # Safety
/// `[src, src + dst.len())` must lie inside a live coherent DMA allocation.
#[inline]
pub(crate) unsafe fn dma_read_bytes(src: *const u8, dst: &mut [u8]) {
    for (i, slot) in dst.iter_mut().enumerate() {
        // SAFETY: caller warrants `src.add(i)` is valid readable DMA memory.
        *slot = unsafe { read_volatile(src.add(i)) };
    }
}

/// Write a `u32` word into coherent DMA memory via volatile store.
///
/// # Safety
/// `dst` must be 4-byte aligned and inside a live coherent DMA allocation.
#[inline]
pub(crate) unsafe fn dma_write_u32(dst: *mut u32, val: u32) {
    // SAFETY: caller contract.
    unsafe { write_volatile(dst, val) };
}

/// Read a `u32` word from coherent DMA memory via volatile load.
///
/// # Safety
/// `src` must be 4-byte aligned and inside a live coherent DMA allocation.
#[inline]
pub(crate) unsafe fn dma_read_u32(src: *const u32) -> u32 {
    // SAFETY: caller contract.
    unsafe { read_volatile(src) }
}
