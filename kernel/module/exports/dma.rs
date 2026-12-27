//! Coherent/streaming DMA, physical/virtual translation, and DMA barrier
//! exports for loadable `.ko` modules (`mm/dma/`).

use crate::export_symbol;
use crate::mm::alloc::page_alloc::Gfp;
use crate::mm::dma::{self, DmaDirection};

use super::super::drv_abi::*;

// Coherent and streaming DMA

/// Allocate zeroed coherent DMA memory respecting `dma_mask`.
///
/// # Safety
/// `dma_addr_out` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_dma_alloc_coherent(
    dma_mask: u64,
    size: usize,
    align: usize,
    gfp_atomic: bool,
    dma_addr_out: *mut u64,
) -> *mut u8 {
    if size == 0 || dma_addr_out.is_null() {
        return core::ptr::null_mut();
    }
    let gfp = if gfp_atomic { Gfp::ATOMIC } else { Gfp::KERNEL };
    match dma::dma_alloc_coherent_raw(dma_mask, size, align, gfp) {
        Some((cpu, dma_addr)) => {
            // SAFETY: caller contract.
            unsafe { *dma_addr_out = dma_addr };
            cpu
        }
        None => core::ptr::null_mut(),
    }
}
export_symbol!(hk_dma_alloc_coherent);

/// Free coherent DMA memory returned by `hk_dma_alloc_coherent`.
///
/// # Safety
/// `(cpu_addr, dma_addr, size)` must have been returned by `hk_dma_alloc_coherent`
/// and no device or CPU accesses may remain.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_dma_free_coherent(cpu_addr: *mut u8, dma_addr: u64, size: usize) {
    if !cpu_addr.is_null() && size > 0 {
        // SAFETY: caller contract.
        unsafe { dma::dma_free_coherent_raw(cpu_addr, dma_addr, size) };
    }
}
export_symbol!(hk_dma_free_coherent);

/// Allocate one 4 KiB physical DMA frame (returns `0` on OOM).
#[unsafe(no_mangle)]
pub extern "C" fn hk_dma_alloc_frame(gfp_atomic: bool) -> u64 {
    let gfp = if gfp_atomic { Gfp::ATOMIC } else { Gfp::KERNEL };
    crate::FRAME_ALLOCATOR
        .alloc_frame_gfp(gfp)
        .map_or(0, crate::mm::alloc::folio::OwnedFrame::into_raw_u64)
}
export_symbol!(hk_dma_alloc_frame);

/// Free a physical frame returned by `hk_dma_alloc_frame`.
///
/// # Safety
/// `phys` must be `0` or a frame returned by `hk_dma_alloc_frame` not yet freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_dma_free_frame(phys: u64) {
    if phys != 0 {
        // SAFETY: caller contract guarantees `phys` is a live frame returned
        // by `hk_dma_alloc_frame` not yet freed, with no remaining aliases.
        drop(unsafe { crate::mm::alloc::folio::OwnedFrame::from_raw_u64(phys) });
    }
}
export_symbol!(hk_dma_free_frame);

/// Translate a physical address to its kernel direct-map virtual address.
#[unsafe(no_mangle)]
pub extern "C" fn hk_phys_to_virt(phys: u64) -> *mut u8 {
    crate::arch::phys_to_virt(phys)
}
export_symbol!(hk_phys_to_virt);

/// Translate a direct-map kernel virtual address to physical.
#[unsafe(no_mangle)]
pub extern "C" fn hk_virt_to_phys(virt: *const u8) -> u64 {
    crate::arch::virt_to_phys(virt as u64)
}
export_symbol!(hk_virt_to_phys);

fn decode_dma_dir(dir: u32) -> DmaDirection {
    match dir {
        HK_DMA_TO_DEVICE => DmaDirection::ToDevice,
        HK_DMA_FROM_DEVICE => DmaDirection::FromDevice,
        _ => DmaDirection::Bidirectional,
    }
}

/// Sync a DMA buffer for CPU access after device writes.
///
/// # Safety
/// `[dma_addr, dma_addr + size)` lies within a live `hk_dma_map_single`
/// mapping made with `dir`, and the device is not writing it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_dma_sync_for_cpu(dma_addr: u64, size: usize, dir: u32) {
    // SAFETY: the caller's contract
    unsafe { dma::dma_sync_for_cpu_raw(dma_addr, size, decode_dma_dir(dir)) };
}
export_symbol!(hk_dma_sync_for_cpu);

/// Sync a DMA buffer for device access after CPU writes.
///
/// # Safety
/// `[dma_addr, dma_addr + size)` lies within a live `hk_dma_map_single`
/// mapping made with `dir`, and the CPU leaves the buffer alone until
/// the next `hk_dma_sync_for_cpu` or the unmap.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_dma_sync_for_device(dma_addr: u64, size: usize, dir: u32) {
    // SAFETY: the caller's contract
    unsafe { dma::dma_sync_for_device_raw(dma_addr, size, decode_dma_dir(dir)) };
}
export_symbol!(hk_dma_sync_for_device);

/// Map a buffer for streaming DMA respecting `dma_mask`. Returns `0` on failure.
///
/// # Safety
/// `[cpu_addr, cpu_addr + size)` must stay allocated and not be accessed
/// against `dir` until `hk_dma_unmap_single`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_dma_map_single(
    dma_mask: u64,
    cpu_addr: *const u8,
    size: usize,
    dir: u32,
) -> u64 {
    if cpu_addr.is_null() || size == 0 {
        return 0;
    }
    // SAFETY: caller contract.
    unsafe { dma::dma_map_single_raw(dma_mask, cpu_addr, size, decode_dma_dir(dir)) }.unwrap_or(0)
}
export_symbol!(hk_dma_map_single);

/// Unmap a streaming DMA mapping returned by `hk_dma_map_single`.
///
/// # Safety
/// `dma_addr` is 0 or what `hk_dma_map_single` returned for `size` and
/// `dir`, not unmapped since, and the device is done with it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_dma_unmap_single(dma_addr: u64, size: usize, dir: u32) {
    if dma_addr != 0 && size > 0 {
        // SAFETY: the caller's contract
        unsafe { dma::dma_unmap_single_raw(dma_addr, size, decode_dma_dir(dir)) };
    }
}
export_symbol!(hk_dma_unmap_single);

/// Largest streaming mapping a device that addresses `dma_mask` is sure to
/// get (Linux dma_max_mapping_size).
#[unsafe(no_mangle)]
pub extern "C" fn hk_dma_max_mapping_size(dma_mask: u64) -> usize {
    dma::dma_max_mapping_size_raw(dma_mask)
}
export_symbol!(hk_dma_max_mapping_size);

/// DMA read memory barrier (`arch::barrier::dma_rmb`).
#[unsafe(no_mangle)]
pub extern "C" fn hk_dma_rmb() {
    crate::arch::barrier::dma_rmb();
}
export_symbol!(hk_dma_rmb);

/// DMA write memory barrier (`arch::barrier::dma_wmb`).
#[unsafe(no_mangle)]
pub extern "C" fn hk_dma_wmb() {
    crate::arch::barrier::dma_wmb();
}
export_symbol!(hk_dma_wmb);
