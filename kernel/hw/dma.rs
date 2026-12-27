//! DMA (Direct Memory Access) subsystem (Linux `kernel/dma/direct.c`)
//!
//! Provides the direct-mapped kernel DMA backend (`dma_addr == phys_addr`)
//! used by loadable `.ko` drivers (`modules/hk_mod/dma.rs` holds the typed
//! `DmaAddr`, `DmaBox`, `DmaRing`, and `DmaMapping` wrappers).
//!
//! Key concepts:
//! - Devices have addressing limits (`dma_mask`) that must be respected
//! - Coherent allocations (`dma_alloc_coherent_raw` / `dma_free_coherent_raw`)
//!   and streaming mappings (`dma_map_single_raw` / `dma_unmap_single_raw`)
//!
//! A streaming mapping of a buffer the device does not reach goes through
//! a bounce buffer (`hw::swiotlb`): what the device wrote is in the
//! buffer only after the unmap or a sync for the CPU, and a mapping is at
//! most `dma_max_mapping_size_raw` bytes.

use super::swiotlb;
use crate::arch::{CurrentArch, DmaSyncOps, phys_to_virt, virt_to_phys};
use crate::mm::PAGE_SIZE;
use crate::mm::alloc::frame_alloc::FrameAllocator;
use crate::mm::alloc::page_alloc::Gfp;

/// DMA transfer direction
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DmaDirection {
    /// CPU writes, device reads (e.g., sending commands/data to device)
    ToDevice,
    /// Device writes, CPU reads (e.g., receiving data from device)
    FromDevice,
    /// Both directions (e.g., command/response buffers)
    Bidirectional,
}

/// Common DMA mask values
pub mod dma_mask {
    /// 24-bit DMA mask (ISA DMA, 16MB limit)
    #[cfg(test)]
    pub const DMA_BIT_MASK_24: u64 = (1 << 24) - 1;
    /// 32-bit DMA mask (32-bit PCI, 4GB limit)
    pub const DMA_BIT_MASK_32: u64 = (1 << 32) - 1;
    /// 64-bit DMA mask (full 64-bit addressing)
    #[cfg(test)]
    pub const DMA_BIT_MASK_64: u64 = !0u64;
}

/// Convert a CPU (direct-map or kernel image) address to physical.
/// Kernel stacks (`mm::alloc::vmstack`) and vmalloc blocks (`mm::alloc::vmalloc`) are
/// rejected (Linux: no DMA from VMAP_STACK or vmalloc).
fn cpu_to_phys(cpu_addr: *const u8) -> u64 {
    assert!(
        !crate::mm::alloc::vmstack::contains(cpu_addr as u64),
        "DMA from a kernel stack: {:p}",
        cpu_addr
    );
    assert!(
        !crate::mm::alloc::vmalloc::contains(cpu_addr as u64),
        "DMA from vmalloc memory: {:p}",
        cpu_addr
    );
    virt_to_phys(cpu_addr as u64)
}

/// `n` contiguous frames (count 1 each) from `fa` that a device addressing
/// `mask` can reach (Linux `__dma_direct_alloc_pages`).
fn alloc_frames(fa: &FrameAllocator, mask: u64, n: usize, gfp: Gfp) -> Option<crate::mm::PhysAddr> {
    let mut gfp = if mask <= dma_mask::DMA_BIT_MASK_32 {
        gfp | Gfp::DMA32
    } else {
        gfp
    };
    loop {
        let first = fa.alloc_contig_phys(n, gfp)?;
        if first.as_u64() + n as u64 * PAGE_SIZE - 1 <= mask {
            return Some(first);
        }
        free_frames(fa, first, n);
        if gfp.contains(Gfp::DMA32) {
            return None;
        }
        gfp |= Gfp::DMA32;
    }
}

fn free_frames(fa: &FrameAllocator, first: crate::mm::PhysAddr, n: usize) {
    // SAFETY: `first` and `n` match a live `alloc_contig_phys` allocation
    // owned by the caller on `fa`, with no remaining accesses.
    unsafe { fa.free_contig_phys(first, n) };
}

/// A 32-bit device gets coherent memory below 4GB, one page and several,
/// whatever RAM is free above, and its streaming mappings work.
pub fn selftest() -> crate::selftest::TestResult {
    const MASK: u64 = dma_mask::DMA_BIT_MASK_32;
    for size in [PAGE_SIZE as usize, 5 * PAGE_SIZE as usize] {
        let Some((va, addr)) = dma_alloc_coherent_raw(MASK, size, PAGE_SIZE as usize, Gfp::KERNEL)
        else {
            return Err(("dma32_coherent_alloc", size as u64));
        };
        // SAFETY: just allocated with this size, and nobody else has it
        unsafe { dma_free_coherent_raw(va, addr, size) };
        if addr + size as u64 - 1 > MASK {
            return Err(("dma32_coherent_mask", addr));
        }
    }
    let frame = crate::FRAME_ALLOCATOR
        .alloc_frame()
        .ok_or(("dma32_frame_alloc", 0))?;
    streaming_selftest(frame.phys_u64(), MASK).map_err(|what| (what, 0))
}

/// Map a part of `frame` (above 4GB if there is RAM there) for a device
/// that addresses `mask`, play the device, and find what it wrote.
fn streaming_selftest(frame: u64, mask: u64) -> Result<(), &'static str> {
    const LEN: usize = 3000;
    let reachable = frame + PAGE_SIZE - 1 <= mask;
    if !reachable && !swiotlb::active() {
        return Ok(());
    }
    let buf = phys_to_virt(frame);
    let dir = DmaDirection::Bidirectional;
    // SAFETY: the frame is the caller's, and so ours until it is unmapped
    let addr = unsafe {
        buf.write_bytes(0x5a, PAGE_SIZE as usize);
        dma_map_single_raw(mask, buf.add(100), LEN, dir)
    }
    .ok_or("dma32_map")?;
    let dev = phys_to_virt(addr);
    let bounced = addr != frame + 100;
    // SAFETY: [addr, addr + LEN) is mapped: the buffer, or its bounce
    // buffer, which nothing else uses
    let seen = unsafe {
        let seen = dev.read() == 0x5a && dev.add(LEN - 1).read() == 0x5a;
        dev.add(10).write(0xa5);
        seen
    };
    // SAFETY: within the mapping made above, which no device writes
    unsafe { dma_sync_for_cpu_raw(addr, 11, dir) };
    // SAFETY: synced for the CPU
    let synced = unsafe { buf.add(110).read() } == 0xa5;
    // SAFETY: the device's again, as above
    unsafe { dev.add(LEN - 1).write(0xa6) };
    // SAFETY: the mapping made above, unmapped once; no device has it
    unsafe { dma_unmap_single_raw(addr, LEN, dir) };
    // SAFETY: unmapped: the CPU's alone
    let back = unsafe { [99, 100, 110, 3098, 3099, 3100].map(|i| buf.add(i).read()) };
    if addr + LEN as u64 - 1 > mask || bounced == (reachable && !swiotlb::force_bounce()) {
        Err("dma32_map_mask")
    } else if !seen || !synced || back != [0x5a, 0x5a, 0xa5, 0x5a, 0xa6, 0x5a] {
        Err("dma32_map_data")
    } else {
        Ok(())
    }
}

/// Allocate coherent DMA memory for a raw DMA mask and GFP flags (used by
/// loadable `.ko` drivers via `__ksymtab`).
pub fn dma_alloc_coherent_raw(
    dma_mask: u64,
    size: usize,
    align: usize,
    gfp: Gfp,
) -> Option<(*mut u8, u64)> {
    if size == 0 || align > PAGE_SIZE as usize {
        return None;
    }
    let phys = alloc_frames(
        &crate::FRAME_ALLOCATOR,
        dma_mask,
        size.div_ceil(PAGE_SIZE as usize),
        gfp,
    )?
    .as_u64();
    let cpu_addr = phys_to_virt(phys);
    // SAFETY: freshly allocated contiguous frames cover `size` writable bytes.
    unsafe {
        core::ptr::write_bytes(cpu_addr, 0, size);
    }
    Some((cpu_addr, phys))
}

/// Free coherent DMA memory previously returned by [`dma_alloc_coherent_raw`].
///
/// # Safety
/// `(cpu_addr, dma_addr, size)` must have been returned by
/// `dma_alloc_coherent_raw` and no device or CPU access may remain.
pub unsafe fn dma_free_coherent_raw(_cpu_addr: *mut u8, dma_addr: u64, size: usize) {
    free_frames(
        &crate::FRAME_ALLOCATOR,
        crate::mm::PhysAddr::new(dma_addr),
        size.div_ceil(PAGE_SIZE as usize),
    );
}

/// Sync a raw DMA address range for CPU access after device writes.
///
/// # Safety
/// `[dma_addr, dma_addr + size)` lies within a live
/// [`dma_map_single_raw`] mapping made with `direction`, and the device
/// is not writing it.
pub unsafe fn dma_sync_for_cpu_raw(dma_addr: u64, size: usize, direction: DmaDirection) {
    CurrentArch::dma_sync_for_cpu(phys_to_virt(dma_addr), size, direction);
    // SAFETY: the caller's live mapping (this function's contract).
    unsafe { swiotlb::sync_for_cpu(dma_addr, size, direction) };
}

/// Sync a raw DMA address range for device access before device reads.
///
/// # Safety
/// As [`dma_sync_for_cpu_raw`], and the CPU does not access the range
/// until it is synced for the CPU again or unmapped.
pub unsafe fn dma_sync_for_device_raw(dma_addr: u64, size: usize, direction: DmaDirection) {
    // SAFETY: the caller's live mapping (this function's contract).
    unsafe { swiotlb::sync_for_device(dma_addr, size, direction) };
    CurrentArch::dma_sync_for_device(phys_to_virt(dma_addr), size, direction);
}

/// Map a raw buffer for streaming DMA respecting `dma_mask`.
///
/// # Safety
/// `size` bytes at `cpu_addr` stay allocated, and are not otherwise accessed
/// against `direction`, until [`dma_unmap_single_raw`].
pub unsafe fn dma_map_single_raw(
    dma_mask: u64,
    cpu_addr: *const u8,
    size: usize,
    direction: DmaDirection,
) -> Option<u64> {
    if size == 0 {
        return None;
    }
    let phys = cpu_to_phys(cpu_addr);
    let last = phys.checked_add((size - 1) as u64)?;
    if !swiotlb::force_bounce() && last <= dma_mask {
        CurrentArch::dma_map(cpu_addr, size, direction);
        return Some(phys);
    }
    // SAFETY: the caller's live buffer (this function's contract).
    let addr = unsafe { swiotlb::map(phys, size, dma_mask) }?;
    CurrentArch::dma_map(phys_to_virt(addr), size, direction);
    Some(addr)
}

/// Largest streaming mapping a device that addresses `dma_mask` is sure
/// to get (Linux `dma_max_mapping_size`): a driver's segment limit.
pub fn dma_max_mapping_size_raw(dma_mask: u64) -> usize {
    swiotlb::max_mapping_size(dma_mask)
}

/// Unmap a streaming DMA mapping previously created by [`dma_map_single_raw`].
///
/// # Safety
/// `dma_addr` is what `dma_map_single_raw` returned for a buffer of
/// `size` bytes and `direction`; the device no longer uses the mapping,
/// which is unmapped once.
pub unsafe fn dma_unmap_single_raw(dma_addr: u64, size: usize, direction: DmaDirection) {
    CurrentArch::dma_unmap(phys_to_virt(dma_addr), size, direction);
    // SAFETY: the caller's mapping, ended once (this function's contract).
    unsafe { swiotlb::unmap(dma_addr, size, direction) };
}

#[cfg(test)]
mod tests;
