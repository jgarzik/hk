//! DMA (Direct Memory Access) subsystem
//!
//! Provides the kernel-side DMA backend used by loadable `.ko` drivers
//! (`modules/hk_mod/dma.rs` holds the typed `DmaBox`, `DmaRing`, and
//! `DmaMapping` wrappers).
//!
//! Key concepts:
//! - DMA addresses are not always equal to physical addresses (IOMMU can remap)
//! - Devices have addressing limits (`dma_mask`) that must be respected
//! - Coherent allocations (`dma_alloc_coherent_raw`) and streaming mappings
//!   (`dma_map_single_raw` / `dma_unmap_single_raw`)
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

/// DMA address type - what devices see.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(transparent)]
pub struct DmaAddr(u64);

impl DmaAddr {
    /// Raw u64 value for programming hardware registers
    #[inline]
    pub const fn raw(self) -> u64 {
        self.0
    }
}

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
    pub const DMA_BIT_MASK_64: u64 = !0u64;
}

/// DMA configuration for a device
#[derive(Debug, Clone, Copy)]
pub struct DmaConfig {
    /// Mask for streaming DMA mappings
    pub dma_mask: u64,
    /// Mask for coherent allocations (often more restrictive)
    pub coherent_dma_mask: u64,
}

impl Default for DmaConfig {
    fn default() -> Self {
        Self {
            dma_mask: dma_mask::DMA_BIT_MASK_32,
            coherent_dma_mask: dma_mask::DMA_BIT_MASK_32,
        }
    }
}

impl DmaConfig {
    /// Create a 64-bit DMA capable config
    pub fn new_64bit() -> Self {
        Self {
            dma_mask: dma_mask::DMA_BIT_MASK_64,
            coherent_dma_mask: dma_mask::DMA_BIT_MASK_64,
        }
    }
}

/// Result of `DmaOps::alloc_coherent` - contains both CPU and DMA addresses.
pub struct DmaCoherent {
    cpu_addr: *mut u8,
    dma_addr: DmaAddr,
    size: usize,
}

// SAFETY: an owned coherent allocation; callers synchronize device access.
unsafe impl Send for DmaCoherent {}
// SAFETY: synchronization between CPUs and devices is the caller's responsibility.
unsafe impl Sync for DmaCoherent {}

/// Trait for pluggable DMA backends.
pub trait DmaOps: Send + Sync {
    /// Allocate coherent DMA memory with `gfp`.
    fn alloc_coherent(
        &self,
        config: &DmaConfig,
        size: usize,
        align: usize,
        gfp: Gfp,
    ) -> Option<DmaCoherent>;

    /// Free coherent DMA memory
    fn free_coherent(&self, alloc: DmaCoherent);

    /// Map a single buffer for streaming DMA.
    ///
    /// # Safety
    /// `[cpu_addr, cpu_addr + size)` is allocated memory, and stays so, not
    /// accessed against `direction`, until `unmap_single`.
    unsafe fn map_single(
        &self,
        config: &DmaConfig,
        cpu_addr: *const u8,
        size: usize,
        direction: DmaDirection,
    ) -> Option<DmaAddr>;

    /// Unmap a single buffer
    ///
    /// # Safety
    /// `dma_addr` and `size` are those of a live `map_single` mapping
    /// made with `direction`, which the device no longer uses; it is
    /// unmapped once.
    unsafe fn unmap_single(
        &self,
        config: &DmaConfig,
        dma_addr: DmaAddr,
        size: usize,
        direction: DmaDirection,
    );

    /// Sync buffer for CPU access (after device writes)
    ///
    /// # Safety
    /// `[dma_addr, dma_addr + size)` lies within a live `map_single`
    /// mapping made with `direction`, and the device is not writing it.
    unsafe fn sync_for_cpu(
        &self,
        config: &DmaConfig,
        dma_addr: DmaAddr,
        size: usize,
        direction: DmaDirection,
    );

    /// Sync buffer for device access (before device reads)
    ///
    /// # Safety
    /// As [`Self::sync_for_cpu`], and the CPU does not access the range
    /// until the next `sync_for_cpu` or the unmap.
    unsafe fn sync_for_device(
        &self,
        config: &DmaConfig,
        dma_addr: DmaAddr,
        size: usize,
        direction: DmaDirection,
    );

    /// Largest streaming mapping a device with this mask is sure to get
    /// (Linux `dma_max_mapping_size`)
    fn max_mapping_size(&self, config: &DmaConfig) -> usize;

    /// Backend name for debugging
    fn name(&self) -> &'static str;
}

/// Direct DMA backend where `dma_addr == phys_addr`.
pub struct DirectDmaOps {
    frame_alloc: &'static FrameAllocator,
}

impl DirectDmaOps {
    /// Create a new direct DMA ops instance
    pub const fn new(frame_alloc: &'static FrameAllocator) -> Self {
        Self { frame_alloc }
    }

    /// Convert a CPU (direct-map or kernel image) address to physical.
    /// Kernel stacks (`mm::alloc::vmstack`) and vmalloc blocks (`mm::alloc::vmalloc`) are
    /// rejected (Linux: no DMA from VMAP_STACK or vmalloc).
    fn cpu_to_phys(&self, cpu_addr: *const u8) -> u64 {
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

    fn check_mask(&self, phys: u64, mask: u64) -> bool {
        phys <= mask
    }

    /// `n` contiguous frames (count 1 each) a device that addresses
    /// `mask` reaches (Linux `__dma_direct_alloc_pages`).
    fn alloc_frames(&self, mask: u64, n: usize, gfp: Gfp) -> Option<crate::mm::PhysAddr> {
        let mut gfp = if mask <= dma_mask::DMA_BIT_MASK_32 {
            gfp | Gfp::DMA32
        } else {
            gfp
        };
        loop {
            let first = self.frame_alloc.alloc_contig_phys(n, gfp)?;
            if self.check_mask(first.as_u64() + n as u64 * PAGE_SIZE - 1, mask) {
                return Some(first);
            }
            self.free_frames(first, n);
            if gfp.contains(Gfp::DMA32) {
                return None;
            }
            gfp |= Gfp::DMA32;
        }
    }

    fn free_frames(&self, first: crate::mm::PhysAddr, n: usize) {
        // SAFETY: `first` and `n` match a live `alloc_contig_phys` allocation
        // owned by this `DirectDmaOps` instance, with no remaining accesses.
        unsafe { self.frame_alloc.free_contig_phys(first, n) };
    }
}

impl DmaOps for DirectDmaOps {
    fn alloc_coherent(
        &self,
        config: &DmaConfig,
        size: usize,
        align: usize,
        gfp: Gfp,
    ) -> Option<DmaCoherent> {
        if size == 0 || align > PAGE_SIZE as usize {
            return None;
        }
        let phys = self
            .alloc_frames(
                config.coherent_dma_mask,
                size.div_ceil(PAGE_SIZE as usize),
                gfp,
            )?
            .as_u64();
        let cpu_addr = phys_to_virt(phys);
        // SAFETY: freshly allocated contiguous frames cover `size` writable bytes.
        unsafe {
            core::ptr::write_bytes(cpu_addr, 0, size);
        }
        Some(DmaCoherent {
            cpu_addr,
            dma_addr: DmaAddr(phys),
            size,
        })
    }

    fn free_coherent(&self, alloc: DmaCoherent) {
        self.free_frames(
            crate::mm::PhysAddr::new(alloc.dma_addr.0),
            alloc.size.div_ceil(PAGE_SIZE as usize),
        );
    }

    unsafe fn map_single(
        &self,
        config: &DmaConfig,
        cpu_addr: *const u8,
        size: usize,
        direction: DmaDirection,
    ) -> Option<DmaAddr> {
        if size == 0 {
            return None;
        }
        let phys = self.cpu_to_phys(cpu_addr);
        let last = phys.checked_add((size - 1) as u64)?;
        if !swiotlb::force_bounce() && self.check_mask(last, config.dma_mask) {
            CurrentArch::dma_map(cpu_addr, size, direction);
            return Some(DmaAddr(phys));
        }
        // SAFETY: the caller's
        let addr = unsafe { swiotlb::map(phys, size, config.dma_mask) }?;
        CurrentArch::dma_map(phys_to_virt(addr), size, direction);
        Some(DmaAddr(addr))
    }

    unsafe fn unmap_single(
        &self,
        _config: &DmaConfig,
        dma_addr: DmaAddr,
        size: usize,
        direction: DmaDirection,
    ) {
        CurrentArch::dma_unmap(phys_to_virt(dma_addr.0), size, direction);
        // SAFETY: the caller's mapping, ended once (this method's
        // contract)
        unsafe { swiotlb::unmap(dma_addr.0, size, direction) };
    }

    unsafe fn sync_for_cpu(
        &self,
        _config: &DmaConfig,
        dma_addr: DmaAddr,
        size: usize,
        direction: DmaDirection,
    ) {
        CurrentArch::dma_sync_for_cpu(phys_to_virt(dma_addr.0), size, direction);
        // SAFETY: the caller's live mapping (this method's contract)
        unsafe { swiotlb::sync_for_cpu(dma_addr.0, size, direction) };
    }

    unsafe fn sync_for_device(
        &self,
        _config: &DmaConfig,
        dma_addr: DmaAddr,
        size: usize,
        direction: DmaDirection,
    ) {
        // SAFETY: the caller's live mapping (this method's contract)
        unsafe { swiotlb::sync_for_device(dma_addr.0, size, direction) };
        CurrentArch::dma_sync_for_device(phys_to_virt(dma_addr.0), size, direction);
    }

    fn max_mapping_size(&self, config: &DmaConfig) -> usize {
        swiotlb::max_mapping_size(config.dma_mask)
    }

    fn name(&self) -> &'static str {
        "direct"
    }
}

// Global DMA API

/// Global DMA operations backend.
///
/// Set once at boot, then read lock-free: map/unmap are callable from
/// IRQ context (blk-mq dispatch and completion, doc/LOCKING.md 3.10).
static DMA_OPS: spin::Once<&'static dyn DmaOps> = spin::Once::new();

fn ops() -> Option<&'static dyn DmaOps> {
    DMA_OPS.get().copied()
}

/// Initialize the DMA subsystem with a backend
pub fn dma_init(ops: &'static dyn DmaOps) {
    DMA_OPS.call_once(|| ops);
    crate::printkln!("DMA: Initialized with {} backend", ops.name());
}

/// A 32-bit device gets coherent memory below 4GB, one page and several,
/// whatever RAM is free above, and its streaming mappings work: None, or
/// what failed.
pub fn selftest() -> Option<&'static str> {
    const MASK: u64 = dma_mask::DMA_BIT_MASK_32;
    for size in [PAGE_SIZE as usize, 5 * PAGE_SIZE as usize] {
        let Some((va, addr)) = dma_alloc_coherent_raw(MASK, size, PAGE_SIZE as usize, Gfp::KERNEL)
        else {
            return Some("dma32_coherent_alloc");
        };
        // SAFETY: just allocated with this size, and nobody else has it
        unsafe { dma_free_coherent_raw(va, addr, size) };
        if addr + size as u64 - 1 > MASK {
            return Some("dma32_coherent_mask");
        }
    }
    let frame = crate::FRAME_ALLOCATOR.alloc_frame()?;
    streaming_selftest(frame.phys_u64(), MASK).err()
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
    let cfg = DmaConfig {
        dma_mask,
        coherent_dma_mask: dma_mask,
    };
    let mem = ops()?.alloc_coherent(&cfg, size, align, gfp)?;
    Some((mem.cpu_addr, mem.dma_addr.0))
}

/// Free coherent DMA memory previously returned by [`dma_alloc_coherent_raw`].
///
/// # Safety
/// `(cpu_addr, dma_addr, size)` must have been returned by
/// `dma_alloc_coherent_raw` and no device or CPU access may remain.
pub unsafe fn dma_free_coherent_raw(cpu_addr: *mut u8, dma_addr: u64, size: usize) {
    if let Some(ops) = ops() {
        ops.free_coherent(DmaCoherent {
            cpu_addr,
            dma_addr: DmaAddr(dma_addr),
            size,
        });
    }
}

/// Sync a raw DMA address range for CPU access after device writes.
///
/// # Safety
/// `[dma_addr, dma_addr + size)` lies within a live
/// [`dma_map_single_raw`] mapping made with `direction`, and the device
/// is not writing it.
pub unsafe fn dma_sync_for_cpu_raw(dma_addr: u64, size: usize, direction: DmaDirection) {
    if let Some(ops) = ops() {
        // SAFETY: the caller's
        unsafe { ops.sync_for_cpu(&DmaConfig::new_64bit(), DmaAddr(dma_addr), size, direction) };
    }
}

/// Sync a raw DMA address range for device access before device reads.
///
/// # Safety
/// As [`dma_sync_for_cpu_raw`], and the CPU does not access the range
/// until it is synced for the CPU again or unmapped.
pub unsafe fn dma_sync_for_device_raw(dma_addr: u64, size: usize, direction: DmaDirection) {
    if let Some(ops) = ops() {
        // SAFETY: the caller's
        unsafe { ops.sync_for_device(&DmaConfig::new_64bit(), DmaAddr(dma_addr), size, direction) };
    }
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
    let cfg = DmaConfig {
        dma_mask,
        coherent_dma_mask: dma_mask,
    };
    // SAFETY: the caller's
    unsafe { ops()?.map_single(&cfg, cpu_addr, size, direction) }.map(DmaAddr::raw)
}

/// Largest streaming mapping a device that addresses `dma_mask` is sure
/// to get (Linux `dma_max_mapping_size`): a driver's segment limit.
pub fn dma_max_mapping_size_raw(dma_mask: u64) -> usize {
    let cfg = DmaConfig {
        dma_mask,
        coherent_dma_mask: dma_mask,
    };
    ops().map_or(usize::MAX, |ops| ops.max_mapping_size(&cfg))
}

/// Unmap a streaming DMA mapping previously created by [`dma_map_single_raw`].
///
/// # Safety
/// `dma_addr` is what `dma_map_single_raw` returned for a buffer of
/// `size` bytes and `direction`; the device no longer uses the mapping,
/// which is unmapped once.
pub unsafe fn dma_unmap_single_raw(dma_addr: u64, size: usize, direction: DmaDirection) {
    if let Some(ops) = ops() {
        // SAFETY: the caller's
        unsafe { ops.unmap_single(&DmaConfig::new_64bit(), DmaAddr(dma_addr), size, direction) };
    }
}

#[cfg(test)]
mod tests;
