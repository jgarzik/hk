//! DMA (Direct Memory Access) subsystem
//!
//! Provides a Linux-compatible DMA API for device drivers.
//!
//! Key concepts:
//! - DMA addresses are NOT always equal to physical addresses (IOMMU can remap)
//! - Devices have addressing limits (dma_mask) that must be respected
//! - Two allocation types: coherent (always synchronized) and streaming (mapped temporarily)
//!
//! This module follows the Linux DMA API design:
//! - dma_alloc_coherent / dma_free_coherent for device-accessible buffers
//! - dma_map_single / dma_unmap_single for streaming mappings
//! - dma_map_sg / dma_unmap_sg for scatter-gather lists
#![expect(clippy::undocumented_unsafe_blocks)] // TODO(unsafe): SAFETY comments (doc/UNSAFE.md)

use crate::arch::{CurrentArch, DmaSyncOps, phys_to_virt, virt_to_phys};
use crate::mm::frame_alloc::{FRAME_SIZE, FrameAllocator};
use crate::mm::page_alloc::Gfp;
use alloc::vec::Vec;

/// DMA address type - what devices see
///
/// This is NOT always equal to physical address. With an IOMMU,
/// dma_addr may be an I/O virtual address (IOVA) that the IOMMU
/// translates to the actual physical address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(transparent)]
pub struct DmaAddr(pub u64);

impl DmaAddr {
    /// Invalid/error DMA address
    pub const INVALID: DmaAddr = DmaAddr(0);

    /// Check if this is a valid DMA address
    pub fn is_valid(&self) -> bool {
        self.0 != 0
    }

    /// Get raw u64 value
    pub fn as_u64(&self) -> u64 {
        self.0
    }
}

impl From<u64> for DmaAddr {
    fn from(addr: u64) -> Self {
        DmaAddr(addr)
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

    /// Create a 32-bit DMA config
    pub fn new_32bit() -> Self {
        Self::default()
    }
}

/// Result of dma_alloc_coherent - contains both CPU and DMA addresses
///
/// # Invariants
/// Made only by a [`DmaOps::alloc_coherent`]: `size` bytes at
/// `cpu_addr` (device address `dma_addr`), allocated until
/// [`dma_free_coherent`]. Not freed on drop: the device may still use
/// the memory, which only its driver knows.
pub struct DmaCoherent {
    /// CPU-accessible pointer (kernel virtual address)
    cpu_addr: *mut u8,
    /// DMA address for programming into device
    dma_addr: DmaAddr,
    /// Size of the allocation in bytes
    size: usize,
}

impl DmaCoherent {
    /// The memory's kernel address
    #[inline]
    pub fn cpu_addr(&self) -> *mut u8 {
        self.cpu_addr
    }

    /// The device address of the memory
    #[inline]
    pub fn dma_addr(&self) -> DmaAddr {
        self.dma_addr
    }

    /// Size of the allocation in bytes
    #[inline]
    pub fn size(&self) -> usize {
        self.size
    }

    /// The memory as a `*mut T` (using it is the caller's unsafe part)
    #[inline]
    pub fn as_ptr<T>(&self) -> *mut T {
        self.cpu_addr.cast::<T>()
    }

    /// Get a slice view of the coherent memory
    ///
    /// # Safety
    /// Caller must ensure exclusive access and proper synchronization.
    pub unsafe fn as_slice(&self) -> &[u8] {
        unsafe { core::slice::from_raw_parts(self.cpu_addr, self.size) }
    }

    /// Get a mutable slice view of the coherent memory
    ///
    /// # Safety
    /// Caller must ensure exclusive access and proper synchronization.
    pub unsafe fn as_slice_mut(&mut self) -> &mut [u8] {
        unsafe { core::slice::from_raw_parts_mut(self.cpu_addr, self.size) }
    }
}

// SAFETY: an owned allocation; the pointer is only an address until a
// caller derefs it under its own (unsafe) rules
unsafe impl Send for DmaCoherent {}
// SAFETY: as above (no access through &DmaCoherent)
unsafe impl Sync for DmaCoherent {}

/// A single scatter-gather entry after DMA mapping
#[derive(Debug, Clone, Copy)]
pub struct DmaSgEntry {
    /// DMA address for this segment
    pub dma_addr: DmaAddr,
    /// Length in bytes
    pub length: usize,
}

/// Scatter-gather list for DMA
pub struct DmaSgList {
    /// Mapped entries
    pub entries: Vec<DmaSgEntry>,
    /// Segment lengths (for unmapping)
    lengths: Vec<usize>,
    /// Direction for unmapping
    direction: DmaDirection,
}

impl DmaSgList {
    /// Get the number of entries
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Check if the list is empty
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Trait for devices that can perform DMA
pub trait DmaDevice {
    /// Get the DMA configuration for this device
    fn dma_config(&self) -> &DmaConfig;

    /// Get mutable DMA configuration
    fn dma_config_mut(&mut self) -> &mut DmaConfig;
}

/// Trait for pluggable DMA backends
///
/// Implementations:
/// - DirectDmaOps: dma_addr == phys_addr (MVP, for systems without IOMMU)
/// - IommuDmaOps: uses IOVA from IOMMU (future)
/// - SwiotlbDmaOps: bounce buffering for limited devices (future)
pub trait DmaOps: Send + Sync {
    /// Allocate coherent DMA memory with `gfp` (Linux dma_alloc_coherent's
    /// gfp: GFP_ATOMIC where the caller may not sleep)
    ///
    /// Returns memory that is always cache-coherent between CPU and device.
    /// Both CPU and device can access without explicit sync operations.
    fn alloc_coherent(
        &self,
        config: &DmaConfig,
        size: usize,
        align: usize,
        gfp: Gfp,
    ) -> Option<DmaCoherent>;

    /// Free coherent DMA memory
    fn free_coherent(&self, alloc: DmaCoherent);

    /// Map a single buffer for DMA
    ///
    /// Creates a streaming mapping for existing CPU memory.
    /// The CPU should not access the memory until unmapped (or synced).
    fn map_single(
        &self,
        config: &DmaConfig,
        cpu_addr: *const u8,
        size: usize,
        direction: DmaDirection,
    ) -> Option<DmaAddr>;

    /// Unmap a single buffer
    fn unmap_single(
        &self,
        config: &DmaConfig,
        dma_addr: DmaAddr,
        size: usize,
        direction: DmaDirection,
    );

    /// Map a scatter-gather list
    fn map_sg(
        &self,
        config: &DmaConfig,
        sg: &[(*const u8, usize)],
        direction: DmaDirection,
    ) -> Option<DmaSgList>;

    /// Unmap a scatter-gather list
    fn unmap_sg(&self, config: &DmaConfig, sg: DmaSgList);

    /// Sync buffer for CPU access (after device writes)
    ///
    /// Call this before CPU reads data that device wrote.
    fn sync_for_cpu(
        &self,
        config: &DmaConfig,
        dma_addr: DmaAddr,
        size: usize,
        direction: DmaDirection,
    );

    /// Sync buffer for device access (before device reads)
    ///
    /// Call this after CPU writes data that device will read.
    fn sync_for_device(
        &self,
        config: &DmaConfig,
        dma_addr: DmaAddr,
        size: usize,
        direction: DmaDirection,
    );

    /// Backend name for debugging
    fn name(&self) -> &'static str;
}

/// Direct DMA backend where dma_addr == phys_addr
///
/// Used on systems without IOMMU where physical addresses
/// are directly usable by devices. This is the common case
/// for x86 QEMU without vIOMMU.
pub struct DirectDmaOps {
    /// Reference to frame allocator
    frame_alloc: &'static FrameAllocator,
}

impl DirectDmaOps {
    /// Create a new direct DMA ops instance
    pub const fn new(frame_alloc: &'static FrameAllocator) -> Self {
        Self { frame_alloc }
    }

    /// Convert a CPU (direct-map or kernel image) address to physical.
    /// A kernel stack is neither (`mm::vmstack`), nor is a large heap
    /// block (`mm::vmalloc`): DMA buffers come from the slab heap or the
    /// frame allocator (Linux: no DMA from the stack with VMAP_STACK)
    fn cpu_to_phys(&self, cpu_addr: *const u8) -> u64 {
        assert!(
            !crate::mm::vmstack::contains(cpu_addr as u64),
            "DMA from a kernel stack: {:p}",
            cpu_addr
        );
        // vmalloc memory is not physically contiguous (Linux: no
        // dma_map_single of vmalloc addresses)
        assert!(
            !crate::mm::vmalloc::contains(cpu_addr as u64),
            "DMA from vmalloc memory: {:p}",
            cpu_addr
        );
        virt_to_phys(cpu_addr as u64)
    }

    /// Check if physical address fits within DMA mask
    fn check_mask(&self, phys: u64, mask: u64) -> bool {
        phys <= mask
    }
}

impl DmaOps for DirectDmaOps {
    fn alloc_coherent(
        &self,
        config: &DmaConfig,
        size: usize,
        _align: usize,
        gfp: Gfp,
    ) -> Option<DmaCoherent> {
        // Calculate number of frames needed
        let num_frames = size.div_ceil(FRAME_SIZE);

        // Multi-frame buffers must be physically contiguous: frames
        // allocated one by one are not, once memory has been freed
        if num_frames > 1 {
            let first_frame = self.frame_alloc.alloc_contig_gfp(num_frames, gfp)?;
            let last = first_frame + (num_frames * FRAME_SIZE) as u64 - 1;
            if !self.check_mask(last, config.coherent_dma_mask) {
                for i in 0..num_frames {
                    self.frame_alloc.free(first_frame + (i * FRAME_SIZE) as u64);
                }
                return None;
            }

            // Zero the memory (coherent memory should be zeroed)
            unsafe {
                core::ptr::write_bytes(phys_to_virt(first_frame), 0, size);
            }

            return Some(DmaCoherent {
                cpu_addr: phys_to_virt(first_frame),
                dma_addr: DmaAddr(first_frame),
                size,
            });
        }

        // Single frame allocation
        let phys = self.frame_alloc.alloc_gfp(gfp)?;

        // Check mask
        if !self.check_mask(phys, config.coherent_dma_mask) {
            self.frame_alloc.free(phys);
            return None;
        }

        // Zero the memory
        unsafe {
            core::ptr::write_bytes(phys_to_virt(phys), 0, size);
        }

        Some(DmaCoherent {
            cpu_addr: phys_to_virt(phys),
            dma_addr: DmaAddr(phys),
            size,
        })
    }

    fn free_coherent(&self, alloc: DmaCoherent) {
        let num_frames = alloc.size.div_ceil(FRAME_SIZE);
        for i in 0..num_frames {
            let frame = alloc.dma_addr.0 + (i * FRAME_SIZE) as u64;
            self.frame_alloc.free(frame);
        }
    }

    fn map_single(
        &self,
        config: &DmaConfig,
        cpu_addr: *const u8,
        size: usize,
        direction: DmaDirection,
    ) -> Option<DmaAddr> {
        let phys = self.cpu_to_phys(cpu_addr);

        // Check that entire buffer fits in mask
        let end_phys = phys + size as u64 - 1;
        if !self.check_mask(end_phys, config.dma_mask) {
            return None;
        }

        // The device sees what the CPU wrote, the CPU no stale lines
        CurrentArch::dma_map(cpu_addr, size, direction);

        // Direct mapping: DMA addr == physical addr
        Some(DmaAddr(phys))
    }

    fn unmap_single(
        &self,
        _config: &DmaConfig,
        dma_addr: DmaAddr,
        size: usize,
        direction: DmaDirection,
    ) {
        // The CPU sees what the device wrote
        CurrentArch::dma_unmap(phys_to_virt(dma_addr.0), size, direction);
    }

    fn map_sg(
        &self,
        config: &DmaConfig,
        sg: &[(*const u8, usize)],
        direction: DmaDirection,
    ) -> Option<DmaSgList> {
        let mut entries = Vec::with_capacity(sg.len());
        let mut lengths = Vec::with_capacity(sg.len());

        for &(cpu_addr, len) in sg {
            let dma_addr = self.map_single(config, cpu_addr, len, direction)?;
            entries.push(DmaSgEntry {
                dma_addr,
                length: len,
            });
            lengths.push(len);
        }

        Some(DmaSgList {
            entries,
            lengths,
            direction,
        })
    }

    fn unmap_sg(&self, config: &DmaConfig, sg: DmaSgList) {
        for (entry, &len) in sg.entries.iter().zip(sg.lengths.iter()) {
            self.unmap_single(config, entry.dma_addr, len, sg.direction);
        }
    }

    fn sync_for_cpu(
        &self,
        _config: &DmaConfig,
        dma_addr: DmaAddr,
        size: usize,
        direction: DmaDirection,
    ) {
        CurrentArch::dma_sync_for_cpu(phys_to_virt(dma_addr.0), size, direction);
    }

    fn sync_for_device(
        &self,
        _config: &DmaConfig,
        dma_addr: DmaAddr,
        size: usize,
        direction: DmaDirection,
    ) {
        CurrentArch::dma_sync_for_device(phys_to_virt(dma_addr.0), size, direction);
    }

    fn name(&self) -> &'static str {
        "direct"
    }
}

// ============================================================================
// Global DMA API
// ============================================================================

/// Global DMA operations backend
///
/// Set once at boot, then read lock-free: map/unmap are callable from
/// IRQ context (blk-mq dispatch and completion, doc/LOCKING.md 3.10)
static DMA_OPS: spin::Once<&'static dyn DmaOps> = spin::Once::new();

fn ops() -> Option<&'static dyn DmaOps> {
    DMA_OPS.get().copied()
}

/// Initialize the DMA subsystem with a backend
pub fn dma_init(ops: &'static dyn DmaOps) {
    DMA_OPS.call_once(|| ops);
    crate::printkln!("DMA: Initialized with {} backend", ops.name());
}

/// Allocate coherent DMA memory
///
/// Returns memory that is cache-coherent between CPU and device.
pub fn dma_alloc_coherent<D: DmaDevice>(dev: &D, size: usize) -> Option<DmaCoherent> {
    dma_alloc_coherent_aligned(dev, size, FRAME_SIZE)
}

/// Allocate coherent DMA memory with specific alignment
pub fn dma_alloc_coherent_aligned<D: DmaDevice>(
    dev: &D,
    size: usize,
    align: usize,
) -> Option<DmaCoherent> {
    ops()?.alloc_coherent(dev.dma_config(), size, align, Gfp::KERNEL)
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
pub fn dma_sync_for_cpu_raw(dma_addr: u64, size: usize, direction: DmaDirection) {
    if let Some(ops) = ops() {
        ops.sync_for_cpu(&DmaConfig::new_64bit(), DmaAddr(dma_addr), size, direction);
    }
}

/// Sync a raw DMA address range for device access before device reads.
pub fn dma_sync_for_device_raw(dma_addr: u64, size: usize, direction: DmaDirection) {
    if let Some(ops) = ops() {
        ops.sync_for_device(&DmaConfig::new_64bit(), DmaAddr(dma_addr), size, direction);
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
    ops()?
        .map_single(&cfg, cpu_addr, size, direction)
        .map(|a| a.as_u64())
}

/// Unmap a streaming DMA mapping previously created by [`dma_map_single_raw`].
pub fn dma_unmap_single_raw(dma_addr: u64, size: usize, direction: DmaDirection) {
    if let Some(ops) = ops() {
        ops.unmap_single(&DmaConfig::new_64bit(), DmaAddr(dma_addr), size, direction);
    }
}

/// Free coherent DMA memory
///
/// # Safety
/// The device no longer accesses the memory, and no CPU pointer into it
/// is used after this.
pub unsafe fn dma_free_coherent<D: DmaDevice>(_dev: &D, alloc: DmaCoherent) {
    if let Some(ops) = ops() {
        ops.free_coherent(alloc);
    }
}

/// Coherent DMA memory freed when dropped (Rust-for-Linux
/// dma::CoherentAllocation), for a driver whose ownership of the memory
/// outlives the device's use of it: a controller's rings and contexts,
/// dropped once the controller no longer addresses them (slot disabled,
/// command failed, controller halted)
///
/// # Invariants
/// `mem` came from `ops.alloc_coherent` and is freed once, by `drop`.
pub struct DmaBox {
    mem: core::mem::ManuallyDrop<DmaCoherent>,
    ops: &'static dyn DmaOps,
}

impl DmaBox {
    /// `size` bytes of zeroed coherent memory for `dev`
    pub fn alloc<D: DmaDevice>(dev: &D, size: usize) -> Option<Self> {
        Self::alloc_gfp(dev, size, Gfp::KERNEL)
    }

    /// `alloc` with `gfp` (GFP_ATOMIC under a spin lock)
    pub fn alloc_gfp<D: DmaDevice>(dev: &D, size: usize, gfp: Gfp) -> Option<Self> {
        Self::alloc_in(ops()?, dev.dma_config(), size, gfp)
    }

    /// `size` bytes from `ops`
    fn alloc_in(
        ops: &'static dyn DmaOps,
        config: &DmaConfig,
        size: usize,
        gfp: Gfp,
    ) -> Option<Self> {
        let mem = ops.alloc_coherent(config, size, FRAME_SIZE, gfp)?;
        // INVARIANT: allocated by `ops`, freed only by drop
        Some(Self {
            mem: core::mem::ManuallyDrop::new(mem),
            ops,
        })
    }
}

impl core::ops::Deref for DmaBox {
    type Target = DmaCoherent;

    #[inline]
    fn deref(&self) -> &DmaCoherent {
        &self.mem
    }
}

impl Drop for DmaBox {
    fn drop(&mut self) {
        // SAFETY: `mem` is never used again (dropping); taken once
        let mem = unsafe { core::mem::ManuallyDrop::take(&mut self.mem) };
        // Type invariant: `ops` allocated it
        self.ops.free_coherent(mem);
    }
}

/// Map a buffer for DMA
///
/// Creates a streaming DMA mapping. The CPU should not access the buffer
/// until unmapped or synced.
///
/// # Safety
/// `size` bytes at `cpu_addr` stay allocated, and are not otherwise
/// accessed against the device's direction, until `dma_unmap_single`.
pub unsafe fn dma_map_single<D: DmaDevice>(
    dev: &D,
    cpu_addr: *const u8,
    size: usize,
    direction: DmaDirection,
) -> Option<DmaAddr> {
    ops()?.map_single(dev.dma_config(), cpu_addr, size, direction)
}

/// Unmap a DMA buffer
pub fn dma_unmap_single<D: DmaDevice>(
    dev: &D,
    dma_addr: DmaAddr,
    size: usize,
    direction: DmaDirection,
) {
    if let Some(ops) = ops() {
        ops.unmap_single(dev.dma_config(), dma_addr, size, direction);
    }
}

/// Map a scatter-gather list
///
/// # Safety
/// As [`dma_map_single`] for each segment, until `dma_unmap_sg`.
pub unsafe fn dma_map_sg<D: DmaDevice>(
    dev: &D,
    sg: &[(*const u8, usize)],
    direction: DmaDirection,
) -> Option<DmaSgList> {
    ops()?.map_sg(dev.dma_config(), sg, direction)
}

/// Unmap a scatter-gather list
pub fn dma_unmap_sg<D: DmaDevice>(dev: &D, sg: DmaSgList) {
    if let Some(ops) = ops() {
        ops.unmap_sg(dev.dma_config(), sg);
    }
}

/// Check if a DMA mapping failed
pub fn dma_mapping_error(dma_addr: DmaAddr) -> bool {
    !dma_addr.is_valid()
}

/// Sync buffer for CPU access after device DMA
///
/// Call this before CPU reads data that device wrote.
pub fn dma_sync_single_for_cpu<D: DmaDevice>(
    dev: &D,
    dma_addr: DmaAddr,
    size: usize,
    direction: DmaDirection,
) {
    if let Some(ops) = ops() {
        ops.sync_for_cpu(dev.dma_config(), dma_addr, size, direction);
    }
}

/// Sync buffer for device access before DMA
///
/// Call this after CPU writes data that device will read.
pub fn dma_sync_single_for_device<D: DmaDevice>(
    dev: &D,
    dma_addr: DmaAddr,
    size: usize,
    direction: DmaDirection,
) {
    if let Some(ops) = ops() {
        ops.sync_for_device(dev.dma_config(), dma_addr, size, direction);
    }
}

// ============================================================================
// Alignment helpers for specific device types
// ============================================================================

/// Standard alignment requirements
pub mod align {
    /// xHCI TRB alignment (16 bytes)
    pub const XHCI_TRB: usize = 16;
    /// xHCI Command/Transfer Ring alignment (64 bytes)
    pub const XHCI_RING: usize = 64;
    /// xHCI Device Context alignment (64 bytes)
    pub const XHCI_CONTEXT: usize = 64;
    /// General page alignment (4KB)
    pub const PAGE: usize = 4096;
    /// AHCI Command List alignment (1KB)
    pub const AHCI_CMD_LIST: usize = 1024;
    /// AHCI FIS alignment (256 bytes)
    pub const AHCI_FIS: usize = 256;
    /// AHCI Command Table alignment (128 bytes)
    pub const AHCI_CMD_TABLE: usize = 128;
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::sync::atomic::{AtomicUsize, Ordering};

    /// Counts coherent allocations and frees (heap memory, leaked)
    struct CountOps {
        allocs: AtomicUsize,
        frees: AtomicUsize,
    }

    impl DmaOps for CountOps {
        fn alloc_coherent(
            &self,
            _: &DmaConfig,
            size: usize,
            _: usize,
            _: Gfp,
        ) -> Option<DmaCoherent> {
            self.allocs.fetch_add(1, Ordering::Relaxed);
            let mem = alloc::vec![0u8; size].leak();
            Some(DmaCoherent {
                cpu_addr: mem.as_mut_ptr(),
                dma_addr: DmaAddr(mem.as_ptr() as u64),
                size,
            })
        }
        fn free_coherent(&self, _: DmaCoherent) {
            self.frees.fetch_add(1, Ordering::Relaxed);
        }
        fn map_single(
            &self,
            _: &DmaConfig,
            _: *const u8,
            _: usize,
            _: DmaDirection,
        ) -> Option<DmaAddr> {
            None
        }
        fn unmap_single(&self, _: &DmaConfig, _: DmaAddr, _: usize, _: DmaDirection) {}
        fn map_sg(
            &self,
            _: &DmaConfig,
            _: &[(*const u8, usize)],
            _: DmaDirection,
        ) -> Option<DmaSgList> {
            None
        }
        fn unmap_sg(&self, _: &DmaConfig, _: DmaSgList) {}
        fn sync_for_cpu(&self, _: &DmaConfig, _: DmaAddr, _: usize, _: DmaDirection) {}
        fn sync_for_device(&self, _: &DmaConfig, _: DmaAddr, _: usize, _: DmaDirection) {}
        fn name(&self) -> &'static str {
            "count"
        }
    }

    #[test]
    fn dma_box_frees_on_drop() {
        static OPS: CountOps = CountOps {
            allocs: AtomicUsize::new(0),
            frees: AtomicUsize::new(0),
        };
        let b = DmaBox::alloc_in(&OPS, &DmaConfig::default(), 64, Gfp::ATOMIC).unwrap();
        assert_eq!(b.size(), 64);
        assert_eq!(OPS.frees.load(Ordering::Relaxed), 0);
        drop(b);
        assert_eq!(OPS.allocs.load(Ordering::Relaxed), 1);
        assert_eq!(OPS.frees.load(Ordering::Relaxed), 1);
    }
}
