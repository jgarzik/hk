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
//! - dma_map_single / dma_unmap_single (and RAII [`DmaMapping`]) for streaming mappings
//! - dma_map_sg / dma_unmap_sg for scatter-gather lists
//! - [`DmaBox`] and [`DmaRing`] for owned coherent buffers and descriptor rings
//!   with bounds-checked volatile access
//!
//! A streaming mapping of a buffer the device does not reach goes through
//! a bounce buffer (`hw::swiotlb`): what the device wrote is in the
//! buffer only after the unmap or a sync for the CPU, and a mapping is at
//! most `dma_max_mapping_size_raw` bytes.

use alloc::vec::Vec;
use core::marker::PhantomData;
use core::mem::{ManuallyDrop, align_of, size_of};
use core::ptr::{NonNull, read_volatile, write_volatile};

use super::swiotlb;
use crate::arch::{CurrentArch, DmaSyncOps, barrier, phys_to_virt, virt_to_phys};
use crate::mm::frame_alloc::{FRAME_SIZE, FrameAllocator};
use crate::mm::page_alloc::Gfp;
use crate::util::pod::Pod;

/// DMA address type - what devices see
///
/// This is NOT always equal to physical address. With an IOMMU,
/// dma_addr may be an I/O virtual address (IOVA) that the IOMMU
/// translates to the actual physical address.
///
/// The inner value is private so drivers can only obtain a `DmaAddr` from
/// DMA allocation/mapping APIs or checked offset arithmetic on an existing
/// valid `DmaAddr`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(transparent)]
pub struct DmaAddr(u64);

impl DmaAddr {
    /// Invalid/error DMA address
    pub const INVALID: DmaAddr = DmaAddr(0);

    /// Check if this is a valid (non-zero) DMA address
    #[inline]
    pub const fn is_valid(self) -> bool {
        self.0 != 0
    }

    /// Raw u64 value for programming hardware registers
    #[inline]
    pub const fn raw(self) -> u64 {
        self.0
    }

    /// Alias for [`Self::raw`]
    #[inline]
    pub const fn as_u64(self) -> u64 {
        self.0
    }

    /// Checked byte-offset addition; returns `None` if `self` is invalid or overflows
    #[inline]
    pub const fn add(self, offset: u64) -> Option<Self> {
        if self.0 == 0 {
            return None;
        }
        match self.0.checked_add(offset) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }

    /// Checked `usize` byte-offset addition; returns `None` if `self` is invalid or overflows
    #[inline]
    pub const fn offset(self, bytes: usize) -> Option<Self> {
        self.add(bytes as u64)
    }

    /// Checked byte distance from `base` to `self`
    #[inline]
    pub const fn checked_sub(self, base: Self) -> Option<u64> {
        if self.0 == 0 || base.0 == 0 {
            return None;
        }
        self.0.checked_sub(base.0)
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

    /// Checked device address at `byte_off` inside this allocation
    #[inline]
    pub fn dma_addr_at(&self, byte_off: usize) -> Option<DmaAddr> {
        (byte_off < self.size)
            .then(|| self.dma_addr.offset(byte_off))
            .flatten()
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

    /// Volatile read of `T` at `byte_off` (panics if out of bounds or misaligned)
    #[inline]
    pub fn read_volatile<T: Pod>(&self, byte_off: usize) -> T {
        let sz = size_of::<T>();
        let addr = self.cpu_addr.addr().wrapping_add(byte_off);
        assert!(
            byte_off.checked_add(sz).is_some_and(|end| end <= self.size)
                && addr.is_multiple_of(align_of::<T>()),
            "DmaCoherent::read_volatile out of bounds or misaligned (off={byte_off:#x}, size={sz}, cap={:#x})",
            self.size
        );
        // SAFETY: bounds and alignment verified above; `T: Pod` accepts any bit pattern.
        unsafe { read_volatile(self.cpu_addr.add(byte_off).cast::<T>()) }
    }

    /// Volatile write of `T` at `byte_off` (panics if out of bounds or misaligned)
    #[inline]
    pub fn write_volatile<T: Pod>(&self, byte_off: usize, val: T) {
        let sz = size_of::<T>();
        let addr = self.cpu_addr.addr().wrapping_add(byte_off);
        assert!(
            byte_off.checked_add(sz).is_some_and(|end| end <= self.size)
                && addr.is_multiple_of(align_of::<T>()),
            "DmaCoherent::write_volatile out of bounds or misaligned (off={byte_off:#x}, size={sz}, cap={:#x})",
            self.size
        );
        // SAFETY: bounds and alignment verified above; `T: Pod` has no uninitialized bytes.
        unsafe { write_volatile(self.cpu_addr.add(byte_off).cast::<T>(), val) };
    }

    /// Volatile copy from `src` into `[byte_off, byte_off + src.len())`
    pub fn copy_from_slice(&self, byte_off: usize, src: &[u8]) {
        let len = src.len();
        assert!(
            byte_off
                .checked_add(len)
                .is_some_and(|end| end <= self.size),
            "DmaCoherent::copy_from_slice out of bounds (off={byte_off:#x}, len={len:#x}, cap={:#x})",
            self.size
        );
        let mut i = 0;
        let base = self.cpu_addr;
        while i < len && !(base.addr() + byte_off + i).is_multiple_of(8) {
            // SAFETY: `byte_off + i < self.size` verified above.
            unsafe { write_volatile(base.add(byte_off + i), src[i]) };
            i += 1;
        }
        while i + 8 <= len {
            let mut b = [0u8; 8];
            b.copy_from_slice(&src[i..i + 8]);
            // SAFETY: 8-byte aligned address within `self.size`.
            unsafe { write_volatile(base.add(byte_off + i).cast::<u64>(), u64::from_ne_bytes(b)) };
            i += 8;
        }
        while i < len {
            // SAFETY: `byte_off + i < self.size` verified above.
            unsafe { write_volatile(base.add(byte_off + i), src[i]) };
            i += 1;
        }
    }

    /// Volatile copy from `[byte_off, byte_off + dst.len())` into `dst`
    pub fn copy_to_slice(&self, byte_off: usize, dst: &mut [u8]) {
        let len = dst.len();
        assert!(
            byte_off
                .checked_add(len)
                .is_some_and(|end| end <= self.size),
            "DmaCoherent::copy_to_slice out of bounds (off={byte_off:#x}, len={len:#x}, cap={:#x})",
            self.size
        );
        let mut i = 0;
        let base = self.cpu_addr;
        while i < len && !(base.addr() + byte_off + i).is_multiple_of(8) {
            // SAFETY: `byte_off + i < self.size` verified above.
            dst[i] = unsafe { read_volatile(base.add(byte_off + i)) };
            i += 1;
        }
        while i + 8 <= len {
            // SAFETY: 8-byte aligned address within `self.size`.
            let word = unsafe { read_volatile(base.add(byte_off + i).cast::<u64>()) };
            dst[i..i + 8].copy_from_slice(&word.to_ne_bytes());
            i += 8;
        }
        while i < len {
            // SAFETY: `byte_off + i < self.size` verified above.
            dst[i] = unsafe { read_volatile(base.add(byte_off + i)) };
            i += 1;
        }
    }

    /// Volatile zero of `[byte_off, byte_off + len)`
    pub fn zero_range(&self, byte_off: usize, len: usize) {
        assert!(
            byte_off
                .checked_add(len)
                .is_some_and(|end| end <= self.size),
            "DmaCoherent::zero_range out of bounds (off={byte_off:#x}, len={len:#x}, cap={:#x})",
            self.size
        );
        let mut i = 0;
        let base = self.cpu_addr;
        while i < len && !(base.addr() + byte_off + i).is_multiple_of(8) {
            // SAFETY: `byte_off + i < self.size` verified above.
            unsafe { write_volatile(base.add(byte_off + i), 0u8) };
            i += 1;
        }
        while i + 8 <= len {
            // SAFETY: 8-byte aligned address within `self.size`.
            unsafe { write_volatile(base.add(byte_off + i).cast::<u64>(), 0u64) };
            i += 8;
        }
        while i < len {
            // SAFETY: `byte_off + i < self.size` verified above.
            unsafe { write_volatile(base.add(byte_off + i), 0u8) };
            i += 1;
        }
    }

    /// Get a slice view of the coherent memory
    ///
    /// # Safety
    /// Caller must ensure exclusive access (no concurrent device writes) and
    /// proper synchronization.
    pub unsafe fn as_slice(&self) -> &[u8] {
        // SAFETY: caller contract guarantees exclusive access to `[cpu_addr, cpu_addr + size)`.
        unsafe { core::slice::from_raw_parts(self.cpu_addr, self.size) }
    }

    /// Get a mutable slice view of the coherent memory
    ///
    /// # Safety
    /// Caller must ensure exclusive access (no concurrent device access) and
    /// proper synchronization.
    pub unsafe fn as_slice_mut(&mut self) -> &mut [u8] {
        // SAFETY: caller contract guarantees exclusive access to `[cpu_addr, cpu_addr + size)`.
        unsafe { core::slice::from_raw_parts_mut(self.cpu_addr, self.size) }
    }
}

// SAFETY: an owned allocation; safe `&self` accessors use bounds-checked
// volatile reads/writes (like `IoMem`), and raw pointer access is unsafe.
unsafe impl Send for DmaCoherent {}
// SAFETY: concurrent volatile reads/writes to distinct offsets are sound;
// higher-level device synchronization is the caller's responsibility.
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
    /// None if the device cannot reach it and there is no bounce buffer
    /// to be had now.
    ///
    /// # Safety
    /// [cpu_addr, cpu_addr + size) is allocated memory, and stays so, not
    /// accessed against `direction`, until `unmap_single`.
    unsafe fn map_single(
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
    ///
    /// # Safety
    /// As `map_single` for each segment, until `unmap_sg`.
    unsafe fn map_sg(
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

    /// Largest streaming mapping a device with this mask is sure to get
    /// (Linux dma_max_mapping_size)
    fn max_mapping_size(&self, config: &DmaConfig) -> usize;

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

    /// `n` contiguous frames (count 1 each) a device that addresses
    /// `mask` reaches (Linux __dma_direct_alloc_pages): from below 4GB if
    /// the mask says so (dma_direct_optimal_gfp_mask), and, for a mask
    /// between 32 and 64 bits, from there too if the frames found first
    /// are out of its reach
    fn alloc_frames(&self, mask: u64, n: usize, gfp: Gfp) -> Option<u64> {
        let mut gfp = if mask <= dma_mask::DMA_BIT_MASK_32 {
            gfp.with(Gfp::DMA32)
        } else {
            gfp
        };
        loop {
            let first = self.frame_alloc.alloc_contig_gfp(n, gfp)?;
            if self.check_mask(first + (n * FRAME_SIZE) as u64 - 1, mask) {
                return Some(first);
            }
            self.free_frames(first, n);
            if gfp.has(Gfp::DMA32) {
                return None;
            }
            gfp = gfp.with(Gfp::DMA32);
        }
    }

    fn free_frames(&self, first: u64, n: usize) {
        for i in 0..n {
            self.frame_alloc.free(first + (i * FRAME_SIZE) as u64);
        }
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
        if size == 0 || align > FRAME_SIZE {
            return None;
        }
        // Physically contiguous: frames allocated one by one are not,
        // once memory has been freed
        let phys = self.alloc_frames(config.coherent_dma_mask, size.div_ceil(FRAME_SIZE), gfp)?;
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
        self.free_frames(alloc.dma_addr.0, alloc.size.div_ceil(FRAME_SIZE));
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
        // Direct mapping: DMA addr == physical addr
        let phys = self.cpu_to_phys(cpu_addr);
        let last = phys.checked_add((size - 1) as u64)?;
        if !swiotlb::force_bounce() && self.check_mask(last, config.dma_mask) {
            // The device sees what the CPU wrote, the CPU no stale lines
            CurrentArch::dma_map(cpu_addr, size, direction);
            return Some(DmaAddr(phys));
        }
        // SAFETY: the caller's
        let addr = unsafe { swiotlb::map(phys, size, config.dma_mask) }?;
        CurrentArch::dma_map(phys_to_virt(addr), size, direction);
        Some(DmaAddr(addr))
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
        swiotlb::unmap(dma_addr.0, size, direction);
    }

    unsafe fn map_sg(
        &self,
        config: &DmaConfig,
        sg: &[(*const u8, usize)],
        direction: DmaDirection,
    ) -> Option<DmaSgList> {
        let mut entries: Vec<DmaSgEntry> = Vec::with_capacity(sg.len());
        let mut lengths: Vec<usize> = Vec::with_capacity(sg.len());

        for &(cpu_addr, len) in sg {
            // SAFETY: the caller's
            let Some(dma_addr) = (unsafe { self.map_single(config, cpu_addr, len, direction) })
            else {
                for (entry, &mapped_len) in entries.iter().zip(lengths.iter()) {
                    self.unmap_single(config, entry.dma_addr, mapped_len, direction);
                }
                return None;
            };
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
        swiotlb::sync_for_cpu(dma_addr.0, size, direction);
    }

    fn sync_for_device(
        &self,
        _config: &DmaConfig,
        dma_addr: DmaAddr,
        size: usize,
        direction: DmaDirection,
    ) {
        swiotlb::sync_for_device(dma_addr.0, size, direction);
        CurrentArch::dma_sync_for_device(phys_to_virt(dma_addr.0), size, direction);
    }

    fn max_mapping_size(&self, config: &DmaConfig) -> usize {
        swiotlb::max_mapping_size(config.dma_mask)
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

/// A 32-bit device gets coherent memory below 4GB, one page and several,
/// whatever RAM is free above, and its streaming mappings work: None, or
/// what failed
pub fn selftest() -> Option<&'static str> {
    const MASK: u64 = dma_mask::DMA_BIT_MASK_32;
    for size in [FRAME_SIZE, 5 * FRAME_SIZE] {
        let Some((va, addr)) = dma_alloc_coherent_raw(MASK, size, FRAME_SIZE, Gfp::KERNEL) else {
            return Some("dma32_coherent_alloc");
        };
        // SAFETY: just allocated with this size, and nobody else has it
        unsafe { dma_free_coherent_raw(va, addr, size) };
        if addr + size as u64 - 1 > MASK {
            return Some("dma32_coherent_mask");
        }
    }
    let frame = crate::FRAME_ALLOCATOR.alloc()?;
    let r = streaming_selftest(frame, MASK);
    crate::FRAME_ALLOCATOR.free(frame);
    r.err()
}

/// Map a part of `frame` (above 4GB if there is RAM there) for a device
/// that addresses `mask`, play the device, and find what it wrote
fn streaming_selftest(frame: u64, mask: u64) -> Result<(), &'static str> {
    const LEN: usize = 3000;
    let reachable = frame + FRAME_SIZE as u64 - 1 <= mask;
    if !reachable && !swiotlb::active() {
        // swiotlb=noforce
        return Ok(());
    }
    let buf = phys_to_virt(frame);
    let dir = DmaDirection::Bidirectional;
    // SAFETY: the frame is the caller's, and so ours until it is unmapped
    let addr = unsafe {
        buf.write_bytes(0x5a, FRAME_SIZE);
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
    dma_sync_for_cpu_raw(addr, 11, dir);
    // SAFETY: synced for the CPU
    let synced = unsafe { buf.add(110).read() } == 0xa5;
    // SAFETY: the device's again, as above
    unsafe { dev.add(LEN - 1).write(0xa6) };
    dma_unmap_single_raw(addr, LEN, dir);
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
    // SAFETY: the caller's
    unsafe { ops()?.map_single(&cfg, cpu_addr, size, direction) }.map(DmaAddr::raw)
}

/// Largest streaming mapping a device that addresses `dma_mask` is sure
/// to get (Linux dma_max_mapping_size): a driver's segment limit.
pub fn dma_max_mapping_size_raw(dma_mask: u64) -> usize {
    let cfg = DmaConfig {
        dma_mask,
        coherent_dma_mask: dma_mask,
    };
    ops().map_or(usize::MAX, |ops| ops.max_mapping_size(&cfg))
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
    mem: ManuallyDrop<DmaCoherent>,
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
            mem: ManuallyDrop::new(mem),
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
        let mem = unsafe { ManuallyDrop::take(&mut self.mem) };
        // Type invariant: `ops` allocated it
        self.ops.free_coherent(mem);
    }
}

/// Non-owning checked volatile view over a contiguous array of `T: Pod` in
/// coherent DMA memory (doc/UNSAFE.md rules 2 and 8).
///
/// Never hands out `&T` or `&mut T` into device-visible memory: every element
/// and sub-field access is bounds-checked, alignment-checked, and volatile.
///
/// # Invariants
/// `base` points to `len` properly aligned, valid, mapped `T` slots for the
/// lifetime of this view.
pub struct DmaRingView<T: Pod> {
    base: NonNull<T>,
    len: usize,
    _marker: PhantomData<T>,
}

impl<T: Pod> Clone for DmaRingView<T> {
    #[inline]
    fn clone(&self) -> Self {
        *self
    }
}

impl<T: Pod> Copy for DmaRingView<T> {}

// SAFETY: device-shared memory reached solely via volatile loads/stores;
// synchronization between CPUs is the owning driver's responsibility.
unsafe impl<T: Pod> Send for DmaRingView<T> {}
// SAFETY: as above.
unsafe impl<T: Pod> Sync for DmaRingView<T> {}

impl<T: Pod> DmaRingView<T> {
    /// Wrap `len` contiguous `T` slots starting at `base`.
    ///
    /// # Safety
    /// `[base, base.add(len))` must be properly aligned, live, coherent DMA
    /// (or test backing) memory for the entire lifetime of this view and any
    /// copies of it.
    #[inline]
    pub const unsafe fn from_raw_parts(base: NonNull<T>, len: usize) -> Self {
        // INVARIANT: upheld by caller contract.
        Self {
            base,
            len,
            _marker: PhantomData,
        }
    }

    /// Number of `T` entries in this view
    #[inline]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Whether this view has zero entries
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline]
    fn slot(&self, idx: usize) -> *mut T {
        assert!(
            idx < self.len,
            "DmaRingView: index {idx} out of bounds (len {})",
            self.len
        );
        // SAFETY: `idx < self.len` verified above; type invariant covers `len` slots.
        unsafe { self.base.as_ptr().add(idx) }
    }

    /// Volatile read of entry `idx` (panics if `idx >= self.len()`)
    #[inline]
    pub fn read(&self, idx: usize) -> T {
        // SAFETY: valid aligned slot inside the ring; `T: Pod` accepts any bit pattern.
        unsafe { read_volatile(self.slot(idx)) }
    }

    /// Checked volatile read of entry `idx`
    #[inline]
    pub fn try_read(&self, idx: usize) -> Option<T> {
        (idx < self.len).then(|| self.read(idx))
    }

    /// Volatile write of entry `idx` (panics if `idx >= self.len()`)
    #[inline]
    pub fn write(&self, idx: usize, val: T) {
        // SAFETY: valid aligned slot inside the ring; `T: Pod` has no padding.
        unsafe { write_volatile(self.slot(idx), val) };
    }

    /// Checked volatile write of entry `idx`
    #[inline]
    pub fn try_write(&self, idx: usize, val: T) -> bool {
        if idx < self.len {
            self.write(idx, val);
            true
        } else {
            false
        }
    }

    /// Volatile read of sub-field `F: Pod` at `byte_off` inside entry `idx`
    #[inline]
    pub fn read_field<F: Pod>(&self, idx: usize, byte_off: usize) -> F {
        let fsz = size_of::<F>();
        let tsz = size_of::<T>();
        let slot_ptr = self.slot(idx).cast::<u8>();
        let addr = slot_ptr.addr().wrapping_add(byte_off);
        assert!(
            byte_off.checked_add(fsz).is_some_and(|end| end <= tsz)
                && addr.is_multiple_of(align_of::<F>()),
            "DmaRingView::read_field invalid offset {byte_off:#x} (field size {fsz}, elem size {tsz})"
        );
        // SAFETY: `slot_ptr` is within the ring, `byte_off + fsz <= tsz`, aligned for `F`.
        unsafe { read_volatile(slot_ptr.add(byte_off).cast::<F>()) }
    }

    /// Volatile write of sub-field `F: Pod` at `byte_off` inside entry `idx`
    #[inline]
    pub fn write_field<F: Pod>(&self, idx: usize, byte_off: usize, val: F) {
        let fsz = size_of::<F>();
        let tsz = size_of::<T>();
        let slot_ptr = self.slot(idx).cast::<u8>();
        let addr = slot_ptr.addr().wrapping_add(byte_off);
        assert!(
            byte_off.checked_add(fsz).is_some_and(|end| end <= tsz)
                && addr.is_multiple_of(align_of::<F>()),
            "DmaRingView::write_field invalid offset {byte_off:#x} (field size {fsz}, elem size {tsz})"
        );
        // SAFETY: `slot_ptr` is within the ring, `byte_off + fsz <= tsz`, aligned for `F`.
        unsafe { write_volatile(slot_ptr.add(byte_off).cast::<F>(), val) };
    }

    /// Volatile zero of every entry in the ring
    pub fn clear(&self) {
        let zero = T::zeroed();
        for i in 0..self.len {
            self.write(i, zero);
        }
    }
}

/// Coherent DMA descriptor ring of `T: Pod` entries, freed on drop
/// (doc/UNSAFE.md rules 2 and 8).
///
/// All descriptor reads and writes are bounds-checked volatile operations;
/// no Rust reference (`&T` / `&mut T`) is ever formed into device memory.
///
/// # Invariants
/// `mem` is a zeroed coherent DMA allocation of at least `len * size_of::<T>()`
/// bytes, aligned to at least `align_of::<T>()`, with `len > 0` and
/// `size_of::<T>() > 0`.
pub struct DmaRing<T: Pod> {
    mem: DmaBox,
    len: usize,
    _marker: PhantomData<T>,
}

impl<T: Pod> DmaRing<T> {
    /// Allocate a zeroed coherent DMA ring of `len` descriptors for `dev`
    pub fn alloc<D: DmaDevice>(dev: &D, len: usize) -> Option<Self> {
        Self::alloc_gfp(dev, len, Gfp::KERNEL)
    }

    /// Allocate a zeroed coherent DMA ring of `len` descriptors with `gfp`
    pub fn alloc_gfp<D: DmaDevice>(dev: &D, len: usize, gfp: Gfp) -> Option<Self> {
        Self::alloc_in(ops()?, dev.dma_config(), len, gfp)
    }

    fn alloc_in(
        ops: &'static dyn DmaOps,
        config: &DmaConfig,
        len: usize,
        gfp: Gfp,
    ) -> Option<Self> {
        let elem = size_of::<T>();
        if len == 0 || elem == 0 || align_of::<T>() > FRAME_SIZE {
            return None;
        }
        let bytes = len.checked_mul(elem)?;
        let mem = DmaBox::alloc_in(ops, config, bytes, gfp)?;
        if !mem.cpu_addr().addr().is_multiple_of(align_of::<T>()) {
            return None;
        }
        // INVARIANT: `mem` holds `len * size_of::<T>()` aligned coherent bytes.
        Some(Self {
            mem,
            len,
            _marker: PhantomData,
        })
    }

    /// Number of descriptor slots in the ring
    #[inline]
    pub fn len(&self) -> usize {
        self.len
    }

    /// Whether the ring has zero entries (always false for constructed rings)
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Total byte length of the ring (`len * size_of::<T>()`)
    #[inline]
    pub fn byte_len(&self) -> usize {
        self.len * size_of::<T>()
    }

    /// Base DMA address of slot 0
    #[inline]
    pub fn dma_addr(&self) -> DmaAddr {
        self.mem.dma_addr()
    }

    /// Checked DMA address of slot `idx` (`None` if `idx >= self.len()`)
    #[inline]
    pub fn dma_addr_of(&self, idx: usize) -> Option<DmaAddr> {
        (idx < self.len)
            .then(|| self.mem.dma_addr().offset(idx * size_of::<T>()))
            .flatten()
    }

    /// Map a DMA address back to a slot index in this ring, if aligned and in range
    #[inline]
    pub fn index_of(&self, dma: DmaAddr) -> Option<usize> {
        self.index_of_raw(dma.raw())
    }

    /// Map a raw hardware-reported DMA address back to a slot index in this ring
    #[inline]
    pub fn index_of_raw(&self, raw_dma: u64) -> Option<usize> {
        let off = raw_dma.checked_sub(self.mem.dma_addr().raw())?;
        let elem = size_of::<T>() as u64;
        if !off.is_multiple_of(elem) {
            return None;
        }
        let idx = usize::try_from(off / elem).ok()?;
        (idx < self.len).then_some(idx)
    }

    /// Non-owning volatile view over all slots in this ring (private so callers
    /// cannot outlive `self` via the `Copy` view).
    #[inline]
    fn view(&self) -> DmaRingView<T> {
        let base = NonNull::new(self.mem.as_ptr::<T>()).expect("DmaRing non-null");
        // SAFETY: `self.mem` is live, aligned, and covers `self.len` entries (type invariant).
        unsafe { DmaRingView::from_raw_parts(base, self.len) }
    }

    /// Volatile read of descriptor `idx` (panics if out of bounds)
    #[inline]
    pub fn read(&self, idx: usize) -> T {
        self.view().read(idx)
    }

    /// Checked volatile read of descriptor `idx`
    #[inline]
    pub fn try_read(&self, idx: usize) -> Option<T> {
        self.view().try_read(idx)
    }

    /// Volatile write of descriptor `idx` (panics if out of bounds)
    #[inline]
    pub fn write(&self, idx: usize, val: T) {
        self.view().write(idx, val);
    }

    /// Checked volatile write of descriptor `idx`
    #[inline]
    pub fn try_write(&self, idx: usize, val: T) -> bool {
        self.view().try_write(idx, val)
    }

    /// Volatile read of sub-field `F: Pod` at `byte_off` inside descriptor `idx`
    #[inline]
    pub fn read_field<F: Pod>(&self, idx: usize, byte_off: usize) -> F {
        self.view().read_field(idx, byte_off)
    }

    /// Volatile write of sub-field `F: Pod` at `byte_off` inside descriptor `idx`
    #[inline]
    pub fn write_field<F: Pod>(&self, idx: usize, byte_off: usize, val: F) {
        self.view().write_field(idx, byte_off, val);
    }

    /// Volatile zero of every descriptor in the ring
    #[inline]
    pub fn clear(&self) {
        self.view().clear();
    }

    /// Order CPU descriptor writes before exposing them to the device (`dma_wmb`)
    #[inline]
    pub fn sync_for_device(&self) {
        barrier::dma_wmb();
    }

    /// Order CPU descriptor reads after observing device completion (`dma_rmb`)
    #[inline]
    pub fn sync_for_cpu(&self) {
        barrier::dma_rmb();
    }

    /// Full outer-shareable DMA barrier synchronizing ring visibility between CPU and device
    #[inline]
    pub fn sync(&self) {
        barrier::dma_wmb();
        barrier::dma_rmb();
    }
}

/// RAII streaming DMA mapping unmapped automatically on `Drop`
/// (Linux `dma_map_single` / `dma_unmap_single`).
///
/// # Invariants
/// `dma_addr` was returned by `ops.map_single` for `size` bytes with `direction`
/// and has not yet been unmapped.
#[must_use]
pub struct DmaMapping {
    config: DmaConfig,
    dma_addr: DmaAddr,
    size: usize,
    direction: DmaDirection,
    ops: &'static dyn DmaOps,
}

impl DmaMapping {
    /// Map `[cpu_addr, cpu_addr + size)` for streaming DMA on `dev`.
    ///
    /// # Safety
    /// `size` bytes at `cpu_addr` must stay allocated, physically contiguous,
    /// and not accessed against `direction` until this `DmaMapping` is dropped.
    pub unsafe fn map<D: DmaDevice>(
        dev: &D,
        cpu_addr: *const u8,
        size: usize,
        direction: DmaDirection,
    ) -> Option<Self> {
        // SAFETY: caller contract.
        unsafe { Self::map_in(ops()?, *dev.dma_config(), cpu_addr, size, direction) }
    }

    /// # Safety
    /// Same as [`Self::map`].
    unsafe fn map_in(
        ops: &'static dyn DmaOps,
        config: DmaConfig,
        cpu_addr: *const u8,
        size: usize,
        direction: DmaDirection,
    ) -> Option<Self> {
        // SAFETY: the caller's
        let dma_addr = unsafe { ops.map_single(&config, cpu_addr, size, direction) }?;
        // INVARIANT: mapped by `ops`, unmapped once in `Drop`.
        Some(Self {
            config,
            dma_addr,
            size,
            direction,
            ops,
        })
    }

    /// Mapped device DMA address
    #[inline]
    pub fn dma_addr(&self) -> DmaAddr {
        self.dma_addr
    }

    /// Mapped byte length
    #[inline]
    pub fn size(&self) -> usize {
        self.size
    }

    /// Transfer direction
    #[inline]
    pub fn direction(&self) -> DmaDirection {
        self.direction
    }

    /// Sync buffer for CPU reads after device DMA
    #[inline]
    pub fn sync_for_cpu(&self) {
        self.ops
            .sync_for_cpu(&self.config, self.dma_addr, self.size, self.direction);
    }

    /// Sync buffer for device reads after CPU writes
    #[inline]
    pub fn sync_for_device(&self) {
        self.ops
            .sync_for_device(&self.config, self.dma_addr, self.size, self.direction);
    }

    /// Explicitly unmap this streaming DMA mapping
    #[inline]
    pub fn unmap(self) {
        drop(self);
    }
}

impl Drop for DmaMapping {
    fn drop(&mut self) {
        // Type invariant: `self.ops` created this mapping; unmapped once here.
        self.ops
            .unmap_single(&self.config, self.dma_addr, self.size, self.direction);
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
    // SAFETY: the caller's
    unsafe { ops()?.map_single(dev.dma_config(), cpu_addr, size, direction) }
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
    // SAFETY: the caller's
    unsafe { ops()?.map_sg(dev.dma_config(), sg, direction) }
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
        assert!(
            DmaRing::<TestDesc>::alloc_in(&OPS, &DmaConfig::default(), 0, Gfp::KERNEL).is_none()
        );

        let ring =
            DmaRing::<TestDesc>::alloc_in(&OPS, &DmaConfig::default(), 8, Gfp::KERNEL).unwrap();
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
}
