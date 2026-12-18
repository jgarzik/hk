//! Safe MMIO (`IoMem`/`IoRemap`) and coherent/streaming DMA wrappers for `.ko` modules.

use core::ptr::{NonNull, read_volatile, write_volatile};

use crate::drv_abi::{
    HK_DMA_BIDIRECTIONAL, HK_DMA_FROM_DEVICE, HK_DMA_TO_DEVICE, hk_dma_alloc_coherent,
    hk_dma_alloc_frame, hk_dma_free_coherent, hk_dma_free_frame, hk_dma_map_single, hk_dma_rmb,
    hk_dma_sync_for_cpu, hk_dma_sync_for_device, hk_dma_unmap_single, hk_dma_wmb, hk_ioremap,
    hk_iounmap, hk_phys_to_virt, hk_virt_to_phys, hk_wmb,
};

/// Standard page size (4 KiB).
pub const FRAME_SIZE: usize = 4096;

/// DMA address seen by devices.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(transparent)]
pub struct DmaAddr(pub u64);

impl DmaAddr {
    pub const INVALID: Self = Self(0);

    #[inline]
    pub fn as_u64(self) -> u64 {
        self.0
    }
}

/// DMA transfer direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DmaDirection {
    ToDevice,
    FromDevice,
    Bidirectional,
}

impl DmaDirection {
    #[inline]
    fn to_raw(self) -> u32 {
        match self {
            Self::ToDevice => HK_DMA_TO_DEVICE,
            Self::FromDevice => HK_DMA_FROM_DEVICE,
            Self::Bidirectional => HK_DMA_BIDIRECTIONAL,
        }
    }
}

/// Map a buffer for streaming DMA respecting `dma_mask`.
///
/// # Safety
/// `[cpu_addr, cpu_addr + size)` must stay allocated and not be accessed
/// against `dir` until [`dma_unmap_single`].
pub unsafe fn dma_map_single(
    dma_mask: u64,
    cpu_addr: *const u8,
    size: usize,
    dir: DmaDirection,
) -> Option<DmaAddr> {
    // SAFETY: caller contract.
    let addr = unsafe { hk_dma_map_single(dma_mask, cpu_addr, size, dir.to_raw()) };
    (addr != 0).then_some(DmaAddr(addr))
}

/// Unmap a streaming DMA mapping created by [`dma_map_single`].
pub fn dma_unmap_single(dma_addr: DmaAddr, size: usize, dir: DmaDirection) {
    // SAFETY: kernel unmap takes raw address/size/dir.
    unsafe { hk_dma_unmap_single(dma_addr.0, size, dir.to_raw()) };
}

/// DMA read memory barrier.
#[inline]
pub fn dma_rmb() {
    // SAFETY: memory barrier instruction.
    unsafe { hk_dma_rmb() };
}

/// DMA write memory barrier.
#[inline]
pub fn dma_wmb() {
    // SAFETY: memory barrier instruction.
    unsafe { hk_dma_wmb() };
}

/// Write memory barrier.
#[inline]
pub fn wmb() {
    // SAFETY: memory barrier instruction.
    unsafe { hk_wmb() };
}

/// Coherent DMA allocation (not freed on drop — use `DmaBox` for RAII ownership).
#[derive(Clone, Copy)]
pub struct DmaCoherent {
    cpu_addr: *mut u8,
    dma_addr: DmaAddr,
    size: usize,
}

// SAFETY: coherent DMA handle carries raw addresses synchronized by the owning driver.
unsafe impl Send for DmaCoherent {}
// SAFETY: same as Send.
unsafe impl Sync for DmaCoherent {}

impl DmaCoherent {
    #[inline]
    pub fn cpu_addr(&self) -> *mut u8 {
        self.cpu_addr
    }

    #[inline]
    pub fn dma_addr(&self) -> DmaAddr {
        self.dma_addr
    }

    #[inline]
    pub fn size(&self) -> usize {
        self.size
    }

    #[inline]
    pub fn as_ptr<T>(&self) -> *mut T {
        self.cpu_addr.cast::<T>()
    }

    /// Allocate zeroed coherent DMA memory respecting `dma_mask`.
    pub fn alloc(dma_mask: u64, size: usize, align: usize, atomic: bool) -> Option<Self> {
        let mut dma_addr = 0u64;
        // SAFETY: `dma_addr` is a valid writable local.
        let cpu_addr =
            unsafe { hk_dma_alloc_coherent(dma_mask, size, align, atomic, &raw mut dma_addr) };
        if cpu_addr.is_null() {
            return None;
        }
        Some(Self {
            cpu_addr,
            dma_addr: DmaAddr(dma_addr),
            size,
        })
    }

    /// Free this coherent allocation.
    ///
    /// # Safety
    /// No device or CPU pointer into this allocation may remain in use.
    pub unsafe fn free(self) {
        // SAFETY: caller contract.
        unsafe { hk_dma_free_coherent(self.cpu_addr, self.dma_addr.0, self.size) };
    }
}

/// RAII coherent DMA allocation freed on `Drop`.
pub struct DmaBox {
    mem: DmaCoherent,
}

impl DmaBox {
    pub fn alloc(dma_mask: u64, size: usize, atomic: bool) -> Option<Self> {
        DmaCoherent::alloc(dma_mask, size, FRAME_SIZE, atomic).map(|mem| Self { mem })
    }

    pub fn alloc_aligned(dma_mask: u64, size: usize, align: usize, atomic: bool) -> Option<Self> {
        DmaCoherent::alloc(dma_mask, size, align, atomic).map(|mem| Self { mem })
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
        // SAFETY: `DmaBox` exclusively owns `self.mem`.
        unsafe { self.mem.free() };
    }
}

/// Allocate one 4 KiB physical DMA frame (`None` on OOM).
pub fn alloc_dma_frame(atomic: bool) -> Option<u64> {
    // SAFETY: kernel export with no preconditions.
    let phys = unsafe { hk_dma_alloc_frame(atomic) };
    (phys != 0).then_some(phys)
}

/// Free a physical frame allocated by [`alloc_dma_frame`].
///
/// # Safety
/// `phys` must have been returned by [`alloc_dma_frame`] and no longer in use.
pub unsafe fn free_dma_frame(phys: u64) {
    // SAFETY: caller contract.
    unsafe { hk_dma_free_frame(phys) };
}

/// Translate physical address to kernel direct-map virtual address.
#[inline]
pub fn phys_to_virt(phys: u64) -> *mut u8 {
    // SAFETY: kernel export with no preconditions.
    unsafe { hk_phys_to_virt(phys) }
}

/// Translate kernel direct-map virtual address to physical address.
///
/// # Safety
/// `virt` must be a valid direct-map kernel virtual address.
#[inline]
pub unsafe fn virt_to_phys(virt: *const u8) -> u64 {
    // SAFETY: caller contract.
    unsafe { hk_virt_to_phys(virt) }
}

/// Sync DMA buffer for CPU reads after device DMA.
#[inline]
pub fn dma_sync_for_cpu(dma_addr: u64, size: usize, dir: DmaDirection) {
    // SAFETY: kernel export with no preconditions.
    unsafe { hk_dma_sync_for_cpu(dma_addr, size, dir.to_raw()) };
}

/// Sync DMA buffer for device reads after CPU writes.
#[inline]
pub fn dma_sync_for_device(dma_addr: u64, size: usize, dir: DmaDirection) {
    // SAFETY: kernel export with no preconditions.
    unsafe { hk_dma_sync_for_device(dma_addr, size, dir.to_raw()) };
}

/// Mapped MMIO register window (volatile accesses with bounds + alignment checks).
#[derive(Clone, Copy)]
pub struct IoMem {
    base: NonNull<u8>,
    len: usize,
}

// SAFETY: device registers accessed solely through volatile operations.
unsafe impl Send for IoMem {}
// SAFETY: same as Send.
unsafe impl Sync for IoMem {}

impl IoMem {
    /// Wrap an already-mapped MMIO window `[base, base + len)`.
    ///
    /// # Safety
    /// `[base, base + len)` must remain mapped device MMIO while this window exists.
    pub const unsafe fn new(base: NonNull<u8>, len: usize) -> Self {
        Self { base, len }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.len
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline]
    pub fn addr(&self) -> usize {
        self.base.as_ptr() as usize
    }

    #[inline]
    fn reg<T>(&self, off: usize) -> *mut T {
        let size = core::mem::size_of::<T>();
        let addr = self.base.as_ptr().addr().wrapping_add(off);
        assert!(
            addr.is_multiple_of(core::mem::align_of::<T>())
                && off.is_multiple_of(size)
                && off.checked_add(size).is_some_and(|e| e <= self.len),
            "IoMem: register {off:#x} (width {size}) out of bounds in {:#x}-byte window",
            self.len
        );
        // SAFETY: bounds and alignment verified above.
        unsafe { self.base.as_ptr().add(off) }.cast::<T>()
    }

    #[inline]
    pub fn read8(&self, off: usize) -> u8 {
        // SAFETY: aligned register inside checked window.
        unsafe { read_volatile(self.reg::<u8>(off)) }
    }

    #[inline]
    pub fn write8(&self, off: usize, v: u8) {
        // SAFETY: aligned register inside checked window.
        unsafe { write_volatile(self.reg::<u8>(off), v) };
    }

    #[inline]
    pub fn read16(&self, off: usize) -> u16 {
        // SAFETY: aligned register inside checked window.
        unsafe { read_volatile(self.reg::<u16>(off)) }
    }

    #[inline]
    pub fn write16(&self, off: usize, v: u16) {
        // SAFETY: aligned register inside checked window.
        unsafe { write_volatile(self.reg::<u16>(off), v) };
    }

    #[inline]
    pub fn read32(&self, off: usize) -> u32 {
        // SAFETY: aligned register inside checked window.
        unsafe { read_volatile(self.reg::<u32>(off)) }
    }

    #[inline]
    pub fn write32(&self, off: usize, v: u32) {
        // SAFETY: aligned register inside checked window.
        unsafe { write_volatile(self.reg::<u32>(off), v) };
    }

    #[inline]
    pub fn read64(&self, off: usize) -> u64 {
        // SAFETY: aligned register inside checked window.
        unsafe { read_volatile(self.reg::<u64>(off)) }
    }

    #[inline]
    pub fn write64(&self, off: usize, v: u64) {
        // SAFETY: aligned register inside checked window.
        unsafe { write_volatile(self.reg::<u64>(off), v) };
    }

    #[inline]
    pub fn try_read8(&self, off: usize) -> Option<u8> {
        (off < self.len).then(|| self.read8(off))
    }

    #[inline]
    pub fn try_read16(&self, off: usize) -> Option<u16> {
        let addr = self.base.as_ptr().addr().wrapping_add(off);
        (addr.is_multiple_of(2)
            && off.is_multiple_of(2)
            && off.checked_add(2).is_some_and(|e| e <= self.len))
        .then(|| self.read16(off))
    }

    #[inline]
    pub fn try_read32(&self, off: usize) -> Option<u32> {
        let addr = self.base.as_ptr().addr().wrapping_add(off);
        (addr.is_multiple_of(4)
            && off.is_multiple_of(4)
            && off.checked_add(4).is_some_and(|e| e <= self.len))
        .then(|| self.read32(off))
    }

    #[inline]
    pub fn try_write8(&self, off: usize, v: u8) -> bool {
        if off < self.len {
            self.write8(off, v);
            true
        } else {
            false
        }
    }

    #[inline]
    pub fn try_write16(&self, off: usize, v: u16) -> bool {
        let addr = self.base.as_ptr().addr().wrapping_add(off);
        if addr.is_multiple_of(2)
            && off.is_multiple_of(2)
            && off.checked_add(2).is_some_and(|e| e <= self.len)
        {
            self.write16(off, v);
            true
        } else {
            false
        }
    }

    #[inline]
    pub fn try_write32(&self, off: usize, v: u32) -> bool {
        let addr = self.base.as_ptr().addr().wrapping_add(off);
        if addr.is_multiple_of(4)
            && off.is_multiple_of(4)
            && off.checked_add(4).is_some_and(|e| e <= self.len)
        {
            self.write32(off, v);
            true
        } else {
            false
        }
    }

    /// Sub-window `[off, off + len)` inside this MMIO mapping.
    #[inline]
    pub fn sub(&self, off: usize, len: usize) -> Option<Self> {
        if off.checked_add(len).is_some_and(|end| end <= self.len) {
            // SAFETY: `[off, off + len)` lies inside `self`.
            let ptr = unsafe { self.base.as_ptr().add(off) };
            let base = NonNull::new(ptr)?;
            Some(Self { base, len })
        } else {
            None
        }
    }
}

/// Owning MMIO mapping (`ioremap` / `iounmap` on drop).
pub struct IoRemap {
    io: IoMem,
}

impl IoRemap {
    /// Map `len` bytes of MMIO at physical `phys`.
    ///
    /// # Safety
    /// `[phys, phys + len)` must be valid device MMIO memory.
    pub unsafe fn new(phys: u64, len: usize) -> Option<Self> {
        // SAFETY: caller contract.
        let p = unsafe { hk_ioremap(phys, len) };
        let base = NonNull::new(p)?;
        // SAFETY: `hk_ioremap` mapped `len` bytes; unmapped on `Drop`.
        let io = unsafe { IoMem::new(base, len) };
        Some(Self { io })
    }

    #[inline]
    pub fn as_iomem(&self) -> IoMem {
        self.io
    }
}

impl core::ops::Deref for IoRemap {
    type Target = IoMem;
    #[inline]
    fn deref(&self) -> &IoMem {
        &self.io
    }
}

impl Drop for IoRemap {
    fn drop(&mut self) {
        // SAFETY: `self.io` was created by `hk_ioremap` and is exclusively owned.
        unsafe { hk_iounmap(self.io.base.as_ptr(), self.io.len) };
    }
}
