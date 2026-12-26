//! Safe MMIO (`IoMem`/`IoRemap`) and coherent/streaming DMA wrappers for `.ko` modules.

use core::marker::PhantomData;
use core::mem::{align_of, size_of};
use core::ptr::{NonNull, read_volatile, write_volatile};
#[cfg(not(target_os = "none"))]
use core::sync::atomic::{Ordering, fence};

use crate::drv_abi::{
    HK_DMA_BIDIRECTIONAL, HK_DMA_FROM_DEVICE, HK_DMA_TO_DEVICE, hk_dma_alloc_frame,
    hk_dma_free_frame, hk_ioremap, hk_ioremap_wc, hk_iounmap, hk_phys_to_virt, hk_virt_to_phys,
};
#[cfg(not(test))]
use crate::drv_abi::{
    hk_dma_alloc_coherent, hk_dma_free_coherent, hk_dma_map_single, hk_dma_max_mapping_size,
    hk_dma_sync_for_cpu, hk_dma_sync_for_device, hk_dma_unmap_single,
};
#[cfg(target_os = "none")]
use crate::drv_abi::{hk_dma_rmb, hk_dma_wmb, hk_wmb};
pub use crate::pod::Pod;
use hk_abi::fs::PAGE_SIZE;

/// DMA address seen by devices.
///
/// The inner value is private so drivers can only obtain a `DmaAddr` from DMA
/// allocation/mapping APIs or checked offset arithmetic on a valid `DmaAddr`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(transparent)]
pub struct DmaAddr(u64);

impl DmaAddr {
    /// Invalid/error DMA address.
    pub const INVALID: Self = Self(0);

    /// An address the kernel mapped (`net::TxSkb`)
    pub(crate) const fn mapped(raw: u64) -> Self {
        Self(raw)
    }

    /// Whether this is a valid (non-zero) DMA address.
    #[inline]
    pub const fn is_valid(self) -> bool {
        self.0 != 0
    }

    /// Raw `u64` value for programming hardware registers.
    #[inline]
    pub const fn raw(self) -> u64 {
        self.0
    }

    /// Alias for [`Self::raw`].
    #[inline]
    pub const fn as_u64(self) -> u64 {
        self.0
    }

    /// Checked byte-offset addition; returns `None` if `self` is invalid or overflows.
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

    /// Checked `usize` byte-offset addition; returns `None` if `self` is invalid or overflows.
    #[inline]
    pub const fn offset(self, bytes: usize) -> Option<Self> {
        self.add(bytes as u64)
    }

    /// Checked byte distance from `base` to `self`.
    #[inline]
    pub const fn checked_sub(self, base: Self) -> Option<u64> {
        if self.0 == 0 || base.0 == 0 {
            return None;
        }
        self.0.checked_sub(base.0)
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
    #[cfg_attr(test, expect(dead_code))]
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
    if size == 0 {
        return None;
    }
    #[cfg(not(test))]
    {
        // SAFETY: caller contract.
        let addr = unsafe { hk_dma_map_single(dma_mask, cpu_addr, size, dir.to_raw()) };
        (addr != 0).then_some(DmaAddr(addr))
    }
    #[cfg(test)]
    {
        let _ = dir;
        let addr = cpu_addr as u64;
        (addr != 0 && addr.checked_add((size - 1) as u64)? <= dma_mask).then_some(DmaAddr(addr))
    }
}

/// Largest streaming mapping a device that addresses `dma_mask` is sure to
/// get (Linux dma_max_mapping_size): a driver's largest segment. Larger ones
/// may fail every time, as they do not fit a bounce buffer.
pub fn dma_max_mapping_size(dma_mask: u64) -> usize {
    #[cfg(not(test))]
    {
        // SAFETY: a lookup, no precondition.
        unsafe { hk_dma_max_mapping_size(dma_mask) }
    }
    #[cfg(test)]
    {
        let _ = dma_mask;
        usize::MAX
    }
}

/// Unmap a streaming DMA mapping created by [`dma_map_single`].
///
/// # Safety
/// `dma_addr` is what [`dma_map_single`] returned for `size` and `dir`,
/// not unmapped since, and the device is done with it.
pub unsafe fn dma_unmap_single(dma_addr: DmaAddr, size: usize, dir: DmaDirection) {
    #[cfg(not(test))]
    {
        // SAFETY: the caller's contract, which is the export's
        unsafe { hk_dma_unmap_single(dma_addr.0, size, dir.to_raw()) };
    }
    #[cfg(test)]
    {
        let _ = (dma_addr, size, dir);
    }
}

/// RAII streaming DMA mapping unmapped automatically on `Drop`
/// (Linux `dma_map_single` / `dma_unmap_single`).
///
/// # Invariants
/// `dma_addr` was returned by [`dma_map_single`] for `size` bytes with `dir`
/// and has not yet been unmapped.
#[must_use]
pub struct DmaMapping {
    dma_addr: DmaAddr,
    size: usize,
    dir: DmaDirection,
}

impl DmaMapping {
    /// Map `[cpu_addr, cpu_addr + size)` for streaming DMA respecting `dma_mask`.
    ///
    /// # Safety
    /// `[cpu_addr, cpu_addr + size)` must stay allocated, physically contiguous,
    /// and not accessed against `dir` until this mapping is dropped.
    pub unsafe fn map(
        dma_mask: u64,
        cpu_addr: *const u8,
        size: usize,
        dir: DmaDirection,
    ) -> Option<Self> {
        // SAFETY: caller contract.
        let dma_addr = unsafe { dma_map_single(dma_mask, cpu_addr, size, dir) }?;
        // INVARIANT: mapped by `dma_map_single`, unmapped once in `Drop`.
        Some(Self {
            dma_addr,
            size,
            dir,
        })
    }

    /// Mapped device DMA address.
    #[inline]
    pub const fn dma_addr(&self) -> DmaAddr {
        self.dma_addr
    }

    /// Mapped byte length.
    #[inline]
    pub const fn size(&self) -> usize {
        self.size
    }

    /// Transfer direction.
    #[inline]
    pub const fn direction(&self) -> DmaDirection {
        self.dir
    }

    /// Sync buffer for CPU reads after device DMA.
    ///
    /// # Safety
    /// The device is not writing the buffer.
    #[inline]
    pub unsafe fn sync_for_cpu(&self) {
        // SAFETY: a live mapping of `size` bytes made with `dir` (type
        // invariant); the device is idle on it (the caller's contract)
        unsafe { dma_sync_for_cpu(self.dma_addr, self.size, self.dir) };
    }

    /// Sync buffer for device reads after CPU writes.
    ///
    /// # Safety
    /// The CPU leaves the buffer alone until the next `sync_for_cpu`
    /// or the unmap.
    #[inline]
    pub unsafe fn sync_for_device(&self) {
        // SAFETY: a live mapping of `size` bytes made with `dir` (type
        // invariant); the buffer is the device's from here (the
        // caller's contract)
        unsafe { dma_sync_for_device(self.dma_addr, self.size, self.dir) };
    }

    /// Explicitly unmap this streaming DMA mapping.
    #[inline]
    pub fn unmap(self) {
        drop(self);
    }
}

impl Drop for DmaMapping {
    fn drop(&mut self) {
        // SAFETY: mapped by `dma_map_single` for `size` and `dir` and
        // unmapped only here (type invariant); `map`'s caller keeps the
        // device off the buffer once the mapping is dropped
        unsafe { dma_unmap_single(self.dma_addr, self.size, self.dir) };
    }
}

/// DMA read memory barrier.
#[inline]
pub fn dma_rmb() {
    #[cfg(target_os = "none")]
    // SAFETY: memory barrier instruction.
    unsafe {
        hk_dma_rmb()
    };
    #[cfg(not(target_os = "none"))]
    fence(Ordering::Acquire);
}

/// DMA write memory barrier.
#[inline]
pub fn dma_wmb() {
    #[cfg(target_os = "none")]
    // SAFETY: memory barrier instruction.
    unsafe {
        hk_dma_wmb()
    };
    #[cfg(not(target_os = "none"))]
    fence(Ordering::Release);
}

/// Write memory barrier.
#[inline]
pub fn wmb() {
    #[cfg(target_os = "none")]
    // SAFETY: memory barrier instruction.
    unsafe {
        hk_wmb()
    };
    #[cfg(not(target_os = "none"))]
    fence(Ordering::SeqCst);
}

/// Coherent DMA allocation (not freed on drop — use `DmaBox` for RAII ownership).
pub struct DmaCoherent {
    cpu_addr: *mut u8,
    dma_addr: DmaAddr,
    size: usize,
    #[cfg(test)]
    align: usize,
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

    /// Checked DMA address at `byte_off` inside this allocation.
    #[inline]
    pub fn dma_addr_at(&self, byte_off: usize) -> Option<DmaAddr> {
        (byte_off < self.size)
            .then(|| self.dma_addr.offset(byte_off))
            .flatten()
    }

    #[inline]
    pub fn size(&self) -> usize {
        self.size
    }

    #[inline]
    pub fn as_ptr<T>(&self) -> *mut T {
        self.cpu_addr.cast::<T>()
    }

    /// Volatile read of `T` at `byte_off` (panics if out of bounds or misaligned).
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

    /// Volatile write of `T` at `byte_off` (panics if out of bounds or misaligned).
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
        // SAFETY: bounds and alignment verified above; `T: Pod` has no padding.
        unsafe { write_volatile(self.cpu_addr.add(byte_off).cast::<T>(), val) };
    }

    /// Volatile copy from `src` into `[byte_off, byte_off + src.len())`.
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

    /// Volatile copy from `[byte_off, byte_off + dst.len())` into `dst`.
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

    /// Volatile zero of `[byte_off, byte_off + len)`.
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

    /// Allocate zeroed coherent DMA memory respecting `dma_mask`.
    pub fn alloc(dma_mask: u64, size: usize, align: usize, atomic: bool) -> Option<Self> {
        if size == 0 {
            return None;
        }
        #[cfg(not(test))]
        {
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
        #[cfg(test)]
        {
            let _ = (dma_mask, atomic);
            let align = align.max(16);
            let layout = core::alloc::Layout::from_size_align(size, align).ok()?;
            // SAFETY: non-zero aligned layout for host test backing.
            let cpu_addr = unsafe { alloc::alloc::alloc_zeroed(layout) };
            if cpu_addr.is_null() {
                return None;
            }
            Some(Self {
                cpu_addr,
                dma_addr: DmaAddr(cpu_addr as u64),
                size,
                align,
            })
        }
    }

    /// Free this coherent allocation.
    ///
    /// # Safety
    /// No device or CPU pointer into this allocation may remain in use.
    pub unsafe fn free(self) {
        #[cfg(not(test))]
        // SAFETY: caller contract.
        unsafe {
            hk_dma_free_coherent(self.cpu_addr, self.dma_addr.0, self.size);
        }
        #[cfg(test)]
        {
            let layout = core::alloc::Layout::from_size_align(self.size, self.align).unwrap();
            // SAFETY: matches `alloc_zeroed` in `Self::alloc`.
            unsafe { alloc::alloc::dealloc(self.cpu_addr, layout) };
        }
    }
}

/// RAII coherent DMA allocation freed on `Drop`.
pub struct DmaBox {
    mem: core::mem::ManuallyDrop<DmaCoherent>,
}

impl DmaBox {
    pub fn alloc(dma_mask: u64, size: usize, atomic: bool) -> Option<Self> {
        DmaCoherent::alloc(dma_mask, size, PAGE_SIZE, atomic).map(|mem| Self {
            mem: core::mem::ManuallyDrop::new(mem),
        })
    }

    pub fn alloc_aligned(dma_mask: u64, size: usize, align: usize, atomic: bool) -> Option<Self> {
        DmaCoherent::alloc(dma_mask, size, align, atomic).map(|mem| Self {
            mem: core::mem::ManuallyDrop::new(mem),
        })
    }

    /// Consume this box and return its raw `(cpu_addr, dma_addr, size)` parts
    /// without freeing (for transfer across a module FFI boundary).
    #[inline]
    pub fn into_raw(mut self) -> (*mut u8, DmaAddr, usize) {
        // SAFETY: `self` is immediately forgotten so `Drop` never frees `mem`.
        let mem = unsafe { core::mem::ManuallyDrop::take(&mut self.mem) };
        core::mem::forget(self);
        (mem.cpu_addr(), mem.dma_addr(), mem.size())
    }

    /// Reclaim a raw coherent allocation previously returned by [`Self::into_raw`]
    /// so it is freed when the returned `DmaBox` drops.
    ///
    /// # Safety
    /// `(cpu_addr, dma_addr, size)` must come from a live [`Self::into_raw`]
    /// (allocated with `PAGE_SIZE` alignment under host tests), no other owner
    /// may free it, and no device or CPU pointer into it may remain in use after
    /// drop.
    #[inline]
    pub unsafe fn from_raw(cpu_addr: *mut u8, dma_addr: u64, size: usize) -> Self {
        Self {
            mem: core::mem::ManuallyDrop::new(DmaCoherent {
                cpu_addr,
                dma_addr: DmaAddr(dma_addr),
                size,
                #[cfg(test)]
                align: PAGE_SIZE,
            }),
        }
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
        // SAFETY: `DmaBox` exclusively owns `self.mem` and `drop` runs once.
        let mem = unsafe { core::mem::ManuallyDrop::take(&mut self.mem) };
        // SAFETY: exclusive ownership transferred to `free`.
        unsafe { mem.free() };
    }
}

/// Non-owning checked volatile view over a contiguous array of `T: Pod` in
/// coherent DMA memory (doc/UNSAFE.md rules 2 and 8).
///
/// # Invariants
/// `base` points to `len` properly aligned, live `T` entries for the lifetime
/// of this view and all copies of it.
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
    /// `[base, base.add(len))` must be properly aligned, live coherent DMA
    /// (or test backing) memory for the lifetime of this view and any copies.
    #[inline]
    pub const unsafe fn from_raw_parts(base: NonNull<T>, len: usize) -> Self {
        // INVARIANT: caller contract.
        Self {
            base,
            len,
            _marker: PhantomData,
        }
    }

    /// Number of entries in this view.
    #[inline]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Whether this view has zero entries.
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

    /// Volatile read of entry `idx` (panics if out of bounds).
    #[inline]
    pub fn read(&self, idx: usize) -> T {
        // SAFETY: valid aligned slot inside the ring; `T: Pod` accepts any bit pattern.
        unsafe { read_volatile(self.slot(idx)) }
    }

    /// Checked volatile read of entry `idx`.
    #[inline]
    pub fn try_read(&self, idx: usize) -> Option<T> {
        (idx < self.len).then(|| self.read(idx))
    }

    /// Volatile write of entry `idx` (panics if out of bounds).
    #[inline]
    pub fn write(&self, idx: usize, val: T) {
        // SAFETY: valid aligned slot inside the ring; `T: Pod` has no padding.
        unsafe { write_volatile(self.slot(idx), val) };
    }

    /// Checked volatile write of entry `idx`.
    #[inline]
    pub fn try_write(&self, idx: usize, val: T) -> bool {
        if idx < self.len {
            self.write(idx, val);
            true
        } else {
            false
        }
    }

    /// Volatile read of sub-field `F: Pod` at `byte_off` inside entry `idx`.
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

    /// Volatile write of sub-field `F: Pod` at `byte_off` inside entry `idx`.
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

    /// Volatile zero of every entry in this view.
    pub fn clear(&self) {
        let zero = T::zeroed();
        for i in 0..self.len {
            self.write(i, zero);
        }
    }
}

/// Coherent DMA descriptor ring of `T: Pod` entries, freed on `Drop`.
///
/// Provides checked volatile whole-entry and sub-field reads/writes plus
/// typed DMA addressing (`dma_addr`, `dma_addr_of`, `index_of`) so drivers
/// never create `&T`/`&mut T` references into device-visible ring memory.
///
/// # Invariants
/// `mem` holds at least `len * size_of::<T>()` aligned coherent DMA bytes,
/// with `len > 0` and `size_of::<T>() > 0`.
pub struct DmaRing<T: Pod> {
    mem: DmaBox,
    len: usize,
    _marker: PhantomData<T>,
}

impl<T: Pod> DmaRing<T> {
    /// Allocate a zeroed coherent DMA ring of `len` descriptors respecting `dma_mask`.
    pub fn alloc(dma_mask: u64, len: usize, atomic: bool) -> Option<Self> {
        Self::alloc_aligned(dma_mask, len, PAGE_SIZE, atomic)
    }

    /// Allocate a zeroed coherent DMA ring of `len` descriptors with explicit alignment.
    pub fn alloc_aligned(dma_mask: u64, len: usize, align: usize, atomic: bool) -> Option<Self> {
        let elem = size_of::<T>();
        if len == 0 || elem == 0 || !align.is_power_of_two() || align < align_of::<T>() {
            return None;
        }
        let bytes = len.checked_mul(elem)?;
        let mem = DmaBox::alloc_aligned(dma_mask, bytes, align, atomic)?;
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

    /// Number of descriptor slots in the ring.
    #[inline]
    pub fn len(&self) -> usize {
        self.len
    }

    /// Whether the ring has zero entries (always false for allocated rings).
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Total byte size of the ring (`len * size_of::<T>()`).
    #[inline]
    pub fn byte_len(&self) -> usize {
        self.len * size_of::<T>()
    }

    /// Base DMA address of slot 0.
    #[inline]
    pub fn dma_addr(&self) -> DmaAddr {
        self.mem.dma_addr()
    }

    /// Checked DMA address of slot `idx` (`None` if `idx >= self.len()`).
    #[inline]
    pub fn dma_addr_of(&self, idx: usize) -> Option<DmaAddr> {
        (idx < self.len)
            .then(|| self.mem.dma_addr().offset(idx * size_of::<T>()))
            .flatten()
    }

    /// Map a `DmaAddr` back to a slot index in this ring, if aligned and in range.
    #[inline]
    pub fn index_of(&self, dma: DmaAddr) -> Option<usize> {
        self.index_of_raw(dma.raw())
    }

    /// Map a raw hardware-reported DMA address back to a slot index in this ring.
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

    /// Volatile read of descriptor `idx` (panics if out of bounds).
    #[inline]
    pub fn read(&self, idx: usize) -> T {
        self.view().read(idx)
    }

    /// Checked volatile read of descriptor `idx`.
    #[inline]
    pub fn try_read(&self, idx: usize) -> Option<T> {
        self.view().try_read(idx)
    }

    /// Volatile write of descriptor `idx` (panics if out of bounds).
    #[inline]
    pub fn write(&self, idx: usize, val: T) {
        self.view().write(idx, val);
    }

    /// Checked volatile write of descriptor `idx`.
    #[inline]
    pub fn try_write(&self, idx: usize, val: T) -> bool {
        self.view().try_write(idx, val)
    }

    /// Volatile read of sub-field `F: Pod` at `byte_off` inside descriptor `idx`.
    #[inline]
    pub fn read_field<F: Pod>(&self, idx: usize, byte_off: usize) -> F {
        self.view().read_field(idx, byte_off)
    }

    /// Volatile write of sub-field `F: Pod` at `byte_off` inside descriptor `idx`.
    #[inline]
    pub fn write_field<F: Pod>(&self, idx: usize, byte_off: usize, val: F) {
        self.view().write_field(idx, byte_off, val);
    }

    /// Volatile zero of every descriptor in the ring.
    #[inline]
    pub fn clear(&self) {
        self.view().clear();
    }

    /// Order CPU descriptor writes before exposing them to the device (`dma_wmb`).
    #[inline]
    pub fn sync_for_device(&self) {
        dma_wmb();
    }

    /// Order CPU descriptor reads after observing device completion (`dma_rmb`).
    #[inline]
    pub fn sync_for_cpu(&self) {
        dma_rmb();
    }

    /// Full outer-shareable DMA barrier synchronizing ring visibility between CPU and device.
    #[inline]
    pub fn sync(&self) {
        dma_wmb();
        dma_rmb();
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
///
/// # Safety
/// `[dma_addr, dma_addr + size)` lies within a live [`dma_map_single`]
/// mapping made with `dir`, and the device is not writing it.
#[inline]
pub unsafe fn dma_sync_for_cpu(dma_addr: DmaAddr, size: usize, dir: DmaDirection) {
    #[cfg(not(test))]
    // SAFETY: the caller's contract, which is the export's
    unsafe {
        hk_dma_sync_for_cpu(dma_addr.0, size, dir.to_raw());
    }
    #[cfg(test)]
    {
        let _ = (dma_addr, size, dir);
    }
}

/// Sync DMA buffer for device reads after CPU writes.
///
/// # Safety
/// `[dma_addr, dma_addr + size)` lies within a live [`dma_map_single`]
/// mapping made with `dir`, and the CPU leaves the buffer alone until
/// the next [`dma_sync_for_cpu`] or the unmap.
#[inline]
pub unsafe fn dma_sync_for_device(dma_addr: DmaAddr, size: usize, dir: DmaDirection) {
    #[cfg(not(test))]
    // SAFETY: the caller's contract, which is the export's
    unsafe {
        hk_dma_sync_for_device(dma_addr.0, size, dir.to_raw());
    }
    #[cfg(test)]
    {
        let _ = (dma_addr, size, dir);
    }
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

    /// Ordered volatile 8-bit read (Linux `readb`).
    #[inline]
    pub fn read8(&self, off: usize) -> u8 {
        // SAFETY: aligned register inside checked window.
        let v = unsafe { read_volatile(self.reg::<u8>(off)) };
        dma_rmb();
        v
    }

    /// Ordered volatile 8-bit write (Linux `writeb`).
    #[inline]
    pub fn write8(&self, off: usize, v: u8) {
        dma_wmb();
        // SAFETY: aligned register inside checked window.
        unsafe { write_volatile(self.reg::<u8>(off), v) };
    }

    /// Ordered volatile 16-bit read (Linux `readw`).
    #[inline]
    pub fn read16(&self, off: usize) -> u16 {
        // SAFETY: aligned register inside checked window.
        let v = unsafe { read_volatile(self.reg::<u16>(off)) };
        dma_rmb();
        v
    }

    /// Ordered volatile 16-bit write (Linux `writew`).
    #[inline]
    pub fn write16(&self, off: usize, v: u16) {
        dma_wmb();
        // SAFETY: aligned register inside checked window.
        unsafe { write_volatile(self.reg::<u16>(off), v) };
    }

    /// Ordered volatile 32-bit read (Linux `readl`).
    #[inline]
    pub fn read32(&self, off: usize) -> u32 {
        // SAFETY: aligned register inside checked window.
        let v = unsafe { read_volatile(self.reg::<u32>(off)) };
        dma_rmb();
        v
    }

    /// Ordered volatile 32-bit write (Linux `writel`).
    #[inline]
    pub fn write32(&self, off: usize, v: u32) {
        dma_wmb();
        // SAFETY: aligned register inside checked window.
        unsafe { write_volatile(self.reg::<u32>(off), v) };
    }

    /// Ordered volatile 64-bit read (Linux `readq`).
    #[inline]
    pub fn read64(&self, off: usize) -> u64 {
        // SAFETY: aligned register inside checked window.
        let v = unsafe { read_volatile(self.reg::<u64>(off)) };
        dma_rmb();
        v
    }

    /// Ordered volatile 64-bit write (Linux `writeq`).
    #[inline]
    pub fn write64(&self, off: usize, v: u64) {
        dma_wmb();
        // SAFETY: aligned register inside checked window.
        unsafe { write_volatile(self.reg::<u64>(off), v) };
    }

    /// Relaxed volatile 8-bit read (Linux `readb_relaxed`).
    #[inline]
    pub fn read8_relaxed(&self, off: usize) -> u8 {
        // SAFETY: aligned register inside checked window.
        unsafe { read_volatile(self.reg::<u8>(off)) }
    }

    /// Relaxed volatile 8-bit write (Linux `writeb_relaxed`).
    #[inline]
    pub fn write8_relaxed(&self, off: usize, v: u8) {
        // SAFETY: aligned register inside checked window.
        unsafe { write_volatile(self.reg::<u8>(off), v) };
    }

    /// Relaxed volatile 16-bit read (Linux `readw_relaxed`).
    #[inline]
    pub fn read16_relaxed(&self, off: usize) -> u16 {
        // SAFETY: aligned register inside checked window.
        unsafe { read_volatile(self.reg::<u16>(off)) }
    }

    /// Relaxed volatile 16-bit write (Linux `writew_relaxed`).
    #[inline]
    pub fn write16_relaxed(&self, off: usize, v: u16) {
        // SAFETY: aligned register inside checked window.
        unsafe { write_volatile(self.reg::<u16>(off), v) };
    }

    /// Relaxed volatile 32-bit read (Linux `readl_relaxed`).
    #[inline]
    pub fn read32_relaxed(&self, off: usize) -> u32 {
        // SAFETY: aligned register inside checked window.
        unsafe { read_volatile(self.reg::<u32>(off)) }
    }

    /// Relaxed volatile 32-bit write (Linux `writel_relaxed`).
    #[inline]
    pub fn write32_relaxed(&self, off: usize, v: u32) {
        // SAFETY: aligned register inside checked window.
        unsafe { write_volatile(self.reg::<u32>(off), v) };
    }

    /// Relaxed volatile 64-bit read (Linux `readq_relaxed`).
    #[inline]
    pub fn read64_relaxed(&self, off: usize) -> u64 {
        // SAFETY: aligned register inside checked window.
        unsafe { read_volatile(self.reg::<u64>(off)) }
    }

    /// Relaxed volatile 64-bit write (Linux `writeq_relaxed`).
    #[inline]
    pub fn write64_relaxed(&self, off: usize, v: u64) {
        // SAFETY: aligned register inside checked window.
        unsafe { write_volatile(self.reg::<u64>(off), v) };
    }

    #[inline]
    fn check_reg<T>(&self, off: usize) -> bool {
        let size = core::mem::size_of::<T>();
        let addr = self.base.as_ptr().addr().wrapping_add(off);
        addr.is_multiple_of(core::mem::align_of::<T>())
            && off.is_multiple_of(size)
            && off.checked_add(size).is_some_and(|e| e <= self.len)
    }

    #[inline]
    pub fn try_read8(&self, off: usize) -> Option<u8> {
        self.check_reg::<u8>(off).then(|| self.read8(off))
    }

    #[inline]
    pub fn try_read16(&self, off: usize) -> Option<u16> {
        self.check_reg::<u16>(off).then(|| self.read16(off))
    }

    #[inline]
    pub fn try_read32(&self, off: usize) -> Option<u32> {
        self.check_reg::<u32>(off).then(|| self.read32(off))
    }

    #[inline]
    pub fn try_read64(&self, off: usize) -> Option<u64> {
        self.check_reg::<u64>(off).then(|| self.read64(off))
    }

    #[inline]
    pub fn try_write8(&self, off: usize, v: u8) -> bool {
        if self.check_reg::<u8>(off) {
            self.write8(off, v);
            true
        } else {
            false
        }
    }

    #[inline]
    pub fn try_write16(&self, off: usize, v: u16) -> bool {
        if self.check_reg::<u16>(off) {
            self.write16(off, v);
            true
        } else {
            false
        }
    }

    #[inline]
    pub fn try_write32(&self, off: usize, v: u32) -> bool {
        if self.check_reg::<u32>(off) {
            self.write32(off, v);
            true
        } else {
            false
        }
    }

    #[inline]
    pub fn try_write64(&self, off: usize, v: u64) -> bool {
        if self.check_reg::<u64>(off) {
            self.write64(off, v);
            true
        } else {
            false
        }
    }

    #[inline]
    pub fn try_read8_relaxed(&self, off: usize) -> Option<u8> {
        self.check_reg::<u8>(off).then(|| self.read8_relaxed(off))
    }

    #[inline]
    pub fn try_read16_relaxed(&self, off: usize) -> Option<u16> {
        self.check_reg::<u16>(off).then(|| self.read16_relaxed(off))
    }

    #[inline]
    pub fn try_read32_relaxed(&self, off: usize) -> Option<u32> {
        self.check_reg::<u32>(off).then(|| self.read32_relaxed(off))
    }

    #[inline]
    pub fn try_read64_relaxed(&self, off: usize) -> Option<u64> {
        self.check_reg::<u64>(off).then(|| self.read64_relaxed(off))
    }

    #[inline]
    pub fn try_write8_relaxed(&self, off: usize, v: u8) -> bool {
        if self.check_reg::<u8>(off) {
            self.write8_relaxed(off, v);
            true
        } else {
            false
        }
    }

    #[inline]
    pub fn try_write16_relaxed(&self, off: usize, v: u16) -> bool {
        if self.check_reg::<u16>(off) {
            self.write16_relaxed(off, v);
            true
        } else {
            false
        }
    }

    #[inline]
    pub fn try_write32_relaxed(&self, off: usize, v: u32) -> bool {
        if self.check_reg::<u32>(off) {
            self.write32_relaxed(off, v);
            true
        } else {
            false
        }
    }

    #[inline]
    pub fn try_write64_relaxed(&self, off: usize, v: u64) -> bool {
        if self.check_reg::<u64>(off) {
            self.write64_relaxed(off, v);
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

    #[inline]
    fn check_range(&self, off: usize, len: usize) {
        assert!(
            off.checked_add(len).is_some_and(|end| end <= self.len),
            "IoMem: range {off:#x}..+{len:#x} outside a {:#x}-byte window",
            self.len
        );
    }

    /// Bulk volatile copy from MMIO `[off, off + dst.len())` into `dst`
    /// (Linux `memcpy_fromio`), using aligned 64-bit transfers where possible.
    pub fn copy_from(&self, off: usize, dst: &mut [u8]) {
        let len = dst.len();
        self.check_range(off, len);
        let mut i = 0;
        let base = self.base.as_ptr();
        while i < len && !(base.addr() + off + i).is_multiple_of(8) {
            // SAFETY: `off + i < self.len` verified by `check_range`.
            dst[i] = unsafe { read_volatile(base.add(off + i)) };
            i += 1;
        }
        while i + 8 <= len {
            // SAFETY: 8-byte aligned address inside `[off, off + len)`.
            let word = unsafe { read_volatile(base.add(off + i).cast::<u64>()) };
            dst[i..i + 8].copy_from_slice(&word.to_ne_bytes());
            i += 8;
        }
        while i < len {
            // SAFETY: `off + i < self.len` verified by `check_range`.
            dst[i] = unsafe { read_volatile(base.add(off + i)) };
            i += 1;
        }
    }

    /// Bulk volatile copy from `src` into MMIO `[off, off + src.len())`
    /// (Linux `memcpy_toio`), using aligned 64-bit transfers where possible.
    pub fn copy_to(&self, off: usize, src: &[u8]) {
        let len = src.len();
        self.check_range(off, len);
        let mut i = 0;
        let base = self.base.as_ptr();
        while i < len && !(base.addr() + off + i).is_multiple_of(8) {
            // SAFETY: `off + i < self.len` verified by `check_range`.
            unsafe { write_volatile(base.add(off + i), src[i]) };
            i += 1;
        }
        while i + 8 <= len {
            let mut b = [0u8; 8];
            b.copy_from_slice(&src[i..i + 8]);
            // SAFETY: 8-byte aligned address inside `[off, off + len)`.
            unsafe { write_volatile(base.add(off + i).cast::<u64>(), u64::from_ne_bytes(b)) };
            i += 8;
        }
        while i < len {
            // SAFETY: `off + i < self.len` verified by `check_range`.
            unsafe { write_volatile(base.add(off + i), src[i]) };
            i += 1;
        }
    }

    /// Bulk volatile byte fill over MMIO `[off, off + len)` (Linux `memset_io`).
    pub fn memset(&self, off: usize, val: u8, len: usize) {
        self.check_range(off, len);
        let word = u64::from_ne_bytes([val; 8]);
        let mut i = 0;
        let base = self.base.as_ptr();
        while i < len && !(base.addr() + off + i).is_multiple_of(8) {
            // SAFETY: `off + i < self.len` verified by `check_range`.
            unsafe { write_volatile(base.add(off + i), val) };
            i += 1;
        }
        while i + 8 <= len {
            // SAFETY: 8-byte aligned address inside `[off, off + len)`.
            unsafe { write_volatile(base.add(off + i).cast::<u64>(), word) };
            i += 8;
        }
        while i < len {
            // SAFETY: `off + i < self.len` verified by `check_range`.
            unsafe { write_volatile(base.add(off + i), val) };
            i += 1;
        }
    }
}

/// Owning MMIO mapping (`ioremap` / `ioremap_wc`, `iounmap` on drop).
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

    /// Map `len` bytes of write-combining MMIO/framebuffer memory at physical
    /// `phys` (Linux `ioremap_wc`).
    ///
    /// # Safety
    /// `[phys, phys + len)` must be valid device/framebuffer memory supporting
    /// write-combining.
    pub unsafe fn new_wc(phys: u64, len: usize) -> Option<Self> {
        // SAFETY: caller contract.
        let p = unsafe { hk_ioremap_wc(phys, len) };
        let base = NonNull::new(p)?;
        // SAFETY: `hk_ioremap_wc` mapped `len` bytes; unmapped on `Drop`.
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pod::FromBytes;
    use core::mem::offset_of;

    #[repr(C)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct Desc {
        addr: u64,
        len: u32,
        flags: u16,
        status: u16,
    }
    crate::pod!(Desc {
        addr,
        len,
        flags,
        status
    });

    #[test]
    fn dma_addr_and_ring_roundtrip() {
        assert!(!DmaAddr::INVALID.is_valid());
        assert_eq!(DmaAddr::INVALID.raw(), 0);
        assert_eq!(DmaAddr::INVALID.add(16), None);
        assert_eq!(DmaAddr::INVALID.offset(8), None);
        assert_eq!(DmaAddr::INVALID.checked_sub(DmaAddr(0x1000)), None);

        let a = DmaAddr(0x1000);
        assert!(a.is_valid());
        assert_eq!(a.raw(), 0x1000);
        assert_eq!(a.as_u64(), 0x1000);
        assert_eq!(a.add(0x40), Some(DmaAddr(0x1040)));
        assert_eq!(a.offset(0x80), Some(DmaAddr(0x1080)));
        assert_eq!(DmaAddr(0x1080).checked_sub(a), Some(0x80));
        assert_eq!(a.checked_sub(DmaAddr(0x1080)), None);
        assert_eq!(DmaAddr(u64::MAX).add(1), None);

        assert!(DmaRing::<Desc>::alloc(u64::MAX, 0, false).is_none());
        let ring = DmaRing::<Desc>::alloc(u64::MAX, 16, false).unwrap();
        assert_eq!(ring.len(), 16);
        assert!(!ring.is_empty());
        assert_eq!(ring.byte_len(), 256);
        assert!(ring.dma_addr().is_valid());
        assert_eq!(ring.dma_addr_of(0), Some(ring.dma_addr()));
        assert_eq!(ring.dma_addr_of(7), ring.dma_addr().offset(7 * 16));
        assert_eq!(ring.dma_addr_of(16), None);
        assert_eq!(ring.index_of(ring.dma_addr_of(11).unwrap()), Some(11));
        assert_eq!(ring.index_of_raw(ring.dma_addr().raw() + 2), None);
        assert_eq!(ring.index_of_raw(ring.dma_addr().raw() + 256), None);

        let d = Desc {
            addr: 0x1234_5678,
            len: 1024,
            flags: 3,
            status: 0,
        };
        ring.write(4, d);
        assert_eq!(ring.read(4), d);
        assert_eq!(ring.try_read(16), None);
        assert!(!ring.try_write(16, d));
        ring.write_field::<u16>(4, offset_of!(Desc, status), 0x8001);
        assert_eq!(ring.read_field::<u16>(4, offset_of!(Desc, status)), 0x8001);
        ring.sync_for_device();
        ring.sync_for_cpu();
        ring.sync();

        ring.clear();
        assert_eq!(ring.read(4), Desc::zeroed());
    }

    #[test]
    fn dma_box_copy_and_streaming_mapping() {
        let b = DmaBox::alloc(u64::MAX, 64, false).unwrap();
        assert_eq!(b.size(), 64);
        assert_eq!(b.dma_addr_at(0), Some(b.dma_addr()));
        assert_eq!(b.dma_addr_at(63), b.dma_addr().offset(63));
        assert_eq!(b.dma_addr_at(64), None);
        let src: [u8; 19] = core::array::from_fn(|i| (i as u8).wrapping_mul(3).wrapping_add(7));
        b.copy_from_slice(5, &src);
        let mut dst = [0u8; 19];
        b.copy_to_slice(5, &mut dst);
        assert_eq!(dst, src);
        b.write_volatile::<u64>(40, 0x0102_0304_0506_0708);
        assert_eq!(b.read_volatile::<u64>(40), 0x0102_0304_0506_0708);
        b.zero_range(5, 19);
        b.copy_to_slice(5, &mut dst);
        assert_eq!(dst, [0u8; 19]);

        let stack_buf = [0xAAu8; 16];
        // SAFETY: `stack_buf` stays alive until `m` is dropped.
        let m =
            unsafe { DmaMapping::map(u64::MAX, stack_buf.as_ptr(), 16, DmaDirection::ToDevice) }
                .unwrap();
        assert!(m.dma_addr().is_valid());
        assert_eq!(m.size(), 16);
        assert_eq!(m.direction(), DmaDirection::ToDevice);
        // SAFETY: `m` is an active mapping of `stack_buf`, which is still live.
        unsafe {
            m.sync_for_device();
            m.sync_for_cpu();
        }
        m.unmap();
    }

    #[test]
    fn iomem_ordered_and_relaxed() {
        let mut backing = [0u64; 4];
        let ptr = backing.as_mut_ptr().cast::<u8>();
        let len = core::mem::size_of_val(&backing);
        // SAFETY: `backing` is 8-byte aligned and lives for the duration of this test.
        let io = unsafe { IoMem::new(NonNull::new(ptr).unwrap(), len) };

        io.write8(1, 0x11);
        assert_eq!(io.read8(1), 0x11);
        io.write8_relaxed(2, 0x22);
        assert_eq!(io.read8_relaxed(2), 0x22);

        io.write16(4, 0x3344);
        assert_eq!(io.read16(4), 0x3344);
        io.write16_relaxed(6, 0x5566);
        assert_eq!(io.read16_relaxed(6), 0x5566);

        io.write32(8, 0xAABB_CCDD);
        assert_eq!(io.read32(8), 0xAABB_CCDD);
        io.write32_relaxed(12, 0xEEFF_0011);
        assert_eq!(io.read32_relaxed(12), 0xEEFF_0011);

        io.write64(16, 0x1122_3344_5566_7788);
        assert_eq!(io.read64(16), 0x1122_3344_5566_7788);
        io.write64_relaxed(24, 0x8877_6655_4433_2211);
        assert_eq!(io.read64_relaxed(24), 0x8877_6655_4433_2211);

        assert_eq!(io.try_read64_relaxed(28), None);
        assert!(!io.try_write32_relaxed(10, 0));
    }

    #[test]
    fn iomem_bulk_copy_and_memset() {
        let mut backing = [0u64; 8];
        let ptr = backing.as_mut_ptr().cast::<u8>();
        let len = core::mem::size_of_val(&backing);
        // SAFETY: `backing` is 8-byte aligned and lives for the duration of this test.
        let io = unsafe { IoMem::new(NonNull::new(ptr).unwrap(), len) };

        // Unaligned start (off=3) and length (27 bytes) crossing 8-byte boundaries.
        let src: [u8; 27] = core::array::from_fn(|i| (i as u8).wrapping_mul(11).wrapping_add(5));
        io.copy_to(3, &src);
        let mut dst = [0u8; 27];
        io.copy_from(3, &mut dst);
        assert_eq!(dst, src);

        io.memset(5, 0xA5, 21);
        io.copy_from(3, &mut dst);
        assert_eq!(dst[0], src[0]);
        assert_eq!(dst[1], src[1]);
        assert!(dst[2..23].iter().all(|&b| b == 0xA5));
        assert_eq!(dst[23..], src[23..]);
    }
}
