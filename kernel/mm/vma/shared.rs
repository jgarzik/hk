//! Kernel pages that user space maps too (Linux io_uring's
//! io_mapped_region, inserted into user mappings by vm_insert_pages)
//!
//! A [`SharedRegion`] is physically contiguous zeroed frames, reached
//! by the kernel through the direct map and by user space through the
//! mappings that fault its pages in (each mapping holds a reference per
//! page, so a frame outlives the region while a mapping still has it).
//! User space may write any of it at any time, so the kernel never
//! makes a Rust reference to its bytes: words it shares with user space
//! are atomics, and records are copied in and out with volatile
//! accesses, each field read exactly once into the copy (doc/UNSAFE.md
//! rule 8). A [`PgVec`] is several such regions mapped back to back
//! (AF_PACKET rings).

use core::sync::atomic::{AtomicU32, AtomicU64};

use crate::FRAME_ALLOCATOR;
use crate::util::error::KernelError;
use crate::util::pod::{FromBytes, IntoBytes};

use super::PAGE_SIZE;

/// Zeroed frames shared with user space: physically contiguous, or
/// (a ring block too large for that, `new_pg_vec`) virtually
/// contiguous in the vmalloc area
///
/// # Invariants
/// Without `vm`: `phys` is the first of `pages` contiguous RAM frames
/// from `alloc_contig`, zeroed when made, each holding one reference
/// owned by the region (dropped in `Drop`). With `vm`: its `pages`
/// zeroed frames, mapped contiguously at its base, each with the
/// reference it owns (`VmUser`), and `phys` unused.
pub struct SharedRegion {
    phys: u64,
    pages: usize,
    vm: Option<crate::mm::alloc::vmalloc::VmUser>,
}

impl SharedRegion {
    /// Room for `bytes` bytes, whole pages, zeroed; ENOMEM (Linux
    /// io_region_allocate_pages, physically contiguous)
    pub fn new(bytes: usize) -> Result<Self, KernelError> {
        let pages = bytes.div_ceil(PAGE_SIZE as usize).max(1);
        let phys = FRAME_ALLOCATOR
            .alloc_contig(pages)
            .ok_or(KernelError::OutOfMemory)?;
        for i in 0..pages {
            // SAFETY: a fresh frame of ours, not yet shared
            unsafe {
                crate::mm::alloc::page::clear_page(crate::mm::PhysAddr::new(
                    phys + i as u64 * PAGE_SIZE,
                ))
            };
        }
        // INVARIANT: contiguous fresh frames, zeroed, one reference each
        Ok(Self {
            phys,
            pages,
            vm: None,
        })
    }

    /// A ring block of `bytes` (Linux alloc_one_pg_vec_page): physically
    /// contiguous when the buddy allocator has it (__get_free_pages),
    /// else vmalloc'ed pages (vzalloc), else ENOMEM; thread context
    pub fn new_pg_vec(bytes: usize) -> Result<Self, KernelError> {
        if let Ok(r) = Self::new(bytes) {
            return Ok(r);
        }
        let pages = bytes.div_ceil(PAGE_SIZE as usize).max(1);
        let vm = crate::mm::alloc::vmalloc::VmUser::new(pages).ok_or(KernelError::OutOfMemory)?;
        // INVARIANT: the VmUser's zeroed, mapped frames
        Ok(Self {
            phys: 0,
            pages,
            vm: Some(vm),
        })
    }

    /// Its size in pages
    pub fn pages(&self) -> usize {
        self.pages
    }

    /// Its size in bytes
    pub fn len(&self) -> usize {
        self.pages * PAGE_SIZE as usize
    }

    /// True if zero bytes (always false for constructed regions)
    #[expect(dead_code, reason = "paired with len()")]
    pub fn is_empty(&self) -> bool {
        self.pages == 0
    }

    /// Base kernel virtual address of the contiguous mapping
    pub fn as_ptr(&self) -> *mut u8 {
        match &self.vm {
            Some(vm) => vm.base(),
            None => crate::arch::phys_to_virt(self.phys),
        }
    }

    /// Physical address of page `i` without altering its refcount (for DMA SG tables)
    pub fn frame(&self, i: usize) -> Option<u64> {
        if i >= self.pages {
            return None;
        }
        match &self.vm {
            Some(vm) => vm.frame(i),
            None => Some(self.phys + (i as u64) * PAGE_SIZE),
        }
    }

    /// Coalesced `(phys_addr, byte_len)` scatter-gather runs covering all pages.
    pub fn sg_runs(&self) -> Result<alloc::vec::Vec<(u64, u32)>, KernelError> {
        let mut runs: alloc::vec::Vec<(u64, u32)> = alloc::vec::Vec::new();
        for i in 0..self.pages {
            let pa = self.frame(i).ok_or(KernelError::InvalidArgument)?;
            let page_u32 = PAGE_SIZE as u32;
            if let Some((last_pa, last_len)) = runs.last_mut()
                && last_pa.checked_add(u64::from(*last_len)) == Some(pa)
                && let Some(new_len) = last_len.checked_add(page_u32)
            {
                *last_len = new_len;
                continue;
            }
            runs.try_reserve(1).map_err(|_| KernelError::OutOfMemory)?;
            runs.push((pa, page_u32));
        }
        Ok(runs)
    }

    /// Page `i` for a user mapping, with a reference taken for its PTE;
    /// None past the end
    pub fn map_page(&self, i: u64) -> Option<u64> {
        if i >= self.pages as u64 {
            return None;
        }
        let phys = match &self.vm {
            Some(vm) => vm.frame(i as usize)?,
            None => self.phys + i * PAGE_SIZE,
        };
        // The region's own reference keeps the count above zero
        let held = FRAME_ALLOCATOR.incref(phys);
        debug_assert!(held, "shared region page without a reference");
        Some(phys)
    }
}

// SAFETY: `SharedRegion` owns RAM frames dedicated to user/kernel shared
// buffers (rings, DRM dumb buffers), and `map_page` increments each frame's
// refcount before handing its physical address out for a PTE.
unsafe impl crate::fs::DriverPages for SharedRegion {
    fn page(&self, idx: u64) -> Option<u64> {
        self.map_page(idx)
    }
}

impl SharedRegion {
    /// The address of `size` bytes at `off`, aligned for `align`
    fn ptr(&self, off: usize, size: usize, align: usize) -> *mut u8 {
        assert!(
            off.checked_add(size).is_some_and(|e| e <= self.len()) && off.is_multiple_of(align),
            "shared region access out of bounds"
        );
        // In bounds of the frames, contiguous in the direct map or the
        // vmalloc area (type invariant), checked above
        match &self.vm {
            Some(vm) => vm.base().wrapping_add(off),
            None => crate::arch::phys_to_virt(self.phys).wrapping_add(off),
        }
    }

    /// The 32-bit word at byte `off` (4-aligned, in bounds: asserted),
    /// shared with user space
    pub fn word(&self, off: usize) -> &AtomicU32 {
        let p = self.ptr(off, 4, 4).cast::<AtomicU32>();
        // SAFETY: in bounds and aligned (checked); frames of the region,
        // which lives as long as the reference; an atomic tolerates the
        // other side's concurrent accesses
        unsafe { &*p }
    }

    /// The 64-bit word at byte `off` (8-aligned, in bounds: asserted),
    /// shared with user space (an `unsigned long` status word)
    pub fn word64(&self, off: usize) -> &AtomicU64 {
        let p = self.ptr(off, 8, 8).cast::<AtomicU64>();
        // SAFETY: as in `word`
        unsafe { &*p }
    }

    /// A copy of the `T` at byte `off` (aligned for `T`, in bounds:
    /// asserted), read once
    pub fn read<T: FromBytes>(&self, off: usize) -> T {
        let p = self.ptr(off, size_of::<T>(), align_of::<T>()).cast::<T>();
        // SAFETY: in bounds and aligned (checked), the region's frames;
        // a volatile read takes the bytes as they are, any of them a
        // valid T (FromBytes)
        unsafe { p.read_volatile() }
    }

    /// Store `v` at byte `off` (aligned for `T`, in bounds: asserted)
    pub fn write<T: IntoBytes>(&self, off: usize, v: T) {
        let p = self.ptr(off, size_of::<T>(), align_of::<T>()).cast::<T>();
        // SAFETY: in bounds and aligned (checked), the region's frames,
        // to which no Rust reference exists (module docs)
        unsafe { p.write_volatile(v) }
    }

    /// Copy `src` to byte `off` (in bounds: asserted), byte by byte
    /// volatile (Linux skb_copy_bits into a ring frame)
    pub fn copy_in(&self, off: usize, src: &[u8]) {
        let p = self.ptr(off, src.len(), 1);
        for (i, b) in src.iter().enumerate() {
            // SAFETY: byte `i` of the `src.len()` bytes checked in
            // bounds, the region's frames, never referenced (module docs)
            unsafe { p.add(i).write_volatile(*b) };
        }
    }

    /// Copy `dst.len()` bytes at `off` (in bounds: asserted) out, each
    /// read once (Linux tpacket_fill_skb taking a TX ring frame)
    pub fn copy_out(&self, off: usize, dst: &mut [u8]) {
        let p = self.ptr(off, dst.len(), 1);
        for (i, b) in dst.iter_mut().enumerate() {
            // SAFETY: as in `copy_in`; any byte is a valid u8
            *b = unsafe { p.add(i).read_volatile() };
        }
    }

    /// Zero `len` bytes at `off` (in bounds: asserted)
    pub fn zero(&self, off: usize, len: usize) {
        let p = self.ptr(off, len, 1);
        for i in 0..len {
            // SAFETY: as in `copy_in`
            unsafe { p.add(i).write_volatile(0) };
        }
    }
}

/// Equal blocks shared with user space, each physically contiguous,
/// the blocks not contiguous with each other (Linux af_packet's pg_vec
/// from alloc_pg_vec: tp_block_nr blocks of tp_block_size bytes, which
/// packet_mmap maps back to back)
pub struct PgVec {
    blocks: alloc::vec::Vec<SharedRegion>,
    /// Pages per block (Linux pg_vec_pages)
    block_pages: usize,
}

impl PgVec {
    /// `nr` zeroed blocks of `block_size` bytes (a non-zero multiple of
    /// the page size: asserted); ENOMEM (Linux alloc_pg_vec)
    pub fn new(nr: usize, block_size: usize) -> Result<Self, KernelError> {
        assert!(
            block_size != 0 && block_size.is_multiple_of(PAGE_SIZE as usize),
            "pg_vec block size"
        );
        let mut blocks = crate::util::kmem::KVec::try_with_capacity(nr)?;
        for _ in 0..nr {
            blocks.try_push(SharedRegion::new_pg_vec(block_size)?)?;
        }
        Ok(Self {
            blocks: blocks.into_vec(),
            block_pages: block_size / PAGE_SIZE as usize,
        })
    }

    /// Block `i` (panics past the end)
    pub fn block(&self, i: usize) -> &SharedRegion {
        &self.blocks[i]
    }

    /// Number of blocks (Linux pg_vec_len)
    pub fn len(&self) -> usize {
        self.blocks.len()
    }

    /// No blocks
    #[expect(dead_code, reason = "paired with len()")]
    pub fn is_empty(&self) -> bool {
        self.blocks.is_empty()
    }

    /// Size in pages, all blocks
    pub fn pages(&self) -> usize {
        self.blocks.len() * self.block_pages
    }

    /// Page `i` of the blocks laid back to back, with a reference taken
    /// for its PTE (Linux packet_mmap's vm_insert_page loop); None past
    /// the end
    pub fn map_page(&self, i: u64) -> Option<u64> {
        let b = self
            .blocks
            .get(usize::try_from(i).ok()? / self.block_pages)?;
        b.map_page(i % self.block_pages as u64)
    }
}

impl Drop for SharedRegion {
    fn drop(&mut self) {
        // A vmalloc'ed region's frames go with its `VmUser`
        if self.vm.is_some() {
            return;
        }
        for i in 0..self.pages {
            // A page still mapped keeps its frame until it is unmapped
            FRAME_ALLOCATOR.decref(self.phys + i as u64 * PAGE_SIZE);
        }
    }
}
