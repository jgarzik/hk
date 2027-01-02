//! Virtual memory allocator for loadable kernel modules (`MODULES_VADDR`).
//!
//! Allocates page-aligned regions inside `arch::paging::MODULES_VADDR..+MODULES_SIZE`
//! using the shared `mm::alloc::vmalloc::LazyVmap` allocator, maps pages initially
//! RW+NX for section copying and relocation, and seals each region to strict W^X
//! before module `init()` executes (`TEXT` R+X + icache sync, `RODATA` R, `DATA` RW NX).
//!
//! Locking (doc/LOCKING.md 3.11 Modules):
//! - `VMAP` (`vmalloc::LazyVmap`): sleeping `flush` mutex serializing lazy TLB
//!   purges -> spin-leaf `map` bitmap lock (bitmap updates only).

use crate::arch::paging::{MODULES_SIZE, MODULES_VADDR};
use crate::arch::{CurrentArch, IoremapOps};
use crate::mm::PAGE_SIZE;
use crate::mm::alloc::folio::OwnedFrame;
use crate::mm::alloc::vmalloc::LazyVmap;
use crate::mm::pgtable::ioremap::{direct_map_set_prot, vmap_page, vmap_set_prot, vunmap_page};
use crate::mm::pgtable::tlb::flush_tlb_kernel_range;
use crate::util::error::KernelError;

const PAGES: usize = (MODULES_SIZE / PAGE_SIZE) as usize;
const WORDS: usize = PAGES / 64;

static VMAP: LazyVmap<WORDS> = LazyVmap::new(
    "module_mem",
    MODULES_VADDR,
    PAGE_SIZE,
    usize::MAX,
    false,
    false,
);

/// One page-aligned, guard-page-terminated W^X region of a loaded module.
pub struct ModRegion {
    base: u64,
    pages: usize,
    /// True once each frame's direct-map alias has been sealed read-only and
    /// must be restored to `PROT_KERNEL` before freeing the frames on unload.
    direct_ro: bool,
}

impl ModRegion {
    /// Allocate `bytes` (rounded up to 4 KiB pages, zeroed) plus a trailing
    /// unmapped guard page, initially mapped RW+NX for ELF loading.
    pub fn alloc_zeroed(bytes: usize) -> Result<Self, KernelError> {
        let pages = bytes.div_ceil(PAGE_SIZE as usize);
        if pages == 0 {
            return Err(KernelError::InvalidArgument);
        }
        // Reserve `pages + 1` so the trailing guard page stays unmapped.
        let base = VMAP.take_va(pages + 1).ok_or(KernelError::OutOfMemory)?;
        for i in 0..pages {
            let Some(frame) = crate::FRAME_ALLOCATOR.alloc_zeroed_frame() else {
                // SAFETY: unwind only the `i` pages mapped so far in this fresh region.
                unsafe { Self::unmap_and_free(base, i, pages + 1, false) };
                return Err(KernelError::OutOfMemory);
            };
            let va = base + i as u64 * PAGE_SIZE;
            // SAFETY: `va` is inside our freshly allocated unmapped module range
            // and `frame` is exclusively owned by this `ModRegion`.
            if let Err(e) = unsafe { vmap_page(va, frame.phys_u64()) } {
                // SAFETY: unwind the `i` pages mapped before this one (`frame` drops here).
                unsafe { Self::unmap_and_free(base, i, pages + 1, false) };
                return Err(e);
            }
            let _ = frame.into_raw_u64();
        }
        if CurrentArch::FLUSH_NEW {
            flush_tlb_kernel_range(base, base + pages as u64 * PAGE_SIZE);
        }
        Ok(Self {
            base,
            pages,
            direct_ro: false,
        })
    }

    pub fn base(&self) -> u64 {
        self.base
    }

    pub fn size(&self) -> usize {
        self.pages * PAGE_SIZE as usize
    }

    /// Number of pages whose direct-map alias this region has sealed read-only.
    pub fn direct_ro_page_count(&self) -> usize {
        if self.direct_ro { self.pages } else { 0 }
    }

    /// Append the physical addresses of all frames whose direct-map alias this
    /// region has sealed read-only. Caller must reserve capacity up front if
    /// calling under a spinlock.
    pub fn push_direct_ro_frames(&self, out: &mut alloc::vec::Vec<u64>) {
        if !self.direct_ro {
            return;
        }
        for i in 0..self.pages {
            let va = self.base + i as u64 * PAGE_SIZE;
            if let Some(pa) = crate::mm::pgtable::ioremap::vmap_phys(va) {
                out.push(pa);
            }
        }
    }

    /// Writable byte slice during module formation (before `seal_*`).
    ///
    /// # Safety
    /// Must only be called before sealing the region read-only (`seal_ro` or
    /// `seal_rox`), while no aliases to this region exist.
    pub unsafe fn as_mut_slice(&mut self) -> &mut [u8] {
        let ptr = core::ptr::with_exposed_provenance_mut::<u8>(self.base as usize);
        // SAFETY: `[base, base + size)` is mapped RW and owned exclusively by `self`.
        unsafe { core::slice::from_raw_parts_mut(ptr, self.size()) }
    }

    /// The region's bytes.
    ///
    /// # Safety
    /// Nothing writes the region while the slice lives: the module's code
    /// does not run yet, or the region is sealed.
    pub unsafe fn as_slice(&self) -> &[u8] {
        let ptr = core::ptr::with_exposed_provenance::<u8>(self.base as usize);
        // SAFETY: `[base, base + size)` is mapped and owned by `self`, and
        // not written during the borrow (the caller's contract)
        unsafe { core::slice::from_raw_parts(ptr, self.size()) }
    }

    /// Seal this region read-only and non-executable (`MOD_RODATA`).
    pub fn seal_ro(&mut self) -> Result<(), KernelError> {
        self.set_prot(CurrentArch::PROT_KERNEL_RO, false)
    }

    /// Seal this region read-only and executable (`MOD_TEXT`), syncing icache.
    pub fn seal_rox(&mut self) -> Result<(), KernelError> {
        self.set_prot(CurrentArch::PROT_KERNEL_ROX, true)
    }

    fn set_prot(&mut self, prot: u64, exec: bool) -> Result<(), KernelError> {
        for i in 0..self.pages {
            let va = self.base + i as u64 * PAGE_SIZE;
            // SAFETY: `va` is a mapped page exclusively owned by `self`.
            let pa = unsafe { vmap_set_prot(va, prot)? };
            // Seal the direct-map alias read-only (never executable) as well,
            // unwinding already-sealed pages if a block split fails (OOM).
            // SAFETY: `pa` is exclusively owned by `self` and page-aligned.
            if let Err(e) = unsafe { direct_map_set_prot(pa, CurrentArch::PROT_KERNEL_RO) } {
                for j in 0..=i {
                    let uva = self.base + j as u64 * PAGE_SIZE;
                    // SAFETY: restoring our own region's pages back to RW on unwind.
                    if let Ok(upa) = unsafe { vmap_set_prot(uva, CurrentArch::PROT_KERNEL) }
                        && j < i
                    {
                        // SAFETY: restoring previously sealed direct-map alias to RW.
                        let _ = unsafe { direct_map_set_prot(upa, CurrentArch::PROT_KERNEL) };
                    }
                }
                flush_tlb_kernel_range(self.base, self.base + (i + 1) as u64 * PAGE_SIZE);
                return Err(e);
            }
        }
        self.direct_ro = true;
        if exec {
            let ptr = core::ptr::with_exposed_provenance::<u8>(self.base as usize);
            CurrentArch::sync_icache(ptr, self.size());
        }
        flush_tlb_kernel_range(self.base, self.base + self.size() as u64);
        Ok(())
    }

    /// Unmap `mapped` pages, restore read-only direct-map aliases to RW, flush
    /// kernel TLBs on all CPUs, free their physical frames, and return
    /// `reserved` VA slots to the bitmap.
    ///
    /// # Safety
    /// Nothing may execute or reference `[base, base + mapped * PAGE_SIZE)`.
    unsafe fn unmap_and_free(base: u64, mapped: usize, reserved: usize, direct_ro: bool) {
        // Unmap and free in fixed stack batches (zero heap allocation so
        // `ModRegion::drop` never allocates GFP_KERNEL during teardown).
        const BATCH: usize = 64;
        let mut frames = [0u64; BATCH];
        let mut i = 0usize;
        while i < mapped {
            let chunk_start = base + i as u64 * PAGE_SIZE;
            let mut n = 0usize;
            while n < BATCH && i < mapped {
                let va = base + i as u64 * PAGE_SIZE;
                // SAFETY: caller guarantees no active references to this region.
                if let Some(pa) = unsafe { vunmap_page(va) } {
                    frames[n] = pa;
                    n += 1;
                }
                i += 1;
            }
            let chunk_end = base + i as u64 * PAGE_SIZE;
            flush_tlb_kernel_range(chunk_start, chunk_end);
            for &pa in &frames[..n] {
                if direct_ro {
                    // Restore the direct-map alias to writable before returning
                    // the frame to the allocator (Linux `set_memory_rw`).
                    // SAFETY: `pa` is still exclusively owned by `self` until
                    // `OwnedFrame` drops below.
                    let _ = unsafe { direct_map_set_prot(pa, CurrentArch::PROT_KERNEL) };
                }
                // SAFETY: `pa` was allocated by `alloc_zeroed_frame`, just unmapped
                // by `vunmap_page`, and the kernel TLB range was flushed above.
                drop(unsafe { OwnedFrame::from_raw_u64(pa) });
            }
        }
        VMAP.put_va(base, reserved);
    }
}

impl Drop for ModRegion {
    fn drop(&mut self) {
        // SAFETY: `ModRegion` is only dropped after `mod->exit()` completes (or
        // on load failure before `init()` ran), when nothing references it.
        unsafe { Self::unmap_and_free(self.base, self.pages, self.pages + 1, self.direct_ro) };
    }
}

/// Complete W^X memory layout of a loaded module.
pub struct ModMemory {
    pub text: Option<ModRegion>,
    pub rodata: Option<ModRegion>,
    pub data: Option<ModRegion>,
}

impl ModMemory {
    pub fn total_size(&self) -> usize {
        self.text.as_ref().map_or(0, ModRegion::size)
            + self.rodata.as_ref().map_or(0, ModRegion::size)
            + self.data.as_ref().map_or(0, ModRegion::size)
    }

    pub fn text_base(&self) -> u64 {
        self.text
            .as_ref()
            .map(ModRegion::base)
            .or_else(|| self.rodata.as_ref().map(ModRegion::base))
            .or_else(|| self.data.as_ref().map(ModRegion::base))
            .unwrap_or(0)
    }
}
