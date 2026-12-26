//! Virtual memory allocator for loadable kernel modules (`MODULES_VADDR`).
//!
//! Allocates page-aligned regions inside `arch::paging::MODULES_VADDR..+MODULES_SIZE`
//! using the shared `mm::alloc::vmalloc::Map` bitmap, maps pages initially RW+NX for
//! section copying and relocation, and seals each region to strict W^X before
//! module `init()` executes (`TEXT` R+X + icache sync, `RODATA` R, `DATA` RW NX).
//!
//! Locking (doc/LOCKING.md 3.11 Modules):
//! - `AREA`: spin leaf (`sync::Spinlock<Map>`), bitmap updates only.
//! - `FLUSH`: sleeping `sync::Mutex<()>`, serializes lazy TLB purges.

use crate::arch::paging::{MODULES_SIZE, MODULES_VADDR};
use crate::arch::{CurrentArch, IoremapOps};
use crate::mm::alloc::page::OwnedFrame;
use crate::mm::alloc::vmalloc::Map;
use crate::mm::pgtable::ioremap::{vmap_page, vmap_set_prot, vunmap_page};
use crate::mm::pgtable::tlb::flush_tlb_kernel_range;
use crate::sync::Mutex as SleepMutex;
use crate::sync::Spinlock;
use crate::util::error::KernelError;

const PAGE_SIZE: u64 = 4096;
const PAGES: usize = (MODULES_SIZE / PAGE_SIZE) as usize;
const WORDS: usize = PAGES / 64;
const AREA_END: u64 = MODULES_VADDR + MODULES_SIZE;

static AREA: Spinlock<Map<WORDS>> = Spinlock::new(Map::new());
static FLUSH: SleepMutex<()> = SleepMutex::new(());

fn page_va(p: usize) -> u64 {
    MODULES_VADDR + p as u64 * PAGE_SIZE
}

fn va_page(va: u64) -> usize {
    ((va - MODULES_VADDR) / PAGE_SIZE) as usize
}

fn purge_dirty() {
    let _g = FLUSH.lock();
    let old = {
        let mut a = AREA.lock();
        if a.nr_dirty() == 0 {
            return;
        }
        a.begin_purge()
    };
    flush_tlb_kernel_range(MODULES_VADDR, AREA_END);
    AREA.lock().end_purge(old);
}

fn take_pages(n: usize) -> Result<u64, KernelError> {
    if let Some(p) = AREA.lock().take(n) {
        return Ok(page_va(p));
    }
    purge_dirty();
    AREA.lock()
        .take(n)
        .map(page_va)
        .ok_or(KernelError::OutOfMemory)
}

/// One page-aligned, guard-page-terminated W^X region of a loaded module.
pub struct ModRegion {
    base: u64,
    pages: usize,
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
        let base = take_pages(pages + 1)?;
        for i in 0..pages {
            let Some(frame) = crate::FRAME_ALLOCATOR.alloc_zeroed_frame() else {
                // SAFETY: unwind only the `i` pages mapped so far in this fresh region.
                unsafe { Self::unmap_and_free(base, i, pages + 1) };
                return Err(KernelError::OutOfMemory);
            };
            let va = base + i as u64 * PAGE_SIZE;
            // SAFETY: `va` is inside our freshly allocated unmapped module range
            // and `frame` is exclusively owned by this `ModRegion`.
            if let Err(e) = unsafe { vmap_page(va, frame.phys_u64()) } {
                // SAFETY: unwind the `i` pages mapped before this one (`frame` drops here).
                unsafe { Self::unmap_and_free(base, i, pages + 1) };
                return Err(e);
            }
            let _ = frame.into_raw_u64();
        }
        if CurrentArch::FLUSH_NEW {
            flush_tlb_kernel_range(base, base + pages as u64 * PAGE_SIZE);
        }
        Ok(Self { base, pages })
    }

    pub fn base(&self) -> u64 {
        self.base
    }

    pub fn size(&self) -> usize {
        self.pages * PAGE_SIZE as usize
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
            unsafe { vmap_set_prot(va, prot)? };
        }
        if exec {
            let ptr = core::ptr::with_exposed_provenance::<u8>(self.base as usize);
            CurrentArch::sync_icache(ptr, self.size());
        }
        flush_tlb_kernel_range(self.base, self.base + self.size() as u64);
        Ok(())
    }

    /// Unmap `mapped` pages, flush kernel TLBs on all CPUs, free their physical
    /// frames, and return `reserved` VA slots to the bitmap.
    ///
    /// # Safety
    /// Nothing may execute or reference `[base, base + mapped * PAGE_SIZE)`.
    unsafe fn unmap_and_free(base: u64, mapped: usize, reserved: usize) {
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
                // SAFETY: `pa` was allocated by `alloc_zeroed_frame`, just unmapped
                // by `vunmap_page`, and the kernel TLB range was flushed above.
                drop(unsafe { OwnedFrame::from_raw_u64(pa) });
            }
        }
        AREA.lock().put(va_page(base), reserved);
    }
}

impl Drop for ModRegion {
    fn drop(&mut self) {
        // SAFETY: `ModRegion` is only dropped after `mod->exit()` completes (or
        // on load failure before `init()` ran), when nothing references it.
        unsafe { Self::unmap_and_free(self.base, self.pages, self.pages + 1) };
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
