//! AArch64 cache maintenance operations
//!
//! These functions are required for DMA on ARM where the cache is not
//! hardware-coherent with device DMA like it is on x86.
//!
//! ARM requires explicit cache maintenance:
//! - Before DMA from device (FromDevice): Invalidate cache so CPU reads fresh data
//! - Before DMA to device (ToDevice): Clean cache so device sees CPU writes

use core::arch::asm;

use crate::mm::dma::DmaDirection;

/// Minimum D-cache line size in bytes from `CTR_EL0.DminLine` (bits [19:16]).
#[inline]
fn dcache_line_size() -> usize {
    4usize << ((ctr() >> 16) & 0xf)
}

/// Clean (flush) a cache line by virtual address
///
/// This writes dirty cache lines back to memory, making CPU writes
/// visible to devices that read from RAM directly.
///
/// Uses DC CVAC (Clean by Virtual Address to Point of Coherency).
#[inline(always)]
fn dc_cvac(addr: u64) {
    // SAFETY: `dc cvac` cleans the cache line covering `addr` to the Point of
    // Coherency without modifying architectural memory state.
    unsafe {
        asm!(
            "dc cvac, {0}",
            in(reg) addr,
            options(nostack, preserves_flags)
        );
    }
}

/// Invalidate a cache line by virtual address without writing back dirty data.
///
/// Used on fully covered interior lines of a `FromDevice` DMA buffer so a
/// stale dirty line never overwrites freshly DMA'd RAM (Linux `__dma_inv_area`).
#[inline(always)]
fn dc_ivac(addr: u64) {
    // SAFETY: `dc ivac` invalidates the fully covered DMA buffer line at
    // `addr`; caller ensures `addr` is mapped kernel RAM owned by the DMA op.
    unsafe {
        asm!(
            "dc ivac, {0}",
            in(reg) addr,
            options(nostack, preserves_flags)
        );
    }
}

/// Clean and invalidate a cache line by virtual address (`dc civac`).
#[inline(always)]
fn dc_civac(addr: u64) {
    // SAFETY: `dc civac` cleans and invalidates the cache line covering `addr`
    // to the Point of Coherency; caller ensures `addr` is mapped.
    unsafe {
        asm!(
            "dc civac, {0}",
            in(reg) addr,
            options(nostack, preserves_flags)
        );
    }
}

/// Data synchronization barrier
///
/// Ensures all cache maintenance operations complete before continuing.
#[inline(always)]
fn dsb_sy() {
    // SAFETY: `dsb sy` is an architectural full-system data barrier.
    unsafe {
        asm!("dsb sy", options(nostack, preserves_flags));
    }
}

/// Clean (flush) a range of memory to the point of coherency
///
/// Call this before a device reads from memory (ToDevice DMA).
/// This ensures any CPU writes are visible in RAM.
pub fn cache_clean_range(addr: *const u8, len: usize) {
    if len == 0 {
        return;
    }

    let line = dcache_line_size();
    let start = (addr as usize) & !(line - 1);
    let end = (addr as usize).saturating_add(len);

    let mut current = start;
    while current < end {
        dc_cvac(current as u64);
        let Some(next) = current.checked_add(line) else {
            break;
        };
        current = next;
    }

    dsb_sy();
}

/// Invalidate a range of memory after device DMA writes (`FromDevice`,
/// Linux `__dma_inv_area`): clean+invalidate unaligned head/tail boundary
/// lines so adjacent unrelated objects sharing those lines are preserved,
/// and pure-invalidate (`dc ivac`) fully covered interior lines so stale
/// dirty data never overwrites freshly DMA'd RAM.
fn cache_invalidate_range(addr: *const u8, len: usize) {
    if len == 0 {
        return;
    }

    let line = dcache_line_size();
    let raw_start = addr as usize;
    let raw_end = raw_start.saturating_add(len);

    let mut current = raw_start & !(line - 1);
    if raw_start & (line - 1) != 0 {
        dc_civac(current as u64);
        let Some(next) = current.checked_add(line) else {
            dsb_sy();
            return;
        };
        current = next;
    }

    let aligned_end = raw_end & !(line - 1);
    while current < aligned_end {
        dc_ivac(current as u64);
        let Some(next) = current.checked_add(line) else {
            dsb_sy();
            return;
        };
        current = next;
    }

    if raw_end > aligned_end && aligned_end >= current {
        dc_civac(aligned_end as u64);
    }

    dsb_sy();
}

/// Clean and invalidate every cache line covering `[addr, addr + len)`
/// (used for Bidirectional DMA and pre-DMA `FromDevice` map).
fn cache_flush_range(addr: *const u8, len: usize) {
    if len == 0 {
        return;
    }

    let line = dcache_line_size();
    let start = (addr as usize) & !(line - 1);
    let end = (addr as usize).saturating_add(len);

    let mut current = start;
    while current < end {
        dc_civac(current as u64);
        let Some(next) = current.checked_add(line) else {
            break;
        };
        current = next;
    }

    dsb_sy();
}

/// CTR_EL0, read once
static CTR: crate::sync::BootOnce<u64> = crate::sync::BootOnce::new();

fn ctr() -> u64 {
    *CTR.get_or_init(|| {
        let v: u64;
        // SAFETY: reads an ID register
        unsafe { asm!("mrs {}, ctr_el0", out(reg) v, options(nomem, nostack)) };
        v
    })
}

/// CTR_EL0.IDC: no D-cache clean needed for I/D coherence
const CTR_IDC: u64 = 1 << 28;
/// CTR_EL0.DIC: no I-cache invalidation needed
const CTR_DIC: u64 = 1 << 29;
/// CTR_EL0.L1Ip == 0b11: PIPT instruction cache
const L1IP_PIPT: u64 = 0b11;

/// Ranges above this invalidate the whole I-cache once instead of line
/// by line (2MB pages)
const IC_LINES_MAX: usize = 64 * 1024;

/// Make code the kernel wrote at [addr, addr + len) visible to
/// instruction fetches on every CPU (Linux sync_icache_aliases /
/// caches_clean_inval_pou): clean the data cache to the point of
/// unification (DC CVAU, skipped if CTR_EL0.IDC), then invalidate the
/// instruction cache (skipped if CTR_EL0.DIC): by line (IC IVAU,
/// broadcast) for a PIPT I-cache and a small range; the whole I-cache
/// (IC IALLUIS) for a large range or an I-cache that may alias (not
/// PIPT: a line of the frame may be cached under another VA, Linux
/// icache_is_aliasing)
pub fn clean_inval_pou(addr: *const u8, len: usize) {
    if len == 0 {
        return;
    }
    let ctr = ctr();
    let need_dc = ctr & CTR_IDC == 0;
    let need_ic = ctr & CTR_DIC == 0;
    if !need_dc && !need_ic {
        // ARMv8 ARM B2.4.4 / Linux caches_clean_inval_pou: even with IDC=1
        // and DIC=1, a DSB ISHST is required to make prior instruction writes
        // visible to the PoU before the ISB.
        // SAFETY: store and instruction synchronization barriers only.
        unsafe { asm!("dsb ishst", "isb", options(nostack, preserves_flags)) };
        return;
    }
    let dline = 4usize << ((ctr >> 16) & 0xf);
    let iline = 4usize << (ctr & 0xf);
    let (start, end) = (addr as usize, addr as usize + len);
    if need_dc {
        let mut a = start & !(dline - 1);
        while a < end {
            // SAFETY: cache maintenance of mapped kernel memory
            unsafe { asm!("dc cvau, {}", in(reg) a, options(nostack, preserves_flags)) };
            a += dline;
        }
        // SAFETY: barrier ordering DC CVAU before IC IVAU / fetch
        unsafe { asm!("dsb ish", options(nostack, preserves_flags)) };
    } else {
        // SAFETY: ARMv8 ARM B2.4.4: with IDC=1, order prior instruction
        // stores to PoU before IC invalidation.
        unsafe { asm!("dsb ishst", options(nostack, preserves_flags)) };
    }
    if need_ic {
        if (ctr >> 14) & 0b11 != L1IP_PIPT || len > IC_LINES_MAX {
            // SAFETY: cache maintenance only
            unsafe { asm!("ic ialluis", options(nostack, preserves_flags)) };
        } else {
            let mut a = start & !(iline - 1);
            while a < end {
                // SAFETY: as above
                unsafe { asm!("ic ivau, {}", in(reg) a, options(nostack, preserves_flags)) };
                a += iline;
            }
        }
        // SAFETY: order IC invalidation globally before ISB
        unsafe { asm!("dsb ish", options(nostack, preserves_flags)) };
    }
    // SAFETY: instruction synchronization barrier only
    unsafe { asm!("isb", options(nostack, preserves_flags)) };
}

/// Clean before the device reads, invalidate before the CPU reads what
/// it wrote
impl crate::arch::DmaSyncOps for super::Aarch64Arch {
    fn dma_map(va: *const u8, size: usize, dir: DmaDirection) {
        match dir {
            DmaDirection::ToDevice => cache_clean_range(va, size),
            DmaDirection::FromDevice | DmaDirection::Bidirectional => cache_flush_range(va, size),
        }
    }

    fn dma_unmap(va: *const u8, size: usize, dir: DmaDirection) {
        Self::dma_sync_for_cpu(va, size, dir);
    }

    fn dma_sync_for_cpu(va: *const u8, size: usize, dir: DmaDirection) {
        if dir != DmaDirection::ToDevice {
            cache_invalidate_range(va, size);
        }
    }

    fn dma_sync_for_device(va: *const u8, size: usize, dir: DmaDirection) {
        if dir != DmaDirection::FromDevice {
            cache_clean_range(va, size);
        }
    }
}
