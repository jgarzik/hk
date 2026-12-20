//! AArch64 cache maintenance operations
//!
//! These functions are required for DMA on ARM where the cache is not
//! hardware-coherent with device DMA like it is on x86.
//!
//! ARM requires explicit cache maintenance:
//! - Before DMA from device (FromDevice): Invalidate cache so CPU reads fresh data
//! - Before DMA to device (ToDevice): Clean cache so device sees CPU writes

use core::arch::asm;

use crate::hw::dma::DmaDirection;

/// Cache line size on typical ARM64 cores (64 bytes)
const CACHE_LINE_SIZE: usize = 64;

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

/// Invalidate a cache line by virtual address
///
/// This discards cached data, forcing the CPU to re-read from memory
/// on the next access. Use this after device DMA writes to memory.
///
/// Uses DC IVAC (Invalidate by Virtual Address to Point of Coherency).
/// Note: IVAC requires EL1+ and may cause issues if there are dirty lines.
/// For safety, we use CIVAC (Clean and Invalidate) which handles dirty lines.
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

    let start = (addr as usize) & !(CACHE_LINE_SIZE - 1);
    let end = (addr as usize + len).next_multiple_of(CACHE_LINE_SIZE);

    let mut current = start;
    while current < end {
        // Use CVAC (clean only) - writes dirty cache lines back to memory.
        // Do NOT use CIVAC (clean+invalidate) here because invalidation affects
        // ALL virtual addresses mapping the same physical page, which can corrupt
        // other processes' cached data (e.g., parent's rodata after child execve).
        dc_cvac(current as u64);
        current += CACHE_LINE_SIZE;
    }

    dsb_sy();
}

/// Invalidate a range of memory (clean + invalidate for safety)
///
/// Call this after a device writes to memory (FromDevice DMA).
/// This ensures the CPU reads fresh data from RAM, not stale cache.
///
/// Note: We use clean+invalidate (CIVAC) instead of just invalidate (IVAC)
/// because IVAC can cause data loss if there are dirty cache lines.
/// This is safer and handles the case where the buffer wasn't properly
/// flushed before DMA started.
pub fn cache_invalidate_range(addr: *const u8, len: usize) {
    if len == 0 {
        return;
    }

    let start = (addr as usize) & !(CACHE_LINE_SIZE - 1);
    let end = (addr as usize + len).next_multiple_of(CACHE_LINE_SIZE);

    let mut current = start;
    while current < end {
        dc_civac(current as u64);
        current += CACHE_LINE_SIZE;
    }

    dsb_sy();
}

/// CTR_EL0, read once (0: not yet)
static CTR: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

fn ctr() -> u64 {
    use core::sync::atomic::Ordering;
    let mut v = CTR.load(Ordering::Relaxed);
    if v == 0 {
        // SAFETY: reads an ID register
        unsafe { asm!("mrs {}, ctr_el0", out(reg) v, options(nomem, nostack)) };
        CTR.store(v, Ordering::Relaxed);
    }
    v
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
    let dline = 4usize << ((ctr >> 16) & 0xf);
    let iline = 4usize << (ctr & 0xf);
    let (start, end) = (addr as usize, addr as usize + len);
    if ctr & CTR_IDC == 0 {
        let mut a = start & !(dline - 1);
        while a < end {
            // SAFETY: cache maintenance of mapped kernel memory
            unsafe { asm!("dc cvau, {}", in(reg) a, options(nostack, preserves_flags)) };
            a += dline;
        }
    }
    // SAFETY: barrier only
    unsafe { asm!("dsb ish", options(nostack, preserves_flags)) };
    if ctr & CTR_DIC == 0 {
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
    }
    // SAFETY: barriers only
    unsafe { asm!("dsb ish", "isb", options(nostack, preserves_flags)) };
}

/// Clean and invalidate a range of memory
///
/// Use for bidirectional DMA buffers.
pub fn cache_flush_range(addr: *const u8, len: usize) {
    // CIVAC does both clean and invalidate
    cache_invalidate_range(addr, len);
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
