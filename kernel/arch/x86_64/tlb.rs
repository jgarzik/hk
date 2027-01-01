//! x86-64 TLB primitives for `mm::pgtable::tlb` (Linux arch/x86/include/asm/tlbflush.h)
//!
//! No PCID; permanent kernel image and direct-map mappings use `PAGE_GLOBAL`
//! (`CR4.PGE` enabled), while all user, vmalloc, ioremap, module, and vmstack
//! mappings are non-global so a CR3 write flushes every dynamic translation
//! while keeping permanent kernel TLB entries warm across `switch_mm`. Other
//! CPUs are reached by IPI (`mm::pgtable::tlb` shootdown).

/// Per-address-space arch state: none without PCID
pub struct ArchCtx;

impl ArchCtx {
    pub const fn new() -> Self {
        Self
    }
}

/// A range flush of more pages than this flushes everything (Linux
/// tlb_single_page_flush_ceiling)
pub const FLUSH_CEILING: u64 = 33;

/// Invalidate this CPU's translation of `va` (all levels: INVLPG also
/// drops the paging-structure caches of the current address space)
#[inline]
pub fn local_flush_one(va: u64) {
    // SAFETY: TLB maintenance only
    unsafe { core::arch::asm!("invlpg [{}]", in(reg) va, options(nostack, preserves_flags)) };
}

/// Invalidate every non-global translation of this CPU (CR3 reload;
/// permanent `PAGE_GLOBAL` kernel image and direct-map entries remain warm)
#[inline]
pub fn local_flush_all() {
    // SAFETY: reloads the current table
    unsafe {
        core::arch::asm!(
            "mov {t}, cr3",
            "mov cr3, {t}",
            t = out(reg) _,
            options(nostack, preserves_flags)
        )
    };
}

/// Hardware-broadcast flush of a user range: x86 has none, the caller
/// shoots the CPUs of the mm's cpumask down
#[inline]
pub fn flush_mm_range(_ctx: &ArchCtx, _start: u64, _end: u64, _shift: u32, _tables: bool) -> bool {
    false
}

/// Hardware-broadcast flush of a kernel range: none on x86 (IPIs)
#[inline]
pub fn flush_kernel_range(_start: u64, _end: u64) -> bool {
    false
}

/// Load the table `root` on this CPU (interrupts disabled): the CR3
/// write flushes everything, so the new address space starts with no
/// stale entry
///
/// # Safety
/// `root` is a live top-level table with the kernel half, which stays
/// alive while loaded.
#[inline]
pub unsafe fn load_mm(root: u64, _ctx: Option<&ArchCtx>) {
    // SAFETY: per the caller
    unsafe { core::arch::asm!("mov cr3, {}", in(reg) root, options(nostack, preserves_flags)) };
}

impl crate::arch::TlbOps for super::X86_64Arch {
    type ArchCtx = ArchCtx;

    const FLUSH_CEILING: u64 = FLUSH_CEILING;

    #[inline]
    fn new_ctx() -> Self::ArchCtx {
        ArchCtx::new()
    }

    #[inline]
    fn local_flush_one(va: u64) {
        local_flush_one(va);
    }

    #[inline]
    fn local_flush_all() {
        local_flush_all();
    }

    #[inline]
    fn flush_mm_range(
        ctx: &Self::ArchCtx,
        start: u64,
        end: u64,
        shift: u32,
        freed_tables: bool,
    ) -> bool {
        flush_mm_range(ctx, start, end, shift, freed_tables)
    }

    /// The fault dropped the translation itself (SDM 4.10.4.1)
    #[inline]
    fn fix_spurious_fault(_ctx: &Self::ArchCtx, _va: u64) {}

    /// Not worth an IPI: a switch of address space drops it soon
    #[inline]
    fn flush_young(_ctx: &Self::ArchCtx, _va: u64) {}

    #[inline]
    fn flush_kernel_range(start: u64, end: u64) -> bool {
        flush_kernel_range(start, end)
    }

    #[inline]
    unsafe fn load_mm(root: u64, ctx: Option<&Self::ArchCtx>) {
        // SAFETY: forwarded from caller.
        unsafe { load_mm(root, ctx) };
    }
}
