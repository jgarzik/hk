//! x86-64 TLB primitives for `mm::pgtable::tlb` (Linux arch/x86/include/asm/tlbflush.h)
//!
//! Every kernel mapping is `PAGE_GLOBAL` (Linux _PAGE_GLOBAL): it stays in
//! the TLB across a change of address space, INVLPG drops it in all of
//! them, and a CR3 write does not drop it. No PCID: a CR3 write drops
//! every user translation. Other CPUs are reached by IPI
//! (`mm::pgtable::tlb` shootdown).

use super::cpu::{CR4_PGE, cpuid, read_cr4, write_cr4};
use crate::sync::BootFlag;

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

/// Invalidate this CPU's translation of `va`, a kernel (global) one in
/// every address space (INVLPG also drops the paging-structure caches of
/// the current address space)
#[inline]
pub fn local_flush_one(va: u64) {
    // SAFETY: TLB maintenance only
    unsafe { core::arch::asm!("invlpg [{}]", in(reg) va, options(nostack, preserves_flags)) };
}

/// Invalidate this CPU's user translations of the address space loaded
/// (CR3 reload; Linux native_flush_tlb_local): global ones stay
#[inline]
pub fn local_flush_user() {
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

/// Invalidate every translation of this CPU, global ones too (Linux
/// native_flush_tlb_global)
pub fn local_flush_all() {
    if INVPCID_ON.is_enabled() {
        invpcid_all();
    } else {
        toggle_pge();
    }
}

/// The CPU has INVPCID (probed by [`init`])
static INVPCID_ON: BootFlag = BootFlag::new();

/// Probe the flush instructions, on the boot CPU, before another starts
pub fn init() {
    const INVPCID: u32 = 1 << 10;
    if cpuid(7, 0).1 & INVPCID != 0 {
        INVPCID_ON.enable();
    }
}

/// INVPCID type 2: everything, with or without CR4.PCIDE
fn invpcid_all() {
    const ALL_AND_GLOBAL: u64 = 2;
    let desc = [0u64; 2];
    // SAFETY: TLB maintenance only; the CPU has it (the caller's check)
    unsafe {
        core::arch::asm!(
            "invpcid {}, [{}]",
            in(reg) ALL_AND_GLOBAL,
            in(reg) &raw const desc,
            options(readonly, nostack, preserves_flags)
        )
    };
}

/// Any change of CR4.PGE drops everything. Nothing else may change CR4
/// meanwhile, so interrupts are off.
fn toggle_pge() {
    let _irq = crate::sync::local_irq_guard();
    let cr4 = read_cr4();
    // SAFETY: global pages off and on again: translations are only
    // dropped; `cr4` is what the CPU ran with
    unsafe {
        write_cr4(cr4 ^ CR4_PGE);
        write_cr4(cr4);
    }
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
    fn local_flush_user() {
        local_flush_user();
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
