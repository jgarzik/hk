//! x86-64 TLB primitives for `mm::pgtable::tlb` (Linux arch/x86/include/asm/tlbflush.h)
//!
//! Every kernel mapping is `PAGE_GLOBAL` (Linux _PAGE_GLOBAL): it stays in
//! the TLB across a change of address space, INVLPG drops it in all of
//! them, and a CR3 write does not drop it. User translations are tagged
//! with a PCID, one for each slot of `mm::pgtable::tlb`, if the CPU can
//! (CR4.PCIDE): then a CR3 write drops those of its own PCID, or none;
//! without, it drops them all. Other CPUs are reached by IPI
//! (`mm::pgtable::tlb` shootdown).

use super::cpu::{CR4_PGE, cpuid, read_cr4, write_cr4};
use crate::arch::TlbSlot;
use crate::sync::BootFlag;

/// Per-address-space arch state: none (each CPU has PCIDs of its own)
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
/// __flush_tlb_all). Without CR4.PGE the CPU has no global ones.
pub fn local_flush_all() {
    if INVPCID_ON.is_enabled() {
        invpcid_all();
    } else if read_cr4() & CR4_PGE != 0 {
        toggle_pge();
    } else {
        local_flush_user();
    }
}

/// The CPU has INVPCID (probed by [`init_cpu`])
static INVPCID_ON: BootFlag = BootFlag::new();

/// User translations are tagged with a process-context identifier
/// (CR4.PCIDE), so that a CR3 write can keep them
static PCID_ON: BootFlag = BootFlag::new();

/// User translations are tagged with PCIDs
pub fn pcid_on() -> bool {
    PCID_ON.is_enabled()
}

/// Set up this CPU, on the kernel's table and after `cpu::enable_pge`. The
/// boot CPU (`bsp`) probes the features, before another starts.
pub fn init_cpu(bsp: bool) {
    if bsp {
        probe();
    }
    if pcid_on() {
        enable_pcid();
    }
}

fn probe() {
    const PGE: u32 = 1 << 13;
    const PCID: u32 = 1 << 17;
    const INVPCID: u32 = 1 << 10;
    if cpuid(7, 0).1 & INVPCID != 0 {
        INVPCID_ON.enable();
    }
    let (sig, _, ecx, edx) = cpuid(1, 0);
    // Without PGE a full flush misses the other PCIDs (Linux setup_pcid)
    if ecx & PCID == 0 || edx & PGE == 0 {
        return;
    }
    if invlpg_misses(sig, super::cpu::microcode_rev) {
        crate::printkln!("Incomplete global flushes, disabling PCID");
        return;
    }
    PCID_ON.enable();
}

/// The CPU of CPUID signature `sig` has the erratum that INVLPG leaves
/// global translations with PCID on: these Intel models, before this
/// microcode revision (Linux invlpg_miss_ids)
fn invlpg_misses(sig: u32, rev: impl Fn() -> u32) -> bool {
    /// (model, revision): Alder Lake, its L, Gracemont, Raptor Lake, its P
    /// and its S
    const FIXED_IN: [(u32, u32); 6] = [
        (0x97, 0x2e),
        (0x9a, 0x42c),
        (0xbe, 0x11),
        (0xb7, 0x118),
        (0xba, 0x4117),
        (0xbf, 0x2e),
    ];
    // Only Intel has these models in family 6
    let (family, model, _) = super::cpuinfo::signature(sig);
    let fixed = FIXED_IN.iter().find(|&&(m, _)| (family, model) == (6, m));
    fixed.is_some_and(|&(_, first)| rev() < first)
}

/// Turn PCIDs on. CR3 has 0 in their place, as the CPU demands; the kernel
/// runs in slot 0 from here (the initial `TlbState`).
fn enable_pcid() {
    const CR4_PCIDE: u64 = 1 << 17;
    // SAFETY: the CPU has PCID (`probe`), and it is in long mode
    unsafe { write_cr4(read_cr4() | CR4_PCIDE) };
    let slot = TlbSlot {
        index: 0,
        flush: true,
    };
    // SAFETY: the kernel's own table, which it runs on
    unsafe { load_mm(crate::mm::pgtable::swapper::swapper_phys(), None, slot) };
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

/// Any change of CR4.PGE, which is on, drops everything. Nothing else may
/// change CR4 meanwhile, so interrupts are off.
fn toggle_pge() {
    let _irq = crate::sync::local_irq_guard();
    let cr4 = read_cr4();
    // SAFETY: global pages off and on again: translations are only
    // dropped; `cr4` is what the CPU ran with
    unsafe {
        write_cr4(cr4 & !CR4_PGE);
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

/// Load the table `root` in `slot` on this CPU, interrupts disabled (Linux
/// load_new_mm_cr3). Without PCID the CR3 write flushes every user
/// translation, whatever `slot` says.
///
/// # Safety
/// `root` is a live top-level table with the kernel half, which stays
/// alive while loaded. Unless `slot.flush`, this CPU's translations in the
/// slot are of this address space, and none is stale.
#[inline]
pub unsafe fn load_mm(root: u64, _ctx: Option<&ArchCtx>, slot: TlbSlot) {
    let tag = if pcid_on() { pcid_bits(slot) } else { 0 };
    // SAFETY: per the caller
    unsafe {
        core::arch::asm!("mov cr3, {}", in(reg) root | tag, options(nostack, preserves_flags))
    };
}

/// CR3's bits for `slot`: its PCID, and bit 63 to keep what the CPU has of
/// it. Slot n has PCID n + 1 (Linux kern_pcid): 0 is what a CR3 write that
/// knows nothing of PCIDs would use.
fn pcid_bits(slot: TlbSlot) -> u64 {
    const NOFLUSH: u64 = 1 << 63;
    let keep = if slot.flush { 0 } else { NOFLUSH };
    (slot.index as u64 + 1) | keep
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

    /// Not worth an IPI (Linux ptep_clear_flush_young): a page whose
    /// translation stays cached for long looks idle, no more
    #[inline]
    fn flush_young(_ctx: &Self::ArchCtx, _va: u64) {}

    #[inline]
    fn flush_kernel_range(start: u64, end: u64) -> bool {
        flush_kernel_range(start, end)
    }

    /// Linux TLB_NR_DYN_ASIDS
    const NR_SLOTS: usize = 6;

    #[inline]
    fn keeps_slots() -> bool {
        pcid_on()
    }

    #[inline]
    unsafe fn load_mm(root: u64, ctx: Option<&Self::ArchCtx>, slot: TlbSlot) {
        // SAFETY: forwarded from caller.
        unsafe { load_mm(root, ctx, slot) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cr3_bits_of_a_slot() {
        let bits = |index, flush| pcid_bits(TlbSlot { index, flush });
        assert_eq!(bits(0, true), 1);
        assert_eq!(bits(5, true), 6);
        assert_eq!(bits(5, false), 1 << 63 | 6);
    }

    #[test]
    fn invlpg_erratum() {
        // Raptor Lake, family 6 model 0xb7
        assert!(invlpg_misses(0x000b_0671, || 0x117));
        assert!(!invlpg_misses(0x000b_0671, || 0x118));
        // Haswell: its revision is not even read
        assert!(!invlpg_misses(0x0003_06c3, || unreachable!()));
    }
}
