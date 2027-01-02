//! AArch64 TLB primitives for `mm::pgtable::tlb` (Linux
//! arch/arm64/include/asm/tlbflush.h)
//!
//! TLB maintenance is broadcast by hardware: a `TLBI ...IS` reaches every
//! CPU of the inner-shareable domain and the DSB ISH after it waits until
//! all of them have completed it, so no IPI and no wait on another CPU's
//! software is ever needed (nor possible to deadlock).
//!
//! Address spaces are tagged with ASIDs (`asid`, Linux
//! arch/arm64/mm/context.c): TTBR0 carries the ASID (TCR_EL1.A1 = 0;
//! Linux puts it in TTBR1 for KPTI/SW PAN, which hk has neither of), user
//! entries are non-global (nG), so a switch flushes nothing; flushes of
//! one address space name its ASID. ASID 0 is never handed out: the
//! empty table is loaded with it, and only global (kernel) entries exist
//! there.

use core::arch::asm;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use super::asid::AsidAlloc;
use crate::mm::{PAGE_SHIFT, PAGE_SIZE, page_align_down};

/// The machine's ASIDs (8-bit until `init_cpu` finds 16)
static ASIDS: AsidAlloc<'static> = AsidAlloc::new(8, &super::asid::CPU_ASIDS);

/// Per-address-space arch state: `generation | asid`, 0 until it first
/// runs (Linux mm->context.id)
pub struct ArchCtx {
    id: AtomicU64,
}

impl ArchCtx {
    pub const fn new() -> Self {
        Self {
            id: AtomicU64::new(0),
        }
    }

    /// TLBI operand bits of the ASID (bits 63:48); ASID 0 before the
    /// first run, which tags no user entry
    fn asid(&self) -> u64 {
        ASIDS.asid(self.id.load(Ordering::Acquire)) << 48
    }
}

/// TCR_EL1.AS: 16-bit ASIDs
const TCR_AS: u64 = 1 << 36;

/// The ASID width ID_AA64MMFR0_EL1.ASIDBits tells of (Linux
/// get_cpu_asid_bits)
fn asid_width(mmfr0: u64) -> u32 {
    if (mmfr0 >> 4) & 0xf == 0b0010 { 16 } else { 8 }
}

/// Per-CPU ASID setup (each CPU, before any user address space runs
/// there): 16-bit ASIDs when ID_AA64MMFR0_EL1.ASIDBits says so (the
/// boot CPU decides for all), then a local flush of the old tagging
pub fn init_cpu() {
    let mmfr0: u64;
    // SAFETY: reads an ID register
    unsafe { asm!("mrs {}, id_aa64mmfr0_el1", out(reg) mmfr0, options(nomem, nostack)) };
    let wide = asid_width(mmfr0) == 16;
    static SIZED: AtomicBool = AtomicBool::new(false);
    if !SIZED.swap(true, Ordering::Relaxed) {
        // LOCKDEP builds use 31 ASIDs only (more than CPUs, as a
        // rollover keeps one per CPU), so the boot tests roll the
        // generation over again and again on real switches
        let bits = if cfg!(feature = "lockdep") {
            5
        } else {
            asid_width(mmfr0)
        };
        ASIDS.set_bits(bits);
    }
    // ASIDs in use cannot get narrower: two address spaces would be one
    // here (Linux verify_cpu_asid_bits panics too)
    assert!(
        asid_width(mmfr0) >= ASIDS.bits(),
        "CPU{}: smaller ASID size ({}) than boot CPU ({})",
        crate::cpu::this_id(),
        asid_width(mmfr0),
        ASIDS.bits()
    );
    if wide {
        // SAFETY: only the ASID width changes; flushed below
        unsafe {
            asm!(
                "mrs {t}, tcr_el1",
                "orr {t}, {t}, {as_}",
                "msr tcr_el1, {t}",
                "isb",
                t = out(reg) _,
                as_ = in(reg) TCR_AS,
                options(nostack)
            )
        };
    }
    local_flush_all();
}

/// A range flush of more pages than this flushes the whole address
/// space (Linux MAX_DVM_OPS = PTRS_PER_PTE)
pub const FLUSH_CEILING: u64 = 512;

/// TLBI operand for `va`: VA[55:12]
#[inline]
fn tlbi_va(va: u64) -> u64 {
    (va >> 12) & ((1 << 44) - 1)
}

/// Invalidate this CPU's translation of `va` (local only)
#[inline]
pub fn local_flush_one(va: u64) {
    // SAFETY: TLB maintenance only
    unsafe {
        asm!("dsb nshst", "tlbi vae1, {}", "dsb nsh", "isb", in(reg) tlbi_va(va), options(nostack))
    };
}

/// Invalidate every translation of this CPU (local only)
#[inline]
pub fn local_flush_all() {
    // SAFETY: TLB maintenance only
    unsafe {
        asm!(
            "dsb nshst",
            "tlbi vmalle1",
            "dsb nsh",
            "isb",
            options(nostack)
        )
    };
}

/// Broadcast-invalidate the user translations of [start, end), one per
/// `1 << shift` bytes, on every CPU (Linux __flush_tlb_range): the
/// last-level form unless page tables were freed, the whole address
/// space past `FLUSH_CEILING` entries. Always handled here (true).
pub fn flush_mm_range(ctx: &ArchCtx, start: u64, end: u64, shift: u32, tables: bool) -> bool {
    let n = end.saturating_sub(start) >> shift;
    if end == u64::MAX || n > FLUSH_CEILING {
        flush_mm(ctx);
        return true;
    }
    // Full inner-shareable barrier: order prior PTE stores before
    // loading `ctx.asid()` so a concurrent ASID rollover on another CPU
    // either observes the updated PTE or we broadcast the new ASID.
    // SAFETY: memory barrier only
    unsafe { asm!("dsb ish", options(nostack)) };
    let asid = ctx.asid();
    let mut va = start & !((1 << shift) - 1);
    while va < end {
        let op = asid | tlbi_va(va);
        // SAFETY: as above
        unsafe {
            if tables {
                asm!("tlbi vae1is, {}", in(reg) op, options(nostack));
            } else {
                asm!("tlbi vale1is, {}", in(reg) op, options(nostack));
            }
        }
        va += 1 << shift;
    }
    // SAFETY: barriers only
    unsafe { asm!("dsb ish", "isb", options(nostack)) };
    true
}

/// Drop this CPU's last-level translation of `va` in the address space of
/// `ctx` (Linux flush_tlb_fix_spurious_fault: a local flush)
pub fn fix_spurious_fault(ctx: &ArchCtx, va: u64) {
    let op = ctx.asid() | tlbi_va(va);
    // SAFETY: TLB maintenance only
    unsafe { asm!("dsb nshst", "tlbi vale1, {}", "dsb nsh", "isb", in(reg) op, options(nostack)) };
}

/// Broadcast-invalidate the last-level translation of `va` in the address
/// space of `ctx`, and do not wait for it: `context_switch`'s barrier does
/// (Linux __ptep_clear_flush_young, TLBF_NOSYNC)
fn flush_young(ctx: &ArchCtx, va: u64) {
    // The entry's store completes before the ASID is read, which a rollover
    // may change (Linux ASID(): nothing after a DSB runs before it is
    // done). One for stores only: a full one would wait for the TLBI of the
    // page before.
    // SAFETY: memory barrier only
    unsafe { asm!("dsb ishst", options(nostack)) };
    let op = ctx.asid() | tlbi_va(va);
    // SAFETY: TLB maintenance only
    unsafe { asm!("tlbi vale1is, {}", in(reg) op, options(nostack)) };
}

/// Broadcast-invalidate every user translation of an address space (its
/// ASID; Linux flush_tlb_mm)
fn flush_mm(ctx: &ArchCtx) {
    // Full inner-shareable barrier before reading ASID so prior PTE
    // stores complete before sampling the current generation/ASID.
    // SAFETY: memory barrier only
    unsafe { asm!("dsb ish", options(nostack)) };
    let asid = ctx.asid();
    // SAFETY: TLB maintenance only
    unsafe {
        asm!(
            "tlbi aside1is, {}",
            "dsb ish",
            "isb",
            in(reg) asid,
            options(nostack)
        )
    };
}

/// Broadcast-invalidate the kernel translations of [start, end) on every
/// CPU (Linux flush_tlb_kernel_range: all ASIDs). Always handled (true).
pub fn flush_kernel_range(start: u64, end: u64) -> bool {
    if end.saturating_sub(start) >> PAGE_SHIFT > FLUSH_CEILING {
        // SAFETY: TLB maintenance only
        unsafe {
            asm!(
                "dsb ishst",
                "tlbi vmalle1is",
                "dsb ish",
                "isb",
                options(nostack)
            )
        };
        return true;
    }
    // SAFETY: TLB maintenance only
    unsafe { asm!("dsb ishst", options(nostack)) };
    let mut va = page_align_down(start);
    while va < end {
        // SAFETY: as above
        unsafe { asm!("tlbi vaae1is, {}", in(reg) tlbi_va(va), options(nostack)) };
        let Some(next) = va.checked_add(PAGE_SIZE) else {
            break;
        };
        va = next;
    }
    // SAFETY: barriers only
    unsafe { asm!("dsb ish", "isb", options(nostack)) };
    true
}

/// This CPU's first switch since an ASID rollover: drop every
/// translation, and the instruction cache too: on an ASID-tagged VIVT
/// I-cache (CTR_EL0.L1Ip AIVIVT) lines carry the ASID, so an address
/// space given a reused ASID could hit the previous owner's code at the
/// same address (old Linux flush_context: icache_is_aivivt). Rollovers
/// are rare: done on every I-cache kind.
fn rollover_flush() {
    local_flush_all();
    // SAFETY: cache maintenance only
    unsafe { asm!("ic iallu", "dsb nsh", "isb", options(nostack)) };
}

/// Load the user table `root` into TTBR0 on this CPU (interrupts
/// disabled) with the address space's ASID (Linux
/// check_and_switch_context + cpu_switch_mm): no flush, unless an ASID
/// rollover asks this CPU for one; no instruction-cache maintenance
/// either (done where a page becomes executable: `paging::sync_page`).
/// Without a `ctx`, `root` is the empty table, and its ASID is 0.
///
/// # Safety
/// `root` is a live user top-level table, alive while loaded.
pub unsafe fn load_mm(root: u64, ctx: Option<&ArchCtx>) {
    let asid = match ctx {
        Some(c) => {
            let cpu = crate::cpu::this_id();
            let (asid, flush) = ASIDS.switch(cpu, &c.id);
            if flush {
                // Park TTBR0 on the empty reserved table (ASID 0) before
                // flushing so speculative table walks cannot refill the old
                // ASID between `tlbi vmalle1` and installing `root`.
                // SAFETY: `reserved_phys()` is the static empty TTBR0 table.
                unsafe {
                    asm!(
                        "msr ttbr0_el1, {}",
                        "isb",
                        in(reg) super::kmap::reserved_phys(),
                        options(nostack)
                    )
                };
                rollover_flush();
            }
            asid
        }
        None => 0,
    };
    // SAFETY: `root` is a live user table (or the empty one); table and
    // ASID change together in one TTBR0 write
    unsafe {
        asm!(
            "msr ttbr0_el1, {}",
            "isb",
            in(reg) root | (asid << 48),
            options(nostack)
        )
    };
}

impl crate::arch::TlbOps for super::Aarch64Arch {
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

    /// The kernel's go too: a CPU's own flush is rare here
    #[inline]
    fn local_flush_user() {
        local_flush_all();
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

    #[inline]
    fn fix_spurious_fault(ctx: &Self::ArchCtx, va: u64) {
        fix_spurious_fault(ctx, va);
    }

    #[inline]
    fn flush_young(ctx: &Self::ArchCtx, va: u64) {
        flush_young(ctx, va);
    }

    #[inline]
    fn flush_kernel_range(start: u64, end: u64) -> bool {
        flush_kernel_range(start, end)
    }

    /// The ASID allocator (`asid.rs`) does it, for all CPUs at once
    const NR_SLOTS: usize = 1;

    #[inline]
    fn keeps_slots() -> bool {
        false
    }

    #[inline]
    unsafe fn load_mm(root: u64, ctx: Option<&Self::ArchCtx>, _slot: crate::arch::TlbSlot) {
        // SAFETY: forwarded from caller.
        unsafe { load_mm(root, ctx) };
    }
}
