//! TLB flushing and address-space switching (Linux arch/x86/mm/tlb.c,
//! include/asm-generic/tlb.h)
//!
//! Every flush names its address space: [`flush_tlb_mm_range`],
//! [`flush_tlb_page`], [`flush_tlb_mm`]; [`flush_tlb_kernel_range`] is
//! for the kernel half. Where the hardware broadcasts TLB maintenance
//! (arm64 `TLBI ...IS`) the arch does it all; otherwise (x86) a flush
//! reaches the CPUs that have the address space loaded:
//!
//! - Each [`Mm`] has an [`MmContext`]: `cpumask`, the CPUs it is loaded
//!   on, and `tlb_gen`, bumped by every flush of it.
//! - Each CPU has a [`TlbState`]: the mm it has loaded (`loaded_mm`;
//!   [`SWITCHING`] while [`switch_mm`] changes it) and the `tlb_gen` its
//!   TLB is known to reflect (`loaded_gen`).
//! - A flush bumps `tlb_gen` (a full barrier: the PTE changes before it
//!   are visible to any CPU that then reads the new generation) and
//!   brings this CPU up to date if it has the mm loaded ([`flush_func`]).
//! - [`switch_mm`] follows Linux switch_mm_irqs_off: `loaded_mm` =
//!   SWITCHING, this CPU's cpumask bit set, a full barrier, `tlb_gen`
//!   read, then the table loaded (x86: the CR3 write flushes all) and
//!   `loaded_mm`/`loaded_gen` set. A flusher that misses the bit made
//!   its PTE change before the barrier, so the walk after the load sees
//!   it; one that sees the bit reaches this CPU.
//!
//! - The other CPUs of the cpumask get the flush by IPI
//!   (`smp_call_function_many`, waiting): their handler does the same.
//!
//! A page fault that installs an entry, or adds rights to one, flushes no
//! other CPU ([`fix_spurious_fault`]): at worst that one faults too.
//!
//! Generations order flushes: a CPU whose `loaded_gen` already covers
//! a flush skips it; one more than one generation behind flushes all.

use core::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering, fence};

use crate::arch::CurrentArch;
use crate::cpu::this_id;
use crate::mm::{Mm, PAGE_SHIFT, page_align_down};
use crate::sync::local_irq_guard;
use crate::util::cpumask::CpuMask;

use crate::arch::tlb as arch;
pub use crate::arch::tlb::ArchCtx;

/// Stride of a 2MB-page range
pub const PMD_SHIFT: u32 = 21;
/// `end` of a flush of the whole address space
const FLUSH_ALL: u64 = u64::MAX;

/// `TlbState::loaded_mm` while `switch_mm` changes it (never an `Mm`
/// address: those are aligned)
const SWITCHING: usize = 1;

/// TLB state of an address space (Linux mm_context_t)
pub struct MmContext {
    /// CPUs that have it loaded (x86 without PCID: a CPU that switched
    /// away holds none of its entries, its bit is cleared)
    pub cpumask: CpuMask,
    /// Bumped by every flush (Linux context.tlb_gen)
    pub tlb_gen: AtomicU64,
    /// Changes under way whose flush is still to come ([`FlushPending`];
    /// Linux mm->tlb_flush_pending)
    flush_pending: AtomicU32,
    /// Arch state (arm64: the ASID)
    pub arch: ArchCtx,
}

impl MmContext {
    pub fn new() -> Self {
        Self {
            cpumask: CpuMask::new(),
            tlb_gen: AtomicU64::new(0),
            flush_pending: AtomicU32::new(0),
            arch: arch::new_ctx(),
        }
    }
}

/// Entries of an address space are being changed, and flushed only after
/// their PTE locks are dropped (Linux inc_tlb_flush_pending): made before
/// the first change, dropped after the flush.
///
/// Whoever finds an entry changed, under its PTE lock, sees the count
/// too: it was raised before that lock was taken to change the entry. The
/// count falls only once the flush is complete.
#[must_use]
pub struct FlushPending<'a>(&'a Mm);

impl<'a> FlushPending<'a> {
    pub fn new(mm: &'a Mm) -> Self {
        mm.context().flush_pending.fetch_add(1, Ordering::AcqRel);
        Self(mm)
    }

    /// Another change is under way too, maybe of the same entries (Linux
    /// mm_tlb_flush_nested)
    pub fn nested(&self) -> bool {
        self.0.context().flush_pending.load(Ordering::Acquire) > 1
    }
}

impl Drop for FlushPending<'_> {
    fn drop(&mut self) {
        self.0
            .context()
            .flush_pending
            .fetch_sub(1, Ordering::AcqRel);
    }
}

/// An entry of `mm` whose PTE lock the caller holds may still be in some
/// TLB as it was before its last change (Linux mm_tlb_flush_pending)
pub fn flush_pending(mm: &Mm) -> bool {
    mm.context().flush_pending.load(Ordering::Acquire) != 0
}

/// One CPU's TLB state (Linux cpu_tlbstate). Written by its own CPU
/// only, with interrupts disabled (the flush IPI handler runs there
/// too); atomics so that no `unsafe` is needed, Relaxed since no other
/// CPU reads them.
struct TlbState {
    /// The `Mm` loaded (its address), 0 for the kernel's table, or
    /// [`SWITCHING`]. The loaded `Mm` stays alive until this CPU
    /// switches away: its task (or an exited task's `DeadTask`) holds a
    /// reference until then.
    loaded_mm: AtomicUsize,
    /// The `tlb_gen` of `loaded_mm` this CPU's TLB reflects
    loaded_gen: AtomicU64,
}

crate::percpu! {
    /// Per-CPU TLB state: each CPU's own, no cross-CPU traffic
    static TLB_STATE: TlbState = TlbState {
    loaded_mm: AtomicUsize::new(0),
    loaded_gen: AtomicU64::new(0),
};
}

fn this_state() -> &'static TlbState {
    TLB_STATE.this()
}

/// A flush request (Linux flush_tlb_info)
struct FlushInfo {
    /// The address space (compared with `loaded_mm`)
    mm: usize,
    start: u64,
    end: u64,
    stride_shift: u32,
    freed_tables: bool,
    /// The generation this flush brings a CPU to
    new_gen: u64,
}

/// Flush [start, end) of `mm` (one entry per `1 << stride_shift`
/// bytes; `freed_tables`: page tables of the range were freed, so the
/// paging-structure caches must go too) on every CPU that may cache it
/// (Linux flush_tlb_mm_range). Thread context; interrupts may be off
/// (a syscall), never under an IrqSpinlock.
pub fn flush_tlb_mm_range(mm: &Mm, start: u64, end: u64, stride_shift: u32, freed_tables: bool) {
    let ctx = mm.context();
    if arch::flush_mm_range(&ctx.arch, start, end, stride_shift, freed_tables) {
        return;
    }
    // Full barrier: the PTE changes are visible before the generation,
    // and before the cpumask is read
    let new_gen = ctx.tlb_gen.fetch_add(1, Ordering::SeqCst) + 1;
    let info = FlushInfo {
        mm: core::ptr::from_ref::<Mm>(mm) as usize,
        start,
        end,
        stride_shift,
        freed_tables,
        new_gen,
    };
    let cpu = this_id();
    {
        let _irq = local_irq_guard();
        if ctx.cpumask.test(cpu) {
            flush_func(&info);
        }
    }
    // The other CPUs that have it loaded (Linux native_flush_tlb_multi);
    // `info` stays alive: the call waits for all of them
    let mut others = ctx.cpumask.snapshot();
    others.clear(cpu);
    if !others.is_empty() {
        crate::smp::smp_call_many_ref(&others, flush_func, &info);
    }
}

/// Flush the page at `va` of `mm`
pub fn flush_tlb_page(mm: &Mm, va: u64) {
    let va = page_align_down(va);
    flush_tlb_mm_range(mm, va, va + crate::mm::PAGE_SIZE, PAGE_SHIFT, false);
}

/// The entry for `va` of `mm` allows the access that faulted, or does
/// now: drop this CPU's older translation, if the fault left it (Linux
/// flush_tlb_fix_spurious_fault). For an entry that only gained rights:
/// one that lost any, or maps another page, needs [`flush_tlb_page`].
pub fn fix_spurious_fault(mm: &Mm, va: u64) {
    arch::fix_spurious_fault(&mm.context().arch, va);
}

/// The entry for `va` of `mm` lost its accessed bit, and nothing else
/// (Linux ptep_clear_flush_young): a hint, complete at some later time,
/// or nothing at all (x86)
pub fn flush_tlb_young(mm: &Mm, va: u64) {
    arch::flush_young(&mm.context().arch, va);
}

/// Flush all of `mm`, paging-structure caches included
pub fn flush_tlb_mm(mm: &Mm) {
    flush_tlb_mm_range(mm, 0, FLUSH_ALL, PAGE_SHIFT, true);
}

/// Flush the kernel range [start, end) on every CPU (Linux
/// flush_tlb_kernel_range): the shared kernel half (vmalloc/ioremap
/// window) changed. Thread context.
pub fn flush_tlb_kernel_range(start: u64, end: u64) {
    if arch::flush_kernel_range(start, end) {
        return;
    }
    // Every CPU, this one included: kernel threads run everywhere
    let range = (start, end);
    crate::smp::on_each_cpu_ref(kernel_flush_ipi, &range);
}

/// The kernel-range flush on one CPU (interrupts off)
fn kernel_flush_ipi(&(start, end): &(u64, u64)) {
    local_flush(start, end, PAGE_SHIFT, arch::local_flush_all);
}

/// Flush [start, end) on this CPU, with `all` past `FLUSH_CEILING`
fn local_flush(start: u64, end: u64, shift: u32, all: fn()) {
    if end == FLUSH_ALL || end.saturating_sub(start) >> shift > arch::FLUSH_CEILING {
        all();
        return;
    }
    let mut va = start & !((1u64 << shift) - 1);
    while va < end {
        arch::local_flush_one(va);
        va += 1 << shift;
    }
}

/// Bring this CPU's TLB up to date for `f` (Linux flush_tlb_func), with
/// interrupts disabled: nothing if the mm is not loaded here (it is
/// flushed at its next load) or this CPU already reflects `f.new_gen`;
/// a ranged flush if `f` is the only generation it misses, else all.
fn flush_func(f: &FlushInfo) {
    let st = this_state();
    if st.loaded_mm.load(Ordering::Relaxed) != f.mm {
        return;
    }
    // SAFETY: `f.mm` is loaded here, so alive (see TlbState::loaded_mm)
    let ctx = unsafe { &*crate::util::addr::word::<Mm>(f.mm as u64).cast_const() }.context();
    let mm_gen = ctx.tlb_gen.load(Ordering::Acquire);
    let local = st.loaded_gen.load(Ordering::Relaxed);
    if local >= mm_gen || f.new_gen <= local {
        return;
    }
    let partial = f.end != FLUSH_ALL && f.new_gen == local + 1 && f.new_gen == mm_gen;
    if partial {
        local_flush(f.start, f.end, f.stride_shift, arch::local_flush_user);
        st.loaded_gen.store(f.new_gen, Ordering::Relaxed);
    } else {
        arch::local_flush_user();
        st.loaded_gen.store(mm_gen, Ordering::Relaxed);
    }
    let _ = f.freed_tables; // x86 INVLPG drops the paging-structure caches too
}

/// This CPU starts taking flush IPIs (`smp::set_active`): drop what it
/// may have cached before, which a kernel-range flush did not reach
pub fn cpu_active() {
    let _irq = local_irq_guard();
    arch::local_flush_all();
}

/// Switch this CPU to the address space `next` (None: the kernel's
/// table, for kernel threads) (Linux switch_mm_irqs_off). Called by the
/// scheduler before a context switch and by exec; interrupts are
/// disabled for the switch.
pub fn switch_mm(next: Option<&Mm>) {
    let _irq = local_irq_guard();
    switch_mm_irqs_off(next);
}

fn switch_mm_irqs_off(next: Option<&Mm>) {
    let cpu = this_id();
    let st = this_state();
    let next_ptr = next.map_or(0, |m| core::ptr::from_ref::<Mm>(m) as usize);
    let prev = st.loaded_mm.load(Ordering::Relaxed);
    if prev == next_ptr {
        // Same address space (threads of one process, or kernel threads):
        // flushes of it reach this CPU while its bit is set
        return;
    }
    st.loaded_mm.store(SWITCHING, Ordering::Relaxed);
    if prev > SWITCHING {
        // SAFETY: the previous mm is still loaded here, so alive
        unsafe { &*crate::util::addr::word::<Mm>(prev as u64).cast_const() }
            .context()
            .cpumask
            .clear(cpu);
    }
    let (root, cur_gen) = match next {
        Some(mm) => {
            mm.context().cpumask.set(cpu);
            // Pairs with the flusher's tlb_gen increment: either it
            // sees our bit, or we see its PTE changes after the load
            fence(Ordering::SeqCst);
            (mm.pgd(), mm.context().tlb_gen.load(Ordering::Acquire))
        }
        None => (kernel_root(), 0),
    };
    // SAFETY: `next`'s table (its mm is pinned by the caller until the
    // next switch away) or the kernel's, which lives forever
    unsafe { arch::load_mm(root, next.map(|m| &m.context().arch)) };
    st.loaded_gen.store(cur_gen, Ordering::Relaxed);
    st.loaded_mm.store(next_ptr, Ordering::Relaxed);
}

/// The table kernel threads run on (x86 swapper, arm64 empty TTBR0)
fn kernel_root() -> u64 {
    use crate::arch::SchedArch;
    <CurrentArch as SchedArch>::SchedPageTable::kernel_root()
}
