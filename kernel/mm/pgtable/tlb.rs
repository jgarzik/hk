//! TLB flushing and address-space switching (Linux arch/x86/mm/tlb.c,
//! include/asm-generic/tlb.h)
//!
//! Every flush names its address space: [`flush_tlb_mm_range`],
//! [`flush_tlb_page`], [`flush_tlb_mm`]; [`flush_tlb_kernel_range`] is
//! for the kernel half. Where the hardware broadcasts TLB maintenance
//! (arm64 `TLBI ...IS`) the arch does it all; otherwise (x86) a flush
//! reaches the CPUs that have the address space loaded:
//!
//! - Each [`Mm`] has an [`MmContext`]: `ctx_id`, never used again;
//!   `cpumask`, the CPUs that loaded it (and may have left it); and
//!   `tlb_gen`, bumped by every flush of it.
//! - Each CPU has a [`TlbState`]: the mm it has loaded (`loaded_mm`;
//!   [`SWITCHING`] while [`switch_mm`] changes it) and, for that one and
//!   the ones before it whose translations it still has, a slot with the
//!   `ctx_id` and the `tlb_gen` those translations are known to reflect.
//! - A flush bumps `tlb_gen` (a full barrier: the PTE changes before it
//!   are visible to any CPU that then reads the new generation) and
//!   brings this CPU up to date if it has the mm loaded ([`flush_func`]).
//! - The other CPUs that have it loaded get the flush by IPI
//!   (`smp_call_function_many`, waiting): their handler does the same. A
//!   CPU that left the mm is not interrupted: its slot stays behind.
//! - A kernel thread uses no user memory, so a switch to one leaves the
//!   table loaded and makes the CPU lazy ([`enter_lazy_tlb`]). A lazy CPU
//!   is interrupted only if page tables are freed, which it may walk: it
//!   goes to the kernel's table. Its slot is checked when user code runs
//!   again, as if the mm had been loaded then.
//! - [`switch_mm`] follows Linux switch_mm_irqs_off: `loaded_mm` =
//!   SWITCHING, this CPU's cpumask bit set, a full barrier, `tlb_gen`
//!   read, then the table loaded in the mm's slot, flushing it if it is
//!   behind, and `loaded_mm` set. A flusher that finds another mm loaded
//!   made its PTE change before the barrier, so this CPU sees the new
//!   generation; else it finds SWITCHING or the mm, and interrupts it.
//!
//! A page fault that installs an entry, or adds rights to one, flushes no
//! other CPU ([`fix_spurious_fault`]): at worst that one faults too.
//!
//! Generations order flushes: a CPU whose slot already covers a flush
//! skips it; one more than one generation behind flushes all.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering, fence};

use crate::arch::{CurrentArch, TlbSlot};
use crate::cpu::this_id;
use crate::mm::{Mm, PAGE_SHIFT, page_align_down};
use crate::sync::local_irq_guard;
use crate::task::sched::get_ticks;
use crate::util::cpumask::{CpuMask, CpuSet};

use crate::arch::tlb as arch;
pub use crate::arch::tlb::ArchCtx;

/// Stride of a 2MB-page range
pub const PMD_SHIFT: u32 = 21;
/// `end` of a flush of the whole address space
const FLUSH_ALL: u64 = u64::MAX;

/// `TlbState::loaded_mm` while `switch_mm` changes it (never an `Mm`
/// address: those are aligned)
const SWITCHING: usize = 1;

/// The `ctx_id` of a slot with no address space's translations
const NO_CTX: u64 = 0;
/// The kernel's table's `ctx_id`. Its generation is always 0: it has no
/// user translations to flush.
const KERNEL_CTX: u64 = 1;
/// The last `ctx_id` given out (Linux last_mm_ctx_id). For all CPUs, as an
/// id names an address space on each; changed when one is made only.
static LAST_CTX_ID: AtomicU64 = AtomicU64::new(KERNEL_CTX);

/// Ticks between two trims of a cpumask: a second
const TRIM_TICKS: u64 = 1000 / crate::task::sched::TICK_MS;

/// TLB state of an address space (Linux mm_context_t)
pub struct MmContext {
    /// Names it in the CPUs' slots; no later one gets the same
    ctx_id: u64,
    /// CPUs that loaded it. One that left it stays until a flush reaches
    /// it ([`flush_func`]): a switch changes this shared mask only when it
    /// must.
    cpumask: CpuMask,
    /// Bumped by every flush (Linux context.tlb_gen)
    tlb_gen: AtomicU64,
    /// When the next flush interrupts the CPUs that left it too, to take
    /// them off `cpumask`, in ticks (Linux next_trim_cpumask)
    next_trim: AtomicU64,
    /// Changes under way whose flush is still to come ([`FlushPending`];
    /// Linux mm->tlb_flush_pending)
    flush_pending: AtomicU32,
    /// Arch state (arm64: the ASID)
    pub arch: ArchCtx,
}

impl MmContext {
    pub fn new() -> Self {
        Self {
            ctx_id: LAST_CTX_ID.fetch_add(1, Ordering::Relaxed) + 1,
            cpumask: CpuMask::new(),
            tlb_gen: AtomicU64::new(0),
            next_trim: AtomicU64::new(get_ticks() + TRIM_TICKS),
            flush_pending: AtomicU32::new(0),
            arch: arch::new_ctx(),
        }
    }

    /// Once a second a flush is for every CPU of the mask (Linux
    /// should_trim_cpumask)
    fn should_trim(&self) -> bool {
        let now = get_ticks();
        let due = now > self.next_trim.load(Ordering::Relaxed);
        if due {
            self.next_trim.store(now + TRIM_TICKS, Ordering::Relaxed);
        }
        due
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

/// The translations a CPU has of one address space (Linux tlb_context)
struct Slot {
    /// Whose, or [`NO_CTX`]
    ctx_id: AtomicU64,
    /// The `tlb_gen` they reflect
    tlb_gen: AtomicU64,
}

impl Slot {
    const fn new(ctx_id: u64) -> Self {
        Self {
            ctx_id: AtomicU64::new(ctx_id),
            tlb_gen: AtomicU64::new(0),
        }
    }
}

/// One CPU's TLB state (Linux cpu_tlbstate). Written by its own CPU
/// only, with interrupts disabled (the flush IPI handler runs there
/// too); atomics so that no `unsafe` is needed. Others read `loaded_mm`
/// and `lazy`.
struct TlbState<const N: usize> {
    /// The `Mm` loaded (its address), 0 for the kernel's table, or
    /// [`SWITCHING`]. The loaded `Mm` stays alive until this CPU
    /// switches away: its task holds a reference until then, or the run
    /// queue if the CPU is lazy (`CpuRunQueue::lazy_mm`).
    loaded_mm: AtomicUsize,
    /// A kernel thread runs, or a task past exit_mm: `loaded_mm` is not
    /// used, and may be behind (Linux cpu_tlbstate_shared.is_lazy)
    lazy: AtomicBool,
    /// The slot of the address space loaded
    loaded_slot: AtomicUsize,
    /// The slot to take next for one that has none
    next_slot: AtomicUsize,
    slots: [Slot; N],
}

impl<const N: usize> TlbState<N> {
    /// A CPU as it starts: on the kernel's table, in slot 0
    const fn new() -> Self {
        let mut slots = [const { Slot::new(NO_CTX) }; N];
        slots[0] = Slot::new(KERNEL_CTX);
        Self {
            loaded_mm: AtomicUsize::new(0),
            lazy: AtomicBool::new(false),
            loaded_slot: AtomicUsize::new(0),
            next_slot: AtomicUsize::new(1),
            slots,
        }
    }

    /// The slot for the address space `ctx_id`, whose generation is
    /// `tlb_gen`: its own, flushed if it is behind, or else the next in
    /// turn (Linux choose_new_asid)
    fn choose_slot(&self, ctx_id: u64, tlb_gen: u64) -> TlbSlot {
        let has = |s: &Slot| s.ctx_id.load(Ordering::Relaxed) == ctx_id;
        if let Some(index) = self.slots.iter().position(has) {
            let behind = self.slots[index].tlb_gen.load(Ordering::Relaxed) < tlb_gen;
            return TlbSlot {
                index,
                flush: behind,
            };
        }
        let index = self.next_slot.load(Ordering::Relaxed) % N;
        self.next_slot.store(index + 1, Ordering::Relaxed);
        TlbSlot { index, flush: true }
    }

    /// The slot of the address space loaded
    fn loaded(&self) -> &Slot {
        &self.slots[self.loaded_slot.load(Ordering::Relaxed)]
    }

    /// This CPU uses `mm` or is switching, maybe to it: a flush must
    /// interrupt it (Linux should_flush_tlb). Read from another CPU.
    fn uses(&self, mm: usize) -> bool {
        // `lazy` is cleared before `loaded_mm` changes, so read after it
        let loaded = self.loaded_mm.load(Ordering::Acquire);
        !self.lazy.load(Ordering::Relaxed) && (loaded == SWITCHING || loaded == mm)
    }
}

crate::percpu! {
    /// Per-CPU TLB state: a flusher reads which mm the CPUs of its mask
    /// have loaded, no more
    static TLB_STATE: TlbState<{ arch::NR_SLOTS }> = TlbState::new();
}

fn this_state() -> &'static TlbState<{ arch::NR_SLOTS }> {
    TLB_STATE.this()
}

/// A flush request (Linux flush_tlb_info)
struct FlushInfo<'a> {
    mm: &'a Mm,
    start: u64,
    end: u64,
    stride_shift: u32,
    freed_tables: bool,
    /// The generation this flush brings a CPU to
    new_gen: u64,
}

/// What `TlbState::loaded_mm` has for `mm`
fn mm_word(mm: &Mm) -> usize {
    core::ptr::from_ref(mm).addr()
}

/// Flush [start, end) of `mm` (one entry per `1 << stride_shift`
/// bytes; `freed_tables`: page tables of the range were freed, so the
/// paging-structure caches must go too) on every CPU that may use it
/// (Linux flush_tlb_mm_range). Thread context; interrupts may be off
/// (a syscall), never under an IrqSpinlock.
pub fn flush_tlb_mm_range(mm: &Mm, start: u64, end: u64, stride_shift: u32, freed_tables: bool) {
    let ctx = mm.context();
    if arch::flush_mm_range(&ctx.arch, start, end, stride_shift, freed_tables) {
        return;
    }
    // Full barrier: the PTE changes are visible before the generation,
    // and before the cpumask and the CPUs' `loaded_mm` are read
    let new_gen = ctx.tlb_gen.fetch_add(1, Ordering::SeqCst) + 1;
    fence(Ordering::SeqCst);
    let info = FlushInfo {
        mm,
        start,
        end,
        stride_shift,
        freed_tables,
        new_gen,
    };
    {
        let _irq = local_irq_guard();
        if this_state().loaded_mm.load(Ordering::Relaxed) == mm_word(mm) {
            flush_func(&info);
        }
    }
    // Waits for all of them, so `info` stays
    let others = cpus_to_flush(&info, this_id());
    if !others.is_empty() {
        crate::smp::smp_call_many_ref(&others, flush_func, &info);
    }
}

/// The CPUs but `me` to interrupt for `f` (Linux native_flush_tlb_multi):
/// those that use it. All that ever loaded it if page tables were freed,
/// as a lazy CPU may walk those, and now and then to trim the mask.
fn cpus_to_flush(f: &FlushInfo<'_>, me: u32) -> CpuSet {
    let ctx = f.mm.context();
    let mut cpus = ctx.cpumask.snapshot();
    cpus.clear(me);
    if cpus.is_empty() || f.freed_tables || ctx.should_trim() {
        return cpus;
    }
    let mut using = CpuSet::new();
    for cpu in cpus.iter() {
        if TLB_STATE.get(cpu).uses(mm_word(f.mm)) {
            using.set(cpu);
        }
    }
    using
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
/// interrupts disabled: nothing if the mm is not loaded here (its slot is
/// flushed at its next load; until then the CPU is off its mask) or this
/// CPU already reflects `f.new_gen`; a ranged flush if `f` is the only
/// generation it misses, else all. A lazy CPU leaves the mm.
fn flush_func(f: &FlushInfo<'_>) {
    let st = this_state();
    let ctx = f.mm.context();
    if st.loaded_mm.load(Ordering::Relaxed) != mm_word(f.mm) {
        ctx.cpumask.clear(this_id());
        return;
    }
    if st.lazy.load(Ordering::Relaxed) {
        // Barely dearer than a flush, and no later one comes here
        switch_mm_irqs_off(None);
        return;
    }
    let slot = st.loaded();
    let local = slot.tlb_gen.load(Ordering::Relaxed);
    if f.new_gen <= local {
        return;
    }
    let mm_gen = ctx.tlb_gen.load(Ordering::Acquire);
    let partial = f.end != FLUSH_ALL && f.new_gen == local + 1 && f.new_gen == mm_gen;
    if partial {
        // INVLPG drops the paging-structure caches too (freed_tables)
        local_flush(f.start, f.end, f.stride_shift, arch::local_flush_user);
    } else {
        arch::local_flush_user();
    }
    slot.tlb_gen.store(mm_gen, Ordering::Relaxed);
}

/// This CPU starts taking flush IPIs (`smp::set_active`): drop what it
/// may have cached before, which a kernel-range flush did not reach
pub fn cpu_active() {
    let _irq = local_irq_guard();
    arch::local_flush_all();
}

/// Switch this CPU to the address space `next` (Linux switch_mm). Called
/// by the scheduler before a context switch and by exec; interrupts are
/// disabled for the switch.
pub fn switch_mm(next: &Mm) {
    let _irq = local_irq_guard();
    switch_mm_irqs_off(Some(next));
}

/// This CPU goes on without user memory (Linux enter_lazy_tlb), with
/// interrupts disabled: what it has loaded stays, and the caller keeps
/// that `Mm` alive until the next [`switch_mm`] is done.
pub fn enter_lazy_tlb() {
    let st = this_state();
    if st.loaded_mm.load(Ordering::Relaxed) != 0 {
        st.lazy.store(true, Ordering::Relaxed);
    }
}

/// The address space loaded is used again after a lazy time: flush it if
/// it is behind (Linux switch_mm_irqs_off, prev == next with was_lazy)
fn leave_lazy_tlb(st: &TlbState<{ arch::NR_SLOTS }>, mm: &Mm) {
    // Pairs with the flusher's: it sees us not lazy, or we see its
    // generation
    fence(Ordering::SeqCst);
    let ctx = mm.context();
    let tlb_gen = ctx.tlb_gen.load(Ordering::Acquire);
    if st.loaded().tlb_gen.load(Ordering::Relaxed) == tlb_gen {
        return;
    }
    arch::local_flush_user();
    st.loaded().tlb_gen.store(tlb_gen, Ordering::Relaxed);
}

/// Load `next`'s table, or the kernel's
fn switch_mm_irqs_off(next: Option<&Mm>) {
    let cpu = this_id();
    let st = this_state();
    let next_ptr = next.map_or(0, mm_word);
    let prev = st.loaded_mm.load(Ordering::Relaxed);
    let was_lazy = st.lazy.load(Ordering::Relaxed);
    if was_lazy {
        st.lazy.store(false, Ordering::Relaxed);
    }
    if prev == next_ptr {
        // Threads of one process: flushes of it reached this CPU, unless
        // it was lazy between the two
        if let (true, Some(mm)) = (was_lazy, next) {
            leave_lazy_tlb(st, mm);
        }
        return;
    }
    st.loaded_mm.store(SWITCHING, Ordering::Release);
    let (root, ctx_id) = match next {
        Some(mm) => {
            let ctx = mm.context();
            if !ctx.cpumask.test(cpu) {
                ctx.cpumask.set(cpu);
            }
            (mm.pgd(), ctx.ctx_id)
        }
        None => (kernel_root(), KERNEL_CTX),
    };
    // Pairs with the flusher's: either it sees SWITCHING (and our bit),
    // or we see its generation
    fence(Ordering::SeqCst);
    let tlb_gen = next.map_or(0, |mm| mm.context().tlb_gen.load(Ordering::Acquire));
    let new = if arch::keeps_slots() {
        st.choose_slot(ctx_id, tlb_gen)
    } else {
        TlbSlot {
            index: 0,
            flush: true,
        }
    };
    if new.flush {
        let slot = &st.slots[new.index];
        slot.ctx_id.store(ctx_id, Ordering::Relaxed);
        slot.tlb_gen.store(tlb_gen, Ordering::Relaxed);
    }
    // SAFETY: `next`'s table (its mm is pinned by the caller until the
    // next switch away) or the kernel's, which lives forever. A slot not
    // flushed has this address space's translations, as of `tlb_gen`.
    unsafe { arch::load_mm(root, next.map(|m| &m.context().arch), new) };
    st.loaded_slot.store(new.index, Ordering::Relaxed);
    st.loaded_mm.store(next_ptr, Ordering::Relaxed);
}

/// The table without user memory (x86 swapper, arm64 empty TTBR0)
fn kernel_root() -> u64 {
    use crate::arch::SchedArch;
    <CurrentArch as SchedArch>::SchedPageTable::kernel_root()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Load `ctx_id` at `tlb_gen` in the slot chosen, as a switch does
    fn load<const N: usize>(st: &TlbState<N>, ctx_id: u64, tlb_gen: u64) -> TlbSlot {
        let new = st.choose_slot(ctx_id, tlb_gen);
        st.slots[new.index].ctx_id.store(ctx_id, Ordering::Relaxed);
        st.slots[new.index]
            .tlb_gen
            .store(tlb_gen, Ordering::Relaxed);
        new
    }

    #[test]
    fn slot_kept_until_a_flush_it_missed() {
        let st = TlbState::<6>::new();
        let first = load(&st, 2, 5);
        assert!(first.flush);
        load(&st, 3, 0);
        // Back, with no flush meanwhile
        let index = first.index;
        assert_eq!(
            load(&st, 2, 5),
            TlbSlot {
                index,
                flush: false
            }
        );
        // Back, after one
        load(&st, 3, 0);
        assert_eq!(load(&st, 2, 6), TlbSlot { index, flush: true });
        // The kernel's table is never behind
        assert!(!load(&st, KERNEL_CTX, 0).flush);
    }

    #[test]
    fn slots_are_reused_in_turn() {
        let st = TlbState::<6>::new();
        for id in 2..14 {
            let new = load(&st, id, 0);
            assert_eq!(new.index as u64, (id - 1) % 6);
            assert!(new.flush);
        }
        // Long gone
        assert!(load(&st, 2, 0).flush);
    }
}
