//! Kernel stacks with guard gaps (Linux CONFIG_VMAP_STACK,
//! kernel/fork.c alloc_thread_stack_node)
//!
//! Every task's kernel stack is `THREAD_SIZE` bytes of single pages
//! mapped at the start of its own 64KB slot of a dedicated kernel area
//! (`paging::VMSTACK_START`); the rest of the slot stays unmapped, so a
//! stack that overflows faults in the gap instead of overwriting the
//! memory below it. The fault cannot run on the overflowed stack: x86
//! takes it as a double fault on an IST stack, arm64's exception entry
//! sees SP leave the stack (bit 15 of SP set: slots are 64KB-aligned
//! and no EL1 stack is larger than 32KB) and switches to this CPU's
//! overflow stack. Both panic with "kernel stack overflow". Each CPU's
//! IRQ stack (`crate::irq_stack`) is one of these stacks too.
//!
//! Slot 0 is never used (the gap below slot 1's stack). A freed stack's
//! pages are unmapped and freed at once, but its slot is reused only
//! after a flush of the whole area on every CPU (Linux vmalloc's lazy
//! purge), done by `alloc` in thread context once `DIRTY_MAX` slots
//! wait for it (or no clean slot is left): a stack is freed at the end of a
//! context switch, where interrupts may be off and IPIs must not be
//! waited for. Slots are taken lowest first, so the page tables of the
//! area stay those of the stacks in use (they are never freed).
//!
//! A stack is a [`VmStack`], its slot's ownership token: dropping it
//! parks up to [`NR_CACHED_STACKS`] mapped stacks in the calling CPU's
//! lock-free [`CACHED_STACKS`] cache (Linux `cached_stacks` in
//! `kernel/fork.c`) so the common fork/exit cycle avoids global `VMAP`
//! contention, frame allocation, page-table updates, and TLB shootdowns
//! (the cached slot keeps its exact VA->PA mapping). Only when the
//! per-CPU cache is empty (`alloc`) or full (`drop`) does it fall back
//! to `VMAP`. A task holds its own stack in a [`StackSlot`] until its
//! exit hands it to the next task to free.
//!
//! Locking: `CACHED_STACKS` is lock-free per-CPU (`AtomicU64` slots with
//! `swap`/`compare_exchange`, safe against preemption/reentrancy; skipped
//! before per-CPU init or in interrupt context). `VMAP`
//! (`vmalloc::LazyVmap`) pairs a spin-leaf bitmap lock (thread context
//! only: a stack may be freed with interrupts off, never from an
//! interrupt handler) with a sleeping purge mutex; frames are allocated,
//! mapped and freed outside both.

use core::sync::atomic::{AtomicU64, Ordering};

use super::vmalloc::{LazyVmap, VmArea};
use crate::arch::paging::VMSTACK_START;
use crate::mm::PAGE_SIZE;

/// Kernel stack size (Linux THREAD_SIZE on x86-64 and arm64)
pub const THREAD_SIZE: usize = 16 * 1024;

/// Slot size: the stack, then the unmapped gap the next stack's
/// overflow lands in (arm64's entry check needs 64KB alignment)
pub const SLOT_SIZE: u64 = 64 * 1024;

/// Slots in the area (512MB: at most this many kernel stacks)
const NR_SLOTS: usize = 8192;

/// Freed slots that wait for a flush before it is done (Linux
/// lazy_max_pages)
const DIRTY_MAX: usize = 64;

/// Mapped stacks cached per CPU (Linux `NR_CACHED_STACKS` in `kernel/fork.c`).
const NR_CACHED_STACKS: usize = 2;

const WORDS: usize = NR_SLOTS / 64;

/// Pages of one stack
const STACK_PAGES: usize = THREAD_SIZE / PAGE_SIZE as usize;

/// End of the stack area
#[cfg(test)]
const VMSTACK_END: u64 = VMSTACK_START + NR_SLOTS as u64 * SLOT_SIZE;

/// Lock-free per-CPU cache of already-mapped [`VmStack`] base addresses
/// (0 = empty slot). Keeping the exact VA->PA mapping avoids TLB flushes
/// and global `VMAP` locking on the common fork/exit path.
struct StackCache([AtomicU64; NR_CACHED_STACKS]);

impl StackCache {
    const fn new() -> Self {
        Self([const { AtomicU64::new(0) }; NR_CACHED_STACKS])
    }

    fn pop(&self) -> Option<u64> {
        for slot in &self.0 {
            if slot.load(Ordering::Relaxed) != 0 {
                let base = slot.swap(0, Ordering::AcqRel);
                if base != 0 {
                    return Some(base);
                }
            }
        }
        None
    }

    fn push(&self, base: u64) -> bool {
        debug_assert_ne!(base, 0);
        for slot in &self.0 {
            if slot.load(Ordering::Relaxed) == 0
                && slot
                    .compare_exchange(0, base, Ordering::AcqRel, Ordering::Relaxed)
                    .is_ok()
            {
                return true;
            }
        }
        false
    }
}

crate::percpu! {
    /// Per-CPU mapped stack cache (Linux `DEFINE_PER_CPU(cached_stacks)`).
    static CACHED_STACKS: StackCache = StackCache::new();
}

/// Kernel-stack slot allocator with lazy cross-CPU TLB purge: slot 0 is
/// permanently reserved (guard below slot 1) and slots are allocated
/// lowest-first so page tables stay packed.
static VMAP: LazyVmap<WORDS> =
    LazyVmap::new("vmstack", VMSTACK_START, SLOT_SIZE, DIRTY_MAX, true, true);

/// A kernel stack from [`alloc`], owned: dropping it unmaps and frees
/// its pages (code that runs on it, through its address, is `unsafe`
/// and keeps the token meanwhile). A leaked one keeps its slot.
///
/// # Invariants
///
/// `0` is the stack pages of a slot `alloc` took for this holder alone,
/// all mapped.
#[must_use]
pub struct VmStack(VmArea);

impl VmStack {
    /// The lowest address
    #[inline]
    pub fn base(&self) -> u64 {
        self.0.base()
    }

    /// The top (`base + THREAD_SIZE`), where the stack starts
    #[inline]
    pub fn top(&self) -> u64 {
        self.base() + THREAD_SIZE as u64
    }

    /// Keep it for good (a CPU's own stacks); its base
    pub fn leak(self) -> u64 {
        let base = self.base();
        core::mem::forget(self);
        base
    }

    /// The stack at `base`, out of a leaked token
    ///
    /// # Safety
    ///
    /// `base` is from [`leak`](Self::leak) of a stack no token holds
    /// now (made again at most once).
    unsafe fn from_base(base: u64) -> Self {
        debug_assert!(contains(base) && (base - VMSTACK_START).is_multiple_of(SLOT_SIZE));
        // SAFETY: the stack pages of `base`'s slot, from `alloc`, whose
        // token is gone (the caller's guarantee)
        // INVARIANT: as the leaked token's
        Self(unsafe { VmArea::new(base, STACK_PAGES) })
    }
}

impl Drop for VmStack {
    /// Park in this CPU's lock-free stack cache if a slot is free (keeping
    /// its VA->PA mapping intact, no TLB flush needed); otherwise unmap and
    /// free its pages and mark its `VMAP` slot dirty for lazy cross-CPU purge.
    fn drop(&mut self) {
        let base = self.base();
        if crate::cpu::try_this_id().is_some()
            && !crate::sync::in_interrupt()
            && CACHED_STACKS.this().push(base)
        {
            return;
        }
        self.0.unmap_and_free(STACK_PAGES);
        VMAP.put_va(base, 1);
    }
}

/// The kernel stack a task owns (Linux task->stack), taken out once to
/// be freed after its last switch away; empty for a task on a stack it
/// does not own (the boot and idle stacks). A stack still in it when it
/// is dropped is freed.
///
/// # Invariants
///
/// `base` is 0 or the base of a leaked [`VmStack`] this slot owns.
pub struct StackSlot {
    base: AtomicU64,
}

impl StackSlot {
    /// No stack
    pub const fn empty() -> Self {
        // INVARIANT: 0
        Self {
            base: AtomicU64::new(0),
        }
    }

    /// Hold `s` (the slot is empty)
    pub fn set(&self, s: VmStack) {
        // INVARIANT: a leaked token, held here from now on
        let old = self.base.swap(s.leak(), Ordering::AcqRel);
        assert_eq!(old, 0, "task stack set twice");
    }

    /// The stack, if still held: the slot is empty after
    pub fn take(&self) -> Option<VmStack> {
        // INVARIANT: 0, the stack handed to the caller
        let base = self.base.swap(0, Ordering::AcqRel);
        // SAFETY: a leaked token this slot owned (type invariant), taken
        // out once by the swap
        (base != 0).then(|| unsafe { VmStack::from_base(base) })
    }
}

impl Drop for StackSlot {
    fn drop(&mut self) {
        drop(self.take());
    }
}

/// Allocate a zeroed kernel stack: first try this CPU's lock-free
/// [`CACHED_STACKS`] cache, falling back to `VMAP` + frame allocation.
/// Thread context (slow path may flush every CPU's TLB).
pub fn alloc() -> Option<VmStack> {
    let stack = if crate::cpu::try_this_id().is_some()
        && let Some(base) = CACHED_STACKS.this().pop()
    {
        // SAFETY: `base` was parked in `CACHED_STACKS` by `VmStack::drop`
        // with its `STACK_PAGES` frames still mapped and exclusively owned,
        // and claimed once by `StackCache::pop`'s atomic swap.
        unsafe { VmStack::from_base(base) }
    } else {
        alloc_fresh()?
    };
    // SAFETY: `stack`'s `THREAD_SIZE` bytes are mapped RW and exclusively owned.
    unsafe {
        core::ptr::write_bytes(
            crate::util::addr::vmalloc::<u8>(stack.base()),
            0,
            THREAD_SIZE,
        )
    };
    Some(stack)
}

/// Slow path of [`alloc`]: reserve a fresh `VMAP` slot and map `STACK_PAGES`
/// newly allocated frames.
fn alloc_fresh() -> Option<VmStack> {
    let slot = VMAP.take(1)?;
    let base = VMAP.va(slot);
    // SAFETY: the stack pages of the slot just taken, ours alone until
    // released
    let mut area = unsafe { VmArea::new(base, STACK_PAGES) };
    for i in 0..STACK_PAGES {
        let mapped = crate::FRAME_ALLOCATOR.alloc().is_some_and(|pa| {
            // SAFETY: a fresh frame, ours, handed to the area
            let ok = unsafe { area.map(i, pa) };
            if !ok {
                crate::FRAME_ALLOCATOR.free(pa);
            }
            ok
        });
        if !mapped {
            area.unmap_and_free(i);
            VMAP.put(slot, 1);
            return None;
        }
    }
    // INVARIANT: the slot's stack pages, all mapped, ours alone
    Some(VmStack(area))
}

/// `addr` lies in the kernel stack area (not in the linear map: no
/// virt_to_phys, no DMA)
pub fn contains(addr: u64) -> bool {
    VMAP.contains(addr)
}

/// `addr` lies in a guard gap: a stack overflowed into it
pub fn in_guard(addr: u64) -> bool {
    contains(addr) && (addr - VMSTACK_START) % SLOT_SIZE >= THREAD_SIZE as u64
}

/// The base of the stack a fault at `addr` in a guard gap overflowed:
/// the one in the slot above the gap
pub fn overflowed(addr: u64) -> Option<u64> {
    in_guard(addr)
        .then(|| (addr - VMSTACK_START) / SLOT_SIZE * SLOT_SIZE + VMSTACK_START + SLOT_SIZE)
}

/// The bounds of the stack `addr` lies on, if it is one of this area's
/// (mapped or not: a slot's stack part)
#[cfg_attr(
    all(not(test), not(target_arch = "x86_64")),
    expect(dead_code, reason = "used by x86-64 stack trace unwinder")
)]
pub fn bounds(addr: u64) -> Option<core::ops::Range<u64>> {
    if !contains(addr) || in_guard(addr) {
        return None;
    }
    let base = addr - (addr - VMSTACK_START) % SLOT_SIZE;
    Some(base..base + THREAD_SIZE as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guard_gaps() {
        let b = VMAP.va(5);
        assert!(!in_guard(b));
        assert!(!in_guard(b + THREAD_SIZE as u64 - 1));
        assert!(in_guard(b + THREAD_SIZE as u64));
        assert!(in_guard(b - 8));
        assert!(!contains(VMSTACK_END));
        // An overflow below slot 5's stack is slot 5's
        assert_eq!(overflowed(b - 8), Some(b));
        assert_eq!(overflowed(b + THREAD_SIZE as u64), Some(VMAP.va(6)));
        assert_eq!(overflowed(b), None);
        assert_eq!(bounds(b + 100), Some(b..b + THREAD_SIZE as u64));
        assert_eq!(bounds(b - 8), None);
    }

    #[test]
    fn stack_cache_push_pop_and_full() {
        let cache = StackCache::new();
        assert_eq!(cache.pop(), None);

        let s1 = VMAP.va(1);
        let s2 = VMAP.va(2);
        let s3 = VMAP.va(3);
        assert!(cache.push(s1));
        assert!(cache.push(s2));
        // Cache full (NR_CACHED_STACKS = 2): caller falls back to unmap+VMAP.put
        assert!(!cache.push(s3));

        let mut got = [cache.pop().unwrap(), cache.pop().unwrap()];
        got.sort_unstable();
        assert_eq!(got, [s1, s2]);
        assert_eq!(cache.pop(), None);

        // Slots are reusable after pop
        assert!(cache.push(s3));
        assert_eq!(cache.pop(), Some(s3));
        assert_eq!(cache.pop(), None);
    }
}
