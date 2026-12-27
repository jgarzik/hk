//! Fallible `Box` and `Arc` construction (Rust-for-Linux
//! `KBox::new(x, flags)?`, `Arc::new(x, flags)?`).
//!
//! The global allocator cannot fail gracefully: a null block panics,
//! so the heap does not return one to a caller that may sleep
//! (`Gfp::NOFAIL`, `mm::alloc::heap`). Linux returns ENOMEM from every
//! object allocation a syscall makes, so kernel objects are built
//! through these instead of `Box::new`/`Arc::new` (clippy's
//! `disallowed_methods` enforces it); their allocations are made in a
//! [`may_fail`] scope and can fail:
//!
//! - [`try_box`] allocates fallibly, then hands the block to `Box`.
//! - `*_nofail` are the explicit infallible forms, for boot-time setup
//!   and paths Linux cannot fail either.
//! - [`try_arc`] and [`try_arc_cyclic`] keep std's `Arc` (its `Weak`,
//!   `new_cyclic` and `dyn` coercion are needed and nightly-only to
//!   replicate): the `ArcInner` block is allocated fallibly first and
//!   parked in this CPU's reserve slot, and the allocation `Arc::new`
//!   then makes is served from it (`take_reserved`, called by the
//!   heap). The block's layout is std's `ArcInner<T>`: `#[repr(C)]`
//!   strong and weak counts, then `T`. Should that ever change, the
//!   block is left over and debug builds panic ([`selftest`] checks
//!   several layouts at boot).
//!
//! The reserve is set with this CPU's interrupts off and taken by the
//! allocation `Arc::new` starts with, which turns them back to what
//! they were (`new_cyclic` allocates before calling its closure, which
//! may then sleep). Nothing else runs on the CPU meanwhile, so the
//! block is its caller's in any context: a thread, or an interrupt
//! handler making an `Arc` with GFP_ATOMIC, whose own reserve the
//! thread it interrupted never sees. An allocation that runs with
//! interrupts on has no reserve to take, whatever a slot holds: it may
//! have been moved to another CPU since it looked the slot up.
//!
//! The heap takes no flags: an allocation is GFP_KERNEL unless the call
//! names another GFP ([`with_gfp`], [`try_box_gfp`], [`try_arc_gfp`];
//! Rust-for-Linux `KBox::new(x, GFP_ATOMIC)`). Only a site where Linux
//! itself allocates GFP_ATOMIC or GFP_NOWAIT in atomic context names
//! one; an unnamed allocation there fails the boot (`MIGHT_ALLOC:FAIL`,
//! `sync::lockdep::might_alloc`, in every build).

use alloc::boxed::Box;
use alloc::sync::{Arc, Weak};
use core::alloc::Layout;
use core::sync::atomic::{AtomicPtr, AtomicUsize, Ordering::Relaxed};

use crate::mm::alloc::page_alloc::Gfp;
use crate::util::error::KernelError;

/// One CPU's reserved block: its address, size and alignment, and the
/// interrupt state to go back to once it is taken. Set (`ptr` not
/// null) only while the CPU's interrupts are off.
struct Reserve {
    ptr: AtomicPtr<u8>,
    size: AtomicUsize,
    align: AtomicUsize,
    irq: crate::sync::ParkedIrq,
}

crate::percpu! {
    static RESERVE: Reserve = Reserve {
    ptr: AtomicPtr::new(core::ptr::null_mut()),
    size: AtomicUsize::new(0),
    align: AtomicUsize::new(0),
    irq: crate::sync::ParkedIrq::new(),
};
}

crate::percpu! {
    /// This CPU's named heap GFP ([`with_gfp`]): 0 for none, else
    /// `NAMED | interrupt depth << 32 | gfp`
    static GFP_CX: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
}

/// Reserved blocks the allocation they were made for did not take:
/// none ever, or [`selftest`] fails the boot
static UNTAKEN: AtomicUsize = AtomicUsize::new(0);

/// A [`GFP_CX`] value is set
const NAMED: u64 = 1 << 63;

/// Run `f` with `gfp` named for its heap allocations (Linux passes the
/// GFP to each call: GFP_ATOMIC, GFP_NOWAIT). A GFP that may sleep
/// (RECLAIM) names nothing: that is the default. Otherwise preemption
/// is off for `f` (the section is atomic, as a Linux GFP_ATOMIC caller
/// is), the name is this CPU's, and an interrupt arriving meanwhile does
/// not see it. Scopes nest, the inner one winning. `f` allocates only
/// through fallible calls (`try_*`): an infallible one would panic
/// where the GFP fails.
pub fn with_gfp<R>(gfp: Gfp, f: impl FnOnce() -> R) -> R {
    use crate::arch::{CurrentArch, PerCpuOps};
    if gfp.contains(Gfp::RECLAIM) || cfg!(test) {
        return f();
    }
    crate::arch::preempt_disable();
    let cx = GFP_CX.this();
    let depth = u64::from(CurrentArch::interrupt_depth());
    // This CPU's word alone, and an interrupt nesting a scope restores
    // it: a load and a store (Linux: the GFP is an argument)
    let old = cx.load(Relaxed);
    cx.store(NAMED | depth << 32 | u64::from(gfp.bits()), Relaxed);
    let r = f();
    cx.store(old, Relaxed);
    crate::arch::preempt_enable();
    r
}

/// The GFP named by a [`with_gfp`] around this allocation, if any
pub fn named_gfp() -> Option<Gfp> {
    use crate::arch::{CurrentArch, PerCpuOps};
    if cfg!(test) {
        return None;
    }
    let cx = GFP_CX.this().load(Relaxed);
    let depth = u64::from(CurrentArch::interrupt_depth());
    if cx & NAMED == 0 || (cx >> 32) & 0x7fff_ffff != depth {
        return None;
    }
    Some(Gfp::from_bits_truncate(cx as u32))
}

/// Run `f`, whose heap allocations have an error path: they fail when
/// memory cannot be had, where any other allocation that may sleep
/// waits until it can (`Gfp::NOFAIL`: `Box::new`, a `Vec` growing, all
/// that would panic on a null block). What Linux says in each call's
/// GFP (no __GFP_NOFAIL) is this task's for the scope
/// (`pf::KMALLOC_MAYFAIL`); an interrupt handler's allocations cannot
/// wait in any case. `f` is the allocating call alone.
pub fn may_fail<R>(f: impl FnOnce() -> R) -> R {
    if cfg!(test) || crate::sync::in_interrupt() {
        return f();
    }
    crate::mm::memalloc_scope(crate::task::pf::KMALLOC_MAYFAIL, f)
}

/// This heap allocation is one of a [`may_fail`] scope
pub fn in_may_fail() -> bool {
    !cfg!(test)
        && !crate::sync::in_interrupt()
        && crate::task::current::current().has_flag(crate::task::pf::KMALLOC_MAYFAIL)
}

/// A block of `layout` (not of size 0) from the heap, or null: the
/// allocation of the `try_*` forms
fn try_alloc(layout: Layout) -> *mut u8 {
    // SAFETY: a nonzero size (the callers check)
    may_fail(|| unsafe { alloc::alloc::alloc(layout) })
}

/// [`try_box`] with `gfp` named (Rust-for-Linux `KBox::new(v, gfp)`)
pub fn try_box_gfp<T>(v: T, gfp: Gfp) -> Result<Box<T>, KernelError> {
    with_gfp(gfp, || try_box(v))
}

/// [`try_arc`] with `gfp` named (Rust-for-Linux `Arc::new(v, gfp)`)
pub fn try_arc_gfp<T>(v: T, gfp: Gfp) -> Result<Arc<T>, KernelError> {
    with_gfp(gfp, || try_arc(v))
}

/// The block std's `Arc::new` allocates for a `T` (`ArcInner<T>`)
pub fn arc_layout<T>() -> Layout {
    let counts = Layout::new::<[AtomicUsize; 2]>();
    let (l, _) = counts
        .extend(Layout::new::<T>())
        .expect("arc_layout: overflow");
    l.pad_to_align()
}

/// `Box::new(v)`, or ENOMEM
pub fn try_box<T>(v: T) -> Result<Box<T>, KernelError> {
    if crate::mm::alloc::fault_inject::should_failslab() {
        return Err(KernelError::OutOfMemory);
    }
    let layout = Layout::new::<T>();
    if layout.size() == 0 {
        #[expect(
            clippy::disallowed_methods,
            reason = "a zero-sized type: no allocation to fail"
        )]
        return Ok(Box::new(v));
    }
    let p = try_alloc(layout).cast::<T>();
    if p.is_null() {
        return Err(KernelError::OutOfMemory);
    }
    // SAFETY: `p` is a fresh global-allocator block of `T`'s layout
    unsafe {
        p.write(v);
        Ok(Box::from_raw(p))
    }
}

/// `Box::new_uninit()`, or ENOMEM: for a large `T` built in place
pub fn try_box_uninit<T>() -> Result<Box<core::mem::MaybeUninit<T>>, KernelError> {
    if crate::mm::alloc::fault_inject::should_failslab() {
        return Err(KernelError::OutOfMemory);
    }
    let layout = Layout::new::<T>();
    if layout.size() == 0 {
        // No allocation to fail
        return Ok(Box::new_uninit());
    }
    let p = try_alloc(layout).cast::<core::mem::MaybeUninit<T>>();
    if p.is_null() {
        return Err(KernelError::OutOfMemory);
    }
    // SAFETY: a fresh global-allocator block of `T`'s layout, which an
    // uninitialized `T` may occupy
    Ok(unsafe { Box::from_raw(p) })
}

/// `Arc::new(v)`, or ENOMEM
pub fn try_arc<T>(v: T) -> Result<Arc<T>, KernelError> {
    #[expect(
        clippy::disallowed_methods,
        reason = "served from the block reserved for it"
    )]
    reserved(arc_layout::<T>(), || Arc::new(v))
}

/// `Arc::new_uninit()`, or ENOMEM: for a large `T` built in place
pub fn try_arc_uninit<T>() -> Result<Arc<core::mem::MaybeUninit<T>>, KernelError> {
    reserved(arc_layout::<T>(), Arc::new_uninit)
}

/// `Box::new([f(); N])` made item by item in the heap block, or ENOMEM:
/// for a large array (Linux kzalloc), which `try_box([..; N])` builds
/// on the stack first in builds that do not optimize the copy away
pub fn try_box_array<T, const N: usize>(f: impl FnMut() -> T) -> Result<Box<[T; N]>, KernelError> {
    let v = crate::util::kmem::try_vec_with(N, f)?;
    match v.into_boxed_slice().try_into() {
        Ok(b) => Ok(b),
        Err(_) => unreachable!("try_box_array: N items made"),
    }
}

/// `Box::new(f())` with the block allocated first and `f`'s value made
/// in it, or ENOMEM before `f` runs: avoids constructing a large `T` on
/// the caller's stack before moving it to the heap.
#[inline(always)]
pub fn try_box_with<T>(f: impl FnOnce() -> T) -> Result<Box<T>, KernelError> {
    let mut b = try_box_uninit::<T>()?;
    fill(&mut b, f);
    // SAFETY: the value was written just above
    Ok(unsafe { b.assume_init() })
}

/// [`try_arc_with`] with `gfp` named.
#[inline(always)]
pub fn try_arc_gfp_with<T>(gfp: Gfp, f: impl FnOnce() -> T) -> Result<Arc<T>, KernelError> {
    with_gfp(gfp, || try_arc_with(f))
}

/// `Arc::new(f())` with the block allocated first and `f`'s value made
/// in it, or ENOMEM before `f` runs: for a large `T`, which
/// `try_arc(v)` copies through the caller's frame and its own (Linux
/// fills a slab object in place, dup_task_struct). `f` must inline to
/// the value's struct expression (an `#[inline(always)]` constructor):
/// rustc returns a value from an opaque call into a temporary and
/// copies it.
#[inline(always)]
pub fn try_arc_with<T>(f: impl FnOnce() -> T) -> Result<Arc<T>, KernelError> {
    let mut a = try_arc_uninit::<T>()?;
    fill(
        Arc::get_mut(&mut a).expect("try_arc_with: a new Arc is unshared"),
        f,
    );
    // SAFETY: the value was written just above
    Ok(unsafe { a.assume_init() })
}

/// `slot.write(f())`, out of line: with `slot` a unique argument the
/// struct expression `f` inlines to is stored field by field into it,
/// where the caller would build it in its own frame first
#[inline(never)]
fn fill<T>(slot: &mut core::mem::MaybeUninit<T>, f: impl FnOnce() -> T) {
    slot.write(f());
}

/// `Arc::<[T]>::from(s)`, or ENOMEM (a refcounted copy of a slice:
/// Linux's external_name)
pub fn try_arc_slice<T: Copy>(s: &[T]) -> Result<Arc<[T]>, KernelError> {
    let counts = Layout::new::<[AtomicUsize; 2]>();
    let data = Layout::array::<T>(s.len()).map_err(|_| KernelError::OutOfMemory)?;
    let (l, _) = counts.extend(data).map_err(|_| KernelError::OutOfMemory)?;
    reserved(l.pad_to_align(), || Arc::from(s))
}

/// `Arc::<str>::from(s)`, or ENOMEM
pub fn try_arc_str(s: &str) -> Result<Arc<str>, KernelError> {
    let counts = Layout::new::<[AtomicUsize; 2]>();
    let data = Layout::array::<u8>(s.len()).map_err(|_| KernelError::OutOfMemory)?;
    let (l, _) = counts.extend(data).map_err(|_| KernelError::OutOfMemory)?;
    reserved(l.pad_to_align(), || Arc::from(s))
}

/// `Arc::new_cyclic(f)`, or ENOMEM (before `f` runs)
pub fn try_arc_cyclic<T>(f: impl FnOnce(&Weak<T>) -> T) -> Result<Arc<T>, KernelError> {
    #[expect(
        clippy::disallowed_methods,
        reason = "served from the block reserved for it"
    )]
    reserved(arc_layout::<T>(), || Arc::new_cyclic(f))
}

/// `Box::new` where a failure cannot be reported: boot-time setup, or a
/// path Linux cannot fail either (`__GFP_NOFAIL`). The heap waits for
/// the memory (`Gfp::NOFAIL`) and returns null, a panic, only to a
/// caller that cannot wait (atomic context, reclaim itself); the
/// `_nofail` calls list the kernel's infallible allocations.
#[track_caller]
pub fn box_nofail<T>(v: T) -> Box<T> {
    #[expect(clippy::disallowed_methods, reason = "the named infallible form")]
    Box::new(v)
}

/// `Arc::new`, infallible: see [`box_nofail`]
#[track_caller]
pub fn arc_nofail<T>(v: T) -> Arc<T> {
    #[expect(clippy::disallowed_methods, reason = "the named infallible form")]
    Arc::new(v)
}

/// `Arc::new(f())` built in place on the heap, infallible: see [`try_arc_with`]
#[inline(always)]
#[track_caller]
pub fn arc_nofail_with<T>(f: impl FnOnce() -> T) -> Arc<T> {
    let mut a = Arc::new_uninit();
    fill(
        Arc::get_mut(&mut a).expect("arc_nofail_with: a new Arc is unshared"),
        f,
    );
    // SAFETY: the value was written just above
    unsafe { a.assume_init() }
}

/// `Arc::new_cyclic`, infallible: see [`box_nofail`]
#[track_caller]
pub fn arc_cyclic_nofail<T>(f: impl FnOnce(&Weak<T>) -> T) -> Arc<T> {
    #[expect(clippy::disallowed_methods, reason = "the named infallible form")]
    Arc::new_cyclic(f)
}

/// Run `make`, whose first allocation is of `layout`, with a block of it
/// reserved: ENOMEM if the block cannot be had
fn reserved<R>(layout: Layout, make: impl FnOnce() -> R) -> Result<R, KernelError> {
    if crate::mm::alloc::fault_inject::should_failslab() {
        return Err(KernelError::OutOfMemory);
    }
    // Host tests (std's allocator) allocate directly
    if cfg!(test) {
        return Ok(make());
    }
    // ArcInner layouts are never zero-sized (the counts)
    let p = try_alloc(layout);
    if p.is_null() {
        return Err(KernelError::OutOfMemory);
    }
    // Interrupts off until `make`'s allocation takes the block
    // (`take_reserved`): no handler and no other task runs on this CPU
    // while its slot is set
    let irq = crate::sync::local_irq_guard();
    let r = RESERVE.this();
    r.size.store(layout.size(), Relaxed);
    r.align.store(layout.align(), Relaxed);
    irq.park(&r.irq);
    r.ptr.store(p, Relaxed);
    let out = make();
    // Still there only if not taken, and then interrupts are still off
    // and this is the same CPU. Once taken (interrupts as they were,
    // maybe another CPU now) `r` may hold another task's block, never
    // ours: ours lives on in the Arc.
    if r.ptr
        .compare_exchange(p, core::ptr::null_mut(), Relaxed, Relaxed)
        .is_ok()
    {
        // SAFETY: parked above on this CPU and not restored, the block
        // being untaken: interrupts have been off since
        unsafe { r.irq.restore() };
        // SAFETY: our block, untaken
        unsafe { alloc::alloc::dealloc(p, layout) };
        UNTAKEN.fetch_add(1, Relaxed);
        debug_assert!(false, "kalloc: Arc did not allocate ArcInner's layout");
    }
    Ok(out)
}

/// The heap's hook: the block of `layout` reserved for this
/// allocation, if there is one. A slot is set only with its CPU's
/// interrupts off, by the code that CPU runs: with them off here, the
/// slot looked up is this CPU's (they were off before the lookup: no
/// migration since) and what it holds is the caller's; with them on,
/// the caller set none.
#[inline]
pub fn take_reserved(layout: Layout) -> Option<*mut u8> {
    if cfg!(test) {
        return None;
    }
    let r = RESERVE.this();
    if r.ptr.load(Relaxed).is_null()
        || !crate::sync::irqs_disabled()
        || r.size.load(Relaxed) != layout.size()
        || r.align.load(Relaxed) != layout.align()
    {
        return None;
    }
    let p = r.ptr.swap(core::ptr::null_mut(), Relaxed);
    // SAFETY: `reserved` parked the state here when it set the block,
    // on this CPU, whose interrupts have been off since (the block was
    // still set); restored once, the slot being empty now
    unsafe { r.irq.restore() };
    Some(p)
}

/// Boot check that `Arc` takes the reserved block for a few layouts
pub fn selftest() -> crate::selftest::TestResult {
    #[repr(align(64))]
    struct Big([u8; 200]);
    let ok = try_arc(1u8).is_ok()
        && try_arc(7u64).is_ok()
        && try_arc([0u8; 3000]).is_ok()
        && try_arc(Big([0; 200])).is_ok()
        && try_arc_slice(&[7u8; 61]).is_ok_and(|a| a.len() == 61 && a[60] == 7)
        && try_arc_cyclic(|w: &Weak<u32>| w.strong_count() as u32).is_ok()
        // The closure runs preemptible: it may sleep
        && try_arc_cyclic(|_: &Weak<u32>| {
            crate::sync::might_sleep();
            1
        })
        .is_ok();
    // Nothing left over (a leftover panics in debug builds already)
    let pass = ok
        && Big([1; 200]).0[0] == 1
        && RESERVE.this().ptr.load(Relaxed).is_null()
        && UNTAKEN.load(Relaxed) == 0
        && gfp_selftest();
    if pass {
        Ok(())
    } else {
        Err(("kalloc_arc_reserve", UNTAKEN.load(Relaxed) as u64))
    }
}

/// Boot check that an interrupt handler's `Arc` is served from the
/// block reserved for it, as a thread's: made on another CPU, in its
/// call-function interrupt (none to ask on a single CPU)
pub fn irq_selftest() -> crate::selftest::TestResult {
    /// 0: not run, 1: an Arc was made in an interrupt handler, 2: not
    static MADE: AtomicUsize = AtomicUsize::new(0);
    fn make() {
        let ok = crate::sync::in_interrupt()
            && try_arc_gfp(7u64, Gfp::ATOMIC).is_ok_and(|a| *a == 7)
            && try_arc(8u64).is_ok_and(|a| *a == 8);
        MADE.store(if ok { 1 } else { 2 }, Relaxed);
    }
    // Here to stay until the other CPU has run it
    crate::arch::preempt_disable();
    let mut others = crate::smp::active_cpus();
    others.clear(crate::cpu::this_id());
    let cpu = others.iter().next();
    if let Some(cpu) = cpu {
        let mut one = crate::util::cpumask::CpuSet::new();
        one.set(cpu);
        crate::smp::smp_call_function_many(&one, make, true);
    }
    crate::arch::preempt_enable();
    if cpu.is_none() || (MADE.load(Relaxed) == 1 && UNTAKEN.load(Relaxed) == 0) {
        Ok(())
    } else {
        Err(("kalloc_arc_irq", MADE.load(Relaxed) as u64))
    }
}

/// Boot check of named GFPs: nesting, the default, and a named
/// `try_arc` (the reserve taken inside the scope)
fn gfp_selftest() -> bool {
    let outside = named_gfp().is_none();
    let nested = with_gfp(Gfp::NOWAIT, || {
        let a = named_gfp() == Some(Gfp::NOWAIT);
        let b = with_gfp(Gfp::ATOMIC, || named_gfp() == Some(Gfp::ATOMIC));
        let c = with_gfp(Gfp::KERNEL, || named_gfp() == Some(Gfp::NOWAIT));
        a && b && c && named_gfp() == Some(Gfp::NOWAIT)
    });
    let arc = try_arc_gfp(3u32, Gfp::ATOMIC).is_ok_and(|a| *a == 3)
        && try_box_gfp(4u16, Gfp::NOWAIT).is_ok_and(|b| *b == 4);
    outside && nested && arc && named_gfp().is_none() && crate::arch::preempt_count() == 0
}

/// Boot check of the heap's GFP in reclaim: the context's, as any
/// other task's (the page allocator knows a PF_MEMALLOC task and
/// gives it the reserves; Linux passes GFP_KERNEL there too)
pub fn reclaim_gfp_selftest() -> crate::selftest::TestResult {
    use crate::mm::alloc::slab::heap_gfp;
    let reclaim = crate::mm::memalloc_scope(crate::task::pf::MEMALLOC, heap_gfp);
    let named = crate::mm::memalloc_scope(crate::task::pf::MEMALLOC, || {
        with_gfp(Gfp::NOWAIT, heap_gfp)
    });
    if reclaim == Gfp::KERNEL && named == Gfp::NOWAIT && heap_gfp() == Gfp::KERNEL {
        Ok(())
    } else {
        Err(("heap_gfp_reclaim", 0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn box_and_arc() {
        assert_eq!(*try_box(5u32).unwrap(), 5);
        assert_eq!(*try_box(()).unwrap(), ());
        let a = try_arc(9u64).unwrap();
        assert_eq!(*a, 9);
        let c = try_arc_cyclic(|w: &Weak<u8>| {
            assert!(w.upgrade().is_none());
            3
        })
        .unwrap();
        assert_eq!(*c, 3);
    }

    #[test]
    fn layout_is_counts_then_value() {
        assert_eq!(
            arc_layout::<u8>().size(),
            2 * core::mem::size_of::<usize>() + 8
        );
        #[repr(align(64))]
        struct A64(u8);
        let l = arc_layout::<A64>();
        assert_eq!((l.size(), l.align()), (128, 64));
    }
}
