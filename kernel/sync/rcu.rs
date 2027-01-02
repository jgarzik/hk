//! Read-copy update (Linux kernel/rcu/tree.c, include/linux/rcupdate.h;
//! the non-preemptible flavor, one flat level)
//!
//! A reader holds an [`RcuReadGuard`] (Linux rcu_read_lock): preemption
//! off, so it never sleeps, and its CPU passes no quiescent state while
//! it holds one. An updater publishes a new version ([`RcuArc::replace`])
//! and frees the old one only after a grace period: every CPU online
//! when it began has passed a quiescent state, so no reader still sees
//! the old version.
//!
//! Quiescent states (Linux rcu_qs, rcu_sched_clock_irq): a context
//! switch, the idle loop, and a clock interrupt that arrived with
//! preemption on and no interrupt beneath it (Linux
//! rcu_flavor_sched_clock_irq's preempt_count() == HARDIRQ_OFFSET):
//! user mode and kernel code outside any spin lock or reader. A switch
//! only records that the CPU passed one (it runs under the rq lock); the
//! next clock interrupt or idle pass reports it.
//!
//! Grace periods (Linux rcu_gp_kthread): `GP_SEQ` counts them, odd while
//! one runs. `rcu_gp` starts one when `synchronize` asks (`GP_REQ`): it
//! fills `NODE` with the online CPUs, then makes `GP_SEQ` odd; each
//! CPU notices it at a quiescent state and clears its bit; the last one
//! wakes `rcu_gp`, which makes `GP_SEQ` even and wakes the waiters.
//! One flat mask, where Linux has a tree of rcu_node masks.
//!
//! Callbacks (Linux call_rcu, kfree_rcu): an object with an embedded
//! [`RcuHead`] is released after a grace period without the updater
//! waiting ([`kfree_rcu`], [`RcuRetired::defer`], `RcuUnlinked::defer`);
//! [`put_rcu`] drops references to an object with an embedded
//! [`RcuPuts`], queueable again before an earlier one ran
//! (`NullsUnlinked::defer`). Each CPU queues its callbacks, stamped with the grace period they
//! wait for, on its own list; its clock interrupt wakes its `rcuc/N`
//! once the first is ready, which runs them with preemption off.
//! [`rcu_barrier`] waits for every callback queued before it.
//!
//! ## Locking (doc/LOCKING.md 1.4.2)
//! `NODE` (IrqSpinlock leaf, Linux rcu_node.lock) holds the mask of CPUs
//! still owing a quiescent state; `GP_SEQ` changes only under it, so a
//! report checks under it that the grace period it saw is still the one
//! running (Linux rcu_report_qs_rdp's gp_seq check), and a stale one (a
//! context switch in an earlier grace period) clears nothing. Lockless
//! fast paths read `GP_SEQ` (Acquire); SeqCst fences order a CPU's
//! readers before its report and a grace period's ends around the
//! updates (Linux smp_mb__after_unlock_lock). Per-CPU state is touched
//! only by its CPU with interrupts off; wakeups come after `NODE` is
//! released. A CPU joins `ONLINE` when its scheduler
//! starts and never leaves (no CPU hotplug); every CPU takes the clock
//! interrupt every tick (no NOHZ), so idle CPUs report too.
//! `RcuData.cbs` (IrqSpinlock leaf, Linux the rdp's callback list) holds
//! a CPU's callbacks; nothing is taken under it and callbacks run after
//! it is released.

use alloc::sync::Arc;
use core::cell::UnsafeCell;
use core::marker::PhantomData;
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU64, AtomicUsize, Ordering, fence};

use crate::sync::waitqueue::WaitQueue;
use crate::sync::{IrqSpinlock, UniqueOwner};
use crate::util::cpumask::{CpuMask, CpuSet};

#[cfg(not(test))]
use crate::arch as percpu;

/// Host unit tests run in userspace: no per-CPU data or preemption
#[cfg(test)]
mod percpu {
    pub fn preempt_disable() {}
    pub fn preempt_enable() {}
    pub fn preempt_count() -> u32 {
        0
    }
}

/// Grace periods, Linux rcu_seq: twice the number completed, odd while
/// one runs; written under `NODE`
static GP_SEQ: AtomicU64 = AtomicU64::new(0);
/// The `GP_SEQ` value the latest `synchronize` waits for
static GP_REQ: AtomicU64 = AtomicU64::new(0);
/// CPUs that have not passed a quiescent state in this grace period
/// (Linux rcu_node.qsmask)
static NODE: IrqSpinlock<CpuSet> = IrqSpinlock::new(CpuSet::new());
/// CPUs that take part (their scheduler runs)
static ONLINE: CpuMask = CpuMask::new();
/// `rcu_gp` runs: started while the boot CPU is the only one online,
/// so grace periods run whenever several are
static STARTED: AtomicBool = AtomicBool::new(false);
/// `rcu_gp` waits here for a request or for the last report
static GP_KICK: WaitQueue = WaitQueue::new();
/// `synchronize` callers wait here for their grace period's end
static GP_DONE: WaitQueue = WaitQueue::new();

crate::percpu! {
    /// A CPU's view (Linux struct rcu_data): the grace period in which a
    /// context switch passed a quiescent state (written by its CPU with
    /// interrupts off)
    static SWITCHED: AtomicU64 = AtomicU64::new(0);
}

/// `GP_SEQ` value after which a grace period begun after now has ended
/// (Linux rcu_seq_snap)
fn snap(seq: u64) -> u64 {
    (seq + 3) & !1
}

/// `a` is at or past `b` (Linux rcu_seq_done; counters never wrap)
fn done(a: u64, b: u64) -> bool {
    a >= b
}

/// A read-side critical section (Linux rcu_read_lock): preemption off
/// until the guard drops, so the holder must not sleep (`might_sleep`
/// reports it) and its CPU passes no quiescent state meanwhile.
#[must_use]
pub struct RcuReadGuard {
    /// Preemption is off on this CPU: the guard stays on it
    _not_send: PhantomData<*const ()>,
}

/// Enter a read-side critical section (Linux rcu_read_lock)
#[cfg_attr(feature = "lockdep", track_caller)]
pub fn read_lock() -> RcuReadGuard {
    percpu::preempt_disable();
    crate::sync::lockdep::rcu_lock(core::panic::Location::caller());
    RcuReadGuard {
        _not_send: PhantomData,
    }
}

impl Drop for RcuReadGuard {
    fn drop(&mut self) {
        crate::sync::lockdep::rcu_unlock();
        percpu::preempt_enable();
    }
}

/// This CPU takes part in grace periods (its scheduler starts; before
/// it runs any reader)
pub fn cpu_online(cpu: u32) {
    ONLINE.set_release(cpu);
}

/// Report a quiescent state for this CPU if the running grace period
/// wants one (interrupts off). `now`: this very point is quiescent; it
/// comes after the grace period began, which this CPU saw (`GP_SEQ`
/// odd, Acquire), as did a context switch that recorded it.
fn report(now: bool) {
    if cfg!(test) {
        return;
    }
    let cpu = crate::cpu::this_id();
    let g = GP_SEQ.load(Ordering::Acquire);
    if g & 1 == 0 || !(now || SWITCHED.get(cpu).load(Ordering::Relaxed) == g) {
        return;
    }
    // The readers this CPU ran before are over before the report is
    // seen (Linux rcu_report_qs_rdp)
    fence(Ordering::SeqCst);
    let last = {
        let mut n = NODE.lock();
        // Still the grace period seen, and this CPU still owes it
        if GP_SEQ.load(Ordering::Relaxed) != g || !n.test(cpu) {
            return;
        }
        n.clear(cpu);
        n.is_empty()
    };
    if last {
        GP_KICK.wake_all();
    }
}

/// The clock interrupt (any CPU, interrupt context): a quiescent state
/// if it arrived with preemption on, outside any other interrupt (Linux
/// rcu_sched_clock_irq)
pub fn clock_irq() {
    use crate::arch::{CurrentArch, PerCpuOps};
    if cfg!(test) {
        return;
    }
    let quiet = crate::arch::preempt_count() == 0 && CurrentArch::interrupt_depth() == 1;
    report(quiet);
    cbs_ready_irq(crate::cpu::this_id());
}

/// A context switch passed a quiescent state (Linux
/// rcu_note_context_switch; rq lock held: reported later)
pub fn note_context_switch() {
    if cfg!(test) {
        return;
    }
    let cpu = crate::cpu::this_id();
    let g = GP_SEQ.load(Ordering::Acquire);
    if g & 1 != 0 {
        SWITCHED.get(cpu).store(g, Ordering::Relaxed);
    }
}

/// The idle loop, preemptible and holding nothing: a quiescent state
pub fn idle() {
    let _irq = crate::sync::local_irq_guard();
    report(true);
}

/// Wait until every reader that might be running now has finished
/// (Linux synchronize_rcu). With one CPU online (boot, before the APs
/// get schedulers), returning is itself a grace period (Linux
/// rcu_blocking_is_gp).
pub fn synchronize() {
    crate::sync::might_sleep();
    // A reader of this CPU would wait for itself, or (one CPU) not at
    // all: a use after free in the caller
    assert!(
        !crate::sync::in_atomic(),
        "synchronize_rcu in atomic context"
    );
    if ONLINE.snapshot_acquire().count() <= 1 {
        fence(Ordering::SeqCst);
        return;
    }
    // Several CPUs run only after `start` (else this would return early
    // while another CPU's reader still sees the old version)
    assert!(
        STARTED.load(Ordering::Acquire),
        "synchronize_rcu before rcu_gp"
    );
    // The caller's unlink must be visible before sampling GP_SEQ so a
    // grace period already in flight cannot finish without ordering
    // readers against the unlink (Linux smp_mb in synchronize_rcu).
    fence(Ordering::SeqCst);
    let want = snap(GP_SEQ.load(Ordering::Acquire));
    GP_REQ.fetch_max(want, Ordering::SeqCst);
    GP_KICK.wake_all();
    GP_DONE.wait_event(|| done(GP_SEQ.load(Ordering::Acquire), want));
}

/// One grace period (Linux rcu_gp_init, rcu_gp_cleanup)
fn grace_period() {
    // The updates before the request are seen by every CPU's readers
    // that start after it notices (Linux smp_mb in rcu_gp_init)
    fence(Ordering::SeqCst);
    {
        let mut n = NODE.lock();
        *n = ONLINE.snapshot_acquire();
        // Single writer (`rcu_gp` under `NODE`): plain load + Release store.
        GP_SEQ.store(
            GP_SEQ.load(Ordering::Relaxed).wrapping_add(1),
            Ordering::Release,
        );
    }
    fence(Ordering::SeqCst);
    GP_KICK.wait_event(|| NODE.lock().is_empty());
    // Every reader that saw the old state is over before anything
    // after the grace period
    fence(Ordering::SeqCst);
    {
        let _n = NODE.lock();
        GP_SEQ.store(
            GP_SEQ.load(Ordering::Relaxed).wrapping_add(1),
            Ordering::Release,
        );
    }
    GP_DONE.wake_all();
}

/// `rcu_gp` (Linux rcu_gp_kthread): grace periods while requested
fn gp_kthread() {
    loop {
        GP_KICK.wait_event(|| {
            !done(
                GP_SEQ.load(Ordering::Acquire),
                GP_REQ.load(Ordering::Acquire),
            )
        });
        grace_period();
    }
}

/// Start `rcu_gp` once the boot CPU's scheduler runs, before any other
/// CPU's (Linux rcu_spawn_gp_kthread, an early_initcall before smp_init)
pub fn start() {
    match crate::task::kthread::kthread_run_class(
        "rcu_gp",
        None,
        crate::task::sched::KthreadClass::Rt,
        gp_kthread,
    ) {
        Ok(_) => STARTED.store(true, Ordering::Release),
        Err(e) => panic!("rcu: cannot start rcu_gp: {:?}", e),
    }
}

/// An RCU-protected `Arc` (Linux `struct foo __rcu *` that is never
/// NULL once initialized, as tbl->nht): readers see the current version
/// under an [`RcuReadGuard`]; [`replace`](Self::replace) publishes a new
/// one and hands back the old, freed after a grace period. Updaters
/// serialize under their own lock.
pub struct RcuArc<T> {
    /// `Arc::into_raw` of the current version, never null
    ptr: AtomicPtr<T>,
}

// SAFETY: an `Arc<T>` moves between threads and is shared through it
unsafe impl<T: Send + Sync> Send for RcuArc<T> {}
// SAFETY: as above
unsafe impl<T: Send + Sync> Sync for RcuArc<T> {}

impl<T> RcuArc<T> {
    /// Holding `v`
    pub fn new(v: Arc<T>) -> Self {
        Self {
            ptr: AtomicPtr::new(Arc::into_raw(v).cast_mut()),
        }
    }

    /// The current version, valid while `g` is held (Linux
    /// rcu_dereference)
    pub fn read<'a>(&'a self, _g: &'a RcuReadGuard) -> &'a T {
        let p = self.ptr.load(Ordering::Acquire);
        // SAFETY: a published `Arc`, never null, stays allocated until a
        // grace period after it is replaced (`RcuRetired`), and `_g`
        // keeps that grace period from ending while the borrow lives
        unsafe { &*p }
    }

    /// A reference to the current version (no allocation)
    pub fn get(&self) -> Arc<T> {
        let g = read_lock();
        let p = self.ptr.load(Ordering::Acquire);
        // SAFETY: `p` is a live `Arc::into_raw` (see `read`; `g` held)
        let a = unsafe {
            Arc::increment_strong_count(p);
            Arc::from_raw(p)
        };
        drop(g);
        a
    }

    /// The current version's address, to compare only (Linux
    /// rcu_access_pointer)
    pub fn as_ptr(&self) -> *const T {
        self.ptr.load(Ordering::Acquire)
    }

    /// Publish `new` (Linux rcu_assign_pointer); the old version is
    /// released after a grace period, when the result drops
    pub fn replace(&self, new: Arc<T>) -> RcuRetired<T> {
        let old = self
            .ptr
            .swap(Arc::into_raw(new).cast_mut(), Ordering::AcqRel);
        // SAFETY: `old` was published by `new`/`replace` and the swap
        // took it out: this is its one owner
        RcuRetired(Some(unsafe { Arc::from_raw(old) }))
    }
}

impl<T> Drop for RcuArc<T> {
    fn drop(&mut self) {
        let p = *self.ptr.get_mut();
        // SAFETY: no reader borrows `self` any more (`&mut`), so the
        // current version, never null, has its one owner here
        drop(unsafe { Arc::from_raw(p) });
    }
}

/// A version taken out by [`RcuArc::replace`]: dropping it waits for a
/// grace period, then releases it (Linux synchronize_rcu; kfree)
#[must_use]
pub struct RcuRetired<T>(Option<Arc<T>>);

impl<T: HasRcuHead + Send + Sync + 'static> RcuRetired<T> {
    /// Release it after a grace period without waiting for one (Linux
    /// kfree_rcu instead of synchronize_rcu + kfree): the drop runs in
    /// `rcuc/N` ([`kfree_rcu`]'s rules)
    pub fn defer(mut self) {
        if let Some(a) = self.0.take() {
            kfree_rcu(a);
        }
    }
}

impl<T: HasRcuPuts + Send + Sync + 'static> RcuRetired<T> {
    /// Release it after a grace period without waiting, for an object
    /// whose references may be retired several times within one grace
    /// period ([`put_rcu`]'s rules)
    pub fn defer_put(mut self) {
        if let Some(a) = self.0.take() {
            put_rcu(a);
        }
    }
}

impl<T> Drop for RcuRetired<T> {
    fn drop(&mut self) {
        if let Some(a) = self.0.take() {
            synchronize();
            drop(a);
        }
    }
}

/// An RCU-protected `Option<Arc<T>>` whose updaters hold the lock that
/// owns `O` (Linux a `__rcu` pointer that may be NULL, written by
/// rcu_assign_pointer under its lock: signal->pids[] under
/// tasklist_lock). Readers borrow the current version under an
/// [`RcuReadGuard`] (rcu_dereference) or under a borrow of `O`
/// (rcu_dereference_protected); [`replace`](Self::replace), under a
/// mutable borrow of `O`, hands the old version back as [`RcuRetired`],
/// released a grace period later.
///
/// # Invariants
/// `ptr` is null or the `Arc::into_raw` of the current version, which
/// the cell owns; a version taken out leaves only as an `RcuRetired`.
pub struct RcuLockedArc<T, O: UniqueOwner> {
    ptr: AtomicPtr<T>,
    _owner: PhantomData<fn(&O)>,
}

// SAFETY: an `Arc<T>` moves between threads and is shared through it
unsafe impl<T: Send + Sync, O: UniqueOwner> Send for RcuLockedArc<T, O> {}
// SAFETY: as above
unsafe impl<T: Send + Sync, O: UniqueOwner> Sync for RcuLockedArc<T, O> {}

impl<T, O: UniqueOwner> RcuLockedArc<T, O> {
    /// Holding nothing
    pub const fn none() -> Self {
        // INVARIANT: null
        Self {
            ptr: AtomicPtr::new(core::ptr::null_mut()),
            _owner: PhantomData,
        }
    }

    /// Holding `v`
    pub fn new(v: Option<Arc<T>>) -> Self {
        // INVARIANT: the cell owns the reference `into_raw` leaks
        Self {
            ptr: AtomicPtr::new(v.map_or(core::ptr::null_mut(), |a| Arc::into_raw(a).cast_mut())),
            _owner: PhantomData,
        }
    }

    /// The current version, valid while `g` is held (Linux
    /// rcu_dereference)
    pub fn read<'a>(&'a self, _g: &'a RcuReadGuard) -> Option<&'a T> {
        let p = self.ptr.load(Ordering::Acquire);
        // SAFETY: null or a version the cell owns (type invariant); one
        // taken out since stays allocated until a grace period after
        // (`RcuRetired`), which `_g` keeps from ending while 'a lasts
        unsafe { p.as_ref() }
    }

    /// The current version, valid while `O` is borrowed (Linux
    /// rcu_dereference_protected)
    pub fn protected<'a>(&'a self, _o: &'a O) -> Option<&'a T> {
        let p = self.ptr.load(Ordering::Acquire);
        // SAFETY: null or a version the cell owns (type invariant); a
        // replace needs `&mut O`, which cannot coexist with `_o`, so it
        // stays the cell's for 'a
        unsafe { p.as_ref() }
    }

    /// A reference to the current version (Linux get_pid(rcu_dereference()))
    pub fn get(&self, g: &RcuReadGuard) -> Option<Arc<T>> {
        self.read(g).map(Self::counted)
    }

    /// A reference to the current version, `O` borrowed
    pub fn get_protected(&self, o: &O) -> Option<Arc<T>> {
        self.protected(o).map(Self::counted)
    }

    /// A new reference to `v`, a version borrowed from the cell
    fn counted(v: &T) -> Arc<T> {
        let p = core::ptr::from_ref(v);
        // SAFETY: `v` is borrowed from a version the cell owns or
        // retired (`read`, `protected`), an `Arc::into_raw` still
        // allocated, so its count is live
        unsafe {
            Arc::increment_strong_count(p);
            Arc::from_raw(p)
        }
    }

    /// The current version's address, to compare only (Linux
    /// rcu_access_pointer); null for none
    pub fn as_ptr(&self) -> *const T {
        self.ptr.load(Ordering::Relaxed)
    }

    /// Publish `new` (Linux rcu_assign_pointer under the lock); the old
    /// version comes back, released after a grace period
    pub fn replace(&self, new: Option<Arc<T>>, _o: &mut O) -> RcuRetired<T> {
        let new = new.map_or(core::ptr::null_mut(), |a| Arc::into_raw(a).cast_mut());
        // INVARIANT: the cell owns `new`; the old leaves as RcuRetired
        let old = self.ptr.swap(new, Ordering::AcqRel);
        // SAFETY: null or a version the swap took out of the cell, whose
        // one owner this is (type invariant)
        RcuRetired((!old.is_null()).then(|| unsafe { Arc::from_raw(old) }))
    }
}

impl<T, O: UniqueOwner> Drop for RcuLockedArc<T, O> {
    fn drop(&mut self) {
        let p = *self.ptr.get_mut();
        if !p.is_null() {
            // SAFETY: no reader borrows `self` any more (`&mut`), so the
            // current version has its one owner here (type invariant)
            drop(unsafe { Arc::from_raw(p) });
        }
    }
}

/// An RCU-protected `Option<Arc<T>>` given a version once by its
/// object's setup and emptied once by its teardown (Linux a `__rcu`
/// pointer the setup assigns and the teardown frees a grace period
/// later: sb->s_fs_info). Both are atomic exchanges, so neither needs
/// a lock. Readers borrow the version under an [`RcuReadGuard`] or
/// take a reference to it; [`take`](Self::take) hands it back as
/// [`RcuRetired`], released a grace period later.
///
/// # Invariants
/// `ptr` is null or the `Arc::into_raw` of the current version, which
/// the cell owns; a version taken out leaves only as an `RcuRetired`.
pub struct RcuOnceArc<T> {
    ptr: AtomicPtr<T>,
}

// SAFETY: an `Arc<T>` moves between threads and is shared through it
unsafe impl<T: Send + Sync> Send for RcuOnceArc<T> {}
// SAFETY: as above
unsafe impl<T: Send + Sync> Sync for RcuOnceArc<T> {}

impl<T> RcuOnceArc<T> {
    /// Holding nothing
    pub const fn none() -> Self {
        // INVARIANT: null
        Self {
            ptr: AtomicPtr::new(core::ptr::null_mut()),
        }
    }

    /// Publish `v` if the cell holds nothing (Linux rcu_assign_pointer);
    /// `v` comes back if it holds a version already
    pub fn set(&self, v: Arc<T>) -> Result<(), Arc<T>> {
        let p = Arc::into_raw(v).cast_mut();
        // INVARIANT: on success the cell owns `p`
        match self.ptr.compare_exchange(
            core::ptr::null_mut(),
            p,
            Ordering::Release,
            Ordering::Relaxed,
        ) {
            Ok(_) => Ok(()),
            // SAFETY: `p` is the `into_raw` above, never published
            Err(_) => Err(unsafe { Arc::from_raw(p) }),
        }
    }

    /// The current version, valid while `g` is held (Linux
    /// rcu_dereference)
    pub fn read<'a>(&'a self, _g: &'a RcuReadGuard) -> Option<&'a T> {
        let p = self.ptr.load(Ordering::Acquire);
        // SAFETY: null or a version the cell owns (type invariant); one
        // taken out since stays allocated until a grace period after
        // (`RcuRetired`), which `_g` keeps from ending while 'a lasts
        unsafe { p.as_ref() }
    }

    /// The current version with no RCU guard (Linux a plain load of a
    /// pointer whose release the caller's own hold excludes)
    ///
    /// # Safety
    /// The version this loads is not released (taken out of the cell
    /// and its `RcuRetired` dropped) while the borrow lives.
    pub unsafe fn get_unguarded(&self) -> Option<&T> {
        let p = self.ptr.load(Ordering::Acquire);
        // SAFETY: null or a version the cell owns (type invariant), kept
        // allocated for the borrow (the caller)
        unsafe { p.as_ref() }
    }

    /// The cell holds nothing
    #[cfg(test)]
    pub fn is_none(&self) -> bool {
        self.ptr.load(Ordering::Relaxed).is_null()
    }

    /// Empty the cell; the version it held comes back, released after
    /// a grace period
    pub fn take(&self) -> RcuRetired<T> {
        // INVARIANT: the cell holds nothing; the old leaves as RcuRetired
        let old = self.ptr.swap(core::ptr::null_mut(), Ordering::AcqRel);
        // SAFETY: null or a version the swap took out of the cell, whose
        // one owner this is (type invariant)
        RcuRetired((!old.is_null()).then(|| unsafe { Arc::from_raw(old) }))
    }
}

impl<T> Drop for RcuOnceArc<T> {
    fn drop(&mut self) {
        let p = *self.ptr.get_mut();
        if !p.is_null() {
            // SAFETY: no reader borrows `self` any more (`&mut`), so the
            // current version has its one owner here (type invariant)
            drop(unsafe { Arc::from_raw(p) });
        }
    }
}

/// An RCU-protected pointer that owns nothing (Linux a `__rcu` pointer
/// to an object its own owner frees a grace period after no reader can
/// reach it any more: task->real_parent). Storing is safe; a read
/// borrows the target only on the caller's argument that it is still
/// allocated.
pub struct RcuPtr<T> {
    ptr: AtomicPtr<T>,
}

impl<T> RcuPtr<T> {
    /// Naming nothing
    pub const fn null() -> Self {
        Self {
            ptr: AtomicPtr::new(core::ptr::null_mut()),
        }
    }

    /// Name `p` (null: nothing) (Linux rcu_assign_pointer): what the
    /// target's fields held before is seen by a reader that finds it
    pub fn set(&self, p: *const T) {
        self.ptr.store(p.cast_mut(), Ordering::Release);
    }

    /// The target's address, to compare only (Linux
    /// rcu_access_pointer); null for none
    pub fn as_ptr(&self) -> *const T {
        self.ptr.load(Ordering::Relaxed)
    }

    /// The target, if any (Linux rcu_dereference)
    ///
    /// # Safety
    /// The target, whichever this loads, stays allocated for 'a.
    pub unsafe fn get<'a>(&self) -> Option<&'a T> {
        let p = self.ptr.load(Ordering::Acquire);
        // SAFETY: null or a target allocated for 'a (the caller)
        unsafe { p.as_ref() }
    }
}

// Callbacks (Linux call_rcu, kfree_rcu, rcu_do_batch, rcu_barrier)

/// A callback's place on a CPU's callback list (Linux struct rcu_head),
/// embedded in the object it releases ([`HasRcuHead`]). Queued at most
/// once at a time: a second queueing while the first waits is a bug
/// (Linux debug_rcu_head_queue), stopped by an assert.
///
/// # Invariants
/// `next` is `IDLE` while the head is on no list; `func` is written only
/// by the one queueing that claimed the head (`next` from `IDLE` to
/// null), before it is linked under its list's lock, and read only by
/// the `rcuc/N` that took it off under that lock, before it sets `next`
/// back to `IDLE` (Release; a claim is an Acquire); `arg` likewise.
/// Every field is a plain word with no padding and no niche left
/// uninitialized, so a head may lie over integer fields a user reads
/// again after its callback (a slab's struct page, `SlabPage::rcu_head`).
pub struct RcuHead {
    next: AtomicPtr<RcuHead>,
    /// The `GP_SEQ` value it waits for (rcu_seq_snap when queued)
    gp: AtomicU64,
    /// What to run
    func: UnsafeCell<Option<RcuFn>>,
    /// On what (an object reference taken by the queueing)
    arg: UnsafeCell<*const ()>,
}

// SAFETY: `func` is touched only by the claimant, then by the runner,
// ordered by the list lock (type invariant); the rest are atomics
unsafe impl Sync for RcuHead {}
// SAFETY: as above
unsafe impl Send for RcuHead {}

/// A callback: run once, after a grace period, on its argument
///
/// # Safety
/// (Of each such fn) its argument is the one queued with it.
pub type RcuFn = unsafe fn(*const ());

/// The `next` of a head on no list (never a head's address)
const IDLE: *mut RcuHead = core::ptr::dangling_mut();

impl RcuHead {
    pub const fn new() -> Self {
        Self {
            next: AtomicPtr::new(IDLE),
            gp: AtomicU64::new(0),
            func: UnsafeCell::new(None),
            arg: UnsafeCell::new(core::ptr::null()),
        }
    }

    /// Set what its callback runs
    ///
    /// # Safety
    /// The caller claimed the head (`next` from `IDLE` to null) and has
    /// not linked it yet.
    unsafe fn set(&self, func: RcuFn, arg: *const ()) {
        // SAFETY: claimed by the caller: only it writes (type invariant)
        unsafe { *self.func.get() = Some(func) };
        // SAFETY: as above
        unsafe { *self.arg.get() = arg };
    }
}

impl Default for RcuHead {
    fn default() -> Self {
        Self::new()
    }
}

/// A type that embeds an [`RcuHead`] for its deferred release (Linux
/// kfree_rcu(ptr, rhf)); implemented with [`rcu_head!`](crate::rcu_head)
///
/// # Safety
/// `rcu_head` returns a field of `self`, used for nothing else.
pub unsafe trait HasRcuHead {
    fn rcu_head(&self) -> &RcuHead;
}

/// `rcu_head!(Type, field)`: `Type.field` is its [`HasRcuHead`]
#[macro_export]
macro_rules! rcu_head {
    ($t:ty, $field:ident) => {
        // SAFETY: a field of the item, named for this use only
        unsafe impl $crate::sync::rcu::HasRcuHead for $t {
            fn rcu_head(&self) -> &$crate::sync::rcu::RcuHead {
                &self.$field
            }
        }
    };
}

/// A CPU's callbacks in queueing order (Linux rcu_segcblist, one
/// segment: each head carries its own grace period)
///
/// # Invariants
/// `head` through `next` to `tail` are the claimed heads queued here,
/// each holding the object reference its `func` releases; `pending`
/// counts them plus those taken off and not yet run (Linux
/// rcu_segcblist_n_cbs).
struct CbList {
    head: *mut RcuHead,
    tail: *mut RcuHead,
    pending: usize,
    /// The latest grace period this CPU asked `rcu_gp` for (Linux
    /// rdp->gp_seq_needed), protected solely by `RcuData.cbs`
    needed: u64,
}

// SAFETY: the heads are reached only under the list's lock
unsafe impl Send for CbList {}

/// A CPU's callback state (Linux struct rcu_data)
struct RcuData {
    /// Its callbacks (IrqSpinlock leaf: call_rcu may run in an
    /// interrupt handler)
    cbs: IrqSpinlock<CbList>,
    /// The grace period the first callback waits for (u64::MAX: none),
    /// written under `cbs`, read by the clock interrupt
    next_gp: AtomicU64,
    /// `rcuc/N` waits here
    wq: WaitQueue,
}

crate::percpu! {
    static RDP: RcuData = RcuData {
    cbs: IrqSpinlock::new(CbList {
        head: core::ptr::null_mut(),
        tail: core::ptr::null_mut(),
        pending: 0,
        needed: 0,
    }),
    next_gp: AtomicU64::new(u64::MAX),
    wq: WaitQueue::new(),
};
}

/// Callbacks run per batch at least (Linux DEFAULT_RCU_BLIMIT)
const BLIMIT: usize = 10;
/// Past this many pending, a batch runs them all (Linux qhimark)
const QHIMARK: usize = 10_000;
/// A batch runs at least pending >> this (Linux rcu_divisor)
const DIVISOR: u32 = 7;

impl CbList {
    /// Link a claimed head at the tail
    ///
    /// # Safety
    /// `h` is claimed (`next` null) by the caller, live until its
    /// callback runs.
    unsafe fn push(&mut self, h: *mut RcuHead) {
        // SAFETY: the tail is a queued head (type invariant), `h` the
        // caller's
        match unsafe { self.tail.as_ref() } {
            Some(t) => t.next.store(h, Ordering::Relaxed),
            None => self.head = h,
        }
        // INVARIANT: `h` is queued, with its reference
        self.tail = h;
        self.pending += 1;
    }

    /// The grace period of the first head (u64::MAX: none)
    fn first_gp(&self) -> u64 {
        // SAFETY: a queued head (type invariant)
        unsafe { self.head.as_ref() }.map_or(u64::MAX, |h| h.gp.load(Ordering::Relaxed))
    }

    /// Take off up to `max` heads from the front whose grace period is
    /// over by `seq`, as a chain ending in null; how many
    fn take_ready(&mut self, seq: u64, max: usize) -> (*mut RcuHead, usize) {
        let first = self.head;
        let mut last: *mut RcuHead = core::ptr::null_mut();
        let mut n = 0;
        let mut cur = self.head;
        // SAFETY: queued heads (type invariant)
        while let Some(h) = unsafe { cur.as_ref() } {
            if n == max || !done(seq, h.gp.load(Ordering::Relaxed)) {
                break;
            }
            last = cur;
            cur = h.next.load(Ordering::Relaxed);
            n += 1;
        }
        if n == 0 {
            return (core::ptr::null_mut(), 0);
        }
        // SAFETY: `last` is a queued head; the chain from `first` to it
        // leaves the list (still counted in `pending` until run)
        unsafe { (*last).next.store(core::ptr::null_mut(), Ordering::Relaxed) };
        // INVARIANT: the rest of the list starts at `cur`
        self.head = cur;
        if cur.is_null() {
            self.tail = core::ptr::null_mut();
        }
        (first, n)
    }
}

/// Queue a leaked `Box<T>` (whose embedded `RcuHead` is at `h`) to be
/// reclaimed after an RCU grace period, or free it immediately during
/// single-CPU early boot when RCU is not yet running.
///
/// Takes `h` as a raw pointer rather than `&RcuHead` so the synchronous
/// fallback (`!can_queue()`) does not deallocate behind a live shared
/// reference parameter.
///
/// # Safety
/// `ptr` came from `Box::into_raw`, is owned exclusively by this call, and
/// `h` points to an `RcuHead` embedded inside `*ptr` (not already queued on
/// an RCU list). No references to `*ptr` may be live when this function is
/// called. `T`'s `Drop` implementation must be safe to run in `rcuc/N` with
/// preemption off.
pub unsafe fn call_rcu_box<T: Send + 'static>(h: *const RcuHead, ptr: core::ptr::NonNull<T>) {
    /// # Safety
    /// `p` is the raw `Box<T>` pointer queued by `call_rcu_box`, freed once.
    unsafe fn drop_boxed<T>(p: *const ()) {
        // SAFETY: `p` came from `call_rcu_box`'s `Box::into_raw` and is freed
        // once after the grace period (or immediately when RCU is not active).
        drop(unsafe { alloc::boxed::Box::from_raw(p.cast::<T>().cast_mut()) });
    }
    let raw = ptr.as_ptr().cast_const().cast::<()>();
    if can_queue() {
        // SAFETY: caller guarantees `h` points to a valid `RcuHead` inside
        // `*ptr` that stays alive until `drop_boxed` runs, and `T::drop` is
        // safe in `rcuc/N`.
        unsafe { call_rcu(h, drop_boxed::<T>, raw) };
    } else {
        // SAFETY: RCU is not yet active (single CPU, no concurrent readers),
        // and no reference into `*ptr` is live.
        unsafe { drop_boxed::<T>(raw) };
    }
}

/// Queue `func(arg)` to run after a grace period (Linux call_rcu):
/// `arg` is a reference to the object `h` is embedded in, which `func`
/// releases. Any context; never sleeps, never allocates. Panics if `h`
/// is queued already.
///
/// Takes a raw pointer `*const RcuHead` (not `&RcuHead`) so no shared
/// reference remains live after `l.push` and `drop(l)`, when `rcuc/N` may
/// run `func(arg)` and free the enclosing object concurrently.
///
/// # Safety
/// `h` is a valid, aligned pointer to an `RcuHead` that lives until
/// `func(arg)` runs (it is in the object `arg` keeps), and `func(arg)`
/// may run on any CPU with preemption off.
pub unsafe fn call_rcu(h: *const RcuHead, func: RcuFn, arg: *const ()) {
    // SAFETY: caller guarantees `h` is valid and unqueued until linked below.
    let claimed = unsafe {
        (*h).next
            .compare_exchange(
                IDLE,
                core::ptr::null_mut(),
                Ordering::Acquire,
                Ordering::Relaxed,
            )
            .is_ok()
    };
    assert!(claimed, "call_rcu: head already queued");
    // SAFETY: claimed just now, not linked yet
    unsafe { (*h).set(func, arg) };
    let d = RDP.this();
    let (want, ask) = {
        let mut l = d.cbs.lock();
        // The caller's unlink is seen before the grace period sampled
        // (Linux's full barrier in __call_rcu_common)
        fence(Ordering::SeqCst);
        let want = snap(GP_SEQ.load(Ordering::Acquire));
        // SAFETY: still claimed and unlinked under `d.cbs`; last access to
        // `*h` before publishing it to `l`.
        unsafe { (*h).gp.store(want, Ordering::Relaxed) };
        let first = l.head.is_null();
        // SAFETY: claimed above, live until its callback (the caller); `h` is
        // never dereferenced again after this push.
        unsafe { l.push(h.cast_mut()) };
        if first {
            d.next_gp.store(want, Ordering::Release);
        }
        // Linux rcu_start_this_gp: nothing to ask if this CPU asked for
        // this grace period (or a later one) already
        let ask = l.needed < want;
        if ask {
            l.needed = want;
        }
        (want, ask)
    };
    // Ask rcu_gp for it, unless someone already did (a request for a
    // later grace period covers this one): the global word is written
    // only when it is behind
    if ask
        && GP_REQ.load(Ordering::Relaxed) < want
        && GP_REQ.fetch_max(want, Ordering::SeqCst) < want
    {
        GP_KICK.wake_all();
    }
}

/// Callbacks can be queued here: false in host unit tests, where no
/// other CPU runs a reader so a release may happen at once.
pub fn can_queue() -> bool {
    !cfg!(test)
}

/// Release one reference to `a` after a grace period (Linux
/// kfree_rcu): its readers may still hold `&T` under a guard. The drop
/// runs in `rcuc/N`, preemption off: it must not sleep, and allocates
/// only with a GFP named.
pub fn kfree_rcu<T: HasRcuHead + Send + Sync + 'static>(a: Arc<T>) {
    /// The reference queued, dropped
    ///
    /// # Safety
    /// `p` is the `Arc::into_raw` queued with it.
    unsafe fn put<T>(p: *const ()) {
        // SAFETY: `Arc::into_raw` of `kfree_rcu`, taken back once
        drop(unsafe { Arc::from_raw(p.cast::<T>()) });
    }
    if !can_queue() {
        drop(a);
        return;
    }
    let h = core::ptr::from_ref(a.rcu_head());
    let p = Arc::into_raw(a).cast::<()>();
    // SAFETY: the head is a field of the object (HasRcuHead), kept by
    // the reference `p` until `put` drops it; T is Send + Sync
    unsafe { call_rcu(h, put::<T>, p) };
}

/// Deferred reference drops that may be queued again before earlier
/// ones ran ([`put_rcu`]), embedded in the object ([`HasRcuPuts`]):
/// an entry of a `util::hlist_nulls` table can be unhashed, hashed again
/// and unhashed again within one grace period, so one [`RcuHead`] queued
/// per drop ([`kfree_rcu`]) would be queued twice.
///
/// # Invariants
/// `n` counts the references handed to `put_rcu` and not yet dropped,
/// each leaked (`Arc::into_raw`); `head` is queued, or its callback is
/// running, exactly while `n` > 0 (its callback re-queues it when the
/// count it leaves is not zero).
pub struct RcuPuts {
    head: RcuHead,
    n: AtomicUsize,
}

impl RcuPuts {
    pub const fn new() -> Self {
        Self {
            head: RcuHead::new(),
            n: AtomicUsize::new(0),
        }
    }

    /// One more reference handed over: true if none was pending, so
    /// the caller queues `head` (otherwise it is queued or its callback
    /// runs and will re-queue it: the RMWs on `n` are totally ordered)
    fn get(&self) -> bool {
        self.n.fetch_add(1, Ordering::AcqRel) == 0
    }

    /// One reference dropped by the callback: true if more remain, put
    /// after the callback was queued (its grace period may have begun
    /// before them), so the callback queues `head` again
    fn put(&self) -> bool {
        self.n.fetch_sub(1, Ordering::AcqRel) > 1
    }
}

impl Default for RcuPuts {
    fn default() -> Self {
        Self::new()
    }
}

/// A type that embeds an [`RcuPuts`]; implemented with
/// [`rcu_puts!`](crate::rcu_puts)
///
/// # Safety
/// `rcu_puts` returns a field of `self`, used for nothing else.
pub unsafe trait HasRcuPuts {
    fn rcu_puts(&self) -> &RcuPuts;
}

/// `rcu_puts!(Type, field)`: `Type.field` is its [`HasRcuPuts`]
#[macro_export]
macro_rules! rcu_puts {
    ($t:ty, $field:ident) => {
        // SAFETY: a field of the item, named for this use only
        unsafe impl $crate::sync::rcu::HasRcuPuts for $t {
            fn rcu_puts(&self) -> &$crate::sync::rcu::RcuPuts {
                &self.$field
            }
        }
    };
}

/// Drop one reference to `a` at least a grace period from now, without
/// waiting (Linux kfree_rcu, but queueable again on the same object
/// before an earlier one ran). Any context; never sleeps or allocates.
/// The reference is counted in the object's [`RcuPuts`]; the first one
/// queues its head, and each callback drops one reference and queues
/// the head again while more are counted, so the k-th reference goes
/// in the k-th callback, queued after the k-th was handed over. The
/// drop runs in `rcuc/N`, preemption off: the object's last drop must
/// not sleep, and allocates only with a GFP named.
pub fn put_rcu<T: HasRcuPuts + Send + Sync + 'static>(a: Arc<T>) {
    if !can_queue() {
        drop(a);
        return;
    }
    let h = core::ptr::from_ref(a.rcu_puts());
    // SAFETY: `head` is a field of `*h`, kept alive by `a` -> `p` until the
    // callback drops the counted reference.
    let head = unsafe { &raw const (*h).head };
    // INVARIANT: leaked here, counted below
    let p = Arc::into_raw(a).cast::<()>();
    // SAFETY: a field of the object (HasRcuPuts), kept by `p`; no `&RcuPuts`
    // reference is held across the handoff so a concurrent `rcuc/N` drop of
    // the last reference cannot invalidate a live reference.
    if unsafe { (*h).get() } {
        // SAFETY: the head is idle (`n` was 0: type invariant), a field
        // of the object kept by the counted references until the last
        // callback drops them; T is Send + Sync
        unsafe { call_rcu(head, puts_cb::<T>, p) };
    }
}

/// [`put_rcu`]'s callback: one counted reference dropped, the head
/// queued again if more remain (it is idle: `do_batch` reset it)
///
/// # Safety
/// `p` is an `Arc::into_raw` of a `T` counted in its `RcuPuts`, a grace
/// period after the head was queued.
unsafe fn puts_cb<T: HasRcuPuts + Send + Sync + 'static>(p: *const ()) {
    let t = p.cast::<T>();
    // SAFETY: a counted reference (the caller's) keeps `*t` live until the
    // drop below; derive raw pointers before `put()` decrements `n`.
    let puts = core::ptr::from_ref(unsafe { &*t }.rcu_puts());
    // SAFETY: `head` is a field of `*puts`.
    let head = unsafe { &raw const (*puts).head };
    // SAFETY: `*puts` is live under our counted reference `t`.
    if unsafe { (*puts).put() } {
        // SAFETY: references remain counted (leaked), so the object and
        // its head live until a later callback; the head is idle again
        unsafe { call_rcu(head, puts_cb::<T>, p) };
    }
    // SAFETY: one of the counted references (all clones of one Arc,
    // so which is fungible), taken back once
    drop(unsafe { Arc::from_raw(t) });
}

/// The clock interrupt of `cpu`: wake its `rcuc/N` if its first
/// callback's grace period is over (Linux rcu_pending ->
/// invoke_rcu_core)
fn cbs_ready_irq(cpu: u32) {
    let d = RDP.get(cpu);
    if done(
        GP_SEQ.load(Ordering::Acquire),
        d.next_gp.load(Ordering::Acquire),
    ) {
        d.wq.wake_all();
    }
}

/// Run a batch of `d`'s ready callbacks (Linux rcu_do_batch):
/// preemption off, as Linux runs them with bottom halves off
fn do_batch(d: &RcuData) {
    let seq = GP_SEQ.load(Ordering::Acquire);
    // Readers that saw the objects are over before they are released
    fence(Ordering::SeqCst);
    let (mut cur, n) = {
        let mut l = d.cbs.lock();
        let bl = if l.pending > QHIMARK {
            usize::MAX
        } else {
            BLIMIT.max(l.pending >> DIVISOR)
        };
        let r = l.take_ready(seq, bl);
        d.next_gp.store(l.first_gp(), Ordering::Release);
        r
    };
    percpu::preempt_disable();
    // SAFETY: the chain just taken off: claimed heads, each live until
    // its callback runs (call_rcu's contract)
    while let Some(h) = unsafe { cur.as_ref() } {
        cur = h.next.load(Ordering::Relaxed);
        // SAFETY: the claimant wrote it before queueing; this runner
        // took the head off under the lock (type invariant)
        let f = unsafe { (*h.func.get()).take() };
        // SAFETY: as above
        let arg = unsafe { *h.arg.get() };
        // INVARIANT: on no list again; `h` is not touched after this
        // (the callback may free it)
        h.next.store(IDLE, Ordering::Release);
        if let Some(func) = f {
            // SAFETY: call_rcu's contract: a grace period has passed
            // since it was queued, preemption is off
            unsafe { func(arg) };
        }
    }
    percpu::preempt_enable();
    d.cbs.lock().pending -= n;
}

/// `rcuc/N` (Linux rcu_cpu_kthread): CPU N's ready callbacks
fn rcuc(cpu: u32) {
    let d = RDP.get(cpu);
    loop {
        d.wq.wait_event(|| {
            done(
                GP_SEQ.load(Ordering::Acquire),
                d.next_gp.load(Ordering::Acquire),
            )
        });
        do_batch(d);
        crate::task::sched::cond_resched();
    }
}

/// Start `rcuc/N` on every CPU with a scheduler (Linux
/// rcu_spawn_core_kthreads); callbacks queued before wait for it
pub fn spawn_core_kthreads() {
    for (cpu, _) in RDP.for_each_possible() {
        if !crate::task::sched::cpu_has_scheduler(cpu) {
            continue;
        }
        let name = alloc::format!("rcuc/{}", cpu);
        if let Err(e) = crate::task::kthread::kthread_run(&name, Some(cpu), move || rcuc(cpu)) {
            panic!("rcu: cannot start {}: {:?}", name, e);
        }
    }
}

/// `rcu_barrier` callers, one at a time (Linux rcu_state.barrier_mutex)
static BARRIER_MUTEX: crate::sync::Mutex<()> = crate::sync::Mutex::new(());
/// Barrier callbacks not yet run, plus one held by `rcu_barrier` while
/// it queues them (Linux barrier_cpu_count)
static BARRIER_LEFT: AtomicUsize = AtomicUsize::new(0);
static BARRIER_DONE: crate::sync::completion::Completion =
    crate::sync::completion::Completion::new();
crate::percpu! {
    /// Each CPU's barrier callback (Linux rcu_data.barrier_head)
    static BARRIER_HEAD: RcuHead = RcuHead::new();
}

/// A barrier callback ran
///
/// # Safety
/// None beyond [`RcuFn`]'s: the argument is unused.
unsafe fn barrier_cb(_: *const ()) {
    if BARRIER_LEFT.fetch_sub(1, Ordering::AcqRel) == 1 {
        BARRIER_DONE.complete();
    }
}

/// Queue `cpu`'s barrier callback behind its last callback, if it has
/// any (Linux rcu_barrier_entrain): it runs after all of them
fn barrier_entrain(cpu: u32) {
    let d = RDP.get(cpu);
    let h = BARRIER_HEAD.get(cpu);
    {
        let mut l = d.cbs.lock();
        if l.pending == 0 {
            return;
        }
        BARRIER_LEFT.fetch_add(1, Ordering::AcqRel);
        let claimed = h
            .next
            .compare_exchange(
                IDLE,
                core::ptr::null_mut(),
                Ordering::Acquire,
                Ordering::Relaxed,
            )
            .is_ok();
        assert!(claimed, "rcu_barrier: barrier head queued");
        // SAFETY: claimed just now, not linked yet
        unsafe { h.set(barrier_cb, core::ptr::null()) };
        // The last one's grace period, or none if all were taken off
        // to run: then it is ready at once
        // SAFETY: the tail is a queued head (CbList invariant)
        let gp = unsafe { l.tail.as_ref() }.map_or(0, |t| t.gp.load(Ordering::Relaxed));
        h.gp.store(gp, Ordering::Relaxed);
        let first = l.head.is_null();
        // SAFETY: claimed, and a static
        unsafe { l.push(core::ptr::from_ref(h).cast_mut()) };
        if first {
            d.next_gp.store(gp, Ordering::Release);
        }
    }
    d.wq.wake_all();
}

/// Wait until every callback queued before this call has run (Linux
/// rcu_barrier); thread context, may sleep.
///
/// Single-wave semantics (matching Linux): callbacks that re-queue
/// themselves via `call_rcu` (including multi-queued `put_rcu` objects
/// with `n > 1` pending waves) run their next wave after this barrier.
pub fn rcu_barrier() {
    crate::sync::might_sleep();
    let _m = BARRIER_MUTEX.lock();
    BARRIER_LEFT.store(1, Ordering::Release);
    for (cpu, _) in RDP.for_each_possible() {
        barrier_entrain(cpu);
    }
    if BARRIER_LEFT.fetch_sub(1, Ordering::AcqRel) == 1 {
        BARRIER_DONE.complete();
    }
    BARRIER_DONE.wait();
}

/// Boot check: a grace period ends, and a version replaced is released
/// only after it, waiting for it or by a callback
pub fn selftest() -> crate::selftest::TestResult {
    let a = crate::util::kalloc::try_arc(1u32).map_err(|_| ("rcu_grace_period", 1))?;
    let b = crate::util::kalloc::try_arc(2u32).map_err(|_| ("rcu_grace_period", 2))?;
    let cell = RcuArc::new(a.clone());
    let before = GP_SEQ.load(Ordering::Acquire);
    let read_ok = {
        let g = read_lock();
        *cell.read(&g) == 1
    };
    drop(cell.replace(b));
    let after = GP_SEQ.load(Ordering::Acquire);
    // Only our reference is left; with several CPUs a grace period ran
    let gp_ok = ONLINE.snapshot_acquire().count() <= 1 || done(after, snap(before));
    if read_ok && Arc::strong_count(&a) == 1 && *cell.get() == 2 && gp_ok && callback_selftest() {
        Ok(())
    } else {
        Err(("rcu_grace_period", 0))
    }
}

/// The callback half of [`selftest`]: a version retired with `defer`
/// is dropped by `rcuc/N`, preemption off, after a grace period, by the
/// time `rcu_barrier` returns
fn callback_selftest() -> bool {
    /// GP_SEQ when the probe was retired
    static RETIRED: AtomicU64 = AtomicU64::new(0);
    /// 0: not dropped, 1: dropped wrongly, 2: dropped after a grace
    /// period in atomic context
    static FREED: AtomicU64 = AtomicU64::new(0);
    struct Probe {
        rcu: RcuHead,
    }
    crate::rcu_head!(Probe, rcu);
    impl Drop for Probe {
        fn drop(&mut self) {
            let gp = done(
                GP_SEQ.load(Ordering::Acquire),
                snap(RETIRED.load(Ordering::Acquire)),
            );
            let atomic = percpu::preempt_count() > 0;
            FREED.store(1 + u64::from(gp && atomic), Ordering::Release);
        }
    }
    FREED.store(0, Ordering::Release);
    let probe = || {
        crate::util::kalloc::try_arc(Probe {
            rcu: RcuHead::new(),
        })
    };
    let (Ok(p), Ok(q)) = (probe(), probe()) else {
        return false;
    };
    let cell = RcuArc::new(p);
    // Retired with the cell's reference, the last
    let old = cell.replace(q);
    RETIRED.store(GP_SEQ.load(Ordering::Acquire), Ordering::Release);
    old.defer();
    rcu_barrier();
    let freed = FREED.load(Ordering::Acquire) == 2;
    // The current probe goes with the cell, after the check
    drop(cell);
    freed
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A claimed head waiting for `gp`
    fn head(gp: u64) -> RcuHead {
        let h = RcuHead::new();
        h.next.store(core::ptr::null_mut(), Ordering::Relaxed);
        h.gp.store(gp, Ordering::Relaxed);
        h
    }

    fn chain(mut cur: *mut RcuHead) -> alloc::vec::Vec<u64> {
        let mut v = alloc::vec::Vec::new();
        // SAFETY: heads of the test, alive on its stack
        while let Some(h) = unsafe { cur.as_ref() } {
            v.push(h.gp.load(Ordering::Relaxed));
            cur = h.next.load(Ordering::Relaxed);
        }
        v
    }

    /// put_rcu's count: only the first of a run of puts queues the head;
    /// each callback drops one and queues again while puts remain, the
    /// last one (count back to 0) not, and a later put starts over
    #[test]
    fn puts_count() {
        let p = RcuPuts::new();
        assert!(p.get());
        assert!(!p.get() && !p.get());
        // Callback 1 and 2 re-queue; a put lands while 3 is pending
        assert!(p.put() && p.put());
        assert!(!p.get());
        assert!(p.put());
        assert!(!p.put());
        assert_eq!(p.n.load(Ordering::Relaxed), 0);
        assert!(p.get());
    }

    /// Ready callbacks leave from the front, in order, up to the batch
    /// limit, stopping at the first whose grace period is not over; the
    /// taken ones stay counted until they run
    #[test]
    fn take_ready_front_in_order() {
        let hs = [head(2), head(4), head(4), head(6)];
        let mut l = CbList {
            head: core::ptr::null_mut(),
            tail: core::ptr::null_mut(),
            pending: 0,
            needed: 0,
        };
        for h in &hs {
            // SAFETY: claimed, alive for the test
            unsafe { l.push(core::ptr::from_ref(h).cast_mut()) };
        }
        assert_eq!(l.first_gp(), 2);
        let (c, n) = l.take_ready(4, 2);
        assert_eq!((chain(c), n), (alloc::vec![2, 4], 2));
        assert_eq!(l.first_gp(), 4);
        assert_eq!(l.take_ready(3, 10).1, 0);
        let (c, n) = l.take_ready(5, 10);
        assert_eq!((chain(c), n), (alloc::vec![4], 1));
        let (c, _) = l.take_ready(6, 10);
        assert_eq!(chain(c), [6]);
        assert!(l.head.is_null() && l.tail.is_null());
        assert_eq!((l.first_gp(), l.pending), (u64::MAX, 4));
    }

    /// In host unit tests (`!can_queue()`), `kfree_rcu` and `put_rcu` drop
    /// their references immediately instead of leaking onto `RDP`.
    #[test]
    fn kfree_and_put_rcu_drop_immediately_without_queueing() {
        struct HeadObj {
            rcu: RcuHead,
            dropped: Arc<AtomicBool>,
        }
        crate::rcu_head!(HeadObj, rcu);
        impl Drop for HeadObj {
            fn drop(&mut self) {
                self.dropped.store(true, Ordering::Release);
            }
        }

        struct PutsObj {
            rcu: RcuPuts,
            dropped: Arc<AtomicBool>,
        }
        crate::rcu_puts!(PutsObj, rcu);
        impl Drop for PutsObj {
            fn drop(&mut self) {
                self.dropped.store(true, Ordering::Release);
            }
        }

        let d1 = Arc::new(AtomicBool::new(false));
        kfree_rcu(Arc::new(HeadObj {
            rcu: RcuHead::new(),
            dropped: d1.clone(),
        }));
        assert!(d1.load(Ordering::Acquire));

        let d2 = Arc::new(AtomicBool::new(false));
        put_rcu(Arc::new(PutsObj {
            rcu: RcuPuts::new(),
            dropped: d2.clone(),
        }));
        assert!(d2.load(Ordering::Acquire));
    }
}
