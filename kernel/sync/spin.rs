//! Spinning locks (Linux `spinlock_t` / `rwlock_t` on qspinlock / qrwlock):
//!
//! - Thread-context spinning locks: [`Spinlock`] and [`SpinRwLock`] (disable
//!   preemption while held; never taken from IRQ context).
//! - IRQ-safe spinning locks: [`IrqSpinlock`] and [`IrqRwLock`] (save/disable
//!   interrupts and disable preemption while held; safe from IRQ and thread
//!   context alike).
//!
//! Both families share one generic implementation ([`RawSpinlock`],
//! [`RawSpinRwLock`]) parameterized by a [`SpinPolicy`] (`ThreadPolicy` vs
//! `IrqPolicy`) so lockdep, preempt-count, and guard invariants live once.
//!
//! Every acquisition raises this CPU's preempt count until release, so
//! `preempt_count() == 0` (with interrupts enabled) means no spinlock is held
//! and sleeping is allowed (`might_sleep`).

use core::cell::UnsafeCell;
use core::fmt;
use core::marker::PhantomData;
use core::ops::{Deref, DerefMut};

use super::irqflags::{self, Raw as IrqRaw};
use super::lockdep::Class;

#[cfg(not(test))]
use crate::arch::{preempt_disable, preempt_enable};

/// Host unit tests run in userspace: no per-CPU preempt count.
#[cfg(test)]
fn preempt_disable() {}
#[cfg(test)]
fn preempt_enable() {}

#[track_caller]
const fn class() -> Class {
    Class::caller()
}

fn addr<T: ?Sized>(p: &T) -> usize {
    core::ptr::from_ref::<T>(p).cast::<u8>() as usize
}

/// Critical-section policy for a spinning lock: preemption-only
/// ([`ThreadPolicy`]) or IRQ-save + preemption ([`IrqPolicy`]).
pub trait SpinPolicy {
    type State: Copy;

    /// Enter a blocking acquisition: save state, raise preempt count, report
    /// to lockdep.
    #[track_caller]
    fn enter(id: usize, class: Class, check: bool) -> Self::State;

    /// Enter a non-blocking try-acquisition before attempting the raw lock.
    fn enter_try() -> Self::State;

    /// Record a successful try-acquisition with lockdep.
    #[track_caller]
    fn note_try_acquired(id: usize, class: Class);

    /// Undo [`Self::enter_try`] when the raw lock was contended.
    fn abort_try(state: Self::State);

    /// Leave the critical section after releasing the raw lock.
    fn leave(id: usize, state: Self::State);
}

/// Preemption-only spinlock policy (Linux `spin_lock` / `read_lock` / `write_lock`).
pub struct ThreadPolicy;

impl SpinPolicy for ThreadPolicy {
    type State = ();

    #[inline(always)]
    #[track_caller]
    #[cfg_attr(not(feature = "lockdep"), expect(unused_variables))]
    fn enter(id: usize, class: Class, check: bool) {
        preempt_disable();
        #[cfg(feature = "lockdep")]
        super::lockdep::acquire(id, class, core::panic::Location::caller(), check);
    }

    #[inline(always)]
    fn enter_try() {
        preempt_disable();
    }

    #[inline(always)]
    #[track_caller]
    #[cfg_attr(not(feature = "lockdep"), expect(unused_variables))]
    fn note_try_acquired(id: usize, class: Class) {
        #[cfg(feature = "lockdep")]
        super::lockdep::acquire(id, class, core::panic::Location::caller(), false);
    }

    #[inline(always)]
    fn abort_try((): ()) {
        preempt_enable();
    }

    #[inline(always)]
    #[cfg_attr(not(feature = "lockdep"), expect(unused_variables))]
    fn leave(id: usize, (): ()) {
        #[cfg(feature = "lockdep")]
        super::lockdep::release(id);
        preempt_enable();
    }
}

/// IRQ-save + preemption spinlock policy (Linux `spin_lock_irqsave`).
pub struct IrqPolicy;

impl SpinPolicy for IrqPolicy {
    type State = IrqRaw;

    #[inline(always)]
    #[track_caller]
    fn enter(id: usize, class: Class, check: bool) -> IrqRaw {
        let irq_state = irqflags::save();
        preempt_disable();
        super::lockdep::irqsafe_acquire(id, class, core::panic::Location::caller(), check);
        irq_state
    }

    #[inline(always)]
    fn enter_try() -> IrqRaw {
        let irq_state = irqflags::save();
        preempt_disable();
        irq_state
    }

    #[inline(always)]
    #[track_caller]
    fn note_try_acquired(id: usize, class: Class) {
        super::lockdep::irqsafe_acquire(id, class, core::panic::Location::caller(), false);
    }

    #[inline(always)]
    fn abort_try(irq_state: IrqRaw) {
        preempt_enable();
        irqflags::restore(irq_state);
    }

    #[inline(always)]
    fn leave(id: usize, irq_state: IrqRaw) {
        preempt_enable();
        super::lockdep::irqsafe_release(id, irqflags::enabled(irq_state));
        // Interrupts last, after preempt_enable.
        irqflags::restore(irq_state);
    }
}

/// The lockdep class of a spin lock built outside this module (a bit
/// lock: `util::hlist_bl`, Linux `bit_spin_lock`).
pub struct RawClass(Class);

impl RawClass {
    #[track_caller]
    pub const fn new() -> Self {
        Self(class())
    }
}

/// Before taking such a lock, `id` its address: preemption off, then
/// lockdep, as for [`Spinlock::lock`].
#[inline]
#[track_caller]
pub fn raw_enter(id: usize, c: &RawClass) {
    ThreadPolicy::enter(id, c.0, true);
}

/// After releasing it.
#[inline]
pub fn raw_leave(id: usize) {
    ThreadPolicy::leave(id, ());
}

// ============================================================================
// Exclusive spinning lock: RawSpinlock<T, P>
// ============================================================================

/// Generic spinning mutual-exclusion lock parameterized by [`SpinPolicy`].
pub struct RawSpinlock<T: ?Sized, P: SpinPolicy> {
    class: Class,
    lock: super::qspinlock::QSpinLock,
    _policy: PhantomData<P>,
    data: UnsafeCell<T>,
}

// SAFETY: the lock gives one holder at a time access to `data`.
unsafe impl<T: ?Sized + Send, P: SpinPolicy> Sync for RawSpinlock<T, P> {}
// SAFETY: moving the lock moves its data.
unsafe impl<T: ?Sized + Send, P: SpinPolicy> Send for RawSpinlock<T, P> {}

/// Thread-context spinning lock (Linux `spinlock_t` without IRQ disable).
pub type Spinlock<T> = RawSpinlock<T, ThreadPolicy>;
/// Guard of a [`Spinlock`].
pub type SpinlockGuard<'a, T> = RawSpinlockGuard<'a, T, ThreadPolicy>;

/// IRQ-safe spinning lock (Linux `spin_lock_irqsave`).
pub type IrqSpinlock<T> = RawSpinlock<T, IrqPolicy>;
/// Guard of an [`IrqSpinlock`].
pub type IrqSpinlockGuard<'a, T> = RawSpinlockGuard<'a, T, IrqPolicy>;

/// RAII guard for [`RawSpinlock`].
pub struct RawSpinlockGuard<'a, T: ?Sized + 'a, P: SpinPolicy> {
    lock: &'a RawSpinlock<T, P>,
    state: P::State,
    /// Holding a lock is CPU state (preempt count, IRQ flags): the guard stays
    /// on the task and CPU that took it.
    _not_send: PhantomData<*const ()>,
}

// SAFETY: sharing the guard shares `&T`: Sync only for `T: Sync`.
unsafe impl<T: ?Sized + Sync, P: SpinPolicy> Sync for RawSpinlockGuard<'_, T, P> {}

impl<T, P: SpinPolicy> RawSpinlock<T, P> {
    #[track_caller]
    pub const fn new(data: T) -> Self {
        Self {
            class: class(),
            lock: super::qspinlock::QSpinLock::new(),
            _policy: PhantomData,
            data: UnsafeCell::new(data),
        }
    }

    /// Create a spinlock with an explicit lockdep class (for `.ko` FFI).
    pub const fn new_with_class(data: T, class: Class) -> Self {
        Self {
            class,
            lock: super::qspinlock::QSpinLock::new(),
            _policy: PhantomData,
            data: UnsafeCell::new(data),
        }
    }

    /// Initialize a spinlock in place at `p`, letting `init_data` build a
    /// large `T` directly in the destination without touching the stack.
    ///
    /// # Safety
    /// `p` must be valid for writes and unshared, and `init_data` must
    /// completely initialize the `T` at the pointer it is given.
    #[track_caller]
    pub unsafe fn init_at(p: *mut Self, init_data: impl FnOnce(*mut T)) {
        // SAFETY: `p` is valid for writes and unshared (caller contract).
        // `UnsafeCell::raw_get` avoids creating any reference to uninitialized `T`.
        unsafe {
            (&raw mut (*p).class).write(Class::caller());
            (&raw mut (*p).lock).write(super::qspinlock::QSpinLock::new());
            (&raw mut (*p)._policy).write(PhantomData);
            init_data(UnsafeCell::raw_get(&raw const (*p).data));
        }
    }
}

impl<T: ?Sized, P: SpinPolicy> RawSpinlock<T, P> {
    #[inline]
    #[track_caller]
    pub fn lock(&self) -> RawSpinlockGuard<'_, T, P> {
        let state = P::enter(addr(self), self.class, true);
        self.lock.lock();
        RawSpinlockGuard {
            lock: self,
            state,
            _not_send: PhantomData,
        }
    }

    #[inline]
    #[track_caller]
    pub fn try_lock(&self) -> Option<RawSpinlockGuard<'_, T, P>> {
        let state = P::enter_try();
        if self.lock.try_lock() {
            P::note_try_acquired(addr(self), self.class);
            Some(RawSpinlockGuard {
                lock: self,
                state,
                _not_send: PhantomData,
            })
        } else {
            P::abort_try(state);
            None
        }
    }

    /// Exclusive access without locking when `&mut self` is held.
    pub fn get_mut(&mut self) -> &mut T {
        self.data.get_mut()
    }

    /// Address of the protected data (only dereferenceable under a guard or `&mut self`).
    pub fn data_ptr(&self) -> *const T {
        self.data.get().cast_const()
    }

    /// Whether `data` points to this lock's protected value.
    pub fn owns(&self, data: &T) -> bool {
        core::ptr::eq(self.data.get().cast_const(), data)
    }
}

impl<T: ?Sized> Spinlock<T> {
    /// Acquire without a guard (paired with [`Self::unlock_raw`], for `.ko` FFI).
    #[track_caller]
    pub(crate) fn lock_raw(&self) {
        ThreadPolicy::enter(addr(self), self.class, true);
        self.lock.lock();
    }

    /// Release a lock acquired with [`Self::lock_raw`].
    ///
    /// # Safety
    /// Must be called on the same CPU that acquired this lock with `lock_raw`,
    /// once per acquisition, in LIFO nesting order.
    pub(crate) unsafe fn unlock_raw(&self) {
        // SAFETY: caller holds this spinlock via `lock_raw`.
        unsafe { self.lock.unlock() };
        ThreadPolicy::leave(addr(self), ());
    }
}

impl<T> IrqSpinlock<T> {
    /// A guard for this lock, which this CPU holds on behalf of a task that
    /// switched away (`finish_task_switch`). Interrupts stay as they are on drop.
    ///
    /// # Safety
    /// This CPU holds the lock (its preempt count includes it), interrupts
    /// are disabled, and nothing else releases it.
    #[inline]
    pub unsafe fn assume_held(&self) -> IrqSpinlockGuard<'_, T> {
        IrqSpinlockGuard {
            lock: self,
            state: irqflags::save(),
            _not_send: PhantomData,
        }
    }

    /// Acquire the lock without returning a guard (for `.ko` FFI).
    #[inline]
    #[cfg_attr(feature = "lockdep", track_caller)]
    pub fn lock_raw(&self) -> u64 {
        let state = IrqPolicy::enter(addr(self), self.class, true);
        self.lock.lock();
        irqflags::raw_to_u64(state)
    }

    /// Release a lock previously acquired with [`Self::lock_raw`].
    ///
    /// # Safety
    /// Must be called on the same CPU that acquired `self` via `lock_raw`
    /// with the exact `irq_state` returned by that `lock_raw` call.
    #[inline]
    pub unsafe fn unlock_raw(&self, irq_state: u64) {
        let raw = irqflags::raw_from_u64(irq_state);
        // SAFETY: caller holds this lock via `lock_raw`.
        unsafe { self.lock.unlock() };
        IrqPolicy::leave(addr(self), raw);
    }
}

impl<'a, T> IrqSpinlockGuard<'a, T> {
    /// Hand this guard's interrupt state to a guard of `lock`, which this CPU
    /// holds instead (context switch). This guard's lock is not released.
    ///
    /// # Safety
    /// As for [`IrqSpinlock::assume_held`] for `lock`; the lock of this
    /// guard is released by someone else.
    #[inline]
    pub unsafe fn rebind<'b>(self, lock: &'b IrqSpinlock<T>) -> IrqSpinlockGuard<'b, T> {
        let state = self.state;
        core::mem::forget(self);
        IrqSpinlockGuard {
            lock,
            state,
            _not_send: PhantomData,
        }
    }
}

impl<T> crate::sync::waitqueue::Relock for IrqSpinlockGuard<'_, T> {
    fn unlocked<R>(&mut self, f: impl FnOnce() -> R) -> R {
        let lock = self.lock;
        let me: *mut Self = self;
        // SAFETY: the guard is dropped (unlock, IRQ state restored) and
        // rewritten by `relock` before anything reads it.
        unsafe { core::ptr::drop_in_place(me) };
        let relock = crate::util::scope::ScopeGuard::new(|()| {
            // SAFETY: `*me` was dropped above, so writing it leaks nothing.
            unsafe { core::ptr::write(me, lock.lock()) };
        });
        let r = f();
        drop(relock);
        r
    }
}

impl<T: Default, P: SpinPolicy> Default for RawSpinlock<T, P> {
    #[track_caller]
    fn default() -> Self {
        Self::new(T::default())
    }
}

impl<T: ?Sized, P: SpinPolicy> fmt::Debug for RawSpinlock<T, P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Spinlock")
            .field("locked", &self.lock.is_locked())
            .finish_non_exhaustive()
    }
}

impl<T: ?Sized, P: SpinPolicy> Deref for RawSpinlockGuard<'_, T, P> {
    type Target = T;
    fn deref(&self) -> &T {
        // SAFETY: the guard holds the lock exclusively.
        unsafe { &*self.lock.data.get() }
    }
}

impl<T: ?Sized, P: SpinPolicy> DerefMut for RawSpinlockGuard<'_, T, P> {
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: the guard holds the lock exclusively, and `&mut self` is unique.
        unsafe { &mut *self.lock.data.get() }
    }
}

impl<T: ?Sized, P: SpinPolicy> Drop for RawSpinlockGuard<'_, T, P> {
    #[inline]
    fn drop(&mut self) {
        // SAFETY: this guard's acquisition holds the lock.
        unsafe { self.lock.lock.unlock() };
        P::leave(addr(self.lock), self.state);
    }
}

// ============================================================================
// Reader-writer spinning lock: RawSpinRwLock<T, P>
// ============================================================================

/// Generic spinning reader-writer lock parameterized by [`SpinPolicy`].
pub struct RawSpinRwLock<T: ?Sized, P: SpinPolicy> {
    class: Class,
    lock: super::qrwlock::QRwLock,
    _policy: PhantomData<P>,
    data: UnsafeCell<T>,
}

// SAFETY: readers share `&T` (`T: Sync`), a writer gets `&mut T` alone.
unsafe impl<T: ?Sized + Send + Sync, P: SpinPolicy> Sync for RawSpinRwLock<T, P> {}
// SAFETY: moving the lock moves its data.
unsafe impl<T: ?Sized + Send, P: SpinPolicy> Send for RawSpinRwLock<T, P> {}

/// Thread-context spinning reader-writer lock (Linux `rwlock_t` without IRQ disable).
pub type SpinRwLock<T> = RawSpinRwLock<T, ThreadPolicy>;
/// Read guard of a [`SpinRwLock`].
#[cfg(test)]
pub type SpinRwReadGuard<'a, T> = RawSpinRwReadGuard<'a, T, ThreadPolicy>;

/// IRQ-safe spinning reader-writer lock (Linux `read_lock_irqsave` / `write_lock_irqsave`).
pub type IrqRwLock<T> = RawSpinRwLock<T, IrqPolicy>;

/// Shared read guard of [`RawSpinRwLock`].
pub struct RawSpinRwReadGuard<'a, T: ?Sized + 'a, P: SpinPolicy> {
    lock: &'a RawSpinRwLock<T, P>,
    state: P::State,
    _not_send: PhantomData<*const ()>,
}

/// Exclusive write guard of [`RawSpinRwLock`].
pub struct RawSpinRwWriteGuard<'a, T: ?Sized + 'a, P: SpinPolicy> {
    lock: &'a RawSpinRwLock<T, P>,
    state: P::State,
    _not_send: PhantomData<*const ()>,
}

// SAFETY: sharing a guard shares `&T`: Sync only for `T: Sync`.
unsafe impl<T: ?Sized + Sync, P: SpinPolicy> Sync for RawSpinRwReadGuard<'_, T, P> {}
// SAFETY: sharing a guard shares `&T`: Sync only for `T: Sync`.
unsafe impl<T: ?Sized + Sync, P: SpinPolicy> Sync for RawSpinRwWriteGuard<'_, T, P> {}

impl<T, P: SpinPolicy> RawSpinRwLock<T, P> {
    #[track_caller]
    pub const fn new(data: T) -> Self {
        Self {
            class: class(),
            lock: super::qrwlock::QRwLock::new(),
            _policy: PhantomData,
            data: UnsafeCell::new(data),
        }
    }
}

impl<T: ?Sized, P: SpinPolicy> RawSpinRwLock<T, P> {
    #[inline]
    #[track_caller]
    pub fn read(&self) -> RawSpinRwReadGuard<'_, T, P> {
        let state = P::enter(addr(self), self.class, true);
        self.lock.read_lock();
        RawSpinRwReadGuard {
            lock: self,
            state,
            _not_send: PhantomData,
        }
    }

    #[inline]
    #[track_caller]
    pub fn write(&self) -> RawSpinRwWriteGuard<'_, T, P> {
        let state = P::enter(addr(self), self.class, true);
        self.lock.write_lock();
        RawSpinRwWriteGuard {
            lock: self,
            state,
            _not_send: PhantomData,
        }
    }

    #[cfg(test)]
    #[inline]
    #[track_caller]
    pub fn try_read(&self) -> Option<RawSpinRwReadGuard<'_, T, P>> {
        let state = P::enter_try();
        if self.lock.try_read() {
            P::note_try_acquired(addr(self), self.class);
            Some(RawSpinRwReadGuard {
                lock: self,
                state,
                _not_send: PhantomData,
            })
        } else {
            P::abort_try(state);
            None
        }
    }

    pub fn get_mut(&mut self) -> &mut T {
        self.data.get_mut()
    }
}

impl<T: Default, P: SpinPolicy> Default for RawSpinRwLock<T, P> {
    #[track_caller]
    fn default() -> Self {
        Self::new(T::default())
    }
}

impl<T: ?Sized, P: SpinPolicy> fmt::Debug for RawSpinRwLock<T, P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SpinRwLock")
            .field("locked", &self.lock.is_locked())
            .finish_non_exhaustive()
    }
}

impl<T: ?Sized, P: SpinPolicy> Deref for RawSpinRwReadGuard<'_, T, P> {
    type Target = T;
    fn deref(&self) -> &T {
        // SAFETY: held shared: no writer exists.
        unsafe { &*self.lock.data.get() }
    }
}

impl<T: ?Sized, P: SpinPolicy> Drop for RawSpinRwReadGuard<'_, T, P> {
    #[inline]
    fn drop(&mut self) {
        // SAFETY: this guard's acquisition holds it shared.
        unsafe { self.lock.lock.read_unlock() };
        P::leave(addr(self.lock), self.state);
    }
}

impl<T: ?Sized, P: SpinPolicy> Deref for RawSpinRwWriteGuard<'_, T, P> {
    type Target = T;
    fn deref(&self) -> &T {
        // SAFETY: held exclusive.
        unsafe { &*self.lock.data.get() }
    }
}

impl<T: ?Sized, P: SpinPolicy> DerefMut for RawSpinRwWriteGuard<'_, T, P> {
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: held exclusive, and `&mut self` is unique.
        unsafe { &mut *self.lock.data.get() }
    }
}

impl<T: ?Sized, P: SpinPolicy> Drop for RawSpinRwWriteGuard<'_, T, P> {
    #[inline]
    fn drop(&mut self) {
        // SAFETY: this guard's acquisition holds it exclusive.
        unsafe { self.lock.lock.write_unlock() };
        P::leave(addr(self.lock), self.state);
    }
}
