//! IRQ-safe spinlocks (Linux raw_spin_lock_irqsave)
//!
//! A lock that masks interrupts and raises the preempt count while
//! held, so the same lock can be taken from interrupt and thread
//! context without a same-CPU deadlock. The IRQ state comes from the
//! arch primitives (`sync::irqflags`).
//!
//! Lock ordering: IrqSpinlock is the innermost lock when combined with
//! non-IRQ-safe locks (Mutex, RwLock). Never acquire a non-IRQ-safe lock
//! from interrupt context.

use ::core::cell::UnsafeCell;
use ::core::marker::PhantomData;
use ::core::ops::{Deref, DerefMut};

use super::irqflags::{self, Raw};
use super::lockdep::Class;

#[cfg(not(test))]
use crate::arch as percpu;

/// Host unit tests run in userspace: no per-CPU data or preemption
#[cfg(test)]
mod percpu {
    pub fn preempt_disable() {}
    pub fn preempt_enable() {}
}

/// An IRQ-safe spinlock
///
/// This lock disables interrupts and increments preempt_count while held,
/// ensuring that:
/// 1. Timer interrupts can't preempt and try to take the same lock
/// 2. The lock holder runs to completion on its CPU
/// 3. No context switch can occur while the lock is held
///
/// Based on Linux's raw_spinlock with IRQ disable (spin_lock_irqsave).
pub struct IrqSpinlock<T> {
    class: Class,
    /// A queued spin lock (Linux raw_spinlock_t on qspinlock)
    lock: super::qspinlock::QSpinLock,
    data: UnsafeCell<T>,
}

// SAFETY: the lock provides mutual exclusion, so T can be sent/shared
// if it would be safe to send normally.
unsafe impl<T: Send> Send for IrqSpinlock<T> {}
// SAFETY: as above: only one guard at a time reaches `data`
unsafe impl<T: Send> Sync for IrqSpinlock<T> {}

impl<T> IrqSpinlock<T> {
    /// Create a new IRQ-safe spinlock
    #[track_caller]
    pub const fn new(data: T) -> Self {
        Self {
            class: Class::caller(),
            lock: super::qspinlock::QSpinLock::new(),
            data: UnsafeCell::new(data),
        }
    }

    /// Create an IRQ-safe spinlock with an explicit lockdep class (`.ko` FFI).
    pub const fn new_with_class(data: T, class: Class) -> Self {
        Self {
            class,
            lock: super::qspinlock::QSpinLock::new(),
            data: UnsafeCell::new(data),
        }
    }

    /// Initialize an `IrqSpinlock<T>` in place at `p`, letting `init_data`
    /// build a large `T` directly in the destination without touching the stack.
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
            init_data(UnsafeCell::raw_get(&raw const (*p).data));
        }
    }

    fn addr(&self) -> usize {
        core::ptr::from_ref(self).cast::<u8>() as usize
    }

    /// The data, through exclusive access (no lock needed)
    pub fn get_mut(&mut self) -> &mut T {
        self.data.get_mut()
    }

    /// `data` is this lock's data (a guard's borrow proves the lock is
    /// held; this says which lock)
    pub fn owns(&self, data: &T) -> bool {
        core::ptr::eq(self.data.get().cast_const(), data)
    }

    /// Acquire the lock, disabling interrupts and preemption
    ///
    /// This is equivalent to Linux's spin_lock_irqsave():
    /// 1. Save and disable interrupts
    /// 2. Increment preempt_count
    /// 3. Acquire the spinlock
    ///
    /// Returns a guard that releases the lock and restores state on drop.
    #[inline]
    #[cfg_attr(feature = "lockdep", track_caller)]
    pub fn lock(&self) -> IrqSpinlockGuard<'_, T> {
        let irq_state = irqflags::save();
        percpu::preempt_disable();
        crate::sync::lockdep::irqsafe_acquire(
            self.addr(),
            self.class,
            ::core::panic::Location::caller(),
            true,
        );
        self.lock.lock();
        IrqSpinlockGuard {
            lock: self,
            irq_state,
            _not_send: PhantomData,
        }
    }

    /// Try to acquire the lock without blocking
    ///
    /// Returns Some(guard) if the lock was acquired, None if it was already held.
    /// This is useful in interrupt context where blocking is not allowed.
    #[inline]
    #[cfg_attr(feature = "lockdep", track_caller)]
    pub fn try_lock(&self) -> Option<IrqSpinlockGuard<'_, T>> {
        let irq_state = irqflags::save();
        percpu::preempt_disable();
        if self.lock.try_lock() {
            crate::sync::lockdep::irqsafe_acquire(
                self.addr(),
                self.class,
                ::core::panic::Location::caller(),
                false,
            );
            Some(IrqSpinlockGuard {
                lock: self,
                irq_state,
                _not_send: PhantomData,
            })
        } else {
            percpu::preempt_enable();
            irqflags::restore(irq_state);
            None
        }
    }

    /// A guard for this lock, which this CPU holds on behalf of a task
    /// that switched away (Linux finish_task_switch: the task switched
    /// to releases the rq lock). Interrupts stay as they are on drop.
    ///
    /// # Safety
    /// This CPU holds the lock (its preempt count includes it), interrupts
    /// are disabled, and nothing else releases it.
    #[inline]
    pub unsafe fn assume_held(&self) -> IrqSpinlockGuard<'_, T> {
        IrqSpinlockGuard {
            lock: self,
            irq_state: irqflags::save(),
            _not_send: PhantomData,
        }
    }

    /// Acquire the lock without returning a guard (for FFI / `.ko` modules).
    /// Returns the saved CPU IRQ flags to pass back to [`unlock_raw`](Self::unlock_raw).
    #[inline]
    #[cfg_attr(feature = "lockdep", track_caller)]
    pub fn lock_raw(&self) -> u64 {
        let irq_state = irqflags::save();
        percpu::preempt_disable();
        crate::sync::lockdep::irqsafe_acquire(
            self.addr(),
            self.class,
            ::core::panic::Location::caller(),
            true,
        );
        self.lock.lock();
        irqflags::raw_to_u64(irq_state)
    }

    /// Release a lock previously acquired with [`lock_raw`](Self::lock_raw).
    ///
    /// # Safety
    /// Must be called on the same CPU that acquired `self` via `lock_raw`
    /// with the exact `irq_state` returned by that `lock_raw` call.
    #[inline]
    pub unsafe fn unlock_raw(&self, irq_state: u64) {
        let raw = irqflags::raw_from_u64(irq_state);
        // SAFETY: caller holds this lock via `lock_raw`.
        unsafe { self.lock.unlock() };
        percpu::preempt_enable();
        crate::sync::lockdep::irqsafe_release(
            core::ptr::from_ref(self).cast::<u8>() as usize,
            irqflags::enabled(raw),
        );
        irqflags::restore(raw);
    }
}

/// RAII guard for IrqSpinlock
///
/// When dropped, releases the lock and restores the interrupt state
/// to what it was before the lock was acquired.
pub struct IrqSpinlockGuard<'a, T> {
    lock: &'a IrqSpinlock<T>,
    /// This CPU's interrupt state before the lock was taken
    irq_state: Raw,
    /// Holding a lock is CPU state (preempt count, IRQ flags) or owner
    /// state: the guard stays on the task and CPU that took it
    _not_send: PhantomData<*const ()>,
}

// SAFETY: sharing the guard shares `&T`: Sync only for T: Sync
unsafe impl<T: Sync> Sync for IrqSpinlockGuard<'_, T> {}

impl<T> Deref for IrqSpinlockGuard<'_, T> {
    type Target = T;

    fn deref(&self) -> &T {
        // SAFETY: we hold the lock, so access is exclusive
        unsafe { &*self.lock.data.get() }
    }
}

impl<T> DerefMut for IrqSpinlockGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: we hold the lock, so access is exclusive
        unsafe { &mut *self.lock.data.get() }
    }
}

impl<'a, T> IrqSpinlockGuard<'a, T> {
    /// Hand this guard's interrupt state to a guard of `lock`, which this
    /// CPU holds instead (a context switch: the task resumes on a CPU
    /// whose rq lock the task switched from there took). This guard's
    /// lock is not released.
    ///
    /// # Safety
    /// As for [`IrqSpinlock::assume_held`] for `lock`; the lock of this
    /// guard is released by someone else.
    #[inline]
    pub unsafe fn rebind<'b>(self, lock: &'b IrqSpinlock<T>) -> IrqSpinlockGuard<'b, T> {
        let irq_state = self.irq_state;
        core::mem::forget(self);
        IrqSpinlockGuard {
            lock,
            irq_state,
            _not_send: PhantomData,
        }
    }
}

impl<T> crate::sync::waitqueue::Relock for IrqSpinlockGuard<'_, T> {
    fn unlocked<R>(&mut self, f: impl FnOnce() -> R) -> R {
        let lock = self.lock;
        let me: *mut Self = self;
        // SAFETY: the guard is dropped (unlock, IRQ state restored) and
        // rewritten by `relock` before anything reads it
        unsafe { core::ptr::drop_in_place(me) };
        // Taken again however `f` ends, unwinding included (host tests
        // unwind), so the caller's guard is never dropped twice
        let relock = crate::util::scope::ScopeGuard::new(|()| {
            // SAFETY: `*me` was dropped above, so writing it leaks nothing
            unsafe { core::ptr::write(me, lock.lock()) };
        });
        let r = f();
        drop(relock);
        r
    }
}

impl<T> Drop for IrqSpinlockGuard<'_, T> {
    fn drop(&mut self) {
        // SAFETY: this guard's acquisition holds it
        unsafe { self.lock.lock.unlock() };
        percpu::preempt_enable();
        crate::sync::lockdep::irqsafe_release(
            core::ptr::from_ref(self.lock).cast::<u8>() as usize,
            irqflags::enabled(self.irq_state),
        );
        // Interrupts last, after preempt_enable
        irqflags::restore(self.irq_state);
    }
}

/// An IRQ-safe reader-writer spinlock (Linux rwlock_t taken with
/// read_lock_irqsave / write_lock_irqsave): readers share it, a writer
/// excludes everyone; either side masks interrupts and raises the
/// preempt count while held, so it may be taken from interrupt and
/// thread context alike. Ordered like [`IrqSpinlock`].
pub struct IrqRwLock<T> {
    class: Class,
    /// A queued reader-writer lock (Linux rwlock_t on qrwlock)
    lock: super::qrwlock::QRwLock,
    data: UnsafeCell<T>,
}

// SAFETY: readers share `&T` (T: Sync), the writer gets `&mut T` alone
unsafe impl<T: Send + Sync> Sync for IrqRwLock<T> {}
// SAFETY: moving the lock moves its data
unsafe impl<T: Send> Send for IrqRwLock<T> {}

impl<T> IrqRwLock<T> {
    #[track_caller]
    pub const fn new(data: T) -> Self {
        Self {
            class: Class::caller(),
            lock: super::qrwlock::QRwLock::new(),
            data: UnsafeCell::new(data),
        }
    }

    /// The data, through exclusive access (no lock needed)
    pub fn get_mut(&mut self) -> &mut T {
        self.data.get_mut()
    }

    /// Take the read side (Linux read_lock_irqsave)
    #[inline]
    #[cfg_attr(feature = "lockdep", track_caller)]
    pub fn read(&self) -> IrqRwReadGuard<'_, T> {
        let irq_state = irqflags::save();
        percpu::preempt_disable();
        crate::sync::lockdep::irqsafe_acquire(
            self.addr(),
            self.class,
            ::core::panic::Location::caller(),
            true,
        );
        self.lock.read_lock();
        IrqRwReadGuard {
            l: self,
            irq_state,
            _not_send: PhantomData,
        }
    }

    /// Take the write side (Linux write_lock_irqsave)
    #[inline]
    #[cfg_attr(feature = "lockdep", track_caller)]
    pub fn write(&self) -> IrqRwWriteGuard<'_, T> {
        let irq_state = irqflags::save();
        percpu::preempt_disable();
        crate::sync::lockdep::irqsafe_acquire(
            self.addr(),
            self.class,
            ::core::panic::Location::caller(),
            true,
        );
        self.lock.write_lock();
        IrqRwWriteGuard {
            l: self,
            irq_state,
            _not_send: PhantomData,
        }
    }

    fn addr(&self) -> usize {
        core::ptr::from_ref(self).cast::<u8>() as usize
    }
}

impl<T: Default> Default for IrqRwLock<T> {
    #[track_caller]
    fn default() -> Self {
        Self::new(T::default())
    }
}

/// [`IrqRwLock`]'s read side held
pub struct IrqRwReadGuard<'a, T> {
    l: &'a IrqRwLock<T>,
    irq_state: Raw,
    _not_send: PhantomData<*const ()>,
}

/// [`IrqRwLock`]'s write side held
pub struct IrqRwWriteGuard<'a, T> {
    l: &'a IrqRwLock<T>,
    irq_state: Raw,
    _not_send: PhantomData<*const ()>,
}

// SAFETY: sharing the guard shares `&T`: Sync only for T: Sync.
unsafe impl<T: Sync> Sync for IrqRwReadGuard<'_, T> {}
// SAFETY: sharing the guard shares `&T`: Sync only for T: Sync.
unsafe impl<T: Sync> Sync for IrqRwWriteGuard<'_, T> {}

impl<T> Deref for IrqRwReadGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        // SAFETY: held shared: no writer
        unsafe { &*self.l.data.get() }
    }
}

impl<T> Deref for IrqRwWriteGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        // SAFETY: held exclusive
        unsafe { &*self.l.data.get() }
    }
}

impl<T> DerefMut for IrqRwWriteGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: held exclusive, and `&mut self` is unique
        unsafe { &mut *self.l.data.get() }
    }
}

impl<T> Drop for IrqRwReadGuard<'_, T> {
    fn drop(&mut self) {
        // SAFETY: this guard's acquisition holds it shared
        unsafe { self.l.lock.read_unlock() };
        percpu::preempt_enable();
        crate::sync::lockdep::irqsafe_release(self.l.addr(), irqflags::enabled(self.irq_state));
        irqflags::restore(self.irq_state);
    }
}

impl<T> Drop for IrqRwWriteGuard<'_, T> {
    fn drop(&mut self) {
        // SAFETY: this guard's acquisition holds it exclusive
        unsafe { self.l.lock.write_unlock() };
        percpu::preempt_enable();
        crate::sync::lockdep::irqsafe_release(self.l.addr(), irqflags::enabled(self.irq_state));
        irqflags::restore(self.irq_state);
    }
}
