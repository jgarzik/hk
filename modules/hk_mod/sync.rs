//! Safe RAII sleeping mutex, spinlock, time, and credential wrappers backed by
//! kernel-exported `hk_sleep_mutex_*`, `hk_spin_lock_*`, and `hk_current_*`.

use core::cell::UnsafeCell;
use core::marker::PhantomData;
use core::ops::{Deref, DerefMut};

use crate::abi::{
    HkSleepMutex, HkSpinLock, HkTimespec, hk_capable, hk_cond_resched, hk_current_fsgid,
    hk_current_fsuid, hk_current_time, hk_current_umask, hk_sleep_mutex_free, hk_sleep_mutex_lock,
    hk_sleep_mutex_new, hk_sleep_mutex_unlock, hk_spin_lock_acquire, hk_spin_lock_free,
    hk_spin_lock_new, hk_spin_lock_release,
};
use crate::err::{ENOMEM, ModResult};

/// Kernel sleeping mutex (`sync::Mutex<T>`), safe to hold across block I/O.
pub struct SleepMutex<T> {
    raw: *mut HkSleepMutex,
    val: UnsafeCell<T>,
}

// SAFETY: `SleepMutex` provides exclusive access via the kernel sleeping mutex.
unsafe impl<T: Send> Send for SleepMutex<T> {}
// SAFETY: `SleepMutex` serializes access across threads.
unsafe impl<T: Send> Sync for SleepMutex<T> {}

impl<T> SleepMutex<T> {
    /// Allocate a kernel sleeping mutex with lockdep class `class_id` (0..7).
    pub fn try_new(val: T, class_id: u32) -> ModResult<Self> {
        // SAFETY: `hk_sleep_mutex_new` is safe for any `class_id`.
        let raw = unsafe { hk_sleep_mutex_new(class_id) };
        if raw.is_null() {
            return Err(ENOMEM);
        }
        Ok(Self {
            raw,
            val: UnsafeCell::new(val),
        })
    }

    pub fn lock(&self) -> SleepMutexGuard<'_, T> {
        // SAFETY: `self.raw` is a live kernel sleeping mutex.
        unsafe { hk_sleep_mutex_lock(self.raw) };
        SleepMutexGuard {
            m: self,
            _not_send: PhantomData,
        }
    }
}

impl<T> Drop for SleepMutex<T> {
    fn drop(&mut self) {
        // SAFETY: `self.raw` was allocated by `hk_sleep_mutex_new` and is now unshared.
        unsafe { hk_sleep_mutex_free(self.raw) };
    }
}

pub struct SleepMutexGuard<'a, T> {
    m: &'a SleepMutex<T>,
    _not_send: PhantomData<*mut ()>,
}

impl<T> Deref for SleepMutexGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        // SAFETY: mutex is held exclusively.
        unsafe { &*self.m.val.get() }
    }
}

impl<T> DerefMut for SleepMutexGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: mutex is held exclusively.
        unsafe { &mut *self.m.val.get() }
    }
}

impl<T> Drop for SleepMutexGuard<'_, T> {
    fn drop(&mut self) {
        // SAFETY: mutex is currently held by this guard.
        unsafe { hk_sleep_mutex_unlock(self.m.raw) };
    }
}

/// Kernel spinlock (`sync::spin::Mutex<T>`), leaf lock — never sleep or allocate while held.
pub struct SpinLock<T> {
    raw: *mut HkSpinLock,
    val: UnsafeCell<T>,
}

// SAFETY: `SpinLock` provides exclusive access via the kernel spinlock.
unsafe impl<T: Send> Send for SpinLock<T> {}
// SAFETY: `SpinLock` serializes access across threads.
unsafe impl<T: Send> Sync for SpinLock<T> {}

impl<T> SpinLock<T> {
    /// Allocate a kernel spinlock with lockdep class `class_id` (0..7).
    pub fn try_new(val: T, class_id: u32) -> ModResult<Self> {
        // SAFETY: `hk_spin_lock_new` is safe for any `class_id`.
        let raw = unsafe { hk_spin_lock_new(class_id) };
        if raw.is_null() {
            return Err(ENOMEM);
        }
        Ok(Self {
            raw,
            val: UnsafeCell::new(val),
        })
    }

    pub fn lock(&self) -> SpinLockGuard<'_, T> {
        // SAFETY: `self.raw` is a live kernel spinlock.
        unsafe { hk_spin_lock_acquire(self.raw) };
        SpinLockGuard {
            l: self,
            _not_send: PhantomData,
        }
    }
}

impl<T> Drop for SpinLock<T> {
    fn drop(&mut self) {
        // SAFETY: `self.raw` was allocated by `hk_spin_lock_new` and is now unshared.
        unsafe { hk_spin_lock_free(self.raw) };
    }
}

pub struct SpinLockGuard<'a, T> {
    l: &'a SpinLock<T>,
    _not_send: PhantomData<*mut ()>,
}

impl<T> Deref for SpinLockGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        // SAFETY: spinlock is held exclusively.
        unsafe { &*self.l.val.get() }
    }
}

impl<T> DerefMut for SpinLockGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: spinlock is held exclusively.
        unsafe { &mut *self.l.val.get() }
    }
}

impl<T> Drop for SpinLockGuard<'_, T> {
    fn drop(&mut self) {
        // SAFETY: spinlock is currently held by this guard.
        unsafe { hk_spin_lock_release(self.l.raw) };
    }
}

#[inline]
pub fn current_time() -> HkTimespec {
    // SAFETY: kernel export with no preconditions.
    unsafe { hk_current_time() }
}

#[inline]
pub fn cond_resched() {
    // SAFETY: kernel export safe in sleepable thread context.
    unsafe { hk_cond_resched() };
}

#[inline]
pub fn current_fsuid() -> u32 {
    // SAFETY: kernel export with no preconditions.
    unsafe { hk_current_fsuid() }
}

#[inline]
pub fn current_fsgid() -> u32 {
    // SAFETY: kernel export with no preconditions.
    unsafe { hk_current_fsgid() }
}

#[inline]
pub fn current_umask() -> u16 {
    // SAFETY: kernel export with no preconditions.
    unsafe { hk_current_umask() }
}

#[inline]
pub fn capable(cap: u32) -> bool {
    // SAFETY: kernel export with no preconditions.
    unsafe { hk_capable(cap) }
}
