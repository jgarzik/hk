//! Sequence counts and locks (Linux seqcount_t, seqlock_t): writers bump
//! a sequence counter around their change (odd while writing); lockless
//! readers sample the counter, read, and retry if it moved or was odd.
//! A `SeqCount`'s writers serialize on a lock of their own; a `SeqLock`
//! brings one, a spin lock, whose locking readers exclude everyone else
//! (Linux read_seqlock_excl). Thread context; not for
//! IRQ handlers (as Linux's mount_lock and rename_lock).

use core::marker::PhantomData;
use core::sync::atomic::{AtomicU32, Ordering, fence};

use crate::sync::{Spinlock, SpinlockGuard};

/// A sequence counter whose writers hold a lock of their own (Linux
/// seqcount_t)
pub struct SeqCount {
    seq: AtomicU32,
}

/// A write section of a `SeqCount` (Linux write_seqcount_begin ..
/// write_seqcount_end). `!Send` so the write section ends on the
/// acquiring thread under its serializing lock.
#[must_use]
pub struct SeqCountGuard<'a>(&'a SeqCount, PhantomData<*const ()>);

impl SeqCount {
    pub const fn new() -> Self {
        Self {
            seq: AtomicU32::new(0),
        }
    }

    /// Begin a write, under the writers' lock (Linux
    /// write_seqcount_begin): the counter goes odd before any of the
    /// writer's stores (smp_wmb after the increment)
    ///
    /// # Safety
    /// Caller must hold the lock that serializes all writers of this
    /// `SeqCount` for the entire lifetime of the returned guard.
    pub unsafe fn write(&self) -> SeqCountGuard<'_> {
        // Its writers are serialized by their lock: a plain increment
        // (Linux s->sequence++), no locked RMW
        self.bump(1, Ordering::Relaxed);
        fence(Ordering::Release);
        SeqCountGuard(self, PhantomData)
    }

    /// Add `n` as the one writer (under the writers' lock): a load and
    /// a store, the store `ord`
    fn bump(&self, n: u32, ord: Ordering) {
        self.seq
            .store(self.seq.load(Ordering::Relaxed).wrapping_add(n), ord);
    }

    /// Make every read begun before now repeat, without a write section
    /// (Linux write_seqcount_invalidate: smp_wmb, then +2), under the
    /// writers' lock: the writer's earlier stores come first
    ///
    /// # Safety
    /// Caller must hold the lock that serializes all writers of this
    /// `SeqCount`.
    pub unsafe fn invalidate(&self) {
        fence(Ordering::Release);
        self.bump(2, Ordering::Relaxed);
    }

    /// Begin a lockless read (Linux read_seqcount_begin): waits out a
    /// writer
    pub fn read_begin(&self) -> u32 {
        loop {
            let s = self.seq.load(Ordering::Acquire);
            if s & 1 == 0 {
                return s;
            }
            core::hint::spin_loop();
        }
    }

    /// Begin a lockless read without waiting out a writer (Linux
    /// raw_seqcount_begin): an odd count comes back even, so a read that
    /// began inside a write section fails its `read_retry`
    pub fn raw_begin(&self) -> u32 {
        self.seq.load(Ordering::Acquire) & !1
    }

    /// The read since `start` raced a writer and must be repeated (Linux
    /// read_seqcount_retry: smp_rmb, then the counter)
    pub fn read_retry(&self, start: u32) -> bool {
        fence(Ordering::Acquire);
        self.seq.load(Ordering::Relaxed) != start
    }
}

impl Drop for SeqCountGuard<'_> {
    /// Linux write_seqcount_end: the writer's stores before the counter
    /// goes even (smp_wmb, then the increment)
    fn drop(&mut self) {
        self.0.bump(1, Ordering::Release);
    }
}

/// A spin lock with a sequence (Linux seqlock_t) over `T`: its writers
/// and locking readers own `T` (a [`super::UniqueOwner`] for data kept
/// elsewhere, as the mount tree's links under mount_lock)
pub struct SeqLock<T = ()> {
    lock: Spinlock<T>,
    seq: SeqCount,
}

/// A held write side (Linux write_seqlock .. write_sequnlock): fields
/// drop in order, so the count goes even before the lock is released
pub struct SeqWriteGuard<'a, T = ()> {
    _c: SeqCountGuard<'a>,
    g: SpinlockGuard<'a, T>,
}

impl<T> core::ops::Deref for SeqWriteGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.g
    }
}

impl<T> core::ops::DerefMut for SeqWriteGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.g
    }
}

impl<T> SeqLock<T> {
    #[track_caller]
    pub const fn new(v: T) -> Self {
        Self {
            lock: Spinlock::new(v),
            seq: SeqCount::new(),
        }
    }

    /// Take the write side (Linux write_seqlock)
    #[track_caller]
    pub fn write(&self) -> SeqWriteGuard<'_, T> {
        let g = self.lock.lock();
        // SAFETY: `g` holds `self.lock`, serializing all writers of `self.seq`
        let c = unsafe { self.seq.write() };
        SeqWriteGuard { _c: c, g }
    }

    /// Invalidate concurrent lockless readers without holding a write
    /// section (Linux write_seqlock + write_seqcount_invalidate).
    #[track_caller]
    pub fn invalidate(&self) {
        let _g = self.lock.lock();
        // SAFETY: `_g` holds `self.lock`, serializing all writers of `self.seq`
        unsafe { self.seq.invalidate() };
    }

    /// A locking read: no writer, nor another locking reader, while
    /// held; the sequence does not move (Linux read_seqlock_excl)
    #[track_caller]
    pub fn read_excl(&self) -> SpinlockGuard<'_, T> {
        self.lock.lock()
    }

    /// Begin a lockless read (Linux read_seqbegin): waits out a writer
    pub fn read_begin(&self) -> u32 {
        self.seq.read_begin()
    }

    /// The read since `start` raced a writer and must be repeated (Linux
    /// read_seqretry)
    pub fn read_retry(&self, start: u32) -> bool {
        self.seq.read_retry(start)
    }

    /// One read of what the lock covers (Linux read_seqbegin_or_lock,
    /// need_seqretry, done_seqretry): `f` runs lockless (`None`) and,
    /// if a writer raced it, once more under the locking read (`Some`),
    /// so a reader always finishes. A lockless pass must be safe on a
    /// changing picture (an RCU read guard keeps what it reaches) and is
    /// trusted only if no writer ran; a raced result is dropped.
    #[track_caller]
    pub fn read_or_lock<R>(&self, mut f: impl FnMut(Option<&T>) -> R) -> R {
        let start = self.read_begin();
        let r = f(None);
        if !self.read_retry(start) {
            return r;
        }
        drop(r);
        let g = self.read_excl();
        f(Some(&g))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An unraced read runs once, lockless; one a writer raced runs
    /// again under the lock
    #[test]
    fn read_or_lock_retries_locked() {
        let l = SeqLock::new(7u32);
        let mut passes = 0;
        assert_eq!(
            l.read_or_lock(|g| {
                passes += 1;
                g.is_some()
            }),
            false
        );
        assert_eq!(passes, 1);
        let mut passes = 0;
        let r = l.read_or_lock(|g| {
            passes += 1;
            if g.is_none() {
                *l.write() += 1;
            }
            g.copied()
        });
        assert_eq!((r, passes), (Some(8), 2));
    }
}
