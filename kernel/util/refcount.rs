//! Reference-count operations on an atomic counter (Linux
//! include/linux/refcount.h)
//!
//! Free functions over the counter's own atomic (`AtomicU32`,
//! `AtomicUsize`), so a counter that is not only a reference count (an
//! inode's, which `i_lock` may raise from zero) uses the pieces that
//! fit it.
//!
//! ## Saturation
//!
//! As Linux's refcount_t, a counter that would overflow, or that is
//! used after it reached zero, is parked at [`Count::SATURATED`]: the
//! object leaks where a wrapped count would free it under its users.
//! Debug builds assert instead (Linux warns once).
//!
//! ## Memory ordering
//!
//! - [`inc`]: Relaxed. The caller's own reference keeps the object and
//!   orders the new one's use (Linux refcount_inc, `Arc::clone`).
//! - [`inc_not_zero`]: Acquire on success. The taker holds no reference,
//!   so nothing else orders it after the store that published the
//!   object with its first count: where the memory is type-stable and
//!   reused (a file found under RCU), it must see the new object's
//!   fields (Linux refcount_inc_not_zero_acquire). A failed exchange
//!   only reloads: Relaxed.
//! - [`dec_and_test`], [`dec_not_one`]: Release on the decrement, so every use through
//!   the dropped reference comes before a later last put; the last put
//!   then fences Acquire before its caller tears the object down
//!   (Linux refcount_dec_and_test: atomic_fetch_sub_release, then
//!   smp_acquire__after_ctrl_dep; `Arc::drop`).

use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering, fence};

mod sealed {
    pub trait Sealed {}
}

/// An atomic that holds a reference count
pub trait Count: sealed::Sealed {
    type Int: Copy + PartialOrd + core::fmt::Debug;
    const ZERO: Self::Int;
    const ONE: Self::Int;
    /// Above this the count is taken for overflowed or underflowed
    /// (Linux: negative as an int)
    const LIMIT: Self::Int;
    /// Where such a count is parked (Linux REFCOUNT_SATURATED), far
    /// from both zero and `LIMIT`
    const SATURATED: Self::Int;

    fn get(&self, o: Ordering) -> Self::Int;
    fn set(&self, v: Self::Int, o: Ordering);
    fn add(&self, o: Ordering) -> Self::Int;
    fn sub(&self, o: Ordering) -> Self::Int;
    /// `old` to `old + 1`: the value found, if it was not `old`
    fn cas_inc(&self, old: Self::Int, ok: Ordering, err: Ordering) -> Result<(), Self::Int>;
    /// `old` (not zero) to `old - 1`, likewise
    fn cas_dec(&self, old: Self::Int, ok: Ordering, err: Ordering) -> Result<(), Self::Int>;
}

macro_rules! count {
    ($atomic:ty, $int:ty) => {
        impl sealed::Sealed for $atomic {}
        impl Count for $atomic {
            type Int = $int;
            const ZERO: $int = 0;
            const ONE: $int = 1;
            const LIMIT: $int = <$int>::MAX / 2;
            const SATURATED: $int = <$int>::MAX / 4 * 3;

            #[inline]
            fn get(&self, o: Ordering) -> $int {
                self.load(o)
            }
            #[inline]
            fn set(&self, v: $int, o: Ordering) {
                self.store(v, o);
            }
            #[inline]
            fn add(&self, o: Ordering) -> $int {
                self.fetch_add(1, o)
            }
            #[inline]
            fn sub(&self, o: Ordering) -> $int {
                self.fetch_sub(1, o)
            }
            #[inline]
            fn cas_inc(&self, old: $int, ok: Ordering, err: Ordering) -> Result<(), $int> {
                // Wrapping: a saturated count is parked again by the caller
                self.compare_exchange_weak(old, old.wrapping_add(1), ok, err)
                    .map(drop)
            }
            #[inline]
            fn cas_dec(&self, old: $int, ok: Ordering, err: Ordering) -> Result<(), $int> {
                self.compare_exchange_weak(old, old - 1, ok, err).map(drop)
            }
        }
    };
}

count!(AtomicU32, u32);
count!(AtomicUsize, usize);

/// Park a count found out of range (Linux refcount_warn_saturate)
#[cold]
fn saturate<C: Count>(c: &C, old: C::Int, what: &str) {
    c.set(C::SATURATED, Ordering::Relaxed);
    debug_assert!(false, "refcount: {what} (count {old:?})");
}

/// One more reference, for a caller that holds one (Linux refcount_inc)
#[inline]
pub fn inc<C: Count>(c: &C) {
    let old = c.add(Ordering::Relaxed);
    if old == C::ZERO {
        saturate(c, old, "increment from zero: use after free");
    } else if old >= C::LIMIT {
        saturate(c, old, "overflow");
    }
}

/// One more reference unless none is left; whether one was taken
/// (Linux refcount_inc_not_zero)
#[inline]
#[must_use]
pub fn inc_not_zero<C: Count>(c: &C) -> bool {
    let mut old = c.get(Ordering::Relaxed);
    loop {
        if old == C::ZERO {
            return false;
        }
        match c.cas_inc(old, Ordering::Acquire, Ordering::Relaxed) {
            Ok(()) => break,
            Err(v) => old = v,
        }
    }
    if old >= C::LIMIT {
        saturate(c, old, "overflow");
    }
    true
}

/// Drop a reference; true if it was the last, and the caller now tears
/// the object down (Linux refcount_dec_and_test)
#[inline]
#[must_use]
pub fn dec_and_test<C: Count>(c: &C) -> bool {
    let old = c.sub(Ordering::Release);
    if old == C::ONE {
        fence(Ordering::Acquire);
        return true;
    }
    if old == C::ZERO || old > C::LIMIT {
        saturate(c, old, "decrement of a dead count: use after free");
    }
    false
}

/// Drop a reference unless it is the last; false if it is, the count
/// untouched: the caller puts that one under the lock that guards the
/// object's revival (Linux refcount_dec_not_one, atomic_add_unless(c,
/// -1, 1)). Release, as any put that is not the last.
#[inline]
#[must_use]
pub fn dec_not_one<C: Count>(c: &C) -> bool {
    let mut old = c.get(Ordering::Relaxed);
    loop {
        if old == C::ONE {
            return false;
        }
        if old == C::ZERO || old > C::LIMIT {
            saturate(c, old, "decrement of a dead count: use after free");
            return true;
        }
        match c.cas_dec(old, Ordering::Release, Ordering::Relaxed) {
            Ok(()) => return true,
            Err(v) => old = v,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_up_and_down() {
        let c = AtomicU32::new(1);
        inc(&c);
        assert!(inc_not_zero(&c));
        assert_eq!(c.load(Ordering::Relaxed), 3);
        assert!(!dec_and_test(&c));
        assert!(!dec_and_test(&c));
        assert!(dec_and_test(&c));
        assert_eq!(c.load(Ordering::Relaxed), 0);
        // Dead: no reference can be taken, and the count stays zero
        assert!(!inc_not_zero(&c));
        assert_eq!(c.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn wide_counter() {
        let c = AtomicUsize::new(1);
        assert!(inc_not_zero(&c));
        inc(&c);
        assert!(!dec_and_test(&c));
        assert!(!dec_and_test(&c));
        assert!(dec_and_test(&c));
        assert!(!inc_not_zero(&c));
    }

    #[test]
    fn not_one() {
        let c = AtomicU32::new(3);
        assert!(dec_not_one(&c));
        assert!(dec_not_one(&c));
        assert!(!dec_not_one(&c));
        assert_eq!(c.load(Ordering::Relaxed), 1);
        assert!(dec_and_test(&c));
    }

    #[test]
    #[should_panic(expected = "use after free")]
    fn not_one_of_zero_asserts() {
        let _ = dec_not_one(&AtomicUsize::new(0));
    }

    /// The largest count in range is taken as is
    #[test]
    fn limit_is_in_range() {
        let c = AtomicU32::new(<AtomicU32 as Count>::LIMIT - 1);
        assert!(inc_not_zero(&c));
        assert_eq!(c.load(Ordering::Relaxed), <AtomicU32 as Count>::LIMIT);
        assert!(!dec_and_test(&c));
    }

    #[test]
    #[should_panic(expected = "refcount: overflow")]
    fn overflow_asserts() {
        let c = AtomicU32::new(<AtomicU32 as Count>::LIMIT);
        let _ = inc_not_zero(&c);
    }

    #[test]
    #[should_panic(expected = "refcount: overflow")]
    fn inc_overflow_asserts() {
        inc(&AtomicUsize::new(<AtomicUsize as Count>::LIMIT));
    }

    #[test]
    #[should_panic(expected = "use after free")]
    fn inc_from_zero_asserts() {
        inc(&AtomicU32::new(0));
    }

    #[test]
    #[should_panic(expected = "use after free")]
    fn dec_of_zero_asserts() {
        let _ = dec_and_test(&AtomicU32::new(0));
    }

    /// Many threads race takers against droppers: the count never
    /// rises from zero and each reference taken is given back once
    #[test]
    fn concurrent_inc_not_zero() {
        extern crate std;
        use std::sync::Arc;
        use std::sync::atomic::AtomicUsize as Tally;
        let c = Arc::new(AtomicU32::new(1));
        let last = Arc::new(Tally::new(0));
        let hs: std::vec::Vec<_> = (0..4)
            .map(|_| {
                let (c, last) = (c.clone(), last.clone());
                std::thread::spawn(move || {
                    for _ in 0..20_000 {
                        if inc_not_zero(&*c) && dec_and_test(&*c) {
                            last.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                })
            })
            .collect();
        // The first reference goes while the takers run
        if dec_and_test(&*c) {
            last.fetch_add(1, Ordering::Relaxed);
        }
        for h in hs {
            h.join().unwrap();
        }
        assert_eq!(c.load(Ordering::Relaxed), 0);
        assert_eq!(last.load(Ordering::Relaxed), 1);
    }
}
