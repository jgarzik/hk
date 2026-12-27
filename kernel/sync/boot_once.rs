//! Write-once boot-time cells (`__ro_after_init` equivalents).
//!
//! [`BootOnce<T>`] wraps [`spin::Once<T>`] with single-write enforcement
//! (panics if `set` is called more than once) and `Release`/`Acquire`
//! visibility across CPUs.
//!
//! [`BootFlag`] is a `#[repr(transparent)]` 1-byte atomic boolean for
//! boot-once hardware feature flags (such as x86_64 `SMAP_ON`, which
//! assembly code in `entry.rs` tests directly via `cmp byte ptr`).

use core::sync::atomic::{AtomicBool, Ordering};

/// Write-once boot configuration cell with `Release`/`Acquire` publication.
pub struct BootOnce<T>(spin::Once<T>);

impl<T> BootOnce<T> {
    /// Uninitialized cell.
    pub const fn new() -> Self {
        Self(spin::Once::new())
    }

    /// Initialize once during boot; panics if already initialized.
    pub fn set(&self, val: T) {
        let mut placed = false;
        self.0.call_once(|| {
            placed = true;
            val
        });
        assert!(placed, "BootOnce: set more than once");
    }

    /// Borrow the stored value, or `None` before initialization.
    #[inline]
    pub fn get(&self) -> Option<&T> {
        self.0.get()
    }

    /// Lazily initialize on first access and return a reference to the value.
    #[cfg_attr(
        not(any(test, target_arch = "aarch64")),
        expect(dead_code, reason = "used on aarch64 (cache::CTR)")
    )]
    #[inline]
    pub fn get_or_init(&self, f: impl FnOnce() -> T) -> &T {
        self.0.call_once(f)
    }

    /// Borrow the stored value, panicking with `msg` if uninitialized.
    #[inline]
    pub fn expect(&self, msg: &str) -> &T {
        self.0.get().expect(msg)
    }
}

impl<T: Copy> BootOnce<T> {
    /// Return a copy of the stored value, or `None` before initialization.
    #[cfg(test)]
    #[inline]
    pub fn get_copy(&self) -> Option<T> {
        self.0.get().copied()
    }

    /// Return a copy of the stored value, or `default` before initialization.
    #[inline]
    pub fn get_or(&self, default: T) -> T {
        self.get().copied().unwrap_or(default)
    }
}

impl<T> Default for BootOnce<T> {
    fn default() -> Self {
        Self::new()
    }
}

/// Write-once 1-byte boot feature flag (`#[repr(transparent)]` over
/// [`AtomicBool`] so assembly paths such as x86_64 `entry.rs` can test it
/// directly with a single-byte load).
#[repr(transparent)]
pub struct BootFlag(AtomicBool);

const _: () = assert!(core::mem::size_of::<BootFlag>() == 1);

impl BootFlag {
    /// Disabled flag.
    pub const fn new() -> Self {
        Self(AtomicBool::new(false))
    }

    /// Enable the flag once during boot (`Release`); panics if already enabled.
    pub fn enable(&self) {
        let prev = self.0.swap(true, Ordering::Release);
        assert!(!prev, "BootFlag: enabled more than once");
    }

    /// Read whether the flag was enabled (`Acquire`).
    #[inline]
    pub fn is_enabled(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}

impl Default for BootFlag {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn boot_once_lifecycle() {
        let c: BootOnce<u64> = BootOnce::new();
        assert_eq!(c.get(), None);
        assert_eq!(c.get_copy(), None);
        assert_eq!(c.get_or(7), 7);

        c.set(42);
        assert_eq!(c.get(), Some(&42));
        assert_eq!(c.get_copy(), Some(42));
        assert_eq!(c.get_or(7), 42);
        assert_eq!(*c.expect("initialized"), 42);

        let lazy: BootOnce<u32> = BootOnce::new();
        assert_eq!(*lazy.get_or_init(|| 99), 99);
        assert_eq!(*lazy.get_or_init(|| 123), 99);
    }

    #[test]
    #[should_panic(expected = "BootOnce: set more than once")]
    fn boot_once_double_set_panics() {
        let c: BootOnce<u32> = BootOnce::new();
        c.set(1);
        c.set(2);
    }

    #[test]
    fn boot_flag_lifecycle() {
        assert_eq!(core::mem::size_of::<BootFlag>(), 1);
        let f = BootFlag::new();
        assert!(!f.is_enabled());
        f.enable();
        assert!(f.is_enabled());
    }

    #[test]
    #[should_panic(expected = "BootFlag: enabled more than once")]
    fn boot_flag_double_enable_panics() {
        let f = BootFlag::new();
        f.enable();
        f.enable();
    }
}
