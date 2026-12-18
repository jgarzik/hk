//! Plain-old-data byte views for loadable `.ko` modules (mirrors
//! `kernel/util/pod.rs`, `doc/UNSAFE.md` rule 2).
//!
//! Used by [`crate::dma::DmaRing`] and [`crate::dma::DmaBox`] volatile
//! accessors so device-visible descriptor structs have no padding bytes and
//! accept any bit pattern safely.

use core::mem::size_of;

/// Every `size_of::<Self>()` bytes are a valid `Self`.
///
/// # Safety
/// Any bit pattern of the type's size is a valid value of it (no `bool`,
/// `char`, enums, or references).
pub unsafe trait FromBytes: Copy {
    /// The all-zero value.
    #[inline]
    fn zeroed() -> Self {
        // SAFETY: every bit pattern, zero included, is valid (trait contract).
        unsafe { core::mem::zeroed() }
    }
}

/// The value's bytes are all initialized (no padding bytes).
///
/// # Safety
/// The type has no uninitialized padding bytes.
pub unsafe trait IntoBytes: Copy {
    /// View the value's initialized bytes.
    #[inline]
    fn as_bytes(&self) -> &[u8] {
        // SAFETY: the value's own memory is fully initialized (trait contract).
        unsafe {
            core::slice::from_raw_parts(
                core::ptr::from_ref::<Self>(self).cast::<u8>(),
                size_of::<Self>(),
            )
        }
    }
}

/// Plain old data: any bit pattern valid and no padding bytes.
pub trait Pod: FromBytes + IntoBytes {}

impl<T: FromBytes + IntoBytes> Pod for T {}

macro_rules! prim {
    ($($t:ty),*) => {$(
        // SAFETY: primitive integer: every bit pattern valid, no padding.
        unsafe impl FromBytes for $t {}
        // SAFETY: as above.
        unsafe impl IntoBytes for $t {}
    )*};
}

prim!(
    u8, u16, u32, u64, u128, usize, i8, i16, i32, i64, i128, isize
);

// SAFETY: array of `FromBytes` elements has no invalid bit patterns.
unsafe impl<T: FromBytes, const N: usize> FromBytes for [T; N] {}
// SAFETY: array of `IntoBytes` elements has no padding between or after elements.
unsafe impl<T: IntoBytes, const N: usize> IntoBytes for [T; N] {}

/// Compile-time helper for [`pod!`] checking that each field is itself [`Pod`].
#[doc(hidden)]
pub const fn pod_field<S, F: Pod>(_f: fn(&S) -> F) -> usize {
    size_of::<F>()
}

/// `pod!(Type { field, ... })`: implement [`FromBytes`] and [`IntoBytes`] for a
/// `#[repr(C)]` struct after checking at compile time that every field is `Pod`
/// and there is no implicit padding.
#[macro_export]
macro_rules! pod {
    ($($t:ident { $($f:ident),* $(,)? });+ $(;)?) => {$(
        const _: () = {
            let _ = |x: $t| {
                let $t { $($f: _),* } = x;
            };
            assert!(
                core::mem::size_of::<$t>() == 0 $(+ $crate::pod::pod_field(|s: &$t| s.$f))*,
                concat!(stringify!($t), " has padding")
            );
        };
        // SAFETY: every field is `FromBytes` (`pod_field` bound) and fills the struct.
        unsafe impl $crate::pod::FromBytes for $t {}
        // SAFETY: every field is `IntoBytes` and fills the struct (no padding).
        unsafe impl $crate::pod::IntoBytes for $t {}
    )+};
}

#[cfg(test)]
mod tests {
    use super::*;

    #[repr(C)]
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    struct Sample {
        a: u64,
        b: u32,
        c: [u16; 2],
    }
    crate::pod!(Sample { a, b, c });

    #[test]
    fn pod_zeroed_and_bytes() {
        let z = Sample::zeroed();
        assert_eq!(
            z,
            Sample {
                a: 0,
                b: 0,
                c: [0, 0]
            }
        );
        assert_eq!(z.as_bytes().len(), 16);
    }
}
