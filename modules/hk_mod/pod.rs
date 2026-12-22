//! Plain-old-data byte views for loadable `.ko` modules (`doc/UNSAFE.md`
//! rule 2), re-exported from `hk-abi` so kernel and modules share one
//! implementation.
//!
//! Used by [`crate::dma::DmaRing`] and [`crate::dma::DmaBox`] volatile
//! accessors so device-visible descriptor structs have no padding bytes and
//! accept any bit pattern safely.

pub use hk_abi::pod::{FromBytes, IntoBytes, Pod, pod_field, slice_bytes, slice_bytes_mut};

/// `pod!(Type { field, ... })`: implement [`FromBytes`] and [`IntoBytes`] for a
/// `#[repr(C)]` struct after checking at compile time that every field is `Pod`
/// and there is no implicit padding.
#[macro_export]
macro_rules! pod {
    ($($tt:tt)*) => {
        $crate::__hk_abi::pod!($($tt)*);
    };
}
