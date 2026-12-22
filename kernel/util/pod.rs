//! Plain-old-data byte views (`doc/UNSAFE.md` rule 2), re-exported from
//! `hk-abi` so kernel and loadable `.ko` modules share one implementation.

pub use hk_abi::pod::{FromBytes, IntoBytes, Pod, slice_bytes, slice_bytes_mut};

/// `pod!(Type { field, ... })`: Type is [`FromBytes`] and [`IntoBytes`].
/// Name every field once (checked); fails to compile if a field is not
/// plain data or the struct has padding.
#[macro_export]
macro_rules! pod {
    ($($tt:tt)*) => {
        ::hk_abi::pod!($($tt)*);
    };
}
