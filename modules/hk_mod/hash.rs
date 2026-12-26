//! The 64-bit string hash, re-exported from `hk-abi` so kernel and
//! modules share one implementation.

pub use hk_abi::hash::{FNV1A_64_INIT, fnv1a_64};
