//! C ABI types, constants, and `extern "C"` kernel imports for loadable
//! filesystem and block modules (`__ksymtab`).
//!
//! All `#[repr(C)]` types, constants, and symbol signatures come from the
//! shared zero-dependency `hk-abi` crate (`abi/`), verified against
//! `hk-kernel` at compile time (`kernel/module/abi_check.rs`).

pub use hk_abi::fs::*;

hk_abi::hk_syms_blk_fs!(@extern_imports);
hk_abi::hk_syms_fs!(@extern_imports);
hk_abi::hk_syms_vfs!(@extern_imports);
