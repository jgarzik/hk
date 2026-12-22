//! `#[repr(C)]` driver ABI types and `extern "C"` kernel imports for loadable
//! driver `.ko` modules (`__ksymtab`).
//!
//! All `#[repr(C)]` types, constants, and symbol signatures come from the
//! shared zero-dependency `hk-abi` crate (`abi/`), verified against
//! `hk-kernel` at compile time (`kernel/module/abi_check.rs`).

pub use hk_abi::drv::*;

hk_abi::hk_syms_drv_all!(@extern_imports);
