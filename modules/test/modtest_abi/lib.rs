//! Shared `#[repr(C)]` types and declarative symbol table between
//! `hk_modtest_dep.ko` (exporter) and `hk_modtest.ko` (consumer).

#![cfg_attr(not(test), no_std)]

#[doc(hidden)]
pub use hk_mod as __hk_mod;

/// Pair passed across the inter-module symbol boundary (layout hashed by DWARF CRC).
#[repr(C)]
pub struct ModTestPair {
    pub lhs: u64,
    pub rhs: u64,
}

/// Single-source C-ABI symbol table exported by `hk_modtest_dep.ko` (`__ksymtab`).
#[macro_export]
macro_rules! modtest_syms {
    ($($mode:tt)+) => {
        $crate::__hk_mod::__hk_abi::__hk_syms_expand! {
            $($mode)+;
            unsafe fn hk_modtest_add(pair: *const $crate::ModTestPair) -> u64;
            safe fn hk_modtest_calls() -> u64;
        }
    };
}

#[cfg(not(test))]
modtest_syms!(@extern_imports);
