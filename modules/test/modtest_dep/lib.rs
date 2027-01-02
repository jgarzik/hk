//! Test dependency module (`hk_modtest_dep.ko`) exporting symbols with a
//! `#[repr(C)]` struct parameter so DWARF CRC versioning covers both function
//! signatures and transitive struct layouts.

#![no_std]
#![cfg_attr(
    test,
    allow(dead_code, reason = "module entrypoints are cfg(not(test))")
)]

use core::sync::atomic::{AtomicU64, Ordering};

use hk_mod::{define_module, export_symbol, printkln};
use hk_modtest_abi::ModTestPair;

static CALLS: AtomicU64 = AtomicU64::new(0);

/// Add two numbers from `ModTestPair` and bump the module call counter.
///
/// # Safety
/// `pair` must be a valid non-null pointer to a `ModTestPair`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_modtest_add(pair: *const ModTestPair) -> u64 {
    CALLS.fetch_add(1, Ordering::Relaxed);
    if pair.is_null() {
        return 0;
    }
    // SAFETY: caller contract.
    let p = unsafe { &*pair };
    p.lhs.wrapping_add(p.rhs)
}
export_symbol!(hk_modtest_add);

/// Return the number of `hk_modtest_add` invocations since load.
#[unsafe(no_mangle)]
pub extern "C" fn hk_modtest_calls() -> u64 {
    CALLS.load(Ordering::Relaxed)
}
export_symbol!(hk_modtest_calls);

hk_modtest_abi::modtest_syms!(@verify_exports(crate));

struct ModTestDep;

impl Drop for ModTestDep {
    fn drop(&mut self) {
        printkln!(
            "hk_modtest_dep: unloaded (calls={})",
            CALLS.load(Ordering::Relaxed)
        );
    }
}

fn mod_init() -> hk_mod::err::ModResult<ModTestDep> {
    CALLS.store(0, Ordering::Relaxed);
    printkln!("hk_modtest_dep: initialized");
    Ok(ModTestDep)
}

define_module! {
    name: "hk_modtest_dep",
    license: "MIT",
    description: "hk module loader dependency test",
    state: ModTestDep,
    init: mod_init,
}
