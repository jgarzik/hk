//! Test module (`hk_modtest.ko`) depending on `hk_modtest_dep.ko` and kernel
//! heap/printk exports.

#![no_std]

extern crate alloc;

use alloc::vec::Vec;
use hk_mod::err::{EINVAL, ModResult};
use hk_mod::{define_module, printkln};

#[repr(C)]
struct ModTestPair {
    lhs: u64,
    rhs: u64,
}

unsafe extern "C" {
    fn hk_modtest_add(pair: *const ModTestPair) -> u64;
    fn hk_modtest_calls() -> u64;
}

struct ModTest;

impl Drop for ModTest {
    fn drop(&mut self) {
        printkln!("hk_modtest: unloaded");
    }
}

fn mod_init() -> ModResult<ModTest> {
    // Exercise kernel heap allocation from inside a .ko module.
    let mut v = Vec::new();
    for i in 0..16u64 {
        v.push(i * 3);
    }
    let pair = ModTestPair {
        lhs: v[7], // 21
        rhs: v[7], // 21
    };
    // SAFETY: `pair` is valid on the stack for the duration of the call.
    let sum = unsafe { hk_modtest_add(&raw const pair) };
    // SAFETY: `hk_modtest_calls` has no preconditions.
    let calls = unsafe { hk_modtest_calls() };
    if sum != 42 || calls == 0 {
        return Err(EINVAL);
    }
    printkln!("hk_modtest: initialized (sum={}, calls={})", sum, calls);
    Ok(ModTest)
}

define_module! {
    name: "hk_modtest",
    license: "MIT",
    description: "hk module loader consumer test",
    state: ModTest,
    init: mod_init,
}
