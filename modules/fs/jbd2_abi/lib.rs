//! Shared `#[repr(C)]` opaque handle types and declarative symbol table for
//! `jbd2.ko` exports consumed by `ext4.ko` via `__ksymtab`.
//!
//! Pure library crate (not a `.ko` itself). `jbd2.ko` verifies its exported
//! definitions against [`jbd2_syms!`] at compile time via `@verify_exports`.

#![cfg_attr(not(test), no_std)]

#[doc(hidden)]
pub use hk_mod as __hk_mod;

/// Opaque JBD2 journal instance owned by `jbd2.ko`.
#[repr(C)]
pub struct HkJbd2Journal {
    _priv: [u8; 0],
}

/// Opaque JBD2 transaction handle owned by `jbd2.ko`.
#[repr(C)]
pub struct HkJbd2Handle {
    _priv: [u8; 0],
}

/// Single-source C-ABI symbol table exported by `jbd2.ko` (`__ksymtab`).
#[macro_export]
macro_rules! jbd2_syms {
    ($($mode:tt)+) => {
        $crate::__hk_mod::__hk_abi::__hk_syms_expand! {
            $($mode)+;
            unsafe fn jbd2_journal_init_inode(
                bdev: *const $crate::__hk_mod::abi::HkBdev,
                blocksize: u32,
                num_blocks: u64,
                map_cb: extern "C" fn(*mut core::ffi::c_void, u64) -> u64,
                map_ctx: *mut core::ffi::c_void,
            ) -> *mut $crate::HkJbd2Journal;
            unsafe fn jbd2_journal_load(j: *mut $crate::HkJbd2Journal, ro: bool) -> i32;
            unsafe fn jbd2_journal_is_dirty(j: *const $crate::HkJbd2Journal) -> bool;
            unsafe fn jbd2_journal_start(
                j: *mut $crate::HkJbd2Journal,
            ) -> *mut $crate::HkJbd2Handle;
            unsafe fn jbd2_journal_dirty_metadata(
                h: *mut $crate::HkJbd2Handle,
                fs_block: u64,
                data: *const u8,
                len: usize,
            ) -> i32;
            unsafe fn jbd2_journal_stop(h: *mut $crate::HkJbd2Handle) -> i32;
            unsafe fn jbd2_journal_force_commit(j: *mut $crate::HkJbd2Journal) -> i32;
            unsafe fn jbd2_journal_destroy(j: *mut $crate::HkJbd2Journal) -> i32;
        }
    };
}

#[cfg(not(test))]
jbd2_syms!(@extern_imports);
