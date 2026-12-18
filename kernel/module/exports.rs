//! Core kernel symbols exported to loadable `.ko` modules (`__ksymtab`).
//!
//! Each exported function has `#[unsafe(no_mangle)] pub extern "C"` linkage so
//! `rustc` emits full DWARF type DIEs for `tools/genmodcrc.py`, and is placed
//! in `__ksymtab` via `export_symbol!`.

use core::alloc::Layout;

use crate::export_symbol;

use super::{KernelSymbol, ModVersionInfo, ThisModule};

/// Sentinel symbol versioning core module loader structs (Linux
/// `kernel/module/version.c::module_layout`).
#[unsafe(no_mangle)]
pub extern "C" fn module_layout(
    _mod_hdr: *const ThisModule,
    _ver: *const ModVersionInfo,
    _sym: *const KernelSymbol,
) {
}
export_symbol!(module_layout);

/// Allocate `size` bytes aligned to `align` from the kernel heap (zero-sized
/// or invalid alignment returns null).
#[unsafe(no_mangle)]
pub extern "C" fn hk_kmalloc(size: usize, align: usize) -> *mut u8 {
    let Ok(layout) = Layout::from_size_align(size, align.max(1)) else {
        return core::ptr::null_mut();
    };
    if size == 0 {
        return core::ptr::null_mut();
    }
    // SAFETY: `layout` has non-zero size and valid power-of-two alignment.
    unsafe { alloc::alloc::alloc(layout) }
}
export_symbol!(hk_kmalloc);

/// Allocate `size` zeroed bytes aligned to `align` from the kernel heap.
#[unsafe(no_mangle)]
pub extern "C" fn hk_kzalloc(size: usize, align: usize) -> *mut u8 {
    let Ok(layout) = Layout::from_size_align(size, align.max(1)) else {
        return core::ptr::null_mut();
    };
    if size == 0 {
        return core::ptr::null_mut();
    }
    // SAFETY: `layout` has non-zero size and valid power-of-two alignment.
    unsafe { alloc::alloc::alloc_zeroed(layout) }
}
export_symbol!(hk_kzalloc);

/// Free a pointer returned by `hk_kmalloc` / `hk_kzalloc` / `hk_krealloc`.
///
/// # Safety
/// `ptr` must have been allocated by `hk_kmalloc` / `hk_kzalloc` / `hk_krealloc`
/// with the same `(size, align)` layout, or be null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_kfree(ptr: *mut u8, size: usize, align: usize) {
    if ptr.is_null() || size == 0 {
        return;
    }
    if let Ok(layout) = Layout::from_size_align(size, align.max(1)) {
        // SAFETY: caller contract.
        unsafe { alloc::alloc::dealloc(ptr, layout) };
    }
}
export_symbol!(hk_kfree);

/// Reallocate a kernel heap allocation.
///
/// # Safety
/// `ptr` must have been allocated by `hk_kmalloc` / `hk_kzalloc` / `hk_krealloc`
/// with `(old_size, align)`, and `new_size > 0`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_krealloc(
    ptr: *mut u8,
    old_size: usize,
    align: usize,
    new_size: usize,
) -> *mut u8 {
    if ptr.is_null() {
        return hk_kmalloc(new_size, align);
    }
    let Ok(layout) = Layout::from_size_align(old_size, align.max(1)) else {
        return core::ptr::null_mut();
    };
    if old_size == 0 || new_size == 0 {
        return core::ptr::null_mut();
    }
    // SAFETY: caller contract.
    unsafe { alloc::alloc::realloc(ptr, layout, new_size) }
}
export_symbol!(hk_krealloc);

/// Emit a UTF-8 message from a module into the kernel log (`printk`).
///
/// # Safety
/// `msg` must be readable for `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_printk(msg: *const u8, len: usize) {
    if msg.is_null() || len == 0 {
        return;
    }
    // SAFETY: caller guarantees `msg..msg+len` is valid readable memory.
    let bytes = unsafe { core::slice::from_raw_parts(msg, len) };
    let text = core::str::from_utf8(bytes).unwrap_or("<non-utf8>");
    crate::printk!("{}", text);
}
export_symbol!(hk_printk);

/// Panic entry point for loadable modules.
///
/// # Safety
/// `msg` must be readable for `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_module_panic(msg: *const u8, len: usize) -> ! {
    let text = if !msg.is_null() && len > 0 {
        // SAFETY: caller guarantees `msg..msg+len` is readable.
        let bytes = unsafe { core::slice::from_raw_parts(msg, len) };
        core::str::from_utf8(bytes).unwrap_or("<non-utf8>")
    } else {
        "module panic"
    };
    panic!("module panic: {}", text);
}
export_symbol!(hk_module_panic);

// Compiler intrinsics exported to `.ko` modules so `core` codegen resolves
// LLVM-emitted calls without duplicating `compiler_builtins`.
#[cfg(not(test))]
mod builtins {
    use core::ffi::{c_int, c_void};

    use crate::export_symbol;

    unsafe extern "C" {
        fn memcpy(dst: *mut c_void, src: *const c_void, n: usize) -> *mut c_void;
        fn memmove(dst: *mut c_void, src: *const c_void, n: usize) -> *mut c_void;
        fn memset(dst: *mut c_void, c: c_int, n: usize) -> *mut c_void;
        fn memcmp(a: *const c_void, b: *const c_void, n: usize) -> c_int;
        fn bcmp(a: *const c_void, b: *const c_void, n: usize) -> c_int;
    }

    export_symbol!(memcpy);
    export_symbol!(memmove);
    export_symbol!(memset);
    export_symbol!(memcmp);
    export_symbol!(bcmp);
}
