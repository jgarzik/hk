//! Core kernel symbols exported to loadable `.ko` modules (`__ksymtab`).
//!
//! Each exported function has `#[unsafe(no_mangle)] pub extern "C"` linkage so
//! `rustc` emits full DWARF type DIEs for `tools/genmodcrc.py`, and is placed
//! in `__ksymtab` via `export_symbol!`.

use alloc::boxed::Box;
use core::alloc::Layout;

use crate::base::firmware::{self, Firmware};
use crate::export_symbol;
use crate::util::error::KernelError;
use crate::util::kalloc::try_box;

use super::drv_abi::HkFirmware;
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

/// Write a negative errno to `err_out` if non-null.
///
/// # Safety
/// `err_out` must be null or point to a writable `i32`.
unsafe fn set_fw_err(err_out: *mut i32, e: KernelError) {
    if !err_out.is_null() {
        // SAFETY: caller contract.
        unsafe { *err_out = e.to_errno_neg() };
    }
}

/// Shared implementation for `hk_request_firmware` and `hk_firmware_request_nowarn`.
///
/// # Safety
/// `name` must be readable for `name_len` bytes; `err_out` must be null or writable.
unsafe fn do_request_firmware(
    name: *const u8,
    name_len: usize,
    err_out: *mut i32,
    warn: bool,
) -> *mut HkFirmware {
    if name.is_null() || name_len == 0 {
        // SAFETY: caller contract.
        unsafe { set_fw_err(err_out, KernelError::InvalidArgument) };
        return core::ptr::null_mut();
    }
    // SAFETY: caller guarantees `name..name+name_len` is valid readable memory.
    let bytes = unsafe { core::slice::from_raw_parts(name, name_len) };
    let Ok(name_str) = core::str::from_utf8(bytes) else {
        // SAFETY: caller contract.
        unsafe { set_fw_err(err_out, KernelError::InvalidArgument) };
        return core::ptr::null_mut();
    };
    let res = if warn {
        firmware::request_firmware(name_str)
    } else {
        firmware::firmware_request_nowarn(name_str)
    };
    match res {
        Ok(fw) => match try_box(fw) {
            Ok(b) => Box::into_raw(b).cast::<HkFirmware>(),
            Err(e) => {
                // SAFETY: caller contract.
                unsafe { set_fw_err(err_out, e) };
                core::ptr::null_mut()
            }
        },
        Err(e) => {
            // SAFETY: caller contract.
            unsafe { set_fw_err(err_out, e) };
            core::ptr::null_mut()
        }
    }
}

/// Load a firmware image from `/lib/firmware/<name>` (Linux `request_firmware`).
///
/// Returns an owned `*mut HkFirmware` handle (release with `hk_release_firmware`),
/// or null on error with negative errno written to `err_out`.
///
/// # Safety
/// `name` must point to `name_len` readable UTF-8 bytes; `err_out` must be null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_request_firmware(
    name: *const u8,
    name_len: usize,
    err_out: *mut i32,
) -> *mut HkFirmware {
    // SAFETY: caller contract.
    unsafe { do_request_firmware(name, name_len, err_out, true) }
}
export_symbol!(hk_request_firmware);

/// Load an optional firmware image without logging on `-ENOENT`
/// (Linux `firmware_request_nowarn`).
///
/// # Safety
/// `name` must point to `name_len` readable UTF-8 bytes; `err_out` must be null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_firmware_request_nowarn(
    name: *const u8,
    name_len: usize,
    err_out: *mut i32,
) -> *mut HkFirmware {
    // SAFETY: caller contract.
    unsafe { do_request_firmware(name, name_len, err_out, false) }
}
export_symbol!(hk_firmware_request_nowarn);

/// Return a pointer to the immutable byte buffer of `fw` (null if `fw` is null).
///
/// # Safety
/// `fw` must be null or a valid pointer returned by `hk_request_firmware`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_firmware_data(fw: *const HkFirmware) -> *const u8 {
    if fw.is_null() {
        return core::ptr::null();
    }
    // SAFETY: caller contract.
    unsafe { &*fw.cast::<Firmware>() }.as_ptr()
}
export_symbol!(hk_firmware_data);

/// Return the byte length of `fw` (0 if `fw` is null).
///
/// # Safety
/// `fw` must be null or a valid pointer returned by `hk_request_firmware`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_firmware_size(fw: *const HkFirmware) -> usize {
    if fw.is_null() {
        return 0;
    }
    // SAFETY: caller contract.
    unsafe { &*fw.cast::<Firmware>() }.len()
}
export_symbol!(hk_firmware_size);

/// Release a firmware handle returned by `hk_request_firmware`
/// (Linux `release_firmware`).
///
/// # Safety
/// `fw` must be null or an owned pointer returned by `hk_request_firmware`
/// / `hk_firmware_request_nowarn`, released at most once.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_release_firmware(fw: *mut HkFirmware) {
    if !fw.is_null() {
        // SAFETY: caller contract.
        let owned = unsafe { Box::from_raw(fw.cast::<Firmware>()) };
        firmware::release_firmware(*owned);
    }
}
export_symbol!(hk_release_firmware);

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
