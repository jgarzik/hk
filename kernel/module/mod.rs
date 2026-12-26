//! Loadable kernel modules (`.ko`, Linux `kernel/module/`).
//!
//! Modules are ELF64 relocatable objects (`ET_REL`) linked against exported
//! kernel (and dependency module) symbols in `__ksymtab`. Shared `#[repr(C)]`
//! ABI types, descriptors, and symbol signatures live in the zero-dependency
//! top-level `abi/` (`hk-abi`) leaf crate and are checked at compile time
//! against every kernel export (`abi_check.rs`). Each exported symbol also
//! carries a build-time DWARF type-graph CRC (`tools/genmodcrc.py`, matching
//! Linux `CONFIG_MODVERSIONS` / `gendwarfksyms`) verified against the module's
//! `__versions` section at load time, alongside `.modinfo` `vermagic` and
//! strict W^X section mapping (`TEXT` R+X, `RODATA` R, `DATA`/`BSS` R+W NX).

mod abi_check;
pub mod blk_exports;
pub mod drv_exports;
pub mod elf;
pub mod exports;
pub mod fs_bridge;
pub mod fs_dio;
pub mod fs_exports;
pub mod kmod;
pub mod loader;
pub mod mem;
pub mod syscall;

use alloc::format;
use alloc::string::String;

use crate::arch::{CurrentArch, ModuleArchOps};
use crate::sysctl::Ctl;
use crate::util::error::KernelError;

pub use hk_abi::drv as drv_abi;
pub use hk_abi::fs as fs_abi;
pub use hk_abi::module::{KernelSymbol, MODULE_NAME_LEN, ModVersionInfo, ThisModule};

pub use kmod::request_module;
pub use loader::{
    Module, ModuleRef, current_loading_module, delete_module, init, load_module, modparam_get,
    modules_disabled, proc_modules, set_modules_disabled, try_module_get,
};

/// `finit_module(2)` flags (Linux `include/uapi/linux/module.h`).
pub const MODULE_INIT_IGNORE_MODVERSIONS: u32 = 1;
pub const MODULE_INIT_IGNORE_VERMAGIC: u32 = 2;

/// Kernel vermagic string matched against `.modinfo` `vermagic=` (Linux
/// `VERMAGIC_STRING`).
pub fn kernel_vermagic() -> String {
    format!(
        "{} SMP {}",
        crate::ns::uts::UTS_RELEASE,
        CurrentArch::ARCH_NAME
    )
}

/// Slice of all kernel-exported symbols from the linker `__ksymtab` section.
pub fn kernel_ksymtab() -> &'static [KernelSymbol] {
    #[cfg(not(test))]
    {
        unsafe extern "C" {
            static __start___ksymtab: KernelSymbol;
            static __stop___ksymtab: KernelSymbol;
        }
        let start = &raw const __start___ksymtab;
        let stop = &raw const __stop___ksymtab;
        let bytes = (stop as usize).saturating_sub(start as usize);
        let count = bytes / core::mem::size_of::<KernelSymbol>();
        if count == 0 {
            return &[];
        }
        // SAFETY: `__start___ksymtab..__stop___ksymtab` is populated exclusively
        // by `export_symbol!` placing `KernelSymbol` values in `__ksymtab`,
        // aligned to 8 bytes by `kernel.ld`.
        unsafe { core::slice::from_raw_parts(start, count) }
    }
    #[cfg(test)]
    {
        &[]
    }
}

/// Export a `#[unsafe(no_mangle)] pub extern "C" fn` into `__ksymtab` for
/// loadable `.ko` modules (Linux `EXPORT_SYMBOL`).
#[macro_export]
macro_rules! export_symbol {
    ($sym:ident) => {
        $crate::export_symbol!($sym, ns = c"");
    };
    ($sym:ident, ns = $ns:literal) => {
        const _: () = {
            #[used]
            #[cfg_attr(not(test), unsafe(link_section = "__ksymtab"))]
            static KSYM: $crate::module::KernelSymbol = $crate::module::KernelSymbol::new(
                $sym as *const (),
                // SAFETY: `concat!(stringify!($sym), "\0")` is NUL-terminated with no interior NUL.
                unsafe {
                    core::ffi::CStr::from_bytes_with_nul_unchecked(
                        concat!(stringify!($sym), "\0").as_bytes(),
                    )
                },
                $ns,
            );
        };
    };
}

/// `/proc/sys/kernel/modules_disabled` (one-way latch: 0 -> 1 only; Linux
/// `kernel/module/main.c`) and `/proc/sys/kernel/modprobe` (Linux `kernel/kmod.c`).
pub static MODULE_CTLS: &[Ctl] = &[
    Ctl {
        path: "kernel/modules_disabled",
        mode: 0o644,
        show: || alloc::vec![i64::from(modules_disabled())],
        store: |v| {
            crate::sysctl::range(v[0], 0, 1)?;
            if v[0] == 0 {
                if modules_disabled() {
                    return Err(KernelError::InvalidArgument);
                }
                return Ok(());
            }
            set_modules_disabled();
            Ok(())
        },
        text: None,
    },
    Ctl {
        path: "kernel/modprobe",
        mode: 0o644,
        show: || alloc::vec![],
        store: |_| Err(KernelError::InvalidArgument),
        text: Some(crate::sysctl::Text {
            show: kmod::modprobe_path_show,
            store: kmod::modprobe_path_store,
        }),
    },
];

/// Helper to read a NUL-terminated fixed byte array as `&str`.
pub(crate) fn cstr_from_array(buf: &[u8]) -> Result<&str, KernelError> {
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    core::str::from_utf8(&buf[..end]).map_err(|_| KernelError::ExecFormat)
}

/// Convert a positive or negative Linux errno from a `.ko` module into `KernelError`.
#[inline]
pub(in crate::module) fn errno_to_err(rc: i32) -> KernelError {
    KernelError::from_errno(rc.unsigned_abs() as i32).unwrap_or(KernelError::Io)
}

/// Convert a C-ABI return code (`0` = Ok, non-zero = errno) into `Result<(), KernelError>`.
#[inline]
pub(in crate::module) fn errno_to_result(rc: i32) -> Result<(), KernelError> {
    if rc == 0 {
        Ok(())
    } else {
        Err(errno_to_err(rc))
    }
}

/// Convert `Result<(), KernelError>` into a C-ABI return code (`0` or negative errno).
#[inline]
pub(in crate::module) fn err_to_i32(r: Result<(), KernelError>) -> i32 {
    match r {
        Ok(()) => 0,
        Err(e) => e.to_errno_neg(),
    }
}

/// A module's output buffer as bytes. The module ABI promises only that
/// the range is writable (a module may hand in a `MaybeUninit`), and a
/// `&mut [u8]` over uninitialized bytes is not a valid reference, so the
/// range is zeroed first.
///
/// # Safety
/// `ptr` is valid for writes of `len` bytes, and nothing else touches
/// the range while the slice lives. With `len` 0 it is not used.
pub(in crate::module) unsafe fn out_bytes<'a>(ptr: *mut u8, len: usize) -> &'a mut [u8] {
    if len == 0 {
        return &mut [];
    }
    // SAFETY: writable for `len` bytes (the caller's contract)
    unsafe { ptr.write_bytes(0, len) };
    // SAFETY: as above, now initialized, and the caller's alone
    unsafe { core::slice::from_raw_parts_mut(ptr, len) }
}

/// Write a negative errno to `err_out` if non-null.
///
/// # Safety
/// `err_out` is null or valid for a write of an `i32`.
#[inline]
pub(in crate::module) unsafe fn set_err(err_out: *mut i32, e: KernelError) {
    if !err_out.is_null() {
        // SAFETY: non-null, so writable (the caller's contract)
        unsafe { *err_out = e.to_errno_neg() };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::MaybeUninit;

    #[test]
    fn out_bytes_initializes_the_buffer() {
        let mut buf = [MaybeUninit::<u8>::uninit(); 16];
        // SAFETY: the array is writable for its length and borrowed here
        // alone
        let out = unsafe { out_bytes(buf.as_mut_ptr().cast(), buf.len()) };
        assert_eq!(out, [0u8; 16]);
        out[3] = 7;
        // SAFETY: every byte was written by `out_bytes`
        assert_eq!(unsafe { buf[3].assume_init() }, 7);
        // SAFETY: a null pointer is not used when the length is 0
        assert!(unsafe { out_bytes(core::ptr::null_mut(), 0) }.is_empty());
    }

    #[test]
    fn set_err_skips_null() {
        let mut e = 0i32;
        // SAFETY: a live `i32`, then null
        unsafe {
            set_err(&raw mut e, KernelError::NoDevice);
            set_err(core::ptr::null_mut(), KernelError::NoDevice);
        }
        assert_eq!(e, -19);
    }
}
