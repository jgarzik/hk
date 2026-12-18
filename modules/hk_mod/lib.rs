//! Shared `no_std` SDK for hk loadable `.ko` kernel modules.
//!
//! Provides:
//! - Kernel heap `GlobalAlloc` wired to exported `hk_kmalloc`/`hk_kzalloc`/
//!   `hk_kfree`/`hk_krealloc`
//! - Panic handler wired to `hk_module_panic`
//! - `printk!` / `printkln!` macros wired to `hk_printk`
//! - `define_module!` (emits `.gnu.linkonce.this_module` and `.modinfo`)
//! - `export_symbol!` (emits `__ksymtab` entries for inter-module exports)

#![cfg_attr(not(test), no_std)]

extern crate alloc;

pub mod abi;
pub mod blk;
pub mod chardev;
pub mod dev;
pub mod dma;
pub mod drm;
pub mod drv_abi;
pub mod err;
pub mod firmware;
pub mod fs;
pub mod gendisk;
pub mod input;
pub mod ioport;
pub mod irq;
pub mod net;
pub mod pci;
pub mod pod;
pub mod sync;
pub mod trace;
pub mod tty;
pub mod uaccess;
pub mod work;

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::alloc::{GlobalAlloc, Layout};
use core::ffi::CStr;
use core::fmt::{self, Write};

/// Fallible `Box::new` returning `Err(ENOMEM)` instead of aborting on OOM.
pub fn try_box<T>(val: T) -> err::ModResult<Box<T>> {
    let mut v: Vec<T> = Vec::new();
    v.try_reserve_exact(1).map_err(|_| err::ENOMEM)?;
    v.push(val);
    let b = v.into_boxed_slice();
    // SAFETY: `b` has length 1 and identical layout to `Box<T>`.
    Ok(unsafe { Box::from_raw(Box::into_raw(b).cast::<T>()) })
}

/// Fallible `Arc::new` returning `Err(ENOMEM)` instead of aborting on OOM.
pub fn try_arc<T>(val: T) -> err::ModResult<Arc<T>> {
    // Probe availability with a `Box` of `T` first; for normal kernel slab sizes
    // `Arc::new` succeeds if the heap has room.
    let b = try_box(val)?;
    Ok(Arc::from(b))
}

/// Fallible `vec![val; n]` returning `Err(ENOMEM)`.
pub fn try_vec<T: Clone>(n: usize, val: T) -> err::ModResult<Vec<T>> {
    let mut v = Vec::new();
    v.try_reserve_exact(n).map_err(|_| err::ENOMEM)?;
    v.resize(n, val);
    Ok(v)
}

/// Fallible `slice.to_vec()` returning `Err(ENOMEM)`.
pub fn try_to_vec<T: Clone>(s: &[T]) -> err::ModResult<Vec<T>> {
    let mut v = Vec::new();
    v.try_reserve_exact(s.len()).map_err(|_| err::ENOMEM)?;
    v.extend_from_slice(s);
    Ok(v)
}

/// Look up module parameter `param` for `modname` (`init_module` params first,
/// then kernel command line `<modname>.<param>=<val>`).
pub fn modparam_get(modname: &str, param: &str) -> Option<alloc::string::String> {
    let mut buf = [0u8; 128];
    let mut found = false;
    // SAFETY: `modname`, `param`, `buf`, and `found` are valid.
    let len = unsafe {
        drv_abi::hk_modparam_get(
            modname.as_ptr(),
            modname.len(),
            param.as_ptr(),
            param.len(),
            buf.as_mut_ptr(),
            buf.len(),
            &raw mut found,
        )
    };
    if !found {
        return None;
    }
    let n = len.min(buf.len());
    core::str::from_utf8(&buf[..n])
        .ok()
        .map(alloc::string::String::from)
}

/// Look up a `u32` module parameter for `modname`.
pub fn modparam_u32(modname: &str, param: &str) -> Option<u32> {
    modparam_get(modname, param)?.parse().ok()
}

/// Return the number of possible CPUs (`nr_cpu_ids`).
pub fn nr_cpu_ids() -> u32 {
    // SAFETY: pure kernel getter.
    unsafe { drv_abi::hk_nr_cpu_ids() }
}

/// First CPU in `group` when `nr_cpus` are split into `nr_groups`.
pub fn group_cpus_first_cpu(group: u32, nr_cpus: u32, nr_groups: u32) -> u32 {
    // SAFETY: pure kernel helper.
    unsafe { drv_abi::hk_group_cpus_first_cpu(group, nr_cpus, nr_groups) }
}

/// Fill `buf` with random bytes from the kernel CSPRNG (Linux `get_random_bytes`).
pub fn get_random_bytes(buf: &mut [u8]) {
    if !buf.is_empty() {
        // SAFETY: `buf` is valid writable memory for `buf.len()` bytes.
        unsafe { drv_abi::hk_get_random_bytes(buf.as_mut_ptr(), buf.len()) };
    }
}

/// Maximum module name length (must match `hk_kernel::module::MODULE_NAME_LEN`).
pub const MODULE_NAME_LEN: usize = 56;

/// One exported symbol in `__ksymtab` (must match `hk_kernel::module::KernelSymbol`,
/// verified at load time by the `module_layout` DWARF CRC).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct KernelSymbol {
    pub addr: *const (),
    pub name: *const u8,
    pub namespace: *const u8,
    pub crc: u32,
    pub _pad: u32,
}

// SAFETY: immutable static symbol descriptor.
unsafe impl Sync for KernelSymbol {}
// SAFETY: immutable static symbol descriptor.
unsafe impl Send for KernelSymbol {}

impl KernelSymbol {
    pub const fn new(addr: *const (), name: &'static CStr, namespace: &'static CStr) -> Self {
        Self {
            addr,
            name: name.as_ptr().cast::<u8>(),
            namespace: namespace.as_ptr().cast::<u8>(),
            crc: 0,
            _pad: 0,
        }
    }
}

/// Module descriptor in `.gnu.linkonce.this_module` (must match
/// `hk_kernel::module::ThisModule`, verified by `module_layout` DWARF CRC).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ThisModule {
    pub name: [u8; MODULE_NAME_LEN],
    pub init: Option<extern "C" fn() -> i32>,
    pub exit: Option<extern "C" fn()>,
}

// SAFETY: immutable module descriptor.
unsafe impl Sync for ThisModule {}

impl ThisModule {
    pub const fn new(
        name: &str,
        init: Option<extern "C" fn() -> i32>,
        exit: Option<extern "C" fn()>,
    ) -> Self {
        let mut buf = [0u8; MODULE_NAME_LEN];
        let bytes = name.as_bytes();
        let mut i = 0;
        while i < bytes.len() && i + 1 < MODULE_NAME_LEN {
            buf[i] = bytes[i];
            i += 1;
        }
        Self {
            name: buf,
            init,
            exit,
        }
    }
}

unsafe extern "C" {
    pub fn hk_kmalloc(size: usize, align: usize) -> *mut u8;
    pub fn hk_kzalloc(size: usize, align: usize) -> *mut u8;
    pub fn hk_kfree(ptr: *mut u8, size: usize, align: usize);
    pub fn hk_krealloc(ptr: *mut u8, old_size: usize, align: usize, new_size: usize) -> *mut u8;
    pub fn hk_printk(msg: *const u8, len: usize);
    pub fn hk_module_panic(msg: *const u8, len: usize) -> !;
}

/// Global allocator delegating to the resident kernel heap.
pub struct KernelAllocator;

// SAFETY: delegates to the kernel's thread-safe slab/vmalloc allocator.
unsafe impl GlobalAlloc for KernelAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: `hk_kmalloc` is exported by `hk-kernel` and handles arbitrary valid layouts.
        unsafe { hk_kmalloc(layout.size(), layout.align()) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: `hk_kzalloc` is exported by `hk-kernel`.
        unsafe { hk_kzalloc(layout.size(), layout.align()) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: `ptr` was allocated by `hk_kmalloc`/`hk_kzalloc`/`hk_krealloc` with `layout`.
        unsafe { hk_kfree(ptr, layout.size(), layout.align()) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: caller contract matches `GlobalAlloc::realloc`.
        unsafe { hk_krealloc(ptr, layout.size(), layout.align(), new_size) }
    }
}

/// Formatter writing directly to `hk_printk`.
pub struct PrintkWriter;

impl Write for PrintkWriter {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        if !s.is_empty() {
            // SAFETY: `s.as_ptr()` is valid UTF-8 for `s.len()` bytes.
            unsafe { hk_printk(s.as_ptr(), s.len()) };
        }
        Ok(())
    }
}

/// Write formatted text to the kernel log.
#[macro_export]
macro_rules! printk {
    ($($arg:tt)*) => {{
        use core::fmt::Write as _;
        let _ = write!($crate::PrintkWriter, $($arg)*);
    }};
}

/// Write a formatted line to the kernel log.
#[macro_export]
macro_rules! printkln {
    ($($arg:tt)*) => {{
        use core::fmt::Write as _;
        let _ = writeln!($crate::PrintkWriter, $($arg)*);
    }};
}

/// Declare a loadable `.ko` module's runtime hooks, allocator, panic handler,
/// `.gnu.linkonce.this_module` descriptor, and `.modinfo` tags.
#[macro_export]
macro_rules! define_module {
    (
        name: $name:literal,
        license: $license:literal,
        description: $desc:literal,
        $(alias: $alias:literal,)*
        init: $init:expr,
        exit: $exit:expr $(,)?
    ) => {
        #[cfg(not(test))]
        #[global_allocator]
        static HK_MOD_ALLOC: $crate::KernelAllocator = $crate::KernelAllocator;

        #[cfg(not(test))]
        #[panic_handler]
        fn hk_mod_panic(info: &core::panic::PanicInfo<'_>) -> ! {
            let mut buf = [0u8; 192];
            struct Buf<'a>(&'a mut [u8], usize);
            impl core::fmt::Write for Buf<'_> {
                fn write_str(&mut self, s: &str) -> core::fmt::Result {
                    let rem = self.0.len().saturating_sub(self.1);
                    let n = s.len().min(rem);
                    self.0[self.1..self.1 + n].copy_from_slice(&s.as_bytes()[..n]);
                    self.1 += n;
                    Ok(())
                }
            }
            let mut w = Buf(&mut buf, 0);
            use core::fmt::Write as _;
            let _ = write!(w, "{}: {}", $name, info);
            let len = w.1;
            // SAFETY: `buf[..len]` is valid initialized UTF-8.
            unsafe { $crate::hk_module_panic(buf.as_ptr(), len) }
        }

        #[cfg(not(test))]
        #[unsafe(no_mangle)]
        #[used]
        #[unsafe(link_section = ".gnu.linkonce.this_module")]
        pub static __this_module: $crate::ThisModule =
            $crate::ThisModule::new($name, Some($init), $exit);

        const _: () = {
            const NAME_TAG: &[u8] = concat!("name=", $name, "\0").as_bytes();
            const LIC_TAG: &[u8] = concat!("license=", $license, "\0").as_bytes();
            const DESC_TAG: &[u8] = concat!("description=", $desc, "\0").as_bytes();

            #[used]
            #[cfg_attr(not(test), unsafe(link_section = ".modinfo"))]
            static MODINFO_NAME: [u8; NAME_TAG.len()] = {
                let mut a = [0u8; NAME_TAG.len()];
                let mut i = 0;
                while i < NAME_TAG.len() {
                    a[i] = NAME_TAG[i];
                    i += 1;
                }
                a
            };

            #[used]
            #[cfg_attr(not(test), unsafe(link_section = ".modinfo"))]
            static MODINFO_LIC: [u8; LIC_TAG.len()] = {
                let mut a = [0u8; LIC_TAG.len()];
                let mut i = 0;
                while i < LIC_TAG.len() {
                    a[i] = LIC_TAG[i];
                    i += 1;
                }
                a
            };

            #[used]
            #[cfg_attr(not(test), unsafe(link_section = ".modinfo"))]
            static MODINFO_DESC: [u8; DESC_TAG.len()] = {
                let mut a = [0u8; DESC_TAG.len()];
                let mut i = 0;
                while i < DESC_TAG.len() {
                    a[i] = DESC_TAG[i];
                    i += 1;
                }
                a
            };

            $(
                const _: () = {
                    const ALIAS_TAG: &[u8] = concat!("alias=", $alias, "\0").as_bytes();
                    #[used]
                    #[cfg_attr(not(test), unsafe(link_section = ".modinfo"))]
                    static MODINFO_ALIAS: [u8; ALIAS_TAG.len()] = {
                        let mut a = [0u8; ALIAS_TAG.len()];
                        let mut i = 0;
                        while i < ALIAS_TAG.len() {
                            a[i] = ALIAS_TAG[i];
                            i += 1;
                        }
                        a
                    };
                };
            )*
        };
    };
}

/// Export an `extern "C"` symbol from a loadable module into its `__ksymtab`
/// so downstream modules (e.g. `ext4.ko` depending on `jbd2.ko`) can import it.
#[macro_export]
macro_rules! export_symbol {
    ($sym:ident) => {
        $crate::export_symbol!($sym, ns = c"");
    };
    ($sym:ident, ns = $ns:literal) => {
        const _: () = {
            const SYM_BYTES: &[u8] = concat!(stringify!($sym), "\0").as_bytes();
            #[used]
            #[cfg_attr(not(test), unsafe(link_section = "__ksymtab_strings"))]
            static KSYM_NAME: [u8; SYM_BYTES.len()] = {
                let mut a = [0u8; SYM_BYTES.len()];
                let mut i = 0;
                while i < SYM_BYTES.len() {
                    a[i] = SYM_BYTES[i];
                    i += 1;
                }
                a
            };
            #[used]
            #[cfg_attr(not(test), unsafe(link_section = "__ksymtab"))]
            #[cfg_attr(not(test), unsafe(export_name = concat!("__ksymtab_", stringify!($sym))))]
            static KSYM: $crate::KernelSymbol = $crate::KernelSymbol {
                addr: $sym as *const (),
                name: KSYM_NAME.as_ptr(),
                namespace: $ns.as_ptr().cast::<u8>(),
                crc: 0,
                _pad: 0,
            };
        };
    };
}
