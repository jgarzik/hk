//! Shared `no_std` SDK for hk loadable `.ko` kernel modules.
//!
//! Built on the zero-dependency top-level `abi/` (`hk-abi`) leaf crate for
//! `#[repr(C)]` ABI types, POD traits, module descriptors, and compile-time
//! checked `hk_*` symbol signatures (maintaining zero dependency on
//! `hk-kernel`).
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

#[doc(hidden)]
pub use hk_abi as __hk_abi;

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
pub mod hash;
pub mod input;
pub mod ioport;
pub mod irq;
pub mod ksock;
pub mod kstrtox;
pub mod net;
pub mod net_ext;
pub mod pci;
pub mod pod;
pub mod string;
pub mod sync;
pub mod trace;
pub mod tty;
pub mod uaccess;
pub mod work;

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;
use core::fmt::{self, Write};
use core::sync::atomic::{AtomicBool, Ordering};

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

/// Look up a `u32` module parameter for `modname` (Linux `param_set_uint`:
/// `kstrtouint(..., 0)`).
pub fn modparam_u32(modname: &str, param: &str) -> Option<u32> {
    kstrtox::kstrtouint(modparam_get(modname, param)?.as_bytes(), 0).ok()
}

/// The online CPUs (Linux num_online_cpus): hk has no CPU hotplug, so
/// they are the ids below it, and what a driver sizes its queues and
/// spreads its interrupts by (Linux: nr_cpu_ids, num_possible_cpus)
pub fn num_online_cpus() -> u32 {
    // SAFETY: pure kernel getter.
    unsafe { drv_abi::hk_num_online_cpus() }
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

pub use hk_abi::module::{KernelSymbol, MODULE_NAME_LEN, ModVersionInfo, ThisModule};

hk_abi::hk_syms_core!(@extern_imports);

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

/// Const-constructible slot owning a loadable module's registration state
/// between `init` and `exit` (used internally by `define_module!`).
///
/// Drops the stored state **outside** its internal lock so `Drop::drop` may
/// freely sleep, unregister drivers, and acquire kernel mutexes.
pub struct ModuleSlot<T> {
    lock: AtomicBool,
    val: UnsafeCell<Option<T>>,
}

// SAFETY: `ModuleSlot` serializes access via `lock` and transfers ownership of `T: Send`.
unsafe impl<T: Send> Sync for ModuleSlot<T> {}

impl<T: Send> ModuleSlot<T> {
    pub const fn new() -> Self {
        Self {
            lock: AtomicBool::new(false),
            val: UnsafeCell::new(None),
        }
    }

    fn with_lock<R>(&self, f: impl FnOnce(&mut Option<T>) -> R) -> R {
        while self
            .lock
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
        // SAFETY: `self.lock` is held exclusively by this caller.
        let res = f(unsafe { &mut *self.val.get() });
        self.lock.store(false, Ordering::Release);
        res
    }

    /// Store module registration state (infallible; drops any prior value outside the lock).
    pub fn store(&self, state: T) {
        let old = self.with_lock(|slot| slot.replace(state));
        drop(old);
    }

    /// Borrow the stored state briefly under the internal spinlock.
    pub fn with<R>(&self, f: impl FnOnce(&T) -> R) -> Option<R> {
        self.with_lock(|slot| slot.as_ref().map(f))
    }

    /// Take and drop the stored module registration state outside the lock.
    pub fn clear(&self) {
        let old = self.with_lock(Option::take);
        drop(old);
    }
}

impl<T: Send> Default for ModuleSlot<T> {
    fn default() -> Self {
        Self::new()
    }
}

/// Declare a loadable `.ko` module's runtime hooks, allocator, panic handler,
/// `.gnu.linkonce.this_module` descriptor, and `.modinfo` tags.
///
/// Supports two forms:
/// - **Stateful RAII form** (preferred): `state: StateType, init: fn() -> ModResult<StateType>`.
///   `define_module!` stores the returned `StateType` in a `ModuleSlot<StateType>`
///   and automatically drops it on module unload (`exit`).
/// - **Raw form**: `init: extern "C" fn() -> i32, exit: Option<extern "C" fn()>`.
#[macro_export]
macro_rules! define_module {
    (
        name: $name:literal,
        license: $license:literal,
        description: $desc:literal,
        $(alias: $alias:literal,)*
        state: $state:ty,
        init: $init:expr $(,)?
    ) => {
        #[cfg(not(test))]
        static __HK_MOD_STATE: $crate::ModuleSlot<$state> = $crate::ModuleSlot::new();

        #[cfg(not(test))]
        extern "C" fn __hk_mod_init_tramp() -> i32 {
            let f: fn() -> $crate::err::ModResult<$state> = $init;
            match f() {
                Ok(st) => {
                    __HK_MOD_STATE.store(st);
                    0
                }
                Err(e) => e,
            }
        }

        #[cfg(not(test))]
        extern "C" fn __hk_mod_exit_tramp() {
            __HK_MOD_STATE.clear();
        }

        $crate::define_module! {
            name: $name,
            license: $license,
            description: $desc,
            $(alias: $alias,)*
            init: __hk_mod_init_tramp,
            exit: Some(__hk_mod_exit_tramp),
        }
    };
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

#[cfg(test)]
mod module_slot_tests {
    use super::ModuleSlot;
    use core::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn module_slot_drops_outside_lock_on_clear_and_replace() {
        static DROPS: AtomicUsize = AtomicUsize::new(0);
        static SLOT: ModuleSlot<Guard> = ModuleSlot::new();

        struct Guard {
            val: usize,
            reenter: bool,
        }
        impl Drop for Guard {
            fn drop(&mut self) {
                if self.reenter {
                    // Re-entering `clear()` during `Drop` must not deadlock, proving
                    // `Drop` runs outside the internal lock.
                    SLOT.clear();
                }
                DROPS.fetch_add(self.val, Ordering::Relaxed);
            }
        }

        SLOT.store(Guard {
            val: 1,
            reenter: false,
        });
        assert_eq!(DROPS.load(Ordering::Relaxed), 0);
        SLOT.store(Guard {
            val: 10,
            reenter: true,
        });
        assert_eq!(DROPS.load(Ordering::Relaxed), 1);
        SLOT.clear();
        assert_eq!(DROPS.load(Ordering::Relaxed), 11);
        SLOT.clear();
        assert_eq!(DROPS.load(Ordering::Relaxed), 11);
    }
}
