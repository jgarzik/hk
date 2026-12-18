//! Loadable kernel modules (`.ko`, Linux `kernel/module/`).
//!
//! Modules are ELF64 relocatable objects (`ET_REL`) linked against exported
//! kernel (and dependency module) symbols in `__ksymtab`. Each exported symbol
//! carries a build-time DWARF type-graph CRC (`tools/genmodcrc.py`, matching
//! Linux `CONFIG_MODVERSIONS` / `gendwarfksyms`) verified against the module's
//! `__versions` section at load time, alongside `.modinfo` `vermagic` and
//! strict W^X section mapping (`TEXT` R+X, `RODATA` R, `DATA`/`BSS` R+W NX).

pub mod blk_exports;
pub mod drv_abi;
pub mod drv_exports;
pub mod drv_extra_exports;
pub mod elf;
pub mod exports;
pub mod fs_abi;
pub mod fs_bridge;
pub mod fs_dio;
pub mod fs_exports;
pub mod kmod;
pub mod loader;
pub mod mem;
pub mod syscall;

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use core::ffi::CStr;

use crate::arch::{CurrentArch, ModuleArchOps};
use crate::sysctl::Ctl;
use crate::util::error::KernelError;

pub use kmod::request_module;
pub use loader::{
    Module, ModuleRef, delete_module, find_symbol, init, load_module, modparam_get,
    modules_disabled, proc_modules, set_modules_disabled, try_module_get,
};

/// Maximum module name length (Linux `MODULE_NAME_LEN`, including NUL).
pub const MODULE_NAME_LEN: usize = 56;

/// `finit_module(2)` flags (Linux `include/uapi/linux/module.h`).
pub const MODULE_INIT_IGNORE_MODVERSIONS: u32 = 1;
pub const MODULE_INIT_IGNORE_VERMAGIC: u32 = 2;

/// One exported symbol entry in `__ksymtab` (32 bytes, 8-byte aligned).
///
/// The `crc` field starts as `0` at compile time and is patched in-place in
/// the ELF `.__ksymtab` section by `tools/genmodcrc.py` from DWARF type DIEs.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct KernelSymbol {
    pub addr: *const (),
    pub name: *const u8,
    pub namespace: *const u8,
    pub crc: u32,
    pub _pad: u32,
}

// SAFETY: `KernelSymbol` only stores immutable static pointers (`name`,
// `namespace`) and an immutable code/data address (`addr`).
unsafe impl Sync for KernelSymbol {}
// SAFETY: same immutable static data.
unsafe impl Send for KernelSymbol {}

impl KernelSymbol {
    /// Construct a `__ksymtab` entry for an exported symbol.
    pub const fn new(addr: *const (), name: &'static CStr, namespace: &'static CStr) -> Self {
        Self {
            addr,
            name: name.as_ptr().cast::<u8>(),
            namespace: namespace.as_ptr().cast::<u8>(),
            crc: 0,
            _pad: 0,
        }
    }

    /// Symbol name as a UTF-8 string slice.
    pub fn name_str(&self) -> &str {
        if self.name.is_null() {
            return "";
        }
        // SAFETY: `self.name` points to a NUL-terminated static string from
        // `KernelSymbol::new` or a validated module section.
        unsafe { CStr::from_ptr(self.name.cast()) }
            .to_str()
            .unwrap_or("")
    }

    /// Symbol namespace as a UTF-8 string slice (`""` for default namespace).
    pub fn namespace_str(&self) -> &str {
        if self.namespace.is_null() {
            return "";
        }
        // SAFETY: `self.namespace` points to a NUL-terminated static string.
        unsafe { CStr::from_ptr(self.namespace.cast()) }
            .to_str()
            .unwrap_or("")
    }
}

/// One symbol-version entry in a module's `__versions` section (Linux
/// `struct modversion_info`: 64 bytes).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ModVersionInfo {
    pub crc: u64,
    pub name: [u8; MODULE_NAME_LEN],
}

/// Module descriptor placed in `.gnu.linkonce.this_module` by every `.ko`
/// (Linux `struct module` minimal load-time header).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ThisModule {
    pub name: [u8; MODULE_NAME_LEN],
    pub init: Option<extern "C" fn() -> i32>,
    pub exit: Option<extern "C" fn()>,
}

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

/// Lookup an active module by name for callers holding a module reference
/// (e.g. filesystem registration).
pub fn current_loading_module() -> Option<Arc<Module>> {
    loader::current_loading_module()
}
