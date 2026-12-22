//! ELF module loader ABI descriptors shared between `hk-kernel` and `.ko`
//! modules (`__ksymtab`, `__versions`, `.gnu.linkonce.this_module`).

use core::ffi::CStr;

/// Maximum module name length (Linux `MODULE_NAME_LEN`, including NUL).
pub const MODULE_NAME_LEN: usize = 56;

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

// SAFETY: immutable module descriptor placed in `.gnu.linkonce.this_module`.
unsafe impl Sync for ThisModule {}

impl ThisModule {
    /// Construct a `ThisModule` header with NUL-padded `name`.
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

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::{offset_of, size_of};

    #[test]
    fn module_abi_invariants() {
        // Verified against tools/genmodcrc.py (KSYM_STRIDE = 32, KSYM_CRC_OFF = 24).
        assert_eq!(size_of::<KernelSymbol>(), 32);
        assert_eq!(offset_of!(KernelSymbol, crc), 24);
        // Linux struct modversion_info = 64 bytes (u64 crc + [u8; 56] name).
        assert_eq!(size_of::<ModVersionInfo>(), 64);
        assert_eq!(size_of::<ThisModule>(), MODULE_NAME_LEN + 16);
    }
}
