//! Shared `no_std` leaf ABI crate (`hk-abi`) for the hk kernel and loadable
//! `.ko` modules.
//!
//! Zero crate dependencies (`core` only). Both `kernel/` (`hk-kernel`) and
//! `modules/hk_mod/` (`hk-mod`) depend on this crate while maintaining zero
//! dependency from `modules/` on `hk-kernel`:
//!
//! - `pod`: plain-old-data (`FromBytes`, `IntoBytes`, `Pod`, `pod!`)
//! - `string`: NUL-terminated fixed-buffer string helpers (`strnlen`, `until_nul`,
//!   `cstr`, `strscpy_pad`, `isspace`, `skip_spaces`, `strim`)
//! - `kstrtox`: Linux `kstrto*`, `simple_strtoull`, `sscanf_uint`, `memparse`
//! - `module`: ELF module loader descriptors (`KernelSymbol`, `ModVersionInfo`,
//!   `ThisModule`, `MODULE_NAME_LEN`)
//! - `hash`: the lockdep class-key string hash (`fnv1a_64`)
//! - `fs`: `#[repr(C)]` filesystem & buffer-head ABI types and constants
//! - `drv`: `#[repr(C)]` generic driver ABI types and constants
//! - `syms`: single-source declarative macros for all exported `hk_*` symbol
//!   signatures (expanded into `unsafe extern "C"` imports in `hk-mod` and
//!   compile-time function-pointer type checks in `hk-kernel`).

#![cfg_attr(not(test), no_std)]

pub mod drv;
pub mod fs;
pub mod hash;
pub mod kstrtox;
pub mod module;
pub mod pod;
pub mod string;
pub mod syms;
