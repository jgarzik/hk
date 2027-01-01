//! Compile-time ABI signature checks for every exported kernel symbol.
//!
//! Each `hk_abi::hk_syms_*!(@verify_exports(...))` invocation expands to
//! function-pointer type assertions (`const _: [unsafe] extern "C" fn(...) -> ... = ...;`)
//! against the kernel implementations in `kernel/module/exports/`, verifying exact
//! parameter types, pointer constness, return types, and `unsafe`ness across
//! all exported `hk_*` symbols and `module_layout` at compile time.

hk_abi::hk_syms_module_layout!(@verify_exports(super::exports));
hk_abi::hk_syms_core!(@verify_exports(super::exports));
hk_abi::hk_syms_firmware!(@verify_exports(super::exports));
hk_abi::hk_syms_blk_fs!(@verify_exports(super::exports::bdev));
hk_abi::hk_syms_fs!(@verify_exports(super::exports::fs));
hk_abi::hk_syms_vfs!(@verify_exports(super::exports::vfs));
hk_abi::hk_syms_drv_core!(@verify_exports(super::exports));
hk_abi::hk_syms_drv_sync!(@verify_exports(super::exports::sync));
hk_abi::hk_syms_drv_task!(@verify_exports(super::exports::task));
hk_abi::hk_syms_drv_time!(@verify_exports(super::exports::time));
hk_abi::hk_syms_drv_dev!(@verify_exports(super::exports::dev));
hk_abi::hk_syms_drv_pci!(@verify_exports(super::exports::pci));
hk_abi::hk_syms_drv_dma!(@verify_exports(super::exports::dma));
hk_abi::hk_syms_drv_io!(@verify_exports(super::exports::io));
hk_abi::hk_syms_drv_irq!(@verify_exports(super::exports::irq));
hk_abi::hk_syms_drv_chardev!(@verify_exports(super::exports::chardev));
hk_abi::hk_syms_drv_file!(@verify_exports(super::exports::file));
hk_abi::hk_syms_drv_blk!(@verify_exports(super::exports::blk));
hk_abi::hk_syms_drv_tty!(@verify_exports(super::exports::tty));
hk_abi::hk_syms_drv_net!(@verify_exports(super::exports::net));
hk_abi::hk_syms_drv_net_ext!(@verify_exports(super::exports::net_ext));
hk_abi::hk_syms_drv_ksock!(@verify_exports(super::exports::ksock));
hk_abi::hk_syms_drv_input!(@verify_exports(super::exports::input));
hk_abi::hk_syms_drv_drm!(@verify_exports(super::exports::drm));
