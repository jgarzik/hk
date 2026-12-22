//! PCI driver registration, device accessors, config space, capabilities,
//! MSI/MSI-X, and IRQ vector exports for loadable `.ko` modules.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::ffi::c_void;

use crate::base::core::Device;
use crate::base::driver::Driver;
use crate::export_symbol;
use crate::hw::pci::driver::{PCI_BUS, PciDeviceId, PciIds, pci_dev, purge_dynids};
use crate::hw::pci::msi::{PciIrqHandler, PciIrqMode, PciIrqVectors};
use crate::hw::pci::msix::{MsixHandler, MsixVectors};
use crate::irq::{IrqHandler, IrqRegistration, IrqReturn};
use crate::util::error::KernelError;
use crate::util::kalloc::{try_arc, try_box};

use super::super::drv_abi::*;
use super::dev::{ModDriverState, mod_driver_probe};
use super::{DropCtx, copy_str_out, set_err, str_from_raw};

// ============================================================================
// 4. PCI driver registration and device accessors
// ============================================================================

/// Register a dynamic PCI driver on `PCI_BUS` with `ids[..id_count]`.
///
/// # Safety
/// `name`, optional `mod_name`, `ids[..id_count]`, and `ops` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_pci_driver_register(
    name: *const u8,
    name_len: usize,
    mod_name: *const u8,
    mod_name_len: usize,
    ids: *const HkPciId,
    id_count: usize,
    ops: *const HkDriverOps,
) -> *mut HkDriver {
    if ops.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: caller contract.
    let ops_val = unsafe { *ops };
    let mut ctx_guard = DropCtx {
        ptr: ops_val.ctx,
        drop_fn: ops_val.drop_ctx,
    };
    if id_count > 0 && ids.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: caller contract.
    let Ok(n) = (unsafe { str_from_raw(name, name_len) }) else {
        return core::ptr::null_mut();
    };
    let mname = if mod_name.is_null() || mod_name_len == 0 {
        None
    } else {
        // SAFETY: caller contract.
        match unsafe { str_from_raw(mod_name, mod_name_len) } {
            Ok(s) => Some(String::from(s)),
            Err(_) => return core::ptr::null_mut(),
        }
    };
    let mut id_vec: Vec<PciDeviceId> = Vec::new();
    if id_vec.try_reserve_exact(id_count).is_err() {
        return core::ptr::null_mut();
    }
    if id_count > 0 {
        // SAFETY: caller contract.
        let src = unsafe { core::slice::from_raw_parts(ids, id_count) };
        for id in src {
            id_vec.push(PciDeviceId {
                vendor: id.vendor,
                device: id.device,
                subvendor: id.subvendor,
                subdevice: id.subdevice,
                class: id.class,
                class_mask: id.class_mask,
            });
        }
    }
    let slice_static: &'static [PciDeviceId] = Box::leak(id_vec.into_boxed_slice());
    let slice_ptr = core::ptr::from_ref(slice_static).cast_mut();
    let Ok(pci_ids_box) = try_box(PciIds(slice_static)) else {
        // SAFETY: `slice_ptr` was just leaked above.
        unsafe { drop(Box::from_raw(slice_ptr)) };
        return core::ptr::null_mut();
    };
    let pci_ids_static: &'static PciIds = Box::leak(pci_ids_box);
    let pci_ids_ptr = core::ptr::from_ref(pci_ids_static).cast_mut();

    ctx_guard.disarm();
    let Ok(st) = try_box(ModDriverState {
        ops: ops_val,
        pci_ids: Some((pci_ids_ptr, slice_ptr)),
    }) else {
        // SAFETY: reclaim just-leaked PCI IDs.
        unsafe {
            drop(Box::from_raw(pci_ids_ptr));
            drop(Box::from_raw(slice_ptr));
        }
        return core::ptr::null_mut();
    };
    let st_raw = Box::into_raw(st);

    match Driver::register_dynamic(
        String::from(n),
        &PCI_BUS,
        mname,
        pci_ids_static,
        mod_driver_probe,
        st_raw as usize,
    ) {
        Ok(drv) => core::ptr::from_ref(drv).cast_mut().cast::<HkDriver>(),
        Err(_) => {
            // SAFETY: registration failed; reclaim state and PCI IDs.
            unsafe {
                drop(Box::from_raw(st_raw));
                drop(Box::from_raw(pci_ids_ptr));
                drop(Box::from_raw(slice_ptr));
            }
            core::ptr::null_mut()
        }
    }
}
export_symbol!(hk_pci_driver_register);

/// Unregister a dynamic PCI driver, purge its `new_id` entries, and free its ID table.
///
/// # Safety
/// `drv` must be null or a pointer returned by `hk_pci_driver_register`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_pci_driver_unregister(drv: *mut HkDriver) {
    if drv.is_null() {
        return;
    }
    // SAFETY: caller contract.
    let d = unsafe { &*drv.cast::<Driver>() };
    let drv_name = String::from(d.name);
    let st_raw = d.priv_ctx as *mut ModDriverState;
    // SAFETY: drains probes and active sysfs `new_id` writers, unbinds all devices, frees `Driver`.
    unsafe { Driver::unregister_dynamic(d) };
    // Purge `dynids` AFTER `unregister_dynamic` has drained `/sys/bus/pci/drivers/<name>/new_id`
    // so no concurrent writer can re-insert a dangling `drv: &'static str`.
    purge_dynids(&drv_name);
    if !st_raw.is_null() {
        // SAFETY: `st_raw` is unreachable after `unregister_dynamic`.
        let st = unsafe { Box::from_raw(st_raw) };
        if let Some((pci_ids_ptr, slice_ptr)) = st.pci_ids {
            // SAFETY: `Driver` has been freed so `drv.ids` is unreachable.
            unsafe {
                drop(Box::from_raw(pci_ids_ptr));
                drop(Box::from_raw(slice_ptr));
            }
        }
    }
}
export_symbol!(hk_pci_driver_unregister);

/// Read PCI BAR `bar` address into `addr_out`. Returns `true` if present.
///
/// # Safety
/// `dev` must be a valid PCI `*const HkDevice`; `addr_out` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_pci_bar_addr(
    dev: *const HkDevice,
    bar: u32,
    addr_out: *mut u64,
) -> bool {
    if dev.is_null() || addr_out.is_null() {
        return false;
    }
    // SAFETY: caller contract.
    let Some(p) = pci_dev(unsafe { &*dev.cast::<Device>() }) else {
        return false;
    };
    let Some(addr) = p.bar_address(bar as usize) else {
        return false;
    };
    // SAFETY: caller contract.
    unsafe { *addr_out = addr };
    true
}
export_symbol!(hk_pci_bar_addr);

/// Return probed size of PCI BAR `bar` in bytes (`0` if unused).
///
/// # Safety
/// `dev` must be a valid PCI `*const HkDevice`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_pci_bar_size(dev: *const HkDevice, bar: u32) -> u64 {
    if dev.is_null() {
        return 0;
    }
    // SAFETY: caller contract.
    pci_dev(unsafe { &*dev.cast::<Device>() }).map_or(0, |p| p.bar_size(bar as usize))
}
export_symbol!(hk_pci_bar_size);

/// Return `true` if PCI BAR `bar` is memory-mapped.
///
/// # Safety
/// `dev` must be a valid PCI `*const HkDevice`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_pci_bar_is_mmio(dev: *const HkDevice, bar: u32) -> bool {
    if dev.is_null() {
        return false;
    }
    // SAFETY: caller contract.
    pci_dev(unsafe { &*dev.cast::<Device>() }).is_some_and(|p| p.bar_is_mmio(bar as usize))
}
export_symbol!(hk_pci_bar_is_mmio);

/// Enable PCI memory-space decoding on `dev`.
///
/// # Safety
/// `dev` must be a valid PCI `*const HkDevice`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_pci_enable_mem(dev: *const HkDevice) {
    if !dev.is_null() {
        // SAFETY: caller contract.
        if let Some(p) = pci_dev(unsafe { &*dev.cast::<Device>() }) {
            p.enable_memory_space();
        }
    }
}
export_symbol!(hk_pci_enable_mem);

/// Enable PCI bus mastering on `dev`.
///
/// # Safety
/// `dev` must be a valid PCI `*const HkDevice`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_pci_enable_bus_master(dev: *const HkDevice) {
    if !dev.is_null() {
        // SAFETY: caller contract.
        if let Some(p) = pci_dev(unsafe { &*dev.cast::<Device>() }) {
            p.enable_bus_master();
        }
    }
}
export_symbol!(hk_pci_enable_bus_master);

/// Disable PCI bus mastering on `dev`.
///
/// # Safety
/// `dev` must be a valid PCI `*const HkDevice`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_pci_disable_device(dev: *const HkDevice) {
    if !dev.is_null() {
        // SAFETY: caller contract.
        if let Some(p) = pci_dev(unsafe { &*dev.cast::<Device>() }) {
            p.disable_device();
        }
    }
}
export_symbol!(hk_pci_disable_device);

/// Transition `dev` to PCI D3hot power state (if PM capability is present).
///
/// # Safety
/// `dev` must be a valid PCI `*const HkDevice`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_pci_set_power_d3hot(dev: *const HkDevice) {
    if !dev.is_null() {
        // SAFETY: caller contract.
        if let Some(p) = pci_dev(unsafe { &*dev.cast::<Device>() }) {
            p.set_power_d3hot();
        }
    }
}
export_symbol!(hk_pci_set_power_d3hot);

/// Route Intel Panther/Lynx Point switchable USB ports back to EHCI on shutdown.
///
/// # Safety
/// `dev` must be a valid PCI `*const HkDevice`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_pci_disable_intel_ports(dev: *const HkDevice) {
    if !dev.is_null() {
        // SAFETY: caller contract.
        if let Some(p) = pci_dev(unsafe { &*dev.cast::<Device>() }) {
            crate::hw::pci::usb_handoff::disable_intel_ports(p);
        }
    }
}
export_symbol!(hk_pci_disable_intel_ports);

/// Return PCI vendor ID of `dev`.
///
/// # Safety
/// `dev` must be a valid PCI `*const HkDevice`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_pci_vendor_id(dev: *const HkDevice) -> u16 {
    if dev.is_null() {
        return 0xFFFF;
    }
    // SAFETY: caller contract.
    pci_dev(unsafe { &*dev.cast::<Device>() }).map_or(0xFFFF, |p| p.header.vendor_id)
}
export_symbol!(hk_pci_vendor_id);

/// Return PCI device ID of `dev`.
///
/// # Safety
/// `dev` must be a valid PCI `*const HkDevice`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_pci_device_id(dev: *const HkDevice) -> u16 {
    if dev.is_null() {
        return 0xFFFF;
    }
    // SAFETY: caller contract.
    pci_dev(unsafe { &*dev.cast::<Device>() }).map_or(0xFFFF, |p| p.header.device_id)
}
export_symbol!(hk_pci_device_id);

/// Copy PCI `bus_id()` string (`BB:DD.F`) into `(buf, cap)` and return full byte length.
///
/// # Safety
/// `dev` must be a valid PCI `*const HkDevice`; if `cap > 0`, `buf` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_pci_bus_id(dev: *const HkDevice, buf: *mut u8, cap: usize) -> usize {
    if dev.is_null() {
        return 0;
    }
    // SAFETY: caller contract.
    let Some(p) = pci_dev(unsafe { &*dev.cast::<Device>() }) else {
        return 0;
    };
    let s = p.bus_id();
    // SAFETY: caller contract.
    unsafe { copy_str_out(&s, buf, cap) }
}
export_symbol!(hk_pci_bus_id);

/// Read a 32-bit PCI config register of `dev`.
///
/// # Safety
/// `dev` must be a valid PCI `*const HkDevice`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_pci_cfg_read32(dev: *const HkDevice, off: u8) -> u32 {
    if dev.is_null() {
        return u32::MAX;
    }
    // SAFETY: caller contract.
    pci_dev(unsafe { &*dev.cast::<Device>() }).map_or(u32::MAX, |p| p.cfg_read32(off))
}
export_symbol!(hk_pci_cfg_read32);

/// Write a 32-bit PCI config register of `dev`.
///
/// # Safety
/// `dev` must be a valid PCI `*const HkDevice`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_pci_cfg_write32(dev: *const HkDevice, off: u8, val: u32) {
    if !dev.is_null() {
        // SAFETY: caller contract.
        if let Some(p) = pci_dev(unsafe { &*dev.cast::<Device>() }) {
            p.cfg_write32(off, val);
        }
    }
}
export_symbol!(hk_pci_cfg_write32);

pub(super) struct ModIrqHandler {
    pub(super) func: unsafe extern "C" fn(u32, *mut c_void) -> i32,
    pub(super) ctx: DropCtx,
}

impl IrqHandler for ModIrqHandler {
    fn handle(&self, irq_num: u32) -> IrqReturn {
        // SAFETY: module IRQ handler contract (IRQ context, no sleep/alloc).
        let r = unsafe { (self.func)(irq_num, self.ctx.ptr) };
        if r == HK_IRQ_HANDLED {
            IrqReturn::Handled
        } else {
            IrqReturn::None
        }
    }
}

/// Request the PCI INTx IRQ line of `dev` and enable INTx in PCI COMMAND.
///
/// # Safety
/// `dev` must be a valid PCI `*const HkDevice`; `handler` must be IRQ-safe.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_pci_request_irq(
    dev: *const HkDevice,
    handler: unsafe extern "C" fn(u32, *mut c_void) -> i32,
    ctx: *mut c_void,
    drop_ctx: Option<unsafe extern "C" fn(*mut c_void)>,
    err_out: *mut i32,
) -> *mut HkIrqHandle {
    let mut ctx_guard = DropCtx {
        ptr: ctx,
        drop_fn: drop_ctx,
    };
    if dev.is_null() {
        set_err(err_out, KernelError::InvalidArgument);
        return core::ptr::null_mut();
    }
    // SAFETY: caller contract.
    let Some(p) = pci_dev(unsafe { &*dev.cast::<Device>() }) else {
        set_err(err_out, KernelError::NoDevice);
        return core::ptr::null_mut();
    };
    ctx_guard.disarm();
    let h = match try_arc(ModIrqHandler {
        func: handler,
        ctx: DropCtx {
            ptr: ctx,
            drop_fn: drop_ctx,
        },
    }) {
        Ok(a) => a,
        Err(e) => {
            set_err(err_out, e);
            return core::ptr::null_mut();
        }
    };
    match p.request_irq(h) {
        Ok(reg) => match try_box(reg) {
            Ok(b) => Box::into_raw(b).cast::<HkIrqHandle>(),
            Err(e) => {
                set_err(err_out, e);
                core::ptr::null_mut()
            }
        },
        Err(e) => {
            set_err(err_out, e);
            core::ptr::null_mut()
        }
    }
}
export_symbol!(hk_pci_request_irq);

// ============================================================================
// 2. PCI config space, capabilities, MSI-X, IRQ number, and streaming DMA
// ============================================================================

/// Read an 8-bit PCI config register of `dev`.
///
/// # Safety
/// `dev` must be a valid PCI `*const HkDevice`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_pci_cfg_read8(dev: *const HkDevice, off: u8) -> u8 {
    if dev.is_null() {
        return u8::MAX;
    }
    // SAFETY: caller contract.
    pci_dev(unsafe { &*dev.cast::<crate::base::Device>() }).map_or(u8::MAX, |p| p.cfg_read8(off))
}
export_symbol!(hk_pci_cfg_read8);

/// Read a 16-bit PCI config register of `dev`.
///
/// # Safety
/// `dev` must be a valid PCI `*const HkDevice`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_pci_cfg_read16(dev: *const HkDevice, off: u8) -> u16 {
    if dev.is_null() {
        return u16::MAX;
    }
    // SAFETY: caller contract.
    pci_dev(unsafe { &*dev.cast::<crate::base::Device>() }).map_or(u16::MAX, |p| p.cfg_read16(off))
}
export_symbol!(hk_pci_cfg_read16);

/// Write a 16-bit PCI config register of `dev`.
///
/// # Safety
/// `dev` must be a valid PCI `*const HkDevice`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_pci_cfg_write16(dev: *const HkDevice, off: u8, val: u16) {
    if !dev.is_null() {
        // SAFETY: caller contract.
        if let Some(p) = pci_dev(unsafe { &*dev.cast::<crate::base::Device>() }) {
            p.cfg_write16(off, val);
        }
    }
}
export_symbol!(hk_pci_cfg_write16);

/// Walk the PCI capability list of `dev`.
///
/// Pass `prev_pos == 0` to get the first capability, or the previous return
/// value to advance. Returns the capability config offset (non-zero) and writes
/// its capability ID to `cap_id_out`, or returns `0` when no more capabilities
/// exist.
///
/// # Safety
/// `dev` must be a valid PCI `*const HkDevice`; `cap_id_out` may be null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_pci_cap_next(
    dev: *const HkDevice,
    prev_pos: u8,
    cap_id_out: *mut u8,
) -> u8 {
    if dev.is_null() {
        return 0;
    }
    // SAFETY: caller contract.
    let Some(p) = pci_dev(unsafe { &*dev.cast::<crate::base::Device>() }) else {
        return 0;
    };
    let mut iter = p.caps();
    if prev_pos != 0 {
        for (pos, _) in iter.by_ref() {
            if pos == prev_pos {
                break;
            }
        }
    }
    match iter.next() {
        Some((pos, id)) => {
            if !cap_id_out.is_null() {
                // SAFETY: caller contract.
                unsafe { *cap_id_out = id };
            }
            pos
        }
        None => 0,
    }
}
export_symbol!(hk_pci_cap_next);

/// Return the IRQ number owned by `handle` (`IrqRegistration::irq`).
///
/// # Safety
/// `handle` must be a valid pointer returned by `hk_pci_request_irq` or `hk_request_irq`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_pci_irq_num(handle: *const HkIrqHandle) -> u32 {
    if handle.is_null() {
        return 0;
    }
    // SAFETY: caller contract.
    unsafe { &*handle.cast::<IrqRegistration<ModIrqHandler>>() }.irq()
}
export_symbol!(hk_pci_irq_num);

/// Enable MSI-X on PCI device `dev` with one vector per element of `cpus[..nr_cpus]`.
///
/// # Safety
/// `dev` must be a valid PCI `*const HkDevice`; `cpus` must point to `nr_cpus` readable `u32`s.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_pci_msix_enable(
    dev: *const HkDevice,
    cpus: *const u32,
    nr_cpus: usize,
    err_out: *mut i32,
) -> *mut HkMsixVectors {
    if dev.is_null() || cpus.is_null() || nr_cpus == 0 {
        set_err(err_out, KernelError::InvalidArgument);
        return core::ptr::null_mut();
    }
    // SAFETY: caller contract.
    let Some(p) = pci_dev(unsafe { &*dev.cast::<crate::base::Device>() }) else {
        set_err(err_out, KernelError::NoDevice);
        return core::ptr::null_mut();
    };
    // SAFETY: caller contract.
    let cpu_slice = unsafe { core::slice::from_raw_parts(cpus, nr_cpus) };
    let vecs = match MsixVectors::enable(p, cpu_slice) {
        Ok(v) => v,
        Err(e) => {
            set_err(err_out, e);
            return core::ptr::null_mut();
        }
    };
    match try_arc(vecs) {
        Ok(a) => Arc::into_raw(a).cast_mut().cast::<HkMsixVectors>(),
        Err(e) => {
            set_err(err_out, e);
            core::ptr::null_mut()
        }
    }
}
export_symbol!(hk_pci_msix_enable);

/// Return the number of MSI-X vectors in `vecs`.
///
/// # Safety
/// `vecs` must be a valid pointer returned by `hk_pci_msix_enable`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_pci_msix_len(vecs: *const HkMsixVectors) -> usize {
    if vecs.is_null() {
        return 0;
    }
    // SAFETY: caller contract.
    unsafe { &*vecs.cast::<MsixVectors>() }.len()
}
export_symbol!(hk_pci_msix_len);

/// Register an IRQ handler on MSI-X vector `index` and unmask it.
///
/// On failure, `drop_ctx(ctx)` is invoked before returning null.
///
/// # Safety
/// `vecs` must be a valid pointer from `hk_pci_msix_enable`; `handler` must be IRQ-safe.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_pci_msix_request(
    vecs: *const HkMsixVectors,
    index: usize,
    handler: unsafe extern "C" fn(u32, *mut c_void) -> i32,
    ctx: *mut c_void,
    drop_ctx: Option<unsafe extern "C" fn(*mut c_void)>,
    err_out: *mut i32,
) -> *mut HkMsixHandler {
    let mut ctx_guard = DropCtx {
        ptr: ctx,
        drop_fn: drop_ctx,
    };
    if vecs.is_null() {
        set_err(err_out, KernelError::InvalidArgument);
        return core::ptr::null_mut();
    }
    // SAFETY: `vecs` is a live `Arc<MsixVectors>`; borrow without altering refcount.
    let v_arc = core::mem::ManuallyDrop::new(unsafe { Arc::from_raw(vecs.cast::<MsixVectors>()) });
    ctx_guard.disarm();
    let h = match try_arc(ModIrqHandler {
        func: handler,
        ctx: DropCtx {
            ptr: ctx,
            drop_fn: drop_ctx,
        },
    }) {
        Ok(a) => a,
        Err(e) => {
            set_err(err_out, e);
            return core::ptr::null_mut();
        }
    };
    match v_arc.request(index, h) {
        Ok(reg) => match try_box(reg) {
            Ok(b) => Box::into_raw(b).cast::<HkMsixHandler>(),
            Err(e) => {
                set_err(err_out, e);
                core::ptr::null_mut()
            }
        },
        Err(e) => {
            set_err(err_out, e);
            core::ptr::null_mut()
        }
    }
}
export_symbol!(hk_pci_msix_request);

/// Mask and unregister an MSI-X vector handler returned by `hk_pci_msix_request`.
///
/// # Safety
/// `handle` must be null or an owned pointer returned by `hk_pci_msix_request`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_pci_msix_free_handler(handle: *mut HkMsixHandler) {
    if !handle.is_null() {
        // SAFETY: caller contract.
        drop(unsafe { Box::from_raw(handle.cast::<MsixHandler<ModIrqHandler>>()) });
    }
}
export_symbol!(hk_pci_msix_free_handler);

/// Release the driver's reference to `vecs` returned by `hk_pci_msix_enable`.
///
/// # Safety
/// `vecs` must be null or an owned pointer returned by `hk_pci_msix_enable`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_pci_msix_free_vectors(vecs: *mut HkMsixVectors) {
    if !vecs.is_null() {
        // SAFETY: caller contract.
        drop(unsafe { Arc::from_raw(vecs.cast::<MsixVectors>()) });
    }
}
export_symbol!(hk_pci_msix_free_vectors);

/// Allocate PCI interrupt vectors on `dev` with automatic MSI-X -> MSI -> INTx
/// fallback (Linux `pci_alloc_irq_vectors`).
///
/// # Safety
/// `dev` must be a valid PCI `*const HkDevice`; `err_out` must be null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_pci_alloc_irq_vectors(
    dev: *const HkDevice,
    min_vecs: u32,
    max_vecs: u32,
    flags: u32,
    err_out: *mut i32,
) -> *mut HkPciIrqVectors {
    if dev.is_null() {
        set_err(err_out, KernelError::InvalidArgument);
        return core::ptr::null_mut();
    }
    // SAFETY: caller contract.
    let Some(p) = pci_dev(unsafe { &*dev.cast::<crate::base::Device>() }) else {
        set_err(err_out, KernelError::NoDevice);
        return core::ptr::null_mut();
    };
    match PciIrqVectors::alloc(p, min_vecs as usize, max_vecs as usize, flags) {
        Ok(a) => Arc::into_raw(a).cast_mut().cast::<HkPciIrqVectors>(),
        Err(e) => {
            set_err(err_out, e);
            core::ptr::null_mut()
        }
    }
}
export_symbol!(hk_pci_alloc_irq_vectors);

/// Return the number of vectors in `vecs`.
///
/// # Safety
/// `vecs` must be null or a valid pointer returned by `hk_pci_alloc_irq_vectors`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_pci_irq_vectors_len(vecs: *const HkPciIrqVectors) -> usize {
    if vecs.is_null() {
        return 0;
    }
    // SAFETY: caller contract.
    unsafe { &*vecs.cast::<PciIrqVectors>() }.len()
}
export_symbol!(hk_pci_irq_vectors_len);

/// Return the selected interrupt mode (`0` = legacy INTx, `1` = MSI, `2` = MSI-X).
///
/// # Safety
/// `vecs` must be null or a valid pointer returned by `hk_pci_alloc_irq_vectors`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_pci_irq_vectors_mode(vecs: *const HkPciIrqVectors) -> u32 {
    if vecs.is_null() {
        return 0;
    }
    // SAFETY: caller contract.
    match unsafe { &*vecs.cast::<PciIrqVectors>() }.mode() {
        PciIrqMode::Legacy => HK_PCI_IRQ_MODE_LEGACY,
        PciIrqMode::Msi => HK_PCI_IRQ_MODE_MSI,
        PciIrqMode::Msix => HK_PCI_IRQ_MODE_MSIX,
    }
}
export_symbol!(hk_pci_irq_vectors_mode);

/// Return the OS IRQ number of vector `index`, or negative errno if out of range
/// (Linux `pci_irq_vector`).
///
/// # Safety
/// `vecs` must be null or a valid pointer returned by `hk_pci_alloc_irq_vectors`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_pci_irq_vector(vecs: *const HkPciIrqVectors, index: usize) -> i32 {
    if vecs.is_null() {
        return KernelError::InvalidArgument.to_errno_neg();
    }
    // SAFETY: caller contract.
    match unsafe { &*vecs.cast::<PciIrqVectors>() }.irq_vector(index) {
        Some(irq) => irq as i32,
        None => KernelError::InvalidArgument.to_errno_neg(),
    }
}
export_symbol!(hk_pci_irq_vector);

/// Register an IRQ handler on vector `index` of `vecs` and unmask it.
///
/// On failure, `drop_ctx(ctx)` is invoked before returning null.
///
/// # Safety
/// `vecs` must be a valid pointer from `hk_pci_alloc_irq_vectors`; `handler`
/// must be IRQ-safe.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_pci_irq_vectors_request(
    vecs: *const HkPciIrqVectors,
    index: usize,
    handler: unsafe extern "C" fn(u32, *mut c_void) -> i32,
    ctx: *mut c_void,
    drop_ctx: Option<unsafe extern "C" fn(*mut c_void)>,
    err_out: *mut i32,
) -> *mut HkPciIrqHandler {
    let mut ctx_guard = DropCtx {
        ptr: ctx,
        drop_fn: drop_ctx,
    };
    if vecs.is_null() {
        set_err(err_out, KernelError::InvalidArgument);
        return core::ptr::null_mut();
    }
    // SAFETY: `vecs` is a live `Arc<PciIrqVectors>`; borrow without altering refcount.
    let v_ref = unsafe { &*vecs.cast::<PciIrqVectors>() };
    ctx_guard.disarm();
    let h = match try_arc(ModIrqHandler {
        func: handler,
        ctx: DropCtx {
            ptr: ctx,
            drop_fn: drop_ctx,
        },
    }) {
        Ok(a) => a,
        Err(e) => {
            set_err(err_out, e);
            return core::ptr::null_mut();
        }
    };
    match v_ref.request(index, h) {
        Ok(reg) => match try_box(reg) {
            Ok(b) => Box::into_raw(b).cast::<HkPciIrqHandler>(),
            Err(e) => {
                set_err(err_out, e);
                core::ptr::null_mut()
            }
        },
        Err(e) => {
            set_err(err_out, e);
            core::ptr::null_mut()
        }
    }
}
export_symbol!(hk_pci_irq_vectors_request);

/// Mask and unregister a vector handler returned by `hk_pci_irq_vectors_request`.
///
/// # Safety
/// `handle` must be null or an owned pointer returned by `hk_pci_irq_vectors_request`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_pci_irq_vectors_free_handler(handle: *mut HkPciIrqHandler) {
    if !handle.is_null() {
        // SAFETY: caller contract.
        drop(unsafe { Box::from_raw(handle.cast::<PciIrqHandler<ModIrqHandler>>()) });
    }
}
export_symbol!(hk_pci_irq_vectors_free_handler);

/// Free a vector set returned by `hk_pci_alloc_irq_vectors`
/// (Linux `pci_free_irq_vectors`).
///
/// # Safety
/// `vecs` must be null or an owned pointer returned by `hk_pci_alloc_irq_vectors`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_pci_free_irq_vectors(vecs: *mut HkPciIrqVectors) {
    if !vecs.is_null() {
        // SAFETY: caller contract.
        drop(unsafe { Arc::from_raw(vecs.cast::<PciIrqVectors>()) });
    }
}
export_symbol!(hk_pci_free_irq_vectors);
