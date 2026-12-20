//! Extended generic `extern "C"` exports for loadable driver `.ko` modules
//! (`__ksymtab`): module parameters, PCI caps/MSI-X, streaming DMA, blk-mq,
//! network devices, NAPI, and opaque `SkBuff`.
//!
//! Strictly generic kernel-wide primitives only — zero driver-specific or
//! bus-specific (virtio, e1000, etc.) symbols live here.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use core::ffi::c_void;

use crate::block::blk_mq::{BlkMq, MqOps, Queued};
use crate::block::blkdev::{
    self, BdevOpen, Bio, BioList, Disk, HdGeometry, RequestQueue, WriteCache,
};
use crate::block::genhd::add_disk;
use crate::export_symbol;
use crate::hw::dma::{self, DmaDirection};
use crate::hw::pci::driver::pci_dev;
use crate::hw::pci::msi::{PciIrqHandler, PciIrqMode, PciIrqVectors};
use crate::hw::pci::msix::{MsixHandler, MsixVectors};
use crate::input::codes::{ABS_CNT, EV_SYN, InputAbsInfo, InputId, SYN_REPORT};
use crate::input::{
    InputDev, InputDevConfig, InputDevOps, alloc_absinfo_box, input_event, input_register_device,
    input_unregister_device,
};
use crate::irq::IrqRegistration;
use crate::mm::page_alloc::Gfp;
use crate::net::csum::Summed;
use crate::net::dev::{
    self as netdev_core, Napi, NapiPoll, napi_complete_done, napi_disable, napi_enable,
    napi_schedule, netif_napi_add, netif_napi_del,
};
use crate::net::device::{LinkInfo, NetDevice, NetDeviceOps};
use crate::net::ethtool::set::{EthtoolSet, SetOps};
use crate::net::ethtool::{DriverName, EthtoolChannels, EthtoolInfo, EthtoolRing};
use crate::net::gso::GsoType;
use crate::net::skb::SkBuff;
use crate::util::error::KernelError;
use crate::util::kalloc::{try_arc, try_box};
use crate::util::kmem::KVec;

use super::drv_abi::*;
use super::drv_exports::{
    DropCtx, ModDiskHandle, ModIrqHandler, copy_str_out, device_arc_borrow, errno_to_err,
    owner_upgrade, queue_limits_from_abi, set_err, str_from_raw,
};

// ============================================================================
// 1. Module parameters, CPU topology, and memory barriers
// ============================================================================

/// Look up module parameter `param` for `modname` (checking `init_module` args
/// first, then kernel cmdline `<modname>.<param>=<val>`).
///
/// Copies up to `cap` bytes into `buf`, sets `*found_out = true` when present,
/// and returns the full byte length of the value.
///
/// # Safety
/// `modname[..modname_len]` and `param[..param_len]` must be valid UTF-8;
/// `buf` (when `cap > 0`) and `found_out` (when non-null) must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_modparam_get(
    modname: *const u8,
    modname_len: usize,
    param: *const u8,
    param_len: usize,
    buf: *mut u8,
    cap: usize,
    found_out: *mut bool,
) -> usize {
    if !found_out.is_null() {
        // SAFETY: caller contract.
        unsafe { *found_out = false };
    }
    // SAFETY: caller contract.
    let Ok(m) = (unsafe { str_from_raw(modname, modname_len) }) else {
        return 0;
    };
    // SAFETY: caller contract.
    let Ok(p) = (unsafe { str_from_raw(param, param_len) }) else {
        return 0;
    };
    let Some(val) = crate::module::modparam_get(m, p) else {
        return 0;
    };
    if !found_out.is_null() {
        // SAFETY: caller contract.
        unsafe { *found_out = true };
    }
    // SAFETY: caller contract.
    unsafe { copy_str_out(&val, buf, cap) }
}
export_symbol!(hk_modparam_get);

/// Return the number of possible CPUs (`nr_cpu_ids`).
#[unsafe(no_mangle)]
pub extern "C" fn hk_nr_cpu_ids() -> u32 {
    crate::cpu::nr_cpu_ids()
}
export_symbol!(hk_nr_cpu_ids);

/// First CPU belonging to `group` when `nr_cpus` are split into `nr_groups`
/// (`util::group_cpus::first_cpu`).
#[unsafe(no_mangle)]
pub extern "C" fn hk_group_cpus_first_cpu(group: u32, nr_cpus: u32, nr_groups: u32) -> u32 {
    if nr_groups == 0 || nr_cpus == 0 {
        return 0;
    }
    crate::util::group_cpus::first_cpu(group, nr_cpus, nr_groups)
}
export_symbol!(hk_group_cpus_first_cpu);

/// DMA read memory barrier (`arch::barrier::dma_rmb`).
#[unsafe(no_mangle)]
pub extern "C" fn hk_dma_rmb() {
    crate::arch::barrier::dma_rmb();
}
export_symbol!(hk_dma_rmb);

/// DMA write memory barrier (`arch::barrier::dma_wmb`).
#[unsafe(no_mangle)]
pub extern "C" fn hk_dma_wmb() {
    crate::arch::barrier::dma_wmb();
}
export_symbol!(hk_dma_wmb);

/// Write memory barrier (`arch::barrier::wmb`).
#[unsafe(no_mangle)]
pub extern "C" fn hk_wmb() {
    crate::arch::barrier::wmb();
}
export_symbol!(hk_wmb);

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
        PciIrqMode::Legacy => 0,
        PciIrqMode::Msi => 1,
        PciIrqMode::Msix => 2,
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

#[inline]
fn dma_dir_from_abi(dir: u32) -> DmaDirection {
    match dir {
        HK_DMA_TO_DEVICE => DmaDirection::ToDevice,
        HK_DMA_FROM_DEVICE => DmaDirection::FromDevice,
        _ => DmaDirection::Bidirectional,
    }
}

/// Map a buffer for streaming DMA respecting `dma_mask`. Returns `0` on failure.
///
/// # Safety
/// `[cpu_addr, cpu_addr + size)` must stay allocated and not be accessed
/// against `dir` until `hk_dma_unmap_single`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_dma_map_single(
    dma_mask: u64,
    cpu_addr: *const u8,
    size: usize,
    dir: u32,
) -> u64 {
    if cpu_addr.is_null() || size == 0 {
        return 0;
    }
    // SAFETY: caller contract.
    unsafe { dma::dma_map_single_raw(dma_mask, cpu_addr, size, dma_dir_from_abi(dir)) }.unwrap_or(0)
}
export_symbol!(hk_dma_map_single);

/// Unmap a streaming DMA mapping returned by `hk_dma_map_single`.
#[unsafe(no_mangle)]
pub extern "C" fn hk_dma_unmap_single(dma_addr: u64, size: usize, dir: u32) {
    if dma_addr != 0 && size > 0 {
        dma::dma_unmap_single_raw(dma_addr, size, dma_dir_from_abi(dir));
    }
}
export_symbol!(hk_dma_unmap_single);

/// Largest streaming mapping a device that addresses `dma_mask` is sure to
/// get (Linux dma_max_mapping_size).
#[unsafe(no_mangle)]
pub extern "C" fn hk_dma_max_mapping_size(dma_mask: u64) -> usize {
    dma::dma_max_mapping_size_raw(dma_mask)
}
export_symbol!(hk_dma_max_mapping_size);

// ============================================================================
// 3. Block major unregister & blk-mq C-ABI
// ============================================================================

/// Unregister a block major number previously registered under `name`.
///
/// # Safety
/// `name[..name_len]` must be valid UTF-8.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_unregister_blkdev(major: u16, name: *const u8, name_len: usize) {
    // SAFETY: caller contract.
    if let Ok(n) = unsafe { str_from_raw(name, name_len) } {
        blkdev::unregister_blkdev(major, n);
    }
}
export_symbol!(hk_unregister_blkdev);

/// Set completion status on `bio` (`0` = Ok, negative errno = Err).
///
/// # Safety
/// `bio` must be a valid exclusively owned `*mut HkBio`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_bio_set_status(bio: *mut HkBio, errno: i32) {
    if bio.is_null() {
        return;
    }
    // SAFETY: caller contract.
    let b = unsafe { &mut *bio.cast::<Bio>() };
    b.status = if errno == 0 {
        Ok(())
    } else {
        Err(errno_to_err(errno))
    };
}
export_symbol!(hk_bio_set_status);

/// Total physical segments across `bio` and any bios merged behind it
/// (`Bio::rq_nr_segs`, for blk-mq drivers).
///
/// # Safety
/// `bio` must be a valid `*const HkBio`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_bio_rq_nr_segs(bio: *const HkBio) -> usize {
    if bio.is_null() {
        return 0;
    }
    // SAFETY: caller contract.
    unsafe { &*bio.cast::<Bio>() }.rq_nr_segs()
}
export_symbol!(hk_bio_rq_nr_segs);

/// Read the `idx`-th segment across `bio` and its merged bios (`Bio::rq_segs`).
///
/// # Safety
/// `bio` must be a valid `*const HkBio`; output pointers must be writable when non-null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_bio_rq_seg(
    bio: *const HkBio,
    idx: usize,
    frame_out: *mut u64,
    offset_out: *mut usize,
    len_out: *mut usize,
) -> bool {
    if bio.is_null() {
        return false;
    }
    // SAFETY: caller contract.
    let b = unsafe { &*bio.cast::<Bio>() };
    let Some(s) = b.rq_segs().nth(idx) else {
        return false;
    };
    if !frame_out.is_null() {
        // SAFETY: caller contract.
        unsafe { *frame_out = s.frame };
    }
    if !offset_out.is_null() {
        // SAFETY: caller contract.
        unsafe { *offset_out = s.offset };
    }
    if !len_out.is_null() {
        // SAFETY: caller contract.
        unsafe { *len_out = s.len };
    }
    true
}
export_symbol!(hk_bio_rq_seg);

/// Copy up to `cap` segments of `bio`'s merged request into `out` in a single
/// O(N) pass, returning the number of segments written.
///
/// # Safety
/// `bio` must be a live `*const HkBio` and `out` must be writable for `cap`
/// `HkBioSeg` entries (when `cap > 0`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_bio_rq_fill_segs(
    bio: *const HkBio,
    out: *mut HkBioSeg,
    cap: usize,
) -> usize {
    if bio.is_null() || out.is_null() || cap == 0 {
        return 0;
    }
    // SAFETY: caller guarantees `bio` is live and `out` is writable for `cap` entries.
    let b = unsafe { &*bio.cast::<Bio>() };
    // SAFETY: caller contract.
    let dst = unsafe { core::slice::from_raw_parts_mut(out, cap) };
    let mut n = 0usize;
    for s in b.rq_segs().take(cap) {
        dst[n] = HkBioSeg {
            frame: s.frame,
            offset: s.offset,
            len: s.len,
        };
        n += 1;
    }
    n
}
export_symbol!(hk_bio_rq_fill_segs);

/// Append a completed `bio` (with status already set via `hk_bio_set_status`)
/// onto `list` inside `HkMqOps::complete`.
///
/// # Safety
/// `list` must be the `*mut HkBioList` passed to `HkMqOps::complete`; `bio`
/// must be an owned `*mut HkBio` previously accepted by `HkMqOps::queue_rq`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_bio_list_push(list: *mut HkBioList, bio: *mut HkBio) {
    if list.is_null() || bio.is_null() {
        return;
    }
    // SAFETY: caller contract transfers ownership of `bio` into `list`.
    let b = unsafe { Box::from_raw(bio.cast::<Bio>()) };
    // SAFETY: caller contract.
    unsafe { &mut *list.cast::<BioList>() }.push(b);
}
export_symbol!(hk_bio_list_push);

struct ModMqOps {
    ops: HkMqOps,
}

// SAFETY: module warrants blk-mq hardware queue context is Send.
unsafe impl Send for ModMqOps {}

impl MqOps for ModMqOps {
    fn queue_rq(&mut self, bio: Box<Bio>) -> Queued {
        let raw = Box::into_raw(bio).cast::<HkBio>();
        let mut err = KernelError::Io.to_errno_neg();
        // SAFETY: `queue_rq` runs under the hctx IrqSpinlock; if it returns
        // STARTED it keeps `raw`, otherwise we reclaim ownership below.
        let rc = unsafe { (self.ops.queue_rq)(self.ops.ctx, raw, &raw mut err) };
        match rc {
            HK_MQ_STARTED => Queued::Started,
            HK_MQ_BUSY => {
                // SAFETY: driver returned BUSY and did not retain `raw`.
                Queued::Busy(unsafe { Box::from_raw(raw.cast::<Bio>()) })
            }
            HK_MQ_RESOURCE => {
                // SAFETY: driver returned RESOURCE and did not retain `raw`.
                Queued::Resource(unsafe { Box::from_raw(raw.cast::<Bio>()) })
            }
            _ => {
                // SAFETY: driver returned FAILED and did not retain `raw`.
                Queued::Failed(
                    unsafe { Box::from_raw(raw.cast::<Bio>()) },
                    errno_to_err(err),
                )
            }
        }
    }

    fn commit(&mut self) {
        // SAFETY: module callback contract.
        unsafe { (self.ops.commit)(self.ops.ctx) };
    }

    fn complete(&mut self, done: &mut BioList) {
        let list = core::ptr::from_mut(done).cast::<HkBioList>();
        // SAFETY: `list` is valid for the duration of this call.
        unsafe { (self.ops.complete)(self.ops.ctx, list) };
    }

    fn depth(&self) -> usize {
        self.ops.depth
    }

    fn into_any(self: Box<Self>) -> Box<dyn core::any::Any + Send> {
        self
    }
}

impl Drop for ModMqOps {
    fn drop(&mut self) {
        if let Some(f) = self.ops.drop_ctx {
            // SAFETY: module drop callback matches `ops.ctx`.
            unsafe { f(self.ops.ctx) };
        }
    }
}

/// Create a `BlkMq` from `nr_hw` interrupt hardware queues and `nr_poll` poll queues.
///
/// On failure, `drop_ctx` is invoked on every entry in `hw_ops` and `poll_ops`
/// before returning null.
///
/// # Safety
/// `hw_ops[..nr_hw]` and (if `nr_poll > 0`) `poll_ops[..nr_poll]` must be readable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_blkmq_create(
    hw_ops: *const HkMqOps,
    nr_hw: usize,
    poll_ops: *const HkMqOps,
    nr_poll: usize,
    err_out: *mut i32,
) -> *mut HkBlkMq {
    if hw_ops.is_null() || nr_hw == 0 || (nr_poll > 0 && poll_ops.is_null()) {
        // Clean up any valid entries so callers have uniform ownership semantics.
        if !hw_ops.is_null() {
            // SAFETY: caller contract.
            let slice = unsafe { core::slice::from_raw_parts(hw_ops, nr_hw) };
            for o in slice {
                if let Some(f) = o.drop_ctx {
                    // SAFETY: caller contract.
                    unsafe { f(o.ctx) };
                }
            }
        }
        if !poll_ops.is_null() && nr_poll > 0 {
            // SAFETY: caller contract.
            let slice = unsafe { core::slice::from_raw_parts(poll_ops, nr_poll) };
            for o in slice {
                if let Some(f) = o.drop_ctx {
                    // SAFETY: caller contract.
                    unsafe { f(o.ctx) };
                }
            }
        }
        set_err(err_out, KernelError::InvalidArgument);
        return core::ptr::null_mut();
    }
    // SAFETY: caller contract.
    let hw_slice = unsafe { core::slice::from_raw_parts(hw_ops, nr_hw) };
    let poll_slice = if nr_poll > 0 {
        // SAFETY: caller contract.
        unsafe { core::slice::from_raw_parts(poll_ops, nr_poll) }
    } else {
        &[]
    };

    let mut hw_vec = match KVec::try_with_capacity(nr_hw) {
        Ok(v) => v,
        Err(e) => {
            for o in hw_slice.iter().chain(poll_slice.iter()) {
                if let Some(f) = o.drop_ctx {
                    // SAFETY: caller contract.
                    unsafe { f(o.ctx) };
                }
            }
            set_err(err_out, e);
            return core::ptr::null_mut();
        }
    };
    let mut poll_vec = match KVec::try_with_capacity(nr_poll) {
        Ok(v) => v,
        Err(e) => {
            for o in hw_slice.iter().chain(poll_slice.iter()) {
                if let Some(f) = o.drop_ctx {
                    // SAFETY: caller contract.
                    unsafe { f(o.ctx) };
                }
            }
            set_err(err_out, e);
            return core::ptr::null_mut();
        }
    };

    let mut idx = 0usize;
    for o in hw_slice {
        match try_box(ModMqOps { ops: *o }) {
            Ok(b) => {
                let _ = hw_vec.try_push(b as Box<dyn MqOps>);
                idx += 1;
            }
            Err(e) => {
                // `hw_slice[idx]` was moved into `ModMqOps` and already dropped by `try_box`.
                for rem in hw_slice[idx + 1..].iter().chain(poll_slice.iter()) {
                    if let Some(f) = rem.drop_ctx {
                        // SAFETY: caller contract.
                        unsafe { f(rem.ctx) };
                    }
                }
                set_err(err_out, e);
                return core::ptr::null_mut();
            }
        }
    }
    let mut pidx = 0usize;
    for o in poll_slice {
        match try_box(ModMqOps { ops: *o }) {
            Ok(b) => {
                let _ = poll_vec.try_push(b as Box<dyn MqOps>);
                pidx += 1;
            }
            Err(e) => {
                // `poll_slice[pidx]` was moved into `ModMqOps` and already dropped by `try_box`.
                for rem in &poll_slice[pidx + 1..] {
                    if let Some(f) = rem.drop_ctx {
                        // SAFETY: caller contract.
                        unsafe { f(rem.ctx) };
                    }
                }
                set_err(err_out, e);
                return core::ptr::null_mut();
            }
        }
    }

    match BlkMq::with_polls(hw_vec.into_vec(), poll_vec.into_vec()) {
        Ok(a) => Arc::into_raw(a).cast_mut().cast::<HkBlkMq>(),
        Err(e) => {
            set_err(err_out, e);
            core::ptr::null_mut()
        }
    }
}
export_symbol!(hk_blkmq_create);

/// Reap completions on hardware queue `hctx_idx` (IRQ-safe).
///
/// # Safety
/// `mq` must be a valid pointer returned by `hk_blkmq_create`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_blkmq_complete(mq: *const HkBlkMq, hctx_idx: usize) {
    if mq.is_null() {
        return;
    }
    // SAFETY: caller contract.
    let m = unsafe { &*mq.cast::<BlkMq>() };
    if hctx_idx < m.nr_hw_queues() {
        m.complete(hctx_idx);
    }
}
export_symbol!(hk_blkmq_complete);

/// Reap completions on all hardware queues (INTx IRQ-safe).
///
/// # Safety
/// `mq` must be a valid pointer returned by `hk_blkmq_create`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_blkmq_poll_all(mq: *const HkBlkMq) {
    if mq.is_null() {
        return;
    }
    // SAFETY: caller contract.
    unsafe { &*mq.cast::<BlkMq>() }.poll();
}
export_symbol!(hk_blkmq_poll_all);

/// Detach and drop all `HkMqOps` queues from `mq` after `hk_disk_del` has drained I/O.
///
/// # Safety
/// `mq` must be a valid pointer returned by `hk_blkmq_create`; must be called in
/// thread context after draining.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_blkmq_release(mq: *const HkBlkMq) {
    if mq.is_null() {
        return;
    }
    // SAFETY: caller contract.
    let queues = unsafe { &*mq.cast::<BlkMq>() }.release();
    drop(queues);
}
export_symbol!(hk_blkmq_release);

/// Release the driver's `Arc<BlkMq>` handle returned by `hk_blkmq_create`.
///
/// # Safety
/// `mq` must be null or an owned pointer returned by `hk_blkmq_create`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_blkmq_free(mq: *mut HkBlkMq) {
    if !mq.is_null() {
        // SAFETY: caller contract.
        drop(unsafe { Arc::from_raw(mq.cast::<BlkMq>()) });
    }
}
export_symbol!(hk_blkmq_free);

struct ModMqDiskState {
    cbs: HkMqDiskCallbacks,
}

// SAFETY: module warrants disk callback context is Send + Sync.
unsafe impl Send for ModMqDiskState {}
// SAFETY: same as Send.
unsafe impl Sync for ModMqDiskState {}

impl Drop for ModMqDiskState {
    fn drop(&mut self) {
        if let Some(f) = self.cbs.drop_ctx {
            // SAFETY: module drop callback matches `cbs.ctx`.
            unsafe { f(self.cbs.ctx) };
        }
    }
}

fn mod_mq_disk_getgeo(disk: &Disk, geo: &mut HdGeometry) -> Result<(), KernelError> {
    let st = disk
        .private
        .get()
        .and_then(|p| p.downcast_ref::<ModMqDiskState>())
        .ok_or(KernelError::NotTty)?;
    let Some(f) = st.cbs.getgeo else {
        return Err(KernelError::NotTty);
    };
    let mut out = HkHdGeometry {
        heads: geo.heads,
        sectors: geo.sectors,
        cylinders: geo.cylinders,
        start: geo.start,
        ..HkHdGeometry::default()
    };
    // SAFETY: `out` is valid; `disk.private` keeps `cbs.ctx` alive.
    let rc = unsafe { f(st.cbs.ctx, &raw mut out) };
    if rc == 0 {
        geo.heads = out.heads;
        geo.sectors = out.sectors;
        geo.cylinders = out.cylinders;
        Ok(())
    } else {
        Err(errno_to_err(rc))
    }
}

fn mod_mq_disk_ioctl(disk: &Disk, from: BdevOpen, cmd: u32, arg: u64) -> Result<i64, KernelError> {
    let st = disk
        .private
        .get()
        .and_then(|p| p.downcast_ref::<ModMqDiskState>())
        .ok_or(KernelError::NotTty)?;
    let Some(f) = st.cbs.ioctl else {
        return Err(KernelError::NotTty);
    };
    let mut ret = 0i64;
    // SAFETY: `ret` is valid; `disk.private` keeps `cbs.ctx` alive.
    let rc = unsafe { f(st.cbs.ctx, from, cmd, arg, &raw mut ret) };
    if rc == 0 {
        Ok(ret)
    } else {
        Err(errno_to_err(rc))
    }
}

/// Allocate and publish a blk-mq `Disk` (`add_disk`).
///
/// On failure, if `cbs` is non-null, `cbs.drop_ctx(cbs.ctx)` is invoked before
/// returning null.
///
/// # Safety
/// `name[..name_len]`, `limits`, `mq` must be valid; `parent`, `owner`, `cbs` may be null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_disk_add_mq(
    major: u16,
    first_minor: u16,
    minors: u16,
    name: *const u8,
    name_len: usize,
    sectors: u64,
    limits: *const HkQueueLimits,
    cache: WriteCache,
    read_only: bool,
    parent: *const HkDevice,
    owner: *const HkModWeak,
    mq: *const HkBlkMq,
    cbs: *const HkMqDiskCallbacks,
    err_out: *mut i32,
) -> *mut HkDiskHandle {
    let mut cbs_guard = if cbs.is_null() {
        None
    } else {
        // SAFETY: caller contract.
        let c = unsafe { *cbs };
        Some((
            c,
            DropCtx {
                ptr: c.ctx,
                drop_fn: c.drop_ctx,
            },
        ))
    };
    if limits.is_null() || mq.is_null() {
        set_err(err_out, KernelError::InvalidArgument);
        return core::ptr::null_mut();
    }
    // SAFETY: caller contract.
    let dname = match unsafe { str_from_raw(name, name_len) } {
        Ok(s) => String::from(s),
        Err(e) => {
            set_err(err_out, e);
            return core::ptr::null_mut();
        }
    };
    // SAFETY: caller contract.
    let ql = queue_limits_from_abi(unsafe { *limits });
    // SAFETY: `mq` is a live `Arc<BlkMq>`; borrow and clone a new ref.
    let mq_borrow = core::mem::ManuallyDrop::new(unsafe { Arc::from_raw(mq.cast::<BlkMq>()) });
    let q = RequestQueue::new_mq_arc(Arc::clone(&mq_borrow), ql, cache);
    let disk = match Disk::new(major, first_minor, minors, dname, sectors, q, read_only) {
        Ok(d) => d,
        Err(e) => {
            set_err(err_out, e);
            return core::ptr::null_mut();
        }
    };
    // SAFETY: caller contract.
    if let Some(m) = unsafe { owner_upgrade(owner) } {
        disk.owner.call_once(|| m);
    }
    if let Some((c, mut guard)) = cbs_guard.take() {
        let has_getgeo = c.getgeo.is_some();
        let has_ioctl = c.ioctl.is_some();
        guard.disarm();
        match try_box(ModMqDiskState { cbs: c }) {
            Ok(priv_state) => {
                disk.private.call_once(|| priv_state);
                if has_getgeo {
                    disk.getgeo.call_once(|| mod_mq_disk_getgeo);
                }
                if has_ioctl {
                    disk.ioctl.call_once(|| mod_mq_disk_ioctl);
                }
            }
            Err(e) => {
                set_err(err_out, e);
                return core::ptr::null_mut();
            }
        }
    }
    let parent_guard = if parent.is_null() {
        None
    } else {
        // SAFETY: caller contract.
        Some(unsafe { device_arc_borrow(parent) })
    };
    let bdev = match add_disk(disk, parent_guard.as_deref()) {
        Ok(b) => b,
        Err(e) => {
            set_err(err_out, e);
            return core::ptr::null_mut();
        }
    };
    match try_box(ModDiskHandle { bdev: bdev.clone() }) {
        Ok(h) => Box::into_raw(h).cast::<HkDiskHandle>(),
        Err(e) => {
            crate::block::genhd::del_gendisk(&bdev.disk);
            set_err(err_out, e);
            core::ptr::null_mut()
        }
    }
}
export_symbol!(hk_disk_add_mq);

// ============================================================================
// 4. Opaque SkBuff, Network Device, and NAPI C-ABI
// ============================================================================

/// Allocate an `SkBuff` with `headroom` and `data_len` bytes of tailroom.
/// Returns null on OOM.
#[unsafe(no_mangle)]
pub extern "C" fn hk_skb_alloc(headroom: usize, data_len: usize, gfp_atomic: bool) -> *mut HkSkb {
    let gfp = if gfp_atomic { Gfp::ATOMIC } else { Gfp::KERNEL };
    match SkBuff::alloc(headroom, data_len, gfp) {
        Some(skb) => Box::into_raw(skb).cast::<HkSkb>(),
        None => core::ptr::null_mut(),
    }
}
export_symbol!(hk_skb_alloc);

/// Append `len` bytes to `skb` and return a writable pointer to the appended region,
/// or null if `skb` lacks sufficient tailroom.
///
/// # Safety
/// `skb` must be an exclusively owned `*mut HkSkb`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_skb_put(skb: *mut HkSkb, len: usize) -> *mut u8 {
    if skb.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: caller contract.
    let s = unsafe { &mut *skb.cast::<SkBuff>() };
    match s.put(len) {
        Some(slice) => slice.as_mut_ptr(),
        None => core::ptr::null_mut(),
    }
}
export_symbol!(hk_skb_put);

/// Return a pointer to the packet bytes of `skb`.
///
/// # Safety
/// `skb` must be a valid `*const HkSkb`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_skb_data(skb: *const HkSkb) -> *const u8 {
    if skb.is_null() {
        return core::ptr::null();
    }
    // SAFETY: caller contract.
    unsafe { &*skb.cast::<SkBuff>() }.data().as_ptr()
}
export_symbol!(hk_skb_data);

/// Return the packet length in bytes of `skb`.
///
/// # Safety
/// `skb` must be a valid `*const HkSkb`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_skb_len(skb: *const HkSkb) -> usize {
    if skb.is_null() {
        return 0;
    }
    // SAFETY: caller contract.
    unsafe { &*skb.cast::<SkBuff>() }.len()
}
export_symbol!(hk_skb_len);

/// Describe `skb`, handed to a driver's `xmit`, in `*out`.
///
/// # Safety
/// `skb` must be a valid `*const HkSkb`, `out` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_skb_tx_info(skb: *const HkSkb, out: *mut HkSkbTx) {
    // SAFETY: caller contract.
    let s = unsafe { &*skb.cast::<SkBuff>() };
    // SAFETY: caller contract.
    unsafe { out.write(skb_tx_info(s)) };
}
export_symbol!(hk_skb_tx_info);

fn skb_tx_info(s: &SkBuff) -> HkSkbTx {
    let mut t = HkSkbTx {
        len: s.len() as u32,
        headlen: s.headlen() as u32,
        nh_off: crate::net::ethernet::ETH_HLEN as u16,
        ..HkSkbTx::default()
    };
    if let Summed::Partial(off) = s.ip_summed
        && let Some(at) = s.csum_start()
    {
        (t.csum, t.csum_start, t.csum_offset) = (true, at as u16, off);
    }
    if s.gso.is_gso() {
        t.gso_type = match s.gso.ty {
            GsoType::Tcp4 => HK_GSO_TCP4,
            GsoType::UdpL4 => HK_GSO_UDP_L4,
            GsoType::None => HK_GSO_NONE,
        };
        (t.gso_size, t.gso_segs, t.gso_ecn) = (s.gso.size, s.gso.segs, s.gso.ecn);
    }
    t
}

/// The bytes of `skb`'s head, for writing: a head that a clone shares is
/// copied first (Linux skb_cow_head). Null without memory.
///
/// # Safety
/// `skb` must be an exclusively owned `*mut HkSkb`; the pointer is good
/// for `HkSkbTx::headlen` bytes until `skb` is used otherwise.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_skb_head_mut(skb: *mut HkSkb) -> *mut u8 {
    // SAFETY: caller contract.
    let s = unsafe { &mut *skb.cast::<SkBuff>() };
    s.head_mut()
        .map_or(core::ptr::null_mut(), |h| h.as_mut_ptr())
}
export_symbol!(hk_skb_head_mut);

/// Have the first `len` bytes of `skb` in its linear part (Linux
/// pskb_may_pull); false if it is shorter or without memory.
///
/// # Safety
/// `skb` must be an exclusively owned `*mut HkSkb`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_skb_may_pull(skb: *mut HkSkb, len: usize) -> bool {
    // SAFETY: caller contract.
    unsafe { &mut *skb.cast::<SkBuff>() }.may_pull(len)
}
export_symbol!(hk_skb_may_pull);

/// Make `skb` at least `len` bytes long, zeroes added (Linux
/// skb_put_padto, its frame being short enough to have no fragments);
/// false without memory.
///
/// # Safety
/// `skb` must be an exclusively owned `*mut HkSkb`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_skb_pad_to(skb: *mut HkSkb, len: usize) -> bool {
    // SAFETY: caller contract.
    let s = unsafe { &mut *skb.cast::<SkBuff>() };
    let n = len.saturating_sub(s.len());
    n == 0 || s.pad(n)
}
export_symbol!(hk_skb_pad_to);

/// Map all of `skb` for a device that addresses `dma_mask` to read: its
/// head, if it holds anything, and each fragment, in order, in
/// `out[..max]` (Linux dma_map_single of skb->data, skb_frag_dma_map).
/// Returns how many, or 0 with nothing mapped if one did not fit or could
/// not be mapped.
///
/// # Safety
/// `skb` must be an owned `*const HkSkb` that is neither changed nor
/// freed until `hk_skb_dma_unmap`; `out` holds `max` entries.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_skb_dma_map(
    skb: *const HkSkb,
    dma_mask: u64,
    out: *mut HkDmaSeg,
    max: usize,
) -> usize {
    // SAFETY: caller contract.
    let s = unsafe { &*skb.cast::<SkBuff>() };
    let mut n = 0;
    for p in s.view().pieces().filter(|p| !p.is_empty()) {
        // SAFETY: the piece belongs to `skb`, whose bytes the caller
        // leaves alone while they are mapped
        let a = unsafe {
            dma::dma_map_single_raw(dma_mask, p.as_ptr(), p.len(), DmaDirection::ToDevice)
        };
        let (Some(addr), true) = (a, n < max) else {
            if let Some(a) = a {
                dma::dma_unmap_single_raw(a, p.len(), DmaDirection::ToDevice);
            }
            // SAFETY: the first `n` entries were written below
            unsafe { hk_skb_dma_unmap(out, n) };
            return 0;
        };
        let seg = HkDmaSeg {
            addr,
            len: p.len() as u32,
            _pad: 0,
        };
        // SAFETY: n < max
        unsafe { out.add(n).write(seg) };
        n += 1;
    }
    n
}
export_symbol!(hk_skb_dma_map);

/// Undo `hk_skb_dma_map`.
///
/// # Safety
/// `segs[..n]` must be what one `hk_skb_dma_map` wrote, the device done
/// with it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_skb_dma_unmap(segs: *const HkDmaSeg, n: usize) {
    for i in 0..n {
        // SAFETY: caller contract.
        let s = unsafe { segs.add(i).read() };
        dma::dma_unmap_single_raw(s.addr, s.len as usize, DmaDirection::ToDevice);
    }
}
export_symbol!(hk_skb_dma_unmap);

/// Free an owned `SkBuff`.
///
/// # Safety
/// `skb` must be null or an owned `*mut HkSkb` (from `hk_skb_alloc` or `xmit`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_skb_free(skb: *mut HkSkb) {
    if !skb.is_null() {
        // SAFETY: caller contract.
        drop(unsafe { Box::from_raw(skb.cast::<SkBuff>()) });
    }
}
export_symbol!(hk_skb_free);

/// Deliver an owned received `SkBuff` to the network stack (`netif_receive_skb`),
/// attaching `dev` as `skb.dev`.
///
/// # Safety
/// `dev` must be a valid `*const HkNetDev`; `skb` must be an owned `*mut HkSkb`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_netif_receive_skb(dev: *const HkNetDev, skb: *mut HkSkb) {
    if skb.is_null() {
        return;
    }
    // SAFETY: caller transfers ownership of `skb`.
    let mut s = unsafe { Box::from_raw(skb.cast::<SkBuff>()) };
    if !dev.is_null() {
        // SAFETY: `dev` is a live `Arc<NetDevice>`; borrow and clone.
        let d = core::mem::ManuallyDrop::new(unsafe { Arc::from_raw(dev.cast::<NetDevice>()) });
        s.dev = Some(Arc::clone(&d));
    }
    netdev_core::netif_receive_skb(s);
}
export_symbol!(hk_netif_receive_skb);

struct ModNetDevOps {
    ops: HkNetDevOps,
    mac: [u8; 6],
}

// SAFETY: module warrants netdev ops context is Send + Sync.
unsafe impl Send for ModNetDevOps {}
// SAFETY: same as Send.
unsafe impl Sync for ModNetDevOps {}

impl Drop for ModNetDevOps {
    fn drop(&mut self) {
        if let Some(f) = self.ops.drop_ctx {
            // SAFETY: module drop callback matches `ops.ctx`.
            unsafe { f(self.ops.ctx) };
        }
    }
}

impl NetDeviceOps for ModNetDevOps {
    fn xmit(&self, mut skb: Box<SkBuff>) -> Result<(), KernelError> {
        // The driver keeps it until the device has sent it; unregister
        // waits for every reference to the device before that is stopped
        // (Linux skb->dev counts none)
        skb.dev = None;
        let raw = Box::into_raw(skb).cast::<HkSkb>();
        // SAFETY: transfers ownership of `raw` to module `xmit`, which frees it via `hk_skb_free`.
        let rc = unsafe { (self.ops.xmit)(self.ops.ctx, raw) };
        if rc == 0 {
            Ok(())
        } else {
            Err(errno_to_err(rc))
        }
    }

    fn mac_address(&self) -> [u8; 6] {
        self.mac
    }

    fn features(&self) -> u64 {
        use crate::net::features as f;
        const MAP: [(u64, u64); 6] = [
            (HK_NETIF_F_SG, f::SG),
            (HK_NETIF_F_HW_CSUM, f::HW_CSUM),
            (HK_NETIF_F_RXCSUM, f::RXCSUM),
            (HK_NETIF_F_TSO, f::TSO),
            (HK_NETIF_F_TSO_ECN, f::TSO_ECN),
            (HK_NETIF_F_GSO_UDP_L4, f::GSO_UDP_L4),
        ];
        MAP.iter()
            .filter(|(a, _)| self.ops.features & a != 0)
            .fold(0, |v, (_, b)| v | b)
    }

    fn fixed_features(&self) -> u64 {
        // No driver can be told to leave received checksums alone
        // (Linux ndo_set_features)
        crate::net::features::RXCSUM
    }

    fn mtu(&self) -> u32 {
        if self.ops.mtu != 0 {
            self.ops.mtu
        } else {
            1500
        }
    }

    fn max_mtu(&self) -> u32 {
        if self.ops.max_mtu != 0 {
            self.ops.max_mtu
        } else {
            self.mtu()
        }
    }

    fn open(&self, dev: &NetDevice) -> Result<(), KernelError> {
        let Some(f) = self.ops.open else {
            return Ok(());
        };
        // SAFETY: `dev` is live for the duration of `open`.
        let rc = unsafe { f(self.ops.ctx, core::ptr::from_ref(dev).cast::<HkNetDev>()) };
        if rc == 0 {
            Ok(())
        } else {
            Err(errno_to_err(rc))
        }
    }

    fn stop(&self, dev: &NetDevice) -> Result<(), KernelError> {
        let Some(f) = self.ops.stop else {
            return Ok(());
        };
        // SAFETY: `dev` is live for the duration of `stop`.
        let rc = unsafe { f(self.ops.ctx, core::ptr::from_ref(dev).cast::<HkNetDev>()) };
        if rc == 0 {
            Ok(())
        } else {
            Err(errno_to_err(rc))
        }
    }

    fn set_rx_mode(&self, mode: &crate::net::dev_addr::RxMode<'_>) {
        let Some(f) = self.ops.set_rx_mode else {
            return;
        };
        let raw = HkRxMode {
            uc: mode.uc.as_ptr(),
            uc_count: mode.uc.len(),
            mc: mode.mc.as_ptr(),
            mc_count: mode.mc.len(),
            promisc: mode.promisc,
            allmulti: mode.allmulti,
        };
        // SAFETY: module callback contract; `raw` and the lists in it are
        // live for the call.
        unsafe { f(self.ops.ctx, &raw const raw) };
    }

    fn unicast_filter(&self) -> bool {
        self.ops.unicast_filter
    }

    fn ethtool_info(&self) -> EthtoolInfo {
        let Some(f) = self.ops.ethtool_info else {
            return EthtoolInfo::default();
        };
        let mut raw = HkEthtoolInfo {
            driver: [0; HK_ETH_GSTRING_LEN],
            driver_len: 0,
            has_driver: false,
            has_link_settings: false,
            duplex: crate::net::ethtool::DUPLEX_UNKNOWN,
            port: crate::net::ethtool::PORT_OTHER,
            autoneg: crate::net::ethtool::AUTONEG_DISABLE,
            has_ring: false,
            has_channels: false,
            speed: crate::net::ethtool::SPEED_UNKNOWN,
            supported: 0,
            advertising: 0,
            ring: HkEthtoolRing::default(),
            channels: HkEthtoolChannels::default(),
            has_msglevel: false,
            msglevel: 0,
        };
        // SAFETY: `raw` is a valid writable `HkEthtoolInfo`.
        unsafe { f(self.ops.ctx, &raw mut raw) };
        let driver = if raw.has_driver {
            let n = usize::from(raw.driver_len).min(HK_ETH_GSTRING_LEN);
            core::str::from_utf8(&raw.driver[..n])
                .ok()
                .map(DriverName::new)
        } else {
            None
        };
        EthtoolInfo {
            has_stats: driver.is_some(),
            driver,
            has_link: true,
            msglevel: raw.has_msglevel.then_some(raw.msglevel),
            has_link_settings: raw.has_link_settings,
            speed: raw.speed,
            duplex: raw.duplex,
            port: raw.port,
            autoneg: raw.autoneg,
            supported: raw.supported,
            advertising: raw.advertising,
            ring: raw.has_ring.then_some(EthtoolRing {
                rx_max_pending: raw.ring.rx_max_pending,
                tx_max_pending: raw.ring.tx_max_pending,
                rx_pending: raw.ring.rx_pending,
                tx_pending: raw.ring.tx_pending,
            }),
            channels: raw.has_channels.then_some(EthtoolChannels {
                max_rx: raw.channels.max_rx,
                max_tx: raw.channels.max_tx,
                max_other: raw.channels.max_other,
                max_combined: raw.channels.max_combined,
                rx_count: raw.channels.rx_count,
                tx_count: raw.channels.tx_count,
                other_count: raw.channels.other_count,
                combined_count: raw.channels.combined_count,
            }),
            set: SetOps {
                link: self.ops.set_link.is_some(),
                ring: self.ops.set_ring.is_some(),
                channels: self.ops.set_channels.is_some(),
            },
        }
    }

    fn ethtool_set(&self, set: &EthtoolSet) -> Result<(), KernelError> {
        let ctx = self.ops.ctx;
        // SAFETY: module callback contract, under RTNL.
        let r = unsafe {
            match *set {
                EthtoolSet::Link { speed, duplex } => {
                    self.ops.set_link.map(|f| f(ctx, speed, duplex))
                }
                EthtoolSet::Ring(r) => self
                    .ops
                    .set_ring
                    .map(|f| f(ctx, r.rx_pending, r.tx_pending)),
                // Drivers have pairs only (Linux virtnet_set_channels)
                EthtoolSet::Channels(c) if c.rx_count | c.tx_count | c.other_count != 0 => {
                    return Err(KernelError::InvalidArgument);
                }
                EthtoolSet::Channels(c) => self.ops.set_channels.map(|f| f(ctx, c.combined_count)),
            }
        };
        match r.ok_or(KernelError::OperationNotSupported)? {
            0 => Ok(()),
            e => Err(errno_to_err(e)),
        }
    }
}

/// Allocate and register an Ethernet `NetDevice` in `init_net_ns`.
///
/// If `ops.post_alloc` is set, it is invoked with the allocated `*const HkNetDev`
/// after `parent` is attached and before `register_netdev` publishes the interface,
/// allowing the driver to capture a `HkNetDevWeak` before `open()`/`xmit()` can run.
///
/// `mac_random`: the address is made up, not the hardware's (Linux
/// NET_ADDR_RANDOM).
///
/// On failure, `ops.drop_ctx(ops.ctx)` is invoked before returning null.
///
/// # Safety
/// `template[..template_len]`, `mac` (6 bytes), and `ops` must be valid; `parent` may be null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_netdev_register(
    template: *const u8,
    template_len: usize,
    mac: *const u8,
    mac_random: bool,
    parent: *const HkDevice,
    init_carrier_off: bool,
    ops: *const HkNetDevOps,
    err_out: *mut i32,
) -> *mut HkNetDev {
    if ops.is_null() {
        set_err(err_out, KernelError::InvalidArgument);
        return core::ptr::null_mut();
    }
    // SAFETY: caller contract.
    let ops_val = unsafe { *ops };
    let mut ctx_guard = DropCtx {
        ptr: ops_val.ctx,
        drop_fn: ops_val.drop_ctx,
    };
    if mac.is_null() {
        set_err(err_out, KernelError::InvalidArgument);
        return core::ptr::null_mut();
    }
    // SAFETY: caller contract.
    let tmpl = match unsafe { str_from_raw(template, template_len) } {
        Ok(s) => s,
        Err(e) => {
            set_err(err_out, e);
            return core::ptr::null_mut();
        }
    };
    let mut mac_arr = [0u8; 6];
    // SAFETY: caller contract (`mac` points to 6 readable bytes).
    unsafe { core::ptr::copy_nonoverlapping(mac, mac_arr.as_mut_ptr(), 6) };
    ctx_guard.disarm();
    let mod_ops = match try_arc(ModNetDevOps {
        ops: ops_val,
        mac: mac_arr,
    }) {
        Ok(a) => a,
        Err(e) => {
            set_err(err_out, e);
            return core::ptr::null_mut();
        }
    };
    let (rtnl, dev) = crate::net::alloc_netdev(tmpl, mac_arr, LinkInfo::ETHER, mod_ops);
    if mac_random {
        dev.store_mac(&mac_arr, crate::net::device::addr_assign::RANDOM);
    }
    if !parent.is_null() {
        // SAFETY: caller contract.
        let p = unsafe { device_arc_borrow(parent) };
        dev.parent.call_once(|| Arc::clone(&p));
    }
    if init_carrier_off {
        dev.init_carrier_off();
    }
    if let Some(post) = ops_val.post_alloc {
        // SAFETY: `dev` is a live `Arc<NetDevice>` for the duration of `post_alloc`.
        let rc = unsafe { post(ops_val.ctx, Arc::as_ptr(&dev).cast::<HkNetDev>()) };
        if rc != 0 {
            // Release RTNL before `dev` drops so `ops.drop_ctx` never runs
            // while holding global RTNL.
            drop(rtnl);
            drop(dev);
            set_err(err_out, errno_to_err(rc));
            return core::ptr::null_mut();
        }
    }
    if let Err(e) = NetDevice::init_restart(&dev) {
        drop(rtnl);
        drop(dev);
        set_err(err_out, e);
        return core::ptr::null_mut();
    }
    let out = Arc::clone(&dev);
    crate::net::register_netdev(rtnl, dev);
    Arc::into_raw(out).cast_mut().cast::<HkNetDev>()
}
export_symbol!(hk_netdev_register);

/// Unregister `dev` (`unregister_netdev`, synchronously waiting for all other
/// references to drain) and release the caller's `Arc<NetDevice>`.
///
/// # Safety
/// `dev` must be null or an owned pointer returned by `hk_netdev_register`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_netdev_unregister(dev: *mut HkNetDev) {
    if dev.is_null() {
        return;
    }
    // SAFETY: caller transfers ownership of the registration's `Arc<NetDevice>`.
    let d = unsafe { Arc::from_raw(dev.cast::<NetDevice>()) };
    crate::net::unregister_netdev(&d);
    drop(d);
}
export_symbol!(hk_netdev_unregister);

/// Create a weak reference (`Box<Weak<NetDevice>>`) from a borrowed `*const HkNetDev`.
///
/// # Safety
/// `dev` must be a live `*const HkNetDev` owned by an `Arc<NetDevice>`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_netdev_downgrade(dev: *const HkNetDev) -> *mut HkNetDevWeak {
    if dev.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: `dev` is a live `Arc<NetDevice>`.
    let d = core::mem::ManuallyDrop::new(unsafe { Arc::from_raw(dev.cast::<NetDevice>()) });
    match try_box(Arc::downgrade(&d)) {
        Ok(b) => Box::into_raw(b).cast::<HkNetDevWeak>(),
        Err(_) => core::ptr::null_mut(),
    }
}
export_symbol!(hk_netdev_downgrade);

/// Upgrade a `HkNetDevWeak` to a strong `*mut HkNetDev` (must be released with
/// `hk_netdev_put`). Returns null if the device has been unregistered.
///
/// # Safety
/// `weak` must be null or a valid pointer from `hk_netdev_downgrade`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_netdev_weak_upgrade(weak: *const HkNetDevWeak) -> *mut HkNetDev {
    if weak.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: caller contract.
    match unsafe { &*weak.cast::<Weak<NetDevice>>() }.upgrade() {
        Some(a) => Arc::into_raw(a).cast_mut().cast::<HkNetDev>(),
        None => core::ptr::null_mut(),
    }
}
export_symbol!(hk_netdev_weak_upgrade);

/// Drop a strong `*mut HkNetDev` obtained from `hk_netdev_weak_upgrade`.
///
/// # Safety
/// `dev` must be null or an owned pointer returned by `hk_netdev_weak_upgrade`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_netdev_put(dev: *mut HkNetDev) {
    if !dev.is_null() {
        // SAFETY: caller contract.
        drop(unsafe { Arc::from_raw(dev.cast::<NetDevice>()) });
    }
}
export_symbol!(hk_netdev_put);

/// Free a `HkNetDevWeak` returned by `hk_netdev_downgrade`.
///
/// # Safety
/// `weak` must be null or an owned pointer from `hk_netdev_downgrade`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_netdev_weak_free(weak: *mut HkNetDevWeak) {
    if !weak.is_null() {
        // SAFETY: caller contract.
        drop(unsafe { Box::from_raw(weak.cast::<Weak<NetDevice>>()) });
    }
}
export_symbol!(hk_netdev_weak_free);

/// Copy the interface name of `dev` into `(buf, cap)`, returning its full length.
///
/// # Safety
/// `dev` must be a valid `*const HkNetDev`; `buf` must be writable for `cap` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_netdev_name(dev: *const HkNetDev, buf: *mut u8, cap: usize) -> usize {
    if dev.is_null() {
        return 0;
    }
    // SAFETY: caller contract.
    let name = unsafe { &*dev.cast::<NetDevice>() }.name();
    // SAFETY: caller contract.
    unsafe { copy_str_out(&name, buf, cap) }
}
export_symbol!(hk_netdev_name);

/// Return `dev.carrier_ok()`.
///
/// # Safety
/// `dev` must be a valid `*const HkNetDev`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_netdev_carrier_ok(dev: *const HkNetDev) -> bool {
    if dev.is_null() {
        return false;
    }
    // SAFETY: caller contract.
    unsafe { &*dev.cast::<NetDevice>() }.carrier_ok()
}
export_symbol!(hk_netdev_carrier_ok);

/// Signal carrier on (`netif_carrier_on`).
///
/// # Safety
/// `dev` must be a valid `*const HkNetDev`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_netdev_carrier_on(dev: *const HkNetDev) {
    if !dev.is_null() {
        // SAFETY: caller contract.
        unsafe { &*dev.cast::<NetDevice>() }.netif_carrier_on();
    }
}
export_symbol!(hk_netdev_carrier_on);

/// Signal carrier off (`netif_carrier_off`).
///
/// # Safety
/// `dev` must be a valid `*const HkNetDev`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_netdev_carrier_off(dev: *const HkNetDev) {
    if !dev.is_null() {
        // SAFETY: caller contract.
        unsafe { &*dev.cast::<NetDevice>() }.netif_carrier_off();
    }
}
export_symbol!(hk_netdev_carrier_off);

/// Return `dev.netif_running()`.
///
/// # Safety
/// `dev` must be a valid `*const HkNetDev`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_netdev_running(dev: *const HkNetDev) -> bool {
    if dev.is_null() {
        return false;
    }
    // SAFETY: caller contract.
    unsafe { &*dev.cast::<NetDevice>() }.netif_running()
}
export_symbol!(hk_netdev_running);

/// Have `dev` stopped and opened again under RTNL, if it is still up by
/// then: the driver's `stop`, `open` and `set_rx_mode` run from a work
/// item. For a driver whose device lost its link with frames in its ring
/// (Linux e1000_reset_task). May not be called from an interrupt.
///
/// # Safety
/// `dev` must be a valid `*const HkNetDev`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_netdev_restart(dev: *const HkNetDev) {
    if !dev.is_null() {
        // SAFETY: caller contract.
        unsafe { &*dev.cast::<NetDevice>() }.schedule_restart();
    }
}
export_symbol!(hk_netdev_restart);

/// Account a received packet of `len` bytes on `dev.stats`.
///
/// # Safety
/// `dev` must be a valid `*const HkNetDev`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_netdev_rx_packet(dev: *const HkNetDev, len: usize) {
    if !dev.is_null() {
        // SAFETY: caller contract.
        unsafe { &*dev.cast::<NetDevice>() }.stats.rx_packet(len);
    }
}
export_symbol!(hk_netdev_rx_packet);

/// Account `packets` sent packets with `bytes` in all on `dev.stats`.
///
/// # Safety
/// `dev` must be a valid `*const HkNetDev`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_netdev_tx_sent(dev: *const HkNetDev, packets: u64, bytes: u64) {
    if !dev.is_null() {
        // SAFETY: caller contract.
        unsafe { &*dev.cast::<NetDevice>() }
            .stats
            .tx_sent(packets, bytes);
    }
}
export_symbol!(hk_netdev_tx_sent);

/// Increment `dev.stats.multicast`.
///
/// # Safety
/// `dev` must be a valid `*const HkNetDev`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_netdev_inc_multicast(dev: *const HkNetDev) {
    if !dev.is_null() {
        // SAFETY: caller contract.
        unsafe { &*dev.cast::<NetDevice>() }.stats.inc_multicast();
    }
}
export_symbol!(hk_netdev_inc_multicast);

/// Increment `dev.stats.rx_errors`.
///
/// # Safety
/// `dev` must be a valid `*const HkNetDev`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_netdev_inc_rx_errors(dev: *const HkNetDev) {
    if !dev.is_null() {
        // SAFETY: caller contract.
        unsafe { &*dev.cast::<NetDevice>() }.stats.inc_rx_errors();
    }
}
export_symbol!(hk_netdev_inc_rx_errors);

/// Increment `dev.stats.rx_dropped`.
///
/// # Safety
/// `dev` must be a valid `*const HkNetDev`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_netdev_inc_rx_dropped(dev: *const HkNetDev) {
    if !dev.is_null() {
        // SAFETY: caller contract.
        unsafe { &*dev.cast::<NetDevice>() }.stats.inc_rx_dropped();
    }
}
export_symbol!(hk_netdev_inc_rx_dropped);

struct ModNapiPoller {
    poll_fn: unsafe extern "C" fn(*mut c_void, usize) -> usize,
    ctx: DropCtx,
}

impl NapiPoll for ModNapiPoller {
    fn poll(&self, _napi: &Napi, budget: usize) -> usize {
        // SAFETY: module poll callback contract (softnet thread context).
        unsafe { (self.poll_fn)(self.ctx.as_ptr(), budget) }
    }
}

struct ModNapiHandle {
    napi: Arc<Napi>,
    _poller: Arc<dyn NapiPoll>,
}

/// Create a NAPI polling context attached to `poll_fn(ctx, budget)`.
///
/// On failure, `drop_ctx(ctx)` is invoked before returning null.
///
/// # Safety
/// `poll_fn` must be sound while the NAPI handle is enabled.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_napi_create(
    weight: usize,
    poll_fn: unsafe extern "C" fn(*mut c_void, usize) -> usize,
    ctx: *mut c_void,
    drop_ctx: Option<unsafe extern "C" fn(*mut c_void)>,
    err_out: *mut i32,
) -> *mut HkNapi {
    let mut ctx_guard = DropCtx {
        ptr: ctx,
        drop_fn: drop_ctx,
    };
    ctx_guard.disarm();
    let poller: Arc<dyn NapiPoll> = match try_arc(ModNapiPoller {
        poll_fn,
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
    let napi = Napi::new(weight);
    let weak = Arc::downgrade(&poller);
    netif_napi_add(&napi, weak);
    match try_box(ModNapiHandle {
        napi,
        _poller: poller,
    }) {
        Ok(b) => Box::into_raw(b).cast::<HkNapi>(),
        Err(e) => {
            set_err(err_out, e);
            core::ptr::null_mut()
        }
    }
}
export_symbol!(hk_napi_create);

/// Enable `napi` (`napi_enable`).
///
/// # Safety
/// `napi` must be a valid pointer returned by `hk_napi_create`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_napi_enable(napi: *const HkNapi) {
    if !napi.is_null() {
        // SAFETY: caller contract.
        let h = unsafe { &*napi.cast::<ModNapiHandle>() };
        napi_enable(&h.napi);
    }
}
export_symbol!(hk_napi_enable);

/// Disable `napi` (`napi_disable`; sleeps until any running poll completes).
///
/// # Safety
/// `napi` must be a valid pointer returned by `hk_napi_create`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_napi_disable(napi: *const HkNapi) {
    if !napi.is_null() {
        // SAFETY: caller contract.
        let h = unsafe { &*napi.cast::<ModNapiHandle>() };
        napi_disable(&h.napi);
    }
}
export_symbol!(hk_napi_disable);

/// Schedule `napi` for polling on this CPU's softnet thread (IRQ-safe).
///
/// # Safety
/// `napi` must be a valid pointer returned by `hk_napi_create`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_napi_schedule(napi: *const HkNapi) {
    if !napi.is_null() {
        // SAFETY: caller contract.
        let h = unsafe { &*napi.cast::<ModNapiHandle>() };
        napi_schedule(&h.napi);
    }
}
export_symbol!(hk_napi_schedule);

/// Complete a NAPI poll from inside `poll_fn` (`napi_complete_done`).
///
/// # Safety
/// `napi` must be a valid pointer returned by `hk_napi_create`, called while
/// `poll_fn` is executing.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_napi_complete_done(napi: *const HkNapi, work_done: usize) -> bool {
    if napi.is_null() {
        return false;
    }
    // SAFETY: caller contract.
    let h = unsafe { &*napi.cast::<ModNapiHandle>() };
    napi_complete_done(&h.napi, work_done)
}
export_symbol!(hk_napi_complete_done);

/// Return the number of polls executed on `napi`.
///
/// # Safety
/// `napi` must be a valid pointer returned by `hk_napi_create`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_napi_polls(napi: *const HkNapi) -> u64 {
    if napi.is_null() {
        return 0;
    }
    // SAFETY: caller contract.
    unsafe { &*napi.cast::<ModNapiHandle>() }.napi.polls()
}
export_symbol!(hk_napi_polls);

/// Destroy a disabled NAPI handle (`netif_napi_del` + drop poller/ctx).
///
/// # Safety
/// `napi` must be null or an owned pointer from `hk_napi_create` that has been
/// disabled via `hk_napi_disable`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_napi_destroy(napi: *mut HkNapi) {
    if !napi.is_null() {
        // SAFETY: caller contract.
        let h = unsafe { Box::from_raw(napi.cast::<ModNapiHandle>()) };
        netif_napi_del(&h.napi);
        drop(h);
    }
}
export_symbol!(hk_napi_destroy);

// ============================================================================
// 5. x86 I/O ports (`atkbd.ko`, `pcspkr.ko`)
// ============================================================================

/// Read one byte from x86 I/O port `port` (returns `0xff` on non-x86).
#[unsafe(no_mangle)]
pub extern "C" fn hk_ioport_inb(port: u16) -> u8 {
    crate::arch::ioport_inb(port)
}
export_symbol!(hk_ioport_inb);

/// Write one byte to x86 I/O port `port` (no-op on non-x86).
#[unsafe(no_mangle)]
pub extern "C" fn hk_ioport_outb(port: u16, val: u8) {
    crate::arch::ioport_outb(port, val);
}
export_symbol!(hk_ioport_outb);

/// Fill `buf[..len]` with cryptographically random bytes from the kernel CSPRNG
/// (Linux `get_random_bytes`).
///
/// # Safety
/// `buf` must be writable for `len` bytes when `len > 0`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_get_random_bytes(buf: *mut u8, len: usize) {
    if buf.is_null() || len == 0 {
        return;
    }
    // SAFETY: caller guarantees `buf[..len]` is valid writable memory.
    let slice = unsafe { core::slice::from_raw_parts_mut(buf, len) };
    let _ = crate::random::get_random_bytes(slice, 0);
}
export_symbol!(hk_get_random_bytes);

// ============================================================================
// 6. Input device C-ABI (`usbhid.ko`, `virtio_input.ko`, `atkbd.ko`, `pcspkr.ko`)
// ============================================================================

struct ModInputDevOps {
    ops: crate::sync::IrqSpinlock<Option<HkInputDevOps>>,
}

// SAFETY: module warrants input ops context is Send + Sync.
unsafe impl Send for ModInputDevOps {}
// SAFETY: same as Send.
unsafe impl Sync for ModInputDevOps {}

impl ModInputDevOps {
    fn new(ops: HkInputDevOps) -> Self {
        Self {
            ops: crate::sync::IrqSpinlock::new(Some(ops)),
        }
    }

    /// Synchronously detach module callbacks and run `drop_ctx` while the `.ko`
    /// is still live. Caller must invoke after `input_unregister_device(dev)`.
    fn detach(&self, dev: &InputDev) {
        let old = {
            let _m = dev.mutex.lock();
            let _e = dev.event_lock.lock();
            self.ops.lock().take()
        };
        if let Some(o) = old
            && let Some(f) = o.drop_ctx
        {
            // SAFETY: matches `o.ctx`; serialized past all `open`/`close`/`event` calls.
            unsafe { f(o.ctx) };
        }
    }
}

impl InputDevOps for ModInputDevOps {
    fn event(&self, _dev: &InputDev, type_: u16, code: u16, value: i32) -> Result<(), KernelError> {
        // Serialized with `detach()` via `dev.event_lock`; drop `self.ops` before
        // invoking the module callback so `ModInputDevOps.ops` stays a leaf lock.
        let cb = self.ops.lock().and_then(|o| o.event.map(|f| (o.ctx, f)));
        let Some((ctx, f)) = cb else {
            return Ok(());
        };
        // SAFETY: runs under `InputDev.event_lock`; module warrants callback is IRQ-safe.
        let rc = unsafe { f(ctx, type_, code, value) };
        if rc == 0 {
            Ok(())
        } else {
            Err(errno_to_err(rc))
        }
    }

    fn open(&self, _dev: &InputDev) -> Result<(), KernelError> {
        // Serialized with `detach()` via `dev.mutex`.
        let cb = self.ops.lock().and_then(|o| o.open.map(|f| (o.ctx, f)));
        let Some((ctx, f)) = cb else {
            return Ok(());
        };
        // SAFETY: runs under `InputDev.mutex`; module callback contract.
        let rc = unsafe { f(ctx) };
        if rc == 0 {
            Ok(())
        } else {
            Err(errno_to_err(rc))
        }
    }

    fn close(&self, _dev: &InputDev) {
        // Serialized with `detach()` via `dev.mutex`.
        let cb = self.ops.lock().and_then(|o| o.close.map(|f| (o.ctx, f)));
        if let Some((ctx, f)) = cb {
            // SAFETY: runs under `InputDev.mutex`; module callback contract.
            unsafe { f(ctx) };
        }
    }
}

impl Drop for ModInputDevOps {
    fn drop(&mut self) {
        let old = self.ops.lock().take();
        if let Some(o) = old
            && let Some(f) = o.drop_ctx
        {
            // SAFETY: only reached before `detach()` (builder error/abort path while `.ko` is live).
            unsafe { f(o.ctx) };
        }
    }
}

struct ModInputBuilder {
    cfg: InputDevConfig,
    mod_ops: Option<Arc<ModInputDevOps>>,
}

struct ModInputHandle {
    dev: Arc<InputDev>,
    mod_ops: Option<Arc<ModInputDevOps>>,
    /// Serializes unregister + `ops.detach()` so concurrent `hk_input_unregister`
    /// waits until teardown finishes instead of returning early while `drop_ctx`
    /// is still running.
    unregistered: crate::sync::Mutex<bool>,
}

/// Allocate an input device configuration builder before registration.
///
/// # Safety
/// `name[..name_len]`, `phys[..phys_len]`, and `uniq[..uniq_len]` must be valid UTF-8
/// when non-empty; `id` must be valid or null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_input_builder_new(
    name: *const u8,
    name_len: usize,
    phys: *const u8,
    phys_len: usize,
    uniq: *const u8,
    uniq_len: usize,
    id: *const HkInputId,
    err_out: *mut i32,
) -> *mut HkInputBuilder {
    // SAFETY: caller contract.
    let name_str = match unsafe { str_from_raw(name, name_len) } {
        Ok(s) => s,
        Err(e) => {
            set_err(err_out, e);
            return core::ptr::null_mut();
        }
    };
    let phys_str = if phys_len == 0 {
        ""
    } else {
        // SAFETY: caller contract.
        match unsafe { str_from_raw(phys, phys_len) } {
            Ok(s) => s,
            Err(e) => {
                set_err(err_out, e);
                return core::ptr::null_mut();
            }
        }
    };
    let uniq_str = if uniq_len == 0 {
        ""
    } else {
        // SAFETY: caller contract.
        match unsafe { str_from_raw(uniq, uniq_len) } {
            Ok(s) => s,
            Err(e) => {
                set_err(err_out, e);
                return core::ptr::null_mut();
            }
        }
    };
    let mut name_owned = String::new();
    if name_owned.try_reserve(name_str.len()).is_err() {
        set_err(err_out, KernelError::OutOfMemory);
        return core::ptr::null_mut();
    }
    name_owned.push_str(name_str);

    let mut phys_owned = String::new();
    if phys_owned.try_reserve(phys_str.len()).is_err() {
        set_err(err_out, KernelError::OutOfMemory);
        return core::ptr::null_mut();
    }
    phys_owned.push_str(phys_str);

    let mut uniq_owned = String::new();
    if uniq_owned.try_reserve(uniq_str.len()).is_err() {
        set_err(err_out, KernelError::OutOfMemory);
        return core::ptr::null_mut();
    }
    uniq_owned.push_str(uniq_str);

    let dev_id = if id.is_null() {
        InputId::default()
    } else {
        // SAFETY: caller contract.
        let i = unsafe { *id };
        InputId {
            bustype: i.bustype,
            vendor: i.vendor,
            product: i.product,
            version: i.version,
        }
    };
    let builder = ModInputBuilder {
        cfg: InputDevConfig {
            name: name_owned,
            phys: phys_owned,
            uniq: uniq_owned,
            id: dev_id,
            ..InputDevConfig::default()
        },
        mod_ops: None,
    };
    match try_box(builder) {
        Ok(b) => Box::into_raw(b).cast::<HkInputBuilder>(),
        Err(e) => {
            set_err(err_out, e);
            core::ptr::null_mut()
        }
    }
}
export_symbol!(hk_input_builder_new);

/// Set capability bit `bit` in bitmap `kind` (`HK_INPUT_BIT_*`) on `builder`.
///
/// # Safety
/// `builder` must be an exclusively owned pointer returned by `hk_input_builder_new`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_input_builder_set_bit(
    builder: *mut HkInputBuilder,
    kind: u32,
    bit: u16,
) {
    if builder.is_null() {
        return;
    }
    // SAFETY: caller contract.
    let cfg = &mut unsafe { &mut *builder.cast::<ModInputBuilder>() }.cfg;
    let b = usize::from(bit);
    match kind {
        HK_INPUT_BIT_EV => cfg.caps.evbit.set(b),
        HK_INPUT_BIT_KEY => cfg.caps.keybit.set(b),
        HK_INPUT_BIT_REL => cfg.caps.relbit.set(b),
        HK_INPUT_BIT_ABS => cfg.caps.absbit.set(b),
        HK_INPUT_BIT_MSC => cfg.caps.mscbit.set(b),
        HK_INPUT_BIT_LED => cfg.caps.ledbit.set(b),
        HK_INPUT_BIT_SND => cfg.caps.sndbit.set(b),
        HK_INPUT_BIT_SW => cfg.caps.swbit.set(b),
        HK_INPUT_BIT_PROP => cfg.caps.propbit.set(b),
        _ => {}
    }
}
export_symbol!(hk_input_builder_set_bit);

/// Configure absolute axis `axis` parameters on `builder`.
///
/// # Safety
/// `builder` and `info` must be valid pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_input_builder_set_abs(
    builder: *mut HkInputBuilder,
    axis: u16,
    info: *const HkInputAbsInfo,
) {
    if builder.is_null() || info.is_null() || usize::from(axis) >= ABS_CNT {
        return;
    }
    // SAFETY: caller contract.
    let cfg = &mut unsafe { &mut *builder.cast::<ModInputBuilder>() }.cfg;
    // SAFETY: caller contract.
    let i = unsafe { *info };
    if cfg.absinfo.is_none() {
        let Ok(b) = alloc_absinfo_box() else {
            return;
        };
        cfg.absinfo = Some(b);
    }
    if let Some(ref mut arr) = cfg.absinfo {
        arr[usize::from(axis)] = InputAbsInfo {
            value: i.value,
            minimum: i.minimum,
            maximum: i.maximum,
            fuzz: i.fuzz,
            flat: i.flat,
            resolution: i.resolution,
        };
    }
}
export_symbol!(hk_input_builder_set_abs);

/// Copy a scancode-to-keycode lookup table (`map[..len]`) into `builder`.
///
/// # Safety
/// `builder` must be valid; `map[..len]` must be readable when `len > 0`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_input_builder_set_keymap(
    builder: *mut HkInputBuilder,
    map: *const u16,
    len: usize,
) -> i32 {
    if builder.is_null() || (len > 0 && map.is_null()) {
        return KernelError::InvalidArgument.to_errno_neg();
    }
    // SAFETY: caller contract.
    let cfg = &mut unsafe { &mut *builder.cast::<ModInputBuilder>() }.cfg;
    let mut v = alloc::vec::Vec::new();
    if v.try_reserve_exact(len).is_err() {
        return KernelError::OutOfMemory.to_errno_neg();
    }
    if len > 0 {
        // SAFETY: caller contract.
        v.extend_from_slice(unsafe { core::slice::from_raw_parts(map, len) });
    }
    cfg.keycode_map = v;
    0
}
export_symbol!(hk_input_builder_set_keymap);

/// Attach driver callbacks (`ops`) to `builder`.
///
/// Unconditionally takes ownership of `ops.ctx` (invoking `ops.drop_ctx` on error).
///
/// # Safety
/// `builder` and `ops` must be valid pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_input_builder_set_ops(
    builder: *mut HkInputBuilder,
    ops: *const HkInputDevOps,
) -> i32 {
    if ops.is_null() {
        return KernelError::InvalidArgument.to_errno_neg();
    }
    // SAFETY: caller contract.
    let o = unsafe { *ops };
    let wrapped = ModInputDevOps::new(o);
    if builder.is_null() {
        drop(wrapped);
        return KernelError::InvalidArgument.to_errno_neg();
    }
    let concrete = match try_arc(wrapped) {
        Ok(a) => a,
        Err(e) => return e.to_errno_neg(),
    };
    let dyn_ops: Arc<dyn InputDevOps> = Arc::clone(&concrete) as Arc<dyn InputDevOps>;
    // SAFETY: caller contract.
    let b = unsafe { &mut *builder.cast::<ModInputBuilder>() };
    b.cfg.ops = Some(dyn_ops);
    b.mod_ops = Some(concrete);
    0
}
export_symbol!(hk_input_builder_set_ops);

/// Free an unregistered `HkInputBuilder`.
///
/// # Safety
/// `builder` must be null or an owned pointer returned by `hk_input_builder_new`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_input_builder_free(builder: *mut HkInputBuilder) {
    if !builder.is_null() {
        // SAFETY: caller contract.
        drop(unsafe { Box::from_raw(builder.cast::<ModInputBuilder>()) });
    }
}
export_symbol!(hk_input_builder_free);

/// Helper kept out-of-line so `ModInputBuilder` / `InputDevConfig` (~296 B) are
/// popped off the kernel stack before `input_register_device()` runs sysfs/uevent.
#[inline(never)]
fn build_input_handle(
    mut b: Box<ModInputBuilder>,
) -> Result<(Arc<InputDev>, Box<ModInputHandle>), KernelError> {
    let mod_ops = b.mod_ops.take();
    let cfg = core::mem::take(&mut b.cfg);
    drop(b);
    let dev = InputDev::try_new(cfg)?;
    let handle = try_box(ModInputHandle {
        dev: Arc::clone(&dev),
        mod_ops,
        unregistered: crate::sync::Mutex::new(false),
    })?;
    Ok((dev, handle))
}

/// Construct and register an [`InputDev`] from `builder`.
///
/// Unconditionally consumes `builder` (even on error). Returns an owned
/// `*mut HkInputDev` (release with `hk_input_unregister` + `hk_input_put`).
///
/// # Safety
/// `builder` must be an owned pointer returned by `hk_input_builder_new`;
/// must be called in sleepable thread context.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_input_register(
    builder: *mut HkInputBuilder,
    err_out: *mut i32,
) -> *mut HkInputDev {
    if builder.is_null() {
        set_err(err_out, KernelError::InvalidArgument);
        return core::ptr::null_mut();
    }
    // SAFETY: caller transfers ownership of `builder`.
    let boxed = unsafe { Box::from_raw(builder.cast::<ModInputBuilder>()) };
    let (dev, handle) = match build_input_handle(boxed) {
        Ok(pair) => pair,
        Err(e) => {
            set_err(err_out, e);
            return core::ptr::null_mut();
        }
    };
    if let Err(e) = input_register_device(dev) {
        set_err(err_out, e);
        return core::ptr::null_mut();
    }
    Box::into_raw(handle).cast::<HkInputDev>()
}
export_symbol!(hk_input_register);

/// Unregister `dev` from the input core and detach module callbacks synchronously.
/// Idempotent; does NOT free the handle (call `hk_input_put` afterward).
///
/// # Safety
/// `dev` must be a valid pointer returned by `hk_input_register`; must be called
/// in sleepable thread context.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_input_unregister(dev: *const HkInputDev) {
    if dev.is_null() {
        return;
    }
    // SAFETY: caller contract.
    let h = unsafe { &*dev.cast::<ModInputHandle>() };
    let mut done = h.unregistered.lock();
    if *done {
        return;
    }
    input_unregister_device(&h.dev);
    if let Some(ref ops) = h.mod_ops {
        ops.detach(&h.dev);
    }
    *done = true;
}
export_symbol!(hk_input_unregister);

/// Release the driver's `HkInputDev` handle returned by `hk_input_register`.
/// Automatically unregisters first if `hk_input_unregister` was not yet called.
///
/// # Safety
/// `dev` must be null or an owned pointer returned by `hk_input_register`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_input_put(dev: *mut HkInputDev) {
    if !dev.is_null() {
        // SAFETY: caller contract.
        let h = unsafe { Box::from_raw(dev.cast::<ModInputHandle>()) };
        {
            let mut done = h.unregistered.lock();
            if !*done {
                input_unregister_device(&h.dev);
                if let Some(ref ops) = h.mod_ops {
                    ops.detach(&h.dev);
                }
                *done = true;
            }
        }
        drop(h);
    }
}
export_symbol!(hk_input_put);

/// Report an input event on `dev` (IRQ-safe).
///
/// # Safety
/// `dev` must be a valid `*const HkInputDev`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_input_event(dev: *const HkInputDev, type_: u16, code: u16, value: i32) {
    if dev.is_null() {
        return;
    }
    // SAFETY: caller contract.
    let h = unsafe { &*dev.cast::<ModInputHandle>() };
    input_event(&h.dev, type_, code, value);
}
export_symbol!(hk_input_event);

/// Emit `EV_SYN / SYN_REPORT` on `dev` (IRQ-safe).
///
/// # Safety
/// `dev` must be a valid `*const HkInputDev`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_input_sync(dev: *const HkInputDev) {
    if dev.is_null() {
        return;
    }
    // SAFETY: caller contract.
    let h = unsafe { &*dev.cast::<ModInputHandle>() };
    input_event(&h.dev, EV_SYN, SYN_REPORT, 0);
}
export_symbol!(hk_input_sync);

/// Look up the live keycode at `index` in `dev`'s scancode map (IRQ-safe).
/// Returns `0` (`KEY_RESERVED`) if `index` is out of bounds.
///
/// # Safety
/// `dev` must be a valid `*const HkInputDev`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_input_lookup_keycode(dev: *const HkInputDev, index: usize) -> u16 {
    if dev.is_null() {
        return 0;
    }
    // SAFETY: caller contract.
    let h = unsafe { &*dev.cast::<ModInputHandle>() };
    let st = h.dev.event_lock.lock();
    st.keycode_map.get(index).copied().unwrap_or(0)
}
export_symbol!(hk_input_lookup_keycode);

// ============================================================================
// 2D DRM / fbcon scanout exports (`gfx/mod_drm.rs`)
// ============================================================================

/// Query the firmware boot framebuffer descriptor (`BOOT_FRAMEBUFFER`), if any.
///
/// Writes the descriptor into `out` and returns `0` when present, `-ENODEV`
/// when no firmware framebuffer exists, or `-EINVAL` if `out` is null.
///
/// # Safety
/// `out` must be null or point to a valid writable `HkBootFbInfo`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_boot_fb_info(out: *mut super::drv_abi::HkBootFbInfo) -> i32 {
    if out.is_null() {
        return KernelError::InvalidArgument.to_errno_neg();
    }
    let Some(fb) = crate::gfx::get_boot_framebuffer() else {
        return KernelError::NoDevice.to_errno_neg();
    };
    let info = super::drv_abi::HkBootFbInfo {
        phys_addr: fb.phys_addr,
        size: fb.size,
        width: fb.width,
        height: fb.height,
        pitch: fb.pitch,
        format: crate::gfx::mod_drm::pixel_format_to_abi(fb.format),
    };
    // SAFETY: `out` is non-null and writable per caller contract.
    unsafe { *out = info };
    0
}
export_symbol!(hk_boot_fb_info);

/// Register a loadable 2D DRM/KMS device (and optionally take over `fbcon`).
///
/// Unconditionally takes ownership of `ops.ctx` (calling `ops.drop_ctx` on
/// error as well as on `hk_drm_unregister` / `hk_drm_put`).
///
/// # Safety
/// `cfg` and `ops` must be valid readable pointers; `out_minor` and `err_out`
/// may be null or writable. Must be called in sleepable thread context.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_drm_register(
    cfg: *const super::drv_abi::HkDrmConfig,
    ops: *const super::drv_abi::HkDrmOps,
    out_minor: *mut u32,
    err_out: *mut i32,
) -> *mut super::drv_abi::HkDrmDev {
    if cfg.is_null() || ops.is_null() {
        if !ops.is_null() {
            // SAFETY: `ops` is readable; transfer ownership cleanup on invalid `cfg`.
            let o = unsafe { *ops };
            if let Some(f) = o.drop_ctx {
                // SAFETY: caller transferred `o.ctx` ownership.
                unsafe { f(o.ctx) };
            }
        }
        set_err(err_out, KernelError::InvalidArgument);
        return core::ptr::null_mut();
    }
    // SAFETY: caller guarantees `cfg` and `ops` are valid.
    let c = unsafe { *cfg };
    // SAFETY: caller guarantees `ops` is valid.
    let o = unsafe { *ops };
    match crate::gfx::mod_drm::ModDrmHandle::register(&c, o) {
        Ok((handle, minor)) => {
            if !out_minor.is_null() {
                // SAFETY: `out_minor` is writable.
                unsafe { *out_minor = minor };
            }
            Box::into_raw(handle).cast::<super::drv_abi::HkDrmDev>()
        }
        Err(e) => {
            set_err(err_out, e);
            core::ptr::null_mut()
        }
    }
}
export_symbol!(hk_drm_register);

/// Synchronously detach `fbcon`, `/dev/dri/cardN`, and all `.ko` callbacks.
/// Idempotent; does NOT free the handle (call `hk_drm_put` afterward).
///
/// # Safety
/// `dev` must be null or a valid pointer returned by `hk_drm_register`;
/// must be called in sleepable thread context.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_drm_unregister(dev: *const super::drv_abi::HkDrmDev) {
    if dev.is_null() {
        return;
    }
    // SAFETY: caller contract.
    let h = unsafe { &*dev.cast::<crate::gfx::mod_drm::ModDrmHandle>() };
    h.unregister();
}
export_symbol!(hk_drm_unregister);

/// Release the driver's `HkDrmDev` handle returned by `hk_drm_register`.
/// Automatically unregisters first if `hk_drm_unregister` was not yet called.
///
/// # Safety
/// `dev` must be null or an owned pointer returned by `hk_drm_register`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_drm_put(dev: *mut super::drv_abi::HkDrmDev) {
    if !dev.is_null() {
        // SAFETY: caller contract.
        drop(unsafe { Box::from_raw(dev.cast::<crate::gfx::mod_drm::ModDrmHandle>()) });
    }
}
export_symbol!(hk_drm_put);
