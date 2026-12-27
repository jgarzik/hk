//! MMIO, coherent/streaming DMA, raw IRQ, and x86 I/O port exports for
//! loadable `.ko` modules.

use alloc::boxed::Box;
use core::ffi::c_void;

use crate::export_symbol;
use crate::irq::{self, IrqRegistration};
use crate::mm::alloc::page_alloc::Gfp;
use crate::mm::dma::{self, DmaDirection};
use crate::util::kalloc::{try_arc, try_box};

use super::super::drv_abi::*;
use super::pci::ModIrqHandler;
use super::{DropCtx, set_err};

// MMIO, DMA, and raw IRQ

/// Map `len` bytes of MMIO at physical address `phys` (`ioremap`).
///
/// # Safety
/// `[phys, phys + len)` must be valid device MMIO memory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_ioremap(phys: u64, len: usize) -> *mut u8 {
    // SAFETY: caller contract.
    match unsafe { crate::mm::pgtable::ioremap::ioremap(phys, len as u64) } {
        Ok(p) => p,
        Err(_) => core::ptr::null_mut(),
    }
}
export_symbol!(hk_ioremap);

/// Map `len` bytes of write-combining MMIO/framebuffer memory at physical
/// address `phys` (`ioremap_wc`).
///
/// # Safety
/// `[phys, phys + len)` must be valid device/framebuffer memory supporting
/// write-combining.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_ioremap_wc(phys: u64, len: usize) -> *mut u8 {
    // SAFETY: caller contract.
    match unsafe { crate::mm::pgtable::ioremap::ioremap_wc(phys, len as u64) } {
        Ok(p) => p,
        Err(_) => core::ptr::null_mut(),
    }
}
export_symbol!(hk_ioremap_wc);

/// Unmap MMIO previously returned by `hk_ioremap`.
///
/// # Safety
/// `(virt, len)` must have been returned by `hk_ioremap` and no longer accessed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_iounmap(virt: *mut u8, len: usize) {
    if !virt.is_null() && len > 0 {
        // SAFETY: caller contract.
        unsafe { crate::mm::pgtable::ioremap::iounmap(virt, len as u64) };
    }
}
export_symbol!(hk_iounmap);

/// Allocate zeroed coherent DMA memory respecting `dma_mask`.
///
/// # Safety
/// `dma_addr_out` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_dma_alloc_coherent(
    dma_mask: u64,
    size: usize,
    align: usize,
    gfp_atomic: bool,
    dma_addr_out: *mut u64,
) -> *mut u8 {
    if size == 0 || dma_addr_out.is_null() {
        return core::ptr::null_mut();
    }
    let gfp = if gfp_atomic { Gfp::ATOMIC } else { Gfp::KERNEL };
    match dma::dma_alloc_coherent_raw(dma_mask, size, align, gfp) {
        Some((cpu, dma_addr)) => {
            // SAFETY: caller contract.
            unsafe { *dma_addr_out = dma_addr };
            cpu
        }
        None => core::ptr::null_mut(),
    }
}
export_symbol!(hk_dma_alloc_coherent);

/// Free coherent DMA memory returned by `hk_dma_alloc_coherent`.
///
/// # Safety
/// `(cpu_addr, dma_addr, size)` must have been returned by `hk_dma_alloc_coherent`
/// and no device or CPU accesses may remain.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_dma_free_coherent(cpu_addr: *mut u8, dma_addr: u64, size: usize) {
    if !cpu_addr.is_null() && size > 0 {
        // SAFETY: caller contract.
        unsafe { dma::dma_free_coherent_raw(cpu_addr, dma_addr, size) };
    }
}
export_symbol!(hk_dma_free_coherent);

/// Allocate one 4 KiB physical DMA frame (returns `0` on OOM).
#[unsafe(no_mangle)]
pub extern "C" fn hk_dma_alloc_frame(gfp_atomic: bool) -> u64 {
    let gfp = if gfp_atomic { Gfp::ATOMIC } else { Gfp::KERNEL };
    crate::FRAME_ALLOCATOR
        .alloc_frame_gfp(gfp)
        .map_or(0, crate::mm::alloc::folio::OwnedFrame::into_raw_u64)
}
export_symbol!(hk_dma_alloc_frame);

/// Free a physical frame returned by `hk_dma_alloc_frame`.
///
/// # Safety
/// `phys` must be `0` or a frame returned by `hk_dma_alloc_frame` not yet freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_dma_free_frame(phys: u64) {
    if phys != 0 {
        // SAFETY: caller contract guarantees `phys` is a live frame returned
        // by `hk_dma_alloc_frame` not yet freed, with no remaining aliases.
        drop(unsafe { crate::mm::alloc::folio::OwnedFrame::from_raw_u64(phys) });
    }
}
export_symbol!(hk_dma_free_frame);

/// Translate a physical address to its kernel direct-map virtual address.
#[unsafe(no_mangle)]
pub extern "C" fn hk_phys_to_virt(phys: u64) -> *mut u8 {
    crate::arch::phys_to_virt(phys)
}
export_symbol!(hk_phys_to_virt);

/// Translate a direct-map kernel virtual address to physical.
#[unsafe(no_mangle)]
pub extern "C" fn hk_virt_to_phys(virt: *const u8) -> u64 {
    crate::arch::virt_to_phys(virt as u64)
}
export_symbol!(hk_virt_to_phys);

fn decode_dma_dir(dir: u32) -> DmaDirection {
    match dir {
        HK_DMA_TO_DEVICE => DmaDirection::ToDevice,
        HK_DMA_FROM_DEVICE => DmaDirection::FromDevice,
        _ => DmaDirection::Bidirectional,
    }
}

/// Sync a DMA buffer for CPU access after device writes.
///
/// # Safety
/// `[dma_addr, dma_addr + size)` lies within a live `hk_dma_map_single`
/// mapping made with `dir`, and the device is not writing it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_dma_sync_for_cpu(dma_addr: u64, size: usize, dir: u32) {
    // SAFETY: the caller's contract
    unsafe { dma::dma_sync_for_cpu_raw(dma_addr, size, decode_dma_dir(dir)) };
}
export_symbol!(hk_dma_sync_for_cpu);

/// Sync a DMA buffer for device access after CPU writes.
///
/// # Safety
/// `[dma_addr, dma_addr + size)` lies within a live `hk_dma_map_single`
/// mapping made with `dir`, and the CPU leaves the buffer alone until
/// the next `hk_dma_sync_for_cpu` or the unmap.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_dma_sync_for_device(dma_addr: u64, size: usize, dir: u32) {
    // SAFETY: the caller's contract
    unsafe { dma::dma_sync_for_device_raw(dma_addr, size, decode_dma_dir(dir)) };
}
export_symbol!(hk_dma_sync_for_device);

/// Register a shared IRQ handler on line `irq_num`.
///
/// # Safety
/// `handler` must be IRQ-safe (no sleep, no non-atomic alloc).
/// `err_out` must be null or valid for a write of an `i32`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_request_irq(
    irq_num: u32,
    handler: unsafe extern "C" fn(u32, *mut c_void) -> i32,
    ctx: *mut c_void,
    drop_ctx: Option<unsafe extern "C" fn(*mut c_void)>,
    err_out: *mut i32,
) -> *mut HkIrqHandle {
    let h = match try_arc(ModIrqHandler {
        func: handler,
        ctx: DropCtx {
            ptr: ctx,
            drop_fn: drop_ctx,
        },
    }) {
        Ok(a) => a,
        Err(e) => {
            // SAFETY: `err_out` is null or writable (the caller's contract)
            unsafe { set_err(err_out, e) };
            return core::ptr::null_mut();
        }
    };
    match irq::request_irq(irq_num, "module", h) {
        Ok(reg) => match try_box(reg) {
            Ok(b) => Box::into_raw(b).cast::<HkIrqHandle>(),
            Err(e) => {
                // SAFETY: `err_out` is null or writable (the caller's contract)
                unsafe { set_err(err_out, e) };
                core::ptr::null_mut()
            }
        },
        Err(e) => {
            // SAFETY: `err_out` is null or writable (the caller's contract)
            unsafe { set_err(err_out, e) };
            core::ptr::null_mut()
        }
    }
}
export_symbol!(hk_request_irq);

/// Unregister an IRQ handler returned by `hk_request_irq` or `hk_pci_request_irq`.
///
/// # Safety
/// `handle` must be null or an owned pointer returned by `hk_request_irq` / `hk_pci_request_irq`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_free_irq(handle: *mut HkIrqHandle) {
    if !handle.is_null() {
        // SAFETY: caller contract; `Drop for IrqRegistration` synchronizes and unmasks/masks.
        unsafe {
            drop(Box::from_raw(
                handle.cast::<IrqRegistration<ModIrqHandler>>(),
            ))
        };
    }
}
export_symbol!(hk_free_irq);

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
    unsafe { dma::dma_map_single_raw(dma_mask, cpu_addr, size, decode_dma_dir(dir)) }.unwrap_or(0)
}
export_symbol!(hk_dma_map_single);

/// Unmap a streaming DMA mapping returned by `hk_dma_map_single`.
///
/// # Safety
/// `dma_addr` is 0 or what `hk_dma_map_single` returned for `size` and
/// `dir`, not unmapped since, and the device is done with it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_dma_unmap_single(dma_addr: u64, size: usize, dir: u32) {
    if dma_addr != 0 && size > 0 {
        // SAFETY: the caller's contract
        unsafe { dma::dma_unmap_single_raw(dma_addr, size, decode_dma_dir(dir)) };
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

// x86 I/O ports (`atkbd.ko`, `pcspkr.ko`)

/// Read one byte from x86 I/O port `port` (returns `0xff` on non-x86).
///
/// # Safety
/// `port` is a register of the device the calling driver drives, and
/// reading it there has no effect the rest of the kernel relies on not
/// happening.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_ioport_inb(port: u16) -> u8 {
    // SAFETY: the caller's contract
    unsafe { crate::arch::ioport_inb(port) }
}
export_symbol!(hk_ioport_inb);

/// Write one byte to x86 I/O port `port` (no-op on non-x86).
///
/// # Safety
/// `port` is a register of the device the calling driver drives.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_ioport_outb(port: u16, val: u8) {
    // SAFETY: the caller's contract
    unsafe { crate::arch::ioport_outb(port, val) };
}
export_symbol!(hk_ioport_outb);
