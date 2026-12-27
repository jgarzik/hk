//! Raw IRQ registration exports for loadable `.ko` modules (`irq/`).

use alloc::boxed::Box;
use core::ffi::c_void;

use crate::export_symbol;
use crate::irq::{self, IrqHandler, IrqRegistration, IrqReturn};
use crate::util::kalloc::{try_arc, try_box};

use super::super::drv_abi::*;
use super::{DropCtx, set_err};

/// Shared module IRQ handler adapter used by both raw (`hk_request_irq`) and
/// PCI (`hk_pci_request_irq`, `hk_pci_irq_vectors_request`) IRQ exports.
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
