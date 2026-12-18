//! Safe IRQ registration wrapper for `.ko` modules.

use alloc::boxed::Box;
use core::ffi::c_void;

use crate::drv_abi::{
    HK_IRQ_HANDLED, HK_IRQ_NONE, HkDevice, HkIrqHandle, hk_free_irq, hk_pci_irq_num,
    hk_pci_request_irq, hk_request_irq,
};
use crate::err::{ENOMEM, ModResult};
use crate::try_box;

/// Interrupt handler return value (Linux `irqreturn_t`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IrqReturn {
    None,
    Handled,
}

impl From<bool> for IrqReturn {
    fn from(handled: bool) -> Self {
        if handled { Self::Handled } else { Self::None }
    }
}

/// Active IRQ registration; dropping frees the IRQ line synchronously.
pub struct IrqRegistration {
    raw: *mut HkIrqHandle,
}

// SAFETY: `HkIrqHandle` is owned exclusively and freed once on `Drop`.
unsafe impl Send for IrqRegistration {}
// SAFETY: no interior mutation through `&IrqRegistration`.
unsafe impl Sync for IrqRegistration {}

impl IrqRegistration {
    /// Return the IRQ number owned by this registration.
    pub fn irq(&self) -> u32 {
        // SAFETY: `self.raw` is a live `HkIrqHandle`.
        unsafe { hk_pci_irq_num(self.raw) }
    }

    /// Request shared IRQ line `irq` with `handler`.
    pub fn request<F: Fn(u32) -> IrqReturn + Send + Sync + 'static>(
        irq: u32,
        handler: F,
    ) -> ModResult<Self> {
        /// # Safety
        /// Invoked in IRQ context with `ctx` from `Box::into_raw`.
        unsafe extern "C" fn tramp<F: Fn(u32) -> IrqReturn + Send + Sync + 'static>(
            irq: u32,
            ctx: *mut c_void,
        ) -> i32 {
            // SAFETY: `ctx` points to live `Box<F>` owned by the kernel IRQ action.
            match unsafe { (&*ctx.cast::<F>())(irq) } {
                IrqReturn::Handled => HK_IRQ_HANDLED,
                IrqReturn::None => HK_IRQ_NONE,
            }
        }
        /// # Safety
        /// Invoked once on IRQ teardown with `ctx` from `Box::into_raw`.
        unsafe extern "C" fn drop_fn<F: Fn(u32) -> IrqReturn + Send + Sync + 'static>(
            ctx: *mut c_void,
        ) {
            // SAFETY: `ctx` came from `Box::into_raw` below.
            unsafe { drop(Box::from_raw(ctx.cast::<F>())) };
        }
        let boxed = try_box(handler)?;
        let ctx = Box::into_raw(boxed).cast::<c_void>();
        let mut err = ENOMEM;
        // SAFETY: `tramp` and `drop_fn` match `ctx`.
        let raw = unsafe { hk_request_irq(irq, tramp::<F>, ctx, Some(drop_fn::<F>), &raw mut err) };
        if raw.is_null() {
            return Err(err);
        }
        Ok(Self { raw })
    }

    /// Request a PCI device's INTx IRQ line (and clear PCI COMMAND INTx disable).
    ///
    /// # Safety
    /// `pci_dev` must be a valid PCI `*const HkDevice`.
    pub unsafe fn request_pci<F: Fn(u32) -> IrqReturn + Send + Sync + 'static>(
        pci_dev: *const HkDevice,
        handler: F,
    ) -> ModResult<Self> {
        /// # Safety
        /// Invoked in IRQ context with `ctx` from `Box::into_raw`.
        unsafe extern "C" fn tramp<F: Fn(u32) -> IrqReturn + Send + Sync + 'static>(
            irq: u32,
            ctx: *mut c_void,
        ) -> i32 {
            // SAFETY: `ctx` points to live `Box<F>` owned by the kernel IRQ action.
            match unsafe { (&*ctx.cast::<F>())(irq) } {
                IrqReturn::Handled => HK_IRQ_HANDLED,
                IrqReturn::None => HK_IRQ_NONE,
            }
        }
        /// # Safety
        /// Invoked once on IRQ teardown with `ctx` from `Box::into_raw`.
        unsafe extern "C" fn drop_fn<F: Fn(u32) -> IrqReturn + Send + Sync + 'static>(
            ctx: *mut c_void,
        ) {
            // SAFETY: `ctx` came from `Box::into_raw` below.
            unsafe { drop(Box::from_raw(ctx.cast::<F>())) };
        }
        let boxed = try_box(handler)?;
        let ctx = Box::into_raw(boxed).cast::<c_void>();
        let mut err = ENOMEM;
        // SAFETY: `pci_dev` is valid per caller contract; `tramp`/`drop_fn` match `ctx`.
        let raw = unsafe {
            hk_pci_request_irq(pci_dev, tramp::<F>, ctx, Some(drop_fn::<F>), &raw mut err)
        };
        if raw.is_null() {
            return Err(err);
        }
        Ok(Self { raw })
    }
}

impl Drop for IrqRegistration {
    fn drop(&mut self) {
        // SAFETY: `self.raw` came from `hk_request_irq` / `hk_pci_request_irq`.
        unsafe { hk_free_irq(self.raw) };
    }
}
