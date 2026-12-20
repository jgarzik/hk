//! Safe workqueue, work item, delayed work, and timer wrappers for `.ko` modules.

use alloc::boxed::Box;
use core::ffi::c_void;

use crate::drv_abi::{
    HkDelayedWork, HkTimer, HkWork, HkWorkqueue, hk_delayed_work_cancel,
    hk_delayed_work_cancel_sync, hk_delayed_work_free, hk_delayed_work_mod_ms, hk_delayed_work_new,
    hk_timer_del_sync, hk_timer_free, hk_timer_mod_ms, hk_timer_new, hk_work_flush, hk_work_free,
    hk_work_new, hk_work_queue, hk_workqueue_create, hk_workqueue_destroy, hk_workqueue_flush,
};
use crate::err::{ENOMEM, ModResult};
use crate::try_box;

pub use crate::drv_abi::{HK_WQ_HIGHPRI, HK_WQ_MEM_RECLAIM, HK_WQ_UNBOUND};

/// Dedicated kernel workqueue (`workqueue_struct`) with its own worker kthread.
pub struct Workqueue {
    raw: *mut HkWorkqueue,
}

// SAFETY: `Workqueue` operations are internally IRQ-spinlock synchronized in the kernel.
unsafe impl Send for Workqueue {}
// SAFETY: `Workqueue` operations are internally IRQ-spinlock synchronized in the kernel.
unsafe impl Sync for Workqueue {}

impl Workqueue {
    pub fn try_new(name: &str, flags: u32) -> ModResult<Self> {
        // SAFETY: `name` is valid UTF-8 for `name.len()` bytes.
        let raw = unsafe { hk_workqueue_create(name.as_ptr(), name.len(), flags) };
        if raw.is_null() {
            return Err(ENOMEM);
        }
        Ok(Self { raw })
    }

    pub fn queue(&self, work: &Work) -> bool {
        // SAFETY: `self.raw` and `work.raw` are live handles.
        unsafe { hk_work_queue(self.raw, work.raw) }
    }

    pub fn mod_delayed_ms(&self, dw: &DelayedWork, delay_ms: u64) -> bool {
        // SAFETY: `self.raw` and `dw.raw` are live handles.
        unsafe { hk_delayed_work_mod_ms(self.raw, dw.raw, delay_ms) }
    }

    pub fn cancel_delayed(&self, dw: &DelayedWork) -> bool {
        // SAFETY: `self.raw` and `dw.raw` are live handles.
        unsafe { hk_delayed_work_cancel(self.raw, dw.raw) }
    }

    /// Take `dw` back, or wait until its active run ends (Linux
    /// `cancel_delayed_work_sync`). Sleeps.
    pub fn cancel_delayed_sync(&self, dw: &DelayedWork) -> bool {
        // SAFETY: `self.raw` and `dw.raw` are live handles.
        unsafe { hk_delayed_work_cancel_sync(self.raw, dw.raw) }
    }

    pub fn flush(&self) {
        // SAFETY: `self.raw` is a live workqueue.
        unsafe { hk_workqueue_flush(self.raw) };
    }
}

impl Drop for Workqueue {
    fn drop(&mut self) {
        // SAFETY: `self.raw` came from `hk_workqueue_create`; `destroy` flushes and stops worker.
        unsafe { hk_workqueue_destroy(self.raw) };
    }
}

/// Reusable kernel work item (`work_struct`).
pub struct Work {
    raw: *mut HkWork,
}

// SAFETY: work callback is `Send + 'static` and kernel synchronizes queueing.
unsafe impl Send for Work {}
// SAFETY: kernel synchronizes concurrent queueing/flushing.
unsafe impl Sync for Work {}

impl Work {
    pub fn try_new<F: FnMut() + Send + 'static>(func: F) -> ModResult<Self> {
        /// # Safety
        /// Invoked by kernel workqueue with `ctx` from `Box::into_raw`.
        unsafe extern "C" fn run<F: FnMut() + Send + 'static>(ctx: *mut c_void) {
            // SAFETY: `ctx` is the `Box<F>` owned by the kernel work item.
            unsafe { (&mut *ctx.cast::<F>())() };
        }
        /// # Safety
        /// Invoked once on work item drop with `ctx` from `Box::into_raw`.
        unsafe extern "C" fn drop_fn<F: FnMut() + Send + 'static>(ctx: *mut c_void) {
            // SAFETY: `ctx` was produced by `Box::into_raw` below and is dropped once.
            unsafe { drop(Box::from_raw(ctx.cast::<F>())) };
        }
        let boxed = try_box(func)?;
        let ctx = Box::into_raw(boxed).cast::<c_void>();
        // SAFETY: `run` and `drop_fn` match `ctx`.
        let raw = unsafe { hk_work_new(run::<F>, ctx, Some(drop_fn::<F>)) };
        if raw.is_null() {
            return Err(ENOMEM);
        }
        Ok(Self { raw })
    }

    /// Queue on the kernel's global `SYSTEM_WQ`.
    pub fn queue_system(&self) -> bool {
        // SAFETY: null workqueue selects `SYSTEM_WQ`; `self.raw` is live.
        unsafe { hk_work_queue(core::ptr::null_mut(), self.raw) }
    }

    /// Wait for any pending or running execution of this work item to finish.
    pub fn flush(&self) -> bool {
        // SAFETY: `self.raw` is live.
        unsafe { hk_work_flush(self.raw) }
    }
}

impl Drop for Work {
    fn drop(&mut self) {
        // SAFETY: `self.raw` came from `hk_work_new`.
        unsafe { hk_work_free(self.raw) };
    }
}

/// Reusable kernel delayed work item (`delayed_work`).
pub struct DelayedWork {
    raw: *mut HkDelayedWork,
}

// SAFETY: callback is `Send + 'static` and kernel synchronizes queueing.
unsafe impl Send for DelayedWork {}
// SAFETY: kernel synchronizes concurrent queueing/cancelling.
unsafe impl Sync for DelayedWork {}

impl DelayedWork {
    pub fn try_new<F: FnMut() + Send + 'static>(func: F) -> ModResult<Self> {
        /// # Safety
        /// Invoked by kernel workqueue with `ctx` from `Box::into_raw`.
        unsafe extern "C" fn run<F: FnMut() + Send + 'static>(ctx: *mut c_void) {
            // SAFETY: `ctx` is the `Box<F>` owned by the kernel delayed work item.
            unsafe { (&mut *ctx.cast::<F>())() };
        }
        /// # Safety
        /// Invoked once on delayed work item drop with `ctx` from `Box::into_raw`.
        unsafe extern "C" fn drop_fn<F: FnMut() + Send + 'static>(ctx: *mut c_void) {
            // SAFETY: `ctx` came from `Box::into_raw` below.
            unsafe { drop(Box::from_raw(ctx.cast::<F>())) };
        }
        let boxed = try_box(func)?;
        let ctx = Box::into_raw(boxed).cast::<c_void>();
        // SAFETY: `run` and `drop_fn` match `ctx`.
        let raw = unsafe { hk_delayed_work_new(run::<F>, ctx, Some(drop_fn::<F>)) };
        if raw.is_null() {
            return Err(ENOMEM);
        }
        Ok(Self { raw })
    }

    /// Schedule or re-arm on `SYSTEM_WQ` after `delay_ms`.
    pub fn mod_system_ms(&self, delay_ms: u64) -> bool {
        // SAFETY: null workqueue selects `SYSTEM_WQ`.
        unsafe { hk_delayed_work_mod_ms(core::ptr::null_mut(), self.raw, delay_ms) }
    }

    /// Cancel on `SYSTEM_WQ`.
    pub fn cancel_system(&self) -> bool {
        // SAFETY: null workqueue selects `SYSTEM_WQ`.
        unsafe { hk_delayed_work_cancel(core::ptr::null_mut(), self.raw) }
    }

    /// Cancel on `SYSTEM_WQ` and wait for any active callback to finish.
    pub fn cancel_system_sync(&self) -> bool {
        // SAFETY: null workqueue selects `SYSTEM_WQ`.
        unsafe { hk_delayed_work_cancel_sync(core::ptr::null_mut(), self.raw) }
    }
}

impl Drop for DelayedWork {
    fn drop(&mut self) {
        // SAFETY: `self.raw` came from `hk_delayed_work_new`.
        unsafe { hk_delayed_work_free(self.raw) };
    }
}

/// Flush the global `SYSTEM_WQ`.
pub fn flush_system_wq() {
    // SAFETY: null workqueue selects `SYSTEM_WQ`.
    unsafe { hk_workqueue_flush(core::ptr::null_mut()) };
}

/// Pinned kernel timer (`TimerList`).
pub struct Timer {
    raw: *mut HkTimer,
}

// SAFETY: kernel timer wheel is internally synchronized.
unsafe impl Send for Timer {}
// SAFETY: kernel timer wheel is internally synchronized.
unsafe impl Sync for Timer {}

impl Timer {
    pub fn try_new<F: Fn() + Send + Sync + 'static>(func: F, hard: bool) -> ModResult<Self> {
        /// # Safety
        /// Invoked by kernel timer wheel with `ctx` from `Box::into_raw`.
        unsafe extern "C" fn run<F: Fn() + Send + Sync + 'static>(ctx: *mut c_void) {
            // SAFETY: `ctx` points to live `Box<F>` owned by the kernel timer.
            unsafe { (&*ctx.cast::<F>())() };
        }
        /// # Safety
        /// Invoked once on timer drop with `ctx` from `Box::into_raw`.
        unsafe extern "C" fn drop_fn<F: Fn() + Send + Sync + 'static>(ctx: *mut c_void) {
            // SAFETY: `ctx` came from `Box::into_raw` below.
            unsafe { drop(Box::from_raw(ctx.cast::<F>())) };
        }
        let boxed = try_box(func)?;
        let ctx = Box::into_raw(boxed).cast::<c_void>();
        // SAFETY: `run` and `drop_fn` match `ctx`.
        let raw = unsafe { hk_timer_new(run::<F>, ctx, Some(drop_fn::<F>), hard) };
        if raw.is_null() {
            return Err(ENOMEM);
        }
        Ok(Self { raw })
    }

    pub fn mod_ms(&self, delay_ms: u64) -> bool {
        // SAFETY: `self.raw` is live.
        unsafe { hk_timer_mod_ms(self.raw, delay_ms) }
    }

    pub fn del_sync(&self) -> bool {
        // SAFETY: `self.raw` is live.
        unsafe { hk_timer_del_sync(self.raw) }
    }
}

impl Drop for Timer {
    fn drop(&mut self) {
        // SAFETY: `self.raw` came from `hk_timer_new`; kernel calls `del_timer_sync` first.
        unsafe { hk_timer_free(self.raw) };
    }
}
