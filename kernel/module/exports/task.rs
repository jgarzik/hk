//! Task, scheduling, credentials, and workqueue exports for loadable `.ko`
//! modules (`task/`).

use alloc::string::String;
use alloc::sync::Arc;
use core::ffi::c_void;

use crate::export_symbol;
use crate::sync::IrqSpinlock;
use crate::task::sched::ms_to_ticks;
use crate::task::workqueue::{self, DelayedWork, SYSTEM_WQ, Work, Workqueue};
use crate::util::kalloc::try_arc;

use super::super::drv_abi::*;
use super::{DropCtx, str_from_raw};

// Scheduling and credentials

/// Cooperative reschedule point (`cond_resched`).
#[unsafe(no_mangle)]
pub extern "C" fn hk_cond_resched() {
    crate::task::sched::cond_resched();
}
export_symbol!(hk_cond_resched);

/// Current task's filesystem UID (`current_fsuid`).
#[unsafe(no_mangle)]
pub extern "C" fn hk_current_fsuid() -> u32 {
    crate::task::current_fsuid().raw()
}
export_symbol!(hk_current_fsuid);

/// Current task's filesystem GID (`current_fsgid`).
#[unsafe(no_mangle)]
pub extern "C" fn hk_current_fsgid() -> u32 {
    crate::task::current_fsgid().raw()
}
export_symbol!(hk_current_fsgid);

/// Current task's umask (`current_umask`).
#[unsafe(no_mangle)]
pub extern "C" fn hk_current_umask() -> u16 {
    crate::task::current::current_fs().map_or(0o022, |f| f.get_umask())
}
export_symbol!(hk_current_umask);

/// Check whether the current task holds capability `cap` (`capable`).
#[unsafe(no_mangle)]
pub extern "C" fn hk_capable(cap: u32) -> bool {
    crate::task::Cap::from_u32(cap).is_some_and(crate::task::capable)
}
export_symbol!(hk_capable);

// Workqueues and work items

/// Create and start a dedicated kernel workqueue.
///
/// # Safety
/// `name` must be valid UTF-8 for `name_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_workqueue_create(
    name: *const u8,
    name_len: usize,
    flags: u32,
) -> *mut HkWorkqueue {
    // SAFETY: caller contract.
    let Ok(n) = (unsafe { str_from_raw(name, name_len) }) else {
        return core::ptr::null_mut();
    };
    // Only WQ_HIGHPRI is interpreted by the kernel workqueue; other module
    // ABI flags (HK_WQ_MEM_RECLAIM, HK_WQ_UNBOUND) are accepted no-ops.
    match Workqueue::create_dynamic(String::from(n), flags & workqueue::wq_flags::WQ_HIGHPRI) {
        Ok(wq) => core::ptr::from_ref(wq).cast_mut().cast::<HkWorkqueue>(),
        Err(_) => core::ptr::null_mut(),
    }
}
export_symbol!(hk_workqueue_create);

/// Synchronously flush all queued and running work on `wq` (or `SYSTEM_WQ` if null).
///
/// # Safety
/// `wq` must be null or a valid pointer returned by `hk_workqueue_create`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_workqueue_flush(wq: *mut HkWorkqueue) {
    let q: &'static Workqueue = if wq.is_null() {
        &SYSTEM_WQ
    } else {
        // SAFETY: caller contract.
        unsafe { &*wq.cast::<Workqueue>() }
    };
    workqueue::flush_workqueue(q);
}
export_symbol!(hk_workqueue_flush);

/// Flush, stop the worker thread, and free a workqueue from `hk_workqueue_create`.
///
/// # Safety
/// `wq` must be null or a valid pointer returned by `hk_workqueue_create` with no
/// future `queue_work` callers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_workqueue_destroy(wq: *mut HkWorkqueue) {
    if !wq.is_null() {
        // SAFETY: caller contract.
        unsafe { Workqueue::destroy_dynamic(&*wq.cast::<Workqueue>()) };
    }
}
export_symbol!(hk_workqueue_destroy);

/// Create a reusable kernel `Work` item.
///
/// # Safety
/// `func(ctx)` must be safe to run in worker thread context; `drop_ctx`, if set,
/// frees `ctx` when the last reference to the work item drops.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_work_new(
    func: unsafe extern "C" fn(*mut c_void),
    ctx: *mut c_void,
    drop_ctx: Option<unsafe extern "C" fn(*mut c_void)>,
) -> *mut HkWork {
    let owned = DropCtx {
        ptr: ctx,
        drop_fn: drop_ctx,
    };
    let Ok(w) = Work::try_new(move || {
        // SAFETY: caller contract.
        unsafe { func(owned.as_ptr()) };
    }) else {
        return core::ptr::null_mut();
    };
    match try_arc(IrqSpinlock::new(w)) {
        Ok(a) => Arc::into_raw(a).cast_mut().cast::<HkWork>(),
        Err(_) => core::ptr::null_mut(),
    }
}
export_symbol!(hk_work_new);

/// Queue `work` on `wq` (or `SYSTEM_WQ` when `wq` is null). IRQ-safe.
///
/// # Safety
/// `work` must be a valid pointer returned by `hk_work_new`; `wq` must be null
/// or a live `HkWorkqueue`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_work_queue(wq: *mut HkWorkqueue, work: *const HkWork) -> bool {
    if work.is_null() {
        return false;
    }
    let q: &'static Workqueue = if wq.is_null() {
        &SYSTEM_WQ
    } else {
        // SAFETY: caller contract.
        unsafe { &*wq.cast::<Workqueue>() }
    };
    let raw = work.cast::<IrqSpinlock<Work>>();
    // SAFETY: bump strong count and hand the cloned `Arc` to `queue_work`.
    let cloned = unsafe {
        Arc::increment_strong_count(raw);
        Arc::from_raw(raw)
    };
    q.queue_work(cloned)
}
export_symbol!(hk_work_queue);

/// Wait for any pending or running execution of `work` to complete.
///
/// # Safety
/// `work` must be a valid pointer returned by `hk_work_new`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_work_flush(work: *const HkWork) -> bool {
    if work.is_null() {
        return false;
    }
    // SAFETY: borrow `Arc` without changing refcount.
    let borrowed =
        core::mem::ManuallyDrop::new(unsafe { Arc::from_raw(work.cast::<IrqSpinlock<Work>>()) });
    workqueue::flush_work(&borrowed)
}
export_symbol!(hk_work_flush);

/// Release a `Work` handle returned by `hk_work_new`.
///
/// # Safety
/// `work` must be null or an owned pointer returned by `hk_work_new`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_work_free(work: *mut HkWork) {
    if !work.is_null() {
        // SAFETY: caller contract.
        unsafe { drop(Arc::from_raw(work.cast::<IrqSpinlock<Work>>())) };
    }
}
export_symbol!(hk_work_free);

/// Create a reusable kernel `DelayedWork` item.
///
/// # Safety
/// Same as `hk_work_new`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_delayed_work_new(
    func: unsafe extern "C" fn(*mut c_void),
    ctx: *mut c_void,
    drop_ctx: Option<unsafe extern "C" fn(*mut c_void)>,
) -> *mut HkDelayedWork {
    let owned = DropCtx {
        ptr: ctx,
        drop_fn: drop_ctx,
    };
    let Ok(dw) = DelayedWork::try_new(move || {
        // SAFETY: caller contract.
        unsafe { func(owned.as_ptr()) };
    }) else {
        return core::ptr::null_mut();
    };
    match try_arc(IrqSpinlock::new(dw)) {
        Ok(a) => Arc::into_raw(a).cast_mut().cast::<HkDelayedWork>(),
        Err(_) => core::ptr::null_mut(),
    }
}
export_symbol!(hk_delayed_work_new);

/// Schedule or re-arm `dw` on `wq` (or `SYSTEM_WQ` if null) after `delay_ms`.
///
/// # Safety
/// `dw` must be valid; `wq` must be null or a live `HkWorkqueue`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_delayed_work_mod_ms(
    wq: *mut HkWorkqueue,
    dw: *const HkDelayedWork,
    delay_ms: u64,
) -> bool {
    if dw.is_null() {
        return false;
    }
    let q: &'static Workqueue = if wq.is_null() {
        &SYSTEM_WQ
    } else {
        // SAFETY: caller contract.
        unsafe { &*wq.cast::<Workqueue>() }
    };
    let ticks = if delay_ms == 0 {
        0
    } else {
        ms_to_ticks(delay_ms).max(1)
    };
    // SAFETY: borrow `Arc` without altering refcount.
    let borrowed = core::mem::ManuallyDrop::new(unsafe {
        Arc::from_raw(dw.cast::<IrqSpinlock<DelayedWork>>())
    });
    q.mod_delayed_work(&borrowed, ticks)
}
export_symbol!(hk_delayed_work_mod_ms);

/// Cancel a pending `DelayedWork` on `wq` (or `SYSTEM_WQ` if null).
///
/// # Safety
/// `dw` must be valid; `wq` must be null or a live `HkWorkqueue`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_delayed_work_cancel(
    wq: *mut HkWorkqueue,
    dw: *const HkDelayedWork,
) -> bool {
    if dw.is_null() {
        return false;
    }
    let q: &'static Workqueue = if wq.is_null() {
        &SYSTEM_WQ
    } else {
        // SAFETY: caller contract.
        unsafe { &*wq.cast::<Workqueue>() }
    };
    // SAFETY: borrow `Arc` without altering refcount.
    let borrowed = core::mem::ManuallyDrop::new(unsafe {
        Arc::from_raw(dw.cast::<IrqSpinlock<DelayedWork>>())
    });
    q.cancel_delayed_work(&borrowed)
}
export_symbol!(hk_delayed_work_cancel);

/// Cancel `dw` on `wq` (or `SYSTEM_WQ` when null) and wait for any active
/// callback execution to finish (`cancel_delayed_work_sync`).
///
/// # Safety
/// `wq` must be null or a valid `*mut HkWorkqueue`; `dw` must be valid;
/// must be called in sleepable thread context outside `wq`'s own worker.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_delayed_work_cancel_sync(
    wq: *mut HkWorkqueue,
    dw: *const HkDelayedWork,
) -> bool {
    if dw.is_null() {
        return false;
    }
    let q: &'static Workqueue = if wq.is_null() {
        &SYSTEM_WQ
    } else {
        // SAFETY: caller contract.
        unsafe { &*wq.cast::<Workqueue>() }
    };
    // SAFETY: borrow `Arc` without altering refcount.
    let borrowed = core::mem::ManuallyDrop::new(unsafe {
        Arc::from_raw(dw.cast::<IrqSpinlock<DelayedWork>>())
    });
    q.cancel_delayed_work_sync(&borrowed)
}
export_symbol!(hk_delayed_work_cancel_sync);

/// Release a `DelayedWork` handle returned by `hk_delayed_work_new`.
///
/// # Safety
/// `dw` must be null or an owned pointer returned by `hk_delayed_work_new`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_delayed_work_free(dw: *mut HkDelayedWork) {
    if !dw.is_null() {
        // SAFETY: caller contract.
        unsafe { drop(Arc::from_raw(dw.cast::<IrqSpinlock<DelayedWork>>())) };
    }
}
export_symbol!(hk_delayed_work_free);
