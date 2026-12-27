//! Sync, wait queues, completions, workqueues, timers, time, alloc, uaccess,
//! and IDA exports for loadable `.ko` modules.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use core::ffi::c_void;
use core::pin::Pin;

use crate::export_symbol;
use crate::io::poll::PollTable;
use crate::mm::alloc::page_alloc::Gfp;
use crate::sync::completion::Completion;
use crate::sync::waitqueue::WaitQueue;
use crate::sync::{IrqSpinlock, Mutex as SleepMutex, RwSem, Spinlock};
use crate::task::sched::ms_to_ticks;
use crate::task::workqueue::{self, DelayedWork, SYSTEM_WQ, Work, Workqueue};
use crate::time::timer::{TIMER_HARD, TimerList};
use crate::util::error::KernelError;
use crate::util::ida::Ida;
use crate::util::kalloc::{try_arc, try_box};

use super::super::drv_abi::*;
use super::{DropCtx, str_from_raw};
use crate::module::out_bytes;

// Sync, wait queues, completions, workqueues, timers, time, creds, alloc, IDA

/// Allocate a sleeping kernel mutex (`sync::Mutex<()>`).
/// `class_key` is a per-site lockdep class key hashed by the calling module.
#[unsafe(no_mangle)]
pub extern "C" fn hk_sleep_mutex_new(class_key: u64) -> *mut HkSleepMutex {
    let m = SleepMutex::new_with_class((), crate::sync::lockdep::Class::from_module(class_key));
    match try_box(m) {
        Ok(b) => Box::into_raw(b).cast::<HkSleepMutex>(),
        Err(_) => core::ptr::null_mut(),
    }
}
export_symbol!(hk_sleep_mutex_new);

/// Acquire a sleeping kernel mutex.
///
/// # Safety
/// `m` must be a valid pointer returned by `hk_sleep_mutex_new`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_sleep_mutex_lock(m: *mut HkSleepMutex) {
    // SAFETY: caller contract.
    let mtx = unsafe { &*m.cast::<SleepMutex<()>>() };
    mtx.lock_raw();
}
export_symbol!(hk_sleep_mutex_lock);

/// Release a sleeping kernel mutex previously acquired by the current task.
///
/// # Safety
/// `m` must be held by the current task via `hk_sleep_mutex_lock`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_sleep_mutex_unlock(m: *mut HkSleepMutex) {
    // SAFETY: caller contract.
    let mtx = unsafe { &*m.cast::<SleepMutex<()>>() };
    // SAFETY: caller holds `m` via `lock_raw`.
    unsafe { mtx.unlock_raw() };
}
export_symbol!(hk_sleep_mutex_unlock);

/// Free a sleeping kernel mutex.
///
/// # Safety
/// `m` must have been returned by `hk_sleep_mutex_new` and no longer referenced.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_sleep_mutex_free(m: *mut HkSleepMutex) {
    if !m.is_null() {
        // SAFETY: caller contract.
        unsafe { drop(Box::from_raw(m.cast::<SleepMutex<()>>())) };
    }
}
export_symbol!(hk_sleep_mutex_free);

/// Allocate a kernel spinlock (`sync::Spinlock<()>`, tracked by lockdep).
/// `class_key` is a per-site lockdep class key hashed by the calling module.
#[unsafe(no_mangle)]
pub extern "C" fn hk_spin_lock_new(class_key: u64) -> *mut HkSpinLock {
    let m = Spinlock::new_with_class((), crate::sync::lockdep::Class::from_module(class_key));
    match try_box(m) {
        Ok(b) => Box::into_raw(b).cast::<HkSpinLock>(),
        Err(_) => core::ptr::null_mut(),
    }
}
export_symbol!(hk_spin_lock_new);

/// Acquire a kernel spinlock.
///
/// # Safety
/// `l` must be a valid pointer returned by `hk_spin_lock_new`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_spin_lock_acquire(l: *mut HkSpinLock) {
    // SAFETY: caller contract.
    let lock = unsafe { &*l.cast::<Spinlock<()>>() };
    lock.lock_raw();
}
export_symbol!(hk_spin_lock_acquire);

/// Release a kernel spinlock previously acquired on this CPU.
///
/// # Safety
/// `l` must currently be held on this CPU via `hk_spin_lock_acquire`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_spin_lock_release(l: *mut HkSpinLock) {
    // SAFETY: caller contract.
    let lock = unsafe { &*l.cast::<Spinlock<()>>() };
    // SAFETY: matches `lock.lock_raw()` above.
    unsafe { lock.unlock_raw() };
}
export_symbol!(hk_spin_lock_release);

/// Free a kernel spinlock.
///
/// # Safety
/// `l` must have been returned by `hk_spin_lock_new` and no longer referenced.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_spin_lock_free(l: *mut HkSpinLock) {
    if !l.is_null() {
        // SAFETY: caller contract.
        unsafe { drop(Box::from_raw(l.cast::<Spinlock<()>>())) };
    }
}
export_symbol!(hk_spin_lock_free);

/// The time an inode timestamp is set to now (`fs::inode::current_time`).
#[unsafe(no_mangle)]
pub extern "C" fn hk_current_time() -> HkTimespec {
    let ts = crate::fs::inode::current_time();
    HkTimespec {
        sec: ts.sec,
        nsec: i64::from(ts.nsec),
    }
}
export_symbol!(hk_current_time);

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

/// Allocate a kernel IRQ-safe spinlock (`IrqSpinlock<()>`).
/// `class_key` is a per-site lockdep class key hashed by the calling module.
#[unsafe(no_mangle)]
pub extern "C" fn hk_irq_lock_new(class_key: u64) -> *mut HkIrqSpinLock {
    let l = IrqSpinlock::new_with_class((), crate::sync::lockdep::Class::from_module(class_key));
    match try_box(l) {
        Ok(b) => Box::into_raw(b).cast::<HkIrqSpinLock>(),
        Err(_) => core::ptr::null_mut(),
    }
}
export_symbol!(hk_irq_lock_new);

/// Acquire an IRQ-safe spinlock and return saved IRQ flags.
///
/// # Safety
/// `l` must be a valid pointer returned by `hk_irq_lock_new`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_irq_lock_acquire(l: *mut HkIrqSpinLock) -> u64 {
    // SAFETY: caller contract.
    unsafe { &*l.cast::<IrqSpinlock<()>>() }.lock_raw()
}
export_symbol!(hk_irq_lock_acquire);

/// Release an IRQ-safe spinlock previously acquired on this CPU.
///
/// # Safety
/// `l` must be held by this CPU with `irq_flags` from `hk_irq_lock_acquire`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_irq_lock_release(l: *mut HkIrqSpinLock, irq_flags: u64) {
    // SAFETY: caller contract.
    unsafe { (&*l.cast::<IrqSpinlock<()>>()).unlock_raw(irq_flags) };
}
export_symbol!(hk_irq_lock_release);

/// Free an IRQ-safe spinlock.
///
/// # Safety
/// `l` must be null or an unshared pointer returned by `hk_irq_lock_new`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_irq_lock_free(l: *mut HkIrqSpinLock) {
    if !l.is_null() {
        // SAFETY: caller contract.
        unsafe { drop(Box::from_raw(l.cast::<IrqSpinlock<()>>())) };
    }
}
export_symbol!(hk_irq_lock_free);

/// Allocate a sleeping reader/writer semaphore (`RwSem<()>`).
/// `class_key` is a per-site lockdep class key hashed by the calling module.
#[unsafe(no_mangle)]
pub extern "C" fn hk_rwsem_new(class_key: u64) -> *mut HkRwSem {
    let r = RwSem::new_with_class((), crate::sync::lockdep::Class::from_module(class_key));
    match try_box(r) {
        Ok(b) => Box::into_raw(b).cast::<HkRwSem>(),
        Err(_) => core::ptr::null_mut(),
    }
}
export_symbol!(hk_rwsem_new);

/// Acquire a reader/writer semaphore for reading.
///
/// # Safety
/// `r` must be a valid pointer returned by `hk_rwsem_new`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_rwsem_down_read(r: *mut HkRwSem) {
    // SAFETY: caller contract.
    unsafe { &*r.cast::<RwSem<()>>() }.down_read();
}
export_symbol!(hk_rwsem_down_read);

/// Release a reader/writer semaphore read lock.
///
/// # Safety
/// `r` must be held for reading by the current task.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_rwsem_up_read(r: *mut HkRwSem) {
    // SAFETY: caller contract.
    unsafe { (&*r.cast::<RwSem<()>>()).up_read() };
}
export_symbol!(hk_rwsem_up_read);

/// Acquire a reader/writer semaphore for writing.
///
/// # Safety
/// `r` must be a valid pointer returned by `hk_rwsem_new`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_rwsem_down_write(r: *mut HkRwSem) {
    // SAFETY: caller contract.
    unsafe { &*r.cast::<RwSem<()>>() }.down_write();
}
export_symbol!(hk_rwsem_down_write);

/// Release a reader/writer semaphore write lock.
///
/// # Safety
/// `r` must be held for writing by the current task.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_rwsem_up_write(r: *mut HkRwSem) {
    // SAFETY: caller contract.
    unsafe { (&*r.cast::<RwSem<()>>()).up_write() };
}
export_symbol!(hk_rwsem_up_write);

/// Free a reader/writer semaphore.
///
/// # Safety
/// `r` must be null or an unshared pointer returned by `hk_rwsem_new`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_rwsem_free(r: *mut HkRwSem) {
    if !r.is_null() {
        // SAFETY: caller contract.
        unsafe { drop(Box::from_raw(r.cast::<RwSem<()>>())) };
    }
}
export_symbol!(hk_rwsem_free);

/// Allocate a kernel `WaitQueue`.
#[unsafe(no_mangle)]
pub extern "C" fn hk_wq_new() -> *mut HkWaitQueue {
    match try_box(WaitQueue::new()) {
        Ok(b) => Box::into_raw(b).cast::<HkWaitQueue>(),
        Err(_) => core::ptr::null_mut(),
    }
}
export_symbol!(hk_wq_new);

/// Wake one waiter on `wq`.
///
/// # Safety
/// `wq` must be a valid pointer returned by `hk_wq_new`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_wq_wake_one(wq: *const HkWaitQueue) {
    // SAFETY: caller contract.
    unsafe { &*wq.cast::<WaitQueue>() }.wake_one();
}
export_symbol!(hk_wq_wake_one);

/// Wake all waiters on `wq`.
///
/// # Safety
/// `wq` must be a valid pointer returned by `hk_wq_new`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_wq_wake_all(wq: *const HkWaitQueue) {
    // SAFETY: caller contract.
    unsafe { &*wq.cast::<WaitQueue>() }.wake_all();
}
export_symbol!(hk_wq_wake_all);

/// Sleep uninterruptibly on `wq` until `pred(ctx)` returns true.
///
/// # Safety
/// `wq` must be valid; `pred(ctx)` must be safe to call repeatedly.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_wq_wait_event(
    wq: *const HkWaitQueue,
    pred: unsafe extern "C" fn(*mut c_void) -> bool,
    ctx: *mut c_void,
) {
    // SAFETY: caller contract.
    let q = unsafe { &*wq.cast::<WaitQueue>() };
    q.wait_event(|| {
        // SAFETY: caller contract.
        unsafe { pred(ctx) }
    });
}
export_symbol!(hk_wq_wait_event);

/// Sleep interruptibly on `wq` until `pred(ctx)` returns true or a signal arrives.
///
/// # Safety
/// `wq` must be valid; `pred(ctx)` must be safe to call repeatedly.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_wq_wait_event_interruptible(
    wq: *const HkWaitQueue,
    pred: unsafe extern "C" fn(*mut c_void) -> bool,
    ctx: *mut c_void,
) -> i32 {
    // SAFETY: caller contract.
    let q = unsafe { &*wq.cast::<WaitQueue>() };
    match q.wait_event_interruptible(|| {
        // SAFETY: caller contract.
        unsafe { pred(ctx) }
    }) {
        Ok(()) => 0,
        Err(e) => e.to_errno_neg(),
    }
}
export_symbol!(hk_wq_wait_event_interruptible);

/// Sleep on `wq` until `pred(ctx)` returns true or `timeout_ms` elapses.
/// Returns `true` if `pred` became true before timeout.
///
/// # Safety
/// `wq` must be valid; `pred(ctx)` must be safe to call repeatedly.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_wq_wait_event_timeout_ms(
    wq: *const HkWaitQueue,
    pred: unsafe extern "C" fn(*mut c_void) -> bool,
    ctx: *mut c_void,
    timeout_ms: u64,
) -> bool {
    // SAFETY: caller contract.
    let q = unsafe { &*wq.cast::<WaitQueue>() };
    let ticks = ms_to_ticks(timeout_ms).max(1);
    q.wait_event_timeout(
        || {
            // SAFETY: caller contract.
            unsafe { pred(ctx) }
        },
        ticks,
    ) != 0
}
export_symbol!(hk_wq_wait_event_timeout_ms);

/// Register `wq` on a `PollTable` during a chardev `poll` callback.
///
/// # Safety
/// `pt` may be null (no-op); when non-null must be a live `*mut HkPollTable`
/// from the current `poll` callback, and `wq` must be a live `HkWaitQueue`
/// that stays alive as long as the file being polled does.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_poll_wait(pt: *mut HkPollTable, wq: *const HkWaitQueue) {
    if pt.is_null() || wq.is_null() {
        return;
    }
    // SAFETY: caller contract.
    let table = unsafe { &mut *pt.cast::<PollTable<'_>>() };
    // SAFETY: caller contract.
    let q = unsafe { &*wq.cast::<WaitQueue>() };
    // SAFETY: caller contract: the queue lives while the file does
    unsafe { table.poll_wait_raw(q) };
}
export_symbol!(hk_poll_wait);

/// Free a `WaitQueue`.
///
/// # Safety
/// `wq` must be null or an unshared pointer returned by `hk_wq_new` with no waiters.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_wq_free(wq: *mut HkWaitQueue) {
    if !wq.is_null() {
        // SAFETY: caller contract.
        unsafe { drop(Box::from_raw(wq.cast::<WaitQueue>())) };
    }
}
export_symbol!(hk_wq_free);

/// Allocate a kernel `Completion`.
#[unsafe(no_mangle)]
pub extern "C" fn hk_comp_new() -> *mut HkCompletion {
    match try_box(Completion::new()) {
        Ok(b) => Box::into_raw(b).cast::<HkCompletion>(),
        Err(_) => core::ptr::null_mut(),
    }
}
export_symbol!(hk_comp_new);

/// Signal one waiter on a `Completion`.
///
/// # Safety
/// `c` must be a valid pointer returned by `hk_comp_new`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_comp_complete(c: *const HkCompletion) {
    // SAFETY: caller contract.
    unsafe { &*c.cast::<Completion>() }.complete();
}
export_symbol!(hk_comp_complete);

/// Signal all waiters on a `Completion`.
///
/// # Safety
/// `c` must be a valid pointer returned by `hk_comp_new`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_comp_complete_all(c: *const HkCompletion) {
    // SAFETY: caller contract.
    unsafe { &*c.cast::<Completion>() }.complete_all();
}
export_symbol!(hk_comp_complete_all);

/// Reset a `Completion` for reuse.
///
/// # Safety
/// `c` must be a valid pointer returned by `hk_comp_new`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_comp_reinit(c: *const HkCompletion) {
    // SAFETY: caller contract.
    unsafe { &*c.cast::<Completion>() }.reinit();
}
export_symbol!(hk_comp_reinit);

/// Wait uninterruptibly on a `Completion`.
///
/// # Safety
/// `c` must be a valid pointer returned by `hk_comp_new`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_comp_wait(c: *const HkCompletion) {
    // SAFETY: caller contract.
    unsafe { &*c.cast::<Completion>() }.wait();
}
export_symbol!(hk_comp_wait);

/// Wait on a `Completion` with timeout in milliseconds. Returns `true` if completed.
///
/// # Safety
/// `c` must be a valid pointer returned by `hk_comp_new`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_comp_wait_timeout_ms(c: *const HkCompletion, timeout_ms: u64) -> bool {
    let ticks = ms_to_ticks(timeout_ms).max(1);
    // SAFETY: caller contract.
    unsafe { &*c.cast::<Completion>() }.wait_timeout(ticks)
}
export_symbol!(hk_comp_wait_timeout_ms);

/// Return `true` if `Completion` has been completed.
///
/// # Safety
/// `c` must be a valid pointer returned by `hk_comp_new`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_comp_is_done(c: *const HkCompletion) -> bool {
    // SAFETY: caller contract.
    unsafe { &*c.cast::<Completion>() }.is_done()
}
export_symbol!(hk_comp_is_done);

/// Free a `Completion`.
///
/// # Safety
/// `c` must be null or an unshared pointer returned by `hk_comp_new`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_comp_free(c: *mut HkCompletion) {
    if !c.is_null() {
        // SAFETY: caller contract.
        unsafe { drop(Box::from_raw(c.cast::<Completion>())) };
    }
}
export_symbol!(hk_comp_free);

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

/// Heap-pinned module timer state.
struct ModTimer {
    timer: TimerList,
    func: unsafe extern "C" fn(*mut c_void),
    ctx: DropCtx,
}

fn mod_timer_trampoline(t: &TimerList) {
    let p = crate::util::addr::word::<ModTimer>(t.data() as u64).cast_const();
    if !p.is_null() {
        // SAFETY: `p` is the pinned `ModTimer` whose `TimerList` is `t`.
        let mt = unsafe { &*p };
        // SAFETY: module timer callback contract.
        unsafe { (mt.func)(mt.ctx.ptr) };
    }
}

/// Allocate a pinned kernel timer (`TimerList`).
///
/// # Safety
/// `func(ctx)` must be safe to call in soft-timer (`hard == false`) or hardirq
/// (`hard == true`) context.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_timer_new(
    func: unsafe extern "C" fn(*mut c_void),
    ctx: *mut c_void,
    drop_ctx: Option<unsafe extern "C" fn(*mut c_void)>,
    hard: bool,
) -> *mut HkTimer {
    let flags = if hard { TIMER_HARD } else { 0 };
    let Ok(b) = try_box(ModTimer {
        timer: TimerList::new(mod_timer_trampoline, flags),
        func,
        ctx: DropCtx {
            ptr: ctx,
            drop_fn: drop_ctx,
        },
    }) else {
        return core::ptr::null_mut();
    };
    let raw = Box::into_raw(b);
    // SAFETY: `raw` stays pinned at this heap address until `hk_timer_free`.
    unsafe { (*raw).timer.set_data(raw as usize) };
    raw.cast::<HkTimer>()
}
export_symbol!(hk_timer_new);

/// Arm or re-arm `t` to fire after `delay_ms` milliseconds.
///
/// # Safety
/// `t` must be a valid pointer returned by `hk_timer_new`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_timer_mod_ms(t: *const HkTimer, delay_ms: u64) -> bool {
    if t.is_null() {
        return false;
    }
    // SAFETY: `ModTimer` is pinned on the heap until `hk_timer_free`.
    let mt = unsafe { &*t.cast::<ModTimer>() };
    let deadline = crate::time::monotonic_ns().saturating_add(delay_ms.saturating_mul(1_000_000));
    // SAFETY: `mt.timer` is never moved before `hk_timer_free`.
    let pin = unsafe { Pin::new_unchecked(&mt.timer) };
    pin.mod_timer_ns(deadline)
}
export_symbol!(hk_timer_mod_ms);

/// Disarm `t` and wait for any running callback to finish.
///
/// # Safety
/// `t` must be a valid pointer returned by `hk_timer_new`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_timer_del_sync(t: *const HkTimer) -> bool {
    if t.is_null() {
        return false;
    }
    // SAFETY: caller contract.
    unsafe { &*t.cast::<ModTimer>() }.timer.del_timer_sync()
}
export_symbol!(hk_timer_del_sync);

/// Disarm synchronously and free a timer returned by `hk_timer_new`.
///
/// # Safety
/// `t` must be null or an unshared pointer returned by `hk_timer_new`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_timer_free(t: *mut HkTimer) {
    if !t.is_null() {
        // SAFETY: `Drop for TimerList` runs `del_timer_sync()` before freeing `ModTimer`.
        unsafe { drop(Box::from_raw(t.cast::<ModTimer>())) };
    }
}
export_symbol!(hk_timer_free);

/// Current `CLOCK_MONOTONIC` timestamp in nanoseconds.
#[unsafe(no_mangle)]
pub extern "C" fn hk_monotonic_ns() -> u64 {
    crate::time::monotonic_ns()
}
export_symbol!(hk_monotonic_ns);

/// Busy-wait for `ms` milliseconds.
#[unsafe(no_mangle)]
pub extern "C" fn hk_mdelay(ms: u64) {
    crate::time::delay::mdelay(ms);
}
export_symbol!(hk_mdelay);

/// Sleep for at least `ms` milliseconds, not interruptible (Linux
/// msleep): thread context.
#[unsafe(no_mangle)]
pub extern "C" fn hk_msleep(ms: u64) {
    // Nobody completes it; a tick more, as the current one is partly over
    Completion::new().wait_timeout(ms_to_ticks(ms) + 1);
}
export_symbol!(hk_msleep);

/// Busy-wait for `us` microseconds.
#[unsafe(no_mangle)]
pub extern "C" fn hk_udelay(us: u64) {
    crate::time::delay::udelay(us);
}
export_symbol!(hk_udelay);

/// Lockdep sleep-context assertion (`might_sleep`).
#[unsafe(no_mangle)]
pub extern "C" fn hk_might_sleep() {
    crate::sync::might_sleep();
}
export_symbol!(hk_might_sleep);

/// Run `cb(ctx)` with `Gfp::ATOMIC` named on this CPU (for allocations in
/// atomic/bottom-half context such as URB completion callbacks).
///
/// # Safety
/// `cb(ctx)` must be safe to call in atomic context without sleeping.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_with_gfp_atomic(
    cb: unsafe extern "C" fn(*mut c_void) -> isize,
    ctx: *mut c_void,
) -> isize {
    crate::util::kalloc::with_gfp(Gfp::ATOMIC, || {
        // SAFETY: caller contract.
        unsafe { cb(ctx) }
    })
}
export_symbol!(hk_with_gfp_atomic);

/// Run `cb(ctx)` inside a `PF_MEMALLOC_NOIO` scope (Linux `memalloc_noio_save` /
/// `memalloc_noio_restore`) so reclaim never re-enters block I/O.
///
/// # Safety
/// `cb(ctx)` must be safe to call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_with_memalloc_noio(
    cb: unsafe extern "C" fn(*mut c_void) -> isize,
    ctx: *mut c_void,
) -> isize {
    crate::mm::memalloc_scope(crate::task::pf::MEMALLOC_NOIO, || {
        // SAFETY: caller contract.
        unsafe { cb(ctx) }
    })
}
export_symbol!(hk_with_memalloc_noio);

/// Allocate a kernel `Ida` (ID allocator).
#[unsafe(no_mangle)]
pub extern "C" fn hk_ida_new() -> *mut HkIda {
    match try_box(Ida::new()) {
        Ok(b) => Box::into_raw(b).cast::<HkIda>(),
        Err(_) => core::ptr::null_mut(),
    }
}
export_symbol!(hk_ida_new);

/// Allocate the lowest free ID from `ida`.
///
/// # Safety
/// `ida` must be a valid pointer returned by `hk_ida_new`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_ida_alloc(ida: *const HkIda) -> u32 {
    // SAFETY: caller contract.
    unsafe { &*ida.cast::<Ida>() }.alloc()
}
export_symbol!(hk_ida_alloc);

/// Return `id` to `ida`.
///
/// # Safety
/// `ida` must be a valid pointer returned by `hk_ida_new`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_ida_free_id(ida: *const HkIda, id: u32) {
    // SAFETY: caller contract.
    unsafe { &*ida.cast::<Ida>() }.free(id);
}
export_symbol!(hk_ida_free_id);

/// Free an `Ida`.
///
/// # Safety
/// `ida` must be null or an unshared pointer returned by `hk_ida_new`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_ida_destroy(ida: *mut HkIda) {
    if !ida.is_null() {
        // SAFETY: caller contract.
        unsafe { drop(Box::from_raw(ida.cast::<Ida>())) };
    }
}
export_symbol!(hk_ida_destroy);

/// Copy `len` bytes from user address `user_src` into kernel buffer `dst`.
///
/// # Safety
/// `dst` must be writable for `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_copy_from_user(dst: *mut u8, user_src: u64, len: usize) -> i32 {
    if len == 0 {
        return 0;
    }
    if dst.is_null() {
        return KernelError::InvalidArgument.to_errno_neg();
    }
    // SAFETY: writable for `len` bytes and the caller's alone (its
    // contract)
    let out = unsafe { out_bytes(dst, len) };
    match crate::uaccess::copy_from_user(out, user_src, len) {
        Ok(_) => 0,
        Err(e) => KernelError::from(e).to_errno_neg(),
    }
}
export_symbol!(hk_copy_from_user);

/// Copy `len` bytes from kernel buffer `src` to user address `user_dst`.
///
/// # Safety
/// `src` must be readable for `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_copy_to_user(user_dst: u64, src: *const u8, len: usize) -> i32 {
    if len == 0 {
        return 0;
    }
    if src.is_null() {
        return KernelError::InvalidArgument.to_errno_neg();
    }
    // SAFETY: caller contract.
    let data = unsafe { core::slice::from_raw_parts(src, len) };
    match crate::uaccess::copy_to_user(user_dst, data) {
        Ok(_) => 0,
        Err(e) => KernelError::from(e).to_errno_neg(),
    }
}
export_symbol!(hk_copy_to_user);
