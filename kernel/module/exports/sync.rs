//! Synchronization primitive exports (mutexes, spinlocks, rwsems, wait queues,
//! completions, and `might_sleep`) for loadable `.ko` modules (`sync/`).

use alloc::boxed::Box;
use core::ffi::c_void;

use crate::export_symbol;
use crate::io::poll::PollTable;
use crate::sync::completion::Completion;
use crate::sync::waitqueue::WaitQueue;
use crate::sync::{IrqSpinlock, Mutex as SleepMutex, RwSem, Spinlock};
use crate::task::sched::ms_to_ticks;
use crate::util::kalloc::try_box;

use super::super::drv_abi::*;

// Locks, wait queues, completions, and might_sleep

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

/// Lockdep sleep-context assertion (`might_sleep`).
#[unsafe(no_mangle)]
pub extern "C" fn hk_might_sleep() {
    crate::sync::might_sleep();
}
export_symbol!(hk_might_sleep);
