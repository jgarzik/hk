//! Generic kernel-wide `extern "C"` exports for loadable driver `.ko` modules
//! (`__ksymtab`).
//!
//! Covers:
//! - Module weak self-reference (`hk_this_module_weak` / `hk_module_weak_free`)
//! - Sync/wait/work/timer/time/uaccess/IDA (`IrqSpinlock`, `RwSem`, `WaitQueue`,
//!   `Completion`, `Workqueue`, `Work`, `DelayedWork`, `TimerList`, `Ida`,
//!   `copy_from_user`/`copy_to_user`, `with_gfp(ATOMIC)`, `MEMALLOC_NOIO`)
//! - Device model & sysfs (`BusType`, `Class`, `Driver`, `Device`, `KNode`,
//!   `Attr`, `BinAttr`, `OwnedActiveBreak`)
//! - PCI (`PciDevice`, `PciIds`, BARs, config space, power, INTx IRQ)
//! - MMIO / DMA / IRQ (`ioremap`, coherent DMA, DMA frames, sync, `request_irq`)
//! - CharDev (`CharDevice`, custom `FileOps` surviving hot-unplug, `IovDest`/`IovSource`)
//! - GenDisk / Bio (`register_blkdev`, `add_disk`, `del_gendisk`, `Bio`, `bio_endio`)
//! - TTY / Console (dynamic `Tty`, `TtyCharDyn`, `DynTtyConsole`)
//! - Tracepoints (`TraceSystem`, `TraceEvent`, `emit`)
//!
//! Strictly ZERO SCSI-specific or USB-specific symbols live here.

use alloc::borrow::Cow;
use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::any::Any;
use core::ffi::c_void;
use core::pin::Pin;
use core::sync::atomic::{AtomicPtr, Ordering};

use crate::base::bus::BusType;
use crate::base::class::Class;
use crate::base::core::{DevNode, Device, DeviceInfo, device_create};
use crate::base::dd;
use crate::base::driver::{Bound, Driver};
use crate::block::blkdev::{
    self, BdevOpen, Bio, BioFlags, BioOp, BlockDevice, BlockDriver, Disk, Medium, QueueLimits,
    RequestQueue, WriteCache, bio_endio,
};
use crate::block::genhd::{add_disk, del_gendisk, disk_name};
use crate::console::{self, ConsoleDriver, ConsoleFlags};
use crate::export_symbol;
use crate::fs::File;
use crate::fs::chardev::{self, CharDevice, DevId};
use crate::fs::file::{FileOps, RwFlags, generic_llseek};
use crate::fs::iov_iter::{IovDest, IovSource};
use crate::fs::kernfs::{Attr, BinAttr, KNode, OwnedActiveBreak, SysBuf};
use crate::hw::dma::{self, DmaDirection};
use crate::hw::pci::driver::{PCI_BUS, PciDeviceId, PciIds, pci_dev, purge_dynids};
use crate::io::poll::PollTable;
use crate::irq::{self, IrqHandler, IrqRegistration, IrqReturn};
use crate::mm::page_alloc::Gfp;
use crate::module::{self, Module};
use crate::sync::completion::Completion;
use crate::sync::waitqueue::WaitQueue;
use crate::sync::{IrqSpinlock, RwSem};
use crate::task::percpu::ms_to_ticks;
use crate::task::workqueue::{self, DelayedWork, SYSTEM_WQ, Work, Workqueue};
use crate::time::timer::{TIMER_HARD, TimerList};
use crate::trace::{self, TraceEvent, TraceSystem};
use crate::tty::termios::{KTermios, Termios};
use crate::tty::{self, DynTtyConsole, Tty, TtyCharDyn, TtyDriver};
use crate::util::error::KernelError;
use crate::util::ida::Ida;
use crate::util::kalloc::{try_arc, try_box};

use super::drv_abi::*;
use super::fs_abi::HkFile;

// ============================================================================
// Internal conversion helpers
// ============================================================================

#[inline]
pub(super) fn errno_to_err(rc: i32) -> KernelError {
    KernelError::from_errno(rc.unsigned_abs() as i32).unwrap_or(KernelError::Io)
}

#[inline]
pub(super) fn set_err(err_out: *mut i32, e: KernelError) {
    if !err_out.is_null() {
        // SAFETY: caller provided a valid writable `err_out`.
        unsafe { *err_out = e.to_errno_neg() };
    }
}

/// Read a UTF-8 string slice from `(ptr, len)` passed across FFI.
///
/// # Safety
/// If `len > 0`, `ptr` must point to `len` readable bytes.
pub(super) unsafe fn str_from_raw<'a>(ptr: *const u8, len: usize) -> Result<&'a str, KernelError> {
    if len == 0 {
        return Ok("");
    }
    if ptr.is_null() {
        return Err(KernelError::InvalidArgument);
    }
    // SAFETY: caller contract.
    let bytes = unsafe { core::slice::from_raw_parts(ptr, len) };
    core::str::from_utf8(bytes).map_err(|_| KernelError::InvalidArgument)
}

/// Copy `src` into `(buf, cap)` returning total byte length of `src`.
///
/// # Safety
/// If `cap > 0`, `buf` must be writable for `cap` bytes.
pub(super) unsafe fn copy_str_out(src: &str, buf: *mut u8, cap: usize) -> usize {
    let bytes = src.as_bytes();
    if !buf.is_null() && cap > 0 {
        let n = bytes.len().min(cap);
        // SAFETY: caller contract.
        unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), buf, n) };
    }
    bytes.len()
}

/// Borrow an `&Arc<Device>` from a `*const HkDevice` without altering its refcount.
///
/// # Safety
/// `dev` must point to a live `Device` owned by an `Arc<Device>`.
pub(super) unsafe fn device_arc_borrow(
    dev: *const HkDevice,
) -> core::mem::ManuallyDrop<Arc<Device>> {
    // SAFETY: `Device` is always allocated inside `Arc<Device>`.
    core::mem::ManuallyDrop::new(unsafe { Arc::from_raw(dev.cast::<Device>()) })
}

/// Upgrade an optional `*const HkModWeak` to `Option<Arc<Module>>`.
///
/// # Safety
/// `owner` must be null or a valid pointer returned by `hk_this_module_weak`.
pub(super) unsafe fn owner_upgrade(owner: *const HkModWeak) -> Option<Arc<Module>> {
    if owner.is_null() {
        return None;
    }
    // SAFETY: caller contract.
    unsafe { &*owner.cast::<Weak<Module>>() }.upgrade()
}

/// Owned raw context pointer with optional drop callback.
pub(super) struct DropCtx {
    pub(super) ptr: *mut c_void,
    pub(super) drop_fn: Option<unsafe extern "C" fn(*mut c_void)>,
}

impl DropCtx {
    #[inline]
    pub(super) fn disarm(&mut self) {
        self.drop_fn = None;
    }
    #[inline]
    pub(super) fn as_ptr(&self) -> *mut c_void {
        self.ptr
    }
}

// SAFETY: module owns the opaque context and warrants thread-safety across callbacks.
unsafe impl Send for DropCtx {}
// SAFETY: module owns the opaque context and warrants thread-safety across callbacks.
unsafe impl Sync for DropCtx {}

impl Drop for DropCtx {
    fn drop(&mut self) {
        if let Some(f) = self.drop_fn {
            // SAFETY: module provided `drop_fn` matching `self.ptr`.
            unsafe { f(self.ptr) };
        }
    }
}

// ============================================================================
// 1. Module self-reference
// ============================================================================

/// Capture a weak reference to the currently initializing module (call inside
/// `mod_init()`, pass to `hk_register_chardev`/`hk_disk_add`/`hk_tty_create`,
/// and free in `mod_exit()` via `hk_module_weak_free`).
#[unsafe(no_mangle)]
pub extern "C" fn hk_this_module_weak() -> *mut HkModWeak {
    let Some(m) = module::current_loading_module() else {
        return core::ptr::null_mut();
    };
    match try_box(Arc::downgrade(&m)) {
        Ok(b) => Box::into_raw(b).cast::<HkModWeak>(),
        Err(_) => core::ptr::null_mut(),
    }
}
export_symbol!(hk_this_module_weak);

/// Another reference to the module `w` refers to, to be freed like the
/// first; null if `w` is, or when out of memory.
///
/// # Safety
/// `w` must be null or a live pointer returned by `hk_this_module_weak` or
/// this function.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_module_weak_clone(w: *const HkModWeak) -> *mut HkModWeak {
    if w.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: caller contract.
    let weak = unsafe { &*w.cast::<Weak<Module>>() }.clone();
    match try_box(weak) {
        Ok(b) => Box::into_raw(b).cast::<HkModWeak>(),
        Err(_) => core::ptr::null_mut(),
    }
}
export_symbol!(hk_module_weak_clone);

/// Free a weak module reference.
///
/// # Safety
/// `w` must be null or a pointer returned by `hk_this_module_weak` or
/// `hk_module_weak_clone` not yet freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_module_weak_free(w: *mut HkModWeak) {
    if !w.is_null() {
        // SAFETY: caller contract.
        unsafe { drop(Box::from_raw(w.cast::<Weak<Module>>())) };
    }
}
export_symbol!(hk_module_weak_free);

/// Pin the module `w` refers to, until `hk_module_put` (Linux
/// try_module_get); null if it is gone or unloading. Allocates nothing.
///
/// # Safety
/// `w` must be null or a live pointer returned by `hk_this_module_weak` or
/// `hk_module_weak_clone`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_module_try_get(w: *const HkModWeak) -> *mut HkModRef {
    // SAFETY: caller contract.
    unsafe { owner_upgrade(w) }
        .and_then(|m| module::try_module_get(&m))
        .map_or(core::ptr::null_mut(), |r| r.into_raw().cast_mut().cast())
}
export_symbol!(hk_module_try_get);

/// Undo `hk_module_try_get` (Linux module_put).
///
/// # Safety
/// `r` must be null or a pointer returned by `hk_module_try_get` not yet put.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_module_put(r: *mut HkModRef) {
    if !r.is_null() {
        // SAFETY: caller contract.
        drop(unsafe { module::ModuleRef::from_raw(r.cast_const().cast()) });
    }
}
export_symbol!(hk_module_put);

// ============================================================================
// 2. Sync, wait queues, completions, workqueues, timers, time, alloc, IDA
// ============================================================================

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
/// from the current `poll` callback, and `wq` must be a live `HkWaitQueue`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_poll_wait(pt: *mut HkPollTable, wq: *const HkWaitQueue) {
    if pt.is_null() || wq.is_null() {
        return;
    }
    // SAFETY: caller contract.
    let table = unsafe { &mut *pt.cast::<PollTable<'_>>() };
    // SAFETY: caller contract.
    let q = unsafe { &*wq.cast::<WaitQueue>() };
    table.poll_wait(q);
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
    match Workqueue::create_dynamic(String::from(n), flags) {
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
    workqueue::flush_workqueue_sync(q);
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
    let dw = DelayedWork::new(move || {
        // SAFETY: caller contract.
        unsafe { func(owned.as_ptr()) };
    });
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
    let p = t.data() as *const ModTimer;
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
    // SAFETY: caller contract.
    let out = unsafe { core::slice::from_raw_parts_mut(dst, len) };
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

// ============================================================================
// 3. Device model & sysfs (`base/`, `fs/kernfs`)
// ============================================================================

struct ModBusState {
    ops: HkBusOps,
}

impl Drop for ModBusState {
    fn drop(&mut self) {
        if let Some(f) = self.ops.drop_ctx {
            // SAFETY: module drop callback matches `ops.ctx`.
            unsafe { f(self.ops.ctx) };
        }
    }
}

fn mod_bus_match(dev: &Device, drv: &'static Driver) -> bool {
    let st_ptr = drv.bus.priv_ctx as *const ModBusState;
    if st_ptr.is_null() {
        return false;
    }
    // SAFETY: `priv_ctx` holds a live `ModBusState` for the bus's lifetime.
    let st = unsafe { &*st_ptr };
    // SAFETY: module match callback contract.
    unsafe {
        (st.ops.matches)(
            st.ops.ctx,
            core::ptr::from_ref(dev).cast::<HkDevice>(),
            core::ptr::from_ref(drv).cast::<HkDriver>(),
        )
    }
}

fn mod_bus_uevent(dev: &Device, env: &mut Vec<Vec<u8>>) {
    let Some(bus) = dev.bus else { return };
    let st_ptr = bus.priv_ctx as *const ModBusState;
    if st_ptr.is_null() {
        return;
    }
    // SAFETY: `priv_ctx` holds a live `ModBusState`.
    let st = unsafe { &*st_ptr };
    if let Some(f) = st.ops.uevent {
        // SAFETY: module uevent callback contract.
        unsafe {
            f(
                st.ops.ctx,
                core::ptr::from_ref(dev).cast::<HkDevice>(),
                core::ptr::from_mut(env).cast::<HkUeventEnv>(),
            );
        }
    }
}

fn mod_bus_drv_attrs(drv: &'static Driver, dir: &Arc<KNode>) {
    let st_ptr = drv.bus.priv_ctx as *const ModBusState;
    if st_ptr.is_null() {
        return;
    }
    // SAFETY: `priv_ctx` holds a live `ModBusState`.
    let st = unsafe { &*st_ptr };
    if let Some(f) = st.ops.drv_attrs {
        // SAFETY: module drv_attrs callback contract.
        unsafe {
            f(
                st.ops.ctx,
                core::ptr::from_ref(drv).cast::<HkDriver>(),
                Arc::as_ptr(dir).cast::<HkKNode>(),
            );
        }
    }
}

/// Append a `KEY=VALUE` string to a uevent environment collector.
///
/// # Safety
/// `env` must be a live `*mut HkUeventEnv` passed to a `uevent` callback;
/// `kv` must be readable for `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_uevent_add(env: *mut HkUeventEnv, kv: *const u8, len: usize) {
    if env.is_null() || kv.is_null() || len == 0 {
        return;
    }
    // SAFETY: caller contract.
    let vec = unsafe { &mut *env.cast::<Vec<Vec<u8>>>() };
    // SAFETY: caller contract.
    let slice = unsafe { core::slice::from_raw_parts(kv, len) };
    let mut item = Vec::new();
    if item.try_reserve_exact(len).is_ok() {
        item.extend_from_slice(slice);
        vec.push(item);
    }
}
export_symbol!(hk_uevent_add);

/// Register a dynamic `BusType` under `/sys/bus/<name>`.
///
/// # Safety
/// `name` must be valid UTF-8 for `name_len` bytes; `ops` must be a valid `*const HkBusOps`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_bus_register(
    name: *const u8,
    name_len: usize,
    ops: *const HkBusOps,
) -> *mut HkBus {
    if ops.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: caller contract.
    let ops_val = unsafe { *ops };
    let mut ctx_guard = DropCtx {
        ptr: ops_val.ctx,
        drop_fn: ops_val.drop_ctx,
    };
    // SAFETY: caller contract.
    let Ok(n) = (unsafe { str_from_raw(name, name_len) }) else {
        return core::ptr::null_mut();
    };
    let has_uevent = ops_val.uevent.is_some();
    let has_drv_attrs = ops_val.drv_attrs.is_some();
    ctx_guard.disarm();
    let Ok(st) = try_box(ModBusState { ops: ops_val }) else {
        return core::ptr::null_mut();
    };
    let st_raw = Box::into_raw(st);
    match BusType::register_dynamic(
        String::from(n),
        mod_bus_match,
        has_uevent.then_some(mod_bus_uevent),
        has_drv_attrs.then_some(mod_bus_drv_attrs),
        st_raw as usize,
    ) {
        Ok(bus) => core::ptr::from_ref(bus).cast_mut().cast::<HkBus>(),
        Err(_) => {
            // SAFETY: registration failed; reclaim `st_raw`.
            unsafe { drop(Box::from_raw(st_raw)) };
            core::ptr::null_mut()
        }
    }
}
export_symbol!(hk_bus_register);

/// Unregister and free a dynamic `BusType`.
///
/// # Safety
/// `bus` must be null or a pointer returned by `hk_bus_register` with all drivers
/// and devices already removed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_bus_unregister(bus: *mut HkBus) {
    if bus.is_null() {
        return;
    }
    // SAFETY: caller contract.
    let b = unsafe { &*bus.cast::<BusType>() };
    let st_raw = b.priv_ctx as *mut ModBusState;
    // SAFETY: caller contract.
    unsafe { BusType::unregister_dynamic(b) };
    if !st_raw.is_null() {
        // SAFETY: `st_raw` was allocated in `hk_bus_register` and is now unreachable.
        unsafe { drop(Box::from_raw(st_raw)) };
    }
}
export_symbol!(hk_bus_unregister);

/// Iterate over every device currently registered on `bus`, passing borrowed
/// `*const HkDevice` handles. Iteration stops early if `cb` returns `false`.
///
/// # Safety
/// `bus` must be a valid `*const HkBus`; `cb(dev, ctx)` must be safe to call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_bus_for_each_dev(
    bus: *const HkBus,
    cb: unsafe extern "C" fn(*const HkDevice, *mut c_void) -> bool,
    ctx: *mut c_void,
) {
    if bus.is_null() {
        return;
    }
    // SAFETY: caller contract.
    let b = unsafe { &*bus.cast::<BusType>() };
    for dev in b.devices() {
        // SAFETY: `dev` is alive for the duration of the callback.
        if !unsafe { cb(Arc::as_ptr(&dev).cast::<HkDevice>(), ctx) } {
            break;
        }
    }
}
export_symbol!(hk_bus_for_each_dev);

struct ModClassState {
    ops: HkClassOps,
}

impl Drop for ModClassState {
    fn drop(&mut self) {
        if let Some(f) = self.ops.drop_ctx {
            // SAFETY: module drop callback matches `ops.ctx`.
            unsafe { f(self.ops.ctx) };
        }
    }
}

fn call_devnode(f: HkDevnodeFn, ctx: *mut c_void, dev: &Device) -> Option<DevNode> {
    let mut buf = [0u8; 128];
    let mut len = 0usize;
    let mut mode = 0u16;
    // SAFETY: `buf` is valid for `buf.len()` bytes; `len` and `mode` are valid locals.
    let ok = unsafe {
        f(
            ctx,
            core::ptr::from_ref(dev).cast::<HkDevice>(),
            buf.as_mut_ptr(),
            buf.len(),
            &raw mut len,
            &raw mut mode,
        )
    };
    if !ok {
        return None;
    }
    let n = len.min(buf.len());
    let s = core::str::from_utf8(&buf[..n]).ok()?;
    Some(DevNode {
        name: String::from(s),
        mode,
    })
}

fn mod_class_devnode(dev: &Device) -> Option<DevNode> {
    let cls = dev.class?;
    let st_ptr = cls.priv_ctx as *const ModClassState;
    if st_ptr.is_null() {
        return None;
    }
    // SAFETY: `priv_ctx` holds a live `ModClassState`.
    let st = unsafe { &*st_ptr };
    let f = st.ops.devnode?;
    call_devnode(f, st.ops.ctx, dev)
}

fn mod_class_uevent(dev: &Device, env: &mut Vec<Vec<u8>>) {
    let Some(cls) = dev.class else { return };
    let st_ptr = cls.priv_ctx as *const ModClassState;
    if st_ptr.is_null() {
        return;
    }
    // SAFETY: `priv_ctx` holds a live `ModClassState`.
    let st = unsafe { &*st_ptr };
    if let Some(f) = st.ops.uevent {
        // SAFETY: module uevent callback contract.
        unsafe {
            f(
                st.ops.ctx,
                core::ptr::from_ref(dev).cast::<HkDevice>(),
                core::ptr::from_mut(env).cast::<HkUeventEnv>(),
            );
        }
    }
}

/// Register a dynamic `Class` under `/sys/class/<name>`.
///
/// # Safety
/// `name` must be valid UTF-8 for `name_len` bytes; `ops` may be null for defaults.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_class_register(
    name: *const u8,
    name_len: usize,
    ops: *const HkClassOps,
) -> *mut HkClass {
    let ops_val = if ops.is_null() {
        HkClassOps {
            ctx: core::ptr::null_mut(),
            devnode: None,
            uevent: None,
            drop_ctx: None,
            is_block: false,
            _pad: [0; 7],
        }
    } else {
        // SAFETY: caller contract.
        unsafe { *ops }
    };
    let mut ctx_guard = DropCtx {
        ptr: ops_val.ctx,
        drop_fn: ops_val.drop_ctx,
    };
    // SAFETY: caller contract.
    let Ok(n) = (unsafe { str_from_raw(name, name_len) }) else {
        return core::ptr::null_mut();
    };
    let has_devnode = ops_val.devnode.is_some();
    let has_uevent = ops_val.uevent.is_some();
    let is_block = ops_val.is_block;
    ctx_guard.disarm();
    let Ok(st) = try_box(ModClassState { ops: ops_val }) else {
        return core::ptr::null_mut();
    };
    let st_raw = Box::into_raw(st);
    match Class::register_dynamic(
        String::from(n),
        has_devnode.then_some(mod_class_devnode),
        is_block,
        has_uevent.then_some(mod_class_uevent),
        st_raw as usize,
    ) {
        Ok(cls) => core::ptr::from_ref(cls).cast_mut().cast::<HkClass>(),
        Err(_) => {
            // SAFETY: registration failed; reclaim `st_raw`.
            unsafe { drop(Box::from_raw(st_raw)) };
            core::ptr::null_mut()
        }
    }
}
export_symbol!(hk_class_register);

/// Unregister and free a dynamic `Class`.
///
/// # Safety
/// `cls` must be null or a pointer returned by `hk_class_register` with no
/// remaining devices.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_class_unregister(cls: *mut HkClass) {
    if cls.is_null() {
        return;
    }
    // SAFETY: caller contract.
    let c = unsafe { &*cls.cast::<Class>() };
    let st_raw = c.priv_ctx as *mut ModClassState;
    // SAFETY: caller contract.
    unsafe { Class::unregister_dynamic(c) };
    if !st_raw.is_null() {
        // SAFETY: `st_raw` was allocated in `hk_class_register` and is now unreachable.
        unsafe { drop(Box::from_raw(st_raw)) };
    }
}
export_symbol!(hk_class_unregister);

struct ModDriverState {
    ops: HkDriverOps,
    /// Optional leaked PCI IDs slice + `PciIds` wrapper (set by `hk_pci_driver_register`).
    pci_ids: Option<(*mut PciIds, *mut [PciDeviceId])>,
}

impl Drop for ModDriverState {
    fn drop(&mut self) {
        if let Some(f) = self.ops.drop_ctx {
            // SAFETY: module drop callback matches `ops.ctx`.
            unsafe { f(self.ops.ctx) };
        }
    }
}

struct ModBound {
    ptr: *mut c_void,
    remove_fn: Option<unsafe extern "C" fn(*mut c_void)>,
    shutdown_fn: Option<unsafe extern "C" fn(*mut c_void)>,
    drop_fn: Option<unsafe extern "C" fn(*mut c_void)>,
}

// SAFETY: module bound driver state is owned by the bound device and warranted Send + Sync.
unsafe impl Send for ModBound {}
// SAFETY: module bound driver state is owned by the bound device and warranted Send + Sync.
unsafe impl Sync for ModBound {}

impl Bound for ModBound {
    fn as_any(&self) -> &dyn Any {
        self
    }

    fn shutdown(&self) {
        if let Some(f) = self.shutdown_fn {
            // SAFETY: module shutdown callback contract.
            unsafe { f(self.ptr) };
        }
    }

    fn remove(&self) {
        if let Some(f) = self.remove_fn {
            // SAFETY: module remove callback contract.
            unsafe { f(self.ptr) };
        }
    }
}

impl Drop for ModBound {
    fn drop(&mut self) {
        if let Some(f) = self.drop_fn {
            // SAFETY: module drop callback contract.
            unsafe { f(self.ptr) };
        }
    }
}

static EMPTY_IDS: () = ();

fn mod_driver_probe(dev: &Arc<Device>) -> Result<Box<dyn Bound>, KernelError> {
    let drv = dev.driver().ok_or(KernelError::NoDevice)?;
    let st_ptr = drv.priv_ctx as *const ModDriverState;
    if st_ptr.is_null() {
        return Err(KernelError::NoDevice);
    }
    // Pre-allocate the `ModBound` wrapper before invoking the module's probe so
    // an OOM here never leaves a live probed device to roll back.
    let slot = try_box(core::mem::MaybeUninit::<ModBound>::uninit())?;
    // SAFETY: `priv_ctx` holds a live `ModDriverState` (protected by `ProbeGuard`).
    let st = unsafe { &*st_ptr };
    let mut bound_ptr: *mut c_void = core::ptr::null_mut();
    // SAFETY: module probe callback contract.
    let rc = unsafe {
        (st.ops.probe)(
            st.ops.ctx,
            Arc::as_ptr(dev).cast::<HkDevice>(),
            &raw mut bound_ptr,
        )
    };
    if rc != 0 {
        return Err(errno_to_err(rc));
    }
    Ok(Box::write(
        slot,
        ModBound {
            ptr: bound_ptr,
            remove_fn: st.ops.remove,
            shutdown_fn: st.ops.shutdown,
            drop_fn: st.ops.drop_bound,
        },
    ))
}

/// Register a dynamic `Driver` on `bus`.
///
/// # Safety
/// `name` (and optional `mod_name`) must be valid UTF-8; `bus` and `ops` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_driver_register(
    name: *const u8,
    name_len: usize,
    bus: *const HkBus,
    mod_name: *const u8,
    mod_name_len: usize,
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
    if bus.is_null() {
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
    ctx_guard.disarm();
    let Ok(st) = try_box(ModDriverState {
        ops: ops_val,
        pci_ids: None,
    }) else {
        return core::ptr::null_mut();
    };
    let st_raw = Box::into_raw(st);
    // SAFETY: `bus` is a valid `&'static BusType`.
    let bus_ref = unsafe { &*bus.cast::<BusType>() };
    match Driver::register_dynamic(
        String::from(n),
        bus_ref,
        mname,
        &EMPTY_IDS,
        mod_driver_probe,
        st_raw as usize,
    ) {
        Ok(drv) => core::ptr::from_ref(drv).cast_mut().cast::<HkDriver>(),
        Err(_) => {
            // SAFETY: registration failed; reclaim `st_raw`.
            unsafe { drop(Box::from_raw(st_raw)) };
            core::ptr::null_mut()
        }
    }
}
export_symbol!(hk_driver_register);

/// Unregister, unbind all devices, and free a dynamic `Driver`.
///
/// # Safety
/// `drv` must be null or a pointer returned by `hk_driver_register`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_driver_unregister(drv: *mut HkDriver) {
    if drv.is_null() {
        return;
    }
    // SAFETY: caller contract.
    let d = unsafe { &*drv.cast::<Driver>() };
    let st_raw = d.priv_ctx as *mut ModDriverState;
    // SAFETY: drains probes, unbinds all devices, frees `Driver`.
    unsafe { Driver::unregister_dynamic(d) };
    if !st_raw.is_null() {
        // SAFETY: `st_raw` is unreachable after `unregister_dynamic`.
        unsafe { drop(Box::from_raw(st_raw)) };
    }
}
export_symbol!(hk_driver_unregister);

/// Return the opaque `ops.ctx` registered for a dynamic driver (or null for built-in drivers).
///
/// # Safety
/// `drv` must be a valid `*const HkDriver`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_driver_ctx(drv: *const HkDriver) -> *mut c_void {
    if drv.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: caller contract.
    let d = unsafe { &*drv.cast::<Driver>() };
    let st_ptr = d.priv_ctx as *const ModDriverState;
    if st_ptr.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: `priv_ctx` holds a live `ModDriverState`.
    unsafe { (*st_ptr).ops.ctx }
}
export_symbol!(hk_driver_ctx);

/// Copy a driver's name into `(buf, cap)` and return its full byte length.
///
/// # Safety
/// `drv` must be valid; if `cap > 0`, `buf` must be writable for `cap` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_driver_name(drv: *const HkDriver, buf: *mut u8, cap: usize) -> usize {
    if drv.is_null() {
        return 0;
    }
    // SAFETY: caller contract.
    let d = unsafe { &*drv.cast::<Driver>() };
    // SAFETY: caller contract.
    unsafe { copy_str_out(d.name, buf, cap) }
}
export_symbol!(hk_driver_name);

/// Probe all unbound devices on `drv`'s bus matching `drv` (`driver_attach`).
///
/// # Safety
/// `drv` must be a valid registered `*const HkDriver`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_driver_attach(drv: *const HkDriver) {
    if drv.is_null() {
        return;
    }
    // SAFETY: caller contract.
    dd::driver_attach(unsafe { &*drv.cast::<Driver>() });
}
export_symbol!(hk_driver_attach);

/// Bind `dev` to `drv` directly (`driver_probe_device`).
///
/// # Safety
/// `drv` and `dev` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_driver_probe_device(drv: *const HkDriver, dev: *const HkDevice) -> i32 {
    if drv.is_null() || dev.is_null() {
        return KernelError::InvalidArgument.to_errno_neg();
    }
    // SAFETY: caller contract.
    let d_ref = unsafe { &*drv.cast::<Driver>() };
    // SAFETY: caller contract.
    let dev_arc = unsafe { device_arc_borrow(dev) };
    match dd::driver_probe_device(d_ref, &dev_arc) {
        Ok(()) => 0,
        Err(e) => e.to_errno_neg(),
    }
}
export_symbol!(hk_driver_probe_device);

/// Wrapper storing a module's opaque `Device.data` pointer with its drop callback.
struct ModDevData(DropCtx);

/// Create and register a device (`device_create`). Returns an owned `*mut HkDevice`
/// that must be released with `hk_device_put` (after `hk_device_del` when removing).
///
/// # Safety
/// `args` must be valid; all non-null pointers inside `args` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_device_create(
    args: *const HkDeviceCreateArgs,
    err_out: *mut i32,
) -> *mut HkDevice {
    if args.is_null() {
        set_err(err_out, KernelError::InvalidArgument);
        return core::ptr::null_mut();
    }
    // SAFETY: caller contract.
    let a = unsafe { *args };
    let mut data_guard = DropCtx {
        ptr: a.data,
        drop_fn: a.drop_data,
    };
    let mut devnode_guard = DropCtx {
        ptr: a.devnode_ctx,
        drop_fn: a.drop_devnode_ctx,
    };
    // SAFETY: caller contract.
    let name = match unsafe { str_from_raw(a.name, a.name_len) } {
        Ok(s) => String::from(s),
        Err(e) => {
            set_err(err_out, e);
            return core::ptr::null_mut();
        }
    };
    let devtype_owned = if a.devtype.is_null() || a.devtype_len == 0 {
        None
    } else {
        // SAFETY: caller contract.
        match unsafe { str_from_raw(a.devtype, a.devtype_len) } {
            Ok(s) => Some(String::from(s)),
            Err(e) => {
                set_err(err_out, e);
                return core::ptr::null_mut();
            }
        }
    };
    let data = if a.data.is_null() && a.drop_data.is_none() {
        data_guard.disarm();
        None
    } else {
        data_guard.disarm();
        match try_arc(ModDevData(DropCtx {
            ptr: a.data,
            drop_fn: a.drop_data,
        })) {
            Ok(d) => Some(d as Arc<dyn Any + Send + Sync>),
            Err(e) => {
                set_err(err_out, e);
                return core::ptr::null_mut();
            }
        }
    };
    let devnode_dyn = if let Some(f) = a.devnode {
        devnode_guard.disarm();
        let ctx_owned = DropCtx {
            ptr: a.devnode_ctx,
            drop_fn: a.drop_devnode_ctx,
        };
        match try_box(move |dev: &Device| call_devnode(f, ctx_owned.as_ptr(), dev)) {
            Ok(b) => Some(b as Box<dyn Fn(&Device) -> Option<DevNode> + Send + Sync>),
            Err(e) => {
                set_err(err_out, e);
                return core::ptr::null_mut();
            }
        }
    } else {
        None
    };
    let attrs_dyn = if let Some(f) = a.attrs {
        let ctx_ptr = a.attrs_ctx;
        match try_box(move |dev: &Arc<Device>| {
            // SAFETY: module attrs callback contract.
            let rc = unsafe { f(ctx_ptr, Arc::as_ptr(dev).cast::<HkDevice>()) };
            if rc == 0 {
                Ok(())
            } else {
                Err(errno_to_err(rc))
            }
        }) {
            Ok(b) => Some(b as Box<dyn FnOnce(&Arc<Device>) -> Result<(), KernelError>>),
            Err(e) => {
                set_err(err_out, e);
                return core::ptr::null_mut();
            }
        }
    } else {
        None
    };

    let parent_guard = if a.parent.is_null() {
        None
    } else {
        // SAFETY: `a.parent`, when non-null, is a live `Arc<Device>` pointer.
        Some(unsafe { device_arc_borrow(a.parent) })
    };
    let bus = if a.bus.is_null() {
        None
    } else {
        // SAFETY: `a.bus`, when non-null, is a live `&'static BusType`.
        Some(unsafe { &*a.bus.cast::<BusType>() })
    };
    let class = if a.class.is_null() {
        None
    } else {
        // SAFETY: `a.class`, when non-null, is a live `&'static Class`.
        Some(unsafe { &*a.class.cast::<Class>() })
    };
    let devt = a.has_devt.then(|| DevId::new(a.major, a.minor));

    let info = DeviceInfo {
        name,
        parent: parent_guard.as_deref(),
        bus,
        class,
        devt,
        devnode: None,
        devnode_dyn,
        devtype: None,
        devtype_owned,
        data,
        attrs: None,
        attrs_dyn,
        ns: 0,
        dir: None,
    };

    match device_create(info) {
        Ok(dev) => Arc::into_raw(dev).cast_mut().cast::<HkDevice>(),
        Err(e) => {
            set_err(err_out, e);
            core::ptr::null_mut()
        }
    }
}
export_symbol!(hk_device_create);

/// Increment the reference count of `dev`, returning a new owned handle.
///
/// # Safety
/// `dev` must be a valid `*const HkDevice`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_device_get(dev: *const HkDevice) -> *mut HkDevice {
    if dev.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: `Device` is always allocated inside `Arc<Device>`.
    unsafe { Arc::increment_strong_count(dev.cast::<Device>()) };
    dev.cast_mut()
}
export_symbol!(hk_device_get);

/// Release one owned reference to `dev`.
///
/// # Safety
/// `dev` must be null or an owned pointer from `hk_device_create`/`hk_device_get`/
/// `hk_device_parent`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_device_put(dev: *mut HkDevice) {
    if !dev.is_null() {
        // SAFETY: caller contract.
        unsafe { drop(Arc::from_raw(dev.cast::<Device>())) };
    }
}
export_symbol!(hk_device_put);

/// Unregister `dev` from sysfs, devtmpfs, and its bus (`Device::del`).
///
/// # Safety
/// `dev` must be a valid `*const HkDevice`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_device_del(dev: *const HkDevice) {
    if dev.is_null() {
        return;
    }
    // SAFETY: caller contract.
    let d = unsafe { device_arc_borrow(dev) };
    d.del();
}
export_symbol!(hk_device_del);

/// Return the opaque `data` pointer attached to `dev` at creation (or null).
///
/// # Safety
/// `dev` must be a valid `*const HkDevice`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_device_data(dev: *const HkDevice) -> *mut c_void {
    if dev.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: caller contract.
    let d = unsafe { &*dev.cast::<Device>() };
    d.data::<ModDevData>()
        .map_or(core::ptr::null_mut(), |m| m.0.ptr)
}
export_symbol!(hk_device_data);

/// Return the opaque bound driver state pointer (`drvdata`) of `dev` (or null).
///
/// # Safety
/// `dev` must be a valid `*const HkDevice`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_device_drvdata(dev: *const HkDevice) -> *mut c_void {
    if dev.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: caller contract.
    let d = unsafe { &*dev.cast::<Device>() };
    let Some(b) = d.drvdata() else {
        return core::ptr::null_mut();
    };
    b.as_any()
        .downcast_ref::<ModBound>()
        .map_or(core::ptr::null_mut(), |mb| mb.ptr)
}
export_symbol!(hk_device_drvdata);

/// Return an owned reference to `dev`'s parent device (or null). Release with `hk_device_put`.
///
/// # Safety
/// `dev` must be a valid `*const HkDevice`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_device_parent(dev: *const HkDevice) -> *mut HkDevice {
    if dev.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: caller contract.
    let d = unsafe { &*dev.cast::<Device>() };
    match d.parent() {
        Some(p) => Arc::into_raw(p.clone()).cast_mut().cast::<HkDevice>(),
        None => core::ptr::null_mut(),
    }
}
export_symbol!(hk_device_parent);

/// Return the driver currently bound to `dev` (borrowed, or null).
///
/// # Safety
/// `dev` must be a valid `*const HkDevice`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_device_driver(dev: *const HkDevice) -> *const HkDriver {
    if dev.is_null() {
        return core::ptr::null();
    }
    // SAFETY: caller contract.
    let d = unsafe { &*dev.cast::<Device>() };
    match d.driver() {
        Some(drv) => core::ptr::from_ref(drv).cast::<HkDriver>(),
        None => core::ptr::null(),
    }
}
export_symbol!(hk_device_driver);

/// Copy `dev`'s name into `(buf, cap)` and return its full byte length.
///
/// # Safety
/// `dev` must be valid; if `cap > 0`, `buf` must be writable for `cap` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_device_name(dev: *const HkDevice, buf: *mut u8, cap: usize) -> usize {
    if dev.is_null() {
        return 0;
    }
    // SAFETY: caller contract.
    let d = unsafe { &*dev.cast::<Device>() };
    let name = d.name();
    // SAFETY: caller contract.
    unsafe { copy_str_out(&name, buf, cap) }
}
export_symbol!(hk_device_name);

/// Attempt to bind a matching bus driver to `dev` (`device_attach`).
///
/// # Safety
/// `dev` must be a valid `*const HkDevice`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_device_attach(dev: *const HkDevice) -> bool {
    if dev.is_null() {
        return false;
    }
    // SAFETY: caller contract.
    let d = unsafe { device_arc_borrow(dev) };
    dd::device_attach(&d)
}
export_symbol!(hk_device_attach);

/// Unbind `dev` from its current driver (`device_release_driver`).
///
/// # Safety
/// `dev` must be a valid `*const HkDevice`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_device_release_driver(dev: *const HkDevice) {
    if dev.is_null() {
        return;
    }
    // SAFETY: caller contract.
    let d = unsafe { device_arc_borrow(dev) };
    dd::device_release_driver(&d);
}
export_symbol!(hk_device_release_driver);

/// Write bytes into a sysfs `SysBuf` during an attribute `show` callback.
///
/// # Safety
/// `out` must be a valid `*mut HkSysBuf`; `data` must be readable for `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_sysbuf_write(out: *mut HkSysBuf, data: *const u8, len: usize) {
    if out.is_null() || data.is_null() || len == 0 {
        return;
    }
    // SAFETY: caller contract.
    let buf = unsafe { &mut *out.cast::<SysBuf>() };
    // SAFETY: caller contract.
    let bytes = unsafe { core::slice::from_raw_parts(data, len) };
    buf.bytes(bytes);
}
export_symbol!(hk_sysbuf_write);

struct ModAttr {
    ops: HkAttrOps,
}

// SAFETY: module warrants attribute context is Send + Sync.
unsafe impl Send for ModAttr {}
// SAFETY: module warrants attribute context is Send + Sync.
unsafe impl Sync for ModAttr {}

impl Attr for ModAttr {
    fn show(&self, out: &mut SysBuf) -> Result<(), KernelError> {
        let Some(f) = self.ops.show else {
            return Err(KernelError::Io);
        };
        // SAFETY: `out` is live for the duration of `f`.
        let rc = unsafe { f(self.ops.ctx, core::ptr::from_mut(out).cast::<HkSysBuf>()) };
        if rc == 0 {
            Ok(())
        } else {
            Err(errno_to_err(rc))
        }
    }

    fn store(&self, data: &[u8]) -> Result<usize, KernelError> {
        let Some(f) = self.ops.store else {
            return Err(KernelError::Io);
        };
        let mut accepted = data.len();
        // SAFETY: `data` and `accepted` are valid for the duration of `f`.
        let rc = unsafe { f(self.ops.ctx, data.as_ptr(), data.len(), &raw mut accepted) };
        if rc == 0 {
            Ok(accepted)
        } else {
            Err(errno_to_err(rc))
        }
    }
}

impl Drop for ModAttr {
    fn drop(&mut self) {
        if let Some(f) = self.ops.drop_ctx {
            // SAFETY: module drop callback matches `ops.ctx`.
            unsafe { f(self.ops.ctx) };
        }
    }
}

struct ModBinAttr {
    ops: HkBinAttrOps,
}

// SAFETY: module warrants binary attribute context is Send + Sync.
unsafe impl Send for ModBinAttr {}
// SAFETY: module warrants binary attribute context is Send + Sync.
unsafe impl Sync for ModBinAttr {}

impl BinAttr for ModBinAttr {
    fn size(&self) -> u64 {
        // SAFETY: module callback contract.
        unsafe { (self.ops.size)(self.ops.ctx) }
    }

    fn read(&self, off: u64, buf: &mut [u8]) -> Result<usize, KernelError> {
        let Some(f) = self.ops.read else {
            return Err(KernelError::Io);
        };
        let mut n = 0usize;
        // SAFETY: `buf` is writable for `buf.len()` bytes.
        let rc = unsafe { f(self.ops.ctx, off, buf.as_mut_ptr(), buf.len(), &raw mut n) };
        if rc == 0 {
            Ok(n.min(buf.len()))
        } else {
            Err(errno_to_err(rc))
        }
    }

    fn write(&self, off: u64, data: &[u8]) -> Result<usize, KernelError> {
        let Some(f) = self.ops.write else {
            return Err(KernelError::Io);
        };
        let mut n = 0usize;
        // SAFETY: `data` is readable for `data.len()` bytes.
        let rc = unsafe { f(self.ops.ctx, off, data.as_ptr(), data.len(), &raw mut n) };
        if rc == 0 {
            Ok(n.min(data.len()))
        } else {
            Err(errno_to_err(rc))
        }
    }
}

impl Drop for ModBinAttr {
    fn drop(&mut self) {
        if let Some(f) = self.ops.drop_ctx {
            // SAFETY: module drop callback matches `ops.ctx`.
            unsafe { f(self.ops.ctx) };
        }
    }
}

/// Create a text sysfs attribute file on `dev`.
///
/// # Safety
/// `dev`, `name[..name_len]`, and `ops` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_dev_create_file(
    dev: *const HkDevice,
    name: *const u8,
    name_len: usize,
    mode: u16,
    ops: *const HkAttrOps,
) -> i32 {
    if ops.is_null() {
        return KernelError::InvalidArgument.to_errno_neg();
    }
    // SAFETY: caller contract.
    let ops_val = unsafe { *ops };
    let mut ctx_guard = DropCtx {
        ptr: ops_val.ctx,
        drop_fn: ops_val.drop_ctx,
    };
    if dev.is_null() || name.is_null() || name_len == 0 {
        return KernelError::InvalidArgument.to_errno_neg();
    }
    // SAFETY: caller contract.
    let d = unsafe { &*dev.cast::<Device>() };
    // SAFETY: caller contract.
    let n = unsafe { core::slice::from_raw_parts(name, name_len) };
    ctx_guard.disarm();
    let attr = match try_arc(ModAttr { ops: ops_val }) {
        Ok(a) => a,
        Err(e) => return e.to_errno_neg(),
    };
    match d.create_file(n, mode, attr) {
        Ok(_) => 0,
        Err(e) => e.to_errno_neg(),
    }
}
export_symbol!(hk_dev_create_file);

/// Create a binary sysfs attribute file on `dev`.
///
/// # Safety
/// `dev`, `name[..name_len]`, and `ops` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_dev_create_bin(
    dev: *const HkDevice,
    name: *const u8,
    name_len: usize,
    mode: u16,
    ops: *const HkBinAttrOps,
) -> i32 {
    if ops.is_null() {
        return KernelError::InvalidArgument.to_errno_neg();
    }
    // SAFETY: caller contract.
    let ops_val = unsafe { *ops };
    let mut ctx_guard = DropCtx {
        ptr: ops_val.ctx,
        drop_fn: ops_val.drop_ctx,
    };
    if dev.is_null() || name.is_null() || name_len == 0 {
        return KernelError::InvalidArgument.to_errno_neg();
    }
    // SAFETY: caller contract.
    let d = unsafe { &*dev.cast::<Device>() };
    // SAFETY: caller contract.
    let n = unsafe { core::slice::from_raw_parts(name, name_len) };
    ctx_guard.disarm();
    let attr = match try_arc(ModBinAttr { ops: ops_val }) {
        Ok(a) => a,
        Err(e) => return e.to_errno_neg(),
    };
    match d.kobj().create_bin(n, mode, attr) {
        Ok(_) => 0,
        Err(e) => e.to_errno_neg(),
    }
}
export_symbol!(hk_dev_create_bin);

/// Create a sysfs symlink `name` inside `dev`'s directory pointing to `target`.
///
/// # Safety
/// `dev`, `target`, and `name[..name_len]` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_dev_create_link(
    dev: *const HkDevice,
    name: *const u8,
    name_len: usize,
    target: *const HkDevice,
) -> i32 {
    if dev.is_null() || target.is_null() || name.is_null() || name_len == 0 {
        return KernelError::InvalidArgument.to_errno_neg();
    }
    // SAFETY: caller contract.
    let d = unsafe { &*dev.cast::<Device>() };
    // SAFETY: caller contract.
    let t = unsafe { &*target.cast::<Device>() };
    // SAFETY: caller contract.
    let n = unsafe { core::slice::from_raw_parts(name, name_len) };
    match d.kobj().create_link(n, t.kobj()) {
        Ok(_) => 0,
        Err(e) => e.to_errno_neg(),
    }
}
export_symbol!(hk_dev_create_link);

/// Remove a child file or symlink named `name` from `dev`'s sysfs directory.
///
/// # Safety
/// `dev` and `name[..name_len]` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_dev_remove_child(
    dev: *const HkDevice,
    name: *const u8,
    name_len: usize,
) {
    if dev.is_null() || name.is_null() || name_len == 0 {
        return;
    }
    // SAFETY: caller contract.
    let d = unsafe { &*dev.cast::<Device>() };
    // SAFETY: caller contract.
    let n = unsafe { core::slice::from_raw_parts(name, name_len) };
    d.kobj().remove_child(n);
}
export_symbol!(hk_dev_remove_child);

/// Break kernfs active protection on `dev`'s child attribute `attr_name` so a
/// sysfs `store` callback (such as SCSI `delete`) can synchronously delete its
/// own device. Must be paired with `hk_active_break_drop`. Null only if there
/// is no such attribute: nothing is allocated.
///
/// # Safety
/// Must be called while holding an active kernfs reference on `attr_name`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_dev_break_active_protection(
    dev: *const HkDevice,
    attr_name: *const u8,
    name_len: usize,
) -> *mut HkActiveBreak {
    if dev.is_null() || attr_name.is_null() || name_len == 0 {
        return core::ptr::null_mut();
    }
    // SAFETY: caller contract.
    let d = unsafe { &*dev.cast::<Device>() };
    // SAFETY: caller contract.
    let n = unsafe { core::slice::from_raw_parts(attr_name, name_len) };
    let Some(kn) = d.kobj().find(n) else {
        return core::ptr::null_mut();
    };
    kn.break_active_protection_owned()
        .into_raw()
        .cast_mut()
        .cast::<HkActiveBreak>()
}
export_symbol!(hk_dev_break_active_protection);

/// Restore kernfs active protection broken by `hk_dev_break_active_protection`.
///
/// # Safety
/// `guard` must be null or a pointer returned by `hk_dev_break_active_protection`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_active_break_drop(guard: *mut HkActiveBreak) {
    if !guard.is_null() {
        // SAFETY: caller contract.
        drop(unsafe { OwnedActiveBreak::from_raw(guard.cast_const().cast()) });
    }
}
export_symbol!(hk_active_break_drop);

/// Create a text attribute file directly inside a `KNode` directory (e.g. from
/// `HkBusOps::drv_attrs`).
///
/// # Safety
/// `dir`, `name[..name_len]`, and `ops` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_knode_create_file(
    dir: *const HkKNode,
    name: *const u8,
    name_len: usize,
    mode: u16,
    ops: *const HkAttrOps,
) -> i32 {
    if ops.is_null() {
        return KernelError::InvalidArgument.to_errno_neg();
    }
    // SAFETY: caller contract.
    let ops_val = unsafe { *ops };
    let mut ctx_guard = DropCtx {
        ptr: ops_val.ctx,
        drop_fn: ops_val.drop_ctx,
    };
    if dir.is_null() || name.is_null() || name_len == 0 {
        return KernelError::InvalidArgument.to_errno_neg();
    }
    // SAFETY: `dir` was passed from `&Arc<KNode>` via `Arc::as_ptr`.
    let k = core::mem::ManuallyDrop::new(unsafe { Arc::from_raw(dir.cast::<KNode>()) });
    // SAFETY: caller contract.
    let n = unsafe { core::slice::from_raw_parts(name, name_len) };
    ctx_guard.disarm();
    let attr = match try_arc(ModAttr { ops: ops_val }) {
        Ok(a) => a,
        Err(e) => return e.to_errno_neg(),
    };
    match k.create_file(n, mode, attr) {
        Ok(_) => 0,
        Err(e) => e.to_errno_neg(),
    }
}
export_symbol!(hk_knode_create_file);

/// Parse whitespace-separated hexadecimal u32 fields (Linux `new_id`/`remove_id`).
///
/// # Safety
/// `data[..len]` must be readable; `out[..max]` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_bus_hex_fields(
    data: *const u8,
    len: usize,
    out: *mut u32,
    max: usize,
) -> usize {
    if data.is_null() || len == 0 || out.is_null() || max == 0 {
        return 0;
    }
    // SAFETY: caller contract.
    let slice = unsafe { core::slice::from_raw_parts(data, len) };
    let parsed = crate::base::bus::hex_fields(slice, max);
    let n = parsed.len().min(max);
    // SAFETY: caller contract.
    unsafe { core::ptr::copy_nonoverlapping(parsed.as_ptr(), out, n) };
    n
}
export_symbol!(hk_bus_hex_fields);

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
// 5. MMIO, DMA, and raw IRQ
// ============================================================================

/// Map `len` bytes of MMIO at physical address `phys` (`ioremap`).
///
/// # Safety
/// `[phys, phys + len)` must be valid device MMIO memory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_ioremap(phys: u64, len: usize) -> *mut u8 {
    // SAFETY: caller contract.
    match unsafe { crate::mm::ioremap::ioremap(phys, len as u64) } {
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
    match unsafe { crate::mm::ioremap::ioremap_wc(phys, len as u64) } {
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
        unsafe { crate::mm::ioremap::iounmap(virt, len as u64) };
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
    crate::FRAME_ALLOCATOR.alloc_gfp(gfp).unwrap_or(0)
}
export_symbol!(hk_dma_alloc_frame);

/// Free a physical frame returned by `hk_dma_alloc_frame`.
///
/// # Safety
/// `phys` must be `0` or a frame returned by `hk_dma_alloc_frame` not yet freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_dma_free_frame(phys: u64) {
    if phys != 0 {
        crate::FRAME_ALLOCATOR.free(phys);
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
#[unsafe(no_mangle)]
pub extern "C" fn hk_dma_sync_for_cpu(dma_addr: u64, size: usize, dir: u32) {
    dma::dma_sync_for_cpu_raw(dma_addr, size, decode_dma_dir(dir));
}
export_symbol!(hk_dma_sync_for_cpu);

/// Sync a DMA buffer for device access after CPU writes.
#[unsafe(no_mangle)]
pub extern "C" fn hk_dma_sync_for_device(dma_addr: u64, size: usize, dir: u32) {
    dma::dma_sync_for_device_raw(dma_addr, size, decode_dma_dir(dir));
}
export_symbol!(hk_dma_sync_for_device);

/// Register a shared IRQ handler on line `irq_num`.
///
/// # Safety
/// `handler` must be IRQ-safe (no sleep, no non-atomic alloc).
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
            set_err(err_out, e);
            return core::ptr::null_mut();
        }
    };
    match irq::request_irq(irq_num, "module", h) {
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

// ============================================================================
// 6. Character devices (`fs/chardev.rs`)
// ============================================================================

struct ModCharDev {
    name: String,
    ops: HkCharDevOps,
    /// Placed last so `ops.drop_ctx` runs before `Arc<Module>` drops (keeping `.ko` mapped
    /// even if a concurrent `open()` holds the last `Arc<ModCharDev>` past `delete_module`).
    owner: Option<Arc<Module>>,
}

// SAFETY: module warrants character device context is Send + Sync.
unsafe impl Send for ModCharDev {}
// SAFETY: module warrants character device context is Send + Sync.
unsafe impl Sync for ModCharDev {}

impl Drop for ModCharDev {
    fn drop(&mut self) {
        if let Some(f) = self.ops.drop_ctx {
            // SAFETY: module drop callback matches `ops.ctx`.
            unsafe { f(self.ops.ctx) };
        }
    }
}

/// Per-open state stored in `File.private` for every `ModCharDev` open so
/// `read`/`write`/`ioctl`/`poll`/`release` keep working even after hot-unplug
/// (`unregister_chardev`) while `File.mod_ref` keeps the owning `.ko` pinned.
struct ModCharFile {
    cdev: Arc<ModCharDev>,
    priv_ptr: AtomicPtr<c_void>,
}

struct ModCharFileOps;

static MOD_CHAR_FILE_OPS: ModCharFileOps = ModCharFileOps;

impl FileOps for ModCharFileOps {
    fn as_any(&self) -> &dyn Any {
        self
    }

    fn open(&self, file: &File) -> Result<(), KernelError> {
        // Bound directly by `ModCharDev::prepare_file` from the exact
        // `CharDevice` whose module `open.rs` pinned into `file.mod_ref`
        // (no second `MOD_CHARDEVS` lookup that could race `(major, minor)` reuse).
        let state = file
            .private_arc::<ModCharFile>()
            .ok_or(KernelError::NoDeviceOrAddress)?;
        if let Some(open_fn) = state.cdev.ops.open {
            // SAFETY: `file` is valid for the duration of `open_fn`.
            let rc = unsafe {
                open_fn(
                    state.cdev.ops.ctx,
                    core::ptr::from_ref(file).cast::<HkFile>(),
                )
            };
            if rc != 0 {
                return Err(errno_to_err(rc));
            }
        }
        Ok(())
    }

    fn release(&self, file: &File) -> Result<(), KernelError> {
        if let Some(st) = file.private_arc::<ModCharFile>()
            && let Some(rel_fn) = st.cdev.ops.release
        {
            // SAFETY: `file` and `st.cdev` are live; `File.mod_ref` drops after `release`.
            unsafe { rel_fn(st.cdev.ops.ctx, core::ptr::from_ref(file).cast::<HkFile>()) };
        }
        Ok(())
    }

    fn read_iter(
        &self,
        file: &File,
        to: &mut IovDest<'_>,
        at: Option<u64>,
        flags: RwFlags,
    ) -> Result<usize, KernelError> {
        let st = file
            .private_ref::<ModCharFile>()
            .ok_or(KernelError::BadFd)?;
        if (at.is_some() && !st.cdev.ops.positional) || flags.nowait() {
            return Err(KernelError::OperationNotSupported);
        }
        let Some(read_fn) = st.cdev.ops.read else {
            return Err(KernelError::OperationNotSupported);
        };
        let mut n = 0usize;
        // SAFETY: `file`, `to`, and `n` are valid for the duration of `read_fn`.
        let rc = unsafe {
            read_fn(
                st.cdev.ops.ctx,
                core::ptr::from_ref(file).cast::<HkFile>(),
                core::ptr::from_mut(to).cast::<HkIovDest>(),
                at.is_some(),
                at.unwrap_or(0),
                &raw mut n,
            )
        };
        if rc == 0 {
            Ok(n)
        } else {
            Err(errno_to_err(rc))
        }
    }

    fn write_iter(
        &self,
        file: &File,
        from: &mut IovSource<'_>,
        at: Option<u64>,
        flags: RwFlags,
    ) -> Result<usize, KernelError> {
        let st = file
            .private_ref::<ModCharFile>()
            .ok_or(KernelError::BadFd)?;
        if (at.is_some() && !st.cdev.ops.positional) || flags.nowait() {
            return Err(KernelError::OperationNotSupported);
        }
        let Some(write_fn) = st.cdev.ops.write else {
            return Err(KernelError::OperationNotSupported);
        };
        let mut n = 0usize;
        // SAFETY: `file`, `from`, and `n` are valid for the duration of `write_fn`.
        let rc = unsafe {
            write_fn(
                st.cdev.ops.ctx,
                core::ptr::from_ref(file).cast::<HkFile>(),
                core::ptr::from_mut(from).cast::<HkIovSource>(),
                at.is_some(),
                at.unwrap_or(0),
                &raw mut n,
            )
        };
        if rc == 0 {
            Ok(n)
        } else {
            Err(errno_to_err(rc))
        }
    }

    fn llseek(&self, file: &File, offset: i64, whence: i32) -> Result<u64, KernelError> {
        let st = file
            .private_ref::<ModCharFile>()
            .ok_or(KernelError::BadFd)?;
        let Some(llseek_fn) = st.cdev.ops.llseek else {
            return Err(KernelError::OperationNotSupported);
        };
        let mut new_pos = 0u64;
        // SAFETY: `file` and `new_pos` are valid for the duration of `llseek_fn`.
        let rc = unsafe {
            llseek_fn(
                st.cdev.ops.ctx,
                core::ptr::from_ref(file).cast::<HkFile>(),
                offset,
                whence,
                &raw mut new_pos,
            )
        };
        if rc == 0 {
            Ok(new_pos)
        } else {
            Err(errno_to_err(rc))
        }
    }

    fn ioctl(&self, file: &File, cmd: crate::fs::IoctlCmd, arg: u64) -> Result<i64, KernelError> {
        let st = file
            .private_ref::<ModCharFile>()
            .ok_or(KernelError::BadFd)?;
        let Some(ioctl_fn) = st.cdev.ops.ioctl else {
            return Err(KernelError::NotTty);
        };
        let mut ret = 0i64;
        // SAFETY: `file` and `ret` are valid for the duration of `ioctl_fn`.
        let rc = unsafe {
            ioctl_fn(
                st.cdev.ops.ctx,
                core::ptr::from_ref(file).cast::<HkFile>(),
                cmd.raw(),
                arg,
                &raw mut ret,
            )
        };
        if rc == 0 {
            Ok(ret)
        } else {
            Err(errno_to_err(rc))
        }
    }

    fn poll(&self, file: &File, pt: Option<&mut PollTable<'_>>) -> u16 {
        let Some(st) = file.private_ref::<ModCharFile>() else {
            return crate::io::poll::POLLERR | crate::io::poll::POLLHUP;
        };
        let Some(poll_fn) = st.cdev.ops.poll else {
            return crate::io::poll::POLLIN
                | crate::io::poll::POLLRDNORM
                | crate::io::poll::POLLOUT
                | crate::io::poll::POLLWRNORM;
        };
        let pt_ptr = match pt {
            Some(t) => core::ptr::from_mut(t).cast::<HkPollTable>(),
            None => core::ptr::null_mut(),
        };
        // SAFETY: `file` and optional `pt_ptr` are valid for the duration of `poll_fn`.
        unsafe {
            poll_fn(
                st.cdev.ops.ctx,
                core::ptr::from_ref(file).cast::<HkFile>(),
                pt_ptr,
            )
        }
    }

    fn can_poll(&self, file: &File) -> bool {
        file.private_ref::<ModCharFile>()
            .is_some_and(|st| st.cdev.ops.can_poll)
    }
}

/// Typed lookup of active module character devices (sleeping `RwSem`, never
/// nested inside `CHARDEV_REGISTRY`; taken in `open`, `register`, `unregister`).
static MOD_CHARDEVS: RwSem<alloc::collections::BTreeMap<DevId, Arc<ModCharDev>>> =
    RwSem::new(alloc::collections::BTreeMap::new());

impl CharDevice for ModCharDev {
    fn name(&self) -> &str {
        &self.name
    }

    fn fops(&self) -> Option<&'static dyn FileOps> {
        Some(&MOD_CHAR_FILE_OPS)
    }

    fn can_poll(&self) -> bool {
        self.ops.can_poll
    }

    fn positional(&self) -> bool {
        self.ops.positional
    }

    fn owner(&self) -> Option<Arc<Module>> {
        self.owner.clone()
    }

    fn prepare_file(self: Arc<Self>, file: &File) -> Result<(), KernelError> {
        let state = try_arc(ModCharFile {
            cdev: self,
            priv_ptr: AtomicPtr::new(core::ptr::null_mut()),
        })?;
        file.private.call_once(|| state);
        Ok(())
    }

    fn read(&self, _file: &File, _to: &mut IovDest<'_>) -> Result<usize, KernelError> {
        Err(KernelError::OperationNotSupported)
    }

    fn write(&self, _file: &File, _from: &mut IovSource<'_>) -> Result<usize, KernelError> {
        Err(KernelError::OperationNotSupported)
    }
}

/// Register a dynamic module character device at `(major, minor)`.
///
/// # Safety
/// `name[..name_len]` must be valid UTF-8; `owner` must be null or valid;
/// `ops` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_register_chardev(
    major: u16,
    minor: u16,
    name: *const u8,
    name_len: usize,
    owner: *const HkModWeak,
    ops: *const HkCharDevOps,
) -> i32 {
    if ops.is_null() {
        return KernelError::InvalidArgument.to_errno_neg();
    }
    // SAFETY: caller contract.
    let ops_val = unsafe { *ops };
    let mut ctx_guard = DropCtx {
        ptr: ops_val.ctx,
        drop_fn: ops_val.drop_ctx,
    };
    // SAFETY: caller contract.
    let n = match unsafe { str_from_raw(name, name_len) } {
        Ok(s) => String::from(s),
        Err(e) => return e.to_errno_neg(),
    };
    // SAFETY: caller contract.
    let owner_arc = unsafe { owner_upgrade(owner) };
    ctx_guard.disarm();
    let cdev = match try_arc(ModCharDev {
        name: n,
        ops: ops_val,
        owner: owner_arc,
    }) {
        Ok(a) => a,
        Err(e) => return e.to_errno_neg(),
    };
    let devt = DevId::new(major, minor);
    {
        let mut map = MOD_CHARDEVS.write();
        if map.contains_key(&devt) {
            return KernelError::AlreadyExists.to_errno_neg();
        }
        map.insert(devt, cdev.clone());
    }
    if let Err(e) = chardev::register_chardev(devt, cdev) {
        let removed = MOD_CHARDEVS.write().remove(&devt);
        drop(removed);
        return e.to_errno_neg();
    }
    0
}
export_symbol!(hk_register_chardev);

/// Unregister a module character device at `(major, minor)`.
#[unsafe(no_mangle)]
pub extern "C" fn hk_unregister_chardev(major: u16, minor: u16) {
    let devt = DevId::new(major, minor);
    let removed = MOD_CHARDEVS.write().remove(&devt);
    drop(removed);
    chardev::unregister_chardev(devt);
}
export_symbol!(hk_unregister_chardev);

/// Store a module per-open private pointer on a `ModCharDev` `File`.
///
/// # Safety
/// `file` must be a valid `*const HkFile` opened on a `ModCharDev`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_file_set_private(file: *const HkFile, priv_ptr: *mut c_void) {
    if file.is_null() {
        return;
    }
    // SAFETY: caller contract.
    let f = unsafe { &*file.cast::<File>() };
    if let Some(st) = f.private_ref::<ModCharFile>() {
        st.priv_ptr.store(priv_ptr, Ordering::Release);
    }
}
export_symbol!(hk_file_set_private);

/// Retrieve the module per-open private pointer stored on a `ModCharDev` `File`.
///
/// # Safety
/// `file` must be a valid `*const HkFile` opened on a `ModCharDev`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_file_get_private(file: *const HkFile) -> *mut c_void {
    if file.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: caller contract.
    let f = unsafe { &*file.cast::<File>() };
    f.private_ref::<ModCharFile>()
        .map_or(core::ptr::null_mut(), |st| {
            st.priv_ptr.load(Ordering::Acquire)
        })
}
export_symbol!(hk_file_get_private);

/// Return `file`'s current offset (`f_pos`).
///
/// # Safety
/// `file` must be a valid `*const HkFile`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_file_pos(file: *const HkFile) -> u64 {
    if file.is_null() {
        return 0;
    }
    // SAFETY: caller contract.
    unsafe { &*file.cast::<File>() }.get_pos()
}
export_symbol!(hk_file_pos);

/// Update `file`'s current offset (`f_pos`).
///
/// # Safety
/// `file` must be a valid `*const HkFile`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_file_set_pos(file: *const HkFile, pos: u64) {
    if !file.is_null() {
        // SAFETY: caller contract.
        unsafe { &*file.cast::<File>() }.set_pos(pos);
    }
}
export_symbol!(hk_file_set_pos);

/// Return `file`'s open flags (`f_flags`).
///
/// # Safety
/// `file` must be a valid `*const HkFile`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_file_flags(file: *const HkFile) -> u32 {
    if file.is_null() {
        return 0;
    }
    // SAFETY: caller contract.
    unsafe { &*file.cast::<File>() }.get_flags()
}
export_symbol!(hk_file_flags);

/// Read `file`'s inode `rdev` (`(major, minor)`). Returns `true` if present.
///
/// # Safety
/// `file`, `major_out`, and `minor_out` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_file_rdev(
    file: *const HkFile,
    major_out: *mut u16,
    minor_out: *mut u16,
) -> bool {
    if file.is_null() || major_out.is_null() || minor_out.is_null() {
        return false;
    }
    // SAFETY: caller contract.
    let f = unsafe { &*file.cast::<File>() };
    let Some(ino) = f.get_inode() else {
        return false;
    };
    // SAFETY: caller contract.
    unsafe {
        *major_out = ino.rdev.major;
        *minor_out = ino.rdev.minor;
    }
    true
}
export_symbol!(hk_file_rdev);

/// Standard `llseek` helper (`generic_llseek`).
///
/// # Safety
/// `file` and `new_pos_out` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_generic_llseek(
    file: *const HkFile,
    size: u64,
    offset: i64,
    whence: i32,
    new_pos_out: *mut u64,
) -> i32 {
    if file.is_null() || new_pos_out.is_null() {
        return KernelError::InvalidArgument.to_errno_neg();
    }
    // SAFETY: caller contract.
    let f = unsafe { &*file.cast::<File>() };
    match generic_llseek(f, size, offset, whence) {
        Ok(pos) => {
            // SAFETY: caller contract.
            unsafe { *new_pos_out = pos };
            0
        }
        Err(e) => e.to_errno_neg(),
    }
}
export_symbol!(hk_generic_llseek);

/// Remaining byte capacity in an `IovDest`.
///
/// # Safety
/// `dst` must be a valid `*const HkIovDest`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_iov_dest_len(dst: *const HkIovDest) -> usize {
    if dst.is_null() {
        return 0;
    }
    // SAFETY: caller contract.
    unsafe { &*dst.cast::<IovDest<'_>>() }.len()
}
export_symbol!(hk_iov_dest_len);

/// Copy `src[..len]` into `dst`, writing the copied byte count to `copied_out`.
///
/// # Safety
/// `dst`, `src[..len]`, and `copied_out` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_iov_dest_copy_to(
    dst: *mut HkIovDest,
    src: *const u8,
    len: usize,
    copied_out: *mut usize,
) -> i32 {
    if dst.is_null() || copied_out.is_null() || (len > 0 && src.is_null()) {
        return KernelError::InvalidArgument.to_errno_neg();
    }
    // SAFETY: caller contract.
    let to = unsafe { &mut *dst.cast::<IovDest<'_>>() };
    let data = if len == 0 {
        &[][..]
    } else {
        // SAFETY: caller contract.
        unsafe { core::slice::from_raw_parts(src, len) }
    };
    match to.copy_to(data) {
        Ok(n) => {
            // SAFETY: caller contract.
            unsafe { *copied_out = n };
            0
        }
        Err(e) => e.to_errno_neg(),
    }
}
export_symbol!(hk_iov_dest_copy_to);

/// Remaining unread bytes in an `IovSource`.
///
/// # Safety
/// `src` must be a valid `*const HkIovSource`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_iov_src_len(src: *const HkIovSource) -> usize {
    if src.is_null() {
        return 0;
    }
    // SAFETY: caller contract.
    unsafe { &*src.cast::<IovSource<'_>>() }.len()
}
export_symbol!(hk_iov_src_len);

/// Copy up to `len` bytes from `src` into `dst[..len]`, writing the copied count
/// to `copied_out`.
///
/// # Safety
/// `src`, `dst[..len]`, and `copied_out` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_iov_src_copy_from(
    src: *mut HkIovSource,
    dst: *mut u8,
    len: usize,
    copied_out: *mut usize,
) -> i32 {
    if src.is_null() || copied_out.is_null() || (len > 0 && dst.is_null()) {
        return KernelError::InvalidArgument.to_errno_neg();
    }
    // SAFETY: caller contract.
    let from = unsafe { &mut *src.cast::<IovSource<'_>>() };
    let out = if len == 0 {
        &mut [][..]
    } else {
        // SAFETY: caller contract.
        unsafe { core::slice::from_raw_parts_mut(dst, len) }
    };
    match from.copy_from(out) {
        Ok(n) => {
            // SAFETY: caller contract.
            unsafe { *copied_out = n };
            0
        }
        Err(e) => e.to_errno_neg(),
    }
}
export_symbol!(hk_iov_src_copy_from);

// ============================================================================
// 7. GenDisk / Bio (`block/blkdev.rs`, `block/genhd.rs`)
// ============================================================================

/// Register a block major number (`register_blkdev`). Returns the positive major
/// on success or negative errno.
///
/// # Safety
/// `name[..name_len]` must be valid UTF-8.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_register_blkdev(major: u16, name: *const u8, name_len: usize) -> i32 {
    // SAFETY: caller contract.
    let n = match unsafe { str_from_raw(name, name_len) } {
        Ok(s) => String::from(s),
        Err(e) => return e.to_errno_neg(),
    };
    match blkdev::register_blkdev_dyn(major, Cow::Owned(n)) {
        Ok(m) => i32::from(m),
        Err(e) => e.to_errno_neg(),
    }
}
export_symbol!(hk_register_blkdev);

/// Format a Linux disk name (`sda`, `sdb`, ..., `sdaa`, ...) into `(buf, cap)`
/// and return the full byte length.
///
/// # Safety
/// `prefix[..prefix_len]` must be valid UTF-8; if `cap > 0`, `buf` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_disk_name(
    prefix: *const u8,
    prefix_len: usize,
    index: u32,
    buf: *mut u8,
    cap: usize,
) -> usize {
    // SAFETY: caller contract.
    let Ok(p) = (unsafe { str_from_raw(prefix, prefix_len) }) else {
        return 0;
    };
    let s = disk_name(p, index);
    // SAFETY: caller contract.
    unsafe { copy_str_out(&s, buf, cap) }
}
export_symbol!(hk_disk_name);

struct ModBlockDriver {
    ops: HkDiskOps,
}

// SAFETY: module warrants block driver context is Send + Sync.
unsafe impl Send for ModBlockDriver {}
// SAFETY: module warrants block driver context is Send + Sync.
unsafe impl Sync for ModBlockDriver {}

impl BlockDriver for ModBlockDriver {
    fn submit_bio(&self, bio: Box<Bio>) {
        let raw = Box::into_raw(bio).cast::<HkBio>();
        // SAFETY: `submit_bio` takes ownership of `raw` and completes it via `hk_bio_endio`.
        unsafe { (self.ops.submit_bio)(self.ops.ctx, raw) };
    }
}

impl Drop for ModBlockDriver {
    fn drop(&mut self) {
        if let Some(f) = self.ops.drop_ctx {
            // SAFETY: module drop callback matches `ops.ctx`.
            unsafe { f(self.ops.ctx) };
        }
    }
}

struct ModDiskState {
    drv: Arc<ModBlockDriver>,
}

fn mod_disk_state(disk: &Disk) -> Option<&ModDiskState> {
    disk.private.get()?.downcast_ref::<ModDiskState>()
}

fn mod_disk_check_media(disk: &Disk) -> Result<Option<Medium>, KernelError> {
    let Some(st) = mod_disk_state(disk) else {
        return Ok(None);
    };
    let Some(check) = st.drv.ops.check_media else {
        return Ok(None);
    };
    let mut medium = Medium {
        sectors: 0,
        cache: WriteCache::Through,
    };
    // SAFETY: `medium` is valid; `st.drv` keeps `ops.ctx` alive.
    match unsafe { check(st.drv.ops.ctx, &raw mut medium) } {
        0 => Ok(None),
        rc if rc > 0 => Ok(Some(medium)),
        rc => Err(errno_to_err(rc)),
    }
}

fn mod_disk_ioctl(disk: &Disk, from: BdevOpen, cmd: u32, arg: u64) -> Result<i64, KernelError> {
    let st = mod_disk_state(disk).ok_or(KernelError::NotTty)?;
    let Some(ioctl_fn) = st.drv.ops.ioctl else {
        return Err(KernelError::NotTty);
    };
    let mut ret = 0i64;
    // SAFETY: `ret` is valid; `st.drv` keeps `ops.ctx` alive.
    let rc = unsafe { ioctl_fn(st.drv.ops.ctx, from, cmd, arg, &raw mut ret) };
    if rc == 0 {
        Ok(ret)
    } else {
        Err(errno_to_err(rc))
    }
}

pub(super) struct ModDiskHandle {
    pub(super) bdev: Arc<BlockDevice>,
}

pub(super) fn queue_limits_from_abi(lim: HkQueueLimits) -> QueueLimits {
    let def = QueueLimits::default();
    QueueLimits {
        logical_block_size: if lim.logical_block_size != 0 {
            lim.logical_block_size
        } else {
            def.logical_block_size
        },
        physical_block_size: if lim.physical_block_size != 0 {
            lim.physical_block_size
        } else {
            def.physical_block_size
        },
        max_sectors: if lim.max_sectors != 0 {
            lim.max_sectors
        } else {
            def.max_sectors
        },
        max_hw_sectors: if lim.max_hw_sectors != 0 {
            lim.max_hw_sectors
        } else {
            def.max_hw_sectors
        },
        max_segments: if lim.max_segments != 0 {
            lim.max_segments
        } else {
            def.max_segments
        },
        max_segment_size: if lim.max_segment_size != 0 {
            lim.max_segment_size
        } else {
            def.max_segment_size
        },
        dma_alignment: if lim.dma_alignment != 0 {
            lim.dma_alignment
        } else {
            def.dma_alignment
        },
        io_min: lim.io_min,
        io_opt: lim.io_opt,
        alignment_offset: lim.alignment_offset,
        rotational: lim.rotational,
        nowait: lim.nowait,
    }
}

/// Allocate and publish a bio-based `Disk` (`add_disk`).
///
/// # Safety
/// `name[..name_len]`, `limits`, `ops` must be valid; `parent` and `owner` may be null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_disk_add(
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
    ops: *const HkDiskOps,
    err_out: *mut i32,
) -> *mut HkDiskHandle {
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
    if limits.is_null() {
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
    ctx_guard.disarm();
    let drv = match try_arc(ModBlockDriver { ops: ops_val }) {
        Ok(a) => a,
        Err(e) => {
            set_err(err_out, e);
            return core::ptr::null_mut();
        }
    };
    let q = RequestQueue::new_bio(drv.clone(), ql, cache);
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
    if drv.ops.ioctl.is_some() || drv.ops.check_media.is_some() {
        match try_box(ModDiskState { drv: drv.clone() }) {
            Ok(priv_state) => {
                disk.private.call_once(|| priv_state);
                if drv.ops.ioctl.is_some() {
                    disk.ioctl.call_once(|| mod_disk_ioctl);
                }
                if drv.ops.check_media.is_some() {
                    disk.check_media.call_once(|| mod_disk_check_media);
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
        // SAFETY: `parent`, if non-null, is a live `Arc<Device>` pointer.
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
            del_gendisk(&bdev.disk);
            set_err(err_out, e);
            core::ptr::null_mut()
        }
    }
}
export_symbol!(hk_disk_add);

/// Delete a gendisk created by `hk_disk_add` and free its handle. Returns the
/// number of cached pages present across its block devices prior to deletion.
///
/// # Safety
/// `handle` must be null or an owned pointer returned by `hk_disk_add`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_disk_del(handle: *mut HkDiskHandle) -> u64 {
    if handle.is_null() {
        return 0;
    }
    // SAFETY: caller contract.
    let h = unsafe { Box::from_raw(handle.cast::<ModDiskHandle>()) };
    let all = h.bdev.disk.bdevs();
    let pages: u64 = all.iter().map(|b| b.bd_inode.i_mapping().nrpages()).sum();
    del_gendisk(&h.bdev.disk);
    pages
}
export_symbol!(hk_disk_del);

/// Operation code of `bio` (`HK_BIO_READ` / `HK_BIO_WRITE` / `HK_BIO_FLUSH`).
///
/// # Safety
/// `bio` must be a valid `*const HkBio`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_bio_op(bio: *const HkBio) -> u32 {
    // SAFETY: caller contract.
    match unsafe { &*bio.cast::<Bio>() }.op {
        BioOp::Read => HK_BIO_READ,
        BioOp::Write => HK_BIO_WRITE,
        BioOp::Flush => HK_BIO_FLUSH,
    }
}
export_symbol!(hk_bio_op);

/// The written data is durable when `bio` completes: only a queue with
/// `WriteCache::BackFua` gets such a bio.
///
/// # Safety
/// `bio` must be a valid `*const HkBio`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_bio_fua(bio: *const HkBio) -> bool {
    // SAFETY: caller contract.
    let b = unsafe { &*bio.cast::<Bio>() };
    b.flags.contains(BioFlags::FUA)
}
export_symbol!(hk_bio_fua);

/// Starting 512-byte sector of `bio`.
///
/// # Safety
/// `bio` must be a valid `*const HkBio`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_bio_sector(bio: *const HkBio) -> u64 {
    // SAFETY: caller contract.
    unsafe { &*bio.cast::<Bio>() }.sector
}
export_symbol!(hk_bio_sector);

/// Number of physical segments in `bio`.
///
/// # Safety
/// `bio` must be a valid `*const HkBio`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_bio_seg_count(bio: *const HkBio) -> usize {
    // SAFETY: caller contract.
    unsafe { &*bio.cast::<Bio>() }.segs.len()
}
export_symbol!(hk_bio_seg_count);

/// Read segment `idx` of `bio` into `(frame_out, offset_out, len_out)`.
///
/// # Safety
/// `bio` and all output pointers must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_bio_seg(
    bio: *const HkBio,
    idx: usize,
    frame_out: *mut u64,
    offset_out: *mut usize,
    len_out: *mut usize,
) -> bool {
    if bio.is_null() || frame_out.is_null() || offset_out.is_null() || len_out.is_null() {
        return false;
    }
    // SAFETY: caller contract.
    let Some(seg) = unsafe { &*bio.cast::<Bio>() }.segs.get(idx) else {
        return false;
    };
    // SAFETY: caller contract.
    unsafe {
        *frame_out = seg.frame;
        *offset_out = seg.offset;
        *len_out = seg.len;
    }
    true
}
export_symbol!(hk_bio_seg);

/// Complete a `bio` handed to `HkDiskOps::submit_bio` with `errno` (`0` = Ok, `< 0` = error).
///
/// # Safety
/// `bio` must be an owned pointer delivered to `submit_bio` and not yet completed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_bio_endio(bio: *mut HkBio, errno: i32) {
    if bio.is_null() {
        return;
    }
    // SAFETY: `submit_bio` transferred ownership of `Box<Bio>` via `Box::into_raw`.
    let mut b = unsafe { Box::from_raw(bio.cast::<Bio>()) };
    b.status = if errno == 0 {
        Ok(())
    } else {
        Err(errno_to_err(errno))
    };
    bio_endio(b);
}
export_symbol!(hk_bio_endio);

// ============================================================================
// 8. TTY and Console (`tty/`, `console.rs`)
// ============================================================================

struct ModTtyDriver {
    ops: HkTtyOps,
    serial_termios: bool,
}

// SAFETY: module warrants TTY driver context is Send + Sync.
unsafe impl Send for ModTtyDriver {}
// SAFETY: module warrants TTY driver context is Send + Sync.
unsafe impl Sync for ModTtyDriver {}

impl Drop for ModTtyDriver {
    fn drop(&mut self) {
        if let Some(f) = self.ops.drop_ctx {
            // SAFETY: module drop callback matches `ops.ctx`.
            unsafe { f(self.ops.ctx) };
        }
    }
}

impl TtyDriver for ModTtyDriver {
    fn write(&self, _tty: &Tty, data: &[u8]) -> Result<usize, KernelError> {
        let mut written = 0usize;
        // SAFETY: `data` and `written` are valid for the duration of `write`.
        let rc =
            unsafe { (self.ops.write)(self.ops.ctx, data.as_ptr(), data.len(), &raw mut written) };
        if rc == 0 {
            Ok(written)
        } else {
            Err(errno_to_err(rc))
        }
    }

    fn stop(&self) {
        if let Some(f) = self.ops.stop {
            // SAFETY: module callback contract.
            unsafe { f(self.ops.ctx) };
        }
    }

    fn start(&self) {
        if let Some(f) = self.ops.start {
            // SAFETY: module callback contract.
            unsafe { f(self.ops.ctx) };
        }
    }

    fn send_xchar(&self, _tty: &Tty, ch: u8) {
        if let Some(f) = self.ops.send_xchar {
            // SAFETY: module callback contract.
            unsafe { f(self.ops.ctx, ch) };
        }
    }

    fn write_room(&self) -> usize {
        match self.ops.write_room {
            // SAFETY: module callback contract.
            Some(f) => unsafe { f(self.ops.ctx) },
            None => usize::MAX,
        }
    }

    fn chars_in_buffer(&self) -> usize {
        match self.ops.chars_in_buffer {
            // SAFETY: module callback contract.
            Some(f) => unsafe { f(self.ops.ctx) },
            None => 0,
        }
    }

    fn flush_buffer(&self) {
        if let Some(f) = self.ops.flush_buffer {
            // SAFETY: module callback contract.
            unsafe { f(self.ops.ctx) };
        }
    }

    fn shutdown(&self, down: bool, drop_dtr: bool) {
        if let Some(f) = self.ops.shutdown {
            // SAFETY: module callback contract.
            unsafe { f(self.ops.ctx, down, drop_dtr) };
        }
    }

    fn activate(&self, _tty: &Tty, admin: bool) -> Result<bool, KernelError> {
        let Some(f) = self.ops.activate else {
            return Ok(true);
        };
        let mut up = true;
        // SAFETY: module callback contract.
        let rc = unsafe { f(self.ops.ctx, admin, &raw mut up) };
        if rc == 0 {
            Ok(up)
        } else {
            Err(errno_to_err(rc))
        }
    }

    fn init_termios(&self) -> Termios {
        if self.serial_termios {
            Termios::serial()
        } else {
            Termios::cooked()
        }
    }

    fn set_termios(&self, _tty: &Tty, _new: &mut KTermios, _old: &KTermios) {
        // Accept software termios changes for module USB/serial TTYs.
    }

    fn console_write(&self, data: &[u8]) {
        if let Some(f) = self.ops.console_write {
            // SAFETY: `data` is readable for `data.len()` bytes.
            unsafe { f(self.ops.ctx, data.as_ptr(), data.len()) };
        }
    }

    fn console_kick(&self) {
        if let Some(f) = self.ops.console_kick {
            // SAFETY: module callback contract.
            unsafe { f(self.ops.ctx) };
        }
    }
}

struct ModTtyHandle {
    tty: Arc<Tty>,
    devt: DevId,
    cls_dev: Option<Arc<Device>>,
}

/// Allocate a dynamic TTY, register its chardev `(major, minor)`, and create its
/// `/sys/class/tty/<name>` device under `parent`.
///
/// # Safety
/// `name[..name_len]` and `ops` must be valid; `parent` and `owner` may be null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_tty_create(
    name: *const u8,
    name_len: usize,
    major: u16,
    minor: u16,
    parent: *const HkDevice,
    owner: *const HkModWeak,
    serial_termios: bool,
    ops: *const HkTtyOps,
    err_out: *mut i32,
) -> *mut HkTtyHandle {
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
    // SAFETY: caller contract.
    let tname = match unsafe { str_from_raw(name, name_len) } {
        Ok(s) => String::from(s),
        Err(e) => {
            set_err(err_out, e);
            return core::ptr::null_mut();
        }
    };
    // SAFETY: caller contract.
    let owner_arc = unsafe { owner_upgrade(owner) };
    ctx_guard.disarm();
    let drv = match try_arc(ModTtyDriver {
        ops: ops_val,
        serial_termios,
    }) {
        Ok(a) => a,
        Err(e) => {
            set_err(err_out, e);
            return core::ptr::null_mut();
        }
    };
    let devt = DevId::new(major, minor);
    let tty = match Tty::alloc_dyn(tname, devt, drv, owner_arc) {
        Ok(t) => t,
        Err(e) => {
            set_err(err_out, e);
            return core::ptr::null_mut();
        }
    };
    let cdev = match try_arc(TtyCharDyn(tty.clone())) {
        Ok(c) => c,
        Err(e) => {
            set_err(err_out, e);
            return core::ptr::null_mut();
        }
    };
    if let Err(e) = chardev::register_chardev(devt, cdev) {
        set_err(err_out, e);
        return core::ptr::null_mut();
    }
    let cls_dev = if parent.is_null() {
        None
    } else {
        // SAFETY: caller contract.
        let p = unsafe { device_arc_borrow(parent) };
        tty::tty_register_device_dyn(&tty, &p)
    };
    let cls_dev_rollback = cls_dev.clone();
    match try_box(ModTtyHandle { tty, devt, cls_dev }) {
        Ok(h) => Box::into_raw(h).cast::<HkTtyHandle>(),
        Err(e) => {
            if let Some(d) = cls_dev_rollback {
                d.del();
            }
            chardev::unregister_chardev(devt);
            set_err(err_out, e);
            core::ptr::null_mut()
        }
    }
}
export_symbol!(hk_tty_create);

/// Hang up `tty`'s open files.
///
/// # Safety
/// `tty` must be a valid `*const HkTtyHandle`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_tty_hangup(tty: *const HkTtyHandle) {
    if !tty.is_null() {
        // SAFETY: caller contract.
        unsafe { &*tty.cast::<ModTtyHandle>() }.tty.hangup(false);
    }
}
export_symbol!(hk_tty_hangup);

/// Wake writers waiting for room on `tty`.
///
/// # Safety
/// `tty` must be a valid `*const HkTtyHandle`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_tty_write_wakeup(tty: *const HkTtyHandle) {
    if !tty.is_null() {
        // SAFETY: caller contract.
        unsafe { &*tty.cast::<ModTtyHandle>() }.tty.write_wakeup();
    }
}
export_symbol!(hk_tty_write_wakeup);

/// Flush any pending flip work on `tty`.
///
/// # Safety
/// `tty` must be a valid `*const HkTtyHandle`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_tty_flush_flip(tty: *const HkTtyHandle) {
    if !tty.is_null() {
        // SAFETY: caller contract.
        tty::flip::flush_work(&unsafe { &*tty.cast::<ModTtyHandle>() }.tty);
    }
}
export_symbol!(hk_tty_flush_flip);

/// Remove `tty`'s class device, hang up opens, unregister its chardev, flush
/// flip work, and release the handle.
///
/// # Safety
/// `tty` must be null or an owned pointer returned by `hk_tty_create`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_tty_destroy(tty: *mut HkTtyHandle) {
    if tty.is_null() {
        return;
    }
    // SAFETY: caller contract.
    let h = unsafe { Box::from_raw(tty.cast::<ModTtyHandle>()) };
    if let Some(d) = h.cls_dev {
        d.del();
    }
    h.tty.hangup(false);
    chardev::unregister_chardev(h.devt);
    tty::flip::flush_work(&h.tty);
}
export_symbol!(hk_tty_destroy);

struct ModConsoleHandle {
    ptr: *const dyn ConsoleDriver,
}

/// Register a dynamic TTY handle as a kernel console (`register_console`).
///
/// # Safety
/// `tty` must be a valid `*const HkTtyHandle`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_console_register_tty(
    tty: *const HkTtyHandle,
    flags: u16,
) -> *mut HkConsoleHandle {
    if tty.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: caller contract.
    let t = unsafe { &*tty.cast::<ModTtyHandle>() }.tty.clone();
    let Ok(con_box) = try_box(DynTtyConsole(t)) else {
        return core::ptr::null_mut();
    };
    let cflags = ConsoleFlags::from_bits_truncate(flags);
    let (ptr, _primary) = console::register_dynamic_console(con_box, cflags);
    match try_box(ModConsoleHandle { ptr }) {
        Ok(h) => Box::into_raw(h).cast::<HkConsoleHandle>(),
        Err(_) => {
            // SAFETY: rollback registration on OOM.
            unsafe { console::unregister_dynamic_console(ptr) };
            core::ptr::null_mut()
        }
    }
}
export_symbol!(hk_console_register_tty);

/// Unregister and free a dynamic console returned by `hk_console_register_tty`.
///
/// # Safety
/// `con` must be null or an owned pointer returned by `hk_console_register_tty`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_console_unregister(con: *mut HkConsoleHandle) {
    if con.is_null() {
        return;
    }
    // SAFETY: caller contract.
    let h = unsafe { Box::from_raw(con.cast::<ModConsoleHandle>()) };
    // SAFETY: `h.ptr` came from `register_dynamic_console`.
    unsafe { console::unregister_dynamic_console(h.ptr) };
}
export_symbol!(hk_console_unregister);

/// Defer a console `kick()` to the next scheduler tick (safe in any context).
#[unsafe(no_mangle)]
pub extern "C" fn hk_console_defer_kick() {
    console::console_defer_kick();
}
export_symbol!(hk_console_defer_kick);

// ============================================================================
// 9. Tracepoints (`trace.rs`)
// ============================================================================

/// Register a dynamic trace system and its events under `/sys/kernel/tracing/events/<name>`.
/// Writes each event handle into `events_out[0..event_count]`.
///
/// # Safety
/// `name[..name_len]`, `event_names[..event_count]`, `event_lens[..event_count]`,
/// and `events_out[..event_count]` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_trace_register_system(
    name: *const u8,
    name_len: usize,
    event_names: *const *const u8,
    event_lens: *const usize,
    event_count: usize,
    events_out: *mut *const HkTraceEvent,
) -> *mut HkTraceSystem {
    // SAFETY: caller contract.
    let Ok(sys_name) = (unsafe { str_from_raw(name, name_len) }) else {
        return core::ptr::null_mut();
    };
    if event_count > 0 && (event_names.is_null() || event_lens.is_null() || events_out.is_null()) {
        return core::ptr::null_mut();
    }
    let mut names: Vec<&str> = Vec::new();
    if names.try_reserve_exact(event_count).is_err() {
        return core::ptr::null_mut();
    }
    for i in 0..event_count {
        // SAFETY: caller contract.
        let p = unsafe { *event_names.add(i) };
        // SAFETY: caller contract.
        let l = unsafe { *event_lens.add(i) };
        // SAFETY: caller contract.
        let Ok(s) = (unsafe { str_from_raw(p, l) }) else {
            return core::ptr::null_mut();
        };
        names.push(s);
    }
    let Ok(sys) = trace::register_dynamic_system(String::from(sys_name), &names) else {
        return core::ptr::null_mut();
    };
    for (i, &ev) in sys.events.iter().enumerate() {
        // SAFETY: `events_out` has space for `event_count == sys.events.len()` pointers.
        unsafe { *events_out.add(i) = core::ptr::from_ref(ev).cast::<HkTraceEvent>() };
    }
    core::ptr::from_ref(sys).cast_mut().cast::<HkTraceSystem>()
}
export_symbol!(hk_trace_register_system);

/// Unregister and free a dynamic trace system returned by `hk_trace_register_system`.
///
/// # Safety
/// `sys` must be null or a pointer returned by `hk_trace_register_system` with
/// no active emitters.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_trace_unregister_system(sys: *mut HkTraceSystem) {
    if !sys.is_null() {
        // SAFETY: caller contract.
        unsafe { trace::unregister_dynamic_system(&*sys.cast::<TraceSystem>()) };
    }
}
export_symbol!(hk_trace_unregister_system);

/// Fast lock-free check whether a trace event is enabled.
///
/// # Safety
/// `ev` must be null or a live `*const HkTraceEvent`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_trace_event_enabled(ev: *const HkTraceEvent) -> bool {
    if ev.is_null() {
        return false;
    }
    // SAFETY: caller contract.
    unsafe { &*ev.cast::<TraceEvent>() }.enabled()
}
export_symbol!(hk_trace_event_enabled);

/// Emit a pre-formatted trace record for `ev`.
///
/// # Safety
/// `ev` must be valid; `msg[..len]` must be readable UTF-8.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_trace_emit(ev: *const HkTraceEvent, msg: *const u8, len: usize) {
    if ev.is_null() {
        return;
    }
    // SAFETY: caller contract.
    let e = unsafe { &*ev.cast::<TraceEvent>() };
    if !e.enabled() {
        return;
    }
    let text = if msg.is_null() || len == 0 {
        ""
    } else {
        // SAFETY: caller contract.
        unsafe { str_from_raw(msg, len) }.unwrap_or("")
    };
    trace::emit(e, format_args!("{text}"));
}
export_symbol!(hk_trace_emit);
