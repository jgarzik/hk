//! Safe RAII sleeping mutex, spinlock, time, and credential wrappers backed by
//! kernel-exported `hk_sleep_mutex_*`, `hk_spin_lock_*`, and `hk_current_*`.

use core::cell::UnsafeCell;
use core::marker::PhantomData;
use core::ops::{Deref, DerefMut};

use crate::drv_abi::{
    HkSleepMutex, HkSpinLock, HkTimespec, hk_capable, hk_cond_resched, hk_current_fsgid,
    hk_current_fsuid, hk_current_time, hk_current_umask, hk_sleep_mutex_free, hk_sleep_mutex_lock,
    hk_sleep_mutex_new, hk_sleep_mutex_unlock, hk_spin_lock_acquire, hk_spin_lock_free,
    hk_spin_lock_new, hk_spin_lock_release,
};
use crate::err::{ENOMEM, ModResult};
use crate::hash::{FNV1A_64_INIT, fnv1a_64};

/// Kernel sleeping mutex (`sync::Mutex<T>`), safe to hold across block I/O.
pub struct SleepMutex<T> {
    raw: *mut HkSleepMutex,
    val: UnsafeCell<T>,
}

// SAFETY: `SleepMutex` provides exclusive access via the kernel sleeping mutex.
unsafe impl<T: Send> Send for SleepMutex<T> {}
// SAFETY: `SleepMutex` serializes access across threads.
unsafe impl<T: Send> Sync for SleepMutex<T> {}

/// Hash the caller's source location and `class_id` into a per-site lockdep
/// class key so distinct `.ko` locks never alias across modules and the kernel
/// never retains pointers into `.ko` `.rodata` past `rmmod`.
#[track_caller]
fn mod_class_key(class_id: u32) -> u64 {
    let loc = core::panic::Location::caller();
    let h = fnv1a_64(FNV1A_64_INIT, loc.file().as_bytes());
    let h = fnv1a_64(h, &loc.line().to_le_bytes());
    let h = fnv1a_64(h, &loc.column().to_le_bytes());
    h ^ u64::from(class_id)
}

impl<T> SleepMutex<T> {
    /// Allocate a kernel sleeping mutex with a per-site lockdep class key.
    #[track_caller]
    pub fn try_new(val: T, class_id: u32) -> ModResult<Self> {
        // SAFETY: `hk_sleep_mutex_new` is safe for any key.
        let raw = unsafe { hk_sleep_mutex_new(mod_class_key(class_id)) };
        if raw.is_null() {
            return Err(ENOMEM);
        }
        Ok(Self {
            raw,
            val: UnsafeCell::new(val),
        })
    }

    pub fn lock(&self) -> SleepMutexGuard<'_, T> {
        // SAFETY: `self.raw` is a live kernel sleeping mutex.
        unsafe { hk_sleep_mutex_lock(self.raw) };
        SleepMutexGuard {
            m: self,
            _not_send: PhantomData,
        }
    }
}

impl<T> Drop for SleepMutex<T> {
    fn drop(&mut self) {
        // SAFETY: `self.raw` was allocated by `hk_sleep_mutex_new` and is now unshared.
        unsafe { hk_sleep_mutex_free(self.raw) };
    }
}

pub struct SleepMutexGuard<'a, T> {
    m: &'a SleepMutex<T>,
    _not_send: PhantomData<*mut ()>,
}

impl<T> Deref for SleepMutexGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        // SAFETY: mutex is held exclusively.
        unsafe { &*self.m.val.get() }
    }
}

impl<T> DerefMut for SleepMutexGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: mutex is held exclusively.
        unsafe { &mut *self.m.val.get() }
    }
}

impl<T> Drop for SleepMutexGuard<'_, T> {
    fn drop(&mut self) {
        // SAFETY: mutex is currently held by this guard.
        unsafe { hk_sleep_mutex_unlock(self.m.raw) };
    }
}

/// Kernel spinlock (`sync::spin::Mutex<T>`), leaf lock — never sleep or allocate while held.
pub struct SpinLock<T> {
    raw: *mut HkSpinLock,
    val: UnsafeCell<T>,
}

// SAFETY: `SpinLock` provides exclusive access via the kernel spinlock.
unsafe impl<T: Send> Send for SpinLock<T> {}
// SAFETY: `SpinLock` serializes access across threads.
unsafe impl<T: Send> Sync for SpinLock<T> {}

impl<T> SpinLock<T> {
    /// Allocate a kernel spinlock with a per-site lockdep class key.
    #[track_caller]
    pub fn try_new(val: T, class_id: u32) -> ModResult<Self> {
        // SAFETY: `hk_spin_lock_new` is safe for any key.
        let raw = unsafe { hk_spin_lock_new(mod_class_key(class_id)) };
        if raw.is_null() {
            return Err(ENOMEM);
        }
        Ok(Self {
            raw,
            val: UnsafeCell::new(val),
        })
    }

    pub fn lock(&self) -> SpinLockGuard<'_, T> {
        // SAFETY: `self.raw` is a live kernel spinlock.
        unsafe { hk_spin_lock_acquire(self.raw) };
        SpinLockGuard {
            l: self,
            _not_send: PhantomData,
        }
    }
}

impl<T> Drop for SpinLock<T> {
    fn drop(&mut self) {
        // SAFETY: `self.raw` was allocated by `hk_spin_lock_new` and is now unshared.
        unsafe { hk_spin_lock_free(self.raw) };
    }
}

pub struct SpinLockGuard<'a, T> {
    l: &'a SpinLock<T>,
    _not_send: PhantomData<*mut ()>,
}

impl<T> Deref for SpinLockGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        // SAFETY: spinlock is held exclusively.
        unsafe { &*self.l.val.get() }
    }
}

impl<T> DerefMut for SpinLockGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: spinlock is held exclusively.
        unsafe { &mut *self.l.val.get() }
    }
}

impl<T> Drop for SpinLockGuard<'_, T> {
    fn drop(&mut self) {
        // SAFETY: spinlock is currently held by this guard.
        unsafe { hk_spin_lock_release(self.l.raw) };
    }
}

#[inline]
pub fn current_time() -> HkTimespec {
    // SAFETY: kernel export with no preconditions.
    unsafe { hk_current_time() }
}

#[inline]
pub fn cond_resched() {
    // SAFETY: kernel export safe in sleepable thread context.
    unsafe { hk_cond_resched() };
}

#[inline]
pub fn current_fsuid() -> u32 {
    // SAFETY: kernel export with no preconditions.
    unsafe { hk_current_fsuid() }
}

#[inline]
pub fn current_fsgid() -> u32 {
    // SAFETY: kernel export with no preconditions.
    unsafe { hk_current_fsgid() }
}

#[inline]
pub fn current_umask() -> u16 {
    // SAFETY: kernel export with no preconditions.
    unsafe { hk_current_umask() }
}

#[inline]
pub fn capable(cap: u32) -> bool {
    // SAFETY: kernel export with no preconditions.
    unsafe { hk_capable(cap) }
}

// ============================================================================
// Driver synchronization & timing primitives
// ============================================================================

use core::ffi::c_void;

use crate::drv_abi::{
    HkCompletion, HkIda, HkIrqSpinLock, HkModRef, HkModWeak, HkRwSem, HkWaitQueue,
    hk_comp_complete, hk_comp_complete_all, hk_comp_free, hk_comp_is_done, hk_comp_new,
    hk_comp_reinit, hk_comp_wait, hk_comp_wait_timeout_ms, hk_ida_alloc, hk_ida_destroy,
    hk_ida_free_id, hk_ida_new, hk_irq_lock_acquire, hk_irq_lock_free, hk_irq_lock_new,
    hk_irq_lock_release, hk_mdelay, hk_might_sleep, hk_module_put, hk_module_try_get,
    hk_module_weak_clone, hk_module_weak_free, hk_monotonic_ns, hk_msleep, hk_rwsem_down_read,
    hk_rwsem_down_write, hk_rwsem_free, hk_rwsem_new, hk_rwsem_up_read, hk_rwsem_up_write,
    hk_this_module_weak, hk_udelay, hk_with_gfp_atomic, hk_with_memalloc_noio, hk_wq_free,
    hk_wq_new, hk_wq_wait_event, hk_wq_wait_event_interruptible, hk_wq_wait_event_timeout_ms,
    hk_wq_wake_all, hk_wq_wake_one,
};

/// Weak handle to the owning `.ko` module, captured during `mod_init()` and
/// passed to bus / class / driver / PCI / filesystem / `chardev` / `gendisk` /
/// `tty` registrations so subsystem references pin the module without keeping
/// `refcnt > 0` while idle.
pub struct ModuleOwner {
    raw: *mut HkModWeak,
}

// SAFETY: `HkModWeak` is a heap-allocated `Weak<Module>` (`Send + Sync`).
unsafe impl Send for ModuleOwner {}
// SAFETY: `HkModWeak` is read-only across threads until `Drop`.
unsafe impl Sync for ModuleOwner {}

impl ModuleOwner {
    /// Capture a weak reference to the currently loading module (`mod_init()`).
    ///
    /// Returns `Err(ENOMEM)` if the kernel cannot allocate the weak handle (or
    /// if called outside `mod_init()`), preventing silent unpinned registrations.
    pub fn capture() -> ModResult<Self> {
        // SAFETY: `hk_this_module_weak` is safe to call from `mod_init`.
        let raw = unsafe { hk_this_module_weak() };
        if raw.is_null() {
            return Err(ENOMEM);
        }
        Ok(Self { raw })
    }

    /// A reference of one's own to the owner another module's C ABI passed;
    /// null: to none
    ///
    /// # Safety
    /// `raw` is null or a live `ModuleOwner`'s pointer.
    pub unsafe fn clone_raw(raw: *const HkModWeak) -> ModResult<Self> {
        // SAFETY: the caller's contract.
        let own = unsafe { hk_module_weak_clone(raw) };
        if own.is_null() && !raw.is_null() {
            return Err(ENOMEM);
        }
        Ok(Self { raw: own })
    }

    #[inline]
    pub fn as_ptr(&self) -> *const HkModWeak {
        self.raw.cast_const()
    }

    /// Keep the module loaded until the result drops; none if it is
    /// unloading (Linux try_module_get, also of no module)
    pub fn try_get(&self) -> Option<ModulePin> {
        // SAFETY: `self.raw` is null or live.
        let raw = unsafe { hk_module_try_get(self.raw) };
        (!raw.is_null() || self.raw.is_null()).then_some(ModulePin { raw })
    }
}

/// A module that stays loaded (Linux module_put at the end)
pub struct ModulePin {
    /// Null: there is no module to keep
    raw: *mut HkModRef,
}

impl Drop for ModulePin {
    fn drop(&mut self) {
        // SAFETY: null or from `hk_module_try_get`, put once.
        unsafe { hk_module_put(self.raw) };
    }
}

impl Drop for ModuleOwner {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            // SAFETY: `self.raw` came from `hk_this_module_weak` and is freed once.
            unsafe { hk_module_weak_free(self.raw) };
        }
    }
}

/// Kernel IRQ-safe spinlock (`IrqSpinlock<T>`), safe in hardirq & thread context.
pub struct IrqSpinlock<T> {
    raw: *mut HkIrqSpinLock,
    val: UnsafeCell<T>,
}

// SAFETY: mutual exclusion provided by the kernel IRQ-safe spinlock.
unsafe impl<T: Send> Send for IrqSpinlock<T> {}
// SAFETY: mutual exclusion provided by the kernel IRQ-safe spinlock.
unsafe impl<T: Send> Sync for IrqSpinlock<T> {}

impl<T> IrqSpinlock<T> {
    /// Allocate an IRQ-safe spinlock with a per-site lockdep class key.
    #[track_caller]
    pub fn try_new(val: T, class_id: u32) -> ModResult<Self> {
        // SAFETY: `hk_irq_lock_new` is safe for any key.
        let raw = unsafe { hk_irq_lock_new(mod_class_key(class_id)) };
        if raw.is_null() {
            return Err(ENOMEM);
        }
        Ok(Self {
            raw,
            val: UnsafeCell::new(val),
        })
    }

    pub fn lock(&self) -> IrqSpinlockGuard<'_, T> {
        // SAFETY: `self.raw` is a live kernel IRQ spinlock.
        let irq_flags = unsafe { hk_irq_lock_acquire(self.raw) };
        IrqSpinlockGuard {
            l: self,
            irq_flags,
            _not_send: PhantomData,
        }
    }
}

impl<T> Drop for IrqSpinlock<T> {
    fn drop(&mut self) {
        // SAFETY: `self.raw` came from `hk_irq_lock_new` and is now unshared.
        unsafe { hk_irq_lock_free(self.raw) };
    }
}

pub struct IrqSpinlockGuard<'a, T> {
    l: &'a IrqSpinlock<T>,
    irq_flags: u64,
    _not_send: PhantomData<*mut ()>,
}

impl<T> Deref for IrqSpinlockGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        // SAFETY: lock is held exclusively.
        unsafe { &*self.l.val.get() }
    }
}

impl<T> DerefMut for IrqSpinlockGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: lock is held exclusively.
        unsafe { &mut *self.l.val.get() }
    }
}

impl<T> Drop for IrqSpinlockGuard<'_, T> {
    fn drop(&mut self) {
        // SAFETY: lock is currently held on this CPU with `self.irq_flags`.
        unsafe { hk_irq_lock_release(self.l.raw, self.irq_flags) };
    }
}

/// Sleeping reader/writer semaphore (`RwSem<T>`).
pub struct RwSem<T> {
    raw: *mut HkRwSem,
    val: UnsafeCell<T>,
}

// SAFETY: `RwSem` serializes exclusive writes and shared reads.
unsafe impl<T: Send> Send for RwSem<T> {}
// SAFETY: readers share `&T` (`T: Sync`), writers get `&mut T`.
unsafe impl<T: Send + Sync> Sync for RwSem<T> {}

impl<T> RwSem<T> {
    #[track_caller]
    pub fn try_new(val: T, class_id: u32) -> ModResult<Self> {
        // SAFETY: `hk_rwsem_new` is safe for any key.
        let raw = unsafe { hk_rwsem_new(mod_class_key(class_id)) };
        if raw.is_null() {
            return Err(ENOMEM);
        }
        Ok(Self {
            raw,
            val: UnsafeCell::new(val),
        })
    }

    pub fn read(&self) -> RwSemReadGuard<'_, T> {
        // SAFETY: `self.raw` is a live kernel `RwSem`.
        unsafe { hk_rwsem_down_read(self.raw) };
        RwSemReadGuard {
            r: self,
            _not_send: PhantomData,
        }
    }

    pub fn write(&self) -> RwSemWriteGuard<'_, T> {
        // SAFETY: `self.raw` is a live kernel `RwSem`.
        unsafe { hk_rwsem_down_write(self.raw) };
        RwSemWriteGuard {
            r: self,
            _not_send: PhantomData,
        }
    }
}

impl<T> Drop for RwSem<T> {
    fn drop(&mut self) {
        // SAFETY: `self.raw` came from `hk_rwsem_new` and is now unshared.
        unsafe { hk_rwsem_free(self.raw) };
    }
}

pub struct RwSemReadGuard<'a, T> {
    r: &'a RwSem<T>,
    _not_send: PhantomData<*mut ()>,
}

impl<T> Deref for RwSemReadGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        // SAFETY: shared read lock held.
        unsafe { &*self.r.val.get() }
    }
}

impl<T> Drop for RwSemReadGuard<'_, T> {
    fn drop(&mut self) {
        // SAFETY: read lock held by this guard.
        unsafe { hk_rwsem_up_read(self.r.raw) };
    }
}

pub struct RwSemWriteGuard<'a, T> {
    r: &'a RwSem<T>,
    _not_send: PhantomData<*mut ()>,
}

impl<T> Deref for RwSemWriteGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        // SAFETY: exclusive write lock held.
        unsafe { &*self.r.val.get() }
    }
}

impl<T> DerefMut for RwSemWriteGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: exclusive write lock held.
        unsafe { &mut *self.r.val.get() }
    }
}

impl<T> Drop for RwSemWriteGuard<'_, T> {
    fn drop(&mut self) {
        // SAFETY: write lock held by this guard.
        unsafe { hk_rwsem_up_write(self.r.raw) };
    }
}

/// Kernel `WaitQueue`.
pub struct WaitQueue {
    raw: *mut HkWaitQueue,
}

// SAFETY: `WaitQueue` is internally IRQ-spinlock synchronized in the kernel.
unsafe impl Send for WaitQueue {}
// SAFETY: `WaitQueue` is internally IRQ-spinlock synchronized in the kernel.
unsafe impl Sync for WaitQueue {}

impl WaitQueue {
    pub fn try_new() -> ModResult<Self> {
        // SAFETY: `hk_wq_new` has no preconditions.
        let raw = unsafe { hk_wq_new() };
        if raw.is_null() {
            return Err(ENOMEM);
        }
        Ok(Self { raw })
    }

    #[inline]
    pub fn as_ptr(&self) -> *const HkWaitQueue {
        self.raw.cast_const()
    }

    pub fn wake_one(&self) {
        // SAFETY: `self.raw` is a live `WaitQueue`.
        unsafe { hk_wq_wake_one(self.raw) };
    }

    pub fn wake_all(&self) {
        // SAFETY: `self.raw` is a live `WaitQueue`.
        unsafe { hk_wq_wake_all(self.raw) };
    }

    pub fn wait_event<F: FnMut() -> bool>(&self, mut pred: F) {
        /// # Safety
        /// Invoked by `hk_wq_wait_event` with `ctx` pointing to live stack `pred`.
        unsafe extern "C" fn tramp<F: FnMut() -> bool>(ctx: *mut c_void) -> bool {
            // SAFETY: `ctx` points to the caller's live stack closure `pred`.
            unsafe { (&mut *ctx.cast::<F>())() }
        }
        // SAFETY: `self.raw` is live; `pred` lives for the entire call.
        unsafe {
            hk_wq_wait_event(
                self.raw,
                tramp::<F>,
                core::ptr::from_mut(&mut pred).cast::<c_void>(),
            );
        }
    }

    pub fn wait_event_interruptible<F: FnMut() -> bool>(&self, mut pred: F) -> ModResult<()> {
        /// # Safety
        /// Invoked by `hk_wq_wait_event_interruptible` with `ctx` pointing to live stack `pred`.
        unsafe extern "C" fn tramp<F: FnMut() -> bool>(ctx: *mut c_void) -> bool {
            // SAFETY: `ctx` points to the caller's live stack closure `pred`.
            unsafe { (&mut *ctx.cast::<F>())() }
        }
        // SAFETY: `self.raw` is live; `pred` lives for the entire call.
        let rc = unsafe {
            hk_wq_wait_event_interruptible(
                self.raw,
                tramp::<F>,
                core::ptr::from_mut(&mut pred).cast::<c_void>(),
            )
        };
        crate::err::check(rc)
    }

    pub fn wait_event_timeout_ms<F: FnMut() -> bool>(&self, mut pred: F, timeout_ms: u64) -> bool {
        /// # Safety
        /// Invoked by `hk_wq_wait_event_timeout_ms` with `ctx` pointing to live stack `pred`.
        unsafe extern "C" fn tramp<F: FnMut() -> bool>(ctx: *mut c_void) -> bool {
            // SAFETY: `ctx` points to the caller's live stack closure `pred`.
            unsafe { (&mut *ctx.cast::<F>())() }
        }
        // SAFETY: `self.raw` is live; `pred` lives for the entire call.
        unsafe {
            hk_wq_wait_event_timeout_ms(
                self.raw,
                tramp::<F>,
                core::ptr::from_mut(&mut pred).cast::<c_void>(),
                timeout_ms,
            )
        }
    }
}

impl Drop for WaitQueue {
    fn drop(&mut self) {
        // SAFETY: `self.raw` came from `hk_wq_new` and has no waiters.
        unsafe { hk_wq_free(self.raw) };
    }
}

/// Kernel `Completion`.
pub struct Completion {
    raw: *mut HkCompletion,
}

// SAFETY: `Completion` is internally IRQ-spinlock synchronized in the kernel.
unsafe impl Send for Completion {}
// SAFETY: `Completion` is internally IRQ-spinlock synchronized in the kernel.
unsafe impl Sync for Completion {}

impl Completion {
    pub fn try_new() -> ModResult<Self> {
        // SAFETY: `hk_comp_new` has no preconditions.
        let raw = unsafe { hk_comp_new() };
        if raw.is_null() {
            return Err(ENOMEM);
        }
        Ok(Self { raw })
    }

    pub fn complete(&self) {
        // SAFETY: `self.raw` is live.
        unsafe { hk_comp_complete(self.raw) };
    }

    pub fn complete_all(&self) {
        // SAFETY: `self.raw` is live.
        unsafe { hk_comp_complete_all(self.raw) };
    }

    pub fn reinit(&self) {
        // SAFETY: `self.raw` is live.
        unsafe { hk_comp_reinit(self.raw) };
    }

    pub fn wait(&self) {
        // SAFETY: `self.raw` is live.
        unsafe { hk_comp_wait(self.raw) };
    }

    pub fn wait_timeout_ms(&self, timeout_ms: u64) -> bool {
        // SAFETY: `self.raw` is live.
        unsafe { hk_comp_wait_timeout_ms(self.raw, timeout_ms) }
    }

    pub fn is_done(&self) -> bool {
        // SAFETY: `self.raw` is live.
        unsafe { hk_comp_is_done(self.raw) }
    }
}

impl Drop for Completion {
    fn drop(&mut self) {
        // SAFETY: `self.raw` came from `hk_comp_new` and is unshared.
        unsafe { hk_comp_free(self.raw) };
    }
}

/// Kernel ID allocator (`Ida`).
pub struct Ida {
    raw: *mut HkIda,
}

// SAFETY: `Ida` is internally synchronized in the kernel.
unsafe impl Send for Ida {}
// SAFETY: `Ida` is internally synchronized in the kernel.
unsafe impl Sync for Ida {}

impl Ida {
    pub fn try_new() -> ModResult<Self> {
        // SAFETY: `hk_ida_new` has no preconditions.
        let raw = unsafe { hk_ida_new() };
        if raw.is_null() {
            return Err(ENOMEM);
        }
        Ok(Self { raw })
    }

    pub fn alloc(&self) -> u32 {
        // SAFETY: `self.raw` is live.
        unsafe { hk_ida_alloc(self.raw) }
    }

    pub fn free(&self, id: u32) {
        // SAFETY: `self.raw` is live.
        unsafe { hk_ida_free_id(self.raw, id) };
    }
}

impl Drop for Ida {
    fn drop(&mut self) {
        // SAFETY: `self.raw` came from `hk_ida_new` and is unshared.
        unsafe { hk_ida_destroy(self.raw) };
    }
}

#[inline]
pub fn monotonic_ns() -> u64 {
    // SAFETY: kernel export with no preconditions.
    unsafe { hk_monotonic_ns() }
}

#[inline]
pub fn mdelay(ms: u64) {
    // SAFETY: kernel export with no preconditions.
    unsafe { hk_mdelay(ms) };
}

/// Sleep for at least `ms` milliseconds, whatever signals arrive
#[inline]
pub fn msleep(ms: u64) {
    // SAFETY: kernel export with no preconditions.
    unsafe { hk_msleep(ms) };
}

#[inline]
pub fn udelay(us: u64) {
    // SAFETY: kernel export with no preconditions.
    unsafe { hk_udelay(us) };
}

#[inline]
pub fn might_sleep() {
    // SAFETY: kernel export with no preconditions.
    unsafe { hk_might_sleep() };
}

/// Poll `cond` every `step_us` microseconds up to `timeout_us` (Linux `readl_poll_timeout_atomic`).
pub fn poll_timeout<T>(
    mut read: impl FnMut() -> T,
    mut done: impl FnMut(&T) -> bool,
    step_us: u64,
    timeout_us: u64,
) -> Result<T, T> {
    let deadline = monotonic_ns().saturating_add(timeout_us.saturating_mul(1000));
    loop {
        let v = read();
        if done(&v) {
            return Ok(v);
        }
        if monotonic_ns() >= deadline {
            let v = read();
            return if done(&v) { Ok(v) } else { Err(v) };
        }
        if step_us > 0 {
            udelay(step_us);
        } else {
            core::hint::spin_loop();
        }
    }
}

/// Execute `f` with `Gfp::ATOMIC` named on the current CPU (for allocations inside
/// atomic/bottom-half callbacks).
pub fn with_gfp_atomic<R, F: FnOnce() -> R>(f: F) -> R {
    struct State<R, F> {
        f: Option<F>,
        out: Option<R>,
    }
    /// # Safety
    /// Invoked synchronously by the kernel with `ctx` pointing to live stack `State<R, F>`.
    unsafe extern "C" fn tramp<R, F: FnOnce() -> R>(ctx: *mut c_void) -> isize {
        // SAFETY: `ctx` points to live stack `State<R, F>`.
        let st = unsafe { &mut *ctx.cast::<State<R, F>>() };
        if let Some(func) = st.f.take() {
            st.out = Some(func());
        }
        0
    }
    let mut st = State {
        f: Some(f),
        out: None,
    };
    // SAFETY: `st` lives for the duration of `hk_with_gfp_atomic`.
    unsafe {
        hk_with_gfp_atomic(tramp::<R, F>, core::ptr::from_mut(&mut st).cast::<c_void>());
    }
    st.out.expect("with_gfp_atomic: callback ran")
}

/// Execute `f` inside a `PF_MEMALLOC_NOIO` scope (Linux `memalloc_noio_save/restore`).
pub fn with_memalloc_noio<R, F: FnOnce() -> R>(f: F) -> R {
    struct State<R, F> {
        f: Option<F>,
        out: Option<R>,
    }
    /// # Safety
    /// Invoked synchronously by the kernel with `ctx` pointing to live stack `State<R, F>`.
    unsafe extern "C" fn tramp<R, F: FnOnce() -> R>(ctx: *mut c_void) -> isize {
        // SAFETY: `ctx` points to live stack `State<R, F>`.
        let st = unsafe { &mut *ctx.cast::<State<R, F>>() };
        if let Some(func) = st.f.take() {
            st.out = Some(func());
        }
        0
    }
    let mut st = State {
        f: Some(f),
        out: None,
    };
    // SAFETY: `st` lives for the duration of `hk_with_memalloc_noio`.
    unsafe {
        hk_with_memalloc_noio(tramp::<R, F>, core::ptr::from_mut(&mut st).cast::<c_void>());
    }
    st.out.expect("with_memalloc_noio: callback ran")
}

/// Lock-free write-once cell (`no_std` equivalent of `std::sync::OnceLock`).
///
/// Written at most once (typically during device probe before IRQs or
/// callbacks are enabled), then read lock-free via [`get`](Self::get) from
/// any context (including hardirq). The stored value is dropped when the
/// `OnceSlot` itself is dropped.
pub struct OnceSlot<T> {
    state: core::sync::atomic::AtomicU8,
    val: UnsafeCell<core::mem::MaybeUninit<T>>,
}

const ONCE_EMPTY: u8 = 0;
const ONCE_INITING: u8 = 1;
const ONCE_READY: u8 = 2;

// SAFETY: `OnceSlot` publishes `T` with Release/Acquire ordering and drops it on `&mut self`.
unsafe impl<T: Send> Send for OnceSlot<T> {}
// SAFETY: readers obtain `&T` only after `ONCE_READY` is observed with Acquire ordering.
unsafe impl<T: Send + Sync> Sync for OnceSlot<T> {}

impl<T> OnceSlot<T> {
    pub const fn new() -> Self {
        Self {
            state: core::sync::atomic::AtomicU8::new(ONCE_EMPTY),
            val: UnsafeCell::new(core::mem::MaybeUninit::uninit()),
        }
    }

    /// Store `value` if empty; returns `Err(value)` if already initialized.
    pub fn set(&self, value: T) -> Result<(), T> {
        use core::sync::atomic::Ordering;
        if self
            .state
            .compare_exchange(
                ONCE_EMPTY,
                ONCE_INITING,
                Ordering::Acquire,
                Ordering::Relaxed,
            )
            .is_err()
        {
            return Err(value);
        }
        // SAFETY: we transitioned `ONCE_EMPTY -> ONCE_INITING`, so we have exclusive write access.
        unsafe { (*self.val.get()).write(value) };
        self.state.store(ONCE_READY, Ordering::Release);
        Ok(())
    }

    /// Borrow the stored value if initialized (lock-free, IRQ-safe).
    #[inline]
    pub fn get(&self) -> Option<&T> {
        use core::sync::atomic::Ordering;
        (self.state.load(Ordering::Acquire) == ONCE_READY).then(|| {
            // SAFETY: `ONCE_READY` is written with Release only after `val` is initialized
            // and never mutated again until `Drop`.
            unsafe { (*self.val.get()).assume_init_ref() }
        })
    }
}

impl<T> Default for OnceSlot<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> Drop for OnceSlot<T> {
    fn drop(&mut self) {
        if *self.state.get_mut() == ONCE_READY {
            // SAFETY: `&mut self` guarantees exclusive access and `ONCE_READY` guarantees init.
            unsafe { self.val.get_mut().assume_init_drop() };
        }
    }
}

#[cfg(test)]
mod once_slot_tests {
    use super::OnceSlot;
    use core::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn once_slot_set_get_and_drop() {
        static DROPS: AtomicUsize = AtomicUsize::new(0);
        struct Counted(u32);
        impl Drop for Counted {
            fn drop(&mut self) {
                DROPS.fetch_add(1, Ordering::Relaxed);
            }
        }
        {
            let slot = OnceSlot::new();
            assert!(slot.get().is_none());
            assert!(slot.set(Counted(42)).is_ok());
            assert_eq!(slot.get().unwrap().0, 42);
            // Second set returns Err(value) and drops the rejected value.
            assert!(slot.set(Counted(99)).is_err());
            assert_eq!(DROPS.load(Ordering::Relaxed), 1);
            assert_eq!(slot.get().unwrap().0, 42);
        }
        assert_eq!(DROPS.load(Ordering::Relaxed), 2);
    }
}
