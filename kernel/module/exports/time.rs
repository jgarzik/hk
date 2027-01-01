//! Time, timer, and delay exports for loadable `.ko` modules (`time/`).

use alloc::boxed::Box;
use core::ffi::c_void;
use core::pin::Pin;

use crate::export_symbol;
use crate::sync::completion::Completion;
use crate::task::sched::ms_to_ticks;
use crate::time::timer::{TIMER_HARD, TimerList};
use crate::util::kalloc::try_box;

use super::super::drv_abi::*;
use super::DropCtx;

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

/// Heap-pinned module timer state.
struct ModTimer {
    timer: TimerList,
    func: unsafe extern "C" fn(*mut c_void),
    ctx: DropCtx,
}

fn mod_timer_trampoline(t: *const TimerList) {
    // SAFETY: `t` is the live `ModTimer::timer` field for this callback.
    let p = unsafe { (*t).owner::<ModTimer>() };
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
    unsafe { (*raw).timer.set_owner(raw) };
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
