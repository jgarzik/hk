//! Generic kernel-wide `extern "C"` exports for loadable driver `.ko` modules
//! (`__ksymtab`), split by subsystem to mirror `modules/hk_mod/`.
//!
//! Strictly generic kernel-wide primitives only — zero driver-specific or
//! bus-specific symbols live here.

pub(super) mod blk;
pub(super) mod chardev;
pub(super) mod dev;
pub(super) mod dma;
pub(super) mod drm;
pub(super) mod input;
pub(super) mod net;
pub(super) mod pci;
pub(super) mod sync;
pub(super) mod tty;

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::ffi::c_void;

use crate::base::core::Device;
use crate::export_symbol;
use crate::module::{self, Module};
use crate::trace::{self, TraceEvent, TraceSystem};
use crate::util::error::KernelError;
use crate::util::kalloc::try_box;

use super::drv_abi::*;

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
// 1. Module parameters, CPU topology, and memory barriers
// ============================================================================

/// Look up module parameter `param` for `modname` (checking `init_module` args
/// first, then kernel cmdline `<modname>.<param>=<val>`).
///
/// Copies up to `cap` bytes into `buf`, sets `*found_out = true` when present,
/// and returns the full byte length of the value.
///
/// # Safety
/// `modname[..modname_len]` and `param[..param_len]` must be valid UTF-8;
/// `buf` (when `cap > 0`) and `found_out` (when non-null) must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_modparam_get(
    modname: *const u8,
    modname_len: usize,
    param: *const u8,
    param_len: usize,
    buf: *mut u8,
    cap: usize,
    found_out: *mut bool,
) -> usize {
    if !found_out.is_null() {
        // SAFETY: caller contract.
        unsafe { *found_out = false };
    }
    // SAFETY: caller contract.
    let Ok(m) = (unsafe { str_from_raw(modname, modname_len) }) else {
        return 0;
    };
    // SAFETY: caller contract.
    let Ok(p) = (unsafe { str_from_raw(param, param_len) }) else {
        return 0;
    };
    let Some(val) = crate::module::modparam_get(m, p) else {
        return 0;
    };
    if !found_out.is_null() {
        // SAFETY: caller contract.
        unsafe { *found_out = true };
    }
    // SAFETY: caller contract.
    unsafe { copy_str_out(&val, buf, cap) }
}
export_symbol!(hk_modparam_get);

/// Return the number of possible CPUs (`nr_cpu_ids`).
#[unsafe(no_mangle)]
pub extern "C" fn hk_nr_cpu_ids() -> u32 {
    crate::cpu::nr_cpu_ids()
}
export_symbol!(hk_nr_cpu_ids);

/// First CPU belonging to `group` when `nr_cpus` are split into `nr_groups`
/// (`util::group_cpus::first_cpu`).
#[unsafe(no_mangle)]
pub extern "C" fn hk_group_cpus_first_cpu(group: u32, nr_cpus: u32, nr_groups: u32) -> u32 {
    if nr_groups == 0 || nr_cpus == 0 {
        return 0;
    }
    crate::util::group_cpus::first_cpu(group, nr_cpus, nr_groups)
}
export_symbol!(hk_group_cpus_first_cpu);

/// DMA read memory barrier (`arch::barrier::dma_rmb`).
#[unsafe(no_mangle)]
pub extern "C" fn hk_dma_rmb() {
    crate::arch::barrier::dma_rmb();
}
export_symbol!(hk_dma_rmb);

/// DMA write memory barrier (`arch::barrier::dma_wmb`).
#[unsafe(no_mangle)]
pub extern "C" fn hk_dma_wmb() {
    crate::arch::barrier::dma_wmb();
}
export_symbol!(hk_dma_wmb);

/// Write memory barrier (`arch::barrier::wmb`).
#[unsafe(no_mangle)]
pub extern "C" fn hk_wmb() {
    crate::arch::barrier::wmb();
}
export_symbol!(hk_wmb);

/// Fill `buf[..len]` with cryptographically random bytes from the kernel CSPRNG
/// (Linux `get_random_bytes`).
///
/// # Safety
/// `buf` must be writable for `len` bytes when `len > 0`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_get_random_bytes(buf: *mut u8, len: usize) {
    if buf.is_null() || len == 0 {
        return;
    }
    // SAFETY: caller guarantees `buf[..len]` is valid writable memory.
    let slice = unsafe { core::slice::from_raw_parts_mut(buf, len) };
    let _ = crate::random::get_random_bytes(slice, 0);
}
export_symbol!(hk_get_random_bytes);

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
