//! Kernel C-ABI symbols exported to loadable `.ko` modules (`__ksymtab`),
//! organized by subsystem.
//!
//! Each exported function has `#[unsafe(no_mangle)] pub extern "C"` linkage so
//! `rustc` emits full DWARF type DIEs for `tools/genmodcrc.py`, and is placed
//! in `__ksymtab` via `export_symbol!`. All signatures are verified against
//! `hk-abi` at compile time in `kernel/module/abi_check.rs`.

use crate::util::kmem::TryReserveExt;
pub(super) mod bdev;
pub(super) mod blk;
pub(super) mod chardev;
pub(super) mod dev;
pub(super) mod dma;
pub(super) mod drm;
pub(super) mod file;
pub(super) mod fs;
pub(crate) mod fs_bridge;
pub(super) mod input;
pub(super) mod io;
pub(super) mod irq;
pub(super) mod ksock;
pub(super) mod net;
pub(super) mod net_ext;
pub(super) mod pci;
pub(super) mod sync;
pub(super) mod task;
pub(super) mod time;
pub(super) mod tty;
pub(super) mod vfs;

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::alloc::Layout;
use core::ffi::c_void;

use crate::base::core::Device;
use crate::base::firmware::{self, Firmware};
use crate::export_symbol;
use crate::mm::alloc::page_alloc::Gfp;
use crate::module::{self, Module, out_bytes};
use crate::trace::{self, TraceEvent, TraceSystem, TraceSystemReg};
use crate::util::error::KernelError;
use crate::util::ida::Ida;
use crate::util::kalloc::try_box;

use super::drv_abi::*;
use super::{KernelSymbol, ModVersionInfo, ThisModule};
pub(super) use super::{errno_to_err, set_err};

// Internal conversion helpers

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
/// `dev` is a handle the kernel made from an `Arc<Device>` that is still
/// held (`Arc::as_ptr`, `Arc::into_raw`).
pub(super) unsafe fn device_arc_borrow(
    dev: *const HkDevice,
) -> core::mem::ManuallyDrop<Arc<Device>> {
    // SAFETY: caller contract: the handle came from an `Arc<Device>`,
    // whose count this borrow leaves alone.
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

// Core allocator, printk, panic, and module_layout sentinel

/// Sentinel symbol versioning core module loader structs (Linux
/// `kernel/module/version.c::module_layout`).
#[unsafe(no_mangle)]
pub extern "C" fn module_layout(
    _mod_hdr: *const ThisModule,
    _ver: *const ModVersionInfo,
    _sym: *const KernelSymbol,
) {
}
export_symbol!(module_layout);

/// Allocate `size` bytes aligned to `align` from the kernel heap (zero-sized
/// or invalid alignment returns null).
#[unsafe(no_mangle)]
pub extern "C" fn hk_kmalloc(size: usize, align: usize) -> *mut u8 {
    let Ok(layout) = Layout::from_size_align(size, align.max(1)) else {
        return core::ptr::null_mut();
    };
    if size == 0 {
        return core::ptr::null_mut();
    }
    // SAFETY: `layout` has non-zero size and valid power-of-two alignment.
    unsafe { alloc::alloc::alloc(layout) }
}
export_symbol!(hk_kmalloc);

/// Allocate `size` zeroed bytes aligned to `align` from the kernel heap.
#[unsafe(no_mangle)]
pub extern "C" fn hk_kzalloc(size: usize, align: usize) -> *mut u8 {
    let Ok(layout) = Layout::from_size_align(size, align.max(1)) else {
        return core::ptr::null_mut();
    };
    if size == 0 {
        return core::ptr::null_mut();
    }
    // SAFETY: `layout` has non-zero size and valid power-of-two alignment.
    unsafe { alloc::alloc::alloc_zeroed(layout) }
}
export_symbol!(hk_kzalloc);

/// Free a pointer returned by `hk_kmalloc` / `hk_kzalloc` / `hk_krealloc`.
///
/// # Safety
/// `ptr` must have been allocated by `hk_kmalloc` / `hk_kzalloc` / `hk_krealloc`
/// with the same `(size, align)` layout, or be null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_kfree(ptr: *mut u8, size: usize, align: usize) {
    if ptr.is_null() || size == 0 {
        return;
    }
    if let Ok(layout) = Layout::from_size_align(size, align.max(1)) {
        // SAFETY: caller contract.
        unsafe { alloc::alloc::dealloc(ptr, layout) };
    }
}
export_symbol!(hk_kfree);

/// Reallocate a kernel heap allocation.
///
/// # Safety
/// `ptr` must have been allocated by `hk_kmalloc` / `hk_kzalloc` / `hk_krealloc`
/// with `(old_size, align)`, and `new_size > 0`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_krealloc(
    ptr: *mut u8,
    old_size: usize,
    align: usize,
    new_size: usize,
) -> *mut u8 {
    if ptr.is_null() {
        return hk_kmalloc(new_size, align);
    }
    let Ok(layout) = Layout::from_size_align(old_size, align.max(1)) else {
        return core::ptr::null_mut();
    };
    if old_size == 0 || new_size == 0 {
        return core::ptr::null_mut();
    }
    // SAFETY: caller contract.
    unsafe { alloc::alloc::realloc(ptr, layout, new_size) }
}
export_symbol!(hk_krealloc);

/// Emit a UTF-8 message from a module into the kernel log (`printk`).
///
/// # Safety
/// `msg` must be readable for `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_printk(msg: *const u8, len: usize) {
    if msg.is_null() || len == 0 {
        return;
    }
    // SAFETY: caller guarantees `msg..msg+len` is valid readable memory.
    let bytes = unsafe { core::slice::from_raw_parts(msg, len) };
    let text = core::str::from_utf8(bytes).unwrap_or("<non-utf8>");
    crate::printk!("{}", text);
}
export_symbol!(hk_printk);

/// Panic entry point for loadable modules.
///
/// # Safety
/// `msg` must be readable for `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_module_panic(msg: *const u8, len: usize) -> ! {
    let text = if !msg.is_null() && len > 0 {
        // SAFETY: caller guarantees `msg..msg+len` is readable.
        let bytes = unsafe { core::slice::from_raw_parts(msg, len) };
        core::str::from_utf8(bytes).unwrap_or("<non-utf8>")
    } else {
        "module panic"
    };
    panic!("module panic: {}", text);
}
export_symbol!(hk_module_panic);

// Firmware loading (`base/firmware.rs`)

/// Shared implementation for `hk_request_firmware` and `hk_firmware_request_nowarn`.
///
/// # Safety
/// `name` must be readable for `name_len` bytes; `err_out` must be null or writable.
unsafe fn do_request_firmware(
    name: *const u8,
    name_len: usize,
    err_out: *mut i32,
    warn: bool,
) -> *mut HkFirmware {
    if name.is_null() || name_len == 0 {
        // SAFETY: `err_out` is null or writable (the caller's contract)
        unsafe { set_err(err_out, KernelError::InvalidArgument) };
        return core::ptr::null_mut();
    }
    // SAFETY: caller guarantees `name..name+name_len` is valid readable memory.
    let bytes = unsafe { core::slice::from_raw_parts(name, name_len) };
    let Ok(name_str) = core::str::from_utf8(bytes) else {
        // SAFETY: `err_out` is null or writable (the caller's contract)
        unsafe { set_err(err_out, KernelError::InvalidArgument) };
        return core::ptr::null_mut();
    };
    let res = if warn {
        firmware::request_firmware(name_str)
    } else {
        firmware::firmware_request_nowarn(name_str)
    };
    match res {
        Ok(fw) => match try_box(fw) {
            Ok(b) => Box::into_raw(b).cast::<HkFirmware>(),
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

/// Load a firmware image from `/lib/firmware/<name>` (Linux `request_firmware`).
///
/// Returns an owned `*mut HkFirmware` handle (release with `hk_release_firmware`),
/// or null on error with negative errno written to `err_out`.
///
/// # Safety
/// `name` must point to `name_len` readable UTF-8 bytes; `err_out` must be null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_request_firmware(
    name: *const u8,
    name_len: usize,
    err_out: *mut i32,
) -> *mut HkFirmware {
    // SAFETY: caller contract.
    unsafe { do_request_firmware(name, name_len, err_out, true) }
}
export_symbol!(hk_request_firmware);

/// Load an optional firmware image without logging on `-ENOENT`
/// (Linux `firmware_request_nowarn`).
///
/// # Safety
/// `name` must point to `name_len` readable UTF-8 bytes; `err_out` must be null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_firmware_request_nowarn(
    name: *const u8,
    name_len: usize,
    err_out: *mut i32,
) -> *mut HkFirmware {
    // SAFETY: caller contract.
    unsafe { do_request_firmware(name, name_len, err_out, false) }
}
export_symbol!(hk_firmware_request_nowarn);

/// Return a pointer to the immutable byte buffer of `fw` (null if `fw` is null).
///
/// # Safety
/// `fw` must be null or a valid pointer returned by `hk_request_firmware`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_firmware_data(fw: *const HkFirmware) -> *const u8 {
    if fw.is_null() {
        return core::ptr::null();
    }
    // SAFETY: caller contract.
    unsafe { &*fw.cast::<Firmware>() }.as_ptr()
}
export_symbol!(hk_firmware_data);

/// Return the byte length of `fw` (0 if `fw` is null).
///
/// # Safety
/// `fw` must be null or a valid pointer returned by `hk_request_firmware`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_firmware_size(fw: *const HkFirmware) -> usize {
    if fw.is_null() {
        return 0;
    }
    // SAFETY: caller contract.
    unsafe { &*fw.cast::<Firmware>() }.len()
}
export_symbol!(hk_firmware_size);

/// Release a firmware handle returned by `hk_request_firmware`
/// (Linux `release_firmware`).
///
/// # Safety
/// `fw` must be null or an owned pointer returned by `hk_request_firmware`
/// / `hk_firmware_request_nowarn`, released at most once.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_release_firmware(fw: *mut HkFirmware) {
    if !fw.is_null() {
        // SAFETY: caller contract.
        let owned = unsafe { Box::from_raw(fw.cast::<Firmware>()) };
        firmware::release_firmware(*owned);
    }
}
export_symbol!(hk_release_firmware);

// Module self-reference

/// Capture a weak reference to the currently initializing module (call inside
/// `mod_init()`, pass to registration calls, and free in `mod_exit()` via
/// `hk_module_weak_free`).
#[unsafe(no_mangle)]
pub extern "C" fn hk_this_module_weak() -> *mut HkModWeak {
    let Some(m) = module::loader::current_loading_module() else {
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

// Module parameters, CPU topology, alloc scopes, IDA, and uaccess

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

/// The online CPUs, ids below it (`cpu::num_online_cpus`).
#[unsafe(no_mangle)]
pub extern "C" fn hk_num_online_cpus() -> u32 {
    crate::cpu::num_online_cpus()
}
export_symbol!(hk_num_online_cpus);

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
    // SAFETY: writable for `len` bytes and the caller's alone (its
    // contract)
    let slice = unsafe { out_bytes(buf, len) };
    let _ = crate::random::get_random_bytes(slice, 0);
}
export_symbol!(hk_get_random_bytes);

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

// Tracepoints (`trace.rs`)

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
    if names.ktry_reserve_exact(event_count).is_err() {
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
    let Ok(reg) = trace::register_dynamic_system(String::from(sys_name), &names) else {
        return core::ptr::null_mut();
    };
    for i in 0..event_count {
        let Some(ev) = reg.system().event(i) else {
            return core::ptr::null_mut();
        };
        // SAFETY: `events_out` has space for `event_count == sys.len()` pointers, and
        // `TraceSystem` owns a fixed `Box<[TraceEvent]>` behind `Arc`.
        unsafe { *events_out.add(i) = core::ptr::from_ref(ev).cast::<HkTraceEvent>() };
    }
    reg.into_raw().cast::<HkTraceSystem>()
}
export_symbol!(hk_trace_register_system);

/// Unregister a dynamic trace system returned by `hk_trace_register_system`.
///
/// # Safety
/// `sys` must be null or a pointer returned by `hk_trace_register_system` with
/// no active emitters.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_trace_unregister_system(sys: *mut HkTraceSystem) {
    if !sys.is_null() {
        // SAFETY: `sys` came from `TraceSystemReg::into_raw` in `hk_trace_register_system`.
        drop(unsafe { TraceSystemReg::from_raw(sys.cast::<TraceSystem>()) });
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

// Compiler intrinsics exported to `.ko` modules so `core` codegen resolves
// LLVM-emitted calls without duplicating `compiler_builtins`.
#[cfg(not(test))]
mod builtins {
    use core::ffi::{c_int, c_void};

    use crate::export_symbol;

    unsafe extern "C" {
        fn memcpy(dst: *mut c_void, src: *const c_void, n: usize) -> *mut c_void;
        fn memmove(dst: *mut c_void, src: *const c_void, n: usize) -> *mut c_void;
        fn memset(dst: *mut c_void, c: c_int, n: usize) -> *mut c_void;
        fn memcmp(a: *const c_void, b: *const c_void, n: usize) -> c_int;
        fn bcmp(a: *const c_void, b: *const c_void, n: usize) -> c_int;
    }

    export_symbol!(memcpy);
    export_symbol!(memmove);
    export_symbol!(memset);
    export_symbol!(memcmp);
    export_symbol!(bcmp);
}
