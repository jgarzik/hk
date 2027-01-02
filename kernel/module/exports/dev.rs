//! Device model and sysfs (`base/`, `fs/kernfs`) exports for loadable `.ko`
//! modules.

use crate::util::kmem::TryReserveExt;
use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::any::Any;
use core::ffi::c_void;

use crate::base::bus::{BusOps, BusReg, BusType};
use crate::base::class::{Class, ClassOps, ClassReg};
use crate::base::core::{DevNode, Device, DeviceInfo, device_create};
use crate::base::dd;
use crate::base::driver::{Bound, Driver, DriverOps, DriverReg};
use crate::export_symbol;
use crate::fs::chardev::DevId;
use crate::fs::filesystems::kernfs::{Attr, BinAttr, KNode, OwnedActiveBreak};
use crate::fs::seq_file::SeqBuf;
use crate::module::Module;
use crate::util::error::KernelError;
use crate::util::kalloc::{try_arc, try_box};

use super::super::drv_abi::*;
use super::{
    DropCtx, copy_str_out, device_arc_borrow, errno_to_err, owner_upgrade, set_err, str_from_raw,
};

// Device model & sysfs (`base/`, `fs/kernfs`)

/// Borrow an `&Arc<BusType>` from a `*const HkBus` without altering its refcount.
///
/// # Safety
/// `bus` is a handle the kernel made from an `Arc<BusType>` that is
/// still held.
unsafe fn bus_arc_borrow(bus: *const HkBus) -> core::mem::ManuallyDrop<Arc<BusType>> {
    // SAFETY: caller contract: the handle came from an `Arc<BusType>`,
    // whose count this borrow leaves alone.
    core::mem::ManuallyDrop::new(unsafe { Arc::from_raw(bus.cast::<BusType>()) })
}

/// Borrow an `&Arc<Class>` from a `*const HkClass` without altering its refcount.
///
/// # Safety
/// `cls` is a handle the kernel made from an `Arc<Class>` that is still
/// held.
unsafe fn class_arc_borrow(cls: *const HkClass) -> core::mem::ManuallyDrop<Arc<Class>> {
    // SAFETY: caller contract: the handle came from an `Arc<Class>`,
    // whose count this borrow leaves alone.
    core::mem::ManuallyDrop::new(unsafe { Arc::from_raw(cls.cast::<Class>()) })
}

/// Borrow an `&Arc<Driver>` from a `*const HkDriver` without altering its refcount.
///
/// # Safety
/// `drv` is a handle the kernel made from an `Arc<Driver>` that is still
/// held (`Arc::as_ptr`, `Arc::into_raw`).
unsafe fn driver_arc_borrow(drv: *const HkDriver) -> core::mem::ManuallyDrop<Arc<Driver>> {
    // SAFETY: caller contract: the handle came from an `Arc<Driver>`,
    // whose count this borrow leaves alone.
    core::mem::ManuallyDrop::new(unsafe { Arc::from_raw(drv.cast::<Driver>()) })
}

struct ModBusOps {
    ops: HkBusOps,
}

// SAFETY: module owns the opaque bus context and warrants thread-safety across callbacks.
unsafe impl Send for ModBusOps {}
// SAFETY: module owns the opaque bus context and warrants thread-safety across callbacks.
unsafe impl Sync for ModBusOps {}

impl Drop for ModBusOps {
    fn drop(&mut self) {
        if let Some(f) = self.ops.drop_ctx {
            // SAFETY: module drop callback matches `ops.ctx`.
            unsafe { f(self.ops.ctx) };
        }
    }
}

impl BusOps for ModBusOps {
    fn matches(&self, dev: &Arc<Device>, drv: &Arc<Driver>) -> bool {
        // SAFETY: module match callback contract.
        unsafe {
            (self.ops.matches)(
                self.ops.ctx,
                Arc::as_ptr(dev).cast::<HkDevice>(),
                Arc::as_ptr(drv).cast::<HkDriver>(),
            )
        }
    }

    fn uevent(&self, dev: &Arc<Device>, env: &mut Vec<Vec<u8>>) {
        if let Some(f) = self.ops.uevent {
            // SAFETY: module uevent callback contract.
            unsafe {
                f(
                    self.ops.ctx,
                    Arc::as_ptr(dev).cast::<HkDevice>(),
                    core::ptr::from_mut(env).cast::<HkUeventEnv>(),
                );
            }
        }
    }

    fn drv_attrs(&self, drv: &Arc<Driver>, dir: &Arc<KNode>) {
        if let Some(f) = self.ops.drv_attrs {
            // SAFETY: module drv_attrs callback contract.
            unsafe {
                f(
                    self.ops.ctx,
                    Arc::as_ptr(drv).cast::<HkDriver>(),
                    Arc::as_ptr(dir).cast::<HkKNode>(),
                );
            }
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
    if item.ktry_reserve_exact(len).is_ok() {
        item.extend_from_slice(slice);
        vec.push(item);
    }
}
export_symbol!(hk_uevent_add);

/// Register a dynamic `BusType` under `/sys/bus/<name>`.
///
/// # Safety
/// `name` must be valid UTF-8 for `name_len` bytes; `owner` must be null or a
/// valid `*const HkModWeak`; `ops` must be a valid `*const HkBusOps`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_bus_register(
    name: *const u8,
    name_len: usize,
    owner: *const HkModWeak,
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
    ctx_guard.disarm();
    let Ok(bus_ops) = try_box(ModBusOps { ops: ops_val }) else {
        return core::ptr::null_mut();
    };
    // SAFETY: caller contract (`owner` is null or a live `HkModWeak`).
    let owner = unsafe { owner_upgrade(owner) };
    match BusType::register(n, bus_ops, owner) {
        Ok(reg) => reg.into_raw().cast::<HkBus>(),
        Err(_) => core::ptr::null_mut(),
    }
}
export_symbol!(hk_bus_register);

/// Unregister a dynamic `BusType`.
///
/// # Safety
/// `bus` must be null or a pointer returned by `hk_bus_register` with all drivers
/// and devices already removed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_bus_unregister(bus: *mut HkBus) {
    if bus.is_null() {
        return;
    }
    // SAFETY: `bus` came from `BusReg::into_raw` in `hk_bus_register`.
    drop(unsafe { BusReg::from_raw(bus.cast::<BusType>()) });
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

struct ModClassOps {
    ops: HkClassOps,
}

// SAFETY: module owns the opaque class context and warrants thread-safety across callbacks.
unsafe impl Send for ModClassOps {}
// SAFETY: module owns the opaque class context and warrants thread-safety across callbacks.
unsafe impl Sync for ModClassOps {}

impl Drop for ModClassOps {
    fn drop(&mut self) {
        if let Some(f) = self.ops.drop_ctx {
            // SAFETY: module drop callback matches `ops.ctx`.
            unsafe { f(self.ops.ctx) };
        }
    }
}

fn call_devnode(f: HkDevnodeFn, ctx: *mut c_void, dev: &Arc<Device>) -> Option<DevNode> {
    let mut buf = [0u8; 128];
    let mut len = 0usize;
    let mut mode = 0u16;
    // SAFETY: `buf` is valid for `buf.len()` bytes; `len` and `mode` are valid locals.
    let ok = unsafe {
        f(
            ctx,
            Arc::as_ptr(dev).cast::<HkDevice>(),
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

impl ClassOps for ModClassOps {
    fn devnode(&self, dev: &Arc<Device>) -> Option<DevNode> {
        let f = self.ops.devnode?;
        call_devnode(f, self.ops.ctx, dev)
    }

    fn uevent(&self, dev: &Arc<Device>, env: &mut Vec<Vec<u8>>) {
        if let Some(f) = self.ops.uevent {
            // SAFETY: module uevent callback contract.
            unsafe {
                f(
                    self.ops.ctx,
                    Arc::as_ptr(dev).cast::<HkDevice>(),
                    core::ptr::from_mut(env).cast::<HkUeventEnv>(),
                );
            }
        }
    }
}

/// Register a dynamic `Class` under `/sys/class/<name>`.
///
/// # Safety
/// `name` must be valid UTF-8 for `name_len` bytes; `owner` must be null or a
/// valid `*const HkModWeak`; `ops` may be null for defaults.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_class_register(
    name: *const u8,
    name_len: usize,
    owner: *const HkModWeak,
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
    let is_block = ops_val.is_block;
    ctx_guard.disarm();
    let Ok(cls_ops) = try_box(ModClassOps { ops: ops_val }) else {
        return core::ptr::null_mut();
    };
    // SAFETY: caller contract (`owner` is null or a live `HkModWeak`).
    let owner = unsafe { owner_upgrade(owner) };
    match Class::register(n, cls_ops, is_block, owner) {
        Ok(reg) => reg.into_raw().cast::<HkClass>(),
        Err(_) => core::ptr::null_mut(),
    }
}
export_symbol!(hk_class_register);

/// Unregister a dynamic `Class`.
///
/// # Safety
/// `cls` must be null or a pointer returned by `hk_class_register` with no
/// remaining devices.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_class_unregister(cls: *mut HkClass) {
    if cls.is_null() {
        return;
    }
    // SAFETY: `cls` came from `ClassReg::into_raw` in `hk_class_register`.
    drop(unsafe { ClassReg::from_raw(cls.cast::<Class>()) });
}
export_symbol!(hk_class_unregister);

pub(super) struct ModDriverOps {
    pub(super) ops: HkDriverOps,
    /// Keeps owning module text mapped for any `ModBound` created by `probe`.
    pub(super) owner: Option<Arc<Module>>,
}

// SAFETY: module owns the opaque driver context and warrants thread-safety across callbacks.
unsafe impl Send for ModDriverOps {}
// SAFETY: module owns the opaque driver context and warrants thread-safety across callbacks.
unsafe impl Sync for ModDriverOps {}

impl Drop for ModDriverOps {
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
    /// Keeps owning module text mapped until `ModBound::drop` completes.
    _owner: Option<Arc<Module>>,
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

impl DriverOps for ModDriverOps {
    fn probe(&self, dev: &Arc<Device>) -> Result<Box<dyn Bound>, KernelError> {
        // Pre-allocate the `ModBound` wrapper before invoking the module's probe so
        // an OOM here never leaves a live probed device to roll back.
        let slot = try_box(core::mem::MaybeUninit::<ModBound>::uninit())?;
        let mut bound_ptr: *mut c_void = core::ptr::null_mut();
        // SAFETY: module probe callback contract.
        let rc = unsafe {
            (self.ops.probe)(
                self.ops.ctx,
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
                remove_fn: self.ops.remove,
                shutdown_fn: self.ops.shutdown,
                drop_fn: self.ops.drop_bound,
                _owner: self.owner.clone(),
            },
        ))
    }

    fn as_any(&self) -> Option<&dyn Any> {
        Some(self)
    }
}

/// Register a dynamic `Driver` on `bus`.
///
/// # Safety
/// `name` (and optional `mod_name`) must be valid UTF-8; `owner` must be null
/// or a valid `*const HkModWeak`; `bus` and `ops` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_driver_register(
    name: *const u8,
    name_len: usize,
    bus: *const HkBus,
    mod_name: *const u8,
    mod_name_len: usize,
    owner: *const HkModWeak,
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
            Ok(s) => Some(s),
            Err(_) => return core::ptr::null_mut(),
        }
    };
    // SAFETY: caller contract (`owner` is null or a live `HkModWeak`).
    let owner = unsafe { owner_upgrade(owner) };
    let Ok(ids) = try_arc(()) else {
        return core::ptr::null_mut();
    };
    ctx_guard.disarm();
    let Ok(drv_ops) = try_box(ModDriverOps {
        ops: ops_val,
        owner: owner.clone(),
    }) else {
        return core::ptr::null_mut();
    };
    // SAFETY: `bus` is a valid `Arc<BusType>` handle.
    let bus_arc = Arc::clone(&*unsafe { bus_arc_borrow(bus) });
    match Driver::register(n, bus_arc, mname, ids, drv_ops, owner) {
        Ok(reg) => reg.into_raw().cast::<HkDriver>(),
        Err(_) => core::ptr::null_mut(),
    }
}
export_symbol!(hk_driver_register);

/// Unregister, unbind all devices, and release a dynamic `Driver`.
///
/// # Safety
/// `drv` must be null or a pointer returned by `hk_driver_register`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_driver_unregister(drv: *mut HkDriver) {
    if drv.is_null() {
        return;
    }
    // SAFETY: `drv` came from `DriverReg::into_raw` in `hk_driver_register`.
    drop(unsafe { DriverReg::from_raw(drv.cast::<Driver>()) });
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
    d.ops()
        .as_any()
        .and_then(|a| a.downcast_ref::<ModDriverOps>())
        .map_or(core::ptr::null_mut(), |st| st.ops.ctx)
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
    unsafe { copy_str_out(&d.name, buf, cap) }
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
    // SAFETY: caller contract (`drv` is an `Arc<Driver>` pointer).
    let d = unsafe { driver_arc_borrow(drv) };
    dd::driver_attach(&d);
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
    // SAFETY: caller contract (`drv` is an `Arc<Driver>` pointer).
    let d_arc = unsafe { driver_arc_borrow(drv) };
    // SAFETY: caller contract.
    let dev_arc = unsafe { device_arc_borrow(dev) };
    match dd::driver_probe_device(&d_arc, &dev_arc) {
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
/// `err_out` must be null or valid for a write of an `i32`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_device_create(
    args: *const HkDeviceCreateArgs,
    err_out: *mut i32,
) -> *mut HkDevice {
    if args.is_null() {
        // SAFETY: `err_out` is null or writable (the caller's contract)
        unsafe { set_err(err_out, KernelError::InvalidArgument) };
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
            // SAFETY: `err_out` is null or writable (the caller's contract)
            unsafe { set_err(err_out, e) };
            return core::ptr::null_mut();
        }
    };
    let devtype = if a.devtype.is_null() || a.devtype_len == 0 {
        None
    } else {
        // SAFETY: caller contract.
        match unsafe { str_from_raw(a.devtype, a.devtype_len) } {
            Ok(s) => Some(alloc::borrow::Cow::Owned(String::from(s))),
            Err(e) => {
                // SAFETY: `err_out` is null or writable (the caller's contract)
                unsafe { set_err(err_out, e) };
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
                // SAFETY: `err_out` is null or writable (the caller's contract)
                unsafe { set_err(err_out, e) };
                return core::ptr::null_mut();
            }
        }
    };
    let devnode = if let Some(f) = a.devnode {
        devnode_guard.disarm();
        let ctx_owned = DropCtx {
            ptr: a.devnode_ctx,
            drop_fn: a.drop_devnode_ctx,
        };
        match try_box(move |dev: &Arc<Device>| call_devnode(f, ctx_owned.as_ptr(), dev)) {
            Ok(b) => Some(b as crate::base::core::DevnodeFn),
            Err(e) => {
                // SAFETY: `err_out` is null or writable (the caller's contract)
                unsafe { set_err(err_out, e) };
                return core::ptr::null_mut();
            }
        }
    } else {
        None
    };
    let attrs_cb;
    let attrs = match a.attrs {
        Some(f) => {
            let ctx_ptr = a.attrs_ctx;
            attrs_cb = move |dev: &Arc<Device>| {
                // SAFETY: module attrs callback contract.
                let rc = unsafe { f(ctx_ptr, Arc::as_ptr(dev).cast::<HkDevice>()) };
                if rc == 0 {
                    Ok(())
                } else {
                    Err(errno_to_err(rc))
                }
            };
            Some(&attrs_cb as &crate::base::core::AttrsFn<'_>)
        }
        None => None,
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
        // SAFETY: `a.bus`, when non-null, is a live `Arc<BusType>` pointer.
        Some(Arc::clone(&*unsafe { bus_arc_borrow(a.bus) }))
    };
    let class = if a.class.is_null() {
        None
    } else {
        // SAFETY: `a.class`, when non-null, is a live `Arc<Class>` pointer.
        Some(Arc::clone(&*unsafe { class_arc_borrow(a.class) }))
    };
    let devt = if a.has_devt {
        let Some(d) = DevId::try_new(a.major, u32::from(a.minor)) else {
            // SAFETY: `err_out` is null or writable (the caller's contract)
            unsafe { set_err(err_out, KernelError::InvalidArgument) };
            return core::ptr::null_mut();
        };
        Some(d)
    } else {
        None
    };

    let info = DeviceInfo {
        name,
        parent: parent_guard.as_deref(),
        bus,
        class,
        devt,
        devnode,
        devtype,
        data,
        attrs,
        ns: 0,
        dir: None,
    };

    match device_create(info) {
        Ok(dev) => Arc::into_raw(dev).cast_mut().cast::<HkDevice>(),
        Err(e) => {
            // SAFETY: `err_out` is null or writable (the caller's contract)
            unsafe { set_err(err_out, e) };
            core::ptr::null_mut()
        }
    }
}
export_symbol!(hk_device_create);

/// Increment the reference count of `dev`, returning a new owned handle.
///
/// # Safety
/// `dev` must be null or a live `*const HkDevice` the kernel handed out
/// (every one is made from an `Arc<Device>`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_device_get(dev: *const HkDevice) -> *mut HkDevice {
    if dev.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: caller contract: the handle came from an `Arc<Device>`
    // (`Arc::as_ptr`, `Arc::into_raw`) that is still held.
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
        Some(drv) => Arc::as_ptr(&drv).cast::<HkDriver>(),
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

/// Write bytes into a sysfs `SeqBuf` during an attribute `show` callback.
///
/// # Safety
/// `out` must be a valid `*mut HkSysBuf`; `data` must be readable for `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_sysbuf_write(out: *mut HkSysBuf, data: *const u8, len: usize) {
    if out.is_null() || data.is_null() || len == 0 {
        return;
    }
    // SAFETY: caller contract.
    let buf = unsafe { &mut *out.cast::<SeqBuf>() };
    // SAFETY: caller contract.
    let bytes = unsafe { core::slice::from_raw_parts(data, len) };
    let _ = buf.write_bytes(bytes);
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
    fn show(&self, out: &mut SeqBuf) -> Result<(), KernelError> {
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
