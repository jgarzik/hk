//! Safe device model and sysfs wrappers (`Bus`, `Class`, `Driver`, `DeviceRef`,
//! `Attr`, `BinAttr`, `SysBuf`, `ActiveBreakGuard`) for `.ko` modules.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::fmt::{self, Write};

use crate::drv_abi::{
    HkActiveBreak, HkAttrOps, HkBinAttrOps, HkBus, HkBusOps, HkClass, HkClassOps, HkDevice,
    HkDeviceCreateArgs, HkDriver, HkDriverOps, HkKNode, HkSysBuf, HkUeventEnv,
    hk_active_break_drop, hk_bus_for_each_dev, hk_bus_hex_fields, hk_bus_register,
    hk_bus_unregister, hk_class_register, hk_class_unregister, hk_dev_break_active_protection,
    hk_dev_create_bin, hk_dev_create_file, hk_dev_create_link, hk_dev_remove_child,
    hk_device_attach, hk_device_create, hk_device_data, hk_device_del, hk_device_driver,
    hk_device_drvdata, hk_device_get, hk_device_name, hk_device_parent, hk_device_put,
    hk_device_release_driver, hk_driver_attach, hk_driver_ctx, hk_driver_name,
    hk_driver_probe_device, hk_driver_register, hk_driver_unregister, hk_knode_create_file,
    hk_sysbuf_write, hk_uevent_add,
};
use crate::err::{ENOMEM, ModResult, check};
use crate::try_box;

/// Formatter writing into a kernel sysfs `SysBuf` during an attribute `show`.
pub struct SysBuf {
    raw: *mut HkSysBuf,
}

impl SysBuf {
    /// Wrap a kernel-provided `*mut HkSysBuf`.
    ///
    /// # Safety
    /// `raw` must be a valid `*mut HkSysBuf` for the duration of the callback.
    pub unsafe fn from_raw(raw: *mut HkSysBuf) -> Self {
        Self { raw }
    }

    pub fn bytes(&mut self, data: &[u8]) {
        if !data.is_empty() {
            // SAFETY: `self.raw` is live; `data` is readable.
            unsafe { hk_sysbuf_write(self.raw, data.as_ptr(), data.len()) };
        }
    }
}

impl Write for SysBuf {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.bytes(s.as_bytes());
        Ok(())
    }
}

/// Collector for `KEY=VALUE` uevent environment entries.
pub struct UeventEnv {
    raw: *mut HkUeventEnv,
}

impl UeventEnv {
    /// Wrap a kernel-provided `*mut HkUeventEnv`.
    ///
    /// # Safety
    /// `raw` must be valid for the duration of the `uevent` callback.
    pub unsafe fn from_raw(raw: *mut HkUeventEnv) -> Self {
        Self { raw }
    }

    pub fn add(&mut self, kv: &str) {
        if !kv.is_empty() {
            // SAFETY: `self.raw` is live; `kv` is readable.
            unsafe { hk_uevent_add(self.raw, kv.as_ptr(), kv.len()) };
        }
    }
}

/// Owned reference to a kernel `Device` (`Arc<Device>` across the C ABI).
pub struct DeviceRef {
    raw: *mut HkDevice,
}

// SAFETY: `Device` is an `Arc<Device>` (`Send + Sync`) inside the kernel.
unsafe impl Send for DeviceRef {}
// SAFETY: same as Send.
unsafe impl Sync for DeviceRef {}

impl Clone for DeviceRef {
    fn clone(&self) -> Self {
        // SAFETY: `self.raw` is a live owned `HkDevice`.
        let raw = unsafe { hk_device_get(self.raw) };
        Self { raw }
    }
}

impl Drop for DeviceRef {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            // SAFETY: releases one owned `Arc<Device>` reference.
            unsafe { hk_device_put(self.raw) };
        }
    }
}

impl DeviceRef {
    /// Take ownership of a raw `*mut HkDevice` returned by `hk_device_create` / `hk_device_get`.
    ///
    /// # Safety
    /// Caller transfers one owned `Arc<Device>` reference.
    pub unsafe fn from_owned_raw(raw: *mut HkDevice) -> Option<Self> {
        (!raw.is_null()).then_some(Self { raw })
    }

    /// Borrow a kernel-provided `*const HkDevice` and increment its refcount into an owned `DeviceRef`.
    ///
    /// # Safety
    /// `raw` must point to a live kernel `Device`.
    pub unsafe fn from_borrowed_raw(raw: *const HkDevice) -> Option<Self> {
        if raw.is_null() {
            return None;
        }
        // SAFETY: caller contract.
        let owned = unsafe { hk_device_get(raw) };
        (!owned.is_null()).then_some(Self { raw: owned })
    }

    #[inline]
    pub fn as_ptr(&self) -> *const HkDevice {
        self.raw.cast_const()
    }

    pub fn del(&self) {
        // SAFETY: `self.raw` is live.
        unsafe { hk_device_del(self.raw) };
    }

    pub fn data_ptr(&self) -> *mut c_void {
        // SAFETY: `self.raw` is live.
        unsafe { hk_device_data(self.raw) }
    }

    pub fn drvdata_ptr(&self) -> *mut c_void {
        // SAFETY: `self.raw` is live.
        unsafe { hk_device_drvdata(self.raw) }
    }

    pub fn parent(&self) -> Option<Self> {
        // SAFETY: `self.raw` is live; returns owned ref or null.
        let p = unsafe { hk_device_parent(self.raw) };
        (!p.is_null()).then_some(Self { raw: p })
    }

    pub fn driver_ptr(&self) -> *const HkDriver {
        // SAFETY: `self.raw` is live.
        unsafe { hk_device_driver(self.raw) }
    }

    pub fn name(&self) -> String {
        // SAFETY: `self.raw` is a live owned `HkDevice`.
        unsafe { device_name_raw(self.raw) }
    }

    pub fn attach(&self) -> bool {
        // SAFETY: `self.raw` is live.
        unsafe { hk_device_attach(self.raw) }
    }

    pub fn release_driver(&self) {
        // SAFETY: `self.raw` is live.
        unsafe { hk_device_release_driver(self.raw) };
    }

    pub fn create_file_show<F: Fn(&mut SysBuf) + Send + Sync + 'static>(
        &self,
        name: &str,
        mode: u16,
        f: F,
    ) -> ModResult<()> {
        // SAFETY: `self.raw` is a live owned `HkDevice`.
        unsafe { dev_create_file_show(self.raw, name, mode, f) }
    }

    pub fn create_file_rw<
        S: Fn(&mut SysBuf) -> ModResult<()> + Send + Sync + 'static,
        W: Fn(&[u8]) -> ModResult<usize> + Send + Sync + 'static,
    >(
        &self,
        name: &str,
        mode: u16,
        show: S,
        store: W,
    ) -> ModResult<()> {
        // SAFETY: `self.raw` is a live owned `HkDevice`.
        unsafe { dev_create_file_rw(self.raw, name, mode, show, store) }
    }

    pub fn create_bin_ro<F: Fn(u64, &mut [u8]) -> ModResult<usize> + Send + Sync + 'static>(
        &self,
        name: &str,
        mode: u16,
        size: u64,
        read: F,
    ) -> ModResult<()> {
        // SAFETY: `self.raw` is a live owned `HkDevice`.
        unsafe { dev_create_bin_ro(self.raw, name, mode, size, read) }
    }

    pub fn create_link(&self, name: &str, target: &DeviceRef) -> ModResult<()> {
        // SAFETY: `self.raw`, `target.raw`, and `name` are live.
        check(unsafe { hk_dev_create_link(self.raw, name.as_ptr(), name.len(), target.raw) })
    }

    pub fn remove_child(&self, name: &str) {
        // SAFETY: `self.raw` and `name` are live.
        unsafe { hk_dev_remove_child(self.raw, name.as_ptr(), name.len()) };
    }

    /// Let the attribute whose store runs be removed by it, until the
    /// result drops. None, and nothing is let go, if a removal has taken
    /// the attribute away (Linux sysfs_break_active_protection)
    pub fn break_active_protection(&self, attr_name: &str) -> Option<ActiveBreakGuard> {
        // SAFETY: `self.raw` and `attr_name` are live.
        let raw = unsafe {
            hk_dev_break_active_protection(self.raw, attr_name.as_ptr(), attr_name.len())
        };
        (!raw.is_null()).then_some(ActiveBreakGuard { raw })
    }
}

/// Read the name of a borrowed `*const HkDevice`.
///
/// # Safety
/// `dev` must be null or a valid live `*const HkDevice`.
pub unsafe fn device_name_raw(dev: *const HkDevice) -> String {
    let mut buf = [0u8; 128];
    // SAFETY: caller contract; `buf` is writable for 128 bytes.
    let len = unsafe { hk_device_name(dev, buf.as_mut_ptr(), buf.len()) };
    let n = len.min(buf.len());
    String::from(core::str::from_utf8(&buf[..n]).unwrap_or(""))
}

/// Read the name of a borrowed `*const HkDriver`.
///
/// # Safety
/// `drv` must be null or a valid live `*const HkDriver`.
pub unsafe fn driver_name_raw(drv: *const HkDriver) -> String {
    let mut buf = [0u8; 128];
    // SAFETY: caller contract; `buf` is writable for 128 bytes.
    let len = unsafe { hk_driver_name(drv, buf.as_mut_ptr(), buf.len()) };
    let n = len.min(buf.len());
    String::from(core::str::from_utf8(&buf[..n]).unwrap_or(""))
}

/// Retrieve the opaque driver context (`ops.ctx`) of a dynamic driver.
///
/// # Safety
/// `drv` must be a valid `*const HkDriver`.
#[inline]
pub unsafe fn driver_ctx_raw(drv: *const HkDriver) -> *mut c_void {
    // SAFETY: caller contract.
    unsafe { hk_driver_ctx(drv) }
}

/// Bind `dev` to `drv` (`driver_probe_device`).
///
/// # Safety
/// `drv` and `dev` must be valid pointers.
pub unsafe fn driver_probe_device_raw(drv: *const HkDriver, dev: *const HkDevice) -> ModResult<()> {
    // SAFETY: caller contract.
    check(unsafe { hk_driver_probe_device(drv, dev) })
}

/// Probe all unbound devices on `drv`'s bus (`driver_attach`).
///
/// # Safety
/// `drv` must be a valid `*const HkDriver`.
pub unsafe fn driver_attach_raw(drv: *const HkDriver) {
    // SAFETY: caller contract.
    unsafe { hk_driver_attach(drv) };
}

/// RAII guard for `kernfs_break_active_protection`.
pub struct ActiveBreakGuard {
    raw: *mut HkActiveBreak,
}

impl Drop for ActiveBreakGuard {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            // SAFETY: `self.raw` came from `hk_dev_break_active_protection`.
            unsafe { hk_active_break_drop(self.raw) };
        }
    }
}

/// Parse whitespace-separated hexadecimal `u32` fields (`new_id` / `remove_id`).
pub fn bus_hex_fields(data: &[u8], max: usize) -> Vec<u32> {
    let mut out = Vec::new();
    if out.try_reserve_exact(max).is_err() {
        return out;
    }
    out.resize(max, 0);
    // SAFETY: `data` is readable and `out` is writable for `max` elements.
    let n = unsafe { hk_bus_hex_fields(data.as_ptr(), data.len(), out.as_mut_ptr(), max) };
    out.truncate(n);
    out
}

/// Create a read-only sysfs text attribute on a raw `*const HkDevice`.
///
/// # Safety
/// `dev` must be a valid live `*const HkDevice`.
pub unsafe fn dev_create_file_show<F: Fn(&mut SysBuf) + Send + Sync + 'static>(
    dev: *const HkDevice,
    name: &str,
    mode: u16,
    f: F,
) -> ModResult<()> {
    /// # Safety
    /// Invoked by kernel with `ctx` from `Box::into_raw` and live `out`.
    unsafe extern "C" fn show<F: Fn(&mut SysBuf) + Send + Sync + 'static>(
        ctx: *mut c_void,
        out: *mut HkSysBuf,
    ) -> i32 {
        // SAFETY: `ctx` is the `Box<F>` owned by the kernel attribute; `out` is live.
        let func = unsafe { &*ctx.cast::<F>() };
        // SAFETY: `out` is valid for this callback.
        let mut buf = unsafe { SysBuf::from_raw(out) };
        func(&mut buf);
        0
    }
    /// # Safety
    /// Invoked once on attribute teardown with `ctx` from `Box::into_raw`.
    unsafe extern "C" fn drop_fn<F>(ctx: *mut c_void) {
        // SAFETY: `ctx` came from `Box::into_raw`.
        unsafe { drop(Box::from_raw(ctx.cast::<F>())) };
    }
    let ctx = Box::into_raw(try_box(f)?).cast::<c_void>();
    let ops = HkAttrOps {
        ctx,
        show: Some(show::<F>),
        store: None,
        drop_ctx: Some(drop_fn::<F>),
    };
    // SAFETY: `dev`, `name`, and `ops` are valid.
    check(unsafe { hk_dev_create_file(dev, name.as_ptr(), name.len(), mode, &raw const ops) })
}

/// Create a read/write sysfs text attribute on a raw `*const HkDevice`.
///
/// # Safety
/// `dev` must be a valid live `*const HkDevice`.
pub unsafe fn dev_create_file_rw<
    S: Fn(&mut SysBuf) -> ModResult<()> + Send + Sync + 'static,
    W: Fn(&[u8]) -> ModResult<usize> + Send + Sync + 'static,
>(
    dev: *const HkDevice,
    name: &str,
    mode: u16,
    show: S,
    store: W,
) -> ModResult<()> {
    struct RwAttr<S, W> {
        show: S,
        store: W,
    }
    /// # Safety
    /// Invoked by kernel with `ctx` from `Box::into_raw` and live `out`.
    unsafe extern "C" fn show_cb<
        S: Fn(&mut SysBuf) -> ModResult<()> + Send + Sync + 'static,
        W: Fn(&[u8]) -> ModResult<usize> + Send + Sync + 'static,
    >(
        ctx: *mut c_void,
        out: *mut HkSysBuf,
    ) -> i32 {
        // SAFETY: `ctx` is live `Box<RwAttr<S, W>>`.
        let a = unsafe { &*ctx.cast::<RwAttr<S, W>>() };
        // SAFETY: `out` is live.
        let mut buf = unsafe { SysBuf::from_raw(out) };
        match (a.show)(&mut buf) {
            Ok(()) => 0,
            Err(e) => e,
        }
    }
    /// # Safety
    /// Invoked by kernel with `ctx` from `Box::into_raw` and valid `data[..len]`.
    unsafe extern "C" fn store_cb<
        S: Fn(&mut SysBuf) -> ModResult<()> + Send + Sync + 'static,
        W: Fn(&[u8]) -> ModResult<usize> + Send + Sync + 'static,
    >(
        ctx: *mut c_void,
        data: *const u8,
        len: usize,
        accepted_out: *mut usize,
    ) -> i32 {
        // SAFETY: `ctx` is live `Box<RwAttr<S, W>>`.
        let a = unsafe { &*ctx.cast::<RwAttr<S, W>>() };
        let slice = if len == 0 {
            &[][..]
        } else {
            // SAFETY: kernel passes readable `data[..len]`.
            unsafe { core::slice::from_raw_parts(data, len) }
        };
        match (a.store)(slice) {
            Ok(n) => {
                // SAFETY: `accepted_out` is writable.
                unsafe { *accepted_out = n };
                0
            }
            Err(e) => e,
        }
    }
    /// # Safety
    /// Invoked once on attribute teardown with `ctx` from `Box::into_raw`.
    unsafe extern "C" fn drop_fn<S, W>(ctx: *mut c_void) {
        // SAFETY: `ctx` came from `Box::into_raw`.
        unsafe { drop(Box::from_raw(ctx.cast::<RwAttr<S, W>>())) };
    }
    let ctx = Box::into_raw(try_box(RwAttr { show, store })?).cast::<c_void>();
    let ops = HkAttrOps {
        ctx,
        show: Some(show_cb::<S, W>),
        store: Some(store_cb::<S, W>),
        drop_ctx: Some(drop_fn::<S, W>),
    };
    // SAFETY: `dev`, `name`, and `ops` are valid.
    check(unsafe { hk_dev_create_file(dev, name.as_ptr(), name.len(), mode, &raw const ops) })
}

/// Create a write-only sysfs attribute directly in a `KNode` directory (for `drv_attrs`).
///
/// # Safety
/// `dir` must be a valid live `*const HkKNode`.
pub unsafe fn knode_create_file_wo<W: Fn(&[u8]) -> ModResult<usize> + Send + Sync + 'static>(
    dir: *const HkKNode,
    name: &str,
    mode: u16,
    store: W,
) -> ModResult<()> {
    /// # Safety
    /// Invoked by kernel with `ctx` from `Box::into_raw` and valid `data[..len]`.
    unsafe extern "C" fn store_cb<W: Fn(&[u8]) -> ModResult<usize> + Send + Sync + 'static>(
        ctx: *mut c_void,
        data: *const u8,
        len: usize,
        accepted_out: *mut usize,
    ) -> i32 {
        // SAFETY: `ctx` is live `Box<W>`.
        let f = unsafe { &*ctx.cast::<W>() };
        let slice = if len == 0 {
            &[][..]
        } else {
            // SAFETY: kernel passes readable `data[..len]`.
            unsafe { core::slice::from_raw_parts(data, len) }
        };
        match f(slice) {
            Ok(n) => {
                // SAFETY: `accepted_out` is writable.
                unsafe { *accepted_out = n };
                0
            }
            Err(e) => e,
        }
    }
    /// # Safety
    /// Invoked once on attribute teardown with `ctx` from `Box::into_raw`.
    unsafe extern "C" fn drop_fn<W>(ctx: *mut c_void) {
        // SAFETY: `ctx` came from `Box::into_raw`.
        unsafe { drop(Box::from_raw(ctx.cast::<W>())) };
    }
    let ctx = Box::into_raw(try_box(store)?).cast::<c_void>();
    let ops = HkAttrOps {
        ctx,
        show: None,
        store: Some(store_cb::<W>),
        drop_ctx: Some(drop_fn::<W>),
    };
    // SAFETY: `dir`, `name`, and `ops` are valid.
    check(unsafe { hk_knode_create_file(dir, name.as_ptr(), name.len(), mode, &raw const ops) })
}

/// Create a read-only binary sysfs attribute on a raw `*const HkDevice`.
///
/// # Safety
/// `dev` must be a valid live `*const HkDevice`.
pub unsafe fn dev_create_bin_ro<
    F: Fn(u64, &mut [u8]) -> ModResult<usize> + Send + Sync + 'static,
>(
    dev: *const HkDevice,
    name: &str,
    mode: u16,
    size: u64,
    read: F,
) -> ModResult<()> {
    struct BinRo<F> {
        size: u64,
        read: F,
    }
    /// # Safety
    /// Invoked by kernel with `ctx` from `Box::into_raw`.
    unsafe extern "C" fn size_cb<F>(ctx: *mut c_void) -> u64 {
        // SAFETY: `ctx` is live `Box<BinRo<F>>`.
        unsafe { (*ctx.cast::<BinRo<F>>()).size }
    }
    /// # Safety
    /// Invoked by kernel with `ctx` from `Box::into_raw` and writable `buf[..len]`.
    unsafe extern "C" fn read_cb<
        F: Fn(u64, &mut [u8]) -> ModResult<usize> + Send + Sync + 'static,
    >(
        ctx: *mut c_void,
        off: u64,
        buf: *mut u8,
        len: usize,
        read_out: *mut usize,
    ) -> i32 {
        // SAFETY: `ctx` is live `Box<BinRo<F>>`.
        let b = unsafe { &*ctx.cast::<BinRo<F>>() };
        let slice = if len == 0 {
            &mut [][..]
        } else {
            // SAFETY: kernel passes writable `buf[..len]`.
            unsafe { core::slice::from_raw_parts_mut(buf, len) }
        };
        match (b.read)(off, slice) {
            Ok(n) => {
                // SAFETY: `read_out` is writable.
                unsafe { *read_out = n };
                0
            }
            Err(e) => e,
        }
    }
    /// # Safety
    /// Invoked once on attribute teardown with `ctx` from `Box::into_raw`.
    unsafe extern "C" fn drop_fn<F>(ctx: *mut c_void) {
        // SAFETY: `ctx` came from `Box::into_raw`.
        unsafe { drop(Box::from_raw(ctx.cast::<BinRo<F>>())) };
    }
    let ctx = Box::into_raw(try_box(BinRo { size, read })?).cast::<c_void>();
    let ops = HkBinAttrOps {
        ctx,
        size: size_cb::<F>,
        read: Some(read_cb::<F>),
        write: None,
        drop_ctx: Some(drop_fn::<F>),
    };
    // SAFETY: `dev`, `name`, and `ops` are valid.
    check(unsafe { hk_dev_create_bin(dev, name.as_ptr(), name.len(), mode, &raw const ops) })
}

/// Registered dynamic `BusType` handle; unregisters on `Drop`.
pub struct Bus {
    raw: *mut HkBus,
}

// SAFETY: `HkBus` points to a kernel-managed `BusType` synchronized internally.
unsafe impl Send for Bus {}
// SAFETY: same as Send.
unsafe impl Sync for Bus {}

impl Bus {
    /// Register a dynamic bus with raw `HkBusOps`.
    ///
    /// # Safety
    /// All callbacks in `ops` must be sound for the bus's lifetime.
    pub unsafe fn register_raw(name: &str, ops: HkBusOps) -> ModResult<Self> {
        // SAFETY: caller contract.
        let raw = unsafe { hk_bus_register(name.as_ptr(), name.len(), &raw const ops) };
        if raw.is_null() {
            return Err(ENOMEM);
        }
        Ok(Self { raw })
    }

    #[inline]
    pub fn as_ptr(&self) -> *const HkBus {
        self.raw.cast_const()
    }

    /// Iterate over every device on this bus while `f` returns `true`.
    pub fn for_each_dev<F: FnMut(*const HkDevice) -> bool>(&self, mut f: F) {
        /// # Safety
        /// Invoked by `hk_bus_for_each_dev` with live `ctx` pointing to `f`.
        unsafe extern "C" fn tramp<F: FnMut(*const HkDevice) -> bool>(
            dev: *const HkDevice,
            ctx: *mut c_void,
        ) -> bool {
            // SAFETY: `ctx` points to the caller's live closure on the stack.
            unsafe { (&mut *ctx.cast::<F>())(dev) }
        }
        // SAFETY: `self.raw` is live; `f` lives for the duration of the walk.
        unsafe {
            hk_bus_for_each_dev(
                self.raw,
                tramp::<F>,
                core::ptr::from_mut(&mut f).cast::<c_void>(),
            );
        }
    }
}

impl Drop for Bus {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            // SAFETY: `self.raw` came from `hk_bus_register`.
            unsafe { hk_bus_unregister(self.raw) };
        }
    }
}

/// Registered dynamic `Class` handle; unregisters on `Drop`.
pub struct Class {
    raw: *mut HkClass,
}

// SAFETY: `HkClass` points to a kernel-managed `Class`.
unsafe impl Send for Class {}
// SAFETY: same as Send.
unsafe impl Sync for Class {}

impl Class {
    /// Register a dynamic class with optional `HkClassOps`.
    ///
    /// # Safety
    /// Any callbacks in `ops` must be sound for the class's lifetime.
    pub unsafe fn register_raw(name: &str, ops: Option<HkClassOps>) -> ModResult<Self> {
        let raw = match ops {
            Some(o) => {
                // SAFETY: caller contract.
                unsafe { hk_class_register(name.as_ptr(), name.len(), &raw const o) }
            }
            None => {
                // SAFETY: null `ops` uses default class settings.
                unsafe { hk_class_register(name.as_ptr(), name.len(), core::ptr::null()) }
            }
        };
        if raw.is_null() {
            return Err(ENOMEM);
        }
        Ok(Self { raw })
    }

    #[inline]
    pub fn as_ptr(&self) -> *const HkClass {
        self.raw.cast_const()
    }
}

impl Drop for Class {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            // SAFETY: `self.raw` came from `hk_class_register`.
            unsafe { hk_class_unregister(self.raw) };
        }
    }
}

/// Registered dynamic `Driver` handle; unregisters and unbinds all devices on `Drop`.
pub struct Driver {
    raw: *mut HkDriver,
}

// SAFETY: `HkDriver` points to a kernel-managed `Driver`.
unsafe impl Send for Driver {}
// SAFETY: same as Send.
unsafe impl Sync for Driver {}

impl Driver {
    /// Register a dynamic driver on `bus`.
    ///
    /// # Safety
    /// `bus` must remain registered until this `Driver` is dropped; `ops` callbacks must be sound.
    pub unsafe fn register_raw(
        name: &str,
        bus: *const HkBus,
        mod_name: Option<&str>,
        ops: HkDriverOps,
    ) -> ModResult<Self> {
        let (mptr, mlen) = match mod_name {
            Some(m) => (m.as_ptr(), m.len()),
            None => (core::ptr::null(), 0),
        };
        // SAFETY: caller contract.
        let raw = unsafe {
            hk_driver_register(name.as_ptr(), name.len(), bus, mptr, mlen, &raw const ops)
        };
        if raw.is_null() {
            return Err(ENOMEM);
        }
        Ok(Self { raw })
    }

    #[inline]
    pub fn as_ptr(&self) -> *const HkDriver {
        self.raw.cast_const()
    }
}

impl Drop for Driver {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            // SAFETY: `self.raw` came from `hk_driver_register`.
            unsafe { hk_driver_unregister(self.raw) };
        }
    }
}

/// Create a kernel device from `HkDeviceCreateArgs`.
///
/// # Safety
/// All non-null pointers in `args` must satisfy `hk_device_create`'s contract.
pub unsafe fn device_create_raw(args: HkDeviceCreateArgs) -> ModResult<DeviceRef> {
    let mut err = ENOMEM;
    // SAFETY: caller contract.
    let raw = unsafe { hk_device_create(&raw const args, &raw mut err) };
    if raw.is_null() {
        return Err(err);
    }
    // SAFETY: `hk_device_create` returned an owned `Arc<Device>`.
    Ok(unsafe { DeviceRef::from_owned_raw(raw) }.unwrap())
}

/// Default empty `HkDeviceCreateArgs` for `name`.
pub fn device_args_named(name: &str) -> HkDeviceCreateArgs {
    HkDeviceCreateArgs {
        name: name.as_ptr(),
        name_len: name.len(),
        parent: core::ptr::null(),
        bus: core::ptr::null(),
        class: core::ptr::null(),
        devtype: core::ptr::null(),
        devtype_len: 0,
        data: core::ptr::null_mut(),
        drop_data: None,
        devnode: None,
        devnode_ctx: core::ptr::null_mut(),
        drop_devnode_ctx: None,
        attrs: None,
        attrs_ctx: core::ptr::null_mut(),
        major: 0,
        minor: 0,
        has_devt: false,
        _pad: [0; 3],
    }
}
