//! Safe device model and sysfs wrappers (`Bus`, `Class`, `Driver`, `DeviceRef`,
//! `Attr`, `BinAttr`, `SysBuf`, `ActiveBreakGuard`) for `.ko` modules.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::fmt::{self, Write};
use core::marker::PhantomData;
use core::mem::MaybeUninit;

use crate::drv_abi::{
    HkActiveBreak, HkAttrOps, HkBinAttrOps, HkBus, HkBusOps, HkClass, HkClassOps, HkDevice,
    HkDeviceCreateArgs, HkDriver, HkDriverOps, HkKNode, HkModWeak, HkSysBuf, HkUeventEnv,
    hk_active_break_drop, hk_bus_for_each_dev, hk_bus_hex_fields, hk_bus_register,
    hk_bus_unregister, hk_class_register, hk_class_unregister, hk_dev_break_active_protection,
    hk_dev_create_bin, hk_dev_create_file, hk_dev_create_link, hk_dev_remove_child,
    hk_device_attach, hk_device_create, hk_device_data, hk_device_del, hk_device_driver,
    hk_device_drvdata, hk_device_get, hk_device_name, hk_device_parent, hk_device_put,
    hk_device_release_driver, hk_driver_attach, hk_driver_ctx, hk_driver_name,
    hk_driver_probe_device, hk_driver_register, hk_driver_unregister, hk_knode_create_file,
    hk_sysbuf_write, hk_uevent_add,
};
use crate::err::{EINVAL, ENODEV, ENOMEM, ModResult, check};
use crate::sync::ModuleOwner;
use crate::{try_arc, try_box};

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

    /// Borrow private device data of type `T` attached via [`DeviceBuilder::data`]
    /// or [`DeviceBuilder::data_arc`].
    ///
    /// # Safety
    /// Every device on this bus/class with non-null `data` must store `T`.
    pub unsafe fn data_ref<T: 'static>(&self) -> Option<&T> {
        let p = self.data_ptr();
        if p.is_null() {
            None
        } else {
            // SAFETY: caller guarantees `p` points to live `T` owned by `self`.
            Some(unsafe { &*p.cast::<T>() })
        }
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

/// Borrowed handle to a kernel `Driver` passed to [`BusOps`] callbacks.
#[derive(Clone, Copy)]
pub struct DriverRef {
    raw: *const HkDriver,
}

impl DriverRef {
    /// Wrap a kernel-provided `*const HkDriver`.
    ///
    /// # Safety
    /// `raw` must point to a live kernel `Driver` for the duration of this handle.
    pub const unsafe fn from_raw(raw: *const HkDriver) -> Self {
        Self { raw }
    }

    #[inline]
    pub fn as_ptr(&self) -> *const HkDriver {
        self.raw
    }

    pub fn name(&self) -> String {
        // SAFETY: `self.raw` is a live `*const HkDriver`.
        unsafe { driver_name_raw(self.raw) }
    }

    /// Retrieve the opaque driver context (`ops.ctx`) of a dynamic driver.
    ///
    /// For drivers registered via [`Driver::register::<D>`], this points directly
    /// to the live `D` stored inside the driver's `Arc<D>`.
    #[inline]
    pub fn ctx_ptr(&self) -> *mut c_void {
        // SAFETY: `self.raw` is a live `*const HkDriver`.
        unsafe { hk_driver_ctx(self.raw) }
    }

    /// Borrow the typed driver state `T` registered via [`Driver::register::<T>`].
    ///
    /// # Safety
    /// Every dynamic driver on this bus with a non-null context must have been
    /// registered with concrete type `T`.
    pub unsafe fn ctx_ref<T: 'static>(&self) -> Option<&T> {
        let p = self.ctx_ptr();
        if p.is_null() {
            None
        } else {
            // SAFETY: caller guarantees `p` points to live `T` owned by this `Driver`.
            Some(unsafe { &*p.cast::<T>() })
        }
    }

    /// Bind `dev` to this driver (`driver_probe_device`).
    pub fn probe_device(&self, dev: &DeviceRef) -> ModResult<()> {
        // SAFETY: `self.raw` and `dev` are live.
        check(unsafe { hk_driver_probe_device(self.raw, dev.as_ptr()) })
    }

    /// Probe all unbound devices on this driver's bus (`driver_attach`).
    pub fn attach(&self) {
        // SAFETY: `self.raw` is live.
        unsafe { hk_driver_attach(self.raw) };
    }
}

/// Borrowed handle to a kernfs directory node passed to [`BusOps::drv_attrs`].
#[derive(Clone, Copy)]
pub struct KNodeRef {
    raw: *const HkKNode,
}

impl KNodeRef {
    /// Wrap a kernel-provided `*const HkKNode`.
    ///
    /// # Safety
    /// `raw` must point to a live `KNode` for the duration of the callback.
    pub const unsafe fn from_raw(raw: *const HkKNode) -> Self {
        Self { raw }
    }

    #[inline]
    pub fn as_ptr(&self) -> *const HkKNode {
        self.raw
    }

    /// Create a write-only sysfs attribute in this directory (e.g. `new_id`/`remove_id`).
    pub fn create_file_wo<W: Fn(&[u8]) -> ModResult<usize> + Send + Sync + 'static>(
        &self,
        name: &str,
        mode: u16,
        store: W,
    ) -> ModResult<()> {
        // SAFETY: `self.raw` is a live `*const HkKNode`.
        unsafe { knode_create_file_wo(self.raw, name, mode, store) }
    }
}

/// Safe bus-type callbacks implemented by loadable bus `.ko` modules
/// (`virtio`, `usbcore`, `scsi`).
pub trait BusOps: Send + Sync + 'static {
    /// Return `true` if `drv` can bind `dev`.
    fn matches(&self, dev: &DeviceRef, drv: &DriverRef) -> bool;

    /// Append bus-specific `KEY=VALUE` uevent environment entries for `dev`.
    fn uevent(&self, _dev: &DeviceRef, _env: &mut UeventEnv) {}

    /// Populate per-driver sysfs attributes under `/sys/bus/<bus>/drivers/<drv>/`.
    fn drv_attrs(&self, _drv: &DriverRef, _dir: &KNodeRef) {}
}

/// Safe class callbacks implemented by loadable `.ko` modules (e.g. `scsi_generic`).
pub trait ClassOps: Send + Sync + 'static {
    /// Set `true` for block classes (`/sys/class/block`).
    const IS_BLOCK: bool = false;

    /// Return `(devtmpfs_rel_path, mode)` for `dev`, or `None` to use the default.
    fn devnode(&self, _dev: &DeviceRef) -> Option<(String, u16)> {
        None
    }

    /// Append class-specific `KEY=VALUE` uevent entries for `dev`.
    fn uevent(&self, _dev: &DeviceRef, _env: &mut UeventEnv) {}
}

/// Safe device-model driver callbacks implemented by loadable `.ko` drivers.
pub trait DriverOps: Send + Sync + 'static {
    /// Per-device state returned by [`probe`](Self::probe) and kept bound until
    /// unbind/unload.
    type Bound: Send + Sync + 'static;

    /// Probe a matching device and return its bound state.
    fn probe(&self, dev: &DeviceRef) -> ModResult<Self::Bound>;

    /// Unbind / remove a bound device (called before `Self::Bound` drops).
    fn remove(&self, _bound: &Self::Bound) {}

    /// Quiesce a bound device prior to system power-off or reboot.
    fn shutdown(&self, _bound: &Self::Bound) {}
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
    /// Register a dynamic bus backed by safe [`BusOps`].
    pub fn register<B: BusOps>(name: &str, owner: Option<&ModuleOwner>, ops: B) -> ModResult<Self> {
        /// # Safety
        /// Invoked by driver core with live `ctx` (`Box<B>`), `dev`, and `drv`.
        unsafe extern "C" fn tramp_matches<B: BusOps>(
            ctx: *mut c_void,
            dev: *const HkDevice,
            drv: *const HkDriver,
        ) -> bool {
            if ctx.is_null() || dev.is_null() || drv.is_null() {
                return false;
            }
            // SAFETY: `ctx` points to live `B` owned by `ModBusOps`.
            let b = unsafe { &*ctx.cast::<B>() };
            // SAFETY: `dev` is a live `Arc<Device>` for this callback.
            let Some(dev_ref) = (unsafe { DeviceRef::from_borrowed_raw(dev) }) else {
                return false;
            };
            // SAFETY: `drv` is a live `*const HkDriver` for this callback.
            let drv_ref = unsafe { DriverRef::from_raw(drv) };
            b.matches(&dev_ref, &drv_ref)
        }

        /// # Safety
        /// Invoked by driver core with live `ctx` (`Box<B>`), `dev`, and `env`.
        unsafe extern "C" fn tramp_uevent<B: BusOps>(
            ctx: *mut c_void,
            dev: *const HkDevice,
            env: *mut HkUeventEnv,
        ) {
            if ctx.is_null() || dev.is_null() || env.is_null() {
                return;
            }
            // SAFETY: `ctx` points to live `B`.
            let b = unsafe { &*ctx.cast::<B>() };
            // SAFETY: `dev` is a live `Arc<Device>`.
            let Some(dev_ref) = (unsafe { DeviceRef::from_borrowed_raw(dev) }) else {
                return;
            };
            // SAFETY: `env` is valid for this callback.
            let mut env_ref = unsafe { UeventEnv::from_raw(env) };
            b.uevent(&dev_ref, &mut env_ref);
        }

        /// # Safety
        /// Invoked by driver core with live `ctx` (`Box<B>`), `drv`, and `dir`.
        unsafe extern "C" fn tramp_drv_attrs<B: BusOps>(
            ctx: *mut c_void,
            drv: *const HkDriver,
            dir: *const HkKNode,
        ) {
            if ctx.is_null() || drv.is_null() || dir.is_null() {
                return;
            }
            // SAFETY: `ctx` points to live `B`.
            let b = unsafe { &*ctx.cast::<B>() };
            // SAFETY: `drv` and `dir` are live for this callback.
            let drv_ref = unsafe { DriverRef::from_raw(drv) };
            // SAFETY: `dir` is live for this callback.
            let dir_ref = unsafe { KNodeRef::from_raw(dir) };
            b.drv_attrs(&drv_ref, &dir_ref);
        }

        /// # Safety
        /// Invoked once on bus teardown with `ctx` from `Box::into_raw(B)`.
        unsafe extern "C" fn tramp_drop_ctx<B: BusOps>(ctx: *mut c_void) {
            if !ctx.is_null() {
                // SAFETY: matches `Box::into_raw` below.
                unsafe { drop(Box::from_raw(ctx.cast::<B>())) };
            }
        }

        let boxed = try_box(ops)?;
        let raw_ops = HkBusOps {
            ctx: Box::into_raw(boxed).cast::<c_void>(),
            matches: tramp_matches::<B>,
            uevent: Some(tramp_uevent::<B>),
            drv_attrs: Some(tramp_drv_attrs::<B>),
            drop_ctx: Some(tramp_drop_ctx::<B>),
        };
        let owner_ptr = owner.map_or(core::ptr::null(), ModuleOwner::as_ptr);
        // SAFETY: `raw_ops` callbacks match `B`; `hk_bus_register` invokes `drop_ctx` on error.
        let raw =
            unsafe { hk_bus_register(name.as_ptr(), name.len(), owner_ptr, &raw const raw_ops) };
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

/// Write `(path, mode)` into kernel devnode out-buffers.
///
/// # Safety
/// `buf[..cap]` (when non-null), `len_out`, and `mode_out` must be writable.
unsafe fn write_devnode_out(
    path: &str,
    mode: u16,
    buf: *mut u8,
    cap: usize,
    len_out: *mut usize,
    mode_out: *mut u16,
) {
    let bytes = path.as_bytes();
    let copy = bytes.len().min(cap);
    if copy > 0 && !buf.is_null() {
        // SAFETY: `buf` is writable for `cap` bytes; `bytes` is readable.
        unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), buf, copy) };
    }
    if !len_out.is_null() {
        // SAFETY: `len_out` is writable.
        unsafe { *len_out = bytes.len() };
    }
    if !mode_out.is_null() {
        // SAFETY: `mode_out` is writable.
        unsafe { *mode_out = mode };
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
    /// Register a dynamic class with default behavior (no custom callbacks).
    pub fn register_simple(name: &str, owner: Option<&ModuleOwner>) -> ModResult<Self> {
        let owner_ptr = owner.map_or(core::ptr::null(), ModuleOwner::as_ptr);
        // SAFETY: null `ops` uses default class settings; `owner_ptr` is null or live.
        let raw =
            unsafe { hk_class_register(name.as_ptr(), name.len(), owner_ptr, core::ptr::null()) };
        if raw.is_null() {
            return Err(ENOMEM);
        }
        Ok(Self { raw })
    }

    /// Register a dynamic class backed by safe [`ClassOps`].
    pub fn register<C: ClassOps>(
        name: &str,
        owner: Option<&ModuleOwner>,
        ops: C,
    ) -> ModResult<Self> {
        /// # Safety
        /// Invoked by kernel `Class::devnode` with live `ctx` (`Box<C>`), `dev`, and out buffers.
        unsafe extern "C" fn tramp_devnode<C: ClassOps>(
            ctx: *mut c_void,
            dev: *const HkDevice,
            buf: *mut u8,
            cap: usize,
            len_out: *mut usize,
            mode_out: *mut u16,
        ) -> bool {
            if ctx.is_null() || dev.is_null() {
                return false;
            }
            // SAFETY: `ctx` points to live `C`.
            let c = unsafe { &*ctx.cast::<C>() };
            // SAFETY: `dev` is a live `Arc<Device>`.
            let Some(dev_ref) = (unsafe { DeviceRef::from_borrowed_raw(dev) }) else {
                return false;
            };
            let Some((path, mode)) = c.devnode(&dev_ref) else {
                return false;
            };
            // SAFETY: out buffers are valid per caller contract.
            unsafe { write_devnode_out(&path, mode, buf, cap, len_out, mode_out) };
            true
        }

        /// # Safety
        /// Invoked by kernel `Class::uevent` with live `ctx` (`Box<C>`), `dev`, and `env`.
        unsafe extern "C" fn tramp_uevent<C: ClassOps>(
            ctx: *mut c_void,
            dev: *const HkDevice,
            env: *mut HkUeventEnv,
        ) {
            if ctx.is_null() || dev.is_null() || env.is_null() {
                return;
            }
            // SAFETY: `ctx` points to live `C`.
            let c = unsafe { &*ctx.cast::<C>() };
            // SAFETY: `dev` is a live `Arc<Device>`.
            let Some(dev_ref) = (unsafe { DeviceRef::from_borrowed_raw(dev) }) else {
                return;
            };
            // SAFETY: `env` is live for this callback.
            let mut env_ref = unsafe { UeventEnv::from_raw(env) };
            c.uevent(&dev_ref, &mut env_ref);
        }

        /// # Safety
        /// Invoked once on class teardown with `ctx` from `Box::into_raw(C)`.
        unsafe extern "C" fn tramp_drop_ctx<C: ClassOps>(ctx: *mut c_void) {
            if !ctx.is_null() {
                // SAFETY: matches `Box::into_raw` below.
                unsafe { drop(Box::from_raw(ctx.cast::<C>())) };
            }
        }

        let boxed = try_box(ops)?;
        let raw_ops = HkClassOps {
            ctx: Box::into_raw(boxed).cast::<c_void>(),
            devnode: Some(tramp_devnode::<C>),
            uevent: Some(tramp_uevent::<C>),
            drop_ctx: Some(tramp_drop_ctx::<C>),
            is_block: C::IS_BLOCK,
            _pad: [0; 7],
        };
        let owner_ptr = owner.map_or(core::ptr::null(), ModuleOwner::as_ptr);
        // SAFETY: `raw_ops` callbacks match `C`; `hk_class_register` invokes `drop_ctx` on error.
        let raw =
            unsafe { hk_class_register(name.as_ptr(), name.len(), owner_ptr, &raw const raw_ops) };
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
    /// Register a dynamic driver on `bus` backed by safe [`DriverOps`].
    ///
    /// The caller must ensure `bus` outlives this `Driver` (for example, by
    /// dropping all `Driver` handles before dropping `Bus`).
    ///
    /// Internally stores `Arc<D>` as `ops.ctx`, so [`DriverRef::ctx_ref::<D>`]
    /// borrows the exact `D` instance during [`BusOps`] callbacks.
    pub fn register<D: DriverOps>(
        name: &str,
        bus: &Bus,
        mod_name: Option<&str>,
        owner: Option<&ModuleOwner>,
        driver: D,
    ) -> ModResult<Self> {
        let owner_ptr = owner.map_or(core::ptr::null(), ModuleOwner::as_ptr);
        // SAFETY: `owner_ptr` is null or a live `HkModWeak` borrowed from `owner`.
        unsafe { Self::register_raw_owner(name, bus, mod_name, owner_ptr, driver) }
    }

    /// Register a dynamic driver on `bus` forwarding a raw `*const HkModWeak`
    /// owner handle (used by loadable bus cores registering downstream drivers).
    ///
    /// # Safety
    /// `owner` must be null or a valid live `*const HkModWeak` for the duration
    /// of this call.
    pub unsafe fn register_raw_owner<D: DriverOps>(
        name: &str,
        bus: &Bus,
        mod_name: Option<&str>,
        owner: *const HkModWeak,
        driver: D,
    ) -> ModResult<Self> {
        struct BoundWrap<D: DriverOps> {
            drv: Arc<D>,
            bound: D::Bound,
        }

        /// # Safety
        /// Invoked by driver core with `ctx` from `Arc::into_raw(D)`, live `dev`,
        /// and writable `bound_out`.
        unsafe extern "C" fn tramp_probe<D: DriverOps>(
            ctx: *mut c_void,
            dev: *const HkDevice,
            bound_out: *mut *mut c_void,
        ) -> i32 {
            if ctx.is_null() || dev.is_null() || bound_out.is_null() {
                return EINVAL;
            }
            let slot = match try_box(MaybeUninit::<BoundWrap<D>>::uninit()) {
                Ok(s) => s,
                Err(e) => return e,
            };
            // SAFETY: `dev` is a live `Arc<Device>` for the duration of `probe`.
            let Some(dev_ref) = (unsafe { DeviceRef::from_borrowed_raw(dev) }) else {
                return ENODEV;
            };
            // SAFETY: `ctx` is an `Arc<D>` owned by `ModDriverOps`; borrow without altering refcount.
            let drv = core::mem::ManuallyDrop::new(unsafe { Arc::from_raw(ctx.cast::<D>()) });
            match drv.probe(&dev_ref) {
                Ok(bound) => {
                    let boxed = Box::write(
                        slot,
                        BoundWrap {
                            drv: Arc::clone(&drv),
                            bound,
                        },
                    );
                    // SAFETY: `bound_out` is writable per caller contract.
                    unsafe { *bound_out = Box::into_raw(boxed).cast::<c_void>() };
                    0
                }
                Err(e) => e,
            }
        }

        /// # Safety
        /// `bound` is null or a live `Box<BoundWrap<D>>` from `tramp_probe`.
        unsafe extern "C" fn tramp_remove<D: DriverOps>(bound: *mut c_void) {
            if !bound.is_null() {
                // SAFETY: `bound` points to live `BoundWrap<D>`.
                let w = unsafe { &*bound.cast::<BoundWrap<D>>() };
                w.drv.remove(&w.bound);
            }
        }

        /// # Safety
        /// `bound` is null or a live `Box<BoundWrap<D>>` from `tramp_probe`.
        unsafe extern "C" fn tramp_shutdown<D: DriverOps>(bound: *mut c_void) {
            if !bound.is_null() {
                // SAFETY: `bound` points to live `BoundWrap<D>`.
                let w = unsafe { &*bound.cast::<BoundWrap<D>>() };
                w.drv.shutdown(&w.bound);
            }
        }

        /// # Safety
        /// `bound` is null or an owned `Box<BoundWrap<D>>` from `tramp_probe`; called once.
        unsafe extern "C" fn tramp_drop_bound<D: DriverOps>(bound: *mut c_void) {
            if !bound.is_null() {
                // SAFETY: matches `Box::into_raw` in `tramp_probe`.
                unsafe { drop(Box::from_raw(bound.cast::<BoundWrap<D>>())) };
            }
        }

        /// # Safety
        /// `ctx` is null or an owned `Arc<D>` from `Arc::into_raw`; called once.
        unsafe extern "C" fn tramp_drop_ctx<D: DriverOps>(ctx: *mut c_void) {
            if !ctx.is_null() {
                // SAFETY: matches `Arc::into_raw` below.
                unsafe { drop(Arc::from_raw(ctx.cast::<D>())) };
            }
        }

        let drv_arc = try_arc(driver)?;
        let raw_ops = HkDriverOps {
            ctx: Arc::into_raw(drv_arc).cast_mut().cast::<c_void>(),
            probe: tramp_probe::<D>,
            remove: Some(tramp_remove::<D>),
            shutdown: Some(tramp_shutdown::<D>),
            drop_bound: Some(tramp_drop_bound::<D>),
            drop_ctx: Some(tramp_drop_ctx::<D>),
        };
        let (mptr, mlen) = match mod_name {
            Some(m) => (m.as_ptr(), m.len()),
            None => (core::ptr::null(), 0),
        };
        // SAFETY: `raw_ops` callbacks match `D` and `BoundWrap<D>`; `owner` is
        // null or live per caller contract; `hk_driver_register` invokes
        // `drop_ctx` unconditionally on error.
        let raw = unsafe {
            hk_driver_register(
                name.as_ptr(),
                name.len(),
                bus.as_ptr(),
                mptr,
                mlen,
                owner,
                &raw const raw_ops,
            )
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

/// Safe builder for creating kernel devices (`device_create`).
///
/// Any attached `data` or `devnode` context is automatically freed if the
/// builder is dropped before [`create`](Self::create) or
/// [`create_with_attrs`](Self::create_with_attrs) is called.
pub struct DeviceBuilder<'a> {
    args: HkDeviceCreateArgs,
    _lifetime: PhantomData<&'a ()>,
}

impl<'a> DeviceBuilder<'a> {
    pub fn new(name: &'a str) -> Self {
        Self {
            args: HkDeviceCreateArgs {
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
            },
            _lifetime: PhantomData,
        }
    }

    pub fn parent(mut self, parent: &'a DeviceRef) -> Self {
        self.args.parent = parent.as_ptr();
        self
    }

    pub fn bus(mut self, bus: &'a Bus) -> Self {
        self.args.bus = bus.as_ptr();
        self
    }

    pub fn class(mut self, class: &'a Class) -> Self {
        self.args.class = class.as_ptr();
        self
    }

    pub fn devtype(mut self, devtype: &'a str) -> Self {
        self.args.devtype = devtype.as_ptr();
        self.args.devtype_len = devtype.len();
        self
    }

    pub fn devt(mut self, major: u16, minor: u16) -> Self {
        self.args.major = major;
        self.args.minor = minor;
        self.args.has_devt = true;
        self
    }

    fn release_data(&mut self) {
        let ptr = core::mem::replace(&mut self.args.data, core::ptr::null_mut());
        if let Some(f) = self.args.drop_data.take() {
            // SAFETY: `ptr` was stored with matching destructor `f`.
            unsafe { f(ptr) };
        }
    }

    fn release_devnode(&mut self) {
        let ptr = core::mem::replace(&mut self.args.devnode_ctx, core::ptr::null_mut());
        self.args.devnode = None;
        if let Some(f) = self.args.drop_devnode_ctx.take() {
            // SAFETY: `ptr` was stored with matching destructor `f`.
            unsafe { f(ptr) };
        }
    }

    /// Attach boxed private data `T` to this device (`DeviceRef::data_ptr` points to `T`).
    pub fn data<T: Send + Sync + 'static>(mut self, data: T) -> ModResult<Self> {
        /// # Safety
        /// Invoked once when `Device.data` drops; `p` came from `Box::into_raw(T)`.
        unsafe extern "C" fn drop_boxed<T>(p: *mut c_void) {
            if !p.is_null() {
                // SAFETY: matches `Box::into_raw` below.
                unsafe { drop(Box::from_raw(p.cast::<T>())) };
            }
        }
        let boxed = try_box(data)?;
        self.release_data();
        self.args.data = Box::into_raw(boxed).cast::<c_void>();
        self.args.drop_data = Some(drop_boxed::<T>);
        Ok(self)
    }

    /// Attach an `Arc<T>` directly as private data (`DeviceRef::data_ptr` points to `T`).
    pub fn data_arc<T: Send + Sync + 'static>(mut self, data: Arc<T>) -> Self {
        /// # Safety
        /// Invoked once when `Device.data` drops; `p` came from `Arc::into_raw(T)`.
        unsafe extern "C" fn drop_arc<T>(p: *mut c_void) {
            if !p.is_null() {
                // SAFETY: matches `Arc::into_raw` below.
                unsafe { drop(Arc::from_raw(p.cast::<T>())) };
            }
        }
        self.release_data();
        self.args.data = Arc::into_raw(data).cast_mut().cast::<c_void>();
        self.args.drop_data = Some(drop_arc::<T>);
        self
    }

    /// Attach a per-device `devnode` naming callback returning `Some((path, mode))`.
    pub fn devnode<F: Fn(&DeviceRef) -> Option<(String, u16)> + Send + Sync + 'static>(
        mut self,
        f: F,
    ) -> ModResult<Self> {
        /// # Safety
        /// Invoked by kernel devtmpfs with live `ctx` (`Box<F>`), `dev`, and out buffers.
        unsafe extern "C" fn tramp_devnode<
            F: Fn(&DeviceRef) -> Option<(String, u16)> + Send + Sync + 'static,
        >(
            ctx: *mut c_void,
            dev: *const HkDevice,
            buf: *mut u8,
            cap: usize,
            len_out: *mut usize,
            mode_out: *mut u16,
        ) -> bool {
            if ctx.is_null() || dev.is_null() {
                return false;
            }
            // SAFETY: `ctx` points to live `F`.
            let func = unsafe { &*ctx.cast::<F>() };
            // SAFETY: `dev` is a live `Arc<Device>`.
            let Some(dev_ref) = (unsafe { DeviceRef::from_borrowed_raw(dev) }) else {
                return false;
            };
            let Some((path, mode)) = func(&dev_ref) else {
                return false;
            };
            // SAFETY: out buffers are valid per caller contract.
            unsafe { write_devnode_out(&path, mode, buf, cap, len_out, mode_out) };
            true
        }

        /// # Safety
        /// Invoked once on teardown with `ctx` from `Box::into_raw(F)`.
        unsafe extern "C" fn drop_fn<F>(ctx: *mut c_void) {
            if !ctx.is_null() {
                // SAFETY: matches `Box::into_raw` below.
                unsafe { drop(Box::from_raw(ctx.cast::<F>())) };
            }
        }

        let boxed = try_box(f)?;
        self.release_devnode();
        self.args.devnode = Some(tramp_devnode::<F>);
        self.args.devnode_ctx = Box::into_raw(boxed).cast::<c_void>();
        self.args.drop_devnode_ctx = Some(drop_fn::<F>);
        Ok(self)
    }

    fn finish(mut self) -> ModResult<DeviceRef> {
        let args = self.args;
        // Disarm builder `Drop` — `hk_device_create` unconditionally owns
        // `data` and `devnode_ctx` and invokes their destructors on error.
        self.args.data = core::ptr::null_mut();
        self.args.drop_data = None;
        self.args.devnode_ctx = core::ptr::null_mut();
        self.args.drop_devnode_ctx = None;
        let mut err = ENOMEM;
        // SAFETY: all pointers in `args` are valid for this call and ownership of
        // heap-allocated contexts has been transferred to `hk_device_create`.
        let raw = unsafe { hk_device_create(&raw const args, &raw mut err) };
        if raw.is_null() {
            return Err(err);
        }
        // SAFETY: `hk_device_create` returned an owned `Arc<Device>`.
        unsafe { DeviceRef::from_owned_raw(raw) }.ok_or(err)
    }

    /// Create and register the device.
    pub fn create(self) -> ModResult<DeviceRef> {
        self.finish()
    }

    /// Create and register the device, running synchronous `attrs` to populate
    /// sysfs attributes before publishing the device.
    pub fn create_with_attrs<F: FnMut(&DeviceRef) -> ModResult<()>>(
        mut self,
        mut attrs: F,
    ) -> ModResult<DeviceRef> {
        /// # Safety
        /// Invoked synchronously inside `hk_device_create` with `ctx` pointing to
        /// the caller's live stack closure `F` and live `dev`.
        unsafe extern "C" fn tramp_attrs<F: FnMut(&DeviceRef) -> ModResult<()>>(
            ctx: *mut c_void,
            dev: *const HkDevice,
        ) -> i32 {
            if ctx.is_null() || dev.is_null() {
                return EINVAL;
            }
            // SAFETY: `dev` is a live `Arc<Device>` for this synchronous callback.
            let Some(dev_ref) = (unsafe { DeviceRef::from_borrowed_raw(dev) }) else {
                return ENODEV;
            };
            // SAFETY: `ctx` points to `attrs` on `create_with_attrs`'s stack.
            let f = unsafe { &mut *ctx.cast::<F>() };
            match f(&dev_ref) {
                Ok(()) => 0,
                Err(e) => e,
            }
        }
        self.args.attrs = Some(tramp_attrs::<F>);
        self.args.attrs_ctx = core::ptr::from_mut(&mut attrs).cast::<c_void>();
        self.finish()
    }
}

impl Drop for DeviceBuilder<'_> {
    fn drop(&mut self) {
        self.release_data();
        self.release_devnode();
    }
}
