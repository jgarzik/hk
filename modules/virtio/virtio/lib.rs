//! Loadable Virtio Bus Core (`virtio.ko`, Linux `drivers/virtio/virtio.c`).
//!
//! Registers the `"virtio"` bus, manages `virtio<N>` device indices, sysfs
//! attributes (`device`, `vendor`, `modalias`, `status`, `features`), feature
//! negotiation, and driver binding, exporting `hk_virtio_*` via `__ksymtab`
//! for transports (`virtio_pci.ko`) and device drivers (`virtio_blk.ko`,
//! `virtio_net.ko`).

#![cfg_attr(not(test), no_std)]
#![cfg_attr(
    test,
    allow(
        dead_code,
        unused_imports,
        reason = "module entrypoints are cfg(not(test))"
    )
)]

extern crate alloc;

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::fmt::Write;
use core::sync::atomic::{AtomicPtr, AtomicU64, Ordering};

use hk_mod::dev::{
    Bus, BusOps, DeviceBuilder, DeviceRef, Driver, DriverOps, DriverRef, SysBuf, UeventEnv,
};
use hk_mod::drv_abi::HkDevice;
use hk_mod::err::{EINVAL, ENODEV, ENOMEM, ModResult};
use hk_mod::sync::{Ida, SleepMutex, SpinLock};
use hk_mod::{printkln, try_arc, try_box};
use hk_virtio_abi::{
    HkVirtioDev, HkVirtioDriverOps, HkVirtioDrv, HkVirtioId, HkVirtioIrqOps, HkVirtioTransportOps,
    HkVirtqueueInfo, HkVqMem, VIRTIO_DEV_ANY_ID, negotiate, status,
};

struct VirtioGlobals {
    bus: Bus,
    ida: Ida,
}

static GLOBALS: AtomicPtr<VirtioGlobals> = AtomicPtr::new(core::ptr::null_mut());

fn globals() -> Option<&'static VirtioGlobals> {
    let p = GLOBALS.load(Ordering::Acquire);
    if p.is_null() {
        None
    } else {
        // SAFETY: `GLOBALS` lives from `virtio_init` until `virtio_exit`,
        // and all callers depend on `virtio.ko` symbols (pinning its refcount).
        Some(unsafe { &*p })
    }
}

#[inline]
fn set_err(err_out: *mut i32, e: i32) {
    if !err_out.is_null() {
        // SAFETY: caller provided writable `err_out`.
        unsafe { *err_out = e };
    }
}

/// Core state for one registered virtio device (`virtio<N>`).
struct VirtioDevCore {
    id: u32,
    vendor: u32,
    index: u32,
    features: AtomicU64,
    /// Transport ops table; cleared synchronously in `hk_virtio_unregister_device`
    /// so no transport `.text` callback can run after `rmmod virtio_pci`.
    ops: SleepMutex<Option<HkVirtioTransportOps>>,
    kdev: SpinLock<Option<DeviceRef>>,
}

// SAFETY: transport ops warrant thread safety per virtio locking rules.
unsafe impl Send for VirtioDevCore {}
// SAFETY: same as Send.
unsafe impl Sync for VirtioDevCore {}

impl Drop for VirtioDevCore {
    fn drop(&mut self) {
        if let Some(ops) = self.ops.lock().take()
            && let Some(f) = ops.drop_ctx
        {
            // SAFETY: transport drop callback matches `ops.ctx`.
            unsafe { f(ops.ctx) };
        }
    }
}

impl VirtioDevCore {
    fn with_ops<R>(&self, f: impl FnOnce(&HkVirtioTransportOps) -> R) -> Option<R> {
        let g = self.ops.lock();
        g.as_ref().map(f)
    }

    fn status(&self) -> u8 {
        self.with_ops(|o| {
            // SAFETY: transport callback contract.
            unsafe { (o.status)(o.ctx) }
        })
        .unwrap_or(0)
    }

    fn add_status(&self, bits: u8) {
        let _ = self.with_ops(|o| {
            // SAFETY: transport callback contract.
            let cur = unsafe { (o.status)(o.ctx) };
            // SAFETY: transport callback contract.
            unsafe { (o.set_status)(o.ctx, cur | bits) };
        });
    }

    fn reset(&self) -> i32 {
        self.with_ops(|o| {
            // SAFETY: transport callback contract.
            unsafe { (o.reset)(o.ctx) }
        })
        .unwrap_or(ENODEV)
    }

    fn device_features(&self) -> u64 {
        self.with_ops(|o| {
            // SAFETY: transport callback contract.
            unsafe { (o.device_features)(o.ctx) }
        })
        .unwrap_or(0)
    }

    fn negotiate_features(&self, driver_features: u64) -> ModResult<()> {
        let f = negotiate(self.device_features(), driver_features)?;
        let rc = self
            .with_ops(|o| {
                // SAFETY: transport callback contract.
                unsafe { (o.finalize_features)(o.ctx, f) }
            })
            .unwrap_or(ENODEV);
        hk_mod::err::check(rc)?;
        self.features.store(f, Ordering::Release);
        Ok(())
    }

    fn bus_id(&self) -> String {
        let mut buf = [0u8; 32];
        let len = self
            .with_ops(|o| {
                // SAFETY: transport callback contract; `buf` is writable.
                unsafe { (o.bus_id)(o.ctx, buf.as_mut_ptr(), buf.len()) }
            })
            .unwrap_or(0);
        let n = len.min(buf.len());
        String::from(core::str::from_utf8(&buf[..n]).unwrap_or(""))
    }

    fn modalias(&self) -> String {
        format!("virtio:d{:08X}v{:08X}", self.id, self.vendor)
    }
}

struct VirtioDriverCtx {
    ids: Vec<HkVirtioId>,
    ops: HkVirtioDriverOps,
}

// SAFETY: driver module warrants callbacks and ctx are Send + Sync.
unsafe impl Send for VirtioDriverCtx {}
// SAFETY: same as Send.
unsafe impl Sync for VirtioDriverCtx {}

impl Drop for VirtioDriverCtx {
    fn drop(&mut self) {
        if let Some(f) = self.ops.drop_ctx {
            // SAFETY: driver drop callback matches `ops.ctx`.
            unsafe { f(self.ops.ctx) };
        }
    }
}

struct VirtioBound {
    inner: *mut c_void,
    ops: HkVirtioDriverOps,
    vdev: Arc<VirtioDevCore>,
}

// SAFETY: driver bound pointer is synchronized by the kernel device lock.
unsafe impl Send for VirtioBound {}
// SAFETY: same as Send.
unsafe impl Sync for VirtioBound {}

impl Drop for VirtioBound {
    fn drop(&mut self) {
        if let Some(f) = self.ops.drop_bound {
            // SAFETY: `self.inner` came from driver `probe`.
            unsafe { f(self.inner) };
        }
    }
}

struct VirtioBus;

impl BusOps for VirtioBus {
    fn matches(&self, dev: &DeviceRef, drv: &DriverRef) -> bool {
        // SAFETY: every device on `"virtio"` bus stores `Arc<VirtioDevCore>` as `data`.
        let Some(v) = (unsafe { dev.data_ref::<VirtioDevCore>() }) else {
            return false;
        };
        // SAFETY: every driver on `"virtio"` bus is registered with `VirtioDriverCtx`.
        let Some(dctx) = (unsafe { drv.ctx_ref::<VirtioDriverCtx>() }) else {
            return false;
        };
        dctx.ids.iter().any(|id| {
            id.device == v.id && (id.vendor == VIRTIO_DEV_ANY_ID || id.vendor == v.vendor)
        })
    }

    fn uevent(&self, dev: &DeviceRef, env: &mut UeventEnv) {
        // SAFETY: every device on `"virtio"` bus stores `Arc<VirtioDevCore>` as `data`.
        let Some(v) = (unsafe { dev.data_ref::<VirtioDevCore>() }) else {
            return;
        };
        env.add(&format!("MODALIAS={}", v.modalias()));
    }
}

fn virtio_attrs(dev: &DeviceRef, v: Arc<VirtioDevCore>) -> ModResult<()> {
    let text: [(&str, String); 3] = [
        ("device", format!("0x{:04x}\n", v.id)),
        ("vendor", format!("0x{:04x}\n", v.vendor)),
        ("modalias", format!("{}\n", v.modalias())),
    ];
    for (name, s) in text {
        dev.create_file_show(name, 0o444, move |o: &mut SysBuf| {
            o.bytes(s.as_bytes());
        })?;
    }
    let st = Arc::clone(&v);
    dev.create_file_show("status", 0o444, move |o: &mut SysBuf| {
        let mut tmp = String::new();
        let _ = writeln!(tmp, "0x{:08x}", st.status());
        o.bytes(tmp.as_bytes());
    })?;
    dev.create_file_show("features", 0o444, move |o: &mut SysBuf| {
        let f = v.features.load(Ordering::Acquire);
        let mut line = [b'0'; 129];
        for (i, slot) in line.iter_mut().take(64).enumerate() {
            if f & (1u64 << i) != 0 {
                *slot = b'1';
            }
        }
        line[128] = b'\n';
        o.bytes(&line);
    })?;
    Ok(())
}

impl DriverOps for VirtioDriverCtx {
    type Bound = VirtioBound;

    fn probe(&self, dev: &DeviceRef) -> ModResult<VirtioBound> {
        let dptr = dev.data_ptr();
        if dptr.is_null() {
            return Err(ENODEV);
        }
        // SAFETY: every device on `"virtio"` bus stores `Arc<VirtioDevCore>` via `data_arc`.
        let v_borrow =
            core::mem::ManuallyDrop::new(unsafe { Arc::from_raw(dptr.cast::<VirtioDevCore>()) });
        let vdev = Arc::clone(&v_borrow);

        // Virtio 1.2 §3.1.1: if a prior failed probe left FAILED/FEATURES_OK set,
        // reset back to clean ACKNOWLEDGE before setting DRIVER and negotiating.
        if vdev.status() != status::ACKNOWLEDGE {
            let rc = vdev.reset();
            if rc != 0 {
                return Err(rc);
            }
            vdev.add_status(status::ACKNOWLEDGE);
        }
        vdev.add_status(status::DRIVER);
        if let Err(e) = vdev.negotiate_features(self.ops.features) {
            vdev.add_status(status::FAILED);
            return Err(e);
        }
        printkln!(
            "virtio: {} ({}) device {} features {:#x}",
            dev.name(),
            vdev.bus_id(),
            vdev.id,
            vdev.features.load(Ordering::Acquire),
        );
        let mut inner: *mut c_void = core::ptr::null_mut();
        // SAFETY: `self.ops.probe` contract.
        let rc = unsafe {
            (self.ops.probe)(
                self.ops.ctx,
                dev.as_ptr(),
                Arc::as_ptr(&vdev).cast::<HkVirtioDev>(),
                &raw mut inner,
            )
        };
        if rc != 0 {
            vdev.add_status(status::FAILED);
            return Err(rc);
        }
        Ok(VirtioBound {
            inner,
            ops: self.ops,
            vdev,
        })
    }

    fn remove(&self, b: &VirtioBound) {
        if let Some(f) = b.ops.remove {
            // SAFETY: driver remove callback.
            unsafe { f(b.inner) };
        }
        if b.vdev.status() != 0 {
            printkln!(
                "virtio: {}: driver left the device unreset",
                b.vdev.bus_id()
            );
            let _ = b.vdev.reset();
        }
        b.vdev.add_status(status::ACKNOWLEDGE);
    }

    fn shutdown(&self, b: &VirtioBound) {
        if let Some(f) = b.ops.shutdown {
            // SAFETY: driver shutdown callback.
            unsafe { f(b.inner) };
        }
    }
}

// ============================================================================
// Exported __ksymtab symbols (hk_virtio_*)
// ============================================================================

/// Register a transport's virtio device as `virtio<N>` on the `"virtio"` bus.
///
/// On failure, `ops.drop_ctx(ops.ctx)` is invoked before returning null.
///
/// # Safety
/// `parent` and `ops` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_virtio_register_device(
    parent: *const HkDevice,
    device_id: u32,
    vendor_id: u32,
    ops: *const HkVirtioTransportOps,
    err_out: *mut i32,
) -> *mut HkVirtioDev {
    if ops.is_null() {
        set_err(err_out, EINVAL);
        return core::ptr::null_mut();
    }
    // SAFETY: caller contract.
    let ops_val = unsafe { *ops };
    let drop_on_err = |o: HkVirtioTransportOps| {
        if let Some(f) = o.drop_ctx {
            // SAFETY: caller contract.
            unsafe { f(o.ctx) };
        }
    };
    let Some(g) = globals() else {
        drop_on_err(ops_val);
        set_err(err_out, ENODEV);
        return core::ptr::null_mut();
    };
    let index = g.ida.alloc();
    let ops_lock = match SleepMutex::try_new(Some(ops_val), 5) {
        Ok(l) => l,
        Err(e) => {
            g.ida.free(index);
            drop_on_err(ops_val);
            set_err(err_out, e);
            return core::ptr::null_mut();
        }
    };
    let kdev_lock = match SpinLock::try_new(None, 0) {
        Ok(l) => l,
        Err(e) => {
            g.ida.free(index);
            if let Some(o) = ops_lock.lock().take() {
                drop_on_err(o);
            }
            set_err(err_out, e);
            return core::ptr::null_mut();
        }
    };
    let vdev = match try_arc(VirtioDevCore {
        id: device_id,
        vendor: vendor_id,
        index,
        features: AtomicU64::new(0),
        ops: ops_lock,
        kdev: kdev_lock,
    }) {
        Ok(a) => a,
        Err(e) => {
            g.ida.free(index);
            set_err(err_out, e);
            return core::ptr::null_mut();
        }
    };
    let name = format!("virtio{}", index);
    // SAFETY: `parent` is null or a live `*const HkDevice` per caller contract.
    let parent_ref = unsafe { DeviceRef::from_borrowed_raw(parent) };
    let mut builder = DeviceBuilder::new(&name)
        .bus(&g.bus)
        .data_arc(Arc::clone(&vdev));
    if let Some(ref p) = parent_ref {
        builder = builder.parent(p);
    }
    let vdev_attrs = Arc::clone(&vdev);
    let kdev = match builder.create_with_attrs(|dev| virtio_attrs(dev, Arc::clone(&vdev_attrs))) {
        Ok(d) => d,
        Err(e) => {
            g.ida.free(index);
            set_err(err_out, e);
            return core::ptr::null_mut();
        }
    };
    *vdev.kdev.lock() = Some(kdev);
    Arc::into_raw(vdev).cast_mut().cast::<HkVirtioDev>()
}

/// Unregister a virtio device: unbinds its driver, deletes `virtio<N>`, frees its
/// index, and releases the transport's `Arc<VirtioDevCore>`.
///
/// # Safety
/// `vdev` must be null or an owned pointer returned by `hk_virtio_register_device`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_virtio_unregister_device(vdev: *mut HkVirtioDev) {
    if vdev.is_null() {
        return;
    }
    // SAFETY: transfers ownership of the transport's `Arc<VirtioDevCore>`.
    let v = unsafe { Arc::from_raw(vdev.cast::<VirtioDevCore>()) };
    let kdev = v.kdev.lock().take();
    if let Some(d) = kdev {
        d.del();
        drop(d);
    }
    // Detach and release transport ops synchronously while transport module is loaded
    // so a transient `Arc<Device>` cannot later invoke transport `.text` after `rmmod`.
    if let Some(ops) = v.ops.lock().take()
        && let Some(f) = ops.drop_ctx
    {
        // SAFETY: transport drop callback matches `ops.ctx`.
        unsafe { f(ops.ctx) };
    }
    if let Some(g) = globals() {
        g.ida.free(v.index);
    }
    drop(v);
}

/// Register a virtio device driver on the `"virtio"` bus.
///
/// On failure, `ops.drop_ctx(ops.ctx)` is invoked before returning null.
///
/// # Safety
/// `name`, `mod_name`, `ids`, and `ops` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_virtio_register_driver(
    name: *const u8,
    name_len: usize,
    mod_name: *const u8,
    mod_name_len: usize,
    ids: *const HkVirtioId,
    id_count: usize,
    owner: *const hk_mod::drv_abi::HkModWeak,
    ops: *const HkVirtioDriverOps,
    err_out: *mut i32,
) -> *mut HkVirtioDrv {
    if ops.is_null() {
        set_err(err_out, EINVAL);
        return core::ptr::null_mut();
    }
    // SAFETY: caller contract.
    let ops_val = unsafe { *ops };
    let drop_on_err = |o: HkVirtioDriverOps| {
        if let Some(f) = o.drop_ctx {
            // SAFETY: caller contract.
            unsafe { f(o.ctx) };
        }
    };
    let Some(g) = globals() else {
        drop_on_err(ops_val);
        set_err(err_out, ENODEV);
        return core::ptr::null_mut();
    };
    if name.is_null() || name_len == 0 || (id_count > 0 && ids.is_null()) {
        drop_on_err(ops_val);
        set_err(err_out, EINVAL);
        return core::ptr::null_mut();
    }
    // SAFETY: caller contract.
    let Ok(name_str) = core::str::from_utf8(unsafe { core::slice::from_raw_parts(name, name_len) })
    else {
        drop_on_err(ops_val);
        set_err(err_out, EINVAL);
        return core::ptr::null_mut();
    };
    let mod_str = if !mod_name.is_null() && mod_name_len > 0 {
        // SAFETY: caller contract.
        core::str::from_utf8(unsafe { core::slice::from_raw_parts(mod_name, mod_name_len) }).ok()
    } else {
        None
    };
    let mut id_vec = Vec::new();
    if id_vec.try_reserve_exact(id_count).is_err() {
        drop_on_err(ops_val);
        set_err(err_out, ENOMEM);
        return core::ptr::null_mut();
    }
    if id_count > 0 {
        // SAFETY: caller contract.
        id_vec.extend_from_slice(unsafe { core::slice::from_raw_parts(ids, id_count) });
    }
    let dctx = VirtioDriverCtx {
        ids: id_vec,
        ops: ops_val,
    };
    // SAFETY: caller passes null or a valid live `HkModWeak` for the driver module.
    let drv = match unsafe { Driver::register_raw_owner(name_str, &g.bus, mod_str, owner, dctx) } {
        Ok(d) => d,
        Err(e) => {
            set_err(err_out, e);
            return core::ptr::null_mut();
        }
    };
    match try_box(drv) {
        Ok(b) => Box::into_raw(b).cast::<HkVirtioDrv>(),
        Err(e) => {
            set_err(err_out, e);
            core::ptr::null_mut()
        }
    }
}

/// Unregister a virtio driver registered by `hk_virtio_register_driver`.
///
/// # Safety
/// `drv` must be null or an owned pointer from `hk_virtio_register_driver`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_virtio_unregister_driver(drv: *mut HkVirtioDrv) {
    if !drv.is_null() {
        // SAFETY: `drv` came from `Box::into_raw(Driver)` above.
        unsafe { drop(Box::from_raw(drv.cast::<Driver>())) };
    }
}

/// Increment the refcount of `vdev` and return an owned pointer.
///
/// # Safety
/// `vdev` must be a live `*const HkVirtioDev`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_virtio_dev_get(vdev: *const HkVirtioDev) -> *mut HkVirtioDev {
    if vdev.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: `vdev` is a live `Arc<VirtioDevCore>`.
    let v = core::mem::ManuallyDrop::new(unsafe { Arc::from_raw(vdev.cast::<VirtioDevCore>()) });
    Arc::into_raw(Arc::clone(&v))
        .cast_mut()
        .cast::<HkVirtioDev>()
}

/// Release a reference obtained from `hk_virtio_dev_get`.
///
/// # Safety
/// `vdev` must be null or an owned pointer from `hk_virtio_dev_get`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_virtio_dev_put(vdev: *mut HkVirtioDev) {
    if !vdev.is_null() {
        // SAFETY: caller contract.
        unsafe { drop(Arc::from_raw(vdev.cast::<VirtioDevCore>())) };
    }
}

/// # Safety
/// `vdev` must be a live `*const HkVirtioDev`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_virtio_dev_id(vdev: *const HkVirtioDev) -> u32 {
    if vdev.is_null() {
        return 0;
    }
    // SAFETY: caller contract.
    unsafe { &*vdev.cast::<VirtioDevCore>() }.id
}

/// # Safety
/// `vdev` must be a live `*const HkVirtioDev`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_virtio_dev_vendor(vdev: *const HkVirtioDev) -> u32 {
    if vdev.is_null() {
        return 0;
    }
    // SAFETY: caller contract.
    unsafe { &*vdev.cast::<VirtioDevCore>() }.vendor
}

/// # Safety
/// `vdev` must be live; `buf` must be writable for `cap` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_virtio_dev_bus_id(
    vdev: *const HkVirtioDev,
    buf: *mut u8,
    cap: usize,
) -> usize {
    if vdev.is_null() {
        return 0;
    }
    // SAFETY: caller contract.
    let v = unsafe { &*vdev.cast::<VirtioDevCore>() };
    v.with_ops(|o| {
        // SAFETY: transport callback contract.
        unsafe { (o.bus_id)(o.ctx, buf, cap) }
    })
    .unwrap_or(0)
}

/// # Safety
/// `vdev` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_virtio_dev_dma_mask(vdev: *const HkVirtioDev) -> u64 {
    if vdev.is_null() {
        return 0;
    }
    // SAFETY: caller contract.
    let v = unsafe { &*vdev.cast::<VirtioDevCore>() };
    v.with_ops(|o| {
        // SAFETY: transport callback contract.
        unsafe { (o.dma_mask)(o.ctx) }
    })
    .unwrap_or(0)
}

/// # Safety
/// `vdev` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_virtio_dev_features(vdev: *const HkVirtioDev) -> u64 {
    if vdev.is_null() {
        return 0;
    }
    // SAFETY: caller contract.
    unsafe { &*vdev.cast::<VirtioDevCore>() }
        .features
        .load(Ordering::Acquire)
}

/// # Safety
/// `vdev` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_virtio_dev_status(vdev: *const HkVirtioDev) -> u8 {
    if vdev.is_null() {
        return 0;
    }
    // SAFETY: caller contract.
    unsafe { &*vdev.cast::<VirtioDevCore>() }.status()
}

/// # Safety
/// `vdev` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_virtio_dev_reset(vdev: *const HkVirtioDev) -> i32 {
    if vdev.is_null() {
        return EINVAL;
    }
    // SAFETY: caller contract.
    unsafe { &*vdev.cast::<VirtioDevCore>() }.reset()
}

/// # Safety
/// `vdev` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_virtio_dev_ready(vdev: *const HkVirtioDev) {
    if !vdev.is_null() {
        // SAFETY: caller contract.
        unsafe { &*vdev.cast::<VirtioDevCore>() }.add_status(status::DRIVER_OK);
    }
}

/// # Safety
/// `vdev` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_virtio_dev_num_queues(vdev: *const HkVirtioDev) -> u16 {
    if vdev.is_null() {
        return 0;
    }
    // SAFETY: caller contract.
    let v = unsafe { &*vdev.cast::<VirtioDevCore>() };
    v.with_ops(|o| {
        // SAFETY: transport callback contract.
        unsafe { (o.num_queues)(o.ctx) }
    })
    .unwrap_or(0)
}

/// # Safety
/// `vdev` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_virtio_dev_config_generation(vdev: *const HkVirtioDev) -> u8 {
    if vdev.is_null() {
        return 0;
    }
    // SAFETY: caller contract.
    let v = unsafe { &*vdev.cast::<VirtioDevCore>() };
    v.with_ops(|o| {
        // SAFETY: transport callback contract.
        unsafe { (o.config_generation)(o.ctx) }
    })
    .unwrap_or(0)
}

/// # Safety
/// `vdev` must be live; `buf` must be writable for `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_virtio_dev_cfg_read(
    vdev: *const HkVirtioDev,
    off: u32,
    buf: *mut u8,
    len: usize,
) {
    if vdev.is_null() || buf.is_null() || len == 0 {
        return;
    }
    // SAFETY: caller contract.
    let v = unsafe { &*vdev.cast::<VirtioDevCore>() };
    let _ = v.with_ops(|o| {
        // SAFETY: transport callback contract.
        unsafe { (o.cfg_read)(o.ctx, off, buf, len) };
    });
}

/// # Safety
/// `vdev` must be live; `buf` must be readable for `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_virtio_dev_cfg_write(
    vdev: *const HkVirtioDev,
    off: u32,
    buf: *const u8,
    len: usize,
) {
    if vdev.is_null() || buf.is_null() || len == 0 {
        return;
    }
    // SAFETY: caller contract.
    let v = unsafe { &*vdev.cast::<VirtioDevCore>() };
    let _ = v.with_ops(|o| {
        // SAFETY: transport callback contract.
        unsafe { (o.cfg_write)(o.ctx, off, buf, len) };
    });
}

/// # Safety
/// `vdev` must be live; `cpus[..nr_cpus]` readable; `msix_out` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_virtio_dev_alloc_vectors(
    vdev: *const HkVirtioDev,
    cpus: *const u32,
    nr_cpus: usize,
    msix_out: *mut bool,
) -> i32 {
    if vdev.is_null() {
        return EINVAL;
    }
    // SAFETY: caller contract.
    let v = unsafe { &*vdev.cast::<VirtioDevCore>() };
    v.with_ops(|o| {
        // SAFETY: transport callback contract.
        unsafe { (o.alloc_vectors)(o.ctx, cpus, nr_cpus, msix_out) }
    })
    .unwrap_or(ENODEV)
}

/// # Safety
/// `vdev` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_virtio_dev_msix(vdev: *const HkVirtioDev) -> bool {
    if vdev.is_null() {
        return false;
    }
    // SAFETY: caller contract.
    let v = unsafe { &*vdev.cast::<VirtioDevCore>() };
    v.with_ops(|o| {
        // SAFETY: transport callback contract.
        unsafe { (o.msix_enabled)(o.ctx) }
    })
    .unwrap_or(false)
}

/// # Safety
/// `vdev` must be live; `out` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_virtio_dev_setup_vq(
    vdev: *const HkVirtioDev,
    index: u16,
    cb: bool,
    out: *mut HkVirtqueueInfo,
) -> i32 {
    if vdev.is_null() || out.is_null() {
        return EINVAL;
    }
    // SAFETY: caller contract.
    let v = unsafe { &*vdev.cast::<VirtioDevCore>() };
    let features = v.features.load(Ordering::Acquire);
    v.with_ops(|o| {
        // SAFETY: transport callback contract.
        unsafe { (o.setup_vq)(o.ctx, index, cb, features, out) }
    })
    .unwrap_or(ENODEV)
}

/// # Safety
/// `vdev` must be live; `mems[..count]` must be readable when `count > 0`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_virtio_dev_del_vqs(
    vdev: *const HkVirtioDev,
    mems: *const HkVqMem,
    count: usize,
) -> i32 {
    if vdev.is_null() {
        return EINVAL;
    }
    // SAFETY: caller contract.
    let v = unsafe { &*vdev.cast::<VirtioDevCore>() };
    v.with_ops(|o| {
        // SAFETY: transport callback contract.
        unsafe { (o.del_vqs)(o.ctx, mems, count) }
    })
    .unwrap_or(ENODEV)
}

/// # Safety
/// `vdev` must be live; `ops` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_virtio_dev_request_irq(
    vdev: *const HkVirtioDev,
    ops: *const HkVirtioIrqOps,
    irq_out: *mut u32,
) -> i32 {
    if vdev.is_null() || ops.is_null() {
        if !ops.is_null() {
            // SAFETY: caller contract.
            let o = unsafe { *ops };
            if let Some(f) = o.drop_ctx {
                // SAFETY: caller contract.
                unsafe { f(o.ctx) };
            }
        }
        return EINVAL;
    }
    // SAFETY: caller contract.
    let v = unsafe { &*vdev.cast::<VirtioDevCore>() };
    match v.with_ops(|o| {
        // SAFETY: transport callback contract.
        unsafe { (o.request_irq)(o.ctx, ops, irq_out) }
    }) {
        Some(rc) => rc,
        None => {
            // SAFETY: caller contract.
            let o = unsafe { *ops };
            if let Some(f) = o.drop_ctx {
                // SAFETY: caller contract.
                unsafe { f(o.ctx) };
            }
            ENODEV
        }
    }
}

/// # Safety
/// `vdev` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_virtio_dev_free_irq(vdev: *const HkVirtioDev) {
    if !vdev.is_null() {
        // SAFETY: caller contract.
        let v = unsafe { &*vdev.cast::<VirtioDevCore>() };
        let _ = v.with_ops(|o| {
            // SAFETY: transport callback contract.
            unsafe { (o.free_irq)(o.ctx) };
        });
    }
}

/// # Safety
/// `vdev` must be live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_virtio_dev_irqs(vdev: *const HkVirtioDev) -> u64 {
    if vdev.is_null() {
        return 0;
    }
    // SAFETY: caller contract.
    let v = unsafe { &*vdev.cast::<VirtioDevCore>() };
    v.with_ops(|o| {
        // SAFETY: transport callback contract.
        unsafe { (o.irqs)(o.ctx) }
    })
    .unwrap_or(0)
}

hk_virtio_abi::virtio_syms!(@verify_exports(crate));

#[cfg(not(test))]
mod ksym {
    use super::*;
    hk_mod::export_symbol!(hk_virtio_register_device);
    hk_mod::export_symbol!(hk_virtio_unregister_device);
    hk_mod::export_symbol!(hk_virtio_register_driver);
    hk_mod::export_symbol!(hk_virtio_unregister_driver);
    hk_mod::export_symbol!(hk_virtio_dev_get);
    hk_mod::export_symbol!(hk_virtio_dev_put);
    hk_mod::export_symbol!(hk_virtio_dev_id);
    hk_mod::export_symbol!(hk_virtio_dev_vendor);
    hk_mod::export_symbol!(hk_virtio_dev_bus_id);
    hk_mod::export_symbol!(hk_virtio_dev_dma_mask);
    hk_mod::export_symbol!(hk_virtio_dev_features);
    hk_mod::export_symbol!(hk_virtio_dev_status);
    hk_mod::export_symbol!(hk_virtio_dev_reset);
    hk_mod::export_symbol!(hk_virtio_dev_ready);
    hk_mod::export_symbol!(hk_virtio_dev_num_queues);
    hk_mod::export_symbol!(hk_virtio_dev_config_generation);
    hk_mod::export_symbol!(hk_virtio_dev_cfg_read);
    hk_mod::export_symbol!(hk_virtio_dev_cfg_write);
    hk_mod::export_symbol!(hk_virtio_dev_alloc_vectors);
    hk_mod::export_symbol!(hk_virtio_dev_msix);
    hk_mod::export_symbol!(hk_virtio_dev_setup_vq);
    hk_mod::export_symbol!(hk_virtio_dev_del_vqs);
    hk_mod::export_symbol!(hk_virtio_dev_request_irq);
    hk_mod::export_symbol!(hk_virtio_dev_free_irq);
    hk_mod::export_symbol!(hk_virtio_dev_irqs);
}

struct VirtioMod {
    _globals: Box<VirtioGlobals>,
}

impl Drop for VirtioMod {
    fn drop(&mut self) {
        GLOBALS.store(core::ptr::null_mut(), Ordering::Release);
    }
}

fn virtio_init() -> ModResult<VirtioMod> {
    let owner = hk_mod::sync::ModuleOwner::capture()?;
    let ida = Ida::try_new()?;
    let bus = Bus::register("virtio", Some(&owner), VirtioBus)?;
    let g = try_box(VirtioGlobals { bus, ida })?;
    GLOBALS.store(core::ptr::from_ref(&*g).cast_mut(), Ordering::Release);
    Ok(VirtioMod { _globals: g })
}

#[cfg(not(test))]
hk_mod::define_module! {
    name: "virtio",
    license: "MIT",
    description: "Virtio bus core",
    state: VirtioMod,
    init: virtio_init,
}
