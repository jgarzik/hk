//! Shared `#[repr(C)]` inter-module ABI and split-ring (`vring`) library for
//! loadable virtio modules (`virtio.ko`, `virtio_pci.ko`, `virtio_blk.ko`,
//! `virtio_net.ko`).
//!
//! All `hk_virtio_*` symbols are exported by `virtio.ko` via `__ksymtab` and
//! type-checked across module boundaries by `tools/genmodcrc.py`.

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

pub mod ring;

use alloc::boxed::Box;
use alloc::string::String;
#[cfg(not(test))]
use alloc::sync::Arc;
use core::ffi::c_void;
#[cfg(not(test))]
use core::mem::MaybeUninit;
use core::ops::{Deref, DerefMut};
use core::ptr::NonNull;

#[cfg(not(test))]
use hk_mod::dev::DeviceRef;
use hk_mod::dma::{IoMem, wmb};
use hk_mod::drv_abi::HkDevice;
#[cfg(not(test))]
use hk_mod::err::EINVAL;
use hk_mod::err::{ENODEV, ENOMEM, ModResult};
#[cfg(not(test))]
use hk_mod::try_arc;
use hk_mod::try_box;

pub use ring::{Desc, Layout, Sg, VqError, Vring, VringCb, set_chain};

/// Matches any vendor (`VIRTIO_DEV_ANY_ID`).
pub const VIRTIO_DEV_ANY_ID: u32 = !0;

/// Device status bits (virtio 1.2 section 2.1).
pub mod status {
    pub const ACKNOWLEDGE: u8 = 1;
    pub const DRIVER: u8 = 2;
    pub const DRIVER_OK: u8 = 4;
    pub const FEATURES_OK: u8 = 8;
    pub const NEEDS_RESET: u8 = 0x40;
    pub const FAILED: u8 = 0x80;
}

/// Device-independent feature bits (virtio 1.2 section 6).
pub mod feature {
    pub const RING_INDIRECT_DESC: u32 = 28;
    pub const RING_EVENT_IDX: u32 = 29;
    pub const VERSION_1: u32 = 32;
    pub const ACCESS_PLATFORM: u32 = 33;
}

/// Virtio device IDs (virtio 1.2 section 5).
pub mod id {
    pub const NET: u32 = 1;
    pub const BLOCK: u32 = 2;
    pub const GPU: u32 = 16;
    pub const INPUT: u32 = 18;
}

/// Transport feature bits a driver always accepts when offered.
pub const fn transport_features() -> u64 {
    (1 << feature::VERSION_1)
        | (1 << feature::ACCESS_PLATFORM)
        | (1 << feature::RING_INDIRECT_DESC)
        | (1 << feature::RING_EVENT_IDX)
}

/// Negotiate features supported by both device and driver; requires VERSION_1.
pub fn negotiate(device: u64, driver: u64) -> ModResult<u64> {
    let f = device & (driver | transport_features());
    if f & (1 << feature::VERSION_1) == 0 {
        return Err(ENODEV);
    }
    Ok(f)
}

// ============================================================================
// C-ABI types shared between virtio.ko, transports, and device drivers
// ============================================================================

/// Opaque virtio device handle owned/managed by `virtio.ko`.
#[repr(C)]
pub struct HkVirtioDev {
    _opaque: [u8; 0],
}

/// Opaque virtio driver registration returned by `hk_virtio_register_driver`.
#[repr(C)]
pub struct HkVirtioDrv {
    _opaque: [u8; 0],
}

/// One virtio device ID table entry (`struct virtio_device_id`).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HkVirtioId {
    pub device: u32,
    pub vendor: u32,
}

/// Descriptor for a single virtqueue's coherent DMA memory (returned to transport
/// on `del_vqs` to free after device reset).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct HkVqMem {
    pub cpu_addr: *mut u8,
    pub dma_addr: u64,
    pub size: usize,
    pub owner: usize,
}

/// Setup result for one split virtqueue returned by transport `setup_vq`.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct HkVirtqueueInfo {
    pub mem: HkVqMem,
    pub notify_mmio: *mut u8,
    pub num: u16,
    pub index: u16,
    pub indirect: bool,
    pub event_idx: bool,
    pub disable_cb: bool,
    pub _pad: u8,
}

/// Driver IRQ callbacks registered with a virtio transport (`VirtioIrq`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct HkVirtioIrqOps {
    pub ctx: *mut c_void,
    pub vq_interrupt: unsafe extern "C" fn(ctx: *mut c_void, has_vq: bool, vq: u16),
    pub config_changed: unsafe extern "C" fn(ctx: *mut c_void),
    pub drop_ctx: Option<unsafe extern "C" fn(ctx: *mut c_void)>,
}

/// Transport operations implemented by `virtio_pci.ko` (or future transports)
/// and handed to `virtio.ko` on `hk_virtio_register_device`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct HkVirtioTransportOps {
    pub ctx: *mut c_void,
    pub status: unsafe extern "C" fn(ctx: *mut c_void) -> u8,
    pub set_status: unsafe extern "C" fn(ctx: *mut c_void, status: u8),
    pub reset: unsafe extern "C" fn(ctx: *mut c_void) -> i32,
    pub device_features: unsafe extern "C" fn(ctx: *mut c_void) -> u64,
    pub finalize_features: unsafe extern "C" fn(ctx: *mut c_void, features: u64) -> i32,
    pub num_queues: unsafe extern "C" fn(ctx: *mut c_void) -> u16,
    pub config_generation: unsafe extern "C" fn(ctx: *mut c_void) -> u8,
    pub cfg_read: unsafe extern "C" fn(ctx: *mut c_void, off: u32, buf: *mut u8, len: usize),
    pub cfg_write: unsafe extern "C" fn(ctx: *mut c_void, off: u32, buf: *const u8, len: usize),
    pub alloc_vectors: unsafe extern "C" fn(
        ctx: *mut c_void,
        cpus: *const u32,
        nr_cpus: usize,
        msix_out: *mut bool,
    ) -> i32,
    pub msix_enabled: unsafe extern "C" fn(ctx: *mut c_void) -> bool,
    pub setup_vq: unsafe extern "C" fn(
        ctx: *mut c_void,
        index: u16,
        cb: bool,
        features: u64,
        out: *mut HkVirtqueueInfo,
    ) -> i32,
    pub del_vqs: unsafe extern "C" fn(ctx: *mut c_void, mems: *const HkVqMem, count: usize) -> i32,
    pub request_irq: unsafe extern "C" fn(
        ctx: *mut c_void,
        ops: *const HkVirtioIrqOps,
        irq_out: *mut u32,
    ) -> i32,
    pub free_irq: unsafe extern "C" fn(ctx: *mut c_void),
    pub irqs: unsafe extern "C" fn(ctx: *mut c_void) -> u64,
    pub bus_id: unsafe extern "C" fn(ctx: *mut c_void, buf: *mut u8, cap: usize) -> usize,
    pub dma_mask: unsafe extern "C" fn(ctx: *mut c_void) -> u64,
    pub drop_ctx: Option<unsafe extern "C" fn(ctx: *mut c_void)>,
}

/// Driver operations registered with `virtio.ko` by `virtio_blk.ko` / `virtio_net.ko`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct HkVirtioDriverOps {
    pub ctx: *mut c_void,
    pub features: u64,
    pub probe: unsafe extern "C" fn(
        ctx: *mut c_void,
        dev: *const HkDevice,
        vdev: *const HkVirtioDev,
        bound_out: *mut *mut c_void,
    ) -> i32,
    pub remove: Option<unsafe extern "C" fn(bound: *mut c_void)>,
    pub shutdown: Option<unsafe extern "C" fn(bound: *mut c_void)>,
    pub drop_bound: Option<unsafe extern "C" fn(bound: *mut c_void)>,
    pub drop_ctx: Option<unsafe extern "C" fn(ctx: *mut c_void)>,
}

#[doc(hidden)]
pub use hk_mod as __hk_mod;

/// Single-source C-ABI symbol table exported by `virtio.ko` (`__ksymtab`).
#[macro_export]
macro_rules! virtio_syms {
    ($($mode:tt)+) => {
        $crate::__hk_mod::__hk_abi::__hk_syms_expand! {
            $($mode)+;
            unsafe fn hk_virtio_register_device(
                parent: *const $crate::__hk_mod::drv_abi::HkDevice,
                device_id: u32,
                vendor_id: u32,
                ops: *const $crate::HkVirtioTransportOps,
                err_out: *mut i32,
            ) -> *mut $crate::HkVirtioDev;
            unsafe fn hk_virtio_unregister_device(vdev: *mut $crate::HkVirtioDev);
            unsafe fn hk_virtio_register_driver(
                name: *const u8,
                name_len: usize,
                mod_name: *const u8,
                mod_name_len: usize,
                ids: *const $crate::HkVirtioId,
                id_count: usize,
                owner: *const $crate::__hk_mod::drv_abi::HkModWeak,
                ops: *const $crate::HkVirtioDriverOps,
                err_out: *mut i32,
            ) -> *mut $crate::HkVirtioDrv;
            unsafe fn hk_virtio_unregister_driver(drv: *mut $crate::HkVirtioDrv);

            unsafe fn hk_virtio_dev_get(
                vdev: *const $crate::HkVirtioDev,
            ) -> *mut $crate::HkVirtioDev;
            unsafe fn hk_virtio_dev_put(vdev: *mut $crate::HkVirtioDev);
            unsafe fn hk_virtio_dev_id(vdev: *const $crate::HkVirtioDev) -> u32;
            unsafe fn hk_virtio_dev_vendor(vdev: *const $crate::HkVirtioDev) -> u32;
            unsafe fn hk_virtio_dev_bus_id(
                vdev: *const $crate::HkVirtioDev,
                buf: *mut u8,
                cap: usize,
            ) -> usize;
            unsafe fn hk_virtio_dev_dma_mask(vdev: *const $crate::HkVirtioDev) -> u64;
            unsafe fn hk_virtio_dev_features(vdev: *const $crate::HkVirtioDev) -> u64;
            unsafe fn hk_virtio_dev_status(vdev: *const $crate::HkVirtioDev) -> u8;
            unsafe fn hk_virtio_dev_reset(vdev: *const $crate::HkVirtioDev) -> i32;
            unsafe fn hk_virtio_dev_ready(vdev: *const $crate::HkVirtioDev);
            unsafe fn hk_virtio_dev_num_queues(vdev: *const $crate::HkVirtioDev) -> u16;
            unsafe fn hk_virtio_dev_config_generation(vdev: *const $crate::HkVirtioDev) -> u8;
            unsafe fn hk_virtio_dev_cfg_read(
                vdev: *const $crate::HkVirtioDev,
                off: u32,
                buf: *mut u8,
                len: usize,
            );
            unsafe fn hk_virtio_dev_cfg_write(
                vdev: *const $crate::HkVirtioDev,
                off: u32,
                buf: *const u8,
                len: usize,
            );
            unsafe fn hk_virtio_dev_alloc_vectors(
                vdev: *const $crate::HkVirtioDev,
                cpus: *const u32,
                nr_cpus: usize,
                msix_out: *mut bool,
            ) -> i32;
            unsafe fn hk_virtio_dev_msix(vdev: *const $crate::HkVirtioDev) -> bool;
            unsafe fn hk_virtio_dev_setup_vq(
                vdev: *const $crate::HkVirtioDev,
                index: u16,
                cb: bool,
                out: *mut $crate::HkVirtqueueInfo,
            ) -> i32;
            unsafe fn hk_virtio_dev_del_vqs(
                vdev: *const $crate::HkVirtioDev,
                mems: *const $crate::HkVqMem,
                count: usize,
            ) -> i32;
            unsafe fn hk_virtio_dev_request_irq(
                vdev: *const $crate::HkVirtioDev,
                ops: *const $crate::HkVirtioIrqOps,
                irq_out: *mut u32,
            ) -> i32;
            unsafe fn hk_virtio_dev_free_irq(vdev: *const $crate::HkVirtioDev);
            unsafe fn hk_virtio_dev_irqs(vdev: *const $crate::HkVirtioDev) -> u64;
        }
    };
}

#[cfg(not(test))]
virtio_syms!(@extern_imports);

// ============================================================================
// Safe Rust client wrappers for virtio device drivers (virtio_blk, virtio_net)
// ============================================================================

/// A split virtqueue in coherent DMA memory with direct MMIO doorbell.
///
/// Freed only via [`VirtioDevRef::del_vqs`] after resetting the device.
pub struct Virtqueue {
    ring: Vring,
    mem: HkVqMem,
    index: u16,
    notify: IoMem,
    indirect: bool,
}

// SAFETY: ring DMA memory is accessed under the driver's queue lock; doorbell is MMIO.
unsafe impl Send for Virtqueue {}
// SAFETY: same as Send.
unsafe impl Sync for Virtqueue {}

impl Virtqueue {
    /// Construct a `Virtqueue` from transport `setup_vq` output.
    ///
    /// # Safety
    /// `info.mem.cpu_addr` must point to zeroed coherent DMA memory sized for `info.num`,
    /// and `info.notify_mmio` must be a valid 2-byte aligned MMIO doorbell address.
    pub unsafe fn from_info(info: HkVirtqueueInfo) -> Option<Self> {
        let notify_ptr = NonNull::new(info.notify_mmio)?;
        // SAFETY: caller contract.
        let notify = unsafe { IoMem::new(notify_ptr, 2) };
        // SAFETY: caller contract.
        let mut ring = unsafe { Vring::new(info.mem.cpu_addr, info.num) };
        if info.event_idx {
            ring.set_event_idx();
        }
        if info.disable_cb {
            ring.disable_cb();
        }
        Some(Self {
            ring,
            mem: info.mem,
            index: info.index,
            notify,
            indirect: info.indirect,
        })
    }

    pub fn indirect(&self) -> bool {
        self.indirect
    }

    pub fn mem(&self) -> HkVqMem {
        self.mem
    }

    /// Notify the device of new buffers if needed (`virtqueue_kick`).
    pub fn kick(&mut self) {
        if self.ring.needs_notify() {
            wmb();
            self.notify.write16(0, self.index.to_le());
        }
    }
}

impl Deref for Virtqueue {
    type Target = Vring;
    fn deref(&self) -> &Vring {
        &self.ring
    }
}

impl DerefMut for Virtqueue {
    fn deref_mut(&mut self) -> &mut Vring {
        &mut self.ring
    }
}

/// Safe trait for virtio driver interrupt callbacks (IRQ context: lock-free only).
pub trait VirtioIrq: Send + Sync + 'static {
    fn vq_interrupt(&self, vq: Option<u16>);
    fn config_changed(&self);
}

#[cfg(not(test))]
/// Owned reference to a `virtio.ko` device (`Arc<VirtioDevCore>`).
pub struct VirtioDevRef {
    raw: *mut HkVirtioDev,
}

#[cfg(not(test))]
// SAFETY: `HkVirtioDev` wraps an `Arc<VirtioDevCore>` synchronized inside `virtio.ko`.
unsafe impl Send for VirtioDevRef {}
#[cfg(not(test))]
// SAFETY: same as Send.
unsafe impl Sync for VirtioDevRef {}

#[cfg(not(test))]
impl Clone for VirtioDevRef {
    fn clone(&self) -> Self {
        // SAFETY: `self.raw` is a live `HkVirtioDev`.
        let raw = unsafe { hk_virtio_dev_get(self.raw) };
        Self { raw }
    }
}

#[cfg(not(test))]
impl Drop for VirtioDevRef {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            // SAFETY: `self.raw` holds a refcount from `hk_virtio_dev_get`.
            unsafe { hk_virtio_dev_put(self.raw) };
        }
    }
}

#[cfg(not(test))]
impl VirtioDevRef {
    /// Clone a strong reference from a borrowed `*const HkVirtioDev` (e.g. in `probe`).
    ///
    /// # Safety
    /// `raw` must point to a live `HkVirtioDev`.
    pub unsafe fn from_borrowed_raw(raw: *const HkVirtioDev) -> Option<Self> {
        if raw.is_null() {
            return None;
        }
        // SAFETY: caller contract.
        let owned = unsafe { hk_virtio_dev_get(raw) };
        (!owned.is_null()).then_some(Self { raw: owned })
    }

    pub fn id(&self) -> u32 {
        // SAFETY: `self.raw` is live.
        unsafe { hk_virtio_dev_id(self.raw) }
    }

    pub fn vendor(&self) -> u32 {
        // SAFETY: `self.raw` is live.
        unsafe { hk_virtio_dev_vendor(self.raw) }
    }

    pub fn bus_id(&self) -> String {
        let mut buf = [0u8; 32];
        // SAFETY: `self.raw` is live; `buf` is writable.
        let len = unsafe { hk_virtio_dev_bus_id(self.raw, buf.as_mut_ptr(), buf.len()) };
        let n = len.min(buf.len());
        String::from(core::str::from_utf8(&buf[..n]).unwrap_or(""))
    }

    /// Sleeps (the transport's lock): for probe, not for a hot path
    pub fn dma_mask(&self) -> u64 {
        // SAFETY: `self.raw` is live.
        unsafe { hk_virtio_dev_dma_mask(self.raw) }
    }

    pub fn features(&self) -> u64 {
        // SAFETY: `self.raw` is live.
        unsafe { hk_virtio_dev_features(self.raw) }
    }

    pub fn has_feature(&self, bit: u32) -> bool {
        self.features() & (1 << bit) != 0
    }

    pub fn status(&self) -> u8 {
        // SAFETY: `self.raw` is live.
        unsafe { hk_virtio_dev_status(self.raw) }
    }

    pub fn reset(&self) -> ModResult<()> {
        // SAFETY: `self.raw` is live.
        hk_mod::err::check(unsafe { hk_virtio_dev_reset(self.raw) })
    }

    pub fn ready(&self) {
        // SAFETY: `self.raw` is live.
        unsafe { hk_virtio_dev_ready(self.raw) };
    }

    pub fn num_queues(&self) -> u16 {
        // SAFETY: `self.raw` is live.
        unsafe { hk_virtio_dev_num_queues(self.raw) }
    }

    pub fn read_config<T>(&self, f: impl Fn(&Self) -> T) -> T {
        loop {
            // SAFETY: `self.raw` is live.
            let g = unsafe { hk_virtio_dev_config_generation(self.raw) };
            let v = f(self);
            // SAFETY: `self.raw` is live.
            if unsafe { hk_virtio_dev_config_generation(self.raw) } == g {
                return v;
            }
        }
    }

    pub fn cfg8(&self, off: u32) -> u8 {
        let mut b = [0u8; 1];
        // SAFETY: `self.raw` is live; `b` is writable.
        unsafe { hk_virtio_dev_cfg_read(self.raw, off, b.as_mut_ptr(), 1) };
        b[0]
    }

    pub fn cfg16(&self, off: u32) -> u16 {
        let mut b = [0u8; 2];
        // SAFETY: `self.raw` is live; `b` is writable.
        unsafe { hk_virtio_dev_cfg_read(self.raw, off, b.as_mut_ptr(), 2) };
        u16::from_le_bytes(b)
    }

    pub fn cfg32(&self, off: u32) -> u32 {
        let mut b = [0u8; 4];
        // SAFETY: `self.raw` is live; `b` is writable.
        unsafe { hk_virtio_dev_cfg_read(self.raw, off, b.as_mut_ptr(), 4) };
        u32::from_le_bytes(b)
    }

    pub fn cfg64(&self, off: u32) -> u64 {
        u64::from(self.cfg32(off)) | (u64::from(self.cfg32(off.saturating_add(4))) << 32)
    }

    pub fn cfg_read_bytes(&self, off: u32, dst: &mut [u8]) {
        if !dst.is_empty() {
            // SAFETY: `self.raw` is live; `dst` is writable.
            unsafe { hk_virtio_dev_cfg_read(self.raw, off, dst.as_mut_ptr(), dst.len()) };
        }
    }

    pub fn cfg_write8(&self, off: u32, val: u8) {
        // SAFETY: `self.raw` is live; `&val` is readable for 1 byte.
        unsafe { hk_virtio_dev_cfg_write(self.raw, off, &raw const val, 1) };
    }

    pub fn alloc_vectors(&self, cpus: &[u32]) -> ModResult<bool> {
        let mut msix = false;
        // SAFETY: `self.raw` is live; `cpus` is readable; `msix` is writable.
        let rc = unsafe {
            hk_virtio_dev_alloc_vectors(self.raw, cpus.as_ptr(), cpus.len(), &raw mut msix)
        };
        hk_mod::err::check(rc)?;
        Ok(msix)
    }

    pub fn msix(&self) -> bool {
        // SAFETY: `self.raw` is live.
        unsafe { hk_virtio_dev_msix(self.raw) }
    }

    pub fn setup_vq(&self, index: u16) -> ModResult<Virtqueue> {
        self.setup_vq_cb(index, true)
    }

    pub fn setup_poll_vq(&self, index: u16) -> ModResult<Virtqueue> {
        self.setup_vq_cb(index, false)
    }

    fn setup_vq_cb(&self, index: u16, cb: bool) -> ModResult<Virtqueue> {
        let mut info = HkVirtqueueInfo {
            mem: HkVqMem {
                cpu_addr: core::ptr::null_mut(),
                dma_addr: 0,
                size: 0,
                owner: 0,
            },
            notify_mmio: core::ptr::null_mut(),
            num: 0,
            index: 0,
            indirect: false,
            event_idx: false,
            disable_cb: false,
            _pad: 0,
        };
        // SAFETY: `self.raw` is live; `info` is writable.
        let rc = unsafe { hk_virtio_dev_setup_vq(self.raw, index, cb, &raw mut info) };
        hk_mod::err::check(rc)?;
        // SAFETY: transport initialized `info` on success.
        unsafe { Virtqueue::from_info(info) }.ok_or(ENODEV)
    }

    #[inline(never)]
    pub fn del_vqs(&self, vqs: impl IntoIterator<Item = Virtqueue>) -> ModResult<()> {
        // Small stack chunk (256 B) so OOM teardown paths never heap-allocate
        // or bloat caller probe/drop frames.
        const CHUNK: usize = 8;
        let mut buf = [core::mem::MaybeUninit::<HkVqMem>::uninit(); CHUNK];
        let mut n = 0usize;
        let mut first_err: i32 = 0;
        let mut flushed = false;
        for vq in vqs {
            buf[n].write(vq.mem());
            n += 1;
            if n == CHUNK {
                // SAFETY: `buf[..n]` is initialized; `self.raw` is live.
                let rc = unsafe { hk_virtio_dev_del_vqs(self.raw, buf.as_ptr().cast(), n) };
                if first_err == 0 && rc != 0 {
                    first_err = rc;
                }
                n = 0;
                flushed = true;
            }
        }
        if n > 0 || !flushed {
            // SAFETY: `buf[..n]` is initialized; `self.raw` is live.
            let rc = unsafe { hk_virtio_dev_del_vqs(self.raw, buf.as_ptr().cast(), n) };
            if first_err == 0 && rc != 0 {
                first_err = rc;
            }
        }
        hk_mod::err::check(first_err)
    }

    pub fn request_irq<T: VirtioIrq>(&self, cb: T) -> ModResult<u32> {
        /// # Safety
        /// Invoked in IRQ context with `ctx` from `Box::into_raw(T)`.
        unsafe extern "C" fn on_vq<T: VirtioIrq>(ctx: *mut c_void, has_vq: bool, vq: u16) {
            // SAFETY: `ctx` points to live `T`.
            unsafe { &*ctx.cast::<T>() }.vq_interrupt(has_vq.then_some(vq));
        }
        /// # Safety
        /// Invoked in IRQ context with `ctx` from `Box::into_raw(T)`.
        unsafe extern "C" fn on_cfg<T: VirtioIrq>(ctx: *mut c_void) {
            // SAFETY: `ctx` points to live `T`.
            unsafe { &*ctx.cast::<T>() }.config_changed();
        }
        /// # Safety
        /// Invoked once on `free_irq` or `request_irq` failure.
        unsafe extern "C" fn drop_cb<T: VirtioIrq>(ctx: *mut c_void) {
            if !ctx.is_null() {
                // SAFETY: `ctx` came from `Box::into_raw` below.
                unsafe { drop(Box::from_raw(ctx.cast::<T>())) };
            }
        }
        let boxed = try_box(cb)?;
        let ops = HkVirtioIrqOps {
            ctx: Box::into_raw(boxed).cast::<c_void>(),
            vq_interrupt: on_vq::<T>,
            config_changed: on_cfg::<T>,
            drop_ctx: Some(drop_cb::<T>),
        };
        let mut irq = 0u32;
        // SAFETY: `self.raw` is live; `ops` callbacks match `T` (dropped on error by transport).
        let rc = unsafe { hk_virtio_dev_request_irq(self.raw, &raw const ops, &raw mut irq) };
        hk_mod::err::check(rc)?;
        Ok(irq)
    }

    pub fn free_irq(&self) {
        // SAFETY: `self.raw` is live.
        unsafe { hk_virtio_dev_free_irq(self.raw) };
    }

    pub fn irqs(&self) -> u64 {
        // SAFETY: `self.raw` is live.
        unsafe { hk_virtio_dev_irqs(self.raw) }
    }
}

#[cfg(not(test))]
/// Safe virtio device driver callbacks implemented by loadable virtio `.ko`
/// drivers (`virtio_blk`, `virtio_net`, `virtio_input`, `virtio_gpu`).
pub trait VirtioDriverOps: Send + Sync + 'static {
    /// Per-device bound state returned by [`probe`](Self::probe).
    type Bound: Send + Sync + 'static;

    /// Driver feature bitmask offered during virtio feature negotiation.
    fn features(&self) -> u64 {
        0
    }

    /// Probe a matching virtio device and return its bound state.
    fn probe(&self, dev: &DeviceRef, vdev: &VirtioDevRef) -> ModResult<Self::Bound>;

    /// Unbind / remove a bound virtio device (called before `Self::Bound` drops).
    fn remove(&self, _bound: &Self::Bound) {}

    /// Quiesce a bound virtio device on system power-off or reboot.
    fn shutdown(&self, _bound: &Self::Bound) {}
}

#[cfg(not(test))]
/// Registered virtio driver handle; unregisters on `Drop`.
pub struct VirtioDriverReg {
    raw: *mut HkVirtioDrv,
}

#[cfg(not(test))]
// SAFETY: `HkVirtioDrv` points to a kernel-registered virtio `Driver`.
unsafe impl Send for VirtioDriverReg {}
#[cfg(not(test))]
// SAFETY: same as Send.
unsafe impl Sync for VirtioDriverReg {}

#[cfg(not(test))]
impl VirtioDriverReg {
    /// Register a virtio driver on `virtio.ko`'s `"virtio"` bus backed by safe
    /// [`VirtioDriverOps`].
    pub fn register<D: VirtioDriverOps>(
        name: &str,
        mod_name: &str,
        ids: &[HkVirtioId],
        owner: Option<&hk_mod::sync::ModuleOwner>,
        driver: D,
    ) -> ModResult<Self> {
        struct BoundWrap<D: VirtioDriverOps> {
            drv: Arc<D>,
            bound: D::Bound,
        }

        /// # Safety
        /// Invoked by `virtio.ko` with `ctx` from `Arc::into_raw(D)`, live `dev`
        /// and `vdev_raw`, and writable `bound_out`.
        unsafe extern "C" fn tramp_probe<D: VirtioDriverOps>(
            ctx: *mut c_void,
            dev: *const HkDevice,
            vdev_raw: *const HkVirtioDev,
            bound_out: *mut *mut c_void,
        ) -> i32 {
            if dev.is_null() || vdev_raw.is_null() || bound_out.is_null() {
                return EINVAL;
            }
            // Pre-allocate the bound box before invoking `probe` so OOM here
            // never leaves a live probed device to roll back.
            let slot = match try_box(MaybeUninit::<BoundWrap<D>>::uninit()) {
                Ok(s) => s,
                Err(e) => return e,
            };
            // SAFETY: `dev` is a live `Arc<Device>` for the duration of `probe`.
            let Some(dev_ref) = (unsafe { DeviceRef::from_borrowed_raw(dev) }) else {
                return ENODEV;
            };
            // SAFETY: `vdev_raw` is a live `HkVirtioDev` for the duration of `probe`.
            let Some(vdev) = (unsafe { VirtioDevRef::from_borrowed_raw(vdev_raw) }) else {
                return ENODEV;
            };
            // SAFETY: `ctx` is an `Arc<D>` owned by `VirtioDriverCtx`; borrow without altering refcount.
            let drv = core::mem::ManuallyDrop::new(unsafe { Arc::from_raw(ctx.cast::<D>()) });
            match drv.probe(&dev_ref, &vdev) {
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
        unsafe extern "C" fn tramp_remove<D: VirtioDriverOps>(bound: *mut c_void) {
            if !bound.is_null() {
                // SAFETY: `bound` points to live `BoundWrap<D>`.
                let w = unsafe { &*bound.cast::<BoundWrap<D>>() };
                w.drv.remove(&w.bound);
            }
        }

        /// # Safety
        /// `bound` is null or a live `Box<BoundWrap<D>>` from `tramp_probe`.
        unsafe extern "C" fn tramp_shutdown<D: VirtioDriverOps>(bound: *mut c_void) {
            if !bound.is_null() {
                // SAFETY: `bound` points to live `BoundWrap<D>`.
                let w = unsafe { &*bound.cast::<BoundWrap<D>>() };
                w.drv.shutdown(&w.bound);
            }
        }

        /// # Safety
        /// `bound` is null or an owned `Box<BoundWrap<D>>` from `tramp_probe`; called once.
        unsafe extern "C" fn tramp_drop_bound<D: VirtioDriverOps>(bound: *mut c_void) {
            if !bound.is_null() {
                // SAFETY: matches `Box::into_raw` in `tramp_probe`.
                unsafe { drop(Box::from_raw(bound.cast::<BoundWrap<D>>())) };
            }
        }

        /// # Safety
        /// `ctx` is null or an owned `Arc<D>` from `Arc::into_raw`; called once.
        unsafe extern "C" fn tramp_drop_ctx<D: VirtioDriverOps>(ctx: *mut c_void) {
            if !ctx.is_null() {
                // SAFETY: matches `Arc::into_raw` below.
                unsafe { drop(Arc::from_raw(ctx.cast::<D>())) };
            }
        }

        let features = driver.features();
        let drv_arc = try_arc(driver)?;
        let ops = HkVirtioDriverOps {
            ctx: Arc::into_raw(drv_arc).cast_mut().cast::<c_void>(),
            features,
            probe: tramp_probe::<D>,
            remove: Some(tramp_remove::<D>),
            shutdown: Some(tramp_shutdown::<D>),
            drop_bound: Some(tramp_drop_bound::<D>),
            drop_ctx: Some(tramp_drop_ctx::<D>),
        };
        let owner_ptr = owner.map_or(core::ptr::null(), hk_mod::sync::ModuleOwner::as_ptr);
        let mut err = ENOMEM;
        // SAFETY: `ops` callbacks match `D` and `BoundWrap<D>`; `owner_ptr` is
        // null or live; `virtio.ko` invokes `drop_ctx` unconditionally on error.
        let raw = unsafe {
            hk_virtio_register_driver(
                name.as_ptr(),
                name.len(),
                mod_name.as_ptr(),
                mod_name.len(),
                ids.as_ptr(),
                ids.len(),
                owner_ptr,
                &raw const ops,
                &raw mut err,
            )
        };
        if raw.is_null() {
            return Err(err);
        }
        Ok(Self { raw })
    }
}

#[cfg(not(test))]
impl Drop for VirtioDriverReg {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            // SAFETY: `self.raw` came from `hk_virtio_register_driver`.
            unsafe { hk_virtio_unregister_driver(self.raw) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::{offset_of, size_of};

    #[test]
    fn negotiation_requires_version_1() {
        let v1 = 1u64 << feature::VERSION_1;
        let ap = 1u64 << feature::ACCESS_PLATFORM;
        let mac = 1u64 << 5;
        assert!(negotiate(mac, mac).is_err());
        assert_eq!(negotiate(v1 | mac | (1 << 15), mac).unwrap(), v1 | mac);
        assert_eq!(negotiate(v1 | ap, 0).unwrap(), v1 | ap);
        assert_eq!(negotiate(v1, mac).unwrap(), v1);
    }

    #[test]
    fn virtio_abi_layouts() {
        assert_eq!(size_of::<HkVirtioId>(), 8);
        assert_eq!(size_of::<HkVqMem>(), 32);
        assert_eq!(size_of::<HkVirtqueueInfo>(), 48);
        assert_eq!(offset_of!(HkVirtqueueInfo, num), 40);
        assert_eq!(size_of::<HkVirtioIrqOps>(), 32);
        assert_eq!(size_of::<HkVirtioDriverOps>(), 56);
    }
}
