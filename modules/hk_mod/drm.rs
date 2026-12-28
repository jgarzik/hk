//! Safe Rust wrapper around the kernel's `#[repr(C)]` KMS DRM / `fbcon` ABI.

use alloc::boxed::Box;
use core::ffi::c_void;

use crate::drv_abi::{
    HK_DRM_PLANE_FB_CHANGED, HkDrmConfig, HkDrmDev, HkDrmFbInfo, HkDrmOps, HkDrmPlaneUpdate,
    hk_boot_fb_info, hk_drm_put, hk_drm_register, hk_drm_unregister,
};
pub use crate::drv_abi::{HkBootFbInfo, HkDrmRect as DrmRect, HkDrmSgEntry as DrmSgEntry};
use crate::err::{EINVAL, ENODEV, ModResult};
use crate::try_box;

/// Pixel format tags matching `kernel/module/exports/drm.rs`.
pub mod format {
    pub const XRGB8888: u32 = 0;
    pub const XBGR8888: u32 = 1;
    pub const RGB888: u32 = 2;
    pub const RGB565: u32 = 3;

    /// Bytes per pixel for a C-ABI pixel format tag, or `None` if unknown.
    pub const fn bytes_per_pixel(tag: u32) -> Option<u32> {
        match tag {
            XRGB8888 | XBGR8888 => Some(4),
            RGB888 => Some(3),
            RGB565 => Some(2),
            _ => None,
        }
    }
}

/// Borrowed framebuffer descriptor passed to [`DrmOps::fb_create`] and
/// [`DrmOps::plane_update`].
#[derive(Clone, Copy, Debug)]
pub struct DrmFbInfo<'a> {
    pub width: u32,
    pub height: u32,
    pub pitch: u32,
    pub format: u32,
    pub sg: &'a [DrmSgEntry],
}

/// Primary-plane commit descriptor passed to [`DrmOps::plane_update`].
#[derive(Clone, Copy, Debug)]
pub struct DrmPlaneUpdate<'a> {
    pub crtc_idx: u32,
    pub fb: DrmFbInfo<'a>,
    pub fb_priv: u64,
    pub src: DrmRect,
    pub damage: DrmRect,
    pub fb_changed: bool,
}

/// Query the firmware boot framebuffer descriptor (`BOOT_FRAMEBUFFER`), if any.
pub fn boot_fb_info() -> Option<HkBootFbInfo> {
    let mut info = HkBootFbInfo::default();
    // SAFETY: `info` is valid writable memory for `HkBootFbInfo`.
    let rc = unsafe { hk_boot_fb_info(&raw mut info) };
    (rc == 0).then_some(info)
}

/// KMS hardware callbacks implemented by a loadable 2D DRM/KMS `.ko` driver.
///
/// All methods run in sleepable thread context serialized by the kernel DRM
/// mutex and are synchronously detached by [`DrmDev::unregister`] / `Drop`.
pub trait DrmOps: Send + Sync + 'static {
    /// Create optional driver-private state for a framebuffer, returning an
    /// opaque `fb_priv` token. Backing pages in `fb.sg` remain pinned until
    /// after [`DrmOps::fb_destroy`] returns.
    fn fb_create(&self, _fb: &DrmFbInfo<'_>) -> ModResult<u64> {
        Ok(0)
    }

    /// Destroy driver-private state returned by [`DrmOps::fb_create`].
    fn fb_destroy(&self, _fb_priv: u64) {}

    /// Commit a primary-plane update on `update.crtc_idx`.
    fn plane_update(&self, update: &DrmPlaneUpdate<'_>) -> ModResult<()>;

    /// Disable CRTC `crtc_idx`.
    fn crtc_disable(&self, _crtc_idx: u32) -> ModResult<()> {
        Ok(())
    }
}

/// Owned handle to a registered kernel DRM/fbcon device (`/dev/dri/cardN`).
pub struct DrmDev {
    raw: *mut HkDrmDev,
    minor: u32,
}

// SAFETY: `HkDrmDev` is thread-safe and synchronized inside `kernel/gfx/core.rs`.
unsafe impl Send for DrmDev {}
// SAFETY: `HkDrmDev` is thread-safe and synchronized inside `kernel/gfx/core.rs`.
unsafe impl Sync for DrmDev {}

impl DrmDev {
    /// Register a 2D DRM/KMS device (and optionally take over `fbcon`).
    #[allow(clippy::too_many_arguments)]
    pub fn register<T: DrmOps>(
        name: &str,
        desc: &str,
        width: u32,
        height: u32,
        format: u32,
        refresh_hz: u32,
        attach_fbcon: bool,
        ops: T,
    ) -> ModResult<Self> {
        /// # Safety
        /// `fb` must be a valid `HkDrmFbInfo` whose `fb.sg[..fb.sg_len]` slice
        /// remains valid and immutable for at least the lifetime of `fb`.
        unsafe fn fb_from_raw(fb: &HkDrmFbInfo) -> DrmFbInfo<'_> {
            let sg = if fb.sg.is_null() || fb.sg_len == 0 {
                &[]
            } else {
                // SAFETY: caller contract.
                unsafe { core::slice::from_raw_parts(fb.sg, fb.sg_len) }
            };
            DrmFbInfo {
                width: fb.width,
                height: fb.height,
                pitch: fb.pitch,
                format: fb.format,
                sg,
            }
        }

        /// # Safety
        /// `ctx` must be a live `*mut T` from `Box::into_raw`; `fb` readable,
        /// `out_priv` writable.
        unsafe extern "C" fn tramp_fb_create<T: DrmOps>(
            ctx: *mut c_void,
            fb: *const HkDrmFbInfo,
            out_priv: *mut u64,
        ) -> i32 {
            if ctx.is_null() || fb.is_null() || out_priv.is_null() {
                return EINVAL;
            }
            // SAFETY: caller contract.
            let t = unsafe { &*ctx.cast::<T>() };
            // SAFETY: `fb` is non-null and readable per caller contract.
            let raw_fb = unsafe { &*fb };
            // SAFETY: `raw_fb.sg[..raw_fb.sg_len]` is readable per caller contract.
            let info = unsafe { fb_from_raw(raw_fb) };
            match t.fb_create(&info) {
                Ok(priv_val) => {
                    // SAFETY: `out_priv` is non-null and writable per caller contract.
                    unsafe { *out_priv = priv_val };
                    0
                }
                Err(e) => e,
            }
        }

        /// # Safety
        /// `ctx` must be a live `*mut T` from `Box::into_raw`.
        unsafe extern "C" fn tramp_fb_destroy<T: DrmOps>(ctx: *mut c_void, fb_priv: u64) {
            if ctx.is_null() {
                return;
            }
            // SAFETY: caller contract.
            let t = unsafe { &*ctx.cast::<T>() };
            t.fb_destroy(fb_priv);
        }

        /// # Safety
        /// `ctx` must be a live `*mut T` from `Box::into_raw`; `update` and its
        /// embedded SG slice must be readable.
        unsafe extern "C" fn tramp_plane_update<T: DrmOps>(
            ctx: *mut c_void,
            update: *const HkDrmPlaneUpdate,
        ) -> i32 {
            if ctx.is_null() || update.is_null() {
                return EINVAL;
            }
            // SAFETY: caller contract.
            let t = unsafe { &*ctx.cast::<T>() };
            // SAFETY: `update` is non-null and readable per caller contract.
            let raw = unsafe { &*update };
            // SAFETY: `raw.fb.sg[..raw.fb.sg_len]` is readable per caller contract.
            let fb = unsafe { fb_from_raw(&raw.fb) };
            let upd = DrmPlaneUpdate {
                crtc_idx: raw.crtc_idx,
                fb,
                fb_priv: raw.fb_priv,
                src: raw.src,
                damage: raw.damage,
                fb_changed: (raw.flags & HK_DRM_PLANE_FB_CHANGED) != 0,
            };
            match t.plane_update(&upd) {
                Ok(()) => 0,
                Err(e) => e,
            }
        }

        /// # Safety
        /// `ctx` must be a live `*mut T` from `Box::into_raw`.
        unsafe extern "C" fn tramp_crtc_disable<T: DrmOps>(ctx: *mut c_void, crtc_idx: u32) -> i32 {
            if ctx.is_null() {
                return EINVAL;
            }
            // SAFETY: caller contract.
            let t = unsafe { &*ctx.cast::<T>() };
            match t.crtc_disable(crtc_idx) {
                Ok(()) => 0,
                Err(e) => e,
            }
        }

        /// # Safety
        /// `ctx` must be an owned `*mut T` from `Box::into_raw`; called once on detach.
        unsafe extern "C" fn tramp_drop<T: DrmOps>(ctx: *mut c_void) {
            if !ctx.is_null() {
                // SAFETY: matches `Box::into_raw`.
                drop(unsafe { Box::from_raw(ctx.cast::<T>()) });
            }
        }

        let boxed = try_box(ops)?;
        let cfg = HkDrmConfig {
            name: name.as_ptr(),
            name_len: name.len(),
            desc: desc.as_ptr(),
            desc_len: desc.len(),
            width,
            height,
            format,
            refresh_hz,
            attach_fbcon: u8::from(attach_fbcon),
            _pad: [0; 7],
        };
        let c_ops = HkDrmOps {
            ctx: Box::into_raw(boxed).cast::<c_void>(),
            fb_create: Some(tramp_fb_create::<T>),
            fb_destroy: Some(tramp_fb_destroy::<T>),
            plane_update: Some(tramp_plane_update::<T>),
            crtc_disable: Some(tramp_crtc_disable::<T>),
            drop_ctx: Some(tramp_drop::<T>),
        };
        let mut minor = 0u32;
        let mut err = 0i32;
        // SAFETY: `cfg`, `c_ops`, `minor`, and `err` are valid; kernel owns `c_ops.ctx`.
        let raw = unsafe {
            hk_drm_register(
                &raw const cfg,
                &raw const c_ops,
                &raw mut minor,
                &raw mut err,
            )
        };
        if raw.is_null() {
            return Err(if err != 0 { err } else { ENODEV });
        }
        Ok(Self { raw, minor })
    }

    /// Assigned `/dev/dri/cardN` minor number.
    #[inline]
    pub fn minor(&self) -> u32 {
        self.minor
    }

    /// Synchronously detach `fbcon`, `/dev/dri/cardN`, and all callbacks.
    pub fn unregister(&self) {
        if !self.raw.is_null() {
            // SAFETY: `self.raw` is live until `Drop`.
            unsafe { hk_drm_unregister(self.raw) };
        }
    }
}

impl Drop for DrmDev {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            // SAFETY: `self.raw` came from `hk_drm_register` and is freed once here.
            unsafe { hk_drm_put(self.raw) };
            self.raw = core::ptr::null_mut();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::format;

    #[test]
    fn drm_format_bpp() {
        assert_eq!(format::bytes_per_pixel(format::XRGB8888), Some(4));
        assert_eq!(format::bytes_per_pixel(format::XBGR8888), Some(4));
        assert_eq!(format::bytes_per_pixel(format::RGB888), Some(3));
        assert_eq!(format::bytes_per_pixel(format::RGB565), Some(2));
        assert_eq!(format::bytes_per_pixel(4), None);
    }
}
