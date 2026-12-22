//! Safe Rust wrapper around the kernel's `#[repr(C)]` 2D DRM / `fbcon` scanout ABI.

use alloc::boxed::Box;
use core::ffi::c_void;

use crate::drv_abi::{
    HkBootFbInfo, HkDrmConfig, HkDrmDev, HkDrmOps, HkDrmSgEntry, hk_boot_fb_info, hk_drm_put,
    hk_drm_register, hk_drm_unregister,
};
use crate::err::{ENODEV, ModResult};
use crate::try_box;

/// Pixel format tags matching `kernel/module/drv_exports/drm.rs`.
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

/// Query the firmware boot framebuffer descriptor (`BOOT_FRAMEBUFFER`), if any.
pub fn boot_fb_info() -> Option<HkBootFbInfo> {
    let mut info = HkBootFbInfo::default();
    // SAFETY: `info` is valid writable memory for `HkBootFbInfo`.
    let rc = unsafe { hk_boot_fb_info(&raw mut info) };
    (rc == 0).then_some(info)
}

/// Hardware callbacks implemented by a loadable 2D DRM/KMS `.ko` driver.
///
/// All methods run in sleepable thread context serialized by the kernel DRM
/// mutex and are synchronously detached by [`DrmDev::unregister`] / `Drop`.
pub trait DrmOps: Send + Sync + 'static {
    /// Create a host 2D resource (`resource_id >= 1`) and attach `sg` backing runs.
    fn create_resource(
        &self,
        resource_id: u32,
        width: u32,
        height: u32,
        format: u32,
        sg: &[HkDrmSgEntry],
    ) -> i32;

    /// Destroy a host 2D resource (`RESOURCE_UNREF`).
    fn destroy_resource(&self, resource_id: u32);

    /// Bind `resource_id` (`0` = disable) to `scanout_id` with rect `(x, y, w, h)`.
    fn set_scanout(&self, scanout_id: u32, resource_id: u32, x: u32, y: u32, w: u32, h: u32)
    -> i32;

    /// Transfer damaged region `(x, y, w, h)` of `resource_id` to host and flush.
    fn flush_2d(&self, resource_id: u32, x: u32, y: u32, w: u32, h: u32) -> i32;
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
        /// `ctx` must be a live `*mut T` from `Box::into_raw`; `sg[..sg_len]` valid.
        unsafe extern "C" fn tramp_create<T: DrmOps>(
            ctx: *mut c_void,
            resource_id: u32,
            width: u32,
            height: u32,
            format: u32,
            sg: *const HkDrmSgEntry,
            sg_len: usize,
        ) -> i32 {
            // SAFETY: caller contract.
            let t = unsafe { &*ctx.cast::<T>() };
            let slice = if sg.is_null() || sg_len == 0 {
                &[]
            } else {
                // SAFETY: caller contract.
                unsafe { core::slice::from_raw_parts(sg, sg_len) }
            };
            t.create_resource(resource_id, width, height, format, slice)
        }

        /// # Safety
        /// `ctx` must be a live `*mut T` from `Box::into_raw`.
        unsafe extern "C" fn tramp_destroy<T: DrmOps>(ctx: *mut c_void, resource_id: u32) {
            // SAFETY: caller contract.
            let t = unsafe { &*ctx.cast::<T>() };
            t.destroy_resource(resource_id);
        }

        /// # Safety
        /// `ctx` must be a live `*mut T` from `Box::into_raw`.
        unsafe extern "C" fn tramp_set_scanout<T: DrmOps>(
            ctx: *mut c_void,
            scanout_id: u32,
            resource_id: u32,
            x: u32,
            y: u32,
            w: u32,
            h: u32,
        ) -> i32 {
            // SAFETY: caller contract.
            let t = unsafe { &*ctx.cast::<T>() };
            t.set_scanout(scanout_id, resource_id, x, y, w, h)
        }

        /// # Safety
        /// `ctx` must be a live `*mut T` from `Box::into_raw`.
        unsafe extern "C" fn tramp_flush<T: DrmOps>(
            ctx: *mut c_void,
            resource_id: u32,
            x: u32,
            y: u32,
            w: u32,
            h: u32,
        ) -> i32 {
            // SAFETY: caller contract.
            let t = unsafe { &*ctx.cast::<T>() };
            t.flush_2d(resource_id, x, y, w, h)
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
            create_resource: Some(tramp_create::<T>),
            destroy_resource: Some(tramp_destroy::<T>),
            set_scanout: Some(tramp_set_scanout::<T>),
            flush_2d: Some(tramp_flush::<T>),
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
