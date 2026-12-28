//! 2D DRM / fbcon scanout C-ABI adapter (`kernel/module/exports/drm.rs`).
//!
//! Bridges the `#[repr(C)]` `HkDrmConfig` / `HkDrmOps` module ABI to the
//! ABI-independent DRM/KMS core in [`crate::gfx::core`].

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use crate::export_symbol;
use crate::gfx::fb::{PixelFormat, get_boot_framebuffer};
use crate::gfx::{DrmConfig, DrmRegistration, DrmSgEntry, ScanoutOps, register_drm_device};
use crate::util::error::KernelError;
use crate::util::kalloc::{try_arc, try_box};

use super::super::drv_abi;
use super::set_err;

// Pixel format C-ABI conversion

/// Convert C-ABI pixel format tag (`0..=3`) to [`PixelFormat`].
fn pixel_format_from_abi(tag: u32) -> Option<PixelFormat> {
    match tag {
        0 => Some(PixelFormat::Xrgb8888),
        1 => Some(PixelFormat::Xbgr8888),
        2 => Some(PixelFormat::Rgb888),
        3 => Some(PixelFormat::Rgb565),
        _ => None,
    }
}

/// Convert [`PixelFormat`] to its C-ABI pixel format tag (`0..=3`).
const fn pixel_format_to_abi(fmt: PixelFormat) -> u32 {
    match fmt {
        PixelFormat::Xrgb8888 => 0,
        PixelFormat::Xbgr8888 => 1,
        PixelFormat::Rgb888 => 2,
        PixelFormat::Rgb565 => 3,
    }
}

// `ScanoutOps` FFI adapter for `HkDrmOps`

/// Safe [`ScanoutOps`] adapter wrapping raw `.ko` [`drv_abi::HkDrmOps`] callbacks.
///
/// Owns `ops.ctx` unconditionally and invokes `ops.drop_ctx` in [`Drop`] after
/// [`DrmCore`](crate::gfx::DrmCore) has detached all callbacks.
struct ModScanout {
    ops: drv_abi::HkDrmOps,
}

// SAFETY: `ops.ctx` is thread-safe per the `HkDrmOps` module contract and
// serialized by `DrmCore.state` across all callbacks.
unsafe impl Send for ModScanout {}
// SAFETY: `ops.ctx` is thread-safe per the `HkDrmOps` module contract and
// serialized by `DrmCore.state` across all callbacks.
unsafe impl Sync for ModScanout {}

impl Drop for ModScanout {
    fn drop(&mut self) {
        if let Some(f) = self.ops.drop_ctx {
            // SAFETY: `ModScanout` owns `ops.ctx` and drops only after all
            // callbacks have ceased.
            unsafe { f(self.ops.ctx) };
        }
    }
}

fn scanout_rc(rc: i32, fallback: KernelError) -> Result<(), KernelError> {
    if rc == 0 {
        Ok(())
    } else {
        Err(KernelError::from_errno(rc.saturating_neg()).unwrap_or(fallback))
    }
}

impl ScanoutOps for ModScanout {
    fn create_resource(
        &self,
        resource_id: u32,
        width: u32,
        height: u32,
        format: PixelFormat,
        sg: &[DrmSgEntry],
    ) -> Result<(), KernelError> {
        let Some(f) = self.ops.create_resource else {
            return Ok(());
        };
        let mut abi_sg = Vec::new();
        abi_sg
            .try_reserve_exact(sg.len())
            .map_err(|_| KernelError::OutOfMemory)?;
        for run in sg {
            abi_sg.push(drv_abi::HkDrmSgEntry {
                addr: run.phys_addr,
                len: run.len,
                _pad: 0,
            });
        }
        let fmt = pixel_format_to_abi(format);
        // SAFETY: `self.ops` is live while `ModScanout` is owned by `DrmCore`;
        // `abi_sg` is valid for `abi_sg.len()` entries for the duration of `f`.
        let rc = unsafe {
            f(
                self.ops.ctx,
                resource_id,
                width,
                height,
                fmt,
                abi_sg.as_ptr(),
                abi_sg.len(),
            )
        };
        scanout_rc(rc, KernelError::OutOfMemory)
    }

    fn destroy_resource(&self, resource_id: u32) {
        if resource_id == 0 {
            return;
        }
        if let Some(f) = self.ops.destroy_resource {
            // SAFETY: `self.ops` is live under `DrmCore.state`.
            unsafe { f(self.ops.ctx, resource_id) };
        }
    }

    fn set_scanout(
        &self,
        scanout_id: u32,
        resource_id: u32,
        x: u32,
        y: u32,
        w: u32,
        h: u32,
    ) -> Result<(), KernelError> {
        let Some(f) = self.ops.set_scanout else {
            return Ok(());
        };
        // SAFETY: `self.ops` is live under `DrmCore.state`.
        let rc = unsafe { f(self.ops.ctx, scanout_id, resource_id, x, y, w, h) };
        scanout_rc(rc, KernelError::InvalidArgument)
    }

    fn flush_2d(
        &self,
        resource_id: u32,
        x: u32,
        y: u32,
        w: u32,
        h: u32,
    ) -> Result<(), KernelError> {
        if resource_id == 0 || w == 0 || h == 0 {
            return Ok(());
        }
        let Some(f) = self.ops.flush_2d else {
            return Ok(());
        };
        // SAFETY: `self.ops` is live under `DrmCore.state`.
        let rc = unsafe { f(self.ops.ctx, resource_id, x, y, w, h) };
        scanout_rc(rc, KernelError::InvalidArgument)
    }
}

/// Parse a module config string `(ptr, len)` with `fallback` when empty/null/non-UTF-8.
///
/// # Safety
/// If `ptr` is non-null and `len > 0`, `ptr` must point to `len` readable bytes.
unsafe fn parse_cfg_str(ptr: *const u8, len: usize, fallback: &str) -> String {
    if ptr.is_null() || len == 0 {
        return String::from(fallback);
    }
    // SAFETY: caller contract.
    let slice = unsafe { core::slice::from_raw_parts(ptr, len) };
    String::from(core::str::from_utf8(slice).unwrap_or("mod-drm"))
}

// Exported C-ABI symbols

/// Query the firmware boot framebuffer descriptor (`BOOT_FRAMEBUFFER`), if any.
///
/// Writes the descriptor into `out` and returns `0` when present, `-ENODEV`
/// when no firmware framebuffer exists, or `-EINVAL` if `out` is null.
///
/// # Safety
/// `out` must be null or point to a valid writable `HkBootFbInfo`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_boot_fb_info(out: *mut drv_abi::HkBootFbInfo) -> i32 {
    if out.is_null() {
        return KernelError::InvalidArgument.to_errno_neg();
    }
    let Some(fb) = get_boot_framebuffer() else {
        return KernelError::NoDevice.to_errno_neg();
    };
    let info = drv_abi::HkBootFbInfo {
        phys_addr: fb.phys_addr,
        size: fb.size,
        width: fb.width,
        height: fb.height,
        pitch: fb.pitch,
        format: pixel_format_to_abi(fb.format),
    };
    // SAFETY: `out` is non-null and writable per caller contract.
    unsafe { *out = info };
    0
}
export_symbol!(hk_boot_fb_info);

/// Register a loadable 2D DRM/KMS device (and optionally take over `fbcon`).
///
/// Unconditionally takes ownership of `ops.ctx` (calling `ops.drop_ctx` on
/// error as well as on `hk_drm_unregister` / `hk_drm_put`).
///
/// # Safety
/// `cfg` and `ops` must be valid readable pointers; `out_minor` and `err_out`
/// may be null or writable. Must be called in sleepable thread context.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_drm_register(
    cfg: *const drv_abi::HkDrmConfig,
    ops: *const drv_abi::HkDrmOps,
    out_minor: *mut u32,
    err_out: *mut i32,
) -> *mut drv_abi::HkDrmDev {
    if ops.is_null() {
        // SAFETY: `err_out` is null or writable (the caller's contract)
        unsafe { set_err(err_out, KernelError::InvalidArgument) };
        return core::ptr::null_mut();
    }
    // Wrap `ops` immediately in `ModScanout` so any early error automatically
    // invokes `ops.drop_ctx` via `Drop`.
    let scanout = ModScanout {
        // SAFETY: caller guarantees `ops` is readable and transfers `ops.ctx` ownership.
        ops: unsafe { *ops },
    };

    if cfg.is_null() {
        // SAFETY: `err_out` is null or writable (the caller's contract)
        unsafe { set_err(err_out, KernelError::InvalidArgument) };
        return core::ptr::null_mut();
    }
    // SAFETY: caller guarantees `cfg` is readable.
    let c = unsafe { *cfg };

    let Some(format) = pixel_format_from_abi(c.format) else {
        // SAFETY: `err_out` is null or writable (the caller's contract)
        unsafe { set_err(err_out, KernelError::InvalidArgument) };
        return core::ptr::null_mut();
    };

    // SAFETY: caller guarantees `c.name[..c.name_len]` and `c.desc[..c.desc_len]` are readable.
    let name = unsafe { parse_cfg_str(c.name, c.name_len, "mod-drm") };
    // SAFETY: caller guarantees `c.desc[..c.desc_len]` is readable.
    let desc = unsafe { parse_cfg_str(c.desc, c.desc_len, &name) };

    let drm_cfg = DrmConfig::single_head(
        name,
        desc,
        c.width,
        c.height,
        format,
        c.refresh_hz,
        c.attach_fbcon != 0,
    );

    let scanout_arc: Arc<dyn ScanoutOps> = match try_arc(scanout) {
        Ok(a) => a,
        Err(e) => {
            // SAFETY: `err_out` is null or writable (the caller's contract)
            unsafe { set_err(err_out, e) };
            return core::ptr::null_mut();
        }
    };

    let reg = match register_drm_device(drm_cfg, scanout_arc) {
        Ok(r) => r,
        Err(e) => {
            // SAFETY: `err_out` is null or writable (the caller's contract)
            unsafe { set_err(err_out, e) };
            return core::ptr::null_mut();
        }
    };

    let minor = reg.minor();
    let handle = match try_box(reg) {
        Ok(h) => h,
        Err(e) => {
            // `reg` drops here and automatically unregisters `/dev/dri/cardN` & `fbcon`.
            // SAFETY: `err_out` is null or writable (the caller's contract)
            unsafe { set_err(err_out, e) };
            return core::ptr::null_mut();
        }
    };

    if !out_minor.is_null() {
        // SAFETY: `out_minor` is writable per caller contract.
        unsafe { *out_minor = minor };
    }
    Box::into_raw(handle).cast::<drv_abi::HkDrmDev>()
}
export_symbol!(hk_drm_register);

/// Synchronously detach `fbcon`, `/dev/dri/cardN`, and all `.ko` callbacks.
/// Idempotent; does NOT free the handle (call `hk_drm_put` afterward).
///
/// # Safety
/// `dev` must be null or a valid pointer returned by `hk_drm_register`;
/// must be called in sleepable thread context.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_drm_unregister(dev: *const drv_abi::HkDrmDev) {
    if dev.is_null() {
        return;
    }
    // SAFETY: caller contract.
    let h = unsafe { &*dev.cast::<DrmRegistration>() };
    h.unregister();
}
export_symbol!(hk_drm_unregister);

/// Release the driver's `HkDrmDev` handle returned by `hk_drm_register`.
/// Automatically unregisters first if `hk_drm_unregister` was not yet called.
///
/// # Safety
/// `dev` must be null or an owned pointer returned by `hk_drm_register`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_drm_put(dev: *mut drv_abi::HkDrmDev) {
    if !dev.is_null() {
        // SAFETY: caller contract.
        drop(unsafe { Box::from_raw(dev.cast::<DrmRegistration>()) });
    }
}
export_symbol!(hk_drm_put);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pixel_format_abi_round_trip() {
        for (tag, fmt) in [
            (0, PixelFormat::Xrgb8888),
            (1, PixelFormat::Xbgr8888),
            (2, PixelFormat::Rgb888),
            (3, PixelFormat::Rgb565),
        ] {
            assert_eq!(pixel_format_to_abi(fmt), tag);
            assert_eq!(pixel_format_from_abi(tag), Some(fmt));
        }
        assert_eq!(pixel_format_from_abi(4), None);
        assert_eq!(pixel_format_from_abi(u32::MAX), None);
    }
}
