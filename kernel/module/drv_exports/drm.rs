//! 2D DRM / fbcon scanout (`gfx/mod_drm.rs`) exports for loadable `.ko`
//! modules.

use alloc::boxed::Box;

use crate::export_symbol;
use crate::util::error::KernelError;

use super::super::drv_abi;
use super::set_err;

// ============================================================================
// 2D DRM / fbcon scanout exports (`gfx/mod_drm.rs`)
// ============================================================================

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
    let Some(fb) = crate::gfx::get_boot_framebuffer() else {
        return KernelError::NoDevice.to_errno_neg();
    };
    let info = drv_abi::HkBootFbInfo {
        phys_addr: fb.phys_addr,
        size: fb.size,
        width: fb.width,
        height: fb.height,
        pitch: fb.pitch,
        format: crate::gfx::mod_drm::pixel_format_to_abi(fb.format),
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
    if cfg.is_null() || ops.is_null() {
        if !ops.is_null() {
            // SAFETY: `ops` is readable; transfer ownership cleanup on invalid `cfg`.
            let o = unsafe { *ops };
            if let Some(f) = o.drop_ctx {
                // SAFETY: caller transferred `o.ctx` ownership.
                unsafe { f(o.ctx) };
            }
        }
        set_err(err_out, KernelError::InvalidArgument);
        return core::ptr::null_mut();
    }
    // SAFETY: caller guarantees `cfg` and `ops` are valid.
    let c = unsafe { *cfg };
    // SAFETY: caller guarantees `ops` is valid.
    let o = unsafe { *ops };
    match crate::gfx::mod_drm::ModDrmHandle::register(&c, o) {
        Ok((handle, minor)) => {
            if !out_minor.is_null() {
                // SAFETY: `out_minor` is writable.
                unsafe { *out_minor = minor };
            }
            Box::into_raw(handle).cast::<drv_abi::HkDrmDev>()
        }
        Err(e) => {
            set_err(err_out, e);
            core::ptr::null_mut()
        }
    }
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
    let h = unsafe { &*dev.cast::<crate::gfx::mod_drm::ModDrmHandle>() };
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
        drop(unsafe { Box::from_raw(dev.cast::<crate::gfx::mod_drm::ModDrmHandle>()) });
    }
}
export_symbol!(hk_drm_put);
