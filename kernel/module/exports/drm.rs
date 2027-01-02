//! 2D DRM / fbcon KMS C-ABI adapter (`kernel/module/exports/drm.rs`).
//!
//! Bridges the `#[repr(C)]` `HkDrmConfig` / `HkDrmOps` module ABI to the
//! ABI-independent DRM/KMS core in [`crate::gfx::core`].

use crate::util::kmem::TryReserveExt;
use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use crate::export_symbol;
use crate::gfx::fb::{PixelFormat, get_boot_framebuffer};
use crate::gfx::{
    DrmConfig, DrmFbInfo, DrmOps, DrmPlaneUpdate, DrmRect, DrmRegistration, DrmSgEntry,
    register_drm_device,
};
use crate::util::error::KernelError;
use crate::util::kalloc::{try_arc, try_box};

use super::super::drv_abi;
use super::set_err;

// Pixel format & geometry C-ABI conversion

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

/// Convert [`DrmRect`] to its `#[repr(C)]` C-ABI representation.
const fn rect_to_abi(r: DrmRect) -> drv_abi::HkDrmRect {
    drv_abi::HkDrmRect {
        x: r.x,
        y: r.y,
        width: r.width,
        height: r.height,
    }
}

/// Convert `&[DrmSgEntry]` into `&[drv_abi::HkDrmSgEntry]` and pass it to `f`.
///
/// Uses a 16-entry stack fast path (zero heap allocation for contiguous or
/// lightly fragmented framebuffers) and falls back to a fallible `Vec` for
/// longer SG lists.
fn with_abi_sg<R>(
    sg: &[DrmSgEntry],
    f: impl FnOnce(&[drv_abi::HkDrmSgEntry]) -> R,
) -> Result<R, KernelError> {
    const STACK_CAP: usize = 16;
    if sg.len() <= STACK_CAP {
        let mut buf = [drv_abi::HkDrmSgEntry::default(); STACK_CAP];
        for (dst, src) in buf.iter_mut().zip(sg.iter()) {
            *dst = drv_abi::HkDrmSgEntry {
                addr: src.phys_addr,
                len: src.len,
                _pad: 0,
            };
        }
        return Ok(f(&buf[..sg.len()]));
    }
    let mut vec = Vec::new();
    vec.ktry_reserve_exact(sg.len())
        .map_err(|_| KernelError::OutOfMemory)?;
    for src in sg {
        vec.push(drv_abi::HkDrmSgEntry {
            addr: src.phys_addr,
            len: src.len,
            _pad: 0,
        });
    }
    Ok(f(&vec))
}

// `DrmOps` FFI adapter for `HkDrmOps`

/// Safe [`DrmOps`] adapter wrapping raw `.ko` [`drv_abi::HkDrmOps`] callbacks.
///
/// Owns `ops.ctx` unconditionally and invokes `ops.drop_ctx` in [`Drop`] after
/// [`DrmCore`](crate::gfx::DrmCore) has detached all callbacks.
struct ModDrmOps {
    ops: drv_abi::HkDrmOps,
}

// SAFETY: `ops.ctx` is thread-safe per the `HkDrmOps` module contract and
// serialized by `DrmCore.state` across all callbacks.
unsafe impl Send for ModDrmOps {}
// SAFETY: `ops.ctx` is thread-safe per the `HkDrmOps` module contract and
// serialized by `DrmCore.state` across all callbacks.
unsafe impl Sync for ModDrmOps {}

impl Drop for ModDrmOps {
    fn drop(&mut self) {
        if let Some(f) = self.ops.drop_ctx {
            // SAFETY: `ModDrmOps` owns `ops.ctx` and drops only after all
            // callbacks have ceased.
            unsafe { f(self.ops.ctx) };
        }
    }
}

fn drm_op_rc(rc: i32, fallback: KernelError) -> Result<(), KernelError> {
    if rc == 0 {
        Ok(())
    } else {
        Err(KernelError::from_errno(rc.saturating_neg()).unwrap_or(fallback))
    }
}

impl DrmOps for ModDrmOps {
    fn fb_create(&self, fb: &DrmFbInfo<'_>) -> Result<u64, KernelError> {
        let Some(f) = self.ops.fb_create else {
            return Ok(0);
        };
        with_abi_sg(fb.sg, |abi_sg| {
            let info = drv_abi::HkDrmFbInfo {
                width: fb.width,
                height: fb.height,
                pitch: fb.pitch,
                format: pixel_format_to_abi(fb.format),
                sg: abi_sg.as_ptr(),
                sg_len: abi_sg.len(),
            };
            let mut fb_priv = 0u64;
            // SAFETY: `self.ops` is live under `DrmCore.state`; `info`, `abi_sg`,
            // and `fb_priv` remain valid for the duration of `f`.
            let rc = unsafe { f(self.ops.ctx, &raw const info, &raw mut fb_priv) };
            drm_op_rc(rc, KernelError::OutOfMemory).map(|()| fb_priv)
        })?
    }

    fn fb_destroy(&self, fb_priv: u64) {
        if let Some(f) = self.ops.fb_destroy {
            // SAFETY: `self.ops` is live under `DrmCore.state`.
            unsafe { f(self.ops.ctx, fb_priv) };
        }
    }

    fn plane_update(&self, update: &DrmPlaneUpdate<'_>) -> Result<(), KernelError> {
        let Some(f) = self.ops.plane_update else {
            return Ok(());
        };
        with_abi_sg(update.fb.sg, |abi_sg| {
            let abi = drv_abi::HkDrmPlaneUpdate {
                crtc_idx: update.crtc_idx,
                flags: if update.fb_changed {
                    drv_abi::HK_DRM_PLANE_FB_CHANGED
                } else {
                    0
                },
                fb_priv: update.fb_priv,
                fb: drv_abi::HkDrmFbInfo {
                    width: update.fb.width,
                    height: update.fb.height,
                    pitch: update.fb.pitch,
                    format: pixel_format_to_abi(update.fb.format),
                    sg: abi_sg.as_ptr(),
                    sg_len: abi_sg.len(),
                },
                src: rect_to_abi(update.src),
                damage: rect_to_abi(update.damage),
            };
            // SAFETY: `self.ops` is live under `DrmCore.state`; `abi` and
            // `abi_sg` remain valid for the duration of `f`.
            let rc = unsafe { f(self.ops.ctx, &raw const abi) };
            drm_op_rc(rc, KernelError::InvalidArgument)
        })?
    }

    fn crtc_disable(&self, crtc_idx: u32) -> Result<(), KernelError> {
        let Some(f) = self.ops.crtc_disable else {
            return Ok(());
        };
        // SAFETY: `self.ops` is live under `DrmCore.state`.
        let rc = unsafe { f(self.ops.ctx, crtc_idx) };
        drm_op_rc(rc, KernelError::InvalidArgument)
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
    // Wrap `ops` immediately in `ModDrmOps` so any early error automatically
    // invokes `ops.drop_ctx` via `Drop`.
    let drm_ops = ModDrmOps {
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

    let ops_arc: Arc<dyn DrmOps> = match try_arc(drm_ops) {
        Ok(a) => a,
        Err(e) => {
            // SAFETY: `err_out` is null or writable (the caller's contract)
            unsafe { set_err(err_out, e) };
            return core::ptr::null_mut();
        }
    };

    let reg = match register_drm_device(drm_cfg, ops_arc) {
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

    #[test]
    fn with_abi_sg_covers_stack_and_heap_paths() {
        for len in [0usize, 1, 16, 17, 32] {
            let src: Vec<DrmSgEntry> = (0..len)
                .map(|i| DrmSgEntry {
                    phys_addr: 0x1000 * (i as u64 + 1),
                    len: 4096,
                })
                .collect();
            let got = with_abi_sg(&src, |abi| {
                assert_eq!(abi.len(), len);
                abi.iter()
                    .map(|e| (e.addr, e.len, e._pad))
                    .collect::<Vec<_>>()
            })
            .unwrap();
            let want: Vec<_> = src.iter().map(|e| (e.phys_addr, e.len, 0u32)).collect();
            assert_eq!(got, want);
        }
    }
}
