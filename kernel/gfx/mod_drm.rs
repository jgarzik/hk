//! Loadable 2D DRM/KMS & `fbcon` Scanout Device Bridge (`kernel/gfx/mod_drm.rs`).
//!
//! Bridges `#[repr(C)]` `.ko` display drivers (such as `virtio_gpu.ko`) to both:
//! - `/dev/dri/cardN` (`GfxDriver` + page-backed `SharedRegion` dumb buffers with
//!   `VM_MIXEDMAP` `mmap`, `SETCRTC`, and `DRM_IOCTL_MODE_DIRTYFB`), and
//! - `fbcon` dynamic scanout takeover with coalescing `SYSTEM_WQ` flush work.
//!
//! All `.ko` callbacks are serialized by `ModDrmDev.state` (sleeping `Mutex`,
//! never held across `FB_CON.state` or spinlocks) and synchronously detached in
//! [`ModDrmHandle::unregister`] before `rmmod` returns.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use crate::gfx::dumb::DumbBuffer;
use crate::gfx::fbcon::{
    DirtyRect, FbFlushOps, attach_scanout, can_attach_scanout, detach_scanout, fbcon_restore,
};
use crate::gfx::ioctl::{
    GFX_CAP_DUMB_BUFFER, GFX_CAP_PRIME, GFX_CAP_TIMESTAMP_MONOTONIC, GFX_MODE_CONNECTOR_VIRTUAL,
    GFX_MODE_ENCODER_VIRTUAL,
};
use crate::gfx::mode::{
    GfxConnector, GfxCrtc, GfxEncoder, GfxFramebuffer, GfxModeInfo, GfxModeResources,
};
use crate::gfx::{
    FramebufferInfo, GfxDriver, GfxError, PixelFormat, register_gfx_device, unregister_gfx_device,
};
use crate::mm::shared::SharedRegion;
use crate::module::drv_abi::{HkDrmConfig, HkDrmOps, HkDrmSgEntry};
use crate::sync::Mutex;
use crate::util::error::KernelError;
use crate::util::kalloc::{try_arc, try_box};

const CONNECTOR_ID: u32 = 1;
const ENCODER_ID: u32 = 2;
const CRTC_ID: u32 = 3;
const MAX_DUMB_DIM: u32 = 8192;
const MAX_DUMB_BUFFERS: usize = 256;
const MAX_FRAMEBUFFERS: usize = 256;
const PAGE_SIZE: u64 = 4096;

/// Convert C-ABI pixel format tag (`0..=3`) to [`PixelFormat`].
pub fn pixel_format_from_abi(tag: u32) -> Option<PixelFormat> {
    match tag {
        0 => Some(PixelFormat::Xrgb8888),
        1 => Some(PixelFormat::Xbgr8888),
        2 => Some(PixelFormat::Rgb888),
        3 => Some(PixelFormat::Rgb565),
        _ => None,
    }
}

/// Convert [`PixelFormat`] to its C-ABI pixel format tag (`0..=3`).
pub const fn pixel_format_to_abi(fmt: PixelFormat) -> u32 {
    match fmt {
        PixelFormat::Xrgb8888 => 0,
        PixelFormat::Xbgr8888 => 1,
        PixelFormat::Rgb888 => 2,
        PixelFormat::Rgb565 => 3,
    }
}

/// Convert `SharedRegion::sg_runs()` into a `Vec<HkDrmSgEntry>`.
fn region_to_sg(region: &SharedRegion) -> Result<Vec<HkDrmSgEntry>, KernelError> {
    let runs = region.sg_runs()?;
    let mut sg = Vec::new();
    sg.try_reserve_exact(runs.len())
        .map_err(|_| KernelError::OutOfMemory)?;
    for (addr, len) in runs {
        sg.push(HkDrmSgEntry { addr, len, _pad: 0 });
    }
    Ok(sg)
}

struct DumbEntry {
    owner: u64,
    handle: u32,
    resource_id: u32,
    width: u32,
    height: u32,
    pitch: u32,
    bpp: u32,
    size: u64,
    mmap_offset: u64,
    region: Arc<SharedRegion>,
    fb_refs: u32,
    handle_closed: bool,
}

struct FbEntry {
    owner: u64,
    fb: GfxFramebuffer,
    resource_id: u32,
}

struct ModDrmState {
    /// Detached to `None` inside `unregister()` before invoking `drop_ctx`.
    ops: Option<HkDrmOps>,
    width: u32,
    height: u32,
    format_tag: u32,
    format: PixelFormat,
    resources: GfxModeResources,
    connector: GfxConnector,
    encoder: GfxEncoder,
    crtc: GfxCrtc,
    /// Dedicated `fbcon` scanout host resource ID (`0` if not attached).
    fbcon_res_id: u32,
    /// Keeps `fbcon` scanout backing pages alive while attached.
    fbcon_region: Option<Arc<SharedRegion>>,
    /// Currently scanned-out host resource ID (`0` = disabled).
    active_scanout_res: u32,
    /// Client painted directly over boot firmware FB (`fbcon_res_id == 0`);
    /// needs `fbcon_restore()` on teardown.
    fbcon_dirty: bool,
    dumb_buffers: Vec<DumbEntry>,
    framebuffers: Vec<FbEntry>,
    next_res_id: u32,
    next_handle: u32,
    next_fb_id: u32,
    next_mmap_offset: u64,
}

// SAFETY: `ops.ctx` is thread-safe per the `HkDrmOps` module contract and
// exclusively accessed while `ModDrmDev.state` is locked.
unsafe impl Send for ModDrmState {}

impl ModDrmState {
    fn call_create_resource(
        &self,
        res_id: u32,
        w: u32,
        h: u32,
        fmt: u32,
        sg: &[HkDrmSgEntry],
    ) -> Result<(), GfxError> {
        let Some(ops) = self.ops else {
            return Err(GfxError::NotFound);
        };
        let Some(f) = ops.create_resource else {
            return Ok(());
        };
        // SAFETY: `ops` is live under `ModDrmDev.state`; `sg` is valid for `sg.len()`.
        let rc = unsafe { f(ops.ctx, res_id, w, h, fmt, sg.as_ptr(), sg.len()) };
        if rc == 0 {
            Ok(())
        } else {
            Err(GfxError::NoMemory)
        }
    }

    fn call_destroy_resource(&self, res_id: u32) {
        if res_id == 0 {
            return;
        }
        if let Some(ops) = self.ops
            && let Some(f) = ops.destroy_resource
        {
            // SAFETY: `ops` is live under `ModDrmDev.state`.
            unsafe { f(ops.ctx, res_id) };
        }
    }

    fn call_set_scanout(
        &self,
        res_id: u32,
        x: u32,
        y: u32,
        w: u32,
        h: u32,
    ) -> Result<(), GfxError> {
        let Some(ops) = self.ops else {
            return Err(GfxError::NotFound);
        };
        let Some(f) = ops.set_scanout else {
            return Ok(());
        };
        // SAFETY: `ops` is live under `ModDrmDev.state`.
        let rc = unsafe { f(ops.ctx, 0, res_id, x, y, w, h) };
        if rc == 0 {
            Ok(())
        } else {
            Err(GfxError::InvalidArg)
        }
    }

    fn call_flush_2d(&self, res_id: u32, x: u32, y: u32, w: u32, h: u32) -> Result<(), GfxError> {
        if res_id == 0 || w == 0 || h == 0 {
            return Ok(());
        }
        let Some(ops) = self.ops else {
            return Err(GfxError::NotFound);
        };
        let Some(f) = ops.flush_2d else {
            return Ok(());
        };
        // SAFETY: `ops` is live under `ModDrmDev.state`.
        let rc = unsafe { f(ops.ctx, res_id, x, y, w, h) };
        if rc == 0 {
            Ok(())
        } else {
            Err(GfxError::InvalidArg)
        }
    }

    fn reap_dead_dumbs(&mut self) {
        let mut i = 0;
        while i < self.dumb_buffers.len() {
            if self.dumb_buffers[i].handle_closed && self.dumb_buffers[i].fb_refs == 0 {
                let entry = self.dumb_buffers.swap_remove(i);
                self.call_destroy_resource(entry.resource_id);
                drop(entry);
            } else {
                i += 1;
            }
        }
    }

    fn restore_fbcon_scanout(&mut self) -> bool {
        if self.fbcon_res_id == 0 || self.ops.is_none() {
            return false;
        }
        if self.active_scanout_res == self.fbcon_res_id {
            return false;
        }
        let w = self.width;
        let h = self.height;
        if self.call_set_scanout(self.fbcon_res_id, 0, 0, w, h).is_ok() {
            let _ = self.call_flush_2d(self.fbcon_res_id, 0, 0, w, h);
            self.active_scanout_res = self.fbcon_res_id;
            self.crtc.fb_id = 0;
            self.crtc.x = 0;
            self.crtc.y = 0;
            self.crtc.mode = None;
            self.crtc.mode_valid = false;
            return true;
        }
        false
    }
}

/// DRM device backed by a loadable `.ko` 2D scanout module.
pub struct ModDrmDev {
    name: String,
    desc: String,
    /// Sleeping modeset/resource mutex (never nested inside spinlocks or `FB_CON.state`).
    state: Mutex<ModDrmState>,
}

/// `fbcon` deferred flush bridge routing `SYSTEM_WQ` dirty rects into `ModDrmDev`.
struct ModFbFlush {
    dev: Arc<ModDrmDev>,
}

impl FbFlushOps for ModFbFlush {
    fn flush(&self, x: u32, y: u32, w: u32, h: u32) {
        let st = self.dev.state.lock();
        if st.fbcon_res_id != 0 && st.active_scanout_res == st.fbcon_res_id {
            let _ = st.call_flush_2d(st.fbcon_res_id, x, y, w, h);
        }
    }

    fn restore_scanout(&self) -> bool {
        self.dev.state.lock().restore_fbcon_scanout()
    }
}

impl GfxDriver for ModDrmDev {
    fn name(&self) -> &str {
        &self.name
    }

    fn desc(&self) -> &str {
        &self.desc
    }

    fn version(&self) -> (u32, u32, u32) {
        (0, 1, 0)
    }

    fn date(&self) -> &str {
        "20260401"
    }

    fn get_cap(&self, cap: u64) -> Result<u64, GfxError> {
        match cap {
            GFX_CAP_DUMB_BUFFER | GFX_CAP_TIMESTAMP_MONOTONIC => Ok(1),
            GFX_CAP_PRIME => Ok(0),
            _ => Ok(0),
        }
    }

    fn get_resources(&self, file_id: u64) -> GfxModeResources {
        let st = self.state.lock();
        let mut res = st.resources.clone();
        res.fb_ids.clear();
        let count = st
            .framebuffers
            .iter()
            .filter(|f| f.owner == file_id)
            .count();
        if res.fb_ids.try_reserve(count).is_ok() {
            for f in &st.framebuffers {
                if f.owner == file_id {
                    res.fb_ids.push(f.fb.id);
                }
            }
        }
        res
    }

    fn get_connector(&self, id: u32) -> Result<GfxConnector, GfxError> {
        let st = self.state.lock();
        if id == CONNECTOR_ID {
            Ok(st.connector.clone())
        } else {
            Err(GfxError::NoSuchObject)
        }
    }

    fn get_encoder(&self, id: u32) -> Result<GfxEncoder, GfxError> {
        let st = self.state.lock();
        if id == ENCODER_ID {
            Ok(st.encoder.clone())
        } else {
            Err(GfxError::NoSuchObject)
        }
    }

    fn get_crtc(&self, id: u32) -> Result<GfxCrtc, GfxError> {
        let st = self.state.lock();
        if id == CRTC_ID {
            Ok(st.crtc.clone())
        } else {
            Err(GfxError::NoSuchObject)
        }
    }

    fn set_crtc(
        &self,
        file_id: u64,
        crtc_id: u32,
        fb_id: u32,
        x: u32,
        y: u32,
        connectors: &[u32],
        mode: Option<&GfxModeInfo>,
    ) -> Result<(), GfxError> {
        let mut st = self.state.lock();
        if st.ops.is_none() {
            return Err(GfxError::NotFound);
        }
        if crtc_id != CRTC_ID {
            return Err(GfxError::NoSuchObject);
        }
        for &cid in connectors {
            if cid != CONNECTOR_ID {
                return Err(GfxError::NoSuchObject);
            }
        }
        if fb_id == 0 {
            st.call_set_scanout(0, 0, 0, 0, 0)?;
            st.active_scanout_res = 0;
            st.crtc.fb_id = 0;
            st.crtc.x = 0;
            st.crtc.y = 0;
            st.crtc.mode = None;
            st.crtc.mode_valid = false;
            let restore = st.fbcon_res_id == 0 && core::mem::take(&mut st.fbcon_dirty);
            drop(st);
            if restore {
                fbcon_restore();
            }
            return Ok(());
        }

        let (res_id, fb_w, fb_h) = st
            .framebuffers
            .iter()
            .find(|f| f.fb.id == fb_id && f.owner == file_id)
            .map(|f| (f.resource_id, f.fb.width, f.fb.height))
            .ok_or(GfxError::NoSuchObject)?;
        if x >= fb_w || y >= fb_h {
            return Err(GfxError::InvalidArg);
        }
        let scan_w = fb_w.saturating_sub(x).min(st.width);
        let scan_h = fb_h.saturating_sub(y).min(st.height);
        st.call_set_scanout(res_id, x, y, scan_w, scan_h)?;
        // Hardware scanout is now bound to `res_id`; update kernel state before flush
        // so a flush error never leaves kernel state desynchronized from hardware.
        st.active_scanout_res = res_id;
        if st.fbcon_res_id == 0 {
            st.fbcon_dirty = true;
        }
        st.crtc.fb_id = fb_id;
        st.crtc.x = x;
        st.crtc.y = y;
        if let Some(m) = mode {
            st.crtc.mode = Some(m.clone());
            st.crtc.mode_valid = true;
        }
        st.call_flush_2d(res_id, 0, 0, fb_w, fb_h)?;
        Ok(())
    }

    fn add_fb(
        &self,
        file_id: u64,
        width: u32,
        height: u32,
        pitch: u32,
        bpp: u32,
        depth: u32,
        handle: u32,
    ) -> Result<u32, GfxError> {
        if width == 0 || height == 0 || bpp == 0 {
            return Err(GfxError::InvalidArg);
        }
        let mut st = self.state.lock();
        if st.ops.is_none() {
            return Err(GfxError::NotFound);
        }
        if st.framebuffers.len() >= MAX_FRAMEBUFFERS {
            return Err(GfxError::NoMemory);
        }
        let idx = st
            .dumb_buffers
            .iter()
            .position(|d| d.owner == file_id && d.handle == handle && !d.handle_closed)
            .ok_or(GfxError::NoSuchObject)?;
        let dumb = &st.dumb_buffers[idx];
        if width > dumb.width || height > dumb.height || pitch != dumb.pitch || bpp != dumb.bpp {
            return Err(GfxError::InvalidArg);
        }
        let needed = u64::from(pitch)
            .checked_mul(u64::from(height))
            .ok_or(GfxError::InvalidArg)?;
        if needed > dumb.size {
            return Err(GfxError::InvalidArg);
        }

        let res_id = dumb.resource_id;
        st.framebuffers
            .try_reserve(1)
            .map_err(|_| GfxError::NoMemory)?;
        st.dumb_buffers[idx].fb_refs = st.dumb_buffers[idx].fb_refs.saturating_add(1);
        let fb_id = st.next_fb_id;
        st.next_fb_id = st.next_fb_id.wrapping_add(1).max(1);
        let fb = GfxFramebuffer::new(fb_id, width, height, pitch, bpp, depth, handle);
        st.framebuffers.push(FbEntry {
            owner: file_id,
            fb,
            resource_id: res_id,
        });
        Ok(fb_id)
    }

    fn rm_fb(&self, file_id: u64, fb_id: u32) -> Result<(), GfxError> {
        let restore = {
            let mut st = self.state.lock();
            let pos = st
                .framebuffers
                .iter()
                .position(|f| f.owner == file_id && f.fb.id == fb_id)
                .ok_or(GfxError::NoSuchObject)?;
            let removed = st.framebuffers.remove(pos);
            let mut restore = false;
            if st.crtc.fb_id == fb_id && !st.restore_fbcon_scanout() {
                let _ = st.call_set_scanout(0, 0, 0, 0, 0);
                st.active_scanout_res = 0;
                st.crtc.fb_id = 0;
                st.crtc.x = 0;
                st.crtc.y = 0;
                st.crtc.mode = None;
                st.crtc.mode_valid = false;
                if st.fbcon_res_id == 0 && core::mem::take(&mut st.fbcon_dirty) {
                    restore = true;
                }
            }
            if let Some(d) = st
                .dumb_buffers
                .iter_mut()
                .find(|d| d.resource_id == removed.resource_id)
            {
                d.fb_refs = d.fb_refs.saturating_sub(1);
            }
            st.reap_dead_dumbs();
            restore
        };
        if restore {
            fbcon_restore();
        }
        Ok(())
    }

    fn create_dumb(
        &self,
        file_id: u64,
        width: u32,
        height: u32,
        bpp: u32,
    ) -> Result<DumbBuffer, GfxError> {
        if width == 0 || height == 0 || width > MAX_DUMB_DIM || height > MAX_DUMB_DIM {
            return Err(GfxError::InvalidArg);
        }
        let expected_bpp = {
            let st = self.state.lock();
            if st.ops.is_none() {
                return Err(GfxError::NotFound);
            }
            if st.dumb_buffers.len() >= MAX_DUMB_BUFFERS {
                return Err(GfxError::NoMemory);
            }
            st.format.bytes_per_pixel() * 8
        };
        if bpp != expected_bpp {
            return Err(GfxError::InvalidArg);
        }
        let bytes_pp = bpp / 8;
        let pitch = width
            .checked_mul(bytes_pp)
            .and_then(|p| p.checked_add(3))
            .map(|p| p & !3)
            .ok_or(GfxError::InvalidArg)?;
        let raw_size = u64::from(pitch)
            .checked_mul(u64::from(height))
            .ok_or(GfxError::InvalidArg)?;
        let size = (raw_size
            .checked_add(PAGE_SIZE - 1)
            .ok_or(GfxError::NoMemory)?)
            & !(PAGE_SIZE - 1);
        let size_usize = usize::try_from(size).map_err(|_| GfxError::NoMemory)?;

        // Allocate backing pages outside `ModDrmDev.state`.
        let region = try_arc(SharedRegion::new_pg_vec(size_usize).map_err(|_| GfxError::NoMemory)?)
            .map_err(|_| GfxError::NoMemory)?;
        let sg = region_to_sg(&region).map_err(|_| GfxError::NoMemory)?;

        let mut st = self.state.lock();
        if st.ops.is_none() {
            return Err(GfxError::NotFound);
        }
        if st.dumb_buffers.len() >= MAX_DUMB_BUFFERS {
            return Err(GfxError::NoMemory);
        }
        st.dumb_buffers
            .try_reserve(1)
            .map_err(|_| GfxError::NoMemory)?;

        let mmap_offset = st.next_mmap_offset;
        let next_off = st
            .next_mmap_offset
            .checked_add(size)
            .and_then(|v| v.checked_add(PAGE_SIZE))
            .ok_or(GfxError::NoMemory)?;

        let res_id = st.next_res_id;
        st.next_res_id = st.next_res_id.wrapping_add(1).max(1);
        let fmt = st.format_tag;
        st.call_create_resource(res_id, width, height, fmt, &sg)?;

        let handle = st.next_handle;
        st.next_handle = st.next_handle.wrapping_add(1).max(1);
        st.next_mmap_offset = next_off;

        st.dumb_buffers.push(DumbEntry {
            owner: file_id,
            handle,
            resource_id: res_id,
            width,
            height,
            pitch,
            bpp,
            size,
            mmap_offset,
            region,
            fb_refs: 0,
            handle_closed: false,
        });
        Ok(DumbBuffer {
            handle,
            pitch,
            size,
        })
    }

    fn map_dumb(&self, file_id: u64, handle: u32) -> Result<u64, GfxError> {
        let st = self.state.lock();
        st.dumb_buffers
            .iter()
            .find(|d| d.owner == file_id && d.handle == handle && !d.handle_closed)
            .map(|d| d.mmap_offset)
            .ok_or(GfxError::NoSuchObject)
    }

    fn destroy_dumb(&self, file_id: u64, handle: u32) -> Result<(), GfxError> {
        let mut st = self.state.lock();
        let entry = st
            .dumb_buffers
            .iter_mut()
            .find(|d| d.owner == file_id && d.handle == handle && !d.handle_closed)
            .ok_or(GfxError::NoSuchObject)?;
        entry.handle_closed = true;
        st.reap_dead_dumbs();
        Ok(())
    }

    fn has_fb(&self, file_id: u64, fb_id: u32) -> bool {
        let st = self.state.lock();
        st.ops.is_some()
            && st
                .framebuffers
                .iter()
                .any(|f| f.owner == file_id && f.fb.id == fb_id)
    }

    fn dirty_fb(
        &self,
        file_id: u64,
        fb_id: u32,
        clips: &[(u32, u32, u32, u32)],
    ) -> Result<(), GfxError> {
        let st = self.state.lock();
        if st.ops.is_none() {
            return Err(GfxError::NotFound);
        }
        let (res_id, fb_w, fb_h) = st
            .framebuffers
            .iter()
            .find(|f| f.owner == file_id && f.fb.id == fb_id)
            .map(|f| (f.resource_id, f.fb.width, f.fb.height))
            .ok_or(GfxError::NoSuchObject)?;
        if clips.is_empty() {
            return st.call_flush_2d(res_id, 0, 0, fb_w, fb_h);
        }
        let mut acc: Option<DirtyRect> = None;
        for &(x1, y1, x2, y2) in clips {
            if x2 > x1 && y2 > y1 {
                DirtyRect::union_into(&mut acc, x1, y1, x2 - x1, y2 - y1, fb_w, fb_h);
            }
        }
        if let Some(rect) = acc {
            let (x, y, w, h) = rect.as_xywh();
            st.call_flush_2d(res_id, x, y, w, h)?;
        }
        Ok(())
    }

    fn maps_driver_pages(&self) -> bool {
        true
    }

    fn validate_mmap_range(&self, file_id: u64, offset: u64, len: u64) -> Result<(), KernelError> {
        if len == 0 {
            return Err(KernelError::InvalidArgument);
        }
        let st = self.state.lock();
        if st.dumb_buffers.iter().any(|d| {
            d.owner == file_id && !d.handle_closed && d.mmap_offset == offset && len <= d.size
        }) {
            Ok(())
        } else {
            Err(KernelError::InvalidArgument)
        }
    }

    fn map_dumb_page(&self, file_id: u64, offset: u64, idx: u64) -> Option<u64> {
        let region = {
            let st = self.state.lock();
            st.dumb_buffers
                .iter()
                .find(|d| d.owner == file_id && !d.handle_closed && d.mmap_offset == offset)
                .map(|d| Arc::clone(&d.region))
        }?;
        region.map_page(idx)
    }

    fn file_close(&self, file_id: u64) {
        let restored = {
            let mut st = self.state.lock();
            let mut active_removed = false;
            let mut i = 0;
            while i < st.framebuffers.len() {
                if st.framebuffers[i].owner == file_id {
                    let removed = st.framebuffers.swap_remove(i);
                    if st.crtc.fb_id == removed.fb.id {
                        active_removed = true;
                    }
                    if let Some(d) = st
                        .dumb_buffers
                        .iter_mut()
                        .find(|d| d.resource_id == removed.resource_id)
                    {
                        d.fb_refs = d.fb_refs.saturating_sub(1);
                    }
                } else {
                    i += 1;
                }
            }
            for d in &mut st.dumb_buffers {
                if d.owner == file_id {
                    d.handle_closed = true;
                }
            }
            let restored = if active_removed {
                if st.restore_fbcon_scanout() {
                    true
                } else {
                    let _ = st.call_set_scanout(0, 0, 0, 0, 0);
                    st.active_scanout_res = 0;
                    st.crtc.fb_id = 0;
                    st.crtc.x = 0;
                    st.crtc.y = 0;
                    st.crtc.mode = None;
                    st.crtc.mode_valid = false;
                    // Drivers sharing the boot firmware framebuffer (`attach_fbcon == 0`)
                    // need `fbcon_restore()` to repaint the foreground VT.
                    st.fbcon_res_id == 0 && core::mem::take(&mut st.fbcon_dirty)
                }
            } else {
                false
            };
            st.reap_dead_dumbs();
            restored
        };
        if restored {
            fbcon_restore();
        }
    }

    fn lastclose(&self) {
        let restored = {
            let mut st = self.state.lock();
            if st.restore_fbcon_scanout() {
                true
            } else if st.fbcon_res_id == 0 && core::mem::take(&mut st.fbcon_dirty) {
                if st.active_scanout_res != 0 {
                    let _ = st.call_set_scanout(0, 0, 0, 0, 0);
                    st.active_scanout_res = 0;
                    st.crtc.fb_id = 0;
                    st.crtc.x = 0;
                    st.crtc.y = 0;
                    st.crtc.mode = None;
                    st.crtc.mode_valid = false;
                }
                true
            } else {
                false
            }
        };
        if restored {
            fbcon_restore();
        }
    }
}

/// Owned handle returned across the C-ABI by `hk_drm_register`.
pub struct ModDrmHandle {
    dev: Arc<ModDrmDev>,
    minor: u32,
    fbcon_token: u64,
    unregistered: AtomicBool,
}

impl ModDrmHandle {
    /// Register a loadable 2D DRM/fbcon device.
    ///
    /// Takes ownership of `ops.ctx` unconditionally: invokes `ops.drop_ctx` on
    /// error as well as during [`unregister`](Self::unregister).
    pub fn register(
        cfg: &HkDrmConfig,
        ops: HkDrmOps,
    ) -> Result<(alloc::boxed::Box<Self>, u32), KernelError> {
        let drop_on_err = |o: HkDrmOps| {
            if let Some(f) = o.drop_ctx {
                // SAFETY: caller transferred `o.ctx` ownership to `register`.
                unsafe { f(o.ctx) };
            }
        };

        let Some(format) = pixel_format_from_abi(cfg.format) else {
            drop_on_err(ops);
            return Err(KernelError::InvalidArgument);
        };
        if cfg.width == 0
            || cfg.height == 0
            || cfg.width > MAX_DUMB_DIM
            || cfg.height > MAX_DUMB_DIM
        {
            drop_on_err(ops);
            return Err(KernelError::InvalidArgument);
        }
        let name = if cfg.name.is_null() || cfg.name_len == 0 {
            String::from("mod-drm")
        } else {
            // SAFETY: caller guarantees `cfg.name[..cfg.name_len]` is readable UTF-8/ASCII.
            let slice = unsafe { core::slice::from_raw_parts(cfg.name, cfg.name_len) };
            String::from(core::str::from_utf8(slice).unwrap_or("mod-drm"))
        };
        let desc = if cfg.desc.is_null() || cfg.desc_len == 0 {
            name.clone()
        } else {
            // SAFETY: caller guarantees `cfg.desc[..cfg.desc_len]` is readable UTF-8/ASCII.
            let slice = unsafe { core::slice::from_raw_parts(cfg.desc, cfg.desc_len) };
            String::from(core::str::from_utf8(slice).unwrap_or("mod-drm"))
        };

        let refresh = if cfg.refresh_hz == 0 {
            60
        } else {
            cfg.refresh_hz
        };
        let mode = GfxModeInfo::new(cfg.width, cfg.height, refresh);

        let mut connector = GfxConnector::new(CONNECTOR_ID, GFX_MODE_CONNECTOR_VIRTUAL, 1);
        connector.set_connected(mode.clone());
        connector.add_encoder(ENCODER_ID);
        connector.encoder_id = ENCODER_ID;

        let mut encoder = GfxEncoder::new(ENCODER_ID, GFX_MODE_ENCODER_VIRTUAL);
        encoder.crtc_id = CRTC_ID;
        encoder.possible_crtcs = 1;

        let mut crtc = GfxCrtc::new(CRTC_ID);
        crtc.set_mode(0, mode);

        let mut resources = GfxModeResources::new();
        resources.connector_ids.push(CONNECTOR_ID);
        resources.encoder_ids.push(ENCODER_ID);
        resources.crtc_ids.push(CRTC_ID);
        resources.max_width = MAX_DUMB_DIM;
        resources.max_height = MAX_DUMB_DIM;

        let dev = match crate::util::kalloc::try_arc_with(|| ModDrmDev {
            name,
            desc,
            state: Mutex::new(ModDrmState {
                ops: Some(ops),
                width: cfg.width,
                height: cfg.height,
                format_tag: cfg.format,
                format,
                resources,
                connector,
                encoder,
                crtc,
                fbcon_res_id: 0,
                fbcon_region: None,
                active_scanout_res: 0,
                fbcon_dirty: false,
                dumb_buffers: Vec::new(),
                framebuffers: Vec::new(),
                next_res_id: 1,
                next_handle: 1,
                next_fb_id: 1,
                next_mmap_offset: 0x1000_0000,
            }),
        }) {
            Ok(d) => d,
            Err(e) => {
                drop_on_err(ops);
                return Err(e);
            }
        };

        // Allocate optional `fbcon` scanout resource + backing buffer.
        // Decide attachment BEFORE touching hardware scanout so a non-attaching
        // card never disables or blanks an already-active display.
        let mut fbcon_token = 0u64;
        if cfg.attach_fbcon != 0 && can_attach_scanout() {
            let bpp = format.bytes_per_pixel();
            let pitch = cfg.width.saturating_mul(bpp);
            let fb_size = u64::from(pitch).saturating_mul(u64::from(cfg.height));
            let alloc_len = (usize::try_from(fb_size).unwrap_or(0) + (PAGE_SIZE as usize - 1))
                & !(PAGE_SIZE as usize - 1);
            if let Ok(region) = SharedRegion::new_pg_vec(alloc_len).and_then(try_arc)
                && let Ok(sg) = region_to_sg(&region)
            {
                let rid = {
                    let mut st = dev.state.lock();
                    let rid = st.next_res_id;
                    st.next_res_id = st.next_res_id.wrapping_add(1).max(1);
                    if st
                        .call_create_resource(rid, cfg.width, cfg.height, cfg.format, &sg)
                        .is_ok()
                    {
                        st.fbcon_res_id = rid;
                        st.fbcon_region = Some(Arc::clone(&region));
                        Some(rid)
                    } else {
                        st.call_destroy_resource(rid);
                        None
                    }
                };
                if let Some(rid) = rid {
                    let fb_info =
                        FramebufferInfo::new(0, fb_size, cfg.width, cfg.height, pitch, format);
                    let flush_ops: Arc<dyn FbFlushOps> = try_arc(ModFbFlush {
                        dev: Arc::clone(&dev),
                    })
                    .inspect_err(|_| {
                        Self::detach_dev(&dev, 0, None);
                    })?;
                    match attach_scanout(&fb_info, region, Some(flush_ops)) {
                        Ok(Some(tok)) => {
                            let mut st = dev.state.lock();
                            if st
                                .call_set_scanout(rid, 0, 0, cfg.width, cfg.height)
                                .is_ok()
                            {
                                st.active_scanout_res = rid;
                                let _ = st.call_flush_2d(rid, 0, 0, cfg.width, cfg.height);
                                fbcon_token = tok;
                            } else {
                                drop(st);
                                detach_scanout(tok);
                                let mut st = dev.state.lock();
                                st.fbcon_res_id = 0;
                                st.fbcon_region = None;
                                st.call_destroy_resource(rid);
                            }
                        }
                        Ok(None) | Err(_) => {
                            // Never touch hardware scanout when `fbcon` did not attach.
                            let mut st = dev.state.lock();
                            st.fbcon_res_id = 0;
                            st.fbcon_region = None;
                            st.call_destroy_resource(rid);
                        }
                    }
                }
            }
        }

        let minor = match register_gfx_device(Arc::clone(&dev) as Arc<dyn GfxDriver>) {
            Ok(m) => m,
            Err(e) => {
                Self::detach_dev(&dev, fbcon_token, None);
                return Err(e.into());
            }
        };

        let handle = match try_box(Self {
            dev: Arc::clone(&dev),
            minor,
            fbcon_token,
            unregistered: AtomicBool::new(false),
        }) {
            Ok(h) => h,
            Err(e) => {
                Self::detach_dev(&dev, fbcon_token, Some(minor));
                return Err(e);
            }
        };

        Ok((handle, minor))
    }

    fn detach_dev(dev: &ModDrmDev, fbcon_token: u64, minor: Option<u32>) {
        // 1. Drain `fbcon` flush work and restore fallback console OUTSIDE `dev.state`.
        if fbcon_token != 0 {
            detach_scanout(fbcon_token);
        }
        // 2. Remove `/dev/dri/cardN` so no new opens can arrive.
        if let Some(m) = minor {
            unregister_gfx_device(m);
        }
        // 3. Disable scanout, destroy host resources, and detach `.ko` ops under `dev.state`.
        let old_ops = {
            let mut st = dev.state.lock();
            if st.active_scanout_res != 0 {
                let _ = st.call_set_scanout(0, 0, 0, 0, 0);
                st.active_scanout_res = 0;
            }
            for d in &st.dumb_buffers {
                st.call_destroy_resource(d.resource_id);
            }
            if st.fbcon_res_id != 0 {
                let rid = st.fbcon_res_id;
                st.call_destroy_resource(rid);
                st.fbcon_res_id = 0;
            }
            st.fbcon_region = None;
            st.ops.take()
        };
        // 4. Drop module context after releasing `dev.state`.
        if let Some(o) = old_ops
            && let Some(f) = o.drop_ctx
        {
            // SAFETY: serialized past all `.ko` callbacks (`ops` is `None`).
            unsafe { f(o.ctx) };
        }
    }

    /// Synchronously detach `fbcon`, `/dev/dri/cardN`, and `.ko` callbacks. Idempotent.
    pub fn unregister(&self) {
        if self.unregistered.swap(true, Ordering::AcqRel) {
            return;
        }
        Self::detach_dev(&self.dev, self.fbcon_token, Some(self.minor));
    }
}

impl Drop for ModDrmHandle {
    fn drop(&mut self) {
        self.unregister();
    }
}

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
