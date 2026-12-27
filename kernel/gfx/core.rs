//! Data-Driven 2D DRM/KMS Core & `fbcon` Scanout Manager (`kernel/gfx/core.rs`).
//!
//! Provides a hardware- and ABI-independent DRM/KMS core ([`DrmCore`]) over
//! the safe [`ScanoutOps`] trait:
//! - Data-driven multi-head mode objects (connectors, encoders, CRTCs) built
//!   from [`DrmConfig`] / [`HeadConfig`] tables (1-head drivers are simply a
//!   1-element head list; multi-head GPUs work directly via the same tables).
//! - Per-open-file dumb buffers (`SharedRegion`-backed with `VM_MIXEDMAP`
//!   `mmap`), framebuffers (`ADDFB`/`RMFB`), `SETCRTC`, `DIRTYFB`, and
//!   `file_close`/`lastclose` lifecycle management.
//! - Dynamic `fbcon` scanout handover on head 0 with coalescing `SYSTEM_WQ`
//!   flush work and RAII registration/teardown ([`DrmRegistration`]).
//!
//! All [`ScanoutOps`] callbacks are serialized by `DrmCore.state` (sleeping
//! `Mutex`, never held across `FB_CON.state` or spinlocks) and synchronously
//! detached in [`DrmRegistration::unregister`] before returning.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use crate::gfx::fb::{FramebufferInfo, PixelFormat};
use crate::gfx::fbcon::{
    DirtyRect, FbFlushOps, attach_scanout, can_attach_scanout, detach_scanout, fbcon_restore,
};
use crate::gfx::ioctl::{
    GFX_CAP_DUMB_BUFFER, GFX_CAP_PRIME, GFX_CAP_TIMESTAMP_MONOTONIC, GFX_MODE_CONNECTOR_VIRTUAL,
    GFX_MODE_ENCODER_VIRTUAL, GfxModeFbCmd,
};
use crate::gfx::mode::{
    GfxConnector, GfxCrtc, GfxEncoder, GfxFramebuffer, GfxModeInfo, GfxModeResources, GfxModeSet,
};
use crate::gfx::{register_gfx_device, unregister_gfx_device};

/// Dumb buffer descriptor returned from `CREATE_DUMB`.
#[derive(Debug, Clone, Copy)]
pub struct DumbBuffer {
    /// Handle for this buffer (used in subsequent operations)
    pub handle: u32,
    /// Pitch (bytes per scanline) - may be larger than width * bpp/8
    pub pitch: u32,
    /// Total buffer size in bytes
    pub size: u64,
}
use crate::mm::vma::shared::SharedRegion;
use crate::mm::{PAGE_MASK, PAGE_SIZE};
use crate::sync::Mutex;
use crate::util::error::KernelError;
use crate::util::kalloc::{try_arc, try_arc_with};

/// Maximum framebuffer / dumb-buffer dimension (width or height) in pixels.
pub const MAX_DUMB_DIM: u32 = 8192;
/// Maximum number of heads per DRM device (bounded by `possible_crtcs: u32` bitmask).
pub const MAX_HEADS: usize = 32;
const MAX_DUMB_BUFFERS: usize = 256;
const MAX_FRAMEBUFFERS: usize = 256;

/// One physical scatter-gather run (`phys_addr`, `len` bytes) for backing memory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SgRun {
    pub phys_addr: u64,
    pub len: u32,
}

/// Safe hardware 2D scanout backend trait for [`DrmCore`].
///
/// All methods run in sleepable thread context serialized by `DrmCore.state`
/// and are never invoked after [`DrmRegistration::unregister`] returns.
pub trait ScanoutOps: Send + Sync + 'static {
    /// Create a backing 2D resource (`resource_id >= 1`) with scatter-gather runs.
    fn create_resource(
        &self,
        resource_id: u32,
        width: u32,
        height: u32,
        format: PixelFormat,
        sg: &[SgRun],
    ) -> Result<(), KernelError>;

    /// Destroy a backing 2D resource (`resource_id >= 1`).
    fn destroy_resource(&self, resource_id: u32);

    /// Bind `resource_id` (`0` = disable) to `scanout_id` with source rect `(x, y, w, h)`.
    fn set_scanout(
        &self,
        scanout_id: u32,
        resource_id: u32,
        x: u32,
        y: u32,
        w: u32,
        h: u32,
    ) -> Result<(), KernelError>;

    /// Flush damaged rectangle `(x, y, w, h)` of `resource_id` to the display.
    fn flush_2d(&self, resource_id: u32, x: u32, y: u32, w: u32, h: u32)
    -> Result<(), KernelError>;
}

/// Configuration for one display head (1 connector + 1 encoder + 1 CRTC).
#[derive(Debug, Clone)]
pub struct HeadConfig {
    /// Hardware scanout index passed to [`ScanoutOps::set_scanout`].
    pub scanout_id: u32,
    /// Native display width in pixels.
    pub width: u32,
    /// Native display height in pixels.
    pub height: u32,
    /// Refresh rate in Hz (`0` defaults to `60`).
    pub refresh_hz: u32,
    /// DRM connector type (e.g., `GFX_MODE_CONNECTOR_VIRTUAL`).
    pub connector_type: u32,
    /// DRM encoder type (e.g., `GFX_MODE_ENCODER_VIRTUAL`).
    pub encoder_type: u32,
    /// Additional display modes advertised after the preferred native mode.
    pub extra_modes: Vec<GfxModeInfo>,
}

impl HeadConfig {
    /// Construct a virtual display head with the given geometry and refresh rate.
    pub fn virtual_head(scanout_id: u32, width: u32, height: u32, refresh_hz: u32) -> Self {
        Self {
            scanout_id,
            width,
            height,
            refresh_hz,
            connector_type: GFX_MODE_CONNECTOR_VIRTUAL,
            encoder_type: GFX_MODE_ENCODER_VIRTUAL,
            extra_modes: Vec::new(),
        }
    }
}

/// Configuration for registering a [`DrmCore`] device.
#[derive(Debug, Clone)]
pub struct DrmConfig {
    /// Driver name (e.g., `"simpledrm"`, `"virtio_gpu"`).
    pub name: String,
    /// Driver description.
    pub desc: String,
    /// Driver version `(major, minor, patchlevel)`.
    pub version: (u32, u32, u32),
    /// Driver date string (e.g., `"20260401"`).
    pub date: String,
    /// Pixel format for dumb buffers and scanouts.
    pub format: PixelFormat,
    /// Display heads (each yields a CRTC, encoder, and connector).
    pub heads: Vec<HeadConfig>,
    /// Attach head 0 to `fbcon` if available.
    pub attach_fbcon: bool,
}

impl DrmConfig {
    /// Convenience constructor for a single-head virtual DRM/KMS device.
    pub fn single_head(
        name: String,
        desc: String,
        width: u32,
        height: u32,
        format: PixelFormat,
        refresh_hz: u32,
        attach_fbcon: bool,
    ) -> Self {
        let heads = alloc::vec![HeadConfig::virtual_head(0, width, height, refresh_hz)];
        Self {
            name,
            desc,
            version: (0, 1, 0),
            date: String::from("20260401"),
            format,
            heads,
            attach_fbcon,
        }
    }
}

/// Convert `SharedRegion::sg_runs()` into a `Vec<SgRun>`.
fn region_to_sg(region: &SharedRegion) -> Result<Vec<SgRun>, KernelError> {
    let runs = region.sg_runs()?;
    let mut sg = Vec::new();
    sg.try_reserve_exact(runs.len())
        .map_err(|_| KernelError::OutOfMemory)?;
    for (phys_addr, len) in runs {
        sg.push(SgRun { phys_addr, len });
    }
    Ok(sg)
}

/// Backing storage for one dumb buffer: kernel `SharedRegion` frames, or a
/// heap-allocated byte slice under host unit tests.
enum DumbBacking {
    #[cfg_attr(
        test,
        expect(dead_code, reason = "kernel RAM backing; host tests use Host")
    )]
    Shared(Arc<SharedRegion>),
    #[cfg(test)]
    Host(alloc::boxed::Box<[u8]>),
}

impl DumbBacking {
    fn alloc(size: usize) -> Result<(Self, Vec<SgRun>), KernelError> {
        #[cfg(not(test))]
        {
            let region = try_arc(SharedRegion::new_pg_vec(size)?)?;
            let sg = region_to_sg(&region)?;
            Ok((Self::Shared(region), sg))
        }
        #[cfg(test)]
        {
            let buf = alloc::vec![0u8; size].into_boxed_slice();
            let phys_addr = buf.as_ptr() as u64;
            let len = u32::try_from(size).map_err(|_| KernelError::OutOfMemory)?;
            Ok((Self::Host(buf), alloc::vec![SgRun { phys_addr, len }]))
        }
    }

    fn shared(&self) -> Option<Arc<SharedRegion>> {
        match self {
            Self::Shared(r) => Some(Arc::clone(r)),
            #[cfg(test)]
            Self::Host(_) => None,
        }
    }
}

struct ConnectorObj {
    id: u32,
    connector: GfxConnector,
}

struct EncoderObj {
    id: u32,
    encoder: GfxEncoder,
}

struct CrtcObj {
    id: u32,
    scanout_id: u32,
    width: u32,
    height: u32,
    /// Currently scanned-out host resource ID on this CRTC (`0` = disabled).
    active_scanout_res: u32,
    crtc: GfxCrtc,
}

impl CrtcObj {
    fn clear_active(&mut self) {
        self.active_scanout_res = 0;
        self.crtc.fb_id = 0;
        self.crtc.x = 0;
        self.crtc.y = 0;
        self.crtc.mode = None;
        self.crtc.mode_valid = false;
    }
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
    backing: DumbBacking,
    fb_refs: u32,
    handle_closed: bool,
}

struct FbEntry {
    owner: u64,
    fb: GfxFramebuffer,
    resource_id: u32,
}

struct DrmState {
    /// Detached to `None` inside `detach()` before dropping the backend.
    ops: Option<Arc<dyn ScanoutOps>>,
    format: PixelFormat,
    resources: GfxModeResources,
    connectors: Vec<ConnectorObj>,
    encoders: Vec<EncoderObj>,
    crtcs: Vec<CrtcObj>,
    /// Dedicated `fbcon` scanout host resource ID on head 0 (`0` if not attached).
    fbcon_res_id: u32,
    /// Keeps `fbcon` scanout backing pages alive while attached.
    fbcon_region: Option<Arc<SharedRegion>>,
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

impl DrmState {
    fn call_create_resource(
        &self,
        res_id: u32,
        w: u32,
        h: u32,
        sg: &[SgRun],
    ) -> Result<(), KernelError> {
        let Some(ops) = self.ops.as_ref() else {
            return Err(KernelError::NotFound);
        };
        ops.create_resource(res_id, w, h, self.format, sg)
    }

    fn call_destroy_resource(&self, res_id: u32) {
        if res_id == 0 {
            return;
        }
        if let Some(ops) = self.ops.as_ref() {
            ops.destroy_resource(res_id);
        }
    }

    fn call_set_scanout(
        &self,
        scanout_id: u32,
        res_id: u32,
        x: u32,
        y: u32,
        w: u32,
        h: u32,
    ) -> Result<(), KernelError> {
        let Some(ops) = self.ops.as_ref() else {
            return Err(KernelError::NotFound);
        };
        ops.set_scanout(scanout_id, res_id, x, y, w, h)
    }

    fn call_flush_2d(
        &self,
        res_id: u32,
        x: u32,
        y: u32,
        w: u32,
        h: u32,
    ) -> Result<(), KernelError> {
        if res_id == 0 || w == 0 || h == 0 {
            return Ok(());
        }
        let Some(ops) = self.ops.as_ref() else {
            return Err(KernelError::NotFound);
        };
        ops.flush_2d(res_id, x, y, w, h)
    }

    fn alloc_res_id(&mut self) -> u32 {
        let id = self.next_res_id;
        self.next_res_id = self.next_res_id.wrapping_add(1).max(1);
        id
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

    /// Restore `fbcon` scanout on head 0 if attached and not already active.
    fn restore_fbcon_scanout(&mut self) -> bool {
        if self.fbcon_res_id == 0 || self.ops.is_none() || self.crtcs.is_empty() {
            return false;
        }
        if self.crtcs[0].active_scanout_res == self.fbcon_res_id {
            return false;
        }
        let scanout_id = self.crtcs[0].scanout_id;
        let w = self.crtcs[0].width;
        let h = self.crtcs[0].height;
        let rid = self.fbcon_res_id;
        if self.call_set_scanout(scanout_id, rid, 0, 0, w, h).is_ok() {
            let _ = self.call_flush_2d(rid, 0, 0, w, h);
            self.crtcs[0].clear_active();
            self.crtcs[0].active_scanout_res = rid;
            return true;
        }
        false
    }

    /// Disable a non-primary CRTC (`crtc_idx`) or deactivate head 0 when `fbcon`
    /// cannot take back hardware scanout. Returns `true` if `fbcon_restore()`
    /// must be invoked after dropping the lock.
    fn deactivate_crtc(&mut self, crtc_idx: usize) -> bool {
        if crtc_idx == 0 && self.restore_fbcon_scanout() {
            return false;
        }
        let scanout_id = self.crtcs[crtc_idx].scanout_id;
        let _ = self.call_set_scanout(scanout_id, 0, 0, 0, 0, 0);
        self.crtcs[crtc_idx].clear_active();
        crtc_idx == 0 && self.fbcon_res_id == 0 && core::mem::take(&mut self.fbcon_dirty)
    }

    /// Check that `connector_id` exists and has at least one encoder compatible
    /// with CRTC index `crtc_idx`.
    fn validate_connector_for_crtc(
        &self,
        connector_id: u32,
        crtc_idx: usize,
    ) -> Result<(), KernelError> {
        let conn = self
            .connectors
            .iter()
            .find(|c| c.id == connector_id)
            .ok_or(KernelError::NotFound)?;
        let crtc_bit = 1u32 << crtc_idx;
        let compatible = conn.connector.encoder_ids.iter().any(|&enc_id| {
            self.encoders
                .iter()
                .any(|e| e.id == enc_id && (e.encoder.possible_crtcs & crtc_bit) != 0)
        });
        if compatible {
            Ok(())
        } else {
            Err(KernelError::InvalidArgument)
        }
    }
}

/// Data-driven 2D DRM/KMS device backed by any [`ScanoutOps`] implementation.
pub struct DrmCore {
    name: String,
    desc: String,
    version: (u32, u32, u32),
    date: String,
    /// Sleeping modeset/resource mutex (never nested inside spinlocks or `FB_CON.state`).
    state: Mutex<DrmState>,
}

impl DrmCore {
    /// Construct a new [`DrmCore`] from a validated [`DrmConfig`] and backend `ops`.
    pub fn new(cfg: DrmConfig, ops: Arc<dyn ScanoutOps>) -> Result<Arc<Self>, KernelError> {
        if cfg.heads.is_empty() || cfg.heads.len() > MAX_HEADS {
            return Err(KernelError::InvalidArgument);
        }
        for head in &cfg.heads {
            if head.width == 0
                || head.height == 0
                || head.width > MAX_DUMB_DIM
                || head.height > MAX_DUMB_DIM
            {
                return Err(KernelError::InvalidArgument);
            }
        }

        let head_count = cfg.heads.len();
        let mut connectors = Vec::new();
        connectors
            .try_reserve_exact(head_count)
            .map_err(|_| KernelError::OutOfMemory)?;
        let mut encoders = Vec::new();
        encoders
            .try_reserve_exact(head_count)
            .map_err(|_| KernelError::OutOfMemory)?;
        let mut crtcs = Vec::new();
        crtcs
            .try_reserve_exact(head_count)
            .map_err(|_| KernelError::OutOfMemory)?;

        let mut resources = GfxModeResources::new();
        resources
            .connector_ids
            .try_reserve_exact(head_count)
            .map_err(|_| KernelError::OutOfMemory)?;
        resources
            .encoder_ids
            .try_reserve_exact(head_count)
            .map_err(|_| KernelError::OutOfMemory)?;
        resources
            .crtc_ids
            .try_reserve_exact(head_count)
            .map_err(|_| KernelError::OutOfMemory)?;
        resources.max_width = MAX_DUMB_DIM;
        resources.max_height = MAX_DUMB_DIM;

        let mut next_obj_id = 1u32;
        for (idx, head) in cfg.heads.into_iter().enumerate() {
            let conn_id = next_obj_id;
            next_obj_id += 1;
            let enc_id = next_obj_id;
            next_obj_id += 1;
            let crtc_id = next_obj_id;
            next_obj_id += 1;

            let type_id = (connectors
                .iter()
                .filter(|c: &&ConnectorObj| c.connector.connector_type == head.connector_type)
                .count() as u32)
                + 1;
            let refresh = if head.refresh_hz == 0 {
                60
            } else {
                head.refresh_hz
            };
            let primary_mode = GfxModeInfo::new(head.width, head.height, refresh);

            let mut connector = GfxConnector::new(head.connector_type, type_id);
            connector.set_connected(primary_mode.clone());
            for extra in head.extra_modes {
                connector.modes.push(extra);
            }
            connector.add_encoder(enc_id);
            connector.encoder_id = enc_id;

            let mut encoder = GfxEncoder::new(head.encoder_type);
            encoder.crtc_id = crtc_id;
            encoder.possible_crtcs = 1u32 << idx;

            let mut crtc = GfxCrtc::new();
            crtc.set_mode(0, primary_mode);

            resources.connector_ids.push(conn_id);
            resources.encoder_ids.push(enc_id);
            resources.crtc_ids.push(crtc_id);

            connectors.push(ConnectorObj {
                id: conn_id,
                connector,
            });
            encoders.push(EncoderObj {
                id: enc_id,
                encoder,
            });
            crtcs.push(CrtcObj {
                id: crtc_id,
                scanout_id: head.scanout_id,
                width: head.width,
                height: head.height,
                active_scanout_res: 0,
                crtc,
            });
        }

        try_arc_with(|| Self {
            name: cfg.name,
            desc: cfg.desc,
            version: cfg.version,
            date: cfg.date,
            state: Mutex::new(DrmState {
                ops: Some(ops),
                format: cfg.format,
                resources,
                connectors,
                encoders,
                crtcs,
                fbcon_res_id: 0,
                fbcon_region: None,
                fbcon_dirty: false,
                dumb_buffers: Vec::new(),
                framebuffers: Vec::new(),
                next_res_id: 1,
                next_handle: 1,
                next_fb_id: 1,
                next_mmap_offset: 0x1000_0000,
            }),
        })
    }

    /// Synchronously detach `fbcon`, `/dev/dri/cardN`, disable all active
    /// scanouts, destroy host resources, and drop the backend [`ScanoutOps`]
    /// outside `self.state`.
    pub fn detach(&self, fbcon_token: u64, minor: Option<u32>) {
        // 1. Drain `fbcon` flush work and restore fallback console OUTSIDE `self.state`.
        if fbcon_token != 0 {
            detach_scanout(fbcon_token);
        }
        // 2. Remove `/dev/dri/cardN` so no new opens can arrive.
        if let Some(m) = minor {
            unregister_gfx_device(m);
        }
        // 3. Disable all scanouts, destroy host resources, and detach backend ops under `self.state`.
        let old_ops = {
            let mut st = self.state.lock();
            for i in 0..st.crtcs.len() {
                if st.crtcs[i].active_scanout_res != 0 {
                    let scanout_id = st.crtcs[i].scanout_id;
                    let _ = st.call_set_scanout(scanout_id, 0, 0, 0, 0, 0);
                    st.crtcs[i].clear_active();
                }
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
        // 4. Drop backend after releasing `self.state`.
        drop(old_ops);
    }
}

/// `fbcon` deferred flush bridge routing `SYSTEM_WQ` dirty rects into [`DrmCore`].
struct DrmFbFlush {
    dev: Arc<DrmCore>,
}

impl FbFlushOps for DrmFbFlush {
    fn flush(&self, x: u32, y: u32, w: u32, h: u32) {
        let st = self.dev.state.lock();
        if st.fbcon_res_id != 0
            && !st.crtcs.is_empty()
            && st.crtcs[0].active_scanout_res == st.fbcon_res_id
        {
            let _ = st.call_flush_2d(st.fbcon_res_id, x, y, w, h);
        }
    }

    fn restore_scanout(&self) -> bool {
        self.dev.state.lock().restore_fbcon_scanout()
    }
}

impl DrmCore {
    /// Driver name (e.g., `"simpledrm"`, `"virtio_gpu"`).
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Driver description.
    pub fn desc(&self) -> &str {
        &self.desc
    }

    /// Driver version `(major, minor, patchlevel)`.
    pub fn version(&self) -> (u32, u32, u32) {
        self.version
    }

    /// Driver date string (e.g., `"20260401"`).
    pub fn date(&self) -> &str {
        &self.date
    }

    /// Query a DRM capability value.
    pub fn get_cap(&self, cap: u64) -> Result<u64, KernelError> {
        match cap {
            GFX_CAP_DUMB_BUFFER | GFX_CAP_TIMESTAMP_MONOTONIC => Ok(1),
            GFX_CAP_PRIME => Ok(0),
            _ => Ok(0),
        }
    }

    /// Snapshot mode resources (connectors, CRTCs, encoders, and FBs owned by `file_id`).
    pub fn get_resources(&self, file_id: u64) -> GfxModeResources {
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

    /// Snapshot connector info by ID.
    pub fn get_connector(&self, id: u32) -> Result<GfxConnector, KernelError> {
        let st = self.state.lock();
        st.connectors
            .iter()
            .find(|c| c.id == id)
            .map(|c| c.connector.clone())
            .ok_or(KernelError::NotFound)
    }

    /// Snapshot encoder info by ID.
    pub fn get_encoder(&self, id: u32) -> Result<GfxEncoder, KernelError> {
        let st = self.state.lock();
        st.encoders
            .iter()
            .find(|e| e.id == id)
            .map(|e| e.encoder.clone())
            .ok_or(KernelError::NotFound)
    }

    /// Snapshot CRTC info by ID.
    pub fn get_crtc(&self, id: u32) -> Result<GfxCrtc, KernelError> {
        let st = self.state.lock();
        st.crtcs
            .iter()
            .find(|c| c.id == id)
            .map(|c| c.crtc.clone())
            .ok_or(KernelError::NotFound)
    }

    /// Set CRTC mode and framebuffer owned by `file_id`
    /// (Linux `drm_mode_setcrtc` -> `drm_mode_set_config_internal`).
    pub fn set_crtc(&self, file_id: u64, set: &GfxModeSet<'_>) -> Result<(), KernelError> {
        let GfxModeSet {
            crtc_id,
            fb_id,
            x,
            y,
            connectors,
            mode,
        } = *set;
        let mut st = self.state.lock();
        if st.ops.is_none() {
            return Err(KernelError::NotFound);
        }
        let crtc_idx = st
            .crtcs
            .iter()
            .position(|c| c.id == crtc_id)
            .ok_or(KernelError::NotFound)?;
        for &cid in connectors {
            st.validate_connector_for_crtc(cid, crtc_idx)?;
        }

        let scanout_id = st.crtcs[crtc_idx].scanout_id;
        if fb_id == 0 {
            st.call_set_scanout(scanout_id, 0, 0, 0, 0, 0)?;
            st.crtcs[crtc_idx].clear_active();
            let restore =
                crtc_idx == 0 && st.fbcon_res_id == 0 && core::mem::take(&mut st.fbcon_dirty);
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
            .ok_or(KernelError::NotFound)?;
        if x >= fb_w || y >= fb_h {
            return Err(KernelError::InvalidArgument);
        }
        let scan_w = fb_w.saturating_sub(x).min(st.crtcs[crtc_idx].width);
        let scan_h = fb_h.saturating_sub(y).min(st.crtcs[crtc_idx].height);
        st.call_set_scanout(scanout_id, res_id, x, y, scan_w, scan_h)?;
        // Hardware scanout is now bound to `res_id`; update kernel state before flush
        // so a flush error never leaves kernel state desynchronized from hardware.
        let crtc = &mut st.crtcs[crtc_idx];
        crtc.active_scanout_res = res_id;
        crtc.crtc.fb_id = fb_id;
        crtc.crtc.x = x;
        crtc.crtc.y = y;
        if let Some(m) = mode {
            crtc.crtc.mode = Some(m.clone());
            crtc.crtc.mode_valid = true;
        }
        if crtc_idx == 0 && st.fbcon_res_id == 0 {
            st.fbcon_dirty = true;
        }
        st.call_flush_2d(res_id, 0, 0, fb_w, fb_h)?;
        Ok(())
    }

    /// Add a framebuffer owned by `file_id` over the dumb buffer `cmd.handle`
    /// (Linux `drm_mode_addfb`).
    pub fn add_fb(&self, file_id: u64, cmd: &GfxModeFbCmd) -> Result<u32, KernelError> {
        let GfxModeFbCmd {
            width,
            height,
            pitch,
            bpp,
            handle,
            ..
        } = *cmd;
        if width == 0 || height == 0 || bpp == 0 {
            return Err(KernelError::InvalidArgument);
        }
        let mut st = self.state.lock();
        if st.ops.is_none() {
            return Err(KernelError::NotFound);
        }
        if st.framebuffers.len() >= MAX_FRAMEBUFFERS {
            return Err(KernelError::OutOfMemory);
        }
        let idx = st
            .dumb_buffers
            .iter()
            .position(|d| d.owner == file_id && d.handle == handle && !d.handle_closed)
            .ok_or(KernelError::NotFound)?;
        let dumb = &st.dumb_buffers[idx];
        if width > dumb.width || height > dumb.height || pitch != dumb.pitch || bpp != dumb.bpp {
            return Err(KernelError::InvalidArgument);
        }
        let needed = u64::from(pitch)
            .checked_mul(u64::from(height))
            .ok_or(KernelError::InvalidArgument)?;
        if needed > dumb.size {
            return Err(KernelError::InvalidArgument);
        }

        let res_id = dumb.resource_id;
        st.framebuffers
            .try_reserve(1)
            .map_err(|_| KernelError::OutOfMemory)?;
        st.dumb_buffers[idx].fb_refs = st.dumb_buffers[idx].fb_refs.saturating_add(1);
        let fb_id = st.next_fb_id;
        st.next_fb_id = st.next_fb_id.wrapping_add(1).max(1);
        let fb = GfxFramebuffer::new(fb_id, width, height);
        st.framebuffers.push(FbEntry {
            owner: file_id,
            fb,
            resource_id: res_id,
        });
        Ok(fb_id)
    }

    /// Remove a framebuffer owned by `file_id`.
    pub fn rm_fb(&self, file_id: u64, fb_id: u32) -> Result<(), KernelError> {
        let restore = {
            let mut st = self.state.lock();
            let pos = st
                .framebuffers
                .iter()
                .position(|f| f.owner == file_id && f.fb.id == fb_id)
                .ok_or(KernelError::NotFound)?;
            let removed = st.framebuffers.remove(pos);
            let mut restore = false;
            for i in 0..st.crtcs.len() {
                if st.crtcs[i].crtc.fb_id == fb_id && st.deactivate_crtc(i) {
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

    /// Create a dumb buffer owned by `file_id`.
    pub fn create_dumb(
        &self,
        file_id: u64,
        width: u32,
        height: u32,
        bpp: u32,
    ) -> Result<DumbBuffer, KernelError> {
        if width == 0 || height == 0 || width > MAX_DUMB_DIM || height > MAX_DUMB_DIM {
            return Err(KernelError::InvalidArgument);
        }
        let expected_bpp = {
            let st = self.state.lock();
            if st.ops.is_none() {
                return Err(KernelError::NotFound);
            }
            if st.dumb_buffers.len() >= MAX_DUMB_BUFFERS {
                return Err(KernelError::OutOfMemory);
            }
            st.format.bytes_per_pixel() * 8
        };
        if bpp != expected_bpp {
            return Err(KernelError::InvalidArgument);
        }
        let bytes_pp = bpp / 8;
        let pitch = width
            .checked_mul(bytes_pp)
            .and_then(|p| p.checked_add(3))
            .map(|p| p & !3)
            .ok_or(KernelError::InvalidArgument)?;
        let raw_size = u64::from(pitch)
            .checked_mul(u64::from(height))
            .ok_or(KernelError::InvalidArgument)?;
        let size = (raw_size
            .checked_add(PAGE_SIZE - 1)
            .ok_or(KernelError::OutOfMemory)?)
            & PAGE_MASK;
        let size_usize = usize::try_from(size).map_err(|_| KernelError::OutOfMemory)?;

        // Allocate backing pages outside `DrmCore.state`.
        let (backing, sg) = DumbBacking::alloc(size_usize)?;

        let mut st = self.state.lock();
        if st.ops.is_none() {
            return Err(KernelError::NotFound);
        }
        if st.dumb_buffers.len() >= MAX_DUMB_BUFFERS {
            return Err(KernelError::OutOfMemory);
        }
        st.dumb_buffers
            .try_reserve(1)
            .map_err(|_| KernelError::OutOfMemory)?;

        let mmap_offset = st.next_mmap_offset;
        let next_off = st
            .next_mmap_offset
            .checked_add(size)
            .and_then(|v| v.checked_add(PAGE_SIZE))
            .ok_or(KernelError::OutOfMemory)?;

        let res_id = st.alloc_res_id();
        st.call_create_resource(res_id, width, height, &sg)?;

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
            backing,
            fb_refs: 0,
            handle_closed: false,
        });
        Ok(DumbBuffer {
            handle,
            pitch,
            size,
        })
    }

    /// Return the fake mmap offset for a dumb buffer owned by `file_id`.
    pub fn map_dumb(&self, file_id: u64, handle: u32) -> Result<u64, KernelError> {
        let st = self.state.lock();
        st.dumb_buffers
            .iter()
            .find(|d| d.owner == file_id && d.handle == handle && !d.handle_closed)
            .map(|d| d.mmap_offset)
            .ok_or(KernelError::NotFound)
    }

    /// Destroy a dumb buffer handle owned by `file_id`.
    pub fn destroy_dumb(&self, file_id: u64, handle: u32) -> Result<(), KernelError> {
        let mut st = self.state.lock();
        let entry = st
            .dumb_buffers
            .iter_mut()
            .find(|d| d.owner == file_id && d.handle == handle && !d.handle_closed)
            .ok_or(KernelError::NotFound)?;
        entry.handle_closed = true;
        st.reap_dead_dumbs();
        Ok(())
    }

    /// True if framebuffer `fb_id` exists and is owned by `file_id`.
    pub fn has_fb(&self, file_id: u64, fb_id: u32) -> bool {
        let st = self.state.lock();
        st.ops.is_some()
            && st
                .framebuffers
                .iter()
                .any(|f| f.owner == file_id && f.fb.id == fb_id)
    }

    /// Flush dirty framebuffer regions (`DRM_IOCTL_MODE_DIRTYFB`; empty `clips` = full FB).
    pub fn dirty_fb(
        &self,
        file_id: u64,
        fb_id: u32,
        clips: &[(u32, u32, u32, u32)],
    ) -> Result<(), KernelError> {
        let st = self.state.lock();
        if st.ops.is_none() {
            return Err(KernelError::NotFound);
        }
        let (res_id, fb_w, fb_h) = st
            .framebuffers
            .iter()
            .find(|f| f.owner == file_id && f.fb.id == fb_id)
            .map(|f| (f.resource_id, f.fb.width, f.fb.height))
            .ok_or(KernelError::NotFound)?;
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

    /// Validate an `mmap` request on `/dev/dri/cardN` by `file_id`.
    pub fn mmap(
        &self,
        file_id: u64,
        req: &crate::fs::MmapReq,
    ) -> Result<crate::fs::MmapSpec, KernelError> {
        if !req.shared || req.len == 0 {
            return Err(KernelError::InvalidArgument);
        }
        let region = {
            let st = self.state.lock();
            st.dumb_buffers
                .iter()
                .find(|d| {
                    d.owner == file_id
                        && !d.handle_closed
                        && d.mmap_offset == req.offset
                        && req.len <= d.size
                })
                .and_then(|d| d.backing.shared())
        }
        .ok_or(KernelError::InvalidArgument)?;
        Ok(crate::fs::MmapSpec::driver_pages(region))
    }

    /// Release all per-open resources (FBs, dumb buffers) owned by `file_id` on close.
    pub fn file_close(&self, file_id: u64) {
        let restored = {
            let mut st = self.state.lock();
            let mut active_crtcs = 0u32;
            let mut i = 0;
            while i < st.framebuffers.len() {
                if st.framebuffers[i].owner == file_id {
                    let removed = st.framebuffers.swap_remove(i);
                    for (idx, crtc) in st.crtcs.iter().enumerate() {
                        if crtc.crtc.fb_id == removed.fb.id {
                            active_crtcs |= 1u32 << idx;
                        }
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
            let mut restored = false;
            for idx in 1..st.crtcs.len() {
                if (active_crtcs & (1u32 << idx)) != 0 {
                    let _ = st.deactivate_crtc(idx);
                }
            }
            if (active_crtcs & 1) != 0 {
                if st.restore_fbcon_scanout() {
                    restored = true;
                } else {
                    // Drivers sharing the boot firmware framebuffer (`attach_fbcon == false`)
                    // need `fbcon_restore()` to repaint the foreground VT.
                    restored = st.deactivate_crtc(0);
                }
            }
            st.reap_dead_dumbs();
            restored
        };
        if restored {
            fbcon_restore();
        }
    }

    /// Invoked on last open file close (`drm_lastclose` / fbcon restore hook).
    pub fn lastclose(&self) {
        let restored = {
            let mut st = self.state.lock();
            for idx in 1..st.crtcs.len() {
                if st.crtcs[idx].active_scanout_res != 0 {
                    let _ = st.deactivate_crtc(idx);
                }
            }
            if st.restore_fbcon_scanout() {
                true
            } else if st.fbcon_res_id == 0 && core::mem::take(&mut st.fbcon_dirty) {
                if !st.crtcs.is_empty() && st.crtcs[0].active_scanout_res != 0 {
                    let scanout_id = st.crtcs[0].scanout_id;
                    let _ = st.call_set_scanout(scanout_id, 0, 0, 0, 0, 0);
                    st.crtcs[0].clear_active();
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

/// Allocate and attach an optional `fbcon` scanout surface on head 0.
///
/// Decides attachment before touching hardware scanout so a non-attaching card
/// never disables or blanks an already-active display.
fn attach_fbcon_scanout(dev: &Arc<DrmCore>) -> Result<u64, KernelError> {
    if !can_attach_scanout() {
        return Ok(0);
    }
    let (scanout_id, width, height, format) = {
        let st = dev.state.lock();
        let Some(head0) = st.crtcs.first() else {
            return Ok(0);
        };
        (head0.scanout_id, head0.width, head0.height, st.format)
    };
    let bpp = format.bytes_per_pixel();
    let pitch = width.saturating_mul(bpp);
    let fb_size = u64::from(pitch).saturating_mul(u64::from(height));
    let alloc_len = (usize::try_from(fb_size).unwrap_or(0) + (PAGE_SIZE as usize - 1))
        & !(PAGE_SIZE as usize - 1);

    let Ok(region) = SharedRegion::new_pg_vec(alloc_len).and_then(try_arc) else {
        return Ok(0);
    };
    let Ok(sg) = region_to_sg(&region) else {
        return Ok(0);
    };

    let rid = {
        let mut st = dev.state.lock();
        let rid = st.alloc_res_id();
        if st.call_create_resource(rid, width, height, &sg).is_ok() {
            st.fbcon_res_id = rid;
            st.fbcon_region = Some(Arc::clone(&region));
            rid
        } else {
            st.call_destroy_resource(rid);
            return Ok(0);
        }
    };

    let fb_info = FramebufferInfo::new(0, fb_size, width, height, pitch, format);
    let flush_ops: Arc<dyn FbFlushOps> = try_arc(DrmFbFlush {
        dev: Arc::clone(dev),
    })?;

    match attach_scanout(&fb_info, region, Some(flush_ops)) {
        Ok(Some(tok)) => {
            let mut st = dev.state.lock();
            if st
                .call_set_scanout(scanout_id, rid, 0, 0, width, height)
                .is_ok()
            {
                st.crtcs[0].active_scanout_res = rid;
                let _ = st.call_flush_2d(rid, 0, 0, width, height);
                Ok(tok)
            } else {
                drop(st);
                detach_scanout(tok);
                let mut st = dev.state.lock();
                st.fbcon_res_id = 0;
                st.fbcon_region = None;
                st.call_destroy_resource(rid);
                Ok(0)
            }
        }
        Ok(None) | Err(_) => {
            // Never touch hardware scanout when `fbcon` did not attach.
            let mut st = dev.state.lock();
            st.fbcon_res_id = 0;
            st.fbcon_region = None;
            st.call_destroy_resource(rid);
            Ok(0)
        }
    }
}

/// RAII rollback guard for [`register_drm_device`].
struct RegGuard {
    dev: Arc<DrmCore>,
    fbcon_token: u64,
    minor: Option<u32>,
    armed: bool,
}

impl Drop for RegGuard {
    fn drop(&mut self) {
        if self.armed {
            self.dev.detach(self.fbcon_token, self.minor);
        }
    }
}

/// Owned RAII handle to a registered [`DrmCore`] device (`/dev/dri/cardN`).
pub struct DrmRegistration {
    dev: Arc<DrmCore>,
    minor: u32,
    fbcon_token: u64,
    unregistered: AtomicBool,
}

impl DrmRegistration {
    /// Assigned `/dev/dri/cardN` minor number.
    #[inline]
    pub fn minor(&self) -> u32 {
        self.minor
    }

    /// Synchronously detach `fbcon`, `/dev/dri/cardN`, and backend callbacks.
    /// Idempotent.
    pub fn unregister(&self) {
        if self.unregistered.swap(true, Ordering::AcqRel) {
            return;
        }
        self.dev.detach(self.fbcon_token, Some(self.minor));
    }
}

impl Drop for DrmRegistration {
    fn drop(&mut self) {
        self.unregister();
    }
}

/// Register a [`DrmCore`] device with optional `fbcon` handover and `/dev/dri/cardN`.
pub fn register_drm_device(
    cfg: DrmConfig,
    ops: Arc<dyn ScanoutOps>,
) -> Result<DrmRegistration, KernelError> {
    let attach_fbcon = cfg.attach_fbcon;
    let dev = DrmCore::new(cfg, ops)?;
    let mut guard = RegGuard {
        dev: Arc::clone(&dev),
        fbcon_token: 0,
        minor: None,
        armed: true,
    };
    if attach_fbcon {
        guard.fbcon_token = attach_fbcon_scanout(&dev)?;
    }
    let minor = register_gfx_device(Arc::clone(&dev))?;
    guard.minor = Some(minor);
    guard.armed = false;
    Ok(DrmRegistration {
        dev,
        minor,
        fbcon_token: guard.fbcon_token,
        unregistered: AtomicBool::new(false),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gfx::ioctl::{
        GFX_MODE_CONNECTOR_DisplayPort, GFX_MODE_CONNECTOR_HDMIA, GFX_MODE_ENCODER_TMDS,
    };
    use alloc::vec;
    use core::sync::atomic::AtomicUsize;

    /// An ADDFB request for a 32 bpp, depth 24 framebuffer
    fn fb_cmd(width: u32, height: u32, pitch: u32, handle: u32) -> GfxModeFbCmd {
        GfxModeFbCmd {
            fb_id: 0,
            width,
            height,
            pitch,
            bpp: 32,
            depth: 24,
            handle,
        }
    }

    fn mode_set<'a>(
        crtc_id: u32,
        fb_id: u32,
        (x, y): (u32, u32),
        connectors: &'a [u32],
        mode: Option<&'a GfxModeInfo>,
    ) -> GfxModeSet<'a> {
        GfxModeSet {
            crtc_id,
            fb_id,
            x,
            y,
            connectors,
            mode,
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum OpEvent {
        Create {
            res_id: u32,
            w: u32,
            h: u32,
            fmt: PixelFormat,
            sg_len: usize,
        },
        Destroy {
            res_id: u32,
        },
        SetScanout {
            scanout_id: u32,
            res_id: u32,
            x: u32,
            y: u32,
            w: u32,
            h: u32,
        },
        Flush {
            res_id: u32,
            x: u32,
            y: u32,
            w: u32,
            h: u32,
        },
    }

    struct FakeScanout {
        events: Mutex<Vec<OpEvent>>,
        drops: Arc<AtomicUsize>,
    }

    impl FakeScanout {
        fn new() -> (Arc<Self>, Arc<AtomicUsize>) {
            let drops = Arc::new(AtomicUsize::new(0));
            let fake = Arc::new(Self {
                events: Mutex::new(Vec::new()),
                drops: Arc::clone(&drops),
            });
            (fake, drops)
        }

        fn take_events(&self) -> Vec<OpEvent> {
            core::mem::take(&mut *self.events.lock())
        }
    }

    impl Drop for FakeScanout {
        fn drop(&mut self) {
            self.drops.fetch_add(1, Ordering::AcqRel);
        }
    }

    impl ScanoutOps for FakeScanout {
        fn create_resource(
            &self,
            resource_id: u32,
            width: u32,
            height: u32,
            format: PixelFormat,
            sg: &[SgRun],
        ) -> Result<(), KernelError> {
            self.events.lock().push(OpEvent::Create {
                res_id: resource_id,
                w: width,
                h: height,
                fmt: format,
                sg_len: sg.len(),
            });
            Ok(())
        }

        fn destroy_resource(&self, resource_id: u32) {
            self.events.lock().push(OpEvent::Destroy {
                res_id: resource_id,
            });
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
            self.events.lock().push(OpEvent::SetScanout {
                scanout_id,
                res_id: resource_id,
                x,
                y,
                w,
                h,
            });
            Ok(())
        }

        fn flush_2d(
            &self,
            resource_id: u32,
            x: u32,
            y: u32,
            w: u32,
            h: u32,
        ) -> Result<(), KernelError> {
            self.events.lock().push(OpEvent::Flush {
                res_id: resource_id,
                x,
                y,
                w,
                h,
            });
            Ok(())
        }
    }

    fn dual_head_config() -> DrmConfig {
        DrmConfig {
            name: String::from("fake_dual"),
            desc: String::from("Dual-head fake DRM"),
            version: (1, 2, 3),
            date: String::from("20261222"),
            format: PixelFormat::Xrgb8888,
            heads: vec![
                HeadConfig {
                    scanout_id: 0,
                    width: 1920,
                    height: 1080,
                    refresh_hz: 60,
                    connector_type: GFX_MODE_CONNECTOR_HDMIA,
                    encoder_type: GFX_MODE_ENCODER_TMDS,
                    extra_modes: vec![GfxModeInfo::new(1280, 720, 60)],
                },
                HeadConfig {
                    scanout_id: 1,
                    width: 1280,
                    height: 800,
                    refresh_hz: 75,
                    connector_type: GFX_MODE_CONNECTOR_DisplayPort,
                    encoder_type: GFX_MODE_ENCODER_TMDS,
                    extra_modes: Vec::new(),
                },
            ],
            attach_fbcon: false,
        }
    }

    #[test]
    fn multi_head_resources_and_modeset_lifecycle() {
        let (fake, drops) = FakeScanout::new();
        let dev = DrmCore::new(dual_head_config(), Arc::clone(&fake) as Arc<dyn ScanoutOps>)
            .expect("DrmCore::new");

        // Driver metadata
        assert_eq!(dev.name(), "fake_dual");
        assert_eq!(dev.desc(), "Dual-head fake DRM");
        assert_eq!(dev.version(), (1, 2, 3));
        assert_eq!(dev.date(), "20261222");
        assert_eq!(dev.get_cap(GFX_CAP_DUMB_BUFFER), Ok(1));
        assert_eq!(dev.get_cap(GFX_CAP_PRIME), Ok(0));

        // GETRESOURCES: 2 connectors, 2 encoders, 2 CRTCs, 0 FBs
        let res = dev.get_resources(1);
        assert_eq!(res.connector_ids.len(), 2);
        assert_eq!(res.encoder_ids.len(), 2);
        assert_eq!(res.crtc_ids.len(), 2);
        assert!(res.fb_ids.is_empty());

        let (conn0_id, conn1_id) = (res.connector_ids[0], res.connector_ids[1]);
        let (enc0_id, enc1_id) = (res.encoder_ids[0], res.encoder_ids[1]);
        let (crtc0_id, crtc1_id) = (res.crtc_ids[0], res.crtc_ids[1]);

        // GETCONNECTOR for both heads + invalid ID
        let conn0 = dev.get_connector(conn0_id).unwrap();
        assert_eq!(conn0.connector_type, GFX_MODE_CONNECTOR_HDMIA);
        assert_eq!(conn0.connector_type_id, 1);
        assert_eq!(conn0.encoder_id, enc0_id);
        assert_eq!(conn0.encoder_ids, vec![enc0_id]);
        assert_eq!(conn0.modes.len(), 2);
        assert_eq!(
            (conn0.modes[0].hdisplay, conn0.modes[0].vdisplay),
            (1920, 1080)
        );
        assert_eq!(
            (conn0.modes[1].hdisplay, conn0.modes[1].vdisplay),
            (1280, 720)
        );

        let conn1 = dev.get_connector(conn1_id).unwrap();
        assert_eq!(conn1.connector_type, GFX_MODE_CONNECTOR_DisplayPort);
        assert_eq!(conn1.connector_type_id, 1);
        assert_eq!(conn1.encoder_id, enc1_id);
        assert_eq!(conn1.modes.len(), 1);
        assert_eq!(
            (
                conn1.modes[0].hdisplay,
                conn1.modes[0].vdisplay,
                conn1.modes[0].vrefresh
            ),
            (1280, 800, 75)
        );
        assert_eq!(dev.get_connector(999).unwrap_err(), KernelError::NotFound);

        // GETENCODER: verify `possible_crtcs` bitmasks (bit 0 vs bit 1)
        let enc0 = dev.get_encoder(enc0_id).unwrap();
        assert_eq!(enc0.crtc_id, crtc0_id);
        assert_eq!(enc0.possible_crtcs, 1 << 0);
        let enc1 = dev.get_encoder(enc1_id).unwrap();
        assert_eq!(enc1.crtc_id, crtc1_id);
        assert_eq!(enc1.possible_crtcs, 1 << 1);
        assert_eq!(dev.get_encoder(999).unwrap_err(), KernelError::NotFound);

        // GETCRTC: verify both heads initialized
        let crtc0 = dev.get_crtc(crtc0_id).unwrap();
        assert_eq!(crtc0.fb_id, 0);
        assert!(crtc0.mode_valid);
        let crtc1 = dev.get_crtc(crtc1_id).unwrap();
        assert_eq!(crtc1.fb_id, 0);
        assert!(crtc1.mode_valid);
        assert_eq!(dev.get_crtc(999).unwrap_err(), KernelError::NotFound);

        // CREATE_DUMB + MAP_DUMB for two buffers on client file 1
        assert_eq!(
            dev.create_dumb(1, 64, 64, 16).unwrap_err(),
            KernelError::InvalidArgument
        );
        let d0 = dev.create_dumb(1, 640, 480, 32).unwrap();
        let d1 = dev.create_dumb(1, 320, 200, 32).unwrap();
        assert_eq!(d0.pitch, 640 * 4);
        assert_eq!(d1.pitch, 320 * 4);
        let off0 = dev.map_dumb(1, d0.handle).unwrap();
        let off1 = dev.map_dumb(1, d1.handle).unwrap();
        assert_ne!(off0, off1);
        // Client isolation: file 2 cannot map file 1's handle
        assert_eq!(dev.map_dumb(2, d0.handle), Err(KernelError::NotFound));

        // ADDFB for both buffers
        let fb0 = dev
            .add_fb(1, &fb_cmd(640, 480, d0.pitch, d0.handle))
            .unwrap();
        let fb1 = dev
            .add_fb(1, &fb_cmd(320, 200, d1.pitch, d1.handle))
            .unwrap();
        assert_eq!(dev.get_resources(1).fb_ids, vec![fb0, fb1]);
        assert!(dev.get_resources(2).fb_ids.is_empty());
        assert!(dev.has_fb(1, fb0));
        assert!(!dev.has_fb(2, fb0));

        // Cross-wired connector/CRTC rejected with InvalidArgument
        assert_eq!(
            dev.set_crtc(1, &mode_set(crtc1_id, fb1, (0, 0), &[conn0_id], None)),
            Err(KernelError::InvalidArgument)
        );
        assert_eq!(
            dev.set_crtc(1, &mode_set(crtc0_id, fb0, (0, 0), &[conn1_id], None)),
            Err(KernelError::InvalidArgument)
        );

        let _ = fake.take_events();

        // SETCRTC independently on head 0 (scanout 0) and head 1 (scanout 1)
        dev.set_crtc(
            1,
            &mode_set(crtc0_id, fb0, (0, 0), &[conn0_id], Some(&conn0.modes[0])),
        )
        .unwrap();
        dev.set_crtc(
            1,
            &mode_set(crtc1_id, fb1, (10, 20), &[conn1_id], Some(&conn1.modes[0])),
        )
        .unwrap();

        assert_eq!(dev.get_crtc(crtc0_id).unwrap().fb_id, fb0);
        assert_eq!(dev.get_crtc(crtc1_id).unwrap().fb_id, fb1);
        assert_eq!(dev.get_crtc(crtc1_id).unwrap().x, 10);
        assert_eq!(dev.get_crtc(crtc1_id).unwrap().y, 20);

        let evs = fake.take_events();
        assert_eq!(
            evs,
            vec![
                OpEvent::SetScanout {
                    scanout_id: 0,
                    res_id: 1,
                    x: 0,
                    y: 0,
                    w: 640,
                    h: 480,
                },
                OpEvent::Flush {
                    res_id: 1,
                    x: 0,
                    y: 0,
                    w: 640,
                    h: 480,
                },
                OpEvent::SetScanout {
                    scanout_id: 1,
                    res_id: 2,
                    x: 10,
                    y: 20,
                    w: 310,
                    h: 180,
                },
                OpEvent::Flush {
                    res_id: 2,
                    x: 0,
                    y: 0,
                    w: 320,
                    h: 200,
                },
            ]
        );

        // DIRTYFB with clipped rects on head 1 and full flush on head 0
        dev.dirty_fb(1, fb1, &[(5, 10, 25, 40), (20, 30, 50, 60)])
            .unwrap();
        dev.dirty_fb(1, fb0, &[]).unwrap();
        assert_eq!(
            fake.take_events(),
            vec![
                OpEvent::Flush {
                    res_id: 2,
                    x: 5,
                    y: 10,
                    w: 45,
                    h: 50,
                },
                OpEvent::Flush {
                    res_id: 1,
                    x: 0,
                    y: 0,
                    w: 640,
                    h: 480,
                },
            ]
        );

        // DESTROY_DUMB on d1 while fb1 still holds a ref must defer destroy_resource
        dev.destroy_dumb(1, d1.handle).unwrap();
        assert!(fake.take_events().is_empty());

        // RMFB on fb1 disables scanout 1 AND reaps d1's host resource, leaving head 0 untouched
        dev.rm_fb(1, fb1).unwrap();
        assert_eq!(dev.get_crtc(crtc1_id).unwrap().fb_id, 0);
        assert_eq!(dev.get_crtc(crtc0_id).unwrap().fb_id, fb0);
        assert_eq!(
            fake.take_events(),
            vec![
                OpEvent::SetScanout {
                    scanout_id: 1,
                    res_id: 0,
                    x: 0,
                    y: 0,
                    w: 0,
                    h: 0,
                },
                OpEvent::Destroy { res_id: 2 },
            ]
        );

        // Teardown via detach() disables remaining active scanout (head 0),
        // destroys remaining dumb resource (res_id 1), and drops `FakeScanout`.
        drop(fake);
        assert_eq!(drops.load(Ordering::Acquire), 0);
        dev.detach(0, None);
        assert_eq!(drops.load(Ordering::Acquire), 1);

        // Subsequent operations after detach fail with NotFound
        assert_eq!(
            dev.create_dumb(1, 64, 64, 32).unwrap_err(),
            KernelError::NotFound
        );
        assert_eq!(
            dev.set_crtc(1, &mode_set(crtc0_id, fb0, (0, 0), &[conn0_id], None)),
            Err(KernelError::NotFound)
        );
        assert!(!dev.has_fb(1, fb0));
    }

    #[test]
    fn file_close_cleans_up_both_heads_and_dumbs() {
        let (fake, _drops) = FakeScanout::new();
        let dev = DrmCore::new(dual_head_config(), Arc::clone(&fake) as Arc<dyn ScanoutOps>)
            .expect("DrmCore::new");
        let res = dev.get_resources(1);

        let d0 = dev.create_dumb(1, 128, 128, 32).unwrap();
        let fb0 = dev
            .add_fb(1, &fb_cmd(128, 128, d0.pitch, d0.handle))
            .unwrap();
        dev.set_crtc(
            1,
            &mode_set(res.crtc_ids[0], fb0, (0, 0), &[res.connector_ids[0]], None),
        )
        .unwrap();

        let d1 = dev.create_dumb(1, 128, 128, 32).unwrap();
        let fb1 = dev
            .add_fb(1, &fb_cmd(128, 128, d1.pitch, d1.handle))
            .unwrap();
        dev.set_crtc(
            1,
            &mode_set(res.crtc_ids[1], fb1, (0, 0), &[res.connector_ids[1]], None),
        )
        .unwrap();
        let _ = fake.take_events();

        dev.file_close(1);
        assert_eq!(dev.get_crtc(res.crtc_ids[0]).unwrap().fb_id, 0);
        assert_eq!(dev.get_crtc(res.crtc_ids[1]).unwrap().fb_id, 0);
        assert!(dev.get_resources(1).fb_ids.is_empty());

        let evs = fake.take_events();
        assert!(evs.contains(&OpEvent::SetScanout {
            scanout_id: 0,
            res_id: 0,
            x: 0,
            y: 0,
            w: 0,
            h: 0,
        }));
        assert!(evs.contains(&OpEvent::SetScanout {
            scanout_id: 1,
            res_id: 0,
            x: 0,
            y: 0,
            w: 0,
            h: 0,
        }));
        assert!(evs.contains(&OpEvent::Destroy { res_id: 1 }));
        assert!(evs.contains(&OpEvent::Destroy { res_id: 2 }));
    }

    #[test]
    fn config_validation_rejects_empty_or_oversized_heads() {
        let (fake, drops) = FakeScanout::new();
        let mut cfg = dual_head_config();
        cfg.heads.clear();
        assert_eq!(
            DrmCore::new(cfg, Arc::clone(&fake) as Arc<dyn ScanoutOps>).err(),
            Some(KernelError::InvalidArgument)
        );

        let bad_dim = DrmConfig::single_head(
            String::from("bad"),
            String::from("bad"),
            MAX_DUMB_DIM + 1,
            480,
            PixelFormat::Xrgb8888,
            60,
            false,
        );
        assert_eq!(
            DrmCore::new(bad_dim, fake as Arc<dyn ScanoutOps>).err(),
            Some(KernelError::InvalidArgument)
        );
        assert_eq!(drops.load(Ordering::Acquire), 1);
    }
}
