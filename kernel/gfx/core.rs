//! Data-Driven 2D DRM/KMS Core & `fbcon` Scanout Manager (`kernel/gfx/core.rs`).
//!
//! Provides a hardware- and ABI-independent DRM/KMS core ([`DrmCore`]) over
//! the safe KMS-native [`DrmOps`] trait:
//! - Data-driven multi-head mode objects (connectors, encoders, CRTCs) built
//!   from [`DrmConfig`] / [`DrmHeadConfig`] tables (1-head drivers are simply a
//!   1-element head list; multi-head GPUs work directly via the same tables).
//! - Per-open-file dumb buffers (`SharedRegion`-backed with `VM_MIXEDMAP`
//!   `mmap`), framebuffers (`ADDFB`/`RMFB`), `SETCRTC`, `DIRTYFB`, and
//!   `file_close`/`lastclose` lifecycle management.
//! - Dynamic `fbcon` scanout handover on head 0 with coalescing `SYSTEM_WQ`
//!   flush work and RAII registration/teardown ([`DrmRegistration`]).
//!
//! All [`DrmOps`] callbacks are serialized by `DrmCore.state` (sleeping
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
    DRM_CAP_DUMB_BUFFER, DRM_CAP_PRIME, DRM_CAP_TIMESTAMP_MONOTONIC, DRM_MODE_CONNECTOR_VIRTUAL,
    DRM_MODE_ENCODER_VIRTUAL, DrmModeFbCmd,
};
use crate::gfx::mode::{
    DrmConnector, DrmCrtc, DrmEncoder, DrmFramebuffer, DrmModeInfo, DrmModeResources, DrmModeSet,
};
use crate::gfx::{register_drm_chardev, unregister_drm_chardev};
use crate::mm::vma::shared::SharedRegion;
use crate::mm::{PAGE_MASK, PAGE_SIZE};
use crate::sync::Mutex;
use crate::util::error::KernelError;
use crate::util::kalloc::{try_arc, try_arc_with};

/// Maximum framebuffer / dumb-buffer dimension (width or height) in pixels.
const MAX_DUMB_DIM: u32 = 8192;
/// Maximum number of heads per DRM device (bounded by `possible_crtcs: u32` bitmask).
const MAX_HEADS: usize = 32;
const MAX_DUMB_BUFFERS: usize = 256;
const MAX_FRAMEBUFFERS: usize = 256;

/// Dumb buffer descriptor returned from `CREATE_DUMB`.
#[derive(Debug, Clone, Copy)]
pub struct DrmDumbBuffer {
    /// Handle for this buffer (used in subsequent operations)
    pub handle: u32,
    /// Pitch (bytes per scanline) - may be larger than width * bpp/8
    pub pitch: u32,
    /// Total buffer size in bytes
    pub size: u64,
}

/// One physical scatter-gather run (`phys_addr`, `len` bytes) for backing memory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DrmSgEntry {
    pub phys_addr: u64,
    pub len: u32,
}

/// 2D rectangle in framebuffer pixel coordinates (Linux `struct drm_rect`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DrmRect {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

impl DrmRect {
    /// Construct a rectangle `(x, y, width, height)`.
    pub const fn new(x: u32, y: u32, width: u32, height: u32) -> Self {
        Self {
            x,
            y,
            width,
            height,
        }
    }

    /// Intersect two rectangles, returning `None` if disjoint or empty.
    pub fn intersect(self, other: Self) -> Option<Self> {
        let x0 = self.x.max(other.x);
        let y0 = self.y.max(other.y);
        let x1 = self
            .x
            .saturating_add(self.width)
            .min(other.x.saturating_add(other.width));
        let y1 = self
            .y
            .saturating_add(self.height)
            .min(other.y.saturating_add(other.height));
        (x0 < x1 && y0 < y1).then(|| Self {
            x: x0,
            y: y0,
            width: x1 - x0,
            height: y1 - y0,
        })
    }
}

/// Borrowed framebuffer descriptor passed to [`DrmOps::fb_create`] and
/// [`DrmOps::plane_update`].
#[derive(Clone, Copy, Debug)]
pub struct DrmFbInfo<'a> {
    pub width: u32,
    pub height: u32,
    pub pitch: u32,
    pub format: PixelFormat,
    pub sg: &'a [DrmSgEntry],
}

/// Primary-plane commit descriptor passed to [`DrmOps::plane_update`].
#[derive(Clone, Copy, Debug)]
pub struct DrmPlaneUpdate<'a> {
    /// 0-based CRTC index matching `DrmConfig.heads`.
    pub crtc_idx: u32,
    /// Active framebuffer geometry and pinned backing SG list.
    pub fb: DrmFbInfo<'a>,
    /// Opaque driver-private token returned by [`DrmOps::fb_create`].
    pub fb_priv: u64,
    /// Visible source viewport inside `fb`.
    pub src: DrmRect,
    /// Damaged region in `fb` coordinates (already clipped to `src`).
    pub damage: DrmRect,
    /// True on framebuffer bind/modeset (`SETCRTC` / `fbcon` attach & restore);
    /// false on incremental damage flush (`DIRTYFB` / `fbcon` flush).
    pub fb_changed: bool,
}

/// Safe KMS-native display backend trait for [`DrmCore`].
///
/// Mirrors Linux's framebuffer, primary-plane, and CRTC helper callbacks:
/// - `fb_create` / `fb_destroy` (`drm_mode_config_funcs.fb_create`,
///   `drm_framebuffer_funcs.destroy`)
/// - `plane_update` (`drm_plane_helper_funcs.atomic_update`)
/// - `crtc_disable` (`drm_crtc_helper_funcs.atomic_disable`)
///
/// All methods run in sleepable thread context serialized by `DrmCore.state`
/// and are never invoked after [`DrmRegistration::unregister`] returns.
pub trait DrmOps: Send + Sync + 'static {
    /// Create optional driver-private state for a framebuffer, returning an
    /// opaque `fb_priv` token. Backing pages in `fb.sg` remain pinned until
    /// after [`DrmOps::fb_destroy`] returns.
    fn fb_create(&self, _fb: &DrmFbInfo<'_>) -> Result<u64, KernelError> {
        Ok(0)
    }

    /// Destroy driver-private state returned by [`DrmOps::fb_create`].
    fn fb_destroy(&self, _fb_priv: u64) {}

    /// Commit a primary-plane update on `update.crtc_idx`.
    fn plane_update(&self, update: &DrmPlaneUpdate<'_>) -> Result<(), KernelError>;

    /// Disable CRTC `crtc_idx`.
    fn crtc_disable(&self, _crtc_idx: u32) -> Result<(), KernelError> {
        Ok(())
    }
}

/// Configuration for one display head (1 connector + 1 encoder + 1 CRTC).
///
/// The 0-based CRTC index passed to [`DrmOps::plane_update`] and
/// [`DrmOps::crtc_disable`] is the head's position in [`DrmConfig::heads`].
#[derive(Debug, Clone)]
pub struct DrmHeadConfig {
    /// Native display width in pixels.
    pub width: u32,
    /// Native display height in pixels.
    pub height: u32,
    /// Refresh rate in Hz (`0` defaults to `60`).
    pub refresh_hz: u32,
    /// DRM connector type (e.g., `DRM_MODE_CONNECTOR_VIRTUAL`).
    pub connector_type: u32,
    /// DRM encoder type (e.g., `DRM_MODE_ENCODER_VIRTUAL`).
    pub encoder_type: u32,
    /// Additional display modes advertised after the preferred native mode.
    pub extra_modes: Vec<DrmModeInfo>,
}

impl DrmHeadConfig {
    /// Construct a virtual display head with the given geometry and refresh rate.
    pub fn virtual_head(width: u32, height: u32, refresh_hz: u32) -> Self {
        Self {
            width,
            height,
            refresh_hz,
            connector_type: DRM_MODE_CONNECTOR_VIRTUAL,
            encoder_type: DRM_MODE_ENCODER_VIRTUAL,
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
    pub heads: Vec<DrmHeadConfig>,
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
        let heads = alloc::vec![DrmHeadConfig::virtual_head(width, height, refresh_hz)];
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

/// Convert `SharedRegion::sg_runs()` into a `Vec<DrmSgEntry>`.
fn region_to_sg(region: &SharedRegion) -> Result<Vec<DrmSgEntry>, KernelError> {
    let runs = region.sg_runs()?;
    let mut sg = Vec::new();
    sg.try_reserve_exact(runs.len())
        .map_err(|_| KernelError::OutOfMemory)?;
    for (phys_addr, len) in runs {
        sg.push(DrmSgEntry { phys_addr, len });
    }
    Ok(sg)
}

/// Backing storage pages for a dumb buffer or kernel framebuffer: kernel
/// `SharedRegion` frames, or a heap-allocated byte slice under host unit tests.
enum BackingPages {
    #[cfg_attr(
        test,
        expect(dead_code, reason = "kernel RAM backing; host tests use Host")
    )]
    Shared(Arc<SharedRegion>),
    #[cfg(test)]
    Host(alloc::boxed::Box<[u8]>),
}

/// Reference-counted pinned backing storage + precomputed SG runs shared
/// between a dumb buffer handle and any live [`FbEntry`] / [`KernelFb`].
struct DrmBacking {
    pages: BackingPages,
    sg: Vec<DrmSgEntry>,
}

impl DrmBacking {
    fn alloc(size: usize) -> Result<Arc<Self>, KernelError> {
        #[cfg(not(test))]
        {
            let region = try_arc(SharedRegion::new_pg_vec(size)?)?;
            Self::from_region(region)
        }
        #[cfg(test)]
        {
            let buf = alloc::vec![0u8; size].into_boxed_slice();
            let phys_addr = buf.as_ptr() as u64;
            let len = u32::try_from(size).map_err(|_| KernelError::OutOfMemory)?;
            try_arc(Self {
                pages: BackingPages::Host(buf),
                sg: alloc::vec![DrmSgEntry { phys_addr, len }],
            })
        }
    }

    fn from_region(region: Arc<SharedRegion>) -> Result<Arc<Self>, KernelError> {
        let sg = region_to_sg(&region)?;
        try_arc(Self {
            pages: BackingPages::Shared(region),
            sg,
        })
    }

    fn shared(&self) -> Option<Arc<SharedRegion>> {
        match &self.pages {
            BackingPages::Shared(r) => Some(Arc::clone(r)),
            #[cfg(test)]
            BackingPages::Host(_) => None,
        }
    }
}

struct ConnectorObj {
    id: u32,
    connector: DrmConnector,
}

struct EncoderObj {
    id: u32,
    encoder: DrmEncoder,
}

/// Which framebuffer is currently active on a CRTC primary plane.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CrtcActiveFb {
    None,
    Fbcon,
    Client(u32),
}

struct CrtcObj {
    id: u32,
    width: u32,
    height: u32,
    active_fb: CrtcActiveFb,
    src: DrmRect,
    crtc: DrmCrtc,
}

impl CrtcObj {
    fn clear_active(&mut self) {
        self.active_fb = CrtcActiveFb::None;
        self.src = DrmRect::default();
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
    width: u32,
    height: u32,
    pitch: u32,
    bpp: u32,
    size: u64,
    mmap_offset: u64,
    backing: Arc<DrmBacking>,
}

struct FbEntry {
    owner: u64,
    fb: DrmFramebuffer,
    pitch: u32,
    backing: Arc<DrmBacking>,
    fb_priv: u64,
}

impl FbEntry {
    fn info(&self, format: PixelFormat) -> DrmFbInfo<'_> {
        DrmFbInfo {
            width: self.fb.width,
            height: self.fb.height,
            pitch: self.pitch,
            format,
            sg: &self.backing.sg,
        }
    }
}

/// Kernel-owned framebuffer backing `fbcon` scanout on head 0.
struct KernelFb {
    width: u32,
    height: u32,
    pitch: u32,
    backing: Arc<DrmBacking>,
    fb_priv: u64,
}

impl KernelFb {
    fn info(&self, format: PixelFormat) -> DrmFbInfo<'_> {
        DrmFbInfo {
            width: self.width,
            height: self.height,
            pitch: self.pitch,
            format,
            sg: &self.backing.sg,
        }
    }
}

struct DrmState {
    /// Detached to `None` inside `detach()` before dropping the backend.
    ops: Option<Arc<dyn DrmOps>>,
    format: PixelFormat,
    resources: DrmModeResources,
    connectors: Vec<ConnectorObj>,
    encoders: Vec<EncoderObj>,
    crtcs: Vec<CrtcObj>,
    /// Dedicated `fbcon` framebuffer on head 0 (`None` if not attached).
    fbcon_fb: Option<KernelFb>,
    /// Client painted directly over boot firmware FB (`fbcon_fb.is_none()`);
    /// needs `fbcon_restore()` on teardown.
    fbcon_dirty: bool,
    dumb_buffers: Vec<DumbEntry>,
    framebuffers: Vec<FbEntry>,
    next_handle: u32,
    next_fb_id: u32,
    next_mmap_offset: u64,
}

impl DrmState {
    fn call_fb_create(&self, fb: &DrmFbInfo<'_>) -> Result<u64, KernelError> {
        let Some(ops) = self.ops.as_ref() else {
            return Err(KernelError::NotFound);
        };
        ops.fb_create(fb)
    }

    fn call_fb_destroy(&self, fb_priv: u64) {
        if let Some(ops) = self.ops.as_ref() {
            ops.fb_destroy(fb_priv);
        }
    }

    fn call_plane_update(&self, update: &DrmPlaneUpdate<'_>) -> Result<(), KernelError> {
        let Some(ops) = self.ops.as_ref() else {
            return Err(KernelError::NotFound);
        };
        ops.plane_update(update)
    }

    fn call_crtc_disable(&self, crtc_idx: u32) -> Result<(), KernelError> {
        let Some(ops) = self.ops.as_ref() else {
            return Err(KernelError::NotFound);
        };
        ops.crtc_disable(crtc_idx)
    }

    /// Restore `fbcon` scanout on head 0 if attached and not already active.
    fn restore_fbcon_scanout(&mut self) -> bool {
        if self.ops.is_none() || self.crtcs.is_empty() {
            return false;
        }
        if self.crtcs[0].active_fb == CrtcActiveFb::Fbcon {
            return false;
        }
        let Some(kfb) = self.fbcon_fb.as_ref() else {
            return false;
        };
        let rect = DrmRect::new(
            0,
            0,
            self.crtcs[0].width.min(kfb.width),
            self.crtcs[0].height.min(kfb.height),
        );
        let update = DrmPlaneUpdate {
            crtc_idx: 0,
            fb: kfb.info(self.format),
            fb_priv: kfb.fb_priv,
            src: rect,
            damage: rect,
            fb_changed: true,
        };
        if self.call_plane_update(&update).is_ok() {
            self.crtcs[0].clear_active();
            self.crtcs[0].active_fb = CrtcActiveFb::Fbcon;
            self.crtcs[0].src = rect;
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
        let _ = self.call_crtc_disable(crtc_idx as u32);
        self.crtcs[crtc_idx].clear_active();
        crtc_idx == 0 && self.fbcon_fb.is_none() && core::mem::take(&mut self.fbcon_dirty)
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

/// Data-driven 2D DRM/KMS device backed by any [`DrmOps`] implementation.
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
    pub fn new(cfg: DrmConfig, ops: Arc<dyn DrmOps>) -> Result<Arc<Self>, KernelError> {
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

        let mut resources = DrmModeResources::new();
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
            let primary_mode = DrmModeInfo::new(head.width, head.height, refresh);

            let mut connector = DrmConnector::new(head.connector_type, type_id);
            connector.set_connected(primary_mode.clone());
            for extra in head.extra_modes {
                connector.modes.push(extra);
            }
            connector.add_encoder(enc_id);
            connector.encoder_id = enc_id;

            let mut encoder = DrmEncoder::new(head.encoder_type);
            encoder.crtc_id = crtc_id;
            encoder.possible_crtcs = 1u32 << idx;

            let mut crtc = DrmCrtc::new();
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
                width: head.width,
                height: head.height,
                active_fb: CrtcActiveFb::None,
                src: DrmRect::default(),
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
                fbcon_fb: None,
                fbcon_dirty: false,
                dumb_buffers: Vec::new(),
                framebuffers: Vec::new(),
                next_handle: 1,
                next_fb_id: 1,
                next_mmap_offset: 0x1000_0000,
            }),
        })
    }

    /// Synchronously detach `fbcon`, `/dev/dri/cardN`, disable all active
    /// CRTCs, destroy framebuffers before releasing their backing pages, and
    /// drop the backend [`DrmOps`] outside `self.state`.
    pub fn detach(&self, fbcon_token: u64, minor: Option<u32>) {
        // 1. Drain `fbcon` flush work and restore fallback console OUTSIDE `self.state`.
        if fbcon_token != 0 {
            detach_scanout(fbcon_token);
        }
        // 2. Remove `/dev/dri/cardN` so no new opens can arrive.
        if let Some(m) = minor {
            unregister_drm_chardev(m);
        }
        // 3. Disable all active CRTCs, destroy framebuffers (backing pinned across
        //    `fb_destroy`), and move backing/ops out of `self.state` to drop unlocked.
        let (fbs, fbcon_fb, dumbs, old_ops) = {
            let mut st = self.state.lock();
            for i in 0..st.crtcs.len() {
                if st.crtcs[i].active_fb != CrtcActiveFb::None {
                    let _ = st.call_crtc_disable(i as u32);
                    st.crtcs[i].clear_active();
                }
            }
            for fb in &st.framebuffers {
                st.call_fb_destroy(fb.fb_priv);
            }
            if let Some(kfb) = st.fbcon_fb.as_ref() {
                st.call_fb_destroy(kfb.fb_priv);
            }
            (
                core::mem::take(&mut st.framebuffers),
                st.fbcon_fb.take(),
                core::mem::take(&mut st.dumb_buffers),
                st.ops.take(),
            )
        };
        // 4. Drop backing regions and backend outside `self.state`.
        drop(fbs);
        drop(fbcon_fb);
        drop(dumbs);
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
        if st.crtcs.is_empty() || st.crtcs[0].active_fb != CrtcActiveFb::Fbcon {
            return;
        }
        let Some(kfb) = st.fbcon_fb.as_ref() else {
            return;
        };
        let src = st.crtcs[0].src;
        if let Some(damage) = DrmRect::new(x, y, w, h).intersect(src) {
            let update = DrmPlaneUpdate {
                crtc_idx: 0,
                fb: kfb.info(st.format),
                fb_priv: kfb.fb_priv,
                src,
                damage,
                fb_changed: false,
            };
            let _ = st.call_plane_update(&update);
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
            DRM_CAP_DUMB_BUFFER | DRM_CAP_TIMESTAMP_MONOTONIC => Ok(1),
            DRM_CAP_PRIME => Ok(0),
            _ => Ok(0),
        }
    }

    /// Snapshot mode resources (connectors, CRTCs, encoders, and FBs owned by `file_id`).
    pub fn get_resources(&self, file_id: u64) -> DrmModeResources {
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
    pub fn get_connector(&self, id: u32) -> Result<DrmConnector, KernelError> {
        let st = self.state.lock();
        st.connectors
            .iter()
            .find(|c| c.id == id)
            .map(|c| c.connector.clone())
            .ok_or(KernelError::NotFound)
    }

    /// Snapshot encoder info by ID.
    pub fn get_encoder(&self, id: u32) -> Result<DrmEncoder, KernelError> {
        let st = self.state.lock();
        st.encoders
            .iter()
            .find(|e| e.id == id)
            .map(|e| e.encoder.clone())
            .ok_or(KernelError::NotFound)
    }

    /// Snapshot CRTC info by ID.
    pub fn get_crtc(&self, id: u32) -> Result<DrmCrtc, KernelError> {
        let st = self.state.lock();
        st.crtcs
            .iter()
            .find(|c| c.id == id)
            .map(|c| c.crtc.clone())
            .ok_or(KernelError::NotFound)
    }

    /// Set CRTC mode and framebuffer owned by `file_id`
    /// (Linux `drm_mode_setcrtc` -> `drm_mode_set_config_internal`).
    pub fn set_crtc(&self, file_id: u64, set: &DrmModeSet<'_>) -> Result<(), KernelError> {
        let DrmModeSet {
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

        if fb_id == 0 {
            st.call_crtc_disable(crtc_idx as u32)?;
            st.crtcs[crtc_idx].clear_active();
            let restore =
                crtc_idx == 0 && st.fbcon_fb.is_none() && core::mem::take(&mut st.fbcon_dirty);
            drop(st);
            if restore {
                fbcon_restore();
            }
            return Ok(());
        }

        let fb_idx = st
            .framebuffers
            .iter()
            .position(|f| f.fb.id == fb_id && f.owner == file_id)
            .ok_or(KernelError::NotFound)?;
        let fb_w = st.framebuffers[fb_idx].fb.width;
        let fb_h = st.framebuffers[fb_idx].fb.height;
        if x >= fb_w || y >= fb_h {
            return Err(KernelError::InvalidArgument);
        }
        let scan_w = fb_w.saturating_sub(x).min(st.crtcs[crtc_idx].width);
        let scan_h = fb_h.saturating_sub(y).min(st.crtcs[crtc_idx].height);
        let src = DrmRect::new(x, y, scan_w, scan_h);
        let update = DrmPlaneUpdate {
            crtc_idx: crtc_idx as u32,
            fb: st.framebuffers[fb_idx].info(st.format),
            fb_priv: st.framebuffers[fb_idx].fb_priv,
            src,
            damage: src,
            fb_changed: true,
        };
        st.call_plane_update(&update)?;

        let crtc = &mut st.crtcs[crtc_idx];
        crtc.active_fb = CrtcActiveFb::Client(fb_id);
        crtc.src = src;
        crtc.crtc.fb_id = fb_id;
        crtc.crtc.x = x;
        crtc.crtc.y = y;
        if let Some(m) = mode {
            crtc.crtc.mode = Some(m.clone());
            crtc.crtc.mode_valid = true;
        }
        if crtc_idx == 0 && st.fbcon_fb.is_none() {
            st.fbcon_dirty = true;
        }
        Ok(())
    }

    /// Add a framebuffer owned by `file_id` over the dumb buffer `cmd.handle`
    /// (Linux `drm_mode_addfb`).
    pub fn add_fb(&self, file_id: u64, cmd: &DrmModeFbCmd) -> Result<u32, KernelError> {
        let DrmModeFbCmd {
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
            .position(|d| d.owner == file_id && d.handle == handle)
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

        let backing = Arc::clone(&dumb.backing);
        st.framebuffers
            .try_reserve(1)
            .map_err(|_| KernelError::OutOfMemory)?;
        let info = DrmFbInfo {
            width,
            height,
            pitch,
            format: st.format,
            sg: &backing.sg,
        };
        let fb_priv = st.call_fb_create(&info)?;

        let fb_id = st.next_fb_id;
        st.next_fb_id = st.next_fb_id.wrapping_add(1).max(1);
        let fb = DrmFramebuffer::new(fb_id, width, height);
        st.framebuffers.push(FbEntry {
            owner: file_id,
            fb,
            pitch,
            backing,
            fb_priv,
        });
        Ok(fb_id)
    }

    /// Remove a framebuffer owned by `file_id`.
    pub fn rm_fb(&self, file_id: u64, fb_id: u32) -> Result<(), KernelError> {
        let (removed, restore) = {
            let mut st = self.state.lock();
            let pos = st
                .framebuffers
                .iter()
                .position(|f| f.owner == file_id && f.fb.id == fb_id)
                .ok_or(KernelError::NotFound)?;
            let removed = st.framebuffers.remove(pos);
            let mut restore = false;
            for i in 0..st.crtcs.len() {
                if st.crtcs[i].active_fb == CrtcActiveFb::Client(fb_id) && st.deactivate_crtc(i) {
                    restore = true;
                }
            }
            st.call_fb_destroy(removed.fb_priv);
            (removed, restore)
        };
        drop(removed);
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
    ) -> Result<DrmDumbBuffer, KernelError> {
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
        let backing = DrmBacking::alloc(size_usize)?;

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

        let handle = st.next_handle;
        st.next_handle = st.next_handle.wrapping_add(1).max(1);
        st.next_mmap_offset = next_off;

        st.dumb_buffers.push(DumbEntry {
            owner: file_id,
            handle,
            width,
            height,
            pitch,
            bpp,
            size,
            mmap_offset,
            backing,
        });
        Ok(DrmDumbBuffer {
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
            .find(|d| d.owner == file_id && d.handle == handle)
            .map(|d| d.mmap_offset)
            .ok_or(KernelError::NotFound)
    }

    /// Destroy a dumb buffer handle owned by `file_id`.
    ///
    /// Any live framebuffer created over this buffer holds its own
    /// `Arc<DrmBacking>` so backing pages remain pinned until `rm_fb` /
    /// `file_close` / `detach` completes `fb_destroy`.
    pub fn destroy_dumb(&self, file_id: u64, handle: u32) -> Result<(), KernelError> {
        let removed = {
            let mut st = self.state.lock();
            let pos = st
                .dumb_buffers
                .iter()
                .position(|d| d.owner == file_id && d.handle == handle)
                .ok_or(KernelError::NotFound)?;
            st.dumb_buffers.swap_remove(pos)
        };
        drop(removed);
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
    ///
    /// Mirrors Linux `drm_atomic_helper_dirtyfb`: unions valid clips, clips
    /// damage against each CRTC currently displaying `fb_id`, and invokes
    /// [`DrmOps::plane_update`] with `fb_changed = false`. No-op if `fb_id`
    /// is not currently bound to any CRTC.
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
        let entry = st
            .framebuffers
            .iter()
            .find(|f| f.owner == file_id && f.fb.id == fb_id)
            .ok_or(KernelError::NotFound)?;
        let fb_w = entry.fb.width;
        let fb_h = entry.fb.height;
        let damage = if clips.is_empty() {
            Some(DrmRect::new(0, 0, fb_w, fb_h))
        } else {
            let mut acc: Option<DirtyRect> = None;
            for &(x1, y1, x2, y2) in clips {
                if x2 > x1 && y2 > y1 {
                    DirtyRect::union_into(&mut acc, x1, y1, x2 - x1, y2 - y1, fb_w, fb_h);
                }
            }
            acc.map(|rect| {
                let (x, y, w, h) = rect.as_xywh();
                DrmRect::new(x, y, w, h)
            })
        };
        let Some(dmg) = damage else {
            return Ok(());
        };
        let fb = entry.info(st.format);
        for (crtc_idx, crtc) in st.crtcs.iter().enumerate() {
            if crtc.active_fb != CrtcActiveFb::Client(fb_id) {
                continue;
            }
            if let Some(clipped) = dmg.intersect(crtc.src) {
                let update = DrmPlaneUpdate {
                    crtc_idx: crtc_idx as u32,
                    fb,
                    fb_priv: entry.fb_priv,
                    src: crtc.src,
                    damage: clipped,
                    fb_changed: false,
                };
                st.call_plane_update(&update)?;
            }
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
                .find(|d| d.owner == file_id && d.mmap_offset == req.offset && req.len <= d.size)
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
            for (idx, crtc) in st.crtcs.iter().enumerate() {
                if let CrtcActiveFb::Client(fb_id) = crtc.active_fb
                    && st
                        .framebuffers
                        .iter()
                        .any(|f| f.owner == file_id && f.fb.id == fb_id)
                {
                    active_crtcs |= 1u32 << idx;
                }
            }
            // Disable / restore all active CRTCs BEFORE destroying any FBs.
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
                    // Disable CRTC 0 directly (do not retry `restore_fbcon_scanout`);
                    // drivers sharing the boot firmware framebuffer (`fbcon_fb.is_none()`)
                    // need `fbcon_restore()` to repaint the foreground VT.
                    let _ = st.call_crtc_disable(0);
                    st.crtcs[0].clear_active();
                    restored = st.fbcon_fb.is_none() && core::mem::take(&mut st.fbcon_dirty);
                }
            }
            let mut i = 0;
            while i < st.framebuffers.len() {
                if st.framebuffers[i].owner == file_id {
                    let removed = st.framebuffers.swap_remove(i);
                    st.call_fb_destroy(removed.fb_priv);
                    drop(removed);
                } else {
                    i += 1;
                }
            }
            let mut i = 0;
            while i < st.dumb_buffers.len() {
                if st.dumb_buffers[i].owner == file_id {
                    st.dumb_buffers.swap_remove(i);
                } else {
                    i += 1;
                }
            }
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
                if st.crtcs[idx].active_fb != CrtcActiveFb::None {
                    let _ = st.deactivate_crtc(idx);
                }
            }
            if st.restore_fbcon_scanout() {
                true
            } else if st.fbcon_fb.is_none() && core::mem::take(&mut st.fbcon_dirty) {
                if !st.crtcs.is_empty() && st.crtcs[0].active_fb != CrtcActiveFb::None {
                    let _ = st.call_crtc_disable(0);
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
    let (width, height, format) = {
        let st = dev.state.lock();
        let Some(head0) = st.crtcs.first() else {
            return Ok(0);
        };
        (head0.width, head0.height, st.format)
    };
    let bpp = format.bytes_per_pixel();
    let pitch = width.saturating_mul(bpp);
    let fb_size = u64::from(pitch).saturating_mul(u64::from(height));
    let alloc_len = (usize::try_from(fb_size).unwrap_or(0) + (PAGE_SIZE as usize - 1))
        & !(PAGE_SIZE as usize - 1);

    let Ok(region) = SharedRegion::new_pg_vec(alloc_len).and_then(try_arc) else {
        return Ok(0);
    };
    let Ok(backing) = DrmBacking::from_region(Arc::clone(&region)) else {
        return Ok(0);
    };

    {
        let mut st = dev.state.lock();
        let info = DrmFbInfo {
            width,
            height,
            pitch,
            format: st.format,
            sg: &backing.sg,
        };
        let Ok(fb_priv) = st.call_fb_create(&info) else {
            return Ok(0);
        };
        st.fbcon_fb = Some(KernelFb {
            width,
            height,
            pitch,
            backing,
            fb_priv,
        });
    }

    let fb_info = FramebufferInfo::new(0, fb_size, width, height, pitch, format);
    let flush_ops: Arc<dyn FbFlushOps> = try_arc(DrmFbFlush {
        dev: Arc::clone(dev),
    })?;

    match attach_scanout(&fb_info, region, Some(flush_ops)) {
        Ok(Some(tok)) => {
            let mut st = dev.state.lock();
            let rect = DrmRect::new(0, 0, width, height);
            let ok = st.fbcon_fb.as_ref().is_some_and(|kfb| {
                let update = DrmPlaneUpdate {
                    crtc_idx: 0,
                    fb: kfb.info(st.format),
                    fb_priv: kfb.fb_priv,
                    src: rect,
                    damage: rect,
                    fb_changed: true,
                };
                st.call_plane_update(&update).is_ok()
            });
            if ok {
                st.crtcs[0].active_fb = CrtcActiveFb::Fbcon;
                st.crtcs[0].src = rect;
                Ok(tok)
            } else {
                drop(st);
                detach_scanout(tok);
                let old_kfb = {
                    let mut st = dev.state.lock();
                    if let Some(kfb) = st.fbcon_fb.as_ref() {
                        st.call_fb_destroy(kfb.fb_priv);
                    }
                    st.fbcon_fb.take()
                };
                drop(old_kfb);
                Ok(0)
            }
        }
        Ok(None) | Err(_) => {
            // Never touch hardware scanout when `fbcon` did not attach.
            let old_kfb = {
                let mut st = dev.state.lock();
                if let Some(kfb) = st.fbcon_fb.as_ref() {
                    st.call_fb_destroy(kfb.fb_priv);
                }
                st.fbcon_fb.take()
            };
            drop(old_kfb);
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
    ops: Arc<dyn DrmOps>,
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
    let minor = register_drm_chardev(Arc::clone(&dev))?;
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
#[path = "core_tests.rs"]
mod tests;
