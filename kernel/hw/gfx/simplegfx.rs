//! SimpleDRM Driver
//!
//! A minimal DRM driver for firmware-provided framebuffers (GOP, DTB simple-fb).
//! This driver assumes the display is already initialized by firmware and
//! simply exposes the framebuffer through the DRM API.
//!
//! ## Architecture
//!
//! SimpleDRM creates a minimal DRM device with:
//! - 1 connector (always connected - display is already active)
//! - 1 encoder (virtual)
//! - 1 CRTC (active with firmware mode)
//! - 1 dumb buffer (the firmware framebuffer itself)
//!
//! This allows userspace to discover the display and render to it
//! via standard DRM/KMS APIs without needing hardware-specific drivers.

extern crate alloc;

use crate::sync::Mutex;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use crate::gfx::dumb::DumbBuffer;
use crate::gfx::ioctl::{
    GFX_CAP_DUMB_BUFFER, GFX_CAP_PRIME, GFX_CAP_TIMESTAMP_MONOTONIC, GFX_MODE_CONNECTOR_VIRTUAL,
    GFX_MODE_ENCODER_VIRTUAL,
};
use crate::gfx::mode::{
    GfxConnector, GfxCrtc, GfxEncoder, GfxFramebuffer, GfxModeInfo, GfxModeResources,
};
use crate::gfx::{FramebufferInfo, PixelFormat};
use crate::gfx::{GfxDriver, GfxError};
use crate::util::kalloc::try_arc_with;

/// SimpleDRM device state
struct SimpleGfxState {
    /// Mode resources (connectors, encoders, crtcs)
    resources: GfxModeResources,
    /// Single connector
    connector: GfxConnector,
    /// Single encoder
    encoder: GfxEncoder,
    /// Single CRTC
    crtc: GfxCrtc,
    /// Framebuffers (`(owner_file_id, GfxFramebuffer)`; `0` = firmware boot FB)
    framebuffers: Vec<(u64, GfxFramebuffer)>,
    /// Next framebuffer ID
    next_fb_id: u32,
    /// The firmware framebuffer info
    fb_info: FramebufferInfo,
    /// Dumb buffers (`(owner_file_id, handle, DumbBuffer)`; `0` = firmware boot buffer)
    dumb_buffers: Vec<(u64, u32, DumbBuffer)>,
}

/// SimpleDRM driver for firmware framebuffers
pub struct SimpleGfxDevice {
    /// Driver state: a sleeping lock (Linux DRM's modeset locks are
    /// mutexes), taken only by the DRM ioctls
    state: Mutex<SimpleGfxState>,
}

impl SimpleGfxDevice {
    /// Object IDs
    const CONNECTOR_ID: u32 = 1;
    const ENCODER_ID: u32 = 2;
    const CRTC_ID: u32 = 3;
    /// Initial framebuffer ID for the boot framebuffer
    const BOOT_FB_ID: u32 = 1;
    /// Initial dumb buffer handle for the boot framebuffer
    const BOOT_HANDLE: u32 = 1;

    /// Create a new SimpleDRM device from framebuffer info
    pub fn new(fb_info: FramebufferInfo) -> Result<Arc<Self>, GfxError> {
        // Create the display mode from framebuffer info
        let mode = GfxModeInfo::new(fb_info.width, fb_info.height, 60);

        // Create connector (virtual, always connected)
        let mut connector = GfxConnector::new(Self::CONNECTOR_ID, GFX_MODE_CONNECTOR_VIRTUAL, 1);
        connector.set_connected(mode.clone());
        connector.add_encoder(Self::ENCODER_ID);
        connector.encoder_id = Self::ENCODER_ID;

        // Create encoder (virtual)
        let mut encoder = GfxEncoder::new(Self::ENCODER_ID, GFX_MODE_ENCODER_VIRTUAL);
        encoder.crtc_id = Self::CRTC_ID;
        encoder.possible_crtcs = 1; // Can connect to CRTC 0

        // Create CRTC with active mode
        let mut crtc = GfxCrtc::new(Self::CRTC_ID);
        crtc.set_mode(Self::BOOT_FB_ID, mode);

        // Create the boot framebuffer
        let bpp = fb_info.format.bytes_per_pixel() * 8;
        let depth = match fb_info.format {
            PixelFormat::Xrgb8888 | PixelFormat::Xbgr8888 | PixelFormat::Rgb888 => 24,
            PixelFormat::Rgb565 => 16,
        };
        let mut boot_fb = GfxFramebuffer::new(
            Self::BOOT_FB_ID,
            fb_info.width,
            fb_info.height,
            fb_info.pitch,
            bpp,
            depth,
            Self::BOOT_HANDLE,
        );
        boot_fb.phys_addr = fb_info.phys_addr;

        // Create the boot dumb buffer (represents the firmware framebuffer)
        let boot_dumb = DumbBuffer::with_pitch(
            Self::BOOT_HANDLE,
            fb_info.pitch,
            fb_info.height,
            fb_info.phys_addr,
        );

        // Build resources
        let mut resources = GfxModeResources::new();
        resources.connector_ids.push(Self::CONNECTOR_ID);
        resources.encoder_ids.push(Self::ENCODER_ID);
        resources.crtc_ids.push(Self::CRTC_ID);
        resources.fb_ids.push(Self::BOOT_FB_ID);
        resources.min_width = 1;
        resources.max_width = fb_info.width;
        resources.min_height = 1;
        resources.max_height = fb_info.height;

        let framebuffers = vec![(0, boot_fb)];
        let dumb_buffers = vec![(0, Self::BOOT_HANDLE, boot_dumb)];
        try_arc_with(|| Self {
            state: Mutex::new(SimpleGfxState {
                resources,
                connector,
                encoder,
                crtc,
                framebuffers,
                next_fb_id: Self::BOOT_FB_ID + 1,
                fb_info,
                dumb_buffers,
            }),
        })
        .map_err(|_| GfxError::NoMemory)
    }
}

impl GfxDriver for SimpleGfxDevice {
    fn name(&self) -> &str {
        "simplegfx"
    }

    fn desc(&self) -> &str {
        "Simple framebuffer DRM driver"
    }

    fn version(&self) -> (u32, u32, u32) {
        (1, 0, 0)
    }

    fn date(&self) -> &str {
        "20240101"
    }

    fn get_cap(&self, cap: u64) -> Result<u64, GfxError> {
        match cap {
            GFX_CAP_DUMB_BUFFER => Ok(1), // We support dumb buffers
            GFX_CAP_PRIME => Ok(0),       // No PRIME support
            GFX_CAP_TIMESTAMP_MONOTONIC => Ok(1),
            _ => Ok(0), // Unknown capability, return 0
        }
    }

    fn get_resources(&self, file_id: u64) -> GfxModeResources {
        let state = self.state.lock();
        let mut res = state.resources.clone();
        res.fb_ids.clear();
        for &(owner, ref fb) in &state.framebuffers {
            if owner == 0 || owner == file_id {
                res.fb_ids.push(fb.id);
            }
        }
        res
    }

    fn get_connector(&self, id: u32) -> Result<GfxConnector, GfxError> {
        if id != Self::CONNECTOR_ID {
            return Err(GfxError::NoSuchObject);
        }
        Ok(self.state.lock().connector.clone())
    }

    fn get_encoder(&self, id: u32) -> Result<GfxEncoder, GfxError> {
        if id != Self::ENCODER_ID {
            return Err(GfxError::NoSuchObject);
        }
        Ok(self.state.lock().encoder.clone())
    }

    fn get_crtc(&self, id: u32) -> Result<GfxCrtc, GfxError> {
        if id != Self::CRTC_ID {
            return Err(GfxError::NoSuchObject);
        }
        Ok(self.state.lock().crtc.clone())
    }

    fn set_crtc(
        &self,
        file_id: u64,
        crtc_id: u32,
        fb_id: u32,
        x: u32,
        y: u32,
        _connectors: &[u32],
        mode: Option<&GfxModeInfo>,
    ) -> Result<(), GfxError> {
        let mut state = self.state.lock();

        if crtc_id != Self::CRTC_ID {
            return Err(GfxError::NoSuchObject);
        }

        // Verify framebuffer exists and is accessible to this file (or boot FB)
        if fb_id != 0
            && !state
                .framebuffers
                .iter()
                .any(|(owner, fb)| (*owner == 0 || *owner == file_id) && fb.id == fb_id)
        {
            return Err(GfxError::NoSuchObject);
        }

        state.crtc.fb_id = fb_id;
        state.crtc.x = x;
        state.crtc.y = y;

        if let Some(m) = mode {
            state.crtc.mode = Some(m.clone());
            state.crtc.mode_valid = true;
        }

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
        let mut state = self.state.lock();

        // Verify handle exists and is accessible to this file (or boot buffer)
        let phys_addr = state
            .dumb_buffers
            .iter()
            .find(|(owner, h, _)| (*owner == 0 || *owner == file_id) && *h == handle)
            .map(|(_, _, d)| d.phys_addr)
            .ok_or(GfxError::NoSuchObject)?;

        let fb_id = state.next_fb_id;
        state.next_fb_id += 1;

        let mut fb = GfxFramebuffer::new(fb_id, width, height, pitch, bpp, depth, handle);
        fb.phys_addr = phys_addr;

        state.framebuffers.push((file_id, fb));
        state.resources.fb_ids.push(fb_id);

        Ok(fb_id)
    }

    fn rm_fb(&self, file_id: u64, fb_id: u32) -> Result<(), GfxError> {
        let mut state = self.state.lock();

        // Can't remove boot framebuffer
        if fb_id == Self::BOOT_FB_ID {
            return Err(GfxError::Busy);
        }

        let pos = state
            .framebuffers
            .iter()
            .position(|(owner, fb)| *owner == file_id && fb.id == fb_id)
            .ok_or(GfxError::NoSuchObject)?;

        state.framebuffers.remove(pos);
        state.resources.fb_ids.retain(|&id| id != fb_id);
        if state.crtc.fb_id == fb_id {
            state.crtc.fb_id = 0;
            state.crtc.x = 0;
            state.crtc.y = 0;
            state.crtc.mode = None;
            state.crtc.mode_valid = false;
        }

        Ok(())
    }

    fn create_dumb(
        &self,
        _file_id: u64,
        width: u32,
        height: u32,
        bpp: u32,
    ) -> Result<DumbBuffer, GfxError> {
        let state = self.state.lock();

        // SimpleDRM only supports one buffer - the firmware framebuffer
        // For MVP, we return the boot buffer if dimensions match
        if width == state.fb_info.width
            && height == state.fb_info.height
            && bpp == state.fb_info.format.bytes_per_pixel() * 8
        {
            // Return the boot buffer
            if let Some((_, _, dumb)) = state.dumb_buffers.first() {
                return Ok(*dumb);
            }
        }

        // For non-matching dimensions, we could allocate from heap
        // but for MVP, just fail
        Err(GfxError::NoMemory)
    }

    fn map_dumb(&self, file_id: u64, handle: u32) -> Result<u64, GfxError> {
        let state = self.state.lock();

        let dumb = state
            .dumb_buffers
            .iter()
            .find(|(owner, h, _)| (*owner == 0 || *owner == file_id) && *h == handle)
            .map(|(_, _, d)| d)
            .ok_or(GfxError::NoSuchObject)?;

        // Return the physical address as the mmap offset
        // The actual mmap implementation will use this to set up the mapping
        Ok(dumb.phys_addr)
    }

    fn destroy_dumb(&self, file_id: u64, handle: u32) -> Result<(), GfxError> {
        let mut state = self.state.lock();

        // Can't destroy boot buffer
        if handle == Self::BOOT_HANDLE {
            return Err(GfxError::Busy);
        }

        let pos = state
            .dumb_buffers
            .iter()
            .position(|(owner, h, _)| *owner == file_id && *h == handle)
            .ok_or(GfxError::NoSuchObject)?;

        state.dumb_buffers.remove(pos);
        Ok(())
    }

    fn get_fb_mmap_info(&self, offset: u64) -> Option<(u64, u64)> {
        let state = self.state.lock();

        // Find the dumb buffer with matching physical address
        for (_, _, dumb) in &state.dumb_buffers {
            if dumb.phys_addr == offset {
                return Some((dumb.phys_addr, dumb.size));
            }
        }

        None
    }

    fn has_fb(&self, file_id: u64, fb_id: u32) -> bool {
        let state = self.state.lock();
        state
            .framebuffers
            .iter()
            .any(|(owner, fb)| (*owner == 0 || *owner == file_id) && fb.id == fb_id)
    }

    fn file_close(&self, file_id: u64) {
        let mut state = self.state.lock();
        let active_owned = state
            .framebuffers
            .iter()
            .any(|(owner, fb)| *owner == file_id && fb.id == state.crtc.fb_id);
        state.framebuffers.retain(|(owner, _)| *owner != file_id);
        state.dumb_buffers.retain(|(owner, _, _)| *owner != file_id);
        state.resources.fb_ids = state.framebuffers.iter().map(|(_, fb)| fb.id).collect();
        if active_owned {
            state.crtc.fb_id = 0;
            state.crtc.x = 0;
            state.crtc.y = 0;
            state.crtc.mode = None;
            state.crtc.mode_valid = false;
        }
    }
}

/// Initialize SimpleDRM with the boot framebuffer
///
/// Returns the minor number of the created device, or None if no framebuffer.
pub fn init_simplegfx() -> Option<u32> {
    use crate::gfx::BOOT_FRAMEBUFFER;

    let fb_info = *BOOT_FRAMEBUFFER.get()?;

    crate::printkln!(
        "simplegfx: initializing with {}x{} framebuffer at {:#x}",
        fb_info.width,
        fb_info.height,
        fb_info.phys_addr
    );

    let device = SimpleGfxDevice::new(fb_info).ok()?;
    let minor = crate::gfx::register_gfx_device(device).ok()?;

    Some(minor)
}
