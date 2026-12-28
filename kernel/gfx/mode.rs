//! DRM Mode Setting Objects
//!
//! This module defines the KMS (Kernel Mode Setting) objects:
//! - Connector: physical display output (HDMI, DP, eDP, etc.)
//! - Encoder: converts pixel stream to connector-specific signal
//! - CRTC: scanout engine that reads framebuffer and drives encoder
//! - Framebuffer: pixel buffer for display

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;

/// Display mode information
#[derive(Debug, Clone)]
pub struct DrmModeInfo {
    /// Pixel clock in kHz
    pub clock: u32,
    /// Horizontal display size
    pub hdisplay: u32,
    /// Horizontal sync start
    pub hsync_start: u32,
    /// Horizontal sync end
    pub hsync_end: u32,
    /// Horizontal total (including blanking)
    pub htotal: u32,
    /// Vertical display size
    pub vdisplay: u32,
    /// Vertical sync start
    pub vsync_start: u32,
    /// Vertical sync end
    pub vsync_end: u32,
    /// Vertical total (including blanking)
    pub vtotal: u32,
    /// Refresh rate in Hz
    pub vrefresh: u32,
    /// Mode flags (interlace, doublescan, etc.)
    pub flags: u32,
    /// Mode type (preferred, driver, etc.)
    pub type_: u32,
    /// Mode name (e.g., "1920x1080")
    pub name: String,
}

impl DrmModeInfo {
    /// A mode of `width` x `height` at `refresh` Hz for a display without
    /// timings of its own (a firmware framebuffer, a virtual head): the
    /// blanking and sync values are made up to be plausible
    pub fn new(width: u32, height: u32, refresh: u32) -> Self {
        let hdisplay = width;
        let vdisplay = height;

        let htotal = hdisplay + hdisplay / 10; // ~10% blanking
        let vtotal = vdisplay + vdisplay / 20; // ~5% blanking

        let hsync_start = hdisplay + 10;
        let hsync_end = hsync_start + 40;
        let vsync_start = vdisplay + 3;
        let vsync_end = vsync_start + 6;

        // Calculate pixel clock: pixels * refresh
        let clock = (htotal * vtotal * refresh) / 1000;

        // Generate mode name
        let name = alloc::format!("{}x{}", width, height);

        Self {
            clock,
            hdisplay,
            hsync_start,
            hsync_end,
            htotal,
            vdisplay,
            vsync_start,
            vsync_end,
            vtotal,
            vrefresh: refresh,
            flags: 0,
            type_: 1 << 3, // DRM_MODE_TYPE_PREFERRED
            name,
        }
    }
}

/// DRM Connector - represents a physical display output
#[derive(Debug, Clone, Default)]
pub struct DrmConnector {
    /// Connector type (VGA, HDMI, DP, etc.)
    pub connector_type: u32,
    /// Connector type ID (for multiple connectors of same type)
    pub connector_type_id: u32,
    /// Connection status
    pub connection: u32,
    /// Currently attached encoder ID (0 if none)
    pub encoder_id: u32,
    /// List of compatible encoder IDs
    pub encoder_ids: Vec<u32>,
    /// Available display modes
    pub modes: Vec<DrmModeInfo>,
    /// Physical width in mm
    pub mm_width: u32,
    /// Physical height in mm
    pub mm_height: u32,
    /// Subpixel order
    pub subpixel: u32,
}

impl DrmConnector {
    /// Create a new connector
    pub fn new(connector_type: u32, connector_type_id: u32) -> Self {
        Self {
            connector_type,
            connector_type_id,
            connection: super::ioctl::DRM_MODE_DISCONNECTED,
            // subpixel 0: DRM_MODE_SUBPIXEL_UNKNOWN
            ..Default::default()
        }
    }

    /// Set connection status to connected with the given mode
    pub fn set_connected(&mut self, mode: DrmModeInfo) {
        self.connection = super::ioctl::DRM_MODE_CONNECTED;
        self.modes.clear();
        self.modes.push(mode);
    }

    /// Add a compatible encoder
    pub fn add_encoder(&mut self, encoder_id: u32) {
        if !self.encoder_ids.contains(&encoder_id) {
            self.encoder_ids.push(encoder_id);
        }
    }
}

/// DRM Encoder - converts pixel data to connector-specific format
#[derive(Debug, Clone, Default)]
pub struct DrmEncoder {
    /// Encoder type (DAC, TMDS, LVDS, etc.)
    pub encoder_type: u32,
    /// Currently attached CRTC ID (0 if none)
    pub crtc_id: u32,
    /// Bitmask of possible CRTCs
    pub possible_crtcs: u32,
    /// Bitmask of possible clone encoders
    pub possible_clones: u32,
}

impl DrmEncoder {
    /// Create a new encoder
    pub fn new(encoder_type: u32) -> Self {
        Self {
            encoder_type,
            ..Default::default()
        }
    }
}

/// DRM CRTC - display controller that scans out framebuffer
#[derive(Debug, Clone, Default)]
pub struct DrmCrtc {
    /// Currently displayed framebuffer ID (0 if none)
    pub fb_id: u32,
    /// X position in framebuffer
    pub x: u32,
    /// Y position in framebuffer
    pub y: u32,
    /// Gamma table size
    pub gamma_size: u32,
    /// Whether mode is valid
    pub mode_valid: bool,
    /// Current display mode
    pub mode: Option<DrmModeInfo>,
}

impl DrmCrtc {
    /// Create a new CRTC
    pub fn new() -> Self {
        Self {
            gamma_size: 256,
            ..Default::default()
        }
    }

    /// Set the active mode and framebuffer
    pub fn set_mode(&mut self, fb_id: u32, mode: DrmModeInfo) {
        self.fb_id = fb_id;
        self.mode_valid = true;
        self.mode = Some(mode);
    }
}

/// One mode-set request (Linux `struct drm_mode_set`): framebuffer
/// `fb_id` shown on CRTC `crtc_id` from its pixel (`x`, `y`), through
/// `connectors`; `fb_id` 0 turns the CRTC off. `mode`, when given,
/// becomes the CRTC's mode.
#[derive(Debug, Clone, Copy)]
pub struct DrmModeSet<'a> {
    pub crtc_id: u32,
    pub fb_id: u32,
    pub x: u32,
    pub y: u32,
    pub connectors: &'a [u32],
    pub mode: Option<&'a DrmModeInfo>,
}

/// DRM Framebuffer - pixel buffer for display
#[derive(Debug, Clone)]
pub struct DrmFramebuffer {
    /// Unique framebuffer ID
    pub id: u32,
    /// Width in pixels
    pub width: u32,
    /// Height in pixels
    pub height: u32,
}

impl DrmFramebuffer {
    /// Create a new framebuffer
    pub fn new(id: u32, width: u32, height: u32) -> Self {
        Self { id, width, height }
    }
}

/// Mode resources - collection of all mode objects
#[derive(Debug, Clone, Default)]
pub struct DrmModeResources {
    /// List of connector IDs
    pub connector_ids: Vec<u32>,
    /// List of encoder IDs
    pub encoder_ids: Vec<u32>,
    /// List of CRTC IDs
    pub crtc_ids: Vec<u32>,
    /// List of framebuffer IDs
    pub fb_ids: Vec<u32>,
    /// Minimum supported width
    pub min_width: u32,
    /// Maximum supported width
    pub max_width: u32,
    /// Minimum supported height
    pub min_height: u32,
    /// Maximum supported height
    pub max_height: u32,
}

impl DrmModeResources {
    /// Create new empty mode resources
    pub fn new() -> Self {
        Self {
            max_width: 8192,
            max_height: 8192,
            ..Default::default()
        }
    }
}
