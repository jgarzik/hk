//! DRM Dumb Buffer Management
//!
//! Dumb buffers are simple, CPU-accessible pixel buffers used for
//! basic display operations. They don't require GPU acceleration
//! and are suitable for firmware framebuffers and simple displays.
//!
//! The "dumb buffer" API is the minimum required for basic KMS
//! functionality and is what libdrm uses for simple display apps.

/// Dumb buffer descriptor returned from CREATE_DUMB
#[derive(Debug, Clone, Copy)]
pub struct DumbBuffer {
    /// Handle for this buffer (used in subsequent operations)
    pub handle: u32,
    /// Pitch (bytes per scanline) - may be larger than width * bpp/8
    pub pitch: u32,
    /// Total buffer size in bytes
    pub size: u64,
}
