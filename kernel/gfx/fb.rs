//! Framebuffer descriptors (`PixelFormat`, `FramebufferInfo`, `Color`),
//! boot framebuffer registry, and linear drawing surface (`FbSurface`,
//! backed by write-combining `IoMem`).
//!
//! Used by [`crate::gfx::fbcon`] to render VT character cells onto firmware
//! (UEFI GOP / Multiboot2 / DTB simple-framebuffer) or DRM linear framebuffers.

use crate::gfx::font::Font;
use crate::mm::pgtable::mmio::IoMem;

/// Pixel format enumeration
///
/// Describes the byte order and bit layout of pixels in the framebuffer.
/// These match common firmware framebuffer formats from UEFI GOP and
/// device tree simple-framebuffer nodes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PixelFormat {
    /// 32-bit XRGB: 0x00RRGGBB (X ignored, then R, G, B)
    /// Most common format from UEFI GOP
    Xrgb8888,
    /// 32-bit XBGR: 0x00BBGGRR (X ignored, then B, G, R)
    Xbgr8888,
    /// 24-bit RGB888 (3 bytes per pixel in memory: B, G, R; common VBE mode)
    Rgb888,
    /// 16-bit RGB565: RRRRRGGGGGGBBBBB
    Rgb565,
}

impl PixelFormat {
    /// Get bytes per pixel for this format
    pub const fn bytes_per_pixel(&self) -> u32 {
        match self {
            PixelFormat::Xrgb8888 | PixelFormat::Xbgr8888 => 4,
            PixelFormat::Rgb888 => 3,
            PixelFormat::Rgb565 => 2,
        }
    }
}

/// Framebuffer information descriptor
///
/// Platform-agnostic representation of a firmware-provided framebuffer.
/// Can be populated from:
/// - Multiboot2 framebuffer tag (x86-64)
/// - Device tree simple-framebuffer node (aarch64)
#[derive(Debug, Clone, Copy)]
pub struct FramebufferInfo {
    /// Physical base address of framebuffer memory
    pub phys_addr: u64,
    /// Total size in bytes
    pub size: u64,
    /// Width in pixels
    pub width: u32,
    /// Height in pixels
    pub height: u32,
    /// Pitch (bytes per scanline)
    /// NOTE: Never assume pitch == width * bytes_per_pixel
    pub pitch: u32,
    /// Pixel format
    pub format: PixelFormat,
}

impl FramebufferInfo {
    /// Create a new framebuffer info descriptor
    pub const fn new(
        phys_addr: u64,
        size: u64,
        width: u32,
        height: u32,
        pitch: u32,
        format: PixelFormat,
    ) -> Self {
        Self {
            phys_addr,
            size,
            width,
            height,
            pitch,
            format,
        }
    }
}

/// Global boot framebuffer info
///
/// Set during early boot when parsing multiboot2 (x86-64) or device tree (aarch64).
/// Used by SimpleDRM and graphics console initialization.
pub static BOOT_FRAMEBUFFER: spin::Once<FramebufferInfo> = spin::Once::new();

/// Check if a boot framebuffer is available
#[cfg_attr(target_arch = "aarch64", expect(dead_code, reason = "x86-64 only"))]
pub fn has_boot_framebuffer() -> bool {
    BOOT_FRAMEBUFFER.get().is_some()
}

/// Get the boot framebuffer info if available
pub fn get_boot_framebuffer() -> Option<&'static FramebufferInfo> {
    BOOT_FRAMEBUFFER.get()
}

/// RGB color representation
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Color {
    pub r: u8,
    pub g: u8,
    pub b: u8,
}

impl Color {
    pub const fn new(r: u8, g: u8, b: u8) -> Self {
        Self { r, g, b }
    }

    /// Standard VGA colors
    pub const BLACK: Color = Color::new(0, 0, 0);
    pub const WHITE: Color = Color::new(255, 255, 255);

    /// Convert to pixel value for given format
    pub const fn to_pixel(self, format: PixelFormat) -> u32 {
        match format {
            PixelFormat::Xrgb8888 | PixelFormat::Rgb888 => {
                ((self.r as u32) << 16) | ((self.g as u32) << 8) | (self.b as u32)
            }
            PixelFormat::Xbgr8888 => {
                ((self.b as u32) << 16) | ((self.g as u32) << 8) | (self.r as u32)
            }
            PixelFormat::Rgb565 => {
                (((self.r as u32) >> 3) << 11)
                    | (((self.g as u32) >> 2) << 5)
                    | ((self.b as u32) >> 3)
            }
        }
    }
}

/// One glyph to draw (Linux `struct fb_image` as fbcon's `bit_putcs`
/// fills it): a 1-bit-per-pixel bitmap of `width` x `height` pixels
/// (`width` in `1..=32`), each row padded to whole bytes, drawn in the
/// colours `fg` (set bits) and `bg`
#[derive(Clone, Copy)]
pub struct GlyphImage<'a> {
    pub width: u32,
    pub height: u32,
    pub data: &'a [u8],
    pub fg: Color,
    pub bg: Color,
}

/// Linear scanout surface backed by an `IoMem` window.
///
/// # Invariants
/// `pitch * height` bytes fit inside `io`, and a row's `width` pixels fit in
/// `pitch`.
pub struct FbSurface {
    /// Mapped framebuffer window (write-combining `IoMem`).
    io: IoMem,
    /// Width in pixels.
    width: u32,
    /// Height in pixels.
    height: u32,
    /// Bytes per scanline (pitch).
    pitch: u32,
    /// Pixel format.
    format: PixelFormat,
}

impl FbSurface {
    /// Create a new framebuffer surface from descriptor and mapped `IoMem`.
    pub fn new(fb_info: &FramebufferInfo, io: IoMem) -> Self {
        // INVARIANT: bound usable rows and columns to the mapped `IoMem` window
        // so malformed firmware modes never write out of bounds.
        let bpp = fb_info.format.bytes_per_pixel().max(1);
        let pitch = fb_info.pitch.max(1);
        let avail = (io.len() as u64).min(fb_info.size);
        let rows = (avail / u64::from(pitch)).min(u64::from(u32::MAX)) as u32;
        Self {
            io,
            width: fb_info.width.min(pitch / bpp),
            height: fb_info.height.min(rows),
            pitch,
            format: fb_info.format,
        }
    }

    /// Surface width in pixels.
    #[inline]
    pub fn width(&self) -> u32 {
        self.width
    }

    /// Surface height in pixels.
    #[inline]
    pub fn height(&self) -> u32 {
        self.height
    }

    /// Bytes per pixel for this surface's format.
    #[inline]
    pub fn bytes_per_pixel(&self) -> u32 {
        self.format.bytes_per_pixel()
    }

    /// Fill a pixel rectangle `(x, y, w, h)` with `color`.
    pub fn fill_rect(&self, x: u32, y: u32, w: u32, h: u32, color: Color) {
        let pixel = color.to_pixel(self.format);
        let bpp = self.bytes_per_pixel();
        let x_end = x.saturating_add(w).min(self.width);
        if x >= x_end {
            return;
        }
        let cols = (x_end - x) as usize;
        let x_off = (x * bpp) as usize;

        let mut rgb24_chunk = [0u8; 64 * 3];
        if self.format == PixelFormat::Rgb888 {
            let bgr = [color.b, color.g, color.r];
            for px in rgb24_chunk.as_chunks_mut::<3>().0 {
                *px = bgr;
            }
        }

        for row in y..y.saturating_add(h).min(self.height) {
            let offset = (row as usize) * (self.pitch as usize) + x_off;
            match self.format {
                PixelFormat::Xrgb8888 | PixelFormat::Xbgr8888 => {
                    self.io.fill32(offset, pixel, cols);
                }
                PixelFormat::Rgb888 => {
                    let mut rem = cols;
                    let mut cur = offset;
                    while rem > 0 {
                        let n = rem.min(64);
                        self.io.copy_to(cur, &rgb24_chunk[..n * 3]);
                        cur += n * 3;
                        rem -= n;
                    }
                }
                PixelFormat::Rgb565 => {
                    self.io.fill16(offset, pixel as u16, cols);
                }
            }
        }
    }

    /// Blit the glyph `img` at character cell `(char_x, char_y)`, cells
    /// being the glyph's size.
    ///
    /// Assembles each glyph scanline into a stack buffer and flushes it with a
    /// single bulk `IoMem::copy_to` (64-bit aligned volatile stores) to maximize
    /// write-combining throughput and avoid per-pixel MMIO overhead.
    pub fn blit_glyph_dims(&self, char_x: u32, char_y: u32, img: &GlyphImage<'_>) {
        let GlyphImage {
            width: font_w,
            height: font_h,
            data: glyph,
            fg,
            bg,
        } = *img;
        let start_x = char_x.saturating_mul(font_w);
        let start_y = char_y.saturating_mul(font_h);
        if start_x >= self.width || start_y >= self.height || font_w == 0 || font_h == 0 {
            return;
        }
        let vis_w = font_w.min(self.width - start_x).min(32) as usize;
        let stride = font_w.div_ceil(8) as usize;
        let fg_px = fg.to_pixel(self.format);
        let bg_px = bg.to_pixel(self.format);
        let bpp = self.bytes_per_pixel() as usize;
        let x_off = (start_x as usize) * bpp;

        // Up to 32 pixels * 4 bytes = 128 bytes per glyph scanline.
        let mut row_buf = [0u8; 128];
        let row_bytes = vis_w * bpp;

        for row_idx in 0..font_h as usize {
            let y = start_y + row_idx as u32;
            if y >= self.height {
                break;
            }
            let row_start = row_idx.saturating_mul(stride);
            let row_slice = glyph.get(row_start..row_start + stride).unwrap_or(&[]);
            let bit_set = |bit_idx: usize| -> bool {
                let byte = row_slice.get(bit_idx / 8).copied().unwrap_or(0);
                (byte >> (7 - (bit_idx % 8))) & 1 != 0
            };
            match self.format {
                PixelFormat::Xrgb8888 | PixelFormat::Xbgr8888 => {
                    let fg_b = fg_px.to_ne_bytes();
                    let bg_b = bg_px.to_ne_bytes();
                    for bit_idx in 0..vis_w {
                        let px = if bit_set(bit_idx) { fg_b } else { bg_b };
                        let off = bit_idx * 4;
                        row_buf[off..off + 4].copy_from_slice(&px);
                    }
                }
                PixelFormat::Rgb888 => {
                    let fg_b = [fg.b, fg.g, fg.r];
                    let bg_b = [bg.b, bg.g, bg.r];
                    for bit_idx in 0..vis_w {
                        let px = if bit_set(bit_idx) { fg_b } else { bg_b };
                        let off = bit_idx * 3;
                        row_buf[off..off + 3].copy_from_slice(&px);
                    }
                }
                PixelFormat::Rgb565 => {
                    let fg_b = (fg_px as u16).to_ne_bytes();
                    let bg_b = (bg_px as u16).to_ne_bytes();
                    for bit_idx in 0..vis_w {
                        let px = if bit_set(bit_idx) { fg_b } else { bg_b };
                        let off = bit_idx * 2;
                        row_buf[off..off + 2].copy_from_slice(&px);
                    }
                }
            }
            let offset = (y as usize) * (self.pitch as usize) + x_off;
            self.io.copy_to(offset, &row_buf[..row_bytes]);
        }
    }

    /// Blit a 1-bit-per-pixel glyph at character cell `(char_x, char_y)`.
    pub fn blit_glyph(
        &self,
        char_x: u32,
        char_y: u32,
        font: &Font,
        glyph: &[u8],
        fg: Color,
        bg: Color,
    ) {
        self.blit_glyph_dims(
            char_x,
            char_y,
            &GlyphImage {
                width: u32::from(font.width),
                height: u32::from(font.height),
                data: glyph,
                fg,
                bg,
            },
        );
    }

    /// Clear the entire surface to `color`.
    pub fn clear(&self, color: Color) {
        self.fill_rect(0, 0, self.width, self.height, color);
    }
}
