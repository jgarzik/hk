//! Framebuffer Virtual Console Renderer (`fbcon`, Linux `drivers/video/fbdev/core/fbcon.c`).
//!
//! Implements [`Consw`] over a linear [`FbSurface`] (UEFI GOP / Multiboot2 /
//! DTB simple-framebuffer). Uses write-only dirty-row rendering (`con_scroll`
//! returns `false`) to avoid slow reads from write-combining framebuffer memory.

use alloc::vec::Vec;

use crate::gfx::fb::FbSurface;
use crate::gfx::font::{DEFAULT_FONT, Font};
use crate::gfx::{BOOT_FRAMEBUFFER, Color};
use crate::hw::mmio::IoMem;
use crate::sync::IrqSpinlock;
use crate::tty::vt::consw::{BlankMode, Consw, ScrollDir};
use crate::tty::vt::font::{FontSetResult, KD_FONT_FLAG_DONT_RECALC, VtFont};
use crate::tty::vt::parse::COLOR_TABLE;
use crate::tty::vt::vc::VcState;
use crate::tty::vt::{MAX_NR_CONSOLES, do_take_over_console, redraw_fg};
use crate::util::error::KernelError;

/// Cursor height in scanlines for the default underline cursor.
const CURSOR_UNDERLINE_HEIGHT: u32 = 2;

/// Map a VGA attribute byte (`bg << 4 | fg`) through `vc.palette` (indexed in
/// ANSI color order) to RGB `(foreground, background)`.
///
/// `COLOR_TABLE` is an involution (swapping red<->blue and brown<->cyan), so
/// `COLOR_TABLE[vga_idx]` yields the ANSI palette index.
#[inline]
pub fn vga_attr_colors(palette: &[u8; 48], attr: u8) -> (Color, Color) {
    let fg_ansi = COLOR_TABLE[(attr & 0x0f) as usize] as usize;
    let bg_ansi = COLOR_TABLE[((attr >> 4) & 0x0f) as usize] as usize;
    let fg = Color::new(
        palette[fg_ansi * 3],
        palette[fg_ansi * 3 + 1],
        palette[fg_ansi * 3 + 2],
    );
    let bg = Color::new(
        palette[bg_ansi * 3],
        palette[bg_ansi * 3 + 1],
        palette[bg_ansi * 3 + 2],
    );
    (fg, bg)
}

/// Dynamically loaded console font (up to 32x32, 512 glyphs, packed rows).
struct DynamicFont {
    width: u32,
    height: u32,
    charcount: u32,
    /// Packed glyph data: `charcount * width.div_ceil(8) * height` bytes.
    data: Vec<u8>,
}

impl DynamicFont {
    fn glyph(&self, idx: u16) -> &[u8] {
        let stride = self.width.div_ceil(8) as usize;
        let glyph_bytes = stride * self.height as usize;
        let i = usize::from(idx);
        let off = i.saturating_mul(glyph_bytes);
        if off + glyph_bytes <= self.data.len() {
            &self.data[off..off + glyph_bytes]
        } else {
            &[]
        }
    }
}

struct FbConState {
    surface: FbSurface,
    font: &'static Font,
    custom_font: Option<DynamicFont>,
    cols: usize,
    rows: usize,
    /// Last drawn cursor cell `(x, y)` so moving/hiding restores its glyph.
    cursor_drawn: Option<(usize, usize)>,
    /// True while display is blanked.
    blanked: bool,
}

impl FbConState {
    fn new(surface: FbSurface, font: &'static Font) -> Self {
        let cols = (surface.width() / u32::from(font.width)).max(1) as usize;
        let rows = (surface.height() / u32::from(font.height)).max(1) as usize;
        Self {
            surface,
            font,
            custom_font: None,
            cols,
            rows,
            cursor_drawn: None,
            blanked: false,
        }
    }

    #[inline]
    fn font_dims(&self) -> (u32, u32) {
        if let Some(ref f) = self.custom_font {
            (f.width, f.height)
        } else {
            (u32::from(self.font.width), u32::from(self.font.height))
        }
    }

    fn blit_cell_glyph(&self, x: u32, y: u32, glyph: u16, fg: Color, bg: Color) {
        if let Some(ref f) = self.custom_font {
            self.surface
                .blit_glyph_dims(x, y, f.width, f.height, f.glyph(glyph), fg, bg);
        } else {
            self.surface.blit_glyph(
                x,
                y,
                self.font,
                self.font.glyph((glyph & 0xff) as u8),
                fg,
                bg,
            );
        }
    }

    fn draw_cell(&self, vc: &VcState, x: usize, y: usize, cell: u16) {
        if x >= self.cols || y >= self.rows {
            return;
        }
        let (glyph, attr) = VcState::decode_cell_with(vc.hi_font_mask, cell);
        let (fg, bg) = vga_attr_colors(&vc.palette, attr);
        self.blit_cell_glyph(x as u32, y as u32, glyph, fg, bg);
    }

    fn restore_cursor_cell(&mut self, vc: &VcState) {
        if let Some((ox, oy)) = self.cursor_drawn.take()
            && oy < vc.rows
            && ox < vc.cols
            && let Some(&cell) = vc.screen.get(oy * vc.cols + ox)
        {
            self.draw_cell(vc, ox, oy, cell);
        }
    }
}

/// Global framebuffer console renderer (`Consw` implementation).
pub struct FbCon {
    /// Leaf lock under `Vc.draw` (`try_lock` only during rendering so panic
    /// paths can never deadlock if a panic nests inside a blit).
    state: IrqSpinlock<Option<FbConState>>,
}

impl FbCon {
    const fn new() -> Self {
        Self {
            state: IrqSpinlock::new(None),
        }
    }

    /// True if a framebuffer surface has been attached.
    pub fn is_active(&self) -> bool {
        self.state.lock().is_some()
    }
}

/// Static framebuffer `Consw` instance.
pub static FB_CON: FbCon = FbCon::new();

impl Consw for FbCon {
    fn name(&self) -> &'static str {
        "frame buffer device"
    }

    fn default_size(&self) -> (usize, usize) {
        let g = self.state.lock();
        if let Some(st) = g.as_ref() {
            (st.cols, st.rows)
        } else {
            (80, 25)
        }
    }

    fn con_startup(&self) -> bool {
        self.state.lock().is_some()
    }

    fn con_init(&self, vc: &mut VcState, init: bool) {
        vc.can_do_color = true;
        if let Some(g) = self.state.try_lock()
            && let Some(st) = g.as_ref()
        {
            if init {
                vc.cols = st.cols;
                vc.rows = st.rows;
            }
            let hi = if st.custom_font.as_ref().is_some_and(|f| f.charcount > 256) {
                0x0100
            } else {
                0
            };
            vc.set_hi_font_mask(hi);
        }
    }

    fn con_clear(&self, vc: &VcState, sy: usize, sx: usize, height: usize, width: usize) {
        let Some(mut guard) = self.state.try_lock() else {
            return;
        };
        let Some(st) = guard.as_mut() else {
            return;
        };
        if st.blanked || height == 0 || width == 0 {
            return;
        }
        if let Some((cx, cy)) = st.cursor_drawn
            && cy >= sy
            && cy < sy + height
            && cx >= sx
            && cx < sx + width
        {
            st.cursor_drawn = None;
        }
        let (_, erase_attr) = VcState::decode_cell_with(vc.hi_font_mask, vc.erase_char);
        let (_, bg) = vga_attr_colors(&vc.palette, erase_attr);
        let (fw, fh) = st.font_dims();
        st.surface.fill_rect(
            (sx as u32).saturating_mul(fw),
            (sy as u32).saturating_mul(fh),
            (width as u32).saturating_mul(fw),
            (height as u32).saturating_mul(fh),
            bg,
        );
    }

    fn con_putcs(&self, vc: &VcState, cells: &[u16], ypos: usize, xpos: usize) {
        let Some(mut guard) = self.state.try_lock() else {
            return;
        };
        let Some(st) = guard.as_mut() else {
            return;
        };
        if st.blanked || ypos >= st.rows {
            return;
        }
        if let Some((cx, cy)) = st.cursor_drawn
            && cy == ypos
            && cx >= xpos
            && cx < xpos + cells.len()
        {
            st.cursor_drawn = None;
        }
        for (i, &cell) in cells.iter().enumerate() {
            let x = xpos + i;
            if x >= st.cols {
                break;
            }
            st.draw_cell(vc, x, ypos, cell);
        }
    }

    fn con_cursor(&self, vc: &VcState, enable: bool) {
        let Some(mut guard) = self.state.try_lock() else {
            return;
        };
        let Some(st) = guard.as_mut() else {
            return;
        };
        if st.blanked {
            st.cursor_drawn = None;
            return;
        }
        st.restore_cursor_cell(vc);
        // `cursor_type & 0x0f == 1` is Linux CUR_NONE.
        let cur_shape = vc.cursor_type & 0x0f;
        if !enable || cur_shape == 1 || vc.x >= st.cols || vc.y >= st.rows {
            return;
        }
        let cell = vc
            .screen
            .get(vc.y * vc.cols + vc.x)
            .copied()
            .unwrap_or(vc.erase_char);
        let (glyph, attr) = VcState::decode_cell_with(vc.hi_font_mask, cell);
        let (fg, bg) = vga_attr_colors(&vc.palette, attr);
        let cur_color = if fg == bg { Color::WHITE } else { fg };
        let (fw, fh) = st.font_dims();
        let px = (vc.x as u32).saturating_mul(fw);
        let py = (vc.y as u32).saturating_mul(fh);
        if cur_shape == 6 {
            // CUR_BLOCK: inverted glyph
            st.blit_cell_glyph(vc.x as u32, vc.y as u32, glyph, bg, cur_color);
        } else {
            // Default underline cursor (bottom 2 scanlines of cell)
            let h = CURSOR_UNDERLINE_HEIGHT.min(fh);
            st.surface.fill_rect(px, py + fh - h, fw, h, cur_color);
        }
        st.cursor_drawn = Some((vc.x, vc.y));
    }

    fn con_scroll(
        &self,
        _vc: &VcState,
        _top: usize,
        _bottom: usize,
        _dir: ScrollDir,
        _lines: usize,
    ) -> bool {
        // Write-only redraw (Linux fbcon SCROLL_REDRAW): avoids slow uncached
        // reads from write-combining framebuffer memory.
        false
    }

    fn con_switch(&self, _vc: &VcState) -> bool {
        if let Some(mut guard) = self.state.try_lock()
            && let Some(st) = guard.as_mut()
        {
            st.cursor_drawn = None;
            st.surface.clear(Color::BLACK);
        }
        true
    }

    fn con_blank(&self, _vc: &VcState, mode: BlankMode) -> bool {
        let Some(mut guard) = self.state.try_lock() else {
            return false;
        };
        let Some(st) = guard.as_mut() else {
            return false;
        };
        match mode {
            BlankMode::Unblank => {
                let was_blanked = st.blanked;
                st.blanked = false;
                st.cursor_drawn = None;
                was_blanked
            }
            BlankMode::Normal
            | BlankMode::VsyncSuspend
            | BlankMode::HsyncSuspend
            | BlankMode::PowerDown => {
                st.blanked = true;
                st.cursor_drawn = None;
                st.surface.clear(Color::BLACK);
                false
            }
        }
    }

    fn con_font_get(
        &self,
        _vc_num: usize,
        vpitch: u32,
        want_data: bool,
    ) -> Result<VtFont, KernelError> {
        let (width, height, charcount) = {
            let guard = self.state.lock();
            let Some(st) = guard.as_ref() else {
                return Err(KernelError::NoDevice);
            };
            if let Some(ref f) = st.custom_font {
                (f.width, f.height, f.charcount)
            } else {
                (u32::from(st.font.width), u32::from(st.font.height), 256u32)
            }
        };
        if !want_data {
            return Ok(VtFont {
                width,
                height,
                charcount,
                vpitch,
                data: Vec::new(),
            });
        }
        if vpitch < height {
            return Err(KernelError::NoSpace);
        }
        let stride = width.div_ceil(8) as usize;
        let out_len = stride * (vpitch as usize) * (charcount as usize);
        let mut data = Vec::new();
        data.try_reserve_exact(out_len)
            .map_err(|_| KernelError::OutOfMemory)?;
        data.resize(out_len, 0u8);

        let guard = self.state.lock();
        let Some(st) = guard.as_ref() else {
            return Err(KernelError::NoDevice);
        };
        let glyph_in = stride * (height as usize);
        let glyph_out = stride * (vpitch as usize);
        for c in 0..charcount as usize {
            let src = if let Some(ref f) = st.custom_font {
                f.glyph(c as u16)
            } else {
                st.font.glyph(c as u8)
            };
            let dst_off = c * glyph_out;
            let n = glyph_in
                .min(src.len())
                .min(data.len().saturating_sub(dst_off));
            data[dst_off..dst_off + n].copy_from_slice(&src[..n]);
        }
        Ok(VtFont {
            width,
            height,
            charcount,
            vpitch,
            data,
        })
    }

    fn con_font_set(
        &self,
        _vc_num: usize,
        font: &VtFont,
        flags: u32,
    ) -> Result<FontSetResult, KernelError> {
        if font.width == 0
            || font.width > 32
            || font.height == 0
            || font.height > 32
            || font.charcount == 0
            || font.charcount > 512
            || font.vpitch < font.height
        {
            return Err(KernelError::InvalidArgument);
        }
        let stride = font.width.div_ceil(8) as usize;
        let glyph_out = stride * (font.height as usize);
        let glyph_in = stride * (font.vpitch as usize);
        let total = glyph_out * (font.charcount as usize);
        let mut packed = Vec::new();
        packed
            .try_reserve_exact(total)
            .map_err(|_| KernelError::OutOfMemory)?;
        packed.resize(total, 0u8);
        for c in 0..font.charcount as usize {
            let src_off = c * glyph_in;
            let dst_off = c * glyph_out;
            if let Some(src) = font.data.get(src_off..src_off + glyph_out) {
                packed[dst_off..dst_off + glyph_out].copy_from_slice(src);
            }
        }
        let dyn_font = DynamicFont {
            width: font.width,
            height: font.height,
            charcount: font.charcount,
            data: packed,
        };
        let hi_font_mask = if font.charcount > 256 { 0x0100 } else { 0 };
        let recalc = (flags & KD_FONT_FLAG_DONT_RECALC) == 0;
        let (old_font, new_size) = {
            let mut guard = self.state.lock();
            let Some(st) = guard.as_mut() else {
                return Err(KernelError::NoDevice);
            };
            let new_size = recalc.then(|| {
                let cols = (st.surface.width() / font.width).max(1) as usize;
                let rows = (st.surface.height() / font.height).max(1) as usize;
                st.cols = cols;
                st.rows = rows;
                (cols, rows)
            });
            st.cursor_drawn = None;
            st.surface.clear(Color::BLACK);
            let old = st.custom_font.replace(dyn_font);
            (old, new_size)
        };
        drop(old_font);
        Ok(FontSetResult {
            width: font.width,
            height: font.height,
            hi_font_mask,
            new_size,
        })
    }

    fn con_font_default(
        &self,
        _vc_num: usize,
        _name: Option<&str>,
    ) -> Result<FontSetResult, KernelError> {
        let (old_font, width, height, new_size) = {
            let mut guard = self.state.lock();
            let Some(st) = guard.as_mut() else {
                return Err(KernelError::NoDevice);
            };
            let w = u32::from(st.font.width);
            let h = u32::from(st.font.height);
            let cols = (st.surface.width() / w).max(1) as usize;
            let rows = (st.surface.height() / h).max(1) as usize;
            st.cols = cols;
            st.rows = rows;
            st.cursor_drawn = None;
            st.surface.clear(Color::BLACK);
            let old = st.custom_font.take();
            (old, w, h, Some((cols, rows)))
        };
        drop(old_font);
        Ok(FontSetResult {
            width,
            height,
            hi_font_mask: 0,
            new_size,
        })
    }
}

/// Initialize the framebuffer console from `BOOT_FRAMEBUFFER` and take over all
/// virtual consoles (`tty1..tty63`) from `dummycon`/`vgacon`.
///
/// # Safety
/// Must be called once during boot after `ioremap` is initialized and the boot
/// framebuffer region is reserved from the frame allocator.
pub unsafe fn init_fbcon() -> bool {
    let Some(fb_info) = BOOT_FRAMEBUFFER.get() else {
        return false;
    };

    // Map framebuffer write-combining (Linux simplefb/efifb -> ioremap_wc).
    // SAFETY: firmware framebuffer MMIO outside allocator RAM (caller contract).
    let Some(io) = (unsafe { IoMem::ioremap_wc(fb_info.phys_addr, fb_info.size as usize) }) else {
        crate::printkln!("fbcon: failed to map boot framebuffer");
        return false;
    };

    let surface = FbSurface::new(fb_info, io);
    surface.clear(Color::BLACK);
    let inner = FbConState::new(surface, &DEFAULT_FONT);
    let (cols, rows) = (inner.cols, inner.rows);
    *FB_CON.state.lock() = Some(inner);

    if !do_take_over_console(&FB_CON, 0, MAX_NR_CONSOLES - 1) {
        crate::printkln!("fbcon: failed to take over virtual consoles");
        return false;
    }

    crate::printkln!(
        "fbcon: {}x{} ({}x{} pixels, {:?})",
        cols,
        rows,
        fb_info.width,
        fb_info.height,
        fb_info.format
    );
    true
}

/// Restore framebuffer console display (for DRM lastclose / `KD_TEXT` recovery).
pub fn fbcon_restore() {
    if FB_CON.is_active() {
        redraw_fg();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gfx::{FramebufferInfo, PixelFormat};
    use alloc::vec;
    use core::ptr::NonNull;

    #[test]
    fn vga_attr_palette_maps_ansi_colors_correctly() {
        let mut vc = VcState::try_new(8, 2).unwrap();
        // VGA red = 4 (ANSI 1 = 0xaa,0,0), VGA blue = 1 (ANSI 4 = 0,0,0xaa)
        let (fg, bg) = vga_attr_colors(&vc.palette, (1 << 4) | 4);
        assert_eq!(fg, Color::new(0xaa, 0x00, 0x00));
        assert_eq!(bg, Color::new(0x00, 0x00, 0xaa));

        // Custom palette entry for ANSI index 2 (green = VGA 2)
        vc.palette[2 * 3] = 0x12;
        vc.palette[2 * 3 + 1] = 0x34;
        vc.palette[2 * 3 + 2] = 0x56;
        let (fg2, _) = vga_attr_colors(&vc.palette, 0x02);
        assert_eq!(fg2, Color::new(0x12, 0x34, 0x56));
    }

    #[test]
    fn fbcon_renders_glyph_cursor_and_blank() {
        let width = 64u32;
        let height = 32u32;
        let pitch = width * 4;
        let mut mem = vec![0u8; (pitch * height) as usize];
        let fb = FramebufferInfo {
            phys_addr: 0,
            size: mem.len() as u64,
            width,
            height,
            pitch,
            format: PixelFormat::Xrgb8888,
        };
        // SAFETY: `mem` lives for this test and matches `fb.size`.
        let io = unsafe { IoMem::new(NonNull::new(mem.as_mut_ptr()).unwrap(), mem.len()) };
        let surface = FbSurface::new(&fb, io);
        let con = FbCon::new();
        *con.state.lock() = Some(FbConState::new(surface, &DEFAULT_FONT));

        assert_eq!(con.default_size(), (8, 2));
        let mut vc = VcState::try_new(8, 2).unwrap();
        // Write bright white 'A' on dark blue (VGA attr: bg=1, fg=15 -> 0x1f)
        vc.screen[0] = (0x1fu16 << 8) | u16::from(b'A');
        vc.x = 1;
        vc.y = 0;
        con.con_putcs(&vc, &vc.screen[0..8], 0, 0);
        con.con_cursor(&vc, true);

        // Verify cell (0,0) contains both bright white (0x00ffffff) and dark blue (0x000000aa) pixels
        let mut white_px = 0usize;
        let mut blue_px = 0usize;
        for py in 0..16u32 {
            for px in 0..8u32 {
                let off = (py * pitch + px * 4) as usize;
                let v = u32::from_ne_bytes(mem[off..off + 4].try_into().unwrap());
                if v == 0x00ff_ffff {
                    white_px += 1;
                } else if v == 0x0000_00aa {
                    blue_px += 1;
                }
            }
        }
        assert!(white_px > 0, "expected foreground glyph pixels");
        assert!(blue_px > 0, "expected background glyph pixels");
        assert_eq!(white_px + blue_px, 8 * 16);

        // Verify underline cursor rendered on cell (1,0) bottom scanline (py=15, px=8..16)
        let cur_off = (15 * pitch + 8 * 4) as usize;
        let cur_px = u32::from_ne_bytes(mem[cur_off..cur_off + 4].try_into().unwrap());
        assert_eq!(cur_px, 0x00aa_aaaa);

        // Blank clears framebuffer to black
        assert!(!con.con_blank(&vc, BlankMode::Normal));
        assert!(mem.iter().all(|&b| b == 0));

        // Unblank requests redraw
        assert!(con.con_blank(&vc, BlankMode::Unblank));
    }

    #[test]
    fn fbcon_dynamic_font_512_and_default_restore() {
        let width = 64u32;
        let height = 32u32;
        let pitch = width * 4;
        let mut mem = vec![0u8; (pitch * height) as usize];
        let fb = FramebufferInfo {
            phys_addr: 0,
            size: mem.len() as u64,
            width,
            height,
            pitch,
            format: PixelFormat::Xrgb8888,
        };
        // SAFETY: `mem` lives for this test and matches `fb.size`.
        let io = unsafe { IoMem::new(NonNull::new(mem.as_mut_ptr()).unwrap(), mem.len()) };
        let surface = FbSurface::new(&fb, io);
        let con = FbCon::new();
        *con.state.lock() = Some(FbConState::new(surface, &DEFAULT_FONT));

        // 16x16 512-glyph font (stride 2, vpitch 16) -> geometry becomes 4x2, hi_font_mask = 0x0100
        let stride = 2usize;
        let vpitch = 16usize;
        let charcount = 512usize;
        let mut data = vec![0u8; stride * vpitch * charcount];
        // Fill glyph 300 (high half) with solid 0xff pixels
        let g300_off = 300 * stride * vpitch;
        data[g300_off..g300_off + stride * vpitch].fill(0xff);
        let font = VtFont {
            width: 16,
            height: 16,
            charcount: charcount as u32,
            vpitch: vpitch as u32,
            data,
        };
        let r = con.con_font_set(0, &font, 0).unwrap();
        assert_eq!(r.width, 16);
        assert_eq!(r.height, 16);
        assert_eq!(r.hi_font_mask, 0x0100);
        assert_eq!(r.new_size, Some((4, 2)));
        assert_eq!(con.default_size(), (4, 2));

        // Read back via con_font_get (vpitch = 16 -> tall)
        let got = con.con_font_get(0, 16, true).unwrap();
        assert_eq!((got.width, got.height, got.charcount), (16, 16, 512));
        assert!(
            got.data[g300_off..g300_off + stride * vpitch]
                .iter()
                .all(|&b| b == 0xff)
        );

        // Render glyph 300 with bright white on black (attr 0x0f) in 512-glyph mode
        let mut vc = VcState::try_new(4, 2).unwrap();
        vc.set_hi_font_mask(0x0100);
        vc.screen[0] = vc.encode_cell(300, 0x0f);
        con.con_putcs(&vc, &vc.screen[0..4], 0, 0);
        for py in 0..16u32 {
            for px in 0..16u32 {
                let off = (py * pitch + px * 4) as usize;
                let v = u32::from_ne_bytes(mem[off..off + 4].try_into().unwrap());
                assert_eq!(v, 0x00ff_ffff, "expected glyph 300 pixel at ({px},{py})");
            }
        }

        // Restore default font -> back to 8x16, 8x2, hi_font_mask = 0
        let dr = con.con_font_default(0, None).unwrap();
        assert_eq!((dr.width, dr.height, dr.hi_font_mask), (8, 16, 0));
        assert_eq!(dr.new_size, Some((8, 2)));
        assert_eq!(con.default_size(), (8, 2));
    }
}
