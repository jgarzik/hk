//! Framebuffer Virtual Console Renderer (`fbcon`, Linux `drivers/video/fbdev/core/fbcon.c`).
//!
//! Implements [`Consw`] over a linear [`FbSurface`] (UEFI GOP / Multiboot2 /
//! DTB simple-framebuffer). Uses write-only dirty-row rendering (`con_scroll`
//! returns `false`) to avoid slow reads from write-combining framebuffer memory.

use crate::gfx::fb::FbSurface;
use crate::gfx::font::{DEFAULT_FONT, Font};
use crate::gfx::{BOOT_FRAMEBUFFER, Color};
use crate::hw::mmio::IoMem;
use crate::sync::IrqSpinlock;
use crate::tty::vt::consw::{BlankMode, Consw, ScrollDir};
use crate::tty::vt::parse::COLOR_TABLE;
use crate::tty::vt::vc::VcState;
use crate::tty::vt::{MAX_NR_CONSOLES, do_take_over_console, redraw_fg};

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

struct FbConState {
    surface: FbSurface,
    font: &'static Font,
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
            cols,
            rows,
            cursor_drawn: None,
            blanked: false,
        }
    }

    fn draw_cell(&self, vc: &VcState, x: usize, y: usize, cell: u16) {
        if x >= self.cols || y >= self.rows {
            return;
        }
        let glyph = (cell & 0xff) as u8;
        let attr = (cell >> 8) as u8;
        let (fg, bg) = vga_attr_colors(&vc.palette, attr);
        self.surface.blit_glyph(
            x as u32,
            y as u32,
            self.font,
            self.font.glyph(glyph),
            fg,
            bg,
        );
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
        if init
            && let Some(g) = self.state.try_lock()
            && let Some(st) = g.as_ref()
        {
            vc.cols = st.cols;
            vc.rows = st.rows;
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
        let (_, bg) = vga_attr_colors(&vc.palette, (vc.erase_char >> 8) as u8);
        let fw = u32::from(st.font.width);
        let fh = u32::from(st.font.height);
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
        let (fg, bg) = vga_attr_colors(&vc.palette, (cell >> 8) as u8);
        let cur_color = if fg == bg { Color::WHITE } else { fg };
        let fw = u32::from(st.font.width);
        let fh = u32::from(st.font.height);
        let px = (vc.x as u32).saturating_mul(fw);
        let py = (vc.y as u32).saturating_mul(fh);
        if cur_shape == 6 {
            // CUR_BLOCK: inverted glyph
            let glyph = (cell & 0xff) as u8;
            st.surface.blit_glyph(
                vc.x as u32,
                vc.y as u32,
                st.font,
                st.font.glyph(glyph),
                bg,
                cur_color,
            );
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
}
