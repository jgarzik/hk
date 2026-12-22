//! Framebuffer Virtual Console Renderer (`fbcon`, Linux `drivers/video/fbdev/core/fbcon.c`).
//!
//! Implements [`Consw`] over a linear [`FbSurface`] (UEFI GOP / Multiboot2 /
//! DTB simple-framebuffer). Uses write-only dirty-row rendering (`con_scroll`
//! returns `false`) to avoid slow reads from write-combining framebuffer memory.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::gfx::fb::FbSurface;
use crate::gfx::font::{DEFAULT_FONT, Font};
use crate::gfx::{BOOT_FRAMEBUFFER, Color, FramebufferInfo};
use crate::hw::mmio::IoMem;
use crate::mm::vma::shared::SharedRegion;
use crate::sync::IrqSpinlock;
use crate::task::workqueue::{SYSTEM_WQ, Work, flush_work};
use crate::tty::vt::consw::{BlankMode, Consw, ScrollDir};
use crate::tty::vt::font::{FontSetResult, KD_FONT_FLAG_DONT_RECALC, VtFont};
use crate::tty::vt::parse::COLOR_TABLE;
use crate::tty::vt::vc::VcState;
use crate::tty::vt::{MAX_NR_CONSOLES, current_conswitchp, do_take_over_console, redraw_fg};
use crate::util::error::KernelError;
use crate::util::kalloc::arc_nofail;

/// Deferred flush callback for scanout backends that require host transfer
/// (e.g. `virtio-gpu` 2D `TRANSFER_TO_HOST_2D` + `RESOURCE_FLUSH`).
///
/// Always invoked on `SYSTEM_WQ` in sleepable thread context with no `FbCon`
/// or VT locks held.
pub trait FbFlushOps: Send + Sync {
    fn flush(&self, x: u32, y: u32, w: u32, h: u32);

    /// Restore the `fbcon` hardware scanout (e.g. on VT switch / `KD_TEXT`
    /// while a DRM client still holds its card fd open). Returns `true` if the
    /// scanout restore already flushed the full framebuffer.
    fn restore_scanout(&self) -> bool {
        false
    }
}

/// Coalesced pixel damage bounding box (`[x1, x2) x [y1, y2)`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DirtyRect {
    pub x1: u32,
    pub y1: u32,
    pub x2: u32,
    pub y2: u32,
}

impl DirtyRect {
    /// Merge `[x, x + w) x [y, y + h)` clipped to `max_w x max_h` into `slot`.
    pub fn union_into(
        slot: &mut Option<Self>,
        x: u32,
        y: u32,
        w: u32,
        h: u32,
        max_w: u32,
        max_h: u32,
    ) {
        if w == 0 || h == 0 || x >= max_w || y >= max_h {
            return;
        }
        let x2 = x.saturating_add(w).min(max_w);
        let y2 = y.saturating_add(h).min(max_h);
        if x >= x2 || y >= y2 {
            return;
        }
        match slot {
            Some(r) => {
                r.x1 = r.x1.min(x);
                r.y1 = r.y1.min(y);
                r.x2 = r.x2.max(x2);
                r.y2 = r.y2.max(y2);
            }
            None => {
                *slot = Some(Self {
                    x1: x,
                    y1: y,
                    x2,
                    y2,
                });
            }
        }
    }

    #[inline]
    pub fn as_xywh(self) -> (u32, u32, u32, u32) {
        (
            self.x1,
            self.y1,
            self.x2.saturating_sub(self.x1),
            self.y2.saturating_sub(self.y1),
        )
    }
}

/// Deferred flush work item on `SYSTEM_WQ` (Linux `fb_deferred_io` / `drm_fb_helper_dirty_work`).
static FBCON_FLUSH_WORK: spin::Once<Arc<IrqSpinlock<Work>>> = spin::Once::new();
/// Set when `fbcon` renders inside `OUTPUT_LOCK` (`printk`) so `scheduler_tick`
/// kicks `FBCON_FLUSH_WORK` outside `OUTPUT_LOCK` (breaking `OUTPUT_LOCK -> rq.lock`).
static FBCON_FLUSH_DEFERRED: AtomicBool = AtomicBool::new(false);
/// Monotonic attachment token (`0` = firmware boot framebuffer; `>= 1` = dynamic scanout).
static NEXT_SCANOUT_TOKEN: AtomicU64 = AtomicU64::new(1);

fn fbcon_flush_worker() {
    let item = {
        let mut guard = FB_CON.state.lock();
        let Some(st) = guard.as_mut() else {
            return;
        };
        let restore = st.restore_needed;
        st.restore_needed = false;
        let dirty = st.dirty.take();
        match (restore, dirty, st.flush_ops.as_ref()) {
            (true, d, Some(ops)) => Some((true, d, Arc::clone(ops))),
            (false, Some(rect), Some(ops)) => Some((false, Some(rect), Arc::clone(ops))),
            _ => None,
        }
    };
    if let Some((restore, rect, ops)) = item {
        let already_flushed = restore && ops.restore_scanout();
        if !already_flushed && let Some(r) = rect {
            let (x, y, w, h) = r.as_xywh();
            if w > 0 && h > 0 {
                ops.flush(x, y, w, h);
            }
        }
    }
}

/// Queue a deferred `fbcon` scanout restore on `SYSTEM_WQ` (called when the
/// foreground VT enters `KD_TEXT` via `KDSETMODE` or VT switch).
pub fn request_scanout_restore() {
    let need_flush = {
        let Some(mut guard) = FB_CON.lock_state() else {
            return;
        };
        let Some(st) = guard.as_mut() else {
            return;
        };
        if st.flush_ops.is_none() {
            false
        } else {
            st.restore_needed = true;
            st.mark_dirty_full()
        }
    };
    if need_flush {
        schedule_fbcon_flush();
    }
}

fn schedule_fbcon_flush() {
    if crate::printk::oops_in_progress() {
        return;
    }
    if crate::printk::in_output_lock() {
        // Never take `SYSTEM_WQ.inner` / `rq.lock` under `OUTPUT_LOCK` (which
        // callers may acquire under `rq.lock`); `fbcon::tick()` kicks it on the
        // next timer tick outside `OUTPUT_LOCK`.
        FBCON_FLUSH_DEFERRED.store(true, Ordering::Release);
        return;
    }
    if let Some(work) = FBCON_FLUSH_WORK.get() {
        SYSTEM_WQ.queue_work(Arc::clone(work));
    }
}

/// Kick deferred `fbcon` flush work queued under `OUTPUT_LOCK` (`printk`).
///
/// Called from `scheduler_tick` with neither `OUTPUT_LOCK` nor `rq.lock` held.
pub fn tick() {
    if FBCON_FLUSH_DEFERRED.load(Ordering::Relaxed)
        && FBCON_FLUSH_DEFERRED.swap(false, Ordering::AcqRel)
        && !crate::printk::oops_in_progress()
        && let Some(work) = FBCON_FLUSH_WORK.get()
    {
        SYSTEM_WQ.queue_work(Arc::clone(work));
    }
}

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
    /// Coalesced dirty pixel rectangle pending deferred flush.
    dirty: Option<DirtyRect>,
    /// True when the foreground VT transitioned to `KD_TEXT` and the host
    /// scanout should be rebound to `fbcon` on `SYSTEM_WQ`.
    restore_needed: bool,
    /// Optional host-transfer flush hook (e.g. VirtIO GPU 2D).
    flush_ops: Option<Arc<dyn FbFlushOps>>,
    /// Keeps RAM-backed scanout memory alive while `surface` points into it.
    /// Always dropped outside `FbCon.state` (since `VmUser::drop` may sleep).
    _backing: Option<Arc<SharedRegion>>,
    /// Previous `Consw` restored when a dynamic scanout detaches.
    prev_sw: Option<&'static dyn Consw>,
    /// Attachment owner token (`0` = firmware boot framebuffer).
    token: u64,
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
            dirty: None,
            restore_needed: false,
            flush_ops: None,
            _backing: None,
            prev_sw: None,
            token: 0,
        }
    }

    #[inline]
    fn mark_dirty(&mut self, x: u32, y: u32, w: u32, h: u32) -> bool {
        if self.flush_ops.is_none() {
            return false;
        }
        DirtyRect::union_into(
            &mut self.dirty,
            x,
            y,
            w,
            h,
            self.surface.width(),
            self.surface.height(),
        );
        self.dirty.is_some()
    }

    #[inline]
    fn mark_dirty_full(&mut self) -> bool {
        let w = self.surface.width();
        let h = self.surface.height();
        self.mark_dirty(0, 0, w, h)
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

    fn restore_cursor_cell(&mut self, vc: &VcState) -> bool {
        if let Some((ox, oy)) = self.cursor_drawn.take()
            && oy < vc.rows
            && ox < vc.cols
            && let Some(&cell) = vc.screen.get(oy * vc.cols + ox)
        {
            self.draw_cell(vc, ox, oy, cell);
            let (fw, fh) = self.font_dims();
            return self.mark_dirty(
                (ox as u32).saturating_mul(fw),
                (oy as u32).saturating_mul(fh),
                fw,
                fh,
            );
        }
        false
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

impl FbCon {
    /// Acquire `FB_CON.state`: blocking spinlock during normal rendering so SMP
    /// contention with `fbcon_flush_worker` never drops rows, and `try_lock()`
    /// during panic (`oops_in_progress()`) to avoid deadlocking a panicked CPU.
    #[inline]
    fn lock_state(&self) -> Option<crate::sync::IrqSpinlockGuard<'_, Option<FbConState>>> {
        if crate::printk::oops_in_progress() {
            self.state.try_lock()
        } else {
            Some(self.state.lock())
        }
    }
}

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
        let need_flush = {
            let Some(mut guard) = self.lock_state() else {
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
            let px = (sx as u32).saturating_mul(fw);
            let py = (sy as u32).saturating_mul(fh);
            let pw = (width as u32).saturating_mul(fw);
            let ph = (height as u32).saturating_mul(fh);
            st.surface.fill_rect(px, py, pw, ph, bg);
            st.mark_dirty(px, py, pw, ph)
        };
        if need_flush {
            schedule_fbcon_flush();
        }
    }

    fn con_putcs(&self, vc: &VcState, cells: &[u16], ypos: usize, xpos: usize) {
        let need_flush = {
            let Some(mut guard) = self.lock_state() else {
                return;
            };
            let Some(st) = guard.as_mut() else {
                return;
            };
            if st.blanked || ypos >= st.rows || cells.is_empty() {
                return;
            }
            if let Some((cx, cy)) = st.cursor_drawn
                && cy == ypos
                && cx >= xpos
                && cx < xpos + cells.len()
            {
                st.cursor_drawn = None;
            }
            let mut drawn = 0u32;
            for (i, &cell) in cells.iter().enumerate() {
                let x = xpos + i;
                if x >= st.cols {
                    break;
                }
                st.draw_cell(vc, x, ypos, cell);
                drawn += 1;
            }
            if drawn == 0 {
                false
            } else {
                let (fw, fh) = st.font_dims();
                st.mark_dirty(
                    (xpos as u32).saturating_mul(fw),
                    (ypos as u32).saturating_mul(fh),
                    drawn.saturating_mul(fw),
                    fh,
                )
            }
        };
        if need_flush {
            schedule_fbcon_flush();
        }
    }

    fn con_cursor(&self, vc: &VcState, enable: bool) {
        let need_flush = {
            let Some(mut guard) = self.lock_state() else {
                return;
            };
            let Some(st) = guard.as_mut() else {
                return;
            };
            if st.blanked {
                st.cursor_drawn = None;
                return;
            }
            let mut dirty = st.restore_cursor_cell(vc);
            // `cursor_type & 0x0f == 1` is Linux CUR_NONE.
            let cur_shape = vc.cursor_type & 0x0f;
            if enable && cur_shape != 1 && vc.x < st.cols && vc.y < st.rows {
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
                dirty |= st.mark_dirty(px, py, fw, fh);
            }
            dirty
        };
        if need_flush {
            schedule_fbcon_flush();
        }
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
        let need_flush = if let Some(mut guard) = self.lock_state()
            && let Some(st) = guard.as_mut()
        {
            st.cursor_drawn = None;
            st.surface.clear(Color::BLACK);
            st.mark_dirty_full()
        } else {
            false
        };
        if need_flush {
            schedule_fbcon_flush();
        }
        true
    }

    fn con_blank(&self, _vc: &VcState, mode: BlankMode) -> bool {
        let (redraw, need_flush) = {
            let Some(mut guard) = self.lock_state() else {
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
                    (was_blanked, false)
                }
                BlankMode::Normal
                | BlankMode::VsyncSuspend
                | BlankMode::HsyncSuspend
                | BlankMode::PowerDown => {
                    st.blanked = true;
                    st.cursor_drawn = None;
                    st.surface.clear(Color::BLACK);
                    (false, st.mark_dirty_full())
                }
            }
        };
        if need_flush {
            schedule_fbcon_flush();
        }
        redraw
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
        let (old_font, new_size, need_flush) = {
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
            let dirty = st.mark_dirty_full();
            (old, new_size, dirty)
        };
        drop(old_font);
        if need_flush {
            schedule_fbcon_flush();
        }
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
        let (old_font, width, height, new_size, need_flush) = {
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
            let dirty = st.mark_dirty_full();
            (old, w, h, Some((cols, rows)), dirty)
        };
        drop(old_font);
        if need_flush {
            schedule_fbcon_flush();
        }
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

/// True if `attach_scanout` can bind a new dynamic scanout (either `fbcon` is
/// inactive or currently holds only a firmware boot framebuffer with `token == 0`).
pub fn can_attach_scanout() -> bool {
    let guard = FB_CON.state.lock();
    guard.as_ref().is_none_or(|st| st.token == 0)
}

/// Attach a dynamic RAM-backed scanout surface (e.g. from `virtio_gpu.ko`)
/// to `FB_CON` and take over all virtual consoles (`tty1..tty63`).
///
/// Replaces any firmware boot framebuffer (`token == 0`, matching Linux
/// `aperture_remove_conflicting_*` handoff to a native GPU driver), while
/// leaving another already-attached dynamic scanout (`token != 0`) untouched.
///
/// Returns `Ok(Some(token))` if `FB_CON` took over, or `Ok(None)` if `FB_CON`
/// is already bound to another dynamic scanout.
pub fn attach_scanout(
    fb_info: &FramebufferInfo,
    backing: Arc<SharedRegion>,
    flush_ops: Option<Arc<dyn FbFlushOps>>,
) -> Result<Option<u64>, KernelError> {
    let base = NonNull::new(backing.as_ptr()).ok_or(KernelError::InvalidArgument)?;
    let map_len = backing.len().min(fb_info.size as usize);
    if map_len == 0 {
        return Err(KernelError::InvalidArgument);
    }
    FBCON_FLUSH_WORK.call_once(|| arc_nofail(IrqSpinlock::new(Work::new(fbcon_flush_worker))));

    let prev_sw = current_conswitchp();
    // SAFETY: `backing` stays owned by `FbConState._backing` until after `FbSurface`
    // is removed from `FB_CON.state`.
    let io = unsafe { IoMem::new(base, map_len) };
    let surface = FbSurface::new(fb_info, io);
    surface.clear(Color::BLACK);

    let token = NEXT_SCANOUT_TOKEN.fetch_add(1, Ordering::Relaxed);
    let mut inner = FbConState::new(surface, &DEFAULT_FONT);
    let (cols, rows) = (inner.cols, inner.rows);
    inner.flush_ops = flush_ops;
    inner._backing = Some(backing);
    inner.prev_sw = Some(prev_sw);
    inner.token = token;
    inner.mark_dirty_full();

    let replaced_boot = {
        let mut guard = FB_CON.state.lock();
        if let Some(existing) = guard.as_ref()
            && existing.token != 0
        {
            // Another dynamic scanout already owns `fbcon`; drop `inner` outside lock.
            drop(guard);
            drop(inner);
            return Ok(None);
        }
        // Replacing a firmware boot framebuffer (`token == 0`): fall back to
        // `dummycon` on detach because hardware has left linear firmware mode.
        if guard.is_some() {
            inner.prev_sw = Some(&crate::tty::vt::dummycon::DUMMY_CON);
        }
        guard.replace(inner)
    };
    // Drop any replaced firmware `FbConState` outside `FB_CON.state`.
    drop(replaced_boot);

    if !do_take_over_console(&FB_CON, 0, MAX_NR_CONSOLES - 1) {
        let old = FB_CON.state.lock().take();
        drop(old);
        return Ok(None);
    }
    schedule_fbcon_flush();
    crate::printkln!(
        "fbcon: attached dynamic scanout {}x{} ({}x{} pixels, {:?})",
        cols,
        rows,
        fb_info.width,
        fb_info.height,
        fb_info.format
    );
    Ok(Some(token))
}

/// Detach a dynamic scanout previously attached with [`attach_scanout`],
/// synchronously draining any in-flight `SYSTEM_WQ` flush work and restoring
/// the previous `Consw` (`vgacon` / `dummycon`) before releasing the backing.
pub fn detach_scanout(token: u64) {
    if token == 0 {
        return;
    }
    let (prev_sw, dropped_ops) = {
        let mut guard = FB_CON.state.lock();
        let Some(st) = guard.as_mut() else {
            return;
        };
        if st.token != token {
            return;
        }
        st.dirty = None;
        let ops = st.flush_ops.take();
        (st.prev_sw, ops)
    };
    drop(dropped_ops);

    // Wait for any in-flight `fbcon_flush_worker` to finish before unbinding/unloading.
    if let Some(work) = FBCON_FLUSH_WORK.get() {
        flush_work(work);
    }

    let fallback = prev_sw.unwrap_or(&crate::tty::vt::dummycon::DUMMY_CON);
    let _ = do_take_over_console(fallback, 0, MAX_NR_CONSOLES - 1);

    // Drop `FbConState` (and its `SharedRegion` / `VmUser`) outside `FB_CON.state`.
    let old = {
        let mut guard = FB_CON.state.lock();
        if guard.as_ref().is_some_and(|st| st.token == token) {
            guard.take()
        } else {
            None
        }
    };
    drop(old);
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

    #[test]
    fn dirty_rect_coalesces_and_clips() {
        let mut r: Option<DirtyRect> = None;
        DirtyRect::union_into(&mut r, 10, 20, 8, 16, 640, 480);
        assert_eq!(r.unwrap().as_xywh(), (10, 20, 8, 16));
        DirtyRect::union_into(&mut r, 2, 10, 4, 4, 640, 480);
        assert_eq!(r.unwrap().as_xywh(), (2, 10, 16, 26));
        // Clips to framebuffer bounds and ignores empty/out-of-bounds rects
        DirtyRect::union_into(&mut r, 630, 470, 50, 50, 640, 480);
        assert_eq!(r.unwrap().as_xywh(), (2, 10, 638, 470));
        DirtyRect::union_into(&mut r, 700, 500, 10, 10, 640, 480);
        assert_eq!(r.unwrap().as_xywh(), (2, 10, 638, 470));
    }
}
