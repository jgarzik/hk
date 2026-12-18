//! Virtual console screen buffer and state (`Vc` / `VcState`, Linux `struct vc_data`).
//!
//! Each allocated VT (`tty1..tty63`, 0-based index `0..63`) owns a `Vc` with:
//! - `draw: IrqSpinlock<VcState>` protecting the screen buffer, cursor, parser
//!   state, attributes, and dirty tracking.
//! - Control fields (mode, switch pid, renderer pointer) protected by `CONSOLE_SEM`.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU8};

use crate::sync::IrqSpinlock;
use crate::task::pid::Pid;
use crate::util::error::KernelError;
use crate::util::kmem::try_vec;

use super::consolemap::{CharsetMap, uni_to_glyph_with};
use super::consw::{CellAttrSpec, Consw, ScrollDir};
use super::dummycon::{DUMMY_COLS, DUMMY_ROWS};
use super::parse::{EsState, NPAR, SavedCursor};

/// Linux `KD_TEXT` / `KD_GRAPHICS` display modes.
pub const KD_TEXT: u8 = 0x00;
pub const KD_GRAPHICS: u8 = 0x01;

/// Linux `VT_AUTO` / `VT_PROCESS` switching modes.
pub const VT_AUTO: u8 = 0x00;
pub const VT_PROCESS: u8 = 0x01;

/// Linux `struct vt_mode` (include/uapi/linux/vt.h).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VtMode {
    pub mode: u8,
    pub waitv: u8,
    pub relsig: i16,
    pub acqsig: i16,
    pub frsig: i16,
}

crate::pod!(VtMode {
    mode,
    waitv,
    relsig,
    acqsig,
    frsig,
});

impl Default for VtMode {
    fn default() -> Self {
        Self {
            mode: VT_AUTO,
            waitv: 0,
            relsig: 0,
            acqsig: 0,
            frsig: 0,
        }
    }
}

/// Default 16-color VGA palette RGB triples (Linux `default_red`/`grn`/`blu`).
pub const DEFAULT_PALETTE: [u8; 48] = [
    0x00, 0x00, 0x00, // 0: black
    0xaa, 0x00, 0x00, // 1: dark red
    0x00, 0xaa, 0x00, // 2: dark green
    0xaa, 0x55, 0x00, // 3: brown/yellow
    0x00, 0x00, 0xaa, // 4: dark blue
    0xaa, 0x00, 0xaa, // 5: dark magenta
    0x00, 0xaa, 0xaa, // 6: dark cyan
    0xaa, 0xaa, 0xaa, // 7: light gray
    0x55, 0x55, 0x55, // 8: dark gray
    0xff, 0x55, 0x55, // 9: bright red
    0x55, 0xff, 0x55, // 10: bright green
    0xff, 0xff, 0x55, // 11: yellow
    0x55, 0x55, 0xff, // 12: bright blue
    0xff, 0x55, 0xff, // 13: bright magenta
    0x55, 0xff, 0xff, // 14: bright cyan
    0xff, 0xff, 0xff, // 15: white
];

/// Maximum columns/rows and total cells allowed for VT resize (bounds screen +
/// unicode buffer to 1.5 MiB so fills/scrolls under `Vc.draw` cannot stall CPUs).
pub const MAX_COLS: usize = 32767;
pub const MAX_ROWS: usize = 32767;
pub const MAX_VT_CELLS: usize = 256 * 1024;

/// Control-plane VC state accessed exclusively under `CONSOLE_SEM`.
pub struct VcCtl {
    /// VT switching mode (`VT_AUTO` / `VT_PROCESS`).
    pub vt_mode: VtMode,
    /// Owning process for `VT_PROCESS` handshake signals.
    pub vt_pid: Option<Arc<Pid>>,
    /// Target VC index while waiting for `VT_RELDISP`.
    pub vt_newvt: Option<usize>,
    /// Active renderer backend for this VC.
    pub sw: &'static dyn Consw,
}

/// Draw-locked state for one virtual console (Linux `struct vc_data` screen fields).
pub struct VcState {
    /// 0-based VC index (`0..63`, set by `Vc::try_new`).
    pub vc_num: usize,
    /// Active renderer backend mirrored under `Vc.draw` for race-free panic flush.
    pub sw: &'static dyn Consw,
    pub cols: usize,
    pub rows: usize,
    /// Character/attribute cells: low byte = glyph (CP437/font index), high byte = attr.
    pub screen: Vec<u16>,
    /// Parallel Unicode codepoint buffer (for `/dev/vcsu*` and UTF-8 fidelity).
    pub uni: Vec<u32>,
    /// Cursor column (`0..cols`).
    pub x: usize,
    /// Cursor row (`0..rows`).
    pub y: usize,
    /// Pending autowrap at right margin (Linux `vc_need_wrap`).
    pub need_wrap: bool,
    /// Scroll region top row (inclusive).
    pub top: usize,
    /// Scroll region bottom row (exclusive).
    pub bottom: usize,
    /// Current attribute byte (VGA format: bg<<4 | fg).
    pub attr: u8,
    /// Default color byte (0x07 = light gray on black).
    pub def_color: u8,
    /// Current color byte (before intensity/reverse).
    pub color: u8,
    /// SGR intensity: 0 = half-bright, 1 = normal, 2 = bold.
    pub intensity: u8,
    pub italic: bool,
    pub underline: bool,
    pub blink: bool,
    pub reverse: bool,
    /// Italic/underline/half-bright fallback colors (Linux `vc_itcolor`/`ulcolor`/`halfcolor`).
    pub itcolor: u8,
    pub ulcolor: u8,
    pub halfcolor: u8,
    /// Erase cell (`(attr << 8) | 0x20`).
    pub erase_char: u16,
    /// Tab stops bitmask (256 columns, every 8 cols by default).
    pub tab_stop: [u32; 8],
    /// Active charset slot (`0` = G0, `1` = G1).
    pub charset: u8,
    pub g0: CharsetMap,
    pub g1: CharsetMap,
    pub disp_ctrl: bool,
    pub toggle_meta: bool,
    /// UTF-8 input mode enabled (Linux `vc_utf`, default true).
    pub utf: bool,
    pub utf_count: u8,
    pub utf_char: u32,
    pub utf_min: u32,
    /// Parser state machine + CSI parameter accumulator.
    pub state: EsState,
    pub par: [u32; NPAR],
    pub npar: usize,
    pub priv_mode: u8,
    /// Terminal mode flags.
    pub decawm: bool,
    pub decom: bool,
    pub decscnm: bool,
    pub decim: bool,
    pub deccm: bool,
    pub decckm: bool,
    pub lnm: bool,
    /// Software cursor shape (`ESC [ ? Nc`).
    pub cursor_type: u32,
    /// Saved cursor + attributes (`DECSC`/`DECRC`).
    pub saved: SavedCursor,
    /// Color capable display.
    pub can_do_color: bool,
    /// True when in `KD_GRAPHICS` mode (suppresses kernel rendering & printk).
    pub kd_graphics: bool,
    /// 16-entry RGB palette (48 bytes).
    pub palette: [u8; 48],
    /// High-font bitmask for 512-glyph fonts (`0` for 256-glyph, `0x0800` on vgacon, `0x0100` on fbcon).
    pub hi_font_mask: u16,
    /// Shared active renderer Unicode-to-font map for zero-alloc lookup under `Vc.draw` (`None` = default CP437).
    pub unimap: Option<Arc<Vec<(u16, u16)>>>,
    /// Dirty row bitset (rows 0..128; rows >= 128 mark full redraw).
    dirty_lo: u64,
    dirty_hi: u64,
    dirty_all: bool,
}

impl VcState {
    /// Allocate a new VC screen state of `cols x rows` initialized to blank spaces.
    pub fn try_new(cols: usize, rows: usize) -> Result<Self, KernelError> {
        let cols = cols.max(1);
        let rows = rows.max(1);
        let cells = cols.checked_mul(rows).ok_or(KernelError::OutOfMemory)?;
        let erase_char: u16 = 0x0720;
        let screen = try_vec(cells, erase_char)?;
        let uni = try_vec(cells, u32::from(b' '))?;
        Ok(Self {
            vc_num: 0,
            sw: &super::dummycon::DUMMY_CON,
            cols,
            rows,
            screen,
            uni,
            x: 0,
            y: 0,
            need_wrap: false,
            top: 0,
            bottom: rows,
            attr: 0x07,
            def_color: 0x07,
            color: 0x07,
            intensity: 1,
            italic: false,
            underline: false,
            blink: false,
            reverse: false,
            itcolor: 2,
            ulcolor: 15,
            halfcolor: 8,
            erase_char,
            tab_stop: [
                0x0101_0100,
                0x0101_0101,
                0x0101_0101,
                0x0101_0101,
                0x0101_0101,
                0x0101_0101,
                0x0101_0101,
                0x0101_0101,
            ],
            charset: 0,
            g0: CharsetMap::Lat1,
            g1: CharsetMap::Graf,
            disp_ctrl: false,
            toggle_meta: false,
            utf: true,
            utf_count: 0,
            utf_char: 0,
            utf_min: 0,
            state: EsState::Normal,
            par: [0; NPAR],
            npar: 0,
            priv_mode: 0,
            decawm: true,
            decom: false,
            decscnm: false,
            decim: false,
            deccm: true,
            decckm: false,
            lnm: false,
            cursor_type: 0,
            saved: SavedCursor::default(),
            can_do_color: true,
            kd_graphics: false,
            palette: DEFAULT_PALETTE,
            hi_font_mask: 0,
            unimap: None,
            dirty_lo: 0,
            dirty_hi: 0,
            dirty_all: true,
        })
    }

    /// Create an 80x25 default screen state (used before `con_init` sets renderer size).
    pub fn try_default() -> Result<Self, KernelError> {
        Self::try_new(DUMMY_COLS, DUMMY_ROWS)
    }

    #[inline]
    pub fn mark_dirty_row(&mut self, row: usize) {
        if row < 64 {
            self.dirty_lo |= 1u64 << row;
        } else if row < 128 {
            self.dirty_hi |= 1u64 << (row - 64);
        } else {
            self.dirty_all = true;
        }
    }

    #[inline]
    pub fn mark_dirty_all(&mut self) {
        self.dirty_all = true;
    }

    #[inline]
    pub fn clear_dirty(&mut self) {
        self.dirty_lo = 0;
        self.dirty_hi = 0;
        self.dirty_all = false;
    }

    /// Flush any pending dirty rows in `top..bottom` to `sw` (without touching
    /// the cursor) before hardware `con_scroll` copies renderer memory, so
    /// newly written lines on the bottom/top row are never lost during scroll.
    fn flush_dirty_for_scroll(&mut self, sw: &dyn Consw, top: usize, bottom: usize) {
        if self.kd_graphics {
            return;
        }
        if self.dirty_all {
            for row in 0..self.rows {
                let start = row * self.cols;
                sw.con_putcs(self, &self.screen[start..start + self.cols], row, 0);
            }
            self.clear_dirty();
            return;
        }
        let end = bottom.min(self.rows);
        for row in top..end {
            let dirty = if row < 64 {
                (self.dirty_lo & (1u64 << row)) != 0
            } else if row < 128 {
                (self.dirty_hi & (1u64 << (row - 64))) != 0
            } else {
                true
            };
            if dirty {
                let start = row * self.cols;
                sw.con_putcs(self, &self.screen[start..start + self.cols], row, 0);
                if row < 64 {
                    self.dirty_lo &= !(1u64 << row);
                } else if row < 128 {
                    self.dirty_hi &= !(1u64 << (row - 64));
                }
            }
        }
    }

    /// Flush dirty rows to `sw` and update cursor position.
    pub fn flush_to(&mut self, sw: &dyn Consw) {
        if self.kd_graphics {
            self.clear_dirty();
            return;
        }
        if self.dirty_all {
            for row in 0..self.rows {
                let start = row * self.cols;
                sw.con_putcs(self, &self.screen[start..start + self.cols], row, 0);
            }
        } else {
            let mut lo = self.dirty_lo;
            while lo != 0 {
                let row = lo.trailing_zeros() as usize;
                lo &= lo - 1;
                if row < self.rows {
                    let start = row * self.cols;
                    sw.con_putcs(self, &self.screen[start..start + self.cols], row, 0);
                }
            }
            let mut hi = self.dirty_hi;
            while hi != 0 {
                let row = 64 + hi.trailing_zeros() as usize;
                hi &= hi - 1;
                if row < self.rows {
                    let start = row * self.cols;
                    sw.con_putcs(self, &self.screen[start..start + self.cols], row, 0);
                }
            }
        }
        self.clear_dirty();
        sw.con_cursor(self, self.deccm);
    }

    /// Return the currently selected G0/G1 character map.
    #[inline]
    pub fn active_charset(&self) -> CharsetMap {
        if self.charset == 0 { self.g0 } else { self.g1 }
    }

    /// Recompute `attr` and `erase_char` from SGR fields (Linux `build_attr` / `update_attr`).
    pub fn update_attr(&mut self, sw: Option<&dyn Consw>) {
        let rev = self.reverse ^ self.decscnm;
        let spec = CellAttrSpec {
            color: self.color,
            intensity: self.intensity,
            blink: self.blink,
            underline: self.underline,
            reverse: rev,
            italic: self.italic,
        };
        let attr = sw
            .and_then(|s| s.con_build_attr(self, spec))
            .unwrap_or_else(|| {
                if !self.can_do_color {
                    return self.intensity
                        | (u8::from(self.italic) << 1)
                        | (u8::from(self.underline) << 2)
                        | (u8::from(rev) << 3)
                        | (u8::from(self.blink) << 7);
                }
                let mut a = self.color;
                if self.italic {
                    a = (a & 0xf0) | self.itcolor;
                } else if self.underline {
                    a = (a & 0xf0) | self.ulcolor;
                } else if self.intensity == 0 {
                    a = (a & 0xf0) | self.halfcolor;
                }
                if rev {
                    a = (a & 0x88) | (a.rotate_left(4) & 0x77);
                }
                if self.blink {
                    a ^= 0x80;
                }
                if self.intensity == 2 {
                    a ^= 0x08;
                }
                a
            });
        self.attr = attr;
        // Linux update_attr: erase_char uses color + decscnm (no bold/underline/italic/reverse).
        let erase_attr = if self.decscnm {
            (self.color & 0x88) | (self.color.rotate_left(4) & 0x77)
        } else {
            self.color
        };
        self.erase_char = self.encode_cell(u16::from(b' '), erase_attr);
    }

    /// Reset SGR attributes to defaults (Linux `default_attr`).
    pub fn default_attr(&mut self) {
        self.intensity = 1;
        self.italic = false;
        self.underline = false;
        self.reverse = false;
        self.blink = false;
        self.color = self.def_color;
    }

    /// Invert foreground/background on every cell (Linux `invert_screen`, DECSCNM).
    pub fn invert_screen(&mut self) {
        let hi = self.hi_font_mask;
        for cell in &mut self.screen {
            let (glyph, a) = Self::decode_cell_with(hi, *cell);
            let inv = (a & 0x88) | (a.rotate_left(4) & 0x77);
            *cell = Self::encode_cell_with(hi, glyph, inv);
        }
        self.update_attr(None);
        self.mark_dirty_all();
    }

    /// Move cursor honoring `DECOM` origin mode (Linux `gotoxay`).
    pub fn gotoxay(&mut self, new_x: usize, new_y: usize) {
        if self.decom {
            let y = self
                .top
                .saturating_add(new_y)
                .min(self.bottom.saturating_sub(1));
            self.gotoxy(new_x, y);
        } else {
            self.gotoxy(new_x, new_y);
        }
    }

    /// Reverse index (`ESC M`): move up one line or scroll `top..bottom` down by 1.
    pub fn ri(&mut self, sw: Option<&dyn Consw>) {
        if self.y == self.top {
            self.scrdown(self.top, self.bottom, 1, sw);
        } else if self.y > 0 {
            self.y -= 1;
        }
        self.need_wrap = false;
    }

    /// Erase in Display (`CSI J`, Linux `csi_J`).
    pub fn csi_j(&mut self, vpar: usize) {
        let pos = self.y * self.cols + self.x;
        let total = self.screen.len();
        match vpar {
            0 => self.erase_cells(pos, total.saturating_sub(pos)),
            1 => self.erase_cells(0, pos + 1),
            2 | 3 => self.erase_cells(0, total),
            _ => {}
        }
        self.need_wrap = false;
    }

    /// Erase in Line (`CSI K`, Linux `csi_K`).
    pub fn csi_k(&mut self, vpar: usize) {
        let row_start = self.y * self.cols;
        let pos = row_start + self.x;
        match vpar {
            0 => self.erase_cells(pos, self.cols - self.x),
            1 => self.erase_cells(row_start, self.x + 1),
            2 => self.erase_cells(row_start, self.cols),
            _ => {}
        }
        self.need_wrap = false;
    }

    /// Insert `nr` blank characters at cursor, shifting rest of line right (`CSI @`, `ICH`).
    pub fn insert_char(&mut self, nr: usize) {
        let rem = self.cols - self.x;
        let nr = nr.min(rem);
        if nr == 0 {
            return;
        }
        let row_start = self.y * self.cols;
        let start = row_start + self.x;
        let end = row_start + self.cols;
        if nr < rem {
            self.screen.copy_within(start..end - nr, start + nr);
            self.uni.copy_within(start..end - nr, start + nr);
        }
        self.screen[start..start + nr].fill(self.erase_char);
        self.uni[start..start + nr].fill(u32::from(b' '));
        self.mark_dirty_row(self.y);
        self.need_wrap = false;
    }

    /// Delete `nr` characters at cursor, shifting rest of line left (`CSI P`, `DCH`).
    pub fn delete_char(&mut self, nr: usize) {
        let rem = self.cols - self.x;
        let nr = nr.min(rem);
        if nr == 0 {
            return;
        }
        let row_start = self.y * self.cols;
        let start = row_start + self.x;
        let end = row_start + self.cols;
        if nr < rem {
            self.screen.copy_within(start + nr..end, start);
            self.uni.copy_within(start + nr..end, start);
        }
        self.screen[end - nr..end].fill(self.erase_char);
        self.uni[end - nr..end].fill(u32::from(b' '));
        self.mark_dirty_row(self.y);
        self.need_wrap = false;
    }

    /// Save cursor and attributes (`DECSC`, `ESC 7`).
    pub fn save_cur(&mut self) {
        self.saved = SavedCursor {
            x: self.x,
            y: self.y,
            intensity: self.intensity,
            italic: self.italic,
            underline: self.underline,
            blink: self.blink,
            reverse: self.reverse,
            color: self.color,
            charset: self.charset,
            g0: self.g0,
            g1: self.g1,
        };
    }

    /// Restore cursor and attributes (`DECRC`, `ESC 8`).
    pub fn restore_cur(&mut self, sw: Option<&dyn Consw>) {
        let s = self.saved;
        self.gotoxy(s.x, s.y);
        self.intensity = s.intensity;
        self.italic = s.italic;
        self.underline = s.underline;
        self.blink = s.blink;
        self.reverse = s.reverse;
        self.color = s.color;
        self.charset = s.charset;
        self.g0 = s.g0;
        self.g1 = s.g1;
        self.update_attr(sw);
    }

    /// Full terminal reset (`RIS`, `ESC c`).
    pub fn reset_terminal(&mut self, sw: Option<&dyn Consw>) {
        self.top = 0;
        self.bottom = self.rows;
        self.state = EsState::Normal;
        self.utf = true;
        self.utf_count = 0;
        self.decawm = true;
        self.decom = false;
        self.decscnm = false;
        self.decim = false;
        self.deccm = true;
        self.decckm = false;
        self.lnm = false;
        self.charset = 0;
        self.g0 = CharsetMap::Lat1;
        self.g1 = CharsetMap::Graf;
        self.disp_ctrl = false;
        self.toggle_meta = false;
        self.tab_stop = [
            0x0101_0100,
            0x0101_0101,
            0x0101_0101,
            0x0101_0101,
            0x0101_0101,
            0x0101_0101,
            0x0101_0101,
            0x0101_0101,
        ];
        self.palette = DEFAULT_PALETTE;
        if let Some(s) = sw {
            s.con_set_palette(self);
        }
        self.default_attr();
        self.update_attr(sw);
        self.gotoxy(0, 0);
        self.save_cur();
        self.csi_j(2);
    }

    /// Recompute `erase_char` from `attr`.
    #[inline]
    pub fn update_erase_char(&mut self) {
        self.erase_char = self.encode_cell(u16::from(b' '), self.attr);
    }

    /// Move cursor to `(new_x, new_y)` clamped to screen bounds and clear `need_wrap`.
    pub fn gotoxy(&mut self, new_x: usize, new_y: usize) {
        self.x = new_x.min(self.cols.saturating_sub(1));
        self.y = new_y.min(self.rows.saturating_sub(1));
        self.need_wrap = false;
    }

    /// Erase `count` cells starting at linear cell offset `start`.
    pub fn erase_cells(&mut self, start: usize, count: usize) {
        let total = self.screen.len();
        let end = start.saturating_add(count).min(total);
        if start >= end {
            return;
        }
        self.screen[start..end].fill(self.erase_char);
        self.uni[start..end].fill(u32::from(b' '));
        let first_row = start / self.cols;
        let last_row = (end - 1) / self.cols;
        for r in first_row..=last_row {
            self.mark_dirty_row(r);
        }
    }

    /// Scroll rows `top..bottom` up by `nr` lines (bottom `nr` lines cleared).
    pub fn scrup(&mut self, top: usize, bottom: usize, nr: usize, sw: Option<&dyn Consw>) {
        if bottom > self.rows || top >= bottom || nr == 0 {
            return;
        }
        if let Some(s) = sw
            && s.supports_hw_scroll()
        {
            self.flush_dirty_for_scroll(s, top, bottom);
        }
        let region = bottom - top;
        let nr = nr.min(region);
        let cols = self.cols;
        let dst = top * cols;
        let src = (top + nr) * cols;
        let move_cells = (region - nr) * cols;
        if move_cells > 0 {
            self.screen.copy_within(src..src + move_cells, dst);
            self.uni.copy_within(src..src + move_cells, dst);
        }
        let clear_start = (bottom - nr) * cols;
        let clear_end = bottom * cols;
        self.screen[clear_start..clear_end].fill(self.erase_char);
        self.uni[clear_start..clear_end].fill(u32::from(b' '));

        let scrolled_hw = !self.kd_graphics
            && sw.is_some_and(|s| s.con_scroll(self, top, bottom, ScrollDir::Up, nr));
        if !scrolled_hw {
            for r in top..bottom {
                self.mark_dirty_row(r);
            }
        }
    }

    /// Scroll rows `top..bottom` down by `nr` lines (top `nr` lines cleared).
    pub fn scrdown(&mut self, top: usize, bottom: usize, nr: usize, sw: Option<&dyn Consw>) {
        if bottom > self.rows || top >= bottom || nr == 0 {
            return;
        }
        if let Some(s) = sw
            && s.supports_hw_scroll()
        {
            self.flush_dirty_for_scroll(s, top, bottom);
        }
        let region = bottom - top;
        let nr = nr.min(region);
        let cols = self.cols;
        let src = top * cols;
        let dst = (top + nr) * cols;
        let move_cells = (region - nr) * cols;
        if move_cells > 0 {
            self.screen.copy_within(src..src + move_cells, dst);
            self.uni.copy_within(src..src + move_cells, dst);
        }
        let clear_start = top * cols;
        let clear_end = (top + nr) * cols;
        self.screen[clear_start..clear_end].fill(self.erase_char);
        self.uni[clear_start..clear_end].fill(u32::from(b' '));

        let scrolled_hw = !self.kd_graphics
            && sw.is_some_and(|s| s.con_scroll(self, top, bottom, ScrollDir::Down, nr));
        if !scrolled_hw {
            for r in top..bottom {
                self.mark_dirty_row(r);
            }
        }
    }

    /// Line feed: advance down one row or scroll `top..bottom` up by 1.
    pub fn lf(&mut self, sw: Option<&dyn Consw>) {
        if self.y + 1 == self.bottom {
            self.scrup(self.top, self.bottom, 1, sw);
        } else if self.y + 1 < self.rows {
            self.y += 1;
        }
        self.need_wrap = false;
    }

    /// Carriage return: move to column 0.
    #[inline]
    pub fn cr(&mut self) {
        self.x = 0;
        self.need_wrap = false;
    }

    /// Backspace: move left one column if not at column 0.
    #[inline]
    pub fn bs(&mut self) {
        if self.x > 0 {
            self.x -= 1;
            self.need_wrap = false;
        }
    }

    /// Horizontal tab: advance to next set tab stop or last column.
    pub fn ht(&mut self) {
        let mut x = self.x;
        let last = self.cols.saturating_sub(1);
        while x < last {
            x += 1;
            if x < 256 && (self.tab_stop[x >> 5] & (1u32 << (x & 31))) != 0 {
                break;
            }
        }
        self.x = x;
        self.need_wrap = false;
    }

    /// Map Unicode codepoint `ch` to a font glyph index using this VC's unimap.
    #[inline]
    pub fn conv_uni_to_glyph(&self, ch: u32) -> u16 {
        let custom = self.unimap.as_deref().map(Vec::as_slice);
        uni_to_glyph_with(ch, custom, self.hi_font_mask != 0)
    }

    /// Encode glyph `0..512` and VGA attribute byte into a 16-bit screen cell.
    #[inline]
    pub fn encode_cell(&self, glyph: u16, attr: u8) -> u16 {
        Self::encode_cell_with(self.hi_font_mask, glyph, attr)
    }

    #[inline]
    pub fn encode_cell_with(hi_font_mask: u16, glyph: u16, attr: u8) -> u16 {
        if hi_font_mask == 0x0800 {
            let a = attr & !0x08;
            let hi = if glyph >= 256 { 0x0800 } else { 0 };
            (u16::from(a) << 8) | (glyph & 0xff) | hi
        } else if hi_font_mask == 0x0100 {
            let a = u16::from(attr & 0x7f) << 9;
            (glyph & 0x1ff) | a
        } else {
            (u16::from(attr) << 8) | (glyph & 0xff)
        }
    }

    /// Decode a 16-bit screen cell into `(glyph, attr)` given `hi_font_mask`.
    #[inline]
    pub fn decode_cell_with(hi_font_mask: u16, cell: u16) -> (u16, u8) {
        if hi_font_mask == 0x0800 {
            let g = (cell & 0xff) | if (cell & 0x0800) != 0 { 0x100 } else { 0 };
            (g, ((cell >> 8) as u8) & !0x08)
        } else if hi_font_mask == 0x0100 {
            (cell & 0x1ff, ((cell >> 9) & 0x7f) as u8)
        } else {
            (cell & 0xff, (cell >> 8) as u8)
        }
    }

    /// Update `hi_font_mask`, converting existing screen cells and `erase_char`
    /// between 256-glyph and 512-glyph encodings.
    pub fn set_hi_font_mask(&mut self, new_mask: u16) {
        let old_mask = self.hi_font_mask;
        if old_mask == new_mask {
            return;
        }
        for cell in &mut self.screen {
            let (g, a) = Self::decode_cell_with(old_mask, *cell);
            let g2 = if new_mask == 0 && g >= 256 {
                u16::from(b'?')
            } else {
                g
            };
            *cell = Self::encode_cell_with(new_mask, g2, a);
        }
        let (eg, ea) = Self::decode_cell_with(old_mask, self.erase_char);
        self.erase_char = Self::encode_cell_with(new_mask, eg, ea);
        self.hi_font_mask = new_mask;
    }

    /// Write one glyph (`0..512`) and Unicode codepoint at the cursor, handling autowrap.
    pub fn put_cell(&mut self, glyph: u16, uni_ch: u32, sw: Option<&dyn Consw>) {
        if self.need_wrap {
            self.cr();
            self.lf(sw);
        }
        let pos = self.y * self.cols + self.x;
        if pos < self.screen.len() {
            self.screen[pos] = self.encode_cell(glyph, self.attr);
            self.uni[pos] = uni_ch;
            self.mark_dirty_row(self.y);
        }
        if self.x + 1 == self.cols {
            if self.decawm {
                self.need_wrap = true;
            }
        } else {
            self.x += 1;
        }
    }

    /// Process a single byte with basic C0 control semantics (used by P1 `con_write`
    /// and kernel `vt_console_print`, which never runs escape parsing).
    pub fn write_basic_byte(&mut self, b: u8, sw: Option<&dyn Consw>, raw_printk: bool) {
        match b {
            0x00 | 0x07 | 0x0e | 0x0f => {}
            0x08 => self.bs(),
            0x09 => self.ht(),
            0x0a..=0x0c => {
                self.lf(sw);
                if raw_printk {
                    self.cr();
                }
            }
            0x0d => self.cr(),
            0x20..=0x7e => self.put_cell(u16::from(b), u32::from(b), sw),
            _ => {
                if !raw_printk && b >= 0x80 {
                    self.put_cell(u16::from(b), u32::from(b), sw);
                }
            }
        }
    }

    /// Pre-allocate `(screen, uni)` buffers for `resize_with_buffers` outside `Vc.draw`.
    pub fn alloc_buffers(
        new_cols: usize,
        new_rows: usize,
    ) -> Result<(Vec<u16>, Vec<u32>), KernelError> {
        if new_cols == 0 || new_rows == 0 || new_cols > MAX_COLS || new_rows > MAX_ROWS {
            return Err(KernelError::InvalidArgument);
        }
        let new_cells = new_cols
            .checked_mul(new_rows)
            .ok_or(KernelError::InvalidArgument)?;
        if new_cells > MAX_VT_CELLS {
            return Err(KernelError::InvalidArgument);
        }
        let new_screen = try_vec(new_cells, 0x0720u16)?;
        let new_uni = try_vec(new_cells, u32::from(b' '))?;
        Ok((new_screen, new_uni))
    }

    /// Resize the screen buffer to `(new_cols, new_rows)` using pre-allocated
    /// buffers (zero allocation under `Vc.draw`), returning the old buffers so
    /// the caller can drop them after releasing `Vc.draw`.
    pub fn resize_with_buffers(
        &mut self,
        new_cols: usize,
        new_rows: usize,
        mut new_screen: Vec<u16>,
        mut new_uni: Vec<u32>,
    ) -> (Vec<u16>, Vec<u32>) {
        if new_cols == self.cols && new_rows == self.rows {
            return (new_screen, new_uni);
        }
        new_screen.fill(self.erase_char);
        new_uni.fill(u32::from(b' '));

        // If shrinking vertically and cursor would fall below new_rows, shift top down.
        let first_src_row = if self.y >= new_rows {
            self.y + 1 - new_rows
        } else {
            0
        };
        let copy_rows = (self.rows - first_src_row).min(new_rows);
        let copy_cols = self.cols.min(new_cols);
        for r in 0..copy_rows {
            let src = (first_src_row + r) * self.cols;
            let dst = r * new_cols;
            new_screen[dst..dst + copy_cols].copy_from_slice(&self.screen[src..src + copy_cols]);
            new_uni[dst..dst + copy_cols].copy_from_slice(&self.uni[src..src + copy_cols]);
        }

        let old_screen = core::mem::replace(&mut self.screen, new_screen);
        let old_uni = core::mem::replace(&mut self.uni, new_uni);
        self.cols = new_cols;
        self.rows = new_rows;
        self.top = 0;
        self.bottom = new_rows;
        self.y = self.y.saturating_sub(first_src_row).min(new_rows - 1);
        self.x = self.x.min(new_cols - 1);
        self.need_wrap = false;
        self.mark_dirty_all();
        (old_screen, old_uni)
    }

    /// Resize the screen buffer to `(new_cols, new_rows)`, preserving visible text
    /// from the bottom-most occupied rows (matching Linux `vc_do_resize`).
    /// Must only be called when `Vc.draw` is NOT held (e.g. `Vc::try_new` or tests).
    pub fn resize(&mut self, new_cols: usize, new_rows: usize) -> Result<(), KernelError> {
        if new_cols == 0 || new_rows == 0 || new_cols > MAX_COLS || new_rows > MAX_ROWS {
            return Err(KernelError::InvalidArgument);
        }
        if new_cols == self.cols && new_rows == self.rows {
            return Ok(());
        }
        let (new_screen, new_uni) = Self::alloc_buffers(new_cols, new_rows)?;
        let _ = self.resize_with_buffers(new_cols, new_rows, new_screen, new_uni);
        Ok(())
    }
}

/// Allocated virtual console instance (`vc_cons[num].d` in Linux).
pub struct Vc {
    /// 0-based VC index (`0..63`, corresponding to `/dev/tty1..tty63`).
    pub num: usize,
    /// Draw-locked screen buffer, cursor, attributes, and dirty state.
    pub draw: IrqSpinlock<VcState>,
    /// Shadow of `KD_TEXT`/`KD_GRAPHICS` for lock-free reads.
    pub kd_mode: AtomicU8,
    /// True once bound to a `Tty` (used by `vt_in_use`).
    pub bound: AtomicBool,
    /// Control state protected by `CONSOLE_SEM` (never locked from IRQ).
    ctl: core::cell::UnsafeCell<VcCtl>,
}

// SAFETY: `ctl` is only accessed while holding `CONSOLE_SEM`; all other fields
// use internal synchronization (`IrqSpinlock` / atomics).
unsafe impl Send for Vc {}
// SAFETY: same as Send.
unsafe impl Sync for Vc {}

impl Vc {
    /// Allocate a new VC with renderer `sw`.
    pub fn try_new(num: usize, sw: &'static dyn Consw) -> Result<Arc<Self>, KernelError> {
        let (cols, rows) = sw.default_size();
        let mut state = VcState::try_new(cols, rows)?;
        state.vc_num = num;
        state.sw = sw;
        sw.con_init(&mut state, true);
        let (init_cols, init_rows) = (state.cols, state.rows);
        if init_cols != cols || init_rows != rows {
            state.cols = cols;
            state.rows = rows;
            state.resize(init_cols, init_rows)?;
        }
        crate::util::kalloc::try_arc_with(|| Self {
            num,
            draw: IrqSpinlock::new(state),
            kd_mode: AtomicU8::new(KD_TEXT),
            bound: AtomicBool::new(false),
            ctl: core::cell::UnsafeCell::new(VcCtl {
                vt_mode: VtMode::default(),
                vt_pid: None,
                vt_newvt: None,
                sw,
            }),
        })
    }

    /// Access `VcCtl` while holding `CONSOLE_SEM`.
    ///
    /// # Safety
    /// Caller must hold `CONSOLE_SEM`.
    #[inline]
    pub unsafe fn ctl(&self) -> &VcCtl {
        // SAFETY: serialized by `CONSOLE_SEM`.
        unsafe { &*self.ctl.get() }
    }

    /// Mutably access `VcCtl` while holding `CONSOLE_SEM`.
    ///
    /// # Safety
    /// Caller must hold `CONSOLE_SEM`.
    #[inline]
    #[allow(clippy::mut_from_ref)]
    pub unsafe fn ctl_mut(&self) -> &mut VcCtl {
        // SAFETY: serialized by `CONSOLE_SEM`.
        unsafe { &mut *self.ctl.get() }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn c0_wrap_scroll_and_tabs() {
        let mut s = VcState::try_new(10, 3).unwrap();
        for &b in b"0123456789" {
            s.write_basic_byte(b, None, false);
        }
        assert_eq!((s.x, s.y, s.need_wrap), (9, 0, true));
        s.write_basic_byte(b'A', None, false);
        assert_eq!((s.x, s.y, s.need_wrap), (1, 1, false));
        assert_eq!(s.screen[10] & 0xff, u16::from(b'A'));

        // Tab from col 1 jumps to col 8.
        s.write_basic_byte(b'\t', None, false);
        assert_eq!(s.x, 8);
        // Backspace moves to col 7.
        s.write_basic_byte(0x08, None, false);
        assert_eq!(s.x, 7);

        // Two LFs scroll row 0 off top.
        s.write_basic_byte(b'\n', None, false);
        assert_eq!(s.y, 2);
        s.write_basic_byte(b'\n', None, false);
        assert_eq!(s.y, 2);
        assert_eq!(s.screen[0] & 0xff, u16::from(b'A'));
        assert_eq!(s.screen[20], s.erase_char);
    }

    #[test]
    fn resize_preserves_bottom_rows() {
        let mut s = VcState::try_new(8, 4).unwrap();
        for r in 0..4u8 {
            s.gotoxy(0, usize::from(r));
            s.write_basic_byte(b'a' + r, None, false);
        }
        // Cursor is at row 3; shrinking to 2 rows keeps rows 2 ('c') and 3 ('d').
        s.resize(6, 2).unwrap();
        assert_eq!((s.cols, s.rows), (6, 2));
        assert_eq!(s.screen[0] & 0xff, u16::from(b'c'));
        assert_eq!(s.screen[6] & 0xff, u16::from(b'd'));
        assert_eq!(s.y, 1);
    }

    #[test]
    fn scrup_and_scrdown_flush_dirty_rows_before_hw_scroll() {
        struct MockVga {
            cols: usize,
            rows: usize,
            cells: IrqSpinlock<Vec<u16>>,
        }
        impl Consw for MockVga {
            fn name(&self) -> &'static str {
                "mockvga"
            }
            fn con_startup(&self) -> bool {
                true
            }
            fn con_init(&self, _vc: &mut VcState, _init: bool) {}
            fn con_deinit(&self, _vc: &mut VcState) {}
            fn con_clear(&self, vc: &VcState, sy: usize, sx: usize, h: usize, w: usize) {
                let mut g = self.cells.lock();
                for r in sy..(sy + h).min(self.rows) {
                    for c in sx..(sx + w).min(self.cols) {
                        g[r * self.cols + c] = vc.erase_char;
                    }
                }
            }
            fn con_putcs(&self, _vc: &VcState, cells: &[u16], ypos: usize, xpos: usize) {
                let mut g = self.cells.lock();
                for (i, &c) in cells.iter().enumerate() {
                    if xpos + i < self.cols && ypos < self.rows {
                        g[ypos * self.cols + xpos + i] = c;
                    }
                }
            }
            fn con_cursor(&self, _vc: &VcState, _enable: bool) {}
            fn supports_hw_scroll(&self) -> bool {
                true
            }
            fn con_scroll(
                &self,
                vc: &VcState,
                top: usize,
                bottom: usize,
                dir: ScrollDir,
                lines: usize,
            ) -> bool {
                let mut g = self.cells.lock();
                let region = bottom - top;
                let nr = lines.min(region);
                let mv = (region - nr) * self.cols;
                match dir {
                    ScrollDir::Up => {
                        g.copy_within(
                            (top + nr) * self.cols..(top + nr) * self.cols + mv,
                            top * self.cols,
                        );
                        g[(bottom - nr) * self.cols..bottom * self.cols].fill(vc.erase_char);
                    }
                    ScrollDir::Down => {
                        g.copy_within(
                            top * self.cols..top * self.cols + mv,
                            (top + nr) * self.cols,
                        );
                        g[top * self.cols..(top + nr) * self.cols].fill(vc.erase_char);
                    }
                }
                true
            }
            fn con_switch(&self, _vc: &VcState) -> bool {
                true
            }
            fn con_blank(&self, _vc: &VcState, _mode: super::super::consw::BlankMode) -> bool {
                false
            }
        }

        let vga = MockVga {
            cols: 10,
            rows: 4,
            cells: IrqSpinlock::new(alloc::vec![0x0720; 40]),
        };
        let mut s = VcState::try_new(10, 4).unwrap();
        s.flush_to(&vga);

        // Write "hello\r\n" on the bottom row in one chunk (mirrors echo hello on row 24).
        s.gotoxy(0, 3);
        for &b in b"hello\r\n" {
            s.write_basic_byte(b, Some(&vga), false);
        }
        s.flush_to(&vga);
        assert_eq!(*vga.cells.lock(), s.screen);
        assert_eq!(vga.cells.lock()[2 * 10] & 0xff, u16::from(b'h'));

        // Write "top" on row 0 and immediately scroll down via RI.
        s.gotoxy(0, 0);
        for &b in b"top" {
            s.write_basic_byte(b, Some(&vga), false);
        }
        s.ri(Some(&vga));
        s.flush_to(&vga);
        assert_eq!(*vga.cells.lock(), s.screen);
        assert_eq!(vga.cells.lock()[1 * 10] & 0xff, u16::from(b't'));
    }

    #[test]
    fn alloc_buffers_caps_total_cells() {
        assert_eq!(
            VcState::alloc_buffers(16000, 32000),
            Err(KernelError::InvalidArgument)
        );
        assert!(VcState::alloc_buffers(160, 50).is_ok());
    }

    #[test]
    fn hi_font_invert_and_decaln_preserve_512_glyphs() {
        for hi in [0x0100u16, 0x0800u16] {
            let mut s = VcState::try_new(4, 2).unwrap();
            s.set_hi_font_mask(hi);
            s.screen[0] = s.encode_cell(300, 0x07);
            s.invert_screen();
            let (glyph, attr) = VcState::decode_cell_with(hi, s.screen[0]);
            assert_eq!(glyph, 300);
            assert_eq!(attr & 0x77, 0x70);

            // DECALN (`ESC # 8`) must encode 'E' with the active hi_font_mask.
            let mut resp = super::super::parse::RespBuf::new();
            super::super::parse::write_parsed(&mut s, b"\x1b#8", None, &mut resp);
            let (g_e, _) = VcState::decode_cell_with(hi, s.screen[0]);
            assert_eq!(g_e, u16::from(b'E'));
        }
    }
}
