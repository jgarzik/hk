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

use super::consw::{Consw, ScrollDir};
use super::dummycon::{DUMMY_COLS, DUMMY_ROWS};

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

/// Maximum columns/rows allowed for resize (Linux `vc_resize` bounds).
pub const MAX_COLS: usize = 32767;
pub const MAX_ROWS: usize = 32767;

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
    /// Erase cell (`(attr << 8) | 0x20`).
    pub erase_char: u16,
    /// Tab stops bitmask (256 columns, every 8 cols by default).
    pub tab_stop: [u32; 8],
    /// UTF-8 input mode enabled (Linux `vc_utf`, default true).
    pub utf: bool,
    /// Autowrap enabled (`DECAWM`, default true).
    pub decawm: bool,
    /// Cursor visible (`DECCM`, default true).
    pub deccm: bool,
    /// Color capable display.
    pub can_do_color: bool,
    /// True when in `KD_GRAPHICS` mode (suppresses kernel rendering & printk).
    pub kd_graphics: bool,
    /// 16-entry RGB palette (48 bytes).
    pub palette: [u8; 48],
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
            utf: true,
            decawm: true,
            deccm: true,
            can_do_color: true,
            kd_graphics: false,
            palette: DEFAULT_PALETTE,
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

    /// Recompute `erase_char` from `attr`.
    #[inline]
    pub fn update_erase_char(&mut self) {
        self.erase_char = (u16::from(self.attr) << 8) | u16::from(b' ');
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

    /// Write one glyph byte and Unicode codepoint at the cursor, handling autowrap.
    pub fn put_cell(&mut self, glyph: u8, uni_ch: u32, sw: Option<&dyn Consw>) {
        if self.need_wrap {
            self.cr();
            self.lf(sw);
        }
        let pos = self.y * self.cols + self.x;
        if pos < self.screen.len() {
            self.screen[pos] = (u16::from(self.attr) << 8) | u16::from(glyph);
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
            0x20..=0x7e => self.put_cell(b, u32::from(b), sw),
            _ => {
                if !raw_printk && b >= 0x80 {
                    self.put_cell(b, u32::from(b), sw);
                }
            }
        }
    }

    /// Resize the screen buffer to `(new_cols, new_rows)`, preserving visible text
    /// from the bottom-most occupied rows (matching Linux `vc_do_resize`).
    pub fn resize(&mut self, new_cols: usize, new_rows: usize) -> Result<(), KernelError> {
        if new_cols == 0 || new_rows == 0 || new_cols > MAX_COLS || new_rows > MAX_ROWS {
            return Err(KernelError::InvalidArgument);
        }
        if new_cols == self.cols && new_rows == self.rows {
            return Ok(());
        }
        let new_cells = new_cols
            .checked_mul(new_rows)
            .ok_or(KernelError::OutOfMemory)?;
        let mut new_screen = try_vec(new_cells, self.erase_char)?;
        let mut new_uni = try_vec(new_cells, u32::from(b' '))?;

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

        self.cols = new_cols;
        self.rows = new_rows;
        self.screen = new_screen;
        self.uni = new_uni;
        self.top = 0;
        self.bottom = new_rows;
        self.y = self.y.saturating_sub(first_src_row).min(new_rows - 1);
        self.x = self.x.min(new_cols - 1);
        self.need_wrap = false;
        self.mark_dirty_all();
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
        let mut state = VcState::try_default()?;
        sw.con_init(&mut state, true);
        if state.cols != DUMMY_COLS || state.rows != DUMMY_ROWS {
            state.resize(state.cols, state.rows)?;
        }
        crate::util::kalloc::try_arc(Self {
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
}
