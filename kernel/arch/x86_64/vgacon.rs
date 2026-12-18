//! VGA Text Mode Renderer (`vgacon`, Linux `drivers/video/console/vgacon.c`)
//! and optional `earlyprintk=vga` boot console.
//!
//! ## Hardware Interface
//!
//! - VGA text buffer: `0xB8000` (80x25 cells, 2 bytes per cell: `(attr << 8) | glyph`)
//! - CRT Controller: I/O ports `0x3D4` (index) and `0x3D5` (data)
//! - Cursor scanlines: CRTC registers `0x0A` (start / disable bit 5) and `0x0B` (end)
//! - Cursor position: CRTC registers `0x0E` (high) and `0x0F` (low)

use alloc::vec::Vec;
use core::ptr::NonNull;

use crate::console::{ConsoleDriver, ConsoleFlags, register_console};
use crate::hw::mmio::IoMem;
use crate::sync::IrqSpinlock;
use crate::tty::vt::consw::{BlankMode, Consw, ScrollDir};
use crate::tty::vt::font::{FontSetResult, KD_FONT_FLAG_DONT_RECALC, VtFont};
use crate::tty::vt::parse::COLOR_TABLE;
use crate::tty::vt::vc::VcState;
use crate::util::error::KernelError;

#[cfg(not(test))]
use super::io::{inb, outb};

/// VGA text buffer physical address (color mode).
const VGA_BUFFER_PHYS: u64 = 0xB8000;
/// VGA Plane-2 font memory physical address (`A000:0000`, 32 KiB window for 256/512 glyphs).
const VGA_FONT_PHYS: u64 = 0xA0000;
const VGA_FONT_CMAPSZ: usize = 8192;
const VGA_FONT_MAP_BYTES: usize = 0x8000;
const VGA_FONT_WIDTH: u32 = 8;

/// Standard VGA text dimensions.
pub const VGA_WIDTH: usize = 80;
pub const VGA_HEIGHT: usize = 25;
const VGA_MAP_BYTES: usize = 0x8000;
#[cfg(test)]
const VGA_BUFFER_BYTES: usize = VGA_WIDTH * VGA_HEIGHT * 2;

/// CRT Controller ports (color mode).
#[cfg(not(test))]
const VGA_CRTC_INDEX: u16 = 0x3D4;
#[cfg(not(test))]
const VGA_CRTC_DATA: u16 = 0x3D5;

/// CRT Controller register indices.
#[cfg(not(test))]
const CRTC_MAX_SCAN_LINE: u8 = 0x09;
#[cfg(not(test))]
const CRTC_CURSOR_START: u8 = 0x0A;
#[cfg(not(test))]
const CRTC_CURSOR_END: u8 = 0x0B;
#[cfg(not(test))]
const CRTC_CURSOR_HI: u8 = 0x0E;
#[cfg(not(test))]
const CRTC_CURSOR_LO: u8 = 0x0F;

/// VGA Sequencer, Graphics Controller, Attribute Controller, and DAC ports.
#[cfg(not(test))]
const VGA_SEQ_INDEX: u16 = 0x3C4;
#[cfg(not(test))]
const VGA_SEQ_DATA: u16 = 0x3C5;
#[cfg(not(test))]
const VGA_GFX_INDEX: u16 = 0x3CE;
#[cfg(not(test))]
const VGA_GFX_DATA: u16 = 0x3CF;
#[cfg(not(test))]
const VGA_DAC_WRITE_INDEX: u16 = 0x3C8;
#[cfg(not(test))]
const VGA_DAC_DATA: u16 = 0x3C9;
#[cfg(not(test))]
const VGA_ATC_INDEX: u16 = 0x3C0;
#[cfg(not(test))]
const VGA_INPUT_STATUS1: u16 = 0x3DA;

/// Linux `vga_set_palette` EGA/VGA Attribute Controller palette register mapping.
#[cfg(not(test))]
const VGA_DAC_MAP: [u8; 16] = [0, 1, 2, 3, 4, 5, 20, 7, 56, 57, 58, 59, 60, 61, 62, 63];

/// Default text attribute: light gray on black.
const DEFAULT_ATTR: u8 = 0x07;

#[cfg(not(test))]
fn crtc_set_cursor_visible(enable: bool) {
    if enable {
        // Underline cursor on scan lines 14..15, bit 5 clear (enabled).
        outb(VGA_CRTC_INDEX, CRTC_CURSOR_START);
        outb(VGA_CRTC_DATA, 0x0E);
        outb(VGA_CRTC_INDEX, CRTC_CURSOR_END);
        outb(VGA_CRTC_DATA, 0x0F);
    } else {
        // Bit 5 set disables the hardware cursor.
        outb(VGA_CRTC_INDEX, CRTC_CURSOR_START);
        outb(VGA_CRTC_DATA, 0x20);
    }
}

#[cfg(test)]
fn crtc_set_cursor_visible(_enable: bool) {}

#[cfg(not(test))]
fn crtc_set_cursor_pos(pos: u16) {
    outb(VGA_CRTC_INDEX, CRTC_CURSOR_HI);
    outb(VGA_CRTC_DATA, (pos >> 8) as u8);
    outb(VGA_CRTC_INDEX, CRTC_CURSOR_LO);
    outb(VGA_CRTC_DATA, (pos & 0xFF) as u8);
}

#[cfg(test)]
fn crtc_set_cursor_pos(_pos: u16) {}

#[cfg(not(test))]
fn vga_wseq(reg: u8, val: u8) {
    outb(VGA_SEQ_INDEX, reg);
    outb(VGA_SEQ_DATA, val);
}

#[cfg(not(test))]
fn vga_wgfx(reg: u8, val: u8) {
    outb(VGA_GFX_INDEX, reg);
    outb(VGA_GFX_DATA, val);
}

#[cfg(not(test))]
fn vga_read_font_height() -> u32 {
    outb(VGA_CRTC_INDEX, CRTC_MAX_SCAN_LINE);
    let v = inb(VGA_CRTC_DATA);
    let h = u32::from(v & 0x1f) + 1;
    if (1..=32).contains(&h) { h } else { 16 }
}

#[cfg(test)]
fn vga_read_font_height() -> u32 {
    16
}

#[cfg(not(test))]
fn vga_set_font_height(height: u32) {
    outb(VGA_CRTC_INDEX, CRTC_MAX_SCAN_LINE);
    let cur = inb(VGA_CRTC_DATA);
    outb(VGA_CRTC_INDEX, CRTC_MAX_SCAN_LINE);
    outb(VGA_CRTC_DATA, (cur & !0x1f) | (((height - 1) & 0x1f) as u8));
}

#[cfg(test)]
fn vga_set_font_height(_height: u32) {}

#[cfg(not(test))]
fn vga_enter_font_plane() {
    vga_wseq(0x00, 0x01); // Synchronous reset
    vga_wseq(0x02, 0x04); // CPU writes only to map 2
    vga_wseq(0x04, 0x07); // Sequential addressing
    vga_wseq(0x00, 0x03); // Clear synchronous reset

    vga_wgfx(0x04, 0x02); // Select map 2 for CPU reads
    vga_wgfx(0x05, 0x00); // Disable odd-even addressing
    vga_wgfx(0x06, 0x00); // Map starts at A000:0000
}

#[cfg(not(test))]
fn vga_leave_font_plane(set_select: Option<bool>, change_512: Option<bool>) {
    vga_wseq(0x00, 0x01); // Synchronous reset
    vga_wseq(0x02, 0x03); // CPU writes to maps 0 and 1
    vga_wseq(0x04, 0x03); // Odd-even addressing
    if let Some(ch512) = set_select {
        vga_wseq(0x03, if ch512 { 0x04 } else { 0x00 });
    }
    vga_wseq(0x00, 0x03); // Clear synchronous reset

    vga_wgfx(0x04, 0x00); // Select map 0 for CPU reads
    vga_wgfx(0x05, 0x10); // Enable odd-even addressing
    vga_wgfx(0x06, 0x0E); // Map starts at B800:0000

    if let Some(ch512) = change_512 {
        let _ = inb(VGA_INPUT_STATUS1);
        outb(VGA_ATC_INDEX, 0x12); // Color plane enable
        outb(VGA_ATC_INDEX, if ch512 { 0x07 } else { 0x0F });
        let _ = inb(VGA_INPUT_STATUS1);
        outb(VGA_ATC_INDEX, 0x20); // Re-enable display (VGA_AR_ENABLE_DISPLAY)
    }
}

#[cfg(not(test))]
fn vga_program_dac_palette(palette: &[u8; 48]) {
    for (vga_idx, &dac_reg) in VGA_DAC_MAP.iter().enumerate() {
        let ansi_idx = usize::from(COLOR_TABLE[vga_idx]);
        let r = palette[ansi_idx * 3] >> 2;
        let g = palette[ansi_idx * 3 + 1] >> 2;
        let b = palette[ansi_idx * 3 + 2] >> 2;
        outb(VGA_DAC_WRITE_INDEX, dac_reg);
        outb(VGA_DAC_DATA, r);
        outb(VGA_DAC_DATA, g);
        outb(VGA_DAC_DATA, b);
    }
}

#[cfg(test)]
fn vga_program_dac_palette(_palette: &[u8; 48]) {}

/// Probe VGA buffer with complementary patterns (Linux `vgacon_startup`) to
/// verify hardware presence and wake VGA adapters from low-power states.
fn probe_vga_buffer(io: &IoMem) -> bool {
    let saved1 = io.read16(0);
    let saved2 = io.read16(2);

    io.write16(0, 0xAA55);
    io.write16(2, 0x55AA);
    let ok1 = io.read16(0) == 0xAA55 && io.read16(2) == 0x55AA;

    io.write16(0, 0x55AA);
    io.write16(2, 0xAA55);
    let ok2 = io.read16(0) == 0x55AA && io.read16(2) == 0xAA55;

    io.write16(0, saved1);
    io.write16(2, saved2);

    ok1 && ok2
}

/// Map and probe the legacy `0xB8000` VGA text aperture (returns `None` when a
/// linear firmware framebuffer is active or VGA RAM does not respond).
fn probe_legacy_vga() -> Option<IoMem> {
    if crate::gfx::has_boot_framebuffer() {
        return None;
    }
    let base = NonNull::new(super::paging::phys_to_virt(VGA_BUFFER_PHYS))?;
    // SAFETY: `0xB8000` is the legacy 32 KiB VGA text MMIO aperture (supports up to
    // 80x50 text mode and font resizing), permanently reachable via the direct map.
    let io = unsafe { IoMem::new(base, VGA_MAP_BYTES) };
    probe_vga_buffer(&io).then_some(io)
}

/// Hardware state for the VGA text `Consw` renderer.
struct VgaConState {
    io: Option<IoMem>,
    font_io: Option<IoMem>,
    rows: usize,
    font_height: u32,
    ch512: bool,
    cursor_enabled: bool,
    blanked: bool,
}

impl VgaConState {
    const fn new() -> Self {
        Self {
            io: None,
            font_io: None,
            rows: VGA_HEIGHT,
            font_height: 16,
            ch512: false,
            cursor_enabled: false,
            blanked: false,
        }
    }
}

/// VGA text-mode `Consw` backend (`"VGA+"`).
pub struct VgaCon {
    /// Leaf lock under `Vc.draw` (`try_lock` only during rendering for panic safety).
    state: IrqSpinlock<VgaConState>,
}

impl VgaCon {
    const fn new() -> Self {
        Self {
            state: IrqSpinlock::new(VgaConState::new()),
        }
    }
}

/// Global VGA text `Consw` renderer instance.
pub static VGA_CON: VgaCon = VgaCon::new();

impl Consw for VgaCon {
    fn name(&self) -> &'static str {
        "VGA+"
    }

    fn default_size(&self) -> (usize, usize) {
        (VGA_WIDTH, self.state.lock().rows)
    }

    fn con_startup(&self) -> bool {
        let mut st = self.state.lock();
        if st.io.is_some() {
            return true;
        }
        let Some(io) = probe_legacy_vga() else {
            return false;
        };
        crtc_set_cursor_visible(true);
        crtc_set_cursor_pos(0);
        st.io = Some(io);
        st.font_io = NonNull::new(super::paging::phys_to_virt(VGA_FONT_PHYS))
            // SAFETY: `0xA0000` is the legacy 32 KiB VGA plane-2 aperture in the direct map.
            .map(|p| unsafe { IoMem::new(p, VGA_FONT_MAP_BYTES) });
        st.font_height = vga_read_font_height();
        st.rows = (400 / st.font_height as usize).clamp(1, 50);
        st.ch512 = false;
        st.cursor_enabled = true;
        st.blanked = false;
        true
    }

    fn con_init(&self, vc: &mut VcState, init: bool) {
        vc.can_do_color = true;
        let (rows, ch512) = self
            .state
            .try_lock()
            .map_or((VGA_HEIGHT, false), |st| (st.rows, st.ch512));
        if init {
            vc.cols = VGA_WIDTH;
            vc.rows = rows;
        }
        vc.set_hi_font_mask(if ch512 { 0x0800 } else { 0 });
    }

    fn con_clear(&self, vc: &VcState, sy: usize, sx: usize, height: usize, width: usize) {
        let Some(st) = self.state.try_lock() else {
            return;
        };
        let Some(io) = st.io else { return };
        let rows = st.rows;
        if st.blanked || sx >= VGA_WIDTH || sy >= rows || width == 0 || height == 0 {
            return;
        }
        let w = width.min(VGA_WIDTH - sx);
        let y_end = sy.saturating_add(height).min(rows);
        for row in sy..y_end {
            let off = (row * VGA_WIDTH + sx) * 2;
            io.fill16(off, vc.erase_char, w);
        }
    }

    fn con_putcs(&self, _vc: &VcState, cells: &[u16], ypos: usize, xpos: usize) {
        let Some(st) = self.state.try_lock() else {
            return;
        };
        let Some(io) = st.io else { return };
        if st.blanked || ypos >= st.rows || xpos >= VGA_WIDTH {
            return;
        }
        let count = cells.len().min(VGA_WIDTH - xpos);
        let base_cell = ypos * VGA_WIDTH + xpos;
        for (i, &cell) in cells.iter().take(count).enumerate() {
            io.write16((base_cell + i) * 2, cell);
        }
    }

    fn con_cursor(&self, vc: &VcState, enable: bool) {
        let Some(mut st) = self.state.try_lock() else {
            return;
        };
        if st.io.is_none() {
            return;
        }
        let want = enable && !st.blanked && (vc.cursor_type & 0x0f) != 1;
        if want != st.cursor_enabled {
            crtc_set_cursor_visible(want);
            st.cursor_enabled = want;
        }
        if want {
            let x = vc.x.min(VGA_WIDTH - 1);
            let y = vc.y.min(st.rows.saturating_sub(1));
            crtc_set_cursor_pos((y * VGA_WIDTH + x) as u16);
        }
    }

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
        let Some(st) = self.state.try_lock() else {
            return false;
        };
        let Some(io) = st.io else { return false };
        if st.blanked || top >= bottom || bottom > st.rows || lines == 0 {
            return false;
        }
        let region = bottom - top;
        let lines = lines.min(region);
        let row_bytes = VGA_WIDTH * 2;
        let move_bytes = (region - lines) * row_bytes;
        match dir {
            ScrollDir::Up => {
                if move_bytes > 0 {
                    io.copy_within((top + lines) * row_bytes, top * row_bytes, move_bytes);
                }
                io.fill16(
                    (bottom - lines) * row_bytes,
                    vc.erase_char,
                    lines * VGA_WIDTH,
                );
            }
            ScrollDir::Down => {
                if move_bytes > 0 {
                    io.copy_within(top * row_bytes, (top + lines) * row_bytes, move_bytes);
                }
                io.fill16(top * row_bytes, vc.erase_char, lines * VGA_WIDTH);
            }
        }
        true
    }

    fn con_switch(&self, _vc: &VcState) -> bool {
        // Ask VT core to perform a full redraw of the newly foreground VC.
        true
    }

    fn con_blank(&self, _vc: &VcState, mode: BlankMode) -> bool {
        let Some(mut st) = self.state.try_lock() else {
            return false;
        };
        let Some(io) = st.io else { return false };
        match mode {
            BlankMode::Unblank => {
                let was_blanked = st.blanked;
                st.blanked = false;
                was_blanked
            }
            BlankMode::Normal
            | BlankMode::VsyncSuspend
            | BlankMode::HsyncSuspend
            | BlankMode::PowerDown => {
                st.blanked = true;
                if st.cursor_enabled {
                    crtc_set_cursor_visible(false);
                    st.cursor_enabled = false;
                }
                io.fill16(
                    0,
                    (u16::from(DEFAULT_ATTR) << 8) | u16::from(b' '),
                    VGA_WIDTH * st.rows,
                );
                false
            }
        }
    }

    fn con_set_palette(&self, vc: &VcState) {
        let Some(st) = self.state.try_lock() else {
            return;
        };
        if st.io.is_some() && !st.blanked {
            vga_program_dac_palette(&vc.palette);
        }
    }

    fn con_font_get(
        &self,
        _vc_num: usize,
        vpitch: u32,
        want_data: bool,
    ) -> Result<VtFont, KernelError> {
        if vpitch != 32 {
            return Err(KernelError::InvalidArgument);
        }
        let (height, ch512, font_io) = {
            let st = self.state.lock();
            if st.io.is_none() {
                return Err(KernelError::NoDevice);
            }
            (st.font_height, st.ch512, st.font_io)
        };
        let charcount = if ch512 { 512 } else { 256 };
        if !want_data {
            return Ok(VtFont {
                width: VGA_FONT_WIDTH,
                height,
                charcount,
                vpitch,
                data: Vec::new(),
            });
        }
        let Some(fio) = font_io else {
            return Err(KernelError::InvalidArgument);
        };
        let total = if ch512 {
            VGA_FONT_CMAPSZ * 2
        } else {
            VGA_FONT_CMAPSZ
        };
        let mut data = Vec::new();
        data.try_reserve_exact(total)
            .map_err(|_| KernelError::OutOfMemory)?;
        data.resize(total, 0u8);

        {
            let _st = self.state.lock();
            #[cfg(not(test))]
            vga_enter_font_plane();
            for (i, slot) in data.iter_mut().take(VGA_FONT_CMAPSZ).enumerate() {
                *slot = fio.read8(i);
            }
            if ch512 {
                for (i, slot) in data[VGA_FONT_CMAPSZ..total].iter_mut().enumerate() {
                    *slot = fio.read8(2 * VGA_FONT_CMAPSZ + i);
                }
            }
            #[cfg(not(test))]
            vga_leave_font_plane(None, None);
        }

        Ok(VtFont {
            width: VGA_FONT_WIDTH,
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
        if font.width != VGA_FONT_WIDTH
            || font.height == 0
            || font.height > 32
            || font.vpitch != 32
            || (font.charcount != 256 && font.charcount != 512)
        {
            return Err(KernelError::InvalidArgument);
        }
        let ch512 = font.charcount == 512;
        let need = if ch512 {
            VGA_FONT_CMAPSZ * 2
        } else {
            VGA_FONT_CMAPSZ
        };
        if font.data.len() < need {
            return Err(KernelError::InvalidArgument);
        }

        let mut st = self.state.lock();
        if st.io.is_none() {
            return Err(KernelError::NoDevice);
        }
        let Some(fio) = st.font_io else {
            return Err(KernelError::InvalidArgument);
        };
        let prev_512 = st.ch512;

        #[cfg(not(test))]
        vga_enter_font_plane();
        for (i, &b) in font.data.iter().take(VGA_FONT_CMAPSZ).enumerate() {
            fio.write8(i, b);
        }
        if ch512 {
            for (i, &b) in font.data[VGA_FONT_CMAPSZ..need].iter().enumerate() {
                fio.write8(2 * VGA_FONT_CMAPSZ + i, b);
            }
        }
        #[cfg(not(test))]
        vga_leave_font_plane(Some(ch512), (ch512 != prev_512).then_some(ch512));

        st.ch512 = ch512;
        let _ = prev_512;
        let recalc = (flags & KD_FONT_FLAG_DONT_RECALC) == 0;
        let prev_rows = st.rows;
        if recalc {
            vga_set_font_height(font.height);
            st.font_height = font.height;
            st.rows = (400 / font.height as usize).clamp(1, 50);
        }
        let new_size = (recalc && st.rows != prev_rows).then_some((VGA_WIDTH, st.rows));
        Ok(FontSetResult {
            width: VGA_FONT_WIDTH,
            height: st.font_height,
            hi_font_mask: if ch512 { 0x0800 } else { 0 },
            new_size,
        })
    }
}

// ============================================================================
// Early Boot VGA Console (`earlyprintk=vga`, CON_BOOT only)
// ============================================================================

struct EarlyVgaState {
    io: Option<IoMem>,
    x: usize,
    y: usize,
}

impl EarlyVgaState {
    const fn new() -> Self {
        Self {
            io: None,
            x: 0,
            y: 0,
        }
    }

    fn scroll_up(&mut self) {
        let Some(io) = self.io else { return };
        let row_bytes = VGA_WIDTH * 2;
        let move_bytes = row_bytes * (VGA_HEIGHT - 1);
        io.copy_within(row_bytes, 0, move_bytes);
        let blank = (u16::from(DEFAULT_ATTR) << 8) | u16::from(b' ');
        io.fill16(move_bytes, blank, VGA_WIDTH);
    }

    fn put_byte(&mut self, c: u8) {
        let Some(io) = self.io else { return };
        match c {
            b'\n' => {
                self.x = 0;
                self.y += 1;
            }
            b'\r' => self.x = 0,
            b'\t' => {
                self.x = (self.x + 8) & !7;
                if self.x >= VGA_WIDTH {
                    self.x = 0;
                    self.y += 1;
                }
            }
            0x08 => self.x = self.x.saturating_sub(1),
            0x20..=0x7e => {
                let off = (self.y * VGA_WIDTH + self.x) * 2;
                io.write16(off, (u16::from(DEFAULT_ATTR) << 8) | u16::from(c));
                self.x += 1;
                if self.x >= VGA_WIDTH {
                    self.x = 0;
                    self.y += 1;
                }
            }
            _ => {}
        }
        if self.y >= VGA_HEIGHT {
            self.scroll_up();
            self.y = VGA_HEIGHT - 1;
        }
    }
}

/// Optional `CON_BOOT` VGA console registered only when `earlyprintk=vga` is passed.
/// Automatically unregistered when a real `CON_CONSDEV` console (e.g. `tty0`) registers.
struct EarlyVgaConsole {
    state: IrqSpinlock<EarlyVgaState>,
}

impl EarlyVgaConsole {
    const fn new() -> Self {
        Self {
            state: IrqSpinlock::new(EarlyVgaState::new()),
        }
    }
}

impl ConsoleDriver for EarlyVgaConsole {
    fn name(&self) -> &str {
        "earlyvga0"
    }

    fn write(&self, data: &[u8]) {
        let Some(mut st) = self.state.try_lock() else {
            return;
        };
        for &b in data {
            st.put_byte(b);
        }
        if st.io.is_some() {
            crtc_set_cursor_pos((st.y * VGA_WIDTH + st.x) as u16);
        }
    }
}

static EARLY_VGACON: EarlyVgaConsole = EarlyVgaConsole::new();

/// Register `earlyvga0` (`CON_BOOT`) if `earlyprintk=vga` / `earlycon=vga` was
/// passed on the kernel command line and VGA text hardware responds.
pub fn init_early_vgacon() {
    if !crate::cmdline::earlyprintk_vga() {
        return;
    }
    let Some(io) = probe_legacy_vga() else {
        return;
    };
    {
        let mut st = EARLY_VGACON.state.lock();
        let blank = (u16::from(DEFAULT_ATTR) << 8) | u16::from(b' ');
        io.fill16(0, blank, VGA_WIDTH * VGA_HEIGHT);
        crtc_set_cursor_visible(true);
        crtc_set_cursor_pos(0);
        st.io = Some(io);
        st.x = 0;
        st.y = 0;
    }
    register_console(
        &EARLY_VGACON,
        ConsoleFlags::BOOT | ConsoleFlags::ENABLED | ConsoleFlags::PRINTBUFFER,
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn vgacon_putcs_scroll_and_blank() {
        let mut vram = vec![0u8; VGA_BUFFER_BYTES];
        // SAFETY: `vram` lives for the duration of this test.
        let io = unsafe { IoMem::new(NonNull::new(vram.as_mut_ptr()).unwrap(), vram.len()) };
        let con = VgaCon::new();
        {
            let mut st = con.state.lock();
            st.io = Some(io);
            st.cursor_enabled = true;
        }
        let vc = VcState::try_new(VGA_WIDTH, VGA_HEIGHT).unwrap();
        let cells = [0x0f41u16, 0x0f42u16]; // bright white "AB"
        con.con_putcs(&vc, &cells, 1, 0);
        assert_eq!(io.read16(VGA_WIDTH * 2), 0x0f41);
        assert_eq!(io.read16(VGA_WIDTH * 2 + 2), 0x0f42);

        // Scroll rows 0..3 up by 1: row 1 moves to row 0, row 2 cleared to erase_char.
        assert!(con.con_scroll(&vc, 0, 3, ScrollDir::Up, 1));
        assert_eq!(io.read16(0), 0x0f41);
        assert_eq!(io.read16(2), 0x0f42);
        assert_eq!(io.read16(2 * VGA_WIDTH * 2), vc.erase_char);

        // Scroll rows 0..3 down by 1: row 0 moves back to row 1, row 0 cleared.
        assert!(con.con_scroll(&vc, 0, 3, ScrollDir::Down, 1));
        assert_eq!(io.read16(0), vc.erase_char);
        assert_eq!(io.read16(VGA_WIDTH * 2), 0x0f41);

        // Blank clears VRAM and unblank requests redraw.
        assert!(!con.con_blank(&vc, BlankMode::Normal));
        assert_eq!(io.read16(VGA_WIDTH * 2), 0x0720);
        assert!(con.con_blank(&vc, BlankMode::Unblank));
    }
}
