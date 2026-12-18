//! VT102 / Linux console escape sequence, CSI, SGR, OSC, and UTF-8 parser
//! (`parse.rs`, Linux `drivers/tty/vt/vt.c` `do_con_trol` / `do_con_write`).
//!
//! Zero heap allocations: runs under `Vc.draw` (`IrqSpinlock`).

use super::consolemap::{CharsetMap, translate_byte, uni_to_glyph};
use super::consw::Consw;
use super::vc::{DEFAULT_PALETTE, VcState};

/// Fixed stack buffer for terminal responses (`DSR`, `DA`, `DECID`) collected
/// under `Vc.draw` and pushed to the tty flip buffer after releasing locks.
pub struct RespBuf {
    buf: [u8; 128],
    len: usize,
}

impl RespBuf {
    pub const fn new() -> Self {
        Self {
            buf: [0; 128],
            len: 0,
        }
    }

    pub fn push_slice(&mut self, s: &[u8]) {
        let avail = self.buf.len().saturating_sub(self.len);
        let n = s.len().min(avail);
        self.buf[self.len..self.len + n].copy_from_slice(&s[..n]);
        self.len += n;
    }

    pub fn push_usize(&mut self, mut v: usize) {
        let mut tmp = [0u8; 20];
        let mut i = tmp.len();
        loop {
            i -= 1;
            tmp[i] = b'0' + (v % 10) as u8;
            v /= 10;
            if v == 0 {
                break;
            }
        }
        self.push_slice(&tmp[i..]);
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.buf[..self.len]
    }

    pub fn clear(&mut self) {
        self.len = 0;
    }
}

/// Maximum CSI parameters (Linux `NPAR = 16`).
pub const NPAR: usize = 16;

/// Linux VT102 Device Attributes response (Linux `VT102ID`).
const VT102_ID: &[u8] = b"\x1b[?6c";

/// ANSI color index (0..15) -> VGA attribute nibble (0..15) (Linux `color_table`).
pub const COLOR_TABLE: [u8; 16] = [0, 4, 2, 6, 1, 5, 3, 7, 8, 12, 10, 14, 9, 13, 11, 15];

/// Parser state machine (Linux `enum vc_state`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EsState {
    #[default]
    Normal,
    Esc,
    Square,
    GetPars,
    FuncKey,
    Hash,
    SetG0,
    SetG1,
    Percent,
    CsiIgnore,
    NonStd,
    Palette,
    Osc,
    Apc,
    Pm,
    Dcs,
}

/// Saved cursor + attribute state for `DECSC`/`DECRC` (`ESC 7` / `ESC 8`).
#[derive(Debug, Clone, Copy)]
pub struct SavedCursor {
    pub x: usize,
    pub y: usize,
    pub intensity: u8,
    pub italic: bool,
    pub underline: bool,
    pub blink: bool,
    pub reverse: bool,
    pub color: u8,
    pub charset: u8,
    pub g0: CharsetMap,
    pub g1: CharsetMap,
}

impl Default for SavedCursor {
    fn default() -> Self {
        Self {
            x: 0,
            y: 0,
            intensity: 1,
            italic: false,
            underline: false,
            blink: false,
            reverse: false,
            color: 0x07,
            charset: 0,
            g0: CharsetMap::Lat1,
            g1: CharsetMap::Graf,
        }
    }
}

/// Convert 256-color index `i` to RGB triple (Linux `rgb_from_256`).
fn rgb_from_256(i: u32) -> (u8, u8, u8) {
    if i < 8 {
        let r = if i & 1 != 0 { 0xaa } else { 0 };
        let g = if i & 2 != 0 { 0xaa } else { 0 };
        let b = if i & 4 != 0 { 0xaa } else { 0 };
        (r, g, b)
    } else if i < 16 {
        let r = if i & 1 != 0 { 0xff } else { 0x55 };
        let g = if i & 2 != 0 { 0xff } else { 0x55 };
        let b = if i & 4 != 0 { 0xff } else { 0x55 };
        (r, g, b)
    } else if i < 232 {
        let v = i - 16;
        let b = ((v % 6) * 255 / 5) as u8;
        let g = (((v / 6) % 6) * 255 / 5) as u8;
        let r = ((v / 36) * 255 / 5) as u8;
        (r, g, b)
    } else {
        let g = ((i - 232) * 10 + 8).min(255) as u8;
        (g, g, g)
    }
}

fn rgb_foreground(vc: &mut VcState, r: u8, g: u8, b: u8) {
    let max = r.max(g).max(b);
    let mut hue: u8 = 0;
    if r > max / 2 {
        hue |= 4;
    }
    if g > max / 2 {
        hue |= 2;
    }
    if b > max / 2 {
        hue |= 1;
    }
    if hue == 7 && max <= 0x55 {
        hue = 0;
        vc.intensity = 2;
    } else if max > 0xaa {
        vc.intensity = 2;
    } else {
        vc.intensity = 1;
    }
    vc.color = (vc.color & 0xf0) | hue;
}

fn rgb_background(vc: &mut VcState, r: u8, g: u8, b: u8) {
    let max = r.max(g).max(b);
    let mut hue: u8 = 0;
    if r > max / 2 {
        hue |= 4;
    }
    if g > max / 2 {
        hue |= 2;
    }
    if b > max / 2 {
        hue |= 1;
    }
    vc.color = (vc.color & 0x0f) | (hue << 4);
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Process a chunk of bytes into `vc` using the full Linux VT102/UTF-8 parser.
/// Any terminal responses (DSR `6n`, `5n`, DA `c`, `DECID`) are appended to `resp`
/// so the caller can feed them into the tty flip buffer after releasing locks.
pub fn write_parsed(vc: &mut VcState, data: &[u8], sw: Option<&dyn Consw>, resp: &mut RespBuf) {
    for &raw_b in data {
        feed_byte(vc, raw_b, sw, resp);
    }
}

fn feed_byte(vc: &mut VcState, b: u8, sw: Option<&dyn Consw>, resp: &mut RespBuf) {
    // Handle control characters that work even mid-sequence (Linux do_con_write).
    let in_str_state = matches!(
        vc.state,
        EsState::Osc | EsState::Apc | EsState::Pm | EsState::Dcs | EsState::Palette
    );
    if !in_str_state && matches!(b, 0x00 | 0x07..=0x0f | 0x18 | 0x1a | 0x1b | 0x7f) {
        // Cancel incomplete UTF-8 on control byte.
        vc.utf_count = 0;
        if do_control(vc, b, sw, resp) {
            return;
        }
    }

    if vc.state != EsState::Normal {
        do_escape_state(vc, b, sw, resp);
        return;
    }

    // Normal state: decode UTF-8 if enabled, else single-byte charset translation.
    if vc.utf && !vc.disp_ctrl {
        if b < 0x80 {
            if vc.utf_count > 0 {
                // Interrupted multi-byte sequence -> emit U+FFFD first.
                vc.utf_count = 0;
                emit_unicode(vc, 0xFFFD, sw);
            }
            // Linux vc_translate: in UTF-8 mode (!disp_ctrl), ASCII bypasses G0/G1 maps.
            emit_unicode(vc, u32::from(b), sw);
        } else if (b & 0xC0) == 0x80 {
            // UTF-8 continuation byte.
            if vc.utf_count > 0 {
                vc.utf_char = (vc.utf_char << 6) | u32::from(b & 0x3F);
                vc.utf_count -= 1;
                if vc.utf_count == 0 {
                    let ch = vc.utf_char;
                    // Reject overlong encodings and surrogates.
                    let valid =
                        ch >= vc.utf_min && ch <= 0x10_FFFF && !(0xD800..=0xDFFF).contains(&ch);
                    emit_unicode(vc, if valid { ch } else { 0xFFFD }, sw);
                }
            } else {
                emit_unicode(vc, 0xFFFD, sw);
            }
        } else {
            // UTF-8 leading byte.
            if vc.utf_count > 0 {
                emit_unicode(vc, 0xFFFD, sw);
            }
            if (b & 0xE0) == 0xC0 {
                vc.utf_count = 1;
                vc.utf_char = u32::from(b & 0x1F);
                vc.utf_min = 0x80;
            } else if (b & 0xF0) == 0xE0 {
                vc.utf_count = 2;
                vc.utf_char = u32::from(b & 0x0F);
                vc.utf_min = 0x800;
            } else if (b & 0xF8) == 0xF0 {
                vc.utf_count = 3;
                vc.utf_char = u32::from(b & 0x07);
                vc.utf_min = 0x10000;
            } else {
                vc.utf_count = 0;
                emit_unicode(vc, 0xFFFD, sw);
            }
        }
    } else {
        let uni = translate_byte(b, vc.active_charset());
        emit_unicode(vc, uni, sw);
    }
}

fn emit_unicode(vc: &mut VcState, ch: u32, sw: Option<&dyn Consw>) {
    if vc.decim {
        vc.insert_char(1);
    }
    let glyph = uni_to_glyph(ch);
    vc.put_cell(glyph, ch, sw);
}

/// Handle C0 control bytes; returns true if consumed.
fn do_control(vc: &mut VcState, b: u8, sw: Option<&dyn Consw>, _resp: &mut RespBuf) -> bool {
    match b {
        0x00 | 0x7f => true,
        0x07 => true, // BEL (bell hook in P8)
        0x08 => {
            vc.bs();
            true
        }
        0x09 => {
            vc.ht();
            true
        }
        0x0a..=0x0c => {
            vc.lf(sw);
            if vc.lnm {
                vc.cr();
            }
            true
        }
        0x0d => {
            vc.cr();
            true
        }
        0x0e => {
            // SO: invoke G1 charset
            vc.charset = 1;
            vc.disp_ctrl = false;
            true
        }
        0x0f => {
            // SI: invoke G0 charset
            vc.charset = 0;
            vc.disp_ctrl = false;
            true
        }
        0x18 | 0x1a => {
            // CAN / SUB: cancel escape sequence
            vc.state = EsState::Normal;
            true
        }
        0x1b => {
            vc.state = EsState::Esc;
            true
        }
        _ => false,
    }
}

fn do_escape_state(vc: &mut VcState, b: u8, sw: Option<&dyn Consw>, resp: &mut RespBuf) {
    match vc.state {
        EsState::Normal => {}
        EsState::Esc => {
            vc.state = EsState::Normal;
            match b {
                b'[' => vc.state = EsState::Square,
                b']' => vc.state = EsState::NonStd,
                b'_' => vc.state = EsState::Apc,
                b'^' => vc.state = EsState::Pm,
                b'P' => vc.state = EsState::Dcs,
                b'%' => vc.state = EsState::Percent,
                b'(' => vc.state = EsState::SetG0,
                b')' => vc.state = EsState::SetG1,
                b'#' => vc.state = EsState::Hash,
                b'D' => vc.lf(sw), // IND
                b'E' => {
                    // NEL
                    vc.cr();
                    vc.lf(sw);
                }
                b'M' => vc.ri(sw), // RI
                b'H' => {
                    // HTS: set tab stop at current column
                    if vc.x < 256 {
                        vc.tab_stop[vc.x >> 5] |= 1u32 << (vc.x & 31);
                    }
                }
                b'Z' => {
                    // DECID
                    resp.push_slice(VT102_ID);
                }
                b'7' => vc.save_cur(),
                b'8' => vc.restore_cur(sw),
                b'c' => {
                    vc.reset_terminal(sw);
                    super::keyboard::clr_kbd_mode_bit(vc.vc_num, super::keyboard::VC_APPLIC);
                    super::keyboard::clr_kbd_mode_bit(vc.vc_num, super::keyboard::VC_CKMODE);
                    super::keyboard::clr_kbd_mode_bit(vc.vc_num, super::keyboard::VC_CRLF);
                    super::keyboard::set_kbd_mode_bit(vc.vc_num, super::keyboard::VC_REPEAT);
                }
                b'>' => super::keyboard::clr_kbd_mode_bit(vc.vc_num, super::keyboard::VC_APPLIC),
                b'=' => super::keyboard::set_kbd_mode_bit(vc.vc_num, super::keyboard::VC_APPLIC),
                _ => {}
            }
        }
        EsState::NonStd => {
            if b == b'P' {
                vc.npar = 0;
                vc.state = EsState::Palette;
            } else if b == b'R' {
                vc.palette = DEFAULT_PALETTE;
                if let Some(s) = sw {
                    s.con_set_palette(vc);
                }
                vc.mark_dirty_all();
                vc.state = EsState::Normal;
            } else if b == 0x07 || b == 0x1b {
                vc.state = if b == 0x1b {
                    EsState::Esc
                } else {
                    EsState::Normal
                };
            } else {
                vc.state = EsState::Osc;
            }
        }
        EsState::Palette => {
            if let Some(v) = hex_val(b) {
                if vc.npar < 7 {
                    vc.par[vc.npar] = u32::from(v);
                    vc.npar += 1;
                }
                if vc.npar == 7 {
                    let idx = (vc.par[0] as usize) & 0x0f;
                    let r = ((vc.par[1] << 4) | vc.par[2]) as u8;
                    let g = ((vc.par[3] << 4) | vc.par[4]) as u8;
                    let bl = ((vc.par[5] << 4) | vc.par[6]) as u8;
                    vc.palette[idx * 3] = r;
                    vc.palette[idx * 3 + 1] = g;
                    vc.palette[idx * 3 + 2] = bl;
                    if let Some(s) = sw {
                        s.con_set_palette(vc);
                    }
                    vc.mark_dirty_all();
                    vc.state = EsState::Normal;
                }
            } else {
                vc.state = EsState::Normal;
            }
        }
        EsState::Osc | EsState::Apc | EsState::Pm | EsState::Dcs => {
            if b == 0x07 {
                vc.state = EsState::Normal;
            } else if b == 0x1b {
                vc.state = EsState::Esc;
            }
        }
        EsState::Percent => {
            vc.state = EsState::Normal;
            match b {
                b'@' => vc.utf = false,
                b'G' | b'8' => vc.utf = true,
                _ => {}
            }
        }
        EsState::SetG0 => {
            vc.state = EsState::Normal;
            vc.g0 = match b {
                b'0' => CharsetMap::Graf,
                b'B' => CharsetMap::Lat1,
                b'U' => CharsetMap::IbmPc,
                b'K' => CharsetMap::User,
                _ => vc.g0,
            };
        }
        EsState::SetG1 => {
            vc.state = EsState::Normal;
            vc.g1 = match b {
                b'0' => CharsetMap::Graf,
                b'B' => CharsetMap::Lat1,
                b'U' => CharsetMap::IbmPc,
                b'K' => CharsetMap::User,
                _ => vc.g1,
            };
        }
        EsState::Hash => {
            vc.state = EsState::Normal;
            if b == b'8' {
                // DECALN: fill screen with 'E'
                let cell = (u16::from(vc.attr) << 8) | u16::from(b'E');
                vc.screen.fill(cell);
                vc.uni.fill(u32::from(b'E'));
                vc.mark_dirty_all();
            }
        }
        EsState::Square => {
            vc.par = [0; NPAR];
            vc.npar = 0;
            vc.priv_mode = 0;
            vc.state = EsState::GetPars;
            if b == b'[' {
                vc.state = EsState::FuncKey;
                return;
            }
            if matches!(b, b'?' | b'>' | b'=' | b'<') {
                vc.priv_mode = b;
                return;
            }
            do_csi_byte(vc, b, sw, resp);
        }
        EsState::FuncKey => {
            vc.state = EsState::Normal;
        }
        EsState::GetPars => {
            do_csi_byte(vc, b, sw, resp);
        }
        EsState::CsiIgnore => {
            if (0x40..=0x7e).contains(&b) {
                vc.state = EsState::Normal;
            }
        }
    }
}

fn do_csi_byte(vc: &mut VcState, b: u8, sw: Option<&dyn Consw>, resp: &mut RespBuf) {
    if b == b';' && vc.npar < NPAR - 1 {
        vc.npar += 1;
        return;
    }
    if b.is_ascii_digit() {
        vc.par[vc.npar] = vc.par[vc.npar]
            .saturating_mul(10)
            .saturating_add(u32::from(b - b'0'));
        return;
    }
    if (0x20..=0x3f).contains(&b) {
        // Intermediate/unsupported parameter byte -> ignore until final byte.
        vc.state = EsState::CsiIgnore;
        return;
    }
    vc.state = EsState::Normal;
    if !(0x40..=0x7e).contains(&b) {
        return;
    }
    dispatch_csi(vc, b, sw, resp);
}

fn dispatch_csi(vc: &mut VcState, cmd: u8, sw: Option<&dyn Consw>, resp: &mut RespBuf) {
    let p0 = vc.par[0] as usize;
    let p1 = vc.par[1] as usize;

    // Private-mode sequences (`ESC [ ? ...`)
    if vc.priv_mode == b'?' {
        match cmd {
            b'h' => set_mode(vc, true, true, sw),
            b'l' => set_mode(vc, true, false, sw),
            b'c' => {
                // Linux software cursor type (`ESC [ ? Nc`)
                vc.cursor_type = vc.par[0];
            }
            _ => {}
        }
        return;
    }
    if vc.priv_mode != 0 {
        return;
    }

    match cmd {
        b'G' | b'`' => {
            // HPA / CHA: move to column p0 (1-based)
            let col = p0.saturating_sub(1);
            vc.gotoxy(col, vc.y);
        }
        b'A' => {
            // CUU: cursor up
            let n = p0.max(1);
            let min_y = if vc.y >= vc.top { vc.top } else { 0 };
            let ny = vc.y.saturating_sub(n).max(min_y);
            vc.gotoxy(vc.x, ny);
        }
        b'B' | b'e' => {
            // CUD / VPR: cursor down
            let n = p0.max(1);
            let max_y = if vc.y < vc.bottom {
                vc.bottom.saturating_sub(1)
            } else {
                vc.rows.saturating_sub(1)
            };
            let ny = vc.y.saturating_add(n).min(max_y);
            vc.gotoxy(vc.x, ny);
        }
        b'C' | b'a' => {
            // CUF / HPR: cursor right
            let n = p0.max(1);
            vc.gotoxy(vc.x.saturating_add(n), vc.y);
        }
        b'D' => {
            // CUB: cursor left
            let n = p0.max(1);
            vc.gotoxy(vc.x.saturating_sub(n), vc.y);
        }
        b'E' => {
            // CNL: cursor next line
            let n = p0.max(1);
            vc.gotoxy(0, vc.y.saturating_add(n));
        }
        b'F' => {
            // CPL: cursor previous line
            let n = p0.max(1);
            vc.gotoxy(0, vc.y.saturating_sub(n));
        }
        b'd' => {
            // VPA: vertical position absolute (1-based)
            let row = p0.saturating_sub(1);
            vc.gotoxay(vc.x, row);
        }
        b'H' | b'f' => {
            // CUP / HVP: cursor position (row;col, 1-based)
            let row = p0.saturating_sub(1);
            let col = p1.saturating_sub(1);
            vc.gotoxay(col, row);
        }
        b'J' => vc.csi_j(p0),
        b'K' => vc.csi_k(p0),
        b'X' => {
            // ECH: erase characters
            let n = p0.max(1).min(vc.cols - vc.x);
            let start = vc.y * vc.cols + vc.x;
            vc.erase_cells(start, n);
            vc.need_wrap = false;
        }
        b'@' => {
            // ICH: insert characters
            let n = p0.max(1);
            vc.insert_char(n);
        }
        b'P' => {
            // DCH: delete characters
            let n = p0.max(1);
            vc.delete_char(n);
        }
        b'L' => {
            // IL: insert lines
            let n = p0.max(1);
            if vc.y >= vc.top && vc.y < vc.bottom {
                vc.scrdown(vc.y, vc.bottom, n, sw);
                vc.need_wrap = false;
            }
        }
        b'M' => {
            // DL: delete lines
            let n = p0.max(1);
            if vc.y >= vc.top && vc.y < vc.bottom {
                vc.scrup(vc.y, vc.bottom, n, sw);
                vc.need_wrap = false;
            }
        }
        b'm' => csi_m(vc, sw),
        b'r' => {
            // DECSTBM: set top and bottom margins (1-based inclusive)
            let top = if p0 == 0 { 0 } else { p0 - 1 };
            let bot = if p1 == 0 { vc.rows } else { p1 };
            if bot <= vc.rows && top + 1 < bot {
                vc.top = top;
                vc.bottom = bot;
                vc.gotoxay(0, 0);
            }
        }
        b'h' => set_mode(vc, false, true, sw),
        b'l' => set_mode(vc, false, false, sw),
        b'g' => {
            // TBC: clear tab stops
            if p0 == 0 {
                if vc.x < 256 {
                    vc.tab_stop[vc.x >> 5] &= !(1u32 << (vc.x & 31));
                }
            } else if p0 == 3 {
                vc.tab_stop = [0; 8];
            }
        }
        b's' => vc.save_cur(),
        b'u' => vc.restore_cur(sw),
        b'n' => {
            // DSR: Device Status Report
            if p0 == 5 {
                resp.push_slice(b"\x1b[0n");
            } else if p0 == 6 {
                let row = if vc.decom {
                    vc.y.saturating_sub(vc.top) + 1
                } else {
                    vc.y + 1
                };
                let col = vc.x + 1;
                resp.push_slice(b"\x1b[");
                resp.push_usize(row);
                resp.push_slice(b";");
                resp.push_usize(col);
                resp.push_slice(b"R");
            }
        }
        b'c' => {
            // DA: Device Attributes
            if p0 == 0 {
                resp.push_slice(VT102_ID);
            }
        }
        b']' => {
            // Linux private CSI ] (setterm): ignore safely for now
        }
        _ => {}
    }
}

fn set_mode(vc: &mut VcState, priv_mode: bool, on: bool, sw: Option<&dyn Consw>) {
    for i in 0..=vc.npar {
        let p = vc.par[i];
        if priv_mode {
            match p {
                1 => {
                    vc.decckm = on;
                    if on {
                        super::keyboard::set_kbd_mode_bit(vc.vc_num, super::keyboard::VC_CKMODE);
                    } else {
                        super::keyboard::clr_kbd_mode_bit(vc.vc_num, super::keyboard::VC_CKMODE);
                    }
                }
                5 => {
                    // DECSCNM (reverse screen)
                    if vc.decscnm != on {
                        vc.decscnm = on;
                        vc.invert_screen();
                    }
                }
                6 => {
                    // DECOM (origin mode)
                    vc.decom = on;
                    vc.gotoxay(0, 0);
                }
                7 => vc.decawm = on, // DECAWM (autowrap)
                25 => {
                    // DECCM (cursor visible)
                    vc.deccm = on;
                    if let Some(s) = sw {
                        s.con_cursor(vc, on);
                    }
                }
                _ => {}
            }
        } else {
            match p {
                4 => vc.decim = on, // DECIM (insert mode)
                20 => {
                    vc.lnm = on;
                    if on {
                        super::keyboard::set_kbd_mode_bit(vc.vc_num, super::keyboard::VC_CRLF);
                    } else {
                        super::keyboard::clr_kbd_mode_bit(vc.vc_num, super::keyboard::VC_CRLF);
                    }
                }
                _ => {}
            }
        }
    }
}

fn csi_m(vc: &mut VcState, sw: Option<&dyn Consw>) {
    let mut i = 0usize;
    while i <= vc.npar {
        match vc.par[i] {
            0 => vc.default_attr(),
            1 => vc.intensity = 2,
            2 => vc.intensity = 0,
            3 => vc.italic = true,
            4 => vc.underline = true,
            5 => vc.blink = true,
            7 => vc.reverse = true,
            10 => {
                vc.disp_ctrl = false;
                vc.toggle_meta = false;
            }
            11 => {
                vc.disp_ctrl = true;
                vc.toggle_meta = false;
            }
            12 => {
                vc.disp_ctrl = true;
                vc.toggle_meta = true;
            }
            21 | 22 => vc.intensity = 1,
            23 => vc.italic = false,
            24 => vc.underline = false,
            25 => vc.blink = false,
            27 => vc.reverse = false,
            30..=37 => {
                let c = COLOR_TABLE[(vc.par[i] - 30) as usize];
                vc.color = (vc.color & 0xf0) | c;
            }
            38 => {
                i = parse_ext_color(vc, i, true);
            }
            39 => {
                vc.color = (vc.color & 0xf0) | (vc.def_color & 0x0f);
            }
            40..=47 => {
                let c = COLOR_TABLE[(vc.par[i] - 40) as usize];
                vc.color = (vc.color & 0x0f) | (c << 4);
            }
            48 => {
                i = parse_ext_color(vc, i, false);
            }
            49 => {
                vc.color = (vc.color & 0x0f) | (vc.def_color & 0xf0);
            }
            90..=97 => {
                vc.intensity = 2;
                let c = COLOR_TABLE[(vc.par[i] - 90) as usize];
                vc.color = (vc.color & 0xf0) | c;
            }
            100..=107 => {
                let c = COLOR_TABLE[(vc.par[i] - 100) as usize];
                vc.color = (vc.color & 0x0f) | (c << 4);
            }
            _ => {}
        }
        i += 1;
    }
    vc.update_attr(sw);
}

/// Parse `38;5;N` / `38;2;r;g;b` or `48;5;N` / `48;2;r;g;b` (Linux `vc_t416_color`).
fn parse_ext_color(vc: &mut VcState, i: usize, is_fg: bool) -> usize {
    if i + 1 > vc.npar {
        return i;
    }
    let apply = if is_fg {
        rgb_foreground
    } else {
        rgb_background
    };
    match vc.par[i + 1] {
        2 if i + 4 <= vc.npar => {
            let r = vc.par[i + 2].min(255) as u8;
            let g = vc.par[i + 3].min(255) as u8;
            let b = vc.par[i + 4].min(255) as u8;
            apply(vc, r, g, b);
            i + 4
        }
        5 if i + 2 <= vc.npar => {
            let idx = vc.par[i + 2].min(255);
            let (r, g, b) = rgb_from_256(idx);
            apply(vc, r, g, b);
            i + 2
        }
        _ => i,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parser_sgr_utf8_osc_and_dsr() {
        let mut s = VcState::try_new(20, 6).unwrap();
        let mut resp = RespBuf::new();

        // SGR bold + red, UTF-8 é, overlong rejected as U+FFFD, OSC palette, DSR 6n + DA.
        write_parsed(
            &mut s,
            b"\x1b[1;31mA\x1b[0m\xc3\xa9\xc0\xaf\x1b]P1112233\x1b[2;5H\x1b[6n\x1b[c",
            None,
            &mut resp,
        );
        assert_eq!(s.screen[0], (0x0cu16 << 8) | u16::from(b'A'));
        assert_eq!(s.uni[1], 0x00e9);
        assert_eq!(s.screen[1] & 0xff, 0x82);
        assert_eq!(s.uni[2], 0xfffd);
        assert_eq!(&s.palette[3..6], &[0x11, 0x22, 0x33]);
        assert_eq!(resp.as_slice(), b"\x1b[2;5R\x1b[?6c");
    }
}
