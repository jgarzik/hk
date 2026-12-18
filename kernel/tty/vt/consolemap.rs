//! Console character maps: CP437 Unicode table, VT100 DEC Special Graphics,
//! user screen-maps (`GIO_SCRNMAP`/`PIO_SCRNMAP`/`GIO_UNISCRNMAP`/`PIO_UNISCRNMAP`),
//! and per-VC Unicode-to-font unimaps (`GIO_UNIMAP`/`PIO_UNIMAP`/`PIO_UNIMAPCLR`)
//! (`consolemap.rs`, Linux `drivers/tty/vt/consolemap.c`).

use alloc::vec::Vec;

use crate::sync::IrqSpinlock;

/// Start of Linux Direct Font Region (`UNI_DIRECT_BASE`).
pub const UNI_DIRECT_BASE: u16 = 0xF000;
/// Direct Font Region bitmask (`UNI_DIRECT_MASK`, up to 512 glyphs).
pub const UNI_DIRECT_MASK: u16 = 0x01FF;

/// Build the default Linux `USER_MAP` (`0xF000..=0xF0FF` direct-to-font).
const fn default_user_scrnmap() -> [u16; 256] {
    let mut t = [0u16; 256];
    let mut i = 0usize;
    while i < 256 {
        t[i] = UNI_DIRECT_BASE | (i as u16);
        i += 1;
    }
    t
}

/// Customizable 256-entry screen translation table (`USER_MAP`, Linux `translations[USER_MAP]`).
/// Leaf `IrqSpinlock` readable under `Vc.draw` and updated under `CONSOLE_SEM`.
static USER_SCRNMAP: IrqSpinlock<[u16; 256]> = IrqSpinlock::new(default_user_scrnmap());

/// Read a snapshot of the 256-entry Unicode screen map (`GIO_UNISCRNMAP`).
pub fn get_user_uniscrnmap() -> [u16; 256] {
    *USER_SCRNMAP.lock()
}

/// Replace the 256-entry Unicode screen map (`PIO_UNISCRNMAP`).
pub fn set_user_uniscrnmap(map: [u16; 256]) {
    *USER_SCRNMAP.lock() = map;
}

/// Replace the 256-entry 8-bit screen map (`PIO_SCRNMAP`, direct-to-font `0xF000 | b`).
pub fn set_user_scrnmap(map: &[u8; 256]) {
    let mut u = [0u16; 256];
    for i in 0..256 {
        u[i] = UNI_DIRECT_BASE | u16::from(map[i]);
    }
    *USER_SCRNMAP.lock() = u;
}

/// Default 8-bit byte to Unicode conversion (Linux `conv_8bit_to_uni`).
#[inline]
pub fn conv_8bit_to_uni(c: u8) -> u32 {
    let u = USER_SCRNMAP.lock()[usize::from(c)];
    if u == (UNI_DIRECT_BASE | u16::from(c)) {
        u32::from(c)
    } else {
        u32::from(u)
    }
}

/// Default Unicode to 8-bit Latin-1 conversion (Linux `conv_uni_to_8bit`).
#[inline]
pub const fn conv_uni_to_8bit(uni: u32) -> Option<u8> {
    if uni < 0x100 { Some(uni as u8) } else { None }
}

/// Translation map selector for G0/G1 character sets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CharsetMap {
    /// Latin-1 / ISO-8859-1 identity (`ESC ( B`).
    Lat1,
    /// VT100 DEC Special Graphics (`ESC ( 0`).
    Graf,
    /// IBM PC CP437 (`ESC ( U`).
    IbmPc,
    /// User-defined map (`ESC ( K`, defaults to Latin-1).
    User,
}

/// Standard IBM CP437 codepoints (`0x00..=0xFF`, matching Linux default VGA font unimap).
#[rustfmt::skip]
pub const CP437_TO_UNI: [u32; 256] = [
    // 0x00..0x0F
    0x0000, 0x263A, 0x263B, 0x2665, 0x2666, 0x2663, 0x2660, 0x2022,
    0x25D8, 0x25CB, 0x25D9, 0x2642, 0x2640, 0x266A, 0x266B, 0x263C,
    // 0x10..0x1F
    0x25BA, 0x25C4, 0x2195, 0x203C, 0x00B6, 0x00A7, 0x25AC, 0x21A8,
    0x2191, 0x2193, 0x2192, 0x2190, 0x221F, 0x2194, 0x25B2, 0x25BC,
    // 0x20..0x2F
    0x0020, 0x0021, 0x0022, 0x0023, 0x0024, 0x0025, 0x0026, 0x0027,
    0x0028, 0x0029, 0x002A, 0x002B, 0x002C, 0x002D, 0x002E, 0x002F,
    // 0x30..0x3F
    0x0030, 0x0031, 0x0032, 0x0033, 0x0034, 0x0035, 0x0036, 0x0037,
    0x0038, 0x0039, 0x003A, 0x003B, 0x003C, 0x003D, 0x003E, 0x003F,
    // 0x40..0x4F
    0x0040, 0x0041, 0x0042, 0x0043, 0x0044, 0x0045, 0x0046, 0x0047,
    0x0048, 0x0049, 0x004A, 0x004B, 0x004C, 0x004D, 0x004E, 0x004F,
    // 0x50..0x5F
    0x0050, 0x0051, 0x0052, 0x0053, 0x0054, 0x0055, 0x0056, 0x0057,
    0x0058, 0x0059, 0x005A, 0x005B, 0x005C, 0x005D, 0x005E, 0x005F,
    // 0x60..0x6F
    0x0060, 0x0061, 0x0062, 0x0063, 0x0064, 0x0065, 0x0066, 0x0067,
    0x0068, 0x0069, 0x006A, 0x006B, 0x006C, 0x006D, 0x006E, 0x006F,
    // 0x70..0x7F
    0x0070, 0x0071, 0x0072, 0x0073, 0x0074, 0x0075, 0x0076, 0x0077,
    0x0078, 0x0079, 0x007A, 0x007B, 0x007C, 0x007D, 0x007E, 0x2302,
    // 0x80..0x8F
    0x00C7, 0x00FC, 0x00E9, 0x00E2, 0x00E4, 0x00E0, 0x00E5, 0x00E7,
    0x00EA, 0x00EB, 0x00E8, 0x00EF, 0x00EE, 0x00EC, 0x00C4, 0x00C5,
    // 0x90..0x9F
    0x00C9, 0x00E6, 0x00C6, 0x00F4, 0x00F6, 0x00F2, 0x00FB, 0x00F9,
    0x00FF, 0x00D6, 0x00DC, 0x00A2, 0x00A3, 0x00A5, 0x20A7, 0x0192,
    // 0xA0..0xAF
    0x00E1, 0x00ED, 0x00F3, 0x00FA, 0x00F1, 0x00D1, 0x00AA, 0x00BA,
    0x00BF, 0x2310, 0x00AC, 0x00BD, 0x00BC, 0x00A1, 0x00AB, 0x00BB,
    // 0xB0..0xBF
    0x2591, 0x2592, 0x2593, 0x2502, 0x2524, 0x2561, 0x2562, 0x2556,
    0x2555, 0x2563, 0x2551, 0x2557, 0x255D, 0x255C, 0x255B, 0x2510,
    // 0xC0..0xCF
    0x2514, 0x2534, 0x252C, 0x251C, 0x2500, 0x253C, 0x255E, 0x255F,
    0x255A, 0x2554, 0x2569, 0x2566, 0x2560, 0x2550, 0x256C, 0x2567,
    // 0xD0..0xDF
    0x2568, 0x2564, 0x2565, 0x2559, 0x2558, 0x2552, 0x2553, 0x256B,
    0x256A, 0x2518, 0x250C, 0x2588, 0x2584, 0x258C, 0x2590, 0x2580,
    // 0xE0..0xEF
    0x03B1, 0x00DF, 0x0393, 0x03C0, 0x03A3, 0x03C3, 0x00B5, 0x03C4,
    0x03A6, 0x0398, 0x03A9, 0x03B4, 0x221E, 0x03C6, 0x03B5, 0x2229,
    // 0xF0..0xFF
    0x2261, 0x00B1, 0x2265, 0x2264, 0x2320, 0x2321, 0x00F7, 0x2248,
    0x00B0, 0x2219, 0x00B7, 0x221A, 0x207F, 0x00B2, 0x25A0, 0x00A0,
];

/// Translate a byte through DEC Special Graphics (`ESC ( 0`) into a Unicode codepoint.
/// Matches Linux `translations[GRAF_MAP]` in `drivers/tty/vt/consolemap.c`.
pub fn dec_graf_to_uni(ch: u8) -> u32 {
    match ch {
        b'_' => 0x00A0, // NBSP
        b'`' => 0x25C6, // diamond
        b'a' => 0x2592, // checkerboard
        b'b' => 0x2409, // HT
        b'c' => 0x240C, // FF
        b'd' => 0x240D, // CR
        b'e' => 0x240A, // LF
        b'f' => 0x00B0, // degree
        b'g' => 0x00B1, // plus/minus
        b'h' => 0x2591, // light shade / NL
        b'i' => 0x240B, // VT
        b'j' => 0x2518, // box lower right
        b'k' => 0x2510, // box upper right
        b'l' => 0x250C, // box upper left
        b'm' => 0x2514, // box lower left
        b'n' => 0x253C, // box crossing
        b'o' => 0x23BA, // scan line 1
        b'p' => 0x23BB, // scan line 3
        b'q' => 0x2500, // horizontal line
        b'r' => 0x23BC, // scan line 7
        b's' => 0x23BD, // scan line 9
        b't' => 0x251C, // box left tee
        b'u' => 0x2524, // box right tee
        b'v' => 0x2534, // box bottom tee
        b'w' => 0x252C, // box top tee
        b'x' => 0x2502, // vertical line
        b'y' => 0x2264, // <=
        b'z' => 0x2265, // >=
        b'{' => 0x03C0, // pi
        b'|' => 0x2260, // !=
        b'}' => 0x00A3, // pound sterling
        b'~' => 0x00B7, // middle dot
        _ => u32::from(ch),
    }
}

/// Translate a single-byte input character under `map` to a Unicode codepoint.
#[inline]
pub fn translate_byte(ch: u8, map: CharsetMap) -> u32 {
    match map {
        CharsetMap::Lat1 => u32::from(ch),
        CharsetMap::User => {
            let u = USER_SCRNMAP.lock()[usize::from(ch)];
            u32::from(u)
        }
        CharsetMap::Graf => dec_graf_to_uni(ch),
        CharsetMap::IbmPc => CP437_TO_UNI[usize::from(ch)],
    }
}

/// Build the default sorted `(unicode, fontpos)` unimap pairs from CP437.
pub fn default_unimap_pairs() -> Result<Vec<(u16, u16)>, crate::util::error::KernelError> {
    let mut pairs = Vec::new();
    pairs
        .try_reserve_exact(256)
        .map_err(|_| crate::util::error::KernelError::OutOfMemory)?;
    for (pos, &uni) in CP437_TO_UNI.iter().enumerate() {
        pairs.push((uni as u16, pos as u16));
    }
    pairs.sort_unstable_by_key(|&(u, _)| u);
    Ok(pairs)
}

/// Map a Unicode codepoint to a glyph index (`0..512`) using an optional custom
/// sorted unimap table (Linux `conv_uni_to_pc`).
pub fn uni_to_glyph_with(ch: u32, custom: Option<&[(u16, u16)]>, hi_font: bool) -> u16 {
    let max_glyph: u16 = if hi_font { 511 } else { 255 };
    // Linux Direct Font Region (`0xF000..=0xF1FF`)
    if (u32::from(UNI_DIRECT_BASE)..=u32::from(UNI_DIRECT_BASE | UNI_DIRECT_MASK)).contains(&ch) {
        let g = (ch as u16) & UNI_DIRECT_MASK;
        return if g <= max_glyph { g } else { u16::from(b'?') };
    }
    if let Some(table) = custom {
        if ch <= u32::from(u16::MAX)
            && let Ok(idx) = table.binary_search_by_key(&(ch as u16), |&(u, _)| u)
        {
            let g = table[idx].1;
            if g <= max_glyph {
                return g;
            }
        }
        if let Ok(idx) = table.binary_search_by_key(&0xFFFDu16, |&(u, _)| u)
            && table[idx].1 <= max_glyph
        {
            return table[idx].1;
        }
        return u16::from(b'?');
    }
    u16::from(uni_to_glyph(ch))
}

/// Map a Unicode codepoint to the nearest CP437 font glyph byte (Linux `conv_uni_to_pc`).
pub fn uni_to_glyph(ch: u32) -> u8 {
    if (0x20..=0x7E).contains(&ch) {
        return ch as u8;
    }
    if ch == 0xFFFD {
        return b'?';
    }
    for (i, &u) in CP437_TO_UNI.iter().enumerate() {
        if u == ch {
            return i as u8;
        }
    }
    // Common Linux font fallbacks (scan lines -> horizontal line, NBSP -> space, etc.)
    match ch {
        0x25C6 => 0x04,                   // diamond
        0x23BA..=0x23BD | 0x2501 => 0xC4, // horizontal lines
        0x2503 => 0xB3,                   // heavy vertical
        0x2018 | 0x2019 => b'\'',
        0x201C | 0x201D => b'"',
        0x2013 | 0x2014 => b'-',
        _ => b'?',
    }
}

/// Map a CP437 font glyph byte back to Unicode (Linux `inverse_translate`).
#[inline]
pub fn glyph_to_uni(glyph: u8) -> u32 {
    CP437_TO_UNI[usize::from(glyph)]
}
