//! Linux VT default US keymap, function strings, and accent/diacritic tables
//! (`drivers/tty/vt/defkeymap.c_shipped`, `include/uapi/linux/keyboard.h`).
//!
//! Entries in the keymap tables use the Linux internal `U(x) = x ^ 0xf000`
//! encoding:
//! - Values `< 0xf000` represent direct Unicode BMP code points (`U+0000..U+EFFF`).
//! - Values `>= 0xf000` encode `(0xf0 + KT_*) << 8 | value`, where `KT_*` is
//!   the keysym type (`KT_LATIN = 0` .. `KT_CSI = 15`).

use alloc::boxed::Box;
use alloc::vec::Vec;

// =============================================================================
// Modifier bit indices (`KG_*`, include/uapi/linux/keyboard.h)
// =============================================================================

pub const KG_SHIFT: usize = 0;
#[expect(dead_code, reason = "Linux uapi constant")]
pub const KG_ALTGR: usize = 1;
pub const KG_CTRL: usize = 2;
pub const KG_ALT: usize = 3;
#[expect(dead_code, reason = "Linux uapi constant")]
pub const KG_SHIFTL: usize = 4;
#[expect(dead_code, reason = "Linux uapi constant")]
pub const KG_SHIFTR: usize = 5;
#[expect(dead_code, reason = "Linux uapi constant")]
pub const KG_CTRLL: usize = 6;
#[expect(dead_code, reason = "Linux uapi constant")]
pub const KG_CTRLR: usize = 7;
pub const KG_CAPSSHIFT: usize = 8;

pub const NR_SHIFT: usize = 9;
pub const NR_KEYS: usize = 256;
pub const MAX_NR_KEYMAPS: usize = 256;
pub const MAX_NR_OF_USER_KEYMAPS: usize = 256;
pub const MAX_NR_FUNC: usize = 256;
pub const MAX_DIACR: usize = 256;

// =============================================================================
// Keysym types (`KT_*`)
// =============================================================================

pub const KT_LATIN: u8 = 0;
pub const KT_FN: u8 = 1;
pub const KT_SPEC: u8 = 2;
pub const KT_PAD: u8 = 3;
pub const KT_DEAD: u8 = 4;
pub const KT_CONS: u8 = 5;
pub const KT_CUR: u8 = 6;
pub const KT_SHIFT: u8 = 7;
pub const KT_META: u8 = 8;
pub const KT_ASCII: u8 = 9;
pub const KT_LOCK: u8 = 10;
pub const KT_LETTER: u8 = 11;
pub const KT_SLOCK: u8 = 12;
pub const KT_DEAD2: u8 = 13;
pub const KT_BRL: u8 = 14;
pub const KT_CSI: u8 = 15;
pub const NR_TYPES: u8 = 16;

/// Construct a user-space keysym `K(t, v)`.
#[inline]
pub const fn ksym(t: u8, v: u8) -> u16 {
    ((t as u16) << 8) | (v as u16)
}

/// Extract keysym type byte (`KTYP`).
#[inline]
pub const fn ktyp(x: u16) -> u8 {
    (x >> 8) as u8
}

/// Extract keysym value byte (`KVAL`).
#[inline]
pub const fn kval(x: u16) -> u8 {
    (x & 0xff) as u8
}

/// Linux `U(x) = x ^ 0xf000` (converts between user keysym and internal table entry).
#[inline]
pub const fn u_xor(x: u16) -> u16 {
    x ^ 0xf000
}

// =============================================================================
// Keysym constants (`K_*`)
// =============================================================================

pub const K_FIND: u8 = 20;
pub const K_INSERT: u8 = 21;
pub const K_REMOVE: u8 = 22;
pub const K_SELECT: u8 = 23;
pub const K_PGUP: u8 = 24;
pub const K_PGDN: u8 = 25;

pub const K_HOLE: u16 = ksym(KT_SPEC, 0);
pub const K_SAK: u16 = ksym(KT_SPEC, 15);
pub const K_ALLOCATED: u16 = ksym(KT_SPEC, 126);
pub const K_NOSUCHMAP: u16 = ksym(KT_SPEC, 127);

pub const NR_SPEC: u8 = 20;
pub const NR_PAD: u8 = 20;
pub const NR_DEAD: u8 = 27;
pub const NR_ASCII: u8 = 26;
pub const NR_LOCK: u8 = 9;
pub const NR_BRL: u8 = 11;

pub const BRL_UC_ROW: u32 = 0x2800;

/// Maximum valid value byte per `KT_*` keysym type (Linux `max_vals[]`).
pub const MAX_VALS: [u8; NR_TYPES as usize] = [
    255,                     // KT_LATIN
    (MAX_NR_FUNC - 1) as u8, // KT_FN
    NR_SPEC - 1,             // KT_SPEC
    NR_PAD - 1,              // KT_PAD
    NR_DEAD - 1,             // KT_DEAD
    255,                     // KT_CONS
    3,                       // KT_CUR
    (NR_SHIFT - 1) as u8,    // KT_SHIFT
    255,                     // KT_META
    NR_ASCII - 1,            // KT_ASCII
    NR_LOCK - 1,             // KT_LOCK
    255,                     // KT_LETTER
    NR_LOCK - 1,             // KT_SLOCK
    255,                     // KT_DEAD2
    NR_BRL - 1,              // KT_BRL
    99,                      // KT_CSI
];

// =============================================================================
// Diacritic ABI structs (`struct kbdiacr`, `struct kbdiacruc`)
// =============================================================================

/// Linux `struct kbdiacr` (include/uapi/linux/kd.h).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct KbDiacr {
    pub diacr: u8,
    pub base: u8,
    pub result: u8,
}

/// Linux `struct kbdiacruc` (include/uapi/linux/kd.h).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct KbDiacrUc {
    pub diacr: u32,
    pub base: u32,
    pub result: u32,
}

crate::pod!(
    KbDiacr { diacr, base, result };
    KbDiacrUc { diacr, base, result };
);

// =============================================================================
// Default Linux US keymaps (`drivers/tty/vt/defkeymap.c_shipped`)
// =============================================================================

const fn pad_keymap(prefix: &[u16]) -> [u16; NR_KEYS] {
    let mut out = [0xf200u16; NR_KEYS];
    let mut i = 0;
    while i < prefix.len() && i < NR_KEYS {
        out[i] = prefix[i];
        i += 1;
    }
    out
}

pub static PLAIN_MAP: [u16; NR_KEYS] = pad_keymap(&[
    0xf200, 0xf01b, 0xf031, 0xf032, 0xf033, 0xf034, 0xf035, 0xf036, 0xf037, 0xf038, 0xf039, 0xf030,
    0xf02d, 0xf03d, 0xf07f, 0xf009, 0xfb71, 0xfb77, 0xfb65, 0xfb72, 0xfb74, 0xfb79, 0xfb75, 0xfb69,
    0xfb6f, 0xfb70, 0xf05b, 0xf05d, 0xf201, 0xf702, 0xfb61, 0xfb73, 0xfb64, 0xfb66, 0xfb67, 0xfb68,
    0xfb6a, 0xfb6b, 0xfb6c, 0xf03b, 0xf027, 0xf060, 0xf700, 0xf05c, 0xfb7a, 0xfb78, 0xfb63, 0xfb76,
    0xfb62, 0xfb6e, 0xfb6d, 0xf02c, 0xf02e, 0xf02f, 0xf700, 0xf30c, 0xf703, 0xf020, 0xf207, 0xf100,
    0xf101, 0xf102, 0xf103, 0xf104, 0xf105, 0xf106, 0xf107, 0xf108, 0xf109, 0xf208, 0xf209, 0xf307,
    0xf308, 0xf309, 0xf30b, 0xf304, 0xf305, 0xf306, 0xf30a, 0xf301, 0xf302, 0xf303, 0xf300, 0xf310,
    0xf206, 0xf200, 0xf03c, 0xf10a, 0xf10b, 0xf200, 0xf200, 0xf200, 0xf200, 0xf200, 0xf200, 0xf200,
    0xf30e, 0xf702, 0xf30d, 0xf01c, 0xf701, 0xf205, 0xf114, 0xf603, 0xf118, 0xf601, 0xf602, 0xf117,
    0xf600, 0xf119, 0xf115, 0xf116, 0xf11a, 0xf10c, 0xf10d, 0xf11b, 0xf11c, 0xf110, 0xf311, 0xf11d,
]);

pub static SHIFT_MAP: [u16; NR_KEYS] = pad_keymap(&[
    0xf200, 0xf01b, 0xf021, 0xf040, 0xf023, 0xf024, 0xf025, 0xf05e, 0xf026, 0xf02a, 0xf028, 0xf029,
    0xf05f, 0xf02b, 0xf07f, 0xf009, 0xfb51, 0xfb57, 0xfb45, 0xfb52, 0xfb54, 0xfb59, 0xfb55, 0xfb49,
    0xfb4f, 0xfb50, 0xf07b, 0xf07d, 0xf201, 0xf702, 0xfb41, 0xfb53, 0xfb44, 0xfb46, 0xfb47, 0xfb48,
    0xfb4a, 0xfb4b, 0xfb4c, 0xf03a, 0xf022, 0xf07e, 0xf700, 0xf07c, 0xfb5a, 0xfb58, 0xfb43, 0xfb56,
    0xfb42, 0xfb4e, 0xfb4d, 0xf03c, 0xf03e, 0xf03f, 0xf700, 0xf30c, 0xf703, 0xf020, 0xf207, 0xf10a,
    0xf10b, 0xf10c, 0xf10d, 0xf10e, 0xf10f, 0xf110, 0xf111, 0xf112, 0xf113, 0xf213, 0xf203, 0xf307,
    0xf308, 0xf309, 0xf30b, 0xf304, 0xf305, 0xf306, 0xf30a, 0xf301, 0xf302, 0xf303, 0xf300, 0xf310,
    0xf206, 0xf200, 0xf03e, 0xf10a, 0xf10b, 0xf200, 0xf200, 0xf200, 0xf200, 0xf200, 0xf200, 0xf200,
    0xf30e, 0xf702, 0xf30d, 0xf200, 0xf701, 0xf205, 0xf114, 0xf603, 0xf20b, 0xf601, 0xf602, 0xf117,
    0xf600, 0xf20a, 0xf115, 0xf116, 0xf11a, 0xf10c, 0xf10d, 0xf11b, 0xf11c, 0xf110, 0xf311, 0xf11d,
]);

pub static ALTGR_MAP: [u16; NR_KEYS] = pad_keymap(&[
    0xf200, 0xf200, 0xf200, 0xf040, 0xf200, 0xf024, 0xf200, 0xf200, 0xf07b, 0xf05b, 0xf05d, 0xf07d,
    0xf05c, 0xf200, 0xf200, 0xf200, 0xfb71, 0xfb77, 0xf918, 0xfb72, 0xfb74, 0xfb79, 0xfb75, 0xfb69,
    0xfb6f, 0xfb70, 0xf200, 0xf07e, 0xf201, 0xf702, 0xf914, 0xfb73, 0xf917, 0xf919, 0xfb67, 0xfb68,
    0xfb6a, 0xfb6b, 0xfb6c, 0xf200, 0xf200, 0xf200, 0xf700, 0xf200, 0xfb7a, 0xfb78, 0xf916, 0xfb76,
    0xf915, 0xfb6e, 0xfb6d, 0xf200, 0xf200, 0xf200, 0xf700, 0xf30c, 0xf703, 0xf200, 0xf207, 0xf50c,
    0xf50d, 0xf50e, 0xf50f, 0xf510, 0xf511, 0xf512, 0xf513, 0xf514, 0xf515, 0xf208, 0xf202, 0xf911,
    0xf912, 0xf913, 0xf30b, 0xf90e, 0xf90f, 0xf910, 0xf30a, 0xf90b, 0xf90c, 0xf90d, 0xf90a, 0xf310,
    0xf206, 0xf200, 0xf07c, 0xf516, 0xf517, 0xf200, 0xf200, 0xf200, 0xf200, 0xf200, 0xf200, 0xf200,
    0xf30e, 0xf702, 0xf30d, 0xf200, 0xf701, 0xf205, 0xf114, 0xf603, 0xf118, 0xf601, 0xf602, 0xf117,
    0xf600, 0xf119, 0xf115, 0xf116, 0xf11a, 0xf10c, 0xf10d, 0xf11b, 0xf11c, 0xf110, 0xf311, 0xf11d,
]);

pub static CTRL_MAP: [u16; NR_KEYS] = pad_keymap(&[
    0xf200, 0xf200, 0xf200, 0xf000, 0xf01b, 0xf01c, 0xf01d, 0xf01e, 0xf01f, 0xf07f, 0xf200, 0xf200,
    0xf01f, 0xf200, 0xf008, 0xf200, 0xf011, 0xf017, 0xf005, 0xf012, 0xf014, 0xf019, 0xf015, 0xf009,
    0xf00f, 0xf010, 0xf01b, 0xf01d, 0xf201, 0xf702, 0xf001, 0xf013, 0xf004, 0xf006, 0xf007, 0xf008,
    0xf00a, 0xf00b, 0xf00c, 0xf200, 0xf007, 0xf000, 0xf700, 0xf01c, 0xf01a, 0xf018, 0xf003, 0xf016,
    0xf002, 0xf00e, 0xf00d, 0xf200, 0xf20e, 0xf07f, 0xf700, 0xf30c, 0xf703, 0xf000, 0xf207, 0xf100,
    0xf101, 0xf102, 0xf103, 0xf104, 0xf105, 0xf106, 0xf107, 0xf108, 0xf109, 0xf208, 0xf204, 0xf307,
    0xf308, 0xf309, 0xf30b, 0xf304, 0xf305, 0xf306, 0xf30a, 0xf301, 0xf302, 0xf303, 0xf300, 0xf310,
    0xf206, 0xf200, 0xf200, 0xf10a, 0xf10b, 0xf200, 0xf200, 0xf200, 0xf200, 0xf200, 0xf200, 0xf200,
    0xf30e, 0xf702, 0xf30d, 0xf01c, 0xf701, 0xf205, 0xf114, 0xf603, 0xf118, 0xf601, 0xf602, 0xf117,
    0xf600, 0xf119, 0xf115, 0xf116, 0xf11a, 0xf10c, 0xf10d, 0xf11b, 0xf11c, 0xf110, 0xf311, 0xf11d,
]);

pub static SHIFT_CTRL_MAP: [u16; NR_KEYS] = pad_keymap(&[
    0xf200, 0xf200, 0xf200, 0xf000, 0xf200, 0xf200, 0xf200, 0xf200, 0xf200, 0xf200, 0xf200, 0xf200,
    0xf01f, 0xf200, 0xf200, 0xf200, 0xf011, 0xf017, 0xf005, 0xf012, 0xf014, 0xf019, 0xf015, 0xf009,
    0xf00f, 0xf010, 0xf200, 0xf200, 0xf201, 0xf702, 0xf001, 0xf013, 0xf004, 0xf006, 0xf007, 0xf008,
    0xf00a, 0xf00b, 0xf00c, 0xf200, 0xf200, 0xf200, 0xf700, 0xf200, 0xf01a, 0xf018, 0xf003, 0xf016,
    0xf002, 0xf00e, 0xf00d, 0xf200, 0xf200, 0xf200, 0xf700, 0xf30c, 0xf703, 0xf200, 0xf207, 0xf200,
    0xf200, 0xf200, 0xf200, 0xf200, 0xf200, 0xf200, 0xf200, 0xf200, 0xf200, 0xf208, 0xf200, 0xf307,
    0xf308, 0xf309, 0xf30b, 0xf304, 0xf305, 0xf306, 0xf30a, 0xf301, 0xf302, 0xf303, 0xf300, 0xf310,
    0xf206, 0xf200, 0xf200, 0xf200, 0xf200, 0xf200, 0xf200, 0xf200, 0xf200, 0xf200, 0xf200, 0xf200,
    0xf30e, 0xf702, 0xf30d, 0xf200, 0xf701, 0xf205, 0xf114, 0xf603, 0xf118, 0xf601, 0xf602, 0xf117,
    0xf600, 0xf119, 0xf115, 0xf116, 0xf11a, 0xf10c, 0xf10d, 0xf11b, 0xf11c, 0xf110, 0xf311, 0xf11d,
]);

pub static ALT_MAP: [u16; NR_KEYS] = pad_keymap(&[
    0xf200, 0xf81b, 0xf831, 0xf832, 0xf833, 0xf834, 0xf835, 0xf836, 0xf837, 0xf838, 0xf839, 0xf830,
    0xf82d, 0xf83d, 0xf87f, 0xf809, 0xf871, 0xf877, 0xf865, 0xf872, 0xf874, 0xf879, 0xf875, 0xf869,
    0xf86f, 0xf870, 0xf85b, 0xf85d, 0xf80d, 0xf702, 0xf861, 0xf873, 0xf864, 0xf866, 0xf867, 0xf868,
    0xf86a, 0xf86b, 0xf86c, 0xf83b, 0xf827, 0xf860, 0xf700, 0xf85c, 0xf87a, 0xf878, 0xf863, 0xf876,
    0xf862, 0xf86e, 0xf86d, 0xf82c, 0xf82e, 0xf82f, 0xf700, 0xf30c, 0xf703, 0xf820, 0xf207, 0xf500,
    0xf501, 0xf502, 0xf503, 0xf504, 0xf505, 0xf506, 0xf507, 0xf508, 0xf509, 0xf208, 0xf209, 0xf907,
    0xf908, 0xf909, 0xf30b, 0xf904, 0xf905, 0xf906, 0xf30a, 0xf901, 0xf902, 0xf903, 0xf900, 0xf310,
    0xf206, 0xf200, 0xf83c, 0xf50a, 0xf50b, 0xf200, 0xf200, 0xf200, 0xf200, 0xf200, 0xf200, 0xf200,
    0xf30e, 0xf702, 0xf30d, 0xf01c, 0xf701, 0xf205, 0xf114, 0xf603, 0xf118, 0xf210, 0xf211, 0xf117,
    0xf600, 0xf119, 0xf115, 0xf116, 0xf11a, 0xf10c, 0xf10d, 0xf11b, 0xf11c, 0xf110, 0xf311, 0xf11d,
]);

pub static CTRL_ALT_MAP: [u16; NR_KEYS] = pad_keymap(&[
    0xf200, 0xf200, 0xf200, 0xf200, 0xf200, 0xf200, 0xf200, 0xf200, 0xf200, 0xf200, 0xf200, 0xf200,
    0xf200, 0xf200, 0xf200, 0xf200, 0xf811, 0xf817, 0xf805, 0xf812, 0xf814, 0xf819, 0xf815, 0xf809,
    0xf80f, 0xf810, 0xf200, 0xf200, 0xf201, 0xf702, 0xf801, 0xf813, 0xf804, 0xf806, 0xf807, 0xf808,
    0xf80a, 0xf80b, 0xf80c, 0xf200, 0xf200, 0xf200, 0xf700, 0xf200, 0xf81a, 0xf818, 0xf803, 0xf816,
    0xf802, 0xf80e, 0xf80d, 0xf200, 0xf200, 0xf200, 0xf700, 0xf30c, 0xf703, 0xf200, 0xf207, 0xf500,
    0xf501, 0xf502, 0xf503, 0xf504, 0xf505, 0xf506, 0xf507, 0xf508, 0xf509, 0xf208, 0xf200, 0xf307,
    0xf308, 0xf309, 0xf30b, 0xf304, 0xf305, 0xf306, 0xf30a, 0xf301, 0xf302, 0xf303, 0xf300, 0xf20c,
    0xf206, 0xf200, 0xf200, 0xf50a, 0xf50b, 0xf200, 0xf200, 0xf200, 0xf200, 0xf200, 0xf200, 0xf200,
    0xf30e, 0xf702, 0xf30d, 0xf200, 0xf701, 0xf205, 0xf114, 0xf603, 0xf118, 0xf601, 0xf602, 0xf117,
    0xf600, 0xf119, 0xf115, 0xf20c, 0xf11a, 0xf10c, 0xf10d, 0xf11b, 0xf11c, 0xf110, 0xf311, 0xf11d,
]);

/// Default function-key strings matching Linux `defkeymap.c_shipped` `func_table[]`.
const DEFAULT_FUNCS: &[Option<&'static [u8]>] = &[
    Some(b"\x1b[[A"),  // 0: F1
    Some(b"\x1b[[B"),  // 1: F2
    Some(b"\x1b[[C"),  // 2: F3
    Some(b"\x1b[[D"),  // 3: F4
    Some(b"\x1b[[E"),  // 4: F5
    Some(b"\x1b[17~"), // 5: F6
    Some(b"\x1b[18~"), // 6: F7
    Some(b"\x1b[19~"), // 7: F8
    Some(b"\x1b[20~"), // 8: F9
    Some(b"\x1b[21~"), // 9: F10
    Some(b"\x1b[23~"), // 10: F11
    Some(b"\x1b[24~"), // 11: F12
    Some(b"\x1b[25~"), // 12: F13
    Some(b"\x1b[26~"), // 13: F14
    Some(b"\x1b[28~"), // 14: F15
    Some(b"\x1b[29~"), // 15: F16
    Some(b"\x1b[31~"), // 16: F17
    Some(b"\x1b[32~"), // 17: F18
    Some(b"\x1b[33~"), // 18: F19
    Some(b"\x1b[34~"), // 19: F20
    Some(b"\x1b[1~"),  // 20: Find / Home
    Some(b"\x1b[2~"),  // 21: Insert
    Some(b"\x1b[3~"),  // 22: Remove / Delete
    Some(b"\x1b[4~"),  // 23: Select / End
    Some(b"\x1b[5~"),  // 24: PgUp
    Some(b"\x1b[6~"),  // 25: PgDn
    Some(b"\x1b[M"),   // 26: Macro
    None,              // 27: Help
    None,              // 28: Do
    Some(b"\x1b[P"),   // 29: Pause
];

const fn diacr(d: u8, b: u8, r: u32) -> KbDiacrUc {
    KbDiacrUc {
        diacr: d as u32,
        base: b as u32,
        result: r,
    }
}

/// Default 68-entry diacritic table matching Linux `defkeymap.c_shipped`.
const DEFAULT_ACCENTS: [KbDiacrUc; 68] = [
    diacr(b'`', b'A', 0x00c0),
    diacr(b'`', b'a', 0x00e0),
    diacr(b'\'', b'A', 0x00c1),
    diacr(b'\'', b'a', 0x00e1),
    diacr(b'^', b'A', 0x00c2),
    diacr(b'^', b'a', 0x00e2),
    diacr(b'~', b'A', 0x00c3),
    diacr(b'~', b'a', 0x00e3),
    diacr(b'"', b'A', 0x00c4),
    diacr(b'"', b'a', 0x00e4),
    diacr(b'O', b'A', 0x00c5),
    diacr(b'o', b'a', 0x00e5),
    diacr(b'0', b'A', 0x00c5),
    diacr(b'0', b'a', 0x00e5),
    diacr(b'A', b'A', 0x00c5),
    diacr(b'a', b'a', 0x00e5),
    diacr(b'A', b'E', 0x00c6),
    diacr(b'a', b'e', 0x00e6),
    diacr(b',', b'C', 0x00c7),
    diacr(b',', b'c', 0x00e7),
    diacr(b'`', b'E', 0x00c8),
    diacr(b'`', b'e', 0x00e8),
    diacr(b'\'', b'E', 0x00c9),
    diacr(b'\'', b'e', 0x00e9),
    diacr(b'^', b'E', 0x00ca),
    diacr(b'^', b'e', 0x00ea),
    diacr(b'"', b'E', 0x00cb),
    diacr(b'"', b'e', 0x00eb),
    diacr(b'`', b'I', 0x00cc),
    diacr(b'`', b'i', 0x00ec),
    diacr(b'\'', b'I', 0x00cd),
    diacr(b'\'', b'i', 0x00ed),
    diacr(b'^', b'I', 0x00ce),
    diacr(b'^', b'i', 0x00ee),
    diacr(b'"', b'I', 0x00cf),
    diacr(b'"', b'i', 0x00ef),
    diacr(b'-', b'D', 0x00d0),
    diacr(b'-', b'd', 0x00f0),
    diacr(b'~', b'N', 0x00d1),
    diacr(b'~', b'n', 0x00f1),
    diacr(b'`', b'O', 0x00d2),
    diacr(b'`', b'o', 0x00f2),
    diacr(b'\'', b'O', 0x00d3),
    diacr(b'\'', b'o', 0x00f3),
    diacr(b'^', b'O', 0x00d4),
    diacr(b'^', b'o', 0x00f4),
    diacr(b'~', b'O', 0x00d5),
    diacr(b'~', b'o', 0x00f5),
    diacr(b'"', b'O', 0x00d6),
    diacr(b'"', b'o', 0x00f6),
    diacr(b'/', b'O', 0x00d8),
    diacr(b'/', b'o', 0x00f8),
    diacr(b'`', b'U', 0x00d9),
    diacr(b'`', b'u', 0x00f9),
    diacr(b'\'', b'U', 0x00da),
    diacr(b'\'', b'u', 0x00fa),
    diacr(b'^', b'U', 0x00db),
    diacr(b'^', b'u', 0x00fb),
    diacr(b'"', b'U', 0x00dc),
    diacr(b'"', b'u', 0x00fc),
    diacr(b'\'', b'Y', 0x00dd),
    diacr(b'\'', b'y', 0x00fd),
    diacr(b'T', b'H', 0x00de),
    diacr(b't', b'h', 0x00fe),
    diacr(b's', b's', 0x00df),
    diacr(b'"', b'y', 0x00ff),
    diacr(b's', b'z', 0x00df),
    diacr(b'i', b'j', 0x00ff),
];

// =============================================================================
// Runtime Keymap / Func / Accent Table State (zero-alloc lookups)
// =============================================================================

/// Return the built-in static default keymap for modifier index `idx`, if any.
#[inline]
pub const fn default_static_map(idx: usize) -> Option<&'static [u16; NR_KEYS]> {
    match idx {
        0 => Some(&PLAIN_MAP),
        1 => Some(&SHIFT_MAP),
        2 => Some(&ALTGR_MAP),
        4 => Some(&CTRL_MAP),
        5 => Some(&SHIFT_CTRL_MAP),
        8 => Some(&ALT_MAP),
        12 => Some(&CTRL_ALT_MAP),
        _ => None,
    }
}

/// Return the built-in static default function-key string for `idx`, if any.
#[inline]
pub const fn default_static_func(idx: usize) -> Option<&'static [u8]> {
    if idx < DEFAULT_FUNCS.len() {
        DEFAULT_FUNCS[idx]
    } else {
        None
    }
}

/// Global mutable keymap, function string, and accent table state.
///
/// All heap allocations and deallocations are kept outside the `KBD`
/// spinlock by taking pre-allocated buffers in and returning replaced
/// slots for the caller to drop after unlocking.
pub struct KeymapState {
    pub dyn_maps: [Option<Box<[u16; NR_KEYS]>>; MAX_NR_KEYMAPS],
    pub cleared_static_map: [bool; MAX_NR_KEYMAPS],
    pub keymap_count: usize,
    pub dyn_funcs: [Option<Vec<u8>>; MAX_NR_FUNC],
    pub accents: [KbDiacrUc; MAX_DIACR],
    pub accent_cnt: usize,
}

impl KeymapState {
    pub const fn new() -> Self {
        let mut accents = [KbDiacrUc {
            diacr: 0,
            base: 0,
            result: 0,
        }; MAX_DIACR];
        let mut j = 0;
        while j < DEFAULT_ACCENTS.len() {
            accents[j] = DEFAULT_ACCENTS[j];
            j += 1;
        }

        Self {
            dyn_maps: [const { None }; MAX_NR_KEYMAPS],
            cleared_static_map: [false; MAX_NR_KEYMAPS],
            keymap_count: 7,
            dyn_funcs: [const { None }; MAX_NR_FUNC],
            accents,
            accent_cnt: DEFAULT_ACCENTS.len(),
        }
    }

    #[inline]
    pub fn map(&self, idx: usize) -> Option<&[u16; NR_KEYS]> {
        if idx >= MAX_NR_KEYMAPS {
            return None;
        }
        if let Some(ref b) = self.dyn_maps[idx] {
            return Some(b);
        }
        if !self.cleared_static_map[idx] {
            return default_static_map(idx);
        }
        None
    }

    #[inline]
    pub fn func(&self, idx: usize) -> Option<&[u8]> {
        if idx >= MAX_NR_FUNC {
            return None;
        }
        if let Some(ref v) = self.dyn_funcs[idx] {
            return Some(v.as_slice());
        }
        default_static_func(idx)
    }

    /// Look up a diacritic combination `(d, ch)` in the accent table.
    pub fn lookup_accent(&self, d: u32, ch: u32) -> Option<u32> {
        for entry in &self.accents[..self.accent_cnt] {
            if entry.diacr == d && entry.base == ch {
                return Some(entry.result);
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_keymap_entries_match_linux() {
        let km = KeymapState::new();
        // KEY_A = 30 -> KT_LETTER 'a' (plain), 'A' (shift), 0x01 (ctrl), KT_META 'a' (alt)
        assert_eq!(u_xor(km.map(0).unwrap()[30]), ksym(KT_LETTER, b'a'));
        assert_eq!(u_xor(km.map(1).unwrap()[30]), ksym(KT_LETTER, b'A'));
        assert_eq!(u_xor(km.map(4).unwrap()[30]), ksym(KT_LATIN, 0x01));
        assert_eq!(u_xor(km.map(8).unwrap()[30]), ksym(KT_META, b'a'));
        // KEY_C = 46 + Ctrl -> 0x03
        assert_eq!(u_xor(km.map(4).unwrap()[46]), ksym(KT_LATIN, 0x03));
        // KEY_F1 = 59 -> K_F1 (plain), Alt+F1 -> K_CONS(0)
        assert_eq!(u_xor(km.map(0).unwrap()[59]), ksym(KT_FN, 0));
        assert_eq!(u_xor(km.map(8).unwrap()[59]), ksym(KT_CONS, 0));
        // KEY_DELETE = 111 + Ctrl+Alt -> K_BOOT (KT_SPEC, 12)
        assert_eq!(u_xor(km.map(12).unwrap()[111]), ksym(KT_SPEC, 12));
        // Default func strings
        assert_eq!(km.func(0), Some(&b"\x1b[[A"[..]));
        assert_eq!(km.func(29), Some(&b"\x1b[P"[..]));
        // Default accent table
        assert_eq!(km.accent_cnt, 68);
        assert_eq!(km.lookup_accent(b'`' as u32, b'a' as u32), Some(0x00e0));
        assert_eq!(km.lookup_accent(b'\'' as u32, b'e' as u32), Some(0x00e9));
    }
}
