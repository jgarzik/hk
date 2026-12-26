//! Linux input subsystem event codes and uapi ABI structures
//! (`include/uapi/linux/input-event-codes.h`, `include/uapi/linux/input.h`).

// =============================================================================
// Event types (`EV_*`)
// =============================================================================

pub const EV_SYN: u16 = 0x00;
pub const EV_KEY: u16 = 0x01;
pub const EV_REL: u16 = 0x02;
pub const EV_ABS: u16 = 0x03;
pub const EV_MSC: u16 = 0x04;
pub const EV_SW: u16 = 0x05;
pub const EV_LED: u16 = 0x11;
pub const EV_SND: u16 = 0x12;
pub const EV_REP: u16 = 0x14;
pub const EV_MAX: usize = 0x1f;
pub const EV_CNT: usize = EV_MAX + 1;

// =============================================================================
// Synchronization events (`SYN_*`)
// =============================================================================

pub const SYN_REPORT: u16 = 0;
pub const SYN_DROPPED: u16 = 3;

// =============================================================================
// Code limits (`*_MAX`, `*_CNT`)
// =============================================================================

pub const KEY_MAX: usize = 0x2ff;
pub const KEY_CNT: usize = KEY_MAX + 1;
pub const REL_MAX: usize = 0x0f;
pub const REL_CNT: usize = REL_MAX + 1;
pub const ABS_MAX: usize = 0x3f;
pub const ABS_CNT: usize = ABS_MAX + 1;
pub const MSC_MAX: usize = 0x07;
pub const MSC_CNT: usize = MSC_MAX + 1;
pub const SW_MAX: usize = 0x10;
pub const SW_CNT: usize = SW_MAX + 1;
pub const LED_MAX: usize = 0x0f;
pub const LED_CNT: usize = LED_MAX + 1;
pub const SND_MAX: usize = 0x07;
pub const SND_CNT: usize = SND_MAX + 1;
pub const INPUT_PROP_MAX: usize = 0x1f;
pub const INPUT_PROP_CNT: usize = INPUT_PROP_MAX + 1;

// =============================================================================
// Repeat, LED, Misc, Sound, and Bus constants
// =============================================================================

pub const REP_DELAY: usize = 0;
pub const REP_PERIOD: usize = 1;

pub const LED_NUML: u16 = 0x00;
pub const LED_CAPSL: u16 = 0x01;
pub const LED_SCROLLL: u16 = 0x02;

pub const SND_BELL: u16 = 0x01;
pub const SND_TONE: u16 = 0x02;

pub const BUS_I8042: u16 = 0x11;

/// Input protocol version (`EV_VERSION`).
pub const EV_VERSION: i32 = 0x010001;

// =============================================================================
// Common keycodes (`KEY_*`, `BTN_*`)
// =============================================================================

#[cfg(test)]
pub const KEY_ENTER: u16 = 28;
#[cfg(test)]
pub const KEY_LEFTCTRL: u16 = 29;
#[cfg(test)]
pub const KEY_A: u16 = 30;
#[cfg(test)]
pub const KEY_LEFTSHIFT: u16 = 42;
#[cfg(test)]
pub const KEY_X: u16 = 45;
#[cfg(test)]
pub const KEY_C: u16 = 46;
pub const KEY_LEFTALT: u16 = 56;
#[cfg(test)]
pub const KEY_CAPSLOCK: u16 = 58;
#[cfg(test)]
pub const KEY_F1: u16 = 59;
#[cfg(test)]
pub const KEY_F2: u16 = 60;
#[cfg_attr(target_arch = "aarch64", expect(dead_code, reason = "x86-64 only"))]
pub const KEY_SYSRQ: u16 = 99;
pub const KEY_RIGHTALT: u16 = 100;
#[cfg(test)]
pub const KEY_UP: u16 = 103;
#[cfg(test)]
pub const KEY_DELETE: u16 = 111;
#[cfg_attr(target_arch = "aarch64", expect(dead_code, reason = "x86-64 only"))]
pub const KEY_PAUSE: u16 = 119;
pub const BTN_MISC: u16 = 0x100;

// =============================================================================
// Linux uapi ABI structs
// =============================================================================

/// Linux `struct input_id`.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct InputId {
    pub bustype: u16,
    pub vendor: u16,
    pub product: u16,
    pub version: u16,
}

/// Linux `struct input_event` (64-bit LP64 layout: 24 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct InputEvent {
    pub tv_sec: i64,
    pub tv_usec: i64,
    pub type_: u16,
    pub code: u16,
    pub value: i32,
}

/// Linux `struct input_absinfo` (24 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct InputAbsInfo {
    pub value: i32,
    pub minimum: i32,
    pub maximum: i32,
    pub fuzz: i32,
    pub flat: i32,
    pub resolution: i32,
}

/// Linux `struct input_keymap_entry` (40 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct InputKeymapEntry {
    pub flags: u8,
    pub len: u8,
    pub index: u16,
    pub keycode: u32,
    pub scancode: [u8; 32],
}

/// Linux `INPUT_KEYMAP_BY_INDEX`.
pub const INPUT_KEYMAP_BY_INDEX: u8 = 1 << 0;

/// Linux `struct input_mask` (16 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct InputMask {
    pub type_: u32,
    pub codes_size: u32,
    pub codes_ptr: u64,
}

crate::pod!(
    InputId { bustype, vendor, product, version };
    InputEvent { tv_sec, tv_usec, type_, code, value };
    InputAbsInfo { value, minimum, maximum, fuzz, flat, resolution };
    InputKeymapEntry { flags, len, index, keycode, scancode };
    InputMask { type_, codes_size, codes_ptr };
);
