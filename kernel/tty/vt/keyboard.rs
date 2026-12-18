//! Virtual Terminal Keyboard Handler (Linux `drivers/tty/vt/keyboard.c`).
//!
//! Registers `KBD_HANDLER` (`"kbd"`) with the input core, translates `EV_KEY`
//! events through the active Linux keymap into VT input bytes (supporting
//! `K_RAW`, `K_MEDIUMRAW`, `K_XLATE`, `K_UNICODE`, and `K_OFF`), handles
//! modifiers, CapsLock/NumLock/ScrollLock LED propagation, diacritics,
//! `Alt+Fn` / `Alt+Left` / `Alt+Right` VT switching, and `Ctrl+Alt+Del`.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};

use crate::input::codes::{
    BTN_MISC, BUS_I8042, EV_KEY, EV_LED, EV_MSC, EV_REP, EV_SND, EV_SYN, InputKeymapEntry, KEY_MAX,
    LED_CAPSL, LED_NUML, LED_SCROLLL, REP_DELAY, REP_PERIOD, SND_BELL, SND_TONE, SYN_REPORT,
};
#[cfg(target_arch = "x86_64")]
use crate::input::codes::{KEY_LEFTALT, KEY_PAUSE, KEY_RIGHTALT, KEY_SYSRQ};
use crate::input::{
    Bitmap, InputDev, InputHandle, InputHandler, KEY_WORDS, input_close_device, input_inject_event,
    input_open_device, input_register_handle, input_register_handler, input_unregister_handle,
};
use crate::signal::{PidType, SIGKILL, SendInfo, Signal, kill_pid_info_type};
use crate::sync::{IrqSpinlock, Mutex};
use crate::task::pid::Pid;
use crate::task::workqueue::{DelayedWork, SYSTEM_WQ, Work};
use crate::task::{CAP_KILL, CAP_SYS_ADMIN, CAP_SYS_RESOURCE, CAP_SYS_TTY_CONFIG, capable};
use crate::uaccess::{copy_from_user, copy_to_user, get_user, put_user, strncpy_from_user};
use crate::util::error::KernelError;
use crate::util::kalloc::{arc_nofail, try_arc, try_box};

use super::consolemap::{conv_8bit_to_uni, conv_uni_to_8bit};
use super::keymap::{
    BRL_UC_ROW, K_ALLOCATED, K_FIND, K_HOLE, K_INSERT, K_NOSUCHMAP, K_PGDN, K_PGUP, K_REMOVE,
    K_SAK, K_SELECT, KG_ALT, KG_CAPSSHIFT, KG_CTRL, KG_SHIFT, KT_ASCII, KT_BRL, KT_CONS, KT_CSI,
    KT_CUR, KT_DEAD, KT_DEAD2, KT_FN, KT_LATIN, KT_LETTER, KT_LOCK, KT_META, KT_PAD, KT_SHIFT,
    KT_SLOCK, KT_SPEC, KbDiacr, KbDiacrUc, KeymapState, MAX_DIACR, MAX_NR_OF_USER_KEYMAPS,
    MAX_VALS, NR_KEYS, NR_SHIFT, NR_TYPES, default_static_map, ksym, ktyp, kval, u_xor,
};
use super::{FG_CONSOLE, MAX_NR_CONSOLES, VC_TABLE, switch, vt_tty_ptr};

// =============================================================================
// Linux uapi keyboard constants (`include/uapi/linux/kd.h`)
// =============================================================================

pub const K_RAW: i32 = 0x00;
pub const K_XLATE: i32 = 0x01;
pub const K_MEDIUMRAW: i32 = 0x02;
pub const K_UNICODE: i32 = 0x03;
pub const K_OFF: i32 = 0x04;

pub const K_METABIT: i32 = 0x03;
pub const K_ESCPREFIX: i32 = 0x04;

pub const LED_SHOW_FLAGS: u8 = 0;
pub const LED_SHOW_IOCTL: u8 = 1;

/// Bit positions in `kbd.ledflagstate` (matching `LED_SCR=1`, `LED_NUM=2`, `LED_CAP=4`).
pub const VC_SCROLLOCK: u8 = 0;
pub const VC_NUMLOCK: u8 = 1;
pub const VC_CAPSLOCK: u8 = 2;

/// Bit positions in `KBD_MODEFLAGS[vc]`.
pub const VC_APPLIC: u8 = 0;
pub const VC_CKMODE: u8 = 1;
pub const VC_REPEAT: u8 = 2;
pub const VC_CRLF: u8 = 3;
pub const VC_META: u8 = 4;

const KBD_DEFMODE: u8 = (1 << VC_REPEAT) | (1 << VC_META);

/// Extra input codes used by keyboard handler (include/uapi/linux/input-event-codes.h).
const MSC_RAW: u16 = 0x03;
#[cfg(target_arch = "x86_64")]
const KEY_HANGEUL: u16 = 122;
#[cfg(target_arch = "x86_64")]
const KEY_HANJA: u16 = 123;
const KEY_BRL_DOT1: u16 = 0x1f1;
const KEY_BRL_DOT8: u16 = 0x1f8;
const KEY_BRL_DOT10: u16 = 0x1fa;

// =============================================================================
// UAPI structs for `KD*` ioctls
// =============================================================================

/// Linux `struct kbentry` (include/uapi/linux/kd.h).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct KbEntry {
    pub kb_table: u8,
    pub kb_index: u8,
    pub kb_value: u16,
}

/// Linux `struct kbkeycode` (include/uapi/linux/kd.h).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct KbKeycode {
    pub scancode: u32,
    pub keycode: u32,
}

/// Linux `struct kbd_repeat` (include/uapi/linux/kd.h).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct KbdRepeat {
    pub delay: i32,
    pub period: i32,
}

crate::pod!(
    KbEntry { kb_table, kb_index, kb_value };
    KbKeycode { scancode, keycode };
    KbdRepeat { delay, period };
);

// =============================================================================
// Per-VC keyboard state & lock-free mode flags
// =============================================================================

/// Per-VC keyboard translation mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KbdMode {
    Raw,
    Xlate,
    MediumRaw,
    Unicode,
    Off,
}

impl KbdMode {
    #[inline]
    pub const fn to_uapi(self) -> i32 {
        match self {
            Self::Raw => K_RAW,
            Self::Xlate => K_XLATE,
            Self::MediumRaw => K_MEDIUMRAW,
            Self::Unicode => K_UNICODE,
            Self::Off => K_OFF,
        }
    }

    #[inline]
    pub const fn from_uapi(v: u64) -> Option<Self> {
        match v {
            0 => Some(Self::Raw),
            1 => Some(Self::Xlate),
            2 => Some(Self::MediumRaw),
            3 => Some(Self::Unicode),
            4 => Some(Self::Off),
            _ => None,
        }
    }
}

/// Per-VC keyboard state (Linux `struct kbd_struct`).
#[derive(Clone, Copy)]
struct KbdStruct {
    lockstate: u8,
    slockstate: u8,
    ledmode: u8,
    ledflagstate: u8,
    default_ledflagstate: u8,
    kbdmode: KbdMode,
}

impl KbdStruct {
    const fn new() -> Self {
        Self {
            lockstate: 0,
            slockstate: 0,
            ledmode: LED_SHOW_FLAGS,
            ledflagstate: 0,
            default_ledflagstate: 0,
            kbdmode: KbdMode::Unicode, // Linux default_utf8 = 1
        }
    }

    #[inline]
    fn led(&self, bit: u8) -> bool {
        (self.ledflagstate & (1 << bit)) != 0
    }

    #[inline]
    fn set_led(&mut self, bit: u8) {
        self.ledflagstate |= 1 << bit;
    }

    #[inline]
    fn clr_led(&mut self, bit: u8) {
        self.ledflagstate &= !(1 << bit);
    }

    #[inline]
    fn chg_led(&mut self, bit: u8) {
        self.ledflagstate ^= 1 << bit;
    }
}

/// Lock-free per-VC keyboard mode flags (`VC_APPLIC`, `VC_CKMODE`, `VC_REPEAT`,
/// `VC_CRLF`, `VC_META`) so `parse.rs` can update them under `Vc.draw` without
/// ever nesting `KBD` inside `Vc.draw`.
static KBD_MODEFLAGS: [AtomicU8; MAX_NR_CONSOLES] =
    [const { AtomicU8::new(KBD_DEFMODE) }; MAX_NR_CONSOLES];

#[inline]
pub fn get_kbd_mode_bit(vc_idx: usize, bit: u8) -> bool {
    if vc_idx >= MAX_NR_CONSOLES {
        return false;
    }
    (KBD_MODEFLAGS[vc_idx].load(Ordering::Acquire) & (1 << bit)) != 0
}

#[inline]
pub fn set_kbd_mode_bit(vc_idx: usize, bit: u8) {
    if vc_idx < MAX_NR_CONSOLES {
        KBD_MODEFLAGS[vc_idx].fetch_or(1 << bit, Ordering::AcqRel);
    }
}

#[inline]
pub fn clr_kbd_mode_bit(vc_idx: usize, bit: u8) {
    if vc_idx < MAX_NR_CONSOLES {
        KBD_MODEFLAGS[vc_idx].fetch_and(!(1 << bit), Ordering::AcqRel);
    }
}

// =============================================================================
// Global Keyboard State (`KBD: IrqSpinlock<KbdState>`)
// =============================================================================

struct KbdState {
    table: [KbdStruct; MAX_NR_CONSOLES],
    key_down: Bitmap<KEY_WORDS>,
    shift_down: [u8; NR_SHIFT],
    shift_state: u8,
    diacr: u32,
    dead_key_next: bool,
    npadch_active: bool,
    npadch_value: u32,
    ledioctl: u8,
    /// Last LED bitmask actually pushed to hardware (`u32::MAX` = force sync).
    hw_ledstate: u32,
    vt_switch_led_sync: bool,
    keymaps: KeymapState,
    spawn_pid: Option<Arc<Pid>>,
    spawn_sig: u32,
}

impl KbdState {
    const fn new() -> Self {
        Self {
            table: [KbdStruct::new(); MAX_NR_CONSOLES],
            key_down: Bitmap::new(),
            shift_down: [0; NR_SHIFT],
            shift_state: 0,
            diacr: 0,
            dead_key_next: false,
            npadch_active: false,
            npadch_value: 0,
            ledioctl: 0,
            hw_ledstate: u32::MAX,
            vt_switch_led_sync: false,
            keymaps: KeymapState::new(),
            spawn_pid: None,
            spawn_sig: 0,
        }
    }

    #[inline]
    fn get_fg_leds(&self, fg: usize) -> u8 {
        let kb = &self.table[fg.min(MAX_NR_CONSOLES - 1)];
        if kb.ledmode == LED_SHOW_IOCTL {
            self.ledioctl
        } else {
            kb.ledflagstate
        }
    }

    /// Recompute `shift_down[]` and `shift_state` from `key_down[]`
    /// (Linux `do_compute_shiftstate`).
    fn do_compute_shiftstate(&mut self) {
        self.shift_state = 0;
        self.shift_down = [0; NR_SHIFT];
        let Some(plain) = self.keymaps.map(0) else {
            return;
        };
        let limit = NR_KEYS.min(KEY_MAX + 1);
        for (k, &entry) in plain.iter().enumerate().take(limit) {
            if !self.key_down.test(k) {
                continue;
            }
            let sym = u_xor(entry);
            let ty = ktyp(sym);
            if ty != KT_SHIFT && ty != KT_SLOCK {
                continue;
            }
            let mut val = usize::from(kval(sym));
            if val == KG_CAPSSHIFT {
                val = KG_SHIFT;
            }
            if val < NR_SHIFT {
                self.shift_down[val] = self.shift_down[val].saturating_add(1);
                if val < 8 {
                    self.shift_state |= 1u8 << val;
                }
            }
        }
    }
}

/// Leaf IRQ spinlock protecting keyboard translation state and keymaps.
static KBD: IrqSpinlock<KbdState> = IrqSpinlock::new(KbdState::new());

/// Connected keyboard handles (guarded by sleeping `Mutex`; ordered below `INPUT_MUTEX`).
static KBD_HANDLES: Mutex<Vec<Arc<InputHandle>>> = Mutex::new(Vec::new());

/// Deferred LED propagation work item on `SYSTEM_WQ`.
static KBD_LED_WORK: spin::Once<Arc<IrqSpinlock<Work>>> = spin::Once::new();

/// Deferred `K_SPAWNCONSOLE` signal delivery work item on `SYSTEM_WQ`.
static SPAWN_CON_WORK: spin::Once<Arc<IrqSpinlock<Work>>> = spin::Once::new();

/// Delayed auto-stop work item for `KDMKTONE` (Linux `kd_mksound_timer`).
static KBD_NOSOUND_WORK: spin::Once<Arc<IrqSpinlock<DelayedWork>>> = spin::Once::new();
/// Generation counter bumped on every `kd_mksound` call so an already-running
/// `kd_nosound_work` cannot silence a newer tone.
static KBD_SOUND_GEN: AtomicU64 = AtomicU64::new(0);
static KBD_NOSOUND_GEN: AtomicU64 = AtomicU64::new(0);

/// True once `kbd_init()` has completed.
static KBD_READY: AtomicBool = AtomicBool::new(false);

fn kd_sound_dispatch(hz: u32) {
    let handles: Vec<Arc<InputHandle>> = KBD_HANDLES.lock().clone();
    for h in &handles {
        let (has_snd, has_tone, has_bell) = {
            let st = h.dev.event_lock.lock();
            (
                st.caps.evbit.test(usize::from(EV_SND)),
                st.caps.sndbit.test(usize::from(SND_TONE)),
                st.caps.sndbit.test(usize::from(SND_BELL)),
            )
        };
        if !has_snd {
            continue;
        }
        if has_tone {
            input_inject_event(h, EV_SND, SND_TONE, hz as i32);
            if hz != 0 {
                continue;
            }
        }
        if has_bell {
            input_inject_event(h, EV_SND, SND_BELL, i32::from(hz != 0));
        }
    }
}

fn kd_nosound_work() {
    let target = KBD_NOSOUND_GEN.load(Ordering::Acquire);
    if KBD_SOUND_GEN.load(Ordering::Acquire) == target {
        kd_sound_dispatch(0);
    }
}

/// Emit a tone (`hz` Hz) or silence (`hz == 0`) on all `EV_SND`-capable input
/// devices, scheduling automatic shutoff after `duration_ms` when both are non-zero
/// (Linux `kd_mksound`).
pub fn kd_mksound(hz: u32, duration_ms: u32) {
    let sound_gen = KBD_SOUND_GEN.fetch_add(1, Ordering::AcqRel).wrapping_add(1);
    if let Some(dw) = KBD_NOSOUND_WORK.get() {
        SYSTEM_WQ.cancel_delayed_work(dw);
    }
    kd_sound_dispatch(hz);
    if hz != 0
        && duration_ms != 0
        && let Some(dw) = KBD_NOSOUND_WORK.get()
    {
        KBD_NOSOUND_GEN.store(sound_gen, Ordering::Release);
        let ticks = crate::task::percpu::ms_to_ticks(u64::from(duration_ms)).max(1);
        SYSTEM_WQ.mod_delayed_work(dw, ticks);
    }
}

fn schedule_led_work() {
    if let Some(w) = KBD_LED_WORK.get() {
        SYSTEM_WQ.queue_work(Arc::clone(w));
    }
}

fn schedule_spawn_work() {
    if let Some(w) = SPAWN_CON_WORK.get() {
        SYSTEM_WQ.queue_work(Arc::clone(w));
    }
}

/// Broadcast LED state to one connected keyboard handle (thread context).
fn update_handle_leds(handle: &InputHandle, leds: u8) {
    let has_led = handle
        .dev
        .event_lock
        .lock()
        .caps
        .evbit
        .test(usize::from(EV_LED));
    if !has_led {
        return;
    }
    input_inject_event(handle, EV_LED, LED_SCROLLL, i32::from((leds & 1) != 0));
    input_inject_event(handle, EV_LED, LED_NUML, i32::from((leds & 2) != 0));
    input_inject_event(handle, EV_LED, LED_CAPSL, i32::from((leds & 4) != 0));
    input_inject_event(handle, EV_SYN, SYN_REPORT, 0);
}

/// Workqueue callback propagating LED changes to all connected keyboards (Linux `kbd_bh`).
fn kbd_led_work() {
    let leds_to_send = {
        let mut st = KBD.lock();
        let fg = FG_CONSOLE.load(Ordering::Acquire).min(MAX_NR_CONSOLES - 1);
        let leds = u32::from(st.get_fg_leds(fg)) | (u32::from(st.table[fg].lockstate) << 8);
        if st.vt_switch_led_sync {
            st.hw_ledstate = !leds;
            st.vt_switch_led_sync = false;
        }
        (leds != st.hw_ledstate).then(|| {
            st.hw_ledstate = leds;
            (leds & 0xff) as u8
        })
    };
    let Some(leds) = leds_to_send else {
        return;
    };
    let handles: Vec<Arc<InputHandle>> = KBD_HANDLES.lock().clone();
    for h in &handles {
        update_handle_leds(h, leds);
    }
}

/// Workqueue callback delivering `KDSIGACCEPT` signal for `K_SPAWNCONSOLE`.
fn spawn_con_work() {
    let (pid, sig) = {
        let st = KBD.lock();
        (st.spawn_pid.clone(), st.spawn_sig)
    };
    if let Some(p) = pid
        && let Some(ksig) = Signal::new(sig)
        && kill_pid_info_type(
            &p,
            Ok(Some(ksig)),
            SendInfo::Kernel,
            PidType::Tgid,
            |_, _| Ok(()),
        )
        .is_err()
    {
        let old = KBD.lock().spawn_pid.take();
        drop(old);
    }
}

// =============================================================================
// Stack output buffer & deferred actions (zero alloc under `KBD.lock()`)
// =============================================================================

const OUT_BUF_CAP: usize = 512;

struct OutBuf {
    buf: [u8; OUT_BUF_CAP],
    len: usize,
}

impl OutBuf {
    const fn new() -> Self {
        Self {
            buf: [0; OUT_BUF_CAP],
            len: 0,
        }
    }

    #[inline]
    fn push(&mut self, b: u8) {
        if self.len < OUT_BUF_CAP {
            self.buf[self.len] = b;
            self.len += 1;
        }
    }

    #[inline]
    fn push_slice(&mut self, s: &[u8]) {
        let avail = OUT_BUF_CAP - self.len;
        let n = s.len().min(avail);
        self.buf[self.len..self.len + n].copy_from_slice(&s[..n]);
        self.len += n;
    }

    #[inline]
    fn as_slice(&self) -> &[u8] {
        &self.buf[..self.len]
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.len == 0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VtSwitchReq {
    None,
    To(usize),
    Last,
    Dec,
    Inc,
}

struct KbdActions {
    fg: usize,
    out: OutBuf,
    vt_switch: VtSwitchReq,
    trigger_cad: bool,
    trigger_leds: bool,
    trigger_spawn: bool,
}

impl KbdActions {
    const fn new(fg: usize) -> Self {
        Self {
            fg,
            out: OutBuf::new(),
            vt_switch: VtSwitchReq::None,
            trigger_cad: false,
            trigger_leds: false,
            trigger_spawn: false,
        }
    }
}

// =============================================================================
// UTF-8, diacritics, and raw-mode emulation
// =============================================================================

fn to_utf8(out: &mut OutBuf, c: u32) {
    if c < 0x80 {
        out.push(c as u8);
    } else if c < 0x800 {
        out.push(0xc0 | ((c >> 6) as u8));
        out.push(0x80 | ((c & 0x3f) as u8));
    } else if c < 0x10000 {
        if (0xd800..0xe000).contains(&c) || c == 0xffff {
            return;
        }
        out.push(0xe0 | ((c >> 12) as u8));
        out.push(0x80 | (((c >> 6) & 0x3f) as u8));
        out.push(0x80 | ((c & 0x3f) as u8));
    } else if c < 0x110000 {
        out.push(0xf0 | ((c >> 18) as u8));
        out.push(0x80 | (((c >> 12) & 0x3f) as u8));
        out.push(0x80 | (((c >> 6) & 0x3f) as u8));
        out.push(0x80 | ((c & 0x3f) as u8));
    }
}

fn put_queue_utf8(kbdmode: KbdMode, out: &mut OutBuf, value: u32) {
    if kbdmode == KbdMode::Unicode {
        to_utf8(out, value);
    } else if let Some(b) = conv_uni_to_8bit(value) {
        out.push(b);
    }
}

fn applkey(out: &mut OutBuf, key: u8, app_mode: bool) {
    out.push(0x1b);
    out.push(if app_mode { b'O' } else { b'[' });
    out.push(key);
}

#[cfg(target_arch = "x86_64")]
#[rustfmt::skip]
static X86_KEYCODES: [u16; 256] = [
      0,  1,  2,  3,  4,  5,  6,  7,  8,  9, 10, 11, 12, 13, 14, 15,
     16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31,
     32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47,
     48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63,
     64, 65, 66, 67, 68, 69, 70, 71, 72, 73, 74, 75, 76, 77, 78, 79,
     80, 81, 82, 83, 84,118, 86, 87, 88,115,120,119,121,112,123, 92,
    284,285,309,  0,312, 91,327,328,329,331,333,335,336,337,338,339,
    367,288,302,304,350, 89,334,326,267,126,268,269,125,347,348,349,
    360,261,262,263,268,376,100,101,321,316,373,286,289,102,351,355,
    103,104,105,275,287,279,258,106,274,107,294,364,358,363,362,361,
    291,108,381,281,290,272,292,305,280, 99,112,257,306,359,113,114,
    264,117,271,374,379,265,266, 93, 94, 95, 85,259,375,260, 90,116,
    377,109,111,277,278,282,283,295,296,297,299,300,301,293,303,307,
    308,310,313,314,315,317,318,319,320,357,322,323,324,325,276,330,
    332,340,365,342,343,344,345,346,356,270,341,368,369,370,371,372,
      0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,
];

#[cfg(target_arch = "x86_64")]
fn emulate_raw(st: &KbdState, out: &mut OutBuf, keycode: u16, up_flag: u8) {
    match keycode {
        KEY_PAUSE => {
            out.push(0xe1);
            out.push(0x1d | up_flag);
            out.push(0x45 | up_flag);
        }
        KEY_HANGEUL => {
            if up_flag == 0 {
                out.push(0xf2);
            }
        }
        KEY_HANJA => {
            if up_flag == 0 {
                out.push(0xf1);
            }
        }
        KEY_SYSRQ => {
            if st.key_down.test(usize::from(KEY_LEFTALT))
                || st.key_down.test(usize::from(KEY_RIGHTALT))
            {
                out.push(0x54 | up_flag);
            } else {
                out.push(0xe0);
                out.push(0x2a | up_flag);
                out.push(0xe0);
                out.push(0x37 | up_flag);
            }
        }
        _ => {
            if keycode > 255 {
                return;
            }
            let code = X86_KEYCODES[usize::from(keycode)];
            if code == 0 {
                return;
            }
            if (code & 0x100) != 0 {
                out.push(0xe0);
            }
            out.push(((code & 0x7f) as u8) | up_flag);
        }
    }
}

#[cfg(not(target_arch = "x86_64"))]
fn emulate_raw(_st: &KbdState, out: &mut OutBuf, keycode: u16, up_flag: u8) {
    if keycode <= 127 {
        out.push((keycode as u8) | up_flag);
    }
}

struct KbdHandlePriv {
    hw_raw: bool,
}

fn kbd_is_hw_raw(dev: &InputDev) -> bool {
    let st = dev.event_lock.lock();
    if !st.caps.evbit.test(usize::from(EV_MSC)) || !st.caps.mscbit.test(usize::from(MSC_RAW)) {
        return false;
    }
    dev.id.bustype == BUS_I8042 && dev.id.vendor == 0x0001 && dev.id.product == 0x0001
}

// =============================================================================
// Keysym handlers (matching Linux `drivers/tty/vt/keyboard.c`)
// =============================================================================

fn handle_diacr(st: &mut KbdState, actions: &mut KbdActions, ch: u32) -> u32 {
    let d = st.diacr;
    st.diacr = 0;

    if (d & !0xff) == BRL_UC_ROW {
        if (ch & !0xff) == BRL_UC_ROW {
            return d | ch;
        }
    } else if let Some(res) = st.keymaps.lookup_accent(d, ch) {
        return res;
    }

    if ch == u32::from(b' ') || ch == BRL_UC_ROW || ch == d {
        return d;
    }

    let kbdmode = st.table[actions.fg].kbdmode;
    put_queue_utf8(kbdmode, &mut actions.out, d);
    ch
}

fn k_unicode(st: &mut KbdState, actions: &mut KbdActions, mut value: u32, up: bool) {
    if up {
        return;
    }
    if st.diacr != 0 {
        value = handle_diacr(st, actions, value);
    }
    if st.dead_key_next {
        st.dead_key_next = false;
        st.diacr = value;
        return;
    }
    let kbdmode = st.table[actions.fg].kbdmode;
    put_queue_utf8(kbdmode, &mut actions.out, value);
}

fn k_deadunicode(st: &mut KbdState, actions: &mut KbdActions, value: u32, up: bool) {
    if up {
        return;
    }
    st.diacr = if st.diacr != 0 {
        handle_diacr(st, actions, value)
    } else {
        value
    };
}

fn k_dead(st: &mut KbdState, actions: &mut KbdActions, value: u8, up: bool) {
    const RET_DIACR: [u8; 27] = *b"`'^~\",_U.*=cki#o!?+-)(:n;$@";
    if let Some(&ch) = RET_DIACR.get(usize::from(value)) {
        k_deadunicode(st, actions, u32::from(ch), up);
    }
}

fn k_fn(st: &KbdState, actions: &mut KbdActions, value: u8, up: bool) {
    if up {
        return;
    }
    if let Some(s) = st.keymaps.func(usize::from(value)) {
        actions.out.push_slice(s);
    }
}

fn csi_modifier_param(shift_state: u8) -> u8 {
    let mut m = 1u8;
    if (shift_state & (1 << KG_SHIFT)) != 0 {
        m += 1;
    }
    if (shift_state & (1 << KG_ALT)) != 0 {
        m += 2;
    }
    if (shift_state & (1 << KG_CTRL)) != 0 {
        m += 4;
    }
    m
}

fn k_cur(st: &KbdState, actions: &mut KbdActions, value: u8, up: bool) {
    const CUR_CHARS: [u8; 4] = *b"BDCA";
    if up || usize::from(value) >= CUR_CHARS.len() {
        return;
    }
    let ch = CUR_CHARS[usize::from(value)];
    let m = csi_modifier_param(st.shift_state);
    if m > 1 {
        actions
            .out
            .push_slice(&[0x1b, b'[', b'1', b';', b'0' + m, ch]);
    } else {
        let ckmode = get_kbd_mode_bit(actions.fg, VC_CKMODE);
        applkey(&mut actions.out, ch, ckmode);
    }
}

fn k_csi(st: &KbdState, actions: &mut KbdActions, value: u8, up: bool) {
    if up {
        return;
    }
    let m = csi_modifier_param(st.shift_state);
    actions.out.push(0x1b);
    actions.out.push(b'[');
    if value >= 10 {
        actions.out.push(b'0' + (value / 10));
    }
    actions.out.push(b'0' + (value % 10));
    if m > 1 {
        actions.out.push(b';');
        actions.out.push(b'0' + m);
    }
    actions.out.push(b'~');
}

fn k_pad(st: &KbdState, actions: &mut KbdActions, value: u8, up: bool) {
    const PAD_CHARS: &[u8; 20] = b"0123456789+-*/\r,.?()";
    const APP_MAP: &[u8; 20] = b"pqrstuvwxylSRQMnnmPQ";
    if up || usize::from(value) >= PAD_CHARS.len() {
        return;
    }
    let applic = get_kbd_mode_bit(actions.fg, VC_APPLIC);
    if applic && st.shift_down[KG_SHIFT] == 0 {
        applkey(&mut actions.out, APP_MAP[usize::from(value)], true);
        return;
    }
    if !st.table[actions.fg].led(VC_NUMLOCK) {
        match value {
            15 | 16 => {
                k_fn(st, actions, K_REMOVE, false);
                return;
            }
            0 => {
                k_fn(st, actions, K_INSERT, false);
                return;
            }
            1 => {
                k_fn(st, actions, K_SELECT, false);
                return;
            }
            2 => {
                k_cur(st, actions, 0, false);
                return;
            }
            3 => {
                k_fn(st, actions, K_PGDN, false);
                return;
            }
            4 => {
                k_cur(st, actions, 1, false);
                return;
            }
            6 => {
                k_cur(st, actions, 2, false);
                return;
            }
            7 => {
                k_fn(st, actions, K_FIND, false);
                return;
            }
            8 => {
                k_cur(st, actions, 3, false);
                return;
            }
            9 => {
                k_fn(st, actions, K_PGUP, false);
                return;
            }
            5 => {
                applkey(&mut actions.out, b'G', applic);
                return;
            }
            _ => {}
        }
    }
    actions.out.push(PAD_CHARS[usize::from(value)]);
    if value == 14 && get_kbd_mode_bit(actions.fg, VC_CRLF) {
        actions.out.push(b'\n');
    }
}

fn k_shift(st: &mut KbdState, actions: &mut KbdActions, value: u8, up: bool, rep: bool) {
    if rep {
        return;
    }
    let old_state = st.shift_state;
    let mut val = usize::from(value);
    if val == KG_CAPSSHIFT {
        val = KG_SHIFT;
        if !up {
            st.table[actions.fg].clr_led(VC_CAPSLOCK);
            actions.trigger_leds = true;
        }
    }
    if val >= NR_SHIFT {
        return;
    }
    if up {
        st.shift_down[val] = st.shift_down[val].saturating_sub(1);
    } else {
        st.shift_down[val] = st.shift_down[val].saturating_add(1);
    }
    if val < 8 {
        if st.shift_down[val] != 0 {
            st.shift_state |= 1u8 << val;
        } else {
            st.shift_state &= !(1u8 << val);
        }
    }
    if up && st.shift_state != old_state && st.npadch_active {
        let mode = st.table[actions.fg].kbdmode;
        if mode == KbdMode::Unicode {
            to_utf8(&mut actions.out, st.npadch_value);
        } else {
            actions.out.push((st.npadch_value & 0xff) as u8);
        }
        st.npadch_active = false;
    }
}

fn k_meta(actions: &mut KbdActions, value: u8, up: bool) {
    if up {
        return;
    }
    if get_kbd_mode_bit(actions.fg, VC_META) {
        actions.out.push(0x1b);
        actions.out.push(value);
    } else {
        actions.out.push(value | 0x80);
    }
}

fn k_ascii(st: &mut KbdState, mut value: u8, up: bool) {
    if up {
        return;
    }
    let base = if value < 10 {
        10u32
    } else {
        value -= 10;
        16u32
    };
    if !st.npadch_active {
        st.npadch_value = 0;
        st.npadch_active = true;
    }
    st.npadch_value = st
        .npadch_value
        .wrapping_mul(base)
        .wrapping_add(u32::from(value));
}

fn k_spec(st: &mut KbdState, actions: &mut KbdActions, value: u8, up: bool, rep: bool) {
    if up {
        return;
    }
    let mode = st.table[actions.fg].kbdmode;
    if matches!(mode, KbdMode::Raw | KbdMode::MediumRaw | KbdMode::Off) && value != 15 {
        return;
    }
    match value {
        0 => st.do_compute_shiftstate(), // K_HOLE / fn_null
        1 => {
            // K_ENTER
            if st.diacr != 0 {
                put_queue_utf8(mode, &mut actions.out, st.diacr);
                st.diacr = 0;
            }
            actions.out.push(b'\r');
            if get_kbd_mode_bit(actions.fg, VC_CRLF) {
                actions.out.push(b'\n');
            }
        }
        6 => actions.vt_switch = VtSwitchReq::Last, // K_CONS (lastcons)
        7 => {
            // K_CAPS
            if !rep {
                st.table[actions.fg].chg_led(VC_CAPSLOCK);
                actions.trigger_leds = true;
            }
        }
        8 => {
            // K_NUM
            if get_kbd_mode_bit(actions.fg, VC_APPLIC) {
                applkey(&mut actions.out, b'P', true);
            } else if !rep {
                st.table[actions.fg].chg_led(VC_NUMLOCK);
                actions.trigger_leds = true;
            }
        }
        9 => {
            // K_HOLD (ScrollLock)
            if !rep {
                st.table[actions.fg].chg_led(VC_SCROLLOCK);
                actions.trigger_leds = true;
            }
        }
        12 => actions.trigger_cad = true, // K_BOOT (Ctrl-Alt-Del)
        13 => {
            // K_CAPSON
            if !rep {
                st.table[actions.fg].set_led(VC_CAPSLOCK);
                actions.trigger_leds = true;
            }
        }
        14 => st.dead_key_next = true,              // K_COMPOSE
        16 => actions.vt_switch = VtSwitchReq::Dec, // K_DECRCONSOLE
        17 => actions.vt_switch = VtSwitchReq::Inc, // K_INCRCONSOLE
        18 => actions.trigger_spawn = true,         // K_SPAWNCONSOLE
        19 => {
            // K_BARENUMLOCK
            if !rep {
                st.table[actions.fg].chg_led(VC_NUMLOCK);
                actions.trigger_leds = true;
            }
        }
        _ => {}
    }
}

/// Core keycode translation under `KBD.lock()` (Linux `kbd_keycode`).
fn kbd_keycode_locked(
    st: &mut KbdState,
    actions: &mut KbdActions,
    keycode: u16,
    down: i32,
    hw_raw: bool,
) {
    let fg = actions.fg;
    let rep = down == 2;
    let up = down == 0;
    let up_flag: u8 = if up { 0x80 } else { 0 };

    let mut raw_mode = st.table[fg].kbdmode == KbdMode::Raw;
    if raw_mode && !hw_raw {
        emulate_raw(st, &mut actions.out, keycode, up_flag);
    }

    if st.table[fg].kbdmode == KbdMode::MediumRaw {
        if keycode < 128 {
            actions.out.push((keycode as u8) | up_flag);
        } else {
            actions.out.push(up_flag);
            actions.out.push(((keycode >> 7) as u8) | 0x80);
            actions.out.push((keycode as u8) | 0x80);
        }
        raw_mode = true;
    }

    st.key_down.change(usize::from(keycode), down != 0);

    if rep && !get_kbd_mode_bit(fg, VC_REPEAT) {
        return;
    }

    let shift_final =
        usize::from((st.shift_state | st.table[fg].slockstate) ^ st.table[fg].lockstate);
    let mut map_idx = shift_final;

    // Fallback to plain map for modifier-aware KT_CUR/KT_CSI entries (Linux).
    if shift_final != 0 && usize::from(keycode) < NR_KEYS {
        let missing_or_hole = st
            .keymaps
            .map(shift_final)
            .is_none_or(|m| m[usize::from(keycode)] == u_xor(K_HOLE));
        if missing_or_hole && let Some(plain) = st.keymaps.map(0) {
            let plain_sym = plain[usize::from(keycode)];
            let ty = ktyp(plain_sym);
            if ty >= 0xf0 && (ty - 0xf0 == KT_CUR || ty - 0xf0 == KT_CSI) {
                map_idx = 0;
            }
        }
    }

    let Some(map) = st.keymaps.map(map_idx) else {
        st.do_compute_shiftstate();
        st.table[fg].slockstate = 0;
        return;
    };

    let mut keysym = if usize::from(keycode) < NR_KEYS {
        map[usize::from(keycode)]
    } else if (KEY_BRL_DOT1..=KEY_BRL_DOT8).contains(&keycode) {
        u_xor(ksym(KT_BRL, (keycode - KEY_BRL_DOT1 + 1) as u8))
    } else {
        return;
    };

    let mut ty = ktyp(keysym);
    if ty < 0xf0 {
        if !up && !raw_mode && st.table[fg].kbdmode != KbdMode::Off {
            k_unicode(st, actions, u32::from(keysym), false);
        }
        return;
    }
    ty -= 0xf0;

    if ty == KT_LETTER {
        ty = KT_LATIN;
        if st.table[fg].led(VC_CAPSLOCK)
            && let Some(alt_map) = st.keymaps.map(shift_final ^ (1 << KG_SHIFT))
        {
            keysym = alt_map[usize::from(keycode)];
        }
    }

    if (raw_mode || st.table[fg].kbdmode == KbdMode::Off) && ty != KT_SPEC && ty != KT_SHIFT {
        return;
    }

    let val = kval(keysym);
    match ty {
        KT_LATIN => {
            let uc = conv_8bit_to_uni(val);
            k_unicode(st, actions, uc, up);
        }
        KT_FN => k_fn(st, actions, val, up),
        KT_SPEC => k_spec(st, actions, val, up, rep),
        KT_PAD => k_pad(st, actions, val, up),
        KT_DEAD => k_dead(st, actions, val, up),
        KT_CONS => {
            if !up {
                actions.vt_switch = VtSwitchReq::To(usize::from(val));
            }
        }
        KT_CUR => k_cur(st, actions, val, up),
        KT_SHIFT => k_shift(st, actions, val, up, rep),
        KT_META => k_meta(actions, val, up),
        KT_ASCII => k_ascii(st, val, up),
        KT_LOCK => {
            if !up && !rep && val < 8 {
                st.table[fg].lockstate ^= 1u8 << val;
                actions.trigger_leds = true;
            }
        }
        KT_SLOCK => {
            k_shift(st, actions, val, up, rep);
            if !up && !rep && val < 8 {
                st.table[fg].slockstate ^= 1u8 << val;
                let idx = usize::from(st.table[fg].lockstate ^ st.table[fg].slockstate);
                if st.keymaps.map(idx).is_none() {
                    st.table[fg].slockstate = 0;
                    st.table[fg].slockstate ^= 1u8 << val;
                }
            }
        }
        KT_DEAD2 => k_deadunicode(st, actions, u32::from(val), up),
        KT_BRL => {
            if st.table[fg].kbdmode == KbdMode::Unicode && val == 0 {
                k_unicode(st, actions, BRL_UC_ROW, up);
            }
        }
        KT_CSI => k_csi(st, actions, val, up),
        _ => {}
    }

    if ty != KT_SLOCK {
        st.table[fg].slockstate = 0;
    }
}

// =============================================================================
// InputHandler implementation (`KBD_HANDLER`)
// =============================================================================

struct KbdInputHandler;

impl InputHandler for KbdInputHandler {
    fn name(&self) -> &'static str {
        "kbd"
    }

    fn match_dev(&self, dev: &InputDev) -> bool {
        let st = dev.event_lock.lock();
        if st.caps.evbit.test(usize::from(EV_SND)) {
            return true;
        }
        if st.caps.evbit.test(usize::from(EV_KEY)) {
            if st.caps.keybit.any_in_range(0, usize::from(BTN_MISC)) {
                return true;
            }
            if st
                .caps
                .keybit
                .any_in_range(usize::from(KEY_BRL_DOT1), usize::from(KEY_BRL_DOT10) + 1)
            {
                return true;
            }
        }
        false
    }

    fn connect(&self, dev: &Arc<InputDev>) -> Result<Arc<InputHandle>, KernelError> {
        let priv_data: Arc<dyn core::any::Any + Send + Sync> = try_arc(KbdHandlePriv {
            hw_raw: kbd_is_hw_raw(dev),
        })?;
        let handle = InputHandle::new(Arc::clone(dev), &KBD_HANDLER, priv_data)?;
        input_register_handle(&handle)?;
        if let Err(e) = input_open_device(&handle) {
            input_unregister_handle(&handle);
            return Err(e);
        }
        {
            let mut list = KBD_HANDLES.lock();
            if list.try_reserve(1).is_err() {
                drop(list);
                input_close_device(&handle);
                input_unregister_handle(&handle);
                return Err(KernelError::OutOfMemory);
            }
            list.push(Arc::clone(&handle));
        }
        // Sync current LED state to newly attached keyboard (Linux `kbd_start`).
        let leds = {
            let st = KBD.lock();
            (st.hw_ledstate != u32::MAX).then_some((st.hw_ledstate & 0xff) as u8)
        };
        if let Some(l) = leds {
            update_handle_leds(&handle, l);
        }
        Ok(handle)
    }

    fn disconnect(&self, handle: &Arc<InputHandle>) {
        let removed = {
            let mut list = KBD_HANDLES.lock();
            list.iter()
                .position(|h| h.id == handle.id)
                .map(|pos| list.swap_remove(pos))
        };
        drop(removed);
        input_close_device(handle);
        input_unregister_handle(handle);
    }

    fn event(&self, handle: &InputHandle, event_type: u16, event_code: u16, value: i32) {
        let is_key = event_type == EV_KEY && usize::from(event_code) <= KEY_MAX;
        let is_raw = event_type == EV_MSC && event_code == MSC_RAW;
        if !is_key && !is_raw {
            return;
        }
        // `handle.dev.event_lock` is already held by the input core; never re-lock it here.
        let hw_raw = handle
            .private
            .downcast_ref::<KbdHandlePriv>()
            .is_some_and(|p| p.hw_raw);
        let fg = FG_CONSOLE.load(Ordering::Acquire).min(MAX_NR_CONSOLES - 1);
        let mut actions = KbdActions::new(fg);

        {
            let mut st = KBD.lock();
            if is_raw && hw_raw && st.table[fg].kbdmode == KbdMode::Raw {
                actions.out.push((value & 0xff) as u8);
            }
            if is_key {
                kbd_keycode_locked(&mut st, &mut actions, event_code, value, hw_raw);
            }
        }

        if !actions.out.is_empty()
            && let Some(tty) = vt_tty_ptr(actions.fg)
        {
            crate::tty::flip::receive(tty, actions.out.as_slice());
        }

        match actions.vt_switch {
            VtSwitchReq::None => {}
            VtSwitchReq::To(n) => switch::set_console(n),
            VtSwitchReq::Last => switch::set_console(switch::last_console()),
            VtSwitchReq::Dec => {
                let cur = switch::want_console_or_fg();
                let tbl = VC_TABLE.lock();
                let mut i = if cur == 0 {
                    MAX_NR_CONSOLES - 1
                } else {
                    cur - 1
                };
                while i != cur {
                    if tbl[i].is_some() {
                        break;
                    }
                    i = if i == 0 { MAX_NR_CONSOLES - 1 } else { i - 1 };
                }
                drop(tbl);
                switch::set_console(i);
            }
            VtSwitchReq::Inc => {
                let cur = switch::want_console_or_fg();
                let tbl = VC_TABLE.lock();
                let mut i = (cur + 1) % MAX_NR_CONSOLES;
                while i != cur {
                    if tbl[i].is_some() {
                        break;
                    }
                    i = (i + 1) % MAX_NR_CONSOLES;
                }
                drop(tbl);
                switch::set_console(i);
            }
        }

        if actions.trigger_cad {
            crate::power::ctrl_alt_del();
        }
        if actions.trigger_spawn {
            schedule_spawn_work();
        }
        if actions.trigger_leds {
            schedule_led_work();
        }
        switch::poke_blanked_console();
    }
}

static KBD_HANDLER: KbdInputHandler = KbdInputHandler;

// =============================================================================
// Public VT hooks & initialization
// =============================================================================

/// Initialize the VT keyboard handler and register it with the input core
/// (Linux `kbd_init`). Must be called after both `vt::con_init()` and `input::init()`.
pub fn kbd_init() {
    crate::power::init_cad();
    KBD_LED_WORK.call_once(|| arc_nofail(IrqSpinlock::new(Work::new(kbd_led_work))));
    SPAWN_CON_WORK.call_once(|| arc_nofail(IrqSpinlock::new(Work::new(spawn_con_work))));
    KBD_NOSOUND_WORK.call_once(|| arc_nofail(IrqSpinlock::new(DelayedWork::new(kd_nosound_work))));
    KBD_READY.store(true, Ordering::Release);
    if let Err(e) = input_register_handler(&KBD_HANDLER) {
        crate::printkln!("vt/kbd: failed to register input handler: {:?}", e);
    }
    schedule_led_work();
}

/// Current modifier shift state bitmask (Linux `vt_get_shift_state`, for `TIOCL_GETSHIFTSTATE`).
#[inline]
pub fn shift_state() -> u8 {
    KBD.lock().shift_state
}

/// Sync keyboard LEDs and recompute shift state on foreground VT switch
/// (Linux `vt_set_leds_compute_shiftstate`).
pub fn vt_set_leds_compute_shiftstate() {
    {
        let mut st = KBD.lock();
        st.vt_switch_led_sync = true;
        st.do_compute_shiftstate();
    }
    if KBD_READY.load(Ordering::Acquire) {
        schedule_led_work();
    }
}

/// Reset a VC's keyboard mode back to default (`K_UNICODE`, Linux `vt_reset_unicode`).
pub fn vt_reset_unicode(vc_idx: usize) {
    if vc_idx < MAX_NR_CONSOLES {
        KBD.lock().table[vc_idx].kbdmode = KbdMode::Unicode;
    }
}

/// Reset a VC's keyboard mode/lock/LED state on terminal reset (`ESC c`, Linux `vt_reset_keyboard`).
pub fn vt_reset_keyboard(vc_idx: usize) {
    if vc_idx >= MAX_NR_CONSOLES {
        return;
    }
    set_kbd_mode_bit(vc_idx, VC_REPEAT);
    clr_kbd_mode_bit(vc_idx, VC_CKMODE);
    clr_kbd_mode_bit(vc_idx, VC_APPLIC);
    clr_kbd_mode_bit(vc_idx, VC_CRLF);
    let mut st = KBD.lock();
    let kb = &mut st.table[vc_idx];
    kb.lockstate = 0;
    kb.slockstate = 0;
    kb.ledmode = LED_SHOW_FLAGS;
    kb.ledflagstate = kb.default_ledflagstate;
}

// =============================================================================
// KD* ioctl implementations (called from `vt/ioctl.rs`)
// =============================================================================

pub fn vt_do_kdgkbmode(vc_idx: usize) -> i32 {
    KBD.lock().table[vc_idx.min(MAX_NR_CONSOLES - 1)]
        .kbdmode
        .to_uapi()
}

pub fn vt_do_kdskbmode(vc_idx: usize, arg: u64) -> Result<(), KernelError> {
    let mode = KbdMode::from_uapi(arg).ok_or(KernelError::InvalidArgument)?;
    let mut st = KBD.lock();
    st.table[vc_idx.min(MAX_NR_CONSOLES - 1)].kbdmode = mode;
    if matches!(mode, KbdMode::Xlate | KbdMode::Unicode) {
        st.do_compute_shiftstate();
    }
    Ok(())
}

pub fn vt_do_kdgkbmeta(vc_idx: usize) -> i32 {
    if get_kbd_mode_bit(vc_idx, VC_META) {
        K_ESCPREFIX
    } else {
        K_METABIT
    }
}

pub fn vt_do_kdskbmeta(vc_idx: usize, arg: u64) -> Result<(), KernelError> {
    if arg == K_METABIT as u64 {
        clr_kbd_mode_bit(vc_idx, VC_META);
        Ok(())
    } else if arg == K_ESCPREFIX as u64 {
        set_kbd_mode_bit(vc_idx, VC_META);
        Ok(())
    } else {
        Err(KernelError::InvalidArgument)
    }
}

pub fn vt_do_kdgkbled(vc_idx: usize) -> u8 {
    let st = KBD.lock();
    let kb = &st.table[vc_idx.min(MAX_NR_CONSOLES - 1)];
    kb.ledflagstate | (kb.default_ledflagstate << 4)
}

pub fn vt_do_kdskbled(vc_idx: usize, arg: u64) -> Result<(), KernelError> {
    if (arg & !0x77) != 0 {
        return Err(KernelError::InvalidArgument);
    }
    {
        let mut st = KBD.lock();
        let kb = &mut st.table[vc_idx.min(MAX_NR_CONSOLES - 1)];
        kb.ledflagstate = (arg & 7) as u8;
        kb.default_ledflagstate = ((arg >> 4) & 7) as u8;
    }
    schedule_led_work();
    Ok(())
}

pub fn vt_do_kdgetled() -> u8 {
    let st = KBD.lock();
    let fg = FG_CONSOLE.load(Ordering::Acquire).min(MAX_NR_CONSOLES - 1);
    st.get_fg_leds(fg)
}

pub fn vt_do_kdsetled(vc_idx: usize, arg: u64) {
    {
        let mut st = KBD.lock();
        let idx = vc_idx.min(MAX_NR_CONSOLES - 1);
        if (arg & !7) == 0 {
            st.ledioctl = arg as u8;
            st.table[idx].ledmode = LED_SHOW_IOCTL;
        } else {
            st.table[idx].ledmode = LED_SHOW_FLAGS;
        }
    }
    schedule_led_work();
}

pub fn vt_do_kdsk_ioctl(
    vc_idx: usize,
    is_set: bool,
    arg: u64,
    perm: bool,
) -> Result<(), KernelError> {
    let kbe: KbEntry = get_user(arg)?;
    let table = usize::from(kbe.kb_table);
    let idx = usize::from(kbe.kb_index);

    if !is_set {
        let val = {
            let st = KBD.lock();
            let kbdmode = st.table[vc_idx.min(MAX_NR_CONSOLES - 1)].kbdmode;
            if let Some(m) = st.keymaps.map(table) {
                let v = u_xor(m[idx]);
                if kbdmode != KbdMode::Unicode && ktyp(v) >= NR_TYPES {
                    K_HOLE
                } else {
                    v
                }
            } else if idx != 0 {
                K_HOLE
            } else {
                K_NOSUCHMAP
            }
        };
        put_user(arg.wrapping_add(2), val)?;
        return Ok(());
    }

    if !perm || !capable(CAP_SYS_TTY_CONFIG) {
        return Err(KernelError::NotPermitted);
    }

    let val = kbe.kb_value;
    if idx == 0 && val == K_NOSUCHMAP {
        let freed = {
            let mut st = KBD.lock();
            if table != 0 {
                let was_cleared = st.keymaps.cleared_static_map[table];
                st.keymaps.cleared_static_map[table] = true;
                let dyn_old = st.keymaps.dyn_maps[table].take();
                if dyn_old.is_some() || (!was_cleared && default_static_map(table).is_some()) {
                    st.keymaps.keymap_count = st.keymaps.keymap_count.saturating_sub(1);
                }
                dyn_old
            } else {
                None
            }
        };
        drop(freed);
        return Ok(());
    }

    let kbdmode = KBD.lock().table[vc_idx.min(MAX_NR_CONSOLES - 1)].kbdmode;
    let ty = ktyp(val);
    if ty < NR_TYPES {
        if kval(val) > MAX_VALS[usize::from(ty)] {
            return Err(KernelError::InvalidArgument);
        }
    } else if kbdmode != KbdMode::Unicode {
        return Err(KernelError::InvalidArgument);
    }

    // Entry 0 only tests argument validity on PC/arm64 (Linux `vt_kdskbent`).
    if idx == 0 {
        return Ok(());
    }

    // Pre-allocate a candidate keymap outside `KBD.lock()`.
    let mut spare: Option<Box<[u16; NR_KEYS]>> = Some(try_box([u_xor(K_HOLE); NR_KEYS])?);
    let can_resource = capable(CAP_SYS_RESOURCE);
    let can_admin = capable(CAP_SYS_ADMIN);

    let res = {
        let mut st = KBD.lock();
        let existing_oldval = st.keymaps.map(table).map_or(K_HOLE, |m| u_xor(m[idx]));
        if val == existing_oldval && st.keymaps.map(table).is_some() {
            Ok(())
        } else if (existing_oldval == K_SAK || val == K_SAK) && !can_admin {
            Err(KernelError::NotPermitted)
        } else {
            if st.keymaps.dyn_maps[table].is_none() {
                if !st.keymaps.cleared_static_map[table]
                    && let Some(s) = default_static_map(table)
                {
                    let mut m = spare.take().unwrap();
                    m.copy_from_slice(s);
                    st.keymaps.dyn_maps[table] = Some(m);
                    Ok(())
                } else if st.keymaps.keymap_count >= MAX_NR_OF_USER_KEYMAPS && !can_resource {
                    Err(KernelError::NotPermitted)
                } else {
                    let mut m = spare.take().unwrap();
                    m[0] = u_xor(K_ALLOCATED);
                    st.keymaps.dyn_maps[table] = Some(m);
                    st.keymaps.cleared_static_map[table] = false;
                    st.keymaps.keymap_count += 1;
                    Ok(())
                }
            } else {
                Ok(())
            }
            .and_then(|()| {
                let Some(ref mut m) = st.keymaps.dyn_maps[table] else {
                    return Err(KernelError::InvalidArgument);
                };
                let oldval = u_xor(m[idx]);
                m[idx] = u_xor(val);
                if table == 0 && (ktyp(oldval) == KT_SHIFT || ktyp(val) == KT_SHIFT) {
                    st.do_compute_shiftstate();
                }
                Ok(())
            })
        }
    };
    drop(spare);
    res
}

pub fn vt_do_kdgkb_ioctl(is_set: bool, arg: u64, perm: bool) -> Result<(), KernelError> {
    let kb_func: u8 = get_user(arg)?;
    let func_idx = usize::from(kb_func);
    let str_ptr = arg.wrapping_add(1);

    if !is_set {
        let mut buf = [0u8; 512];
        let copy_len = {
            let st = KBD.lock();
            if let Some(s) = st.keymaps.func(func_idx) {
                if s.len() >= buf.len() {
                    return Err(KernelError::NoSpace);
                }
                buf[..s.len()].copy_from_slice(s);
                buf[s.len()] = 0;
                s.len() + 1
            } else {
                buf[0] = 0;
                1
            }
        };
        copy_to_user(str_ptr, &buf[..copy_len])?;
        return Ok(());
    }

    if !perm || !capable(CAP_SYS_TTY_CONFIG) {
        return Err(KernelError::NotPermitted);
    }
    let s = match strncpy_from_user(str_ptr, 511) {
        Ok(v) => v,
        Err(crate::uaccess::UaccessError::TooLong) => return Err(KernelError::InvalidArgument),
        Err(_) => return Err(KernelError::BadAddress),
    };
    let old = {
        let mut st = KBD.lock();
        st.keymaps.dyn_funcs[func_idx].replace(s)
    };
    drop(old);
    Ok(())
}

pub fn vt_do_diacrit(is_set: bool, is_uc: bool, arg: u64, perm: bool) -> Result<(), KernelError> {
    let arr_ptr = arg.wrapping_add(4);
    if !is_set {
        if is_uc {
            let mut tmp = try_box([KbDiacrUc::default(); MAX_DIACR])?;
            let cnt = {
                let st = KBD.lock();
                let n = st.keymaps.accent_cnt.min(MAX_DIACR);
                tmp[..n].copy_from_slice(&st.keymaps.accents[..n]);
                n
            };
            put_user(arg, cnt as u32)?;
            if cnt > 0 {
                // SAFETY: `KbDiacrUc` is `#[repr(C)]` POD with no padding and `cnt <= MAX_DIACR`.
                let bytes = unsafe {
                    core::slice::from_raw_parts(
                        tmp.as_ptr().cast::<u8>(),
                        cnt * core::mem::size_of::<KbDiacrUc>(),
                    )
                };
                copy_to_user(arr_ptr, bytes)?;
            }
            return Ok(());
        }
        let mut tmp = try_box([KbDiacr::default(); MAX_DIACR])?;
        let cnt = {
            let st = KBD.lock();
            let n = st.keymaps.accent_cnt.min(MAX_DIACR);
            for (dst, src) in tmp.iter_mut().zip(st.keymaps.accents.iter()).take(n) {
                dst.diacr = conv_uni_to_8bit(src.diacr).unwrap_or(0xff);
                dst.base = conv_uni_to_8bit(src.base).unwrap_or(0xff);
                dst.result = conv_uni_to_8bit(src.result).unwrap_or(0xff);
            }
            n
        };
        put_user(arg, cnt as u32)?;
        if cnt > 0 {
            // SAFETY: `KbDiacr` is `#[repr(C)]` POD with no padding and `cnt <= MAX_DIACR`.
            let bytes = unsafe {
                core::slice::from_raw_parts(
                    tmp.as_ptr().cast::<u8>(),
                    cnt * core::mem::size_of::<KbDiacr>(),
                )
            };
            copy_to_user(arr_ptr, bytes)?;
        }
        return Ok(());
    }

    if !perm {
        return Err(KernelError::NotPermitted);
    }
    let ct: u32 = get_user(arg)?;
    if ct as usize >= MAX_DIACR {
        return Err(KernelError::InvalidArgument);
    }
    let ct_usize = ct as usize;

    if is_uc {
        let mut tmp = try_box([KbDiacrUc::default(); MAX_DIACR])?;
        if ct_usize > 0 {
            let byte_len = ct_usize * core::mem::size_of::<KbDiacrUc>();
            // SAFETY: `KbDiacrUc` is `#[repr(C)]` POD with no padding and `ct_usize < MAX_DIACR`.
            let bytes =
                unsafe { core::slice::from_raw_parts_mut(tmp.as_mut_ptr().cast::<u8>(), byte_len) };
            copy_from_user(bytes, arr_ptr, byte_len)?;
        }
        let mut st = KBD.lock();
        if ct_usize > 0 {
            st.keymaps.accents[..ct_usize].copy_from_slice(&tmp[..ct_usize]);
        }
        st.keymaps.accent_cnt = ct_usize;
        return Ok(());
    }

    let mut tmp = try_box([KbDiacr::default(); MAX_DIACR])?;
    if ct_usize > 0 {
        let byte_len = ct_usize * core::mem::size_of::<KbDiacr>();
        // SAFETY: `KbDiacr` is `#[repr(C)]` POD with no padding and `ct_usize < MAX_DIACR`.
        let bytes =
            unsafe { core::slice::from_raw_parts_mut(tmp.as_mut_ptr().cast::<u8>(), byte_len) };
        copy_from_user(bytes, arr_ptr, byte_len)?;
    }
    let mut st = KBD.lock();
    for (dst, src) in st.keymaps.accents.iter_mut().zip(tmp.iter()).take(ct_usize) {
        dst.diacr = conv_8bit_to_uni(src.diacr);
        dst.base = conv_8bit_to_uni(src.base);
        dst.result = conv_8bit_to_uni(src.result);
    }
    st.keymaps.accent_cnt = ct_usize;
    Ok(())
}

pub fn vt_do_kbkeycode_ioctl(is_set: bool, arg: u64, perm: bool) -> Result<(), KernelError> {
    let tmp: KbKeycode = get_user(arg)?;
    let mut ke = InputKeymapEntry {
        flags: 0,
        len: 4,
        index: 0,
        keycode: tmp.keycode,
        scancode: [0; 32],
    };
    ke.scancode[..4].copy_from_slice(&tmp.scancode.to_ne_bytes());

    let handles: Vec<Arc<InputHandle>> = KBD_HANDLES.lock().clone();
    if is_set {
        if !perm || !capable(CAP_SYS_TTY_CONFIG) {
            return Err(KernelError::NotPermitted);
        }
        let mut last_err = KernelError::NoDevice;
        for h in &handles {
            match h.dev.set_keycode(&ke) {
                Ok(()) => return Ok(()),
                Err(e) => last_err = e,
            }
        }
        return Err(last_err);
    }

    let mut last_err = KernelError::NoDevice;
    for h in &handles {
        match h.dev.get_keycode(&mut ke) {
            Ok(()) => {
                put_user(arg.wrapping_add(4), ke.keycode)?;
                return Ok(());
            }
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}

pub fn vt_do_kdkbdrep(arg: u64) -> Result<(), KernelError> {
    if !capable(CAP_SYS_TTY_CONFIG) {
        return Err(KernelError::NotPermitted);
    }
    let req: KbdRepeat = get_user(arg)?;
    let mut out = KbdRepeat::default();
    let handles: Vec<Arc<InputHandle>> = KBD_HANDLES.lock().clone();
    for h in &handles {
        let has_rep = h.dev.event_lock.lock().caps.evbit.test(usize::from(EV_REP));
        if !has_rep {
            continue;
        }
        if req.delay > 0 {
            input_inject_event(h, EV_REP, REP_DELAY as u16, req.delay);
        }
        if req.period > 0 {
            input_inject_event(h, EV_REP, REP_PERIOD as u16, req.period);
        }
        let st = h.dev.event_lock.lock();
        out.delay = st.rep[REP_DELAY] as i32;
        out.period = st.rep[REP_PERIOD] as i32;
    }
    put_user(arg, out)?;
    Ok(())
}

pub fn vt_do_kdsigaccept(arg: u64, perm: bool, pid: Option<Arc<Pid>>) -> Result<(), KernelError> {
    if !perm || !capable(CAP_KILL) {
        return Err(KernelError::NotPermitted);
    }
    if arg == 0 || arg > 64 || arg == u64::from(SIGKILL.nr()) {
        return Err(KernelError::InvalidArgument);
    }
    let old = {
        let mut st = KBD.lock();
        st.spawn_sig = arg as u32;
        core::mem::replace(&mut st.spawn_pid, pid)
    };
    drop(old);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::input::codes::{
        KEY_A, KEY_C, KEY_CAPSLOCK, KEY_DELETE, KEY_ENTER, KEY_F1, KEY_F2, KEY_LEFTALT,
        KEY_LEFTCTRL, KEY_LEFTSHIFT, KEY_UP, KEY_X,
    };

    fn press(st: &mut KbdState, code: u16, down: i32) -> KbdActions {
        let mut act = KbdActions::new(0);
        kbd_keycode_locked(st, &mut act, code, down, false);
        act
    }

    #[test]
    fn keycode_translation_basics() {
        let mut st = KbdState::new();
        assert_eq!(press(&mut st, KEY_A, 1).out.as_slice(), b"a");
        assert_eq!(press(&mut st, KEY_A, 0).out.as_slice(), b"");

        // Shift + a -> 'A'
        assert_eq!(press(&mut st, KEY_LEFTSHIFT, 1).out.as_slice(), b"");
        assert_eq!(press(&mut st, KEY_A, 1).out.as_slice(), b"A");
        press(&mut st, KEY_A, 0);
        press(&mut st, KEY_LEFTSHIFT, 0);

        // CapsLock toggle + a -> 'A'
        let caps = press(&mut st, KEY_CAPSLOCK, 1);
        assert!(caps.trigger_leds);
        assert_eq!(st.get_fg_leds(0), 4);
        press(&mut st, KEY_CAPSLOCK, 0);
        assert_eq!(press(&mut st, KEY_A, 1).out.as_slice(), b"A");
        press(&mut st, KEY_A, 0);
        press(&mut st, KEY_CAPSLOCK, 1);
        press(&mut st, KEY_CAPSLOCK, 0);
        assert_eq!(st.get_fg_leds(0), 0);

        // Ctrl+C -> 0x03
        press(&mut st, KEY_LEFTCTRL, 1);
        assert_eq!(press(&mut st, KEY_C, 1).out.as_slice(), &[0x03]);
        press(&mut st, KEY_C, 0);
        press(&mut st, KEY_LEFTCTRL, 0);

        // Alt+X -> ESC x
        press(&mut st, KEY_LEFTALT, 1);
        assert_eq!(press(&mut st, KEY_X, 1).out.as_slice(), b"\x1bx");
        press(&mut st, KEY_X, 0);
        // Alt+F2 -> switch to VC 1 (tty2)
        assert_eq!(press(&mut st, KEY_F2, 1).vt_switch, VtSwitchReq::To(1));
        press(&mut st, KEY_F2, 0);
        press(&mut st, KEY_LEFTALT, 0);

        // F1, Up, Enter
        assert_eq!(press(&mut st, KEY_F1, 1).out.as_slice(), b"\x1b[[A");
        press(&mut st, KEY_F1, 0);
        assert_eq!(press(&mut st, KEY_UP, 1).out.as_slice(), b"\x1b[A");
        press(&mut st, KEY_UP, 0);
        assert_eq!(press(&mut st, KEY_ENTER, 1).out.as_slice(), b"\r");
        press(&mut st, KEY_ENTER, 0);

        // Ctrl+Alt+Del -> trigger_cad
        press(&mut st, KEY_LEFTCTRL, 1);
        press(&mut st, KEY_LEFTALT, 1);
        assert!(press(&mut st, KEY_DELETE, 1).trigger_cad);
        press(&mut st, KEY_DELETE, 0);
        press(&mut st, KEY_LEFTALT, 0);
        press(&mut st, KEY_LEFTCTRL, 0);
    }

    #[test]
    fn raw_mediumraw_and_off_modes() {
        let mut st = KbdState::new();
        st.table[0].kbdmode = KbdMode::MediumRaw;
        assert_eq!(press(&mut st, KEY_A, 1).out.as_slice(), &[30]);
        assert_eq!(press(&mut st, KEY_A, 0).out.as_slice(), &[30 | 0x80]);

        st.table[0].kbdmode = KbdMode::Raw;
        assert_eq!(press(&mut st, KEY_A, 1).out.as_slice(), &[30]);
        assert_eq!(press(&mut st, KEY_A, 0).out.as_slice(), &[30 | 0x80]);

        st.table[0].kbdmode = KbdMode::Off;
        assert_eq!(press(&mut st, KEY_A, 1).out.as_slice(), b"");
        press(&mut st, KEY_A, 0);
    }

    #[test]
    fn diacritic_composition_utf8() {
        let mut st = KbdState::new();
        let mut act = KbdActions::new(0);
        k_dead(&mut st, &mut act, 0, false); // dead_grave '`'
        assert_eq!(act.out.as_slice(), b"");
        let act2 = press(&mut st, KEY_A, 1);
        // '`' + 'a' -> U+00E0 ('à') = 0xC3 0xA0
        assert_eq!(act2.out.as_slice(), &[0xc3, 0xa0]);
    }
}
