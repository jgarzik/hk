//! Input Core Subsystem (`kernel/input/`, Linux `drivers/input/input.c`).
//!
//! Provides:
//! - [`InputDev`]: hardware or virtual input device (capabilities, live state,
//!   software autorepeat timer, scancode->keycode table, driver event callback).
//! - [`InputHandler`] / [`InputHandle`]: kernel event consumers (`evdev` in P5,
//!   VT `keyboard` handler in P6).
//! - `/sys/class/input` class (`INPUT_CLASS`) and devtmpfs `input/` prefix.
//! - Designed cleanly so P7 loadable `.ko` input drivers (`usbhid`, `i8042`,
//!   `virtio_input`) can construct and register `InputDev`s directly.

#![allow(dead_code)]

pub mod codes;
pub mod evdev;
pub mod uinput;

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::any::Any;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use crate::base::{Class, DevNode, Device, DeviceInfo, device_create};
use crate::sync::IrqSpinlock;
use crate::sync::Mutex;
use crate::time::timer::ArcTimer;
use crate::util::error::KernelError;
use crate::util::kalloc::{try_arc, try_box};

use self::codes::{
    ABS_CNT, EV_ABS, EV_CNT, EV_KEY, EV_LED, EV_MSC, EV_REL, EV_REP, EV_SND, EV_SW, EV_SYN,
    INPUT_KEYMAP_BY_INDEX, INPUT_PROP_CNT, InputAbsInfo, InputId, InputKeymapEntry, KEY_CNT,
    KEY_MAX, LED_CNT, MSC_CNT, REL_CNT, REP_DELAY, REP_PERIOD, SND_CNT, SW_CNT, SYN_REPORT,
};

// =============================================================================
// Fixed-size u64-word bitset (Linux `unsigned long[]` bitmaps, zero alloc)
// =============================================================================

/// Fixed-size bitmap matching Linux `BITS_TO_LONGS` 64-bit little-endian layout.
#[derive(Clone, Copy)]
pub struct Bitmap<const WORDS: usize> {
    pub words: [u64; WORDS],
}

impl<const WORDS: usize> Bitmap<WORDS> {
    pub const fn new() -> Self {
        Self { words: [0; WORDS] }
    }

    pub const fn all_ones() -> Self {
        Self {
            words: [u64::MAX; WORDS],
        }
    }

    #[inline]
    pub const fn max_bits(&self) -> usize {
        WORDS * 64
    }

    #[inline]
    pub fn set(&mut self, bit: usize) {
        if bit < WORDS * 64 {
            self.words[bit / 64] |= 1u64 << (bit % 64);
        }
    }

    #[inline]
    pub fn clear(&mut self, bit: usize) {
        if bit < WORDS * 64 {
            self.words[bit / 64] &= !(1u64 << (bit % 64));
        }
    }

    #[inline]
    pub fn change(&mut self, bit: usize, val: bool) {
        if val {
            self.set(bit);
        } else {
            self.clear(bit);
        }
    }

    #[inline]
    pub fn test(&self, bit: usize) -> bool {
        if bit < WORDS * 64 {
            (self.words[bit / 64] & (1u64 << (bit % 64))) != 0
        } else {
            false
        }
    }

    /// True if any bit in `start..end` is set.
    pub fn any_in_range(&self, start: usize, end: usize) -> bool {
        let end = end.min(WORDS * 64);
        for b in start..end {
            if self.test(b) {
                return true;
            }
        }
        false
    }

    /// Copy raw little-endian bytes up to `max_bytes` (for `EVIOCGBIT`/`EVIOCGKEY` etc.).
    pub fn copy_bytes(&self, dst: &mut [u8], max_bit_cnt: usize) -> usize {
        let valid_bytes = max_bit_cnt.div_ceil(8).min(WORDS * 8);
        let n = dst.len().min(valid_bytes);
        for (i, slot) in dst.iter_mut().take(n).enumerate() {
            let w = self.words[i / 8];
            *slot = ((w >> ((i % 8) * 8)) & 0xff) as u8;
        }
        n
    }

    /// Load bitmap from little-endian byte slice (for `EVIOCSMASK`); bits beyond
    /// `src.len()*8` are cleared, matching Linux `evdev_set_mask`.
    pub fn load_bytes(&mut self, src: &[u8]) {
        self.words = [0; WORDS];
        let n = src.len().min(WORDS * 8);
        for (i, &b) in src.iter().take(n).enumerate() {
            self.words[i / 8] |= u64::from(b) << ((i % 8) * 8);
        }
    }
}

impl<const WORDS: usize> Default for Bitmap<WORDS> {
    fn default() -> Self {
        Self::new()
    }
}

pub const EV_WORDS: usize = EV_CNT.div_ceil(64);
pub const KEY_WORDS: usize = KEY_CNT.div_ceil(64);
pub const REL_WORDS: usize = REL_CNT.div_ceil(64);
pub const ABS_WORDS: usize = ABS_CNT.div_ceil(64);
pub const MSC_WORDS: usize = MSC_CNT.div_ceil(64);
pub const SW_WORDS: usize = SW_CNT.div_ceil(64);
pub const LED_WORDS: usize = LED_CNT.div_ceil(64);
pub const SND_WORDS: usize = SND_CNT.div_ceil(64);
pub const PROP_WORDS: usize = INPUT_PROP_CNT.div_ceil(64);

/// Static capabilities describing an [`InputDev`].
#[derive(Clone, Default)]
pub struct InputCaps {
    pub evbit: Bitmap<EV_WORDS>,
    pub keybit: Bitmap<KEY_WORDS>,
    pub relbit: Bitmap<REL_WORDS>,
    pub absbit: Bitmap<ABS_WORDS>,
    pub mscbit: Bitmap<MSC_WORDS>,
    pub ledbit: Bitmap<LED_WORDS>,
    pub sndbit: Bitmap<SND_WORDS>,
    pub swbit: Bitmap<SW_WORDS>,
    pub propbit: Bitmap<PROP_WORDS>,
}

/// Optional driver callbacks for an [`InputDev`] (LED/sound output, open/close).
pub trait InputDevOps: Send + Sync {
    /// Device-directed event (`EV_LED`, `EV_SND`, `EV_REP`). Runs under
    /// `InputDev.event_lock` (`IrqSpinlock`): must NOT sleep or allocate.
    fn event(
        &self,
        _dev: &InputDev,
        _type_: u16,
        _code: u16,
        _value: i32,
    ) -> Result<(), KernelError> {
        Ok(())
    }

    /// First consumer opened the device (called under `InputDev.mutex`).
    fn open(&self, _dev: &InputDev) -> Result<(), KernelError> {
        Ok(())
    }

    /// Last consumer closed the device (called under `InputDev.mutex`).
    fn close(&self, _dev: &InputDev) {}
}

struct NoopOps;
impl InputDevOps for NoopOps {}

/// Kernel consumer of input events (Linux `struct input_handler`).
pub trait InputHandler: Send + Sync {
    fn name(&self) -> &'static str;

    /// Return `true` if this handler wants to bind to `dev`.
    fn match_dev(&self, dev: &InputDev) -> bool;

    /// Bind to `dev` and return an [`InputHandle`] (called under `INPUT_MUTEX`).
    fn connect(&self, dev: &Arc<InputDev>) -> Result<Arc<InputHandle>, KernelError>;

    /// Unbind `handle` (called under `INPUT_MUTEX`).
    fn disconnect(&self, handle: &Arc<InputHandle>);

    /// Deliver one event (called under `InputDev.event_lock`, IRQ-safe!).
    fn event(&self, handle: &InputHandle, type_: u16, code: u16, value: i32);
}

static NEXT_HANDLE_ID: AtomicU64 = AtomicU64::new(1);

/// Binding between one [`InputDev`] and one [`InputHandler`] (Linux `struct input_handle`).
pub struct InputHandle {
    pub id: u64,
    pub dev: Arc<InputDev>,
    pub handler: &'static dyn InputHandler,
    pub open: AtomicU32,
    pub private: Arc<dyn Any + Send + Sync>,
}

impl InputHandle {
    pub fn new(
        dev: Arc<InputDev>,
        handler: &'static dyn InputHandler,
        private: Arc<dyn Any + Send + Sync>,
    ) -> Result<Arc<Self>, KernelError> {
        try_arc(Self {
            id: NEXT_HANDLE_ID.fetch_add(1, Ordering::Relaxed),
            dev,
            handler,
            open: AtomicU32::new(0),
            private,
        })
    }

    #[inline]
    pub fn is_open(&self) -> bool {
        self.open.load(Ordering::Acquire) > 0
    }
}

/// Configuration used to construct an [`InputDev`].
#[derive(Default)]
pub struct InputDevConfig {
    pub name: String,
    pub phys: String,
    pub uniq: String,
    pub id: InputId,
    pub caps: InputCaps,
    pub absinfo: Option<Box<[InputAbsInfo; ABS_CNT]>>,
    pub keycode_map: Vec<u16>,
    pub ops: Option<Arc<dyn InputDevOps>>,
}

/// Mutable state of an [`InputDev`] protected by `event_lock: IrqSpinlock`.
pub struct InputDevState {
    pub caps: InputCaps,
    pub key: Bitmap<KEY_WORDS>,
    pub led: Bitmap<LED_WORDS>,
    pub snd: Bitmap<SND_WORDS>,
    pub sw: Bitmap<SW_WORDS>,
    pub absinfo: Option<Box<[InputAbsInfo; ABS_CNT]>>,
    pub rep: [u32; 2],
    pub repeat_key: u16,
    pub sync: bool,
    pub grab: Option<Arc<InputHandle>>,
    pub handles: Vec<Arc<InputHandle>>,
    pub keycode_map: Vec<u16>,
    pub going_away: bool,
}

/// Registered input device (Linux `struct input_dev`).
pub struct InputDev {
    pub name: String,
    pub phys: String,
    pub uniq: String,
    pub id: InputId,
    ops: Arc<dyn InputDevOps>,
    /// Sleeping lock serializing open/close/register/unregister/handle list mutation.
    pub mutex: Mutex<()>,
    /// Open consumer count (guarded by `mutex`).
    users: AtomicU32,
    /// Assigned sysfs index (`inputN`), stored on registration.
    dev_index: AtomicU32,
    /// Sysfs `Device` (`/sys/class/input/inputN`), guarded by `mutex`.
    sysfs_dev: Mutex<Option<Arc<Device>>>,
    /// IRQ-safe state lock guarding event delivery, live bitmaps, and handle dispatch.
    pub event_lock: IrqSpinlock<InputDevState>,
    /// Software autorepeat timer (`ktimers/N` soft timer holding `Arc<InputDev>` while armed).
    repeat_timer: ArcTimer<InputDev>,
}

/// Default autorepeat delay (ms) and period (ms) matching Linux `input_enable_softrepeat`.
pub const DEFAULT_REP_DELAY_MS: u32 = 250;
pub const DEFAULT_REP_PERIOD_MS: u32 = 33;

/// Heap-allocate a zeroed `[InputAbsInfo; ABS_CNT]` (1,536 B) without placing
/// the array on the kernel stack.
#[inline(never)]
pub fn alloc_absinfo_box() -> Result<Box<[InputAbsInfo; ABS_CNT]>, KernelError> {
    let mut v = Vec::new();
    v.try_reserve_exact(ABS_CNT)
        .map_err(|_| KernelError::OutOfMemory)?;
    v.resize(ABS_CNT, InputAbsInfo::default());
    v.into_boxed_slice()
        .try_into()
        .map_err(|_| KernelError::OutOfMemory)
}

impl InputDev {
    /// Allocate a new [`InputDev`] from `cfg` (not yet registered).
    pub fn try_new(mut cfg: InputDevConfig) -> Result<Arc<Self>, KernelError> {
        let absinfo = if let Some(arr) = cfg.absinfo {
            Some(arr)
        } else if cfg.caps.evbit.test(EV_ABS as usize) {
            Some(alloc_absinfo_box()?)
        } else {
            None
        };
        // Linux: EV_SYN is always supported on every input device.
        cfg.caps.evbit.set(EV_SYN as usize);
        let rep = if cfg.caps.evbit.test(EV_REP as usize) {
            [DEFAULT_REP_DELAY_MS, DEFAULT_REP_PERIOD_MS]
        } else {
            [0, 0]
        };
        let ops: Arc<dyn InputDevOps> = match cfg.ops {
            Some(o) => o,
            None => try_arc(NoopOps)?,
        };
        // Pre-allocate handle vector capacity so attach under `event_lock` never allocates.
        let mut handles = Vec::new();
        handles
            .try_reserve(8)
            .map_err(|_| KernelError::OutOfMemory)?;

        try_arc(Self {
            name: cfg.name,
            phys: cfg.phys,
            uniq: cfg.uniq,
            id: cfg.id,
            ops,
            mutex: Mutex::new(()),
            users: AtomicU32::new(0),
            dev_index: AtomicU32::new(u32::MAX),
            sysfs_dev: Mutex::new(None),
            event_lock: IrqSpinlock::new(InputDevState {
                caps: cfg.caps,
                key: Bitmap::new(),
                led: Bitmap::new(),
                snd: Bitmap::new(),
                sw: Bitmap::new(),
                absinfo,
                rep,
                repeat_key: 0,
                sync: true,
                grab: None,
                handles,
                keycode_map: cfg.keycode_map,
                going_away: false,
            }),
            repeat_timer: ArcTimer::new(input_repeat_key),
        })
    }

    /// Return the sysfs name (`"inputN"`) once registered.
    pub fn sysfs_name(&self) -> Option<String> {
        let idx = self.dev_index.load(Ordering::Acquire);
        if idx == u32::MAX {
            None
        } else {
            Some(format!("input{}", idx))
        }
    }

    /// Return the sysfs `Device` handle if registered.
    pub fn sysfs_device(&self) -> Option<Arc<Device>> {
        self.sysfs_dev.lock().clone()
    }

    /// Return true if the device is shutting down.
    #[inline]
    pub fn is_going_away(&self) -> bool {
        self.event_lock.lock().going_away
    }

    /// Query keycode for scancode (`EVIOCGKEYCODE` / `EVIOCGKEYCODE_V2`).
    pub fn get_keycode(&self, entry: &mut InputKeymapEntry) -> Result<(), KernelError> {
        let st = self.event_lock.lock();
        if st.keycode_map.is_empty() {
            return Err(KernelError::InvalidArgument);
        }
        let idx = if (entry.flags & INPUT_KEYMAP_BY_INDEX) != 0 {
            usize::from(entry.index)
        } else {
            scancode_to_index(entry)?
        };
        if idx >= st.keycode_map.len() {
            return Err(KernelError::InvalidArgument);
        }
        entry.index = idx as u16;
        entry.keycode = u32::from(st.keycode_map[idx]);
        entry.len = 4;
        entry.scancode = [0; 32];
        entry.scancode[..4].copy_from_slice(&(idx as u32).to_ne_bytes());
        Ok(())
    }

    /// Set keycode for scancode (`EVIOCSKEYCODE` / `EVIOCSKEYCODE_V2`).
    pub fn set_keycode(&self, entry: &InputKeymapEntry) -> Result<(), KernelError> {
        if entry.keycode > KEY_MAX as u32 {
            return Err(KernelError::InvalidArgument);
        }
        let mut st = self.event_lock.lock();
        if st.keycode_map.is_empty() {
            return Err(KernelError::InvalidArgument);
        }
        let idx = if (entry.flags & INPUT_KEYMAP_BY_INDEX) != 0 {
            usize::from(entry.index)
        } else {
            scancode_to_index(entry)?
        };
        if idx >= st.keycode_map.len() {
            return Err(KernelError::InvalidArgument);
        }
        let old_code = st.keycode_map[idx];
        let new_code = entry.keycode as u16;
        st.keycode_map[idx] = new_code;
        if old_code != 0 && !st.keycode_map.contains(&old_code) {
            st.caps.keybit.clear(usize::from(old_code));
        }
        if new_code != 0 {
            st.caps.keybit.set(usize::from(new_code));
        }
        Ok(())
    }
}

fn scancode_to_index(entry: &InputKeymapEntry) -> Result<usize, KernelError> {
    let v = match entry.len {
        1 => u32::from(entry.scancode[0]),
        2 => u32::from(u16::from_ne_bytes([entry.scancode[0], entry.scancode[1]])),
        4 => u32::from_ne_bytes([
            entry.scancode[0],
            entry.scancode[1],
            entry.scancode[2],
            entry.scancode[3],
        ]),
        _ => return Err(KernelError::InvalidArgument),
    };
    Ok(v as usize)
}

/// Software autorepeat callback (`ktimers/N`, Linux `input_repeat_key`).
fn input_repeat_key(dev: Arc<InputDev>) {
    let mut rearm_ms = 0u32;
    {
        let st = dev.event_lock.lock();
        if !st.going_away {
            let key = st.repeat_key;
            if key != 0 && st.key.test(usize::from(key)) && st.rep[REP_PERIOD] > 0 {
                pass_event_locked(&st, EV_KEY, key, 2);
                pass_event_locked(&st, EV_SYN, SYN_REPORT, 0);
                rearm_ms = st.rep[REP_PERIOD];
            }
        }
    }
    if rearm_ms > 0 {
        let deadline = crate::time::monotonic_ns().saturating_add(u64::from(rearm_ms) * 1_000_000);
        dev.repeat_timer.reset(&dev, deadline);
    }
}

/// Dispatch one validated event to the grabbing handle (or all open handles).
/// Caller holds `InputDev.event_lock`.
fn pass_event_locked(st: &InputDevState, type_: u16, code: u16, value: i32) {
    if let Some(ref grab) = st.grab {
        grab.handler.event(grab, type_, code, value);
    } else {
        for h in &st.handles {
            if h.is_open() {
                h.handler.event(h, type_, code, value);
            }
        }
    }
}

/// Shared event dispatch under `InputDev.event_lock` (Linux `input_handle_event`).
/// Returns `(arm_delay_ms, stop_timer)` for autorepeat timer updates after unlock.
fn handle_event_locked(
    dev: &Arc<InputDev>,
    st: &mut InputDevState,
    type_: u16,
    code: u16,
    value: i32,
) -> (Option<u32>, bool) {
    let mut arm_delay_ms: Option<u32> = None;
    let mut stop_timer = false;
    let code_u = usize::from(code);
    match type_ {
        EV_SYN => {
            if code == SYN_REPORT {
                if st.sync {
                    return (None, false);
                }
                st.sync = true;
            }
            pass_event_locked(st, type_, code, value);
        }
        EV_KEY => {
            if code_u >= KEY_CNT || !st.caps.keybit.test(code_u) {
                return (None, false);
            }
            if value == 2 {
                // Explicit repeat from hardware/uinput
                if !st.key.test(code_u) {
                    return (None, false);
                }
            } else {
                let pressed = value != 0;
                if st.key.test(code_u) == pressed {
                    return (None, false);
                }
                st.key.change(code_u, pressed);
                if st.caps.evbit.test(usize::from(EV_REP))
                    && st.rep[REP_DELAY] > 0
                    && st.rep[REP_PERIOD] > 0
                {
                    if pressed {
                        st.repeat_key = code;
                        arm_delay_ms = Some(st.rep[REP_DELAY]);
                    } else if st.repeat_key == code {
                        st.repeat_key = 0;
                        stop_timer = true;
                    }
                }
            }
            st.sync = false;
            pass_event_locked(st, type_, code, value);
        }
        EV_REL => {
            if code_u >= REL_CNT || !st.caps.relbit.test(code_u) || value == 0 {
                return (None, false);
            }
            st.sync = false;
            pass_event_locked(st, type_, code, value);
        }
        EV_ABS => {
            if code_u >= ABS_CNT || !st.caps.absbit.test(code_u) {
                return (None, false);
            }
            if let Some(ref mut abs) = st.absinfo {
                if abs[code_u].value == value {
                    return (None, false);
                }
                abs[code_u].value = value;
            }
            st.sync = false;
            pass_event_locked(st, type_, code, value);
        }
        EV_MSC => {
            if code_u >= MSC_CNT || !st.caps.mscbit.test(code_u) {
                return (None, false);
            }
            st.sync = false;
            pass_event_locked(st, type_, code, value);
        }
        EV_SW => {
            if code_u >= SW_CNT || !st.caps.swbit.test(code_u) {
                return (None, false);
            }
            let on = value != 0;
            if st.sw.test(code_u) == on {
                return (None, false);
            }
            st.sw.change(code_u, on);
            st.sync = false;
            pass_event_locked(st, type_, code, value);
        }
        EV_LED => {
            if code_u >= LED_CNT || !st.caps.ledbit.test(code_u) {
                return (None, false);
            }
            let on = value != 0;
            if st.led.test(code_u) == on {
                return (None, false);
            }
            st.led.change(code_u, on);
            let _ = dev.ops.event(dev, type_, code, i32::from(on));
            st.sync = false;
            pass_event_locked(st, type_, code, i32::from(on));
        }
        EV_SND => {
            if code_u >= SND_CNT || !st.caps.sndbit.test(code_u) {
                return (None, false);
            }
            st.snd.change(code_u, value != 0);
            let _ = dev.ops.event(dev, type_, code, value);
            st.sync = false;
            pass_event_locked(st, type_, code, value);
        }
        EV_REP if code_u <= 1 && value >= 0 && st.rep[code_u] != value as u32 => {
            st.rep[code_u] = value as u32;
            let _ = dev.ops.event(dev, type_, code, value);
            st.sync = false;
            pass_event_locked(st, type_, code, value);
        }
        _ => {}
    }
    (arm_delay_ms, stop_timer)
}

fn apply_repeat_timer(dev: &Arc<InputDev>, arm_delay_ms: Option<u32>, stop_timer: bool) {
    if stop_timer {
        dev.repeat_timer.stop();
    } else if let Some(delay) = arm_delay_ms {
        let deadline = crate::time::monotonic_ns().saturating_add(u64::from(delay) * 1_000_000);
        dev.repeat_timer.reset(dev, deadline);
    }
}

/// Report a hardware or virtual input event (IRQ-safe, Linux `input_event`).
pub fn input_event(dev: &Arc<InputDev>, type_: u16, code: u16, value: i32) {
    let (arm_delay_ms, stop_timer) = {
        let mut st = dev.event_lock.lock();
        if st.going_away || !st.caps.evbit.test(usize::from(type_)) {
            return;
        }
        handle_event_locked(dev, &mut st, type_, code, value)
    };
    apply_repeat_timer(dev, arm_delay_ms, stop_timer);
}

/// Inject an event from a handler (e.g., `evdev` `write` or VT keyboard LED
/// updates) to the device driver and sibling handles (Linux `input_inject_event`).
pub fn input_inject_event(handle: &InputHandle, type_: u16, code: u16, value: i32) {
    let dev = &handle.dev;
    let (arm_delay_ms, stop_timer) = {
        let mut st = dev.event_lock.lock();
        if st.going_away {
            return;
        }
        // If device is grabbed by someone else, ignore foreign injections.
        if let Some(ref g) = st.grab
            && g.id != handle.id
        {
            return;
        }
        if !st.caps.evbit.test(usize::from(type_)) {
            return;
        }
        handle_event_locked(dev, &mut st, type_, code, value)
    };
    apply_repeat_timer(dev, arm_delay_ms, stop_timer);
}

// =============================================================================
// Handle registration, open/close, and grab
// =============================================================================

/// Attach `handle` to its `InputDev` (Linux `input_register_handle`).
pub fn input_register_handle(handle: &Arc<InputHandle>) -> Result<(), KernelError> {
    let dev = &handle.dev;
    let _m = dev.mutex.lock();
    // Ensure capacity outside `event_lock`? Since we pre-reserved 8 and may grow
    // for many handlers, swap in a larger vec if needed outside `event_lock`.
    let need_grow = {
        let st = dev.event_lock.lock();
        st.handles.len() == st.handles.capacity()
    };
    if need_grow {
        let mut new_vec = Vec::new();
        let cur_cap = dev.event_lock.lock().handles.capacity();
        new_vec
            .try_reserve(cur_cap.saturating_mul(2).max(8))
            .map_err(|_| KernelError::OutOfMemory)?;
        let old_vec = {
            let mut st = dev.event_lock.lock();
            new_vec.extend(st.handles.iter().cloned());
            core::mem::replace(&mut st.handles, new_vec)
        };
        drop(old_vec);
    }
    let mut st = dev.event_lock.lock();
    st.handles.push(Arc::clone(handle));
    Ok(())
}

/// Detach `handle` from its `InputDev` (Linux `input_unregister_handle`).
pub fn input_unregister_handle(handle: &Arc<InputHandle>) {
    let dev = &handle.dev;
    let _m = dev.mutex.lock();
    let removed = {
        let mut st = dev.event_lock.lock();
        if st.grab.as_ref().is_some_and(|g| g.id == handle.id) {
            st.grab = None;
        }
        st.handles
            .iter()
            .position(|h| h.id == handle.id)
            .map(|pos| st.handles.swap_remove(pos))
    };
    drop(removed);
}

/// Open `handle` on its `InputDev` (Linux `input_open_device`).
pub fn input_open_device(handle: &Arc<InputHandle>) -> Result<(), KernelError> {
    let dev = &handle.dev;
    let _m = dev.mutex.lock();
    if dev.event_lock.lock().going_away {
        return Err(KernelError::NoDevice);
    }
    handle.open.fetch_add(1, Ordering::AcqRel);
    if dev.users.fetch_add(1, Ordering::AcqRel) == 0
        && let Err(e) = dev.ops.open(dev)
    {
        dev.users.fetch_sub(1, Ordering::AcqRel);
        handle.open.fetch_sub(1, Ordering::AcqRel);
        return Err(e);
    }
    Ok(())
}

/// Close `handle` on its `InputDev` (Linux `input_close_device`).
pub fn input_close_device(handle: &Arc<InputHandle>) {
    let dev = &handle.dev;
    let _m = dev.mutex.lock();
    let prev = handle.open.fetch_sub(1, Ordering::AcqRel);
    debug_assert!(prev > 0);
    if prev == 1 {
        let old_grab = {
            let mut st = dev.event_lock.lock();
            if st.grab.as_ref().is_some_and(|g| g.id == handle.id) {
                st.grab.take()
            } else {
                None
            }
        };
        drop(old_grab);
    }
    if dev.users.fetch_sub(1, Ordering::AcqRel) == 1 {
        dev.ops.close(dev);
    }
}

/// Exclusively grab `dev` for `handle` (Linux `input_grab_device`).
pub fn input_grab_device(handle: &Arc<InputHandle>) -> Result<(), KernelError> {
    let dev = &handle.dev;
    let _m = dev.mutex.lock();
    let mut st = dev.event_lock.lock();
    if st.grab.is_some() {
        return Err(KernelError::Busy);
    }
    st.grab = Some(Arc::clone(handle));
    Ok(())
}

/// Release exclusive grab held by `handle` (Linux `input_release_device`).
pub fn input_release_device(handle: &Arc<InputHandle>) {
    let dev = &handle.dev;
    let _m = dev.mutex.lock();
    let old = {
        let mut st = dev.event_lock.lock();
        if st.grab.as_ref().is_some_and(|g| g.id == handle.id) {
            st.grab.take()
        } else {
            None
        }
    };
    drop(old);
}

// =============================================================================
// Global registry & `/sys/class/input`
// =============================================================================

/// Write a `u16` as 4 uppercase hex digits without `core::fmt::Arguments` stack overhead.
fn push_hex4_upper(s: &mut String, v: u16) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for shift in (0..4).rev() {
        s.push(HEX[((v >> (shift * 4)) & 0xf) as usize] as char);
    }
}

/// Write a `u16` as 4 lowercase hex digits without `core::fmt::Arguments` stack overhead.
fn push_hex4_lower(s: &mut String, v: u16) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for shift in (0..4).rev() {
        s.push(HEX[((v >> (shift * 4)) & 0xf) as usize] as char);
    }
}

/// Write a `u64` in lowercase hex (no leading zeros, `"0"` for zero).
fn push_hex_u64(s: &mut String, mut v: u64) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    if v == 0 {
        s.push('0');
        return;
    }
    let mut buf = [0u8; 16];
    let mut n = 0usize;
    while v != 0 {
        buf[n] = HEX[(v & 0xf) as usize];
        v >>= 4;
        n += 1;
    }
    while n > 0 {
        n -= 1;
        s.push(buf[n] as char);
    }
}

/// Write a `usize` in uppercase hex (no leading zeros, `"0"` for zero).
fn push_hex_usize_upper(s: &mut String, mut v: usize) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    if v == 0 {
        s.push('0');
        return;
    }
    let mut buf = [0u8; 16];
    let mut n = 0usize;
    while v != 0 {
        buf[n] = HEX[v & 0xf];
        v >>= 4;
        n += 1;
    }
    while n > 0 {
        n -= 1;
        s.push(buf[n] as char);
    }
}

/// Format a capability bitmap exactly like Linux `input_print_bitmap`:
/// space-separated lowercase hex `u64` words from highest non-zero word down
/// to word 0 (or `"0"` when empty).
#[inline(never)]
fn format_bitmap<const W: usize>(bm: &Bitmap<W>) -> String {
    let mut s = String::new();
    let mut started = false;
    for i in (0..W).rev() {
        let w = bm.words[i];
        if !started {
            if w == 0 {
                continue;
            }
            push_hex_u64(&mut s, w);
            started = true;
        } else {
            s.push(' ');
            push_hex_u64(&mut s, w);
        }
    }
    if !started {
        s.push('0');
    }
    s
}

/// Format Linux `input:b...v...p...e...-e...,k...,r...,a...,m...,l...,s...,f...,w...,` modalias.
#[inline(never)]
fn format_modalias(id: &InputId, caps: &InputCaps) -> String {
    fn push_bits<const W: usize>(
        s: &mut String,
        tag: char,
        bm: &Bitmap<W>,
        min: usize,
        max: usize,
    ) {
        s.push(tag);
        for b in min..max {
            if bm.test(b) {
                push_hex_usize_upper(s, b);
                s.push(',');
            }
        }
    }
    let mut s = String::new();
    s.push_str("input:b");
    push_hex4_upper(&mut s, id.bustype);
    s.push('v');
    push_hex4_upper(&mut s, id.vendor);
    s.push('p');
    push_hex4_upper(&mut s, id.product);
    s.push('e');
    push_hex4_upper(&mut s, id.version);
    s.push('-');
    push_bits(&mut s, 'e', &caps.evbit, 0, EV_CNT);
    push_bits(&mut s, 'k', &caps.keybit, 0x71, KEY_CNT);
    push_bits(&mut s, 'r', &caps.relbit, 0, REL_CNT);
    push_bits(&mut s, 'a', &caps.absbit, 0, ABS_CNT);
    push_bits(&mut s, 'm', &caps.mscbit, 0, MSC_CNT);
    push_bits(&mut s, 'l', &caps.ledbit, 0, LED_CNT);
    push_bits(&mut s, 's', &caps.sndbit, 0, SND_CNT);
    s.push('f');
    push_bits(&mut s, 'w', &caps.swbit, 0, SW_CNT);
    s
}

/// Snapshot `dev`'s `InputCaps` onto the heap so callers on deep hotplug stacks
/// (`usb_hub_wq` -> `usbhid` -> `input_register_device` -> `uevent`) do not
/// keep a 168-byte `InputCaps` live on the kernel stack.
#[inline(never)]
fn snapshot_caps(dev: &InputDev) -> Result<Box<InputCaps>, KernelError> {
    let mut boxed = try_box(InputCaps::default())?;
    {
        let st = dev.event_lock.lock();
        boxed.evbit = st.caps.evbit;
        boxed.keybit = st.caps.keybit;
        boxed.relbit = st.caps.relbit;
        boxed.absbit = st.caps.absbit;
        boxed.mscbit = st.caps.mscbit;
        boxed.ledbit = st.caps.ledbit;
        boxed.sndbit = st.caps.sndbit;
        boxed.swbit = st.caps.swbit;
        boxed.propbit = st.caps.propbit;
    }
    Ok(boxed)
}

#[inline(never)]
fn push_env_line(env: &mut Vec<Vec<u8>>, s: String) {
    if env.try_reserve(1).is_ok() {
        env.push(s.into_bytes());
    }
}

#[inline(never)]
fn push_env_quoted(env: &mut Vec<Vec<u8>>, prefix: &str, val: &str) {
    let mut s = String::new();
    s.push_str(prefix);
    s.push('"');
    s.push_str(val);
    s.push('"');
    push_env_line(env, s);
}

#[inline(never)]
fn push_env_bitmap<const W: usize>(env: &mut Vec<Vec<u8>>, prefix: &str, bm: &Bitmap<W>) {
    let mut s = String::new();
    s.push_str(prefix);
    s.push_str(&format_bitmap(bm));
    push_env_line(env, s);
}

/// Weak back-reference stored in `/sys/class/input/inputN`'s `Device.data` for
/// `INPUT_CLASS`'s uevent callback without creating an `Arc` cycle.
struct InputSysfsRef(alloc::sync::Weak<InputDev>);

fn input_devnode(d: &Device) -> Option<DevNode> {
    let _ = d.devt?;
    Some(DevNode {
        name: format!("input/{}", &*d.name()),
        mode: 0o660,
    })
}

/// Class uevent callback for `/sys/class/input/inputN` (Linux `input_dev_uevent`),
/// supplying `PRODUCT`, `NAME`, `PHYS`, `UNIQ`, `PROP`, `EV`, `KEY`, `REL`,
/// `ABS`, `MSC`, `LED`, `SND`, `SW`, and `MODALIAS` for `udev`/`input_id`/`libinput`.
#[inline(never)]
fn input_class_uevent(d: &Device, env: &mut Vec<Vec<u8>>) {
    let Some(idev) = d.data::<InputSysfsRef>().and_then(|r| r.0.upgrade()) else {
        return;
    };
    let Ok(caps) = snapshot_caps(&idev) else {
        return;
    };
    let mut prod = String::from("PRODUCT=");
    push_hex_u64(&mut prod, u64::from(idev.id.bustype));
    prod.push('/');
    push_hex_u64(&mut prod, u64::from(idev.id.vendor));
    prod.push('/');
    push_hex_u64(&mut prod, u64::from(idev.id.product));
    prod.push('/');
    push_hex_u64(&mut prod, u64::from(idev.id.version));
    push_env_line(env, prod);
    if !idev.name.is_empty() {
        push_env_quoted(env, "NAME=", &idev.name);
    }
    if !idev.phys.is_empty() {
        push_env_quoted(env, "PHYS=", &idev.phys);
    }
    if !idev.uniq.is_empty() {
        push_env_quoted(env, "UNIQ=", &idev.uniq);
    }
    push_env_bitmap(env, "PROP=", &caps.propbit);
    push_env_bitmap(env, "EV=", &caps.evbit);
    if caps.evbit.test(usize::from(EV_KEY)) {
        push_env_bitmap(env, "KEY=", &caps.keybit);
    }
    if caps.evbit.test(usize::from(EV_REL)) {
        push_env_bitmap(env, "REL=", &caps.relbit);
    }
    if caps.evbit.test(usize::from(EV_ABS)) {
        push_env_bitmap(env, "ABS=", &caps.absbit);
    }
    if caps.evbit.test(usize::from(EV_MSC)) {
        push_env_bitmap(env, "MSC=", &caps.mscbit);
    }
    if caps.evbit.test(usize::from(EV_LED)) {
        push_env_bitmap(env, "LED=", &caps.ledbit);
    }
    if caps.evbit.test(usize::from(EV_SND)) {
        push_env_bitmap(env, "SND=", &caps.sndbit);
    }
    if caps.evbit.test(usize::from(EV_SW)) {
        push_env_bitmap(env, "SW=", &caps.swbit);
    }
    let mut modalias = String::from("MODALIAS=");
    modalias.push_str(&format_modalias(&idev.id, &caps));
    push_env_line(env, modalias);
}

/// `/sys/class/input` class (Linux `input_class`).
pub static INPUT_CLASS: Class =
    Class::with_devnode_and_uevent("input", input_devnode, input_class_uevent);

struct InputRegistry {
    devices: Vec<Arc<InputDev>>,
    handlers: Vec<&'static dyn InputHandler>,
    next_dev_id: u32,
}

impl InputRegistry {
    const fn new() -> Self {
        Self {
            devices: Vec::new(),
            handlers: Vec::new(),
            next_dev_id: 0,
        }
    }
}

/// Global input core registry mutex (Linux `input_mutex`).
static INPUT_MUTEX: Mutex<InputRegistry> = Mutex::new(InputRegistry::new());

#[inline(never)]
fn add_sysfs_line(dir: &Arc<crate::fs::kernfs::KNode>, file: &[u8], val: String) {
    let _ = dir.create_file(
        file,
        0o444,
        crate::fs::kernfs::show(move |out| {
            out.bytes(val.as_bytes());
            out.bytes(b"\n");
        }),
    );
}

#[inline(never)]
fn add_sysfs_hex4(dir: &Arc<crate::fs::kernfs::KNode>, file: &[u8], v: u16) {
    let mut s = String::new();
    push_hex4_lower(&mut s, v);
    add_sysfs_line(dir, file, s);
}

#[inline(never)]
fn populate_input_sysfs_attrs(dev: &InputDev, d: &Arc<Device>) -> Result<(), KernelError> {
    let caps = snapshot_caps(dev)?;
    let id = dev.id;
    let root = d.kobj();
    add_sysfs_line(root, b"name", dev.name.clone());
    add_sysfs_line(root, b"phys", dev.phys.clone());
    add_sysfs_line(root, b"uniq", dev.uniq.clone());
    add_sysfs_line(root, b"properties", format_bitmap(&caps.propbit));
    add_sysfs_line(root, b"modalias", format_modalias(&id, &caps));
    if let Ok(id_dir) = root.create_dir(b"id", 0o755) {
        add_sysfs_hex4(&id_dir, b"bustype", id.bustype);
        add_sysfs_hex4(&id_dir, b"vendor", id.vendor);
        add_sysfs_hex4(&id_dir, b"product", id.product);
        add_sysfs_hex4(&id_dir, b"version", id.version);
    }
    if let Ok(cap_dir) = root.create_dir(b"capabilities", 0o755) {
        add_sysfs_line(&cap_dir, b"ev", format_bitmap(&caps.evbit));
        add_sysfs_line(&cap_dir, b"key", format_bitmap(&caps.keybit));
        add_sysfs_line(&cap_dir, b"rel", format_bitmap(&caps.relbit));
        add_sysfs_line(&cap_dir, b"abs", format_bitmap(&caps.absbit));
        add_sysfs_line(&cap_dir, b"msc", format_bitmap(&caps.mscbit));
        add_sysfs_line(&cap_dir, b"led", format_bitmap(&caps.ledbit));
        add_sysfs_line(&cap_dir, b"snd", format_bitmap(&caps.sndbit));
        add_sysfs_line(&cap_dir, b"ff", String::from("0"));
        add_sysfs_line(&cap_dir, b"sw", format_bitmap(&caps.swbit));
    }
    Ok(())
}

/// Register an [`InputDev`] with the input core, create `/sys/class/input/inputN`,
/// and bind all matching [`InputHandler`]s (Linux `input_register_device`).
pub fn input_register_device(dev: Arc<InputDev>) -> Result<(), KernelError> {
    let mut reg = INPUT_MUTEX.lock();
    let idx = reg.next_dev_id;
    reg.next_dev_id = reg.next_dev_id.wrapping_add(1);
    dev.dev_index.store(idx, Ordering::Release);

    let sysname = format!("input{}", idx);
    let dev_for_attrs = Arc::clone(&dev);
    let attrs: crate::base::core::AttrsDynFn =
        try_box(move |d: &Arc<Device>| populate_input_sysfs_attrs(&dev_for_attrs, d))?;
    let sysfs_ref: crate::base::core::DevData = try_arc(InputSysfsRef(Arc::downgrade(&dev)))?;
    reg.devices
        .try_reserve(1)
        .map_err(|_| KernelError::OutOfMemory)?;
    let sdev = device_create(DeviceInfo {
        class: Some(&INPUT_CLASS),
        data: Some(sysfs_ref),
        attrs_dyn: Some(attrs),
        ..DeviceInfo::named(&sysname)
    })?;
    *dev.sysfs_dev.lock() = Some(sdev);
    reg.devices.push(Arc::clone(&dev));

    for &handler in &reg.handlers {
        if handler.match_dev(&dev) {
            let _ = handler.connect(&dev);
        }
    }
    Ok(())
}

/// Unregister an [`InputDev`], release any held keys, stop autorepeat,
/// disconnect all bound handlers, and remove `/sys/class/input/inputN`
/// (Linux `input_unregister_device` + `input_dev_release_keys`).
pub fn input_unregister_device(dev: &Arc<InputDev>) {
    let mut reg = INPUT_MUTEX.lock();
    {
        let _m = dev.mutex.lock();
        let mut st = dev.event_lock.lock();
        // Release every currently held key before marking `going_away` so VT
        // `KBD.key_down`/`shift_state` and evdev readers never keep stuck keys.
        let mut released_any = false;
        st.repeat_key = 0;
        for code in 0..KEY_CNT {
            if st.key.test(code) {
                st.key.clear(code);
                pass_event_locked(&st, EV_KEY, code as u16, 0);
                released_any = true;
            }
        }
        if released_any {
            st.sync = true;
            pass_event_locked(&st, EV_SYN, SYN_REPORT, 0);
        }
        st.going_away = true;
    }
    dev.repeat_timer.stop_sync();

    let handles = core::mem::take(&mut dev.event_lock.lock().handles);
    for h in &handles {
        h.handler.disconnect(h);
    }

    if let Some(pos) = reg.devices.iter().position(|d| Arc::ptr_eq(d, dev)) {
        reg.devices.swap_remove(pos);
    }
    let sdev = dev.sysfs_dev.lock().take();
    if let Some(sdev) = sdev {
        sdev.del();
    }
}

/// Register an [`InputHandler`] and connect it to all existing matching devices
/// (Linux `input_register_handler`).
pub fn input_register_handler(handler: &'static dyn InputHandler) -> Result<(), KernelError> {
    let mut reg = INPUT_MUTEX.lock();
    reg.handlers
        .try_reserve(1)
        .map_err(|_| KernelError::OutOfMemory)?;
    reg.handlers.push(handler);
    for dev in &reg.devices {
        if handler.match_dev(dev) {
            let _ = handler.connect(dev);
        }
    }
    Ok(())
}

/// Visit every registered `InputDev` (for P6 `KDGETKEYCODE`/`KDSETKEYCODE`/`KDKBDREP`).
pub fn for_each_device(mut f: impl FnMut(&Arc<InputDev>) -> bool) {
    let reg = INPUT_MUTEX.lock();
    for dev in &reg.devices {
        if !f(dev) {
            break;
        }
    }
}

/// Initialize the input core, `evdev` handler, and `/dev/uinput` misc device.
pub fn init() {
    INPUT_CLASS.register();
    evdev::init();
    uinput::init();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sync::IrqSpinlock;

    #[test]
    fn bitmap_and_modalias_match_linux_format() {
        let mut bm = Bitmap::<3>::new();
        assert_eq!(format_bitmap(&bm), "0");
        bm.set(0);
        bm.set(1);
        bm.set(4);
        assert_eq!(format_bitmap(&bm), "13");
        bm.set(64);
        assert_eq!(format_bitmap(&bm), "1 13");

        let mut caps = InputCaps::default();
        caps.evbit.set(usize::from(EV_SYN));
        caps.evbit.set(usize::from(EV_KEY));
        caps.keybit.set(0x71);
        let id = InputId {
            bustype: 0x0011,
            vendor: 0x0001,
            product: 0x0002,
            version: 0xab41,
        };
        assert_eq!(
            format_modalias(&id, &caps),
            "input:b0011v0001p0002eAB41-e0,1,k71,ramlsfw"
        );
    }

    #[test]
    fn inject_key_and_unregister_release_held_keys() {
        struct RecHandler;
        static LOG: IrqSpinlock<Vec<(u16, u16, i32)>> = IrqSpinlock::new(Vec::new());
        impl InputHandler for RecHandler {
            fn name(&self) -> &'static str {
                "rec"
            }
            fn match_dev(&self, _: &InputDev) -> bool {
                false
            }
            fn connect(&self, _: &Arc<InputDev>) -> Result<Arc<InputHandle>, KernelError> {
                Err(KernelError::OperationNotSupported)
            }
            fn disconnect(&self, _: &Arc<InputHandle>) {}
            fn event(&self, _: &InputHandle, t: u16, c: u16, v: i32) {
                LOG.lock().push((t, c, v));
            }
        }
        static REC: RecHandler = RecHandler;

        LOG.lock().clear();
        let mut cfg = InputDevConfig::default();
        cfg.caps.evbit.set(usize::from(EV_KEY));
        cfg.caps.keybit.set(42); // KEY_LEFTSHIFT
        let dev = InputDev::try_new(cfg).unwrap();
        let h = InputHandle::new(Arc::clone(&dev), &REC, Arc::new(())).unwrap();
        input_register_handle(&h).unwrap();
        input_open_device(&h).unwrap();

        // Inject EV_KEY press through input_inject_event (mirrors evdev write).
        input_inject_event(&h, EV_KEY, 42, 1);
        input_inject_event(&h, EV_SYN, SYN_REPORT, 0);
        assert!(dev.event_lock.lock().key.test(42));
        assert_eq!(
            *LOG.lock(),
            alloc::vec![(EV_KEY, 42, 1), (EV_SYN, SYN_REPORT, 0)]
        );

        // Unregistering while key 42 is held must synthesize key-up + SYN_REPORT.
        LOG.lock().clear();
        input_unregister_device(&dev);
        assert!(!dev.event_lock.lock().key.test(42));
        assert_eq!(
            *LOG.lock(),
            alloc::vec![(EV_KEY, 42, 0), (EV_SYN, SYN_REPORT, 0)]
        );
    }
}
