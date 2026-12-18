//! Event device interface (`/dev/input/eventN`, Linux `drivers/input/evdev.c`).
//!
//! Char major `13` (`major::INPUT`), minors `64..=95` (`EVDEV_MINOR_BASE = 64`).
//! Each open file descriptor owns an [`EvdevClient`] with a 64-event ring buffer,
//! `SYN_REPORT` packet framing, `SYN_DROPPED` overflow recovery, per-client
//! `EVIOCGMASK`/`EVIOCSMASK` filtering, clock selection (`CLOCK_REALTIME`,
//! `CLOCK_MONOTONIC`, `CLOCK_BOOTTIME`), exclusive `EVIOCGRAB`, and `EVIOCREVOKE`.

use alloc::format;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::mem::size_of;
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};

use crate::base::{Device, DeviceInfo, device_create};
use crate::fs::File;
use crate::fs::chardev::{CharDevice, DevId, major, register_chardev};
use crate::fs::flags::O_NONBLOCK;
use crate::fs::iov_iter::{IovDest, IovSource};
use crate::io::poll::{POLLERR, POLLHUP, POLLIN, POLLOUT, POLLRDNORM, POLLWRNORM, PollTable};
use crate::sync::IrqSpinlock;
use crate::sync::Mutex;
use crate::sync::waitqueue::WaitQueue;
use crate::uaccess::{copy_from_user, copy_to_user, get_user, put_user};
use crate::util::error::KernelError;
use crate::util::kalloc::try_arc;
use crate::util::pod::{FromBytes, IntoBytes};

use super::codes::{
    ABS_CNT, EV_ABS, EV_CNT, EV_KEY, EV_LED, EV_MAX, EV_MSC, EV_REL, EV_REP, EV_SND, EV_SW, EV_SYN,
    EV_VERSION, INPUT_PROP_CNT, InputAbsInfo, InputEvent, InputKeymapEntry, InputMask, KEY_CNT,
    LED_CNT, MSC_CNT, REL_CNT, SND_CNT, SW_CNT, SYN_DROPPED, SYN_REPORT,
};
use super::{
    ABS_WORDS, Bitmap, EV_WORDS, INPUT_CLASS, InputDev, InputHandle, InputHandler, KEY_WORDS,
    LED_WORDS, MSC_WORDS, REL_WORDS, SND_WORDS, SW_WORDS, input_close_device, input_grab_device,
    input_inject_event, input_open_device, input_register_handle, input_register_handler,
    input_release_device, input_unregister_handle,
};

/// Base minor for `/dev/input/eventN` (Linux `EVDEV_MINOR_BASE = 64`).
const EVDEV_MINOR_BASE: u16 = 64;
/// Maximum simultaneous `evdev` devices (`event0..event31`).
const EVDEV_MINORS: usize = 32;
/// Per-client event ring capacity (power of 2).
const CLIENT_RING_CAP: usize = 64;

const CLOCK_REALTIME: i32 = 0;
const CLOCK_MONOTONIC: i32 = 1;
const CLOCK_BOOTTIME: i32 = 7;

const IOC_WRITE: u32 = 1;
const IOC_READ: u32 = 2;

#[inline]
fn ioc_dir(cmd: u32) -> u32 {
    (cmd >> 30) & 0x3
}
#[inline]
fn ioc_size(cmd: u32) -> usize {
    ((cmd >> 16) & 0x3fff) as usize
}
#[inline]
fn ioc_type(cmd: u32) -> u8 {
    ((cmd >> 8) & 0xff) as u8
}
#[inline]
fn ioc_nr(cmd: u32) -> u8 {
    (cmd & 0xff) as u8
}

/// Sample `(tv_sec, tv_usec)` for the client's selected clock ID.
fn sample_timestamp(clk_type: u8) -> (i64, i64) {
    let ns = match i32::from(clk_type) {
        CLOCK_MONOTONIC | CLOCK_BOOTTIME => crate::time::monotonic_ns(),
        _ => crate::time::realtime_ns(),
    };
    (
        (ns / 1_000_000_000) as i64,
        ((ns % 1_000_000_000) / 1_000) as i64,
    )
}

/// Per-client event mask (default: all bits set -> forward all events).
struct ClientMasks {
    ev: Bitmap<EV_WORDS>,
    key: Bitmap<KEY_WORDS>,
    rel: Bitmap<REL_WORDS>,
    abs: Bitmap<ABS_WORDS>,
    msc: Bitmap<MSC_WORDS>,
    sw: Bitmap<SW_WORDS>,
    led: Bitmap<LED_WORDS>,
    snd: Bitmap<SND_WORDS>,
}

impl ClientMasks {
    fn allow_all() -> Self {
        Self {
            ev: Bitmap::all_ones(),
            key: Bitmap::all_ones(),
            rel: Bitmap::all_ones(),
            abs: Bitmap::all_ones(),
            msc: Bitmap::all_ones(),
            sw: Bitmap::all_ones(),
            led: Bitmap::all_ones(),
            snd: Bitmap::all_ones(),
        }
    }

    fn allows(&self, type_: u16, code: u16) -> bool {
        if type_ == EV_SYN {
            return true;
        }
        if !self.ev.test(usize::from(type_)) {
            return false;
        }
        let c = usize::from(code);
        match type_ {
            EV_KEY => self.key.test(c),
            EV_REL => self.rel.test(c),
            EV_ABS => self.abs.test(c),
            EV_MSC => self.msc.test(c),
            EV_SW => self.sw.test(c),
            EV_LED => self.led.test(c),
            EV_SND => self.snd.test(c),
            _ => true,
        }
    }
}

struct ClientRing {
    buf: alloc::boxed::Box<[InputEvent; CLIENT_RING_CAP]>,
    head: usize,
    tail: usize,
    /// Events up to `packet_head` belong to completed `SYN_REPORT` frames.
    packet_head: usize,
    masks: ClientMasks,
}

impl ClientRing {
    fn try_new() -> Result<Self, KernelError> {
        let buf = crate::util::kalloc::try_box_array(InputEvent::default)?;
        Ok(Self {
            buf,
            head: 0,
            tail: 0,
            packet_head: 0,
            masks: ClientMasks::allow_all(),
        })
    }

    #[inline]
    fn has_packet(&self) -> bool {
        self.packet_head != self.tail
    }

    fn clear(&mut self) {
        self.head = 0;
        self.tail = 0;
        self.packet_head = 0;
    }

    /// Enqueue one event into the ring (Linux `__pass_event`).
    /// Returns `true` if a packet completed and waiters should be woken.
    fn push(&mut self, ev: InputEvent) -> bool {
        if !self.masks.allows(ev.type_, ev.code) {
            return false;
        }
        // Drop empty SYN_REPORT packets when every preceding event was masked out
        // (Linux `evdev_pass_values`), avoiding spurious reader wakeups.
        if ev.type_ == EV_SYN && ev.code == SYN_REPORT && self.packet_head == self.head {
            return false;
        }
        let mask = CLIENT_RING_CAP - 1;
        self.buf[self.head] = ev;
        self.head = (self.head + 1) & mask;

        if self.head == self.tail {
            // Buffer full: drop everything and queue SYN_DROPPED.
            self.tail = (self.head.wrapping_sub(2)) & mask;
            self.buf[self.tail] = InputEvent {
                tv_sec: ev.tv_sec,
                tv_usec: ev.tv_usec,
                type_: EV_SYN,
                code: SYN_DROPPED,
                value: 0,
            };
            self.packet_head = self.tail;
        }

        if ev.type_ == EV_SYN && ev.code == SYN_REPORT {
            self.packet_head = self.head;
            return true;
        }
        false
    }

    fn pop(&mut self) -> Option<InputEvent> {
        if self.packet_head == self.tail {
            return None;
        }
        let ev = self.buf[self.tail];
        self.tail = (self.tail + 1) & (CLIENT_RING_CAP - 1);
        Some(ev)
    }
}

static NEXT_CLIENT_ID: AtomicU64 = AtomicU64::new(1);

/// Per-open `/dev/input/eventN` file state (Linux `struct evdev_client`).
struct EvdevClient {
    id: u64,
    evdev: Arc<Evdev>,
    ring: IrqSpinlock<ClientRing>,
    wq: WaitQueue,
    clk_type: AtomicU8,
    revoked: AtomicBool,
}

impl EvdevClient {
    fn is_dead(&self) -> bool {
        self.revoked.load(Ordering::Acquire) || !self.evdev.exist.load(Ordering::Acquire)
    }
}

/// Event device state attached to one [`InputDev`] (Linux `struct evdev`).
struct Evdev {
    minor: usize,
    dev: Arc<InputDev>,
    /// Weak handle set once during `connect()` (breaks `Evdev <-> InputHandle` cycle).
    handle: spin::Once<Weak<InputHandle>>,
    /// Serializes grab/ungrab/revoke/detach transitions (Linux `evdev->mutex`;
    /// ordered above `InputDev.mutex` and `Evdev.clients`).
    mutex: Mutex<()>,
    /// Sysfs `/sys/class/input/eventN` device.
    sysfs_dev: Mutex<Option<Arc<Device>>>,
    /// Open clients and optional grabbing client ID (`client_lock`, leaf under `event_lock`).
    clients: IrqSpinlock<EvdevClients>,
    /// True while backing `InputDev` is still connected.
    exist: AtomicBool,
}

struct EvdevClients {
    list: Vec<Arc<EvdevClient>>,
    grab_client_id: Option<u64>,
}

impl Evdev {
    #[inline]
    fn upgrade_handle(&self) -> Option<Arc<InputHandle>> {
        self.handle.get().and_then(Weak::upgrade)
    }

    fn pass_event(&self, type_: u16, code: u16, value: i32) {
        let guard = self.clients.lock();
        for client in &guard.list {
            if let Some(gid) = guard.grab_client_id
                && client.id != gid
            {
                continue;
            }
            if client.revoked.load(Ordering::Acquire) {
                continue;
            }
            let (tv_sec, tv_usec) = sample_timestamp(client.clk_type.load(Ordering::Acquire));
            let ev = InputEvent {
                tv_sec,
                tv_usec,
                type_,
                code,
                value,
            };
            if client.ring.lock().push(ev) {
                // `WaitQueue::wake_all` only takes leaf `wq.head` -> `pi_lock` -> rq;
                // zero allocation and avoids dropping any `Arc<EvdevClient>` under `event_lock`.
                client.wq.wake_all();
            }
        }
    }

    fn detach_client(&self, client: &Arc<EvdevClient>) {
        let _m = self.mutex.lock();
        let (removed, need_ungrab) = {
            let mut guard = self.clients.lock();
            let rem = guard
                .list
                .iter()
                .position(|c| c.id == client.id)
                .map(|pos| guard.list.swap_remove(pos));
            let ungrab = if guard.grab_client_id == Some(client.id) {
                guard.grab_client_id = None;
                true
            } else {
                false
            };
            (rem, ungrab)
        };
        drop(removed);
        if let Some(h) = self.upgrade_handle() {
            if need_ungrab {
                input_release_device(&h);
            }
            input_close_device(&h);
        }
    }
}

/// Persistent per-minor `/dev/input/eventN` chardev slot.
///
/// Registered once at `evdev::init()` for minors `64..96`. Open files keep
/// their own `Arc<EvdevClient>` pointing to the `Evdev` instance active at
/// `open()` time, so disconnect/re-registration cleanly yields `-ENODEV` /
/// `POLLHUP | POLLERR` on stale descriptors (matching Linux `evdev.c`).
struct EvdevSlotCharDevice {
    minor: usize,
    name: &'static str,
}

const EVDEV_NAMES: [&str; EVDEV_MINORS] = [
    "event0", "event1", "event2", "event3", "event4", "event5", "event6", "event7", "event8",
    "event9", "event10", "event11", "event12", "event13", "event14", "event15", "event16",
    "event17", "event18", "event19", "event20", "event21", "event22", "event23", "event24",
    "event25", "event26", "event27", "event28", "event29", "event30", "event31",
];

impl CharDevice for EvdevSlotCharDevice {
    fn name(&self) -> &str {
        self.name
    }

    fn can_poll(&self) -> bool {
        true
    }

    fn open(&self, file: &File) -> Result<(), KernelError> {
        let Some(evdev) = EVDEV_TABLE.lock()[self.minor].clone() else {
            return Err(KernelError::NoDevice);
        };
        if !evdev.exist.load(Ordering::Acquire) {
            return Err(KernelError::NoDevice);
        }
        let Some(handle) = evdev.upgrade_handle() else {
            return Err(KernelError::NoDevice);
        };
        input_open_device(&handle)?;

        let ring = match ClientRing::try_new() {
            Ok(r) => r,
            Err(e) => {
                input_close_device(&handle);
                return Err(e);
            }
        };
        let client = match crate::util::kalloc::try_arc_with(|| EvdevClient {
            id: NEXT_CLIENT_ID.fetch_add(1, Ordering::Relaxed),
            evdev: Arc::clone(&evdev),
            ring: IrqSpinlock::new(ring),
            wq: WaitQueue::new(),
            clk_type: AtomicU8::new(CLOCK_REALTIME as u8),
            revoked: AtomicBool::new(false),
        }) {
            Ok(c) => c,
            Err(e) => {
                input_close_device(&handle);
                return Err(e);
            }
        };

        // Attach client without allocating under `evdev.clients` (`IrqSpinlock`),
        // re-checking `evdev.exist` inside the lock so disconnect cannot race.
        loop {
            let target_cap = {
                let mut g = evdev.clients.lock();
                if !evdev.exist.load(Ordering::Acquire) {
                    drop(g);
                    input_close_device(&handle);
                    return Err(KernelError::NoDevice);
                }
                if g.list.len() < g.list.capacity() {
                    g.list.push(Arc::clone(&client));
                    break;
                }
                g.list.capacity().saturating_mul(2).max(8)
            };
            let mut new_vec = Vec::new();
            if new_vec.try_reserve(target_cap).is_err() {
                input_close_device(&handle);
                return Err(KernelError::OutOfMemory);
            }
            let drop_after = {
                let mut g = evdev.clients.lock();
                if !evdev.exist.load(Ordering::Acquire) {
                    drop(g);
                    drop(new_vec);
                    input_close_device(&handle);
                    return Err(KernelError::NoDevice);
                }
                if new_vec.capacity() > g.list.len() {
                    new_vec.extend(g.list.iter().cloned());
                    core::mem::replace(&mut g.list, new_vec)
                } else {
                    new_vec
                }
            };
            drop(drop_after);
        }
        file.private.call_once(|| client);
        Ok(())
    }

    fn release(&self, file: &File) {
        if let Some(client) = file.private_arc::<EvdevClient>() {
            client.evdev.detach_client(&client);
        }
    }

    fn read(&self, file: &File, to: &mut IovDest<'_>) -> Result<usize, KernelError> {
        let Some(client) = file.private_arc::<EvdevClient>() else {
            return Err(KernelError::NoDevice);
        };
        let ev_sz = size_of::<InputEvent>();
        if !to.is_empty() && to.len() < ev_sz {
            return Err(KernelError::InvalidArgument);
        }
        if client.is_dead() {
            return Err(KernelError::NoDevice);
        }
        if to.is_empty() {
            return Ok(0);
        }

        let nonblock = (file.get_flags() & O_NONBLOCK) != 0;
        let mut read_bytes = 0usize;

        loop {
            while to.len() >= ev_sz {
                let ev = client.ring.lock().pop();
                let Some(ev) = ev else {
                    break;
                };
                to.copy_to(ev.as_bytes())?;
                read_bytes += ev_sz;
            }
            if read_bytes > 0 {
                return Ok(read_bytes);
            }
            if client.is_dead() {
                return Err(KernelError::NoDevice);
            }
            if nonblock {
                return Err(KernelError::WouldBlock);
            }
            client
                .wq
                .wait_event_interruptible(|| client.ring.lock().has_packet() || client.is_dead())?;
        }
    }

    fn write(&self, file: &File, from: &mut IovSource<'_>) -> Result<usize, KernelError> {
        let Some(client) = file.private_arc::<EvdevClient>() else {
            return Err(KernelError::NoDevice);
        };
        if client.is_dead() {
            return Err(KernelError::NoDevice);
        }
        let Some(handle) = client.evdev.upgrade_handle() else {
            return Err(KernelError::NoDevice);
        };
        let ev_sz = size_of::<InputEvent>();
        if !from.is_empty() && from.len() < ev_sz {
            return Err(KernelError::InvalidArgument);
        }
        let mut written = 0usize;
        let mut raw = [0u8; size_of::<InputEvent>()];
        while from.len() >= ev_sz {
            let n = from.copy_from(&mut raw)?;
            if n < ev_sz {
                break;
            }
            if let Some(ev) = InputEvent::read_from(&raw) {
                input_inject_event(&handle, ev.type_, ev.code, ev.value);
            }
            written += ev_sz;
        }
        Ok(written)
    }

    fn poll(&self, file: &File, pt: Option<&mut PollTable<'_>>) -> u16 {
        let Some(client) = file.private_arc::<EvdevClient>() else {
            return POLLHUP | POLLERR;
        };
        if let Some(pt) = pt {
            pt.poll_wait(&client.wq);
        }
        if client.is_dead() {
            return POLLHUP | POLLERR;
        }
        let mut mask = POLLOUT | POLLWRNORM;
        if client.ring.lock().has_packet() {
            mask |= POLLIN | POLLRDNORM;
        }
        mask
    }

    fn ioctl(&self, file: &File, cmd: u32, arg: u64) -> Result<i64, KernelError> {
        let Some(client) = file.private_arc::<EvdevClient>() else {
            return Err(KernelError::NoDevice);
        };
        if client.is_dead() {
            return Err(KernelError::NoDevice);
        }
        evdev_ioctl(&client, cmd, arg)
    }
}

/// Copy NUL-terminated string into user buffer of size `maxlen` (Linux `str_to_user`).
fn str_to_user(s: &str, user_ptr: u64, maxlen: usize) -> Result<i64, KernelError> {
    if s.is_empty() {
        return Err(KernelError::NotFound);
    }
    let bytes = s.as_bytes();
    let total = bytes.len() + 1;
    let to_copy = total.min(maxlen);
    if to_copy == 0 {
        return Ok(0);
    }
    let data_len = to_copy.min(bytes.len());
    if data_len > 0 {
        copy_to_user(user_ptr, &bytes[..data_len])?;
    }
    if to_copy > bytes.len() {
        copy_to_user(user_ptr.wrapping_add(bytes.len() as u64), &[0u8])?;
    }
    Ok(to_copy as i64)
}

/// Copy bitmap bytes to user buffer (Linux `bits_to_user`).
fn bits_to_user<const W: usize>(
    bm: &Bitmap<W>,
    maxbit: usize,
    user_ptr: u64,
    maxlen: usize,
) -> Result<i64, KernelError> {
    let valid_bytes = maxbit.div_ceil(64) * 8;
    let to_copy = maxlen.min(valid_bytes);
    let mut tmp = [0u8; 128];
    let n = to_copy.min(tmp.len());
    let written = bm.copy_bytes(&mut tmp[..n], maxbit);
    if written < n {
        tmp[written..n].fill(0);
    }
    if n > 0 {
        copy_to_user(user_ptr, &tmp[..n])?;
    }
    Ok(n as i64)
}

fn evdev_ioctl(client: &Arc<EvdevClient>, cmd: u32, arg: u64) -> Result<i64, KernelError> {
    if ioc_type(cmd) != b'E' {
        return Err(KernelError::NotTty);
    }
    let nr = ioc_nr(cmd);
    let dir = ioc_dir(cmd);
    let size = ioc_size(cmd);
    let dev = &client.evdev.dev;

    match (nr, dir) {
        // EVIOCGVERSION
        (0x01, IOC_READ) => {
            put_user(arg, EV_VERSION)?;
            Ok(0)
        }
        // EVIOCGID
        (0x02, IOC_READ) => {
            put_user(arg, dev.id)?;
            Ok(0)
        }
        // EVIOCGREP
        (0x03, IOC_READ) => {
            let rep = {
                let st = dev.event_lock.lock();
                if !st.caps.evbit.test(usize::from(EV_REP)) {
                    return Err(KernelError::OperationNotSupported);
                }
                st.rep
            };
            put_user(arg, rep)?;
            Ok(0)
        }
        // EVIOCSREP
        (0x03, IOC_WRITE) => {
            let rep: [u32; 2] = get_user(arg)?;
            {
                let mut st = dev.event_lock.lock();
                if !st.caps.evbit.test(usize::from(EV_REP)) {
                    return Err(KernelError::OperationNotSupported);
                }
                st.rep = rep;
            }
            Ok(0)
        }
        // EVIOCGKEYCODE / EVIOCGKEYCODE_V2
        (0x04, IOC_READ) => {
            if size == 8 {
                let pair: [u32; 2] = get_user(arg)?;
                let mut ke = InputKeymapEntry {
                    flags: 0,
                    len: 4,
                    index: 0,
                    keycode: 0,
                    scancode: [0; 32],
                };
                ke.scancode[..4].copy_from_slice(&pair[0].to_ne_bytes());
                dev.get_keycode(&mut ke)?;
                put_user(arg, [pair[0], ke.keycode])?;
                Ok(0)
            } else if size == size_of::<InputKeymapEntry>() {
                let mut ke: InputKeymapEntry = get_user(arg)?;
                dev.get_keycode(&mut ke)?;
                put_user(arg, ke)?;
                Ok(0)
            } else {
                Err(KernelError::InvalidArgument)
            }
        }
        // EVIOCSKEYCODE / EVIOCSKEYCODE_V2
        (0x04, IOC_WRITE) => {
            if size == 8 {
                let pair: [u32; 2] = get_user(arg)?;
                let mut ke = InputKeymapEntry {
                    flags: 0,
                    len: 4,
                    index: 0,
                    keycode: pair[1],
                    scancode: [0; 32],
                };
                ke.scancode[..4].copy_from_slice(&pair[0].to_ne_bytes());
                dev.set_keycode(&ke)?;
                Ok(0)
            } else if size == size_of::<InputKeymapEntry>() {
                let ke: InputKeymapEntry = get_user(arg)?;
                dev.set_keycode(&ke)?;
                Ok(0)
            } else {
                Err(KernelError::InvalidArgument)
            }
        }
        // EVIOCGNAME / EVIOCGPHYS / EVIOCGUNIQ / EVIOCGPROP
        (0x06, IOC_READ) => str_to_user(&dev.name, arg, size),
        (0x07, IOC_READ) => str_to_user(&dev.phys, arg, size),
        (0x08, IOC_READ) => str_to_user(&dev.uniq, arg, size),
        (0x09, IOC_READ) => {
            let prop = dev.event_lock.lock().caps.propbit;
            bits_to_user(&prop, INPUT_PROP_CNT, arg, size)
        }
        // EVIOCGKEY / EVIOCGLED / EVIOCGSND / EVIOCGSW
        (0x18, IOC_READ) => {
            let bm = dev.event_lock.lock().key;
            bits_to_user(&bm, KEY_CNT, arg, size)
        }
        (0x19, IOC_READ) => {
            let bm = dev.event_lock.lock().led;
            bits_to_user(&bm, LED_CNT, arg, size)
        }
        (0x1a, IOC_READ) => {
            let bm = dev.event_lock.lock().snd;
            bits_to_user(&bm, SND_CNT, arg, size)
        }
        (0x1b, IOC_READ) => {
            let bm = dev.event_lock.lock().sw;
            bits_to_user(&bm, SW_CNT, arg, size)
        }
        // EVIOCGBIT(ev, len)
        (0x20..=0x3f, IOC_READ) => {
            let ev = u16::from(nr - 0x20);
            let caps = dev.event_lock.lock().caps.clone();
            match ev {
                0 => bits_to_user(&caps.evbit, EV_CNT, arg, size),
                EV_KEY => bits_to_user(&caps.keybit, KEY_CNT, arg, size),
                EV_REL => bits_to_user(&caps.relbit, REL_CNT, arg, size),
                EV_ABS => bits_to_user(&caps.absbit, ABS_CNT, arg, size),
                EV_MSC => bits_to_user(&caps.mscbit, MSC_CNT, arg, size),
                EV_LED => bits_to_user(&caps.ledbit, LED_CNT, arg, size),
                EV_SND => bits_to_user(&caps.sndbit, SND_CNT, arg, size),
                EV_SW => bits_to_user(&caps.swbit, SW_CNT, arg, size),
                _ => {
                    let zero = Bitmap::<1>::new();
                    bits_to_user(&zero, 64, arg, size)
                }
            }
        }
        // EVIOCGABS(abs)
        (0x40..=0x7f, IOC_READ) => {
            let abs = usize::from(nr - 0x40);
            let info = dev
                .event_lock
                .lock()
                .absinfo
                .as_ref()
                .map_or_else(InputAbsInfo::default, |a| a[abs]);
            put_user(arg, info)?;
            Ok(0)
        }
        // EVIOCSABS(abs)
        (0xc0..=0xff, IOC_WRITE) => {
            let abs = usize::from(nr - 0xc0);
            let info: InputAbsInfo = get_user(arg)?;
            let mut st = dev.event_lock.lock();
            let Some(ref mut arr) = st.absinfo else {
                return Err(KernelError::InvalidArgument);
            };
            arr[abs] = info;
            Ok(0)
        }
        // EVIOCGRAB
        (0x90, IOC_WRITE) => {
            let _m = client.evdev.mutex.lock();
            let Some(handle) = client.evdev.upgrade_handle() else {
                return Err(KernelError::NoDevice);
            };
            if arg != 0 {
                // Grab (Linux `evdev_grab` returns -EBUSY even if already grabbed by self).
                {
                    let mut g = client.evdev.clients.lock();
                    if g.grab_client_id.is_some() {
                        return Err(KernelError::Busy);
                    }
                    g.grab_client_id = Some(client.id);
                }
                if let Err(e) = input_grab_device(&handle) {
                    let mut g = client.evdev.clients.lock();
                    if g.grab_client_id == Some(client.id) {
                        g.grab_client_id = None;
                    }
                    return Err(e);
                }
                Ok(0)
            } else {
                // Ungrab
                let was_mine = {
                    let mut g = client.evdev.clients.lock();
                    if g.grab_client_id == Some(client.id) {
                        g.grab_client_id = None;
                        true
                    } else {
                        false
                    }
                };
                if !was_mine {
                    return Err(KernelError::InvalidArgument);
                }
                input_release_device(&handle);
                Ok(0)
            }
        }
        // EVIOCREVOKE
        (0x91, IOC_WRITE) => {
            if arg != 0 {
                return Err(KernelError::InvalidArgument);
            }
            let _m = client.evdev.mutex.lock();
            client.revoked.store(true, Ordering::Release);
            let was_grabber = {
                let mut g = client.evdev.clients.lock();
                if g.grab_client_id == Some(client.id) {
                    g.grab_client_id = None;
                    true
                } else {
                    false
                }
            };
            if was_grabber && let Some(h) = client.evdev.upgrade_handle() {
                input_release_device(&h);
            }
            client.wq.wake_all();
            Ok(0)
        }
        // EVIOCGMASK
        (0x92, IOC_READ) => {
            let mask: InputMask = get_user(arg)?;
            if mask.type_ > EV_MAX as u32 {
                return Err(KernelError::InvalidArgument);
            }
            let total_sz = mask.codes_size as usize;
            let mut tmp = [0u8; 128];
            let sz = total_sz.min(tmp.len());
            {
                let ring = client.ring.lock();
                let m = &ring.masks;
                let copied = match mask.type_ as u16 {
                    0 => m.ev.copy_bytes(&mut tmp[..sz], EV_CNT),
                    EV_KEY => m.key.copy_bytes(&mut tmp[..sz], KEY_CNT),
                    EV_REL => m.rel.copy_bytes(&mut tmp[..sz], REL_CNT),
                    EV_ABS => m.abs.copy_bytes(&mut tmp[..sz], ABS_CNT),
                    EV_MSC => m.msc.copy_bytes(&mut tmp[..sz], MSC_CNT),
                    EV_SW => m.sw.copy_bytes(&mut tmp[..sz], SW_CNT),
                    EV_LED => m.led.copy_bytes(&mut tmp[..sz], LED_CNT),
                    EV_SND => m.snd.copy_bytes(&mut tmp[..sz], SND_CNT),
                    _ => 0,
                };
                if copied < sz {
                    tmp[copied..sz].fill(0);
                }
            }
            if sz > 0 {
                copy_to_user(mask.codes_ptr, &tmp[..sz])?;
            }
            // Zero any caller bytes beyond our 128-byte bitmap window.
            if total_sz > tmp.len() {
                let zeros = [0u8; 128];
                let mut off = tmp.len();
                while off < total_sz {
                    let chunk = (total_sz - off).min(zeros.len());
                    copy_to_user(mask.codes_ptr.wrapping_add(off as u64), &zeros[..chunk])?;
                    off += chunk;
                }
            }
            Ok(0)
        }
        // EVIOCSMASK
        (0x93, IOC_WRITE) => {
            let mask: InputMask = get_user(arg)?;
            if mask.type_ > EV_MAX as u32 {
                return Err(KernelError::InvalidArgument);
            }
            let mut tmp = [0u8; 128];
            let sz = (mask.codes_size as usize).min(tmp.len());
            if sz > 0 {
                copy_from_user(&mut tmp[..sz], mask.codes_ptr, sz)?;
            }
            let mut ring = client.ring.lock();
            let m = &mut ring.masks;
            match mask.type_ as u16 {
                0 => m.ev.load_bytes(&tmp[..sz]),
                EV_KEY => m.key.load_bytes(&tmp[..sz]),
                EV_REL => m.rel.load_bytes(&tmp[..sz]),
                EV_ABS => m.abs.load_bytes(&tmp[..sz]),
                EV_MSC => m.msc.load_bytes(&tmp[..sz]),
                EV_SW => m.sw.load_bytes(&tmp[..sz]),
                EV_LED => m.led.load_bytes(&tmp[..sz]),
                EV_SND => m.snd.load_bytes(&tmp[..sz]),
                _ => {}
            }
            Ok(0)
        }
        // EVIOCSCLOCKID
        (0xa0, IOC_WRITE) => {
            let clk: i32 = get_user(arg)?;
            if clk != CLOCK_REALTIME && clk != CLOCK_MONOTONIC && clk != CLOCK_BOOTTIME {
                return Err(KernelError::InvalidArgument);
            }
            let prev = i32::from(client.clk_type.swap(clk as u8, Ordering::AcqRel));
            if prev != clk {
                client.ring.lock().clear();
            }
            Ok(0)
        }
        _ => Err(KernelError::NotTty),
    }
}

// =============================================================================
// `evdev` InputHandler registration
// =============================================================================

/// Allocated `event0..event31` minor slots (guarded by `INPUT_MUTEX`).
static EVDEV_TABLE: Mutex<[Option<Arc<Evdev>>; EVDEV_MINORS]> =
    Mutex::new([const { None }; EVDEV_MINORS]);

struct EvdevHandler;

static EVDEV_HANDLER: EvdevHandler = EvdevHandler;

impl InputHandler for EvdevHandler {
    fn name(&self) -> &'static str {
        "evdev"
    }

    fn match_dev(&self, _dev: &InputDev) -> bool {
        true
    }

    fn connect(&self, dev: &Arc<InputDev>) -> Result<Arc<InputHandle>, KernelError> {
        let minor = {
            let tbl = EVDEV_TABLE.lock();
            tbl.iter()
                .position(Option::is_none)
                .ok_or(KernelError::NoSpace)?
        };
        let name = format!("event{}", minor);
        let mut client_vec = Vec::new();
        client_vec
            .try_reserve(8)
            .map_err(|_| KernelError::OutOfMemory)?;

        let evdev = try_arc(Evdev {
            minor,
            dev: Arc::clone(dev),
            handle: spin::Once::new(),
            mutex: Mutex::new(()),
            sysfs_dev: Mutex::new(None),
            clients: IrqSpinlock::new(EvdevClients {
                list: client_vec,
                grab_client_id: None,
            }),
            exist: AtomicBool::new(true),
        })?;

        let handle = InputHandle::new(
            Arc::clone(dev),
            &EVDEV_HANDLER,
            Arc::clone(&evdev) as Arc<dyn core::any::Any + Send + Sync>,
        )?;
        evdev.handle.call_once(|| Arc::downgrade(&handle));
        input_register_handle(&handle)?;

        let devt = DevId::new(major::INPUT, EVDEV_MINOR_BASE + minor as u16);
        EVDEV_TABLE.lock()[minor] = Some(Arc::clone(&evdev));

        let parent = dev.sysfs_device();
        let sdev = match device_create(DeviceInfo {
            class: Some(&INPUT_CLASS),
            parent: parent.as_ref(),
            devt: Some(devt),
            ..DeviceInfo::named(&name)
        }) {
            Ok(s) => s,
            Err(e) => {
                EVDEV_TABLE.lock()[minor] = None;
                input_unregister_handle(&handle);
                return Err(e);
            }
        };
        *evdev.sysfs_dev.lock() = Some(sdev);
        Ok(handle)
    }

    fn disconnect(&self, handle: &Arc<InputHandle>) {
        let Ok(evdev) = handle.private.clone().downcast::<Evdev>() else {
            return;
        };
        evdev.exist.store(false, Ordering::Release);
        EVDEV_TABLE.lock()[evdev.minor] = None;

        // Wake all waiting clients so read()/poll() observe ENODEV / POLLHUP
        // (take the Vec out to avoid allocating inside the IrqSpinlock).
        let clients = core::mem::take(&mut evdev.clients.lock().list);
        for c in &clients {
            c.wq.wake_all();
        }

        let sdev = evdev.sysfs_dev.lock().take();
        if let Some(sdev) = sdev {
            sdev.del();
        }
        input_unregister_handle(handle);
    }

    fn event(&self, handle: &InputHandle, type_: u16, code: u16, value: i32) {
        if let Some(evdev) = handle.private.downcast_ref::<Evdev>() {
            evdev.pass_event(type_, code, value);
        }
    }
}

/// Register `/dev/input/event0..event31` chardev slots and the `evdev` handler.
pub fn init() {
    for (minor, &name) in EVDEV_NAMES.iter().enumerate() {
        let devt = DevId::new(major::INPUT, EVDEV_MINOR_BASE + minor as u16);
        let _ = register_chardev(
            devt,
            crate::util::kalloc::arc_nofail(EvdevSlotCharDevice { minor, name }),
        );
    }
    let _ = input_register_handler(&EVDEV_HANDLER);
}
