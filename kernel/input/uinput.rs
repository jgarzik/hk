//! Userspace virtual input device driver (`/dev/uinput`, misc minor 223,
//! Linux `drivers/input/misc/uinput.c`).
//!
//! Allows userspace (and our differential `INPUT` / `KBD` tests) to create
//! virtual [`InputDev`]s via `UI_DEV_SETUP` / `UI_ABS_SETUP` (or legacy
//! `write(uinput_user_dev)`) + `UI_DEV_CREATE`, inject `InputEvent`s via
//! `write()`, discover the created sysfs name via `UI_GET_SYSNAME`, and read
//! back device-directed `EV_LED`/`EV_SND` events via `read()`/`poll()`.

use alloc::string::String;
use alloc::sync::Arc;
use core::mem::size_of;
use core::sync::atomic::{AtomicBool, Ordering};

use crate::fs::File;
use crate::fs::chardev::{CharDevice, register_misc_device};
use crate::fs::flags::O_NONBLOCK;
use crate::fs::iov_iter::{IovDest, IovSource};
use crate::io::poll::{POLLIN, POLLOUT, POLLRDNORM, POLLWRNORM, PollTable};
use crate::sync::IrqSpinlock;
use crate::sync::Mutex;
use crate::sync::waitqueue::WaitQueue;
use crate::uaccess::{copy_to_user, get_user, put_user};
use crate::util::error::KernelError;
use crate::util::kalloc::try_arc;
use crate::util::pod::{FromBytes, IntoBytes};

use super::codes::{
    ABS_CNT, EV_ABS, EV_CNT, EV_MAX, INPUT_PROP_CNT, InputAbsInfo, InputEvent, InputId, KEY_CNT,
    LED_CNT, MSC_CNT, REL_CNT, SND_CNT, SW_CNT,
};
use super::{
    InputCaps, InputDev, InputDevConfig, InputDevOps, input_event, input_register_device,
    input_unregister_device,
};

/// Linux `UINPUT_MINOR` (include/linux/miscdevice.h).
const UINPUT_MINOR: u16 = 223;
/// Linux `UINPUT_VERSION` (include/uapi/linux/uinput.h).
const UINPUT_VERSION: u32 = 5;
const UINPUT_MAX_NAME_SIZE: usize = 80;
const FEEDBACK_RING_CAP: usize = 32;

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

/// Linux `struct uinput_setup` (92 bytes).
#[repr(C)]
#[derive(Clone, Copy)]
struct UinputSetup {
    id: InputId,
    name: [u8; UINPUT_MAX_NAME_SIZE],
    ff_effects_max: u32,
}

/// Linux `struct uinput_abs_setup` (28 bytes).
#[repr(C)]
#[derive(Clone, Copy)]
struct UinputAbsSetup {
    code: u16,
    _pad: u16,
    absinfo: InputAbsInfo,
}

/// Linux legacy `struct uinput_user_dev` (1116 bytes).
#[repr(C)]
#[derive(Clone, Copy)]
struct UinputUserDev {
    name: [u8; UINPUT_MAX_NAME_SIZE],
    id: InputId,
    ff_effects_max: u32,
    absmax: [i32; ABS_CNT],
    absmin: [i32; ABS_CNT],
    absfuzz: [i32; ABS_CNT],
    absflat: [i32; ABS_CNT],
}

crate::pod!(
    UinputSetup { id, name, ff_effects_max };
    UinputAbsSetup { code, _pad, absinfo };
    UinputUserDev { name, id, ff_effects_max, absmax, absmin, absfuzz, absflat };
);

fn cstr_from_buf(buf: &[u8]) -> String {
    let len = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    String::from_utf8_lossy(&buf[..len]).into_owned()
}

struct FeedbackRing {
    buf: alloc::boxed::Box<[InputEvent; FEEDBACK_RING_CAP]>,
    head: usize,
    tail: usize,
}

impl FeedbackRing {
    fn try_new() -> Result<Self, KernelError> {
        let buf = crate::util::kalloc::try_box_array(|| InputEvent {
            tv_sec: 0,
            tv_usec: 0,
            type_: 0,
            code: 0,
            value: 0,
        })?;
        Ok(Self {
            buf,
            head: 0,
            tail: 0,
        })
    }

    fn is_empty(&self) -> bool {
        self.head == self.tail
    }

    fn push(&mut self, ev: InputEvent) {
        let mask = FEEDBACK_RING_CAP - 1;
        let next = (self.head + 1) & mask;
        if next == self.tail {
            self.tail = (self.tail + 1) & mask;
        }
        self.buf[self.head] = ev;
        self.head = next;
    }

    fn pop(&mut self) -> Option<InputEvent> {
        if self.head == self.tail {
            return None;
        }
        let ev = self.buf[self.tail];
        self.tail = (self.tail + 1) & (FEEDBACK_RING_CAP - 1);
        Some(ev)
    }
}

/// Shared feedback channel from `InputDevOps::event` back to the uinput fd reader.
struct UinputFeedback {
    ring: IrqSpinlock<FeedbackRing>,
    wq: WaitQueue,
    created: AtomicBool,
}

impl InputDevOps for UinputFeedback {
    fn event(&self, _dev: &InputDev, type_: u16, code: u16, value: i32) -> Result<(), KernelError> {
        let ns = crate::time::realtime_ns();
        let ev = InputEvent {
            tv_sec: (ns / 1_000_000_000) as i64,
            tv_usec: ((ns % 1_000_000_000) / 1_000) as i64,
            type_,
            code,
            value,
        };
        self.ring.lock().push(ev);
        self.wq.wake_all();
        Ok(())
    }
}

#[derive(PartialEq, Eq)]
enum UinputPhase {
    New,
    SetupDone,
    Created,
}

struct UinputState {
    phase: UinputPhase,
    name: String,
    phys: String,
    id: InputId,
    caps: InputCaps,
    absinfo: alloc::boxed::Box<[InputAbsInfo; ABS_CNT]>,
    dev: Option<Arc<InputDev>>,
}

impl UinputState {
    fn try_new() -> Result<Self, KernelError> {
        Ok(Self {
            phase: UinputPhase::New,
            name: String::new(),
            phys: String::new(),
            id: InputId::default(),
            caps: InputCaps::default(),
            absinfo: super::alloc_absinfo_box()?,
            dev: None,
        })
    }

    fn reset_in_place(&mut self) {
        self.phase = UinputPhase::New;
        self.name.clear();
        self.phys.clear();
        self.id = InputId::default();
        self.caps = InputCaps::default();
        self.absinfo.fill(InputAbsInfo::default());
        self.dev = None;
    }
}

/// Per-open `/dev/uinput` instance.
struct UinputFile {
    state: Mutex<UinputState>,
    feedback: Arc<UinputFeedback>,
}

impl UinputFile {
    fn destroy_locked(st: &mut UinputState, feedback: &UinputFeedback) {
        feedback.created.store(false, Ordering::Release);
        if let Some(dev) = st.dev.take() {
            input_unregister_device(&dev);
        }
        st.reset_in_place();
        {
            let mut ring = feedback.ring.lock();
            ring.head = 0;
            ring.tail = 0;
        }
        feedback.wq.wake_all();
    }
}

struct UinputCharDevice;

impl CharDevice for UinputCharDevice {
    fn name(&self) -> &str {
        "uinput"
    }

    fn can_poll(&self) -> bool {
        true
    }

    fn open(&self, file: &File) -> Result<(), KernelError> {
        let ring = FeedbackRing::try_new()?;
        let feedback = try_arc(UinputFeedback {
            ring: IrqSpinlock::new(ring),
            wq: WaitQueue::new(),
            created: AtomicBool::new(false),
        })?;
        let state = UinputState::try_new()?;
        let uf = crate::util::kalloc::try_arc_with(|| UinputFile {
            state: Mutex::new(state),
            feedback,
        })?;
        file.private.call_once(|| uf);
        Ok(())
    }

    fn release(&self, file: &File) {
        if let Some(uf) = file.private_arc::<UinputFile>() {
            let mut st = uf.state.lock();
            UinputFile::destroy_locked(&mut st, &uf.feedback);
        }
    }

    fn read(&self, file: &File, to: &mut IovDest<'_>) -> Result<usize, KernelError> {
        let Some(uf) = file.private_arc::<UinputFile>() else {
            return Err(KernelError::NoDevice);
        };
        let ev_sz = size_of::<InputEvent>();
        if to.len() < ev_sz {
            return Err(KernelError::InvalidArgument);
        }
        let nonblock = (file.get_flags() & O_NONBLOCK) != 0;
        let mut out_bytes = 0usize;
        loop {
            if !uf.feedback.created.load(Ordering::Acquire) {
                return Err(KernelError::NoDevice);
            }
            while to.len() >= ev_sz {
                let ev = uf.feedback.ring.lock().pop();
                let Some(ev) = ev else {
                    break;
                };
                to.copy_to(ev.as_bytes())?;
                out_bytes += ev_sz;
            }
            if out_bytes > 0 {
                return Ok(out_bytes);
            }
            if nonblock {
                return Err(KernelError::WouldBlock);
            }
            uf.feedback.wq.wait_event_interruptible(|| {
                !uf.feedback.ring.lock().is_empty() || !uf.feedback.created.load(Ordering::Acquire)
            })?;
        }
    }

    fn write(&self, file: &File, from: &mut IovSource<'_>) -> Result<usize, KernelError> {
        let Some(uf) = file.private_arc::<UinputFile>() else {
            return Err(KernelError::NoDevice);
        };
        let dev_opt = {
            let st = uf.state.lock();
            if st.phase == UinputPhase::Created {
                st.dev.clone()
            } else {
                None
            }
        };

        if let Some(dev) = dev_opt {
            // Created: inject one or more InputEvents.
            let ev_sz = size_of::<InputEvent>();
            if from.len() < ev_sz {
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
                    input_event(&dev, ev.type_, ev.code, ev.value);
                }
                written += ev_sz;
            }
            return Ok(written);
        }

        // Legacy setup via `write(struct uinput_user_dev)`.
        // Parse directly from the heap buffer instead of copying the 1116 B
        // `UinputUserDev` onto the kernel stack.
        let legacy_sz = size_of::<UinputUserDev>();
        if from.len() != legacy_sz {
            return Err(KernelError::InvalidArgument);
        }
        let mut buf = crate::util::kmem::try_vec(legacy_sz, 0u8)?;
        let n = from.copy_from(&mut buf)?;
        if n != legacy_sz {
            return Err(KernelError::BadAddress);
        }
        let name = cstr_from_buf(&buf[..UINPUT_MAX_NAME_SIZE]);
        if name.is_empty() {
            return Err(KernelError::InvalidArgument);
        }
        let id_off = core::mem::offset_of!(UinputUserDev, id);
        let id = InputId::read_from(&buf[id_off..id_off + size_of::<InputId>()])
            .ok_or(KernelError::InvalidArgument)?;
        let read_i32 = |off: usize, idx: usize| -> i32 {
            let p = off + idx * 4;
            i32::from_ne_bytes([buf[p], buf[p + 1], buf[p + 2], buf[p + 3]])
        };
        let absmax_off = core::mem::offset_of!(UinputUserDev, absmax);
        let absmin_off = core::mem::offset_of!(UinputUserDev, absmin);
        let absfuzz_off = core::mem::offset_of!(UinputUserDev, absfuzz);
        let absflat_off = core::mem::offset_of!(UinputUserDev, absflat);
        let mut st = uf.state.lock();
        if st.phase == UinputPhase::Created {
            return Err(KernelError::InvalidArgument);
        }
        st.name = name;
        st.id = id;
        for i in 0..ABS_CNT {
            st.absinfo[i].maximum = read_i32(absmax_off, i);
            st.absinfo[i].minimum = read_i32(absmin_off, i);
            st.absinfo[i].fuzz = read_i32(absfuzz_off, i);
            st.absinfo[i].flat = read_i32(absflat_off, i);
        }
        st.phase = UinputPhase::SetupDone;
        Ok(legacy_sz)
    }

    fn poll(&self, file: &File, pt: Option<&mut PollTable<'_>>) -> u16 {
        let Some(uf) = file.private_arc::<UinputFile>() else {
            return 0;
        };
        if let Some(pt) = pt {
            pt.poll_wait(&uf.feedback.wq);
        }
        let mut mask = POLLOUT | POLLWRNORM;
        if !uf.feedback.ring.lock().is_empty() {
            mask |= POLLIN | POLLRDNORM;
        }
        mask
    }

    fn ioctl(&self, file: &File, cmd: u32, arg: u64) -> Result<i64, KernelError> {
        let Some(uf) = file.private_arc::<UinputFile>() else {
            return Err(KernelError::NoDevice);
        };
        if ioc_type(cmd) != b'U' {
            return Err(KernelError::NotTty);
        }
        let nr = ioc_nr(cmd);
        let dir = ioc_dir(cmd);
        let size = ioc_size(cmd);

        match (nr, dir) {
            // UI_DEV_CREATE
            (1, _) => {
                let mut st = uf.state.lock();
                if st.phase != UinputPhase::SetupDone || st.name.is_empty() {
                    return Err(KernelError::InvalidArgument);
                }
                let abs = if st.caps.evbit.test(usize::from(EV_ABS)) {
                    let mut copy = super::alloc_absinfo_box()?;
                    copy.copy_from_slice(&st.absinfo[..]);
                    Some(copy)
                } else {
                    None
                };
                let dev = InputDev::try_new(InputDevConfig {
                    name: st.name.clone(),
                    phys: st.phys.clone(),
                    uniq: String::new(),
                    id: st.id,
                    caps: st.caps.clone(),
                    absinfo: abs,
                    keycode_map: alloc::vec::Vec::new(),
                    ops: Some(Arc::clone(&uf.feedback) as Arc<dyn InputDevOps>),
                })?;
                input_register_device(Arc::clone(&dev))?;
                st.dev = Some(dev);
                st.phase = UinputPhase::Created;
                uf.feedback.created.store(true, Ordering::Release);
                Ok(0)
            }
            // UI_DEV_DESTROY
            (2, _) => {
                let mut st = uf.state.lock();
                UinputFile::destroy_locked(&mut st, &uf.feedback);
                Ok(0)
            }
            // UI_DEV_SETUP
            (3, IOC_WRITE) => {
                let setup: UinputSetup = get_user(arg)?;
                let name = cstr_from_buf(&setup.name);
                if name.is_empty() {
                    return Err(KernelError::InvalidArgument);
                }
                let mut st = uf.state.lock();
                if st.phase == UinputPhase::Created {
                    return Err(KernelError::InvalidArgument);
                }
                st.name = name;
                st.id = setup.id;
                st.phase = UinputPhase::SetupDone;
                Ok(0)
            }
            // UI_ABS_SETUP
            (4, IOC_WRITE) => {
                let setup: UinputAbsSetup = get_user(arg)?;
                let code = usize::from(setup.code);
                if code >= ABS_CNT {
                    return Err(KernelError::InvalidArgument);
                }
                let mut st = uf.state.lock();
                if st.phase == UinputPhase::Created {
                    return Err(KernelError::InvalidArgument);
                }
                st.caps.evbit.set(usize::from(EV_ABS));
                st.caps.absbit.set(code);
                st.absinfo[code] = setup.absinfo;
                Ok(0)
            }
            // UI_GET_SYSNAME(len)
            (44, IOC_READ) => {
                let sysname = {
                    let st = uf.state.lock();
                    if st.phase != UinputPhase::Created {
                        return Err(KernelError::InvalidArgument);
                    }
                    st.dev
                        .as_ref()
                        .and_then(|d| d.sysfs_name())
                        .ok_or(KernelError::InvalidArgument)?
                };
                let bytes = sysname.as_bytes();
                let total = bytes.len() + 1;
                let to_copy = total.min(size);
                let data_len = to_copy.min(bytes.len());
                if data_len > 0 {
                    copy_to_user(arg, &bytes[..data_len])?;
                }
                if to_copy > bytes.len() {
                    copy_to_user(arg.wrapping_add(bytes.len() as u64), &[0u8])?;
                }
                Ok(to_copy as i64)
            }
            // UI_GET_VERSION
            (45, IOC_READ) => {
                put_user(arg, UINPUT_VERSION)?;
                Ok(0)
            }
            // UI_SET_EVBIT .. UI_SET_PROPBIT (arg is bit number by value, except UI_SET_PHYS)
            (100, IOC_WRITE) => {
                let bit = arg as usize;
                if bit > EV_MAX || bit >= EV_CNT {
                    return Err(KernelError::InvalidArgument);
                }
                let mut st = uf.state.lock();
                if st.phase == UinputPhase::Created {
                    return Err(KernelError::InvalidArgument);
                }
                st.caps.evbit.set(bit);
                Ok(0)
            }
            (101, IOC_WRITE) => {
                let bit = arg as usize;
                if bit >= KEY_CNT {
                    return Err(KernelError::InvalidArgument);
                }
                let mut st = uf.state.lock();
                if st.phase == UinputPhase::Created {
                    return Err(KernelError::InvalidArgument);
                }
                st.caps.keybit.set(bit);
                Ok(0)
            }
            (102, IOC_WRITE) => {
                let bit = arg as usize;
                if bit >= REL_CNT {
                    return Err(KernelError::InvalidArgument);
                }
                let mut st = uf.state.lock();
                if st.phase == UinputPhase::Created {
                    return Err(KernelError::InvalidArgument);
                }
                st.caps.relbit.set(bit);
                Ok(0)
            }
            (103, IOC_WRITE) => {
                let bit = arg as usize;
                if bit >= ABS_CNT {
                    return Err(KernelError::InvalidArgument);
                }
                let mut st = uf.state.lock();
                if st.phase == UinputPhase::Created {
                    return Err(KernelError::InvalidArgument);
                }
                st.caps.absbit.set(bit);
                Ok(0)
            }
            (104, IOC_WRITE) => {
                let bit = arg as usize;
                if bit >= MSC_CNT {
                    return Err(KernelError::InvalidArgument);
                }
                let mut st = uf.state.lock();
                if st.phase == UinputPhase::Created {
                    return Err(KernelError::InvalidArgument);
                }
                st.caps.mscbit.set(bit);
                Ok(0)
            }
            (105, IOC_WRITE) => {
                let bit = arg as usize;
                if bit >= LED_CNT {
                    return Err(KernelError::InvalidArgument);
                }
                let mut st = uf.state.lock();
                if st.phase == UinputPhase::Created {
                    return Err(KernelError::InvalidArgument);
                }
                st.caps.ledbit.set(bit);
                Ok(0)
            }
            (106, IOC_WRITE) => {
                let bit = arg as usize;
                if bit >= SND_CNT {
                    return Err(KernelError::InvalidArgument);
                }
                let mut st = uf.state.lock();
                if st.phase == UinputPhase::Created {
                    return Err(KernelError::InvalidArgument);
                }
                st.caps.sndbit.set(bit);
                Ok(0)
            }
            (107, IOC_WRITE) => {
                // UI_SET_FFBIT: accepted as no-op (no force feedback effects yet)
                let st = uf.state.lock();
                if st.phase == UinputPhase::Created {
                    return Err(KernelError::InvalidArgument);
                }
                Ok(0)
            }
            (108, IOC_WRITE) => {
                // UI_SET_PHYS: arg is a user NUL-terminated string pointer
                let mut buf = [0u8; 128];
                let mut len = 0usize;
                while len < buf.len() - 1 {
                    let b: u8 = get_user(arg.wrapping_add(len as u64))?;
                    if b == 0 {
                        break;
                    }
                    buf[len] = b;
                    len += 1;
                }
                let mut st = uf.state.lock();
                if st.phase == UinputPhase::Created {
                    return Err(KernelError::InvalidArgument);
                }
                st.phys = String::from_utf8_lossy(&buf[..len]).into_owned();
                Ok(0)
            }
            (109, IOC_WRITE) => {
                let bit = arg as usize;
                if bit >= SW_CNT {
                    return Err(KernelError::InvalidArgument);
                }
                let mut st = uf.state.lock();
                if st.phase == UinputPhase::Created {
                    return Err(KernelError::InvalidArgument);
                }
                st.caps.swbit.set(bit);
                Ok(0)
            }
            (110, IOC_WRITE) => {
                let bit = arg as usize;
                if bit >= INPUT_PROP_CNT {
                    return Err(KernelError::InvalidArgument);
                }
                let mut st = uf.state.lock();
                if st.phase == UinputPhase::Created {
                    return Err(KernelError::InvalidArgument);
                }
                st.caps.propbit.set(bit);
                Ok(0)
            }
            _ => Err(KernelError::NotTty),
        }
    }
}

/// Register `/dev/uinput` as misc minor 223 (`UINPUT_MINOR`).
pub fn init() {
    let _ = register_misc_device(
        "uinput",
        UINPUT_MINOR,
        crate::util::kalloc::arc_nofail(UinputCharDevice),
    );
}
