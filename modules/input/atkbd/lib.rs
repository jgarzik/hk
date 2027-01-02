//! Loadable x86 AT/PS2 Keyboard Driver (`atkbd.ko`, Linux
//! `drivers/input/keyboard/atkbd.c` + `drivers/input/serio/i8042.c`).
//!
//! Owns the legacy i8042 keyboard controller (`0x60`/`0x64`, IRQ 1) on x86-64,
//! decodes translated Set-2 (Set-1) scancodes including `0xE0`/`0xE1` prefixes,
//! exposes Linux's 512-entry translated keymap for `KDGETKEYCODE`/`KDSETKEYCODE`
//! and `EVIOCGKEYCODE`/`EVIOCSKEYCODE`, and writes keyboard LEDs (`0xED`) via
//! deferred `SYSTEM_WQ` work.

#![cfg_attr(not(test), no_std)]
#![cfg_attr(
    test,
    allow(dead_code, reason = "module entrypoints are cfg(not(test))")
)]

#[cfg(not(test))]
extern crate alloc;

/// Size of Linux `atkbd` scancode-to-keycode table (`ATKBD_KEYMAP_SIZE`).
pub const ATKBD_KEYMAP_SIZE: usize = 512;

/// Linux `atkbd_set2_keycode[256]` (first 256 entries; indices 256..512 are 0 except 259=65, 260=99).
#[rustfmt::skip]
const ATKBD_SET2_KEYCODE: [u16; 261] = [
      0, 67, 65, 63, 61, 59, 60, 88,183, 68, 66, 64, 62, 15, 41,117,
    184, 56, 42, 93, 29, 16,  2,  0,185,  0, 44, 31, 30, 17,  3,  0,
    186, 46, 45, 32, 18,  5,  4, 95,187, 57, 47, 33, 20, 19,  6,183,
    188, 49, 48, 35, 34, 21,  7,184,189,  0, 50, 36, 22,  8,  9,185,
    190, 51, 37, 23, 24, 11, 10,  0,191, 52, 53, 38, 39, 25, 12,  0,
    192, 89, 40,  0, 26, 13,  0,193, 58, 54, 28, 27,  0, 43,  0,194,
      0, 86, 91, 90, 92,  0, 14, 94,  0, 79,124, 75, 71,121,  0,  0,
     82, 83, 80, 76, 77, 72,  1, 69, 87, 78, 81, 74, 55, 73, 70, 99,

      0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,
    217,100,255,  0, 97,165,  0,  0,156,  0,  0,  0,  0,  0,  0,125,
    173,114,  0,113,  0,  0,  0,126,128,  0,  0,140,  0,  0,  0,127,
    159,  0,115,  0,164,  0,  0,116,158,  0,172,166,  0,  0,  0,142,
    157,  0,  0,  0,  0,  0,  0,  0,155,  0, 98,  0,  0,163,  0,  0,
    226,  0,  0,  0,  0,  0,  0,  0,  0,255, 96,  0,  0,  0,143,  0,
      0,  0,  0,  0,  0,  0,  0,  0,  0,107,  0,105,102,  0,  0,112,
    110,111,108,112,106,103,  0,119,  0,118,109,  0, 99,104,119,  0,

      0,  0,  0, 65, 99,
];

/// Linux `atkbd_unxlate_table[128]` mapping translated Set-1 indices to Set-2.
#[rustfmt::skip]
const ATKBD_UNXLATE_TABLE: [u8; 128] = [
      0,118, 22, 30, 38, 37, 46, 54, 61, 62, 70, 69, 78, 85,102, 13,
     21, 29, 36, 45, 44, 53, 60, 67, 68, 77, 84, 91, 90, 20, 28, 27,
     35, 43, 52, 51, 59, 66, 75, 76, 82, 14, 18, 93, 26, 34, 33, 42,
     50, 49, 58, 65, 73, 74, 89,124, 17, 41, 88,  5,  6,  4, 12,  3,
     11,  2, 10,  1,  9,119,126,108,117,125,123,107,115,116,121,105,
    114,122,112,113,127, 96, 97,120,  7, 15, 23, 31, 39, 47, 55, 63,
     71, 79, 86, 94,  8, 16, 24, 32, 40, 48, 56, 64, 72, 80, 87,111,
     19, 25, 57, 81, 83, 92, 95, 98, 99,100,101,103,104,106,109,110,
];

/// Build the 512-entry translated Set-2 keycode table (matching Linux `atkbd_set_keycode_table`).
pub const fn build_translated_keymap() -> [u16; ATKBD_KEYMAP_SIZE] {
    let mut map = [0u16; ATKBD_KEYMAP_SIZE];
    let mut i = 0usize;
    while i < 128 {
        let sc = ATKBD_UNXLATE_TABLE[i] as usize;
        map[i] = ATKBD_SET2_KEYCODE[sc];
        map[i | 0x80] = ATKBD_SET2_KEYCODE[sc | 0x80];
        i += 1;
    }
    map
}

/// Static translated Set-2 keycode table (zero stack & zero heap during `atkbd_init`).
static TRANSLATED_KEYMAP: [u16; ATKBD_KEYMAP_SIZE] = build_translated_keymap();

/// Decoded translated Set-1 scancode event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodedScancode {
    pub scancode: usize,
    pub pressed: bool,
}

/// Stateful translated Set-1 byte decoder (handles `0xE0`/`0xE1` prefixes and protocol bytes).
#[derive(Default)]
pub struct ScancodeDecoder {
    emul: u8,
}

impl ScancodeDecoder {
    pub const fn new() -> Self {
        Self { emul: 0 }
    }

    pub fn feed(&mut self, byte: u8) -> Option<DecodedScancode> {
        match byte {
            0xE0 => {
                self.emul = 1;
                return None;
            }
            0xE1 => {
                self.emul = 2;
                return None;
            }
            // Error bytes reset extended prefix state; ACK/NAK are ignored.
            0x00 | 0xFF => {
                self.emul = 0;
                return None;
            }
            RET_ACK | RET_NAK => {
                return None;
            }
            _ => {}
        }

        let release = (byte & 0x80) != 0;
        let mut code = usize::from(byte & 0x7f);
        if self.emul == 2 {
            // Pause key prefix: `E1 1D 45` / `E1 9D C5`; consume first byte and decode second with `emul == 1`.
            self.emul = 1;
            return None;
        }
        if self.emul == 1 {
            code |= 0x80;
            self.emul = 0;
        }
        Some(DecodedScancode {
            scancode: code,
            pressed: !release,
        })
    }
}

const RET_ACK: u8 = 0xFA;
const RET_NAK: u8 = 0xFE;
const RET_ERR: u8 = 0xFC;

/// What the keyboard said to a byte sent to it
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    Ack,
    /// Send it again
    Nak,
    /// It refused it twice
    Error,
}

/// The keyboard's side of a command (Linux `ps2dev`): its answer to a byte
/// is for the sender, and no key.
#[derive(Default)]
pub struct Replies {
    awaited: bool,
    answer: Option<Answer>,
    /// The command's last byte was refused
    naked: bool,
    /// A key that comes before the answer goes to the readers
    /// (PS2_FLAG_PASS_NOACK)
    pass: bool,
}

impl Replies {
    pub const fn new() -> Self {
        Self {
            awaited: false,
            answer: None,
            naked: false,
            pass: false,
        }
    }

    /// A command that may come between keys begins
    pub fn begin(&mut self) {
        *self = Self {
            pass: true,
            ..Self::new()
        };
    }

    /// A byte is about to be sent
    pub fn expect(&mut self) {
        self.awaited = true;
        self.answer = None;
    }

    pub fn answered(&self) -> bool {
        !self.awaited
    }

    /// Wait no longer: the answer, if it came
    pub fn take(&mut self) -> Option<Answer> {
        self.awaited = false;
        self.answer.take()
    }

    /// Take `byte` if it is the answer (Linux `ps2_handle_ack`). Whether it
    /// is for the readers: until the answer, only one byte is.
    pub fn receive(&mut self, byte: u8) -> bool {
        if !self.awaited {
            return true;
        }
        let answer = match byte {
            RET_ACK => Answer::Ack,
            RET_NAK => Answer::Nak,
            RET_ERR if self.naked => Answer::Error,
            _ => return core::mem::take(&mut self.pass),
        };
        self.naked = answer == Answer::Nak;
        self.answer = Some(answer);
        self.awaited = false;
        false
    }
}

#[cfg(not(test))]
mod ko {
    use alloc::sync::{Arc, Weak};
    use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};

    use hk_mod::drv_abi::HkInputId;
    use hk_mod::err::{EBUSY, ENODEV, ModResult};
    use hk_mod::input::codes::{
        BUS_I8042, EV_KEY, EV_LED, EV_MSC, EV_REP, LED_CAPSL, LED_NUML, LED_SCROLLL, MSC_RAW,
        MSC_SCAN,
    };
    use hk_mod::input::{InputDev, InputDevBuilder, InputDevOps};
    use hk_mod::ioport::PortRange;
    use hk_mod::irq::{IrqRegistration, IrqReturn};
    use hk_mod::sync::{IrqSpinlock, OnceSlot, WaitQueue, udelay};
    use hk_mod::work::Work;
    use hk_mod::{printkln, try_arc};

    use super::{ATKBD_KEYMAP_SIZE, Answer, Replies, ScancodeDecoder, TRANSLATED_KEYMAP};

    /// The i8042's data port
    // SAFETY: the keyboard controller's data port, which this driver
    // alone drives
    const I8042_DATA: PortRange = unsafe { PortRange::new(0x60, 1) };
    /// The i8042's status (read) and command (write) port
    // SAFETY: the keyboard controller's status and command port, which
    // this driver alone drives
    const I8042_CTL: PortRange = unsafe { PortRange::new(0x64, 1) };

    const I8042_STR_OBF: u8 = 0x01;
    const I8042_STR_IBF: u8 = 0x02;
    const I8042_STR_AUXDATA: u8 = 0x20;

    const I8042_CMD_CTL_RCTR: u8 = 0x20;
    const I8042_CMD_CTL_WCTR: u8 = 0x60;
    const I8042_CTR_KBDINT: u8 = 0x01;
    const I8042_CTR_AUXINT: u8 = 0x02;
    const I8042_CTR_KBDDIS: u8 = 0x10;
    const I8042_CTR_AUXDIS: u8 = 0x20;
    const I8042_CTR_XLATE: u8 = 0x40;

    const ATKBD_CMD_SETLEDS: u8 = 0xED;
    const ATKBD_CMD_ENABLE: u8 = 0xF4;
    const ATKBD_KEY_NULL: u16 = 255;

    const KBD_IRQ: u32 = 1;

    /// How long the keyboard has to answer (Linux ps2_do_sendbyte)
    const ANSWER_MS: u64 = 200;

    struct HwState {
        decoder: ScancodeDecoder,
        replies: Replies,
    }

    struct AtkbdShared {
        hw: IrqSpinlock<HwState>,
        /// Woken when the keyboard answered
        answered: WaitQueue,
        input: InputDev,
        led_bits: Arc<AtomicU8>,
        unloading: Arc<AtomicBool>,
    }

    struct AtkbdState {
        shared: Arc<AtkbdShared>,
        irq: Option<IrqRegistration>,
        led_work: Arc<Work>,
    }

    impl Drop for AtkbdState {
        fn drop(&mut self) {
            self.shared.unloading.store(true, Ordering::Release);
            drop(self.irq.take());
            self.shared.input.unregister();
            self.led_work.flush();
        }
    }

    fn wait_write() -> bool {
        for _ in 0..10_000 {
            if I8042_CTL.inb(0) & I8042_STR_IBF == 0 {
                return true;
            }
            udelay(10);
        }
        false
    }

    fn wait_read() -> bool {
        for _ in 0..10_000 {
            if I8042_CTL.inb(0) & I8042_STR_OBF != 0 {
                return true;
            }
            udelay(10);
        }
        false
    }

    fn i8042_flush() {
        for _ in 0..64 {
            if I8042_CTL.inb(0) & I8042_STR_OBF == 0 {
                break;
            }
            let _ = I8042_DATA.inb(0);
            udelay(10);
        }
    }

    fn i8042_init_port1() -> bool {
        // Probe for controller presence (floating bus reads 0xff).
        if I8042_CTL.inb(0) == 0xff {
            return false;
        }
        i8042_flush();
        if !wait_write() {
            return false;
        }
        I8042_CTL.outb(0, I8042_CMD_CTL_RCTR);
        let ctr = if wait_read() { I8042_DATA.inb(0) } else { 0 };
        // Enable keyboard IRQ + Set-1 translation, enable KBD port, and disable
        // AUX port + AUX IRQ so stray PS/2 mouse bytes cannot wedge the output buffer.
        let new_ctr = (ctr | I8042_CTR_KBDINT | I8042_CTR_XLATE | I8042_CTR_AUXDIS)
            & !(I8042_CTR_KBDDIS | I8042_CTR_AUXINT);
        if wait_write() {
            I8042_CTL.outb(0, I8042_CMD_CTL_WCTR);
            if wait_write() {
                I8042_DATA.outb(0, new_ctr);
            }
        }
        // Enable keyboard scanning; ignore timeout on headless emulators.
        if wait_write() {
            I8042_DATA.outb(0, ATKBD_CMD_ENABLE);
            if wait_read() {
                let _ = I8042_DATA.inb(0);
            }
        }
        true
    }

    fn wait_write_short() -> bool {
        for _ in 0..200 {
            if I8042_CTL.inb(0) & I8042_STR_IBF == 0 {
                return true;
            }
            udelay(10);
        }
        false
    }

    /// Write `byte` to the keyboard, whose answer is for the caller from
    /// then on
    fn write_byte(shared: &AtkbdShared, byte: u8) -> bool {
        // Wait for IBF == 0 outside `hw.lock()` so IRQs stay enabled during spin.
        if !wait_write_short() {
            return false;
        }
        let mut hw = shared.hw.lock();
        if I8042_CTL.inb(0) & I8042_STR_IBF != 0 {
            return false;
        }
        hw.replies.expect();
        I8042_DATA.outb(0, byte);
        true
    }

    /// Send `byte` and wait until the keyboard took it, once more if it asks
    /// for that (Linux ps2_do_sendbyte)
    fn send_byte(shared: &AtkbdShared, byte: u8) -> bool {
        for _ in 0..2 {
            if !write_byte(shared, byte) {
                return false;
            }
            let answered = || shared.hw.lock().replies.answered();
            shared.answered.wait_event_timeout_ms(answered, ANSWER_MS);
            let answer = shared.hw.lock().replies.take();
            if answer != Some(Answer::Nak) {
                return answer == Some(Answer::Ack);
            }
        }
        false
    }

    /// Set the LEDs (Linux atkbd_set_leds). Only the one LED work does, so
    /// no two commands mix.
    fn write_leds(shared: &AtkbdShared) {
        if shared.unloading.load(Ordering::Acquire) {
            return;
        }
        shared.hw.lock().replies.begin();
        if send_byte(shared, ATKBD_CMD_SETLEDS) {
            let bits = shared.led_bits.load(Ordering::Acquire);
            send_byte(shared, bits);
        }
    }

    struct AtkbdLedOps {
        led_bits: Arc<AtomicU8>,
        unloading: Arc<AtomicBool>,
        work: Arc<Work>,
    }

    impl InputDevOps for AtkbdLedOps {
        fn event(&self, type_: u16, code: u16, value: i32) -> i32 {
            if type_ != EV_LED {
                return 0;
            }
            // PS/2 0xED LED bit order: bit 0 = ScrollLock, bit 1 = NumLock, bit 2 = CapsLock.
            let bit: u8 = match code {
                LED_SCROLLL => 1 << 0,
                LED_NUML => 1 << 1,
                LED_CAPSL => 1 << 2,
                _ => return 0,
            };
            if value != 0 {
                self.led_bits.fetch_or(bit, Ordering::AcqRel);
            } else {
                self.led_bits.fetch_and(!bit, Ordering::AcqRel);
            }
            if !self.unloading.load(Ordering::Acquire) {
                let _ = self.work.queue_system();
            }
            0
        }
    }

    fn atkbd_init() -> ModResult<AtkbdState> {
        if !i8042_init_port1() {
            return Err(ENODEV);
        }

        let keymap = &TRANSLATED_KEYMAP;
        let id = HkInputId {
            bustype: BUS_I8042,
            vendor: 0x0001,
            product: 0x0001,
            version: 0xab41,
        };
        let mut builder = InputDevBuilder::try_new(
            "AT Translated Set 2 keyboard",
            "isa0060/serio0/input0",
            "",
            id,
        )?;
        builder.set_evbit(EV_KEY);
        builder.set_evbit(EV_MSC);
        builder.set_evbit(EV_LED);
        builder.set_evbit(EV_REP);
        builder.set_mscbit(MSC_RAW);
        builder.set_mscbit(MSC_SCAN);
        builder.set_ledbit(LED_NUML);
        builder.set_ledbit(LED_CAPSL);
        builder.set_ledbit(LED_SCROLLL);
        for &code in keymap.iter().take(ATKBD_KEYMAP_SIZE) {
            if code != 0 && code != ATKBD_KEY_NULL {
                builder.set_keybit(code);
            }
        }
        builder.set_keymap(keymap.as_slice())?;

        let led_bits_arc = try_arc(AtomicU8::new(0))?;
        let unloading_arc = try_arc(AtomicBool::new(false))?;
        let hw = IrqSpinlock::try_new(
            HwState {
                decoder: ScancodeDecoder::new(),
                replies: Replies::new(),
            },
            1,
        )?;
        let answered = WaitQueue::try_new()?;

        // Defer LED writes via SYSTEM_WQ using a Weak<AtkbdShared> published into
        // a lock-free OnceSlot once `shared` exists (no Arc cycle; flushed in Drop).
        let shared_slot: Arc<OnceSlot<Weak<AtkbdShared>>> = try_arc(OnceSlot::new())?;
        let slot_for_work = Arc::clone(&shared_slot);
        let unloading_for_work = Arc::clone(&unloading_arc);
        let led_work = try_arc(Work::try_new(move || {
            if unloading_for_work.load(Ordering::Acquire) {
                return;
            }
            if let Some(sh) = slot_for_work.get().and_then(Weak::upgrade) {
                write_leds(&sh);
            }
        })?)?;

        builder.set_ops(AtkbdLedOps {
            led_bits: Arc::clone(&led_bits_arc),
            unloading: Arc::clone(&unloading_arc),
            work: Arc::clone(&led_work),
        })?;
        let input = builder.register()?;

        let shared = match try_arc(AtkbdShared {
            hw,
            answered,
            input,
            led_bits: led_bits_arc,
            unloading: Arc::clone(&unloading_arc),
        }) {
            Ok(s) => s,
            Err(e) => {
                unloading_arc.store(true, Ordering::Release);
                led_work.flush();
                return Err(e);
            }
        };

        if shared_slot.set(Arc::downgrade(&shared)).is_err() {
            shared.unloading.store(true, Ordering::Release);
            shared.input.unregister();
            led_work.flush();
            return Err(EBUSY);
        }

        let irq_shared = Arc::clone(&shared);
        let irq = match IrqRegistration::request(KBD_IRQ, move |_irq| {
            let mut raw_bytes = [0u8; 8];
            let mut decoded = [None; 8];
            let mut count = 0usize;
            let mut answers = 0usize;
            {
                let mut hw = irq_shared.hw.lock();
                let mut spins = 0usize;
                while count < raw_bytes.len() && spins < 32 {
                    spins += 1;
                    let status = I8042_CTL.inb(0);
                    if status & I8042_STR_OBF == 0 {
                        break;
                    }
                    let data = I8042_DATA.inb(0);
                    if status & I8042_STR_AUXDATA != 0 {
                        // Drain and discard any stray AUX byte so OBF cannot stay wedged.
                        continue;
                    }
                    if !hw.replies.receive(data) {
                        answers += 1;
                        continue;
                    }
                    raw_bytes[count] = data;
                    decoded[count] = hw.decoder.feed(data);
                    count += 1;
                }
            }
            if answers > 0 {
                irq_shared.answered.wake_all();
            }
            if count == 0 {
                return if answers > 0 {
                    IrqReturn::Handled
                } else {
                    IrqReturn::None
                };
            }
            for i in 0..count {
                irq_shared
                    .input
                    .event(EV_MSC, MSC_RAW, i32::from(raw_bytes[i]));
                if let Some(ev) = decoded[i] {
                    let keycode = irq_shared.input.lookup_keycode(ev.scancode);
                    if keycode != 0 && keycode != ATKBD_KEY_NULL {
                        irq_shared.input.event(EV_MSC, MSC_SCAN, ev.scancode as i32);
                        irq_shared
                            .input
                            .event(EV_KEY, keycode, i32::from(ev.pressed));
                    }
                }
            }
            irq_shared.input.sync();
            IrqReturn::Handled
        }) {
            Ok(reg) => reg,
            Err(e) => {
                shared.unloading.store(true, Ordering::Release);
                shared.input.unregister();
                led_work.flush();
                return Err(e);
            }
        };

        // Drain any byte that arrived between `i8042_init_port1` and `request_irq`
        // so edge-triggered IRQ 1 cannot be missed.
        {
            let _hw = shared.hw.lock();
            i8042_flush();
        }

        // Re-queue initial LED sync now that `shared_slot` is published (in case
        // VT LED sync fired while `shared_slot` was still empty during register).
        let _ = led_work.queue_system();
        printkln!("atkbd: AT Translated Set 2 keyboard registered (i8042 IRQ 1)");
        Ok(AtkbdState {
            shared,
            irq: Some(irq),
            led_work,
        })
    }

    hk_mod::define_module! {
        name: "atkbd",
        license: "MIT",
        description: "AT/PS2 i8042 keyboard driver",
        alias: "acpi*:PNP0303:*",
        state: AtkbdState,
        init: atkbd_init,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An answer goes to the sender, a key before it to the readers
    #[test]
    fn replies_are_no_keys() {
        let mut r = Replies::new();
        // Nobody waits: a byte like any other
        assert!(r.receive(RET_ACK));
        r.begin();
        r.expect();
        assert!(r.receive(0x1e));
        assert!(!r.answered());
        // Only one key passes (Linux ps2_handle_ack)
        assert!(!r.receive(0x9e));
        assert!(!r.receive(RET_ACK));
        assert!(r.answered());
        assert_eq!(r.take(), Some(Answer::Ack));
        assert!(r.receive(0x1e));
    }

    /// An error is an answer only to a byte that was sent again
    #[test]
    fn refused_twice() {
        let mut r = Replies::new();
        r.begin();
        r.expect();
        assert!(r.receive(RET_ERR));
        assert!(!r.receive(RET_NAK));
        assert_eq!(r.take(), Some(Answer::Nak));
        r.expect();
        assert!(!r.receive(RET_ERR));
        assert_eq!(r.take(), Some(Answer::Error));
    }

    /// The sender gave up: what comes later is not its answer
    #[test]
    fn no_answer() {
        let mut r = Replies::new();
        r.begin();
        r.expect();
        assert_eq!(r.take(), None);
        assert!(r.receive(0x1e));
    }

    #[test]
    fn translated_keymap_and_decoder() {
        let map = build_translated_keymap();
        assert_eq!(map[0x1e], 30); // KEY_A
        assert_eq!(map[0x1c], 28); // KEY_ENTER
        assert_eq!(map[0x01], 1); // KEY_ESC
        assert_eq!(map[0x48 | 0x80], 103); // KEY_UP (E0 48)
        assert_eq!(map[0x53 | 0x80], 111); // KEY_DELETE (E0 53)

        let mut dec = ScancodeDecoder::new();
        assert_eq!(
            dec.feed(0x1e),
            Some(DecodedScancode {
                scancode: 0x1e,
                pressed: true
            })
        );
        assert_eq!(
            dec.feed(0x9e),
            Some(DecodedScancode {
                scancode: 0x1e,
                pressed: false
            })
        );
        assert_eq!(dec.feed(0xE0), None);
        assert_eq!(
            dec.feed(0x48),
            Some(DecodedScancode {
                scancode: 0xC8,
                pressed: true
            })
        );
        assert_eq!(dec.feed(0xE0), None);
        assert_eq!(
            dec.feed(0xC8),
            Some(DecodedScancode {
                scancode: 0xC8,
                pressed: false
            })
        );
        // Left Shift press (0x2A) and release (0xAA must NOT be swallowed as BAT)
        assert_eq!(map[0x2a], 42); // KEY_LEFTSHIFT
        assert_eq!(
            dec.feed(0x2a),
            Some(DecodedScancode {
                scancode: 0x2a,
                pressed: true
            })
        );
        assert_eq!(
            dec.feed(0xaa),
            Some(DecodedScancode {
                scancode: 0x2a,
                pressed: false
            })
        );
        // Extended fake-shift break (0xE0 0xAA) must clear emul so next key is normal
        assert_eq!(dec.feed(0xe0), None);
        assert_eq!(
            dec.feed(0xaa),
            Some(DecodedScancode {
                scancode: 0xaa,
                pressed: false
            })
        );
        assert_eq!(
            dec.feed(0x1e),
            Some(DecodedScancode {
                scancode: 0x1e,
                pressed: true
            })
        );
        // ACK/error bytes ignored; 0xFF resets extended prefix
        assert_eq!(dec.feed(0xFA), None);
        assert_eq!(dec.feed(0xE0), None);
        assert_eq!(dec.feed(0xFF), None);
        assert_eq!(
            dec.feed(0x1e),
            Some(DecodedScancode {
                scancode: 0x1e,
                pressed: true
            })
        );
    }
}
