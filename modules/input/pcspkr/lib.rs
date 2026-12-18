//! Loadable x86 PC Speaker Beeper Driver (`pcspkr.ko`, Linux
//! `drivers/input/misc/pcspkr.c`).
//!
//! Registers an `InputDev` advertising `EV_SND` (`SND_BELL` | `SND_TONE`) and
//! programs i8253/i8254 PIT channel 2 (`0x42`/`0x43`/`0x61`) on sound events.

#![cfg_attr(not(test), no_std)]

extern crate alloc;

/// Standard PC PIT oscillator tick rate (Hz, Linux `PIT_TICK_RATE`).
pub const PIT_TICK_RATE: u32 = 1_193_182;

/// Convert a requested frequency (Hz) to a 16-bit PIT channel 2 divisor,
/// matching Linux `pcspkr_event` (`20 < hz < 32767`). Returns `0` to silence.
pub const fn pit_divisor_for_hz(hz: i32) -> u16 {
    if hz > 20 && hz < 32767 {
        (PIT_TICK_RATE / (hz as u32)) as u16
    } else {
        0
    }
}

#[cfg(not(test))]
mod ko {
    use alloc::boxed::Box;
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicPtr, Ordering};

    use hk_mod::drv_abi::HkInputId;
    use hk_mod::err::{EINVAL, ModResult};
    use hk_mod::input::codes::{BUS_ISA, EV_SND, SND_BELL, SND_TONE};
    use hk_mod::input::{InputDev, InputDevBuilder, InputDevOps};
    use hk_mod::ioport::{inb, outb};
    use hk_mod::sync::IrqSpinlock;
    use hk_mod::{printkln, try_arc, try_box};

    use super::pit_divisor_for_hz;

    const PIT_CH2_DATA: u16 = 0x42;
    const PIT_CMD: u16 = 0x43;
    const SPEAKER_PORT: u16 = 0x61;

    struct PitSpeaker {
        lock: IrqSpinlock<()>,
    }

    impl PitSpeaker {
        fn set_hz(&self, hz: i32) {
            let count = pit_divisor_for_hz(hz);
            let _g = self.lock.lock();
            if count != 0 {
                // Counter 2, lobyte/hibyte, mode 3 (square wave), binary.
                outb(PIT_CMD, 0xB6);
                outb(PIT_CH2_DATA, (count & 0xff) as u8);
                outb(PIT_CH2_DATA, (count >> 8) as u8);
                outb(SPEAKER_PORT, inb(SPEAKER_PORT) | 0x03);
            } else {
                outb(SPEAKER_PORT, inb(SPEAKER_PORT) & 0xFC);
            }
        }
    }

    struct PcspkrOps {
        pit: Arc<PitSpeaker>,
    }

    impl InputDevOps for PcspkrOps {
        fn event(&self, type_: u16, code: u16, value: i32) -> i32 {
            if type_ != EV_SND {
                return EINVAL;
            }
            let hz = match code {
                SND_BELL => {
                    if value != 0 {
                        1000
                    } else {
                        0
                    }
                }
                SND_TONE => value,
                _ => return EINVAL,
            };
            self.pit.set_hz(hz);
            0
        }
    }

    struct PcspkrState {
        pit: Arc<PitSpeaker>,
        input: InputDev,
    }

    static STATE: AtomicPtr<PcspkrState> = AtomicPtr::new(core::ptr::null_mut());

    fn init_inner() -> ModResult<Box<PcspkrState>> {
        let pit = try_arc(PitSpeaker {
            lock: IrqSpinlock::try_new((), 1)?,
        })?;
        let id = HkInputId {
            bustype: BUS_ISA,
            vendor: 0x001f,
            product: 0x0001,
            version: 0x0100,
        };
        let mut builder = InputDevBuilder::try_new("PC Speaker", "isa0061/input0", "", id)?;
        builder.set_evbit(EV_SND);
        builder.set_sndbit(SND_BELL);
        builder.set_sndbit(SND_TONE);
        builder.set_ops(PcspkrOps {
            pit: Arc::clone(&pit),
        })?;
        let input = builder.register()?;
        printkln!("pcspkr: PC Speaker registered (PIT ch2 0x42/0x43/0x61)");
        try_box(PcspkrState { pit, input })
    }

    extern "C" fn pcspkr_init() -> i32 {
        match init_inner() {
            Ok(st) => {
                STATE.store(Box::into_raw(st), Ordering::Release);
                0
            }
            Err(e) => e,
        }
    }

    extern "C" fn pcspkr_exit() {
        let p = STATE.swap(core::ptr::null_mut(), Ordering::AcqRel);
        if !p.is_null() {
            // SAFETY: `p` came from `Box::into_raw` in `pcspkr_init`.
            let st = unsafe { Box::from_raw(p) };
            st.input.unregister();
            st.pit.set_hz(0);
            drop(st);
        }
    }

    hk_mod::define_module! {
        name: "pcspkr",
        license: "MIT",
        description: "PC Speaker beeper driver",
        alias: "platform:pcspkr",
        init: pcspkr_init,
        exit: Some(pcspkr_exit),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pit_divisor_bounds() {
        assert_eq!(pit_divisor_for_hz(0), 0);
        assert_eq!(pit_divisor_for_hz(20), 0);
        assert_eq!(pit_divisor_for_hz(32767), 0);
        assert_eq!(pit_divisor_for_hz(1000), 1193);
        assert_eq!(pit_divisor_for_hz(440), 2711);
    }
}
