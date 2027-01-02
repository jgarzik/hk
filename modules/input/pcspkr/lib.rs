//! Loadable x86 PC Speaker Beeper Driver (`pcspkr.ko`, Linux
//! `drivers/input/misc/pcspkr.c`).
//!
//! Registers an `InputDev` advertising `EV_SND` (`SND_BELL` | `SND_TONE`) and
//! programs i8253/i8254 PIT channel 2 (`0x42`/`0x43`/`0x61`) on sound events.

#![cfg_attr(not(test), no_std)]

#[cfg(not(test))]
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
    use alloc::sync::Arc;

    use hk_mod::drv_abi::HkInputId;
    use hk_mod::err::{EINVAL, ModResult};
    use hk_mod::input::codes::{BUS_ISA, EV_SND, SND_BELL, SND_TONE};
    use hk_mod::input::{InputDev, InputDevBuilder, InputDevOps};
    use hk_mod::ioport::PortRange;
    use hk_mod::sync::IrqSpinlock;
    use hk_mod::{printkln, try_arc};

    use super::pit_divisor_for_hz;

    /// The 8254's channel 2 data port and its command port
    // SAFETY: the timer's channel 2 is the speaker's tone generator,
    // this driver's once the kernel has calibrated its clocks at boot
    // (Linux drives it the same way, under i8253_lock); the command
    // byte written selects channel 2 only
    const PIT: PortRange = unsafe { PortRange::new(0x42, 2) };
    const PIT_CH2_DATA: u16 = 0;
    const PIT_CMD: u16 = 1;
    /// Port B: the speaker's gate and data bits
    // SAFETY: the speaker bits (0 and 1) of port B are this driver's;
    // it writes the other bits back as it read them
    const SPEAKER: PortRange = unsafe { PortRange::new(0x61, 1) };

    struct PitSpeaker {
        lock: IrqSpinlock<()>,
    }

    impl PitSpeaker {
        fn set_hz(&self, hz: i32) {
            let count = pit_divisor_for_hz(hz);
            let _g = self.lock.lock();
            if count != 0 {
                // Counter 2, lobyte/hibyte, mode 3 (square wave), binary.
                PIT.outb(PIT_CMD, 0xB6);
                PIT.outb(PIT_CH2_DATA, (count & 0xff) as u8);
                PIT.outb(PIT_CH2_DATA, (count >> 8) as u8);
                SPEAKER.outb(0, SPEAKER.inb(0) | 0x03);
            } else {
                SPEAKER.outb(0, SPEAKER.inb(0) & 0xFC);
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

    impl Drop for PcspkrState {
        fn drop(&mut self) {
            self.input.unregister();
            self.pit.set_hz(0);
        }
    }

    fn pcspkr_init() -> ModResult<PcspkrState> {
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
        Ok(PcspkrState { pit, input })
    }

    hk_mod::define_module! {
        name: "pcspkr",
        license: "MIT",
        description: "PC Speaker beeper driver",
        alias: "platform:pcspkr",
        state: PcspkrState,
        init: pcspkr_init,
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
