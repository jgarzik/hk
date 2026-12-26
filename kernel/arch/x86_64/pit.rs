//! 8254 Programmable Interval Timer (PIT) driver
//!
//! The 8254 PIT has a base frequency of 1.193182 MHz. Its channel 2 is
//! the boot's reference clock: the TSC and the LAPIC timer are
//! calibrated against one-shots of it ([`wait_ms`]). Channel 0, the
//! one wired to IRQ 0, is stopped at boot ([`stop`]): the scheduler's
//! tick is the LAPIC timer, and nothing takes IRQ 0.

use super::io::PortRange;

/// PIT I/O ports
// SAFETY: the 8254's four ports; this file is its only driver
const PIT: PortRange = unsafe { PortRange::new(0x40, 4) };
const PIT_CHANNEL0: u16 = 0;
const PIT_CHANNEL2: u16 = 2;
const PIT_COMMAND: u16 = 3;

/// Channel 2's gate and output are in the keyboard controller's port B
// SAFETY: port B (the speaker and channel 2 gate bits): this file
// writes it only inside `wait_ms`, at boot, and puts it back
const PORT_B: PortRange = unsafe { PortRange::new(0x61, 1) };
/// Gate of channel 2: the count runs while it is set
const PORT_B_GATE2: u8 = 0x01;
/// Channel 2's output drives the speaker
const PORT_B_SPEAKER: u8 = 0x02;
/// Channel 2's output: set when a mode 0 count has run out
const PORT_B_OUT2: u8 = 0x20;

/// Command byte for channel 2, access mode lo/hi, mode 0 (interrupt on
/// terminal count: a one-shot), binary
const PIT_CMD_CHANNEL2_ONESHOT: u8 = 0xB0;

/// The longest wait channel 2's 16-bit count can time
pub const MAX_WAIT_MS: u32 = 0xFFFF * 1000 / PIT_FREQUENCY;

/// PIT base frequency (Hz)
const PIT_FREQUENCY: u32 = 1193182;

/// Command byte for channel 0, access mode lo/hi, mode 0 (a one-shot):
/// written without a count, it stops the channel
const PIT_CMD_CHANNEL0_ONESHOT: u8 = 0x30;

/// Stop channel 0, which the firmware leaves running (Linux
/// pit_timer_init -> clockevent_i8253_disable, for a machine whose
/// tick is not the PIT's): no interrupt of it is raised any more, and
/// a hypervisor stops emulating its timer. A mode write alone stops a
/// real 8254; KVM's stops only once a count is written and QEMU's at
/// its next interrupt, so the mode is written, a count, and the mode
/// again, as Linux does. For the boot CPU, before interrupts are on.
pub fn stop() {
    PIT.outb(PIT_COMMAND, PIT_CMD_CHANNEL0_ONESHOT);
    PIT.outb(PIT_CHANNEL0, 0);
    PIT.outb(PIT_CHANNEL0, 0);
    PIT.outb(PIT_COMMAND, PIT_CMD_CHANNEL0_ONESHOT);
}

/// Busy-wait `ms` milliseconds (at most [`MAX_WAIT_MS`]) on a one-shot
/// of channel 2 (Linux pit_calibrate_tsc's gate sequence). `started`
/// runs once the count is running, for the caller to read or start the
/// clock it calibrates; the caller reads that clock again when this
/// returns. For the boot CPU with interrupts off: nothing else uses
/// channel 2, and port B is put back as it was (the speaker stays off
/// meanwhile).
pub fn wait_ms(ms: u32, started: impl FnOnce()) {
    assert!(ms <= MAX_WAIT_MS, "a PIT one-shot of {ms} ms");
    let count = PIT_FREQUENCY * ms / 1000;
    let port_b = PORT_B.inb(0);
    PORT_B.outb(
        0,
        (port_b & !(PORT_B_GATE2 | PORT_B_SPEAKER)) | PORT_B_GATE2,
    );
    PIT.outb(PIT_COMMAND, PIT_CMD_CHANNEL2_ONESHOT);
    // The count starts when its high byte is loaded
    PIT.outb(PIT_CHANNEL2, (count & 0xFF) as u8);
    PIT.outb(PIT_CHANNEL2, ((count >> 8) & 0xFF) as u8);
    started();
    while PORT_B.inb(0) & PORT_B_OUT2 == 0 {
        core::hint::spin_loop();
    }
    PORT_B.outb(0, port_b);
}
