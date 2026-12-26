//! 8254 Programmable Interval Timer (PIT) driver
//!
//! The 8254 PIT has a base frequency of 1.193182 MHz. Its channel 2 is
//! the boot's reference clock: the TSC is calibrated against it
//! ([`calibrate`]), and the LAPIC timer against the TSC. Channel 0, the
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
// writes it only inside `calibrate`, at boot, and puts it back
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

/// Channel 2 counting down a mode 0 one-shot, its gate up and the
/// speaker off, until dropped: port B is then put back as it was
struct Chan2 {
    port_b: u8,
}

impl Chan2 {
    /// Start a one-shot of `count` ticks (Linux pit_calibrate_tsc's
    /// gate sequence): the count runs once its high byte is loaded
    fn start(count: u16) -> Self {
        let port_b = PORT_B.inb(0);
        PORT_B.outb(
            0,
            (port_b & !(PORT_B_GATE2 | PORT_B_SPEAKER)) | PORT_B_GATE2,
        );
        PIT.outb(PIT_COMMAND, PIT_CMD_CHANNEL2_ONESHOT);
        PIT.outb(PIT_CHANNEL2, count as u8);
        PIT.outb(PIT_CHANNEL2, (count >> 8) as u8);
        Self { port_b }
    }

    /// The count has run out
    fn expired(&self) -> bool {
        PORT_B.inb(0) & PORT_B_OUT2 != 0
    }

    /// The count's high byte is `val` (Linux pit_verify_msb: the low
    /// byte is read first and dropped)
    fn msb_is(&self, val: u8) -> bool {
        PIT.inb(PIT_CHANNEL2);
        PIT.inb(PIT_CHANNEL2) == val
    }
}

impl Drop for Chan2 {
    fn drop(&mut self) {
        PORT_B.outb(0, self.port_b);
    }
}

/// The count of a one-shot of `ms` milliseconds, which the 16-bit
/// counter must hold (a count of 0 would be 65536 ticks)
const fn latch(ms: u32) -> u16 {
    let count = PIT_FREQUENCY * ms / 1000;
    assert!(count >= 1 && count <= 0xFFFF);
    count as u16
}

/// `n * mul / div`, the product in 128 bits
fn mul_div(n: u64, mul: u32, div: u32) -> u64 {
    (u128::from(n) * u128::from(mul) / u128::from(div)) as u64
}

/// The first two one-shots timed (Linux CAL_MS, CAL_LATCH,
/// CAL_PIT_LOOPS), and the last when both were disturbed (CAL2_*)
const CAL: (u16, u32, u32) = (latch(10), 10, 1000);
const CAL2: (u16, u32, u32) = (latch(50), 50, 5000);

/// High-byte steps (256 ticks each) the quick calibration watches at
/// most: 50 ms of them (Linux MAX_QUICK_PIT_ITERATIONS)
const QUICK_STEPS: u32 = 50 * PIT_FREQUENCY / 1000 / 256;

/// Poll until the count's high byte is no longer `val` (Linux
/// pit_expect_msb): `clock` at the last poll that saw `val`, and an
/// error term, `clock` from the poll before that one to now. None
/// unless more than 5 polls saw `val`: the step was not watched.
fn expect_msb(c: &Chan2, val: u8, clock: &impl Fn() -> u64) -> Option<(u64, u64)> {
    let (mut at, mut prev) = (0, 0);
    let mut polls = 0;
    while polls < 50_000 && c.msb_is(val) {
        prev = at;
        at = clock();
        polls += 1;
    }
    let err = clock().wrapping_sub(prev);
    (polls > 5).then_some((at, err))
}

/// Does the error of both ends, `err`, spoil a rate taken over
/// `delta` ticks of the clock: more than 1/2048 of it (Linux
/// quick_pit_calibrate: 500 ppm)
fn too_coarse(err: u64, delta: u64) -> bool {
    err >= delta >> 11
}

/// Ticks of `clock` per second, from the times at which the count's
/// high byte steps (Linux quick_pit_calibrate): every step is watched
/// by polls a known time apart, so a stall anywhere shows as an error
/// term or as a step nobody saw, and the rate is taken once the error
/// is under 500 ppm of the time watched. None if that never happens
/// within 50 ms.
fn quick(clock: &impl Fn() -> u64) -> Option<u64> {
    let c = Chan2::start(0xFFFF);
    // The count is loaded at the next tick: one read before it is
    c.msb_is(0);
    let (t0, d1) = expect_msb(&c, 0xFF, clock)?;
    for i in 1..=QUICK_STEPS {
        let (t, d2) = expect_msb(&c, (0xFF - i) as u8, clock)?;
        let delta = t.wrapping_sub(t0);
        let err = d1.saturating_add(d2);
        // No number of steps would bring the error down
        if i == 1 && too_coarse(err, delta.saturating_mul(u64::from(QUICK_STEPS))) {
            return None;
        }
        if too_coarse(err, delta) {
            continue;
        }
        // Still the step after: no stall hid a wrap of the high byte
        if !c.msb_is((0xFE - i) as u8) {
            return None;
        }
        return Some(mul_div(delta, PIT_FREQUENCY, i * 256));
    }
    None
}

/// Ticks of `clock` per second over one one-shot (Linux
/// pit_calibrate_tsc): `clock` is read when the count starts and at
/// every poll of its output. None if the interval was not watched: it
/// was polled fewer than `loopmin` times, or one poll took more than
/// ten times the shortest (an SMI, a descheduled virtual CPU).
fn one_shot((count, ms, loopmin): (u16, u32, u32), clock: &impl Fn() -> u64) -> Option<u64> {
    let c = Chan2::start(count);
    let t1 = clock();
    let (mut last, mut t2) = (t1, t1);
    let (mut min, mut max) = (u64::MAX, 0);
    let mut polls = 0u32;
    while !c.expired() {
        t2 = clock();
        let d = t2.wrapping_sub(last);
        last = t2;
        min = min.min(d);
        max = max.max(d);
        polls = polls.saturating_add(1);
    }
    if polls < loopmin || max > min.saturating_mul(10) {
        return None;
    }
    Some(mul_div(t2.wrapping_sub(t1), 1000, ms))
}

/// Ticks of `clock` per second by one-shots (Linux
/// pit_hpet_ptimer_calibrate_cpu's PIT loop): three are timed, the
/// third a longer one if the first two were disturbed, and the lowest
/// rate of those watched is the best estimate
fn slow(clock: &impl Fn() -> u64) -> Option<u64> {
    let mut best: Option<u64> = None;
    let mut cal = CAL;
    for i in 0..3 {
        if let Some(hz) = one_shot(cal, clock) {
            best = Some(best.map_or(hz, |b| b.min(hz)));
        }
        if i == 1 && best.is_none() {
            cal = CAL2;
        }
    }
    best
}

/// The rate of `clock` in ticks per second, measured against channel 2
/// (Linux native_calibrate_cpu_early: quick_pit_calibrate, then the
/// one-shots of pit_hpet_ptimer_calibrate_cpu). None if every
/// measurement was disturbed. For the boot CPU with interrupts off:
/// nothing else uses channel 2, and port B is put back as it was (the
/// speaker stays off meanwhile).
pub fn calibrate(clock: impl Fn() -> u64) -> Option<u64> {
    quick(&clock).or_else(|| slow(&clock))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_shot_counts_fit_the_counter() {
        assert_eq!(latch(10), 11931);
        assert_eq!(latch(50), 59659);
        assert_eq!(QUICK_STEPS, 233);
    }

    #[test]
    fn error_bound_is_500_ppm() {
        assert!(too_coarse(1000, 2_047_999));
        assert!(!too_coarse(999, 2_048_000));
        // A wrapped or huge product does not divide by zero or wrap
        assert_eq!(
            mul_div(u64::MAX, 1000, 10),
            (u128::from(u64::MAX) * 100) as u64
        );
        assert_eq!(
            mul_div(4_000_000_000, PIT_FREQUENCY, 256),
            18_643_468_750_000
        );
    }
}
