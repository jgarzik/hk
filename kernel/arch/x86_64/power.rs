//! x86-64 power management via ACPI
//!
//! Power-off enters ACPI S5 through the FADT's fixed hardware
//! (`crate::hw::acpi::hw`); reboot tries the FADT reset register, the
//! keyboard controller and port 0xCF9. Works on real hardware and on
//! QEMU.
//!
//! Locking: `POWER` is a `spin::Once`, set at boot before any caller
//! can power off and read-only after.

use core::arch::asm;

use super::io::{self, PortRange};
use crate::arch::PowerInfo;
use crate::hw::acpi::aml::SleepType;
use crate::hw::acpi::hw::{self, PmRegs, PortIo, ResetReg, Space};
use crate::hw::mmio::IoMem;
use crate::printkln;
use crate::time::delay::Monotonic;

/// The FADT's registers, the S5 sleep type and the reset register,
/// once parsed
struct Power {
    pm: PmRegs,
    s5: SleepType,
    reset: Option<Reset>,
}

/// The FADT reset register, ready to write: a port or an MMIO window,
/// and the reset value
#[derive(Clone, Copy)]
enum Reset {
    Io(PortRange, u8),
    Mem(IoMem, u8),
}

static POWER: spin::Once<Power> = spin::Once::new();

/// The CPU's I/O ports, for the ACPI fixed hardware: `hw::acpi::hw`
/// is given it with `POWER`'s register blocks only, which are the
/// FADT's
struct Ports;

impl PortIo for Ports {
    fn outb(&mut self, port: u16, val: u8) {
        // SAFETY: a port of the FADT's fixed hardware (the SMI command
        // port, a PM1 or GPE block), which the firmware gives the OS
        unsafe { io::outb(port, val) }
    }
    fn inw(&mut self, port: u16) -> u16 {
        // SAFETY: as `outb`
        unsafe { io::inw(port) }
    }
    fn outw(&mut self, port: u16, val: u16) {
        // SAFETY: as `outb`
        unsafe { io::outw(port, val) }
    }
}

/// Record the ACPI power management info (boot, after table parsing)
pub fn init(info: &PowerInfo) {
    POWER.call_once(|| Power {
        pm: info.pm,
        s5: info.s5,
        reset: info.reset.and_then(reset_map),
    });
}

/// Ready the reset register: memory space is mapped now, since reboot
/// may run where mapping is unwise
fn reset_map(r: ResetReg) -> Option<Reset> {
    match r.space {
        // A port has 16 bits of address: a register the FADT puts
        // past them is not one this machine can write
        Space::Io => {
            let port = u16::try_from(r.addr).ok()?;
            // SAFETY: the FADT reset register, one port the firmware
            // gives the OS for this
            Some(Reset::Io(unsafe { PortRange::new(port, 1) }, r.value))
        }
        // SAFETY: the FADT reset register, chipset MMIO
        Space::Mem => unsafe { IoMem::ioremap(r.addr, 1) }.map(|io| Reset::Mem(io, r.value)),
    }
}

/// Put the fixed hardware in ACPI mode, then disable every fixed event
/// and GPE (Linux acpi_enable_subsystem): no SCI handler exists yet, so
/// IRQ 9 stays masked and nothing may raise an SCI
pub fn enable() {
    let Some(p) = POWER.get().filter(|p| p.pm.pm1a_cnt != 0) else {
        return;
    };
    if hw::acpi_mode(&mut Ports, &p.pm) {
        printkln!("ACPI: already in ACPI mode");
    } else if hw::acpi_enable(&mut Ports, &p.pm, &mut Monotonic::new()).is_ok() {
        printkln!("ACPI: enabled ACPI mode");
    } else {
        printkln!(
            "ACPI: hardware did not enter ACPI mode (SMI_CMD {:#x} ACPI_ENABLE {:#x})",
            p.pm.smi_cmd,
            p.pm.acpi_enable
        );
        return;
    }
    hw::disable_events(&mut Ports, &p.pm);
}

/// Power off through ACPI S5 (Linux acpi_power_off ->
/// acpi_enter_sleep_state(ACPI_STATE_S5)); halts if the machine stays on
pub fn shutdown() -> ! {
    if let Some(p) = POWER.get().filter(|p| p.pm.pm1a_cnt != 0) {
        hw::enter_s5(&mut Ports, &p.pm, p.s5);
        // Linux acpi_hw_legacy_sleep: wait ten seconds for chipsets that
        // poll PM1 control slowly, then set SLP_EN again
        crate::time::delay::mdelay(10_000);
        printkln!("ACPI: still on 10 s after S5, retrying");
        hw::sleep_retry(&mut Ports, &p.pm, p.s5);
        crate::time::delay::mdelay(1000);
        printkln!("ACPI: power-off failed, halting");
    }
    halt()
}

/// Restart: the ACPI reset register, then the keyboard controller,
/// twice, then the PCH reset control port (Linux
/// native_machine_emergency_restart's BOOT_ACPI -> BOOT_KBD order, with
/// CF9 last); halts if all fail
pub fn reboot() -> ! {
    for _ in 0..2 {
        acpi_reset();
        kbd_reset();
    }
    cf9_reset();
    printkln!("reboot: still running, halting");
    halt()
}

/// Write RESET_VALUE to the FADT reset register (Linux acpi_reboot),
/// then give the platform 15 ms to act on it
fn acpi_reset() {
    let Some(reset) = POWER.get().and_then(|p| p.reset) else {
        return;
    };
    match reset {
        Reset::Io(port, val) => port.outb(0, val),
        Reset::Mem(io, val) => io.write8(0, val),
    }
    crate::time::delay::mdelay(15);
}

/// 8042 status and command port
// SAFETY: the 8042's command port, written here only to reset the
// machine: nothing runs after it that the keyboard driver could race
const KBD_PORT: PortRange = unsafe { PortRange::new(0x64, 1) };
/// 8042 status: input buffer full
const KBD_IBF: u8 = 1 << 1;
/// 8042 command: pulse the reset line low
const KBD_RESET: u8 = 0xfe;

/// Pulse the reset line through the keyboard controller, ten times
/// (Linux BOOT_KBD)
fn kbd_reset() {
    for _ in 0..10 {
        kb_wait();
        crate::time::delay::udelay(50);
        KBD_PORT.outb(0, KBD_RESET);
        crate::time::delay::udelay(50);
    }
}

/// Wait, bounded, for the 8042 input buffer to drain (Linux kb_wait)
fn kb_wait() {
    for _ in 0..0x10000 {
        if KBD_PORT.inb(0) & KBD_IBF == 0 {
            break;
        }
        crate::time::delay::udelay(2);
    }
}

/// PCH reset control register
// SAFETY: the chipset's reset control port (a byte inside the PCI
// conf1 address port's four, which only 32-bit accesses reach); this
// file is its only user
const RST_CNT: PortRange = unsafe { PortRange::new(0xcf9, 1) };
/// RST_CNT: SYS_RST (hard reset), RST_CPU (do it) and FULL_RST (power
/// cycle)
const RST_SYS: u8 = 1 << 1;
const RST_CPU: u8 = 1 << 2;
const RST_FULL: u8 = 1 << 3;

/// Cold reset through port 0xCF9 (Linux BOOT_CF9_SAFE with its default
/// REBOOT_COLD: code 0x0e)
fn cf9_reset() {
    let code = RST_SYS | RST_CPU | RST_FULL;
    let cf9 = RST_CNT.inb(0) & !code;
    RST_CNT.outb(0, cf9 | RST_SYS);
    crate::time::delay::udelay(50);
    RST_CNT.outb(0, cf9 | code);
    crate::time::delay::udelay(50);
}

/// Halt the system
///
/// Disables interrupts and enters an infinite halt loop.
/// The system will remain powered on but idle.
pub fn halt() -> ! {
    loop {
        // SAFETY: terminal system halt in ring 0; `cli` masks IRQs and `hlt`
        // idles the core without touching the stack.
        unsafe {
            asm!("cli; hlt", options(nostack));
        }
    }
}
