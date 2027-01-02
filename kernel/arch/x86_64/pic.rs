//! 8259 Programmable Interrupt Controller (PIC) driver
//!
//! The 8259 PIC is used in legacy PC systems to handle hardware interrupts.
//! There are two PICs in a PC: master (IRQ 0-7) and slave (IRQ 8-15).
//!
//! By default, the PIC maps IRQs to vectors 8-15 and 0x70-0x77, which
//! conflicts with CPU exceptions. We remap them to vectors 32-47.

use super::io::{PortRange, io_wait};
use crate::sync::IrqSpinlock;

/// The mask registers' read-modify-writes (Linux i8259A_lock): lines
/// are masked and unmasked under their own descriptors' locks, so two
/// lines' updates can race. A leaf
static I8259A_LOCK: IrqSpinlock<()> = IrqSpinlock::new(());

/// Master PIC I/O ports
// SAFETY: the master 8259's two ports, driven by this file alone
const PIC1: PortRange = unsafe { PortRange::new(0x20, 2) };

/// Slave PIC I/O ports
// SAFETY: the slave 8259's two ports, driven by this file alone
const PIC2: PortRange = unsafe { PortRange::new(0xA0, 2) };

/// A PIC's command register, and its data (mask) register
const CMD: u16 = 0;
const DATA: u16 = 1;

/// PIC commands
const ICW1_INIT: u8 = 0x10;
const ICW1_ICW4: u8 = 0x01;
const ICW4_8086: u8 = 0x01;
const PIC_EOI: u8 = 0x20;

/// Interrupt vector offset for master PIC (IRQ 0 = vector 32)
const PIC1_OFFSET: u8 = 32;

/// Interrupt vector offset for slave PIC (IRQ 8 = vector 40)
const PIC2_OFFSET: u8 = 40;

/// Initialize and remap the PICs
///
/// Remaps master PIC to vectors 32-39, slave to 40-47.
/// Masks all interrupts initially.
pub fn init() {
    // Save current masks
    let mask1 = PIC1.inb(DATA);
    let mask2 = PIC2.inb(DATA);

    // ICW1: Initialize + expect ICW4
    PIC1.outb(CMD, ICW1_INIT | ICW1_ICW4);
    io_wait();
    PIC2.outb(CMD, ICW1_INIT | ICW1_ICW4);
    io_wait();

    // ICW2: Interrupt vector offsets
    PIC1.outb(DATA, PIC1_OFFSET);
    io_wait();
    PIC2.outb(DATA, PIC2_OFFSET);
    io_wait();

    // ICW3: Master/slave wiring
    // Master: slave PIC at IRQ2 (bit 2)
    PIC1.outb(DATA, 0x04);
    io_wait();
    // Slave: cascade identity (IRQ2)
    PIC2.outb(DATA, 0x02);
    io_wait();

    // ICW4: 8086 mode
    PIC1.outb(DATA, ICW4_8086);
    io_wait();
    PIC2.outb(DATA, ICW4_8086);
    io_wait();

    // Mask all interrupts initially
    PIC1.outb(DATA, 0xFF);
    PIC2.outb(DATA, 0xFF);

    // Restore masks (or keep all masked)
    let _ = mask1;
    let _ = mask2;
}

/// Enable a specific IRQ
pub fn enable_irq(irq: u8) {
    let _imr = I8259A_LOCK.lock();
    if irq < 8 {
        // Master PIC
        let mask = PIC1.inb(DATA);
        PIC1.outb(DATA, mask & !(1 << irq));
    } else if irq < 16 {
        // Slave PIC - also enable cascade (IRQ2) on master
        let irq = irq - 8;
        let mask = PIC2.inb(DATA);
        PIC2.outb(DATA, mask & !(1 << irq));

        // Enable cascade on master
        let mask = PIC1.inb(DATA);
        PIC1.outb(DATA, mask & !(1 << 2));
    }
}

/// Mask a specific IRQ
pub fn disable_irq(irq: u8) {
    let _imr = I8259A_LOCK.lock();
    if irq < 8 {
        let mask = PIC1.inb(DATA);
        PIC1.outb(DATA, mask | (1 << irq));
    } else if irq < 16 {
        let mask = PIC2.inb(DATA);
        PIC2.outb(DATA, mask | (1 << (irq - 8)));
    }
}

/// Mask all legacy 8259 PIC IRQs (used when switching to I/O APIC mode)
pub fn disable_all() {
    let _imr = I8259A_LOCK.lock();
    PIC1.outb(DATA, 0xFF);
    PIC2.outb(DATA, 0xFF);
}

/// Send End of Interrupt (EOI) signal
pub fn send_eoi(irq: u8) {
    if irq >= 8 {
        // Slave PIC needs EOI too
        PIC2.outb(CMD, PIC_EOI);
    }
    PIC1.outb(CMD, PIC_EOI);
}
