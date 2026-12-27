//! x86-64 APIC subsystem: Local APIC (`lapic`), I/O APIC (`ioapic`), and
//! inter-processor interrupts (`ipi`) (Linux `arch/x86/kernel/apic/`).

pub(super) mod ioapic;
pub mod ipi;
pub mod lapic;
