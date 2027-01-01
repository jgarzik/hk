//! x86-64 IPIs for `smp` (Linux arch/x86/kernel/smp.c)

use super::super::interrupts::{CALL_FUNCTION_VECTOR, IRQ_WORK_VECTOR, RESCHEDULE_VECTOR};

/// APIC id of logical CPU `cpu`
fn apic_id(cpu: u32) -> u32 {
    super::super::percpu::get_percpu(cpu)
        .apic_id
        .load(core::sync::atomic::Ordering::Relaxed)
}

/// Raise the call-function IPI on `cpu` (`smp::call_function_interrupt`)
pub fn send_call_function(cpu: u32) {
    super::lapic::send_ipi(apic_id(cpu), CALL_FUNCTION_VECTOR);
}

/// Broadcast the call-function IPI to every other CPU in one ICR write.
pub fn send_call_function_all_excl_self() {
    super::lapic::send_ipi_all_excl_self(CALL_FUNCTION_VECTOR);
}

/// Raise the reschedule IPI on `cpu` (`smp::reschedule_interrupt`)
pub fn send_reschedule(cpu: u32) {
    super::lapic::send_ipi(apic_id(cpu), RESCHEDULE_VECTOR);
}

/// Raise the `irq_work` self-IPI on the current CPU (`irq_work::run`).
/// No-op before LAPIC init; the first timer tick drains the queue.
pub fn send_irq_work_self() {
    super::lapic::send_ipi_if_ready(apic_id(crate::cpu::this_id()), IRQ_WORK_VECTOR);
}
