//! AArch64 IPIs for `smp`: GICv3 SGIs (Linux arch/arm64/kernel/smp.c)

/// SGI numbers (Linux enum ipi_msg_type)
pub const SGI_RESCHEDULE: u32 = 0;
pub const SGI_CALL_FUNCTION: u32 = 1;
pub const SGI_IRQ_WORK: u32 = 2;

/// Hardware id of logical CPU `cpu`
fn mpidr(cpu: u32) -> u64 {
    super::percpu::get_percpu(cpu).mpidr()
}

/// Raise the call-function SGI on `cpu` (`smp::call_function_interrupt`)
pub fn send_call_function(cpu: u32) {
    super::gic::send_sgi(mpidr(cpu), SGI_CALL_FUNCTION);
}

/// Broadcast the call-function SGI to every other PE in one register write.
pub fn send_call_function_all_excl_self() {
    super::gic::send_sgi_all_excl_self(SGI_CALL_FUNCTION);
}

/// Raise the reschedule SGI on `cpu` (`smp::reschedule_interrupt`)
pub fn send_reschedule(cpu: u32) {
    super::gic::send_sgi(mpidr(cpu), SGI_RESCHEDULE);
}

/// Raise the `irq_work` self-SGI on the current CPU (`irq_work::run`).
/// No-op before GIC init; the first timer tick drains the queue.
pub fn send_irq_work_self() {
    super::gic::send_sgi_if_ready(mpidr(crate::cpu::this_id()), SGI_IRQ_WORK);
}

/// SGI `intid` taken (IRQ entry, interrupts off; `irq_body` already entered
/// interrupt context).
pub fn handle_sgi(intid: u32) {
    let f: fn() = match intid {
        SGI_RESCHEDULE => crate::smp::reschedule_interrupt,
        SGI_CALL_FUNCTION => crate::smp::call_function_interrupt,
        SGI_IRQ_WORK => crate::irq_work::run,
        _ => return,
    };
    f();
}
