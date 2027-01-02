//! The way back to user mode (Linux kernel/entry/common.c)
//!
//! Every return to user mode goes through [`exit_to_user_mode`], with
//! interrupts off and the task's user registers in its pt_regs: from a
//! syscall ([`syscall_exit_to_user_mode`]), from a fault or an interrupt
//! taken in user mode, a fork child's first return and a new program
//! image. While the task has work flagged (`Task.thread_flags`) it runs
//! it with interrupts on, then looks again with them off:
//! - TIF_NEED_RESCHED: the slice is used up (the tick) or a reschedule
//!   IPI arrived; the task yields (the kernel itself is not preemptive:
//!   this is the one place a task loses the CPU involuntarily);
//! - TIF_SIGPENDING: `signal::do_signal` delivers (or acts on) it;
//! - TIF_NOTIFY_SIGNAL: callbacks queued on the task (`task_work`) run
//!   first in `signal::do_signal`;
//! - TIF_RESTORE_SIGMASK: a syscall's temporary signal mask is still in
//!   place; `do_signal` puts the old one back;
//! - TIF_NOTIFY_RESUME: work queued for the return: callbacks queued
//!   with `Twa::Resume` (`task_work_run`: a file's deferred release),
//!   CPU-time timers the tick found due (`cpu_timer::run`);
//! - the arch's (`arch::EXIT_WORK`): arm64 TIF_FOREIGN_FPSTATE, the
//!   task's FP/SIMD state to load (`arch::exit_to_user_mode_work`).
//!
//! So a task spinning in user mode still takes SIGKILL or a handler
//! (the next tick or a kick IPI interrupts it, and the interrupt returns
//! through here) and shares its CPU with others of its priority.

use core::sync::atomic::{AtomicBool, Ordering};

use crate::arch::{CpuOps, CurrentArch, UserFrame};
use crate::task::tif;

/// Work for the return to user mode (Linux EXIT_TO_USER_MODE_WORK)
const EXIT_WORK: u32 =
    tif::NEED_RESCHED | SIGNAL_WORK | tif::NOTIFY_RESUME | crate::arch::EXIT_WORK;

/// Work `do_signal` handles (queued callbacks first, Linux get_signal)
const SIGNAL_WORK: u32 = tif::SIGPENDING | tif::RESTORE_SIGMASK | tif::NOTIFY_SIGNAL;

/// Run the pending work of the return to user mode (Linux
/// exit_to_user_mode_prepare / exit_to_user_mode_loop). Interrupts are
/// off on entry and on return; `regs` is the current task's pt_regs.
pub fn exit_to_user_mode(regs: &UserFrame) {
    // An exec's ptrace report, once its new registers are in the frame
    // a tracer reads (rare: one load otherwise)
    if crate::task::current::current()
        .exec_event
        .load(Ordering::Relaxed)
        != 0
    {
        CurrentArch::enable_interrupts();
        crate::task::ptrace::exec_event_end();
        CurrentArch::disable_interrupts();
    }
    loop {
        let flags = &crate::task::current::current().thread_flags;
        let work = flags.load(Ordering::Acquire) & EXIT_WORK;
        if work == 0 {
            break;
        }
        CurrentArch::enable_interrupts();
        if work & tif::NEED_RESCHED != 0 {
            crate::task::sched::preempt_schedule_user();
        }
        if work & SIGNAL_WORK != 0 {
            crate::signal::do_signal(regs);
        }
        if work & tif::NOTIFY_RESUME != 0 {
            crate::task::current::current().clear_tif(tif::NOTIFY_RESUME);
            // Callbacks queued for the return (Linux
            // resume_user_mode_work: task_work_run), e.g. a file's release
            crate::task::task_work::task_work_run();
            // CPU-time timers the tick found due (cpu_timer)
            crate::time::cpu_timer::run();
        }
        // Linux arch_exit_to_user_mode_work
        crate::arch::exit_to_user_mode_work(work);
        CurrentArch::disable_interrupts();
    }
    check_user_return();
    // Single-step state for the way out (arm64 MDSCR_EL1.SS)
    crate::arch::ptrace::exit_to_user();
}

/// Whether the syscall body ran or was skipped by ptrace/seccomp/fork.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyscallExit {
    /// Syscall dispatch ran and may return `-ERESTART*`.
    Ran,
    /// Syscall was skipped (or returning from fork); never trigger `-ERESTART*`.
    Skipped,
}

/// The return from a syscall (Linux syscall_exit_to_user_mode), with
/// interrupts on: the syscall's signal work first (a signal, a temporary
/// mask to restore, or an -ERESTART* code to rewind even with no signal,
/// as Linux arch_do_signal_or_restart does), then the common work with
/// interrupts off. Returns with them off. The common case takes no
/// lock: only the thread flags and the result register are read.
pub fn syscall_exit_to_user_mode(regs: &UserFrame, exit: SyscallExit) {
    let me = crate::task::current::current();
    let mut flags = me.thread_flags.load(Ordering::Acquire);
    if flags & tif::SYSCALL_TRACE != 0 {
        // The PTRACE_SYSCALL exit stop (Linux syscall_exit_work)
        crate::task::ptrace::ptrace_report_syscall(false);
        // A signal may have arrived during the ptrace stop.
        flags = me.thread_flags.load(Ordering::Acquire);
    }
    if exit == SyscallExit::Skipped {
        regs.forget_syscall();
    }
    if (flags & SIGNAL_WORK) != 0 || crate::signal::syscall_restarting(regs) {
        crate::signal::do_signal(regs);
    } else {
        regs.forget_syscall();
    }
    CurrentArch::disable_interrupts();
    exit_to_user_mode(regs);
}

/// Result of [`syscall_enter_from_user_mode`]: either dispatch the
/// syscall with `nr`, or skip dispatch and keep the return register as
/// the tracer or seccomp left it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyscallAction {
    /// Dispatch syscall number `0`.
    Run(u64),
    /// Skip dispatch; the return register already holds the final result.
    Skip,
}

/// The syscall entry work (Linux syscall_enter_from_user_mode,
/// syscall_trace_enter): a PTRACE_SYSCALL entry stop, after which the
/// tracer may have changed the syscall number and arguments in `regs`,
/// then seccomp on what is left.
pub fn syscall_enter_from_user_mode(regs: &UserFrame) -> SyscallAction {
    if crate::task::current::current().has_tif(tif::SYSCALL_TRACE) {
        crate::task::ptrace::ptrace_report_syscall(true);
        // The tracer may have changed the arguments: seccomp below and
        // the dispatch after see the same values
        regs.sync_syscall_args();
        let nr = regs.syscall_nr();
        if nr.cast_signed() < 0 {
            return SyscallAction::Skip;
        }
    }
    let nr = regs.syscall_nr();
    if let Some(ret) = crate::seccomp::check::secure_computing(regs, nr) {
        regs.set_ret(ret);
        return SyscallAction::Skip;
    }
    // Read again: a tracer's PTRACE_EVENT_SECCOMP stop may have changed
    // it (Linux syscall_trace_enter returns syscall_get_nr after seccomp)
    SyscallAction::Run(regs.syscall_nr())
}

/// Nothing may be held on the way to user mode: no spin lock (each
/// raises the preempt count) or preemption disable. Reported once as
/// ENTRY:FAIL (the boot tests fail on it).
fn check_user_return() {
    let pc = crate::arch::preempt_count();
    if pc != 0 {
        static REPORTED: AtomicBool = AtomicBool::new(false);
        if !REPORTED.swap(true, Ordering::Relaxed) {
            crate::printkln!(
                "ENTRY:FAIL return to user mode with preempt count {} (tid {})",
                pc,
                crate::task::current::current_tid()
            );
        }
    }
}
