//! Ptrace syscall implementation
//!
//! Ptrace (process trace) allows one process to observe and control the execution
//! of another process, and to examine and change the tracee's memory and registers.
//! This is the foundation for debuggers (gdb), system call tracers (strace), etc.
//!
//! # Linux compatibility
//!
//! This implementation follows the Linux ptrace ABI for both x86-64 and aarch64.
//! Not all ptrace operations are implemented; this focuses on the core subset
//! needed for basic debugging and tracing.

use crate::signal::jobctl::{LISTENING, PTRACE_FROZEN, TRACED, TRAP_NOTIFY, TRAP_STOP};
use crate::signal::stop::Why;
use crate::signal::{self, SIGKILL, SIGSTOP, SIGTRAP, Signal};
use crate::task::percpu;
use crate::task::tasklist;
use crate::task::tasklist::TASKLIST;
use crate::task::tasklist::TaskRef;
use crate::task::{CAP_SYS_PTRACE, Pid, Task, TaskState, capable};
use crate::uaccess::{UserPtr, copy_to_user};
use crate::util::error::{KernelError, KernelResult};
use core::sync::atomic::Ordering;

// =============================================================================
// Ptrace request codes (from Linux include/uapi/linux/ptrace.h)
// =============================================================================

/// Indicate that this process is to be traced by its parent
pub const PTRACE_TRACEME: i64 = 0;
/// Read word at addr in tracee's memory
pub const PTRACE_PEEKTEXT: i64 = 1;
/// Read word at addr in tracee's memory (same as PEEKTEXT on Linux)
pub const PTRACE_PEEKDATA: i64 = 2;
/// Read word at addr in tracee's USER area
pub const PTRACE_PEEKUSER: i64 = 3;
/// Write word at addr in tracee's memory
pub const PTRACE_POKETEXT: i64 = 4;
/// Write word at addr in tracee's memory (same as POKETEXT on Linux)
pub const PTRACE_POKEDATA: i64 = 5;
/// Write word at addr in tracee's USER area
pub const PTRACE_POKEUSER: i64 = 6;
/// Continue the tracee
pub const PTRACE_CONT: i64 = 7;
/// Kill the tracee
pub const PTRACE_KILL: i64 = 8;
/// Single-step the tracee
pub const PTRACE_SINGLESTEP: i64 = 9;
/// Get all general-purpose registers (x86-64)
pub const PTRACE_GETREGS: i64 = 12;
/// Set all general-purpose registers (x86-64)
pub const PTRACE_SETREGS: i64 = 13;
/// Get floating-point registers (x86-64)
pub const PTRACE_GETFPREGS: i64 = 14;
/// Set floating-point registers (x86-64)
pub const PTRACE_SETFPREGS: i64 = 15;
/// Attach to a process
pub const PTRACE_ATTACH: i64 = 16;
/// Detach from a process
pub const PTRACE_DETACH: i64 = 17;
/// Continue but stop at next syscall entry/exit
pub const PTRACE_SYSCALL: i64 = 24;
/// Set ptrace options
pub const PTRACE_SETOPTIONS: i64 = 0x4200;
/// Get last event message
pub const PTRACE_GETEVENTMSG: i64 = 0x4201;
/// Get siginfo for last signal
pub const PTRACE_GETSIGINFO: i64 = 0x4202;
/// Set siginfo for next signal
pub const PTRACE_SETSIGINFO: i64 = 0x4203;
/// Get register set
pub const PTRACE_GETREGSET: i64 = 0x4204;
/// Set register set
pub const PTRACE_SETREGSET: i64 = 0x4205;
/// Attach without stopping the tracee
pub const PTRACE_SEIZE: i64 = 0x4206;
/// Interrupt tracee
pub const PTRACE_INTERRUPT: i64 = 0x4207;
/// Listen for events (after PTRACE_SEIZE)
pub const PTRACE_LISTEN: i64 = 0x4208;
/// Peek at siginfo
pub const PTRACE_PEEKSIGINFO: i64 = 0x4209;
/// Get seccomp filter metadata
pub const PTRACE_SECCOMP_GET_FILTER: i64 = 0x420c;
/// Get seccomp filter metadata
pub const PTRACE_SECCOMP_GET_METADATA: i64 = 0x420d;
/// Get syscall info
pub const PTRACE_GET_SYSCALL_INFO: i64 = 0x420e;
/// Get RSeq configuration
pub const PTRACE_GET_RSEQ_CONFIGURATION: i64 = 0x420f;
/// Set/clear syscall user dispatch config
pub const PTRACE_SET_SYSCALL_USER_DISPATCH_CONFIG: i64 = 0x4210;
/// Get syscall user dispatch config
pub const PTRACE_GET_SYSCALL_USER_DISPATCH_CONFIG: i64 = 0x4211;

// =============================================================================
// Ptrace flags (stored in task->ptrace)
// =============================================================================

/// Task is being ptraced
pub const PT_PTRACED: u32 = 1 << 0;
/// Task was seized (PTRACE_SEIZE vs PTRACE_ATTACH)
pub const PT_SEIZED: u32 = 1 << 1;
/// Syscall tracing active (PTRACE_SYSCALL)
pub const PT_SYSCALL_TRACE: u32 = 1 << 2;
/// Single-step mode active
pub const PT_SINGLESTEP: u32 = 1 << 3;

// =============================================================================
// Ptrace options (set via PTRACE_SETOPTIONS)
// =============================================================================

/// Add 0x80 to signal number on syscall stop
pub const PTRACE_O_TRACESYSGOOD: u32 = 1 << 0;
/// Stop on fork
pub const PTRACE_O_TRACEFORK: u32 = 1 << 1;
/// Stop on vfork
pub const PTRACE_O_TRACEVFORK: u32 = 1 << 2;
/// Stop on clone
pub const PTRACE_O_TRACECLONE: u32 = 1 << 3;
/// Stop on exec
pub const PTRACE_O_TRACEEXEC: u32 = 1 << 4;
/// Stop on vfork done
pub const PTRACE_O_TRACEVFORKDONE: u32 = 1 << 5;
/// Stop on exit
pub const PTRACE_O_TRACEEXIT: u32 = 1 << 6;
/// Stop on seccomp event
pub const PTRACE_O_TRACESECCOMP: u32 = 1 << 7;
/// Don't stop when tracee exits
pub const PTRACE_O_EXITKILL: u32 = 1 << 20;
/// Send SIGKILL to tracee if tracer exits
pub const PTRACE_O_SUSPEND_SECCOMP: u32 = 1 << 21;

/// All supported ptrace options
pub const PTRACE_O_MASK: u32 = PTRACE_O_TRACESYSGOOD
    | PTRACE_O_TRACEFORK
    | PTRACE_O_TRACEVFORK
    | PTRACE_O_TRACECLONE
    | PTRACE_O_TRACEEXEC
    | PTRACE_O_TRACEVFORKDONE
    | PTRACE_O_TRACEEXIT
    | PTRACE_O_TRACESECCOMP
    | PTRACE_O_EXITKILL
    | PTRACE_O_SUSPEND_SECCOMP;

// =============================================================================
// Ptrace events (reported via wait status)
// =============================================================================

/// Fork event
pub const PTRACE_EVENT_FORK: u32 = 1;
/// Vfork event
pub const PTRACE_EVENT_VFORK: u32 = 2;
/// Clone event
pub const PTRACE_EVENT_CLONE: u32 = 3;
/// Exec event
pub const PTRACE_EVENT_EXEC: u32 = 4;
/// Vfork done event
pub const PTRACE_EVENT_VFORK_DONE: u32 = 5;
/// Exit event
pub const PTRACE_EVENT_EXIT: u32 = 6;
/// Seccomp event
pub const PTRACE_EVENT_SECCOMP: u32 = 7;

/// The event message of a syscall stop (Linux PTRACE_EVENTMSG_*)
pub const EVENTMSG_SYSCALL_ENTRY: u64 = 1;
pub const EVENTMSG_SYSCALL_EXIT: u64 = 2;
/// Stop event (for PTRACE_INTERRUPT)
pub const PTRACE_EVENT_STOP: u32 = 128;

// =============================================================================
// Helper functions
// =============================================================================

/// May the caller attach to the target (Linux ptrace_attach ->
/// __ptrace_may_access, PTRACE_MODE_ATTACH_REALCREDS): [`may_access`]
/// with the caller's real ids
fn ptrace_may_access(t: &Task) -> bool {
    may_access_view(t, false)
}

/// Linux ptrace_attach's first refusals (EPERM): a kernel thread, or a
/// thread of the caller's own thread group
fn attach_refused(t: &Task) -> bool {
    let table = TASKLIST.read();
    table.view(t).is_none_or(|v| {
        // Not a kernel thread nor an io thread (Linux ptrace_attach:
        // PF_KTHREAD, PF_IO_WORKER)
        v.task.has_flag(crate::task::pf::KTHREAD)
            || v.task.has_flag(crate::task::pf::IO_WORKER)
            || v.task.pid == percpu::current_pid()
    })
}

/// The thread `pid` names in the caller's pid namespace (Linux
/// find_task_by_vpid): ESRCH if none
fn tracee(pid: Pid) -> KernelResult<TaskRef> {
    tasklist::find_task_by_vpid(pid).ok_or(KernelError::NoProcess)
}

/// Check if tracee is stopped and caller is its tracer.
///
/// Most ptrace operations require the tracee to be in a ptrace-stop,
/// and switched out: its CPU may still be on its way out of it, with
/// its TLS and GS base not yet saved (Linux wait_task_inactive)
fn ptrace_check_attach(task: &TaskRef) -> KernelResult<Frozen> {
    {
        // The tracer link under TASKLIST, the stop under the tracee's
        // Task.sig (Linux ptrace_check_attach: tasklist_lock read, then
        // ptrace_freeze_traced under siglock)
        let table = TASKLIST.read();
        let target = table.view(task).ok_or(KernelError::NoProcess)?;

        // Check if we are the tracer
        if !target.traced_by(&percpu::current()) {
            return Err(KernelError::NoProcess);
        }

        // In a ptrace stop its tracer does not listen in, and not
        // killed: the stop then stays until the request ends
        let g = signal::lock_sighand_in(task, &table).ok_or(KernelError::NoProcess)?;
        let mut s = signal::sig_of(task, &g);
        if !s.traced() || s.jobctl & LISTENING != 0 || s.fatal_pending() {
            return Err(KernelError::NoProcess);
        }
        s.jobctl |= PTRACE_FROZEN;
    }
    let frozen = Frozen(Some(task.clone()));
    if !percpu::wait_task_inactive(frozen.0.as_ref().expect("frozen")) {
        return Err(KernelError::NoProcess);
    }
    Ok(frozen)
}

/// A tracee its tracer's request holds in its ptrace stop (Linux
/// JOBCTL_PTRACE_FROZEN, set by ptrace_check_attach); dropped at the
/// end of the request, it lets go (Linux ptrace_unfreeze_traced): a
/// SIGKILL that came meanwhile ends the stop and wakes it, under its
/// Task.sig. Call `disarm()` when the request itself consumes/resumes
/// the stop so `Drop` cannot race a subsequent re-attach or re-freeze.
struct Frozen(Option<TaskRef>);

impl Frozen {
    fn disarm(mut self) {
        self.0 = None;
    }
}

impl Drop for Frozen {
    fn drop(&mut self) {
        let Some(ref task) = self.0 else {
            return;
        };
        // Linux ptrace_unfreeze_traced: nothing once released
        let rcu = crate::sync::rcu::read_lock();
        let Some(g) = signal::lock_task_sighand(task, &rcu) else {
            return;
        };
        let mut s = signal::sig_of(task, &g);
        s.jobctl &= !PTRACE_FROZEN;
        if s.fatal_pending() {
            s.end_trace_stop();
            // Also ends a sleep a SIGKILL could not (ptrace_stop sleeps
            // uninterruptibly while frozen with one pending)
            percpu::try_to_wake_up(task, percpu::WakeMode::Any);
        }
    }
}

/// A tracee's user register frame (Linux task_pt_regs)
pub type PtRegs = <crate::arch::CurrentArch as crate::arch::Arch>::TrapFrame;

/// Run `f` on tracee `t`'s user register frame, which only a tracer's
/// request may touch, with the tracee held in its ptrace stop (Linux:
/// regs of a task ptrace_check_attach froze; arch_ptrace,
/// user_enable_single_step): ESRCH unless `t` is listed, stopped and
/// frozen. The stop is checked under TASKLIST's read lock and the
/// tracee's Task.sig, held across `f` (a stop ends only under it).
pub fn with_stopped_regs<R>(t: &Task, f: impl FnOnce(&mut PtRegs) -> R) -> KernelResult<R> {
    let table = TASKLIST.read();
    let v = table.view(t).ok_or(KernelError::NoProcess)?;
    let g = signal::lock_sighand_in(v.task, &table).ok_or(KernelError::NoProcess)?;
    let s = signal::sig_of(v.task, &g);
    if !s.traced() || !s.frozen() {
        return Err(KernelError::NoProcess);
    }
    // SAFETY: the frame at the top of the tracee's kernel stack, which
    // the tracee writes only on a kernel entry or exit; it is in a ptrace
    // stop its tracer's request holds (PTRACE_FROZEN, set before
    // ptrace_check_attach waited for it to switch out), which ends only
    // under its siglock, held here: no other access races this one
    let r = f(unsafe { &mut *percpu::task_pt_regs(v.task) });
    drop(s);
    Ok(r)
}

/// Task `t` is being traced
pub fn is_traced(t: &Task) -> bool {
    TASKLIST
        .read()
        .view(t)
        .is_some_and(|v| v.task.ptrace() != 0)
}

/// The tracer of `t` held CAP_SYS_PTRACE when it attached (Linux
/// `ptracer_capable`: checks `ptracer_cred` snapshotted at attach /
/// TRACEME time rather than the tracer's live credentials, preventing
/// CVE-2019-13272; an absent tracer adds no restrictions).
pub fn ptracer_capable(t: &Task) -> bool {
    let table = TASKLIST.read();
    let Some(v) = table.view(t) else {
        return true;
    };
    let Some(cred) = v.ptracer_cred.as_ref() else {
        return true;
    };
    cred.cap_effective.has(CAP_SYS_PTRACE)
}

// =============================================================================
// PTRACE_TRACEME implementation
// =============================================================================

/// PTRACE_TRACEME - indicate that this process is to be traced by its parent.
///
/// This must be called before exec() to allow the parent to trace the child.
fn ptrace_traceme() -> KernelResult<i64> {
    let me = percpu::current();

    // Snapshot the caller's own creds before TASKLIST (Linux
    // `ptrace_traceme` -> `ptrace_link(current, real_parent)` ->
    // `current_cred()`; NOT the parent's creds, preventing CVE-2019-13272)
    let my_cred = Task::cred_arc(&me);
    let mut table = TASKLIST.write();
    let parent = {
        let task = table.view(&me).ok_or(KernelError::NoProcess)?;
        // Already being traced?
        if task.task.ptrace() != 0 {
            return Err(KernelError::NotPermitted);
        }
        // Not to a parent on its way out, which may have detached its
        // tracees already (Linux ptrace_traceme: real_parent PF_EXITING
        // leaves it untraced, still 0)
        task.real_parent()
            .filter(|p| !p.has_flag(crate::task::pf::EXITING))
            .map(tasklist::task_ref)
    };
    let mut old_cred = None;
    if let Some(p) = &parent
        && let Some(mut task) = table.view_mut(&me)
    {
        // The parent becomes the tracer
        task.set_ptrace(PT_PTRACED);
        task.set_tracer(Some(&**p));
        old_cred = task.ptracer_cred.replace(my_cred);
    }
    drop(table);
    drop(old_cred);
    Ok(0)
}

// =============================================================================
// PTRACE_ATTACH implementation
// =============================================================================

/// PTRACE_ATTACH - attach to a process for tracing.
///
/// This sends SIGSTOP to the target and makes the caller the tracer.
fn ptrace_attach(target_pid: Pid) -> KernelResult<i64> {
    let task = tracee(target_pid)?;

    if attach_refused(&task) {
        return Err(KernelError::NotPermitted);
    }

    // Check permissions and attach under the target's cred_guard_mutex
    // (Linux ptrace_attach): no exec of it changes its dumpability between
    let _guard = crate::signal::CredGuard::lock(&task)?;
    if !ptrace_may_access(&task) {
        return Err(KernelError::NotPermitted);
    }

    // Entries the SIGSTOP flushes and any replaced cred go after TASKLIST
    let tracer_cred = Task::cred_arc(&percpu::current());
    let mut gone = signal::SigPending::new();
    let old_cred = {
        let mut table = TASKLIST.write();
        let mut target = table.view_mut(&task).ok_or(KernelError::NoProcess)?;

        // Already being traced?
        if target.task.ptrace() != 0 {
            return Err(KernelError::NotPermitted);
        }

        // Set up tracing: the caller, running, is listed and not
        // exiting (Linux ptrace_link to current)
        target.set_ptrace(PT_PTRACED);
        target.set_tracer(Some(&*percpu::current()));
        let old = target.ptracer_cred.replace(tracer_cred);

        // SIGSTOP to stop it, in the section that attached (Linux
        // ptrace_attach: send_signal_locked(SIGSTOP, SEND_SIG_PRIV)
        // under tasklist_lock)
        let kernel = signal::SendInfo::Kernel;
        let _ = signal::send_sig_info_in(&task, SIGSTOP, kernel, signal::PidType::Pid, &mut gone);
        // A task in a group stop re-traps for its tracer (Linux
        // ptrace_attach: JOBCTL_TRAP_STOP | JOBCTL_TRAPPING)
        signal::stop::attach_stopped(&task);
        old
    };
    drop(old_cred);
    drop(gone);
    drop(_guard);
    wait_trapping(&task);
    Ok(0)
}

/// An attach waits until its tracee, leaving a group stop, has entered
/// its STOP trap (Linux ptrace_attach: wait_on_bit(JOBCTL_TRAPPING,
/// TASK_KILLABLE); cleared, with its bit's queue woken, by the trap or
/// by whatever ends the stop)
fn wait_trapping(t: &Task) {
    use crate::sync::waitqueue::WaitEntry;
    use percpu::SleepState;
    let wq = {
        let rcu = crate::sync::rcu::read_lock();
        let Some(g) = signal::lock_task_sighand(t, &rcu) else {
            return;
        };
        signal::stop::trapping_wq(&signal::sig_of(t, &g))
    };
    let w = core::pin::pin!(WaitEntry::new());
    loop {
        wq.prepare_to_wait(w.as_ref(), SleepState::Killable);
        if !signal::stop::trapping(t) || signal::fatal_signal_pending() {
            break;
        }
        percpu::schedule();
    }
    wq.finish_wait(w.as_ref());
}

// =============================================================================
// PTRACE_SEIZE implementation
// =============================================================================

/// PTRACE_SEIZE - attach to a process without stopping it.
///
/// Similar to PTRACE_ATTACH but doesn't send SIGSTOP. The tracee continues
/// running until it hits a stop event or the tracer uses PTRACE_INTERRUPT.
fn ptrace_seize(target_pid: Pid, options: u32) -> KernelResult<i64> {
    // Validate options
    if options & !PTRACE_O_MASK != 0 {
        return Err(KernelError::InvalidArgument);
    }

    let task = tracee(target_pid)?;

    if attach_refused(&task) {
        return Err(KernelError::NotPermitted);
    }

    // Check permissions and attach under the target's cred_guard_mutex
    // (Linux ptrace_attach): no exec of it changes its dumpability between
    let _guard = crate::signal::CredGuard::lock(&task)?;
    if !ptrace_may_access(&task) {
        return Err(KernelError::NotPermitted);
    }

    let tracer_cred = Task::cred_arc(&percpu::current());
    let old_cred = {
        let mut table = TASKLIST.write();
        let mut target = table.view_mut(&task).ok_or(KernelError::NoProcess)?;

        // Already being traced?
        if target.task.ptrace() != 0 {
            return Err(KernelError::NotPermitted);
        }

        // Set up tracing with SEIZED flag
        target.set_ptrace(PT_PTRACED | PT_SEIZED);
        target.set_tracer(Some(&*percpu::current()));
        let old = target.ptracer_cred.replace(tracer_cred);
        target.ptrace_options = options;
        // A task in a group stop re-traps for its tracer
        signal::stop::attach_stopped(&task);
        old
    };
    drop(old_cred);
    drop(_guard);

    // Don't send SIGSTOP - tracee continues running
    wait_trapping(&task);
    Ok(0)
}

// =============================================================================
// PTRACE_DETACH implementation
// =============================================================================

/// PTRACE_DETACH - detach from a traced process.
///
/// The tracee is continued with an optional signal (its low 32 bits,
/// Linux ptrace_detach's unsigned int): EIO past NSIG.
fn ptrace_detach(target_pid: Pid, signal: u32) -> KernelResult<i64> {
    let task = tracee(target_pid)?;

    // Verify we are the tracer
    let frozen = ptrace_check_attach(&task)?;
    let sig = resume_sig(u64::from(signal))?;

    // The trap flag off while the tracee is held in its stop, before it
    // is untraced (Linux ptrace_detach: ptrace_disable first)
    crate::arch::ptrace::disable_single_step(&task)?;
    // Untraced and resumed with `signal` to deliver in one TASKLIST
    // write section (Linux ptrace_detach: exit_code, then
    // __ptrace_detach's wakeup, under tasklist_lock)
    let old_cred = {
        let mut table = TASKLIST.write();
        let mut t = table.view_mut(&task).ok_or(KernelError::NoProcess)?;
        {
            let rcu = crate::sync::rcu::read_lock();
            if let Some(g) = signal::lock_task_sighand(t.task, &rcu) {
                let mut s = signal::sig_of(t.task, &g);
                s.jobctl &= !PTRACE_FROZEN;
                s.ptrace_code = sig.map_or(0, Signal::nr);
            }
        }
        ptrace_unlink(&mut t)
    };
    frozen.disarm();
    drop(old_cred);
    Ok(0)
}

/// A resume's signal argument (Linux valid_signal): None for 0, EIO
/// past NSIG
fn resume_sig(data: u64) -> KernelResult<Option<Signal>> {
    signal::valid_signal(data).ok_or(KernelError::Io)
}

/// Let a stopped tracee go on with `sig` to deliver (Linux
/// ptrace_resume, ptrace_signal_wake_up: exit_code, JOBCTL_TRACED and
/// wake_up_state(__TASK_TRACED) under siglock)
fn ptrace_wake(task: &Task, sig: Option<Signal>) {
    let rcu = crate::sync::rcu::read_lock();
    let Some(g) = signal::lock_task_sighand(task, &rcu) else {
        return;
    };
    let mut s = signal::sig_of(task, &g);
    if !s.traced() {
        return;
    }
    s.jobctl &= !(TRACED | PTRACE_FROZEN);
    s.ptrace_code = sig.map_or(0, Signal::nr);
    percpu::try_to_wake_up(task, percpu::WakeMode::Any);
}

// =============================================================================
// PTRACE_CONT / PTRACE_SYSCALL / PTRACE_SINGLESTEP implementation
// =============================================================================

/// Resume execution of a traced process.
///
/// # Arguments
/// * `target_pid` - PID of the tracee
/// * `request` - PTRACE_CONT, PTRACE_SYSCALL, or PTRACE_SINGLESTEP
/// * `signal` - Signal to inject (0 for none; EIO past NSIG, the whole
///   word: Linux ptrace_resume)
fn ptrace_resume(target_pid: Pid, request: i64, signal: u64) -> KernelResult<i64> {
    let task = tracee(target_pid)?;

    // Verify we are the tracer and tracee is stopped
    let frozen = ptrace_check_attach(&task)?;
    let sig = resume_sig(signal)?;

    {
        let mut table = TASKLIST.write();
        let mut target = table.view_mut(&task).ok_or(KernelError::NoProcess)?;

        // Update ptrace flags based on request
        use crate::task::tif::SYSCALL_TRACE;
        match request {
            PTRACE_CONT => {
                let pt = target.ptrace() & !(PT_SYSCALL_TRACE | PT_SINGLESTEP);
                target.set_ptrace(pt);
                target.task.clear_tif(SYSCALL_TRACE);
            }
            PTRACE_SYSCALL => {
                let pt = (target.ptrace() | PT_SYSCALL_TRACE) & !PT_SINGLESTEP;
                target.set_ptrace(pt);
                target.task.set_tif(SYSCALL_TRACE);
            }
            PTRACE_SINGLESTEP => {
                let pt = (target.ptrace() | PT_SINGLESTEP) & !PT_SYSCALL_TRACE;
                target.set_ptrace(pt);
                target.task.clear_tif(SYSCALL_TRACE);
            }
            _ => return Err(KernelError::InvalidArgument),
        }
    }

    // The trap flag, in the frame of the tracee held in its stop (Linux
    // ptrace_resume: user_enable_single_step after ptrace_check_attach)
    if request == PTRACE_SINGLESTEP {
        crate::arch::ptrace::enable_single_step(&task)?;
    } else {
        crate::arch::ptrace::disable_single_step(&task)?;
    }

    ptrace_wake(&task, sig);
    frozen.disarm();
    Ok(0)
}

// =============================================================================
// PTRACE_KILL implementation
// =============================================================================

/// PTRACE_KILL - kill a traced process (deprecated, use PTRACE_CONT with SIGKILL).
fn ptrace_kill(target_pid: Pid) -> KernelResult<i64> {
    let task = tracee(target_pid)?;

    // Verify we are the tracer
    {
        let table = TASKLIST.read();
        let target = table.view(&task).ok_or(KernelError::NoProcess)?;

        if !target.traced_by(&percpu::current()) {
            return Err(KernelError::NoProcess);
        }
    }

    // Send SIGKILL
    let _ = signal::send_signal(&task, SIGKILL);

    Ok(0)
}

// =============================================================================
// PTRACE_INTERRUPT / PTRACE_LISTEN implementation
// =============================================================================

/// PTRACE_INTERRUPT: trap a seized tracee (Linux ptrace_request) with
/// no effect on its signals or job control. A trap it is in stays, the
/// new one comes after its resume; one its tracer listens in ends for
/// it. ESRCH unless the caller traces it, stopped or not (Linux
/// ptrace_check_attach with ignore_state); EIO unless seized. TASKLIST
/// read (the tracer link), its group lock and Task.sig (the trap bit).
fn ptrace_interrupt(target_pid: Pid) -> KernelResult<i64> {
    let task = tracee(target_pid)?;
    let table = TASKLIST.read();
    let v = table.view(&task).ok_or(KernelError::NoProcess)?;
    if !v.traced_by(&percpu::current()) {
        return Err(KernelError::NoProcess);
    }
    // Linux: !seized || !lock_task_sighand
    let Some(sig_struct) = task
        .cpu_group()
        .filter(|_| v.task.ptrace() & PT_SEIZED != 0)
    else {
        return Err(KernelError::Io);
    };
    let sg = signal::lock_sighand_in(&task, &table).ok_or(KernelError::Io)?;
    let _g = sig_struct.jobctl(&sg);
    let mut s = signal::sig_of(&task, &sg);
    if signal::stop::set_pending(&task, &mut s, TRAP_STOP) {
        let listening = s.jobctl & LISTENING != 0;
        signal::stop::ptrace_signal_wake_up(&task, &mut s, listening);
    }
    Ok(0)
}

/// PTRACE_LISTEN: a seized tracee in a PTRACE_EVENT_STOP trap stays in
/// it, but is no longer stopped for wait or ptrace requests until a
/// job-control change (JOBCTL_TRAP_NOTIFY) or PTRACE_INTERRUPT traps it
/// again (Linux ptrace_request): at once if a change came since the
/// trap began. ESRCH unless stopped for the caller; EIO unless seized
/// and in such a trap. Set under the tracee's Task.sig.
fn ptrace_listen(target_pid: Pid) -> KernelResult<i64> {
    let task = tracee(target_pid)?;
    let frozen = ptrace_check_attach(&task)?;
    let table = TASKLIST.read();
    let v = table.view(&task).ok_or(KernelError::NoProcess)?;
    if v.task.ptrace() & PT_SEIZED == 0 {
        return Err(KernelError::Io);
    }
    let g = signal::lock_sighand_in(&task, &table).ok_or(KernelError::NoProcess)?;
    let mut s = signal::sig_of(&task, &g);
    let event_stop = s
        .last_siginfo
        .is_some_and(|i| i.code >> 8 == PTRACE_EVENT_STOP as i32);
    if !event_stop {
        return Err(KernelError::Io);
    }
    s.jobctl &= !PTRACE_FROZEN;
    s.jobctl |= LISTENING;
    if s.jobctl & TRAP_NOTIFY != 0 {
        signal::stop::ptrace_signal_wake_up(&task, &mut s, true);
    }
    drop(s);
    drop(g);
    drop(table);
    frozen.disarm();
    Ok(0)
}

// =============================================================================
// PTRACE_PEEKDATA / PTRACE_POKEDATA implementation
// =============================================================================

/// The tracer may read and write the tracee's memory (Linux
/// `ptracer_access_allowed` in `ptrace_access_vm`): its mm is dumpable,
/// or the tracer held CAP_SYS_PTRACE when it attached (`ptracer_cred`).
/// A tracee that became non-dumpable after the attach (setuid,
/// PR_SET_DUMPABLE) keeps its memory.
fn may_access_vm(task: &Task, mm: &crate::mm::MmRef) -> bool {
    use crate::task::dumpable::SUID_DUMP_USER;
    mm.dumpable() == SUID_DUMP_USER || ptracer_capable(task)
}

/// Read a word from tracee's memory.
fn ptrace_peek_data(target_pid: Pid, addr: u64, data: u64) -> KernelResult<i64> {
    let task = tracee(target_pid)?;

    // Verify we are the tracer
    let _frozen = ptrace_check_attach(&task)?;

    // A user reference: the address space cannot be torn down while we
    // access it (Linux get_task_mm)
    let Some(target_mm) = crate::mm::get_task_mm_users(&task) else {
        return Err(KernelError::NoProcess);
    };
    if !may_access_vm(&task, &target_mm) {
        return Err(KernelError::Io);
    }

    // Forced, as Linux ptrace_access_vm (FOLL_FORCE): any mapping reads
    let mut buf = [0u8; 8];
    match crate::mm::remote::access_remote_vm_read(&target_mm, addr, &mut buf, true) {
        // The raw syscall stores the word at `data` and returns 0
        // (Linux generic_ptrace_peekdata; libc returns the word)
        Ok(8) => {
            UserPtr::<u64>::new(data).write(&u64::from_ne_bytes(buf))?;
            Ok(0)
        }
        _ => Err(KernelError::Io),
    }
}

/// Write a word to tracee's memory.
fn ptrace_poke_data(target_pid: Pid, addr: u64, data: u64) -> KernelResult<i64> {
    let task = tracee(target_pid)?;

    // Verify we are the tracer
    let _frozen = ptrace_check_attach(&task)?;

    // A user reference: the address space cannot be torn down while we
    // access it (Linux get_task_mm)
    let Some(target_mm) = crate::mm::get_task_mm_users(&task) else {
        return Err(KernelError::NoProcess);
    };
    if !may_access_vm(&task, &target_mm) {
        return Err(KernelError::Io);
    }

    // Forced (FOLL_FORCE): a private read-only mapping, program text
    // for a breakpoint, gets its own read-only copy
    let buf = data.to_ne_bytes();
    match crate::mm::remote::access_remote_vm_write(&target_mm, addr, &buf, true) {
        Ok(8) => Ok(0),
        _ => Err(KernelError::Io),
    }
}

// =============================================================================
// PTRACE_SETOPTIONS implementation
// =============================================================================

/// Set ptrace options for a tracee.
fn ptrace_setoptions(target_pid: Pid, options: u32) -> KernelResult<i64> {
    // Validate options
    if options & !PTRACE_O_MASK != 0 {
        return Err(KernelError::InvalidArgument);
    }

    let task = tracee(target_pid)?;

    // Verify we are the tracer
    let _frozen = ptrace_check_attach(&task)?;

    {
        let mut table = TASKLIST.write();
        let mut target = table.view_mut(&task).ok_or(KernelError::NoProcess)?;

        target.ptrace_options = options;
    }

    Ok(0)
}

// =============================================================================
// PTRACE_GETEVENTMSG implementation
// =============================================================================

/// Get the event message for the last ptrace event.
/// Stopped tracee `t`'s stop siginfo, if it has one, under its siglock
/// (Linux ptrace_getsiginfo: lock_task_sighand)
pub(super) fn stop_siginfo(t: &Task) -> KernelResult<Option<crate::signal::SigInfo>> {
    let rcu = crate::sync::rcu::read_lock();
    let g = signal::lock_task_sighand(t, &rcu).ok_or(KernelError::NoProcess)?;
    Ok(signal::sig_of(t, &g).last_siginfo)
}

/// PTRACE_GETSIGINFO: the stopped tracee's stop siginfo to `data`
/// (Linux ptrace_getsiginfo): EINVAL if the stop has none
#[inline(never)]
fn ptrace_getsiginfo(target_pid: Pid, data: u64) -> KernelResult<i64> {
    let task = tracee(target_pid)?;
    let _frozen = ptrace_check_attach(&task)?;
    stop_siginfo(&task)?
        .ok_or(KernelError::InvalidArgument)?
        .copy_to_user(data)?;
    Ok(0)
}

/// PTRACE_SETSIGINFO: replace the stopped tracee's stop siginfo with
/// the one at `data` (Linux ptrace_setsiginfo): what it delivers if the
/// tracer resumes it with that signal; EINVAL if the stop has none
#[inline(never)]
fn ptrace_setsiginfo(target_pid: Pid, data: u64) -> KernelResult<i64> {
    let task = tracee(target_pid)?;
    let _frozen = ptrace_check_attach(&task)?;
    let info = crate::signal::SigInfo::copy_from_user(data)?;
    let rcu = crate::sync::rcu::read_lock();
    let g = signal::lock_task_sighand(&task, &rcu).ok_or(KernelError::NoProcess)?;
    let mut s = signal::sig_of(&task, &g);
    match s.last_siginfo.as_mut() {
        Some(i) => {
            *i = info;
            Ok(0)
        }
        None => Err(KernelError::InvalidArgument),
    }
}

/// PTRACE_PEEKSIGINFO: copy up to `nr` siginfo of the stopped tracee's
/// queued signals, from the `off`th, its own or (PTRACE_PEEKSIGINFO_SHARED)
/// its group's, to `data` (Linux ptrace_peek_siginfo): how many
#[inline(never)]
fn ptrace_peeksiginfo(target_pid: Pid, addr: u64, data: u64) -> KernelResult<i64> {
    const PTRACE_PEEKSIGINFO_SHARED: u32 = 1;
    let task = tracee(target_pid)?;
    let _frozen = ptrace_check_attach(&task)?;
    // struct ptrace_peeksiginfo_args { u64 off; u32 flags; s32 nr; }
    let mut args = [0u8; 16];
    crate::uaccess::copy_from_user(&mut args, addr, 16)?;
    let off = u64::from_ne_bytes(args[..8].try_into().unwrap_or([0; 8]));
    let flags = u32::from_ne_bytes(args[8..12].try_into().unwrap_or([0; 4]));
    let nr = i32::from_ne_bytes(args[12..].try_into().unwrap_or([0; 4]));
    if flags & !PTRACE_PEEKSIGINFO_SHARED != 0 || nr < 0 {
        return Err(KernelError::InvalidArgument);
    }
    let shared = flags & PTRACE_PEEKSIGINFO_SHARED != 0;
    let mut copied = 0i64;
    for i in 0..u64::from(nr.unsigned_abs()) {
        let Some(n) = off.checked_add(i) else {
            break;
        };
        let info = signal::with_task_sig_group(&task, |s, group| {
            if shared {
                group.and_then(|p| p.nth(n))
            } else {
                s.pending.nth(n)
            }
        })
        .flatten();
        let Some(info) = info else {
            break;
        };
        let to = data.wrapping_add(i * 128);
        if info.copy_to_user(to).is_err() {
            return if copied > 0 {
                Ok(copied)
            } else {
                Err(KernelError::BadAddress)
            };
        }
        copied += 1;
        if crate::sync::waitqueue::signal_pending() {
            break;
        }
    }
    Ok(copied)
}

fn ptrace_geteventmsg(target_pid: Pid, data: u64) -> KernelResult<i64> {
    let task = tracee(target_pid)?;

    // Verify we are the tracer
    let _frozen = ptrace_check_attach(&task)?;

    let message = {
        let table = TASKLIST.read();
        table.view(&task).map(|t| t.ptrace_message).unwrap_or(0)
    };

    // Write message to user space
    let buf = message.to_ne_bytes();
    copy_to_user(data, &buf)?;

    Ok(0)
}

// =============================================================================
// PTRACE_GETREGS / PTRACE_SETREGS implementation
// =============================================================================

/// Get all general-purpose registers from tracee.
#[inline(never)]
fn ptrace_getregs(target_pid: Pid, data: u64) -> KernelResult<i64> {
    let task = tracee(target_pid)?;

    // Verify we are the tracer
    let _frozen = ptrace_check_attach(&task)?;

    // Architecture-specific implementation
    let regs = crate::arch::ptrace::get_user_regs(&task)?;
    UserPtr::new(data).write(&regs)?;
    Ok(0)
}

/// Set all general-purpose registers for tracee.
#[inline(never)]
fn ptrace_setregs(target_pid: Pid, data: u64) -> KernelResult<i64> {
    let task = tracee(target_pid)?;

    // Verify we are the tracer
    let _frozen = ptrace_check_attach(&task)?;

    let regs = UserPtr::<crate::arch::ptrace::UserRegs>::new(data).read()?;
    crate::arch::ptrace::set_user_regs(&task, &regs)?;
    Ok(0)
}

// =============================================================================
// Ptrace stop handling
// =============================================================================

/// Stop for the tracer (Linux ptrace_stop): the stop is reported to its
/// wait with `code`, and the task sleeps until the tracer resumes it,
/// detaches or exits, or SIGKILL. Returns the signal the tracer left to
/// deliver (none when killed); untraced, `code` read as one.
pub fn ptrace_stop(
    code: u32,
    info: Option<crate::signal::SigInfo>,
) -> (Option<Signal>, Option<crate::signal::SigInfo>) {
    ptrace_stop_why(code, Why::Trapped, info)
}

/// [`ptrace_stop`] for `why`: a trap (CLD_TRAPPED), or a group-stop
/// trap (CLD_STOPPED: Linux do_jobctl_trap), which takes the thread's
/// part in the group stop and, if it completes it, tells the real
/// parent too when the tracer is another process
pub fn ptrace_stop_why(
    code: u32,
    why: Why,
    info: Option<crate::signal::SigInfo>,
) -> (Option<Signal>, Option<crate::signal::SigInfo>) {
    use percpu::{SleepState, schedule, set_current_state};
    let me = percpu::current();
    {
        // Traced, under TASKLIST (which a detach writes); the stop set
        // under the group lock and Task.sig inside it, so a tracer's
        // exit detaching us either came first or sees the stop (Linux
        // ptrace_stop: the stop under siglock, ->ptrace written under
        // both)
        let table = TASKLIST.read();
        let Some(t) = table.view(&me) else {
            return (None, info);
        };
        let Some(sg) = signal::lock_sighand_in(&me, &table) else {
            return (None, info);
        };
        let sig_struct = me.cpu_group().cloned();
        let mut g = sig_struct.as_ref().map(|s| s.jobctl(&sg));
        let mut s = signal::sig_of(&me, &sg);
        // Untraced, or killed: no stop (Linux: !current->ptrace ||
        // __fatal_signal_pending)
        if t.task.ptrace() == 0 || s.pending.signal.contains(crate::signal::SIGKILL) {
            return (Signal::new(code), info);
        }
        s.jobctl = (s.jobctl | TRACED) & !PTRACE_FROZEN;
        s.ptrace_code = code;
        s.last_siginfo = info;
        let event_stop = info.is_some_and(|i| i.code >> 8 == PTRACE_EVENT_STOP as i32);
        let gstop_done = g
            .as_mut()
            .is_some_and(|g| signal::stop::trap_locked(g, &mut s, why, event_stop));
        // Asleep before the tracer can see the stop (Linux
        // set_special_state(TASK_TRACED) before notifying it): a tracer
        // on another CPU waits for us to switch out
        // (wait_task_inactive), and gives up on a Running tracee
        set_current_state(SleepState::Killable);
        drop(s);
        drop(g);
        // Dropped before the notices, which take the parents' siglocks
        drop(sg);
        // The tracer's wait finds the stop; SIGCHLD tells it, in the
        // TASKLIST hold that saw us traced (Linux ptrace_stop:
        // do_notify_parent_cldstop under tasklist_lock); a completed
        // group stop also tells the real parent, unless it is the
        // tracer's process
        let reparented = t.tracer().is_some_and(|tr| tr.pid != t.ppid());
        signal::notify::notify_parent_cldstop(&table, &me, true, why);
        if gstop_done && reparented {
            signal::notify::notify_parent_cldstop(&table, &me, false, why);
        }
    }
    loop {
        set_current_state(SleepState::Killable);
        let (st, frozen) = stop_state(&me);
        if !st {
            break;
        }
        if signal::fatal_signal_pending() {
            if !frozen {
                break;
            }
            // Killed inside a tracer's request: the stop stays until
            // the request ends, which wakes us (Linux: SIGKILL does not
            // wake a JOBCTL_PTRACE_FROZEN tracee); asleep first, then
            // checked, so that wakeup is never lost
            set_current_state(SleepState::Uninterruptible);
            if stop_state(&me) != (true, true) {
                continue;
            }
        }
        schedule();
    }
    set_current_state(SleepState::Running);
    let rcu = crate::sync::rcu::read_lock();
    let Some(g) = signal::lock_task_sighand(&me, &rcu) else {
        return (None, None);
    };
    let mut s = signal::sig_of(&me, &g);
    // The stop's siginfo, as the tracer left it (Linux: last_siginfo
    // cleared after the stop)
    let info = s.last_siginfo.take();
    // Out of the stop: nothing holds it, nor listens in it (Linux
    // clears JOBCTL_LISTENING and JOBCTL_PTRACE_FROZEN with the stop)
    s.jobctl &= !(LISTENING | PTRACE_FROZEN);
    // Killed while stopped: no longer reported, nothing delivered
    if s.traced() {
        s.end_trace_stop();
        return (None, info);
    }
    // A resume's or detach's signal; the stop's own if its tracer
    // left without waiting for it (ptrace_unlink)
    (Signal::new(core::mem::take(&mut s.ptrace_code)), info)
}

/// A ptrace stop with info naming the task itself (Linux
/// ptrace_do_notify): SIGTRAP-style info with `signr` and si_code
/// `exit_code`, reported with `exit_code`
pub fn ptrace_do_notify(signr: u32, exit_code: u32, why: Why) -> Option<Signal> {
    let me = percpu::current();
    let sig = Signal::new(signr).unwrap_or(SIGTRAP);
    let info = crate::signal::SigInfo::kill(
        sig,
        exit_code as i32,
        crate::task::pid::vnr(me.tid()) as i32,
        crate::task::current_cred().uid,
    );
    ptrace_stop_why(exit_code, why, Some(info)).0
}

/// A ptrace event (Linux ptrace_event): with its option set
/// (PTRACE_O_TRACE*, bit `event`), an event stop reported as
/// `(event << 8) | SIGTRAP`, the message `msg` left for
/// PTRACE_GETEVENTMSG (Linux ptrace_notify: a signal the tracer leaves
/// is not delivered); without it, an exec under PTRACE_ATTACH (not
/// PTRACE_SEIZE) still gets the legacy SIGTRAP
pub fn ptrace_event(event: u32, msg: u64) {
    let me = percpu::current();
    // Untraced: nothing to report, no lock (Linux ptrace_event reads
    // current->ptrace racily; only the task itself and its tracer
    // under TASKLIST's write lock change it, and a tracer that attaches
    // meanwhile sees the task as untraced until then)
    if me.ptrace() == 0 {
        return;
    }
    let (stop, legacy) = {
        let mut table = TASKLIST.write();
        let Some(mut t) = table.view_mut(&me) else {
            return;
        };
        let pt = t.task.ptrace();
        if pt == 0 {
            return;
        }
        let stop = t.ptrace_options & (1 << event) != 0;
        if stop {
            t.ptrace_message = msg;
        }
        let legacy = event == PTRACE_EVENT_EXEC && pt & (PT_PTRACED | PT_SEIZED) == PT_PTRACED;
        (stop, legacy)
    };
    if stop {
        let _ = ptrace_do_notify(SIGTRAP.nr(), (event << 8) | SIGTRAP.nr(), Why::Trapped);
    } else if legacy {
        // Linux send_sig(SIGTRAP, current, 0): SEND_SIG_NOINFO, SI_USER
        let _ = signal::send_sig_info(&me, SIGTRAP, signal::SendInfo::User);
    }
}

/// `Task.exec_event`: an exec report is due
const EXEC_EVENT: u64 = 1 << 63;

/// An exec of the current task, before its other threads end (Linux
/// exec_binprm reads old_vpid before de_thread): if traced, the report
/// its success makes, with the thread's id as its tracer numbers it,
/// for [`exec_event_arm`]; 0 if untraced
#[must_use]
pub fn exec_event_begin() -> u64 {
    let me = percpu::current();
    if me.ptrace() == 0 {
        return 0;
    }
    let table = TASKLIST.read();
    let Some(t) = table.view(&me) else {
        return 0;
    };
    if t.task.ptrace() == 0 {
        return 0;
    }
    let msg = match (t.tracer(), t.thread_pid_ref()) {
        (Some(tr), Some(p)) => p.nr_ns(tr.pid_ns()),
        _ => 0,
    };
    EXEC_EVENT | u64::from(msg)
}

/// The exec can no longer fail (its new image is about to run): the
/// report [`exec_event_begin`] made is due on the return to it (Linux
/// exec_binprm reports only a successful exec)
pub fn exec_event_arm(ev: u64) {
    if ev != 0 {
        percpu::current().exec_event.store(ev, Ordering::Relaxed);
    }
}

/// The return to user mode after an exec, its registers in place (the
/// generic `entry::exit_to_user_mode`, interrupts on): the EXEC event
/// or the legacy SIGTRAP, then, as execve returns there, the
/// PTRACE_SYSCALL exit stop (Linux: exec_binprm's ptrace_event, then
/// syscall_exit_work)
pub fn exec_event_end() {
    let me = percpu::current();
    let ev = me.exec_event.swap(0, Ordering::Relaxed);
    if ev & EXEC_EVENT == 0 {
        return;
    }
    ptrace_event(PTRACE_EVENT_EXEC, ev & !EXEC_EVENT);
    if me.has_tif(crate::task::tif::SYSCALL_TRACE) {
        ptrace_report_syscall(false);
    }
}

/// The event `event` is reported (its option set) for the current task
/// (Linux ptrace_event_enabled)
pub fn ptrace_event_enabled(event: u32) -> bool {
    let me = percpu::current();
    if me.ptrace() == 0 {
        return false;
    }
    let table = TASKLIST.read();
    table
        .view(&me)
        .is_some_and(|t| t.task.ptrace() != 0 && t.ptrace_options & (1 << event) != 0)
}

/// [`ptrace_event`] whose message is `pid` as the tracer's pid
/// namespace numbers it, 0 if it cannot (Linux ptrace_event_pid)
pub fn ptrace_event_pid(event: u32, pid: &crate::task::pid::Pid) {
    let msg = {
        let me = percpu::current();
        let table = TASKLIST.read();
        table
            .view(&me)
            .and_then(|t| t.tracer())
            .map_or(0, |tr| pid.nr_ns(tr.pid_ns()))
    };
    ptrace_event(event, u64::from(msg));
}

/// The current task is in a ptrace stop, and its tracer inside a
/// request on it (frozen), read under its siglock
fn stop_state(me: &Task) -> (bool, bool) {
    let rcu = crate::sync::rcu::read_lock();
    signal::lock_task_sighand(me, &rcu).map_or((false, false), |g| {
        let s = signal::sig_of(me, &g);
        (s.traced(), s.frozen())
    })
}

/// A PTRACE_SYSCALL stop at syscall entry or exit (Linux
/// ptrace_report_syscall): SIGTRAP, | 0x80 with PTRACE_O_TRACESYSGOOD; a
/// signal the tracer leaves is sent to the task
pub fn ptrace_report_syscall(entry: bool) {
    let me = percpu::current();
    let options = {
        let mut table = TASKLIST.write();
        let Some(mut t) = table.view_mut(&me) else {
            return;
        };
        if t.task.ptrace() & PT_SYSCALL_TRACE == 0 {
            return;
        }
        t.ptrace_message = if entry {
            EVENTMSG_SYSCALL_ENTRY
        } else {
            EVENTMSG_SYSCALL_EXIT
        };
        t.ptrace_options
    };
    let code = if options & PTRACE_O_TRACESYSGOOD != 0 {
        SIGTRAP.nr() | 0x80
    } else {
        SIGTRAP.nr()
    };
    // The stop's siginfo (Linux ptrace_do_notify): SIGTRAP, si_code the
    // stop code, from this thread
    let info = crate::signal::SigInfo::kill(
        SIGTRAP,
        code as i32,
        crate::task::pid::vnr(me.tid()) as i32,
        crate::task::current_cred().uid,
    );
    // Linux send_sig(exit_code, current, 1): SEND_SIG_PRIV
    if let (Some(sig), _) = ptrace_stop(code, Some(info)) {
        let _ = signal::send_sig_info(&me, sig, signal::SendInfo::Kernel);
    }
}

/// A traced task dequeued `sig` with `info` (not SIGKILL): the tracer
/// sees it first (Linux ptrace_signal) and may cancel it (None) or
/// change it
pub fn ptrace_signal(info: &mut crate::signal::SigInfo, sig: Signal) -> Option<Signal> {
    if !is_traced(&percpu::current()) {
        return Some(sig);
    }
    let (new, left) = ptrace_stop(sig.nr(), Some(*info));
    if let Some(i) = left {
        *info = i;
    }
    new
}

/// Task `t` is no longer traced (Linux __ptrace_unlink), under
/// TASKLIST's write lock (the view borrows it); under its group lock and
/// Task.sig its frozen bit and pending traps are cleared, a group stop
/// in effect is pending for it again, and a ptrace stop it is in ends,
/// woken there (ptrace_signal_wake_up), its code left alone: a stop its
/// tracer never waited for still delivers its signal, one it did (code
/// 0) none, a detach's the one PTRACE_DETACH gave. Returns the detached
/// `ptracer_cred` to drop after TASKLIST is released.
#[must_use]
pub(crate) fn ptrace_unlink(
    t: &mut tasklist::TaskViewMut<'_>,
) -> Option<alloc::sync::Arc<crate::task::Cred>> {
    t.set_ptrace(0);
    t.set_tracer(None);
    t.ptrace_options = 0;
    t.task.clear_tif(crate::task::tif::SYSCALL_TRACE);
    signal::stop::unlink(t.task);
    t.ptracer_cred.take()
}

/// The exiting task's tracees are detached (Linux exit_ptrace), one per
/// TASKLIST write section: stopped ones go on, and PTRACE_O_EXITKILL
/// ones are killed; then the zombies ([`crate::task::exit::detach_zombies`])
pub fn exit_ptrace() {
    let me = percpu::current();
    // Most tasks trace nothing: look under the read lock first
    let traces = TASKLIST
        .read()
        .iter()
        .any(|t| t.task.ptrace() != 0 && t.traced_by(&me));
    if !traces {
        return;
    }
    while detach_live(&me) {}
    crate::task::exit::detach_zombies(&me);
}

/// [`exit_ptrace`]'s write section for one live tracee of `me`: an
/// EXITKILL one gets SIGKILL before it is detached and resumed (Linux
/// exit_ptrace: send_sig_info under tasklist_lock, then
/// __ptrace_detach), so it never runs untraced code first, the whole
/// send done there; a stopped one is woken there too, its stop's
/// signal kept ([`ptrace_unlink`]). False once none is left.
fn detach_live(me: &crate::task::Task) -> bool {
    // SIGKILL flushes nothing; declared first, dropped after TASKLIST
    let mut gone = signal::SigPending::new();
    let mut table = TASKLIST.write();
    let Some(v) = table.find(|t| {
        t.task.ptrace() != 0 && t.traced_by(me) && !matches!(t.state, TaskState::Zombie(_))
    }) else {
        return false;
    };
    let exitkill = v.ptrace_options & PTRACE_O_EXITKILL != 0;
    let t = tasklist::task_ref(v.task);
    if exitkill {
        // Linux send_sig_info(SIGKILL, SEND_SIG_PRIV)
        let kernel = signal::SendInfo::Kernel;
        let _ = signal::send_sig_info_in(&t, SIGKILL, kernel, signal::PidType::Pid, &mut gone);
    }
    let old_cred = if let Some(mut v) = table.view_mut(&t) {
        ptrace_unlink(&mut v)
    } else {
        None
    };
    drop(table);
    drop(old_cred);
    true
}

// =============================================================================
// Main ptrace syscall dispatcher
// =============================================================================

/// Main ptrace syscall entry point.
///
/// # Arguments
/// * `request` - Ptrace operation to perform
/// * `pid` - Target process ID (or 0 for TRACEME)
/// * `addr` - Address argument (operation-specific)
/// * `data` - Data argument (operation-specific)
///
/// # Returns
/// 0 on success, or negative error code.
/// For PEEKDATA/PEEKTEXT, the word goes to `data` (the raw syscall ABI).
pub fn sys_ptrace(request: i64, pid: i64, addr: u64, data: u64) -> KernelResult<i64> {
    match request {
        PTRACE_TRACEME => ptrace_traceme(),
        PTRACE_ATTACH => ptrace_attach(pid as Pid),
        PTRACE_SEIZE => ptrace_seize(pid as Pid, data as u32),
        PTRACE_DETACH => ptrace_detach(pid as Pid, data as u32),

        PTRACE_PEEKTEXT | PTRACE_PEEKDATA => ptrace_peek_data(pid as Pid, addr, data),
        PTRACE_POKETEXT | PTRACE_POKEDATA => ptrace_poke_data(pid as Pid, addr, data),

        PTRACE_CONT | PTRACE_SYSCALL | PTRACE_SINGLESTEP => {
            ptrace_resume(pid as Pid, request, data)
        }

        PTRACE_KILL => ptrace_kill(pid as Pid),
        PTRACE_INTERRUPT => ptrace_interrupt(pid as Pid),
        PTRACE_LISTEN => ptrace_listen(pid as Pid),

        PTRACE_SETOPTIONS => ptrace_setoptions(pid as Pid, data as u32),
        PTRACE_GETEVENTMSG => ptrace_geteventmsg(pid as Pid, data),

        PTRACE_GETSIGINFO => ptrace_getsiginfo(pid as Pid, data),
        PTRACE_SETSIGINFO => ptrace_setsiginfo(pid as Pid, data),
        PTRACE_PEEKSIGINFO => ptrace_peeksiginfo(pid as Pid, addr, data),

        PTRACE_GETREGS => ptrace_getregs(pid as Pid, data),
        PTRACE_SETREGS => ptrace_setregs(pid as Pid, data),

        PTRACE_GET_SYSCALL_INFO => {
            let t = tracee(pid as Pid)?;
            let _frozen = ptrace_check_attach(&t)?;
            super::ptrace_regs::get_syscall_info(&t, addr, data)
        }
        PTRACE_GETREGSET | PTRACE_SETREGSET => {
            let t = tracee(pid as Pid)?;
            let _frozen = ptrace_check_attach(&t)?;
            super::ptrace_regs::regset(&t, request == PTRACE_SETREGSET, addr, data)
        }

        // Not yet implemented
        PTRACE_PEEKUSER | PTRACE_POKEUSER | PTRACE_GETFPREGS | PTRACE_SETFPREGS => {
            Err(KernelError::InvalidArgument)
        }

        _ => ptrace_unknown(pid as Pid),
    }
}

/// A request ptrace does not know (Linux sys_ptrace: ptrace_check_attach,
/// then ptrace_request's default): ESRCH unless the caller traces `pid`
/// and it is stopped, else EIO; nothing is logged, a user can send any
/// number
fn ptrace_unknown(pid: Pid) -> KernelResult<i64> {
    let task = tracee(pid)?;
    let _frozen = ptrace_check_attach(&task)?;
    Err(KernelError::Io)
}

/// May the current task read process `pid`'s private state through
/// /proc (Linux __ptrace_may_access with PTRACE_MODE_READ_FSCREDS): its
/// own thread group always, else [`may_access`] with the caller's
/// fsuid/fsgid
pub fn may_read_proc(pid: crate::task::Pid) -> bool {
    if pid == percpu::current_pid() {
        return true;
    }
    may_access(|t| t.task.pid == pid, true)
}

/// Linux ptrace_may_access for task `t`: the caller's own thread
/// group always (Linux __ptrace_may_access: same_thread_group, even
/// once `t` is reaped), else [`may_access`] with its fsuid/fsgid
/// (`fscreds`, PTRACE_MODE_*_FSCREDS) or its real ids
/// (PTRACE_MODE_*_REALCREDS)
pub fn may_access_task(t: &Task, fscreds: bool) -> bool {
    same_thread_group(t) || may_access_view(t, fscreds)
}

/// Is `t` a thread of the caller's process (Linux same_thread_group:
/// the same signal_struct, which a task keeps until it is freed)
pub(crate) fn same_thread_group(t: &Task) -> bool {
    let me = percpu::current();
    match (t.cpu_group(), me.cpu_group()) {
        (Some(a), Some(b)) => alloc::sync::Arc::ptr_eq(a, b),
        _ => me.is(t),
    }
}

/// [`may_access`] for task `t` itself: false once it is reaped
fn may_access_view(t: &Task, fscreds: bool) -> bool {
    let target = TASKLIST.read().view(t).map(|v| access_ids(&v));
    access_ok(target, fscreds)
}

/// Linux __ptrace_may_access for the first task `pick` selects: the
/// caller's ids (fsuid/fsgid with `fscreds`, else the real ones) must
/// equal all of the target's real, effective and saved ids, or the
/// caller has CAP_SYS_PTRACE; and a non-dumpable target with an address
/// space needs CAP_SYS_PTRACE too (get_dumpable(mm) != SUID_DUMP_USER)
pub fn may_access(pick: impl Fn(&tasklist::TaskView<'_>) -> bool, fscreds: bool) -> bool {
    let target = TASKLIST.read().find(|t| pick(t)).map(|v| access_ids(&v));
    access_ok(target, fscreds)
}

/// What the access check reads of a target (TASKLIST held): its
/// credentials and its address space's dumpability, if it has one
fn access_ids(v: &tasklist::TaskView<'_>) -> (crate::task::Cred, Option<u8>) {
    (v.cred(), v.task.task_lock().mm().map(|m| m.dumpable()))
}

/// [`may_access`]'s decision on `target` ([`access_ids`]; None: no task)
fn access_ok(target: Option<(crate::task::Cred, Option<u8>)>, fscreds: bool) -> bool {
    use crate::task::dumpable::SUID_DUMP_USER;
    let me = percpu::current_cred();
    let Some((c, dumpable)) = target else {
        return false;
    };
    let cap = capable(CAP_SYS_PTRACE);
    let (u, g) = if fscreds {
        (me.fsuid, me.fsgid)
    } else {
        (me.uid, me.gid)
    };
    let ids = u == c.uid && u == c.euid && u == c.suid && g == c.gid && g == c.egid && g == c.sgid;
    if !ids && !cap {
        return false;
    }
    dumpable.is_none_or(|d| d == SUID_DUMP_USER) || cap
}
