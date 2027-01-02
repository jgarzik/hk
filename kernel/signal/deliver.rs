//! Signal dequeueing, ptrace interception, and user-frame delivery
//! (Linux `kernel/signal.c`: `get_signal`, `do_signal`).

use crate::arch::UserFrame;
use crate::signal::siginfo::SigInfo;
use crate::task::Task;

use super::send::{
    complete_signal, current_unkillable, group_dying, prepare_signal, send_task,
    send_task_force_dfl, sig_ignored, target,
};
use super::*;

// Signal Delivery

/// Dequeue the next deliverable signal of task `t` with its info
/// (Linux get_signal's dequeue): a queued fault first, then the next of
/// its own, then the thread group's
fn get_signal_to_deliver(t: &Task) -> Option<(Signal, SigInfo)> {
    loop {
        let (d, alrm) = with_task_sig_group(t, |state, group| {
            let blocked = state.blocked;
            match state.pending.dequeue_sync(&blocked) {
                Some(d) => Some((d, false)),
                None => dequeue_locked(state, group, &blocked),
            }
        })??;
        // With Task.sig dropped: the entry is freed (or a timer's goes
        // back to it), ITIMER_REAL rearms on a group SIGALRM
        if alrm {
            crate::time::posix_timer::rearm_itimer_real();
        }
        let sig = d.sig();
        if let Some(info) = d.info() {
            return Some((sig, info));
        }
    }
}

/// The next signal not in `skip`, the task's own first, then its
/// group's (Linux dequeue_signal); true if that was the group's SIGALRM
fn dequeue_locked(
    state: &mut TaskSignalState,
    group: Option<&mut GroupPending>,
    skip: &SigSet,
) -> Option<(pending::Dequeued, bool)> {
    let (d, alrm) = match state.pending.dequeue(skip) {
        Some(d) => (d, false),
        None => {
            let d = group?.dequeue(skip)?;
            let alrm = d.sig() == SIGALRM;
            (d, alrm)
        }
    };
    // A stop signal on its way: a SIGCONT or SIGKILL meanwhile cancels
    // the stop (Linux dequeue_signal: JOBCTL_STOP_DEQUEUED)
    if d.sig().kernel_stop() {
        state.jobctl |= jobctl::STOP_DEQUEUED;
    }
    Some((d, alrm))
}

/// Dequeue the current task's next pending signal of `wanted`, with its
/// info (Linux dequeue_signal with the complement of `wanted`:
/// sigtimedwait, signalfd)
pub fn dequeue_signal(wanted: &SigSet) -> Option<(Signal, SigInfo)> {
    let skip = SigSet(!wanted.0);
    let me = crate::task::current::current();
    loop {
        let (d, alrm) =
            with_task_sig_group(&me, |state, group| dequeue_locked(state, group, &skip))??;
        if alrm {
            crate::time::posix_timer::rearm_itimer_real();
        }
        let sig = d.sig();
        if let Some(info) = d.info() {
            return Some((sig, info));
        }
    }
}

/// Queue POSIX timer entry `q` for task `tid` or its group (Linux
/// posixtimer_send_sigqueue): no legacy check (the entry is the
/// timer's one instance), `ty` Pid not on an exiting thread; then the
/// thread choice of any group signal. An ignored signal's entry goes
/// back to its timer under the siglock ([`posix_timer::sig_ignore`]);
/// one that could not be queued otherwise comes back.
///
/// [`posix_timer::sig_ignore`]: crate::time::posix_timer::sig_ignore
pub fn send_timer_sigqueue(
    pid: &crate::task::pid::Pid,
    ty: PidType,
    q: Box<SigQueue>,
) -> Result<(), Box<SigQueue>> {
    let sig = q.sig();
    let me = crate::task::current::current();
    // The task its struct pid names now, if any (Linux pid_task under
    // RCU); a group signal is taken by the current thread if it is in
    // the group (posixtimer_get_target)
    let rcu = crate::sync::rcu::read_lock();
    let Some(found) = pid.task(&rcu) else {
        return Err(q);
    };
    let t: &Task =
        if ty != PidType::Pid && me.pid == found.tid() && !me.has_flag(crate::task::pf::EXITING) {
            &me
        } else {
            found
        };
    // The send and its thread choice under its siglock (Linux
    // posixtimer_send_sigqueue: lock_task_sighand); flushed entries go
    // after it
    let mut gone = SigPending::new();
    let Some(g) = lock_task_sighand(t, &rcu) else {
        return Err(q);
    };
    let tg = target(t, &rcu);
    let Some(group) = tg.signal.as_ref() else {
        return Err(q);
    };
    if t.has_flag(crate::task::pf::KTHREAD) {
        return Err(q);
    }
    let ignore = |q| {
        crate::time::posix_timer::sig_ignore(&g, group, q);
        Ok(())
    };
    // A dying group ignores it (Linux prepare_signal)
    if matches!(group.group_exit(), GroupExit::Exit(_)) {
        return ignore(q);
    }
    let sighand = tg.sighand.as_ref();
    let Ok(_j) = prepare_signal(&g, Some(group), sig, &mut gone) else {
        return ignore(q);
    };
    crate::time::posix_timer::flush_ignored(&g, group, &mut gone);
    let mut q = Some(q);
    let r = with_sig_send(&g, t, |task, state| {
        let exiting = task.has_flag(crate::task::pf::EXITING);
        if exiting && ty == PidType::Pid {
            return Err(false);
        }
        if sig_ignored(state, &g, sig, tg.traced) {
            return Err(true);
        }
        let wants = !state.blocked.contains(sig)
            && !exiting
            && !state.stopped_or_traced()
            && (task.se.on_cpu() || !task.sigpending());
        let Some(e) = q.take() else {
            return Err(false);
        };
        match ty {
            PidType::Pid => state.pending.queue(e),
            PidType::Tgid | PidType::Pgid => match task.signal() {
                Some(s) => s.shared(&g).queue(e),
                None => {
                    q = Some(e);
                    return Err(false);
                }
            },
        }
        Ok(wants)
    });
    match r {
        Ok(wants) => {
            if let Some(h) = sighand {
                h.signalfd_wq.wake_all();
            }
            let init = tg.protects(sig, false);
            complete_signal(&g, t, sig, ty, wants, init);
            Ok(())
        }
        Err(true) => ignore(q.expect("an unqueued entry comes back")),
        Err(false) => Err(q.expect("an unqueued entry comes back")),
    }
}

/// Queue timer entry `q` for the task `pid` names, of the process whose
/// table's siglock `g` is held, or its group (`ty`; Linux
/// posixtimer_get_unignore_target, posixtimer_queue_sigqueue: no
/// ignore or legacy check), then its thread choice; the entry comes
/// back if that task cannot take it (gone, another table's, or an
/// exiting thread for its own signal)
pub fn queue_timer_locked(
    g: &SigGuard<'_>,
    pid: &crate::task::pid::Pid,
    ty: PidType,
    q: Box<SigQueue>,
) -> Result<(), Box<SigQueue>> {
    let me = crate::task::current::current();
    let rcu = crate::sync::rcu::read_lock();
    let Some(found) = pid.task(&rcu) else {
        return Err(q);
    };
    let t: &Task =
        if ty != PidType::Pid && me.pid == found.tid() && !me.has_flag(crate::task::pf::EXITING) {
            &me
        } else {
            found
        };
    let exiting = t.has_flag(crate::task::pf::EXITING);
    let ours = core::ptr::eq(t.sighand.as_ptr(), g.owner());
    let Some(group) = t
        .signal()
        .filter(|_| ours && !(exiting && ty == PidType::Pid))
    else {
        return Err(q);
    };
    let sig = q.sig();
    let wants = with_sig_send(g, t, |task, state| {
        let wants = !state.blocked.contains(sig)
            && !exiting
            && !state.stopped_or_traced()
            && (task.se.on_cpu() || !task.sigpending());
        match ty {
            PidType::Pid => state.pending.queue(q),
            PidType::Tgid | PidType::Pgid => group.shared(g).queue(q),
        }
        wants
    });
    g.owner().signalfd_wq.wake_all();
    let init = target(t, &rcu).protects(sig, false);
    complete_signal(g, t, sig, ty, wants, init);
    Ok(())
}

/// Timer `t` leaves the current process's ignored list, under its
/// siglock (Linux posix_timer_cleanup_ignored under
/// current->sighand->siglock): it is being deleted by one of that
/// process's threads (`PosixTimer::delete`; a process with none left
/// puts its list in `posix_timer::drop_timers`)
pub fn cleanup_ignored(t: &crate::time::posix_timer::PosixTimer) {
    let me = crate::task::current::current();
    let rcu = crate::sync::rcu::read_lock();
    if let (Some(g), Some(s)) = (lock_task_sighand(&me, &rcu), me.signal())
        && let Some(r) = s.ignored_timers(&g).remove(t)
    {
        crate::sync::rcu::put_rcu(r);
    }
}

// Signal Delivery Entry Point

/// Let the tracer of a traced task see `sig` with `info` before it is
/// delivered: None if the tracer cancelled it, or if it changed it to
/// one now blocked (queued again, as Linux ptrace_signal does)
fn traced_signal(me: &Task, sig: Signal, info: SigInfo) -> Option<(Signal, SigInfo)> {
    if sig == SIGKILL {
        return Some((sig, info));
    }
    // The tracer may change the info too (PTRACE_SETSIGINFO)
    let mut info = info;
    let new = crate::task::ptrace::ptrace_signal(&mut info, sig)?;
    if new == sig && info.sig() == Some(sig) {
        return Some((new, info));
    }
    // A signal other than the info's is the tracer's (Linux
    // ptrace_signal: signr != info->si_signo)
    if info.sig() != Some(new) {
        info = tracer_info(me, new);
    }
    let blocked = with_task_signal_state(me, |state| state.blocked.contains(new)).unwrap_or(false);
    if blocked {
        let _ = send_sig_info(me, new, SendInfo::Info(info));
        return None;
    }
    Some((new, info))
}

/// `sig` as the tracer of `t` gives it: SI_USER from the tracer's
/// thread and uid (Linux ptrace_signal: task_pid_vnr(current->parent)
/// and task_uid under rcu_read_lock)
fn tracer_info(t: &Task, sig: Signal) -> SigInfo {
    let (pid, uid) = {
        let g = crate::sync::rcu::read_lock();
        t.tracer(&g).map_or((0, 0), |tr| {
            (tr.pid_nr_ns(t.pid_ns(), &g), tr.cred_rcu(&g).uid.raw())
        })
    };
    SigInfo::kill(sig, si_code::SI_USER, pid as i32, uid)
}

/// Signal work on the way back to user mode (Linux
/// arch_do_signal_or_restart), on the task's user registers `regs`
///
/// Delivers pending signals (handler frame, default action or ignore).
/// If `regs` is a syscall's (`in_syscall`; not rt_sigreturn's, which
/// restored a whole user context), its return value gets the restart
/// rules for the kernel-internal codes, once (`forget_syscall`):
///
/// | result         | handler runs                     | no handler |
/// |----------------|----------------------------------|------------|
/// | -ERESTARTSYS   | restart if SA_RESTART, else EINTR| restart    |
/// | -ERESTARTNOINTR| restart                          | restart    |
/// | -ERESTARTNOHAND| EINTR                            | restart    |
/// | -ERESTART_RESTARTBLOCK | EINTR                    | restart_syscall |
///
/// "Restart" backs the user PC up over the syscall instruction and restores
/// the syscall's first register, so the syscall runs again (after the
/// handler, if any).
///
/// If a syscall left a temporary mask in place (TIF_RESTORE_SIGMASK,
/// e.g. rt_sigsuspend), signals are dequeued under it and the saved mask
/// goes into the signal frame; with no frame it is restored here.
pub fn do_signal(regs: &UserFrame) {
    use crate::util::error::KernelError;

    const ERESTARTSYS: i64 = KernelError::RestartSys.sysret();
    const ERESTARTNOINTR: i64 = KernelError::RestartNoIntr.sysret();
    const ERESTARTBLOCK: i64 = KernelError::RestartBlock.sysret();
    const EINTR: u64 = KernelError::Interrupted.sysret() as u64;

    let me = crate::task::current::current();
    // Queued signal callbacks run before any signal (Linux get_signal);
    // Twa::Resume callbacks (deferred fput/mntput) wait for user return.
    if me.has_tif(crate::task::tif::NOTIFY_SIGNAL) {
        crate::task::task_work::task_work_run_signal();
    }
    let err = regs.ret() as i64;
    let mut restart = syscall_restarting(regs);

    loop {
        // A notice SIGCONT left to the first thread out (Linux
        // get_signal: SIGNAL_CLD_MASK)
        stop::notify_cld();
        // A dying group comes before any handler (Linux get_signal)
        if group_dying(&me) {
            do_group_exit(SIGKILL.into());
        }
        // A group stop to join, a job-control ptrace trap
        if stop::pending_step() {
            continue;
        }
        let Some((sig, info)) = get_signal_to_deliver(&me) else {
            break;
        };
        // A tracee stops for its tracer first (Linux get_signal ->
        // ptrace_signal), which may cancel or change the signal
        let Some((sig, info)) = traced_signal(&me, sig, info) else {
            continue;
        };
        // Its action as it is now, a one-shot handler reset as it is
        // taken (Linux get_signal: ka read after ptrace_signal, under
        // siglock)
        let Some(action) = get_task_sighand(&me).map(|h| h.take_action(sig)) else {
            break;
        };
        match action.handler {
            SigHandler::Ignore => continue,
            SigHandler::Default => {
                // Ignored by default (Linux get_signal: sig_kernel_ignore)
                if sig.kernel_ignore() {
                    continue;
                }
                // A signal queued while blocked does not kill or stop a
                // namespace init either (Linux get_signal:
                // SIGNAL_UNKILLABLE and not sig_kernel_only), unless the
                // kernel forced one (it lifts the protection); SIGKILL
                // and SIGSTOP here came from the kernel or an ancestor
                // namespace
                if sig != SIGKILL && sig != SIGSTOP && current_unkillable(&me) {
                    continue;
                }
                // Stop the group (Linux get_signal: do_signal_stop), but
                // not for SIGTSTP/SIGTTIN/SIGTTOU in an orphaned process
                // group; whether or not it stopped, look again
                if sig.kernel_stop() {
                    if stop::stop_applies(sig) {
                        stop::do_signal_stop(Some(sig));
                    }
                    continue;
                }
                // Killed by the signal: wait status = signal number,
                // for every thread of the group
                do_group_exit(sig.into());
            }
            SigHandler::Handler(_) => {
                if restart {
                    let restart_now = err == ERESTARTNOINTR
                        || (err == ERESTARTSYS && action.flags & sa_flags::SA_RESTART != 0);
                    if restart_now {
                        regs.restart_syscall();
                    } else {
                        regs.set_ret(EINTR);
                    }
                    restart = false;
                }
                regs.forget_syscall();
                // A traced task's fault keeps its frame details
                if deliver_to_handler(&me, sig, &action, &info, regs) {
                    return;
                }
                // Frame setup failed: SIGSEGV was forced; deliver it
                continue;
            }
        }
    }

    // No handler ran: an -ERESTART* syscall runs again (Linux
    // arch_do_signal_or_restart)
    restore_saved_sigmask();
    if restart && err == ERESTARTBLOCK {
        regs.restart_block();
    } else if restart {
        regs.restart_syscall();
    }
    regs.forget_syscall();
}

/// The syscall returning on `regs` asks for a restart (-ERESTARTSYS,
/// -ERESTARTNOINTR, -ERESTARTNOHAND, -ERESTART_RESTARTBLOCK): only `do_signal` may turn that
/// into a result. A plain register test, no lock.
pub fn syscall_restarting(regs: &UserFrame) -> bool {
    use crate::util::error::KernelError;
    const FIRST: i64 = KernelError::RestartSys.sysret();
    const LAST: i64 = KernelError::RestartBlock.sysret();
    regs.in_syscall() && (LAST..=FIRST).contains(&(regs.ret() as i64))
}

/// Install `new` as a temporary mask for the current syscall (Linux
/// set_user_sigmask after copy-in): the old one goes to `saved_sigmask`
/// and TIF_RESTORE_SIGMASK, put back on the way out or saved in a
/// handler's frame. Returns the old mask.
pub fn set_temp_sigmask(new: SigSet) -> Option<SigSet> {
    let me = crate::task::current::current();
    let old = with_task_signal_state(&me, |state| {
        state.saved_sigmask = state.blocked;
        state.blocked = new.blockable();
        state.saved_sigmask
    })?;
    me.set_tif(crate::task::tif::RESTORE_SIGMASK);
    Some(old)
}

/// Read a sigset_t from user memory and install it as the syscall's
/// temporary mask (Linux set_user_sigmask); a null `umask` changes
/// nothing. Errors: EINVAL (size), EFAULT.
pub fn set_user_sigmask(
    umask: u64,
    sigsetsize: u64,
) -> Result<(), crate::util::error::KernelError> {
    use crate::util::error::KernelError;
    if umask == 0 {
        return Ok(());
    }
    if sigsetsize != 8 {
        return Err(KernelError::InvalidArgument);
    }
    let bits = crate::uaccess::get_user::<u64>(umask).map_err(|_| KernelError::BadAddress)?;
    set_temp_sigmask(SigSet::from_bits(bits));
    Ok(())
}

/// Put back the mask a syscall replaced, if it did (Linux
/// restore_saved_sigmask): lock-free when TIF_RESTORE_SIGMASK is clear
fn restore_saved_sigmask() {
    let me = crate::task::current::current();
    if me.test_and_clear_tif(crate::task::tif::RESTORE_SIGMASK) {
        with_task_signal_state(&me, |state| state.blocked = state.saved_sigmask);
    }
}

/// Like [`restore_saved_sigmask`], unless the syscall was `interrupted`
/// by a signal: then the temporary mask stays for its delivery, and
/// `do_signal` saves or restores the old one (Linux
/// restore_saved_sigmask_unless)
pub fn restore_saved_sigmask_unless(interrupted: bool) {
    if !interrupted {
        restore_saved_sigmask();
    }
}

/// Set up the handler frame for `sig` on `regs`; false if that failed
/// (SIGSEGV forced)
fn deliver_to_handler(
    me: &Task,
    sig: Signal,
    action: &SigAction,
    info: &SigInfo,
    regs: &UserFrame,
) -> bool {
    use crate::arch::signal;

    // Mask to save in the frame (restored by rt_sigreturn): the
    // pre-syscall mask if a temporary one is in effect, else current
    // (Linux sigmask_to_save)
    let restore = me.has_tif(crate::task::tif::RESTORE_SIGMASK);
    let (frame_mask, trap, alt) = with_task_signal_state(me, |state| {
        let mask = if restore {
            state.saved_sigmask
        } else {
            state.blocked
        };
        (mask, state.trap, state.altstack)
    })
    .unwrap_or((SigSet::EMPTY, Trap::NONE, AltStack::new()));

    let info = if action.flags & sa_flags::SA_EXPOSE_TAGBITS == 0 {
        &info.hide_tag_bits()
    } else {
        info
    };
    match signal::setup_rt_frame(sig, action, frame_mask, info, &trap, &alt, regs) {
        Ok(()) => {
            // The saved mask now lives in the frame (Linux
            // signal_delivered -> clear_restore_sigmask)
            me.clear_tif(crate::task::tif::RESTORE_SIGMASK);
            // Block action.mask and the signal itself (unless SA_NODEFER)
            with_task_signal_state(me, |state| {
                state.blocked = state.blocked.union(&action.mask);
                if action.flags & sa_flags::SA_NODEFER == 0 {
                    state.blocked.add(sig);
                }
                // SIGKILL/SIGSTOP are never blockable, whatever sa_mask
                // or the signal is
                state.blocked = state.blocked.blockable();
                // SS_AUTODISARM gives the stack up while the handler
                // runs (Linux signal_delivered -> sas_ss_reset);
                // rt_sigreturn reinstalls it from uc_stack
                if state.altstack.ss_flags & ss_flags::SS_AUTODISARM != 0 {
                    state.altstack = AltStack::new();
                }
            });
            true
        }
        Err(_) => {
            // Frame setup failed (invalid stack) - force SIGSEGV
            restore_saved_sigmask();
            force_sigsegv(me);
            false
        }
    }
}

/// Force `sig` on task `t` with `info` (Linux `force_sig_info_to_task` with
/// `HANDLER_CURRENT`): if blocked or ignored, its action goes back to
/// `SIG_DFL` and it is unblocked, so it cannot be dodged; a handler that
/// is not blocked still runs. Delivered on the way back to user mode.
pub fn force_sig_info(t: &Task, sig: Signal, info: SigInfo) {
    force_send(t, sig, SendInfo::Info(info.with_sig(sig)));
}

fn force_send(t: &Task, sig: Signal, info: SendInfo) {
    let _ = send_task(t, sig, info, PidType::Pid, true);
}

/// Force delivery of SIGSEGV on task `t` (for stack errors during
/// signal setup)
///
/// Like Linux force_sigsegv: the handler is reset to SIG_DFL and SIGSEGV is
/// unblocked under one siglock hold, so the task is killed on its way back
/// to user space.
pub fn force_sigsegv(t: &Task) {
    let _ = send_task_force_dfl(t, SIGSEGV, SendInfo::Kernel);
}

/// A synchronous fault in user mode (page fault, illegal instruction, ...)
///
/// Linux force_sig_fault semantics, delivered at once (the faulting
/// instruction must not run again first):
/// - a handler that is not blocked: its frame is set up now, on `regs`
///   (the fault's user registers, the task's pt_regs), which the return
///   to user mode then enters; one installed with SA_RESETHAND goes back
///   to SIG_DFL first, as for any delivery (get_signal). If the frame
///   cannot be written the task dies by SIGSEGV (force_sigsegv).
/// - blocked or ignored: the action is reset to SIG_DFL and the signal
///   unblocked (force_sig_info_to_task); the default action of every
///   synchronous fault signal (SIGSEGV/SIGBUS/SIGILL/SIGFPE/SIGTRAP) kills
///   the task, as does SIG_DFL.
///
/// Process context (the faulting task), interrupts enabled.
pub fn force_sig_fault(sig: Signal, code: i32, addr: u64, trap: TrapSet, regs: &UserFrame) {
    let do_exit = do_group_exit;
    let info = SigInfo::fault(sig, code, addr);

    let me = crate::task::current::current();
    with_task_signal_state(&me, |s| trap.apply(&mut s.trap));
    // A traced task's fault signal is queued like any other, so the
    // tracer sees its signal-delivery stop first (Linux force_sig_fault
    // -> get_signal -> ptrace_signal); delivered on the way back to user
    // space, it is unblocked and not ignored, as force_sig makes it
    if crate::task::ptrace::is_traced(&me) {
        force_sig_info(&me, sig, info);
        return;
    }
    // Inspect disposition and blocked mask atomically under one siglock hold;
    // reset to SIG_DFL and unblock in place if blocked or ignored.
    let handler_action = {
        let rcu = crate::sync::rcu::read_lock();
        if let Some(mut g) = lock_task_sighand(&me, &rcu) {
            let act = action(&g, sig);
            let (take_handler, reset) = {
                let mut s = sig_of(&me, &g);
                let blocked = s.blocked.contains(sig);
                if matches!(act.handler, SigHandler::Handler(_)) && !blocked {
                    (true, false)
                } else {
                    let need = blocked || act.handler == SigHandler::Ignore;
                    if need {
                        s.blocked.remove(sig);
                    }
                    (false, need)
                }
            };
            if take_handler {
                // One-shot: back to SIG_DFL under the hold that read it
                // (Linux get_signal, SA_ONESHOT)
                if act.flags & sa_flags::SA_RESETHAND != 0 {
                    g[sig.idx()].handler = SigHandler::Default;
                }
                Some(act)
            } else {
                if reset {
                    g[sig.idx()] = SigAction::default();
                }
                None
            }
        } else {
            None
        }
    };

    if let Some(act) = handler_action {
        if deliver_to_handler(&me, sig, &act, &info, regs) {
            return;
        }
        // No room for the frame: SIGSEGV was reset to SIG_DFL and queued
        do_exit(SIGSEGV.into());
    }
    do_exit(sig.into());
}

/// rt_sigreturn found an unusable frame (Linux badframe): kill the caller
/// with SIGSEGV. Returns EFAULT for the (never seen) syscall result.
pub fn sigreturn_badframe() -> KernelError {
    force_sigsegv(&crate::task::current::current());
    KernelError::BadAddress
}
