//! Signal sending, target selection, and thread-group exit
//! (Linux `kernel/signal.c`: `__send_signal_locked`, `complete_signal`,
//! `kill_pid*`, `do_group_exit`).

use alloc::sync::Arc;
use core::sync::atomic::Ordering;

use crate::signal::siginfo::SigInfo;
use crate::task::rlimit::RLIMIT_SIGPENDING;
use crate::task::tasklist::{TASKLIST, TaskRef};
use crate::task::{Pid, Task};
use crate::util::error::{KernelError, KernelResult};

use super::*;

/// True if the current task has a deliverable signal pending, or
/// callbacks to run (TIF_NOTIFY_SIGNAL: the sleep ends, the syscall
/// restarts after them; Linux signal_pending)
pub fn signal_pending() -> bool {
    use crate::task::tif;
    crate::task::current::current().has_tif(tif::SIGPENDING | tif::NOTIFY_SIGNAL)
}

/// A deliverable signal is pending; callbacks queued on the task alone
/// (TIF_NOTIFY_SIGNAL) run here and the sleep goes on (call with the
/// task's state set for the sleep: it is Running on return, and the
/// caller's loop sets it again). For sleeps whose interruption is
/// reported as EINTR only for a signal (sigtimedwait), or taken up again
/// with the same deadline anyway (futex and nanosleep timeouts).
pub fn signal_pending_run_work() -> bool {
    use crate::task::tif;
    let me = crate::task::current::current();
    if me.has_tif(tif::NOTIFY_SIGNAL) && !me.sigpending() {
        crate::task::sched::set_current_state(crate::task::sched::SleepState::Running);
        crate::task::task_work::task_work_run_signal();
    }
    me.sigpending()
}

/// A pending signal ends a sleep in `state`: any signal an
/// interruptible one, SIGKILL a killable one (Linux
/// signal_pending_state)
pub fn signal_pending_state(state: crate::task::sched::SleepState) -> bool {
    match state {
        crate::task::sched::SleepState::Interruptible => signal_pending(),
        crate::task::sched::SleepState::Killable => fatal_signal_pending(),
        _ => false,
    }
}

/// SIGKILL is pending for the current task (Linux
/// fatal_signal_pending): killable sleeps end on it
pub fn fatal_signal_pending() -> bool {
    task_fatal_pending(&crate::task::current::current())
}

/// SIGKILL is pending for task `t` (Linux __fatal_signal_pending)
pub fn task_fatal_pending(t: &crate::task::Task) -> bool {
    // SIGKILL cannot be blocked: pending, it sets TIF_SIGPENDING
    if !t.sigpending() {
        return false;
    }
    let rcu = crate::sync::rcu::read_lock();
    lock_task_sighand(t, &rcu).is_some_and(|g| sig_of(t, &g).fatal_pending())
}

/// Whether `sig` would be discarded on arrival (Linux sig_ignored): its
/// handler is SIG_IGN, or SIG_DFL with an "ignore" default (SIGCHLD,
/// SIGURG, SIGWINCH, and SIGCONT once its prepare is done), and it is
/// not blocked (a blocked signal stays queued: the handler may change),
/// awaited by sigtimedwait (blocked before it: real_blocked), nor for a
/// `traced` task, whose tracer sees it first
pub(super) fn sig_ignored(
    state: &TaskSignalState,
    g: &SigGuard<'_>,
    sig: Signal,
    traced: bool,
) -> bool {
    let held = state.blocked.contains(sig) || state.real_blocked.contains(sig);
    // A tracer sees even an ignored signal, but SIGKILL (never ignored)
    if held || traced || sig.kernel_only() {
        return false;
    }
    action(g, sig).ignores(sig)
}

/// The current thread's group is a namespace init's, still
/// SIGNAL_UNKILLABLE (Linux get_signal's check)
pub(super) fn current_unkillable(me: &Task) -> bool {
    me.signal().is_some_and(|s| s.unkillable())
}

/// Linux sig_task_ignored for a protected init (`Send.init`): SIGKILL
/// and SIGSTOP never reach it, nor any signal whose action is SIG_DFL
/// (so a stray SIGTERM or SIGPIPE does not kill it). A blocked signal
/// is still queued (its action may change before it is unblocked). A
/// kernel-forced signal never gets here: it lifts the protection
/// (`send_signal_force`), and SIGKILL or SIGSTOP from an ancestor
/// namespace is not protected against ([`Target::protects`]).
fn init_ignores(state: &TaskSignalState, g: &SigGuard<'_>, sig: Signal) -> bool {
    if sig.kernel_only() {
        return true;
    }
    if state.blocked.contains(sig) || state.real_blocked.contains(sig) {
        return false;
    }
    action(g, sig).is_default()
}

/// What a signal is sent with (Linux send_signal_locked's info: a
/// kernel_siginfo, or the SEND_SIG_NOINFO / SEND_SIG_PRIV specials)
#[derive(Clone, Copy, Debug)]
pub enum SendInfo {
    /// From the current task, as kill sends (SEND_SIG_NOINFO: SI_USER,
    /// its pid and uid)
    User,
    /// From the kernel (SEND_SIG_PRIV: SI_KERNEL)
    Kernel,
    /// This info
    Info(SigInfo),
    /// A child's notice to its parent or tracer, numbered for the
    /// receiver already (Linux do_notify_parent's __send_signal_locked):
    /// queued as given, its sender never checked or forcing
    Notice(SigInfo),
}

impl SendInfo {
    /// The info queued for `sig` at a receiver in pid namespace `ns`
    /// (Linux __send_signal_locked's switch: SEND_SIG_NOINFO names the
    /// sender's process as `ns` numbers it)
    fn resolve(&self, sig: Signal, ns: &crate::ns::PidNamespace) -> SigInfo {
        match self {
            Self::User => {
                let me = crate::task::current::current_pid();
                let pid = crate::task::pid::nr_ns(me, ns) as i32;
                SigInfo::kill(sig, si_code::SI_USER, pid, crate::task::current_uid().raw())
            }
            Self::Kernel => SigInfo::kill(sig, si_code::SI_KERNEL, 0, 0),
            Self::Info(i) | Self::Notice(i) => *i,
        }
    }

    /// SIGKILL and SIGSTOP with it reach a namespace init (Linux
    /// send_signal_locked's `force`): from the kernel, or from a sender
    /// the receiver's namespace `ns` does not number (an ancestor's, or
    /// one whose pid is already detached), with an info that names its
    /// sender
    fn forces(&self, ns: &PidNs) -> bool {
        let unseen = || sender_nr(ns) == 0;
        match self {
            Self::User => unseen(),
            Self::Kernel => true,
            Self::Info(i) => i.has_sender() && (i.code == si_code::SI_KERNEL || unseen()),
            Self::Notice(_) => false,
        }
    }

    /// [`resolve`](Self::resolve) for a send that checks its sender
    /// (Linux send_signal_locked): an info naming its sender names none
    /// if the receiver's namespace `ns` does not number the sending
    /// task, in any namespace (an ancestor's sender, or one whose pid
    /// is already detached)
    fn resolve_checked(&self, sig: Signal, ns: &PidNs) -> SigInfo {
        let mut i = self.resolve(sig, ns);
        if matches!(self, Self::Info(_)) && sender_nr(ns) == 0 {
            i.hide_sender();
        }
        i
    }

    /// A non-RT signal's entry may pass RLIMIT_SIGPENDING unless a user
    /// queued it (si_code < 0); an RT one never does (Linux
    /// __send_signal_locked's override_rlimit)
    fn override_rlimit(&self, sig: Signal) -> bool {
        !sig.is_rt() && !matches!(self, Self::Info(i) | Self::Notice(i) if i.code < 0)
    }

    /// With no entry, the send fails with EAGAIN: an RT signal a user
    /// queued with info other than kill's (Linux: queue overflow)
    fn must_queue(&self, sig: Signal) -> bool {
        sig.is_rt() && matches!(self, Self::Info(i) | Self::Notice(i) if i.code != si_code::SI_USER)
    }
}

type PidNs = crate::ns::PidNamespace;

/// The current task's thread pid as `ns` numbers it, 0 if `ns` does not
/// see it or it is detached (no longer listed: Linux task_pid_nr_ns(
/// current, ns) after release_task's detach_pid), read under RCU
fn sender_nr(ns: &PidNs) -> u32 {
    let g = crate::sync::rcu::read_lock();
    crate::task::current::current().pid_nr_ns(ns, &g)
}

/// Lock task `t`'s handler table (Linux lock_task_sighand): the table it
/// names under RCU (`g`), its siglock taken, then checked still to be
/// the one `t` names (a racing exec's unshare or `t`'s release changed
/// it under that siglock: again); None once `t` is released (Linux
/// ESRCH). A table read here stays allocated for `g`'s life (its
/// references go through `put_rcu`).
pub fn lock_task_sighand<'a>(
    t: &'a Task,
    g: &'a crate::sync::rcu::RcuReadGuard,
) -> Option<SigGuard<'a>> {
    loop {
        let h = t.sighand.read(g)?;
        let sg = SigGuard::lock(h);
        // Changes only under that siglock, now held
        if core::ptr::eq(t.sighand.as_ptr(), h) {
            return Some(sg);
        }
    }
}

/// Send a signal to a specific task (thread), from the current task
/// (`SendInfo::User`)
///
/// Queues the signal and, if it is deliverable, wakes the task from an
/// interruptible sleep (Linux signal_wake_up) so the blocked syscall can
/// return -ERESTART*/-EINTR and the signal is delivered on the way out.
/// Process context only (takes TASKLIST).
///
/// ESRCH or EAGAIN as [`send_sig_info`].
pub fn send_signal(t: &Task, sig: Signal) -> KernelResult<()> {
    send_sig_info(t, sig, SendInfo::User)
}

/// Send `sig` with `info` to task `t` alone (Linux send_sig_info,
/// PIDTYPE_PID, with no permission check): ESRCH (reaped), or EAGAIN
/// when an RT signal's info cannot be queued; a [`Signal`] is always
/// a valid number
pub fn send_sig_info(t: &Task, sig: Signal, info: SendInfo) -> KernelResult<()> {
    send_task(t, sig, info, PidType::Pid, false)
}

/// Send `sig` with `info` to task `t`'s entire thread group (Linux
/// do_send_sig_info with PIDTYPE_TGID, e.g. OOM killer SIGKILL)
pub fn send_group_sig_info(t: &Task, sig: Signal, info: SendInfo) -> KernelResult<()> {
    send_task(t, sig, info, PidType::Tgid, false)
}

/// Whom a signal is for (Linux enum pid_type, as a send uses it)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PidType {
    /// The thread (PIDTYPE_PID)
    Pid,
    /// Its whole thread group (PIDTYPE_TGID)
    Tgid,
    /// Its whole thread group, one of the several processes the signal
    /// goes to: a process group, a session, or every process (Linux
    /// PIDTYPE_PGID, PIDTYPE_SID, PIDTYPE_MAX: type > PIDTYPE_TGID); a
    /// fork in progress delays it for its child ([`ForkDelay`])
    Pgid,
}

/// The receiver of a send, read under its siglock (it is not released:
/// its table is still the one locked): the global init, its real uid,
/// RLIMIT_SIGPENDING, handlers and group
pub(super) struct Target {
    /// A thread of the global init (Linux is_global_init)
    global: bool,
    /// Traced: it ignores no signal but SIGKILL (Linux sig_ignored)
    pub(super) traced: bool,
    /// The receiver's real uid's counters (Linux task_ucounts)
    ucounts: crate::task::UcountsRef,
    limit: u64,
    pub(super) sighand: Option<Arc<SigHand>>,
    pub(super) signal: Option<Arc<SignalStruct>>,
}

impl Target {
    /// An init's protection applies to `sig` (Linux sig_task_ignored):
    /// SIGKILL and SIGSTOP never reach the global init; a
    /// SIGNAL_UNKILLABLE group takes no signal whose action is SIG_DFL
    /// but SIGKILL or SIGSTOP from the kernel or an ancestor namespace
    /// (`forced`, [`SendInfo::forces`])
    pub(super) fn protects(&self, sig: Signal, forced: bool) -> bool {
        let kernel_only = sig.kernel_only();
        let unkillable = self.signal.as_ref().is_some_and(|s| s.unkillable());
        (self.global && kernel_only) || (unkillable && !(forced && kernel_only))
    }
}

/// The receiver `t` of a send, its siglock held, under RCU (`g`): its
/// credentials under RCU, its ptrace flags racily (Linux sig_ignored
/// reads t->ptrace under siglock)
pub(super) fn target(t: &Task, g: &crate::sync::rcu::RcuReadGuard) -> Target {
    let sig = t.signal();
    let limit = sig.and_then(|s| s.get_rlimit(RLIMIT_SIGPENDING));
    Target {
        global: t.pid == 1,
        traced: t.ptrace() != 0,
        ucounts: t.cred_rcu(g).ucounts.clone(),
        limit: limit.map_or(0, |r| r.rlim_cur),
        sighand: t.sighand.get(g),
        signal: sig.cloned(),
    }
}

/// How a send went under the receiver's lock
enum Sent {
    /// Discarded on arrival, or already pending (a non-RT signal)
    Dropped,
    /// No entry for an RT signal that needed one
    Overflow,
    /// Pending; the receiver itself wants it (Linux wants_signal)
    Queued(bool),
}

/// Send `sig` with `info` to task `t`, for it (`ty` Pid) or its thread
/// group (Linux send_signal_locked, complete_signal); `force` (a
/// kernel-forced signal, Linux force_sig) is delivered to a namespace
/// init even with its action SIG_DFL. ESRCH once `t` is released.
pub(super) fn send_task(
    t: &Task,
    sig: Signal,
    info: SendInfo,
    ty: PidType,
    force: bool,
) -> KernelResult<()> {
    // Flushed entries go after the siglock
    let mut gone = SigPending::new();
    send_task_in(t, sig, info, ty, force, false, &mut gone)
}

pub(super) fn send_task_force_dfl(t: &Task, sig: Signal, info: SendInfo) -> KernelResult<()> {
    let mut gone = SigPending::new();
    send_task_in(t, sig, info, PidType::Pid, true, true, &mut gone)
}

/// [`send_task`], the entries a stop signal or SIGCONT flushes left in
/// `gone` for the caller to drop with no lock held (Linux
/// do_send_sig_info: lock_task_sighand, send_signal_locked): the whole
/// send, its thread choice, wakeup and any group kill done under the
/// receiver's siglock, reached under RCU; nothing allocated but its
/// queue entry, under the receiver's Task.sig with GFP_ATOMIC. No
/// TASKLIST: a caller holding it (a process-group walk, a child's
/// notice, exit_ptrace, send_sigio, as Linux send_signal_locked under
/// tasklist_lock) sends in place, the siglock taken inside it.
pub(super) fn send_task_in(
    t: &Task,
    sig: Signal,
    info: SendInfo,
    ty: PidType,
    force: bool,
    force_dfl: bool,
    gone: &mut SigPending,
) -> KernelResult<()> {
    check_send_context();
    // Kernel threads ignore every signal (Linux ignore_signals in
    // kthreadd): they are processes now (pid == tid), reachable by
    // kill(-1) and kill(pid); hk gives them no handler table
    if t.has_flag(crate::task::pf::KTHREAD) {
        return Ok(());
    }
    let rcu = crate::sync::rcu::read_lock();
    let Some(mut g) = lock_task_sighand(t, &rcu) else {
        return Err(KernelError::NoProcess);
    };
    let tg = target(t, &rcu);
    // A dying group takes no more signals (Linux prepare_signal:
    // SIGNAL_GROUP_EXIT under siglock; its threads have SIGKILL)
    if tg
        .signal
        .as_ref()
        .is_some_and(|s| matches!(s.group_exit(), GroupExit::Exit(_)))
    {
        return Ok(());
    }
    // Under siglock (Linux force_sig_info_to_task): atomically reset
    // ignored/blocked (or unconditionally for force_sigsegv) and unblock
    // before queueing so a sibling's rt_sigaction(SIG_IGN) cannot drop a
    // forced fault/seccomp signal.
    if force {
        let ignored = action(&g, sig).is_ignore();
        let reset = {
            let mut s = sig_of(t, &g);
            let blocked = s.blocked.contains(sig);
            let need = force_dfl || blocked || ignored;
            if need {
                s.blocked.remove(sig);
            }
            need
        };
        if reset {
            g[sig.idx()] = SigAction::default();
        }
    }
    // A forced signal whose action is SIG_DFL (a blocked or ignored one
    // was reset by the caller) lifts a namespace init's protection
    // (Linux force_sig_info_to_task: SIGNAL_UNKILLABLE cleared); one
    // init handles leaves it protected, and so does any to a traced
    // init (debugging does not leave init killable)
    let dfl = || action(&g, sig).is_default();
    if force
        && !tg.traced
        && let Some(s) = tg.signal.as_ref()
        && s.unkillable()
        && dfl()
    {
        s.clear_unkillable();
    }
    let init = tg.protects(sig, info.forces(t.pid_ns()));
    let sighand = tg.sighand.as_ref();
    // Its entry is made under the receiver's lock, GFP_ATOMIC, once the
    // signal is known to be queued (Linux __send_signal_locked); SIGKILL
    // needs none
    let entry = (sig != SIGKILL).then(|| EntryOf {
        info: info.resolve_checked(sig, t.pid_ns()),
        ucounts: &tg.ucounts,
        limit: tg.limit,
        override_rlimit: info.override_rlimit(sig),
    });
    let to = Send {
        sig,
        init,
        info: &info,
        ty,
        traced: tg.traced,
        entry,
    };
    // Job control's process-wide effects, whether or not the signal is
    // then ignored, and the send, under the group lock
    let Ok(_j) = prepare_signal(&g, tg.signal.as_ref(), sig, gone) else {
        return Ok(());
    };
    if let Some(s) = tg.signal.as_ref() {
        crate::time::posix_timer::flush_ignored(&g, s, gone);
    }
    let sent = with_sig_send(&g, t, |t, state| send_locked(&g, t, state, &to));

    let wants = match sent {
        Sent::Dropped => return Ok(()),
        Sent::Overflow => return Err(KernelError::WouldBlock),
        Sent::Queued(w) => w,
    };
    // Signalfd readers of the target's handler table recheck (Linux
    // signalfd_notify)
    if let Some(h) = sighand {
        h.signalfd_wq.wake_all();
    }
    complete_signal(&g, t, sig, ty, wants, to.init);
    Ok(())
}

/// A stop signal or SIGCONT for group `sig_struct`: its process-wide
/// effects ([`stop::prepare`]), under its table's siglock `g` and the
/// group lock, returned held for the rest of the send. Err: the group
/// is exiting, the signal is dropped with no effect (Linux
/// prepare_signal: SIGNAL_GROUP_EXIT under siglock; a group exit starts
/// under the group lock, `SignalStruct::start_exit`).
pub(super) fn prepare_signal<'a>(
    g: &'a SigGuard<'_>,
    sig_struct: Option<&'a Arc<SignalStruct>>,
    sig: Signal,
    gone: &mut SigPending,
) -> Result<Option<crate::sync::InstanceRefMut<'a, stop::GroupStop>>, ()> {
    if !sig.kernel_stop() && sig != SIGCONT {
        return Ok(None);
    }
    let Some(s) = sig_struct else {
        return Ok(None);
    };
    let mut j = s.jobctl(g);
    if matches!(s.group_exit(), GroupExit::Exit(_)) {
        return Err(());
    }
    stop::prepare(g, s, &mut j, sig, gone);
    Ok(Some(j))
}

/// What a send is, for its locked part
struct Send<'a> {
    sig: Signal,
    /// An init's protection applies (`Target::protects`)
    init: bool,
    info: &'a SendInfo,
    ty: PidType,
    /// The receiver is traced (`Target::traced`)
    traced: bool,
    /// What its queue entry is made of, if it gets one (SIGKILL needs
    /// none)
    entry: Option<EntryOf<'a>>,
}

/// A queue entry's makings (Linux __sigqueue_alloc's arguments): the
/// info as the receiver's namespace numbers it, and the receiver's user
/// it is charged to within RLIMIT_SIGPENDING
struct EntryOf<'a> {
    info: SigInfo,
    ucounts: &'a crate::task::UcountsRef,
    limit: u64,
    override_rlimit: bool,
}

impl EntryOf<'_> {
    /// The entry, made under the receiver's Task.sig with GFP_ATOMIC
    /// (Linux __send_signal_locked: __sigqueue_alloc(.., GFP_ATOMIC, ..));
    /// None past the limit or without memory
    fn make(&self, sig: Signal) -> Option<Box<SigQueue>> {
        crate::util::kalloc::with_gfp(crate::mm::alloc::page_alloc::Gfp::ATOMIC, || {
            SigQueue::alloc(
                sig,
                self.info,
                self.ucounts,
                self.limit,
                self.override_rlimit,
            )
        })
    }
}

/// Queue `to.sig` for task `t` under its Task.sig (Linux
/// __send_signal_locked), on its own set or its group's: dropped if
/// ignored or a non-RT signal already pending there, else marked
/// pending with entry `q` queued, which it takes. A signal for an
/// exiting thread itself is dropped (its queue was flushed: Linux
/// task_can_queue_signal), as is one for a task with no group. A send
/// whose entry could not be had goes on without; an RT signal a user
/// queued then fails.
fn send_locked(
    g: &SigGuard<'_>,
    t: &crate::task::Task,
    state: &mut TaskSignalState,
    to: &Send<'_>,
) -> Sent {
    let sig = to.sig;
    if ignored_or_exiting(g, t, state, to) {
        return Sent::Dropped;
    }
    let exiting = t.has_flag(crate::task::pf::EXITING);
    // Linux wants_signal, before this signal marks it
    let wants = !state.blocked.contains(sig)
        && !exiting
        && (sig == SIGKILL || (!state.stopped_or_traced() && (t.se.on_cpu() || !t.sigpending())));
    let mut group = None;
    let pending = match to.ty {
        PidType::Pid => &mut state.pending,
        PidType::Tgid | PidType::Pgid => match t.signal() {
            Some(s) => {
                let gp = group.insert(s.shared(g));
                // Let multiprocess signals appear after forks in progress
                // even when a legacy signal is already pending or RT queue
                // allocation overflows (Linux __send_signal_locked).
                if to.ty == PidType::Pgid {
                    gp.delay(sig);
                }
                &mut gp.pending
            }
            None => return Sent::Dropped,
        },
    };
    if pending.legacy(sig) {
        return Sent::Dropped;
    }
    match to.entry.as_ref().and_then(|e| e.make(sig)) {
        Some(e) => pending.queue(e),
        None if to.info.must_queue(sig) => return Sent::Overflow,
        None => {}
    }
    pending.add(sig);
    Sent::Queued(wants)
}

/// `to.sig` for task `t` is dropped before queueing: its own signal while
/// it exits, ignored, or protected init (Linux task_can_queue_signal,
/// prepare_signal).
fn ignored_or_exiting(
    g: &SigGuard<'_>,
    t: &crate::task::Task,
    state: &TaskSignalState,
    to: &Send<'_>,
) -> bool {
    let sig = to.sig;
    if to.ty == PidType::Pid && t.has_flag(crate::task::pf::EXITING) {
        return true;
    }
    // A tracer sees every signal but SIGKILL, an init's too (Linux
    // sig_ignored: t->ptrace before sig_task_ignored)
    let shown = to.traced && sig != SIGKILL;
    sig_ignored(state, g, sig, to.traced) || (to.init && !shown && init_ignores(state, g, sig))
}

/// Find a thread to take `sig` just queued for `p` and wake it (Linux
/// complete_signal), under its table's siglock `g` ([`choose`],
/// [`deliver`]); `init`: an init's protection applied to the send
pub(super) fn complete_signal(
    g: &SigGuard<'_>,
    p: &Task,
    sig: Signal,
    ty: PidType,
    p_wants: bool,
    init: bool,
) {
    let chosen = choose(g, p, sig, ty, p_wants, init);
    deliver(g, sig, chosen);
}

/// The thread [`choose`] picked for a signal, and whether the signal
/// ends its group
struct Chosen {
    t: TaskRef,
    kill: bool,
}

/// Under siglock: the thread to take `sig` just queued for `p` (Linux
/// complete_signal): `p` if it wanted it when queued (`p_wants`), else
/// for a group signal the next thread from the group's curr_target
/// that does; a fatal one ends the group, never a protected init's
/// while protected (`init`: Linux queues it a fatal signal only while
/// blocked, which no thread wants)
fn choose(
    g: &SigGuard<'_>,
    p: &Task,
    sig: Signal,
    ty: PidType,
    p_wants: bool,
    init: bool,
) -> Option<Chosen> {
    let t = if p_wants {
        crate::task::tasklist::task_ref(p)
    } else if ty == PidType::Pid {
        return None;
    } else {
        pick_thread(g, p, sig)?
    };
    let awaited = sig_of(&t, g).real_blocked.contains(sig);
    let kill = !init && fatal(g, sig) && !awaited;
    Some(Chosen { t, kill })
}

/// Act on [`choose`]'s choice for `sig` queued for `p`, under its
/// table's siglock `g`: end the group if decided, mark and wake the
/// chosen thread
fn deliver(g: &SigGuard<'_>, sig: Signal, chosen: Option<Chosen>) {
    let Some(Chosen { t: c, kill }) = chosen else {
        return;
    };
    if kill {
        // Check ptrace on the chosen thread `c`, not the initial target `p`,
        // so a traced sibling's tracer intercepts fatal signals.
        group_kill(g, &c, sig);
    }
    use crate::task::sched::WakeMode;
    let mode = if sig == SIGKILL {
        WakeMode::Fatal
    } else {
        WakeMode::Interruptible
    };
    // Marked and woken under siglock (Linux complete_signal:
    // signal_wake_up)
    let s = sig_of(&c, g);
    recalc_sigpending_tsk(g, &c, &s);
    signal_wake_task(&c, mode);
    drop(s);
}

/// Under siglock (`g`): the thread of `p`'s group, from its
/// curr_target on, that wants `sig` (Linux complete_signal's loop over
/// signal->thread_head): it becomes curr_target
fn pick_thread(g: &SigGuard<'_>, p: &Task, sig: Signal) -> Option<TaskRef> {
    let s = p.signal()?;
    s.threads(g).nth(1)?;
    let cur = s.shared(g).curr_target;
    let wants = |t: &&Task| wants_signal(g, t, sig);
    let t = s
        .threads(g)
        .skip_while(|t| t.tid() != cur)
        .find(wants)
        .or_else(|| s.threads(g).take_while(|t| t.tid() != cur).find(wants))?;
    let t = crate::task::tasklist::task_ref(t);
    s.shared(g).curr_target = t.tid();
    Some(t)
}

/// `t` should be woken for `sig` (Linux wants_signal, under its table's
/// siglock `g`: a ptrace or group stop is JOBCTL_TRACED or
/// JOBCTL_STOPPED)
fn wants_signal(g: &SigGuard<'_>, t: &crate::task::Task, sig: Signal) -> bool {
    let s = sig_of(t, g);
    if s.blocked.contains(sig) || t.has_flag(crate::task::pf::EXITING) {
        return false;
    }
    if sig == SIGKILL {
        return true;
    }
    !s.stopped_or_traced() && (t.se.on_cpu() || !t.sigpending())
}

/// A signal for `t` is deliverable (Linux signal_wake_up_state): wake
/// it from a sleep `mode` ends, else, if it runs on another CPU, kick it
/// into the kernel so its return to user mode delivers the signal
/// (kick_process). Any context a send runs in, TASKLIST held or not.
pub(super) fn signal_wake_task(t: &Task, mode: crate::task::sched::WakeMode) {
    if !crate::task::sched::try_to_wake_up(t, mode) {
        crate::task::sched::kick_process(t);
    }
}

/// Signals are sent from thread context only: Task.sig and the shared
/// pending set are non-IRQ spin locks (an interrupt handler that must
/// signal defers to a thread). Reported once as SIGNAL:FAIL otherwise.
fn check_send_context() {
    if crate::sync::in_interrupt() {
        static REPORTED: core::sync::atomic::AtomicBool =
            core::sync::atomic::AtomicBool::new(false);
        if !REPORTED.swap(true, Ordering::Relaxed) {
            crate::printkln!("SIGNAL:FAIL send_signal from interrupt context");
        }
    }
}

/// A kill-family signal number as given: None (0) probes; EINVAL past
/// NSIG, reported where Linux checks it (check_kill_permission, once
/// the receiver is found: no receiver is ESRCH whatever the number)
pub type KillSig = KernelResult<Option<Signal>>;

/// The receiver of a group signal `sig` to process `pid` (a number a
/// syscall was given, Linux kill_proc_info's find_vpid and pid_task),
/// once `check` of it allows it: ESRCH, EINVAL, or `check`'s error
pub fn proc_target(
    pid: Pid,
    sig: KillSig,
    check: impl Fn(&Task, Option<Signal>) -> KernelResult<()>,
) -> KernelResult<TaskRef> {
    let g = crate::sync::rcu::read_lock();
    let t = crate::task::tasklist::pid_ns_task(pid, crate::ns::init_pid_ns(), &g);
    checked(t, sig, check)
}

/// The receiver of `sig`, `t` itself (for it or its group: Linux
/// sends a group signal to the task pid_task found, a zombie leader
/// included, whose group set it reaches), found under RCU or TASKLIST:
/// ESRCH if there is none, then a bad number's EINVAL (Linux
/// check_kill_permission: valid_signal first), then `check`'s error
fn checked(
    t: Option<&Task>,
    sig: KillSig,
    check: impl Fn(&Task, Option<Signal>) -> KernelResult<()>,
) -> KernelResult<TaskRef> {
    let t = t.ok_or(KernelError::NoProcess)?;
    check(t, sig?)?;
    Ok(crate::task::tasklist::task_ref(t))
}

/// `sig` with `info` to task `t`'s thread group, received as `t`
/// (Linux do_send_sig_info, PIDTYPE_TGID, with no permission check)
pub fn send_group_signal(t: &Task, sig: Signal, info: SendInfo) -> KernelResult<()> {
    send_task(t, sig, info, PidType::Tgid, false)
}

/// `sig` with `info` to task `t` (`ty` Pid) or its thread group (Tgid),
/// with no permission check, by a caller that may hold TASKLIST (read
/// or write) or spin locks: sent in place under `t`'s siglock, nothing
/// allocated but its queue entry (Linux send_signal_locked under
/// tasklist_lock: send_sigio_to_task, ptrace_attach's SIGSTOP,
/// exit_ptrace's SIGKILL); entries a stop signal or SIGCONT flushes go
/// to `gone`, dropped with no lock held
pub fn send_sig_info_in(
    t: &Task,
    sig: Signal,
    info: SendInfo,
    ty: PidType,
    gone: &mut SigPending,
) -> KernelResult<()> {
    send_task_in(t, sig, info, ty, false, false, gone)
}

/// `sig` with `info` to the process struct pid `pid` names, after
/// `check` of it allows it (Linux kill_pid_info: the struct pid, never
/// a number a reaped process freed for reuse)
pub fn kill_pid_info(
    pid: &crate::task::pid::Pid,
    sig: Signal,
    info: SendInfo,
    check: impl Fn(&Task, Option<Signal>) -> KernelResult<()>,
) -> KernelResult<()> {
    kill_pid_info_type(pid, Ok(Some(sig)), info, PidType::Tgid, check)
}

/// `sig` with `info` to the task struct pid `pid` names (`ty` Pid) or
/// its thread group (`ty` Tgid), after `check` of that task allows it
/// (Linux kill_pid_info_type); `sig` None only checks, a bad number is
/// EINVAL once the task is found
pub fn kill_pid_info_type(
    pid: &crate::task::pid::Pid,
    sig: KillSig,
    info: SendInfo,
    ty: PidType,
    check: impl Fn(&Task, Option<Signal>) -> KernelResult<()>,
) -> KernelResult<()> {
    // Found and checked under RCU (Linux kill_pid_info_type:
    // rcu_read_lock, pid_task), then sent under its siglock
    let t = {
        let g = crate::sync::rcu::read_lock();
        checked(pid.task(&g), sig, check)?
    };
    send_or_probe(&t, sig, info, ty)
}

/// [`send_task`] of `sig` to `t`, found and checked; None is a probe
/// that sends nothing (Linux: the null signal), a bad number EINVAL
fn send_or_probe(t: &Task, sig: KillSig, info: SendInfo, ty: PidType) -> KernelResult<()> {
    sig?.map_or(Ok(()), |s| send_task(t, s, info, ty, false))
}

/// `sig` with `info` once to each process of the group struct pid `pg`
/// names, after `check` of its leader allows it (Linux kill_pgrp_info:
/// the reference cannot come to name another group); `sig` None only
/// checks, a bad number is EINVAL for each process. 0 if any process
/// got it, else the last error (ESRCH for an empty group).
///
/// The group is walked under TASKLIST's read lock and each process
/// sent to in place (Linux __kill_pgrp_info: do_each_pid_task under
/// tasklist_lock), nothing allocated but each signal's queue entry
/// (GFP_ATOMIC, under its receiver's Task.sig).
pub fn kill_pgrp_info(
    pg: &crate::task::pid::Pid,
    sig: KillSig,
    info: SendInfo,
    check: impl Fn(&Task, Option<Signal>) -> KernelResult<()>,
) -> KernelResult<()> {
    // Flushed entries go after TASKLIST
    let mut gone = SigPending::new();
    let table = TASKLIST.read();
    pgrp_send(&table, pg, sig, info, &check, &mut gone)
}

/// [`kill_pgrp_info`] to the caller's own group, read in the TASKLIST
/// hold that walks it (Linux kill_something_info with pid 0:
/// __kill_pgrp_info(task_pgrp(current)) under tasklist_lock)
pub fn kill_own_pgrp(
    sig: KillSig,
    info: SendInfo,
    check: impl Fn(&Task, Option<Signal>) -> KernelResult<()>,
) -> KernelResult<()> {
    let mut gone = SigPending::new();
    let table = TASKLIST.read();
    let me = crate::task::current::current();
    let pg = table.view(&me).and_then(|t| t.pgrp());
    let pg = pg.ok_or(KernelError::NoProcess)?;
    pgrp_send(&table, pg, sig, info, &check, &mut gone)
}

/// `sig` from the kernel to each process of group `pg`, by a caller
/// that holds TASKLIST (`table`; Linux __kill_pgrp_info(sig,
/// SEND_SIG_PRIV, pgrp) under tasklist_lock); flushed entries go to
/// `gone`
pub fn kill_pgrp_in(
    table: &crate::task::tasklist::GlobalTaskTable,
    pg: &crate::task::pid::Pid,
    sig: Signal,
    gone: &mut SigPending,
) {
    let _ = pgrp_send(
        table,
        pg,
        Ok(Some(sig)),
        SendInfo::Kernel,
        &|_, _| Ok(()),
        gone,
    );
}

/// [`kill_pgrp_info`]'s walk of group `pg`, under the caller's TASKLIST
/// read hold; flushed entries go to `gone`
fn pgrp_send(
    table: &crate::task::tasklist::GlobalTaskTable,
    pg: &crate::task::pid::Pid,
    sig: KillSig,
    info: SendInfo,
    check: &impl Fn(&Task, Option<Signal>) -> KernelResult<()>,
    gone: &mut SigPending,
) -> KernelResult<()> {
    let mut ret = Err(KernelError::NoProcess);
    let mut ok = false;
    for v in table.pgrp(pg) {
        ret = checked(Some(v.task), sig, check).and_then(|t| {
            sig?.map_or(Ok(()), |s| {
                send_task_in(&t, s, info, PidType::Pgid, false, false, gone)
            })
        });
        ok |= ret.is_ok();
    }
    if ok { Ok(()) } else { ret }
}

/// `sig` with `info` once to every process the caller's pid namespace
/// numbers above 1, but the caller's own, after `check` of it (Linux
/// kill_something_info, pid -1): the last result that is not EPERM (a
/// bad number's EINVAL, a send's error; 0 if every one was EPERM),
/// ESRCH if there was no such process; `sig` None only checks.
///
/// The task list is walked under TASKLIST's read lock and each process
/// sent to in place, as [`kill_pgrp_info`] does (Linux: for_each_process
/// under tasklist_lock), nothing allocated but each signal's queue
/// entry.
pub fn kill_all_info(
    sig: KillSig,
    info: SendInfo,
    check: impl Fn(&Task, Option<Signal>) -> KernelResult<()>,
) -> KernelResult<()> {
    let ns = crate::task::pid::current_pid_ns();
    let me = crate::task::current::current_pid();
    // Flushed entries go after TASKLIST
    let mut gone = SigPending::new();
    let rcu = crate::sync::rcu::read_lock();
    let table = TASKLIST.read();
    let mut ret = Ok(());
    let mut found = false;
    let procs = table.iter().map(|v| v.task).filter(|t| t.tid() == t.pid);
    for t in procs.filter(|t| t.pid != me && t.tgid_nr_ns(ns, &rcu) > 1) {
        let r = sig.and_then(|s| {
            check(t, s)?;
            s.map_or(Ok(()), |s| {
                send_task_in(t, s, info, PidType::Pgid, false, false, &mut gone)
            })
        });
        found = true;
        if !matches!(r, Err(KernelError::NotPermitted)) {
            ret = r;
        }
    }
    if found {
        ret
    } else {
        Err(KernelError::NoProcess)
    }
}

/// `sig` from the kernel to each process of the group `pg` names (Linux
/// kill_pgrp(struct pid *)): unlike a number, the reference cannot come
/// to name another group
pub fn kill_pgrp_pid(pg: &crate::task::pid::Pid, sig: Signal) {
    let _ = kill_pgrp_info(pg, Ok(Some(sig)), SendInfo::Kernel, |_, _| Ok(()));
}

/// `sig` with `info` once to each process of group `pgid` (Linux
/// kill_something_info: __kill_pgrp_info of find_vpid's struct pid, its
/// processes' leaders on the group's list, the signal
/// process-directed), as [`kill_pgrp_info`]: ESRCH if no group has
/// that number
pub fn kill_pgrp(
    pgid: Pid,
    sig: KillSig,
    info: SendInfo,
    check: impl Fn(&Task, Option<Signal>) -> KernelResult<()>,
) -> KernelResult<()> {
    // The struct pid found before TASKLIST (PIDMAP_LOCK), dropped after
    let pg = crate::task::pid::find_pgrp(crate::ns::init_pid_ns(), pgid)
        .ok_or(KernelError::NoProcess)?;
    kill_pgrp_info(&pg, sig, info, check)
}

// Thread-group exit

/// `sig` kills the receiver's whole group on arrival (Linux sig_fatal
/// and !sig_kernel_coredump in complete_signal): SIGKILL, or a SIG_DFL
/// signal whose default is to terminate (core-dump signals end the
/// group at delivery)
fn fatal(g: &SigGuard<'_>, sig: Signal) -> bool {
    if sig == SIGKILL {
        return true;
    }
    let dfl = action(g, sig).is_default();
    dfl && !sig.kernel_ignore() && !sig.kernel_stop() && !sig.kernel_coredump()
}

/// A fatal signal reached `p`: its group exits with that status and
/// every thread gets SIGKILL (Linux complete_signal; a traced target
/// sees anything but SIGKILL first). Not once every thread of the group
/// has started exiting (Linux complete_signal finds no thread that
/// wants it): the status the last thread set stays. Decided under the
/// same TASKLIST hold as the group lookup, so a process-directed signal
/// whose chosen thread began exiting after it was picked still ends
/// the threads left. Unlike Linux, a thread-directed one to an exiting
/// thread with live siblings ends them too. Under the group's siglock
/// `g` (its thread walk) and TASKLIST held by the caller (read or
/// write), as the send's: it takes only the threads' Task.sig, so the
/// whole kill completes in place (Linux under siglock).
fn group_kill(g: &SigGuard<'_>, p: &Task, sig: Signal) {
    let Some(s) = p.signal() else {
        return;
    };
    if !s.threads(g).any(|u| !u.has_flag(crate::task::pf::EXITING)) {
        return;
    }
    if (sig == SIGKILL || p.ptrace() == 0) && s.start_exit(g, sig.into(), true) {
        zap_threads(g, s, None);
    }
}

/// `t` has not started exiting (Linux !PF_EXITING, not a zombie)
pub fn task_live(t: &crate::task::tasklist::TaskView<'_>) -> bool {
    !t.task.has_flag(crate::task::pf::EXITING) && !t.is_zombie()
}

/// SIGKILL every thread of group `s` that has not started exiting
/// (PF_EXITING: a zombie has it too), but `except` (Linux
/// zap_other_threads): queued privately and woken from interruptible
/// and killable sleeps under its table's siglock `g`. A thread running
/// user code dies on its next return to user mode (a tick or a kick
/// IPI interrupts it: `entry::exit_to_user_mode`).
fn zap_threads(g: &SigGuard<'_>, s: &SignalStruct, except: Option<&Task>) {
    // The thread list walked under siglock, each thread killed and
    // woken under its Task.sig, a ptrace stop ended there too (Linux
    // zap_other_threads under siglock: no allocation, so it may run
    // where a send does, under a caller's spin lock); a wakeup under
    // them is allowed (it takes only pi_lock and run-queue locks)
    // The group stop ends (Linux: group_stop_count = 0, each thread's
    // JOBCTL_PENDING_MASK cleared), under the group lock
    let mut j = s.jobctl(g);
    stop::end_for_kill(&mut j);
    for t in s.threads(g) {
        if except.is_some_and(|e| core::ptr::eq(t, e)) {
            // GroupStop.count was zeroed above: clear stale STOP_PENDING
            // on the exec-ing thread too so it cannot spuriously stop
            // after execve completes.
            stop::clear_pending(&mut sig_of(t, g), jobctl::PENDING_MASK);
            continue;
        }
        if t.has_flag(crate::task::pf::EXITING) {
            stop::clear_pending(&mut sig_of(t, g), jobctl::PENDING_MASK);
            continue;
        }
        let mut ts = sigkill_task(g, t);
        stop::clear_pending(&mut ts, jobctl::PENDING_MASK);
        signal_wake_task(t, crate::task::sched::WakeMode::Fatal);
        drop(ts);
    }
    drop(j);
}

/// Atomically mark `t`'s exec in `s.group_exit` and SIGKILL every other
/// thread of `t`'s group under one `siglock` hold (Linux `de_thread`),
/// preventing a racing group-exit or stop signal from landing in between.
/// Returns `false` if the group is already exiting or another thread is
/// exec'ing.
pub fn start_exec_and_zap(t: &Task, s: &SignalStruct) -> bool {
    let rcu = crate::sync::rcu::read_lock();
    let Some(g) = lock_task_sighand(t, &rcu) else {
        return false;
    };
    if !s.start_exec_locked(&g, t) {
        return false;
    }
    zap_threads(&g, s, Some(t));
    true
}

/// Clear `t`'s exec marker from `s.group_exit` under `siglock` (unless a
/// fatal signal took over).
pub fn end_exec(t: &Task, s: &SignalStruct) {
    let rcu = crate::sync::rcu::read_lock();
    if let Some(g) = lock_task_sighand(t, &rcu) {
        s.end_exec_locked(&g, t);
    }
}

/// Queue SIGKILL for `t` under its table's siglock `g` (Linux sigaddset SIGKILL,
/// signal_wake_up(t, fatal)); a ptrace stop it is in ends here, no
/// longer reported to its tracer's wait (signal_wake_up_state clears
/// JOBCTL_TRACED with the signal queued), so a wait after the kill
/// finds its exit, never the stop; unless its tracer is inside a
/// request on it (JOBCTL_PTRACE_FROZEN), whose end does that. Its
/// state comes back borrowed, for the caller's wakeup.
fn sigkill_task<'a>(
    g: &'a SigGuard<'_>,
    t: &'a Task,
) -> crate::sync::InstanceRefMut<'a, TaskSignalState> {
    let mut s = sig_of(t, g);
    s.pending.add(SIGKILL);
    t.set_sigpending(true);
    if !s.frozen() {
        s.jobctl &= !jobctl::STOPPED;
        s.end_trace_stop();
    }
    s
}

/// A thread just cloned into `parent`'s group dies with it if the group
/// is exiting (Linux copy_process: fatal_signal_pending under siglock).
/// Its signal state is set up (`install_fork_signal`), so a zap that ran
/// before saw it or is seen here.
pub fn zap_new_thread(parent: &Task, child: &Task) {
    let dying = parent
        .signal()
        .is_some_and(|s| s.group_exit() != GroupExit::None);
    let rcu = crate::sync::rcu::read_lock();
    if dying && let Some(g) = lock_task_sighand(child, &rcu) {
        drop(sigkill_task(&g, child));
    }
}

/// The current thread's group is exiting, or another thread's exec is
/// ending it (Linux signal_group_exit): it must die
pub(super) fn group_dying(me: &Task) -> bool {
    match me.signal().map(|s| s.group_exit()) {
        Some(GroupExit::Exit(_)) => true,
        Some(GroupExit::Exec(t)) => t != me.tid(),
        _ => false,
    }
}

/// End the whole thread group with wait status `status` (Linux
/// do_group_exit): the first exit sets the group's status and kills the
/// other threads; a thread dying in a group exit already under way
/// takes its status, one ended by another thread's exec exits with 0
pub fn do_group_exit(status: i32) -> ! {
    let code = group_exit_code(status);
    crate::task::exit::do_exit(code)
}

/// [`do_group_exit`]'s status, the exit started and the other threads
/// killed under the caller's siglock (Linux do_group_exit: siglock
/// across the SIGNAL_GROUP_EXIT check, its setting and
/// zap_other_threads)
fn group_exit_code(status: i32) -> i32 {
    let me = crate::task::current::current();
    let Some(s) = me.signal() else {
        return status;
    };
    let rcu = crate::sync::rcu::read_lock();
    let Some(g) = lock_task_sighand(&me, &rcu) else {
        return status;
    };
    loop {
        match s.group_exit() {
            GroupExit::Exit(code) => break code,
            GroupExit::Exec(_) => break 0,
            GroupExit::None if s.start_exit(&g, status, false) => {
                zap_threads(&g, s, Some(&*me));
                break status;
            }
            // Lost a race with an exec's start (no siglock): look again
            GroupExit::None => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signal::{SIGUSR1, SigHand, SignalStruct};
    use crate::task::tasklist::TASKLIST;
    use crate::task::{Cred, Task, TaskAlloc, TaskInit, TaskInner, TaskKind};
    use crate::util::cpumask::CpuSet;
    use alloc::sync::Arc;

    #[test]
    fn pgid_send_records_fork_delay_even_when_legacy_pending() {
        let cred = Arc::new(Cred::root());
        let task = Task::alloc(TaskInit {
            tid: 100,
            pid: 100,
            thread_pid: None,
            kind: TaskKind::UserProcess,
            kstack_top: 0,
            cpu: 0,
            cpus: CpuSet::all(),
            cred,
            mm: None,
            alloc: TaskAlloc::named(b"sigdelay"),
            sig: TaskSignalState::new(),
            inner: TaskInner::new(0),
        })
        .expect("Task::alloc");
        let sighand = Arc::new(SigHand::new());
        let signal = SignalStruct::alloc().expect("SignalStruct::alloc");
        {
            let mut table = TASKLIST.write();
            let mut g = SigGuard::lock(&sighand);
            signal.set_owner(&mut table, &mut g, &sighand);
            task.sig.set_owner(&mut g, &sighand);
            // Block SIGUSR1 so fork_signals_begin proceeds while legacy
            // SIGUSR1 is already pending in the group.
            sig_of(&task, &g).blocked.add(SIGUSR1);
            signal.shared(&g).pending.add(SIGUSR1);
            drop(g);
            task.sighand
                .replace(Some(sighand.clone()), &mut table)
                .defer_put();
            task.set_signal(&signal);
            drop(table);
        }

        // Start a concurrent fork delay watcher and send SIGUSR1 to the pgrp.
        let mut delay =
            crate::signal::fork_signals_begin(&task, false).expect("fork_signals_begin");
        let delayed = {
            let rcu = crate::sync::rcu::read_lock();
            let g = lock_task_sighand(&task, &rcu).expect("lock_task_sighand");
            let mut state = sig_of(&task, &g);
            let info = SendInfo::Kernel;
            let req = Send {
                sig: SIGUSR1,
                init: false,
                info: &info,
                ty: PidType::Pgid,
                traced: false,
                entry: None,
            };
            // Legacy SIGUSR1 is already pending in the group so it returns
            // Dropped, yet the concurrent fork MUST still record SIGUSR1 in
            // its ForkDelay.
            assert!(matches!(
                send_locked(&g, &task, &mut state, &req),
                Sent::Dropped
            ));
            drop(state);
            delay.take_locked(&g)
        };
        assert!(delayed.contains(SIGUSR1));
    }
}
