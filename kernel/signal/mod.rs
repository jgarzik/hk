//! Linux-compatible signal infrastructure
//!
//! This module provides POSIX/Linux signal handling including:
//! - Signal sets (SigSet) for 64 signals
//! - Signal actions (SigAction) with handlers, flags, and masks
//! - Per-task signal state (blocked mask, pending signals)
//! - Shared signal handlers (SigHand) for CLONE_SIGHAND
//! - Signal delivery infrastructure
//!
//! # Locking Model
//!
//! - Linux sighand->siglock: a handler table's actions, the per-task
//!   state of the tasks naming it (`Task.sig`) and their group's
//!   pending and job-control state are under its siglock
//!   (`lock_task_sighand`)
//!
//! See doc/LOCKING.md for full lock ordering.

mod deliver;
mod exec;
mod fork;
mod group;
pub mod notify;
pub mod pending;
pub mod restart;
mod send;
mod sig;
pub mod siginfo;
pub mod stop;
pub mod syscall;

pub use deliver::{
    cleanup_ignored, dequeue_signal, do_signal, force_sig_fault, force_sig_info, force_sigsegv,
    queue_timer_locked, restore_saved_sigmask_unless, send_timer_sigqueue, set_temp_sigmask,
    set_user_sigmask, sigreturn_badframe, syscall_restarting,
};
pub use exec::exec_signals;
pub use fork::{
    ForkDelay, ForkSignal, fork_cpu_watch, fork_signal, fork_signals_begin,
    init_fresh_signal_locked, install_fork_signal,
};
pub use group::{
    CredGuard, ExecUpdateRead, GroupExit, RusageCounters, SignalStruct, current_signal,
    with_current_signal,
};
pub use pending::{SigPending, SigQueue};
pub use send::{
    KillSig, PidType, SendInfo, do_group_exit, end_exec, fatal_signal_pending, kill_all_info,
    kill_own_pgrp, kill_pgrp, kill_pgrp_in, kill_pgrp_info, kill_pgrp_pid, kill_pid_info,
    kill_pid_info_type, lock_task_sighand, proc_target, send_group_sig_info, send_group_signal,
    send_sig_info, send_sig_info_in, send_signal, signal_pending, signal_pending_run_work,
    signal_pending_state, start_exec_and_zap, task_fatal_pending, task_live, zap_new_thread,
};
pub use sig::{
    ExitSignal, NSIG, SIGALRM, SIGBUS, SIGCHLD, SIGCONT, SIGFPE, SIGHUP, SIGILL, SIGINT, SIGIO,
    SIGKILL, SIGPIPE, SIGPROF, SIGQUIT, SIGSEGV, SIGSTOP, SIGSYS, SIGTRAP, SIGTSTP, SIGTTIN,
    SIGTTOU, SIGURG, SIGVTALRM, SIGWINCH, SIGXCPU, SIGXFSZ, Signal, valid_signal,
};
#[cfg(test)]
pub use sig::{SIGRTMIN, SIGTERM, SIGUSR1};
pub use siginfo::{SigFields, SigInfo, UserSigInfo, si_code};

use crate::task::{Task, Tid};
use crate::util::error::KernelError;
use crate::util::kalloc::try_arc;
use alloc::boxed::Box;
use alloc::sync::Arc;

// Signal Set

/// 64-bit signal set (signals 1-64, bit 0 is signal 1)
///
/// Follows Linux sigset_t representation where bit N-1 corresponds to signal N.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[repr(transparent)]
pub struct SigSet(pub u64);

/// Signals a task's own faults raise, delivered before others (Linux
/// SYNCHRONOUS_MASK)
const SYNCHRONOUS_MASK: u64 =
    SIGSEGV.bit() | SIGBUS.bit() | SIGILL.bit() | SIGTRAP.bit() | SIGFPE.bit() | SIGSYS.bit();

// SAFETY: repr(transparent) over a u64: any bits valid, no padding
unsafe impl crate::util::pod::FromBytes for SigSet {}
// SAFETY: as above
unsafe impl crate::util::pod::IntoBytes for SigSet {}

impl SigSet {
    /// Empty signal set (no signals)
    pub const EMPTY: Self = Self(0);

    /// Create a new empty signal set
    pub const fn new() -> Self {
        Self(0)
    }

    /// Create a signal set from a raw bitmask
    pub const fn from_bits(bits: u64) -> Self {
        Self(bits)
    }

    /// Get the raw bitmask
    pub const fn bits(&self) -> u64 {
        self.0
    }

    /// `sig` is in the set
    pub const fn contains(&self, sig: Signal) -> bool {
        self.0 & sig.bit() != 0
    }

    /// Add `sig`
    pub fn add(&mut self, sig: Signal) {
        self.0 |= sig.bit();
    }

    /// Remove `sig`
    pub fn remove(&mut self, sig: Signal) {
        self.0 &= !sig.bit();
    }

    /// The set of `sig` alone (Linux sigmask)
    pub const fn of(sig: Signal) -> SigSet {
        SigSet(sig.bit())
    }

    /// Union with another set
    pub fn union(&self, other: &SigSet) -> SigSet {
        SigSet(self.0 | other.0)
    }

    /// Intersection with another set
    pub fn intersect(&self, other: &SigSet) -> SigSet {
        SigSet(self.0 & other.0)
    }

    /// Subtract another set
    pub fn subtract(&self, other: &SigSet) -> SigSet {
        SigSet(self.0 & !other.0)
    }

    /// The set with SIGKILL and SIGSTOP cleared: the only mask that may
    /// become a task's blocked set or a handler's mask (Linux
    /// sigdelsetmask in set_current_blocked / do_sigaction). They can
    /// never be blocked, so every path that stores a blocked mask runs
    /// its input through this.
    pub fn blockable(self) -> SigSet {
        self.subtract(&UNMASKABLE_SIGNALS)
    }

    /// Check if any signals are set
    pub fn any(&self) -> bool {
        self.0 != 0
    }

    /// Check if no signals are set
    pub fn is_empty(&self) -> bool {
        self.0 == 0
    }

    /// The lowest signal in the set
    pub fn first(&self) -> Option<Signal> {
        Signal::new(self.0.trailing_zeros() + 1)
    }
}

/// Signals that cannot be caught, blocked, or ignored
pub const UNMASKABLE_SIGNALS: SigSet = SigSet(SIGKILL.bit() | SIGSTOP.bit());

// Signal Action Flags (SA_*)

/// Signal action flags
pub mod sa_flags {
    /// Don't send SIGCHLD when children stop
    pub const SA_NOCLDSTOP: u64 = 1;
    /// Don't create zombie on child death
    pub const SA_NOCLDWAIT: u64 = 2;
    /// Use alternate signal stack
    pub const SA_ONSTACK: u64 = 0x08000000;
    /// Restart syscalls if possible
    pub const SA_RESTART: u64 = 0x10000000;
    /// Don't block signal during handler
    pub const SA_NODEFER: u64 = 0x40000000;
    /// Handler has restorer function
    pub const SA_RESTORER: u64 = 0x04000000;
    /// Back to SIG_DFL once the handler is entered (Linux SA_RESETHAND,
    /// SA_ONESHOT)
    pub const SA_RESETHAND: u64 = 0x80000000;
    /// Handler takes the siginfo and the ucontext
    const SA_SIGINFO: u64 = 4;
    /// si_addr with the tag a program put in the address (arm64)
    pub const SA_EXPOSE_TAGBITS: u64 = 0x800;
    /// The flags the kernel knows (Linux UAPI_SA_FLAGS). sigaction drops
    /// the others, so that a program can tell which are supported.
    pub const UAPI_SA_FLAGS: u64 = SA_NOCLDSTOP
        | SA_NOCLDWAIT
        | SA_SIGINFO
        | SA_ONSTACK
        | SA_RESTART
        | SA_NODEFER
        | SA_RESETHAND
        | SA_EXPOSE_TAGBITS
        | SA_RESTORER;
}

// Signal information (siginfo)

/// A thread's last fault's arch details, which every signal frame's
/// sigcontext reports, not siginfo (Linux thread.trap_nr, error_code
/// and cr2 on x86-64, thread.fault_code and fault_address on arm64)
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Trap {
    /// x86-64: sigcontext.trapno (exception vector)
    pub trapno: u64,
    /// x86-64: sigcontext.err (exception error code); arm64: ESR_EL1
    /// (reported in an esr_context record when non-zero)
    pub error: u64,
    /// x86-64: sigcontext.cr2; arm64: sigcontext.fault_address
    pub addr: u64,
}

impl Trap {
    /// No fault yet
    pub const NONE: Self = Self {
        trapno: 0,
        error: 0,
        addr: 0,
    };
}

/// What a fault changes of its thread's [`Trap`]
#[derive(Debug, Clone, Copy)]
pub enum TrapSet {
    /// Nothing (arm64 BRK: Linux arm64_force_sig_fault alone)
    #[cfg_attr(target_arch = "x86_64", expect(dead_code, reason = "aarch64 only"))]
    Keep,
    /// The vector and error code, not the address (x86-64 do_trap)
    #[cfg_attr(target_arch = "aarch64", expect(dead_code, reason = "x86-64 only"))]
    Code { trapno: u64, error: u64 },
    /// Everything (a page fault: set_signal_archinfo, set_thread_esr;
    /// arm64_notify_die with address 0)
    All(Trap),
}

impl TrapSet {
    fn apply(self, t: &mut Trap) {
        match self {
            Self::Keep => {}
            Self::Code { trapno, error } => {
                t.trapno = trapno;
                t.error = error;
            }
            Self::All(n) => *t = n,
        }
    }
}

/// si_code for a SIGSEGV at user address `addr` (Linux bad_area vs
/// bad_area_access_error): SEGV_ACCERR if a VMA of the current task
/// covers it, else SEGV_MAPERR
pub fn segv_code(addr: u64) -> i32 {
    let mapped = crate::task::current::current()
        .mm()
        .is_some_and(|mm| mm.mmap_read().find_vma(addr).is_some());
    if mapped {
        si_code::SEGV_ACCERR
    } else {
        si_code::SEGV_MAPERR
    }
}

// Signal Handler

/// Special handler value: default action
const SIG_DFL: u64 = 0;
/// Special handler value: ignore signal
const SIG_IGN: u64 = 1;

/// Signal disposition
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SigHandler {
    /// Default action for this signal
    #[default]
    Default,
    /// Ignore signal
    Ignore,
    /// User handler function at this address
    Handler(u64),
}

impl From<u64> for SigHandler {
    fn from(val: u64) -> Self {
        match val {
            SIG_DFL => Self::Default,
            SIG_IGN => Self::Ignore,
            addr => Self::Handler(addr),
        }
    }
}

impl From<SigHandler> for u64 {
    fn from(handler: SigHandler) -> u64 {
        match handler {
            SigHandler::Default => SIG_DFL,
            SigHandler::Ignore => SIG_IGN,
            SigHandler::Handler(addr) => addr,
        }
    }
}

// Signal Action

/// Signal action (kernel-internal representation)
///
/// This is the kernel's view of a signal action, similar to Linux's
/// `struct k_sigaction`.
#[derive(Debug, Clone)]
pub struct SigAction {
    /// Handler function or disposition
    pub handler: SigHandler,
    /// Flags (SA_*)
    pub flags: u64,
    /// Address of signal trampoline (for SA_RESTORER)
    pub restorer: u64,
    /// Signals to block during handler execution
    pub mask: SigSet,
}

impl SigAction {
    /// Create a new signal action with default handler
    pub const fn new() -> Self {
        Self {
            handler: SigHandler::Default,
            flags: 0,
            restorer: 0,
            mask: SigSet::EMPTY,
        }
    }

    /// Check if this action ignores the signal
    pub fn is_ignore(&self) -> bool {
        matches!(self.handler, SigHandler::Ignore)
    }

    /// Check if this action uses the default behavior
    pub fn is_default(&self) -> bool {
        matches!(self.handler, SigHandler::Default)
    }

    /// As `sig`'s action, it discards it (Linux sig_handler_ignored):
    /// SIG_IGN, or SIG_DFL for a signal whose default is to ignore it
    pub fn ignores(&self, sig: Signal) -> bool {
        match self.handler {
            SigHandler::Ignore => true,
            SigHandler::Default => sig.kernel_ignore(),
            SigHandler::Handler(_) => false,
        }
    }
}

impl Default for SigAction {
    fn default() -> Self {
        Self::new()
    }
}

// Shared Signal Handlers (SigHand)

/// Shared signal handlers (for CLONE_SIGHAND)
///
/// Contains the signal action table for a task or group of tasks sharing
/// handlers, under its siglock (Linux sighand->action).
pub struct SigHand {
    /// Readers and pollers of a signalfd among the tasks sharing this
    /// table (Linux sighand->signalfd_wqh): woken by every signal sent
    /// to one of them
    pub signalfd_wq: crate::sync::waitqueue::WaitQueue,
    /// Tasks whose `Task.sighand` it is (Linux sighand->count), changed
    /// and read under TASKLIST with that field
    users: crate::task::TableCell<u32>,
    /// Linux sighand->siglock: held, with TASKLIST's write lock, while
    /// a task's `Task.sighand` stops naming this table (exec's unshare,
    /// release), so a holder that found it through a task still sees
    /// it there, and while a thread list of a group whose threads name
    /// it changes (`SignalStruct.threads`); held across a send (Linux
    /// send_signal_locked). Thread context only (hk sends no signal
    /// from an interrupt handler: `check_send_context`; Linux
    /// PREEMPT_RT's model), after TASKLIST. Its data is the action
    /// table, one per signal at [`Signal::idx`] (Linux action[sig - 1]),
    /// built in the heap: the array moved through fork's stack frames
    /// used ~9 KB of the 16 KB kernel stack
    siglock: crate::sync::Spinlock<Box<[SigAction]>>,
    /// References dropped a grace period late: a table a task stops
    /// naming may still be read under RCU (Linux frees it
    /// SLAB_TYPESAFE_BY_RCU)
    puts: crate::sync::rcu::RcuPuts,
}

crate::rcu_puts!(SigHand, puts);
crate::instance_lock!(SigHand, siglock, Box<[SigAction]>);

/// A table's siglock held (Linux spin_lock(&sighand->siglock)): the
/// proof its siglock-owned state checks (`SignalStruct.threads`)
pub type SigGuard<'a> = crate::sync::InstanceGuard<'a, SigHand>;

/// A table's siglock over its actions, one lockdep class for every table
fn new_siglock(actions: Box<[SigAction]>) -> crate::sync::Spinlock<Box<[SigAction]>> {
    crate::sync::Spinlock::new(actions)
}

/// `sig`'s action in the table whose siglock `g` holds (Linux
/// t->sighand->action[sig - 1] under siglock)
pub fn action(g: &SigGuard<'_>, sig: Signal) -> SigAction {
    g[sig.idx()].clone()
}

/// A handler table with every action at its default. Out of line: the
/// fill, unrolled, takes a stack slot per action, ~2 KB of frame in
/// every caller fork inlines it into (debug-assertion builds)
#[inline(never)]
fn default_actions() -> Box<[SigAction]> {
    alloc::vec![SigAction::new(); NSIG as usize].into_boxed_slice()
}

impl SigHand {
    /// Create a new signal handler table with all defaults
    pub fn new() -> Self {
        Self::with_actions(default_actions())
    }

    /// A table with `actions`
    fn with_actions(actions: Box<[SigAction]>) -> Self {
        Self {
            signalfd_wq: crate::sync::waitqueue::WaitQueue::new(),
            users: crate::task::TableCell::new(0),
            siglock: new_siglock(actions),
            puts: crate::sync::rcu::RcuPuts::new(),
        }
    }

    /// Task `t` names `new` in place of this table (or none), under
    /// TASKLIST's write lock (`table`) and this table's siglock (`g`;
    /// Linux unshare_sighand, __exit_signal); the old reference is
    /// dropped a grace period later
    pub(crate) fn leave(
        &self,
        t: &Task,
        new: Option<Arc<SigHand>>,
        table: &mut crate::task::tasklist::GlobalTaskTable,
        g: &SigGuard<'_>,
    ) {
        assert!(
            core::ptr::eq(g.owner(), self),
            "leave: not this table's siglock"
        );
        self.put(table);
        t.sighand.replace(new, table).defer_put();
    }

    /// The tasks naming it (Linux sighand->count), under TASKLIST
    pub fn users(&self, table: &crate::task::tasklist::GlobalTaskTable) -> u32 {
        *self.users.access(table)
    }

    /// One more task uses it (under TASKLIST's write lock)
    fn get(&self, table: &mut crate::task::tasklist::GlobalTaskTable) {
        *self.users.access_mut(table) += 1;
    }

    /// One task fewer uses it (under TASKLIST's write lock)
    fn put(&self, table: &mut crate::task::tasklist::GlobalTaskTable) {
        let n = self.users.access_mut(table);
        *n = n.saturating_sub(1);
    }

    /// `sig`'s action, under this table's siglock (the caller holds
    /// none: [`action`] under a held one)
    pub fn get_action(&self, sig: Signal) -> SigAction {
        action(&SigGuard::lock(self), sig)
    }

    /// `sig`'s action for a delivery (Linux get_signal: the copy into
    /// ksig, then SA_ONESHOT): a handler installed with SA_RESETHAND
    /// goes back to SIG_DFL in the same hold of the siglock, its flags
    /// and mask kept
    pub fn take_action(&self, sig: Signal) -> SigAction {
        let mut g = SigGuard::lock(self);
        let a = action(&g, sig);
        if matches!(a.handler, SigHandler::Handler(_)) && a.flags & sa_flags::SA_RESETHAND != 0 {
            g[sig.idx()].handler = SigHandler::Default;
        }
        a
    }

    /// The (ignored, caught) masks: signals whose handler is SIG_IGN, and
    /// those with a handler of their own (Linux collect_sigign_sigcatch),
    /// read in one hold of its siglock
    pub fn ign_cgt(&self) -> (u64, u64) {
        let (mut ign, mut cgt) = (0, 0);
        for (i, a) in SigGuard::lock(self).iter().enumerate() {
            let bit = 1 << i;
            match a.handler {
                SigHandler::Ignore => ign |= bit,
                SigHandler::Handler(_) => cgt |= bit,
                SigHandler::Default => {}
            }
        }
        (ign, cgt)
    }

    /// Deep clone for fork (without CLONE_SIGHAND)
    ///
    /// Creates a new SigHand with copies of all signal actions.
    pub fn deep_clone(self: &Arc<Self>) -> Result<Arc<Self>, KernelError> {
        // Allocated before the siglock is taken: nothing allocates
        // under it but a send's queue entry
        let mut actions = default_actions();
        actions.clone_from_slice(&SigGuard::lock(self));
        try_arc(Self::with_actions(actions))
    }

    /// Reset all signal handlers to default (for CLONE_CLEAR_SIGHAND)
    ///
    /// This resets signal handlers following Linux semantics:
    /// - Handlers set to SIG_IGN remain SIG_IGN (intentional - some signals must stay ignored)
    /// - All other handlers (custom handlers and SIG_DFL) become SIG_DFL
    /// - sa_flags are cleared to 0
    /// - sa_mask is emptied (all signals unmasked in handler context)
    /// - restorer is cleared
    ///
    /// This is called when CLONE_CLEAR_SIGHAND is used during clone.
    pub fn flush_handlers(&self) {
        let mut g = SigGuard::lock(self);
        for action in g.iter_mut() {
            // Preserve SIG_IGN, reset everything else to default
            if action.handler != SigHandler::Ignore {
                action.handler = SigHandler::Default;
            }
            action.flags = 0;
            action.restorer = 0;
            action.mask = SigSet::EMPTY;
        }
    }
}

// Signal Alternate Stack (sigaltstack)

/// Signal stack flags
pub mod ss_flags {
    /// Currently executing on signal stack
    pub const SS_ONSTACK: i32 = 1;
    /// Disable signal stack
    pub const SS_DISABLE: i32 = 2;
    /// Auto-disarm after signal handler
    pub const SS_AUTODISARM: i32 = 1 << 31;
    /// Valid flags mask (includes internal SS_FLAG_BITS)
    pub const SS_FLAG_BITS: i32 = SS_AUTODISARM;
}

/// User `stack_t` (sigaltstack, ucontext uc_stack)
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct UserStack {
    pub ss_sp: u64,
    pub ss_flags: i32,
    pub _pad: i32,
    pub ss_size: u64,
}
crate::pod!(UserStack {
    ss_sp,
    ss_flags,
    _pad,
    ss_size
});
const _: () = assert!(core::mem::size_of::<UserStack>() == 24);

/// Alternate signal stack state (Linux task sas_ss_sp, sas_ss_size,
/// sas_ss_flags)
#[derive(Clone, Copy, Debug)]
pub struct AltStack {
    /// Stack pointer (base address)
    pub ss_sp: u64,
    /// Stack size (0: none)
    pub ss_size: usize,
    /// The flags it was set with (mode word and SS_AUTODISARM)
    pub ss_flags: i32,
}

impl AltStack {
    /// None (Linux sas_ss_reset)
    pub const fn new() -> Self {
        Self {
            ss_sp: 0,
            ss_size: 0,
            ss_flags: ss_flags::SS_DISABLE,
        }
    }

    /// `sp` lies on it (Linux __on_sig_stack; the stack grows down)
    pub fn contains(&self, sp: u64) -> bool {
        sp > self.ss_sp && sp - self.ss_sp <= self.ss_size as u64
    }

    /// A thread at `sp` runs on it (Linux on_sig_stack): never with
    /// SS_AUTODISARM, which disarmed it on entry
    pub fn on(&self, sp: u64) -> bool {
        self.ss_flags & ss_flags::SS_AUTODISARM == 0 && self.contains(sp)
    }

    /// Its state seen from `sp` (Linux sas_ss_flags): SS_DISABLE,
    /// SS_ONSTACK or 0
    pub fn flags_at(&self, sp: u64) -> i32 {
        if self.ss_size == 0 {
            ss_flags::SS_DISABLE
        } else if self.on(sp) {
            ss_flags::SS_ONSTACK
        } else {
            0
        }
    }

    /// Its top, where a handler's frame starts
    pub fn top(&self) -> u64 {
        self.ss_sp.wrapping_add(self.ss_size as u64)
    }

    /// The stack a handler with `sa_flags` starts on, interrupting `sp`
    /// (Linux sigsp), and whether that enters this one: its top for
    /// SA_ONSTACK unless it is absent or already in use
    pub fn sigsp(&self, sp: u64, sa_flags: u64) -> (u64, bool) {
        if sa_flags & sa_flags::SA_ONSTACK != 0 && self.flags_at(sp) == 0 {
            (self.top(), true)
        } else {
            (sp, false)
        }
    }

    /// Its `uc_stack` in a handler frame (Linux __save_altstack: the
    /// stored flags, not whether the handler runs on it)
    pub fn save(&self) -> UserStack {
        UserStack {
            ss_sp: self.ss_sp,
            ss_flags: self.ss_flags,
            _pad: 0,
            ss_size: self.ss_size as u64,
        }
    }
}

/// Per-task signal state (NOT shared via CLONE_SIGHAND)
///
/// Each task has its own blocked mask and private pending signals; its
/// thread group's are in its SignalStruct (`Task::signal`, Linux
/// t->signal->shared_pending).
pub struct TaskSignalState {
    /// Blocked signal mask
    pub blocked: SigSet,
    /// The mask before a syscall's temporary one (rt_sigsuspend, ppoll,
    /// pselect6, epoll_pwait): valid while the task's TIF_RESTORE_SIGMASK
    /// is set (Linux saved_sigmask)
    pub saved_sigmask: SigSet,
    /// What restart_syscall(2) goes on with
    pub restart_block: restart::RestartBlock,
    /// Pending signals for this task (private)
    pub pending: SigPending,
    /// Alternate signal stack
    pub altstack: AltStack,
    /// The mask before sigtimedwait unblocked the awaited signals
    /// (Linux real_blocked): such a signal does not kill on arrival
    pub real_blocked: SigSet,
    /// The last fault's sigcontext details (Linux thread.trap_nr,
    /// error_code, cr2 / fault_code, fault_address)
    pub trap: Trap,
    /// Job control bits (Linux task->jobctl, under siglock): [`jobctl`]
    pub jobctl: u32,
    /// A ptrace stop's code (Linux exit_code, under siglock while
    /// traced): the stop's signal until the tracer's wait reports it
    /// (then 0), then the signal the tracer's resume leaves to deliver
    /// (0: none)
    pub ptrace_code: u32,
    /// The siginfo of the ptrace stop it is in, which PTRACE_GETSIGINFO
    /// reads and PTRACE_SETSIGINFO replaces (Linux last_siginfo); none
    /// outside a ptrace stop
    pub last_siginfo: Option<SigInfo>,
}

/// [`TaskSignalState::jobctl`] bits (Linux JOBCTL_*, same positions)
pub mod jobctl {
    /// The stop signal of a pending group stop (Linux
    /// JOBCTL_STOP_SIGMASK)
    pub const STOP_SIGMASK: u32 = 0xffff;
    /// A stop signal was dequeued (Linux JOBCTL_STOP_DEQUEUED): SIGCONT
    /// or SIGKILL since then clears it, cancelling the stop
    pub const STOP_DEQUEUED: u32 = 1 << 16;
    /// To stop for the group (Linux JOBCTL_STOP_PENDING)
    pub const STOP_PENDING: u32 = 1 << 17;
    /// Counted in the group stop (Linux JOBCTL_STOP_CONSUME)
    pub const STOP_CONSUME: u32 = 1 << 18;
    /// A ptrace trap for the group stop is due (Linux JOBCTL_TRAP_STOP)
    pub const TRAP_STOP: u32 = 1 << 19;
    /// A seized tracee is to report a job-control change (Linux
    /// JOBCTL_TRAP_NOTIFY)
    pub const TRAP_NOTIFY: u32 = 1 << 20;
    /// An attach waits for it to enter its trap (Linux JOBCTL_TRAPPING)
    pub const TRAPPING: u32 = 1 << 21;
    /// Its seized tracer listens for job-control events in its
    /// PTRACE_EVENT_STOP trap (Linux JOBCTL_LISTENING): a NOTIFY ends
    /// the trap, and wait and ptrace requests no longer see it
    pub const LISTENING: u32 = 1 << 22;
    /// In a group stop (Linux JOBCTL_STOPPED)
    pub const STOPPED: u32 = 1 << 26;
    /// In a ptrace stop (Linux JOBCTL_TRACED)
    pub const TRACED: u32 = 1 << 27;
    /// Its tracer is inside a ptrace request on it (Linux
    /// JOBCTL_PTRACE_FROZEN): SIGKILL leaves the stop alone until the
    /// request ends
    pub const PTRACE_FROZEN: u32 = 1 << 28;
    /// Linux JOBCTL_TRAP_MASK
    pub const TRAP_MASK: u32 = TRAP_STOP | TRAP_NOTIFY;
    /// Linux JOBCTL_PENDING_MASK: work for the signal path
    pub const PENDING_MASK: u32 = STOP_PENDING | TRAP_MASK;
}

/// The stop signals (Linux SIG_KERNEL_STOP_MASK)
pub const STOP_SIGNALS: SigSet =
    SigSet(SIGSTOP.bit() | SIGTSTP.bit() | SIGTTIN.bit() | SIGTTOU.bit());

/// A thread group's pending signals (Linux signal->shared_pending), the
/// thread that last took one (signal->curr_target) and its forks in
/// progress (signal->multiprocess)
pub struct GroupPending {
    pub pending: SigPending,
    curr_target: Tid,
    /// Each fork's [`ForkDelay`] node, linked from the fork's start to
    /// the child's attach (or the fork's failure)
    multiprocess: crate::util::list::List<fork::DelayLink>,
}

impl GroupPending {
    const fn new() -> Self {
        Self {
            pending: SigPending::new(),
            curr_target: 0,
            multiprocess: crate::util::list::List::new(),
        }
    }

    /// Multiprocess signal `sig`, just queued for the group, appears to
    /// every fork in progress as sent after it (Linux
    /// __send_signal_locked: type > PIDTYPE_TGID): its child gets it
    /// too; a stop signal cancels a delayed SIGCONT and SIGCONT the
    /// delayed stop signals, as they would pending
    fn delay(&self, sig: Signal) {
        for d in self.multiprocess.iter() {
            let mut s = d.signal.get();
            if sig == SIGCONT {
                s = s.subtract(&STOP_SIGNALS);
            } else if sig.kernel_stop() {
                s.remove(SIGCONT);
            }
            s.add(sig);
            d.signal.set(s);
        }
    }
}

impl core::ops::Deref for GroupPending {
    type Target = SigPending;
    fn deref(&self) -> &SigPending {
        &self.pending
    }
}

impl core::ops::DerefMut for GroupPending {
    fn deref_mut(&mut self) -> &mut SigPending {
        &mut self.pending
    }
}

/// Task `t`'s thread group's pending set (Linux t->signal->shared_pending,
/// reached through its fixed signal struct), under its table's siglock
/// `g`; none for a task with no group
pub fn group_pending<'a>(
    g: &'a SigGuard<'_>,
    t: &'a Task,
) -> Option<crate::sync::InstanceRefMut<'a, GroupPending>> {
    t.signal().map(|s| s.shared(g))
}

/// Task `t`'s group's pending signals under `g` (empty with no group)
fn shared_signal(g: &SigGuard<'_>, t: &Task) -> SigSet {
    group_pending(g, t).map_or(SigSet::EMPTY, |p| p.signal)
}

/// Task `t`'s signal state under its table's siglock `g` (Linux: its
/// fields under t->sighand->siglock); panics for another table's
#[inline]
pub fn sig_of<'a>(
    t: &'a Task,
    g: &'a SigGuard<'_>,
) -> crate::sync::InstanceRefMut<'a, TaskSignalState> {
    t.sig.borrow_mut(g)
}

/// Task `t`'s table locked under TASKLIST (`table`; Linux
/// spin_lock(&t->sighand->siglock) under tasklist_lock: the table
/// changes only under its write lock); None once released, or for a
/// kernel thread (no table)
pub fn lock_sighand_in<'a>(
    t: &'a Task,
    table: &'a crate::task::tasklist::GlobalTaskTable,
) -> Option<SigGuard<'a>> {
    t.sighand.protected(table).map(SigGuard::lock)
}

/// /proc's view of task `t`'s signal and seccomp filter count under
/// TASKLIST (`table`): blocked, private and group pending masks, in a
/// ptrace stop, in a group stop, and stacked seccomp filter count
/// (Linux task_sig, task_state: under lock_task_sighand); none once
/// released
pub fn proc_sig(
    table: &crate::task::tasklist::GlobalTaskTable,
    t: &Task,
) -> (u64, u64, u64, bool, bool, u32) {
    lock_sighand_in(t, table).map_or((0, 0, 0, false, false, 0), |g| {
        let s = sig_of(t, &g);
        // SAFETY: `g` is `t`'s `siglock` acquired via `lock_sighand_in`.
        let filters = unsafe { t.seccomp_filter.borrow_locked(&g) }.map_or(0, |f| f.depth());
        (
            s.blocked.0,
            s.pending.signal.0,
            shared_signal(&g, t).0,
            s.traced(),
            s.jobctl & jobctl::STOPPED != 0,
            filters,
        )
    })
}

/// Recompute task `t`'s TIF_SIGPENDING from its signal state `s`, its
/// table's siglock held (Linux recalc_sigpending_tsk)
pub fn recalc_sigpending_tsk(g: &SigGuard<'_>, t: &Task, s: &TaskSignalState) {
    t.set_sigpending(s.has_deliverable_signals(g, t));
}

impl TaskSignalState {
    /// The boot task's (const: no shared set)
    pub const fn boot() -> Self {
        Self {
            blocked: SigSet::EMPTY,
            saved_sigmask: SigSet::EMPTY,
            restart_block: restart::RestartBlock::None,
            pending: SigPending::new(),
            altstack: AltStack::new(),
            real_blocked: SigSet::EMPTY,
            trap: Trap::NONE,
            jobctl: 0,
            ptrace_code: 0,
            last_siginfo: None,
        }
    }

    /// A task's state with nothing pending or blocked (a kernel thread;
    /// a user task's comes from `fork_signal` or `init_fresh_signal_locked`)
    pub fn new() -> Self {
        Self::boot()
    }

    /// Check if there are deliverable signals, or job-control work, for
    /// task `t` whose state this is (Linux recalc_sigpending_tsk:
    /// JOBCTL_PENDING_MASK)
    pub fn has_deliverable_signals(&self, g: &SigGuard<'_>, t: &Task) -> bool {
        if self.jobctl & jobctl::PENDING_MASK != 0 {
            return true;
        }
        // Check private pending
        if self.pending.signal.subtract(&self.blocked).any() {
            return true;
        }
        // Check shared pending
        shared_signal(g, t).subtract(&self.blocked).any()
    }

    /// In a ptrace stop (Linux task_is_traced: JOBCTL_TRACED)
    pub fn traced(&self) -> bool {
        self.jobctl & jobctl::TRACED != 0
    }

    /// In a ptrace stop or a group stop (Linux task_is_stopped_or_traced)
    pub fn stopped_or_traced(&self) -> bool {
        self.jobctl & (jobctl::TRACED | jobctl::STOPPED) != 0
    }

    /// Its tracer's request holds its ptrace stop (JOBCTL_PTRACE_FROZEN)
    pub fn frozen(&self) -> bool {
        self.jobctl & jobctl::PTRACE_FROZEN != 0
    }

    /// SIGKILL is pending in its private set (Linux
    /// __fatal_signal_pending; a group kill queues it there for every
    /// thread), the lock held
    pub fn fatal_pending(&self) -> bool {
        self.pending.signal.contains(SIGKILL)
    }

    /// End a ptrace stop it is in: nothing for its tracer's wait (Linux
    /// signal_wake_up_state clearing JOBCTL_TRACED)
    pub fn end_trace_stop(&mut self) {
        if self.traced() {
            self.jobctl &= !jobctl::TRACED;
            self.ptrace_code = 0;
        }
    }
}

// Task Signal APIs

/// Task `t`'s signal handlers, read under RCU (Linux
/// rcu_dereference(t->sighand))
pub fn get_task_sighand(t: &Task) -> Option<Arc<SigHand>> {
    t.sighand.get(&crate::sync::rcu::read_lock())
}

/// How the current task takes `sig` (for tty job control)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Disposition {
    /// Blocked or SIG_IGN (Linux is_ignored in tty_jobctrl.c)
    Ignored,
    /// A handler runs
    Caught,
    /// SIG_DFL
    Default,
}

/// The current task's disposition of `sig`
pub fn disposition(sig: Signal) -> Disposition {
    let me = crate::task::current::current();
    if with_task_signal_state(&me, |st| st.blocked.contains(sig)).unwrap_or(false) {
        return Disposition::Ignored;
    }
    match get_task_sighand(&me).map(|h| h.get_action(sig).handler) {
        Some(SigHandler::Ignore) => Disposition::Ignored,
        Some(SigHandler::Handler(_)) => Disposition::Caught,
        _ => Disposition::Default,
    }
}

/// Access task `t`'s signal state for modification under its table's
/// siglock (Linux lock_task_sighand); None once it is released
///
/// Afterwards the task's TIF_SIGPENDING flag is recomputed, so it always
/// means "a signal is deliverable under the current blocked mask" (what
/// interruptible sleeps test via `signal_pending()`).
pub fn with_task_signal_state<F, R>(t: &Task, f: F) -> Option<R>
where
    F: FnOnce(&mut TaskSignalState) -> R,
{
    let rcu = crate::sync::rcu::read_lock();
    let g = lock_task_sighand(t, &rcu)?;
    Some(with_sig(&g, t, |_, s| f(s)))
}

/// [`with_task_signal_state`] with its group's pending set too (Linux
/// t->signal->shared_pending under the same siglock); None for the set
/// of a task with no group
pub fn with_task_sig_group<F, R>(t: &Task, f: F) -> Option<R>
where
    F: FnOnce(&mut TaskSignalState, Option<&mut GroupPending>) -> R,
{
    let rcu = crate::sync::rcu::read_lock();
    let g = lock_task_sighand(t, &rcu)?;
    Some(with_sig(&g, t, |t, s| {
        f(s, group_pending(&g, t).as_deref_mut())
    }))
}

/// Run `f` on task `t`'s signal state under its table's siglock `g`,
/// then recompute its TIF_SIGPENDING; group signals it newly blocked go
/// to another thread, in the same hold (Linux __set_task_blocked:
/// retarget_shared_pending under siglock)
fn with_sig<F, R>(g: &SigGuard<'_>, t: &Task, f: F) -> R
where
    F: FnOnce(&Task, &mut TaskSignalState) -> R,
{
    let mut s = sig_of(t, g);
    let old = s.blocked;
    let r = f(t, &mut s);
    let newly = s.blocked.subtract(&old);
    let moved = if newly.any() {
        shared_signal(g, t).intersect(&newly)
    } else {
        SigSet::EMPTY
    };
    recalc_sigpending_tsk(g, t, &s);
    drop(s);
    if moved.any() {
        retarget(g, t, moved);
    }
    r
}

/// [`with_sig`] for a send, which changes no blocked mask and so
/// retargets nothing
fn with_sig_send<F, R>(g: &SigGuard<'_>, t: &Task, f: F) -> R
where
    F: FnOnce(&Task, &mut TaskSignalState) -> R,
{
    let mut s = sig_of(t, g);
    let r = f(t, &mut s);
    recalc_sigpending_tsk(g, t, &s);
    r
}

/// Group signals `which` that `t` will not take (blocked, or exiting):
/// wake other threads that will, its group's thread list walked under
/// its table's siglock `g` (Linux retarget_shared_pending)
fn retarget(g: &SigGuard<'_>, t: &Task, which: SigSet) {
    let Some(group) = t.signal() else {
        return;
    };
    let mut left = which;
    for u in group.threads(g) {
        if core::ptr::eq(u, t) || u.has_flag(crate::task::pf::EXITING) {
            continue;
        }
        let s = sig_of(u, g);
        if left.subtract(&s.blocked).is_empty() {
            continue;
        }
        // It takes those it does not block, marked and woken (Linux
        // retarget_shared_pending: signal_wake_up under siglock)
        left = left.intersect(&s.blocked);
        if !u.sigpending() {
            recalc_sigpending_tsk(g, u, &s);
            send::signal_wake_task(u, crate::task::sched::WakeMode::Interruptible);
        }
        drop(s);
        if left.is_empty() {
            break;
        }
    }
}

/// The current thread starts its exit: PF_EXITING set under its
/// siglock ([`stop::exit_participate`]), then group signals it would
/// have taken go to another thread (Linux exit_signals)
#[inline(never)]
pub fn exit_signals() {
    let me = crate::task::current::current();
    stop::exit_participate();
    if !me.sigpending() {
        return;
    }
    let rcu = crate::sync::rcu::read_lock();
    let Some(g) = lock_task_sighand(&me, &rcu) else {
        return;
    };
    let which = {
        let s = sig_of(&me, &g);
        shared_signal(&g, &me).subtract(&s.blocked)
    };
    if which.any() {
        retarget(&g, &me, which);
    }
}
