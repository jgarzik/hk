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
mod group;
pub mod notify;
pub mod pending;
pub mod restart;
mod send;
mod sig;
pub mod siginfo;
pub mod stop;
pub mod syscall;

pub use deliver::*;
use group::fork_signal_struct;
pub use group::*;
pub use send::*;
use send::{
    complete_signal, current_unkillable, group_dying, prepare_signal, send_task,
    send_task_force_dfl, send_task_in, sig_ignored, signal_wake_task, target,
};

pub use pending::{SigPending, SigQueue};
pub use sig::*;

use crate::util::error::{KernelError, KernelResult};
use crate::util::kalloc::try_arc;
use alloc::boxed::Box;
use alloc::sync::Arc;

use crate::task::{Pid, Tid};

// =============================================================================
// Signal Set
// =============================================================================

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

// =============================================================================
// Signal Action Flags (SA_*)
// =============================================================================

/// Signal action flags
pub mod sa_flags {
    /// Don't send SIGCHLD when children stop
    pub const SA_NOCLDSTOP: u64 = 1;
    /// Don't create zombie on child death
    pub const SA_NOCLDWAIT: u64 = 2;
    /// Call handler with siginfo_t
    #[expect(dead_code, reason = "Linux uapi constant")]
    pub const SA_SIGINFO: u64 = 4;
    /// Use alternate signal stack
    pub const SA_ONSTACK: u64 = 0x08000000;
    /// Restart syscalls if possible
    pub const SA_RESTART: u64 = 0x10000000;
    /// Don't block signal during handler
    pub const SA_NODEFER: u64 = 0x40000000;
    /// Reset handler to default after handling
    #[expect(dead_code, reason = "Linux uapi constant")]
    pub const SA_RESETHAND: u64 = 0x80000000;
    /// Handler has restorer function
    pub const SA_RESTORER: u64 = 0x04000000;
}

// =============================================================================
// Signal information (siginfo)
// =============================================================================

pub use siginfo::{SigFields, SigInfo, UserSigInfo, si_code};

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

// =============================================================================
// Signal Handler
// =============================================================================

/// Special handler value: default action
pub const SIG_DFL: u64 = 0;
/// Special handler value: ignore signal
pub const SIG_IGN: u64 = 1;
/// Special handler value: error
#[expect(dead_code, reason = "Linux uapi constant")]
pub const SIG_ERR: u64 = !0;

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

// =============================================================================
// Signal Action
// =============================================================================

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

// =============================================================================
// Shared Signal Handlers (SigHand)
// =============================================================================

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

// =============================================================================
// Per-Task Signal State
// =============================================================================

// =============================================================================
// Signal Alternate Stack (sigaltstack)
// =============================================================================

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
/// thread group's are in its SignalStruct (`Task::cpu_group`, Linux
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
    /// Seccomp filter chain head (Linux `task->seccomp.filter`, under
    /// `sighand->siglock` beside `Task.seccomp_mode`): stacked filters
    /// are immutable and reference-counted; TSYNC validates and updates
    /// every live thread of the group under one `siglock` hold.
    pub seccomp_filter: Option<Arc<crate::seccomp::SeccompFilter>>,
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
    multiprocess: crate::util::list::List<DelayLink>,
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

/// A fork's set of delayed signals (Linux struct multiprocess_signals),
/// on its group's `GroupPending.multiprocess`
struct DelayNode {
    /// Changed under the group's `SignalStruct.shared`
    signal: core::cell::Cell<SigSet>,
    link: crate::util::list::Link,
}

// SAFETY: `DelayNode` is private to `signal` and `signal` is only read or
// written while holding the owning group's `SignalStruct.shared` (`siglock`).
unsafe impl Sync for DelayNode {}

crate::adapter!(DelayLink, DelayNode, link);

/// A fork in progress (Linux copy_process's `delayed`): signals sent to
/// the forking process as one of several (`PidType::Pgid`) after its
/// start are recorded for the child, which gets them pending at its
/// attach, so they appear sent after the fork ([`fork_signals_begin`])
pub struct ForkDelay {
    /// The forking process's group, while `node` is on its list
    group: Option<Arc<SignalStruct>>,
    node: Box<DelayNode>,
}

impl ForkDelay {
    /// The signals delayed so far, the node off the list (TASKLIST
    /// held for writing: the child's attach)
    fn take(&mut self) -> SigSet {
        let Some(grp) = self.group.take() else {
            return SigSet::EMPTY;
        };
        // Under the forking task's siglock (Linux copy_process, and its
        // failure path: hlist_del_init(&delayed.node) under siglock); its
        // group keeps that table while it lives
        let me = crate::task::current::current();
        let rcu = crate::sync::rcu::read_lock();
        let g = lock_task_sighand(&me, &rcu).expect("a forking task names a table");
        let mut gp = grp.shared(&g);
        // SAFETY: linked by fork_signals_begin, still (`group` was set)
        unsafe { gp.multiprocess.remove(&raw const *self.node) };
        self.node.signal.get()
    }
}

impl Drop for ForkDelay {
    /// A failed fork's node leaves the list before it is freed
    fn drop(&mut self) {
        let _ = self.take();
    }
}

/// A fork starts (Linux copy_process): a new process's fork records the
/// multiprocess signals sent to the caller's group from now on; then a
/// signal the caller must handle first is ERESTARTNOINTR (Linux
/// recalc_sigpending, task_sigpending), so the fork restarts after it
/// and the signal comes before the fork. ENOMEM.
pub fn fork_signals_begin(me: &Task, thread: bool) -> KernelResult<ForkDelay> {
    let node = crate::util::kalloc::try_box(DelayNode {
        signal: core::cell::Cell::new(SigSet::EMPTY),
        link: crate::util::list::Link::new(),
    })?;
    let mut d = ForkDelay { group: None, node };
    // Linux copy_process: the caller's siglock across both
    let rcu = crate::sync::rcu::read_lock();
    let Some(sg) = lock_task_sighand(me, &rcu) else {
        return Ok(d);
    };
    let s = me.sig.borrow(&sg);
    if !thread && let Some(g) = me.cpu_group() {
        let mut gp = g.shared(&sg);
        // SAFETY: boxed (it never moves), and ForkDelay unlinks it
        // (`take`) before the box is freed
        unsafe { gp.multiprocess.push_back(&raw const *d.node) };
        d.group = Some(g.clone());
    }
    let pending = s.has_deliverable_signals(&sg, me);
    me.set_sigpending(pending);
    drop(s);
    drop(sg);
    if pending {
        return Err(KernelError::RestartNoIntr);
    }
    Ok(d)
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
    t.cpu_group().map(|s| s.shared(g))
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

/// /proc's view of task `t`'s signal state under TASKLIST (`table`):
/// blocked, private and group pending masks, in a ptrace stop, in a
/// group stop (Linux task_sig, task_state: under lock_task_sighand);
/// none once released
pub fn proc_sig(
    table: &crate::task::tasklist::GlobalTaskTable,
    t: &Task,
) -> (u64, u64, u64, bool, bool) {
    lock_sighand_in(t, table).map_or((0, 0, 0, false, false), |g| {
        let s = sig_of(t, &g);
        (
            s.blocked.0,
            s.pending.signal.0,
            shared_signal(&g, t).0,
            s.traced(),
            s.jobctl & jobctl::STOPPED != 0,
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
            seccomp_filter: None,
        }
    }

    /// A task's state with nothing pending or blocked (a kernel thread;
    /// a user task's comes from `fork_signal` or `init_task_signal`)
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

// =============================================================================
// Task signal accessors - uses Task struct fields directly via TASKLIST
// =============================================================================

use crate::task::Task;
use crate::task::tasklist::TASKLIST;

// =============================================================================
// Task Signal APIs
// =============================================================================

/// Initialize signal state for new task `t`
///
/// Called when creating the init process at boot (failure cannot be
/// reported). Also initializes the SignalStruct (which contains
/// rlimits), in process group and session `pids` (Linux
/// init_signals.pids: init_struct_pid).
pub fn init_task_signal(
    t: &Task,
    sighand: Arc<SigHand>,
    pids: [Option<Arc<crate::task::pid::Pid>>; 2],
) {
    // Built before TASKLIST is taken, with init's limits (init_rlimits)
    let s = SignalStruct::alloc_nofail();
    // The global init (Linux init_signals: SIGNAL_UNKILLABLE)
    s.set_unkillable();
    let state = TaskSignalState::new();
    let mut table = TASKLIST.write();
    if table.view(t).is_some() {
        sighand.get(&mut table);
        // The group's thread list, under its table's siglock (Linux
        // init_signals: thread_head holds init_task)
        let mut g = SigGuard::lock(&sighand);
        s.set_owner(&mut table, &mut g, &sighand);
        let me = crate::task::tasklist::task_ref(t);
        s.threads.access_mut(&mut table, &mut g).push_back(me);
        // Its own state is the table's from now on
        t.sig.set_owner(&mut g, &sighand);
        *sig_of(t, &g) = state;
        t.set_sigpending(false);
        drop(g);
        // Named before anyone can lock it
        t.sighand.replace(Some(sighand), &mut table).defer_put();
    }
    let pid = table.view(t).and_then(|v| v.thread_pid());
    s.set_leader_pid(&mut table, pid);
    if table.view(t).is_some() {
        let [pg, ses] = pids;
        // The group had none (new: nothing to retire)
        s.pgrp.replace(pg, &mut table).defer_put();
        s.session.replace(ses, &mut table).defer_put();
        t.set_cpu_group(&s);
        // Its leader joins their lists (Linux attach_pid)
        table.attach_pids(t);
    }
}

/// Initialize signal handlers and `SignalStruct` for a kernel usermode helper
/// process under an existing `TASKLIST` write hold, so concurrent walkers
/// never observe a half-initialized `UserProcess` without `sighand`.
pub fn init_umh_signal_locked(
    table: &mut crate::task::tasklist::GlobalTaskTable,
    t: &Task,
    sighand: Arc<SigHand>,
    s: Arc<SignalStruct>,
    pids: [Option<Arc<crate::task::pid::Pid>>; 2],
) {
    let state = TaskSignalState::new();
    if table.view(t).is_some() {
        sighand.get(table);
        let mut g = SigGuard::lock(&sighand);
        s.set_owner(table, &mut g, &sighand);
        let me = crate::task::tasklist::task_ref(t);
        s.threads.access_mut(table, &mut g).push_back(me);
        t.sig.set_owner(&mut g, &sighand);
        *sig_of(t, &g) = state;
        t.set_sigpending(false);
        drop(g);
        t.sighand.replace(Some(sighand), table).defer_put();
    }
    let pid = table.view(t).and_then(|v| v.thread_pid());
    s.set_leader_pid(table, pid);
    if table.view(t).is_some() {
        let [pg, ses] = pids;
        s.pgrp.replace(pg, table).defer_put();
        s.session.replace(ses, table).defer_put();
        t.set_cpu_group(&s);
        table.attach_pids(t);
    }
}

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
    let Some(group) = t.cpu_group() else {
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
            signal_wake_task(u, crate::task::sched::WakeMode::Interruptible);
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

/// A child's shared signal objects, built by `fork_signal` before the
/// child exists and attached by `install_fork_signal`
pub struct ForkSignal {
    sighand: Arc<SigHand>,
    signal: Arc<SignalStruct>,
    /// CLONE_THREAD
    share_signal: bool,
    /// `signal` is the parent's: the child is one more live thread
    joined: bool,
}

/// Build a child's signal state for fork/clone, or ENOMEM (Linux
/// copy_sighand, copy_signal): its per-task state (for `Task::new`) and
/// its shared objects
///
/// If `share_sighand` is true (CLONE_SIGHAND), share the Arc<SigHand>.
/// Otherwise, deep clone the signal handlers.
///
/// If `share_pending` is true (CLONE_THREAD), share the thread-group pending.
///
/// If `clear_sighand` is true (CLONE_CLEAR_SIGHAND), reset all handlers to default
/// after cloning (except SIG_IGN handlers which are preserved).
///
/// The child inherits the alternate stack unless `reset_sas` (Linux
/// copy_process: a CLONE_VM child without CLONE_VFORK runs on the same
/// memory at once, so it starts without one).
pub fn fork_signal(
    parent: &Task,
    share_sighand: bool,
    share_pending: bool,
    clear_sighand: bool,
    reset_sas: bool,
) -> Result<(TaskSignalState, ForkSignal, u8), KernelError> {
    // Get parent's sighand and signal_state
    // The parent's blocked mask, seccomp state and shared set (no queued
    // info is copied: a child starts with nothing pending)
    let (parent_sighand, parent_state) = {
        let table = TASKLIST.read();
        let parent = table.view(parent);
        (
            parent.and_then(|p| p.sighand()),
            parent.and_then(|p| {
                let g = lock_sighand_in(p.task, &table)?;
                let s = sig_of(p.task, &g);
                // For CLONE_THREAD (`share_pending`), seccomp state is
                // inherited under the shared siglock in `install_fork_signal`
                // as the child joins `signal.threads` so it is serialized
                // with any concurrent TSYNC (and avoids dropping a filter
                // under siglock).
                let (seccomp_mode, seccomp_filter) = if share_pending {
                    (crate::seccomp::SECCOMP_MODE_DISABLED, None)
                } else {
                    (p.task.seccomp_mode(), s.seccomp_filter.clone())
                };
                Some((s.blocked, s.trap, s.altstack, seccomp_mode, seccomp_filter))
            }),
        )
    };

    let child_sighand = if share_sighand {
        // CLONE_SIGHAND: share the same SigHand
        match parent_sighand {
            Some(sh) => sh,
            None => try_arc(SigHand::new())?,
        }
    } else {
        // Fork: deep clone handlers
        let sighand = match parent_sighand {
            Some(sh) => sh.deep_clone()?,
            None => try_arc(SigHand::new())?,
        };

        // CLONE_CLEAR_SIGHAND: reset handlers to default (except SIG_IGN)
        if clear_sighand {
            sighand.flush_handlers();
        }

        sighand
    };

    // Clone or share SignalStruct (contains rlimits and the shared
    // pending set): CLONE_THREAD shares it
    let (signal, joined) = fork_signal_struct(parent, share_pending)?;

    // Clone per-task signal state
    let (child_state, child_seccomp_mode) = match parent_state {
        Some((blocked, trap, altstack, seccomp_mode, seccomp_filter)) => (
            TaskSignalState {
                blocked, // Inherit blocked mask
                saved_sigmask: SigSet::EMPTY,
                restart_block: restart::RestartBlock::None,
                pending: SigPending::new(), // Fresh private pending
                altstack: if reset_sas { AltStack::new() } else { altstack },
                real_blocked: SigSet::EMPTY,
                // The thread struct is copied (Linux arch_dup_task_struct)
                trap,
                // In no ptrace stop: the parent, running fork, is in none
                jobctl: 0,
                ptrace_code: 0,
                last_siginfo: None,
                seccomp_filter,
            },
            seccomp_mode,
        ),
        None => (
            TaskSignalState::new(),
            crate::seccomp::SECCOMP_MODE_DISABLED,
        ),
    };
    let fork = ForkSignal {
        sighand: child_sighand,
        signal,
        share_signal: share_pending,
        joined,
    };
    Ok((child_state, fork, child_seccomp_mode))
}

impl ForkSignal {
    /// The new process is its pid namespace's init (Linux
    /// copy_process: SIGNAL_UNKILLABLE for is_child_reaper), set
    /// before it is visible
    pub fn set_unkillable(&self) {
        self.signal.set_unkillable();
    }
}

/// Before TASKLIST: an inherited finite RLIMIT_CPU is watched from the
/// start (Linux posix_cpu_timers_init_group)
pub fn fork_cpu_watch(child: &Task, f: &ForkSignal) {
    if !f.share_signal {
        crate::time::cpu_timer::rlimit_cpu_changed(&f.signal, child.tid());
    }
}

/// Attach new task `child`'s shared signal objects in the TASKLIST
/// write section (`table`) that lists it, before anyone can find it
/// (Linux copy_process: copy_sighand / copy_signal before, the group's
/// pending set under tasklist_lock and siglock).
/// The multiprocess signals the fork recorded (`delay`) become the new
/// process's pending signals, in the same TASKLIST hold that makes it
/// reachable by a send (Linux copy_process: shared_pending.signal =
/// delayed.signal under siglock and tasklist_lock), and its first
/// return to user mode looks for them (Linux schedule_tail:
/// calculate_sigpending).
pub fn install_fork_signal(
    table: &mut crate::task::tasklist::GlobalTaskTable,
    child: &Task,
    f: ForkSignal,
    mut delay: ForkDelay,
) {
    if f.joined {
        // CLONE_THREAD: one more live thread
        f.signal.thread_added();
    }
    // The parent's siglock taken and dropped before the child's (one
    // table for a thread)
    let delayed = delay.take();
    if table.view(child).is_some() {
        f.sighand.get(table);
        // On its group's thread list, under TASKLIST's write lock and
        // its table's siglock (Linux copy_process: list_add_tail_rcu of
        // thread_node; a new group's list starts with its leader); a
        // thread shares its group's table (CLONE_THREAD needs
        // CLONE_SIGHAND), the list's owner
        let mut g = SigGuard::lock(&f.sighand);
        if !f.share_signal {
            f.signal.set_owner(table, &mut g, &f.sighand);
            // The multiprocess signals the fork recorded
            if delayed.any() {
                let mut gp = f.signal.shared(&g);
                gp.pending.signal = gp.pending.signal.union(&delayed);
                child.set_sigpending(true);
            }
        }
        let c = crate::task::tasklist::task_ref(child);
        f.signal.threads.access_mut(table, &mut g).push_back(c);
        // Its own state, set up unseen, is the table's from now on
        child.sig.set_owner(&mut g, &f.sighand);
        // CLONE_THREAD: inherit parent's seccomp mode/filter/no_new_privs
        // under the shared siglock as the child joins `signal.threads`,
        // serializing with any concurrent TSYNC (Linux copy_seccomp).
        if f.share_signal {
            let me = crate::task::current::current();
            let parent_filter = sig_of(&me, &g).seccomp_filter.clone();
            let parent_mode = me.seccomp_mode();
            child
                .seccomp_mode
                .store(parent_mode, core::sync::atomic::Ordering::Release);
            if me.no_new_privs() {
                child.set_no_new_privs();
            }
            debug_assert!(sig_of(child, &g).seccomp_filter.is_none());
            sig_of(child, &g).seccomp_filter = parent_filter;
        }
        drop(g);
        // Not named before (the child is new): nothing to retire
        child.sighand.replace(Some(f.sighand), table).defer_put();
    }
    // A new process: the child leads it, in its parent's process group
    // and session and with its parent's controlling tty (Linux
    // copy_process, under tasklist_lock)
    let me = crate::task::current::current();
    if !f.share_signal {
        let pid = table.view(child).and_then(|c| c.thread_pid());
        f.signal.set_leader_pid(table, pid);
        if table.view(&me).is_some() {
            table.inherit_pids(&f.signal, &me);
        }
        if let Some(ps) = table.view(&me).and_then(|p| p.signal().cloned()) {
            // One ctty lock at a time: it is a leaf
            let tty = ps.ctty.lock().tty();
            f.signal.ctty.lock().inherit(tty);
            f.signal.inherit_oom(&ps);
        }
    }
    if table.view(child).is_some() {
        child.set_cpu_group(&f.signal);
        // A new leader joins its group's and session's lists (Linux
        // copy_process: attach_pid PIDTYPE_PGID, PIDTYPE_SID)
        table.attach_pids(child);
    }
}

// =============================================================================
// Signal Sending
// =============================================================================

/// What an exec does to the caller's signals (Linux begin_new_exec):
/// a handler table shared with another process (CLONE_SIGHAND) is
/// copied first (unshare_sighand: ENOMEM), then caught signals go back
/// to SIG_DFL (flush_signal_handlers; ignored ones stay ignored), the
/// alternate stack is forgotten (sas_ss_sp and sas_ss_size 0, its
/// flags kept), and the process's
/// timer_create timers are deleted with their queued signals
/// (posixtimer_exec). Blocked and pending signals stay. The caller is
/// its process's only thread (after de_thread).
pub fn exec_signals() -> Result<(), KernelError> {
    let me = crate::task::current::current();
    let Some(old) = get_task_sighand(&me) else {
        return Ok(());
    };
    // Shared with another task (Linux unshare_sighand: sighand->count
    // above one)
    let shared = *old.users.access(&TASKLIST.read()) > 1;
    if shared {
        // Allocated before the locks (Linux unshare_sighand:
        // kmem_cache_alloc, then the actions copied under the old
        // siglock)
        let mut new = try_arc(SigHand::new())?;
        // The old reference goes after TASKLIST
        // Under TASKLIST's write lock and the old table's siglock
        // (Linux unshare_sighand)
        let mut table = TASKLIST.write();
        if table.view(&me).is_some()
            && let Some(prev) = me.sighand.get_protected(&table)
        {
            let mut g = SigGuard::lock(&prev);
            // Not shared yet: its actions are written without its lock
            Arc::get_mut(&mut new)
                .expect("a new table is unshared")
                .siglock
                .get_mut()
                .clone_from_slice(&g);
            new.get(&mut table);
            // Its group's list (the caller alone, after de_thread) is
            // the new table's from now on
            if let Some(s) = me.cpu_group() {
                s.set_owner(&mut table, &mut g, &new);
            }
            // Its own state follows its table (Linux: task fields under
            // whichever siglock me->sighand names)
            me.sig.set_owner(&mut g, &new);
            prev.leave(&me, Some(new), &mut table, &g);
            drop(g);
            drop(table);
            drop(prev);
        }
    }
    if let Some(h) = get_task_sighand(&me) {
        h.flush_handlers();
    }
    if let Some(sig) = get_task_signal_struct(&me) {
        crate::time::posix_timer::exec_timers(&sig);
    }
    let _gone = with_task_sig_group(&me, |s, group| {
        // No stack, its flags kept (Linux begin_new_exec zeroes
        // sas_ss_sp and sas_ss_size only)
        s.altstack = AltStack {
            ss_sp: 0,
            ss_size: 0,
            ..s.altstack
        };
        let shared = group.map(|p| p.flush_timers());
        (s.pending.flush_timers(), shared)
    });
    Ok(())
}

/// Group `s`'s pending `sig` is discarded, every queued instance with
/// it, from its set and each thread's, under its siglock `g` (Linux
/// do_sigaction once the action ignores it: flush_sigqueue_mask on
/// shared_pending and for_each_thread; POSIX, whether or not it is
/// blocked); a timer's entry goes back to it, the rest to `gone`
fn flush_group_signal(g: &SigGuard<'_>, s: &SignalStruct, sig: Signal, gone: &mut SigPending) {
    let mask = SigSet::of(sig);
    s.shared(g).flush_mask_into(&mask, gone);
    for t in s.threads(g) {
        with_sig_send(g, t, |_, st| st.pending.flush_mask_into(&mask, gone));
    }
    crate::time::posix_timer::flush_ignored(g, s, gone);
}

/// Install `new` as the current process's action for `sig` (not
/// SIGKILL or SIGSTOP), the old one returned (Linux do_sigaction), in
/// one hold of its siglock: the install, the flush of what it now
/// ignores, or the requeue of interval timers whose signal it no
/// longer ignores (Linux posixtimer_sig_unignore). Flushed entries are
/// freed after it. ESRCH if the caller has no table.
pub fn do_sigaction(sig: Signal, new: SigAction) -> KernelResult<SigAction> {
    if sig.kernel_only() {
        return Err(KernelError::InvalidArgument);
    }
    let me = crate::task::current::current();
    let mut gone = SigPending::new();
    let rcu = crate::sync::rcu::read_lock();
    let mut g = lock_task_sighand(&me, &rcu).ok_or(KernelError::NoProcess)?;
    let ignores = new.ignores(sig);
    let old = core::mem::replace(&mut g[sig.idx()], new);
    if let Some(s) = me.cpu_group() {
        if ignores {
            flush_group_signal(&g, s, sig, &mut gone);
        } else if old.is_ignore() {
            crate::time::posix_timer::sig_unignore(&g, s, sig);
        }
    }
    drop(g);
    Ok(old)
}
