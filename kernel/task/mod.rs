//! Task management

pub mod acct;
pub(crate) mod argstr;
pub(crate) mod binfmt_script;
pub mod cputime;
pub mod futex;
pub mod kcmp;
pub mod membarrier;
pub mod pidfd;
pub(crate) mod rlimit;
pub mod task_work;
pub mod tasklist;
pub mod wake_q;
pub mod workqueue;

pub mod exec;
pub mod fair;
pub mod fdbits;
pub use fdbits::FdTable;
pub mod cred;
pub mod exit;
pub mod fdtable;
pub mod fork;
pub mod id;
pub mod kthread;
pub mod loadavg;
pub mod misc;
pub mod percpu;
pub mod pgrp;
pub mod pid;
pub mod pidns;
pub mod proc;
pub mod process_vm;
pub mod ptrace;
mod ptrace_regs;
pub mod rt;
pub mod sched;
pub mod schedsys;
pub mod stop_machine;
pub mod syscall;
pub mod ucount;
pub mod umh;
pub use ucount::{Ucount, Ucounts, UcountsRef, alloc_ucounts, set_cred_ucounts};

/// Clone flags for clone() syscall (subset of Linux flags)
///
/// These flags control what resources are shared between parent and child.
pub mod clone_flags {
    /// Return a pidfd for the child process
    pub const CLONE_PIDFD: u64 = 0x00001000;
    /// Unused, refused with CLONE_PIDFD (kept for a later use of it)
    pub const CLONE_DETACHED: u64 = 0x00400000;
    /// Share virtual memory (address space) - creates a thread
    pub const CLONE_VM: u64 = 0x00000100;
    /// Share filesystem info (root, cwd, umask)
    pub const CLONE_FS: u64 = 0x00000200;
    /// Share file descriptor table
    pub const CLONE_FILES: u64 = 0x00000400;
    /// Share signal handlers
    pub const CLONE_SIGHAND: u64 = 0x00000800;
    /// Parent blocks until child exec()s or _exit()s (vfork semantics)
    pub const CLONE_VFORK: u64 = 0x00004000;
    /// Child has same parent as caller (creates sibling, not child)
    pub const CLONE_PARENT: u64 = 0x00008000;
    /// Share thread group (same PID)
    pub const CLONE_THREAD: u64 = 0x00010000;
    /// Share System V semaphore undo list
    pub const CLONE_SYSVSEM: u64 = 0x00040000;
    /// Set thread-local storage pointer for child
    pub const CLONE_SETTLS: u64 = 0x00080000;
    /// Set parent TID at parent_tidptr location
    pub const CLONE_PARENT_SETTID: u64 = 0x00100000;
    /// Set child TID at child_tidptr location (in child's address space)
    pub const CLONE_CHILD_SETTID: u64 = 0x01000000;
    /// Clear child TID at child_tidptr on exit
    pub const CLONE_CHILD_CLEARTID: u64 = 0x00200000;
    /// Share I/O context (ioprio)
    pub const CLONE_IO: u64 = 0x80000000;

    /// Continue tracing child (if parent is being traced)
    pub const CLONE_PTRACE: u64 = 0x00002000;
    /// Prevent forced CLONE_PTRACE by parent's tracer
    pub const CLONE_UNTRACED: u64 = 0x00800000;

    /// Clear signal handlers (reset to SIG_DFL) - Linux 5.5+
    /// Note: SIG_IGN handlers are preserved (intentional Linux behavior)
    pub const CLONE_CLEAR_SIGHAND: u64 = 0x100000000;

    /// Place child in specific cgroup (clone3 only, requires cgroup fd)
    pub const CLONE_INTO_CGROUP: u64 = 0x200000000;

    // Namespace clone flags (re-exported from ns module for convenience)
    pub use crate::ns::{
        CLONE_NEWCGROUP, CLONE_NEWIPC, CLONE_NEWNET, CLONE_NEWNS, CLONE_NEWPID, CLONE_NEWUSER,
        CLONE_NEWUTS, CLONE_NS_FLAGS,
    };
}

/// Wait options for waitpid/wait4/waitid
pub mod wait_options {
    /// Return immediately if no child has exited
    pub const WNOHANG: i32 = 1;
    /// Also return if a child has stopped
    pub const WUNTRACED: i32 = 2;
    /// Also return if a stopped child has continued
    pub const WCONTINUED: i32 = 8;

    // waitid-specific options
    /// Wait for children that have terminated
    pub const WEXITED: i32 = 4;
    /// Leave child in waitable state (can be waited for again)
    pub const WNOWAIT: i32 = 0x01000000;
    /// Do not wait on children of other threads in this thread group
    pub const __WNOTHREAD: i32 = 0x20000000;
    /// Wait only for "clone" children (exit_signal != SIGCHLD)
    pub const __WCLONE: i32 = 0x80000000u32 as i32;
    /// Wait for all children regardless of exit_signal
    pub const __WALL: i32 = 0x40000000;

    // idtype_t values for waitid
    /// Wait for any child
    pub const P_ALL: i32 = 0;
    /// Wait for child with specific PID
    pub const P_PID: i32 = 1;
    /// Wait for child in specific process group
    pub const P_PGID: i32 = 2;
    /// Wait for child identified by pidfd
    pub const P_PIDFD: i32 = 3;
}

use crate::util::error::{KernelError, KernelResult};
use crate::util::kalloc::{arc_nofail, try_arc};
use alloc::sync::Arc;
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU8, AtomicU32, AtomicU64, Ordering};

use crate::fs::FsStruct;
use crate::ipc::sem::SemUndoList;
use crate::ns::NsProxy;
use crate::seccomp::SeccompFilter;
use crate::signal::{SigHand, TaskSignalState};

use crate::sync::spin::Mutex;

/// Process ID type
pub type Pid = u64;

/// Thread ID type
pub type Tid = u64;

/// User ID type (Linux-compatible)
pub type Uid = u32;

/// Group ID type (Linux-compatible)
pub type Gid = u32;

/// Task credentials (Linux-compatible model)
///
/// Linux has multiple credential sets: real, effective, saved, filesystem.
/// For permission checking, fsuid/fsgid are used. This tracks all eight IDs
/// as Linux does, plus the five capability sets.
///
/// Mirrors Linux's `struct cred` from include/linux/cred.h
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cred {
    /// Real user ID
    pub uid: Uid,
    /// Real group ID
    pub gid: Gid,
    /// Saved set-user-ID (for setuid binaries and privilege switching)
    pub suid: Uid,
    /// Saved set-group-ID (for setgid binaries and privilege switching)
    pub sgid: Gid,
    /// Effective user ID
    pub euid: Uid,
    /// Effective group ID
    pub egid: Gid,
    /// Filesystem user ID (used for permission checks)
    pub fsuid: Uid,
    /// Filesystem group ID (used for permission checks)
    pub fsgid: Gid,

    // Capability sets (mirrors Linux's struct cred)
    /// Capabilities children can inherit
    pub cap_inheritable: KernelCap,
    /// Capabilities we're permitted to use
    pub cap_permitted: KernelCap,
    /// Capabilities we can actually use (checked by capable())
    pub cap_effective: KernelCap,
    /// Capability bounding set (limits caps that can be gained)
    pub cap_bset: KernelCap,
    /// Ambient capability set (automatically inherited by children)
    pub cap_ambient: KernelCap,
    /// Capability securebits (Linux `cred->securebits`: `securebits::SECBIT_*`)
    pub securebits: u32,
    /// Supplementary groups, sorted (Linux group_info)
    pub groups: GroupInfo,
    /// The real uid's counters (Linux cred->ucounts): a counted
    /// reference, pointed at a new uid's by `set_cred_ucounts` before a
    /// uid change is committed
    pub ucounts: UcountsRef,
    /// Its deferred release once a task stops publishing it (Linux
    /// cred->rcu, put_cred_rcu): [`TaskCred`]'s retired references
    /// go through `put_rcu`
    pub rcu: CredRcu,
}

/// A [`Cred`]'s `RcuPuts`: a copy gets a fresh one, and it takes no
/// part in comparison or printing
#[derive(Default)]
pub struct CredRcu(crate::sync::rcu::RcuPuts);

impl CredRcu {
    pub const fn new() -> Self {
        Self(crate::sync::rcu::RcuPuts::new())
    }
}

impl Clone for CredRcu {
    fn clone(&self) -> Self {
        Self::new()
    }
}

impl PartialEq for CredRcu {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl Eq for CredRcu {}

impl core::fmt::Debug for CredRcu {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("CredRcu")
    }
}

// SAFETY: a field of Cred named for this use only (CredRcu.0)
unsafe impl crate::sync::rcu::HasRcuPuts for Cred {
    fn rcu_puts(&self) -> &crate::sync::rcu::RcuPuts {
        &self.rcu.0
    }
}

/// Supplementary group list (Linux struct group_info): sorted and
/// shared, replaced whole by setgroups; empty without an allocation
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GroupInfo(Option<Arc<[Gid]>>);

/// Linux NGROUPS_MAX
pub const NGROUPS_MAX: usize = 65536;

impl GroupInfo {
    pub const EMPTY: Self = Self(None);

    /// A list from any order (Linux groups_sort; duplicates kept, as
    /// Linux does)
    pub fn new(mut gids: alloc::vec::Vec<Gid>) -> Self {
        if gids.is_empty() {
            return Self::EMPTY;
        }
        gids.sort_unstable();
        Self(Some(gids.into()))
    }

    pub fn as_slice(&self) -> &[Gid] {
        self.0.as_deref().unwrap_or(&[])
    }

    /// Linux groups_search
    pub fn contains(&self, gid: Gid) -> bool {
        self.as_slice().binary_search(&gid).is_ok()
    }
}

impl Cred {
    /// Root credentials (uid=0, gid=0, full capabilities)
    pub const fn root() -> Self {
        Self {
            uid: 0,
            gid: 0,
            suid: 0,
            sgid: 0,
            euid: 0,
            egid: 0,
            fsuid: 0,
            fsgid: 0,
            cap_inheritable: CAP_EMPTY_SET,
            cap_permitted: CAP_FULL_SET,
            cap_effective: CAP_FULL_SET,
            cap_bset: CAP_FULL_SET,
            cap_ambient: CAP_EMPTY_SET, // Ambient starts empty even for root
            securebits: 0,
            groups: GroupInfo::EMPTY,
            ucounts: UcountsRef::INIT,
            rcu: CredRcu::new(),
        }
    }

    /// No privileges at all (overflow uid/gid 65534, no capabilities,
    /// empty bounding set): what a context without a task gets, so a
    /// missing task never runs privileged
    pub const fn nobody() -> Self {
        Self {
            uid: 65534,
            gid: 65534,
            suid: 65534,
            sgid: 65534,
            euid: 65534,
            egid: 65534,
            fsuid: 65534,
            fsgid: 65534,
            cap_inheritable: CAP_EMPTY_SET,
            cap_permitted: CAP_EMPTY_SET,
            cap_effective: CAP_EMPTY_SET,
            cap_bset: CAP_EMPTY_SET,
            cap_ambient: CAP_EMPTY_SET,
            securebits: 0,
            groups: GroupInfo::EMPTY,
            ucounts: UcountsRef::INIT,
            rcu: CredRcu::new(),
        }
    }

    /// Create credentials for a specific user/group
    ///
    /// Sets all credential fields (uid, suid, euid, fsuid) to the same value.
    /// For root (uid=0), grants full capabilities.
    /// For non-root, grants empty capabilities. The counters are root's
    /// until `set_cred_ucounts` points them at `uid`'s.
    pub const fn new(uid: Uid, gid: Gid) -> Self {
        // Root gets full caps, non-root gets empty caps
        let (caps, bset) = if uid == 0 {
            (CAP_FULL_SET, CAP_FULL_SET)
        } else {
            (CAP_EMPTY_SET, CAP_FULL_SET) // Bounding set is full even for non-root
        };

        Self {
            uid,
            gid,
            suid: uid,
            sgid: gid,
            euid: uid,
            egid: gid,
            fsuid: uid,
            fsgid: gid,
            cap_inheritable: CAP_EMPTY_SET,
            cap_permitted: caps,
            cap_effective: caps,
            cap_bset: bset,
            cap_ambient: CAP_EMPTY_SET,
            securebits: 0,
            groups: GroupInfo::EMPTY,
            ucounts: UcountsRef::INIT,
            rcu: CredRcu::new(),
        }
    }

    /// Check if running as root (fsuid == 0)
    ///
    /// Root bypasses most permission checks.
    pub fn is_root(&self) -> bool {
        self.fsuid == 0
    }
}

impl Default for Cred {
    fn default() -> Self {
        Self::root()
    }
}

// =============================================================================
// Credential APIs (Linux kernel/cred.c pattern)
// =============================================================================

/// The current task's credentials, copied (Linux current_cred: read
/// lock-free, only the task itself replaces them)
pub fn current_cred() -> Cred {
    percpu::current_cred()
}

/// Prepare a new credential set by cloning current credentials
///
/// Like Linux's `prepare_creds()` - creates a mutable copy that can be
/// modified before committing. Returns owned Cred (not Arc) for modification.
///
/// Usage pattern (like Linux):
/// ```ignore
/// let mut new_cred = prepare_creds();
/// new_cred.uid = new_uid;
/// new_cred.euid = new_uid;
/// commit_creds(try_arc(new_cred)?);
/// ```
pub fn prepare_creds() -> Cred {
    current_cred()
}

/// Commit new credentials to current task
///
/// Like Linux's `commit_creds()`: the task's credential pointer is
/// replaced under TASKLIST (others read it under the lock; the task
/// itself without). The new credentials take effect immediately.
pub fn commit_creds(new: Arc<Cred>) {
    let old = current_cred().ucounts;
    if old.uid() != new.uid {
        flag_nproc_exceeded(&new);
    }
    // The task's RLIMIT_NPROC charge moves to its new user (Linux
    // commit_creds: inc_rlimit_ucounts before, dec after the switch)
    let moved = old != new.ucounts;
    if moved {
        new.ucounts.inc(Ucount::Nproc, 1);
    }
    cred::commit_creds_impl(new);
    if moved {
        old.dec(Ucount::Nproc, 1);
    }
}

/// execve's RLIMIT_NPROC check (Linux do_execveat_common): EAGAIN if a
/// real-uid change flagged the task and it is still over; else the flag
/// is cleared
pub fn nproc_exec_check() -> KernelResult<()> {
    let me = percpu::current();
    // rlimit() takes TASKLIST: decide before locking it
    let over = nproc_overlimit(&current_cred().ucounts);
    let table = tasklist::TASKLIST.read();
    let Some(t) = table.view(&me) else {
        return Ok(());
    };
    if t.task.has_flag(crate::task::pf::NPROC_EXCEEDED) && over {
        return Err(KernelError::WouldBlock);
    }
    t.task.clear_flag(crate::task::pf::NPROC_EXCEEDED);
    Ok(())
}

/// Copy credentials for fork/clone
///
/// Like Linux's `copy_creds()` - handles credential inheritance during clone:
/// - CLONE_THREAD: Share credentials (clone Arc reference)
/// - Otherwise (fork): Deep copy credentials (new Arc with copied data)
///
/// This follows Linux's pattern from kernel/cred.c:copy_creds().
pub fn copy_creds(clone_flags: u64, parent_cred: &Arc<Cred>) -> Result<Arc<Cred>, KernelError> {
    use clone_flags::CLONE_THREAD;

    if clone_flags & CLONE_THREAD != 0 {
        // Threads share credentials - just clone the Arc (bump refcount)
        Ok(parent_cred.clone())
    } else {
        // Fork: deep copy credentials (child gets independent copy)
        try_arc((**parent_cred).clone())
    }
}

/// Scheduling class for kernel threads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KthreadClass {
    /// Per-CPU idle thread (`swapper`, `Class::Idle`).
    Idle,
    /// Ordinary kernel thread (`SCHED_NORMAL`, nice 0).
    Normal,
    /// High-priority workqueue worker (`SCHED_NORMAL`, nice -20).
    HighPri,
    /// Realtime kernel thread (`SCHED_FIFO` 1, e.g. `ktimers/N`, `rcu_gp`).
    Rt,
    /// Stop-machine thread (`Class::Stop`, `SCHED_FIFO` 99).
    Stop,
}

/// Priority "which" values for getpriority/setpriority syscalls
pub const PRIO_PROCESS: i32 = 0;
/// Get/set priority for all processes in a process group
pub const PRIO_PGRP: i32 = 1;
/// Get/set priority for all processes owned by a user
pub const PRIO_USER: i32 = 2;

/// Minimum nice value (highest priority)
pub const PRIO_MIN: i32 = -20;
/// Maximum nice value (lowest priority)
pub const PRIO_MAX: i32 = 19;

// =============================================================================
// Linux scheduling policy constants (from include/uapi/linux/sched.h)
// =============================================================================

/// SCHED_NORMAL: Default CFS (Completely Fair Scheduler) policy
pub const SCHED_NORMAL: i32 = 0;
/// SCHED_FIFO: First-in, first-out real-time policy
pub const SCHED_FIFO: i32 = 1;
/// SCHED_RR: Round-robin real-time policy
pub const SCHED_RR: i32 = 2;
/// SCHED_BATCH: CPU-intensive batch processing
pub const SCHED_BATCH: i32 = 3;
/// SCHED_IDLE: Very low priority background tasks
pub const SCHED_IDLE: i32 = 5;
/// SCHED_DEADLINE: Deadline-based scheduling (not implemented)
pub const SCHED_DEADLINE: i32 = 6;

/// SCHED_RESET_ON_FORK: Reset scheduling policy on fork
/// When set, child processes will not inherit privileged scheduling policies
pub const SCHED_RESET_ON_FORK: i32 = 0x40000000;

/// Minimum real-time priority (for SCHED_FIFO/RR)
pub const MIN_RT_PRIO: i32 = 1;
/// Maximum real-time priority (for SCHED_FIFO/RR)
pub const MAX_RT_PRIO: i32 = 99;

/// sched_param structure for sched_setparam/sched_getparam
/// Matches Linux struct sched_param layout
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct SchedParam {
    /// Scheduling priority (1-99 for SCHED_FIFO/RR, 0 for SCHED_NORMAL)
    pub sched_priority: i32,
}
crate::pod!(SchedParam { sched_priority });

/// Check if a scheduling policy is real-time
pub fn is_rt_policy(policy: i32) -> bool {
    let p = policy & !SCHED_RESET_ON_FORK;
    p == SCHED_FIFO || p == SCHED_RR
}

/// Check if a scheduling policy is valid
pub fn is_valid_policy(policy: i32) -> bool {
    let p = policy & !SCHED_RESET_ON_FORK;
    matches!(
        p,
        SCHED_NORMAL | SCHED_FIFO | SCHED_RR | SCHED_BATCH | SCHED_IDLE
    )
}

/// Round-robin time slice in nanoseconds (default: 100ms like Linux)
pub const RR_TIMESLICE_NS: u64 = 100_000_000;

/// Kind of task
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaskKind {
    /// Kernel thread
    KernelThread,
    /// User process
    UserProcess,
}

/// Task exit state (Linux `exit_state` + `exit_code`).
///
/// Live run/sleep state is tracked by the scheduler (`SleepState` in
/// `SchedEntity`); this records only whether the task has exited.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitState {
    /// Task is alive (not yet exited).
    Alive,
    /// Task has exited with wait status.
    Zombie(i32),
}

impl ExitState {
    /// True once the task has become a zombie.
    pub const fn is_zombie(self) -> bool {
        matches!(self, Self::Zombie(_))
    }

    /// Exit wait status (0 while alive).
    pub const fn exit_code(self) -> i32 {
        match self {
            Self::Alive => 0,
            Self::Zombie(code) => code,
        }
    }
}

// =============================================================================
// prctl state (PR_SET_NAME, PR_SET_DUMPABLE, etc.)
// =============================================================================

/// prctl operation codes
pub mod prctl_ops {
    /// Set parent death signal
    pub const PR_SET_PDEATHSIG: i32 = 1;
    /// Get parent death signal
    pub const PR_GET_PDEATHSIG: i32 = 2;
    /// Get dumpable flag
    pub const PR_GET_DUMPABLE: i32 = 3;
    /// Set dumpable flag
    pub const PR_SET_DUMPABLE: i32 = 4;
    /// Get keep capabilities flag
    pub const PR_GET_KEEPCAPS: i32 = 7;
    /// Set keep capabilities flag
    pub const PR_SET_KEEPCAPS: i32 = 8;
    /// Set process name (comm)
    pub const PR_SET_NAME: i32 = 15;
    /// Get process name (comm)
    pub const PR_GET_NAME: i32 = 16;
    /// Get seccomp mode
    pub const PR_GET_SECCOMP: i32 = 21;
    /// Set seccomp mode
    pub const PR_SET_SECCOMP: i32 = 22;
    /// Check if capability is in bounding set
    pub const PR_CAPBSET_READ: i32 = 23;
    /// Drop capability from bounding set
    pub const PR_CAPBSET_DROP: i32 = 24;
    /// Get TSC (timestamp counter) mode (x86-64 only)
    pub const PR_GET_TSC: i32 = 25;
    /// Set TSC mode (x86-64 only)
    pub const PR_SET_TSC: i32 = 26;
    /// Get capability securebits
    pub const PR_GET_SECUREBITS: i32 = 27;
    /// Set capability securebits
    pub const PR_SET_SECUREBITS: i32 = 28;
    /// Set timer slack value (nanoseconds)
    pub const PR_SET_TIMERSLACK: i32 = 29;
    /// Get timer slack value (nanoseconds)
    pub const PR_GET_TIMERSLACK: i32 = 30;
    /// Set child subreaper flag
    pub const PR_SET_CHILD_SUBREAPER: i32 = 36;
    /// Get child subreaper flag
    pub const PR_GET_CHILD_SUBREAPER: i32 = 37;
    /// Disable privilege escalation via setuid/setgid (irreversible)
    pub const PR_SET_NO_NEW_PRIVS: i32 = 38;
    /// Get no_new_privs flag
    pub const PR_GET_NO_NEW_PRIVS: i32 = 39;
    /// Disable transparent huge pages for this process
    pub const PR_SET_THP_DISABLE: i32 = 41;
    /// Get THP disable flag
    pub const PR_GET_THP_DISABLE: i32 = 42;
    /// Manipulate ambient capability set
    pub const PR_CAP_AMBIENT: i32 = 47;
    /// Check if capability is in ambient set
    pub const PR_CAP_AMBIENT_IS_SET: u64 = 1;
    /// Raise capability in ambient set
    pub const PR_CAP_AMBIENT_RAISE: u64 = 2;
    /// Lower capability in ambient set
    pub const PR_CAP_AMBIENT_LOWER: u64 = 3;
    /// Clear all ambient capabilities
    pub const PR_CAP_AMBIENT_CLEAR_ALL: u64 = 4;
    /// Mark the task an I/O flusher (PF_MEMALLOC_NOIO | PF_LOCAL_THROTTLE)
    pub const PR_SET_IO_FLUSHER: i32 = 57;
    /// Get the I/O flusher mark
    pub const PR_GET_IO_FLUSHER: i32 = 58;

    /// TSC mode: allow RDTSC instruction
    pub const PR_TSC_ENABLE: i32 = 1;
    /// TSC mode: SIGSEGV on RDTSC instruction
    pub const PR_TSC_SIGSEGV: i32 = 2;
}

/// Capability securebits (Linux `include/uapi/linux/securebits.h`)
pub mod securebits {
    pub const SECBIT_NOROOT: u32 = 1 << 0;
    pub const SECBIT_NOROOT_LOCKED: u32 = 1 << 1;
    pub const SECBIT_NO_SETUID_FIXUP: u32 = 1 << 2;
    pub const SECBIT_NO_SETUID_FIXUP_LOCKED: u32 = 1 << 3;
    pub const SECBIT_KEEP_CAPS: u32 = 1 << 4;
    pub const SECBIT_KEEP_CAPS_LOCKED: u32 = 1 << 5;
    pub const SECBIT_NO_CAP_AMBIENT_RAISE: u32 = 1 << 6;
    pub const SECBIT_NO_CAP_AMBIENT_RAISE_LOCKED: u32 = 1 << 7;

    pub const SECURE_ALL_BITS: u32 =
        SECBIT_NOROOT | SECBIT_NO_SETUID_FIXUP | SECBIT_KEEP_CAPS | SECBIT_NO_CAP_AMBIENT_RAISE;
    pub const SECURE_ALL_LOCKS: u32 = SECURE_ALL_BITS << 1;
}

/// Dumpable flag values for PR_SET_DUMPABLE
pub mod dumpable {
    /// Not dumpable
    pub const SUID_DUMP_DISABLE: u8 = 0;
    /// Dumpable by user (default)
    pub const SUID_DUMP_USER: u8 = 1;
    /// Dumpable by root only
    pub const SUID_DUMP_ROOT: u8 = 2;
}

/// Per-task prctl state
///
/// Stores settings controlled by the prctl() syscall.
/// These are per-thread (not shared across clone).
#[derive(Clone)]
pub struct PrctlState {
    /// No-new-privileges flag (PR_SET_NO_NEW_PRIVS) - irreversible once set
    pub no_new_privs: bool,
    /// Timer slack in nanoseconds (PR_SET_TIMERSLACK)
    pub timer_slack_ns: u64,
    /// TSC mode: PR_TSC_ENABLE or PR_TSC_SIGSEGV (set only where the
    /// arch has PR_SET_TSC, `uapi::TSC_CTL`): whether RDTSC is allowed
    pub tsc_mode: u8,
    /// Transparent Huge Pages disabled for this process
    pub thp_disable: bool,
}

impl Default for PrctlState {
    fn default() -> Self {
        Self {
            no_new_privs: false,
            timer_slack_ns: 50_000, // 50 microseconds default
            tsc_mode: prctl_ops::PR_TSC_ENABLE as u8, // RDTSC allowed by default
            thp_disable: false,
        }
    }
}

/// File descriptor number newtype (prevents mixing descriptors with counts,
/// flags, or errno values).
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Fd(i32);

impl Fd {
    /// Wrap a raw ABI file descriptor number (converted at the syscall or
    /// user-struct boundary; may be negative, e.g. `AT_FDCWD` or an invalid
    /// descriptor rejected with `EBADF`).
    #[inline]
    pub const fn from_raw(raw: i32) -> Self {
        Self(raw)
    }

    /// Return the raw ABI `i32` descriptor number.
    #[inline]
    pub const fn raw(self) -> i32 {
        self.0
    }

    /// Non-negative descriptor table index, or `None` if negative.
    #[inline]
    pub const fn index(self) -> Option<usize> {
        if self.0 >= 0 {
            Some(self.0 as usize)
        } else {
            None
        }
    }
}

impl core::fmt::Display for Fd {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        core::fmt::Display::fmt(&self.0, f)
    }
}

impl From<Fd> for i32 {
    #[inline]
    fn from(fd: Fd) -> i32 {
        fd.0
    }
}

impl From<Fd> for i64 {
    #[inline]
    fn from(fd: Fd) -> i64 {
        i64::from(fd.0)
    }
}

/// Close-on-exec flag for file descriptors
///
/// When set on a file descriptor, the descriptor will be automatically
/// closed when the process calls execve().
pub const FD_CLOEXEC: u32 = 1;

/// Task flags (Linux PF_*, `Task.flags`): set by the task itself (or
/// its creator before it runs), read lock-free by anyone
pub mod pf {
    /// Exiting (Linux PF_EXITING): what the task still releases (its
    /// files) does not wait on its behalf, e.g. no SO_LINGER wait in
    /// TCP close
    pub const EXITING: u32 = 0x0000_0004;
    /// A real-uid change left the task over RLIMIT_NPROC: its next
    /// execve rechecks (Linux PF_NPROC_EXCEEDED)
    pub const NPROC_EXCEEDED: u32 = 0x0000_1000;
    /// In direct reclaim: its allocations neither reclaim again nor
    /// stop at the watermarks (Linux PF_MEMALLOC)
    pub const MEMALLOC: u32 = 0x0000_0800;
    /// The kswapd kernel reclaim daemon (Linux PF_KSWAPD)
    pub const KSWAPD: u32 = 0x0002_0000;
    /// Its allocations do no I/O to reclaim, so no direct reclaim (Linux
    /// PF_MEMALLOC_NOIO, memalloc_noio_save)
    pub const MEMALLOC_NOIO: u32 = 0x0008_0000;
    /// Throttled only against the device it writes to (Linux
    /// PF_LOCAL_THROTTLE); stored only: hk does not throttle dirtying
    pub const LOCAL_THROTTLE: u32 = 0x0010_0000;
    /// What PR_SET_IO_FLUSHER sets (Linux PR_IO_FLUSHER), inherited by
    /// fork and kept across execve
    pub const IO_FLUSHER: u32 = MEMALLOC_NOIO | LOCAL_THROTTLE;
    /// Forked and not yet exec'd (Linux PF_FORKNOEXEC): its parent may
    /// still move it to another process group (setpgid)
    pub const FORKNOEXEC: u32 = 0x0000_0040;
    /// Kernel thread (Linux PF_KTHREAD)
    pub const KTHREAD: u32 = 0x0020_0000;
    /// An io thread (`create_io_thread`, Linux PF_IO_WORKER): a thread of
    /// a user process that never returns to user mode; no ptrace attach
    pub const IO_WORKER: u32 = 0x0000_0010;
    /// Used a capability (Linux PF_SUPERPRIV, set by ns_capable_common;
    /// not inherited by fork): the process accounting ASU flag
    pub const SUPERPRIV: u32 = 0x0000_0100;
    /// Its CPU affinity is not the user's to change (Linux
    /// PF_NO_SETAFFINITY): every hk kernel thread is bound to its CPU
    pub const NO_SETAFFINITY: u32 = 0x0400_0000;
    /// A cgroup v2 `memory.max` charge failed on this task; prevents
    /// `pagefault_out_of_memory()` from escalating to system-wide OOM
    pub const MEMCG_OOM: u32 = 0x0040_0000;
    /// Currently inside `mm::fault::handle_mm_fault`: memcg charge breaches
    /// defer OOM kill/wait to `pagefault_out_of_memory()` after `mmap_lock`
    /// is released (Linux `mem_cgroup_oom_synchronize`).
    pub const IN_PAGEFAULT: u32 = 0x0080_0000;
}

/// An io thread's function and its argument (`fork::create_io_thread`)
pub type IoThreadFn = (
    fn(Arc<dyn core::any::Any + Send + Sync>),
    Arc<dyn core::any::Any + Send + Sync>,
);

/// Thread flags (Linux TIF_*, `Task.thread_flags`): work to do on the way
/// back to user mode, set by anyone, consumed by the task
pub mod tif {
    /// A signal is deliverable under the blocked mask (Linux
    /// TIF_SIGPENDING)
    pub const SIGPENDING: u32 = 1 << 0;
    /// Give up the CPU on the way back to user mode: the slice is used up
    /// or a reschedule IPI arrived (Linux TIF_NEED_RESCHED)
    pub const NEED_RESCHED: u32 = 1 << 1;
    /// Work queued for the return to user mode (Linux TIF_NOTIFY_RESUME)
    pub const NOTIFY_RESUME: u32 = 1 << 2;
    /// A syscall left a temporary mask in place: `saved_sigmask` goes
    /// back on the way out, or into a handler's frame (Linux
    /// TIF_RESTORE_SIGMASK; set and cleared by the task itself)
    pub const RESTORE_SIGMASK: u32 = 1 << 3;
    /// PTRACE_SYSCALL: stop for the tracer at syscall entry and exit
    /// (Linux SYSCALL_WORK_SYSCALL_TRACE; set and cleared by the tracer
    /// while the task is stopped)
    pub const SYSCALL_TRACE: u32 = 1 << 4;
    /// Callbacks are queued (`task_work`): run them on the way back
    /// to user mode; an interruptible sleep ends for it (Linux
    /// TIF_NOTIFY_SIGNAL)
    pub const NOTIFY_SIGNAL: u32 = 1 << 5;
    /// PTRACE_SINGLESTEP on aarch64: MDSCR_EL1.SS on each return to user
    /// mode (Linux TIF_SINGLESTEP; set and cleared by the tracer while
    /// the task is stopped)
    pub const SINGLESTEP: u32 = 1 << 6;
    /// arm64: this CPU's FP/SIMD registers do not hold the task's user
    /// state; it is loaded on the way back to user mode (Linux
    /// TIF_FOREIGN_FPSTATE; `arch::aarch64::fpsimd`)
    pub const FOREIGN_FPSTATE: u32 = 1 << 7;
}

/// A task (thread or process; Linux task_struct), shared as
/// [`TaskRef`]: the task table, run queues and lookups hold references
///
/// Three kinds of fields:
/// - fixed at creation: `tid`, `pid`, `pid_ns`, `kind`, `kstack_top`;
/// - hot counters and flags: atomics written by the task itself (or
///   its creator before it first runs) or under TASKLIST, and read
///   lock-free by anyone (accounting, `flags`, `thread_flags`, `cpu`,
///   `seccomp_mode`);
/// - `cred`: read by the task itself without a lock and by others under
///   TASKLIST, replaced by the task under TASKLIST (commit_creds);
/// - the `alloc_lock` fields (Linux task_lock: `mm`, `files`, `fs`,
///   `nsproxy`, `comm`, `mempolicy`, `io_context`): read by the task
///   itself without a lock (all but `io_context`) and by others under
///   its `alloc_lock` ([`Task::task_lock`]), changed under it by the
///   task (or its creator before it runs; `io_context` by anyone);
/// - the relations RCU readers follow (`real_parent`, `ptracer`,
///   `pgrp`, `session`; Linux real_parent, parent,
///   signal->pids[PIDTYPE_PGID, PIDTYPE_SID]): written under
///   TASKLIST's write lock, read under it or under an RCU read guard;
/// - everything else ([`TaskInner`]), read and written only under
///   TASKLIST, through the table's views (`GlobalTaskTable::get` etc.).
///
/// # Invariants
/// A task leaves memory no sooner than a grace period after it leaves
/// the task list: the list's reference is dropped through `kfree_rcu`
/// (Linux put_task_struct_rcu_user -> delayed_put_task_struct). That
/// reference is usually the last, so the task's drop runs in `rcuc/N`
/// with preemption off: nothing it still holds may sleep to release
/// (exit took all that may, doc/UNSAFE.md rule 12).
/// `real_parent` is null or, whenever this task is in the task list,
/// names a task in it: it changes only under TASKLIST's write lock, to
/// a listed task (fork, `adopt`, exec's leader change), and a task's
/// children are handed on before it leaves the list
/// (forget_original_parent; `remove` clears any left).
/// `ptracer` is null or, whenever this task is in the task list, names
/// a task in it: it is set only under TASKLIST's write lock, while
/// this task is listed (or joins the list in that section), to a
/// listed task that is not exiting (the attaching tracer itself,
/// current; PTRACE_TRACEME's real parent, refused once PF_EXITING;
/// CLONE_PTRACE's creator's tracer), and a tracer detaches every
/// tracee before it leaves the list (exit_ptrace, after PF_EXITING).
pub struct Task {
    /// Thread ID: the root number of its `thread_pid`; changes only when
    /// a non-leader execs and takes its leader's (exchange_tids)
    tid: AtomicU64,
    /// Process (thread-group) ID: the leader's tid (Linux tgid)
    pub pid: Pid,
    /// The pid namespace it was created in (Linux task_active_pid_ns;
    /// None: the root one): fixed at creation, its threads' too
    /// (CLONE_THREAD stays in the creator's), so read lock-free
    pid_ns: Option<Arc<crate::ns::PidNamespace>>,
    /// Kind of task
    pub kind: TaskKind,
    /// Kernel stack top
    pub kstack_top: u64,
    /// Task start time (monotonic clock, nanoseconds since boot; a
    /// de_thread successor takes its leader's)
    pub start_time: AtomicU64,

    /// Linux PF_* ([`pf`])
    pub flags: AtomicU32,
    /// Linux TIF_* ([`tif`])
    pub thread_flags: AtomicU32,
    /// An exec's ptrace report, due on its first return to user mode,
    /// once the new image's registers are in place: `EXEC_EVENT` | the
    /// old thread id as its tracer numbers it (`ptrace::exec_event_*`;
    /// Linux exec_binprm's ptrace_event(PTRACE_EVENT_EXEC, old_vpid))
    pub exec_event: AtomicU64,
    /// CPU whose run queue owns this task (Linux task_cpu): changed by
    /// `set_task_cpu` only
    pub cpu: AtomicU32,
    /// CPU its next wakeup starts its search from (Linux p->wake_cpu):
    /// its own, or where a stopper wanted to move it while it slept;
    /// under its pi_lock
    pub wake_cpu: AtomicU32,
    /// CPUs it may run on (Linux p->cpus_mask, sched_setaffinity):
    /// written under its pi_lock and rq lock, read under either
    pub cpus_mask: crate::util::cpumask::CpuMask,
    /// Page-fault-disable depth (Linux p->pagefault_disabled), written
    /// by the task itself (`uaccess::pagefault_disable`)
    pub pagefault_disabled: AtomicU32,
    /// Fault-injection countdown (Linux p->fail_nth): the allocation
    /// that takes it to 0 fails (`mm::fault_inject`); written by the
    /// task itself through /proc/thread-self/fail-nth
    pub fail_nth: AtomicU32,
    /// Audit login UID (Linux p->loginuid, default AUDIT_UID_UNSET = u32::MAX):
    /// inherited across fork, read/written via /proc/<pid>/loginuid
    pub loginuid: AtomicU32,
    /// The active block plug (`block::plug`, Linux current->plug):
    /// set, read and cleared by the task itself only
    pub plug: AtomicPtr<crate::block::plug::BlkPlug>,
    /// CPU whose network backlog this task last queued a packet to
    /// (`netif_rx`; u32::MAX: none), written by the task itself: its
    /// loopback flush covers that backlog even if it moved since
    pub rx_cpu: AtomicU32,
    /// Scheduling state: sleep state, run-queue link, priority, switch
    /// frame (Linux __state, on_rq, sched_entity)
    pub se: sched::SchedEntity,
    /// Woken for the first time (`wake_up_new_task`): from then on only
    /// the task itself changes its owner fields ([`OwnCell`])
    pub started: AtomicBool,
    /// Serializes the task's wakers (Linux pi_lock): IrqSpinlock, taken
    /// before its CPU's rq lock (`try_to_wake_up`)
    pub pi_lock: crate::sync::IrqSpinlock<()>,

    /// User TLS register (x86-64 FS base, arm64 TPIDR_EL0), saved at
    /// switch-out and loaded at switch-in; set by the task itself or its
    /// creator (CLONE_SETTLS)
    pub tls: AtomicU64,
    /// User GS base (x86-64 ARCH_SET_GS, `mov gs`; Linux
    /// thread.gsbase; 0 on arm64), saved at switch-out and loaded at
    /// switch-in like `tls`; inherited by a fork child, 0 after exec
    pub gsbase: AtomicU64,
    /// Arch thread state (Linux thread_struct): arm64 the user FP/SIMD
    /// state while it is not live in a CPU's registers; its own access
    /// rules (`arch::ThreadStruct`)
    pub thread: crate::arch::ThreadStruct,
    /// Seccomp mode (0 = DISABLED, 1 = STRICT, 2 = FILTER), set by the
    /// task itself; read at every syscall entry
    pub seccomp_mode: AtomicU8,

    /// Its signal state (blocked mask, private pending set, altstack,
    /// ptrace stop; Linux task->blocked, ->pending, ->jobctl..., no lock
    /// of their own): under the siglock of the table `sighand` names,
    /// the cell's owner, handed over with that field (exec's unshare,
    /// under TASKLIST's write lock and the old siglock); reached through
    /// `signal::lock_task_sighand`
    pub sig: crate::sync::InstanceCell<TaskSignalState, SigHand>,
    /// Keyring references (Linux cred->thread_keyring etc.): spin lock,
    /// thread context; the key database is taken under it
    pub keyrings: crate::sync::spin::Mutex<crate::keys::keyring::TaskKeyrings>,
    /// Its cgroup (Linux task->cgroups): spin leaf, thread context
    /// A kernel thread's control block (Linux task->worker_private, read
    /// by to_kthread); taken when the thread exits (spin leaf)
    pub kthread: crate::sync::spin::Mutex<Option<Arc<crate::task::kthread::KThread>>>,
    pub cgroup: crate::sync::spin::Mutex<Option<Arc<crate::cgroup::Cgroup>>>,
    /// On its cgroup's task list (Linux task->cg_list on its css_set),
    /// under that cgroup's `tasks` lock
    pub cg_node: crate::util::list::Link,
    /// Callbacks queued to run in this task's context (Linux
    /// task_works; `task_work`)
    pub task_works: task_work::TaskWorks,
    /// An io thread's function and argument (`create_io_thread`), set
    /// before it runs
    pub io_thread: spin::Once<IoThreadFn>,
    /// Usermode helper completion block (`task::umh`), set before it runs;
    /// causes `do_exit` to complete the waiter and auto-reap with no zombie.
    pub umh_done: spin::Once<Arc<umh::UmhDone>>,
    /// Its io_uring context, made by its first submission (Linux
    /// task->io_uring)
    pub io_uring: spin::Once<Arc<crate::io::io_uring::Tctx>>,
    /// The vforking parent's completion until this task execs or exits
    /// (Linux vfork_done): set by the parent before the task runs, taken
    /// once by the task
    pub vfork_done: AtomicPtr<crate::sync::completion::Completion>,
    /// Next task on the `wake_q::WakeQ` it is queued on (Linux
    /// task->wake_q): null when on none
    pub wake_q: AtomicPtr<Task>,
    /// Credentials (Linux task->cred): read lock-free by the task, under
    /// TASKLIST by others; replaced only by the task (commit_creds)
    /// under TASKLIST
    cred: TaskCred,
    /// Subjective credentials in force over `cred` (Linux task->cred
    /// when it differs from real_cred: override_creds), null for none;
    /// the task's own checks use them, others see `cred`. Only the task
    /// itself reads or writes it.
    cred_override: CredOverride,
    /// Linux task_lock(p) (p->alloc_lock): guards the cells below. Spin
    /// Mutex, thread context only; order TASKLIST -> pidmap ->
    /// alloc_lock -> `sig`; only memory is freed under it (rule 4: the
    /// old value is taken or replaced under it, dropped after)
    alloc_lock: Mutex<()>,
    /// Address space, one mm_users reference (shared when CLONE_VM)
    mm: OwnCell<Option<crate::mm::MmRef>>,
    /// File descriptor table (shared when CLONE_FILES)
    files: OwnCell<Option<Arc<fdtable::Files>>>,
    /// Filesystem context (shared when CLONE_FS)
    fs: OwnCell<Option<Arc<FsStruct>>>,
    /// Namespace proxy (shared based on CLONE_NEW* flags)
    nsproxy: OwnCell<Option<Arc<NsProxy>>>,
    /// Name (Linux comm: PR_SET_NAME, exec, /proc/<pid>/comm), NUL-terminated.
    /// Stored as two atomic words so any thread in the thread group can update
    /// under `task_lock` while lock-free readers (`current().comm()`, tracepoints)
    /// remain race-free.
    comm: [AtomicU64; 2],
    /// NUMA memory policy (set_mempolicy; inherited by fork)
    mempolicy: OwnCell<crate::mm::mempolicy::TaskMempolicy>,
    /// Where its socket sends copy into page fragments (Linux
    /// task_frag)
    pub task_frag: crate::mm::page_frag::FragCell,
    /// I/O context (shared when CLONE_IO); also set by others
    /// (ioprio_set), so read only under `alloc_lock`
    io_context: OwnCell<Option<Arc<IoContext>>>,

    /// User CPU time, ns: tick samples (Linux p->utime), added only by
    /// the tick of the CPU running the task (a load and a store), read
    /// lock-free
    pub utime: AtomicU64,
    /// System CPU time, ns: tick samples (Linux p->stime), as `utime`
    pub stime: AtomicU64,
    /// utime/stime last reported, adjusted (Linux p->prev_cputime)
    pub prev_cputime: cputime::PrevCputime,
    /// Earliest expiry (ns of its PROF, VIRT, SCHED time) of a CPU
    /// timer on this thread's clock: a hint for the tick (`cpu_timer`;
    /// Linux posix_cputimers' expiry cache)
    pub cpu_next: [AtomicU64; 3],
    /// Its thread group's SignalStruct (Linux task->signal), set once
    /// when the task gets it, in the TASKLIST section that lists it,
    /// and fixed for the task's life: the group's pending set, limits,
    /// timers and exit state are reached through it with no TASKLIST
    cpu_group: spin::Once<Arc<crate::signal::SignalStruct>>,
    /// Voluntary context switches (task yielded or slept)
    pub nvcsw: AtomicU64,
    /// Involuntary context switches (preempted by scheduler)
    pub nivcsw: AtomicU64,
    /// Minor page faults (demand paging, COW - no I/O required)
    pub min_flt: AtomicU64,
    /// Pages it dirtied since its last dirty throttle check (Linux
    /// current->nr_dirtied): written by the task alone (`Sole`)
    pub nr_dirtied: AtomicU64,
    /// Major page faults (swap-in required - I/O needed)
    pub maj_flt: AtomicU64,

    /// Its place in the task list (Linux task->tasks; under TASKLIST)
    pub tasks_link: crate::util::list::Link,
    /// Its place in its real parent's `children` (Linux sibling; under
    /// TASKLIST)
    pub sibling: crate::util::list::Link,
    /// Its place in its group's `SignalStruct.threads` (Linux
    /// thread_node; under TASKLIST and that group's siglock), and that
    /// list's mark
    pub thread_node: crate::util::list::Link,
    thread_owner: crate::util::list::Owner,
    /// A group leader's place on its process group's `Pid.pgrp` (Linux
    /// pid_links[PIDTYPE_PGID]: changed under TASKLIST's write lock,
    /// read under it or RCU)
    pub pgrp_link: crate::util::rcuhlist::HNode,
    /// A group leader's place on its session's `Pid.session` (Linux
    /// pid_links[PIDTYPE_SID]), likewise
    pub session_link: crate::util::rcuhlist::HNode,
    /// The real parent (Linux real_parent): the task whose `children`
    /// list holds this one's group leader; null for init and kernel
    /// threads. No reference: valid while this task is listed (type
    /// invariant), read under TASKLIST ([`Task::parent_locked`]) or an
    /// RCU read guard ([`Task::parent`]), written under its write lock
    real_parent: crate::sync::rcu::RcuPtr<Task>,
    /// The tracer while traced, else null (Linux task->parent while
    /// ptraced, ptrace_parent()): a task pointer, never a number, so a
    /// recycled tid never names it. No reference: valid while this task
    /// is listed (type invariant), read under TASKLIST
    /// ([`Task::tracer_locked`]) or an RCU read guard
    /// ([`Task::tracer`]), written under its write lock
    ptracer: crate::sync::rcu::RcuPtr<Task>,
    /// Releases the task list's reference a grace period after it is
    /// unlisted (type invariant)
    rcu: crate::sync::rcu::RcuHead,
    /// Its signal handlers (Linux task->sighand, `__rcu`; shared with
    /// CLONE_SIGHAND): written under TASKLIST's write lock and the old
    /// table's `siglock`, the replaced one dropped a grace period later
    /// (`put_rcu`); read under TASKLIST or an RCU read guard. Set in
    /// the section that lists the task, cleared at release (a zombie
    /// keeps it, Linux __exit_signal).
    pub(crate) sighand: crate::sync::rcu::RcuLockedArc<SigHand, tasklist::GlobalTaskTable>,
    /// Its process identifier (Linux task->thread_pid; None for the idle
    /// tasks, tid 0): set before the task is listed, exchanged by
    /// de_thread (exchange_tids) and cleared at release (detach_pid)
    /// under TASKLIST's write lock, the replaced reference dropped a
    /// grace period later; read under TASKLIST or an RCU read guard
    /// (task_pid_nr_ns)
    pub thread_pid: crate::sync::rcu::RcuLockedArc<pid::Pid, tasklist::GlobalTaskTable>,
    /// Ptrace flags (Linux task->ptrace: PT_PTRACED, PT_SEIZED,
    /// PT_SYSCALL_TRACE, PT_SINGLESTEP; 0: not traced): written under
    /// TASKLIST's write lock (a `TaskViewMut`), read with a Relaxed load
    /// anywhere (Linux reads it racily under siglock: sig_ignored,
    /// ptrace_signal); a decision that must hold reads it under TASKLIST
    ptrace: AtomicU32,
    /// The rest, under TASKLIST (None only for the boot task, which
    /// is never in the table)
    inner: TableCell<Option<TaskInner>>,
    /// Per-task lockdep held sleeping-lock stack (zero-sized without `lockdep`)
    #[cfg_attr(not(feature = "lockdep"), expect(dead_code))]
    pub(crate) lockdep_sleep: crate::sync::lockdep::SleepStack,
}

crate::rcu_head!(Task, rcu);

/// The fields of a [`Task`] read and written under TASKLIST
pub struct TaskInner {
    /// A group leader on its group's `SignalStruct.pgrp`'s and
    /// `session`'s lists
    pids_linked: bool,
    /// The user namespace of its credentials (Linux
    /// real_cred->user_ns; hk keeps the namespace itself in the
    /// nsproxy, `NsProxy.user_ns`, which goes at exit): while the task
    /// is in the task list, zombie included, it holds an active
    /// reference to it (Linux get_cred_namespaces at fork,
    /// exit_cred_namespaces at release_task), moved by
    /// `cred::switch_cred_namespaces`. None for kernel threads (the
    /// initial one, always active)
    user_ns: Option<Arc<crate::ns::UserNamespace>>,
    // =========================================================================
    // Exit handling (like Linux task_struct exit fields)
    // =========================================================================
    /// Signal to send to parent on exit (default SIGCHLD, from clone3
    /// exit_signal; -1 for a thread, Linux)
    exit_signal: crate::signal::ExitSignal,
    /// Its parent's exec count when it was made (Linux parent_exec_id):
    /// a non-SIGCHLD exit signal is sent only to the image that set it
    parent_exec_id: u64,
    /// Signal to send when parent dies (set via prctl PR_SET_PDEATHSIG)
    pdeath_signal: Option<crate::signal::Signal>,

    /// Exit state and wait status (Linux `exit_state` + `exit_code`)
    exit_state: ExitState,
    /// Top-level page table it runs on: its mm's, else the kernel's
    /// (`ArchPageTable::kernel_root`)
    pgd: u64,

    // =========================================================================
    // TLS and thread-exit fields (Linux: embedded in task_struct/thread_struct)
    // =========================================================================
    /// Address to clear and futex-wake on thread exit (set_tid_address syscall)
    /// Used by pthread library for thread cleanup notification.
    clear_child_tid: u64,

    /// Address to write child TID on first schedule (CLONE_CHILD_SETTID for fork)
    /// Consumed after first use (one-time operation).
    set_child_tid: u64,

    // =========================================================================
    // Shared resources (Arc for clone-sharing, like Linux pointers)
    // =========================================================================
    /// SysV semaphore undo list (shared when CLONE_SYSVSEM)
    sysvsem: Option<Arc<SemUndoList>>,

    // =========================================================================
    // Per-task signal state (not shared)
    // =========================================================================
    /// Robust futex list head address
    robust_list: u64,

    // =========================================================================
    // prctl state (not shared)
    // =========================================================================
    /// Per-task prctl state (name, dumpable, no_new_privs, timer_slack)
    prctl: PrctlState,

    // =========================================================================
    // Personality (execution domain)
    // =========================================================================
    /// Process personality (execution domain, affects syscall behavior)
    /// See personality(2). Default is 0 (PER_LINUX).
    personality: u32,

    // =========================================================================
    // Seccomp state (sandboxing)
    // =========================================================================
    /// Seccomp filter chain (head, reference counted)
    /// Filters are chained: when a new filter is installed, it points to the previous.
    /// On syscall entry, filters are run in order (newest first), and the most
    /// restrictive result wins.
    seccomp_filter: Option<Arc<SeccompFilter>>,

    // =========================================================================
    // I/O port permissions (x86-64 only)
    // =========================================================================
    /// Emulated I/O privilege level (x86-64 iopl(2), Linux
    /// thread.iopl_emul; 0 elsewhere)
    /// 0-2 = no direct I/O access, 3 = full I/O port access
    pub(crate) iopl_emul: u8,

    /// Thread-group leader (Linux thread_group_leader): created without
    /// CLONE_THREAD, or the thread whose exec ended the others
    /// (de_thread). Only leaders are waited for; a leader keeps its
    /// SignalStruct as a zombie, for the group's exit status.
    leader: bool,

    /// Its children (Linux children; their `sibling` links): the thread
    /// group leaders it created, one strong reference each, until reaped
    /// or reparented (under TASKLIST)
    children: crate::util::list::ArcList<Sibling>,

    /// On its real parent's `children` (a group leader; Linux: only
    /// leaders are)
    in_children: bool,

    /// Message for PTRACE_GETEVENTMSG (child PID, exec old TID, exit code, etc.)
    ptrace_message: u64,

    /// Ptrace options (PTRACE_O_TRACESYSGOOD, etc.)
    ptrace_options: u32,

    /// Credentials snapshotted when the tracer attached (Linux
    /// `task->ptracer_cred`: `current_cred()` of the caller in
    /// PTRACE_ATTACH/SEIZE and of the tracee in PTRACE_TRACEME, inherited
    /// on fork-ptrace, cleared by `ptrace_unlink`; prevents CVE-2019-13272)
    pub(crate) ptracer_cred: Option<Arc<Cred>>,
}

impl TaskInner {
    /// A live task on page table `pgd`: a leader with no exit signal,
    /// nothing shared, not traced; each creation path sets the rest
    /// (struct update)
    pub fn new(pgd: u64) -> Self {
        Self {
            pids_linked: false,
            user_ns: None,
            exit_signal: crate::signal::ExitSignal::NONE,
            parent_exec_id: 0,
            pdeath_signal: None,
            exit_state: ExitState::Alive,
            pgd,
            clear_child_tid: 0,
            set_child_tid: 0,
            sysvsem: None,
            robust_list: 0,
            prctl: PrctlState::default(),
            personality: 0,
            seccomp_filter: None,
            iopl_emul: 0,
            leader: true,
            children: crate::util::list::ArcList::new(),
            in_children: false,
            ptrace_message: 0,
            ptrace_options: 0,
            ptracer_cred: None,
        }
    }

    /// It is its thread group's leader
    pub fn leader(&self) -> bool {
        self.leader
    }

    /// Its exit state
    pub fn exit_state(&self) -> ExitState {
        self.exit_state
    }

    /// Whether the task is a zombie
    pub fn is_zombie(&self) -> bool {
        self.exit_state.is_zombie()
    }

    /// Its exit status, once a zombie
    pub fn exit_code(&self) -> i32 {
        self.exit_state.exit_code()
    }

    /// The signal its exit sends its parent
    pub fn exit_signal(&self) -> crate::signal::ExitSignal {
        self.exit_signal
    }

    /// Its parent's exec count when it was made
    pub fn parent_exec_id(&self) -> u64 {
        self.parent_exec_id
    }

    /// Its no_new_privs bit
    pub fn no_new_privs(&self) -> bool {
        self.prctl.no_new_privs
    }

    /// Set its no_new_privs bit (never cleared)
    pub fn set_no_new_privs(&mut self) {
        self.prctl.no_new_privs = true;
    }

    /// Its seccomp filter chain's head
    pub fn seccomp_filter(&self) -> Option<&Arc<SeccompFilter>> {
        self.seccomp_filter.as_ref()
    }

    /// Install seccomp filter chain head `f`
    pub fn set_seccomp_filter(&mut self, f: Arc<SeccompFilter>) {
        self.seccomp_filter = Some(f);
    }

    /// Detach its seccomp filter chain
    pub fn take_seccomp_filter(&mut self) -> Option<Arc<SeccompFilter>> {
        self.seccomp_filter.take()
    }

    /// Its SysV semaphore undo list
    pub fn sysvsem(&self) -> Option<&Arc<SemUndoList>> {
        self.sysvsem.as_ref()
    }

    /// Install SysV semaphore undo list `u`
    pub fn set_sysvsem(&mut self, u: Arc<SemUndoList>) {
        self.sysvsem = Some(u);
    }

    /// Detach its SysV semaphore undo list
    pub fn take_sysvsem(&mut self) -> Option<Arc<SemUndoList>> {
        self.sysvsem.take()
    }
}

/// Data owned by the TASKLIST lock: reached through a borrow of the
/// locked table
pub type TableCell<T> = crate::sync::LockedBy<T, crate::task::tasklist::GlobalTaskTable>;

/// The adapter of `Task.sibling` (children lists)
pub struct Sibling;

// SAFETY: offset_of! gives `sibling`'s place in the task
unsafe impl crate::util::list::Adapter for Sibling {
    type Item = Task;
    fn link(t: &Task) -> &crate::util::list::Link {
        &t.sibling
    }
    unsafe fn item(l: *const crate::util::list::Link) -> *const Task {
        // SAFETY: `l` is the `sibling` of a live task
        unsafe {
            l.cast::<u8>()
                .sub(core::mem::offset_of!(Task, sibling))
                .cast::<Task>()
        }
    }
}

// The adapter of `Task.thread_node` (thread groups), marked in
// `thread_owner`
crate::owned_adapter!(pub ThreadNode, Task, thread_node, thread_owner);

/// The ids a new task starts with
pub struct TaskIds {
    pub pid: Pid,
    pub seccomp_mode: u8,
    /// Its struct pid (None for the idle tasks)
    pub thread_pid: Option<Arc<pid::Pid>>,
}

/// An owner field (Linux current->mm, ->files): the owning task reads it
/// without a lock; others read it under the task's `alloc_lock`; it
/// changes only under `alloc_lock`, by the owner or before the task
/// first runs (`io_context`: by anyone, so read under the lock only)
pub struct OwnCell<T>(UnsafeCell<T>);

// SAFETY: see the access rules above (enforced by `Task`'s unsafe API)
unsafe impl<T: Send> Sync for OwnCell<T> {}

impl<T> OwnCell<T> {
    pub const fn new(v: T) -> Self {
        Self(UnsafeCell::new(v))
    }

    /// The field, writable, through exclusive access to the task (not
    /// shared yet: its creator filling it in)
    fn get_mut(&mut self) -> &mut T {
        self.0.get_mut()
    }

    /// # Safety
    /// The caller owns the task, or holds its `alloc_lock`.
    unsafe fn get(&self) -> &T {
        // SAFETY: no writer runs meanwhile: writers are the owner (not
        // reading now, or this is it) under `alloc_lock`
        unsafe { &*self.0.get() }
    }

    /// # Safety
    /// The task's `alloc_lock` is held, and the caller owns the task or
    /// it has not run yet; no reference from `get` is live.
    unsafe fn replace(&self, v: T) -> T {
        // SAFETY: see above
        unsafe { core::mem::replace(&mut *self.0.get(), v) }
    }
}

/// The credentials of the boot task (no allocation)
static INIT_CRED: Cred = Cred::root();

/// A task's credentials pointer (Linux task->real_cred / cred, `__rcu`):
/// an `Arc<Cred>` turned raw, or the boot task's static `INIT_CRED`.
/// Only the task itself replaces it (or its creator before it first
/// runs: Linux commit_creds' rcu_assign_pointer), publishing with
/// Release; the replaced reference is dropped a grace period later
/// (`put_rcu`, Linux put_cred_rcu), so a reader under an RCU read
/// guard (Linux __task_cred) or the task itself (current_cred) reads
/// a live set.
///
/// # Invariants
/// The pointer is `INIT_CRED` or an `Arc::into_raw` whose count the
/// cell holds; a replaced one is handed to `put_rcu`, never dropped at
/// once.
struct TaskCred(AtomicPtr<Cred>);

impl TaskCred {
    fn new(c: Arc<Cred>) -> Self {
        Self(AtomicPtr::new(Arc::into_raw(c).cast_mut()))
    }

    const fn boot() -> Self {
        Self(AtomicPtr::new((&raw const INIT_CRED).cast_mut()))
    }

    fn is_static(p: *const Cred) -> bool {
        core::ptr::eq(p, &raw const INIT_CRED)
    }

    /// The credentials, valid while `g` is held (Linux __task_cred:
    /// rcu_dereference)
    fn read<'a>(&'a self, _g: &'a crate::sync::rcu::RcuReadGuard) -> &'a Cred {
        // SAFETY: a version published here stays allocated a grace
        // period after it is replaced (type invariant: put_rcu), so
        // until `_g` drops; the cell itself (borrowed for 'a) holds the
        // current one
        unsafe { &*self.0.load(Ordering::Acquire) }
    }

    /// The credentials, read by the task itself (Linux current_cred:
    /// rcu_dereference_protected, no reader lock)
    ///
    /// # Safety
    /// The caller is the task itself (the only writer), and drops the
    /// borrow before it replaces them.
    unsafe fn own(&self) -> &Cred {
        // SAFETY: no one else replaces the version loaded (see above)
        unsafe { &*self.0.load(Ordering::Relaxed) }
    }

    /// A reference to the credentials (Linux get_task_cred)
    fn arc(&self) -> Arc<Cred> {
        let g = crate::sync::rcu::read_lock();
        let p = core::ptr::from_ref(self.read(&g));
        if Self::is_static(p) {
            // The boot task's static set: no caller can fail here
            return arc_nofail(INIT_CRED.clone());
        }
        // SAFETY: `p` came from Arc::into_raw and is live under `g`
        // with a count held (the cell's, or one put_rcu drops after
        // `g`), so the count is nonzero
        unsafe {
            Arc::increment_strong_count(p);
            Arc::from_raw(p)
        }
    }

    /// Publish `new` (Linux commit_creds' rcu_assign_pointer); the old
    /// reference goes through `put_rcu`
    ///
    /// # Safety
    /// The caller is the task itself, or the task has not run yet.
    unsafe fn replace(&self, new: Arc<Cred>) {
        let old = self.0.swap(Arc::into_raw(new).cast_mut(), Ordering::AcqRel);
        if Self::is_static(old) {
            return;
        }
        // SAFETY: from Arc::into_raw, the cell's count (invariant)
        let old = unsafe { Arc::from_raw(old) };
        // At the start of boot no other CPU runs a reader
        if crate::sync::rcu::can_queue() {
            crate::sync::rcu::put_rcu(old);
        }
    }
}

impl Drop for TaskCred {
    fn drop(&mut self) {
        let p = *self.0.get_mut();
        if !Self::is_static(p) {
            // SAFETY: the task's own count
            drop(unsafe { Arc::from_raw(p) });
        }
    }
}

/// A task's override credentials: an `Arc<Cred>` turned raw, or null
/// (Linux task->cred while override_creds is in force). Only the task
/// itself touches it, so the atomic is for the type only.
struct CredOverride(AtomicPtr<Cred>);

impl CredOverride {
    const fn none() -> Self {
        Self(AtomicPtr::new(core::ptr::null_mut()))
    }

    /// Install `p` (from `Arc::into_raw`, or null): the one in force
    /// before, its count passed to the caller
    fn swap(&self, p: *mut Cred) -> *mut Cred {
        self.0.swap(p, Ordering::Relaxed)
    }

    /// The override in force, borrowed
    ///
    /// # Safety
    /// The caller is the task itself, and drops the borrow before it
    /// reverts or replaces the override.
    unsafe fn get(&self) -> Option<&Cred> {
        // SAFETY: from Arc::into_raw, holding the cell's count, which
        // only this task (the caller) gives up (see above)
        unsafe { self.0.load(Ordering::Relaxed).as_ref() }
    }

    /// # Safety
    /// The caller is the task itself.
    unsafe fn arc(&self) -> Option<Arc<Cred>> {
        let p = self.0.load(Ordering::Relaxed);
        if p.is_null() {
            return None;
        }
        // SAFETY: `p` came from Arc::into_raw and holds the cell's
        // count; only this task (the caller) could replace it
        unsafe {
            Arc::increment_strong_count(p);
            Some(Arc::from_raw(p))
        }
    }
}

impl Drop for CredOverride {
    fn drop(&mut self) {
        let p = *self.0.get_mut();
        if !p.is_null() {
            // SAFETY: the cell's count (an override guard was forgotten)
            drop(unsafe { Arc::from_raw(p) });
        }
    }
}

/// The current task's override credentials in force (Linux
/// override_creds): reverted to those before when dropped
/// (revert_creds). A forgotten guard leaves them in force.
#[must_use]
pub struct CredGuard {
    /// The override before, with its count (null: none)
    old: *mut Cred,
}

/// Run the current task's own checks with `c` until the guard drops
/// (Linux override_creds); its objective credentials, which others see,
/// stay as they are. Guards nest; the boot task keeps its static root
/// credentials.
pub fn override_creds(c: Arc<Cred>) -> CredGuard {
    let me = percpu::current();
    CredGuard {
        old: me.cred_override.swap(Arc::into_raw(c).cast_mut()),
    }
}

impl Drop for CredGuard {
    fn drop(&mut self) {
        let me = percpu::current();
        let p = me.cred_override.swap(self.old);
        if !p.is_null() {
            // SAFETY: the count `override_creds` installed with it
            drop(unsafe { Arc::from_raw(p) });
        }
    }
}

/// The initial `alloc_lock` fields of a new task (the resources are
/// attached after it joins the table, before it first runs)
pub struct TaskAlloc {
    pub comm: [u8; 16],
    pub mempolicy: crate::mm::mempolicy::TaskMempolicy,
}

impl TaskAlloc {
    /// Named `name` (truncated to 15 bytes), default memory policy
    pub fn named(name: &[u8]) -> Self {
        let mut comm = [0u8; 16];
        let n = name.len().min(15);
        comm[..n].copy_from_slice(&name[..n]);
        Self {
            comm,
            mempolicy: crate::mm::mempolicy::TaskMempolicy::new(),
        }
    }
}

/// A task's `alloc_lock` held (Linux task_lock(p)): its `alloc_lock`
/// fields readable, and writable under the owner rule ([`OwnCell`])
pub struct TaskLock<'a> {
    task: &'a Task,
    _g: crate::sync::spin::MutexGuard<'a, ()>,
}

impl TaskLock<'_> {
    /// The owner rule ([`OwnCell`]): only the task itself, or its creator
    /// before it first runs, replaces an owner field (one load and
    /// compare: a violation would free what the task is using)
    fn owner_check(&self) {
        let me = crate::task::percpu::current();
        assert!(
            me.is(self.task) || !self.task.started.load(Ordering::Acquire),
            "owner field of task {} changed by task {}",
            self.task.tid(),
            me.tid()
        );
    }

    /// Its address space
    pub fn mm(&self) -> Option<&crate::mm::MmRef> {
        // SAFETY: alloc_lock is held (the guard)
        unsafe { self.task.mm.get() }.as_ref()
    }

    /// Its descriptor table
    pub fn files(&self) -> Option<&Arc<fdtable::Files>> {
        // SAFETY: as above
        unsafe { self.task.files.get() }.as_ref()
    }

    /// Its filesystem context
    pub fn fs(&self) -> Option<&Arc<FsStruct>> {
        // SAFETY: as above
        unsafe { self.task.fs.get() }.as_ref()
    }

    /// Its namespaces
    pub fn nsproxy(&self) -> Option<&Arc<NsProxy>> {
        // SAFETY: as above
        unsafe { self.task.nsproxy.get() }.as_ref()
    }

    /// Its name (Linux get_task_comm)
    pub fn comm(&self) -> [u8; 16] {
        self.task.load_comm()
    }

    /// Its memory policy
    pub fn mempolicy(&self) -> crate::mm::mempolicy::TaskMempolicy {
        // SAFETY: as above
        unsafe { *self.task.mempolicy.get() }
    }

    /// Its I/O context
    pub fn io_context(&self) -> Option<&Arc<IoContext>> {
        // SAFETY: as above
        unsafe { self.task.io_context.get() }.as_ref()
    }

    /// Install an I/O context (anyone: ioprio_set), returning the old
    /// one for the caller to drop after unlocking
    pub fn set_io_context(&mut self, c: Option<Arc<IoContext>>) -> Option<Arc<IoContext>> {
        // SAFETY: alloc_lock is held; `io_context` is never read
        // without it
        unsafe { self.task.io_context.replace(c) }
    }

    /// Install an address space, returning the old one
    ///
    /// Panics unless the caller is the task itself or it has not run
    /// yet (the owner rule, [`OwnCell`])
    pub fn set_mm(&mut self, mm: Option<crate::mm::MmRef>) -> Option<crate::mm::MmRef> {
        self.owner_check();
        // SAFETY: alloc_lock is held (the guard), the owner rule checked
        unsafe { self.task.mm.replace(mm) }
    }

    /// Install a descriptor table, returning the old one
    ///
    /// Panics as [`TaskLock::set_mm`]
    pub fn set_files(&mut self, f: Option<Arc<fdtable::Files>>) -> Option<Arc<fdtable::Files>> {
        self.owner_check();
        // SAFETY: as above
        unsafe { self.task.files.replace(f) }
    }

    /// Install a filesystem context, returning the old one
    ///
    /// Panics as [`TaskLock::set_mm`]
    pub fn set_fs(&mut self, fs: Option<Arc<FsStruct>>) -> Option<Arc<FsStruct>> {
        self.owner_check();
        // SAFETY: as above
        unsafe { self.task.fs.replace(fs) }
    }

    /// Install namespaces, returning the old ones
    ///
    /// Panics as [`TaskLock::set_mm`]
    pub fn set_nsproxy(&mut self, ns: Option<Arc<NsProxy>>) -> Option<Arc<NsProxy>> {
        self.owner_check();
        // SAFETY: as above
        unsafe { self.task.nsproxy.replace(ns) }
    }

    /// Install a memory policy (Linux do_set_mempolicy)
    ///
    /// Panics as [`TaskLock::set_mm`]
    pub fn set_mempolicy(&mut self, p: crate::mm::mempolicy::TaskMempolicy) {
        self.owner_check();
        // SAFETY: as above
        unsafe { self.task.mempolicy.replace(p) };
    }

    /// Rename the task (Linux __set_task_comm): safe from any thread holding
    /// `task_lock` (e.g. same-thread-group `/proc/<pid>/comm` writes).
    pub fn set_comm(&mut self, comm: [u8; 16]) {
        self.task.store_comm(comm);
    }
}

impl Task {
    /// A task with its locked fields (not yet in the table). Always
    /// inline, for `kalloc::try_arc_with`: built straight in the task's
    /// block, never on a stack
    #[expect(clippy::too_many_arguments)]
    #[inline(always)]
    pub fn new(
        tid: Tid,
        ids: TaskIds,
        kind: TaskKind,
        kstack_top: u64,
        cpu: u32,
        cpus: &crate::util::cpumask::CpuSet,
        cred: Arc<Cred>,
        mm: Option<crate::mm::MmRef>,
        alloc: TaskAlloc,
        sig: TaskSignalState,
        inner: TaskInner,
    ) -> Self {
        let now = crate::time::monotonic_ns();
        let flags = match kind {
            TaskKind::KernelThread => pf::KTHREAD | pf::NO_SETAFFINITY,
            TaskKind::UserProcess => pf::FORKNOEXEC,
        };
        Self {
            tid: AtomicU64::new(tid),
            pid: ids.pid,
            pid_ns: ids.thread_pid.as_ref().map(|p| p.ns().clone()),
            kind,
            kstack_top,
            start_time: AtomicU64::new(now),
            flags: AtomicU32::new(flags),
            // No CPU's registers hold its user state (Linux copy_thread:
            // fpsimd_flush_task_state)
            thread_flags: AtomicU32::new(tif::FOREIGN_FPSTATE),
            exec_event: AtomicU64::new(0),
            cpu: AtomicU32::new(cpu),
            wake_cpu: AtomicU32::new(cpu),
            cpus_mask: crate::util::cpumask::CpuMask::from_set(cpus),
            pagefault_disabled: AtomicU32::new(0),
            fail_nth: AtomicU32::new(0),
            loginuid: AtomicU32::new(u32::MAX),
            plug: AtomicPtr::new(core::ptr::null_mut()),
            rx_cpu: AtomicU32::new(u32::MAX),
            se: sched::SchedEntity::new(0),
            started: AtomicBool::new(false),
            pi_lock: crate::sync::IrqSpinlock::new(()),
            tls: AtomicU64::new(0),
            gsbase: AtomicU64::new(0),
            thread: crate::arch::ThreadStruct::new(),
            seccomp_mode: AtomicU8::new(ids.seccomp_mode),
            sig: crate::sync::InstanceCell::new(sig),
            keyrings: crate::sync::spin::Mutex::new(crate::keys::keyring::TaskKeyrings::new()),
            kthread: crate::sync::spin::Mutex::new(None),
            cgroup: crate::sync::spin::Mutex::new(None),
            cg_node: crate::util::list::Link::new(),
            task_works: task_work::TaskWorks::new(),
            io_thread: spin::Once::new(),
            umh_done: spin::Once::new(),
            io_uring: spin::Once::new(),
            vfork_done: AtomicPtr::new(core::ptr::null_mut()),
            wake_q: AtomicPtr::new(core::ptr::null_mut()),
            cred: TaskCred::new(cred),
            cred_override: CredOverride::none(),
            alloc_lock: Mutex::new(()),
            mm: OwnCell::new(mm),
            files: OwnCell::new(None),
            fs: OwnCell::new(None),
            nsproxy: OwnCell::new(None),
            comm: Self::comm_words(alloc.comm),
            mempolicy: OwnCell::new(alloc.mempolicy),
            task_frag: crate::mm::page_frag::FragCell::new(),
            io_context: OwnCell::new(None),
            utime: AtomicU64::new(0),
            stime: AtomicU64::new(0),
            prev_cputime: cputime::PrevCputime::new(),
            cpu_next: [const { AtomicU64::new(crate::time::cpu_timer::NONE) }; 3],
            cpu_group: spin::Once::new(),
            nvcsw: AtomicU64::new(0),
            nivcsw: AtomicU64::new(0),
            min_flt: AtomicU64::new(0),
            nr_dirtied: AtomicU64::new(0),
            maj_flt: AtomicU64::new(0),
            tasks_link: crate::util::list::Link::new(),
            sibling: crate::util::list::Link::new(),
            thread_node: crate::util::list::Link::new(),
            thread_owner: crate::util::list::Owner::new(),
            pgrp_link: crate::util::rcuhlist::HNode::new(),
            session_link: crate::util::rcuhlist::HNode::new(),
            real_parent: crate::sync::rcu::RcuPtr::null(),
            ptracer: crate::sync::rcu::RcuPtr::null(),
            rcu: crate::sync::rcu::RcuHead::new(),
            sighand: crate::sync::rcu::RcuLockedArc::none(),
            thread_pid: crate::sync::rcu::RcuLockedArc::new(ids.thread_pid),
            ptrace: AtomicU32::new(0),
            inner: TableCell::new(Some(inner)),
            lockdep_sleep: crate::sync::lockdep::SleepStack::new(),
        }
    }

    /// The boot task (Linux init_task): current on every CPU until its
    /// first switch, root, never in the task table
    pub const fn boot(kstack_top: u64) -> Self {
        Self {
            tid: AtomicU64::new(0),
            pid: 0,
            pid_ns: None,
            kind: TaskKind::KernelThread,
            kstack_top,
            start_time: AtomicU64::new(0),
            flags: AtomicU32::new(pf::KTHREAD | pf::NO_SETAFFINITY),
            // Its registers hold no user state (Linux init_task:
            // _TIF_FOREIGN_FPSTATE)
            thread_flags: AtomicU32::new(tif::FOREIGN_FPSTATE),
            exec_event: AtomicU64::new(0),
            cpu: AtomicU32::new(0),
            wake_cpu: AtomicU32::new(0),
            cpus_mask: crate::util::cpumask::CpuMask::new(),
            pagefault_disabled: AtomicU32::new(0),
            fail_nth: AtomicU32::new(0),
            loginuid: AtomicU32::new(u32::MAX),
            plug: AtomicPtr::new(core::ptr::null_mut()),
            rx_cpu: AtomicU32::new(u32::MAX),
            se: sched::SchedEntity::new(0),
            started: AtomicBool::new(true),
            pi_lock: crate::sync::IrqSpinlock::new(()),
            tls: AtomicU64::new(0),
            gsbase: AtomicU64::new(0),
            thread: crate::arch::ThreadStruct::new(),
            seccomp_mode: AtomicU8::new(0),
            sig: crate::sync::InstanceCell::new(TaskSignalState::boot()),
            keyrings: crate::sync::spin::Mutex::new(crate::keys::keyring::TaskKeyrings::new()),
            kthread: crate::sync::spin::Mutex::new(None),
            cgroup: crate::sync::spin::Mutex::new(None),
            cg_node: crate::util::list::Link::new(),
            task_works: task_work::TaskWorks::new(),
            io_thread: spin::Once::new(),
            umh_done: spin::Once::new(),
            io_uring: spin::Once::new(),
            vfork_done: AtomicPtr::new(core::ptr::null_mut()),
            wake_q: AtomicPtr::new(core::ptr::null_mut()),
            cred: TaskCred::boot(),
            cred_override: CredOverride::none(),
            alloc_lock: Mutex::new(()),
            mm: OwnCell::new(None),
            files: OwnCell::new(None),
            fs: OwnCell::new(None),
            nsproxy: OwnCell::new(None),
            comm: Self::comm_words(*b"swapper\0\0\0\0\0\0\0\0\0"),
            mempolicy: OwnCell::new(crate::mm::mempolicy::TaskMempolicy::new()),
            task_frag: crate::mm::page_frag::FragCell::new(),
            io_context: OwnCell::new(None),
            utime: AtomicU64::new(0),
            stime: AtomicU64::new(0),
            prev_cputime: cputime::PrevCputime::new(),
            cpu_next: [const { AtomicU64::new(crate::time::cpu_timer::NONE) }; 3],
            cpu_group: spin::Once::new(),
            nvcsw: AtomicU64::new(0),
            nivcsw: AtomicU64::new(0),
            min_flt: AtomicU64::new(0),
            nr_dirtied: AtomicU64::new(0),
            maj_flt: AtomicU64::new(0),
            tasks_link: crate::util::list::Link::new(),
            sibling: crate::util::list::Link::new(),
            thread_node: crate::util::list::Link::new(),
            thread_owner: crate::util::list::Owner::new(),
            pgrp_link: crate::util::rcuhlist::HNode::new(),
            session_link: crate::util::rcuhlist::HNode::new(),
            real_parent: crate::sync::rcu::RcuPtr::null(),
            ptracer: crate::sync::rcu::RcuPtr::null(),
            rcu: crate::sync::rcu::RcuHead::new(),
            sighand: crate::sync::rcu::RcuLockedArc::none(),
            thread_pid: crate::sync::rcu::RcuLockedArc::none(),
            ptrace: AtomicU32::new(0),
            inner: TableCell::new(None),
            lockdep_sleep: crate::sync::lockdep::SleepStack::new(),
        }
    }

    /// Thread ID (Linux task_pid_nr)
    #[inline]
    pub fn tid(&self) -> Tid {
        self.tid.load(Ordering::Relaxed)
    }

    /// The pid namespace it was created in (Linux task_active_pid_ns)
    #[inline]
    pub fn pid_ns(&self) -> &crate::ns::PidNamespace {
        self.pid_ns.as_deref().unwrap_or(&crate::ns::INIT_PID_NS)
    }

    /// Still in the task list, not yet reaped (Linux pid_alive): read
    /// with no lock, so only a hint once it returns unless TASKLIST is
    /// held
    pub fn pid_alive(&self) -> bool {
        self.tasks_link.is_listed()
    }

    /// Its real parent, none once it has left the task list (Linux
    /// pid_alive(p) ? rcu_dereference(p->real_parent)); no reference
    /// taken: the parent stays allocated while `g` is held
    pub fn parent<'a>(&'a self, g: &'a crate::sync::rcu::RcuReadGuard) -> Option<&'a Task> {
        let _ = g;
        if !self.tasks_link.is_listed() {
            return None;
        }
        // SAFETY: it was listed within `g`'s section, so its parent at
        // any later point was listed then too (type invariant: set only
        // to a listed task while it is listed, never changed once it
        // leaves) and leaves memory no sooner than a grace period after
        // it leaves the list, which `g` keeps from ending for 'a
        unsafe { self.real_parent.get() }
    }

    /// Its real parent, TASKLIST held (Linux real_parent under
    /// tasklist_lock); none once it has left the task list
    pub fn parent_locked<'a>(&'a self, table: &'a tasklist::GlobalTaskTable) -> Option<&'a Task> {
        let _ = table;
        if !self.tasks_link.is_listed() {
            return None;
        }
        // SAFETY: listed, and `table` borrowed for 'a keeps it so: its
        // parent is listed for 'a too (type invariant), held by the
        // list's reference
        unsafe { self.real_parent.get() }
    }

    /// Its real parent becomes `p` (TASKLIST held for writing: Linux
    /// rcu_assign_pointer(real_parent) under tasklist_lock); `p` is
    /// listed (the type invariant)
    pub fn set_parent(&self, p: Option<&Task>, table: &mut tasklist::GlobalTaskTable) {
        let _ = table;
        debug_assert!(p.is_none_or(|p| p.tasks_link.is_listed()));
        // INVARIANT: `p` is listed (the callers'), under the write lock
        self.real_parent
            .set(p.map_or(core::ptr::null(), core::ptr::from_ref));
    }

    /// Its real parent's address, to compare only
    pub fn parent_ptr(&self) -> *const Task {
        self.real_parent.as_ptr()
    }

    /// Its tracer, none if it is not traced or has left the task list
    /// (Linux pid_alive(p) ? ptrace_parent(p), under rcu_read_lock); no
    /// reference taken: the tracer stays allocated while `g` is held
    pub fn tracer<'a>(&'a self, g: &'a crate::sync::rcu::RcuReadGuard) -> Option<&'a Task> {
        let _ = g;
        if !self.tasks_link.is_listed() {
            return None;
        }
        // SAFETY: it was listed within `g`'s section, so its tracer at
        // any later point was listed then too (type invariant: set only
        // to a listed task while it is listed, cleared before that task
        // leaves the list, never set once it leaves) and leaves memory
        // no sooner than a grace period after it leaves the list, which
        // `g` keeps from ending for 'a
        unsafe { self.ptracer.get() }
    }

    /// Its tracer, TASKLIST held (Linux task->parent of a ptraced task
    /// under tasklist_lock); none if not traced or no longer listed
    pub fn tracer_locked<'a>(&'a self, table: &'a tasklist::GlobalTaskTable) -> Option<&'a Task> {
        let _ = table;
        if !self.tasks_link.is_listed() {
            return None;
        }
        // SAFETY: listed, and `table` borrowed for 'a keeps it so and
        // keeps its tracer listed for 'a too (type invariant), held by
        // the list's reference
        unsafe { self.ptracer.get() }
    }

    /// Its tracer's address, to compare only (null: not traced)
    pub fn tracer_ptr(&self) -> *const Task {
        self.ptracer.as_ptr()
    }

    /// Its process as `ns` numbers it, 0 if not visible there or once
    /// its group is released (Linux task_tgid_nr_ns:
    /// pid_nr_ns(rcu_dereference(signal->pids[PIDTYPE_TGID]))), under
    /// `g`. A kernel thread (no signal struct) is numbered only in the
    /// root namespace.
    pub fn tgid_nr_ns(
        &self,
        ns: &crate::ns::PidNamespace,
        g: &crate::sync::rcu::RcuReadGuard,
    ) -> u32 {
        match self.cpu_group() {
            Some(s) => s.leader_pid.read(g).map_or(0, |p| p.nr_ns(ns)),
            // A root number, a u32 (pid_max)
            None if ns.level == 0 => self.pid as u32,
            None => 0,
        }
    }

    /// Its thread as `ns` numbers it, 0 if not visible there or once it
    /// has left the task list (Linux task_pid_nr_ns), under `g`
    pub fn pid_nr_ns(
        &self,
        ns: &crate::ns::PidNamespace,
        g: &crate::sync::rcu::RcuReadGuard,
    ) -> u32 {
        self.thread_pid.read(g).map_or(0, |p| p.nr_ns(ns))
    }

    /// Its process group (root number), 0 for none (Linux
    /// pid_nr(task_pgrp)), under `g`
    pub fn pgid(&self, g: &crate::sync::rcu::RcuReadGuard) -> Pid {
        self.pgrp_rcu(g).map_or(0, |p| Pid::from(p.nr()))
    }

    /// Its session (root number), 0 for none (Linux
    /// pid_nr(task_session)), under `g`
    pub fn sid(&self, g: &crate::sync::rcu::RcuReadGuard) -> Pid {
        self.session_rcu(g).map_or(0, |p| Pid::from(p.nr()))
    }

    /// Its process group (Linux task_pgrp: signal->pids[PIDTYPE_PGID]),
    /// under `g`; none for a kernel thread and once its group is
    /// released
    pub fn pgrp_rcu<'g>(&'g self, g: &'g crate::sync::rcu::RcuReadGuard) -> Option<&'g pid::Pid> {
        self.cpu_group()?.pgrp.read(g)
    }

    /// Its session (Linux task_session: signal->pids[PIDTYPE_SID]),
    /// under `g`; likewise
    pub fn session_rcu<'g>(
        &'g self,
        g: &'g crate::sync::rcu::RcuReadGuard,
    ) -> Option<&'g pid::Pid> {
        self.cpu_group()?.session.read(g)
    }

    /// Its pid namespace, a counted reference (Linux
    /// get_pid_ns(task_active_pid_ns(p)))
    pub fn get_pid_ns(&self) -> Arc<crate::ns::PidNamespace> {
        self.pid_ns
            .clone()
            .unwrap_or_else(|| crate::ns::INIT_PID_NS.clone())
    }

    /// Take over thread ID `tid` (exec's exchange_tids, TASKLIST and
    /// the run-queue entry re-keyed by the caller)
    pub fn set_tid(&self, tid: Tid) {
        self.tid.store(tid, Ordering::Relaxed);
    }

    /// The locked fields (see [`TableCell`]); None for the boot task
    pub fn inner(&self) -> &TableCell<Option<TaskInner>> {
        &self.inner
    }

    /// Seccomp mode (syscall entry)
    pub fn seccomp_mode(&self) -> u8 {
        self.seccomp_mode.load(Ordering::Relaxed)
    }

    /// The task's credentials, valid while `g` is held (Linux
    /// __task_cred under rcu_read_lock)
    pub fn cred_rcu<'a>(&'a self, g: &'a crate::sync::rcu::RcuReadGuard) -> &'a Cred {
        self.cred.read(g)
    }

    /// The task's credentials, copied (under an RCU read guard)
    pub fn cred(&self) -> Cred {
        self.cred_rcu(&crate::sync::rcu::read_lock()).clone()
    }

    /// A reference to its real uid's counters (Linux task_ucounts)
    pub fn ucounts(&self) -> UcountsRef {
        self.cred_rcu(&crate::sync::rcu::read_lock())
            .ucounts
            .clone()
    }

    /// A reference to the task's credentials (Linux get_task_cred)
    pub fn cred_arc(&self) -> Arc<Cred> {
        self.cred.arc()
    }

    /// The credentials its own checks use: an override in force, else
    /// its credentials (Linux current_cred vs real_cred)
    ///
    /// # Safety
    /// The caller is the task itself.
    pub unsafe fn subj_cred_arc(&self) -> Arc<Cred> {
        // SAFETY: the task itself (see above)
        match unsafe { self.cred_override.arc() } {
            Some(c) => c,
            None => self.cred.arc(),
        }
    }

    /// As [`Task::subj_cred_arc`], borrowed (Linux current_cred: no
    /// reference taken)
    ///
    /// # Safety
    /// The caller is the task itself, and drops the borrow before it
    /// changes its credentials or their override (commit_creds,
    /// override_creds, revert_creds).
    pub unsafe fn subj_cred_ref(&self) -> &Cred {
        // SAFETY: the task itself, which keeps both as they are while
        // borrowed (the caller's contract)
        unsafe { self.cred_override.get().unwrap_or_else(|| self.cred.own()) }
    }

    /// As [`Task::subj_cred_arc`], copied
    ///
    /// # Safety
    /// As [`Task::subj_cred_arc`].
    pub unsafe fn subj_cred(&self) -> Cred {
        // SAFETY: the task itself (see above)
        match unsafe { self.cred_override.arc() } {
            Some(c) => (*c).clone(),
            // SAFETY: the task itself, borrowed only for the copy
            None => unsafe { self.cred.own() }.clone(),
        }
    }

    /// Take its `alloc_lock` (Linux task_lock(p))
    pub fn task_lock(&self) -> TaskLock<'_> {
        TaskLock {
            task: self,
            _g: self.alloc_lock.lock(),
        }
    }

    /// Install new credentials (Linux commit_creds' rcu_assign_pointer):
    /// the old reference is dropped a grace period later (put_cred_rcu)
    ///
    /// # Safety
    /// The caller is the task itself, or the task has not run yet.
    pub unsafe fn set_cred(&self, new: Arc<Cred>) {
        // SAFETY: see above
        unsafe { self.cred.replace(new) }
    }

    /// The address space, lock-free
    ///
    /// # Safety
    /// The caller is the task itself, or it is not running (the
    /// context switch): only the task itself changes it.
    pub unsafe fn mm(&self) -> &Option<crate::mm::MmRef> {
        // SAFETY: see above
        unsafe { self.mm.get() }
    }

    /// The descriptor table, lock-free
    ///
    /// # Safety
    /// The caller is the task itself.
    pub unsafe fn files(&self) -> &Option<Arc<fdtable::Files>> {
        // SAFETY: see above
        unsafe { self.files.get() }
    }

    /// The filesystem context, lock-free
    ///
    /// # Safety
    /// As [`Task::files`].
    pub unsafe fn fs(&self) -> &Option<Arc<FsStruct>> {
        // SAFETY: see above
        unsafe { self.fs.get() }
    }

    /// The namespaces, lock-free
    ///
    /// # Safety
    /// As [`Task::files`].
    pub unsafe fn nsproxy(&self) -> &Option<Arc<NsProxy>> {
        // SAFETY: see above
        unsafe { self.nsproxy.get() }
    }

    const fn comm_words(c: [u8; 16]) -> [AtomicU64; 2] {
        let lo = u64::from_ne_bytes([c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7]]);
        let hi = u64::from_ne_bytes([c[8], c[9], c[10], c[11], c[12], c[13], c[14], c[15]]);
        [AtomicU64::new(lo), AtomicU64::new(hi)]
    }

    fn load_comm(&self) -> [u8; 16] {
        let lo = self.comm[0].load(Ordering::Relaxed).to_ne_bytes();
        let hi = self.comm[1].load(Ordering::Relaxed).to_ne_bytes();
        let mut out = [0u8; 16];
        out[..8].copy_from_slice(&lo);
        out[8..].copy_from_slice(&hi);
        out
    }

    fn store_comm(&self, c: [u8; 16]) {
        let lo = u64::from_ne_bytes([c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7]]);
        let hi = u64::from_ne_bytes([c[8], c[9], c[10], c[11], c[12], c[13], c[14], c[15]]);
        self.comm[0].store(lo, Ordering::Relaxed);
        self.comm[1].store(hi, Ordering::Relaxed);
    }

    /// The name, lock-free
    ///
    /// # Safety
    /// Retained as `unsafe` for signature compatibility with peer lock-free
    /// accessors; reads atomic words and is race-free.
    pub unsafe fn comm(&self) -> [u8; 16] {
        self.load_comm()
    }

    /// Linux PF_* flags
    pub fn flags(&self) -> u32 {
        self.flags.load(Ordering::Acquire)
    }

    /// Linux PF_* test
    pub fn has_flag(&self, f: u32) -> bool {
        self.flags.load(Ordering::Acquire) & f != 0
    }

    /// Set PF_* bits: the task's own flags, which only it writes
    /// (Linux current->flags |= PF_*), a load and a store; Release for
    /// the readers that test them from other tasks (PF_EXITING)
    pub fn set_flag(&self, f: u32) {
        crate::sync::Sole::sole_or(&self.flags, f, Ordering::Release);
    }

    /// Clear PF_* bits (as [`set_flag`](Self::set_flag))
    pub fn clear_flag(&self, f: u32) {
        crate::sync::Sole::sole_clear(&self.flags, f, Ordering::Release);
    }

    /// The task's CPU (its run queue)
    pub fn cpu(&self) -> u32 {
        self.cpu.load(Ordering::Acquire)
    }

    /// TIF_SIGPENDING (fast check before sleeping and at syscall return)
    pub fn sigpending(&self) -> bool {
        self.thread_flags.load(Ordering::Acquire) & tif::SIGPENDING != 0
    }

    pub fn set_sigpending(&self, on: bool) {
        if on {
            self.set_tif(tif::SIGPENDING);
        } else {
            self.clear_tif(tif::SIGPENDING);
        }
    }

    /// Set Linux TIF_* flags `f` (anyone: the tick, an IPI, a signal)
    pub fn set_tif(&self, f: u32) {
        self.thread_flags.fetch_or(f, Ordering::Release);
    }

    /// Any of TIF_* flags `f` is set
    pub fn has_tif(&self, f: u32) -> bool {
        self.thread_flags.load(Ordering::Acquire) & f != 0
    }

    /// Clear TIF_* flags `f`
    pub fn clear_tif(&self, f: u32) {
        self.thread_flags.fetch_and(!f, Ordering::Release);
    }

    /// Clear TIF_* flags `f`; whether any of them was set
    pub fn test_and_clear_tif(&self, f: u32) -> bool {
        self.thread_flags.fetch_and(!f, Ordering::AcqRel) & f != 0
    }

    /// Its ptrace flags, a racy read (Linux READ_ONCE(task->ptrace));
    /// 0: not traced
    pub fn ptrace(&self) -> u32 {
        self.ptrace.load(Ordering::Relaxed)
    }

    /// Its thread group's SignalStruct (none for kernel threads)
    pub fn cpu_group(&self) -> Option<&Arc<crate::signal::SignalStruct>> {
        self.cpu_group.get()
    }

    /// Record the thread group's SignalStruct (once, when assigned)
    pub fn set_cpu_group(&self, s: &Arc<crate::signal::SignalStruct>) {
        self.cpu_group.call_once(|| s.clone());
    }

    /// Start time (monotonic ns)
    pub fn start_time(&self) -> u64 {
        self.start_time.load(Ordering::Relaxed)
    }
}

// =============================================================================
// Linux capability system (full implementation)
// =============================================================================

/// Kernel capability set (64-bit bitmask)
///
/// Mirrors Linux's `kernel_cap_t` - a single 64-bit value that can hold
/// all 41 Linux capabilities (CAP_CHOWN=0 through CAP_CHECKPOINT_RESTORE=40).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(transparent)]
pub struct KernelCap(pub u64);

// POSIX-draft capabilities (0-7)
/// Override chown restrictions
pub const CAP_CHOWN: u32 = 0;
/// Override DAC access restrictions
pub const CAP_DAC_OVERRIDE: u32 = 1;
/// Override DAC read/search restrictions
pub const CAP_DAC_READ_SEARCH: u32 = 2;
/// Override file ownership checks
pub const CAP_FOWNER: u32 = 3;
/// Override setuid/setgid bits
pub const CAP_FSETID: u32 = 4;
/// Override signal sending restrictions
pub const CAP_KILL: u32 = 5;
/// Allow setgid manipulation
pub const CAP_SETGID: u32 = 6;
/// Allow setuid manipulation
pub const CAP_SETUID: u32 = 7;

// Linux-specific capabilities (8-40)
/// Transfer/remove capabilities
pub const CAP_SETPCAP: u32 = 8;
/// Modify S_IMMUTABLE and S_APPEND attributes
pub const CAP_LINUX_IMMUTABLE: u32 = 9;
/// Bind to ports below 1024
pub const CAP_NET_BIND_SERVICE: u32 = 10;
/// Allow broadcasting/multicasting
pub const CAP_NET_BROADCAST: u32 = 11;
/// Allow network administration
pub const CAP_NET_ADMIN: u32 = 12;
/// Allow raw sockets
pub const CAP_NET_RAW: u32 = 13;
/// Lock memory (mlock, mlockall, etc.)
pub const CAP_IPC_LOCK: u32 = 14;
/// Override IPC ownership checks
pub const CAP_IPC_OWNER: u32 = 15;
/// Insert/remove kernel modules
pub const CAP_SYS_MODULE: u32 = 16;
/// Allow raw I/O access
pub const CAP_SYS_RAWIO: u32 = 17;
/// Use chroot()
pub const CAP_SYS_CHROOT: u32 = 18;
/// Allow ptrace of any process
pub const CAP_SYS_PTRACE: u32 = 19;
/// Configure process accounting
pub const CAP_SYS_PACCT: u32 = 20;
/// System administration capabilities
pub const CAP_SYS_ADMIN: u32 = 21;
/// Use reboot()
pub const CAP_SYS_BOOT: u32 = 22;
/// Raise process nice value, set real-time priorities
pub const CAP_SYS_NICE: u32 = 23;
/// Override resource limits
pub const CAP_SYS_RESOURCE: u32 = 24;
/// Manipulate system clock
pub const CAP_SYS_TIME: u32 = 25;
/// Configure TTY devices
pub const CAP_SYS_TTY_CONFIG: u32 = 26;
/// Privileged mknod operations
pub const CAP_MKNOD: u32 = 27;
/// Take file leases
pub const CAP_LEASE: u32 = 28;
/// Write to audit log
pub const CAP_AUDIT_WRITE: u32 = 29;
/// Configure audit
pub const CAP_AUDIT_CONTROL: u32 = 30;
/// Set file capabilities
pub const CAP_SETFCAP: u32 = 31;
/// Override MAC access
pub const CAP_MAC_OVERRIDE: u32 = 32;
/// Configure MAC
pub const CAP_MAC_ADMIN: u32 = 33;
/// Configure syslog
pub const CAP_SYSLOG: u32 = 34;
/// Trigger wake alarms
pub const CAP_WAKE_ALARM: u32 = 35;
/// Prevent system suspend
pub const CAP_BLOCK_SUSPEND: u32 = 36;
/// Read audit log
pub const CAP_AUDIT_READ: u32 = 37;
/// Performance monitoring
pub const CAP_PERFMON: u32 = 38;
/// BPF operations
pub const CAP_BPF: u32 = 39;
/// Checkpoint/restore operations
pub const CAP_CHECKPOINT_RESTORE: u32 = 40;

/// Last valid capability number
pub const CAP_LAST_CAP: u32 = CAP_CHECKPOINT_RESTORE;

/// Bitmask of all valid capabilities
pub const CAP_VALID_MASK: u64 = (1u64 << (CAP_LAST_CAP + 1)) - 1;

/// Full capability set (all capabilities enabled)
pub const CAP_FULL_SET: KernelCap = KernelCap(CAP_VALID_MASK);

/// Empty capability set (no capabilities enabled)
pub const CAP_EMPTY_SET: KernelCap = KernelCap(0);

impl KernelCap {
    /// Create a new empty capability set
    pub const fn empty() -> Self {
        Self(0)
    }

    /// Create a new full capability set
    pub const fn full() -> Self {
        Self(CAP_VALID_MASK)
    }

    /// Check if a capability is set
    #[inline]
    pub const fn has(&self, cap: u32) -> bool {
        if cap > CAP_LAST_CAP {
            return false;
        }
        (self.0 & (1u64 << cap)) != 0
    }

    /// Raise (enable) a capability
    #[inline]
    pub fn raise(&mut self, cap: u32) {
        if cap <= CAP_LAST_CAP {
            self.0 |= 1u64 << cap;
        }
    }

    /// Drop (disable) a capability
    #[inline]
    pub fn drop(&mut self, cap: u32) {
        if cap <= CAP_LAST_CAP {
            self.0 &= !(1u64 << cap);
        }
    }

    /// Check if this set is a subset of another
    #[inline]
    pub const fn is_subset(&self, superset: &KernelCap) -> bool {
        (self.0 & !superset.0) == 0
    }

    /// Intersect two capability sets
    #[inline]
    pub const fn intersect(&self, other: &KernelCap) -> KernelCap {
        KernelCap(self.0 & other.0)
    }

    /// Union two capability sets
    #[inline]
    pub const fn union(&self, other: &KernelCap) -> KernelCap {
        KernelCap(self.0 | other.0)
    }

    /// Get lower 32 bits (for syscall ABI)
    #[inline]
    pub const fn low(&self) -> u32 {
        self.0 as u32
    }

    /// Get upper 32 bits (for syscall ABI)
    #[inline]
    pub const fn high(&self) -> u32 {
        (self.0 >> 32) as u32
    }

    /// Create from low and high 32-bit values (for syscall ABI)
    #[inline]
    pub const fn from_u32s(low: u32, high: u32) -> Self {
        Self((low as u64) | ((high as u64) << 32))
    }
}

// Linux capability version constants (for syscall ABI)
/// Legacy 32-bit capability version
pub const _LINUX_CAPABILITY_VERSION_1: u32 = 0x19980330;
/// Deprecated 64-bit capability version
pub const _LINUX_CAPABILITY_VERSION_2: u32 = 0x20071026;
/// Current 64-bit capability version
pub const _LINUX_CAPABILITY_VERSION_3: u32 = 0x20080522;
/// Number of u32s per capability set in version 3
pub const _LINUX_CAPABILITY_U32S_3: usize = 2;

/// User-space capability header (for syscall ABI)
///
/// Matches Linux's `struct __user_cap_header_struct`
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct CapUserHeader {
    pub version: u32,
    pub pid: i32,
}
crate::pod!(CapUserHeader { version, pid });

/// User-space capability data (for syscall ABI)
///
/// Matches Linux's `struct __user_cap_data_struct`
/// Note: For version 3, userspace provides an array of 2 of these
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct CapUserData {
    pub effective: u32,
    pub permitted: u32,
    pub inheritable: u32,
}
crate::pod!(CapUserData {
    effective,
    permitted,
    inheritable
});

/// Check if a capability number is valid
#[inline]
pub const fn cap_valid(cap: u32) -> bool {
    cap <= CAP_LAST_CAP
}

/// Check if the current task has a specific capability
///
/// Checks the effective capability set of the current task.
/// This is the Linux-compatible capability check function.
///
/// # Arguments
/// * `cap` - The capability constant (CAP_IPC_LOCK, CAP_SYS_RESOURCE, etc.)
///
/// # Returns
/// true if the current task has the capability in its effective set
/// Linux `cap_task_fix_setuid` (`LSM_SETID_ID`/`RE`/`RES`): skipped when
/// `SECBIT_NO_SETUID_FIXUP` is set; otherwise leaving uid 0 entirely
/// (real, effective and saved all non-zero) clears permitted and
/// effective capabilities (unless `SECBIT_KEEP_CAPS`) and ambient ones;
/// an effective uid change away from 0 clears effective capabilities,
/// back to 0 restores them from permitted
pub fn cap_fix_setuid(old: &Cred, new: &mut Cred) {
    if old.securebits & securebits::SECBIT_NO_SETUID_FIXUP != 0 {
        return;
    }
    let keep_caps = old.securebits & securebits::SECBIT_KEEP_CAPS != 0;
    let had_root = old.uid == 0 || old.euid == 0 || old.suid == 0;
    let has_root = new.uid == 0 || new.euid == 0 || new.suid == 0;
    if had_root && !has_root {
        if !keep_caps {
            new.cap_permitted = CAP_EMPTY_SET;
            new.cap_effective = CAP_EMPTY_SET;
        }
        new.cap_ambient = CAP_EMPTY_SET;
    }
    if old.euid == 0 && new.euid != 0 {
        new.cap_effective = CAP_EMPTY_SET;
    }
    if old.euid != 0 && new.euid == 0 {
        new.cap_effective = new.cap_permitted;
    }
}

/// How many times task `t`'s process has exec'd (Linux self_exec_id:
/// the process's struct pid's count, which an exec bumps), 0 if it is
/// gone
pub fn self_exec_id(t: &Task) -> u64 {
    u32::try_from(t.pid)
        .ok()
        .and_then(|n| crate::task::pid::find_pid(&crate::ns::INIT_PID_NS, n))
        .map_or(0, |p| p.exec_gen())
}

/// Capabilities that fsuid 0 historically implied (Linux CAP_FS_SET)
pub const CAP_FS_SET: KernelCap = KernelCap(
    1 << CAP_CHOWN
        | 1 << CAP_MKNOD
        | 1 << CAP_DAC_OVERRIDE
        | 1 << CAP_DAC_READ_SEARCH
        | 1 << CAP_FOWNER
        | 1 << CAP_FSETID
        | 1 << CAP_MAC_OVERRIDE
        | 1 << CAP_LINUX_IMMUTABLE,
);

/// Linux cap_task_fix_setuid(LSM_SETID_FS): skipped when
/// `SECBIT_NO_SETUID_FIXUP` is set; otherwise leaving fsuid 0 drops the
/// file system capabilities from the effective set, returning to fsuid 0
/// raises them again from the permitted set
pub fn cap_fix_setfsuid(old: &Cred, new: &mut Cred) {
    if old.securebits & securebits::SECBIT_NO_SETUID_FIXUP != 0 {
        return;
    }
    if old.fsuid == 0 && new.fsuid != 0 {
        new.cap_effective = KernelCap(new.cap_effective.0 & !CAP_FS_SET.0);
    }
    if old.fsuid != 0 && new.fsuid == 0 {
        new.cap_effective = KernelCap(new.cap_effective.0 | (new.cap_permitted.0 & CAP_FS_SET.0));
    }
}

/// The current task holds `cap` (Linux capable: ns_capable_common, which
/// marks the task PF_SUPERPRIV when it does)
pub fn capable(cap: u32) -> bool {
    if cap > CAP_LAST_CAP {
        return false;
    }
    let ok = percpu::current_cred().cap_effective.has(cap);
    if ok {
        percpu::current().set_flag(pf::SUPERPRIV);
    }
    ok
}

// =============================================================================
// RLIMIT_NPROC (Linux UCOUNT_RLIMIT_NPROC on the real cred's ucounts)
// =============================================================================

/// `u`'s tasks exceed the caller's RLIMIT_NPROC (Linux
/// is_rlimit_overlimit)
pub fn nproc_overlimit(u: &Ucounts) -> bool {
    u.overlimit(
        Ucount::Nproc,
        crate::task::rlimit::rlimit(crate::task::rlimit::RLIMIT_NPROC),
    )
}

/// clone's check (Linux copy_process): over the limit fails unless the
/// task's user is root or it has CAP_SYS_RESOURCE/CAP_SYS_ADMIN
pub fn nproc_over(u: &Ucounts) -> bool {
    nproc_overlimit(u) && u.uid() != 0 && !capable(CAP_SYS_RESOURCE) && !capable(CAP_SYS_ADMIN)
}

/// A pending RLIMIT_NPROC charge for a task being created (Linux
/// copy_creds' inc_rlimit_ucounts): uncharged on drop unless `keep`
/// hands it to the created task
pub struct NprocCharge {
    pub ucounts: UcountsRef,
    armed: bool,
}

impl NprocCharge {
    pub fn new(ucounts: UcountsRef) -> Self {
        ucounts.inc(Ucount::Nproc, 1);
        Self {
            ucounts,
            armed: true,
        }
    }

    /// The task exists: it now owns the charge
    pub fn keep(mut self) {
        self.armed = false;
    }
}

impl Drop for NprocCharge {
    fn drop(&mut self) {
        if self.armed {
            self.ucounts.dec(Ucount::Nproc, 1);
        }
    }
}

/// Linux set_user / flag_nproc_exceeded: a task whose real uid becomes
/// `new`'s is flagged if that user is already over RLIMIT_NPROC (root's
/// user never is); the flag is cleared otherwise
fn flag_nproc_exceeded(new: &Cred) {
    let over = new.uid != 0 && nproc_overlimit(&new.ucounts);
    let me = percpu::current();
    let table = tasklist::TASKLIST.read();
    if let Some(t) = table.view(&me) {
        if over {
            t.task.set_flag(crate::task::pf::NPROC_EXCEEDED);
        } else {
            t.task.clear_flag(crate::task::pf::NPROC_EXCEEDED);
        }
    }
}

// =============================================================================
// I/O Priority (ioprio) support for CLONE_IO
// =============================================================================

use core::sync::atomic::AtomicU16;

/// I/O priority type (matches Linux: 3-bit class + 13-bit data)
pub type IoPrio = u16;

/// No I/O priority class (use default)
pub const IOPRIO_CLASS_NONE: u16 = 0;
/// Real-time I/O class (highest priority)
pub const IOPRIO_CLASS_RT: u16 = 1;
/// Best-effort I/O class (default for normal processes)
pub const IOPRIO_CLASS_BE: u16 = 2;
/// Idle I/O class (only when system is otherwise idle)
pub const IOPRIO_CLASS_IDLE: u16 = 3;

/// Number of bits for I/O priority class
pub const IOPRIO_CLASS_SHIFT: u16 = 13;
/// Mask for I/O priority data
pub const IOPRIO_PRIO_MASK: u16 = (1 << IOPRIO_CLASS_SHIFT) - 1;

/// The level bits of a priority's data (Linux IOPRIO_LEVEL_MASK); the
/// bits above them up to the class are hints
pub const IOPRIO_LEVEL_MASK: u16 = 7;

/// Default I/O priority (best-effort class, level 4)
pub const IOPRIO_DEFAULT: IoPrio = ioprio_prio_value(IOPRIO_CLASS_BE, 4);

/// Extract priority class from ioprio value
#[inline]
pub const fn ioprio_prio_class(ioprio: IoPrio) -> u16 {
    ioprio >> IOPRIO_CLASS_SHIFT
}

/// Extract priority data/level from ioprio value
#[inline]
pub const fn ioprio_prio_data(ioprio: IoPrio) -> u16 {
    ioprio & IOPRIO_PRIO_MASK
}

/// Construct ioprio value from class and data
#[inline]
pub const fn ioprio_prio_value(class: u16, data: u16) -> IoPrio {
    ((class & 0x7) << IOPRIO_CLASS_SHIFT) | (data & IOPRIO_PRIO_MASK)
}

/// An I/O priority a request may carry (Linux ioprio_check_cap): the
/// RT class needs CAP_SYS_ADMIN or CAP_SYS_NICE (EPERM); BE and IDLE
/// anyone; NONE only with level 0; any other class EINVAL
pub fn ioprio_check_cap(ioprio: IoPrio) -> KernelResult<()> {
    match ioprio_prio_class(ioprio) {
        IOPRIO_CLASS_RT if !capable(CAP_SYS_ADMIN) && !capable(CAP_SYS_NICE) => {
            Err(KernelError::NotPermitted)
        }
        IOPRIO_CLASS_RT | IOPRIO_CLASS_BE | IOPRIO_CLASS_IDLE => Ok(()),
        // Only the level must be 0: hint bits are accepted (Linux
        // IOPRIO_PRIO_LEVEL)
        IOPRIO_CLASS_NONE if ioprio & IOPRIO_LEVEL_MASK == 0 => Ok(()),
        _ => Err(KernelError::InvalidArgument),
    }
}

/// I/O context for a task (shareable via CLONE_IO)
///
/// Contains I/O scheduling priority and related state.
/// When CLONE_IO is used, multiple tasks share the same IoContext,
/// so changes to ioprio affect all sharing tasks.
pub struct IoContext {
    /// I/O priority (3-bit class + 13-bit data)
    pub ioprio: AtomicU16,
}

impl IoContext {
    /// Create a new I/O context with default priority
    pub fn new() -> Self {
        Self {
            ioprio: AtomicU16::new(IOPRIO_DEFAULT),
        }
    }

    /// Create a new I/O context with specific priority
    pub fn with_ioprio(ioprio: IoPrio) -> Self {
        Self {
            ioprio: AtomicU16::new(ioprio),
        }
    }

    /// Get current I/O priority
    #[inline]
    pub fn get_ioprio(&self) -> IoPrio {
        self.ioprio.load(Ordering::Relaxed)
    }

    /// Set I/O priority
    #[inline]
    pub fn set_ioprio(&self, ioprio: IoPrio) {
        self.ioprio.store(ioprio, Ordering::Relaxed);
    }
}

impl Clone for IoContext {
    fn clone(&self) -> Self {
        Self {
            ioprio: AtomicU16::new(self.ioprio.load(Ordering::Relaxed)),
        }
    }
}

// =============================================================================
// Task I/O context accessors - Task.io_context under its alloc_lock
// =============================================================================

/// The I/O context of task `t`
pub fn get_task_io_context(t: &Task) -> Option<Arc<IoContext>> {
    t.task_lock().io_context().cloned()
}

/// Set the I/O context of task `t` (its old one dropped after the lock)
pub fn set_task_io_context(t: &Task, ctx: Arc<IoContext>) {
    drop(t.task_lock().set_io_context(Some(ctx)));
}

/// Set task `t`'s I/O priority (Linux set_task_ioprio), making it an
/// I/O context if it has none, but not once it is exiting (its context
/// would outlive exit_io_context); ENOMEM if one cannot be made. The
/// context is allocated only when `t` has none, outside its alloc_lock,
/// and the lock retaken to recheck; a spare is dropped after unlocking.
pub fn set_task_ioprio(t: &Task, ioprio: IoPrio) -> Result<(), KernelError> {
    if let Some(c) = t.task_lock().io_context() {
        c.set_ioprio(ioprio);
        return Ok(());
    }
    let new = try_arc(IoContext::with_ioprio(ioprio))?;
    let mut a = t.task_lock();
    let spare = if let Some(c) = a.io_context() {
        c.set_ioprio(ioprio);
        Some(new)
    } else if t.has_flag(pf::EXITING) {
        Some(new)
    } else {
        a.set_io_context(Some(new));
        None
    };
    drop(a);
    drop(spare);
    Ok(())
}

/// Remove the I/O context of task `t` (on exit)
pub fn remove_task_io_context(t: &Task) {
    drop(t.task_lock().set_io_context(None));
}

/// The I/O context for a new task, built before it exists (installed
/// with `set_task_io_context`)
///
/// If `share` is true (CLONE_IO set), the child shares the caller's
/// Arc<IoContext>; otherwise it gets a new one inheriting the caller's
/// ioprio. Read under the caller's alloc_lock: ioprio_set may install
/// one in it meanwhile.
pub fn fork_io(share: bool) -> Result<Arc<IoContext>, KernelError> {
    match get_task_io_context(&percpu::current()) {
        // CLONE_IO: share the same context
        Some(parent_ctx) if share => Ok(parent_ctx),
        // No CLONE_IO: create new context with inherited ioprio
        Some(parent_ctx) => try_arc(IoContext::with_ioprio(parent_ctx.get_ioprio())),
        // Parent has no context, create default for child
        None => try_arc(IoContext::new()),
    }
}

// =============================================================================
// ioprio syscall "which" constants
// =============================================================================

/// ioprio_get/set for a specific process
pub const IOPRIO_WHO_PROCESS: i32 = 1;
/// ioprio_get/set for a process group
pub const IOPRIO_WHO_PGRP: i32 = 2;
/// ioprio_get/set for all processes of a user
pub const IOPRIO_WHO_USER: i32 = 3;

// =============================================================================
// Per-task Thread-Local Storage (TLS) pointer
// =============================================================================
//
// `Task.tls` (Linux thread.fsbase / thread.uw.tp_value): written by the
// task itself (arch_prctl, the switch-out save) or its creator, read at
// switch-in.

// =============================================================================
// Per-task clear_child_tid pointer (for set_tid_address syscall)
// =============================================================================
//
// Stored directly in Task struct (clear_child_tid field), following Linux's
// task_struct->clear_child_tid pattern.

/// Set task `t`'s clear_child_tid pointer
pub fn set_clear_child_tid(t: &Task, addr: u64) {
    let mut table = tasklist::TASKLIST.write();
    if let Some(mut task) = table.view_mut(t) {
        task.clear_child_tid = addr;
    }
}

// =============================================================================
// Per-task set_child_tid pointer (for CLONE_CHILD_SETTID on fork)
// =============================================================================
//
// Stored directly in Task struct (set_child_tid field), following Linux's
// task_struct->set_child_tid pattern.

/// Get and remove task `t`'s set_child_tid pointer (one-time use)
pub fn get_set_child_tid(t: &Task) -> Option<u64> {
    let mut table = tasklist::TASKLIST.write();
    if let Some(mut task) = table.view_mut(t) {
        let addr = task.set_child_tid;
        if addr != 0 {
            task.set_child_tid = 0; // Consume (one-time use)
            return Some(addr);
        }
    }
    None
}

/// Set task `t`'s set_child_tid pointer
pub fn set_set_child_tid(t: &Task, addr: u64) {
    if addr != 0 {
        let mut table = tasklist::TASKLIST.write();
        if let Some(mut task) = table.view_mut(t) {
            task.set_child_tid = addr;
        }
    }
}

// =============================================================================
// Cgroup file descriptor lookup (for CLONE_INTO_CGROUP)
// =============================================================================

/// The cgroup the caller's CLONE_INTO_CGROUP fd names (Linux
/// cgroup_get_from_file): EBADF for no file or a file that is not a
/// cgroup directory, ENOENT for a removed one
/// (css_tryget_online_from_dir)
pub fn cgroup_from_fd(fd: i32) -> KernelResult<Arc<crate::cgroup::Cgroup>> {
    use crate::cgroup::cgroupfs::CgroupfsInodeData;
    let file = percpu::current()
        .files()
        .and_then(|t| t.lock().get(Fd::from_raw(fd)))
        .ok_or(KernelError::BadFd)?;
    let private = file
        .get_inode()
        .and_then(|i| i.get_private())
        .ok_or(KernelError::BadFd)?;
    let data = private
        .as_any()
        .downcast_ref::<CgroupfsInodeData>()
        .ok_or(KernelError::BadFd)?;
    let CgroupfsInodeData::Directory { cgroup } = data else {
        return Err(KernelError::BadFd);
    };
    cgroup
        .upgrade()
        .filter(|c| !c.is_dead())
        .ok_or(KernelError::NotFound)
}

/// A task freed while still on a cgroup's task list (it never ran its
/// exit) leaves it first, so the list never names freed memory
impl Drop for Task {
    fn drop(&mut self) {
        if self.cg_node.is_linked()
            && let Some(cg) = self.cgroup.get_mut().take()
        {
            cg.remove_task(self);
        }
    }
}
