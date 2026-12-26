//! I/O Priority (ioprio) support and syscalls (Linux block/ioprio.c)

use alloc::sync::Arc;
use core::sync::atomic::{AtomicU16, Ordering};

use crate::mm::alloc::page_alloc::Gfp;
use crate::task::current::{current, current_pgid, current_tid, with_current_cred};
use crate::task::{CAP_SYS_ADMIN, CAP_SYS_NICE, Task, capable, pf};
use crate::util::error::{KernelError, KernelResult};
use crate::util::kalloc::{try_arc, try_arc_gfp};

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

/// Task `t`'s I/O priority, none if it has no I/O context (Linux
/// __get_task_ioprio under task_lock); nothing is counted, so a caller
/// may hold TASKLIST
fn task_ioprio(t: &Task) -> Option<IoPrio> {
    t.task_lock().io_context().map(|c| c.get_ioprio())
}

/// Set task `t`'s I/O priority (Linux set_task_ioprio), making it an
/// I/O context if it has none, but not once it is exiting (its context
/// would outlive exit_io_context); ENOMEM if one cannot be made.
///
/// The caller may hold TASKLIST's read lock (a process group's walk),
/// as Linux's holds tasklist_lock: the context is allocated GFP_ATOMIC,
/// only when `t` has none, outside its alloc_lock, which is retaken to
/// recheck. A context made and not installed is not released here
/// (nothing is under TASKLIST or alloc_lock): it stays in `spare`, for
/// the next task that needs one and for the caller to drop once it
/// holds no lock.
fn set_ioprio_in(
    t: &Task,
    ioprio: IoPrio,
    spare: &mut Option<Arc<IoContext>>,
) -> Result<(), KernelError> {
    if let Some(c) = t.task_lock().io_context() {
        c.set_ioprio(ioprio);
        return Ok(());
    }
    let new = match spare.take() {
        Some(c) => c,
        None => try_arc_gfp(IoContext::with_ioprio(ioprio), Gfp::ATOMIC)?,
    };
    let mut a = t.task_lock();
    if let Some(c) = a.io_context() {
        c.set_ioprio(ioprio);
        *spare = Some(new);
    } else if t.has_flag(pf::EXITING) {
        *spare = Some(new);
    } else {
        // It had none: nothing comes back
        let _none = a.set_io_context(Some(new));
    }
    Ok(())
}

/// [`set_ioprio_in`] for one task, by a caller holding no spin lock
pub fn set_task_ioprio(t: &Task, ioprio: IoPrio) -> Result<(), KernelError> {
    let mut spare = None;
    set_ioprio_in(t, ioprio, &mut spare)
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
    match get_task_io_context(&current()) {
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
// I/O Priority Syscalls
// =============================================================================

/// sys_ioprio_set - set I/O scheduling class and priority
///
/// # Arguments
/// * `which` - IOPRIO_WHO_PROCESS, IOPRIO_WHO_PGRP, or IOPRIO_WHO_USER
/// * `who` - ID (pid, pgid, or uid) or 0 for current
/// * `ioprio` - I/O priority value (class << 13 | level)
///
/// # Returns
/// * 0 on success
/// * -EINVAL for invalid arguments
/// * -ESRCH if target not found
/// * -EPERM if not permitted
pub fn sys_ioprio_set(which: i32, who: i32, ioprio: i32) -> KernelResult<()> {
    let ioprio = ioprio as u16;
    ioprio_check_cap(ioprio)?;

    match which {
        IOPRIO_WHO_PROCESS => {
            let tid = crate::task::pid::from_vnr_or(who as u64, current_tid())
                .ok_or(KernelError::NoProcess)?;
            let t = crate::task::tasklist::find_task(tid).ok_or(KernelError::NoProcess)?;
            if !ioprio_owner_ok(&t) {
                return Err(KernelError::NotPermitted);
            }
            set_task_ioprio(&t, ioprio)
        }
        IOPRIO_WHO_PGRP => {
            // Every thread of the group, walked in place under
            // TASKLIST's read lock (Linux do_each_pid_thread under
            // tasklist_lock); the first error ends it; ESRCH if the
            // group has none
            let pg = group(who).ok_or(KernelError::NoProcess)?;
            // Declared first: dropped after the lock
            let mut spare = None;
            let table = crate::task::tasklist::TASKLIST.read();
            let mut ret = Err(KernelError::NoProcess);
            for t in table.pgrp_threads(&pg) {
                if !ioprio_owner_ok(t.task) {
                    return Err(KernelError::NotPermitted);
                }
                set_ioprio_in(t.task, ioprio, &mut spare)?;
                ret = Ok(());
            }
            ret
        }
        IOPRIO_WHO_USER => {
            // Set ioprio for all processes of a user - not fully implemented
            // Just return success for simplicity
            Ok(())
        }
        _ => Err(KernelError::InvalidArgument),
    }
}

/// The process group `who` names for IOPRIO_WHO_PGRP (the caller's
/// number, 0 its own group), if there is one
fn group(who: i32) -> Option<Arc<crate::task::pid::Pid>> {
    let pgid = crate::task::pid::from_vnr_or(who as u64, current_pgid())?;
    crate::task::pid::find_pgrp(&crate::ns::INIT_PID_NS, pgid)
}

/// May the caller change task `t`'s I/O priority (Linux
/// set_task_ioprio): its uid is the caller's euid or uid, or the caller
/// has CAP_SYS_NICE; its credentials read under RCU (__task_cred)
fn ioprio_owner_ok(t: &Task) -> bool {
    let (my_uid, my_euid) = with_current_cred(|me| (me.uid, me.euid));
    let ok = {
        let g = crate::sync::rcu::read_lock();
        let tc = t.cred_rcu(&g);
        tc.uid == my_euid || tc.uid == my_uid
    };
    ok || capable(CAP_SYS_NICE)
}

/// sys_ioprio_get - get I/O scheduling class and priority
///
/// # Arguments
/// * `which` - IOPRIO_WHO_PROCESS, IOPRIO_WHO_PGRP, or IOPRIO_WHO_USER
/// * `who` - ID (pid, pgid, or uid) or 0 for current
///
/// # Returns
/// * I/O priority value on success (class << 13 | level)
/// * -EINVAL for invalid arguments
/// * -ESRCH if target not found
pub fn sys_ioprio_get(which: i32, who: i32) -> KernelResult<i64> {
    match which {
        IOPRIO_WHO_PROCESS => {
            let tid = crate::task::pid::from_vnr_or(who as u64, current_tid())
                .ok_or(KernelError::NoProcess)?;
            let t = crate::task::tasklist::find_task(tid).ok_or(KernelError::NoProcess)?;
            let ioprio = task_ioprio(&t).unwrap_or(IOPRIO_DEFAULT);
            Ok(i64::from(ioprio))
        }
        IOPRIO_WHO_PGRP => {
            // The best of the group's threads (the lowest class, then
            // level; one with no I/O context has the default), walked
            // in place under TASKLIST's read lock as Linux under
            // tasklist_lock; ESRCH if the group has none
            let pg = group(who).ok_or(KernelError::NoProcess)?;
            let table = crate::task::tasklist::TASKLIST.read();
            let mut best = None;
            for t in table.pgrp_threads(&pg) {
                let p = task_ioprio(t.task).unwrap_or(IOPRIO_DEFAULT);
                best = Some(best.map_or(p, |b: IoPrio| b.min(p)));
            }
            best.map(i64::from).ok_or(KernelError::NoProcess)
        }
        IOPRIO_WHO_USER => {
            // Get highest ioprio for all processes of a user - not fully implemented
            // Return default for simplicity
            Ok(i64::from(IOPRIO_DEFAULT))
        }
        _ => Err(KernelError::InvalidArgument),
    }
}
