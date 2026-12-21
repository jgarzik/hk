//! Scheduler and priority syscalls
//!
//! This module contains syscalls for scheduling and priority management:
//! - nice, getpriority, setpriority
//! - sched_getscheduler, sched_setscheduler
//! - sched_getparam, sched_setparam
//! - sched_getaffinity, sched_setaffinity
//! - sched_rr_get_interval
//! - ioprio_get, ioprio_set
//! - getcpu

use super::percpu::current_tid;
use super::tasklist::TaskRef;
use crate::uaccess::{UserPtr, access_ok};
use crate::util::error::{KernelError, KernelResult};

use super::{SchedParam, Task};
use crate::time::time_syscall::LinuxTimespec;

/// sys_getcpu - get CPU and NUMA node for calling thread
///
/// Returns the CPU number and NUMA node that the calling thread is running on.
///
/// # Arguments
/// * `cpu` - Current CPU number (from per-CPU data)
/// * `cpup` - Optional user pointer to store CPU number (can be 0/NULL)
/// * `nodep` - Optional user pointer to store NUMA node (can be 0/NULL)
///
/// EFAULT if a copy to user space fails.
///
/// # Locking
/// None required - reads per-CPU data which is stable during syscall execution.
/// This matches Linux's implementation which uses raw_smp_processor_id().
pub fn sys_getcpu(cpu: u32, cpup: UserPtr<u32>, nodep: UserPtr<u32>) -> KernelResult<()> {
    use crate::uaccess::put_user;

    // Write CPU number if pointer provided
    if !cpup.is_null() {
        put_user::<u32>(cpup.addr(), cpu)?;
    }
    // Write NUMA node if pointer provided, lock-free from per-CPU node table.
    if !nodep.is_null() {
        let node = crate::mm::numa::cpu_node(cpu);
        put_user::<u32>(nodep.addr(), node)?;
    }
    Ok(())
}

/// sys_getpriority - get program scheduling priority
///
/// # Arguments
/// * `which` - PRIO_PROCESS, PRIO_PGRP, or PRIO_USER
/// * `who` - PID, PGID, or UID depending on `which` (0 = calling process)
///
/// # Returns
/// * 20 - nice (range 1-40) on success, to avoid negative return values
/// * Negative errno on error (-ESRCH, -EINVAL)
///
/// # Locking
/// Acquires TASKLIST lock briefly to read priority.
pub fn sys_getpriority(which: i32, who: i32) -> KernelResult<i64> {
    use super::PRIO_USER;

    // `who` is an int (id_t of a pid or pgid): a negative one names none
    if which != PRIO_USER && who < 0 {
        return Err(KernelError::NoProcess);
    }
    let who = u64::from(who as u32);
    // 20 - nice (range 1-40) to avoid negative return values; of a
    // group, the highest (Linux: the largest 20 - nice)
    // 0 is the calling thread (Linux: current)
    let nice = |t: &Task| super::percpu::lookup_task_nice(t).map(|n| i64::from(20 - n));
    if which == PRIO_USER {
        let mut best = None;
        for_each_user_task(who, |t| best = best.max(nice(t)));
        return best.ok_or(KernelError::NoProcess);
    }
    let tasks = prio_tasks(which, who)?;
    tasks
        .iter()
        .filter_map(|t| nice(t))
        .max()
        .ok_or(KernelError::NoProcess)
}

/// The threads `which` and `who` name for getpriority/setpriority (the
/// caller's numbers, 0 the caller's own): EINVAL for a bad `which`
fn prio_tasks(which: i32, who: u64) -> KernelResult<alloc::vec::Vec<TaskRef>> {
    use super::{PRIO_PGRP, PRIO_PROCESS};
    Ok(match which {
        PRIO_PROCESS => {
            let tid = super::pid::from_vnr_or(who, current_tid()).ok_or(KernelError::NoProcess)?;
            super::tasklist::find_task(tid).into_iter().collect()
        }
        PRIO_PGRP => {
            let pgid = super::pid::from_vnr_or(who, super::percpu::current_pgid())
                .ok_or(KernelError::NoProcess)?;
            super::pgrp::pgrp_tasks(pgid)
        }
        _ => return Err(KernelError::InvalidArgument),
    })
}

/// Run `f` on each thread whose real uid is `who` (0: the caller's) and
/// that the caller's pid namespace numbers, for PRIO_USER: the task
/// list walked under RCU alone (Linux set/getpriority:
/// for_each_process_thread under rcu_read_lock, uid_eq(task_uid(p),
/// uid) && task_pid_vnr(p)); `f` takes only spin locks
fn for_each_user_task(who: u64, mut f: impl FnMut(&Task)) {
    let uid = if who == 0 {
        super::percpu::current_cred().uid
    } else {
        who as super::Uid
    };
    let ns = super::percpu::current_pid_ns();
    let g = crate::sync::rcu::read_lock();
    for t in super::tasklist::for_each_task_rcu(&g) {
        if t.cred_rcu(&g).uid == uid && t.pid_nr_ns(ns, &g) != 0 {
            f(t);
        }
    }
}

/// Set task `t`'s nice value (Linux set_one_prio): EPERM unless the
/// caller's euid is its uid or euid or the caller has CAP_SYS_NICE;
/// EACCES for a lower nice beyond RLIMIT_NICE without CAP_SYS_NICE.
/// `error` is the result so far: a success turns ESRCH into Ok.
fn set_one_prio(
    t: &Task,
    niceval: i32,
    caller_euid: super::Uid,
    error: KernelResult<()>,
) -> KernelResult<()> {
    use super::{CAP_SYS_NICE, capable};
    let Some(cur_nice) = super::percpu::lookup_task_nice(t) else {
        return error;
    };
    // Linux set_one_prio: __task_cred under rcu_read_lock
    let owner = {
        let g = crate::sync::rcu::read_lock();
        let c = t.cred_rcu(&g);
        c.uid == caller_euid || c.euid == caller_euid
    };
    if !owner && !capable(CAP_SYS_NICE) {
        return Err(KernelError::NotPermitted);
    }
    // Linux can_nice: 20 - nice within the target's RLIMIT_NICE
    let rlim = crate::task::rlimit::get_task_rlimit(t, crate::task::rlimit::RLIMIT_NICE)
        .map_or(crate::task::rlimit::RLIM_INFINITY, |r| r.rlim_cur);
    let lower = niceval < cur_nice;
    if lower && (20 - niceval) as u64 > rlim && !capable(CAP_SYS_NICE) {
        return Err(KernelError::PermissionDenied);
    }
    super::percpu::set_task_nice(t, niceval)?;
    match error {
        Err(KernelError::NoProcess) => Ok(()),
        e => e,
    }
}

/// sys_setpriority - set program scheduling priority
///
/// # Arguments
/// * `which` - PRIO_PROCESS, PRIO_PGRP, or PRIO_USER
/// * `who` - PID, PGID, or UID depending on `which` (0 = calling process)
/// * `niceval` - New nice value (-20 to 19)
///
/// # Returns
/// * 0 on success
/// * Negative errno on error (-ESRCH, -EINVAL, -EACCES, -EPERM)
///
/// # Locking
/// Acquires TASKLIST lock briefly to modify priority.
///
/// # Permission Model
/// - Root (euid=0): Can set any priority for any process
/// - Non-root: Can only lower priority (increase nice value), not raise it
pub fn sys_setpriority(which: i32, who: i32, niceval: i32) -> KernelResult<()> {
    use super::{PRIO_MAX, PRIO_MIN, PRIO_USER};

    // Clamp nice value to valid range (Linux does this)
    let niceval = niceval.clamp(PRIO_MIN, PRIO_MAX);
    if which != PRIO_USER && who < 0 {
        return Err(KernelError::NoProcess);
    }
    let who = u64::from(who as u32);
    let caller_euid = super::percpu::current_cred().euid;

    // Every thread named (Linux set_one_prio each): the first success
    // clears ESRCH, an error stays
    let mut ret = Err(KernelError::NoProcess);
    if which == PRIO_USER {
        for_each_user_task(who, |t| ret = set_one_prio(t, niceval, caller_euid, ret));
        return ret;
    }
    let tasks = prio_tasks(which, who)?;
    for t in &tasks {
        ret = set_one_prio(t, niceval, caller_euid, ret);
    }
    ret
}

/// sys_sched_getscheduler - get scheduling policy
///
/// Returns the scheduling policy of the process specified by pid.
/// If pid is 0, returns the policy of the calling process.
///
/// # Arguments
/// * `pid` - Process ID (0 = calling process)
///
/// # Returns
/// * Scheduling policy (SCHED_NORMAL, SCHED_FIFO, SCHED_RR, etc.) on success
/// * Negative errno on error
///
/// # Locking
/// Acquires TASKLIST lock briefly to read policy.
pub fn sys_sched_getscheduler(pid: i64) -> KernelResult<i64> {
    // pid < 0 is invalid
    if pid < 0 {
        return Err(KernelError::InvalidArgument);
    }

    let t = sched_target(pid)?;
    let policy = super::percpu::lookup_task_policy(&t).ok_or(KernelError::NoProcess)?;
    Ok(i64::from(policy))
}

/// sys_sched_setscheduler - set scheduling policy and parameters
///
/// Sets the scheduling policy and parameters for the process specified by pid.
/// If pid is 0, sets for the calling process.
///
/// # Arguments
/// * `pid` - Process ID (0 = calling process)
/// * `policy` - Scheduling policy (SCHED_NORMAL, SCHED_FIFO, etc.)
/// * `param_ptr` - Pointer to sched_param struct
///
/// # Returns
/// * 0 on success
/// * Negative errno on error
///
/// # Permission Model
/// - Root (euid=0): Can set any policy
/// - Without CAP_SYS_NICE: see `check_setscheduler`
///
/// # Locking
/// Acquires TASKLIST lock to modify policy.
pub fn sys_sched_setscheduler(
    pid: i64,
    policy: i32,
    param_ptr: UserPtr<SchedParam>,
) -> KernelResult<()> {
    use crate::uaccess::get_user;

    // pid < 0 is invalid
    if pid < 0 {
        return Err(KernelError::InvalidArgument);
    }

    // Validate param_ptr, read sched_param from user space
    if param_ptr.is_null() {
        return Err(KernelError::InvalidArgument);
    }
    let param: SchedParam = get_user::<SchedParam>(param_ptr.addr())?;

    // Validate policy
    if !super::is_valid_policy(policy) {
        return Err(KernelError::InvalidArgument);
    }

    let t = sched_target(pid)?;
    let euid = super::percpu::current_cred().euid;
    check_setscheduler(&t, policy, param.sched_priority, euid)?;

    // Set the scheduler
    super::percpu::set_task_scheduler(&t, policy, param.sched_priority)
}

/// The task a sched syscall's `pid` names (the caller's number, 0 the
/// caller; Linux find_process_by_pid): ESRCH if none
fn sched_target(pid: i64) -> KernelResult<TaskRef> {
    let tid = super::pid::from_vnr_or(pid as u64, current_tid()).ok_or(KernelError::NoProcess)?;
    super::tasklist::find_task(tid).ok_or(KernelError::NoProcess)
}

/// May the caller give task `t` `policy` at rt priority `prio` (Linux
/// user_check_sched_setscheduler): with CAP_SYS_NICE anything; else
/// only its own tasks (check_same_owner: its euid is their uid or euid),
/// an rt policy within RLIMIT_RTPRIO (none to switch to one, and no
/// raise past it), leaving SCHED_IDLE only as far as RLIMIT_NICE allows
/// its nice, and never clearing its SCHED_RESET_ON_FORK (`policy` may
/// carry the flag)
fn check_setscheduler(
    t: &Task,
    policy: i32,
    prio: i32,
    euid: super::Uid,
) -> Result<(), KernelError> {
    use super::{CAP_SYS_NICE, SCHED_IDLE, SCHED_RESET_ON_FORK, capable, is_rt_policy};
    if capable(CAP_SYS_NICE) {
        return Ok(());
    }
    let reset = policy & SCHED_RESET_ON_FORK != 0;
    let policy = policy & !SCHED_RESET_ON_FORK;
    // One setting of the parameters (one load)
    let se = &t.se;
    let p = se.params();
    let (cur, cur_reset) = (p.policy(), se.reset_on_fork());
    let (cur_prio, nice) = (i32::from(p.rt_priority()), p.nice());
    // Linux check_same_owner: __task_cred under rcu_read_lock
    let owner = {
        let g = crate::sync::rcu::read_lock();
        let c = t.cred_rcu(&g);
        c.uid == euid || c.euid == euid
    };
    if !owner {
        return Err(KernelError::NotPermitted);
    }
    if cur_reset && !reset {
        return Err(KernelError::NotPermitted);
    }
    let limit = |r| {
        crate::task::rlimit::get_task_rlimit(t, r)
            .map_or(0, |l: crate::task::rlimit::RLimit| l.rlim_cur)
    };
    if is_rt_policy(policy) {
        let rtprio = limit(crate::task::rlimit::RLIMIT_RTPRIO);
        if policy != cur && rtprio == 0 {
            return Err(KernelError::NotPermitted);
        }
        if prio > cur_prio && prio as u64 > rtprio {
            return Err(KernelError::NotPermitted);
        }
    }
    if cur == SCHED_IDLE
        && policy != SCHED_IDLE
        && (20 - nice) as u64 > limit(crate::task::rlimit::RLIMIT_NICE)
    {
        return Err(KernelError::NotPermitted);
    }
    Ok(())
}

/// sys_sched_getparam - get scheduling parameters
///
/// Returns the scheduling parameters of the process specified by pid.
/// If pid is 0, returns the parameters of the calling process.
///
/// # Arguments
/// * `pid` - Process ID (0 = calling process)
/// * `param_ptr` - Pointer to sched_param struct to fill
///
/// # Returns
/// * 0 on success
/// * Negative errno on error
///
/// # Locking
/// Acquires TASKLIST lock briefly to read parameters.
pub fn sys_sched_getparam(pid: i64, param_ptr: UserPtr<SchedParam>) -> KernelResult<()> {
    use crate::uaccess::put_user;

    // pid < 0 is invalid
    if pid < 0 {
        return Err(KernelError::InvalidArgument);
    }

    // Validate param_ptr (EFAULT before ESRCH)
    if param_ptr.is_null() {
        return Err(KernelError::InvalidArgument);
    }
    if !access_ok(param_ptr.addr(), core::mem::size_of::<SchedParam>()) {
        return Err(KernelError::BadAddress);
    }

    let t = sched_target(pid)?;

    // Get the RT priority (0 for non-RT tasks)
    let rt_prio = super::percpu::lookup_task_rt_priority(&t).ok_or(KernelError::NoProcess)?;

    let param = SchedParam {
        sched_priority: rt_prio,
    };

    put_user::<SchedParam>(param_ptr.addr(), param)?;
    Ok(())
}

/// sys_sched_setparam - set scheduling parameters
///
/// Sets the scheduling parameters for the process specified by pid,
/// keeping the current scheduling policy.
/// If pid is 0, sets for the calling process.
///
/// # Arguments
/// * `pid` - Process ID (0 = calling process)
/// * `param_ptr` - Pointer to sched_param struct
///
/// # Returns
/// * 0 on success
/// * Negative errno on error
///
/// # Permission Model
/// - Root (euid=0): Can set any parameters
/// - Without CAP_SYS_NICE: see `check_setscheduler`
///
/// # Locking
/// Acquires TASKLIST lock to modify parameters.
pub fn sys_sched_setparam(pid: i64, param_ptr: UserPtr<SchedParam>) -> KernelResult<()> {
    use crate::uaccess::get_user;

    // pid < 0 is invalid
    if pid < 0 {
        return Err(KernelError::InvalidArgument);
    }

    // Validate param_ptr, read sched_param from user space
    if param_ptr.is_null() {
        return Err(KernelError::InvalidArgument);
    }
    let param: SchedParam = get_user::<SchedParam>(param_ptr.addr())?;

    let t = sched_target(pid)?;

    // Get current policy to preserve it
    let current_policy = super::percpu::lookup_task_policy(&t).ok_or(KernelError::NoProcess)?;

    check_setscheduler(
        &t,
        current_policy,
        param.sched_priority,
        super::percpu::current_cred().euid,
    )?;

    // Set the scheduler with current policy
    super::percpu::set_task_scheduler(&t, current_policy, param.sched_priority)
}

/// sys_sched_getaffinity - get CPU affinity mask
///
/// Returns the CPU affinity mask of the process specified by pid.
/// If pid is 0, returns the mask of the calling process.
///
/// # Arguments
/// * `pid` - Process ID (0 = calling process)
/// * `cpusetsize` - Size of the user buffer in bytes
/// * `mask_ptr` - Pointer to user buffer for the CPU mask
///
/// # Returns
/// * Number of bytes written on success (minimum of cpusetsize and sizeof(cpu_set_t))
/// * Negative errno on error
///
/// # Locking
/// Acquires TASKLIST lock briefly to read affinity mask.
pub fn sys_sched_getaffinity(
    pid: i64,
    cpusetsize: u64,
    mask_ptr: UserPtr<u8>,
) -> KernelResult<i64> {
    use crate::uaccess::copy_to_user;

    // Room for nr_cpu_ids bits, in whole longs (Linux)
    if cpusetsize.saturating_mul(8) < u64::from(crate::cpu::nr_cpu_ids())
        || !cpusetsize.is_multiple_of(8)
    {
        return Err(KernelError::InvalidArgument);
    }

    // Linux sched_getaffinity -> find_process_by_pid(pid): negative pid is ESRCH
    if pid < 0 {
        return Err(KernelError::NoProcess);
    }

    let t = sched_target(pid)?;

    // The allowed CPUs that are up (Linux: & cpu_active_mask)
    let mask = super::percpu::lookup_task_cpus_allowed(&t)
        .ok_or(KernelError::NoProcess)?
        .and(&crate::smp::active_cpus());

    // min(len, cpumask_size()) bytes
    let len = (cpusetsize as usize).min(cpumask_size());
    let mut bytes = alloc::vec::Vec::with_capacity(len);
    for w in mask.words() {
        bytes.extend_from_slice(&w.to_ne_bytes());
    }
    copy_to_user(mask_ptr.addr(), &bytes[..len])?;
    Ok(len as i64)
}

/// Bytes of a kernel cpumask: nr_cpu_ids bits in whole longs (Linux
/// cpumask_size)
fn cpumask_size() -> usize {
    (crate::cpu::nr_cpu_ids() as usize).div_ceil(64) * 8
}

/// sys_sched_setaffinity - set CPU affinity mask
///
/// Sets the CPU affinity mask for the process specified by pid.
/// If pid is 0, sets for the calling process.
///
/// # Arguments
/// * `pid` - Process ID (0 = calling process)
/// * `cpusetsize` - Size of the user buffer in bytes
/// * `mask_ptr` - Pointer to user buffer containing the CPU mask
///
/// # Returns
/// * 0 on success
/// * Negative errno on error
///
/// # Permission Model
/// - Can always set own affinity
/// - Setting another process's affinity requires CAP_SYS_NICE (or root)
///
/// # Locking
/// Acquires TASKLIST lock to modify affinity mask.
pub fn sys_sched_setaffinity(pid: i64, cpusetsize: u64, mask_ptr: UserPtr<u8>) -> KernelResult<()> {
    use crate::uaccess::copy_from_user;

    // Up to cpumask_size() bytes; a shorter mask is zero-extended
    // (Linux get_user_cpu_mask, checked before pid lookup)
    let len = (cpusetsize as usize).min(cpumask_size());
    let mut bytes = alloc::vec![0u8; cpumask_size()];
    copy_from_user(&mut bytes[..len], mask_ptr.addr(), len)?;
    let words: alloc::vec::Vec<u64> = bytes
        .as_chunks::<8>()
        .0
        .iter()
        .map(|c| u64::from_ne_bytes(*c))
        .collect();
    let mask = crate::util::cpumask::CpuSet::from_words(&words);

    // Linux sched_setaffinity -> find_process_by_pid(pid): negative pid is ESRCH
    if pid < 0 {
        return Err(KernelError::NoProcess);
    }

    let t = sched_target(pid)?;

    // Linux sched_setaffinity: the caller's own tasks (check_same_owner:
    // its euid is their uid or euid) or CAP_SYS_NICE
    let euid = super::percpu::current_cred().euid;
    let owner = {
        let g = crate::sync::rcu::read_lock();
        let c = t.cred_rcu(&g);
        c.uid == euid || c.euid == euid
    };
    if !owner && !super::capable(super::CAP_SYS_NICE) {
        return Err(KernelError::NotPermitted);
    }

    // Set the CPU affinity mask
    super::percpu::set_task_cpus_allowed(&t, mask)
}

/// sys_sched_get_priority_max - return maximum RT priority for a scheduling policy
/// (Linux kernel/sched/syscalls.c: MAX_RT_PRIO - 1 = 99 for FIFO/RR, 0 for others)
pub fn sys_sched_get_priority_max(policy: i32) -> KernelResult<i64> {
    use super::{SCHED_BATCH, SCHED_DEADLINE, SCHED_FIFO, SCHED_IDLE, SCHED_NORMAL, SCHED_RR};
    match policy {
        SCHED_FIFO | SCHED_RR => Ok(99),
        SCHED_NORMAL | SCHED_BATCH | SCHED_IDLE | SCHED_DEADLINE => Ok(0),
        _ => Err(KernelError::InvalidArgument),
    }
}

/// sys_sched_get_priority_min - return minimum RT priority for a scheduling policy
/// (Linux kernel/sched/syscalls.c: 1 for FIFO/RR, 0 for others)
pub fn sys_sched_get_priority_min(policy: i32) -> KernelResult<i64> {
    use super::{SCHED_BATCH, SCHED_DEADLINE, SCHED_FIFO, SCHED_IDLE, SCHED_NORMAL, SCHED_RR};
    match policy {
        SCHED_FIFO | SCHED_RR => Ok(1),
        SCHED_NORMAL | SCHED_BATCH | SCHED_IDLE | SCHED_DEADLINE => Ok(0),
        _ => Err(KernelError::InvalidArgument),
    }
}

/// sys_sched_rr_get_interval - get round-robin time quantum
///
/// Returns the round-robin time quantum for the process specified by pid.
/// If pid is 0, returns for the calling process.
///
/// For non-SCHED_RR tasks, returns 0.
///
/// # Arguments
/// * `pid` - Process ID (0 = calling process)
/// * `tp_ptr` - Pointer to timespec structure to fill
///
/// # Returns
/// * 0 on success
/// * Negative errno on error
///
/// # Locking
/// Acquires TASKLIST lock briefly to read policy.
pub fn sys_sched_rr_get_interval(pid: i64, tp_ptr: UserPtr<LinuxTimespec>) -> KernelResult<()> {
    use crate::uaccess::put_user;

    // pid < 0 is invalid
    if pid < 0 {
        return Err(KernelError::InvalidArgument);
    }

    // Validate tp_ptr (EFAULT before ESRCH)
    if tp_ptr.is_null() {
        return Err(KernelError::InvalidArgument);
    }
    if !access_ok(tp_ptr.addr(), core::mem::size_of::<LinuxTimespec>()) {
        return Err(KernelError::BadAddress);
    }

    let t = sched_target(pid)?;

    // Get the scheduling policy
    let policy = super::percpu::lookup_task_policy(&t).ok_or(KernelError::NoProcess)?;

    // Only SCHED_RR has a meaningful time quantum
    let base_policy = policy & !super::SCHED_RESET_ON_FORK;
    let time_slice_ns = if base_policy == super::SCHED_RR {
        super::RR_TIMESLICE_NS
    } else {
        0
    };

    let ts = LinuxTimespec::from_ns(time_slice_ns);

    put_user::<LinuxTimespec>(tp_ptr.addr(), ts)?;
    Ok(())
}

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
    use super::{IOPRIO_WHO_PGRP, IOPRIO_WHO_PROCESS, IOPRIO_WHO_USER};

    let ioprio = ioprio as u16;
    super::ioprio_check_cap(ioprio)?;

    match which {
        IOPRIO_WHO_PROCESS => {
            let tid =
                super::pid::from_vnr_or(who as u64, current_tid()).ok_or(KernelError::NoProcess)?;
            let t = super::tasklist::find_task(tid).ok_or(KernelError::NoProcess)?;
            if !ioprio_owner_ok(&t) {
                return Err(KernelError::NotPermitted);
            }
            super::set_task_ioprio(&t, ioprio)
        }
        IOPRIO_WHO_PGRP => {
            // Set ioprio for all processes in a process group
            let pgid = super::pid::from_vnr_or(who as u64, super::percpu::current_pgid())
                .ok_or(KernelError::NoProcess)?;

            // A thread reaped since the group was gathered is skipped
            // (Linux walks the group under tasklist_lock and never sees
            // it); ESRCH if none was left
            let mut found = false;
            for t in &super::pgrp::pgrp_tasks(pgid) {
                if super::tasklist::TASKLIST.read().view(t).is_none() {
                    continue;
                }
                if !ioprio_owner_ok(t) {
                    return Err(KernelError::NotPermitted);
                }
                super::set_task_ioprio(t, ioprio)?;
                found = true;
            }
            if found {
                Ok(())
            } else {
                Err(KernelError::NoProcess)
            }
        }
        IOPRIO_WHO_USER => {
            // Set ioprio for all processes of a user - not fully implemented
            // Just return success for simplicity
            Ok(())
        }
        _ => Err(KernelError::InvalidArgument),
    }
}

/// May the caller change task `t`'s I/O priority (Linux
/// set_task_ioprio): its uid is the caller's euid or uid, or the caller
/// has CAP_SYS_NICE; its credentials read under RCU (__task_cred)
fn ioprio_owner_ok(t: &Task) -> bool {
    let me = super::percpu::current_cred();
    let ok = {
        let g = crate::sync::rcu::read_lock();
        let tc = t.cred_rcu(&g);
        tc.uid == me.euid || tc.uid == me.uid
    };
    ok || super::capable(super::CAP_SYS_NICE)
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
    use super::{
        IOPRIO_DEFAULT, IOPRIO_WHO_PGRP, IOPRIO_WHO_PROCESS, IOPRIO_WHO_USER, get_task_io_context,
    };

    match which {
        IOPRIO_WHO_PROCESS => {
            let tid =
                super::pid::from_vnr_or(who as u64, current_tid()).ok_or(KernelError::NoProcess)?;
            let t = super::tasklist::find_task(tid).ok_or(KernelError::NoProcess)?;
            let ioprio = get_task_io_context(&t).map_or(IOPRIO_DEFAULT, |c| c.get_ioprio());
            Ok(i64::from(ioprio))
        }
        IOPRIO_WHO_PGRP => {
            let pgid = super::pid::from_vnr_or(who as u64, super::percpu::current_pgid())
                .ok_or(KernelError::NoProcess)?;

            let tasks = super::pgrp::pgrp_tasks(pgid);
            if tasks.is_empty() {
                return Err(KernelError::NoProcess);
            }

            // Return the highest priority (lowest class value, then highest level)
            let mut best_ioprio = IOPRIO_DEFAULT;
            for t in &tasks {
                if let Some(ctx) = get_task_io_context(t) {
                    let ioprio = ctx.get_ioprio();
                    // Compare: lower class is higher priority
                    if ioprio < best_ioprio {
                        best_ioprio = ioprio;
                    }
                }
            }
            Ok(i64::from(best_ioprio))
        }
        IOPRIO_WHO_USER => {
            // Get highest ioprio for all processes of a user - not fully implemented
            // Return default for simplicity
            Ok(i64::from(IOPRIO_DEFAULT))
        }
        _ => Err(KernelError::InvalidArgument),
    }
}
