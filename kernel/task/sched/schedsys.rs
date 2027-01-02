//! Scheduler and priority syscalls: getpriority, setpriority,
//! sched_getscheduler, sched_setscheduler, sched_getparam,
//! sched_setparam, sched_getaffinity, sched_setaffinity,
//! sched_get_priority_max, sched_get_priority_min,
//! sched_rr_get_interval, sched_yield and getcpu

use super::core::SchedAttr;
use super::entity::SchedParam;
use crate::task::Task;
use crate::task::current::{current_euid, current_pgid, current_pid_ns, current_tid, current_uid};
use crate::task::tasklist::TaskRef;
use crate::time::uapi::LinuxTimespec;
use crate::uaccess::UserPtr;
use crate::util::error::{KernelError, KernelResult};

/// sys_sched_yield - yield the processor
///
/// Causes the calling thread to relinquish the CPU. The thread is moved
/// to the end of the queue for its priority and a new thread gets to run.
pub fn sys_sched_yield() {
    super::yield_now();
}

/// sys_getcpu - the CPU the calling thread runs on and that CPU's NUMA
/// node, each stored if its pointer is not NULL (EFAULT if a store
/// fails). No lock: the CPU number is this CPU's own, as Linux reads
/// raw_smp_processor_id().
pub fn sys_getcpu(cpup: UserPtr<u32>, nodep: UserPtr<u32>) -> KernelResult<()> {
    use crate::uaccess::put_user;
    let cpu = crate::cpu::this_id();

    if !cpup.is_null() {
        put_user::<u32>(cpup.addr(), cpu)?;
    }
    if !nodep.is_null() {
        let node = crate::mm::alloc::numa::cpu_node(cpu);
        put_user::<u32>(nodep.addr(), node)?;
    }
    Ok(())
}

/// sys_getpriority - 20 - nice (1 to 40, never negative) of the thread
/// `which` and `who` name; of several, the highest (Linux: the largest
/// 20 - nice). ESRCH if they name none, EINVAL for a bad `which`.
pub fn sys_getpriority(which: i32, who: i32) -> KernelResult<i64> {
    let mut best = None;
    for_each_prio_task(which, who, |t| {
        best = best.max(super::core::lookup_task_nice(t).map(|n| i64::from(20 - n)));
    })?;
    best.ok_or(KernelError::NoProcess)
}

/// Run `f` on each thread `which` and `who` name for getpriority and
/// setpriority (the caller's numbers; 0 is the calling thread, its
/// process group or its user), walked in place with nothing allocated,
/// as Linux does: one thread found under RCU, a process group's threads
/// under TASKLIST's read lock (do_each_pid_thread under tasklist_lock),
/// a user's under RCU. `f` takes no TASKLIST and only spin locks.
/// EINVAL for a bad `which`.
fn for_each_prio_task(which: i32, who: i32, mut f: impl FnMut(&Task)) -> KernelResult<()> {
    use super::entity::{PRIO_PGRP, PRIO_PROCESS, PRIO_USER};
    use crate::task::pid::{find_pgrp, from_vnr_or};
    // `who` is an int (id_t): a negative pid or pgid names none
    let id = u64::from(who as u32);
    match which {
        PRIO_PROCESS if who >= 0 => {
            let tid = from_vnr_or(id, current_tid());
            if let Some(t) = tid.and_then(crate::task::tasklist::find_task) {
                f(&t);
            }
        }
        PRIO_PGRP if who >= 0 => {
            let pgid = from_vnr_or(id, current_pgid());
            if let Some(pg) = pgid.and_then(|n| find_pgrp(crate::ns::init_pid_ns(), n)) {
                let table = crate::task::tasklist::TASKLIST.read();
                for t in table.pgrp_threads(&pg) {
                    f(t.task);
                }
            }
        }
        PRIO_PROCESS | PRIO_PGRP => {}
        PRIO_USER => for_each_user_task(id, f),
        _ => return Err(KernelError::InvalidArgument),
    }
    Ok(())
}

/// Run `f` on each thread whose real uid is `who` (0: the caller's) and
/// that the caller's pid namespace numbers, for PRIO_USER: the task
/// list walked under RCU alone (Linux set/getpriority:
/// for_each_process_thread under rcu_read_lock, uid_eq(task_uid(p),
/// uid) && task_pid_vnr(p)); `f` takes only spin locks
fn for_each_user_task(who: u64, mut f: impl FnMut(&Task)) {
    let uid = if who == 0 {
        current_uid()
    } else {
        crate::task::Uid::new(who as u32)
    };
    let ns = current_pid_ns();
    let g = crate::sync::rcu::read_lock();
    for t in crate::task::tasklist::for_each_task_rcu(&g) {
        if t.cred_rcu(&g).uid == uid && t.pid_nr_ns(ns, &g) != 0 {
            f(t);
        }
    }
}

/// Set task `t`'s nice value (Linux set_one_prio): EPERM unless the
/// caller's euid is its uid or euid or the caller has CAP_SYS_NICE;
/// EACCES for a lower nice beyond RLIMIT_NICE without CAP_SYS_NICE.
/// `error` is the result so far: a success turns ESRCH into Ok. The
/// caller may hold TASKLIST's read lock (the group walk, as Linux under
/// tasklist_lock) or RCU read lock: only RCU, the rlimit leaf, the task's
/// pi_lock / run-queue lock, and (if blocked on a PI lock) `RtMutex.wait_lock`
/// are taken.
fn set_one_prio(
    t: &Task,
    niceval: i32,
    caller_euid: crate::task::Uid,
    error: KernelResult<()>,
) -> KernelResult<()> {
    use crate::task::{CAP_SYS_NICE, capable};
    let Some(cur_nice) = super::core::lookup_task_nice(t) else {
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
    // Linux can_nice: 20 - nice within the target's RLIMIT_NICE (its
    // signal struct borrowed: the caller may hold TASKLIST, under
    // which nothing is released)
    let rlim = t
        .signal()
        .and_then(|s| s.get_rlimit(crate::task::rlimit::RLIMIT_NICE))
        .map_or(crate::task::rlimit::RLIM_INFINITY, |r| r.rlim_cur);
    let lower = niceval < cur_nice;
    if lower && (20 - niceval) as u64 > rlim && !capable(CAP_SYS_NICE) {
        return Err(KernelError::PermissionDenied);
    }
    super::core::set_task_nice(t, niceval)?;
    match error {
        Err(KernelError::NoProcess) => Ok(()),
        e => e,
    }
}

/// sys_setpriority - set the nice value (clamped to -20..=19) of every
/// thread `which` and `who` name (Linux set_one_prio each): the first
/// success clears ESRCH, an error stays. EINVAL for a bad `which`.
pub fn sys_setpriority(which: i32, who: i32, niceval: i32) -> KernelResult<()> {
    use super::entity::{PRIO_MAX, PRIO_MIN};
    let niceval = niceval.clamp(PRIO_MIN, PRIO_MAX);
    let caller_euid = current_euid();
    let mut ret = Err(KernelError::NoProcess);
    for_each_prio_task(which, who, |t| {
        ret = set_one_prio(t, niceval, caller_euid, ret);
    })?;
    ret
}

/// sys_sched_getscheduler - the scheduling policy (SCHED_*) of the
/// thread `pid` names (0: the caller). EINVAL for a negative pid, ESRCH
/// for none.
pub fn sys_sched_getscheduler(pid: i32) -> KernelResult<i64> {
    let pid = i64::from(pid);
    if pid < 0 {
        return Err(KernelError::InvalidArgument);
    }

    let t = sched_target(pid)?;
    let policy = super::core::lookup_task_policy(&t).ok_or(KernelError::NoProcess)?;
    Ok(i64::from(policy))
}

/// sched_setscheduler(2): a negative policy is EINVAL at once (Linux:
/// it is sched_setparam's marker inside the kernel)
pub fn sys_sched_setscheduler(
    pid: i32,
    policy: i32,
    param_ptr: UserPtr<SchedParam>,
) -> KernelResult<()> {
    if policy < 0 {
        return Err(KernelError::InvalidArgument);
    }
    do_setscheduler(pid, Some(policy), param_ptr)
}

/// sched_setscheduler and sched_setparam (`policy` None: the task
/// keeps its own) in Linux do_sched_setscheduler's order: EINVAL for a
/// NULL `param_ptr` or a negative pid, EFAULT for the copy in, ESRCH
/// for the task, then __sched_setscheduler's EINVAL for a policy or
/// priority that cannot be (`SchedAttr::new`), and the permission
/// checks last
fn do_setscheduler(
    pid: i32,
    policy: Option<i32>,
    param_ptr: UserPtr<SchedParam>,
) -> KernelResult<()> {
    use crate::uaccess::get_user;
    if param_ptr.is_null() || pid < 0 {
        return Err(KernelError::InvalidArgument);
    }
    let param: SchedParam = get_user::<SchedParam>(param_ptr.addr())?;
    let t = sched_target(i64::from(pid))?;
    let policy = match policy {
        Some(p) => p,
        None => super::core::lookup_task_policy(&t).ok_or(KernelError::NoProcess)?,
    };
    let attr = SchedAttr::new(policy, param.sched_priority)?;
    check_setscheduler(&t, attr, current_euid())?;
    super::core::set_task_scheduler(&t, attr)
}

/// The task a sched syscall's `pid` names (the caller's number, 0 the
/// caller; Linux find_process_by_pid): ESRCH if none
fn sched_target(pid: i64) -> KernelResult<TaskRef> {
    let tid =
        crate::task::pid::from_vnr_or(pid as u64, current_tid()).ok_or(KernelError::NoProcess)?;
    crate::task::tasklist::find_task(tid).ok_or(KernelError::NoProcess)
}

/// May the caller give task `t` `policy` at rt priority `prio` (Linux
/// user_check_sched_setscheduler): with CAP_SYS_NICE anything; else
/// only its own tasks (check_same_owner: its euid is their uid or euid),
/// an rt policy within RLIMIT_RTPRIO (none to switch to one, and no
/// raise past it), leaving SCHED_IDLE only as far as RLIMIT_NICE allows
/// its nice, and never clearing its SCHED_RESET_ON_FORK
fn check_setscheduler(t: &Task, attr: SchedAttr, euid: crate::task::Uid) -> KernelResult<()> {
    use super::entity::{SCHED_IDLE, is_rt_policy};
    use crate::task::{CAP_SYS_NICE, capable};
    if capable(CAP_SYS_NICE) {
        return Ok(());
    }
    let (policy, reset) = (attr.policy(), attr.reset_on_fork());
    let prio = i32::from(attr.rt_priority());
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

/// sched_getparam(2), in Linux's order: EINVAL for a NULL `param_ptr`
/// or a negative pid, ESRCH for the task, and only then the copy out
/// (EFAULT); the rt priority, 0 for a task that is not rt
pub fn sys_sched_getparam(pid: i32, param_ptr: UserPtr<SchedParam>) -> KernelResult<()> {
    use crate::uaccess::put_user;
    if param_ptr.is_null() || pid < 0 {
        return Err(KernelError::InvalidArgument);
    }
    let t = sched_target(i64::from(pid))?;
    let rt_prio = super::core::lookup_task_rt_priority(&t).ok_or(KernelError::NoProcess)?;
    let param = SchedParam {
        sched_priority: rt_prio,
    };
    put_user::<SchedParam>(param_ptr.addr(), param)?;
    Ok(())
}

/// Minimum `struct sched_attr` size (Linux `SCHED_ATTR_SIZE_VER0`).
const SCHED_ATTR_SIZE_VER0: u32 = 48;
/// Version 1 `struct sched_attr` size including uclamp fields (`SCHED_ATTR_SIZE_VER1`).
const SCHED_ATTR_SIZE_VER1: u32 = 56;

const SCHED_FLAG_RESET_ON_FORK: u64 = 0x01;
const SCHED_FLAG_KEEP_POLICY: u64 = 0x08;
const SCHED_FLAG_KEEP_PARAMS: u64 = 0x10;
const SCHED_FLAG_UTIL_CLAMP_MIN: u64 = 0x20;
const SCHED_FLAG_UTIL_CLAMP_MAX: u64 = 0x40;
const SCHED_FLAG_KNOWN: u64 = SCHED_FLAG_RESET_ON_FORK
    | SCHED_FLAG_KEEP_POLICY
    | SCHED_FLAG_KEEP_PARAMS
    | SCHED_FLAG_UTIL_CLAMP_MIN
    | SCHED_FLAG_UTIL_CLAMP_MAX;

/// Linux `struct sched_attr` (v1, 56 bytes).
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct UserSchedAttr {
    size: u32,
    sched_policy: u32,
    sched_flags: u64,
    sched_nice: i32,
    sched_priority: u32,
    sched_runtime: u64,
    sched_deadline: u64,
    sched_period: u64,
    sched_util_min: u32,
    sched_util_max: u32,
}
crate::pod!(UserSchedAttr {
    size,
    sched_policy,
    sched_flags,
    sched_nice,
    sched_priority,
    sched_runtime,
    sched_deadline,
    sched_period,
    sched_util_min,
    sched_util_max
});

/// `sched_setattr(pid, uattr, flags)` (Linux `kernel/sched/syscalls.c`).
pub fn sys_sched_setattr(pid: i32, uattr: UserPtr<u8>, flags: u32) -> KernelResult<()> {
    use super::entity::{PRIO_MAX, PRIO_MIN, SCHED_RESET_ON_FORK, is_rt_policy};
    use crate::uaccess::{copy_struct_from_user, get_user, put_user};

    if uattr.is_null() || pid < 0 || flags != 0 {
        return Err(KernelError::InvalidArgument);
    }
    let usize_field: u32 = get_user::<u32>(uattr.addr())?;
    let usize_arg = if usize_field == 0 {
        SCHED_ATTR_SIZE_VER0
    } else {
        usize_field
    };
    if usize_arg < SCHED_ATTR_SIZE_VER0 || usize_arg as usize > crate::mm::PAGE_SIZE as usize {
        let _ = put_user::<u32>(uattr.addr(), SCHED_ATTR_SIZE_VER1);
        return Err(KernelError::ArgListTooLong);
    }
    let mut ua = match copy_struct_from_user::<UserSchedAttr>(uattr.addr(), usize_arg as usize) {
        Ok(v) => v,
        Err(None) => {
            let _ = put_user::<u32>(uattr.addr(), SCHED_ATTR_SIZE_VER1);
            return Err(KernelError::ArgListTooLong);
        }
        Err(Some(e)) => return Err(e.into()),
    };
    if ua.sched_flags & !SCHED_FLAG_KNOWN != 0 {
        return Err(KernelError::InvalidArgument);
    }

    let t = sched_target(i64::from(pid))?;
    if ua.sched_flags & SCHED_FLAG_KEEP_POLICY != 0 {
        let cur = super::core::lookup_task_policy(&t).ok_or(KernelError::NoProcess)?;
        ua.sched_policy = cur as u32;
    }
    if ua.sched_flags & SCHED_FLAG_KEEP_PARAMS != 0 {
        ua.sched_nice = super::core::lookup_task_nice(&t).ok_or(KernelError::NoProcess)?;
        ua.sched_priority =
            super::core::lookup_task_rt_priority(&t).ok_or(KernelError::NoProcess)? as u32;
    }

    let mut policy = ua.sched_policy as i32;
    if ua.sched_flags & SCHED_FLAG_RESET_ON_FORK != 0 {
        policy |= SCHED_RESET_ON_FORK;
    }
    let prio = i32::try_from(ua.sched_priority).map_err(|_| KernelError::InvalidArgument)?;
    let attr = SchedAttr::new(policy, prio)?;
    if !is_rt_policy(policy) && !(PRIO_MIN..=PRIO_MAX).contains(&ua.sched_nice) {
        return Err(KernelError::InvalidArgument);
    }

    check_setscheduler(&t, attr, current_euid())?;
    super::core::set_task_scheduler(&t, attr)?;
    if !is_rt_policy(policy) && (ua.sched_flags & SCHED_FLAG_KEEP_PARAMS == 0) {
        set_one_prio(&t, ua.sched_nice, current_euid(), Ok(()))?;
    }
    Ok(())
}

/// `sched_getattr(pid, uattr, size, flags)` (Linux `kernel/sched/syscalls.c`).
pub fn sys_sched_getattr(pid: i32, uattr: UserPtr<u8>, size: u32, flags: u32) -> KernelResult<()> {
    use crate::uaccess::copy_to_user;
    use crate::util::pod::IntoBytes;

    if uattr.is_null()
        || pid < 0
        || flags != 0
        || size < SCHED_ATTR_SIZE_VER0
        || size as usize > crate::mm::PAGE_SIZE as usize
    {
        return Err(KernelError::InvalidArgument);
    }
    let t = sched_target(i64::from(pid))?;
    let policy = super::core::lookup_task_policy(&t).ok_or(KernelError::NoProcess)?;
    let nice = super::core::lookup_task_nice(&t).ok_or(KernelError::NoProcess)?;
    let rt_prio = super::core::lookup_task_rt_priority(&t).ok_or(KernelError::NoProcess)?;
    let reset = t.se.reset_on_fork();

    let copy_len = (size as usize).min(core::mem::size_of::<UserSchedAttr>());
    let out = UserSchedAttr {
        size: copy_len as u32,
        sched_policy: policy as u32,
        sched_flags: if reset { SCHED_FLAG_RESET_ON_FORK } else { 0 },
        sched_nice: nice,
        sched_priority: rt_prio as u32,
        sched_runtime: 0,
        sched_deadline: 0,
        sched_period: 0,
        sched_util_min: 0,
        sched_util_max: 1024,
    };
    copy_to_user(uattr.addr(), &out.as_bytes()[..copy_len])?;
    if size as usize > copy_len {
        let zeros = [0u8; 64];
        let mut off = copy_len;
        while off < size as usize {
            let chunk = (size as usize - off).min(zeros.len());
            let dst = uattr
                .addr()
                .checked_add(off as u64)
                .ok_or(KernelError::BadAddress)?;
            copy_to_user(dst, &zeros[..chunk])?;
            off += chunk;
        }
    }
    Ok(())
}

/// sched_setparam(2): a new rt priority under the task's own policy
pub fn sys_sched_setparam(pid: i32, param_ptr: UserPtr<SchedParam>) -> KernelResult<()> {
    do_setscheduler(pid, None, param_ptr)
}

/// sys_sched_getaffinity - the CPUs the thread `pid` names (0: the
/// caller) may run on that are up, copied to `mask_ptr`. Returns the
/// bytes written: the smaller of `cpusetsize` and the kernel's mask
/// size.
pub fn sys_sched_getaffinity(
    pid: i32,
    cpusetsize: u32,
    mask_ptr: UserPtr<u8>,
) -> KernelResult<i64> {
    use crate::uaccess::copy_to_user;
    let pid = i64::from(pid);
    let cpusetsize = u64::from(cpusetsize);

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
    let mask = super::core::lookup_task_cpus_allowed(&t)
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

/// sys_sched_setaffinity - set the CPUs the thread `pid` names (0: the
/// caller) may run on. The caller's own tasks, or any with
/// CAP_SYS_NICE (EPERM).
pub fn sys_sched_setaffinity(pid: i32, cpusetsize: u32, mask_ptr: UserPtr<u8>) -> KernelResult<()> {
    use crate::uaccess::copy_from_user;
    let pid = i64::from(pid);
    let cpusetsize = u64::from(cpusetsize);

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
    let euid = current_euid();
    let owner = {
        let g = crate::sync::rcu::read_lock();
        let c = t.cred_rcu(&g);
        c.uid == euid || c.euid == euid
    };
    if !owner && !crate::task::capable(crate::task::CAP_SYS_NICE) {
        return Err(KernelError::NotPermitted);
    }

    super::core::set_task_cpus_allowed(&t, mask)
}

/// sys_sched_get_priority_max - return maximum RT priority for a scheduling policy
/// (Linux kernel/sched/syscalls.c: MAX_RT_PRIO - 1 = 99 for FIFO/RR, 0 for others)
pub fn sys_sched_get_priority_max(policy: i32) -> KernelResult<i64> {
    use super::entity::{
        SCHED_BATCH, SCHED_DEADLINE, SCHED_FIFO, SCHED_IDLE, SCHED_NORMAL, SCHED_RR,
    };
    match policy {
        SCHED_FIFO | SCHED_RR => Ok(99),
        SCHED_NORMAL | SCHED_BATCH | SCHED_IDLE | SCHED_DEADLINE => Ok(0),
        _ => Err(KernelError::InvalidArgument),
    }
}

/// sys_sched_get_priority_min - return minimum RT priority for a scheduling policy
/// (Linux kernel/sched/syscalls.c: 1 for FIFO/RR, 0 for others)
pub fn sys_sched_get_priority_min(policy: i32) -> KernelResult<i64> {
    use super::entity::{
        SCHED_BATCH, SCHED_DEADLINE, SCHED_FIFO, SCHED_IDLE, SCHED_NORMAL, SCHED_RR,
    };
    match policy {
        SCHED_FIFO | SCHED_RR => Ok(1),
        SCHED_NORMAL | SCHED_BATCH | SCHED_IDLE | SCHED_DEADLINE => Ok(0),
        _ => Err(KernelError::InvalidArgument),
    }
}

/// sched_rr_get_interval(2), in Linux's order: EINVAL for a negative
/// pid, ESRCH for the task, and only then the copy out (EFAULT, for a
/// NULL `tp_ptr` too); the interval is `rr_interval`'s
pub fn sys_sched_rr_get_interval(pid: i32, tp_ptr: UserPtr<LinuxTimespec>) -> KernelResult<()> {
    use crate::uaccess::put_user;
    if pid < 0 {
        return Err(KernelError::InvalidArgument);
    }
    let t = sched_target(i64::from(pid))?;
    let ts = LinuxTimespec::from_ns(super::core::rr_interval(&t));
    put_user::<LinuxTimespec>(tp_ptr.addr(), ts)?;
    Ok(())
}
