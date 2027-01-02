//! Resource usage, system info, and process CPU-time syscalls (`sysinfo`,
//! `times`, `getrusage`)

use crate::signal::RusageCounters;
use crate::task::current::{current, current_pid};
use crate::task::sched::{cputime, get_ticks};
use crate::task::tasklist::task_count;
use crate::task::tasklist::{GlobalTaskTable, TASKLIST};
use crate::task::{Pid, Task};
use crate::time::uapi::LinuxTimeval;
use crate::uaccess::UserPtr;
use crate::util::error::{KernelError, KernelResult};
use crate::util::pod::FromBytes;
use core::sync::atomic::Ordering;

/// Snapshot of a single task's lock-free atomic rusage counters (faults,
/// block I/O, context switches) with `maxrss = 0`.
///
/// Safe when `t`'s `Mm` is already torn down or when `alloc_lock` must not be
/// taken (for example, around `siglock` in `tasklist::unhash`).
pub fn task_rusage_counters_no_mm(t: &Task) -> RusageCounters {
    RusageCounters {
        min_flt: t.min_flt.load(Ordering::Relaxed),
        maj_flt: t.maj_flt.load(Ordering::Relaxed),
        inblock: t.inblock.load(Ordering::Relaxed),
        oublock: t.oublock.load(Ordering::Relaxed),
        nvcsw: t.nvcsw.load(Ordering::Relaxed),
        nivcsw: t.nivcsw.load(Ordering::Relaxed),
        maxrss: 0,
    }
}

/// Snapshot of a single task's non-time rusage counters (faults, block I/O,
/// context switches, and its `Mm`'s peak RSS if still attached).
pub fn task_rusage_counters(t: &Task) -> RusageCounters {
    let mut c = task_rusage_counters_no_mm(t);
    c.maxrss = crate::mm::get_task_mm(t).map_or(0, |m| m.hiwater_rss());
    c
}

/// Convert raw CPU times (ns) and [`RusageCounters`] into a Linux `Rusage`
/// (`ru_maxrss` is reported in KiB, matching Linux `maxrss << (PAGE_SHIFT - 10)`).
pub fn rusage_from((utime_ns, stime_ns): (u64, u64), c: RusageCounters) -> Rusage {
    const KB_PER_PAGE: u64 = crate::mm::PAGE_SIZE / 1024;
    Rusage {
        ru_utime: LinuxTimeval::from_ns(utime_ns),
        ru_stime: LinuxTimeval::from_ns(stime_ns),
        ru_maxrss: c.maxrss.saturating_mul(KB_PER_PAGE) as i64,
        ru_minflt: c.min_flt as i64,
        ru_majflt: c.maj_flt as i64,
        ru_inblock: c.inblock as i64,
        ru_oublock: c.oublock as i64,
        ru_nvcsw: c.nvcsw as i64,
        ru_nivcsw: c.nivcsw as i64,
        ..Rusage::default()
    }
}

/// Aggregate non-time rusage counters for process `pid` (dead threads + all
/// live threads + peak RSS), `TASKLIST` held.
pub fn group_rusage_counters(
    table: &GlobalTaskTable,
    pid: Pid,
    sig: Option<&crate::signal::SignalStruct>,
) -> RusageCounters {
    let mut c = sig.map_or_default(|s| s.dead_rusage(table));
    for t in table.threads(pid) {
        c.accumulate(task_rusage_counters(t.task));
    }
    c
}

/// Task `t`'s (utime_ns, stime_ns), adjusted (Linux
/// task_cputime_adjusted); (0, 0) once it is reaped
fn get_task_times(t: &Task) -> (u64, u64) {
    if t.pid_alive() {
        cputime::task_cputime_adjusted(t)
    } else {
        (0, 0)
    }
}

/// Process `pid`'s (utime_ns, stime_ns), adjusted (Linux
/// thread_group_cputime_adjusted)
fn get_process_times(pid: Pid) -> (u64, u64) {
    let table = TASKLIST.read();
    cputime::thread_group_cputime_adjusted(&table, pid)
}

/// Process `pid`'s times and counters with its reaped children's, `TASKLIST`
/// held (Linux `getrusage(p, RUSAGE_BOTH)` for `wait4` / `waitid`).
pub fn rusage_both_raw(table: &GlobalTaskTable, pid: Pid) -> ((u64, u64), RusageCounters) {
    let ((u, s), sig) = cputime::group_adjusted(table, pid);
    let mut c = group_rusage_counters(table, pid, sig.as_deref());
    let (cu, cs) = sig.as_ref().map_or((0, 0), |g| g.child_times(table));
    if let Some(g) = &sig {
        c.accumulate(g.child_rusage(table));
    }
    ((u.saturating_add(cu), s.saturating_add(cs)), c)
}

/// Process `pid`'s full `Rusage` with its reaped children's, `TASKLIST` held.
pub fn rusage_both(table: &GlobalTaskTable, pid: Pid) -> Rusage {
    let (times, counters) = rusage_both_raw(table, pid);
    rusage_from(times, counters)
}

/// The calling process's children's CPU time (cutime, cstime)
fn children_times() -> (u64, u64) {
    let table = TASKLIST.read();
    table
        .view(&current())
        .and_then(|t| t.task.signal().cloned())
        .map_or((0, 0), |s| s.child_times(&table))
}

/// Linux sysinfo structure (matches Linux kernel struct sysinfo layout)
///
/// Used by the sysinfo(2) syscall to return system-wide statistics.
/// All padding is explicit so no uninitialized bytes reach userspace.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct SysInfo {
    /// Seconds since boot
    pub uptime: i64,
    /// 1, 5, and 15 minute load averages (fixed-point)
    pub loads: [u64; 3],
    /// Total usable main memory size
    pub totalram: u64,
    /// Available memory size
    pub freeram: u64,
    /// Amount of shared memory (0 for us)
    pub sharedram: u64,
    /// Memory used by buffers (0 for us)
    pub bufferram: u64,
    /// Total swap space size (0 for us)
    pub totalswap: u64,
    /// Swap space still available (0 for us)
    pub freeswap: u64,
    /// Number of current processes
    pub procs: u16,
    /// Padding for alignment
    pub pad: u16,
    /// Explicit padding for u64 alignment (always zero)
    pub _pad2: u32,
    /// Total high memory size (0 for 64-bit)
    pub totalhigh: u64,
    /// Available high memory size (0 for 64-bit)
    pub freehigh: u64,
    /// Memory unit size in bytes (1 = bytes)
    pub mem_unit: u32,
    /// Explicit tail padding (Linux `_f[20-2*sizeof(long)-sizeof(int)]` is
    /// empty on 64-bit; this covers the struct alignment tail). Always zero.
    pub _f: u32,
}
crate::pod!(SysInfo {
    uptime,
    loads,
    totalram,
    freeram,
    sharedram,
    bufferram,
    totalswap,
    freeswap,
    procs,
    pad,
    _pad2,
    totalhigh,
    freehigh,
    mem_unit,
    _f
});

// Compile-time assertion that SysInfo is 112 bytes (matches Linux and userspace)
const _: () = assert!(core::mem::size_of::<SysInfo>() == 112);

/// Linux rusage structure (144 bytes)
///
/// This matches the Linux kernel's struct rusage layout exactly.
/// Used by getrusage(2) to return resource usage statistics.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Rusage {
    /// User CPU time used
    pub ru_utime: LinuxTimeval,
    /// System CPU time used
    pub ru_stime: LinuxTimeval,
    /// Maximum resident set size (in kilobytes)
    pub ru_maxrss: i64,
    /// Integral shared memory size (unused)
    pub ru_ixrss: i64,
    /// Integral unshared data size (unused)
    pub ru_idrss: i64,
    /// Integral unshared stack size (unused)
    pub ru_isrss: i64,
    /// Page reclaims (soft page faults)
    pub ru_minflt: i64,
    /// Page faults (hard page faults)
    pub ru_majflt: i64,
    /// Swaps (unused)
    pub ru_nswap: i64,
    /// Block input operations (512-byte sectors)
    pub ru_inblock: i64,
    /// Block output operations (512-byte sectors)
    pub ru_oublock: i64,
    /// IPC messages sent (unused)
    pub ru_msgsnd: i64,
    /// IPC messages received (unused)
    pub ru_msgrcv: i64,
    /// Signals received (unused)
    pub ru_nsignals: i64,
    /// Voluntary context switches
    pub ru_nvcsw: i64,
    /// Involuntary context switches
    pub ru_nivcsw: i64,
}
crate::pod!(Rusage {
    ru_utime,
    ru_stime,
    ru_maxrss,
    ru_ixrss,
    ru_idrss,
    ru_isrss,
    ru_minflt,
    ru_majflt,
    ru_nswap,
    ru_inblock,
    ru_oublock,
    ru_msgsnd,
    ru_msgrcv,
    ru_nsignals,
    ru_nvcsw,
    ru_nivcsw
});

// Compile-time assertion that Rusage is 144 bytes (matches Linux)
const _: () = assert!(core::mem::size_of::<Rusage>() == 144);

/// RUSAGE_SELF - get resource usage of calling process
const RUSAGE_SELF: i32 = 0;
/// RUSAGE_CHILDREN - get resource usage of terminated children
const RUSAGE_CHILDREN: i32 = -1;
/// RUSAGE_THREAD - get resource usage of calling thread
const RUSAGE_THREAD: i32 = 1;

/// sys_sysinfo - system-wide statistics: uptime, load averages, memory,
/// swap and the number of tasks
///
/// The task count takes TASKLIST's read lock briefly; the time is read
/// under the timekeeper's seqcount.
pub fn sys_sysinfo(info_ptr: UserPtr<SysInfo>) -> KernelResult<()> {
    use crate::FRAME_ALLOCATOR;
    use crate::time::{ClockId, TIMEKEEPER};
    use crate::uaccess::put_user;

    // Get uptime (monotonic time since boot, in seconds)
    let mono = TIMEKEEPER.read(ClockId::Monotonic);
    let uptime_secs = mono.sec;

    // Get memory statistics from frame allocator
    let mem_stats = FRAME_ALLOCATOR.stats();

    let (swap_total, swap_free) = crate::mm::reclaim::swap::swapfile::swap_totals();
    // Get process count from scheduler
    let procs = task_count() as u16;

    // Build the sysinfo structure
    let info = SysInfo {
        uptime: uptime_secs,
        // Linux: avenrun << (SI_LOAD_SHIFT - FSHIFT)
        loads: crate::task::sched::loadavg::avenrun()
            .map(|a| a << (16 - crate::task::sched::loadavg::FSHIFT)),
        totalram: mem_stats.total_bytes,
        freeram: mem_stats.free_bytes,
        totalswap: swap_total * crate::mm::PAGE_SIZE,
        freeswap: swap_free * crate::mm::PAGE_SIZE,
        procs,
        mem_unit: 1, // All sizes in bytes
        ..FromBytes::zeroed()
    };

    put_user::<SysInfo>(info_ptr.addr(), info)?;
    Ok(())
}

/// Write `r` to user space (used by `wait4` / `waitid`).
pub fn put_rusage(usage: UserPtr<Rusage>, r: &Rusage) -> KernelResult<()> {
    Ok(usage.write(r)?)
}

/// struct tms (Linux include/uapi/linux/times.h), in clock ticks
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Tms {
    tms_utime: i64,
    tms_stime: i64,
    tms_cutime: i64,
    tms_cstime: i64,
}
crate::pod!(Tms {
    tms_utime,
    tms_stime,
    tms_cutime,
    tms_cstime
});

/// times(2) (Linux kernel/sys.c sys_times): the process's and its
/// reaped children's user and system time into `buf` (if not NULL),
/// and the clock ticks since boot (Linux jiffies in USER_HZ units,
/// counted from 0 where Linux starts 5 minutes before the wrap)
pub fn sys_times(buf: UserPtr<Tms>) -> KernelResult<i64> {
    if !buf.is_null() {
        let (utime, stime) = get_process_times(current_pid());
        let (cutime, cstime) = children_times();
        // clock_t is signed; a u64 of ns in ticks always fits
        let ticks = crate::time::ns_to_clock_t;
        let t = Tms {
            tms_utime: ticks(utime) as i64,
            tms_stime: ticks(stime) as i64,
            tms_cutime: ticks(cutime) as i64,
            tms_cstime: ticks(cstime) as i64,
        };
        crate::uaccess::put_user::<Tms>(buf.addr(), t)?;
    }
    Ok(crate::time::ticks_to_clock_t(get_ticks()) as i64)
}

/// sys_getrusage - resource usage of the calling thread (RUSAGE_THREAD),
/// its process (RUSAGE_SELF) or its reaped children (RUSAGE_CHILDREN);
/// EINVAL for another `who`.
pub fn sys_getrusage(who: i32, usage_ptr: UserPtr<Rusage>) -> KernelResult<()> {
    use crate::uaccess::put_user;

    let usage = match who {
        RUSAGE_THREAD => {
            let me = current();
            let times = get_task_times(&me);
            let mut c = task_rusage_counters(&me);
            // Linux getrusage(RUSAGE_THREAD) reports the group's peak RSS.
            if let Some(sig) = me.signal() {
                c.maxrss = c.maxrss.max(sig.maxrss());
            }
            rusage_from(times, c)
        }
        RUSAGE_SELF => {
            let pid = current_pid();
            let table = TASKLIST.read();
            let (times, sig) = cputime::group_adjusted(&table, pid);
            let c = group_rusage_counters(&table, pid, sig.as_deref());
            rusage_from(times, c)
        }
        RUSAGE_CHILDREN => {
            let table = TASKLIST.read();
            let (times, c) = table
                .view(&current())
                .and_then(|t| t.task.signal().cloned())
                .map_or(((0, 0), RusageCounters::default()), |s| {
                    (s.child_times(&table), s.child_rusage(&table))
                });
            rusage_from(times, c)
        }
        _ => return Err(KernelError::InvalidArgument),
    };
    put_user::<Rusage>(usage_ptr.addr(), usage)?;
    Ok(())
}
