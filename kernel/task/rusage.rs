//! Resource usage, system info, and process CPU-time syscalls (`sysinfo`,
//! `times`, `getrusage`)

use crate::task::current::{current, current_pid, task_count};
use crate::task::sched::{cputime, get_ticks};
use crate::task::tasklist::{GlobalTaskTable, TASKLIST};
use crate::task::{Pid, Task};
use crate::uaccess::UserPtr;
use crate::util::error::{KernelError, KernelResult};
use crate::util::pod::FromBytes;

/// User and system time, ns
pub type Times = (u64, u64);

/// Task `t`'s (utime_ns, stime_ns), adjusted (Linux
/// task_cputime_adjusted); (0, 0) once it is reaped
pub fn get_task_times(t: &Task) -> (u64, u64) {
    let table = TASKLIST.read();
    table
        .view(t)
        .map_or((0, 0), |t| cputime::task_cputime_adjusted(t.task))
}

/// Process `pid`'s (utime_ns, stime_ns), adjusted (Linux
/// thread_group_cputime_adjusted)
pub fn get_process_times(pid: Pid) -> (u64, u64) {
    let table = TASKLIST.read();
    cputime::thread_group_cputime_adjusted(&table, pid)
}

/// Process `pid`'s user and system time with its reaped children's,
/// TASKLIST held (Linux getrusage(p, RUSAGE_BOTH): a wait's rusage for a
/// stopped, continued or ptrace-stopped child, wait_task_stopped and
/// wait_task_continued)
pub fn rusage_both(table: &GlobalTaskTable, pid: Pid) -> Times {
    let ((u, s), sig) = cputime::group_adjusted(table, pid);
    let (cu, cs) = sig.map_or((0, 0), |g| g.child_times(table));
    (u.saturating_add(cu), s.saturating_add(cs))
}

/// The calling process's children's CPU time (cutime, cstime)
pub fn children_times() -> (u64, u64) {
    let table = TASKLIST.read();
    table
        .view(&current())
        .and_then(|t| t.signal().cloned())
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

/// Timeval structure for rusage (matches Linux)
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Timeval {
    /// Seconds
    pub tv_sec: i64,
    /// Microseconds
    pub tv_usec: i64,
}
crate::pod!(Timeval { tv_sec, tv_usec });

/// Linux rusage structure (144 bytes)
///
/// This matches the Linux kernel's struct rusage layout exactly.
/// Used by getrusage(2) to return resource usage statistics.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Rusage {
    /// User CPU time used
    pub ru_utime: Timeval,
    /// System CPU time used
    pub ru_stime: Timeval,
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
    /// Block input operations (unused for now)
    pub ru_inblock: i64,
    /// Block output operations (unused for now)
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
pub const RUSAGE_SELF: i32 = 0;
/// RUSAGE_CHILDREN - get resource usage of terminated children
pub const RUSAGE_CHILDREN: i32 = -1;
/// RUSAGE_THREAD - get resource usage of calling thread
pub const RUSAGE_THREAD: i32 = 1;

/// sys_sysinfo - return system information
///
/// Returns system-wide statistics in a SysInfo structure.
///
/// # Arguments
/// * `info_ptr` - User pointer to struct sysinfo
///
/// # Returns
/// * 0 on success
/// * -EFAULT if copy to user fails
///
/// # Locking
/// Reads memory stats and process count with brief lock holds.
/// Reads time without locking (seqlock-protected).
pub fn sys_sysinfo(info_ptr: UserPtr<SysInfo>) -> KernelResult<()> {
    use crate::FRAME_ALLOCATOR;
    use crate::time::{ClockId, TIMEKEEPER};
    use crate::uaccess::put_user;

    // Get uptime (monotonic time since boot, in seconds)
    let mono = TIMEKEEPER.read(ClockId::Monotonic, TIMEKEEPER.get_read_cycles());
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
        totalswap: swap_total * 4096,
        freeswap: swap_free * 4096,
        procs,
        mem_unit: 1, // All sizes in bytes
        ..FromBytes::zeroed()
    };

    put_user::<SysInfo>(info_ptr.addr(), info)?;
    Ok(())
}

/// Convert nanoseconds to Timeval
fn timeval_from_ns(ns: u64) -> Timeval {
    Timeval {
        tv_sec: (ns / 1_000_000_000) as i64,
        tv_usec: ((ns % 1_000_000_000) / 1000) as i64,
    }
}

/// Write a `struct rusage` holding the given CPU times to user space.
///
/// Used by waitid()/wait4() to report a reaped child's resource usage.
/// Fields other than utime/stime are not tracked and are zeroed.
pub fn put_rusage_times(usage: UserPtr<Rusage>, utime_ns: u64, stime_ns: u64) -> KernelResult<()> {
    let r = Rusage {
        ru_utime: timeval_from_ns(utime_ns),
        ru_stime: timeval_from_ns(stime_ns),
        ..Rusage::default()
    };
    Ok(usage.write(&r)?)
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

fn ns_to_clock_t(ns: u64) -> i64 {
    crate::time::ns_to_clock_t(ns) as i64
}

/// times(2) (Linux kernel/sys.c sys_times): the process's and its
/// reaped children's user and system time into `buf` (if not NULL),
/// and the clock ticks since boot (Linux jiffies in USER_HZ units,
/// counted from 0 where Linux starts 5 minutes before the wrap)
pub fn sys_times(buf: UserPtr<Tms>) -> KernelResult<i64> {
    if !buf.is_null() {
        let (utime, stime) = get_process_times(current_pid());
        let (cutime, cstime) = children_times();
        let t = Tms {
            tms_utime: ns_to_clock_t(utime),
            tms_stime: ns_to_clock_t(stime),
            tms_cutime: ns_to_clock_t(cutime),
            tms_cstime: ns_to_clock_t(cstime),
        };
        crate::uaccess::put_user::<Tms>(buf.addr(), t)?;
    }
    Ok(crate::time::ticks_to_clock_t(get_ticks()) as i64)
}

/// sys_getrusage - get resource usage
///
/// Returns resource usage statistics for the specified target.
///
/// # Arguments
/// * `who` - RUSAGE_SELF, RUSAGE_CHILDREN, or RUSAGE_THREAD
/// * `usage_ptr` - User pointer to struct rusage
///
/// # Returns
/// * 0 on success
/// * -EINVAL for invalid `who` value
/// * -EFAULT if copy to user fails
///
/// # Locking
/// Acquires TASKLIST lock to read task CPU times.
///
/// # Implementation Notes
/// Returns utime and stime for the current task/process; the other
/// fields are 0.
pub fn sys_getrusage(who: i32, usage_ptr: UserPtr<Rusage>) -> KernelResult<()> {
    use crate::uaccess::put_user;

    // Validate who parameter
    // Build rusage structure
    let usage = match who {
        RUSAGE_THREAD => {
            // RUSAGE_THREAD: return current thread's stats only
            let (utime_ns, stime_ns) = get_task_times(&current());
            Rusage {
                ru_utime: timeval_from_ns(utime_ns),
                ru_stime: timeval_from_ns(stime_ns),
                ..Rusage::default()
            }
        }
        RUSAGE_SELF => {
            // RUSAGE_SELF: return aggregate stats for all threads in process
            let pid = current_pid();
            let (utime_ns, stime_ns) = get_process_times(pid);
            Rusage {
                ru_utime: timeval_from_ns(utime_ns),
                ru_stime: timeval_from_ns(stime_ns),
                ..Rusage::default()
            }
        }
        RUSAGE_CHILDREN => {
            // Reaped children and theirs (Linux signal->cutime/cstime)
            let (utime_ns, stime_ns) = children_times();
            Rusage {
                ru_utime: timeval_from_ns(utime_ns),
                ru_stime: timeval_from_ns(stime_ns),
                ..Rusage::default()
            }
        }
        _ => return Err(KernelError::InvalidArgument),
    };
    put_user::<Rusage>(usage_ptr.addr(), usage)?;
    Ok(())
}
