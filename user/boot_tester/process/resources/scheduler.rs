//! CPU placement, priority, policy and affinity

use crate::harness::{R, check, fail_num, pass, report_r};
use crate::helpers::{print, print_num, println};
use crate::path::Path;
use hk_syscall::{
    IOPRIO_CLASS_BE, IOPRIO_CLASS_IDLE, IOPRIO_WHO_PGRP, IOPRIO_WHO_PROCESS, PRIO_PROCESS,
    SCHED_FIFO, SCHED_IDLE, SCHED_NORMAL, SYS_SCHED_GETPARAM, SYS_SCHED_RR_GET_INTERVAL,
    SYS_SCHED_SETPARAM, SYS_SCHED_SETSCHEDULER, SchedAttr, SchedParam, Timespec, ioprio_prio_value,
    sys_exit, sys_fork, sys_getcpu, sys_getppid, sys_getpriority, sys_ioprio_get, sys_ioprio_set,
    sys_sched_get_priority_max, sys_sched_get_priority_min, sys_sched_getaffinity,
    sys_sched_getattr, sys_sched_getparam, sys_sched_getscheduler, sys_sched_rr_get_interval,
    sys_sched_setaffinity, sys_sched_setattr, sys_sched_setscheduler, sys_setpgid, sys_setpriority,
    sys_setresgid, sys_setresuid, sys_wait4, syscall6,
};

const ESRCH: i64 = -3;
const EPERM: i64 = -1;
const EFAULT: i64 = -14;
const EINVAL: i64 = -22;

pub fn run_tests() {
    test_getcpu();
    test_getcpu_null();
    test_getpriority();
    test_setpriority();
    test_setpriority_perm();
    test_getpriority_esrch();
    test_sched_getscheduler();
    test_sched_getparam();
    test_sched_getaffinity();
    test_sched_setaffinity();
    test_sched_rr_get_interval();
    test_sched_getscheduler_esrch();
    report_r(b"SCHED_RR_INTERVAL_ERRNO", rr_interval_errno());
    report_r(b"SCHED_GETPARAM_ERRNO", getparam_errno());
    report_r(b"SCHED_SETSCHEDULER_ERRNO", setscheduler_errno());
    report_r(b"SCHED_SETSCHEDULER_PRIO_PERM", setscheduler_prio_perm());
    report_r(b"SCHED_SETATTR_GETATTR", sched_setattr_getattr());
    report_r(b"SCHED_AFFINITY_NEG_PID", sched_affinity_neg_pid());
    report_r(b"SCHED_PRIORITY_MIN_MAX", sched_priority_min_max());
    report_r(b"IOPRIO_UNSET", ioprio_unset());
    test_ioprio_get_set();
    report_r(b"IOPRIO_NONE_LEVEL", ioprio_none_level());
    report_r(b"IOPRIO_PGRP", ioprio_pgrp());
    report_r(b"IOPRIO_PGRP_NONE", ioprio_pgrp_none());
    report_r(b"IOPRIO_FORK", ioprio_fork());
    report_r(b"PRIO_BAD_WHICH", prio_bad_which());
}

/// getcpu syscall - get CPU and NUMA node
fn test_getcpu() {
    let mut cpu: u32 = 0xFFFFFFFF;
    let mut node: u32 = 0xFFFFFFFF;

    // Test with both pointers
    let ret = sys_getcpu(Some(&mut cpu), Some(&mut node));
    // The node is the one whose cpulist holds the cpu
    if ret == 0 && cpu_in_node(cpu, node) {
        pass(b"GETCPU");
    } else {
        print(b"GETCPU:FAIL ret=");
        print_num(ret);
        print(b" cpu=");
        print_num(i64::from(cpu));
        print(b" node=");
        print_num(i64::from(node));
        println(b"");
    }
}

/// `cpu` is in /sys/devices/system/node/node<node>/cpulist ("0-1,4")
fn cpu_in_node(cpu: u32, node: u32) -> bool {
    let path: Path = Path::new()
        .with(b"/sys/devices/system/node/node")
        .with(node)
        .with(b"/cpulist");
    let mut buf = [0u8; 256];
    let r = crate::helpers::read_file(&path, &mut buf);
    if r <= 0 {
        return false;
    }
    let num = |s: &[u8]| s.iter().fold(0u32, |v, c| v * 10 + u32::from(c - b'0'));
    buf[..r as usize]
        .split(|&c| c == b',' || c == b'\n')
        .filter(|t| !t.is_empty())
        .any(|t| match t.iter().position(|&c| c == b'-') {
            Some(d) => (num(&t[..d])..=num(&t[d + 1..])).contains(&cpu),
            None => num(t) == cpu,
        })
}

/// getcpu syscall with NULL pointers
fn test_getcpu_null() {
    // Test with NULL pointers (should succeed per Linux API)
    let ret = sys_getcpu(None, None);
    if ret == 0 {
        pass(b"GETCPU_NULL");
    } else {
        fail_num(b"GETCPU_NULL:FAIL ret=", ret);
    }
}

/// getpriority syscall - get current process priority
fn test_getpriority() {
    // Get priority of current process (who=0 means self)
    let prio = sys_getpriority(PRIO_PROCESS, 0);
    print(b"getpriority(PRIO_PROCESS, 0) = ");
    print_num(prio);

    // getpriority returns 20 - nice, where nice is 0 for default priority
    // So default priority returns 20
    // Allow range 1-40 which is valid for any nice value
    if prio > 0 && prio <= 40 {
        pass(b"GETPRIORITY");
    } else {
        println(b"GETPRIORITY:FAIL");
    }
}

/// setpriority syscall - lower process priority (should succeed)
fn test_setpriority() {
    // First get current priority
    let old_prio = sys_getpriority(PRIO_PROCESS, 0);
    print(b"Old priority: ");
    print_num(old_prio);

    // Set to nice 5 (lower priority than default)
    // This should always succeed since we're lowering priority
    let ret = sys_setpriority(PRIO_PROCESS, 0, 5);
    if ret != 0 {
        print(b"setpriority failed: ");
        print_num(ret);
        println(b"SETPRIORITY:FAIL");
        return;
    }

    // Verify it changed - nice 5 -> getpriority returns 20 - 5 = 15
    let new_prio = sys_getpriority(PRIO_PROCESS, 0);
    print(b"New priority: ");
    print_num(new_prio);

    if new_prio == 15 {
        pass(b"SETPRIORITY");
    } else {
        print(b"Expected 15, got ");
        print_num(new_prio);
        println(b"SETPRIORITY:FAIL");
    }
}

/// SETPRIORITY_PERM: an unprivileged caller (uid 1000) may not renice
/// another user's process (EPERM), may raise its own nice value, and may
/// not lower it beyond RLIMIT_NICE (0 by default: EACCES), as in Linux
/// set_one_prio
fn test_setpriority_perm() {
    let pid = sys_fork();
    if pid == 0 {
        sys_setresgid(1000, 1000, 1000);
        sys_setresuid(1000, 1000, 1000);
        let mut bad = 0;
        if sys_setpriority(PRIO_PROCESS, sys_getppid() as u64, 10) != -1 {
            bad |= 1;
        }
        if sys_setpriority(PRIO_PROCESS, 0, 19) != 0 {
            bad |= 2;
        }
        if sys_setpriority(PRIO_PROCESS, 0, 18) != -13 {
            bad |= 4;
        }
        sys_exit(bad);
    }
    let mut st = 0i32;
    sys_wait4(pid, Some(&mut st), 0, None);
    if st == 0 {
        pass(b"SETPRIORITY_PERM");
    } else {
        fail_num(b"SETPRIORITY_PERM:FAIL status ", i64::from(st));
    }
}

/// getpriority with invalid PID returns ESRCH
fn test_getpriority_esrch() {
    // Try to get priority of non-existent process
    let prio = sys_getpriority(PRIO_PROCESS, 99999);
    print(b"getpriority(PRIO_PROCESS, 99999) = ");
    print_num(prio);

    if prio == -3 {
        // -ESRCH
        pass(b"GETPRIORITY_ESRCH");
    } else {
        println(b"GETPRIORITY_ESRCH:FAIL");
    }
}

/// sched_getscheduler syscall - get scheduling policy
#[inline(never)]
fn test_sched_getscheduler() {
    // Get policy of current process (pid=0 means self)
    let policy = sys_sched_getscheduler(0);
    print(b"sched_getscheduler(0) = ");
    print_num(policy);

    // Default policy should be SCHED_NORMAL (0)
    if policy == i64::from(SCHED_NORMAL) {
        pass(b"SCHED_GETSCHEDULER");
    } else if policy < 0 {
        fail_num(b"SCHED_GETSCHEDULER:FAIL errno=", -policy);
    } else {
        println(b"SCHED_GETSCHEDULER:FAIL unexpected policy");
    }
}

/// sched_getparam syscall - get scheduling parameters
#[inline(never)]
fn test_sched_getparam() {
    let mut param = SchedParam { sched_priority: -1 };

    // Get params of current process (pid=0 means self)
    let ret = sys_sched_getparam(0, &mut param);
    print(b"sched_getparam(0) = ");
    print_num(ret);
    print(b", priority=");
    print_num(i64::from(param.sched_priority));

    // For SCHED_NORMAL, priority should be 0
    if ret == 0 && param.sched_priority == 0 {
        pass(b"SCHED_GETPARAM");
    } else if ret < 0 {
        fail_num(b"SCHED_GETPARAM:FAIL errno=", -ret);
    } else {
        println(b"SCHED_GETPARAM:FAIL unexpected priority");
    }
}

/// sched_getaffinity syscall - get CPU affinity mask
#[inline(never)]
fn test_sched_getaffinity() {
    let mut mask: u64 = 0;

    // Get affinity of current process (pid=0 means self)
    let ret = sys_sched_getaffinity(0, &mut mask);
    print(b"sched_getaffinity(0) = ");
    print_num(ret);
    print(b", mask=");
    print_num(mask as i64);

    // Should return 8 (size of mask) and mask should have at least one CPU
    if ret == 8 && mask != 0 {
        pass(b"SCHED_GETAFFINITY");
    } else if ret < 0 {
        fail_num(b"SCHED_GETAFFINITY:FAIL errno=", -ret);
    } else {
        println(b"SCHED_GETAFFINITY:FAIL");
    }
}

/// sched_setaffinity syscall - set CPU affinity mask
#[inline(never)]
fn test_sched_setaffinity() {
    // First get current affinity
    let mut original_mask: u64 = 0;
    let get_ret = sys_sched_getaffinity(0, &mut original_mask);
    if get_ret < 0 {
        fail_num(b"SCHED_SETAFFINITY:FAIL getaffinity errno=", -get_ret);
        return;
    }

    // Set affinity to CPU 0 only
    let new_mask: u64 = 1;
    let set_ret = sys_sched_setaffinity(0, &new_mask);
    if set_ret != 0 {
        fail_num(b"SCHED_SETAFFINITY:FAIL setaffinity errno=", -set_ret);
        return;
    }

    // Verify it changed
    let mut verify_mask: u64 = 0;
    let verify_ret = sys_sched_getaffinity(0, &mut verify_mask);
    if verify_ret < 0 || verify_mask != 1 {
        println(b"SCHED_SETAFFINITY:FAIL verification");
        // Restore original
        sys_sched_setaffinity(0, &original_mask);
        return;
    }

    // Restore original affinity
    sys_sched_setaffinity(0, &original_mask);
    pass(b"SCHED_SETAFFINITY");
}

/// sched_rr_get_interval syscall - get round-robin time quantum
#[inline(never)]
fn test_sched_rr_get_interval() {
    let mut ts = Timespec {
        tv_sec: -1,
        tv_nsec: -1,
    };

    // Get interval for current process (should return 0 for SCHED_NORMAL)
    let ret = sys_sched_rr_get_interval(0, &mut ts);
    print(b"sched_rr_get_interval(0) = ");
    print_num(ret);
    print(b", sec=");
    print_num(ts.tv_sec);
    print(b", nsec=");
    print_num(ts.tv_nsec);

    // For SCHED_NORMAL, the slice is 0 or the CFS/EEVDF slice
    // (Linux kernel/sched/fair.c get_rr_interval_fair), e.g. a few ms
    if ret == 0 && ts.tv_sec == 0 && (0..1_000_000_000).contains(&ts.tv_nsec) {
        pass(b"SCHED_RR_GET_INTERVAL");
    } else if ret < 0 {
        fail_num(b"SCHED_RR_GET_INTERVAL:FAIL errno=", -ret);
    } else {
        println(b"SCHED_RR_GET_INTERVAL:FAIL unexpected interval");
    }
}

/// sched_getscheduler with invalid PID returns ESRCH
#[inline(never)]
fn test_sched_getscheduler_esrch() {
    // Try to get scheduler of non-existent process
    let ret = sys_sched_getscheduler(99999);
    print(b"sched_getscheduler(99999) = ");
    print_num(ret);

    if ret == -3 {
        // -ESRCH
        pass(b"SCHED_GETSCHEDULER_ESRCH");
    } else {
        println(b"SCHED_GETSCHEDULER_ESRCH:FAIL");
    }
}

/// ioprio_get/ioprio_set syscalls
#[inline(never)]
fn test_ioprio_get_set() {
    // Set I/O priority to IOPRIO_CLASS_BE with level 4
    let prio = ioprio_prio_value(IOPRIO_CLASS_BE, 4);
    let ret = sys_ioprio_set(IOPRIO_WHO_PROCESS, 0, prio as i32);
    if ret < 0 {
        fail_num(b"IOPRIO:FAIL set ret=", ret);
        return;
    }

    // Get I/O priority back
    let got = sys_ioprio_get(IOPRIO_WHO_PROCESS, 0);
    if got < 0 {
        fail_num(b"IOPRIO:FAIL get ret=", got);
        return;
    }

    // Verify it matches
    if got == i64::from(prio) {
        pass(b"IOPRIO");
    } else {
        print(b"IOPRIO:FAIL expected ");
        print_num(i64::from(prio));
        print(b" got ");
        print_num(got);
        println(b"");
    }
}

/// IOPRIO_CLASS_NONE: a nonzero level is EINVAL, hint bits (above the
/// level) are not (Linux ioprio_check_cap checks IOPRIO_PRIO_LEVEL)
fn ioprio_none_level() -> R {
    let old = sys_ioprio_get(IOPRIO_WHO_PROCESS, 0);
    check(b"get", old >= 0, old)?;
    let r = sys_ioprio_set(IOPRIO_WHO_PROCESS, 0, 1);
    check(b"NONE level 1", r == -22, r)?;
    let r = sys_ioprio_set(IOPRIO_WHO_PROCESS, 0, 1 << 3);
    check(b"NONE with a hint", r == 0, r)?;
    let r = sys_ioprio_set(IOPRIO_WHO_PROCESS, 0, old as i32);
    check(b"restore", r == 0, r)
}

/// ioprio_set of a process group sets each of its threads, and
/// ioprio_get of the group is then the best of them (Linux ioprio_best
/// over the group: here the one value set, not the default of a thread
/// that has none)
fn ioprio_pgrp() -> R {
    let idle = i64::from(ioprio_prio_value(IOPRIO_CLASS_IDLE, 0));
    let pid = sys_fork();
    if pid == 0 {
        let mut bad = 0;
        if sys_setpgid(0, 0) != 0 {
            bad |= 1;
        }
        if sys_ioprio_set(IOPRIO_WHO_PGRP, 0, idle as i32) != 0 {
            bad |= 2;
        }
        if sys_ioprio_get(IOPRIO_WHO_PGRP, 0) != idle {
            bad |= 4;
        }
        if sys_ioprio_get(IOPRIO_WHO_PROCESS, 0) != idle {
            bad |= 8;
        }
        sys_exit(bad);
    }
    check(b"fork", pid > 0, pid)?;
    let mut st = 0i32;
    sys_wait4(pid, Some(&mut st), 0, None);
    check(b"child status", st == 0, i64::from(st))?;
    // The group left with its only member
    let r = sys_ioprio_get(IOPRIO_WHO_PGRP, pid as i32);
    check(b"no such group", r == ESRCH, r)
}

/// A task whose I/O priority was never set reads as class none, level
/// 0 (Linux IOPRIO_DEFAULT, get_task_raw_ioprio); run before any test
/// here sets one
fn ioprio_unset() -> R {
    let r = sys_ioprio_get(IOPRIO_WHO_PROCESS, 0);
    check(b"never set", r == 0, r)
}

/// ioprio_get of a process group reads a member of class none as the
/// best-effort level its nice value gives, (nice + 20) / 5 (Linux
/// __get_task_ioprio: the group's best is taken over those), while
/// ioprio_get of the process itself is the raw value
fn ioprio_pgrp_none() -> R {
    let be = |nice: i64| i64::from(ioprio_prio_value(IOPRIO_CLASS_BE, ((nice + 20) / 5) as u16));
    let pid = sys_fork();
    if pid == 0 {
        let mut bad = 0;
        if sys_setpgid(0, 0) != 0 {
            bad |= 1;
        }
        if sys_ioprio_set(IOPRIO_WHO_PROCESS, 0, 0) != 0 {
            bad |= 2;
        }
        if sys_ioprio_get(IOPRIO_WHO_PROCESS, 0) != 0 {
            bad |= 4;
        }
        // The raw getpriority(2) is 20 - nice
        let nice = 20 - sys_getpriority(PRIO_PROCESS, 0);
        if sys_ioprio_get(IOPRIO_WHO_PGRP, 0) != be(nice) {
            bad |= 8;
        }
        if sys_setpriority(PRIO_PROCESS, 0, 10) != 0 {
            bad |= 16;
        }
        if sys_ioprio_get(IOPRIO_WHO_PGRP, 0) != be(10) {
            bad |= 32;
        }
        sys_exit(bad);
    }
    check(b"fork", pid > 0, pid)?;
    let mut st = 0i32;
    sys_wait4(pid, Some(&mut st), 0, None);
    check(b"child status", st == 0, i64::from(st))
}

/// A child made without CLONE_IO starts with its parent's I/O priority
/// in a context of its own (Linux __copy_io): setting the child's
/// leaves the parent's
fn ioprio_fork() -> R {
    let want = ioprio_prio_value(IOPRIO_CLASS_BE, 2);
    let pid = sys_fork();
    if pid == 0 {
        let mut bad = 0;
        if sys_ioprio_set(IOPRIO_WHO_PROCESS, 0, want) != 0 {
            bad |= 1;
        }
        let c = sys_fork();
        if c == 0 {
            let inherited = sys_ioprio_get(IOPRIO_WHO_PROCESS, 0) == i64::from(want);
            let other = ioprio_prio_value(IOPRIO_CLASS_BE, 6);
            let set = sys_ioprio_set(IOPRIO_WHO_PROCESS, 0, other) == 0;
            sys_exit(u64::from(!inherited) | u64::from(!set) << 1);
        }
        let mut st = 0i32;
        if c < 0 || sys_wait4(c, Some(&mut st), 0, None) != c {
            bad |= 2;
        }
        // The grandchild's status: 1 not inherited, 2 not settable
        bad |= ((st >> 8) as u64 & 3) << 2;
        if sys_ioprio_get(IOPRIO_WHO_PROCESS, 0) != i64::from(want) {
            bad |= 16;
        }
        sys_exit(bad);
    }
    check(b"fork", pid > 0, pid)?;
    let mut st = 0i32;
    sys_wait4(pid, Some(&mut st), 0, None);
    check(b"child status", st == 0, i64::from(st))
}

/// getpriority and setpriority check `which` before `who` (Linux:
/// EINVAL first), so a bad `which` with a negative `who` is EINVAL
fn prio_bad_which() -> R {
    let r = sys_getpriority(3, u64::MAX);
    check(b"getpriority", r == EINVAL, r)?;
    let r = sys_setpriority(3, u64::MAX, 0);
    check(b"setpriority", r == EINVAL, r)?;
    let r = sys_getpriority(PRIO_PROCESS, u64::MAX);
    check(b"getpriority pid -1", r == ESRCH, r)
}

/// sched_getaffinity/setaffinity with pid < 0 return ESRCH (-3), not EINVAL
fn sched_affinity_neg_pid() -> R {
    let mut mask = 0u64;
    let r = sys_sched_getaffinity(-1, &mut mask);
    check(b"getaffinity(-1) ESRCH", r == -3, r)?;
    let set = 1u64;
    let r = sys_sched_setaffinity(-1, &set);
    check(b"setaffinity(-1) ESRCH", r == -3, r)
}

/// sched_get_priority_min/max across Linux policies
fn sched_priority_min_max() -> R {
    for (pol, lo, hi) in [(0, 0, 0), (1, 1, 99), (2, 1, 99), (3, 0, 0), (5, 0, 0)] {
        let got_lo = sys_sched_get_priority_min(pol);
        check(b"min", got_lo == lo, got_lo)?;
        let got_hi = sys_sched_get_priority_max(pol);
        check(b"max", got_hi == hi, got_hi)?;
    }
    let bad_lo = sys_sched_get_priority_min(-1);
    check(b"bad min EINVAL", bad_lo == -22, bad_lo)?;
    let bad_hi = sys_sched_get_priority_max(99);
    check(b"bad max EINVAL", bad_hi == -22, bad_hi)
}

/// The pid of a child that has exited and been reaped: no task
fn dead_pid() -> i64 {
    let pid = sys_fork();
    if pid == 0 {
        sys_exit(0);
    }
    crate::helpers::wait_child(pid);
    pid
}

/// A sched syscall with the pointer argument `p` as a plain address
fn raw(nr: u64, pid: i64, a1: u64, a2: u64) -> i64 {
    // SAFETY: the callers pass an address the kernel refuses (NULL,
    // unmapped) or that of a live value of the type the call uses
    unsafe { syscall6(nr, pid.cast_unsigned(), a1, a2, 0, 0, 0) }
}

/// Never mapped: below mmap_min_addr
const UNMAPPED: u64 = 8;
/// A kernel address on both architectures: no user range (access_ok)
const KERNEL: u64 = u64::MAX - 0xffff;

/// sched_rr_get_interval checks in Linux's order: a negative pid
/// (EINVAL), the task (ESRCH), and only then the copy out (EFAULT, a
/// NULL pointer too)
fn rr_interval_errno() -> R {
    let dead = dead_pid();
    let mut ts = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    let ok = core::ptr::from_mut(&mut ts) as u64;
    let rr = |pid, p| raw(SYS_SCHED_RR_GET_INTERVAL, pid, p, 0);
    let r = rr(-1, ok);
    check(b"pid -1", r == EINVAL, r)?;
    let r = rr(-1, 0);
    check(b"pid -1, NULL", r == EINVAL, r)?;
    let r = rr(dead, ok);
    check(b"no task", r == ESRCH, r)?;
    let r = rr(dead, 0);
    check(b"no task, NULL", r == ESRCH, r)?;
    let r = rr(dead, UNMAPPED);
    check(b"no task, unmapped", r == ESRCH, r)?;
    let r = rr(dead, KERNEL);
    check(b"no task, kernel address", r == ESRCH, r)?;
    let r = rr(0, 0);
    check(b"NULL", r == EFAULT, r)?;
    let r = rr(0, UNMAPPED);
    check(b"unmapped", r == EFAULT, r)?;
    let r = rr(0, KERNEL);
    check(b"kernel address", r == EFAULT, r)
}

/// sched_getparam: a NULL pointer or a negative pid (EINVAL), the task
/// (ESRCH), then the copy out (EFAULT)
fn getparam_errno() -> R {
    let dead = dead_pid();
    let mut sp = SchedParam { sched_priority: 0 };
    let ok = core::ptr::from_mut(&mut sp) as u64;
    let get = |pid, p| raw(SYS_SCHED_GETPARAM, pid, p, 0);
    let r = get(dead, 0);
    check(b"no task, NULL", r == EINVAL, r)?;
    let r = get(-1, ok);
    check(b"pid -1", r == EINVAL, r)?;
    let r = get(dead, ok);
    check(b"no task", r == ESRCH, r)?;
    let r = get(dead, UNMAPPED);
    check(b"no task, unmapped", r == ESRCH, r)?;
    let r = get(dead, KERNEL);
    check(b"no task, kernel address", r == ESRCH, r)?;
    let r = get(0, UNMAPPED);
    check(b"unmapped", r == EFAULT, r)?;
    let r = get(0, KERNEL);
    check(b"kernel address", r == EFAULT, r)
}

/// sched_setscheduler and sched_setparam: a negative policy, a NULL
/// pointer or a negative pid (EINVAL), the copy in (EFAULT), the task
/// (ESRCH), and only then the policy's value (EINVAL)
fn setscheduler_errno() -> R {
    let dead = dead_pid();
    let sp = SchedParam { sched_priority: 0 };
    let ok = core::ptr::from_ref(&sp) as u64;
    let set = |pid, pol: i32, p| {
        raw(
            SYS_SCHED_SETSCHEDULER,
            pid,
            i64::from(pol).cast_unsigned(),
            p,
        )
    };
    let r = set(dead, -1, ok);
    check(b"negative policy", r == EINVAL, r)?;
    let r = set(dead, 0, 0);
    check(b"NULL", r == EINVAL, r)?;
    let r = set(-1, 0, ok);
    check(b"pid -1", r == EINVAL, r)?;
    let r = set(dead, 99, UNMAPPED);
    check(b"no task, unmapped", r == EFAULT, r)?;
    let r = set(dead, 99, ok);
    check(b"no task, bad policy", r == ESRCH, r)?;
    let r = set(0, 99, ok);
    check(b"bad policy", r == EINVAL, r)?;
    let r = raw(SYS_SCHED_SETPARAM, dead, UNMAPPED, 0);
    check(b"setparam unmapped", r == EFAULT, r)?;
    let r = raw(SYS_SCHED_SETPARAM, dead, ok, 0);
    check(b"setparam no task", r == ESRCH, r)
}

/// An unprivileged caller naming another user's task: a priority the
/// policy cannot have is EINVAL before the permission check (EPERM;
/// Linux __sched_setscheduler validates before
/// user_check_sched_setscheduler)
fn setscheduler_prio_perm() -> R {
    let pid = sys_fork();
    if pid == 0 {
        sys_setresgid(1000, 1000, 1000);
        sys_setresuid(1000, 1000, 1000);
        let init = sys_getppid();
        let set = |pol, prio| {
            sys_sched_setscheduler(
                init,
                pol,
                &SchedParam {
                    sched_priority: prio,
                },
            )
        };
        let bad = [
            (SCHED_FIFO, 0, EINVAL),
            (SCHED_FIFO, 100, EINVAL),
            (SCHED_NORMAL, 1, EINVAL),
            (SCHED_NORMAL, -1, EINVAL),
            (SCHED_NORMAL, 0, EPERM),
            (SCHED_FIFO, 1, EPERM),
        ]
        .iter()
        .position(|&(pol, prio, want)| set(pol, prio) != want);
        sys_exit(bad.map_or(0, |i| i as u64 + 1));
    }
    let mut st = 0;
    let r = sys_wait4(pid, Some(&mut st), 0, None);
    check(b"wait", r == pid, r)?;
    check(b"case", st == 0, i64::from(st >> 8))
}

/// `sched_setattr(2)` and `sched_getattr(2)`: set SCHED_IDLE + restore SCHED_NORMAL + nice.
fn sched_setattr_getattr() -> R {
    let mut got = SchedAttr::default();
    let sz = core::mem::size_of::<SchedAttr>() as u32;
    let r = sys_sched_getattr(0, &mut got, sz, 0);
    check(b"getattr init", r == 0 && got.size >= 48, r)?;

    let idle = SchedAttr {
        size: sz,
        sched_policy: SCHED_IDLE as u32,
        sched_flags: 0,
        sched_nice: 0,
        sched_priority: 0,
        ..SchedAttr::default()
    };
    let r = sys_sched_setattr(0, &idle, 0);
    check(b"setattr idle", r == 0, r)?;
    let r = sys_sched_getattr(0, &mut got, sz, 0);
    check(
        b"getattr idle",
        r == 0 && got.sched_policy == SCHED_IDLE as u32,
        i64::from(got.sched_policy),
    )?;

    let normal = SchedAttr {
        size: sz,
        sched_policy: SCHED_NORMAL as u32,
        sched_flags: 0,
        sched_nice: 5,
        sched_priority: 0,
        ..SchedAttr::default()
    };
    let r = sys_sched_setattr(0, &normal, 0);
    check(b"setattr normal+nice", r == 0, r)?;
    let r = sys_sched_getattr(0, &mut got, sz, 0);
    check(
        b"getattr normal+nice",
        r == 0 && got.sched_policy == SCHED_NORMAL as u32 && got.sched_nice == 5,
        i64::from(got.sched_nice),
    )?;

    let restore = SchedAttr {
        size: sz,
        sched_policy: SCHED_NORMAL as u32,
        sched_nice: 0,
        ..SchedAttr::default()
    };
    let r = sys_sched_setattr(0, &restore, 0);
    check(b"restore normal", r == 0, r)?;

    let r = sys_sched_setattr(0, &restore, 1);
    check(b"bad flags", r == EINVAL, r)?;
    let r = sys_sched_getattr(0, &mut got, 16, 0);
    check(b"short size", r == EINVAL, r)
}
