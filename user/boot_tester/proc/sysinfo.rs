//! System information tests
//!
//! Tests:
//! - uname() - get system identification
//! - TIMES_BASIC: times() - clock ticks and process times
//! - sethostname() - set hostname
//! - setdomainname() - set domain name
//! - PROC_CMDLINE: /proc/cmdline
//! - PROC_UPTIME: /proc/uptime against the clock, and idle time
//! - sethostname() EINVAL - too long name
//! - clock_settime() - set realtime clock
//! - clock_settime() EINVAL - cannot set CLOCK_MONOTONIC
//! - clock_settime() EINVAL - invalid nsec value
//! - CLOCK_SETTIME_STORM: clock_settime() racing the timer tick on CPU 0
//! - settimeofday() - set time
//! - settimeofday() EINVAL - invalid usec

use crate::harness::{T, fail_num, pass};
use crate::helpers::{print, print_cstr, print_num, println, starts_with};
use hk_syscall::{
    Timespec, UtsName, sys_clock_gettime, sys_clock_settime, sys_sched_getaffinity,
    sys_sched_setaffinity, sys_setdomainname, sys_sethostname, sys_times, sys_uname,
};
use hk_syscall::{Timeval, sys_gettimeofday, sys_settimeofday};

// Clock IDs
const CLOCK_REALTIME: i32 = 0;
const CLOCK_MONOTONIC: i32 = 1;

/// PROC_CMDLINE: /proc/cmdline is the kernel command line, one line
/// (Linux cmdline_proc_show)
fn test_cmdline() {
    let mut b = [0u8; 2048];
    let n = crate::helpers::read_file(b"/proc/cmdline\0", &mut b);
    let line = &b[..n.max(0) as usize];
    let ok = n >= 1 && line.last() == Some(&b'\n') && !line[..line.len() - 1].contains(&b'\n');
    crate::harness::verdict(b"PROC_CMDLINE", ok, n);
}

/// Run all sysinfo tests
pub fn run_tests() {
    test_uname();
    test_times();
    test_sethostname();
    test_setdomainname();
    test_sethostname_einval();
    test_clock_settime_basic();
    test_clock_settime_monotonic_fails();
    test_clock_settime_invalid_nsec();
    test_clock_settime_storm();
    test_loadavg();
    test_uptime();
    test_cmdline();
    test_settimeofday_basic();
    test_settimeofday_invalid_usec();
}

/// uname() - get system identification
fn test_uname() {
    let mut uts = UtsName::default();
    let ret = sys_uname(&mut uts as *mut UtsName);
    if ret != 0 {
        print(b"UNAME:FAIL: uname() returned ");
        print_num(ret);
    } else {
        // Print the uname values
        print(b"sysname: ");
        print_cstr(&uts.sysname);
        print(b"nodename: ");
        print_cstr(&uts.nodename);
        print(b"release: ");
        print_cstr(&uts.release);
        print(b"machine: ");
        print_cstr(&uts.machine);

        // Verify sysname is "Linux" on both hk and reference Linux
        let is_linux = uts.sysname.starts_with(b"Linux\0");
        if is_linux {
            pass(b"UNAME");
        } else {
            println(b"UNAME:FAIL: sysname should be 'Linux'");
        }
    }
}

/// sethostname() - set hostname
fn test_sethostname() {
    let hostname = b"testhost";
    let ret = sys_sethostname(hostname.as_ptr(), hostname.len() as u64);
    if ret != 0 {
        print(b"SETHOSTNAME:FAIL: sethostname() returned ");
        print_num(ret);
    } else {
        // Verify via uname
        let mut uts2 = UtsName::default();
        let ret2 = sys_uname(&mut uts2 as *mut UtsName);
        if ret2 != 0 {
            print(b"SETHOSTNAME:FAIL: uname() returned ");
            print_num(ret2);
        } else {
            if starts_with(&uts2.nodename, b"testhost") {
                pass(b"SETHOSTNAME");
            } else {
                print(b"SETHOSTNAME:FAIL: nodename is '");
                print_cstr(&uts2.nodename);
                println(b"'");
            }
        }
    }
}

/// setdomainname() - set domain name
fn test_setdomainname() {
    let domain = b"testdomain";
    let ret = sys_setdomainname(domain.as_ptr(), domain.len() as u64);
    if ret != 0 {
        print(b"SETDOMAINNAME:FAIL: setdomainname() returned ");
        print_num(ret);
    } else {
        // Verify via uname
        let mut uts3 = UtsName::default();
        let ret3 = sys_uname(&mut uts3 as *mut UtsName);
        if ret3 != 0 {
            print(b"SETDOMAINNAME:FAIL: uname() returned ");
            print_num(ret3);
        } else {
            if starts_with(&uts3.domainname, b"testdomain") {
                pass(b"SETDOMAINNAME");
            } else {
                print(b"SETDOMAINNAME:FAIL: domainname is '");
                print_cstr(&uts3.domainname);
                println(b"'");
            }
        }
    }
}

/// sethostname() with too-long name (should fail with EINVAL)
fn test_sethostname_einval() {
    // 65 bytes is > 64 (max length)
    let long_name = [b'x'; 65];
    let ret = sys_sethostname(long_name.as_ptr(), 65);
    if ret == -22 {
        // EINVAL
        pass(b"SETHOSTNAME_EINVAL");
    } else {
        print(b"SETHOSTNAME_EINVAL:FAIL: expected -22 (EINVAL), got ");
        print_num(ret);
    }
}

/// clock_settime() - set realtime clock
fn test_clock_settime_basic() {
    // Get current time
    let mut ts_before = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    let ret = sys_clock_gettime(CLOCK_REALTIME, &mut ts_before);
    if ret != 0 {
        print(b"CLOCK_SETTIME:FAIL: clock_gettime() returned ");
        print_num(ret);
        return;
    }

    // Set time to a specific value (current time + 100 seconds)
    let new_time = Timespec {
        tv_sec: ts_before.tv_sec + 100,
        tv_nsec: 0,
    };
    let ret = sys_clock_settime(CLOCK_REALTIME, &new_time);
    if ret != 0 {
        print(b"CLOCK_SETTIME:FAIL: clock_settime() returned ");
        print_num(ret);
        return;
    }

    // Read back and verify
    let mut ts_after = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    let ret = sys_clock_gettime(CLOCK_REALTIME, &mut ts_after);
    if ret != 0 {
        print(b"CLOCK_SETTIME:FAIL: clock_gettime() after set returned ");
        print_num(ret);
        return;
    }

    // The new time should be close to what we set (within a few seconds)
    let diff = ts_after.tv_sec - new_time.tv_sec;
    if diff >= 0 && diff < 5 {
        pass(b"CLOCK_SETTIME");
    } else {
        print(b"CLOCK_SETTIME:FAIL: time difference too large: ");
        print_num(diff);
    }
}

/// clock_settime() EINVAL - cannot set CLOCK_MONOTONIC
fn test_clock_settime_monotonic_fails() {
    let ts = Timespec {
        tv_sec: 1000,
        tv_nsec: 0,
    };
    let ret = sys_clock_settime(CLOCK_MONOTONIC, &ts);
    if ret == -22 {
        // EINVAL
        pass(b"CLOCK_SETTIME_MONOTONIC");
    } else {
        print(b"CLOCK_SETTIME_MONOTONIC:FAIL: expected -22 (EINVAL), got ");
        print_num(ret);
    }
}

/// clock_settime() EINVAL - invalid nsec value
fn test_clock_settime_invalid_nsec() {
    let ts = Timespec {
        tv_sec: 1000,
        tv_nsec: 1_000_000_000,
    }; // nsec out of range
    let ret = sys_clock_settime(CLOCK_REALTIME, &ts);
    if ret == -22 {
        // EINVAL
        pass(b"CLOCK_SETTIME_INVALID_NSEC");
    } else {
        print(b"CLOCK_SETTIME_INVALID_NSEC:FAIL: expected -22 (EINVAL), got ");
        print_num(ret);
    }
}

fn clock_ns(clock: i32) -> i64 {
    let mut ts = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    sys_clock_gettime(clock, &mut ts);
    ts.tv_sec * 1_000_000_000 + ts.tv_nsec
}

/// clock_settime() in a loop on CPU 0 for 1 s (monotonic): every call
/// races the timer tick that updates the timekeeper there. Linux takes
/// timekeeper_lock with IRQs off around each update; an unserialized
/// writer interrupted mid-update leaves the clock seqcount odd and the
/// tick spins on it forever. CLOCK_MONOTONIC must never go backwards
fn test_clock_settime_storm() {
    let mut t = T::new(b"CLOCK_SETTIME_STORM");
    // The whole mask (more than 64 CPUs need more than 8 bytes), put
    // back as it was read
    let mut mask = [0u64; 16];
    let len = sys_sched_getaffinity(0, core::mem::size_of_val(&mask), mask.as_mut_ptr());
    if !t.ok(b"getaffinity", len > 0, len) {
        t.done();
        return;
    }
    t.eq(b"pin cpu0", sys_sched_setaffinity(0, 8, &1u64), 0);
    let start = clock_ns(CLOCK_MONOTONIC);
    let mut prev = start;
    let mut n = 0i64;
    while prev - start < 1_000_000_000 {
        let mut ts = Timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        sys_clock_gettime(CLOCK_REALTIME, &mut ts);
        let r = sys_clock_settime(CLOCK_REALTIME, &ts);
        if !t.eq(b"settime", r, 0) {
            break;
        }
        let now = clock_ns(CLOCK_MONOTONIC);
        if !t.ok(b"monotonic backwards", now >= prev, now - prev) {
            break;
        }
        prev = now;
        n += 1;
    }
    t.ok(b"iterations", n > 0, n);
    sys_sched_setaffinity(0, len as usize, mask.as_ptr());
    t.done();
}

/// Parse a decimal at `*i` of `b`, moving past it
fn num(b: &[u8], i: &mut usize) -> Option<u64> {
    let start = *i;
    let mut v = 0u64;
    while *i < b.len() && b[*i].is_ascii_digit() {
        v = v * 10 + (b[*i] - b'0') as u64;
        *i += 1;
    }
    (*i > start).then_some(v)
}

/// Skip the byte `c` at `*i` of `b`
fn skip(b: &[u8], i: &mut usize, c: u8) -> bool {
    let ok = *i < b.len() && b[*i] == c;
    *i += ok as usize;
    ok
}

/// PROC_UPTIME: "<up>.cc <idle>.cc": up is CLOCK_BOOTTIME, and idle grows
/// while nothing runs
fn test_uptime() {
    use hk_syscall::sys_nanosleep;
    const CLOCK_BOOTTIME: i32 = 7;
    fn read() -> Option<(u64, u64)> {
        let mut b = [0u8; 64];
        let n = crate::helpers::read_file(b"/proc/uptime\0", &mut b);
        let b = &b[..n.max(0) as usize];
        let mut i = 0;
        let mut v = [0u64; 2];
        for (x, end) in v.iter_mut().zip([b' ', b'\n']) {
            *x = num(b, &mut i)? * 100;
            let dot = skip(b, &mut i, b'.');
            let from = i;
            *x += num(b, &mut i)?;
            if !dot || i - from != 2 || !skip(b, &mut i, end) {
                return None;
            }
        }
        (i == b.len()).then_some((v[0], v[1]))
    }
    let mut t = T::new(b"PROC_UPTIME");
    let mut now = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    sys_clock_gettime(CLOCK_BOOTTIME, &mut now);
    let (up, idle) = read().unwrap_or((0, 0));
    let clock = now.tv_sec as u64 * 100 + now.tv_nsec as u64 / 10_000_000;
    t.ok(b"format", up != 0, 0);
    t.ok(b"uptime", up >= clock && up - clock < 500, up as i64);
    let half = Timespec {
        tv_sec: 0,
        tv_nsec: 500_000_000,
    };
    sys_nanosleep(&half, core::ptr::null_mut());
    let (up2, idle2) = read().unwrap_or((0, 0));
    t.ok(b"uptime rose by", up2 >= up + 50, up2 as i64 - up as i64);
    t.ok(b"idle rose by", idle2 > idle, idle2 as i64 - idle as i64);
    t.done();
}

/// LOADAVG: /proc/loadavg reads "a.bb c.dd e.ff run/total lastpid"
/// (Linux loadavg_proc_show): the reader itself is runnable, run <=
/// total, a pid was handed out; sysinfo's loads are the same averages
/// (16-bit fraction, at least as large as 1/100 resolution allows)
fn test_loadavg() {
    use hk_syscall::{O_RDONLY, sys_close, sys_open, sys_read, sys_sysinfo};
    let mut t = T::new(b"LOADAVG");
    let fd = sys_open(b"/proc/loadavg\0".as_ptr(), O_RDONLY, 0);
    if !t.ok(b"open", fd >= 0, fd) {
        t.done();
        return;
    }
    let mut b = [0u8; 128];
    let n = sys_read(fd as u64, b.as_mut_ptr(), b.len() as u64);
    sys_close(fd as u64);
    let b = &b[..n.max(0) as usize];
    let mut i = 0;
    let mut loads = [0u64; 3];
    let mut ok = n > 0;
    for l in loads.iter_mut() {
        let int = num(b, &mut i);
        ok &= skip(b, &mut i, b'.');
        let frac = num(b, &mut i);
        ok &= int.is_some() && frac.is_some_and(|f| f < 100);
        *l = int.unwrap_or(0) * 100 + frac.unwrap_or(0);
        ok &= skip(b, &mut i, b' ');
    }
    let run = num(b, &mut i).unwrap_or(0);
    ok &= skip(b, &mut i, b'/');
    let total = num(b, &mut i).unwrap_or(0);
    ok &= skip(b, &mut i, b' ');
    let last = num(b, &mut i).unwrap_or(0);
    ok &= skip(b, &mut i, b'\n') && i == b.len();
    t.ok(b"format", ok, n);
    t.ok(b"running", run >= 1 && run <= total, run as i64);
    t.ok(b"last pid", last > 0, last as i64);
    let mut si = [0u64; 16];
    t.eq(b"sysinfo", sys_sysinfo(si.as_mut_ptr() as *mut u8), 0);
    // Same averages: each sysinfo load, in hundredths, within 1 of the file
    for (k, l) in loads.iter().enumerate() {
        let h = (si[1 + k] * 100) >> 16;
        t.ok(b"sysinfo load", h.abs_diff(*l) <= 1, h as i64);
    }
    t.done();
}

/// settimeofday() - set time
fn test_settimeofday_basic() {
    // Get current time
    let mut tv_before = Timeval {
        tv_sec: 0,
        tv_usec: 0,
    };
    let ret = sys_gettimeofday(&mut tv_before, core::ptr::null_mut());
    if ret != 0 {
        print(b"SETTIMEOFDAY:FAIL: gettimeofday() returned ");
        print_num(ret);
        return;
    }

    // Set time to current + 200 seconds
    let new_time = Timeval {
        tv_sec: tv_before.tv_sec + 200,
        tv_usec: 0,
    };
    let ret = sys_settimeofday(&new_time, core::ptr::null());
    if ret != 0 {
        print(b"SETTIMEOFDAY:FAIL: settimeofday() returned ");
        print_num(ret);
        return;
    }

    // Read back and verify
    let mut tv_after = Timeval {
        tv_sec: 0,
        tv_usec: 0,
    };
    let ret = sys_gettimeofday(&mut tv_after, core::ptr::null_mut());
    if ret != 0 {
        print(b"SETTIMEOFDAY:FAIL: gettimeofday() after set returned ");
        print_num(ret);
        return;
    }

    // The new time should be close to what we set
    let diff = tv_after.tv_sec - new_time.tv_sec;
    if diff >= 0 && diff < 5 {
        pass(b"SETTIMEOFDAY");
    } else {
        print(b"SETTIMEOFDAY:FAIL: time difference too large: ");
        print_num(diff);
    }
}

/// settimeofday() EINVAL - invalid usec
fn test_settimeofday_invalid_usec() {
    let tv = Timeval {
        tv_sec: 1000,
        tv_usec: 1_000_000,
    }; // usec out of range
    let ret = sys_settimeofday(&tv, core::ptr::null());
    if ret == -22 {
        // EINVAL
        pass(b"SETTIMEOFDAY_INVALID_USEC");
    } else {
        print(b"SETTIMEOFDAY_INVALID_USEC:FAIL: expected -22 (EINVAL), got ");
        print_num(ret);
    }
}

/// times(): ticks since boot (monotone), the process's times in `buf`,
/// EFAULT for a bad buffer
fn test_times() {
    let mut tms = [0i64; 4];
    let a = sys_times(core::ptr::null_mut());
    let b = sys_times(tms.as_mut_ptr() as *mut u8);
    let bad = sys_times(8 as *mut u8);
    print(b"TIMES_BASIC");
    if b >= a && tms.iter().all(|&t| t >= 0) && bad == -14 {
        println(b":OK");
    } else {
        fail_num(b":FAIL got ", bad);
    }
}
