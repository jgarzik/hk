//! Basic /proc files, kernel sysctls, and uname release format (hk and Linux):
//!
//! - PROC_BASICS: /proc/filesystems, /proc/stat, /proc/consoles,
//!   /proc/modules, /proc/sys/kernel/pid_max (read + range-checked write
//!   + restore), /proc/sys/kernel/random/poolsize, and Linux-form
//!   major.minor.patch uname release.

use crate::harness::T;
use crate::helpers::read_file;
use crate::proc::sysctl::write_file;
use hk_syscall::{O_RDONLY, UtsName, Zeroable, sys_close, sys_open, sys_uname};

const EINVAL: i64 = -22;

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

fn parse_u64(b: &[u8]) -> Option<u64> {
    let mut s = b;
    while let Some(&c) = s.first() {
        if c.is_ascii_whitespace() {
            s = &s[1..];
        } else {
            break;
        }
    }
    let mut val = 0u64;
    let mut digits = 0usize;
    for &c in s {
        if c.is_ascii_digit() {
            val = val.checked_mul(10)?.checked_add(u64::from(c - b'0'))?;
            digits += 1;
        } else {
            break;
        }
    }
    (digits > 0).then_some(val)
}

pub fn run_tests() {
    let mut t = T::new(b"PROC_BASICS");
    let mut buf = [0u8; 4096];

    // /proc/filesystems: lists nodev pseudo-filesystems including proc
    let n = read_file(b"/proc/filesystems\0", &mut buf);
    t.ok(b"filesystems_read", n > 0, n);
    let fs = &buf[..n.max(0) as usize];
    t.ok(b"filesystems_proc", contains(fs, b"nodev\tproc\n"), n);
    t.ok(b"filesystems_tmpfs", contains(fs, b"nodev\ttmpfs\n"), n);

    // /proc/stat: aggregate cpu, cpu0, ctxt, btime, processes, procs_running
    let n = read_file(b"/proc/stat\0", &mut buf);
    t.ok(b"stat_read", n > 0, n);
    let st = &buf[..n.max(0) as usize];
    t.ok(b"stat_cpu", st.starts_with(b"cpu  "), n);
    t.ok(b"stat_cpu0", contains(st, b"\ncpu0 "), n);
    t.ok(b"stat_ctxt", contains(st, b"\nctxt "), n);
    t.ok(b"stat_btime", contains(st, b"\nbtime "), n);
    t.ok(b"stat_processes", contains(st, b"\nprocesses "), n);
    t.ok(b"stat_procs_running", contains(st, b"\nprocs_running "), n);
    t.ok(b"stat_procs_blocked", contains(st, b"\nprocs_blocked "), n);

    // /proc/consoles: at least one active write console
    let n = read_file(b"/proc/consoles\0", &mut buf);
    t.ok(b"consoles_read", n > 0, n);
    let con = &buf[..n.max(0) as usize];
    t.ok(b"consoles_write", contains(con, b"W"), n);

    // /proc/modules: readable (may be empty when no modules loaded)
    let fd = sys_open(b"/proc/modules\0".as_ptr(), O_RDONLY, 0);
    t.ok(b"modules_open", fd >= 0, fd);
    if fd >= 0 {
        sys_close(fd as u64);
    }

    // /proc/sys/kernel/pid_max: positive within [301, 4194304], writable & validated
    let mut saved = [0u8; 32];
    let n = read_file(b"/proc/sys/kernel/pid_max\0", &mut saved);
    let orig = parse_u64(&saved[..n.max(0) as usize]).unwrap_or(0);
    t.ok(
        b"pid_max_range",
        n > 0 && (301..=4_194_304).contains(&orig),
        orig as i64,
    );
    let r = write_file(b"/proc/sys/kernel/pid_max\0", b"100\n");
    t.eq(b"pid_max_low_einval", r, EINVAL);
    let r = write_file(b"/proc/sys/kernel/pid_max\0", b"65536\n");
    t.ok(b"pid_max_write", r > 0, r);
    let n2 = read_file(b"/proc/sys/kernel/pid_max\0", &mut buf);
    let v2 = parse_u64(&buf[..n2.max(0) as usize]).unwrap_or(0);
    t.eq(b"pid_max_updated", v2 as i64, 65536);
    // Restore original pid_max
    if n > 0 {
        let _ = write_file(b"/proc/sys/kernel/pid_max\0", &saved[..n as usize]);
    }

    // /proc/sys/kernel/random/poolsize: positive bit count (256 on Linux 5.18+)
    let n = read_file(b"/proc/sys/kernel/random/poolsize\0", &mut buf);
    let pool = parse_u64(&buf[..n.max(0) as usize]).unwrap_or(0);
    t.ok(b"random_poolsize", n > 0 && pool >= 256, pool as i64);

    // uname().release: Linux-form major.minor.patch (>= 5.x)
    let mut uts = UtsName::zeroed();
    t.eq(b"uname", sys_uname(&mut uts), 0);
    let rel_len = uts
        .release
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(uts.release.len());
    let rel = &uts.release[..rel_len];
    let mut it = rel.split(|&c| c == b'.');
    let major = it.next().and_then(parse_u64).unwrap_or(0);
    let minor = it.next().and_then(parse_u64);
    t.ok(
        b"uname_release",
        major >= 5 && minor.is_some(),
        major as i64,
    );

    t.done();
}
