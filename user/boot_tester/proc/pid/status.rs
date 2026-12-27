//! Basic /proc files, kernel sysctls, and uname release format (hk and Linux):
//!
//! - PROC_BASICS: /proc/filesystems, /proc/stat, /proc/consoles,
//!   /proc/modules, /proc/sys/kernel/pid_max (read + range-checked write +
//!   restore), /proc/sys/kernel/random/poolsize, and Linux-form
//!   major.minor.patch uname release.

use crate::harness::T;
use crate::helpers::read_file;
use crate::proc::sysctl::write_file;
use hk_syscall::{
    O_NOFOLLOW, O_RDONLY, O_RDWR, SEEK_SET, UtsName, Zeroable, sys_close, sys_exit, sys_fork,
    sys_ftruncate, sys_lseek, sys_open, sys_read, sys_uname, sys_wait4, sys_write,
};

const EPERM: i64 = -1;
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
    let n = read_file(c"/proc/filesystems", &mut buf);
    t.ok(b"filesystems_read", n > 0, n);
    let fs = &buf[..n.max(0) as usize];
    t.ok(b"filesystems_proc", contains(fs, b"nodev\tproc\n"), n);
    t.ok(b"filesystems_tmpfs", contains(fs, b"nodev\ttmpfs\n"), n);

    // /proc/stat: aggregate cpu, cpu0, ctxt, btime, processes, procs_running
    let n = read_file(c"/proc/stat", &mut buf);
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
    let n = read_file(c"/proc/consoles", &mut buf);
    t.ok(b"consoles_read", n > 0, n);
    let con = &buf[..n.max(0) as usize];
    t.ok(b"consoles_write", contains(con, b"W"), n);

    // /proc/modules: readable (may be empty when no modules loaded)
    let fd = sys_open(c"/proc/modules", O_RDONLY, 0);
    t.ok(b"modules_open", fd >= 0, fd);
    if fd >= 0 {
        sys_close(fd as u64);
    }

    // /proc/sys/kernel/pid_max: positive within [301, 4194304], writable & validated
    let mut saved = [0u8; 32];
    let n = read_file(c"/proc/sys/kernel/pid_max", &mut saved);
    let orig = parse_u64(&saved[..n.max(0) as usize]).unwrap_or(0);
    t.ok(
        b"pid_max_range",
        n > 0 && (301..=4_194_304).contains(&orig),
        orig as i64,
    );
    let r = write_file(c"/proc/sys/kernel/pid_max", b"100\n");
    t.eq(b"pid_max_low_einval", r, EINVAL);
    let r = write_file(c"/proc/sys/kernel/pid_max", b"65536\n");
    t.ok(b"pid_max_write", r > 0, r);
    let n2 = read_file(c"/proc/sys/kernel/pid_max", &mut buf);
    let v2 = parse_u64(&buf[..n2.max(0) as usize]).unwrap_or(0);
    t.eq(b"pid_max_updated", v2 as i64, 65536);
    // Restore original pid_max
    if n > 0 {
        let _ = write_file(c"/proc/sys/kernel/pid_max", &saved[..n as usize]);
    }

    // /proc/sys/kernel/random/poolsize: positive bit count (256 on Linux 5.18+)
    let n = read_file(c"/proc/sys/kernel/random/poolsize", &mut buf);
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
    test_proc_login();
}

fn test_proc_login() {
    let mut t = T::new(b"PROC_LOGIN");
    let mut buf = [0u8; 512];

    // /proc/sys/kernel/cap_last_cap: 40 on hk and Linux 6.8
    let n = read_file(c"/proc/sys/kernel/cap_last_cap", &mut buf);
    let cap = parse_u64(&buf[..n.max(0) as usize]).unwrap_or(0);
    t.ok(
        b"cap_last_cap",
        n > 0 && (37..=63).contains(&cap),
        cap as i64,
    );

    // /proc/sys/kernel/ngroups_max: 65536 on Linux & hk
    let n = read_file(c"/proc/sys/kernel/ngroups_max", &mut buf);
    let ng = parse_u64(&buf[..n.max(0) as usize]).unwrap_or(0);
    t.eq(b"ngroups_max", ng as i64, 65536);

    // /proc/swaps: starts with Linux swap_show header
    let n = read_file(c"/proc/swaps", &mut buf);
    t.ok(
        b"swaps_header",
        n > 0 && buf[..n as usize].starts_with(b"Filename\t"),
        n,
    );

    // /proc/self/loginuid & /proc/self/oom_score_adj tested in a child so
    // PID 1's loginuid and oom_score_adj remain untouched.
    let pid = sys_fork();
    if pid == 0 {
        let mut b = [0u8; 64];
        // Initial loginuid: unset (4294967295), no trailing newline
        let n = read_file(c"/proc/self/loginuid", &mut b);
        if n <= 0 || &b[..n as usize] != b"4294967295" {
            sys_exit(10);
        }
        // Invalid write -> EINVAL
        if write_file(c"/proc/self/loginuid", b"notanumber") != EINVAL {
            sys_exit(11);
        }
        // Writing another task's loginuid -> EPERM
        if write_file(c"/proc/1/loginuid", b"1000") != EPERM {
            sys_exit(12);
        }
        // pam_loginuid sequence: open(O_RDWR|O_NOFOLLOW), read, lseek(0), ftruncate(0), write
        let lfd = sys_open(c"/proc/self/loginuid", O_RDWR | O_NOFOLLOW, 0);
        if lfd < 0 {
            sys_exit(13);
        }
        let n = sys_read(lfd as u64, &mut b);
        if n <= 0 || b[n as usize - 1] == b'\n' {
            sys_close(lfd as u64);
            sys_exit(14);
        }
        if sys_lseek(lfd as i32, 0, SEEK_SET) != 0 {
            sys_close(lfd as u64);
            sys_exit(15);
        }
        if sys_ftruncate(lfd as i32, 0) != 0 {
            sys_close(lfd as u64);
            sys_exit(16);
        }
        if sys_write(lfd as u64, b"1000") != 4 {
            sys_close(lfd as u64);
            sys_exit(17);
        }
        // Linux proc_loginuid_write does not advance *ppos: a second write on the
        // same fd without lseek(0) still sees pos == 0 (CAP_AUDIT_CONTROL held).
        if sys_write(lfd as u64, b"1000") != 4 {
            sys_close(lfd as u64);
            sys_exit(18);
        }
        sys_close(lfd as u64);
        let n = read_file(c"/proc/self/loginuid", &mut b);
        if n != 4 || &b[..4] != b"1000" {
            sys_exit(19);
        }

        // oom_score_adj: default 0\n, writable in [-1000, 1000], EINVAL outside
        let n = read_file(c"/proc/self/oom_score_adj", &mut b);
        if n <= 0 || &b[..n as usize] != b"0\n" {
            sys_exit(20);
        }
        if write_file(c"/proc/self/oom_score_adj", b"1001\n") != EINVAL {
            sys_exit(21);
        }
        if write_file(c"/proc/self/oom_score_adj", b"-1001\n") != EINVAL {
            sys_exit(22);
        }
        // Long writes are judged by their first 12 bytes (Linux PROC_NUMBUF - 1)
        // and return the capped count (12).
        if write_file(c"/proc/self/oom_score_adj", b"0000000000001") != 12 {
            sys_exit(25);
        }
        let n = read_file(c"/proc/self/oom_score_adj", &mut b);
        if n <= 0 || &b[..n as usize] != b"0\n" {
            sys_exit(26);
        }
        let mut long_buf = [b'x'; 42];
        long_buf[0] = b'0';
        long_buf[1] = 0;
        if write_file(c"/proc/self/oom_score_adj", &long_buf) != 12 {
            sys_exit(27);
        }
        let fi = hk_syscall::sys_open(c"/proc/self/fail-nth", hk_syscall::O_WRONLY, 0);
        if fi >= 0 {
            let r = sys_write(fi as u64, &long_buf);
            sys_close(fi as u64);
            if r != 42 {
                sys_exit(28);
            }
        }
        if write_file(c"/proc/self/oom_score_adj", b"-500\n") <= 0 {
            sys_exit(23);
        }
        let n = read_file(c"/proc/self/oom_score_adj", &mut b);
        if n <= 0 || &b[..n as usize] != b"-500\n" {
            sys_exit(24);
        }

        // Fork grandchild: verify both loginuid and oom_score_adj are inherited
        let gc = sys_fork();
        if gc == 0 {
            let n1 = read_file(c"/proc/self/loginuid", &mut b);
            if n1 != 4 || &b[..4] != b"1000" {
                sys_exit(30);
            }
            let n2 = read_file(c"/proc/self/oom_score_adj", &mut b);
            if n2 <= 0 || &b[..n2 as usize] != b"-500\n" {
                sys_exit(31);
            }
            sys_exit(0);
        }
        let mut gst = 0i32;
        if sys_wait4(gc, Some(&mut gst), 0, None) != gc || gst != 0 {
            sys_exit(32);
        }
        sys_exit(0);
    }
    let mut st = 0i32;
    let wr = sys_wait4(pid, Some(&mut st), 0, None);
    t.ok(
        b"loginuid_and_oom_adj",
        wr == pid && st == 0,
        i64::from(st >> 8),
    );

    t.done();
}
