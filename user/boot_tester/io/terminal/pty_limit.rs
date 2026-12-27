//! Unix98 pty limits (run on both hk and Linux)
//!
//! Tests:
//! - PTY_SYSCTL: kernel.pty.max and kernel.pty.reserve defaults;
//!   kernel.pty.nr counts an open pty and is read-only.
//! - PTY_MAX_OPT: a devpts mount shows `max=` only when it is below the
//!   number of pty minors; the default is not shown.
//! - PTY_LIMIT: kernel.pty.max bounds ptys over all mounts (ENOSPC).
//! - PTY_RESERVE: a devpts mounted outside the initial mount namespace
//!   may not use the last kernel.pty.reserve ptys; one mounted in it may.

use core::ffi::CStr;

use crate::harness::{R, check, report_r};
use crate::helpers::{read_file, sleep_ms};
use crate::ns::in_child;
use hk_syscall::{
    CLONE_NEWNS, O_RDWR, O_WRONLY, sys_close, sys_mkdir, sys_mount, sys_open, sys_umount2,
    sys_unshare, sys_write,
};

const O_NOCTTY: u32 = 0o400;
const EACCES: i64 = -13;
const EPERM: i64 = -1;
const EEXIST: i64 = -17;
const ENOSPC: i64 = -28;

const MAX: &CStr = c"/proc/sys/kernel/pty/max";
const RESERVE: &CStr = c"/proc/sys/kernel/pty/reserve";
const NR: &CStr = c"/proc/sys/kernel/pty/nr";

/// Linux NR_UNIX98_PTY_DEFAULT and NR_UNIX98_PTY_RESERVE
const DEFAULT_MAX: i64 = 4096;
const DEFAULT_RESERVE: i64 = 1024;

const MP: &CStr = c"/tmp/ptylim";
const PTMX: &CStr = c"/tmp/ptylim/ptmx";

pub fn run_tests() {
    report_r(b"PTY_SYSCTL", test_sysctl());
    report_r(b"PTY_MAX_OPT", test_max_opt());
    report_r(b"PTY_LIMIT", test_limit());
    report_r(b"PTY_RESERVE", test_reserve());
}

/// The decimal number a sysctl file holds, or a negative errno
fn ctl(path: &CStr) -> i64 {
    let mut buf = [0u8; 32];
    let n = read_file(path, &mut buf);
    if n <= 0 {
        return if n < 0 { n } else { -5 };
    }
    let mut v = 0i64;
    for &b in buf[..n as usize].iter().take_while(|b| b.is_ascii_digit()) {
        v = v * 10 + i64::from(b - b'0');
    }
    v
}

fn set_ctl(path: &CStr, v: i64) -> i64 {
    let fd = sys_open(path, O_WRONLY, 0);
    if fd < 0 {
        return fd;
    }
    let mut buf = [0u8; 24];
    let mut at = buf.len();
    let mut v = v;
    loop {
        at -= 1;
        buf[at] = b'0' + (v % 10) as u8;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    let r = sys_write(fd as u64, &buf[at..]);
    sys_close(fd as u64);
    r
}

/// kernel.pty.nr once it reads `want`: a closed pty is uncounted when
/// its tty is released, which Linux does from a work item
fn nr_settles(want: i64) -> i64 {
    let mut got = ctl(NR);
    for _ in 0..200 {
        if got == want {
            break;
        }
        sleep_ms(10);
        got = ctl(NR);
    }
    got
}

fn mount_pts(opts: &CStr) -> i64 {
    let r = sys_mkdir(MP, 0o755);
    if r < 0 && r != EEXIST {
        return r;
    }
    sys_mount(Some(c"devpts"), MP, Some(c"devpts"), 0, Some(opts))
}

fn open_ptmx() -> i64 {
    sys_open(PTMX, O_RDWR | O_NOCTTY, 0)
}

fn test_sysctl() -> R {
    let max = ctl(MAX);
    check(b"max default", max == DEFAULT_MAX, max)?;
    let res = ctl(RESERVE);
    check(b"reserve default", res == DEFAULT_RESERVE, res)?;
    let n0 = ctl(NR);
    check(b"nr reads", n0 >= 0, n0)?;
    let w = set_ctl(NR, 0);
    check(b"nr is read-only", w == EACCES || w == EPERM, w)?;

    let m = mount_pts(c"newinstance,ptmxmode=0666");
    check(b"mount", m == 0, m)?;
    let r = (|| -> R {
        let fd = open_ptmx();
        check(b"open ptmx", fd >= 0, fd)?;
        let n1 = ctl(NR);
        sys_close(fd as u64);
        check(b"nr counts the pty", n1 == n0 + 1, n1)?;
        let n2 = nr_settles(n0);
        check(b"nr after close", n2 == n0, n2)
    })();
    sys_umount2(MP, 0);
    r
}

/// Whether the mount at `MP` lists `opt` in /proc/mounts
fn shows(opt: &[u8]) -> Result<bool, (&'static [u8], i64)> {
    let mut buf = [0u8; 8192];
    let n = read_file(c"/proc/mounts", &mut buf);
    check(b"read /proc/mounts", n > 0, n)?;
    let text = &buf[..n as usize];
    for line in text.split(|&b| b == b'\n') {
        if line
            .windows(MP.to_bytes().len() + 2)
            .any(|w| w[0] == b' ' && &w[1..w.len() - 1] == MP.to_bytes() && w[w.len() - 1] == b' ')
        {
            return Ok(line.windows(opt.len()).any(|w| w == opt));
        }
    }
    Err((b"mount not listed", 0))
}

fn test_max_opt() -> R {
    let m = mount_pts(c"newinstance,ptmxmode=0666");
    check(b"mount default", m == 0, m)?;
    let r = shows(b"max=");
    sys_umount2(MP, 0);
    check(b"default max is not shown", !r?, 1)?;

    let m = mount_pts(c"newinstance,ptmxmode=0666,max=4096");
    check(b"mount max=4096", m == 0, m)?;
    let r = shows(b",max=4096");
    sys_umount2(MP, 0);
    check(b"max=4096 is shown", r?, 0)?;

    let m = mount_pts(c"newinstance,ptmxmode=0666,max=1048576");
    check(b"mount max=minors", m == 0, m)?;
    let r = shows(b"max=");
    sys_umount2(MP, 0);
    check(b"max of all minors is not shown", !r?, 1)
}

fn test_limit() -> R {
    let n0 = ctl(NR);
    check(b"nr reads", n0 >= 0, n0)?;
    let m = mount_pts(c"newinstance,ptmxmode=0666");
    check(b"mount", m == 0, m)?;
    // A pty is refused once the count with it reaches the limit
    let w = set_ctl(MAX, n0 + 2);
    let r = (|| -> R {
        check(b"set max", w > 0, w)?;
        let a = open_ptmx();
        check(b"first pty", a >= 0, a)?;
        let b = open_ptmx();
        if b >= 0 {
            sys_close(b as u64);
        }
        sys_close(a as u64);
        check(b"second pty ENOSPC", b == ENOSPC, b)?;
        let n = nr_settles(n0);
        check(b"refused pty is not counted", n == n0, n)
    })();
    set_ctl(MAX, DEFAULT_MAX);
    sys_umount2(MP, 0);
    r
}

/// In a new mount namespace: a devpts mounted here is refused its pty
fn outside_init_ns() -> u8 {
    if sys_unshare(CLONE_NEWNS) != 0 {
        return 1;
    }
    if mount_pts(c"newinstance,ptmxmode=0666") != 0 {
        return 2;
    }
    let fd = open_ptmx();
    if fd >= 0 {
        sys_close(fd as u64);
    }
    sys_umount2(MP, 0);
    if fd == ENOSPC { 0 } else { 3 }
}

fn test_reserve() -> R {
    let n0 = ctl(NR);
    check(b"nr reads", n0 >= 0, n0)?;
    let m = mount_pts(c"newinstance,ptmxmode=0666");
    check(b"mount", m == 0, m)?;
    // One pty short of what a mount without the reserve may reach
    let w = set_ctl(MAX, n0 + 1 + DEFAULT_RESERVE);
    let r = (|| -> R {
        check(b"set max", w > 0, w)?;
        let c = in_child(outside_init_ns);
        check(b"mount outside the initial ns: ENOSPC", c == 0, c)?;
        let fd = open_ptmx();
        if fd >= 0 {
            sys_close(fd as u64);
        }
        check(b"mount in the initial ns uses the reserve", fd >= 0, fd)?;
        let n = nr_settles(n0);
        check(b"count restored", n == n0, n)
    })();
    set_ctl(MAX, DEFAULT_MAX);
    sys_umount2(MP, 0);
    r
}
