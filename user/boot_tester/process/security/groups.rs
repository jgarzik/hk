//! Supplementary groups (Linux kernel/groups.c, in_group_p)
//!
//! Tests (in a child, so init keeps its groups):
//! - GROUPS_SET_GET: setgroups stores the list sorted; getgroups(0)
//!   counts, a short size is EINVAL; /proc/self/status shows
//!   `Groups:\t5 50 100 `; a forked child inherits them
//! - GROUPS_LIMITS: gid -1 and more than NGROUPS_MAX are EINVAL;
//!   without CAP_SETGID setgroups is EPERM
//! - GROUPS_LARGE: a list of 1000 groups reads back whole and in order
//! - GROUPS_DAC: a file readable only by its group (0640, group 4242)
//!   opens for a uid-1000 process holding 4242 as a supplementary group,
//!   and is EACCES for one that does not

use crate::harness::report_step;
use core::ffi::CStr;
use hk_syscall::{
    O_CREAT, O_RDONLY, O_WRONLY, SYS_SETGROUPS, sys_chmod, sys_chown, sys_close, sys_exit,
    sys_fork, sys_getgroups, sys_open, sys_read, sys_setgroups, sys_setresgid, sys_setresuid,
    sys_unlink, sys_wait4, syscall6,
};

const EINVAL: i64 = -22;
const EPERM: i64 = -1;
const EACCES: i64 = -13;
const FILE: &CStr = c"/grp_test";

pub fn run_tests() {
    in_child(b"GROUPS_SET_GET", set_get);
    in_child(b"GROUPS_LIMITS", limits);
    in_child(b"GROUPS_LARGE", large);
    dac();
}

fn large() -> u64 {
    const N: usize = 1000;
    let mut set = [0u32; N];
    for (i, g) in set.iter_mut().enumerate() {
        *g = 10 + i as u32;
    }
    if sys_setgroups(&set) != 0 {
        return 1;
    }
    let mut got = [0u32; N];
    if sys_getgroups(&mut got) != N as i64 {
        return 2;
    }
    if got != set {
        return 3;
    }
    0
}

/// Run `f` in a child; its exit status is the failed step (0: passed)
fn in_child(name: &[u8], f: fn() -> u64) {
    let pid = sys_fork();
    if pid == 0 {
        sys_exit(f());
    }
    let mut st = 0i32;
    sys_wait4(pid, Some(&mut st), 0, None);
    let step = if st & 0x7f == 0 {
        (st >> 8) & 0xff
    } else {
        100
    };
    report_step(name, i64::from(step));
}

fn find(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

fn set_get() -> u64 {
    let set = [100u32, 5, 50];
    if sys_setgroups(&set) != 0 {
        return 1;
    }
    if sys_getgroups(&mut []) != 3 {
        return 2;
    }
    let mut got = [0u32; 8];
    if sys_getgroups(&mut got) != 3 || got[..3] != [5, 50, 100] {
        return 3;
    }
    if sys_getgroups(&mut got[..2]) != EINVAL {
        return 4;
    }
    let mut buf = [0u8; 2048];
    let fd = sys_open(c"/proc/self/status", O_RDONLY, 0);
    let n = sys_read(fd as u64, &mut buf);
    sys_close(fd as u64);
    if n <= 0 || !find(&buf[..n as usize], b"\nGroups:\t5 50 100 \n") {
        return 5;
    }
    let pid = sys_fork();
    if pid == 0 {
        let ok = sys_getgroups(&mut got) == 3 && got[..3] == [5, 50, 100];
        sys_exit(if ok { 0 } else { 1 });
    }
    let mut st = 0i32;
    sys_wait4(pid, Some(&mut st), 0, None);
    if st != 0 {
        return 6;
    }
    // Empty again
    if sys_setgroups(&[]) != 0 || sys_getgroups(&mut []) != 0 {
        return 7;
    }
    0
}

fn limits() -> u64 {
    let bad = [7u32, u32::MAX];
    if sys_setgroups(&bad) != EINVAL {
        return 1;
    }
    // SAFETY: the kernel refuses the count before it reads the list
    if unsafe { syscall6(SYS_SETGROUPS, 65537, bad.as_ptr() as u64, 0, 0, 0, 0) } != EINVAL {
        return 2;
    }
    if sys_setresuid(65534, 65534, 65534) != 0 {
        return 3;
    }
    let one = [7u32];
    if sys_setgroups(&one) != EPERM {
        return 4;
    }
    0
}

/// Child: hold `groups` (none if empty), become uid/gid 1000, open FILE
fn open_as(groups: &[u32]) -> u64 {
    if sys_setgroups(groups) != 0 {
        return 1;
    }
    if sys_setresgid(1000, 1000, 1000) != 0 || sys_setresuid(1000, 1000, 1000) != 0 {
        return 2;
    }
    let fd = sys_open(FILE, O_RDONLY, 0);
    if fd >= 0 {
        sys_close(fd as u64);
        return 0;
    }
    if fd == EACCES { 10 } else { 3 }
}

fn dac() {
    let fd = sys_open(FILE, O_CREAT | O_WRONLY, 0o640);
    sys_close(fd as u64);
    if fd < 0 || sys_chown(FILE, 0, 4242) != 0 || sys_chmod(FILE, 0o640) != 0 {
        report_step(b"GROUPS_DAC", 90);
        return;
    }
    let with = run(|| open_as(&[4242]));
    let without = run(|| open_as(&[]));
    sys_unlink(FILE);
    let step = if with != 0 {
        with
    } else if without != 10 {
        20 + without
    } else {
        0
    };
    report_step(b"GROUPS_DAC", step);
}

fn run(f: fn() -> u64) -> i64 {
    let pid = sys_fork();
    if pid == 0 {
        sys_exit(f());
    }
    let mut st = 0i32;
    sys_wait4(pid, Some(&mut st), 0, None);
    if st & 0x7f == 0 {
        i64::from((st >> 8) & 0xff)
    } else {
        100
    }
}
