//! /proc/<pid>/{stat,status,cmdline,environ} (Linux fs/proc/array.c,
//! fs/proc/base.c), checked against the syscalls on both kernels:
//! stat's 52 fields, status lines, the argument and environment strings
//! of an exec'd child, and environ's access rule (mode 0400 owned by
//! the task, plus ptrace-read access; cmdline is world-readable)
//!
//! PROC_COMM_RAW: a name with a byte >= 0x80 (PR_SET_NAME "\xe9x") shows
//! as that raw byte in stat's (comm) and status's Name: (Linux
//! proc_task_name), not re-encoded
//!
//! PROC_ZOMBIE_SIGIGN: a zombie keeps its handler table until reaped
//! (Linux __exit_signal from release_task), so its status SigIgn still
//! shows what it ignored
//!
//! PROC_ZOMBIE_SIGBLK: a zombie keeps its blocked mask and its group's
//! pending set until reaped (Linux exit_signals flushes only its own
//! queue; the group's goes at release_task), so its status SigBlk and
//! ShdPnd still show a blocked signal sent to the process
//!
//! PROC_CMDLINE_LONG, PROC_ENVIRON_LONG: argument and environment
//! strings longer than 128 KiB in all read back whole (Linux
//! get_mm_cmdline and environ_read copy the range a page at a time)

use crate::exec::exec_identity::proc_path;
use crate::harness::verdict;
use crate::helpers::reap;
use core::ffi::CStr;
use hk_syscall::SigAction;
use hk_syscall::{
    O_RDONLY, P_PID, PR_GET_NAME, PR_SET_NAME, SigInfo, Timespec, WEXITED, Zeroable,
    sys_clock_gettime, sys_close, sys_dup3, sys_execve, sys_exit, sys_fork, sys_getpgid,
    sys_getpid, sys_getppid, sys_getsid, sys_getuid, sys_kill, sys_open, sys_pipe2, sys_prctl,
    sys_read, sys_rt_sigaction, sys_rt_sigprocmask, sys_setresgid, sys_setresuid, sys_wait4,
    sys_waitid,
};

const WNOWAIT: i32 = 0x0100_0000;

const CLOCK_MONOTONIC: i32 = 1;
const EACCES: i64 = -13;
const UID: u32 = 1000;

pub fn run_tests() {
    stat_self();
    status_self();
    exec_child();
    long_strings();
    environ_perm();
    comm_raw();
    zombie_sigign();
    zombie_sigblk();
}

/// A child blocks SIGUSR2, sends it to its own process and exits; while
/// it is a zombie its status SigBlk and ShdPnd have bit 11
fn zombie_sigblk() {
    const SIGUSR2: u32 = 12;
    const SIG_BLOCK: i32 = 0;
    let pid = sys_fork();
    if pid == 0 {
        let set: u64 = 1 << (SIGUSR2 - 1);
        sys_rt_sigprocmask(SIG_BLOCK, Some(&set), None);
        sys_kill(sys_getpid() as i64, SIGUSR2);
        sys_exit(0);
    }
    let mut info = SigInfo::zeroed();
    sys_waitid(P_PID, pid as u64, Some(&mut info), WEXITED | WNOWAIT, None);
    let mut buf = [0u8; 4096];
    let n = slurp(&proc_path(pid, b"status"), &mut buf);
    let line = |key: &[u8]| {
        if n > 0 {
            status_line(&buf[..n as usize], key).map_or(0, hex)
        } else {
            0
        }
    };
    let (blk, shd) = (line(b"SigBlk"), line(b"ShdPnd"));
    reap(pid);
    let bit = 1u64 << (SIGUSR2 - 1);
    verdict(
        b"PROC_ZOMBIE_SIGBLK",
        blk & bit != 0 && shd & bit != 0,
        i64::from(blk & bit != 0) | (i64::from(shd & bit != 0) << 1),
    );
}

/// A child ignores SIGUSR2 and exits; while it is a zombie its status
/// SigIgn has bit 11 (task_sig: lock_task_sighand finds the table)
fn zombie_sigign() {
    const SIGUSR2: u32 = 12;
    let pid = sys_fork();
    if pid == 0 {
        let sa = SigAction::IGN; // SIG_IGN
        sys_rt_sigaction(SIGUSR2, Some(&sa), None);
        sys_exit(0);
    }
    // Zombie: waitid WNOWAIT leaves it unreaped
    let mut info = SigInfo::zeroed();
    sys_waitid(P_PID, pid as u64, Some(&mut info), WEXITED | WNOWAIT, None);
    let mut buf = [0u8; 4096];
    let n = slurp(&proc_path(pid, b"status"), &mut buf);
    let ign = if n > 0 {
        status_line(&buf[..n as usize], b"SigIgn").map_or(0, hex)
    } else {
        0
    };
    reap(pid);
    verdict(
        b"PROC_ZOMBIE_SIGIGN",
        ign & (1 << (SIGUSR2 - 1)) != 0,
        ign as i64,
    );
}

/// Hexadecimal value at the start of `s`
fn hex(s: &[u8]) -> u64 {
    let mut v = 0u64;
    for &c in s.iter().take_while(|c| c.is_ascii_hexdigit()) {
        v = v * 16 + u64::from((c as char).to_digit(16).unwrap_or(0));
    }
    v
}

/// In a child: name it "\xe9x", then find the raw bytes in stat and
/// status; exit status is the failed step
fn comm_raw() {
    let pid = sys_fork();
    if pid == 0 {
        let name = c"\xe9x";
        sys_prctl(PR_SET_NAME, name, 0, 0, 0);
        let mut buf = [0u8; 2048];
        let n = slurp(c"/proc/self/stat", &mut buf);
        if n <= 0 || !buf[..n as usize].windows(4).any(|w| w == b"(\xe9x)") {
            sys_exit(1);
        }
        let n = slurp(c"/proc/self/status", &mut buf);
        if n <= 0 || !buf[..n as usize].windows(9).any(|w| w == b"Name:\t\xe9x\n") {
            sys_exit(2);
        }
        sys_exit(0);
    }
    let mut st = 0i32;
    sys_wait4(pid, Some(&mut st), 0, None);
    verdict(b"PROC_COMM_RAW", st == 0, i64::from(st >> 8));
}

/// Read a whole file into `buf`: its length, or the open/read errno
fn slurp(path: &CStr, buf: &mut [u8]) -> i64 {
    let fd = sys_open(path, O_RDONLY, 0);
    if fd < 0 {
        return fd;
    }
    let mut len = 0;
    while len < buf.len() {
        let n = sys_read(fd as u64, &mut buf[len..]);
        if n < 0 {
            sys_close(fd as u64);
            return n;
        }
        if n == 0 {
            break;
        }
        len += n as usize;
    }
    sys_close(fd as u64);
    len as i64
}

/// Decimal value at the start of `s` (a leading '-' allowed)
fn num(s: &[u8]) -> i64 {
    let (neg, s) = match s.first() {
        Some(b'-') => (true, &s[1..]),
        _ => (false, s),
    };
    let mut v = 0i64;
    for &c in s.iter().take_while(|c| c.is_ascii_digit()) {
        v = v * 10 + i64::from(c - b'0');
    }
    if neg { -v } else { v }
}

/// This task's name (PR_GET_NAME), without the NUL
fn my_comm(out: &mut [u8; 16]) -> usize {
    sys_prctl(PR_GET_NAME, out, 0, 0, 0);
    out.iter().position(|&b| b == 0).unwrap_or(16)
}

/// Clock ticks (USER_HZ) since boot
fn now_ticks() -> i64 {
    let mut ts = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    sys_clock_gettime(CLOCK_MONOTONIC, &mut ts);
    ts.tv_sec * 100 + ts.tv_nsec / 10_000_000
}

/// stat of this process: `pid (comm) state` then 49 more fields
fn stat_self() {
    let mut buf = [0u8; 1024];
    let n = slurp(c"/proc/self/stat", &mut buf);
    if n <= 0 {
        verdict(b"PROC_PID_STAT", false, n);
        return;
    }
    let text = &buf[..n as usize];
    let open = text.iter().position(|&b| b == b'(').unwrap_or(0);
    let close = text.iter().rposition(|&b| b == b')').unwrap_or(0);
    let mut comm = [0u8; 16];
    let cn = my_comm(&mut comm);
    let comm_ok = close > open && text[open + 1..close] == comm[..cn];
    // Fields after ") ": state is field 3
    let rest = &text[(close + 2).min(text.len())..];
    let f: alloc_free::Fields<'_> = alloc_free::split(rest);
    let field = |k: usize| f.get(k - 3);
    let mut bad = 0;
    let checks: [(bool, i64); 9] = [
        (num(text) == sys_getpid(), 1),
        (comm_ok, 2),
        (field(3).first() == Some(&b'R'), 3),
        (num(field(4)) == sys_getppid(), 4),
        (num(field(5)) == sys_getpgid(0), 5),
        (num(field(6)) == sys_getsid(0), 6),
        (num(field(20)) == 1, 20),
        (num(field(22)) > 0 && num(field(22)) <= now_ticks() + 1, 22),
        (f.count + 2 == 52 && text.ends_with(b"\n"), 52),
    ];
    for (ok, id) in checks {
        if !ok && bad == 0 {
            bad = id;
        }
    }
    verdict(b"PROC_PID_STAT", bad == 0, bad);
}

/// Space-separated fields without an allocator
mod alloc_free {
    pub struct Fields<'a> {
        pub items: [&'a [u8]; 64],
        pub count: usize,
    }

    impl<'a> Fields<'a> {
        pub fn get(&self, i: usize) -> &'a [u8] {
            if i < self.count { self.items[i] } else { b"" }
        }
    }

    pub fn split(s: &[u8]) -> Fields<'_> {
        let mut f = Fields {
            items: [b""; 64],
            count: 0,
        };
        let s = s.strip_suffix(b"\n").unwrap_or(s);
        for w in s.split(|&b| b == b' ') {
            if f.count < 64 {
                f.items[f.count] = w;
                f.count += 1;
            }
        }
        f
    }
}

/// The value of status line `key` (after the tab)
fn status_line<'a>(text: &'a [u8], key: &[u8]) -> Option<&'a [u8]> {
    text.split(|&b| b == b'\n')
        .find(|l| l.starts_with(key) && l.get(key.len()) == Some(&b':'))
        .map(|l| {
            let v = &l[key.len() + 1..];
            let skip = v.iter().take_while(|&&c| c == b'\t' || c == b' ').count();
            &v[skip..]
        })
}

/// status of this process: Name, Pid, PPid, Uid (all four), Threads,
/// VmRSS > 0
fn status_self() {
    let mut buf = [0u8; 4096];
    let n = slurp(c"/proc/self/status", &mut buf);
    if n <= 0 {
        verdict(b"PROC_PID_STATUS", false, n);
        return;
    }
    let t = &buf[..n as usize];
    let get = |k: &[u8]| status_line(t, k).unwrap_or(b"");
    let mut comm = [0u8; 16];
    let cn = my_comm(&mut comm);
    let uid = sys_getuid();
    let uids_ok = get(b"Uid").split(|&b| b == b'\t').all(|v| num(v) == uid)
        && get(b"Uid").split(|&b| b == b'\t').count() == 4;
    let checks: [(bool, i64); 7] = [
        (get(b"Name") == &comm[..cn], 1),
        (num(get(b"Pid")) == sys_getpid(), 2),
        (num(get(b"PPid")) == sys_getppid(), 3),
        (uids_ok, 4),
        (num(get(b"Threads")) == 1, 5),
        (num(get(b"VmRSS")) > 0 && get(b"VmRSS").ends_with(b" kB"), 6),
        (get(b"State").starts_with(b"R (running)"), 7),
    ];
    let bad = checks.iter().find(|c| !c.0).map_or(0, |c| c.1);
    verdict(b"PROC_PID_STATUS", bad == 0, bad);
}

/// A child exec'd as `boot_tester2 sleep "a b"` with a known
/// environment, ready (it wrote to fd 3) when this returns
fn spawn_sleeper(uid: Option<u32>) -> i64 {
    let mut p = [0i32; 2];
    sys_pipe2(&mut p, 0);
    let pid = sys_fork();
    if pid == 0 {
        if let Some(u) = uid {
            sys_setresgid(u, u, u);
            sys_setresuid(u, u, u);
        }
        sys_dup3(p[1], 3, 0);
        let argv = [c"boot_tester2", c"sleep", c"a b"];
        let envp = [c"HK_PROC=env42", c"X=1"];
        sys_execve(c"/bin/boot_tester2", &argv, &envp);
        sys_exit(99);
    }
    let mut b = [0u8; 1];
    sys_read(p[0] as u64, &mut b);
    sys_close(p[0] as u64);
    sys_close(p[1] as u64);
    pid
}

const ARGS: &[u8] = b"boot_tester2\0sleep\0a b\0";
const ENV: &[u8] = b"HK_PROC=env42\0X=1\0";

/// cmdline and environ of an exec'd child are its argv and envp
/// strings; stat names it after the file
fn exec_child() {
    let pid = spawn_sleeper(None);
    let mut buf = [0u8; 256];
    let n = slurp(&proc_path(pid, b"cmdline"), &mut buf);
    verdict(b"PROC_PID_CMDLINE", n > 0 && &buf[..n as usize] == ARGS, n);
    let n = slurp(&proc_path(pid, b"environ"), &mut buf);
    verdict(b"PROC_PID_ENVIRON", n > 0 && &buf[..n as usize] == ENV, n);
    // The child may still be on its way to sleep on another CPU after
    // its write: give it up to a second to show S
    let want = b" (boot_tester2) S ";
    let (mut ok, mut n) = (false, 0);
    for _ in 0..100 {
        n = slurp(&proc_path(pid, b"stat"), &mut buf);
        ok = n > 0 && buf[..n as usize].windows(want.len()).any(|w| w == want);
        if ok {
            break;
        }
        let ts = hk_syscall::Timespec {
            tv_sec: 0,
            tv_nsec: 10_000_000,
        };
        hk_syscall::sys_nanosleep(&ts, None);
    }
    verdict(b"PROC_PID_STAT_CHILD", ok, n);
    reap(pid);
}

/// Bytes of `path` read to its end, and how many of them are `byte`
fn count(path: &CStr, byte: u8) -> (i64, i64) {
    let fd = sys_open(path, O_RDONLY, 0);
    if fd < 0 {
        return (fd, 0);
    }
    let mut buf = [0u8; 4096];
    let (mut len, mut hits) = (0i64, 0i64);
    loop {
        let n = sys_read(fd as u64, &mut buf);
        if n <= 0 {
            sys_close(fd as u64);
            return (if n < 0 { n } else { len }, hits);
        }
        len += n;
        hits += buf[..n as usize].iter().filter(|&&b| b == byte).count() as i64;
    }
}

/// A child exec'd with two 100000-byte arguments and two such
/// environment strings: cmdline and environ hold every byte
fn long_strings() {
    const LEN: usize = 100_000;
    let a = [b'a'; LEN];
    let e = [b'e'; LEN];
    let arg: crate::path::Path<{ LEN + 1 }> = crate::path::Path::new().with(&a[..]);
    let env: crate::path::Path<{ LEN + 1 }> = crate::path::Path::new().with(&e[..]);
    let mut p = [0i32; 2];
    sys_pipe2(&mut p, 0);
    let pid = sys_fork();
    if pid == 0 {
        sys_dup3(p[1], 3, 0);
        let argv = [c"boot_tester2", c"sleep", &*arg, &*arg];
        let envp = [&*env, &*env];
        sys_execve(c"/bin/boot_tester2", &argv, &envp);
        sys_exit(99);
    }
    sys_close(p[1] as u64);
    let mut b = [0u8; 1];
    let ready = sys_read(p[0] as u64, &mut b);
    sys_close(p[0] as u64);
    let all = 2 * (LEN as i64 + 1);
    let (n, hits) = count(&proc_path(pid, b"cmdline"), b'a');
    let ok = ready == 1 && n == all + 19 && hits == 2 * LEN as i64;
    verdict(b"PROC_CMDLINE_LONG", ok, n);
    let (n, hits) = count(&proc_path(pid, b"environ"), b'e');
    let ok = ready == 1 && n == all && hits == 2 * LEN as i64;
    verdict(b"PROC_ENVIRON_LONG", ok, n);
    reap(pid);
}

/// environ of a uid-1000 process: readable by uid 1000, EACCES for uid
/// 1001; its cmdline is readable by both
fn environ_perm() {
    let pid = spawn_sleeper(Some(UID));
    let as_uid = |uid: u32, what: &'static [u8]| -> i32 {
        let c = sys_fork();
        if c == 0 {
            sys_setresgid(uid, uid, uid);
            sys_setresuid(uid, uid, uid);
            let mut buf = [0u8; 256];
            let n = slurp(&proc_path(pid, what), &mut buf);
            sys_exit(match n {
                EACCES => 1,
                n if n > 0 => 0,
                _ => 2,
            });
        }
        let mut st = 0;
        sys_wait4(c, Some(&mut st), 0, None);
        (st >> 8) & 0xff
    };
    let same = as_uid(UID, b"environ");
    let other = as_uid(UID + 1, b"environ");
    let cmd = as_uid(UID + 1, b"cmdline");
    reap(pid);
    let ok = same == 0 && other == 1 && cmd == 0;
    verdict(
        b"PROC_PID_ENVIRON_PERM",
        ok,
        i64::from(same * 100 + other * 10 + cmd),
    );
}
