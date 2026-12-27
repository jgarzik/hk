//! /proc entries follow their tasks and fds (Linux pid_revalidate,
//! tid_fd_revalidate, proc_flush_pid): a reaped process's directory and
//! a closed fd's link are gone even after being looked up, the owner of
//! a process's files follows its dumpability, and inode numbers do not
//! collide
//! - PROC_OPEN_REAPED: files opened before a process is reaped stay its
//!   own (Linux proc_inode->pid): its status and stat then read ESRCH,
//!   its directory lists ENOENT
//! - PROC_NUM_NAMES: a pid, tid or fd is named by its plain decimal
//!   number only (Linux name_to_int): a sign or a leading zero is ENOENT

use crate::harness::{R, check, report_r};
use crate::helpers::{host_mode, print, print_num, println};
use crate::path::Path;
use core::ffi::CStr;
use hk_syscall::{
    O_DIRECTORY, O_RDONLY, PR_SET_DUMPABLE, Stat, sys_close, sys_exit, sys_fork, sys_kill,
    sys_open, sys_pipe2, sys_prctl, sys_read, sys_readlink, sys_setgid, sys_setuid, sys_stat,
    sys_wait4, sys_write,
};

const ENOENT: i64 = -2;
const SIGKILL: u32 = 9;

pub fn run_tests() {
    report_r(b"PROC_PID_GONE", pid_gone());
    report_r(b"PROC_OPEN_REAPED", open_reaped());
    report_r(b"PROC_FD_CLOSED", fd_closed());
    report_r(b"PROC_OWNER_REFRESH", owner_refresh());
    report_r(b"PROC_INO_UNIQUE", ino_unique());
    report_r(b"DROP_CACHES_DENTRIES", drop_dentries());
    report_r(b"DCACHE_UMOUNT_FREED", umount_freed());
    report_r(b"PROC_FLUSH_DETACH", flush_detach());
    report_r(b"PROC_RCU_CACHED", rcu_cached());
    report_r(b"PROC_NUM_NAMES", num_names());
}

/// lstat of `dir` + `pre` + `n` + `rest`
fn lstat_num(dir: &[u8], pre: &[u8], n: i64, rest: &[u8]) -> i64 {
    let p = Path::<128>::new().with(dir).with(pre).with(n).with(rest);
    let mut st = Stat::default();
    hk_syscall::sys_lstat(&p, &mut st)
}

/// What is checked, the directory, the number and what follows it
type NumName = (&'static [u8], &'static [u8], i64, &'static [u8]);

/// The numeric names of /proc: the task directories, a task's threads
/// and its descriptors
fn num_names() -> R {
    let pid = hk_syscall::sys_getpid();
    let tid = hk_syscall::sys_gettid();
    let dirs: [NumName; 5] = [
        (b"pid", b"/proc/", pid, b""),
        (b"pid file", b"/proc/", pid, b"/status"),
        (b"tid", b"/proc/self/task/", tid, b""),
        (b"fd", b"/proc/self/fd/", 0, b""),
        (b"fdinfo", b"/proc/self/fdinfo/", 0, b""),
    ];
    for (what, dir, n, rest) in dirs {
        check(what, lstat_num(dir, b"", n, rest) == 0, n)?;
        for pre in [&b"+"[..], b"0", b"00", b"-", b" "] {
            let r = lstat_num(dir, pre, n, rest);
            check(what, r == ENOENT, r)?;
        }
    }
    // Past 32 bits: no number wraps into a live one
    let wrap = (1i64 << 32) + pid;
    let r = lstat_num(b"/proc/", b"", wrap, b"");
    check(b"pid wraps", r == ENOENT, r)?;
    let r = lstat_num(b"/proc/self/fd/", b"", 1i64 << 32, b"");
    check(b"fd wraps", r == ENOENT, r)
}

/// openat2 from `dfd` with `flags` and `resolve`
fn open2(dfd: i32, p: &CStr, flags: u64, resolve: u64) -> i64 {
    let mut b = [0u8; 24];
    b[..8].copy_from_slice(&flags.to_ne_bytes());
    b[16..].copy_from_slice(&resolve.to_ne_bytes());
    hk_syscall::sys_openat2(dfd, p, &b)
}

/// A process's /proc entries answer an RCU walk (Linux pid_revalidate
/// and proc_pid_permission under LOOKUP_RCU; proc_self_get_link with a
/// NULL dentry): looked up once, they resolve with RESOLVE_CACHED, from
/// the process directory and through /proc/self
fn rcu_cached() -> R {
    const O_PATH: u64 = 0o10_000_000;
    const RESOLVE_CACHED: u64 = 0x20;
    const EAGAIN: i64 = -11;
    let dir = sys_open(c"/proc/self", O_RDONLY | O_DIRECTORY, 0);
    check(b"open /proc/self", dir >= 0, dir)?;
    let warm = |p: &CStr| {
        let fd = sys_open(p, O_RDONLY, 0);
        if fd >= 0 {
            sys_close(fd as u64);
        }
        fd >= 0
    };
    // Looked up, then again a clock tick later (the link's atime then
    // needs no update: relatime)
    let ok = warm(c"/proc/self/status");
    crate::helpers::sleep_ms(30);
    let ok = ok && warm(c"/proc/self/status");
    check(b"warm", ok, -1)?;
    let r = open2(dir as i32, c"status", O_PATH, RESOLVE_CACHED);
    let from_dir = r;
    if r >= 0 {
        sys_close(r as u64);
    }
    let r = open2(-100, c"/proc/self/status", O_PATH, RESOLVE_CACHED);
    if r >= 0 {
        sys_close(r as u64);
    }
    let fd0 = open2(-100, c"/proc/self/fd/0", O_PATH, RESOLVE_CACHED);
    if fd0 >= 0 {
        sys_close(fd0 as u64);
    }
    sys_close(dir as u64);
    check(b"from the process directory", from_dir >= 0, from_dir)?;
    check(b"through /proc/self", r >= 0, r)?;
    // fd/<n> still leaves RCU mode (tid_fd_revalidate: ECHILD)
    check(b"fd link", fd0 == EAGAIN, fd0)
}

/// A mount on /proc/<pid> goes when the process is reaped (Linux
/// proc_flush_pid -> d_invalidate -> detach_mounts): run in a child
/// with a private mount namespace, its exit status the failed step
fn flush_detach() -> R {
    let pid = sys_fork();
    if pid == 0 {
        sys_exit(flush_detach_child());
    }
    check(b"fork", pid > 0, pid)?;
    let mut ws = 0i32;
    sys_wait4(pid, Some(&mut ws), 0, None);
    check(b"child step", ws == 0, i64::from(ws >> 8))
}

/// Whether /proc/self/mountinfo shows a mount from source `src`
fn mounted(src: &[u8]) -> bool {
    let fd = sys_open(c"/proc/self/mountinfo", O_RDONLY, 0);
    if fd < 0 {
        return false;
    }
    let mut buf = [0u8; 16384];
    let mut n = 0;
    while n < buf.len() {
        let r = sys_read(fd as u64, &mut buf[n..]);
        if r <= 0 {
            break;
        }
        n += r as usize;
    }
    sys_close(fd as u64);
    buf[..n].windows(src.len()).any(|w| w == src)
}

fn flush_detach_child() -> u64 {
    const CLONE_NEWNS: u64 = 0x0002_0000;
    const MS_REC: u64 = 16384;
    const MS_PRIVATE: u64 = 1 << 18;
    if hk_syscall::sys_unshare(CLONE_NEWNS) != 0
        || hk_syscall::sys_mount(None, c"/", None, MS_REC | MS_PRIVATE, None) != 0
    {
        return 1;
    }
    let (pid, w) = waiting_child();
    let dir = proc_path(pid, b"");
    let r = hk_syscall::sys_mount(Some(c"hkflushsrc"), &dir, Some(c"tmpfs"), 0, None);
    let on = r == 0 && mounted(b" hkflushsrc ");
    sys_kill(pid, SIGKILL);
    let mut ws = 0i32;
    sys_wait4(pid, Some(&mut ws), 0, None);
    sys_close(w as u64);
    if !on {
        return 2;
    }
    if mounted(b" hkflushsrc ") {
        return 3;
    }
    if stat(&dir).err() != Some(ENOENT) {
        return 4;
    }
    0
}

fn stat(p: &CStr) -> Result<Stat, i64> {
    let mut st = Stat::default();
    match sys_stat(p, &mut st) {
        0 => Ok(st),
        e => Err(e),
    }
}

/// /proc/<n><rest>
fn proc_path(n: i64, rest: &[u8]) -> Path {
    Path::new().with(b"/proc/").with(n).with(rest)
}

/// A child that waits until its stdin pipe closes or it is killed
fn waiting_child() -> (i64, i32) {
    let mut fds = [0i32; 2];
    sys_pipe2(&mut fds, 0);
    let pid = sys_fork();
    if pid == 0 {
        sys_close(fds[1] as u64);
        let mut b = [0u8; 1];
        sys_read(fds[0] as u64, &mut b);
        sys_exit(0);
    }
    sys_close(fds[0] as u64);
    (pid, fds[1])
}

/// Looked up while the process lived, gone once it is reaped
fn pid_gone() -> R {
    let (pid, w) = waiting_child();
    let dir = proc_path(pid, b"");
    let status = proc_path(pid, b"/status");
    let alive = stat(&dir).is_ok() && stat(&status).is_ok();
    sys_kill(pid, SIGKILL);
    let mut ws = 0i32;
    sys_wait4(pid, Some(&mut ws), 0, None);
    sys_close(w as u64);
    check(b"alive", alive, -1)?;
    check(b"dir gone", stat(&dir).err() == Some(ENOENT), -1)?;
    check(b"file gone", stat(&status).err() == Some(ENOENT), -1)
}

/// Status, stat and the directory of a process, opened while it lives,
/// read after it is reaped
fn open_reaped() -> R {
    const ESRCH: i64 = -3;
    let (pid, w) = waiting_child();
    let status = sys_open(&proc_path(pid, b"/status"), O_RDONLY, 0);
    let st = sys_open(&proc_path(pid, b"/stat"), O_RDONLY, 0);
    let dir = sys_open(&proc_path(pid, b""), O_RDONLY | O_DIRECTORY, 0);
    sys_kill(pid, SIGKILL);
    let mut ws = 0i32;
    sys_wait4(pid, Some(&mut ws), 0, None);
    sys_close(w as u64);
    let mut buf = [0u8; 256];
    let r1 = sys_read(status as u64, &mut buf);
    let r2 = sys_read(st as u64, &mut buf);
    let r3 = hk_syscall::sys_getdents64(dir as u64, &mut buf);
    for fd in [status, st, dir] {
        if fd >= 0 {
            sys_close(fd as u64);
        }
    }
    check(
        b"open",
        status >= 0 && st >= 0 && dir >= 0,
        status.min(st).min(dir),
    )?;
    check(b"status ESRCH", r1 == ESRCH, r1)?;
    check(b"stat ESRCH", r2 == ESRCH, r2)?;
    check(b"dir ENOENT", r3 == ENOENT, r3)
}

/// /proc/self/fd/N and fdinfo/N go with the fd
fn fd_closed() -> R {
    let fd = sys_open(c"/proc/self/status", O_RDONLY, 0);
    check(b"open", fd >= 0, fd)?;
    let me = hk_syscall::sys_getpid();
    let link = proc_path(me, b"/fd/").with(fd);
    let info = proc_path(me, b"/fdinfo/").with(fd);
    let open = stat(&link).is_ok() && stat(&info).is_ok();
    sys_close(fd as u64);
    check(b"open entries", open, -1)?;
    check(b"link gone", stat(&link).err() == Some(ENOENT), -1)?;
    let mut t = [0u8; 32];
    let r = sys_readlink(&link, &mut t);
    check(b"readlink gone", r == ENOENT, r)?;
    check(b"fdinfo gone", stat(&info).err() == Some(ENOENT), -1)
}

/// A process's files belong to its euid while it is dumpable, to root
/// once it is not, checked afresh on every lookup
fn owner_refresh() -> R {
    let (mut go, mut done) = ([0i32; 2], [0i32; 2]);
    sys_pipe2(&mut go, 0);
    sys_pipe2(&mut done, 0);
    let pid = sys_fork();
    if pid == 0 {
        let mut b = [0u8; 1];
        sys_setgid(1000);
        sys_setuid(1000);
        sys_prctl(PR_SET_DUMPABLE, 1, 0, 0, 0);
        sys_write(done[1] as u64, b"r");
        sys_read(go[0] as u64, &mut b);
        sys_prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
        sys_write(done[1] as u64, b"d");
        sys_read(go[0] as u64, &mut b);
        sys_exit(0);
    }
    let mut b = [0u8; 1];
    let env = proc_path(pid, b"/environ");
    sys_read(done[0] as u64, &mut b);
    let before = stat(&env).map_or(-1, |s| i64::from(s.st_uid));
    sys_write(go[1] as u64, b"g");
    sys_read(done[0] as u64, &mut b);
    let after = stat(&env).map_or(-1, |s| i64::from(s.st_uid));
    sys_write(go[1] as u64, b"g");
    let mut ws = 0i32;
    sys_wait4(pid, Some(&mut ws), 0, None);
    for f in [go[0], go[1], done[0], done[1]] {
        sys_close(f as u64);
    }
    check(b"dumpable owner", before == 1000, before)?;
    check(b"non-dumpable owner", after == 0, after)
}

/// Distinct entries have distinct inode numbers
fn ino_unique() -> R {
    let ino = |p: &CStr| stat(p).map_or(0, |s| s.st_ino);
    let task = ino(c"/proc/self/task");
    let status = ino(c"/proc/self/status");
    check(b"task vs status", task != 0 && task != status, task as i64)?;
    let fd0 = ino(c"/proc/self/fd/0");
    let info0 = ino(c"/proc/self/fdinfo/0");
    check(b"fd vs fdinfo", fd0 != 0 && fd0 != info0, fd0 as i64)?;
    let init = ino(c"/proc/1");
    let me = ino(c"/proc/self/");
    check(
        b"pid dirs",
        init != 0 && (init != me || hk_syscall::sys_getpid() == 1),
        init as i64,
    )
}

/// nr_dentry of /proc/sys/fs/dentry-state
fn nr_dentry() -> i64 {
    let fd = sys_open(c"/proc/sys/fs/dentry-state", O_RDONLY, 0);
    let mut b = [0u8; 128];
    let n = sys_read(fd as u64, &mut b);
    sys_close(fd as u64);
    let mut v = 0i64;
    for &c in b[..n.max(0) as usize]
        .iter()
        .take_while(|c| c.is_ascii_digit())
    {
        v = v * 10 + i64::from(c - b'0');
    }
    v
}

/// vm.drop_caches 2 frees unused dentries (procfs ones are cache on
/// both kernels, ramfs ones are pinned on Linux: 120 /proc/self/fd/N
/// looked up), while a mount's place and what is open stay
fn drop_dentries() -> R {
    let mp = c"/tmp/dcm";
    hk_syscall::sys_mkdir(c"/tmp", 0o1777);
    hk_syscall::sys_mkdir(mp, 0o755);
    let mounted = hk_syscall::sys_mount(Some(c"none"), mp, Some(c"ramfs"), 0, None);
    let me = hk_syscall::sys_getpid();
    let mut fds = [0i64; 120];
    for f in fds.iter_mut() {
        *f = sys_open(c"/proc/self/status", O_RDONLY, 0);
    }
    for &f in &fds {
        let _ = stat(&proc_path(me, b"/fd/").with(f));
    }
    let before = nr_dentry();
    // Until they go: drop_caches is best effort. A pass may only clear
    // each dentry's referenced bit (Linux dentry_lru_isolate:
    // LRU_ROTATE), so hk gets two writes; Linux 7.0 can free nothing in
    // the first two writes after boot, so the host gets up to 8
    let tries = if host_mode() { 8 } else { 2 };
    let (mut w, mut after) = (0, before);
    for _ in 0..tries {
        let fd = sys_open(c"/proc/sys/vm/drop_caches", 1, 0);
        w = sys_write(fd as u64, b"2\n");
        sys_close(fd as u64);
        after = nr_dentry();
        if w != 2 || before - after >= 100 {
            break;
        }
    }
    let still = match (stat(mp), stat(c"/tmp")) {
        (Ok(a), Ok(b)) => a.st_dev != b.st_dev,
        _ => false,
    };
    for &f in &fds {
        sys_close(f as u64);
    }
    hk_syscall::sys_umount2(mp, 0);
    hk_syscall::sys_rmdir(mp);
    check(b"mount", mounted == 0, mounted)?;
    check(b"write", w == 2, w)?;
    if before - after < 100 {
        print(b"DROP_CACHES_DENTRIES: before ");
        print_num(before);
        print(b" after ");
        print_num(after);
        println(b"");
    }
    check(b"freed", before - after >= 100, before - after)?;
    check(b"mount kept", still, -1)
}

fn drop_caches2() {
    for _ in 0..2 {
        let fd = sys_open(c"/proc/sys/vm/drop_caches", 1, 0);
        sys_write(fd as u64, b"2\n");
        sys_close(fd as u64);
    }
}

/// What a filesystem cached goes with its last umount (Linux
/// shrink_dcache_for_umount): a procfs mounted, 60 entries looked up,
/// unmounted, leaves nr_dentry where it was
fn umount_freed() -> R {
    let mp = c"/tmp/dlk";
    hk_syscall::sys_mkdir(c"/tmp", 0o1777);
    hk_syscall::sys_mkdir(mp, 0o755);
    drop_caches2();
    let before = nr_dentry();
    let r = hk_syscall::sys_mount(Some(c"proc"), mp, Some(c"proc"), 0, None);
    let mut fds = [0i64; 60];
    for f in fds.iter_mut() {
        *f = sys_open(c"/tmp/dlk/self/status", O_RDONLY, 0);
    }
    for &f in &fds {
        let p: Path = Path::new().with(b"/tmp/dlk/self/fd/").with(f);
        let _ = stat(&p);
    }
    for &f in &fds {
        sys_close(f as u64);
    }
    let u = hk_syscall::sys_umount2(mp, 0);
    hk_syscall::sys_rmdir(mp);
    drop_caches2();
    let after = nr_dentry();
    check(b"mount", r == 0, r)?;
    check(b"umount", u == 0, u)?;
    check(b"freed", after - before < 30, after - before)
}
