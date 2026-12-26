//! unshare(2) of what clone shares besides namespaces (Linux
//! kernel/fork.c ksys_unshare, check_unshare_flags)
//!
//! - UNSHARE_FILES: after unshare(CLONE_FILES), a task cloned with
//!   CLONE_FILES closes a descriptor without closing its parent's.
//! - UNSHARE_FS: after unshare(CLONE_FS), a task cloned with CLONE_FS
//!   changes its cwd and umask without changing its parent's.
//! - UNSHARE_USER_FS: CLONE_NEWUSER implies CLONE_FS.
//! - UNSHARE_BAD_FLAGS: a flag unshare does not take is EINVAL.
//! - UNSHARE_SINGLE: CLONE_THREAD, CLONE_SIGHAND and CLONE_VM succeed
//!   when there is nothing to unshare, as do CLONE_FILES and CLONE_FS.
//! - UNSHARE_THREADED: with a second thread, CLONE_THREAD, CLONE_SIGHAND,
//!   CLONE_VM and CLONE_NEWUSER (which implies CLONE_THREAD) are EINVAL;
//!   CLONE_FILES and CLONE_FS work.
//! - UNSHARE_SHARED_VM: in a process sharing its memory with another
//!   (CLONE_VM alone), CLONE_VM is EINVAL and CLONE_SIGHAND is not; with
//!   the handlers shared as well (CLONE_SIGHAND), both are EINVAL.

use crate::harness::report_step;
use crate::thread::Thread;
use core::sync::atomic::{AtomicI64, AtomicU32, Ordering};
use hk_syscall::{
    CLONE_FILES, CLONE_FS, CLONE_NEWUSER, CLONE_PARENT, CLONE_SETTLS, CLONE_SIGHAND, CLONE_SYSVSEM,
    CLONE_THREAD, CLONE_VFORK, CLONE_VM, F_GETFD, FUTEX_WAIT, FUTEX_WAKE, sys_chdir, sys_clone,
    sys_close, sys_exit, sys_exit_group, sys_fcntl, sys_fork, sys_futex, sys_getcwd, sys_pipe,
    sys_umask, sys_unshare, sys_wait4,
};

const EINVAL: i64 = -22;
const SIGCHLD: u64 = 17;

pub fn run_tests() {
    report_step(b"UNSHARE_FILES", in_child(files));
    report_step(b"UNSHARE_FS", in_child(|| fs(CLONE_FS)));
    report_step(b"UNSHARE_USER_FS", in_child(|| fs(CLONE_NEWUSER)));
    report_step(b"UNSHARE_BAD_FLAGS", bad_flags());
    report_step(b"UNSHARE_SINGLE", in_child(single));
    report_step(b"UNSHARE_THREADED", in_child(threaded));
    report_step(b"UNSHARE_SHARED_VM", in_child(shared_vm));
}

/// `f`'s verdict from a child, whose whole process then exits (0 OK,
/// else which step failed; 101 killed)
fn in_child(f: impl Fn() -> i64) -> i64 {
    let pid = sys_fork();
    if pid == 0 {
        sys_exit_group(f() as u64);
    }
    exit_code(pid)
}

/// The exit status of child `pid` (101 if a signal killed it)
fn exit_code(pid: i64) -> i64 {
    let mut ws = 0;
    if sys_wait4(pid, Some(&mut ws), 0, None) != pid || ws & 0x7f != 0 {
        return 101;
    }
    i64::from(ws >> 8) & 0xff
}

fn is_open(fd: i32) -> bool {
    sys_fcntl(fd, F_GETFD, 0) >= 0
}

/// A CLONE_FILES child unshares its table, then closes a descriptor:
/// the parent's stays open. A second child, which does not unshare,
/// shows the table was shared: its close is the parent's too.
fn files() -> i64 {
    let mut p = [0i32; 2];
    if sys_pipe(&mut p) != 0 {
        return 1;
    }
    let pid = sys_clone(CLONE_FILES | SIGCHLD, None, None);
    if pid == 0 {
        if sys_unshare(CLONE_FILES) != 0 {
            sys_exit(2);
        }
        sys_close(p[0] as u64);
        sys_exit(0);
    }
    match exit_code(pid) {
        0 => {}
        n => return n,
    }
    if !is_open(p[0]) {
        return 3;
    }
    let pid = sys_clone(CLONE_FILES | SIGCHLD, None, None);
    if pid == 0 {
        sys_close(p[0] as u64);
        sys_exit(0);
    }
    if exit_code(pid) != 0 {
        return 4;
    }
    if is_open(p[0]) {
        return 5;
    }
    0
}

fn cwd_is(want: &[u8]) -> bool {
    let mut d = [0u8; 64];
    let n = sys_getcwd(&mut d[..]);
    // The length counts the NUL
    n > 0 && d[..n as usize - 1] == *want
}

/// A CLONE_FS child unshares with `flag` (CLONE_FS, or a flag that
/// implies it), then changes its cwd and umask: the parent's stay. A
/// second child, which does not unshare, changes the parent's too.
fn fs(flag: u64) -> i64 {
    if sys_chdir(c"/") != 0 {
        return 1;
    }
    sys_umask(0o22);
    let pid = sys_clone(CLONE_FS | SIGCHLD, None, None);
    if pid == 0 {
        if sys_unshare(flag) != 0 {
            sys_exit(2);
        }
        if sys_chdir(c"/proc") != 0 {
            sys_exit(3);
        }
        sys_umask(0o77);
        sys_exit(0);
    }
    match exit_code(pid) {
        0 => {}
        n => return n,
    }
    if !cwd_is(b"/") {
        return 4;
    }
    if sys_umask(0o22) != 0o22 {
        return 5;
    }
    let pid = sys_clone(CLONE_FS | SIGCHLD, None, None);
    if pid == 0 {
        sys_chdir(c"/proc");
        sys_exit(0);
    }
    if exit_code(pid) != 0 {
        return 6;
    }
    if !cwd_is(b"/proc") {
        return 7;
    }
    0
}

/// Flags clone takes and unshare does not (Linux check_unshare_flags'
/// mask), an exit signal among them
fn bad_flags() -> i64 {
    const CLONE_PIDFD: u64 = 0x1000;
    const CLONE_PTRACE: u64 = 0x2000;
    const CLONE_IO: u64 = 0x8000_0000;
    let bad = [
        SIGCHLD,
        CLONE_PIDFD,
        CLONE_PTRACE,
        CLONE_VFORK,
        CLONE_PARENT,
        CLONE_SETTLS,
        CLONE_IO,
        1 << 40,
        CLONE_FILES | CLONE_PARENT,
    ];
    for (i, &f) in bad.iter().enumerate() {
        if sys_unshare(f) != EINVAL {
            return i as i64 + 1;
        }
    }
    0
}

/// A process with one thread that shares nothing: every flag is a
/// success that changes nothing
fn single() -> i64 {
    let ok = [
        CLONE_THREAD,
        CLONE_SIGHAND,
        CLONE_VM,
        CLONE_FILES,
        CLONE_FS,
        CLONE_SYSVSEM,
        CLONE_THREAD | CLONE_SIGHAND | CLONE_VM | CLONE_FILES | CLONE_FS | CLONE_SYSVSEM,
    ];
    for (i, &f) in ok.iter().enumerate() {
        if sys_unshare(f) != 0 {
            return i as i64 + 1;
        }
    }
    0
}

static THREAD: Thread = Thread::new();
/// Set to 1 and woken when the other task may exit
static DONE: AtomicU32 = AtomicU32::new(0);
/// What the other task saw: unshare(CLONE_VM), unshare(CLONE_SIGHAND)
static SEEN: [AtomicI64; 2] = [AtomicI64::new(1), AtomicI64::new(1)];

/// Sleep until [`DONE`] is set
fn wait_done() {
    while DONE.load(Ordering::Acquire) == 0 {
        sys_futex(&DONE, FUTEX_WAIT, 0, None, None, 0);
    }
}

fn set_done() {
    DONE.store(1, Ordering::Release);
    sys_futex(&DONE, FUTEX_WAKE, 1, None, None, 0);
}

extern "C" fn sleeper(_: u64) -> ! {
    wait_done();
    sys_exit(0)
}

/// With a second thread
fn threaded() -> i64 {
    if THREAD.start(sleeper, 0) < 0 {
        return 1;
    }
    let einval = [CLONE_THREAD, CLONE_SIGHAND, CLONE_VM, CLONE_NEWUSER];
    for (i, &f) in einval.iter().enumerate() {
        if sys_unshare(f) != EINVAL {
            return i as i64 + 2;
        }
    }
    // The thread keeps the old table and fs context
    if sys_unshare(CLONE_FILES) != 0 {
        return 10;
    }
    if sys_unshare(CLONE_FS) != 0 {
        return 11;
    }
    set_done();
    if !THREAD.join() {
        return 12;
    }
    0
}

extern "C" fn prober(_: u64) -> ! {
    SEEN[0].store(sys_unshare(CLONE_VM), Ordering::Release);
    SEEN[1].store(sys_unshare(CLONE_SIGHAND), Ordering::Release);
    sys_exit(0)
}

/// The results of [`prober`] run as another process on this memory,
/// cloned with `flags`; None if it could not run
fn probe(flags: u64) -> Option<(i64, i64)> {
    for s in &SEEN {
        s.store(1, Ordering::Release);
    }
    let pid = THREAD.start_with(flags | SIGCHLD, prober, 0, None);
    if pid < 0 || exit_code(pid) != 0 || !THREAD.join() {
        return None;
    }
    Some((
        SEEN[0].load(Ordering::Acquire),
        SEEN[1].load(Ordering::Acquire),
    ))
}

/// A process (its own thread group) that shares this one's memory
fn shared_vm() -> i64 {
    match probe(CLONE_VM) {
        Some((EINVAL, 0)) => {}
        Some((vm, _)) if vm != EINVAL => return 1,
        Some(_) => return 2,
        None => return 3,
    }
    match probe(CLONE_VM | CLONE_SIGHAND) {
        Some((EINVAL, EINVAL)) => {}
        Some((vm, _)) if vm != EINVAL => return 4,
        Some(_) => return 5,
        None => return 6,
    }
    // The caller, too, shares while the other lives
    DONE.store(0, Ordering::Release);
    let pid = THREAD.start_with(CLONE_VM | SIGCHLD, sleeper, 0, None);
    if pid < 0 {
        return 7;
    }
    let r = sys_unshare(CLONE_VM);
    set_done();
    if exit_code(pid) != 0 || !THREAD.join() {
        return 8;
    }
    if r != EINVAL {
        return 9;
    }
    0
}
