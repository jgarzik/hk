//! A pid namespace's init (Linux kernel/exit.c find_child_reaper,
//! kernel/pid_namespace.c zap_pid_ns_processes, kernel/signal.c
//! SIGNAL_UNKILLABLE, kernel/pid.c alloc_pid)
//!
//! As in `pidns`, each test runs in a forked process X whose child Y
//! is pid 1 of a new namespace.
//! - PIDNS_REAPER: an orphan inside is adopted by Y (getppid 1), which
//!   reaps it;
//! - PIDNS_INIT_EXIT: Y's exit kills the rest of its namespace, and
//!   X's wait for Y returns once they are gone (a pipe they hold reads
//!   EOF); after a namespace's init died, fork into it is ENOMEM;
//! - PIDNS_INIT_SIGNAL: from inside, SIGTERM and SIGKILL do not reach
//!   Y while their action is SIG_DFL, SIGTERM with a handler does; from
//!   X, SIGTERM does not either and SIGKILL kills it;
//! - PIDNS_KILL_ALL: kill(-1) inside reaches every process of the
//!   namespace but its init and the caller (Linux kill_something_info):
//!   ESRCH while Y is alone, signal 0 probes, SIGTERM from a child
//!   kills its siblings and neither Y nor itself, and X outside is not
//!   reached;
//! - PIDNS_SET_TID_1: clone3 set_tid into a namespace with no init yet
//!   must name 1 (another number is EINVAL); once its init runs, a free
//!   number works and 1 is EEXIST;
//! - PIDNS_REBOOT: reboot(2) inside kills Y, which X sees killed by
//!   SIGHUP (restart) or SIGINT (power off); an unknown command is
//!   EINVAL there. Only ever called inside a namespace.

use super::pidns::{child, first_fail, ns_child, outer, status};
use crate::helpers::{println, sleep_ms};
use crate::process::namespace::pidns::ForkPipe;
use core::sync::atomic::{AtomicU32, Ordering};
use hk_syscall::SigAction;
use hk_syscall::{
    CLONE_NEWPID, CloneArgs, LINUX_REBOOT_CMD_POWER_OFF, LINUX_REBOOT_MAGIC1, LINUX_REBOOT_MAGIC2,
    O_NONBLOCK, SA_RESTART, SA_RESTORER, SIGKILL, SIGTERM, sys_clone3, sys_close, sys_exit,
    sys_fork, sys_getpid, sys_getppid, sys_kill, sys_read, sys_reboot_ret, sys_rt_sigaction,
    sys_rt_sigpending, sys_unshare, sys_wait4, sys_write,
};

const SIGCHLD: u64 = 17;
const SIGHUP: i64 = 1;
const SIGINT: i64 = 2;
const ESRCH: i64 = -3;
const ENOMEM: i64 = -12;
const EEXIST: i64 = -17;
const EINVAL: i64 = -22;
const LINUX_REBOOT_CMD_RESTART: u64 = 0x0123_4567;
const LINUX_REBOOT_CMD_CAD_ON: u64 = 0x89ab_cdef;

pub fn run_tests() {
    println(b"[PIDNS INIT TESTS]");
    outer(b"PIDNS_REAPER", reaper);
    outer(b"PIDNS_INIT_EXIT", init_exit);
    outer(b"PIDNS_INIT_SIGNAL", init_signal);
    outer(b"PIDNS_KILL_ALL", kill_all);
    outer(b"PIDNS_SET_TID_1", set_tid_1);
    outer(b"PIDNS_REBOOT", reboot);
}

/// Sleep until killed
fn hold() -> i32 {
    loop {
        sleep_ms(1000);
    }
}

fn reaper() -> i32 {
    status(ns_child(|| {
        // A (2) forks the orphan B (3) and exits at once
        let a = child(|| i32::from(child(orphan) != 3));
        let sa = status(a);
        let mut st = -1;
        let w = sys_wait4(-1, Some(&mut st), 0, None);
        first_fail(&[a == 2, sa == 0, w == 3, st == 0])
    })) as i32
}

/// Within 5 s, this process's parent is the namespace's init
fn orphan() -> i32 {
    for _ in 0..500 {
        if sys_getppid() == 1 {
            return 0;
        }
        sleep_ms(10);
    }
    1
}

/// X's pipe: [0] X reads (nonblocking), [1] the namespace holds
static HOLD: ForkPipe = ForkPipe::new();

fn hold_fd(i: usize) -> u64 {
    HOLD.fd(i)
}

fn init_exit() -> i32 {
    if HOLD.open(O_NONBLOCK) != 0 {
        return 20;
    }
    let y = ns_child(|| {
        // Two children and a grandchild, each holding the pipe
        let a = child(hold);
        let b = child(|| {
            child(hold);
            hold()
        });
        if a != 2 || b != 3 {
            return 1;
        }
        5
    });
    sys_close(hold_fd(1));
    let st = status(y);
    // Every writer is gone: EOF, not EAGAIN
    let mut c = [0u8; 1];
    let eof = sys_read(hold_fd(0), &mut c);
    first_fail(&[st == 5, eof == 0, fork_dead_ns() == ENOMEM])
}

/// unshare(CLONE_NEWPID), make the namespace's init and let it exit;
/// then fork again: its result
fn fork_dead_ns() -> i64 {
    if sys_unshare(CLONE_NEWPID) != 0 {
        return 1;
    }
    if status(child(|| 0)) != 0 {
        return 2;
    }
    let p = sys_fork();
    if p == 0 {
        sys_exit(0);
    }
    if p > 0 {
        status(p);
    }
    p
}

/// Times the SIGTERM handler ran
static TERMS: AtomicU32 = AtomicU32::new(0);

extern "C" fn on_term(_: i32) {
    TERMS.store(terms() + 1, Ordering::Relaxed);
}

fn kill_all() -> i32 {
    status(ns_child(|| {
        let term = 100 + i64::from(SIGTERM);
        // Alone: nobody to signal, even to probe
        let alone = sys_kill(-1, 0);
        let (a, b) = (child(hold), child(hold));
        let probe = sys_kill(-1, 0);
        // C signals everyone it may: A and B, not Y and not itself
        let c = child(|| i32::from(sys_kill(-1, SIGTERM) != 0));
        let (sc, sa, sb) = (status(c), status(a), status(b));
        // Only Y is left
        let after = sys_kill(-1, SIGTERM);
        first_fail(&[
            alone == ESRCH,
            a == 2 && b == 3 && probe == 0,
            sc == 0,
            sa == term && sb == term,
            after == ESRCH,
        ])
    })) as i32
}

fn terms() -> u32 {
    TERMS.load(Ordering::Relaxed)
}

/// SIGTERM's action: `on_term`, or SIG_DFL
fn set_term(handled: bool) {
    let act = if handled {
        SigAction::new(on_term, SA_RESTART)
    } else {
        SigAction::DFL.with(SA_RESTART | SA_RESTORER)
    };
    sys_rt_sigaction(SIGTERM, Some(&act), None);
}

/// Y to X, X to Y
static UP: ForkPipe = ForkPipe::new();
static DOWN: ForkPipe = ForkPipe::new();

fn up(i: usize) -> u64 {
    UP.fd(i)
}

fn down(i: usize) -> u64 {
    DOWN.fd(i)
}

/// Y: signals from inside, then from X
fn signalled_init() -> i32 {
    // SIG_DFL: ignored on arrival, not even pending
    let c1 = child(|| i32::from(sys_kill(1, SIGTERM) != 0 || sys_kill(1, SIGKILL) != 0));
    let s1 = status(c1);
    let mut pending: u64 = 0;
    sys_rt_sigpending(&mut pending);
    // A handler: delivered
    set_term(true);
    let c2 = child(|| i32::from(sys_kill(1, SIGTERM) != 0));
    let s2 = status(c2);
    for _ in 0..500 {
        if terms() != 0 {
            break;
        }
        sleep_ms(10);
    }
    set_term(false);
    let ok = [s1 == 0, pending == 0, s2 == 0, terms() == 1];
    let r = [first_fail(&ok) as u8];
    sys_write(up(1), &r[..1]);
    // X's SIGTERM comes now; still here once it says so
    let mut b = [0u8; 1];
    sys_read(down(0), &mut b);
    sys_write(up(1), b"a");
    hold()
}

fn init_signal() -> i32 {
    if UP.open(0) != 0 || DOWN.open(0) != 0 {
        return 20;
    }
    let y = ns_child(signalled_init);
    sys_close(up(1));
    sys_close(down(0));
    let mut b = [0u8; 1];
    if y <= 0 || sys_read(up(0), &mut b) != 1 {
        return 21;
    }
    if b[0] != 0 {
        sys_kill(y, SIGKILL);
        status(y);
        return 30 + i32::from(b[0]);
    }
    let term = sys_kill(y, SIGTERM);
    sys_write(down(1), b"g");
    let alive = sys_read(up(0), &mut b) == 1 && b[0] == b'a';
    let kill = sys_kill(y, SIGKILL);
    let st = status(y);
    first_fail(&[term == 0, alive, kill == 0, st == 100 + i64::from(SIGKILL)])
}

/// clone3 with `flags` and the one set_tid number `nr`
fn clone_tid(flags: u64, nr: i32) -> i64 {
    let tids = [nr];
    let args = CloneArgs::new(flags, SIGCHLD).set_tid(&tids);
    let p = sys_clone3(&args, core::mem::size_of::<CloneArgs<'_>>());
    if p == 0 {
        sys_exit(u64::from(sys_getpid() != i64::from(nr)));
    }
    p
}

/// X's pipe, held by the namespace's init until X writes
static GATE: ForkPipe = ForkPipe::new();

fn gate(i: usize) -> u64 {
    GATE.fd(i)
}

fn set_tid_1() -> i32 {
    // A new namespace starts at 1
    let two = clone_tid(CLONE_NEWPID, 2);
    let one = clone_tid(CLONE_NEWPID, 1);
    let s1 = status(one);
    if two > 0 {
        status(two);
    }
    // After unshare, the namespace has no init until its first child
    if sys_unshare(CLONE_NEWPID) != 0 || GATE.open(0) != 0 {
        return 20;
    }
    let early = clone_tid(0, 3);
    if early > 0 {
        status(early);
    }
    let init = child(|| {
        let mut b = [0u8; 1];
        sys_read(gate(0), &mut b);
        0
    });
    let seven = clone_tid(0, 7);
    let s7 = status(seven);
    let dup = clone_tid(0, 1);
    if dup > 0 {
        status(dup);
    }
    sys_write(gate(1), b"x");
    let si = status(init);
    first_fail(&[
        two == EINVAL,
        one > 0 && s1 == 0,
        early == EINVAL,
        init > 0 && si == 0,
        seven > 0 && s7 == 0,
        dup == EEXIST,
    ])
}

fn reboot() -> i32 {
    let restart = status(ns_child(|| rebooted_init(rebooter_restart)));
    let off = status(ns_child(|| rebooted_init(rebooter_off)));
    first_fail(&[restart == 100 + SIGHUP, off == 100 + SIGINT])
}

/// Y: a child reboots, which kills Y; if the child exits instead, Y
/// does with 40 + its status
fn rebooted_init(f: fn() -> i32) -> i32 {
    40 + status(child(f)) as i32
}

/// Reboot with `cmd` from pid 2 of a child namespace (never elsewhere):
/// it does not return
fn rebooter(cmd: u64) -> i32 {
    if sys_getpid() != 2 || sys_getppid() != 1 {
        return 1;
    }
    let bad = sys_reboot_ret(
        LINUX_REBOOT_MAGIC1,
        LINUX_REBOOT_MAGIC2,
        LINUX_REBOOT_CMD_CAD_ON,
    );
    if bad != EINVAL {
        return 2;
    }
    sys_reboot_ret(LINUX_REBOOT_MAGIC1, LINUX_REBOOT_MAGIC2, cmd);
    3
}

fn rebooter_restart() -> i32 {
    rebooter(LINUX_REBOOT_CMD_RESTART)
}

fn rebooter_off() -> i32 {
    rebooter(LINUX_REBOOT_CMD_POWER_OFF)
}
