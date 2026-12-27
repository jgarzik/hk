//! PTRACE_INTERRUPT and PTRACE_LISTEN (run on hk and real Linux)
//!
//! - PTRACE_INTERRUPT_STOP: INTERRUPT traps a running seized tracee in
//!   PTRACE_EVENT_STOP: wait4 status (SIGTRAP | 0x80 << 8) << 8 | 0x7f,
//!   siginfo SIGTRAP with that si_code; INTERRUPT in that trap leaves
//!   it and traps again after PTRACE_CONT; then the tracee runs on
//! - PTRACE_INTERRUPT_ATTACHED: INTERRUPT is ESRCH for a process the
//!   caller does not trace; INTERRUPT and LISTEN are EIO for a
//!   PTRACE_ATTACH tracee
//! - PTRACE_LISTEN_CONT: LISTEN in a seized tracee's group-stop trap
//!   (status (SIGSTOP | 0x80 << 8) << 8 | 0x7f): wait no longer reports
//!   it, requests are ESRCH, /proc still shows 't'; INTERRUPT traps it
//!   again in the group stop; listening again, SIGCONT traps it with
//!   SIGTRAP | PTRACE_EVENT_STOP << 8, then PTRACE_CONT reaches the
//!   SIGCONT's signal-delivery stop
//! - PTRACE_LISTEN_NOT_EVENT: LISTEN is ESRCH for a running tracee and
//!   EIO in a signal-delivery stop; in an INTERRUPT's PTRACE_EVENT_STOP
//!   trap it listens until the next INTERRUPT
//! - PTRACE_LISTEN_KILL: a SIGKILL sent while PTRACE_LISTEN runs ends
//!   the tracee, each of 1500 times: one that arrives while the request
//!   holds the tracee in its stop is acted on when the request lets go

use crate::helpers::sleep_ms;
use crate::signal::jobctl::{in_child, kill_reap, wait_within};
use crate::signal::ptrace::exit::stat_state;
use core::sync::atomic::Ordering;
use hk_syscall::{
    MAP_ANONYMOUS, MAP_SHARED, Map, PROT_READ, PROT_WRITE, PTRACE_ATTACH, PTRACE_CONT,
    PTRACE_GETSIGINFO, PTRACE_INTERRUPT, PTRACE_LISTEN, PTRACE_SEIZE, SigInfo, Zeroable, sys_exit,
    sys_fork, sys_kill, sys_ptrace, sys_rt_sigprocmask, sys_wait4,
};

const SIGTRAP: i32 = 5;
const SIGKILL: i32 = 9;
const SIGUSR1: i32 = 10;
const SIGCONT: i32 = 18;
const SIGSTOP: i32 = 19;
const WNOHANG: i32 = 1;
const SIG_SETMASK: i32 = 2;
const ESRCH: i64 = -3;
const EIO: i64 = -5;
const EVENT_STOP: i32 = 128;
/// PTRACE_LISTEN_KILL's rounds
const ROUNDS: u32 = 1500;

/// A wait4 status: stopped with `code` (WSTOPSIG and the event)
const fn stopped(code: i32) -> i32 {
    (code << 8) | 0x7f
}

/// A PTRACE_EVENT_STOP trap's status with signal `sig`
const fn event_stop(sig: i32) -> i32 {
    stopped(sig | (EVENT_STOP << 8))
}

pub fn run_tests() {
    in_child(b"PTRACE_INTERRUPT_STOP", interrupt_stop);
    in_child(b"PTRACE_INTERRUPT_ATTACHED", interrupt_attached);
    in_child(b"PTRACE_LISTEN_CONT", listen_cont);
    in_child(b"PTRACE_LISTEN_NOT_EVENT", listen_not_event);
    in_child(b"PTRACE_LISTEN_KILL", listen_kill);
}

/// A child that spins in user space (`spin`) or sleeps in a loop
fn spawn(spin: bool) -> i64 {
    let c = sys_fork();
    if c == 0 {
        // Nothing blocked: a signal sent stops it for its tracer
        let none = 0u64;
        sys_rt_sigprocmask(SIG_SETMASK, Some(&none), None);
        loop {
            if spin {
                core::hint::spin_loop();
            } else {
                sleep_ms(5);
            }
        }
    }
    c
}

/// The next stop of tracee `c` within 5 s is `want`
fn stops(c: i64, want: i32) -> bool {
    let mut st = 0i32;
    wait_within(c, &mut st, 0) == c && st == want
}

/// Tracee `c` reports nothing to wait within 50 ms
fn quiet(c: i64) -> bool {
    sleep_ms(50);
    let mut st = 0i32;
    sys_wait4(c, Some(&mut st), WNOHANG, None) == 0
}

/// The stopped tracee's siginfo: (si_signo, si_code), or the error
fn siginfo(c: i64) -> Result<(i32, i32), i64> {
    let mut si = SigInfo::zeroed();
    match sys_ptrace(PTRACE_GETSIGINFO, c, 0, &mut si) {
        0 => Ok((si.si_signo, si.si_code)),
        e => Err(e),
    }
}

/// Run `steps` on a child (`spin` or sleeping), killed and reaped after
fn with_child(spin: bool, steps: fn(i64) -> i32) -> i32 {
    let c = spawn(spin);
    let r = steps(c);
    kill_reap(c);
    r
}

fn interrupt_stop() -> i32 {
    with_child(true, |c| {
        let trap = SIGTRAP | (EVENT_STOP << 8);
        if sys_ptrace(PTRACE_SEIZE, c, 0, 0) != 0 {
            return 1;
        }
        if sys_ptrace(PTRACE_INTERRUPT, c, 0, 0) != 0 {
            return 2;
        }
        if !stops(c, event_stop(SIGTRAP)) {
            return 3;
        }
        if siginfo(c) != Ok((SIGTRAP, trap)) {
            return 4;
        }
        // In the trap: it stays, another comes after the resume
        if sys_ptrace(PTRACE_INTERRUPT, c, 0, 0) != 0 || !quiet(c) {
            return 5;
        }
        sys_ptrace(PTRACE_CONT, c, 0, 0);
        if !stops(c, event_stop(SIGTRAP)) {
            return 6;
        }
        sys_ptrace(PTRACE_CONT, c, 0, 0);
        if !quiet(c) {
            return 7;
        }
        0
    })
}

fn interrupt_attached() -> i32 {
    with_child(false, |c| {
        if sys_ptrace(PTRACE_INTERRUPT, c, 0, 0) != ESRCH {
            return 1;
        }
        if sys_ptrace(PTRACE_ATTACH, c, 0, 0) != 0 || !stops(c, stopped(SIGSTOP)) {
            return 2;
        }
        if sys_ptrace(PTRACE_INTERRUPT, c, 0, 0) != EIO {
            return 3;
        }
        if sys_ptrace(PTRACE_LISTEN, c, 0, 0) != EIO {
            return 4;
        }
        0
    })
}

fn listen_cont() -> i32 {
    with_child(false, |c| {
        if sys_ptrace(PTRACE_SEIZE, c, 0, 0) != 0 {
            return 1;
        }
        // SIGSTOP's signal-delivery stop, then the group stop's trap
        sys_kill(c, SIGSTOP as u32);
        if !stops(c, stopped(SIGSTOP)) {
            return 2;
        }
        sys_ptrace(PTRACE_CONT, c, 0, SIGSTOP as u64);
        if !stops(c, event_stop(SIGSTOP)) {
            return 12;
        }
        if sys_ptrace(PTRACE_LISTEN, c, 0, 0) != 0 {
            return 3;
        }
        // Listening: not stopped for wait nor for requests, still in
        // its trap ('t')
        if !quiet(c) {
            return 4;
        }
        if siginfo(c) != Err(ESRCH) {
            return 5;
        }
        if stat_state(c) != b't' {
            return 6;
        }
        // INTERRUPT ends the listening: a trap in the group stop
        if sys_ptrace(PTRACE_INTERRUPT, c, 0, 0) != 0 || !stops(c, event_stop(SIGSTOP)) {
            return 7;
        }
        if sys_ptrace(PTRACE_LISTEN, c, 0, 0) != 0 {
            return 8;
        }
        // The group stop ends: the notification trap, then SIGCONT's
        // own delivery stop
        sys_kill(c, SIGCONT as u32);
        if !stops(c, event_stop(SIGTRAP)) {
            return 9;
        }
        sys_ptrace(PTRACE_CONT, c, 0, 0);
        if !stops(c, stopped(SIGCONT)) {
            return 10;
        }
        sys_ptrace(PTRACE_CONT, c, 0, 0);
        if !quiet(c) {
            return 11;
        }
        0
    })
}

fn listen_not_event() -> i32 {
    with_child(false, |c| {
        if sys_ptrace(PTRACE_SEIZE, c, 0, 0) != 0 {
            return 1;
        }
        if sys_ptrace(PTRACE_LISTEN, c, 0, 0) != ESRCH {
            return 2;
        }
        sys_kill(c, SIGUSR1 as u32);
        if !stops(c, stopped(SIGUSR1)) {
            return 3;
        }
        if sys_ptrace(PTRACE_LISTEN, c, 0, 0) != EIO {
            return 4;
        }
        // Suppressed; an INTERRUPT's trap may be listened in too
        sys_ptrace(PTRACE_CONT, c, 0, 0);
        if sys_ptrace(PTRACE_INTERRUPT, c, 0, 0) != 0 || !stops(c, event_stop(SIGTRAP)) {
            return 5;
        }
        if sys_ptrace(PTRACE_LISTEN, c, 0, 0) != 0 || !quiet(c) {
            return 6;
        }
        if sys_ptrace(PTRACE_INTERRUPT, c, 0, 0) != 0 || !stops(c, event_stop(SIGTRAP)) {
            return 7;
        }
        0
    })
}

/// wait4 of `c` within 2 s, first without sleeping: its status
fn waits(c: i64) -> Option<i32> {
    let mut st = 0i32;
    for i in 0..2200 {
        if sys_wait4(c, Some(&mut st), WNOHANG, None) == c {
            return Some(st);
        }
        if i >= 200 {
            sleep_ms(1);
        }
    }
    None
}

/// A tracee seized and in a PTRACE_INTERRUPT's trap
fn trapped_tracee() -> Option<i64> {
    let c = spawn(false);
    let ok = sys_ptrace(PTRACE_SEIZE, c, 0, 0) == 0
        && sys_ptrace(PTRACE_INTERRUPT, c, 0, 0) == 0
        && waits(c) == Some(event_stop(SIGTRAP));
    if ok {
        return Some(c);
    }
    kill_reap(c);
    None
}

fn listen_kill() -> i32 {
    let Ok(m) = Map::new(
        4096,
        PROT_READ | PROT_WRITE,
        MAP_SHARED | MAP_ANONYMOUS,
        -1,
        0,
    ) else {
        return 1;
    };
    // Word 0: the round whose tracee, word 1, the killer is to kill
    let (round, target) = (m.word(0), m.word(4));
    let killer = sys_fork();
    if killer == 0 {
        for r in 1..=ROUNDS {
            while round.load(Ordering::Acquire) != r {
                core::hint::spin_loop();
            }
            // A delay that sweeps the request's first microseconds
            for _ in 0..(r * 7) % 400 {
                core::hint::spin_loop();
            }
            sys_kill(i64::from(target.load(Ordering::Acquire)), SIGKILL as u32);
        }
        sys_exit(0);
    }
    let mut step = 0;
    for r in 1..=ROUNDS {
        let Some(c) = trapped_tracee() else {
            step = 2;
            break;
        };
        target.store(c as u32, Ordering::Release);
        round.store(r, Ordering::Release);
        sys_ptrace(PTRACE_LISTEN, c, 0, 0);
        if waits(c) != Some(SIGKILL) {
            // Asleep with SIGKILL pending: a second one is not queued,
            // an interrupt ends the trap it listens in
            sys_ptrace(PTRACE_INTERRUPT, c, 0, 0);
            waits(c);
            step = 3;
            break;
        }
    }
    kill_reap(killer);
    m.unmap();
    step
}
