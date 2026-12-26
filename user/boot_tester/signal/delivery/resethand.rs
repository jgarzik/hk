//! SA_RESETHAND (run on hk and real Linux)
//!
//! - SA_RESETHAND_ONCE: a handler installed with SA_RESETHAND runs for
//!   the first signal; sigaction then reports SIG_DFL with the flags
//!   kept, and the next signal takes the default action (it kills)

use crate::signal::jobctl::in_child;
use core::sync::atomic::{AtomicU32, Ordering};
use hk_syscall::{
    SA_RESETHAND, SA_RESTORER, SigAction, sys_exit, sys_fork, sys_getpid, sys_kill,
    sys_rt_sigaction, sys_wait4,
};

const SIGUSR1: u32 = 10;

static RAN: AtomicU32 = AtomicU32::new(0);

extern "C" fn count(_: i32) {
    // Not `fetch_add`: on arm64 that is an out-of-line atomic, which
    // needs a libc (getauxval); one thread counts here
    RAN.store(RAN.load(Ordering::Relaxed) + 1, Ordering::Relaxed);
}

pub fn run_tests() {
    in_child(b"SA_RESETHAND_ONCE", once);
}

fn once() -> i32 {
    let act = SigAction::new(count, SA_RESETHAND);
    if sys_rt_sigaction(SIGUSR1, Some(&act), None) != 0 {
        return 1;
    }
    sys_kill(sys_getpid(), SIGUSR1);
    if RAN.load(Ordering::Relaxed) != 1 {
        return 2;
    }
    // Only the handler is reset (Linux get_signal: sa_handler = SIG_DFL)
    let mut old = SigAction::IGN;
    if sys_rt_sigaction(SIGUSR1, None, Some(&mut old)) != 0 {
        return 3;
    }
    if old != SigAction::DFL.with(SA_RESETHAND | SA_RESTORER) {
        return 4;
    }
    // The second signal finds SIG_DFL
    let c = sys_fork();
    if c == 0 {
        sys_rt_sigaction(SIGUSR1, Some(&act), None);
        sys_kill(sys_getpid(), SIGUSR1);
        sys_kill(sys_getpid(), SIGUSR1);
        sys_exit(0);
    }
    let mut st = 0i32;
    if sys_wait4(c, Some(&mut st), 0, None) != c {
        return 5;
    }
    if st != SIGUSR1 as i32 {
        return 6;
    }
    0
}
