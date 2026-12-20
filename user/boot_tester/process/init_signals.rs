//! The global init (pid 1, this boot tester) is not killed by signals
//! whose action is SIG_DFL (Linux SIGNAL_UNKILLABLE, sig_task_ignored).
//! A failure here kills init, which ends the boot with a panic.
//!
//! Tests:
//! - INIT_UNKILLABLE: a child sends pid 1 SIGTERM, SIGINT, SIGUSR1,
//!   SIGPIPE and SIGKILL (as root); init lives on
//! - INIT_HANDLED: a signal init has a handler for is still delivered
//! - INIT_BLOCKED_DFL: SIGSEGV and SIGTERM sent while init blocks them
//!   (action SIG_DFL) are queued, and discarded when it unblocks them

use crate::harness::fail_num;
use crate::helpers::{print, println};
use core::sync::atomic::{AtomicU32, Ordering};
use hk_syscall::SigAction;
use hk_syscall::{
    Timespec, sys_exit, sys_fork, sys_kill, sys_nanosleep, sys_rt_sigaction, sys_wait4,
};

const SA_RESTART: u64 = 0x1000_0000;

const SIGINT: u32 = 2;
const SIGKILL: u32 = 9;
const SIGUSR1: u32 = 10;
const SIGUSR2: u32 = 12;
const SIGPIPE: u32 = 13;
const SIGTERM: u32 = 15;

static GOT: AtomicU32 = AtomicU32::new(0);

extern "C" fn on_usr2(_sig: i32) {
    GOT.store(GOT.load(Ordering::Relaxed) + 1, Ordering::Relaxed);
}

pub fn run_tests() {
    unkillable();
    handled();
    blocked_dfl();
}

fn blocked_dfl() {
    const SIG_BLOCK: i32 = 0;
    const SIG_UNBLOCK: i32 = 1;
    const SIGSEGV: u32 = 11;
    let set: u64 = (1 << (SIGSEGV - 1)) | (1 << (SIGTERM - 1));
    hk_syscall::sys_rt_sigprocmask(SIG_BLOCK, Some(&set), None);
    let st = send_to_init(&[SIGSEGV, SIGTERM]);
    hk_syscall::sys_rt_sigprocmask(SIG_UNBLOCK, Some(&set), None);
    settle();
    // Still running: we print
    print(b"INIT_BLOCKED_DFL");
    if st == 0 {
        println(b":OK");
    } else {
        fail_num(b":FAIL kill step ", i64::from(st >> 8));
    }
}

fn settle() {
    let ts = Timespec {
        tv_sec: 0,
        tv_nsec: 50_000_000,
    };
    sys_nanosleep(&ts, None);
}

/// A child sends each signal to pid 1; its exit status is the first
/// kill() that failed
fn send_to_init(sigs: &[u32]) -> i32 {
    let pid = sys_fork();
    if pid == 0 {
        for (i, &s) in sigs.iter().enumerate() {
            if sys_kill(1, s) != 0 {
                sys_exit(i as u64 + 1);
            }
        }
        sys_exit(0);
    }
    let mut st = 0i32;
    sys_wait4(pid, Some(&mut st), 0, None);
    st
}

fn unkillable() {
    let st = send_to_init(&[SIGTERM, SIGINT, SIGUSR1, SIGPIPE, SIGKILL]);
    settle();
    // Still running: we print
    print(b"INIT_UNKILLABLE");
    if st == 0 {
        println(b":OK");
    } else {
        fail_num(b":FAIL kill step ", i64::from(st >> 8));
    }
}

fn handled() {
    let act = SigAction::new(on_usr2, SA_RESTART);
    let mut old = SigAction::DFL;
    sys_rt_sigaction(SIGUSR2, Some(&act), Some(&mut old));
    GOT.store(0, Ordering::Relaxed);
    let st = send_to_init(&[SIGUSR2]);
    settle();
    let got = GOT.load(Ordering::Relaxed);
    sys_rt_sigaction(SIGUSR2, Some(&old), None);
    print(b"INIT_HANDLED");
    if st == 0 && got == 1 {
        println(b":OK");
    } else {
        fail_num(b":FAIL got ", i64::from(got));
    }
}
