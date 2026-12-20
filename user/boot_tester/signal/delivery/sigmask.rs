//! Temporary signal masks of rt_sigsuspend, ppoll and epoll_pwait
//!
//! Tests:
//! - EPOLL_PWAIT_SIGMASK: a pending signal blocked by the epoll_pwait
//!   mask stays pending, one it unblocks runs its handler (under the
//!   temporary mask) and the wait fails with EINTR; afterwards the old
//!   mask is back
//! - EPOLL_PWAIT_SIGMASK_RESTORE: with no signal the old mask is back
//!   after the wait; a bad sigsetsize is EINVAL
//! - PPOLL_SIGMASK_RESTORE: the same for ppoll's mask
//! - SIGSUSPEND_RESTORE: after rt_sigsuspend's handler the old mask is
//!   back, and the handler ran under the suspend mask

use crate::harness::pass;
use crate::helpers::{print, print_num, println};
use core::sync::atomic::{AtomicU64, Ordering};
use hk_syscall::{
    EpollEvent, PollFd, SIG_BLOCK, SIG_SETMASK, SIGUSR1, SIGUSR2, Timespec, sys_close,
    sys_epoll_create1, sys_epoll_pwait, sys_getpid, sys_gettid, sys_pipe, sys_ppoll,
    sys_rt_sigaction, sys_rt_sigpending, sys_rt_sigprocmask, sys_rt_sigsuspend, sys_tgkill,
};
use hk_syscall::{SigAction, SigInfo};

const EINTR: i64 = -4;
const EINVAL: i64 = -22;
const USR1: u64 = 1 << (SIGUSR1 - 1);
const USR2: u64 = 1 << (SIGUSR2 - 1);

/// Bit per signal whose handler ran
static HANDLED: AtomicU64 = AtomicU64::new(0);
/// The blocked mask the last handler ran under
static HANDLER_MASK: AtomicU64 = AtomicU64::new(0);

extern "C" fn handler(signo: i32, _info: &SigInfo, _uc: *mut u8) {
    let mut mask: u64 = 0;
    sys_rt_sigprocmask(SIG_BLOCK, None, Some(&mut mask));
    HANDLED.store(handled() | 1 << (signo - 1), Ordering::Relaxed);
    HANDLER_MASK.store(mask, Ordering::Relaxed);
}

pub fn run_tests() {
    test_epoll_pwait_sigmask();
    test_epoll_pwait_restore();
    test_ppoll_restore();
    test_sigsuspend_restore();
    test_sigkill_unblockable();
}

/// SIGKILL and SIGSTOP can never be blocked, even through a handler's
/// sa_mask (Linux strips them in do_sigaction, and again when the mask
/// is applied at delivery). Install a handler whose sa_mask names every
/// signal, run it, and confirm those two bits are clear in the mask it
/// ran under.
fn test_sigkill_unblockable() {
    const T: &[u8] = b"SIGKILL_UNBLOCKABLE";
    const SIGKILL: u32 = 9;
    const SIGSTOP: u32 = 19;
    HANDLED.store(0, Ordering::Relaxed);
    HANDLER_MASK.store(0, Ordering::Relaxed);
    let act = SigAction::info(handler, 0).mask(u64::MAX);
    sys_rt_sigaction(SIGUSR1, Some(&act), None);
    raise(SIGUSR1);
    let m = handler_mask();
    uncatch();
    let bad = (1u64 << (SIGKILL - 1)) | (1u64 << (SIGSTOP - 1));
    if handled() & (1 << (SIGUSR1 - 1)) == 0 {
        fail(T, b"handler did not run", 0);
    } else if m & bad != 0 {
        fail(T, b"KILL/STOP blocked, mask ", m as i64);
    } else {
        pass(b"SIGKILL_UNBLOCKABLE");
    }
}

fn handled() -> u64 {
    HANDLED.load(Ordering::Relaxed)
}

fn handler_mask() -> u64 {
    HANDLER_MASK.load(Ordering::Relaxed)
}

/// Install the handler for SIGUSR1/SIGUSR2 and clear the record
fn catch() {
    HANDLED.store(0, Ordering::Relaxed);
    HANDLER_MASK.store(0, Ordering::Relaxed);
    let act = SigAction::info(handler, 0);
    sys_rt_sigaction(SIGUSR1, Some(&act), None);
    sys_rt_sigaction(SIGUSR2, Some(&act), None);
}

/// Back to SIG_DFL for SIGUSR1/SIGUSR2
fn uncatch() {
    let act = SigAction::DFL;
    sys_rt_sigaction(SIGUSR1, Some(&act), None);
    sys_rt_sigaction(SIGUSR2, Some(&act), None);
}

fn set_mask(mask: u64) -> u64 {
    let mut old: u64 = 0;
    sys_rt_sigprocmask(SIG_SETMASK, Some(&mask), Some(&mut old));
    old
}

fn get_mask() -> u64 {
    let mut cur: u64 = 0;
    sys_rt_sigprocmask(SIG_BLOCK, None, Some(&mut cur));
    cur
}

fn pending() -> u64 {
    let mut set: u64 = 0;
    sys_rt_sigpending(&mut set);
    set
}

/// Queue `sig` for this thread
fn raise(sig: u32) {
    sys_tgkill(sys_getpid(), sys_gettid(), sig);
}

fn fail(name: &[u8], what: &[u8], v: i64) {
    print(name);
    print(b":FAIL ");
    print(what);
    print_num(v);
    println(b"");
}

/// epoll_pwait on an empty set with `mask` as the temporary mask
fn epoll_wait_mask(timeout: i32, mask: &u64, size: usize) -> i64 {
    let epfd = sys_epoll_create1(0);
    if epfd < 0 {
        return epfd;
    }
    let mut ev = [EpollEvent::new(0, 0); 1];
    let r = sys_epoll_pwait(epfd as i32, &mut ev, timeout, Some(mask), size);
    sys_close(epfd as u64);
    r
}

fn test_epoll_pwait_sigmask() {
    const T: &[u8] = b"EPOLL_PWAIT_SIGMASK";
    catch();
    let orig = set_mask(USR1 | USR2);
    raise(SIGUSR1);
    raise(SIGUSR2);
    // USR2 is deliverable under the temporary mask: no wait at all
    let r = epoll_wait_mask(10_000, &USR1, 8);
    let got = handled();
    let hmask = handler_mask();
    let after = get_mask();
    let still = pending();
    // Drain USR1 before judging
    set_mask(0);
    set_mask(orig);
    uncatch();
    if r != EINTR {
        fail(T, b"ret ", r);
    } else if got != USR2 {
        fail(T, b"handled set ", got as i64);
    } else if hmask != USR1 | USR2 {
        fail(T, b"handler mask ", hmask as i64);
    } else if after != USR1 | USR2 {
        fail(T, b"mask after ", after as i64);
    } else if still & USR1 == 0 {
        fail(T, b"pending after ", still as i64);
    } else {
        pass(b"EPOLL_PWAIT_SIGMASK");
    }
}

fn test_epoll_pwait_restore() {
    const T: &[u8] = b"EPOLL_PWAIT_SIGMASK_RESTORE";
    let orig = set_mask(USR1);
    let r = epoll_wait_mask(0, &USR2, 8);
    let after = get_mask();
    let bad = epoll_wait_mask(0, &USR2, 16);
    let after_bad = get_mask();
    set_mask(orig);
    if r != 0 {
        fail(T, b"ret ", r);
    } else if after != USR1 {
        fail(T, b"mask after ", after as i64);
    } else if bad != EINVAL {
        fail(T, b"sigsetsize 16 ret ", bad);
    } else if after_bad != USR1 {
        fail(T, b"mask after EINVAL ", after_bad as i64);
    } else {
        pass(b"EPOLL_PWAIT_SIGMASK_RESTORE");
    }
}

fn test_ppoll_restore() {
    const T: &[u8] = b"PPOLL_SIGMASK_RESTORE";
    let mut fds = [0i32; 2];
    if sys_pipe(&mut fds) != 0 {
        fail(T, b"pipe ", -1);
        return;
    }
    let mut pfd = [PollFd {
        fd: fds[0],
        events: 1, // POLLIN
        revents: 0,
    }];
    let mut ts = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    let orig = set_mask(USR1);
    let r = sys_ppoll(&mut pfd, Some(&mut ts), Some(&USR2), 8);
    let after = get_mask();
    set_mask(orig);
    sys_close(fds[0] as u64);
    sys_close(fds[1] as u64);
    if r != 0 {
        fail(T, b"ret ", r);
    } else if after != USR1 {
        fail(T, b"mask after ", after as i64);
    } else {
        pass(b"PPOLL_SIGMASK_RESTORE");
    }
}

fn test_sigsuspend_restore() {
    const T: &[u8] = b"SIGSUSPEND_RESTORE";
    catch();
    let orig = set_mask(USR1 | USR2);
    raise(SIGUSR1);
    // Suspend with only USR2 blocked: USR1 runs its handler at once
    let r = sys_rt_sigsuspend(&USR2);
    let got = handled();
    let hmask = handler_mask();
    let after = get_mask();
    set_mask(orig);
    uncatch();
    if r != EINTR {
        fail(T, b"ret ", r);
    } else if got != USR1 {
        fail(T, b"handled set ", got as i64);
    } else if hmask != USR1 | USR2 {
        fail(T, b"handler mask ", hmask as i64);
    } else if after != USR1 | USR2 {
        fail(T, b"mask after ", after as i64);
    } else {
        pass(b"SIGSUSPEND_RESTORE");
    }
}
