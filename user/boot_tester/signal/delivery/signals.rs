//! Signal tests
//!
//! Tests:
//! - rt_sigprocmask() - get and set signal mask
//! - rt_sigpending() - get pending signals
//! - kill() signal 0 - check process exists
//! - kill() ESRCH - non-existent process
//! - tgkill() signal 0
//! - Test: tgkill() wrong tgid - thread group validation (ESRCH)
//! - tkill() signal 0
//! - rt_sigaction() - get default action
//! - rt_sigaction() EINVAL - invalid signal
//! - rt_sigaction() SIGKILL - can't change
//! - SIGACTION_FLAGS: a flag the kernel does not know is dropped
//!   (SA_UNSUPPORTED), SA_EXPOSE_TAGBITS is known
//! - Test: CLONE_CLEAR_SIGHAND - reset handlers after clone
//! - Test: rt_sigtimedwait() - wait for signal with timeout
//! - Test: sigaltstack() - alternate signal stack
//! - Test: rt_sigqueueinfo() - queue signal with siginfo
//! - Test: rt_tgsigqueueinfo() - queue signal to thread
//! - Test: rt_tgsigqueueinfo() wrong tgid - thread group validation (ESRCH)
//! - Test: rt_sigsuspend() - wait for signal with temp mask

use crate::harness::{fail_num, pass, verdict_detail};
use crate::helpers::{print, print_num, println};
use core::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use hk_syscall::{
    CLONE_ARGS_SIZE_VER0, CLONE_CLEAR_SIGHAND, CloneArgs, SA_EXPOSE_TAGBITS, SA_UNSUPPORTED,
    SIG_BLOCK, SIG_DFL, SIG_SETMASK, SIG_UNBLOCK, SIGCHLD, SIGKILL, SIGPIPE, SIGUSR1, sys_clone,
    sys_clone3, sys_close, sys_exit, sys_fork, sys_getpid, sys_gettid, sys_kill, sys_pipe,
    sys_read, sys_rt_sigaction, sys_rt_sigpending, sys_rt_sigprocmask, sys_rt_sigqueueinfo,
    sys_rt_sigsuspend, sys_rt_sigtimedwait, sys_rt_tgsigqueueinfo, sys_sigaltstack, sys_tgkill,
    sys_tkill, sys_wait4, sys_write,
};
use hk_syscall::{
    MAP_ANONYMOUS, MAP_PRIVATE, Map, PROT_READ, PROT_WRITE, SYS_RT_SIGACTION, SYS_RT_SIGSUSPEND,
    SigAction, SigInfo, SigStack, Timespec, sys_sigaltstack_get, syscall6,
};

/// SI_QUEUE signal code (for rt_sigqueueinfo)
const SI_QUEUE: i32 = -1;

/// Run all signal tests
pub fn run_tests() {
    test_sigprocmask();
    test_sigpending();
    test_kill_sig0();
    test_kill_esrch();
    test_tgkill_sig0();
    test_tgkill_wrong_tgid();
    test_tkill_sig0();
    test_sigaction();
    test_sigaction_same_buffer();
    test_sigaction_einval();
    test_sigaction_sigkill();
    test_sigaction_flags();
    test_clone_clear_sighand();
    test_sigtimedwait();
    test_sigaltstack();
    test_sigqueueinfo();
    test_sigqueueinfo_eperm();
    test_tgsigqueueinfo();
    test_tgsigqueueinfo_wrong_tgid();
    test_sigsuspend();
    test_sigsuspend_einval();
    test_kill_pgrp_zero();
    test_kill_pgrp_neg();
    test_sigpipe_broken_pipe();
    test_signal_handler_invocation();
}

/// rt_sigprocmask() - get and set signal mask
fn test_sigprocmask() {
    // Get current blocked mask
    let mut old_mask: u64 = 0;
    let ret = sys_rt_sigprocmask(SIG_BLOCK, None, Some(&mut old_mask));
    if ret == 0 {
        print(b"rt_sigprocmask(SIG_BLOCK, NULL, &old_mask) = 0, old_mask = ");
        print_num(old_mask as i64);

        // Block SIGUSR1 (signal 10)
        let new_mask: u64 = 1 << (SIGUSR1 - 1); // Signal bit for SIGUSR1
        let mut returned_mask: u64 = 0;
        let ret = sys_rt_sigprocmask(SIG_BLOCK, Some(&new_mask), Some(&mut returned_mask));
        if ret == 0 {
            // Verify the mask was set
            let mut check_mask: u64 = 0;
            sys_rt_sigprocmask(SIG_BLOCK, None, Some(&mut check_mask));
            if (check_mask & new_mask) != 0 {
                pass(b"SIGPROCMASK");
            } else {
                print(b"SIGPROCMASK:FAIL: SIGUSR1 not in blocked mask, got ");
                print_num(check_mask as i64);
            }
        } else {
            print(b"SIGPROCMASK:FAIL: could not block SIGUSR1, ret = ");
            print_num(ret);
        }
    } else {
        print(b"SIGPROCMASK:FAIL: could not get mask, ret = ");
        print_num(ret);
    }
}

/// rt_sigpending() - get pending signals
fn test_sigpending() {
    let mut pending: u64 = 0xFFFFFFFF; // Initialize to non-zero
    let ret = sys_rt_sigpending(&mut pending);
    if ret == 0 {
        // Should be 0 or very low (no signals pending normally)
        print(b"rt_sigpending() = 0, pending = ");
        print_num(pending as i64);
        pass(b"SIGPENDING");
    } else {
        print(b"SIGPENDING:FAIL: ret = ");
        print_num(ret);
    }
}

/// kill() with signal 0 - check process exists
fn test_kill_sig0() {
    let pid = sys_getpid();
    let ret = sys_kill(pid, 0); // Signal 0 = check if process exists
    if ret == 0 {
        pass(b"KILL_SIG0");
    } else {
        print(b"KILL_SIG0:FAIL: expected 0, got ");
        print_num(ret);
    }
}

/// kill() to non-existent process should fail with ESRCH
fn test_kill_esrch() {
    let ret = sys_kill(99999, 0); // Non-existent PID
    if ret == -3 {
        // ESRCH
        pass(b"KILL_ESRCH");
    } else {
        print(b"KILL_ESRCH:FAIL: expected -3 (ESRCH), got ");
        print_num(ret);
    }
}

/// tgkill() with signal 0
fn test_tgkill_sig0() {
    let pid = sys_getpid();
    let tid = sys_gettid();
    let ret = sys_tgkill(pid, tid, 0);
    if ret == 0 {
        pass(b"TGKILL_SIG0");
    } else {
        print(b"TGKILL_SIG0:FAIL: expected 0, got ");
        print_num(ret);
    }
}

/// Test: tgkill() with wrong tgid should fail with ESRCH
///
/// The thread group validation checks that the tid actually belongs to
/// the specified tgid. Using a wrong tgid (e.g., pid+1) should return ESRCH.
fn test_tgkill_wrong_tgid() {
    let pid = sys_getpid();
    let tid = sys_gettid();

    // Use pid+1 as a wrong tgid - our tid doesn't belong to that thread group
    let wrong_tgid = pid + 1;
    let ret = sys_tgkill(wrong_tgid, tid, 0);

    if ret == -3 {
        // ESRCH - thread not in specified thread group
        pass(b"TGKILL_WRONG_TGID");
    } else {
        print(b"TGKILL_WRONG_TGID:FAIL: expected -3 (ESRCH), got ");
        print_num(ret);
    }
}

/// tkill() with signal 0
fn test_tkill_sig0() {
    let tid = sys_gettid();
    let ret = sys_tkill(tid, 0);
    if ret == 0 {
        pass(b"TKILL_SIG0");
    } else {
        print(b"TKILL_SIG0:FAIL: expected 0, got ");
        print_num(ret);
    }
}

/// rt_sigaction() - get default action for SIGUSR1
fn test_sigaction() {
    // Define a simple sigaction structure for testing
    // struct sigaction { u64 handler, u64 flags, u64 restorer, u64 mask }
    let mut old_action = SigAction::DFL;
    let ret = sys_rt_sigaction(SIGUSR1, None, Some(&mut old_action));
    if ret == 0 {
        print(b"rt_sigaction(SIGUSR1, NULL, &oact) = 0, handler = ");
        print_num(old_action.handler() as i64);
        // Handler should be SIG_DFL (0) for SIGUSR1 by default
        if old_action.handler() == SIG_DFL {
            pass(b"SIGACTION");
        } else {
            println(b"SIGACTION:OK (handler not default but call succeeded)");
        }
    } else {
        print(b"SIGACTION:FAIL: ret = ");
        print_num(ret);
    }
}

/// rt_sigaction with one buffer for act and oact (Linux reads act
/// before writing oact): the new action is installed, the old returned
fn test_sigaction_same_buffer() {
    const SIGUSR2: u32 = 12;
    let mut sa = SigAction::IGN; // SIG_IGN
    let p = &raw mut sa as u64;
    // SAFETY: one live structure, read before it is written; SIG_IGN
    let r = unsafe { syscall6(SYS_RT_SIGACTION, SIGUSR2.into(), p, p, 8, 0, 0) };
    let old = sa.handler();
    let mut now = SigAction::DFL;
    sys_rt_sigaction(SIGUSR2, None, Some(&mut now));
    let dfl = SigAction::DFL;
    sys_rt_sigaction(SIGUSR2, Some(&dfl), None);
    if r == 0 && old == 0 && now.handler() == 1 {
        pass(b"SIGACTION_SAME_BUF");
    } else {
        print(b"SIGACTION_SAME_BUF:FAIL: old ");
        print_num(old as i64);
        print(b" installed ");
        print_num(now.handler() as i64);
        println(b"");
    }
}

/// sigaction drops the flags the kernel does not know
fn test_sigaction_flags() {
    extern "C" fn handler(_sig: i32) {}
    let known = SigAction::new(handler, SA_EXPOSE_TAGBITS);
    let set = sys_rt_sigaction(SIGUSR1, Some(&known.with(SA_UNSUPPORTED)), None);
    let mut got = SigAction::DFL;
    let r = sys_rt_sigaction(SIGUSR1, Some(&SigAction::DFL), Some(&mut got));
    verdict_detail(
        b"SIGACTION_FLAGS",
        set == 0 && r == 0 && got == known,
        set * 1000 + r,
    );
}

/// rt_sigaction() with invalid signal should fail
fn test_sigaction_einval() {
    let ret = sys_rt_sigaction(0, None, None); // Signal 0 is invalid
    if ret == -22 {
        // EINVAL
        pass(b"SIGACTION_EINVAL");
    } else {
        print(b"SIGACTION_EINVAL:FAIL: expected -22, got ");
        print_num(ret);
    }
}

/// rt_sigaction() on SIGKILL should fail
fn test_sigaction_sigkill() {
    // Try to set a handler for SIGKILL (should fail)
    let new_action = SigAction::IGN;
    let ret = sys_rt_sigaction(SIGKILL, Some(&new_action), None);
    // Querying it is allowed (Linux rejects only a new action)
    let mut old = SigAction::DFL;
    let q = sys_rt_sigaction(SIGKILL, None, Some(&mut old));
    if q != 0 || old.handler() != SIG_DFL {
        fail_num(b"SIGACTION_SIGKILL:FAIL: query returned ", q);
    } else if ret == -22 {
        // EINVAL - can't change SIGKILL
        pass(b"SIGACTION_SIGKILL");
    } else {
        print(b"SIGACTION_SIGKILL:FAIL: expected -22, got ");
        print_num(ret);
    }
}

/// Helper for CLONE_CLEAR_SIGHAND test - runs in child process
///
/// This MUST be a separate function to ensure stack variables are allocated
/// on the child's new stack, not the parent's stack. The compiler allocates
/// the entire function's stack frame at function entry, before clone()
/// switches stacks.
#[inline(never)]
fn child_check_sighand(expected: u64) -> ! {
    // Query SIGUSR1 handler and exit 0 iff it equals `expected`
    let mut child_action = SigAction::DFL;

    let sigact_ret = sys_rt_sigaction(SIGUSR1, None, Some(&mut child_action));

    let handler_val = child_action.handler();

    if sigact_ret == 0 && handler_val == expected {
        sys_exit(0);
    } else {
        // Exit with a nonzero code derived from the handler (never 0)
        let handler_low = handler_val & 0x7F;
        sys_exit(handler_low | 0x80);
    }
}

/// Wait for `pid` and return its exit code (or -1 if not reaped)
fn wait_exit_code(pid: i64) -> i64 {
    let mut wstatus: i32 = 0;
    if sys_wait4(pid, Some(&mut wstatus), 0, None) != pid {
        return -1;
    }
    i64::from((wstatus >> 8) & 0xFF)
}

/// Test: CLONE_CLEAR_SIGHAND - reset signal handlers after clone
///
/// CLONE_CLEAR_SIGHAND is bit 32 and therefore only reachable via clone3:
/// legacy clone() truncates flags to 32 bits (kernel/fork.c
/// lower_32_bits(clone_flags)), so passing it to clone() is a no-op.
fn test_clone_clear_sighand() {
    // Install a non-default, non-SIG_IGN "handler" for SIGUSR1 (never invoked)
    let custom_handler: u64 = 0x12345678; // Fake handler address
    // SAFETY: never sent while it is installed
    let new_action = unsafe { SigAction::at(custom_handler) };
    let mut old_action = SigAction::DFL;
    let default_action = SigAction::DFL;

    let ret = sys_rt_sigaction(SIGUSR1, Some(&new_action), Some(&mut old_action));
    if ret != 0 {
        print(b"CLONE_CLEAR_SIGHAND:FAIL: could not set handler, ret = ");
        print_num(ret);
        return;
    }

    // 1) Legacy clone(): upper 32 flag bits are ignored -> handler inherited
    let ret = sys_clone(u64::from(SIGCHLD) | CLONE_CLEAR_SIGHAND, None, None);
    if ret == 0 {
        child_check_sighand(custom_handler);
    }
    if ret < 0 {
        print(b"CLONE_CLEAR_SIGHAND:FAIL: clone failed, ret = ");
        print_num(ret);
        sys_rt_sigaction(SIGUSR1, Some(&default_action), None);
        return;
    }
    let code = wait_exit_code(ret);
    if code != 0 {
        fail_num(
            b"CLONE_CLEAR_SIGHAND:FAIL: legacy clone did not ignore bit 32, child code = ",
            code,
        );
        sys_rt_sigaction(SIGUSR1, Some(&default_action), None);
        return;
    }

    // 2) clone3(): CLONE_CLEAR_SIGHAND resets handlers to SIG_DFL in child
    let args = CloneArgs::new(CLONE_CLEAR_SIGHAND, u64::from(SIGCHLD));
    let ret = sys_clone3(&args, CLONE_ARGS_SIZE_VER0);
    if ret == 0 {
        child_check_sighand(SIG_DFL);
    }

    // Restore default handler in parent
    sys_rt_sigaction(SIGUSR1, Some(&default_action), None);

    if ret < 0 {
        fail_num(b"CLONE_CLEAR_SIGHAND:FAIL: clone3 failed, ret = ", ret);
        return;
    }
    let code = wait_exit_code(ret);
    if code == 0 {
        pass(b"CLONE_CLEAR_SIGHAND");
    } else {
        fail_num(b"CLONE_CLEAR_SIGHAND:FAIL: clone3 child exit code = ", code);
    }
}

/// Test: rt_sigtimedwait() - wait for signal with zero timeout
fn test_sigtimedwait() {
    // Wait for SIGUSR1 with zero timeout (should return -EAGAIN)
    let wait_set: u64 = 1 << (SIGUSR1 - 1);
    let ts = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    }; // Zero timeout

    let ret = sys_rt_sigtimedwait(&wait_set, None, Some(&ts));

    // With zero timeout and no pending signal, should return -EAGAIN (-11)
    if ret == -11 {
        pass(b"SIGTIMEDWAIT");
    } else {
        print(b"SIGTIMEDWAIT:FAIL: expected -11 (EAGAIN), got ");
        print_num(ret);
    }
}

/// SS_DISABLE flag
const SS_DISABLE: i32 = 2;

/// Test: sigaltstack() - set and get alternate signal stack
fn test_sigaltstack() {
    // First, query current altstack (should be disabled initially)
    let mut old_stack = SigStack::default();

    let ret = sys_sigaltstack_get(&mut old_stack);
    if ret != 0 {
        print(b"SIGALTSTACK:FAIL: query failed, ret = ");
        print_num(ret);
        return;
    }

    // Old stack should be disabled (SS_DISABLE flag set)
    if old_stack.ss_flags & SS_DISABLE == 0 {
        print(b"SIGALTSTACK:FAIL: expected SS_DISABLE in old_stack, got flags = ");
        print_num(i64::from(old_stack.ss_flags));
        return;
    }

    // Set up a new alternate stack
    let stack = Map::new(
        8192,
        PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS,
        -1,
        0,
    )
    .expect("mmap");
    let new_stack = SigStack::new(stack.addr(), 0, 8192);

    // SAFETY: a mapping of its own; no handler here asks for the stack, and
    // it is disabled again below
    let ret = unsafe { sys_sigaltstack(&new_stack) };
    if ret != 0 {
        print(b"SIGALTSTACK:FAIL: set failed, ret = ");
        print_num(ret);
        return;
    }

    // Query again to verify it was set
    let mut check_stack = SigStack::default();

    let ret = sys_sigaltstack_get(&mut check_stack);
    if ret != 0 {
        print(b"SIGALTSTACK:FAIL: verify query failed, ret = ");
        print_num(ret);
        return;
    }

    // Verify the stack was configured
    if check_stack.ss_flags & SS_DISABLE != 0 {
        println(b"SIGALTSTACK:FAIL: stack still disabled after set");
        return;
    }

    if check_stack.ss_size != 8192 {
        print(b"SIGALTSTACK:FAIL: wrong size, expected 8192, got ");
        print_num(check_stack.ss_size as i64);
        return;
    }

    // Restore disabled state
    let disable_stack = SigStack::new(0, SS_DISABLE, 0);
    // SAFETY: no stack
    unsafe { sys_sigaltstack(&disable_stack) };

    pass(b"SIGALTSTACK");
}

/// Test: rt_sigqueueinfo() - send signal with info (should succeed to self)
fn test_sigqueueinfo() {
    let pid = sys_getpid();

    // Create a siginfo structure with SI_QUEUE code
    let info = SigInfo::new(SIGUSR1, SI_QUEUE, pid as i32, 0);

    // Block SIGUSR1 first so the signal stays pending
    let mask: u64 = 1 << (SIGUSR1 - 1);
    sys_rt_sigprocmask(SIG_BLOCK, Some(&mask), None);

    // Queue the signal
    let ret = sys_rt_sigqueueinfo(pid, SIGUSR1, &info);

    // Consume the pending signal using sigtimedwait (with short timeout)
    // This prevents the signal from remaining pending and interfering with later tests
    let ts = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    }; // Zero timeout
    sys_rt_sigtimedwait(&mask, None, Some(&ts));

    // Unblock SIGUSR1
    sys_rt_sigprocmask(SIG_UNBLOCK, Some(&mask), None);

    if ret == 0 {
        pass(b"SIGQUEUEINFO");
    } else {
        print(b"SIGQUEUEINFO:FAIL: expected 0, got ");
        print_num(ret);
    }
}

/// Test: rt_sigqueueinfo() with a kernel-reserved si_code (>= 0) is EPERM
/// unless the target is the caller itself (Linux do_rt_sigqueueinfo)
fn test_sigqueueinfo_eperm() {
    let pid = sys_getpid();
    // SI_USER = 0 with a fake si_pid: impersonating the kernel
    let info = SigInfo::new(SIGUSR1, 0, 12345, 0);

    // To self: allowed (block and consume the signal)
    let mask: u64 = 1 << (SIGUSR1 - 1);
    sys_rt_sigprocmask(SIG_BLOCK, Some(&mask), None);
    let self_ret = sys_rt_sigqueueinfo(pid, SIGUSR1, &info);
    let ts = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    sys_rt_sigtimedwait(&mask, None, Some(&ts));
    sys_rt_sigprocmask(SIG_UNBLOCK, Some(&mask), None);

    // To another process: EPERM. Child blocks on a pipe until we close it.
    let mut fds = [0i32; 2];
    sys_pipe(&mut fds);
    let child = sys_fork();
    if child == 0 {
        sys_close(fds[1] as u64);
        let mut b = [0u8; 1];
        sys_read(fds[0] as u64, &mut b);
        sys_exit(0);
    }
    sys_close(fds[0] as u64);
    let other_ret = sys_rt_sigqueueinfo(child, SIGUSR1, &info);
    sys_close(fds[1] as u64);
    let mut status = 0i32;
    sys_wait4(child, Some(&mut status), 0, None);

    if self_ret == 0 && other_ret == -1 {
        pass(b"SIGQUEUEINFO_EPERM");
    } else {
        print(b"SIGQUEUEINFO_EPERM:FAIL: self=");
        print_num(self_ret);
        print(b" (expected 0), other=");
        print_num(other_ret);
        println(b" (expected -1)");
    }
}

/// Test: rt_tgsigqueueinfo() - send signal to specific thread
fn test_tgsigqueueinfo() {
    let pid = sys_getpid();
    let tid = sys_gettid();

    let info = SigInfo::new(SIGUSR1, SI_QUEUE, pid as i32, 0);

    // Block SIGUSR1 first
    let mask: u64 = 1 << (SIGUSR1 - 1);
    sys_rt_sigprocmask(SIG_BLOCK, Some(&mask), None);

    let ret = sys_rt_tgsigqueueinfo(pid, tid, SIGUSR1, &info);

    // Consume the pending signal using sigtimedwait (with short timeout)
    // This prevents the signal from remaining pending and interfering with later tests
    let ts = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    }; // Zero timeout
    sys_rt_sigtimedwait(&mask, None, Some(&ts));

    // Unblock
    sys_rt_sigprocmask(SIG_UNBLOCK, Some(&mask), None);

    if ret == 0 {
        pass(b"TGSIGQUEUEINFO");
    } else {
        print(b"TGSIGQUEUEINFO:FAIL: expected 0, got ");
        print_num(ret);
    }
}

/// Test: rt_tgsigqueueinfo() with wrong tgid should fail with ESRCH
///
/// Like tgkill, tgsigqueueinfo validates that the tid belongs to the tgid.
fn test_tgsigqueueinfo_wrong_tgid() {
    let pid = sys_getpid();
    let tid = sys_gettid();

    let info = SigInfo::new(SIGUSR1, SI_QUEUE, pid as i32, 0);

    // Use pid+1 as a wrong tgid - our tid doesn't belong to that thread group
    let wrong_tgid = pid + 1;
    let ret = sys_rt_tgsigqueueinfo(wrong_tgid, tid, SIGUSR1, &info);

    if ret == -3 {
        // ESRCH - thread not in specified thread group
        pass(b"TGSIGQUEUEINFO_WRONG_TGID");
    } else {
        print(b"TGSIGQUEUEINFO_WRONG_TGID:FAIL: expected -3 (ESRCH), got ");
        print_num(ret);
    }
}

/// Test: rt_sigsuspend() - returns -EINTR once a pending signal is delivered
///
/// Block SIGUSR1, make it pending, then suspend with an empty mask: the
/// signal is delivered immediately (handler runs) and sigsuspend returns
/// -EINTR. Without a pending signal, sigsuspend would block forever.
fn test_sigsuspend() {
    HANDLER_INVOKED.store(false, Ordering::Relaxed);
    let action = SigAction::info(test_signal_handler, 0);
    let default_action = SigAction::DFL;
    let usr1_mask: u64 = 1 << (SIGUSR1 - 1);
    let mut old_mask: u64 = 0;

    sys_rt_sigaction(SIGUSR1, Some(&action), None);
    sys_rt_sigprocmask(SIG_BLOCK, Some(&usr1_mask), Some(&mut old_mask));
    sys_kill(sys_getpid(), SIGUSR1);

    let empty_mask: u64 = 0;
    let ret = sys_rt_sigsuspend(&empty_mask);
    let invoked = HANDLER_INVOKED.load(Ordering::Relaxed);

    sys_rt_sigprocmask(SIG_SETMASK, Some(&old_mask), None);
    sys_rt_sigaction(SIGUSR1, Some(&default_action), None);

    if ret == -4 && invoked {
        pass(b"SIGSUSPEND");
    } else {
        print(b"SIGSUSPEND:FAIL: expected -4 (EINTR) with handler run, got ");
        print_num(ret);
        if !invoked {
            print(b" (handler not invoked)");
        }
        println(b"");
    }
}

/// Test: rt_sigsuspend() with invalid sigsetsize
fn test_sigsuspend_einval() {
    let mask: u64 = 0;
    // A wrong size
    // SAFETY: a live mask, refused for its size
    let ret = unsafe { syscall6(SYS_RT_SIGSUSPEND, &raw const mask as u64, 16, 0, 0, 0, 0) };

    if ret == -22 {
        // EINVAL
        pass(b"SIGSUSPEND_EINVAL");
    } else {
        print(b"SIGSUSPEND_EINVAL:FAIL: expected -22, got ");
        print_num(ret);
    }
}

/// Test: kill(0, sig) - signal own process group
///
/// kill(0, sig) should signal all processes in the caller's process group.
/// Since we're the only process in our process group, signal 0 should succeed.
fn test_kill_pgrp_zero() {
    // Signal 0 is a validity check - should succeed for our own pgrp
    let ret = sys_kill(0, 0);
    if ret == 0 {
        pass(b"KILL_PGRP_ZERO");
    } else {
        print(b"KILL_PGRP_ZERO:FAIL: expected 0, got ");
        print_num(ret);
    }
}

/// Test: kill(-pgid, sig) - signal specific process group
///
/// kill(-pgid, sig) should signal all processes in process group pgid.
/// We use our own pid (negated) since we're a process group leader.
fn test_kill_pgrp_neg() {
    let pid = sys_getpid();

    // Signal our own process group using -pid (we are the pgrp leader)
    let ret = sys_kill(-pid, 0); // Signal 0 = validity check
    if ret == 0 {
        pass(b"KILL_PGRP_NEG");
    } else {
        print(b"KILL_PGRP_NEG:FAIL: expected 0, got ");
        print_num(ret);
    }
}

/// Test: SIGPIPE is generated when writing to a pipe with closed read end
///
/// Per POSIX, writing to a pipe/socket with no readers should:
/// 1. Send SIGPIPE to the writing process
/// 2. Return EPIPE (-32) if SIGPIPE is ignored/blocked
fn test_sigpipe_broken_pipe() {
    // Create a pipe
    let mut pipefd: [i32; 2] = [0, 0];
    let ret = sys_pipe(&mut pipefd);
    if ret != 0 {
        print(b"SIGPIPE_PIPE:FAIL: pipe() failed, ret = ");
        print_num(ret);
        return;
    }

    let read_fd = pipefd[0];
    let write_fd = pipefd[1];

    // Block SIGPIPE so we can detect it as pending
    let sigpipe_mask: u64 = 1 << (SIGPIPE - 1);
    sys_rt_sigprocmask(SIG_BLOCK, Some(&sigpipe_mask), None);

    // Close the read end - now writes should fail with EPIPE and generate SIGPIPE
    sys_close(read_fd as u64);

    // Write to the pipe - should fail and generate SIGPIPE
    let buf = [0u8; 4];
    let write_ret = sys_write(write_fd as u64, &buf);

    // Check if SIGPIPE is pending
    let mut pending: u64 = 0;
    sys_rt_sigpending(&mut pending);

    // Consume the pending SIGPIPE using sigtimedwait
    let ts = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    }; // Zero timeout
    sys_rt_sigtimedwait(&sigpipe_mask, None, Some(&ts));

    // Unblock SIGPIPE
    sys_rt_sigprocmask(SIG_UNBLOCK, Some(&sigpipe_mask), None);

    // Clean up
    sys_close(write_fd as u64);

    // Verify: write should return -32 (EPIPE) and SIGPIPE should have been pending
    let sigpipe_was_pending = (pending & sigpipe_mask) != 0;
    if write_ret == -32 && sigpipe_was_pending {
        pass(b"SIGPIPE_PIPE");
    } else if write_ret == -32 {
        print(b"SIGPIPE_PIPE:FAIL: write returned EPIPE but SIGPIPE not pending, pending=");
        print_num(pending as i64);
    } else {
        print(b"SIGPIPE_PIPE:FAIL: expected -32 (EPIPE), got ");
        print_num(write_ret);
    }
}

// ============================================================================
// Signal Handler Invocation Tests
// ============================================================================

/// Global flag to track if signal handler was invoked
static HANDLER_INVOKED: AtomicBool = AtomicBool::new(false);

/// Global to store siginfo signal number for verification
static RECEIVED_SIGNO: AtomicI32 = AtomicI32::new(0);

/// Simple signal handler that sets the global flag
///
/// Installed with SA_SIGINFO
extern "C" fn test_signal_handler(signo: i32, _info: &SigInfo, _ucontext: *mut u8) {
    HANDLER_INVOKED.store(true, Ordering::Relaxed);
    RECEIVED_SIGNO.store(signo, Ordering::Relaxed);
}

/// Test: Signal handler invocation with SA_SIGINFO
///
/// This test:
/// 1. Registers a signal handler with SA_SIGINFO and SA_RESTORER
/// 2. Sends SIGUSR1 to self
/// 3. Verifies the handler was invoked
/// 4. Verifies the signo received matches
fn test_signal_handler_invocation() {
    // Reset global state
    HANDLER_INVOKED.store(false, Ordering::Relaxed);
    RECEIVED_SIGNO.store(0, Ordering::Relaxed);

    // Set up sigaction with our handler
    let action = SigAction::info(test_signal_handler, 0);

    let mut old_action = SigAction::DFL;

    // Register the handler
    let ret = sys_rt_sigaction(SIGUSR1, Some(&action), Some(&mut old_action));

    if ret != 0 {
        print(b"SIGHANDLER_INVOKE:FAIL: sigaction failed, ret = ");
        print_num(ret);
        return;
    }

    // Send SIGUSR1 to ourselves
    let pid = sys_getpid();
    let kill_ret = sys_kill(pid, SIGUSR1);

    if kill_ret != 0 {
        print(b"SIGHANDLER_INVOKE:FAIL: kill failed, ret = ");
        print_num(kill_ret);
        // Restore default handler
        let default_action = SigAction::DFL;
        sys_rt_sigaction(SIGUSR1, Some(&default_action), None);
        return;
    }

    // Check if handler was invoked
    let invoked = HANDLER_INVOKED.load(Ordering::Relaxed);
    let signo = RECEIVED_SIGNO.load(Ordering::Relaxed);

    // Restore default handler
    let default_action = SigAction::DFL;
    sys_rt_sigaction(SIGUSR1, Some(&default_action), None);

    if invoked && signo == SIGUSR1 as i32 {
        pass(b"SIGHANDLER_INVOKE");
    } else if invoked {
        print(b"SIGHANDLER_INVOKE:FAIL: handler invoked but signo wrong, got ");
        print_num(i64::from(signo));
    } else {
        println(b"SIGHANDLER_INVOKE:FAIL: handler not invoked");
    }
}
