//! Ring 1 signal, fork/killpg, ptrace regset, and fault-signal soak tests
//!
//! Runs identically on `hk` and reference Linux:
//! - `R1_FORK_KILLPG_RACE`: 16 rapid rounds of `fork` + `kill(-pgid, SIGUSR1)`
//!   inside an isolated process group, exercising `ForkDelay` and
//!   signal-during-fork delivery without lost or stale pending signals.
//! - `R1_PTRACE_REGSET_LOOP`: 8 cycles of `PTRACE_SEIZE` + `PTRACE_INTERRUPT` +
//!   `PTRACE_GETREGSET(NT_PRSTATUS)` + `PTRACE_GETREGSET`/`SETREGSET`
//!   (`NT_PRFPREG`) + `PTRACE_CONT` + `PTRACE_DETACH`, verifying FP/SIMD
//!   regset round-trips and clean exit on both x86-64 and aarch64.
//! - `R1_FAULT_SIG_LOOP`: 16 consecutive rounds alternating `FAULT_SEGV_ACCERR`
//!   (store to a read-only page) and `FAULT_SIGILL` (`ud2` / `udf #0`) with
//!   `rt_sigreturn` recovery.

use crate::harness::T;
use crate::helpers::sleep_ms;
use crate::signal::delivery::fault_signals::{After, MAGIC1, MAGIC2, install, reset, run_fault};
use core::sync::atomic::{AtomicU32, Ordering};
use hk_syscall::{
    MAP_ANONYMOUS, MAP_PRIVATE, PROT_READ, PTRACE_CONT, PTRACE_DETACH, PTRACE_INTERRUPT,
    PTRACE_SEIZE, SIG_SETMASK, SIGILL, SIGSEGV, SIGUSR1, SigAction, Space, sys_close, sys_exit,
    sys_fork, sys_getpid, sys_kill, sys_pipe2, sys_ptrace, sys_ptrace_raw, sys_read,
    sys_rt_sigaction, sys_rt_sigprocmask, sys_sched_yield, sys_setpgid, sys_wait4, sys_write,
};

const SIGKILL: u32 = 9;
const PTRACE_GETREGSET: i64 = 0x4204;
const PTRACE_SETREGSET: i64 = 0x4205;
const NT_PRSTATUS: u64 = 1;
const NT_PRFPREG: u64 = 2;

static USR1_HITS: AtomicU32 = AtomicU32::new(0);

extern "C" fn usr1_handler(_sig: i32) {
    // Store rather than fetch_add: RMW atomics on aarch64 need libc's getauxval.
    USR1_HITS.store(1, Ordering::SeqCst);
}

pub fn run_tests() {
    fork_killpg_race();
    ptrace_regset_loop();
    fault_sig_loop();
}

fn fork_killpg_race() {
    const ROUNDS: u32 = 16;
    let mut t = T::new(b"R1_FORK_KILLPG_RACE");

    // Isolate the process group inside a dedicated child so PID 1's pgrp is
    // never signalled.
    let driver = sys_fork();
    if driver == 0 {
        if sys_setpgid(0, 0) != 0 {
            sys_exit(10);
        }
        let pgid = sys_getpid();
        let act = SigAction::new(usr1_handler, 0);
        if sys_rt_sigaction(SIGUSR1, Some(&act), None) != 0 {
            sys_exit(11);
        }
        let empty = 0u64;
        let _ = sys_rt_sigprocmask(SIG_SETMASK, Some(&empty), None);

        for _ in 0..ROUNDS {
            USR1_HITS.store(0, Ordering::SeqCst);
            let mut ready = [0i32; 2];
            if sys_pipe2(&mut ready, 0) != 0 {
                sys_exit(12);
            }
            let c = sys_fork();
            if c < 0 {
                sys_exit(13);
            }
            if c == 0 {
                sys_close(ready[0] as u64);
                let _ = sys_write(ready[1] as u64, &[1u8]);
                sys_close(ready[1] as u64);
                for _ in 0..200 {
                    if USR1_HITS.load(Ordering::SeqCst) != 0 {
                        sys_exit(0);
                    }
                    sleep_ms(1);
                }
                sys_exit(1);
            }
            sys_close(ready[1] as u64);
            let mut b = [0u8; 1];
            let _ = sys_read(ready[0] as u64, &mut b);
            sys_close(ready[0] as u64);

            // Kill the entire process group; both parent and child catch SIGUSR1.
            if sys_kill(-pgid, SIGUSR1) != 0 {
                sys_kill(c, SIGKILL);
                sys_wait4(c, None, 0, None);
                sys_exit(14);
            }
            let mut st = 0i32;
            let w = sys_wait4(c, Some(&mut st), 0, None);
            if w != c || st != 0 || USR1_HITS.load(Ordering::SeqCst) == 0 {
                sys_exit(15);
            }
        }
        sys_exit(0);
    }
    let mut st = 0i32;
    let w = sys_wait4(driver, Some(&mut st), 0, None);
    t.eq(b"wait", w, driver);
    t.eq(b"status", i64::from(st), 0);
    t.done();
}

fn wait_stopped(pid: i64) -> bool {
    let mut st = 0i32;
    sys_wait4(pid, Some(&mut st), 0, None) == pid && (st & 0xff) == 0x7f
}

fn ptrace_regset_loop() {
    const CYCLES: usize = 8;
    #[cfg(target_arch = "x86_64")]
    const FP_LEN: usize = 512;
    #[cfg(target_arch = "aarch64")]
    const FP_LEN: usize = 528;

    let mut t = T::new(b"R1_PTRACE_REGSET_LOOP");
    let mut stop = [0i32; 2];
    if sys_pipe2(&mut stop, 0) != 0 {
        t.ok(b"pipe2", false, -1);
        return t.done();
    }

    let pid = sys_fork();
    if pid == 0 {
        sys_close(stop[1] as u64);
        // Yield in a short loop until parent writes teardown byte.
        let mut b = [0u8; 1];
        for _ in 0..10_000u32 {
            sys_sched_yield();
            let n = sys_read(stop[0] as u64, &mut b);
            if n != -4 {
                // Break on byte or EOF; retry on EINTR (-4) from ptrace stops.
                break;
            }
        }
        sys_close(stop[0] as u64);
        sys_exit(0);
    }
    sys_close(stop[0] as u64);

    let mut ok = sys_ptrace(PTRACE_SEIZE, pid, 0, 0) == 0;
    let mut gpr = [0u64; 36];
    let mut fp = [0u8; FP_LEN];

    for _ in 0..CYCLES {
        if !ok {
            break;
        }
        if sys_ptrace(PTRACE_INTERRUPT, pid, 0, 0) != 0 || !wait_stopped(pid) {
            ok = false;
            break;
        }
        let mut gpr_iov = [gpr.as_mut_ptr() as u64, core::mem::size_of_val(&gpr) as u64];
        // SAFETY: `gpr_iov` points to writable `gpr` buffer on this stack.
        let r_gpr = unsafe {
            sys_ptrace_raw(
                PTRACE_GETREGSET,
                pid,
                NT_PRSTATUS,
                gpr_iov.as_mut_ptr() as u64,
            )
        };
        let mut fp_iov = [fp.as_mut_ptr() as u64, FP_LEN as u64];
        // SAFETY: `fp_iov` points to writable `fp` buffer on this stack.
        let r_gfp = unsafe {
            sys_ptrace_raw(
                PTRACE_GETREGSET,
                pid,
                NT_PRFPREG,
                fp_iov.as_mut_ptr() as u64,
            )
        };
        let mut sfp_iov = [fp.as_ptr() as u64, fp_iov[1]];
        // SAFETY: `sfp_iov` points to readable `fp` buffer on this stack.
        let r_sfp = unsafe {
            sys_ptrace_raw(
                PTRACE_SETREGSET,
                pid,
                NT_PRFPREG,
                sfp_iov.as_mut_ptr() as u64,
            )
        };
        if r_gpr != 0
            || r_gfp != 0
            || fp_iov[1] as usize != FP_LEN
            || r_sfp != 0
            || sys_ptrace(PTRACE_CONT, pid, 0, 0) != 0
        {
            ok = false;
            break;
        }
        sleep_ms(1);
    }

    if ok {
        if sys_ptrace(PTRACE_INTERRUPT, pid, 0, 0) == 0 && wait_stopped(pid) {
            ok = sys_ptrace(PTRACE_DETACH, pid, 0, 0) == 0;
        } else {
            ok = false;
        }
    }

    let _ = sys_write(stop[1] as u64, &[1u8]);
    sys_close(stop[1] as u64);
    if !ok {
        sys_kill(pid, SIGKILL);
    }
    let mut st = 0i32;
    let w = sys_wait4(pid, Some(&mut st), 0, None);
    t.ok(b"regset cycles", ok, 0);
    t.eq(b"wait", w, pid);
    t.eq(b"exit 0", i64::from(st), 0);
    t.done();
}

fn fault_sig_loop() {
    const ROUNDS: usize = 16;
    const HANDLER_MARK: u64 = 0x5a5a_1234;
    let mut t = T::new(b"R1_FAULT_SIG_LOOP");

    let pid = sys_fork();
    if pid == 0 {
        let mut vm = Space::new();
        let ro = vm.mmap(0, 4096, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if ro < 0 || !install(SIGSEGV) || !install(SIGILL) {
            sys_exit(10);
        }
        for i in 0..ROUNDS {
            reset();
            let after = if i & 1 == 0 {
                // Store to read-only page -> SIGSEGV (SEGV_ACCERR).
                #[cfg(target_arch = "x86_64")]
                {
                    run_fault!("mov qword ptr [rdi], 1", ro as u64)
                }
                #[cfg(target_arch = "aarch64")]
                {
                    run_fault!("str xzr, [x0]", ro as u64)
                }
            } else {
                // Illegal instruction -> SIGILL.
                #[cfg(target_arch = "x86_64")]
                {
                    run_fault!("ud2", 0u64)
                }
                #[cfg(target_arch = "aarch64")]
                {
                    run_fault!("udf #0", 0u64)
                }
            };
            if after.result != HANDLER_MARK {
                sys_exit(20 + (i as u64));
            }
        }
        vm.munmap(ro as u64, 4096);
        sys_exit(0);
    }
    let mut st = 0i32;
    let w = sys_wait4(pid, Some(&mut st), 0, None);
    t.eq(b"wait", w, pid);
    t.eq(b"exit 0", i64::from(st), 0);
    t.done();
}
