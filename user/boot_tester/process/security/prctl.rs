//! Prctl tests
//!
//! Tests:
//! - Test prctl set/get name
//! - Test prctl name truncation at 16 bytes
//! - Test prctl dumpable flag
//! - Test prctl no_new_privs (irreversible)
//! - Test prctl timer slack
//! - Test prctl invalid option returns EINVAL

use crate::harness::{fail_num, pass, verdict};

use crate::thread::Thread;
#[cfg(target_arch = "x86_64")]
use hk_syscall::{
    ARCH_GET_CPUID, ARCH_SET_CPUID, PR_GET_TSC, PR_SET_TSC, PR_TSC_ENABLE, PR_TSC_SIGSEGV,
    sys_arch_prctl,
};
use hk_syscall::{
    PR_GET_CHILD_SUBREAPER, PR_GET_KEEPCAPS, PR_GET_THP_DISABLE, PR_SET_CHILD_SUBREAPER,
    PR_SET_KEEPCAPS, PR_SET_THP_DISABLE, sys_close, sys_exit, sys_fork, sys_getpid, sys_getppid,
    sys_pipe2, sys_read, sys_wait4, sys_write,
};
use hk_syscall::{PR_GET_IO_FLUSHER, PR_SET_IO_FLUSHER};

use crate::helpers::{print, print_num, println};
use hk_syscall::{
    Int, PR_GET_DUMPABLE, PR_GET_NAME, PR_GET_NO_NEW_PRIVS, PR_GET_TIMERSLACK, PR_SET_DUMPABLE,
    PR_SET_NAME, PR_SET_NO_NEW_PRIVS, PR_SET_TIMERSLACK, Prctl, SUID_DUMP_DISABLE, SUID_DUMP_ROOT,
    SUID_DUMP_USER, sys_prctl,
};

/// Run all prctl tests
pub fn run_tests() {
    test_prctl_set_get_name();
    test_prctl_name_truncation();
    test_prctl_dumpable();
    // In a child: the flag never clears, and init's children inherit it
    crate::harness::isolated(b"PRCTL_NO_NEW_PRIVS", test_prctl_no_new_privs);
    test_prctl_timerslack();
    test_prctl_einval();
    test_keepcaps_default();
    test_keepcaps_set_get();
    test_keepcaps_invalid();
    test_child_subreaper_default();
    test_child_subreaper_set_get();
    test_child_subreaper_thread();

    // THP disable test (all architectures)
    test_thp_disable();
    test_io_flusher();

    // x86-64 specific tests
    #[cfg(target_arch = "x86_64")]
    {
        test_tsc_mode();
        test_cpuid_fault();
    }
}

/// Test prctl set and get name
fn test_prctl_set_get_name() {
    // Set thread name
    let name = c"testthread";
    let ret = sys_prctl(PR_SET_NAME, name, 0, 0, 0);
    if ret != 0 {
        print(b"PRCTL_NAME:FAIL: set returned ");
        print_num(ret);
        return;
    }

    // Get thread name
    let mut buf = [0u8; 16];
    let ret = sys_prctl(PR_GET_NAME, &mut buf, 0, 0, 0);
    if ret != 0 {
        print(b"PRCTL_NAME:FAIL: get returned ");
        print_num(ret);
        return;
    }

    // Verify name matches (up to null terminator)
    let expected = b"testthread";
    let mut matches = true;
    for i in 0..expected.len() {
        if buf[i] != expected[i] {
            matches = false;
            break;
        }
    }

    if !matches {
        println(b"PRCTL_NAME:FAIL: name mismatch");
        return;
    }

    pass(b"PRCTL_NAME");
}

/// Test prctl name truncation at 16 bytes
fn test_prctl_name_truncation() {
    // Set a name longer than 16 bytes (including null)
    // The kernel should truncate to 15 chars + null
    let name = c"verylongnamehere123"; // 19 chars + null
    let ret = sys_prctl(PR_SET_NAME, name, 0, 0, 0);
    if ret != 0 {
        print(b"PRCTL_TRUNCATE:FAIL: set returned ");
        print_num(ret);
        return;
    }

    // Get thread name
    let mut buf = [0u8; 16];
    let ret = sys_prctl(PR_GET_NAME, &mut buf, 0, 0, 0);
    if ret != 0 {
        print(b"PRCTL_TRUNCATE:FAIL: get returned ");
        print_num(ret);
        return;
    }

    // Should be truncated to 15 chars (name array is 16 bytes with last as null)
    // Verify the first 15 bytes match and last byte is null
    let expected = b"verylongnameher"; // First 15 chars
    let mut matches = true;
    for i in 0..expected.len() {
        if buf[i] != expected[i] {
            matches = false;
            break;
        }
    }

    // The 16th byte should be the null terminator
    if buf[15] != 0 {
        matches = false;
    }

    if !matches {
        println(b"PRCTL_TRUNCATE:FAIL: truncation mismatch");
        return;
    }

    pass(b"PRCTL_TRUNCATE");
}

/// Test prctl dumpable flag
fn test_prctl_dumpable() {
    // Get default dumpable value (should be SUID_DUMP_USER = 1)
    let ret = sys_prctl(PR_GET_DUMPABLE, 0, 0, 0, 0);
    if ret != i64::from(SUID_DUMP_USER) {
        print(b"PRCTL_DUMPABLE:FAIL: default is ");
        print_num(ret);
        print(b", expected ");
        print_num(i64::from(SUID_DUMP_USER));
        return;
    }

    // Set to SUID_DUMP_DISABLE
    let ret = sys_prctl(PR_SET_DUMPABLE, SUID_DUMP_DISABLE as u64, 0, 0, 0);
    if ret != 0 {
        print(b"PRCTL_DUMPABLE:FAIL: set DISABLE returned ");
        print_num(ret);
        return;
    }

    // Verify it was set
    let ret = sys_prctl(PR_GET_DUMPABLE, 0, 0, 0, 0);
    if ret != i64::from(SUID_DUMP_DISABLE) {
        print(b"PRCTL_DUMPABLE:FAIL: get after set DISABLE returned ");
        print_num(ret);
        return;
    }

    // SUID_DUMP_ROOT is only a suid_dumpable sysctl value; prctl accepts
    // just 0/1 (Linux kernel/sys.c PR_SET_DUMPABLE)
    let ret = sys_prctl(PR_SET_DUMPABLE, SUID_DUMP_ROOT as u64, 0, 0, 0);
    if ret != -22 {
        print(b"PRCTL_DUMPABLE:FAIL: set ROOT returned ");
        print_num(ret);
        print(b", expected -22 (EINVAL)");
        return;
    }

    // Restore to SUID_DUMP_USER
    sys_prctl(PR_SET_DUMPABLE, SUID_DUMP_USER as u64, 0, 0, 0);

    pass(b"PRCTL_DUMPABLE");
}

/// Test prctl no_new_privs (irreversible)
fn test_prctl_no_new_privs() {
    const EINVAL: i64 = -22;
    // Non-zero extra arguments must be rejected with EINVAL
    if sys_prctl(PR_GET_NO_NEW_PRIVS, 1, 0, 0, 0) != EINVAL
        || sys_prctl(PR_SET_NO_NEW_PRIVS, 1, 1, 0, 0) != EINVAL
        || sys_prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 1, 0) != EINVAL
        || sys_prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 1) != EINVAL
    {
        println(b"PRCTL_NO_NEW_PRIVS:FAIL: non-zero extra arg accepted");
        return;
    }

    // Get default no_new_privs (should still be 0)
    let ret = sys_prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0);
    if ret != 0 {
        print(b"PRCTL_NO_NEW_PRIVS:FAIL: default is ");
        print_num(ret);
        print(b", expected 0");
        return;
    }

    // Set no_new_privs (irreversible)
    let ret = sys_prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
    if ret != 0 {
        print(b"PRCTL_NO_NEW_PRIVS:FAIL: set returned ");
        print_num(ret);
        return;
    }

    // Verify it was set
    let ret = sys_prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0);
    if ret != 1 {
        print(b"PRCTL_NO_NEW_PRIVS:FAIL: get after set returned ");
        print_num(ret);
        return;
    }

    // Try to clear it (should fail, it's irreversible)
    // Note: Linux returns EPERM if arg2 is not 0 or 1
    // Since we're testing irreversibility, we just verify get still returns 1
    let ret = sys_prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0);
    if ret != 1 {
        print(b"PRCTL_NO_NEW_PRIVS:FAIL: irreversibility broken, got ");
        print_num(ret);
        return;
    }

    pass(b"PRCTL_NO_NEW_PRIVS");
}

/// Test prctl timer slack
fn test_prctl_timerslack() {
    // Get default timer slack (should be 50000 ns)
    let ret = sys_prctl(PR_GET_TIMERSLACK, 0, 0, 0, 0);
    if ret != 50000 {
        print(b"PRCTL_TIMERSLACK:FAIL: default is ");
        print_num(ret);
        print(b", expected 50000");
        return;
    }

    // Set timer slack to 100000 ns
    let ret = sys_prctl(PR_SET_TIMERSLACK, 100000, 0, 0, 0);
    if ret != 0 {
        print(b"PRCTL_TIMERSLACK:FAIL: set returned ");
        print_num(ret);
        return;
    }

    // Verify it was set
    let ret = sys_prctl(PR_GET_TIMERSLACK, 0, 0, 0, 0);
    if ret != 100000 {
        print(b"PRCTL_TIMERSLACK:FAIL: get after set returned ");
        print_num(ret);
        return;
    }

    // Set timer slack to 0 (should reset to default 50000)
    let ret = sys_prctl(PR_SET_TIMERSLACK, 0, 0, 0, 0);
    if ret != 0 {
        print(b"PRCTL_TIMERSLACK:FAIL: set 0 returned ");
        print_num(ret);
        return;
    }

    // Verify default was restored
    let ret = sys_prctl(PR_GET_TIMERSLACK, 0, 0, 0, 0);
    if ret != 50000 {
        print(b"PRCTL_TIMERSLACK:FAIL: get after set 0 returned ");
        print_num(ret);
        return;
    }

    pass(b"PRCTL_TIMERSLACK");
}

/// Test prctl with invalid option returns EINVAL
fn test_prctl_einval() {
    // Use an invalid/unsupported option
    // SAFETY: Linux has no such option
    let unknown: Prctl<Int> = unsafe { Prctl::new(99999) };
    let ret = sys_prctl(unknown, 0, 0, 0, 0);
    if ret != -22 {
        // EINVAL
        print(b"PRCTL_EINVAL:FAIL: expected -22 (EINVAL), got ");
        print_num(ret);
        return;
    }

    pass(b"PRCTL_EINVAL");
}

// The subreaper flag is the process's (Linux signal->is_child_subreaper):
// set by a thread that then exits, it stays, every thread reads it, a
// forked child does not inherit it, and an orphan goes to a live
// thread of the subreaper process.
/// Test: KEEPCAPS defaults to 0
fn test_keepcaps_default() {
    let ret = sys_prctl(PR_GET_KEEPCAPS, 0, 0, 0, 0);
    if ret == 0 {
        pass(b"PRCTL_KEEPCAPS_DEFAULT");
    } else {
        fail_num(b"PRCTL_KEEPCAPS_DEFAULT:FAIL: expected 0, got ", ret);
    }
}

/// Test: Set and get KEEPCAPS
fn test_keepcaps_set_get() {
    // Set to 1
    let ret = sys_prctl(PR_SET_KEEPCAPS, 1, 0, 0, 0);
    if ret != 0 {
        fail_num(b"PRCTL_KEEPCAPS_SET:FAIL: set returned ", ret);
        return;
    }

    // Get - should be 1
    let ret = sys_prctl(PR_GET_KEEPCAPS, 0, 0, 0, 0);
    if ret != 1 {
        print(b"PRCTL_KEEPCAPS_SET:FAIL: get returned ");
        print_num(ret);
        println(b" expected 1");
        return;
    }

    // Set back to 0
    let ret = sys_prctl(PR_SET_KEEPCAPS, 0, 0, 0, 0);
    if ret != 0 {
        fail_num(b"PRCTL_KEEPCAPS_SET:FAIL: clear returned ", ret);
        return;
    }

    // Get - should be 0
    let ret = sys_prctl(PR_GET_KEEPCAPS, 0, 0, 0, 0);
    if ret != 0 {
        fail_num(b"PRCTL_KEEPCAPS_SET:FAIL: get after clear returned ", ret);
        return;
    }

    pass(b"PRCTL_KEEPCAPS_SET");
}

/// Test: KEEPCAPS with invalid value returns EINVAL
fn test_keepcaps_invalid() {
    // Value > 1 should fail
    let ret = sys_prctl(PR_SET_KEEPCAPS, 2, 0, 0, 0);
    if ret == -22 {
        // EINVAL
        pass(b"PRCTL_KEEPCAPS_INVALID");
    } else {
        fail_num(b"PRCTL_KEEPCAPS_INVALID:FAIL: expected -22, got ", ret);
    }
}

/// Test: CHILD_SUBREAPER defaults to 0
fn test_child_subreaper_default() {
    // PR_GET_CHILD_SUBREAPER returns value via pointer
    let mut value: i32 = -1;
    let ret = sys_prctl(PR_GET_CHILD_SUBREAPER, &mut value, 0, 0, 0);
    if ret != 0 {
        fail_num(b"PRCTL_SUBREAPER_DEFAULT:FAIL: get returned ", ret);
        return;
    }
    if value == 0 {
        pass(b"PRCTL_SUBREAPER_DEFAULT");
    } else {
        fail_num(
            b"PRCTL_SUBREAPER_DEFAULT:FAIL: expected 0, got ",
            i64::from(value),
        );
    }
}

/// Test: Set and get CHILD_SUBREAPER
fn test_child_subreaper_set_get() {
    // Set to 1
    let ret = sys_prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0);
    if ret != 0 {
        fail_num(b"PRCTL_SUBREAPER_SET:FAIL: set returned ", ret);
        return;
    }

    // Get - should be 1
    let mut value: i32 = -1;
    let ret = sys_prctl(PR_GET_CHILD_SUBREAPER, &mut value, 0, 0, 0);
    if ret != 0 {
        fail_num(b"PRCTL_SUBREAPER_SET:FAIL: get returned ", ret);
        return;
    }
    if value != 1 {
        fail_num(
            b"PRCTL_SUBREAPER_SET:FAIL: expected 1, got ",
            i64::from(value),
        );
        return;
    }

    // Set back to 0
    let ret = sys_prctl(PR_SET_CHILD_SUBREAPER, 0, 0, 0, 0);
    if ret != 0 {
        fail_num(b"PRCTL_SUBREAPER_SET:FAIL: clear returned ", ret);
        return;
    }

    // Get - should be 0
    let mut value: i32 = -1;
    let ret = sys_prctl(PR_GET_CHILD_SUBREAPER, &mut value, 0, 0, 0);
    if ret != 0 || value != 0 {
        fail_num(
            b"PRCTL_SUBREAPER_SET:FAIL: after clear, got ",
            i64::from(value),
        );
        return;
    }

    pass(b"PRCTL_SUBREAPER_SET");
}

static THREAD: Thread = Thread::new();

/// PR_GET_CHILD_SUBREAPER of the calling thread
fn subreaper() -> i32 {
    let mut v: i32 = -1;
    sys_prctl(PR_GET_CHILD_SUBREAPER, &mut v, 0, 0, 0);
    v
}

/// A second thread makes the process a subreaper and exits
extern "C" fn set_subreaper(_: u64) -> ! {
    sys_prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0);
    sys_exit(0)
}

/// SUBREAPER_THREAD: in a helper process, a thread sets the flag and
/// exits; the main thread reads 1, a forked child 0, and the child's
/// orphan is reparented to the helper, which reaps it
fn test_child_subreaper_thread() {
    let h = sys_fork();
    if h == 0 {
        sys_exit(subreaper_thread() as u64);
    }
    let mut st = 0i32;
    sys_wait4(h, Some(&mut st), 0, None);
    verdict(b"SUBREAPER_THREAD", st == 0, i64::from(st));
}

/// [`test_child_subreaper_thread`]'s helper: 0, else the first failed
/// step
fn subreaper_thread() -> i32 {
    let me = sys_getpid();
    // Nonzero until the thread's exit clears it (no CLONE_CHILD_SETTID)
    if THREAD.start(set_subreaper, 0) <= 0 || !THREAD.join() {
        return 1;
    }
    // The flag outlives the thread that set it, read from another
    if subreaper() != 1 {
        return 2;
    }
    let mut p = [0i32; 2];
    let mut go = [0i32; 2];
    sys_pipe2(&mut p, 0);
    sys_pipe2(&mut go, 0);
    let child = sys_fork();
    if child == 0 {
        let gc = sys_fork();
        if gc == 0 {
            // Once the middle process is gone, report the new parent
            let mut c = [0u8; 1];
            sys_read(go[0] as u64, &mut c);
            let v = [sys_getppid()];
            sys_write(p[1] as u64, &v);
            sys_exit(7);
        }
        // Not inherited (Linux copy_signal: is_child_subreaper is not)
        let v = [gc, i64::from(subreaper())];
        sys_write(p[1] as u64, &v);
        sys_exit(0);
    }
    let mut v = [0i64; 2];
    sys_read(p[0] as u64, &mut v);
    let mut st = 0;
    sys_wait4(child, Some(&mut st), 0, None);
    sys_write(go[1] as u64, b"g");
    let mut ppid = [0i64; 1];
    let n = sys_read(p[0] as u64, &mut ppid);
    let w = sys_wait4(v[0], Some(&mut st), 0, None);
    for fd in [p[0], p[1], go[0], go[1]] {
        sys_close(fd as u64);
    }
    if v[1] != 0 {
        3
    } else if n != 8 || ppid[0] != me {
        4
    } else if w != v[0] || (st >> 8) & 0xff != 7 {
        5
    } else {
        0
    }
}

/// Test: THP_DISABLE set and get
fn test_thp_disable() {
    const EINVAL: i64 = -22;
    if sys_prctl(PR_GET_THP_DISABLE, 1, 0, 0, 0) != EINVAL
        || sys_prctl(PR_SET_THP_DISABLE, 1, 1, 0, 0) != EINVAL
        || sys_prctl(PR_SET_THP_DISABLE, 1, 0, 1, 0) != EINVAL
        || sys_prctl(PR_SET_THP_DISABLE, 1, 0, 0, 1) != EINVAL
    {
        println(b"PRCTL_THP_DISABLE:FAIL: non-zero extra arg accepted");
        return;
    }

    // Get default (should be 0)
    let ret = sys_prctl(PR_GET_THP_DISABLE, 0, 0, 0, 0);
    if ret != 0 {
        fail_num(b"PRCTL_THP_DISABLE:FAIL: default not 0, got ", ret);
        return;
    }

    // Set THP_DISABLE to 1
    let ret = sys_prctl(PR_SET_THP_DISABLE, 1, 0, 0, 0);
    if ret != 0 {
        fail_num(b"PRCTL_THP_DISABLE:FAIL: set returned ", ret);
        return;
    }

    // Get - should be 1
    let ret = sys_prctl(PR_GET_THP_DISABLE, 0, 0, 0, 0);
    if ret != 1 {
        print(b"PRCTL_THP_DISABLE:FAIL: get returned ");
        print_num(ret);
        println(b" expected 1");
        return;
    }

    // Set back to 0
    let ret = sys_prctl(PR_SET_THP_DISABLE, 0, 0, 0, 0);
    if ret != 0 {
        fail_num(b"PRCTL_THP_DISABLE:FAIL: clear returned ", ret);
        return;
    }

    // Get - should be 0
    let ret = sys_prctl(PR_GET_THP_DISABLE, 0, 0, 0, 0);
    if ret != 0 {
        fail_num(b"PRCTL_THP_DISABLE:FAIL: after clear returned ", ret);
        return;
    }

    pass(b"PRCTL_THP_DISABLE");
}

/// Test: PR_SET/GET_IO_FLUSHER: off by default, set and cleared, bad
/// arguments EINVAL, inherited by a forked child
fn test_io_flusher() {
    const EINVAL: i64 = -22;
    let get = || sys_prctl(PR_GET_IO_FLUSHER, 0, 0, 0, 0);
    let checks = [
        (b"PRCTL_IO_FLUSHER_DEFAULT" as &[u8], get(), 0),
        (
            b"PRCTL_IO_FLUSHER_SET",
            sys_prctl(PR_SET_IO_FLUSHER, 1, 0, 0, 0),
            0,
        ),
        (b"PRCTL_IO_FLUSHER_GET", get(), 1),
        (
            b"PRCTL_IO_FLUSHER_BAD_VAL",
            sys_prctl(PR_SET_IO_FLUSHER, 2, 0, 0, 0),
            EINVAL,
        ),
        (
            b"PRCTL_IO_FLUSHER_BAD_ARG",
            sys_prctl(PR_SET_IO_FLUSHER, 1, 1, 0, 0),
            EINVAL,
        ),
        (
            b"PRCTL_IO_FLUSHER_GET_ARG",
            sys_prctl(PR_GET_IO_FLUSHER, 1, 0, 0, 0),
            EINVAL,
        ),
    ];
    for (name, got, want) in checks {
        verdict(name, got == want, got);
    }
    let pid = sys_fork();
    if pid == 0 {
        sys_exit(get() as u64);
    }
    let mut status = 0i32;
    sys_wait4(pid, Some(&mut status), 0, None);
    let code = i64::from((status >> 8) & 0xff);
    verdict(b"PRCTL_IO_FLUSHER_FORK", pid > 0 && code == 1, code);
    sys_prctl(PR_SET_IO_FLUSHER, 0, 0, 0, 0);
    verdict(b"PRCTL_IO_FLUSHER_CLEAR", get() == 0, get());
}

/// Test: TSC mode set and get (x86-64 only)
#[cfg(target_arch = "x86_64")]
fn test_tsc_mode() {
    // Get default (should be PR_TSC_ENABLE = 1)
    // PR_GET_TSC returns the value via a pointer in arg2
    let mut tsc_mode: i32 = -1;
    let ret = sys_prctl(PR_GET_TSC, &mut tsc_mode, 0, 0, 0);
    if ret != 0 || tsc_mode != PR_TSC_ENABLE {
        print(b"PRCTL_TSC:FAIL: default not PR_TSC_ENABLE, ret=");
        print_num(ret);
        print(b", tsc_mode=");
        print_num(i64::from(tsc_mode));
        println(b"");
        return;
    }

    // Set TSC mode to SIGSEGV (disable RDTSC)
    let ret = sys_prctl(PR_SET_TSC, PR_TSC_SIGSEGV as u64, 0, 0, 0);
    if ret != 0 {
        fail_num(b"PRCTL_TSC:FAIL: set SIGSEGV returned ", ret);
        return;
    }

    // Get - should be PR_TSC_SIGSEGV = 2
    let mut tsc_mode: i32 = -1;
    let ret = sys_prctl(PR_GET_TSC, &mut tsc_mode, 0, 0, 0);
    if ret != 0 || tsc_mode != PR_TSC_SIGSEGV {
        print(b"PRCTL_TSC:FAIL: get returned ret=");
        print_num(ret);
        print(b", tsc_mode=");
        print_num(i64::from(tsc_mode));
        println(b" expected 2");
        return;
    }

    // Verify PR_TSC_SIGSEGV actually faults RDTSC with SIGSEGV (including
    // after a context switch via sched_yield)
    let pid = sys_fork();
    if pid == 0 {
        // Inherited PR_TSC_SIGSEGV across fork; yield to exercise switch_to
        let _ = hk_syscall::sys_sched_yield();
        let lo: u32;
        let hi: u32;
        // SAFETY: RDTSC is a read-only counter instruction expected to
        // raise #GP -> SIGSEGV when CR4.TSD is set.
        unsafe {
            core::arch::asm!(
                "rdtsc",
                out("eax") lo,
                out("edx") hi,
                options(nomem, nostack, preserves_flags)
            );
        }
        let _ = (lo, hi);
        sys_exit(0);
    }
    let mut st = 0i32;
    sys_wait4(pid, Some(&mut st), 0, None);
    if (st & 0x7f) != 11 {
        print(b"PRCTL_TSC:FAIL: child did not die with SIGSEGV, st=");
        print_num(i64::from(st));
        println(b"");
        let _ = sys_prctl(PR_SET_TSC, PR_TSC_ENABLE as u64, 0, 0, 0);
        return;
    }

    // Set back to ENABLE and confirm RDTSC succeeds again
    let ret = sys_prctl(PR_SET_TSC, PR_TSC_ENABLE as u64, 0, 0, 0);
    if ret != 0 {
        fail_num(b"PRCTL_TSC:FAIL: set ENABLE returned ", ret);
        return;
    }
    let lo: u32;
    let hi: u32;
    // SAFETY: RDTSC is re-enabled via PR_TSC_ENABLE.
    unsafe {
        core::arch::asm!(
            "rdtsc",
            out("eax") lo,
            out("edx") hi,
            options(nomem, nostack, preserves_flags)
        );
    }
    let _ = (lo, hi);

    pass(b"PRCTL_TSC");
}

/// Test: CPUID faulting via arch_prctl(ARCH_GET/SET_CPUID) (x86-64 only)
///
/// Linux (arch/x86/kernel/process.c): ARCH_GET_CPUID returns 1 when CPUID
/// is enabled (the default), 0 when it faults. ARCH_SET_CPUID returns
/// -ENODEV when the CPU lacks CPUID faulting. There is no prctl() for this:
/// prctl options 48/49 are unassigned and must fail with EINVAL.
#[cfg(target_arch = "x86_64")]
fn test_cpuid_fault() {
    const ENODEV: i64 = -19;
    const EINVAL: i64 = -22;

    // prctl(48/49) are not CPUID controls on Linux
    for opt in [48, 49] {
        // SAFETY: Linux has no such options
        let unknown: Prctl<Int> = unsafe { Prctl::new(opt) };
        let ret = sys_prctl(unknown, 0, 0, 0, 0);
        if ret != EINVAL {
            print(b"PRCTL_CPUID:FAIL: prctl(");
            print_num(opt as i64);
            print(b") returned ");
            print_num(ret);
            println(b" expected -EINVAL");
            return;
        }
    }

    // Default: CPUID enabled
    let ret = sys_arch_prctl(ARCH_GET_CPUID, 0);
    if ret != 1 {
        print(b"PRCTL_CPUID:FAIL: ARCH_GET_CPUID default returned ");
        print_num(ret);
        println(b" expected 1");
        return;
    }

    // Disable CPUID (fault). ENODEV if the CPU lacks CPUID faulting.
    let ret = sys_arch_prctl(ARCH_SET_CPUID, 0);
    if ret == ENODEV {
        // Without the feature, the mode must stay "enabled"
        let ret = sys_arch_prctl(ARCH_GET_CPUID, 0);
        if ret != 1 {
            fail_num(b"PRCTL_CPUID:FAIL: after ENODEV, get returned ", ret);
            return;
        }
        pass(b"PRCTL_CPUID");
        return;
    }
    if ret != 0 {
        fail_num(b"PRCTL_CPUID:FAIL: ARCH_SET_CPUID(0) returned ", ret);
        return;
    }

    let ret = sys_arch_prctl(ARCH_GET_CPUID, 0);
    if ret != 0 {
        print(b"PRCTL_CPUID:FAIL: get after disable returned ");
        print_num(ret);
        println(b" expected 0");
        sys_arch_prctl(ARCH_SET_CPUID, 1);
        return;
    }

    // Re-enable CPUID
    let ret = sys_arch_prctl(ARCH_SET_CPUID, 1);
    if ret != 0 {
        fail_num(b"PRCTL_CPUID:FAIL: ARCH_SET_CPUID(1) returned ", ret);
        return;
    }

    pass(b"PRCTL_CPUID");
}
