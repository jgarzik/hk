//! Process creation, address space sharing and wait status

use crate::harness::verdict_detail;
use crate::harness::{fail_num, pass};
use crate::helpers::{print, print_num, println};
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicI32, Ordering};
use hk_syscall::Zeroable;
use hk_syscall::clone_on;
use hk_syscall::{
    CLONE_CHILD_SETTID, CLONE_PARENT_SETTID, CLONE_VM, P_ALL, P_PGID, P_PID, P_PIDFD, RUsage,
    SigInfo, Timeval, WEXITED, sys_clone, sys_exit, sys_fork, sys_getpid, sys_getppid, sys_gettid,
    sys_sched_getscheduler, sys_vfork, sys_wait4, sys_waitid,
};

pub fn run_tests() {
    test_clone();
    test_clone_settid();
    test_fork();
    test_fork_memory_isolation();
    test_vfork();
    test_waitid();
    test_waitid_pall();
    test_waitid_wnowait();
    test_waitid_einval();
    test_wait4_wnowait_einval();
    int_args();
}

/// clone(CLONE_VM) - thread creation
fn test_clone() {
    const WNOHANG: i32 = 1;
    const WALL: i32 = 0x4000_0000; // __WALL

    #[repr(C, align(16))]
    struct Stack(UnsafeCell<[u8; 4096]>);
    // SAFETY: used by the one child of this test only
    unsafe impl Sync for Stack {}
    static STACK: Stack = Stack(UnsafeCell::new([0; 4096]));
    static CHILD_DONE: AtomicI32 = AtomicI32::new(0);

    extern "C" fn child(_: u64) -> ! {
        println(b"CHILD: Hello from child thread!");
        let child_tid = sys_gettid();
        print(b"CHILD: My TID is ");
        print_num(child_tid);
        CHILD_DONE.store(42, Ordering::Release);
        sys_exit(42);
    }

    let parent_tid = sys_gettid();
    print(b"Parent TID: ");
    print_num(parent_tid);

    let (top, null) = (STACK.0.get().wrapping_add(1) as u64, core::ptr::null_mut());
    // SAFETY: the test's own stack, which its child, waited for below, has
    // alone; no tid is stored
    let clone_ret = unsafe { clone_on(CLONE_VM, top, null, null, child, 0) };
    if clone_ret < 0 {
        print(b"clone() failed: ");
        print_num(clone_ret);
        println(b"CLONE:FAIL");
    } else {
        // Parent
        print(b"Parent: clone() returned child TID=");
        print_num(clone_ret);

        // No exit signal makes this a "clone" child: plain wait4 must not
        // see it (ECHILD), only __WALL/__WCLONE (Linux eligible_child)
        let mut wstatus: i32 = 0;
        let plain = sys_wait4(clone_ret, Some(&mut wstatus), WNOHANG, None);
        let wait_ret = sys_wait4(clone_ret, Some(&mut wstatus), WALL, None);
        print(b"Parent: plain wait4() returned ");
        print_num(plain);
        print(b", wait4(__WALL) returned ");
        print_num(wait_ret);
        print(b", wstatus=");
        print_num(i64::from(wstatus));

        let child_done = CHILD_DONE.load(Ordering::Acquire);
        print(b"Parent: CHILD_DONE = ");
        print_num(i64::from(child_done));

        let exit_status = (wstatus >> 8) & 0xff;
        if plain == -10 && wait_ret == clone_ret && exit_status == 42 && child_done == 42 {
            pass(b"CLONE");
        } else {
            println(b"CLONE:FAIL");
        }
    }
}

/// clone() with CLONE_PARENT_SETTID | CLONE_CHILD_SETTID (fork-style)
///
/// Exercises the per-arch raw clone() argument order: x86_64 is
/// (flags, newsp, ptid, ctid, tls); arm64 selects CLONE_BACKWARDS
/// (flags, newsp, ptid, tls, ctid). The sys_clone wrapper keeps the
/// glibc-style (flags, stack, ptid, ctid, tls) signature on both arches.
fn test_clone_settid() {
    let (mut ptid, mut ctid) = (0i32, 0i32);
    let flags = CLONE_PARENT_SETTID | CLONE_CHILD_SETTID | 17; // SIGCHLD
    let ret = sys_clone(flags, Some(&mut ptid), Some(&mut ctid));
    if ret < 0 {
        fail_num(b"CLONE_SETTID:FAIL: clone returned ", ret);
        return;
    }
    if ret == 0 {
        // Child: CLONE_CHILD_SETTID wrote our TID into our copy of ctid
        sys_exit(if i64::from(ctid) == sys_gettid() {
            0
        } else {
            1
        });
    }

    let mut wstatus: i32 = 0;
    let wait_ret = sys_wait4(ret, Some(&mut wstatus), 0, None);
    let child_code = (wstatus >> 8) & 0xff;
    if wait_ret != ret {
        fail_num(b"CLONE_SETTID:FAIL: wait4 returned ", wait_ret);
    } else if ptid <= 0 {
        // Linux writes the child TID (== returned PID for a non-thread
        // clone). hk numbers PIDs and TIDs separately, so only check
        // that the parent TID was written.
        fail_num(b"CLONE_SETTID:FAIL: parent_tid not set: ", i64::from(ptid));
    } else if child_code != 0 {
        println(b"CLONE_SETTID:FAIL: child_tid not set in child");
    } else {
        pass(b"CLONE_SETTID");
    }
}

/// fork() - process creation with separate address space
fn test_fork() {
    let fork_ret = sys_fork();
    if fork_ret < 0 {
        print(b"fork() failed: ");
        print_num(fork_ret);
        println(b"FORK:FAIL");
    } else if fork_ret == 0 {
        // Child process
        println(b"FORK_CHILD: Hello from forked child!");
        let child_pid = sys_getpid();
        print(b"FORK_CHILD: My PID is ");
        print_num(child_pid);
        let child_ppid = sys_getppid();
        print(b"FORK_CHILD: My parent PID is ");
        print_num(child_ppid);
        sys_exit(99);
    } else {
        // Parent
        print(b"Parent: fork() returned child PID=");
        print_num(fork_ret);

        let mut wstatus: i32 = 0;
        let wait_ret = sys_wait4(fork_ret, Some(&mut wstatus), 0, None);
        print(b"Parent: wait4() returned ");
        print_num(wait_ret);
        print(b", wstatus=");
        print_num(i64::from(wstatus));

        let exit_status = (wstatus >> 8) & 0xff;
        if wait_ret == fork_ret && exit_status == 99 {
            pass(b"FORK");
        } else {
            println(b"FORK:FAIL");
        }
    }
}

/// fork() memory isolation
fn test_fork_memory_isolation() {
    static FORK_TEST_VAR: AtomicI32 = AtomicI32::new(100);

    let fork_ret2 = sys_fork();
    if fork_ret2 < 0 {
        print(b"fork() failed: ");
        print_num(fork_ret2);
        println(b"FORK_MEMORY_ISOLATION_FAILED");
    } else if fork_ret2 == 0 {
        // Child process - modify memory
        FORK_TEST_VAR.store(200, Ordering::Relaxed);
        let val = FORK_TEST_VAR.load(Ordering::Relaxed);
        print_num(i64::from(val));
        sys_exit(0);
    } else {
        // Parent - wait for child
        let mut wstatus: i32 = 0;
        sys_wait4(fork_ret2, Some(&mut wstatus), 0, None);

        let parent_val = FORK_TEST_VAR.load(Ordering::Relaxed);
        print(b"Parent: FORK_TEST_VAR = ");
        print_num(i64::from(parent_val));

        if parent_val == 100 {
            println(b"FORK_MEMORY_ISOLATION_PASSED");
        } else {
            println(b"FORK_MEMORY_ISOLATION_FAILED");
        }
    }
}

/// vfork() - process creation with shared address space until exec/exit
fn test_vfork() {
    // SAFETY: the child only exits
    let vfork_ret = unsafe { sys_vfork() };
    if vfork_ret < 0 {
        print(b"vfork() failed: ");
        print_num(vfork_ret);
        println(b"VFORK:FAIL");
    } else if vfork_ret == 0 {
        // Child process - must call _exit or exec immediately
        sys_exit(77);
    } else {
        // Parent (resumed after child exits or execs)
        print(b"Parent: vfork() returned child PID=");
        print_num(vfork_ret);

        let mut wstatus: i32 = 0;
        let wait_ret = sys_wait4(vfork_ret, Some(&mut wstatus), 0, None);
        print(b"Parent: wait4() returned ");
        print_num(wait_ret);
        print(b", wstatus=");
        print_num(i64::from(wstatus));

        let exit_status = (wstatus >> 8) & 0xff;
        if wait_ret == vfork_ret && exit_status == 77 {
            pass(b"VFORK");
        } else {
            println(b"VFORK:FAIL");
        }
    }
}

/// waitid() - alternative wait interface
fn test_waitid() {
    let fork_ret3 = sys_fork();
    if fork_ret3 < 0 {
        print(b"fork() failed: ");
        print_num(fork_ret3);
        println(b"WAITID:FAIL");
    } else if fork_ret3 == 0 {
        // Child process
        println(b"WAITID_CHILD: Hello from child!");
        sys_exit(55);
    } else {
        // Parent - use waitid instead of wait4
        print(b"Parent: fork() returned child PID=");
        print_num(fork_ret3);

        let mut info = SigInfo::zeroed();

        // 5th arg: struct rusage * (144 bytes). Pre-fill with a poison
        // pattern; the kernel must overwrite it with the child's usage.
        let mut ru = RUsage::filled(i64::from_ne_bytes([0xaa; 8]));
        let waitid_ret = sys_waitid(
            P_PID,
            fork_ret3 as u64,
            Some(&mut info),
            WEXITED,
            Some(&mut ru),
        );
        print(b"Parent: waitid() returned ");
        print_num(waitid_ret);

        if waitid_ret == 0 {
            print(b"  si_pid=");
            print_num(i64::from(info.si_pid));
            print(b"  si_status=");
            print_num(i64::from(info.si_status));

            // ru_utime.tv_usec (offset 8) and ru_stime.tv_usec (offset 24)
            // must be valid microsecond values, not the poison pattern.
            let usec = |t: &Timeval| (0..1_000_000).contains(&t.tv_usec);
            let ru_ok = usec(&ru.ru_utime) && usec(&ru.ru_stime);
            if !ru_ok {
                println(b"  rusage not filled");
            }

            if info.si_pid == fork_ret3 as i32 && info.si_status == 55 && ru_ok {
                pass(b"WAITID");
            } else {
                println(b"WAITID:FAIL");
            }
        } else {
            println(b"WAITID:FAIL");
        }
    }
}

/// waitid with P_ALL - wait for any child
fn test_waitid_pall() {
    let fork_ret4 = sys_fork();
    if fork_ret4 < 0 {
        print(b"fork() failed: ");
        print_num(fork_ret4);
        println(b"WAITID_PALL:FAIL");
    } else if fork_ret4 == 0 {
        // Child process
        sys_exit(33);
    } else {
        // Parent - use waitid with P_ALL
        let mut info = SigInfo::zeroed();

        let waitid_ret = sys_waitid(P_ALL, 0, Some(&mut info), WEXITED, None);
        print(b"Parent: waitid(P_ALL) returned ");
        print_num(waitid_ret);

        if waitid_ret == 0 {
            print(b"  si_pid=");
            print_num(i64::from(info.si_pid));
            print(b"  si_status=");
            print_num(i64::from(info.si_status));

            if info.si_pid == fork_ret4 as i32 && info.si_status == 33 {
                pass(b"WAITID_PALL");
            } else {
                println(b"WAITID_PALL:FAIL");
            }
        } else {
            println(b"WAITID_PALL:FAIL");
        }
    }
}

/// waitid(WNOWAIT) reports a zombie child and leaves it waitable: a
/// second wait reaps it with the same status
fn test_waitid_wnowait() {
    const WNOWAIT: i32 = 0x0100_0000;
    let pid = sys_fork();
    if pid == 0 {
        sys_exit(21);
    }
    let mut info = SigInfo::zeroed();
    let peek = sys_waitid(P_PID, pid as u64, Some(&mut info), WEXITED | WNOWAIT, None);
    let seen = (info.si_pid, info.si_status);
    let mut st = 0i32;
    let reaped = sys_wait4(pid, Some(&mut st), 0, None);
    let ok = pid > 0 && peek == 0 && seen == (pid as i32, 21) && reaped == pid && st == 21 << 8;
    println(if ok {
        b"WAITID_WNOWAIT:OK"
    } else {
        b"WAITID_WNOWAIT:FAIL"
    });
}

/// waitid rejects P_PID <= 0, P_PGID < 0, P_PIDFD < 0, and unknown option bits
/// with EINVAL (Linux kernel_waitid_prepare).
fn test_waitid_einval() {
    const EINVAL: i64 = -22;
    let mut info = SigInfo::zeroed();
    let neg1 = u64::from((-1i32) as u32);
    let r1 = sys_waitid(P_PID, 0, Some(&mut info), WEXITED, None);
    let r2 = sys_waitid(P_PID, neg1, Some(&mut info), WEXITED, None);
    let r3 = sys_waitid(P_PGID, neg1, Some(&mut info), WEXITED, None);
    let r4 = sys_waitid(P_PIDFD, neg1, Some(&mut info), WEXITED, None);
    let r5 = sys_waitid(P_ALL, 0, Some(&mut info), WEXITED | 0x100, None);
    let ok = r1 == EINVAL && r2 == EINVAL && r3 == EINVAL && r4 == EINVAL && r5 == EINVAL;
    println(if ok {
        b"WAITID_EINVAL:OK"
    } else {
        b"WAITID_EINVAL:FAIL"
    });
}

/// wait4 takes no waitid-only flags: WNOWAIT is EINVAL
fn test_wait4_wnowait_einval() {
    const WNOWAIT: i32 = 0x0100_0000;
    let r = sys_wait4(-1, None, WNOWAIT, None);
    println(if r == -22 {
        b"WAIT4_WNOWAIT_EINVAL:OK"
    } else {
        b"WAIT4_WNOWAIT_EINVAL:FAIL"
    });
}

/// -1 as a 32-bit int in a 64-bit register, upper half zero
const MINUS_ONE_32: i64 = 0xffff_ffff;

fn int_args() {
    let pid = sys_fork();
    if pid == 0 {
        sys_exit(3);
    }
    let mut st = 0i32;
    let w = sys_wait4(MINUS_ONE_32, Some(&mut st), 0, None);
    if w != pid {
        // Reap it anyway
        sys_wait4(pid, Some(&mut st), 0, None);
        verdict_detail(b"GEN_INT_ARGS", false, w);
        return;
    }
    let s = sys_sched_getscheduler(MINUS_ONE_32);
    verdict_detail(b"GEN_INT_ARGS", st == 3 << 8 && s == -22, s);
}
