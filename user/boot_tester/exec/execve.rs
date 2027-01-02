//! Execute the second initramfs binary

use crate::harness::pass;
use crate::helpers::{print, print_num, println};
use hk_syscall::{RLIMIT_AS, RLimit, sys_execve, sys_exit, sys_fork, sys_setrlimit, sys_wait4};

pub fn run_tests() {
    test_execve();
    test_exec_rlimit_as();
}

/// execve() - execute a new program
fn test_execve() {
    let fork_ret5 = sys_fork();
    if fork_ret5 < 0 {
        print(b"fork() failed: ");
        print_num(fork_ret5);
        println(b"EXECVE:FAIL");
    } else if fork_ret5 == 0 {
        // Child process - exec boot_tester2
        println(b"EXECVE_CHILD: About to exec /bin/boot_tester2");

        let pathname = c"/bin/boot_tester2";
        let arg0 = c"boot_tester2";
        let argv = [arg0];

        let exec_ret = sys_execve(pathname, &argv, &[]);

        // If we get here, execve failed
        print(b"EXECVE_CHILD: execve failed with ");
        print_num(exec_ret);
        sys_exit(1);
    } else {
        // Parent - wait for child
        print(b"Parent: fork() returned child PID=");
        print_num(fork_ret5);

        let mut wstatus: i32 = 0;
        let wait_ret = sys_wait4(fork_ret5, Some(&mut wstatus), 0, None);
        print(b"Parent: wait4() returned ");
        print_num(wait_ret);
        print(b", wstatus=");
        print_num(i64::from(wstatus));

        let exit_status = (wstatus >> 8) & 0xff;
        // boot_tester2 exits with status 123
        if wait_ret == fork_ret5 && exit_status == 123 {
            pass(b"EXECVE");
        } else {
            print(b"Expected exit status 123, got ");
            print_num(i64::from(exit_status));
            println(b"EXECVE:FAIL");
        }
    }
}

/// execve() with RLIMIT_AS smaller than the new image + stack fails past
/// the point of no return with SIGSEGV (Linux may_expand_vm -> force_fatal_sig).
fn test_exec_rlimit_as() {
    const SIGSEGV: i32 = 11;
    let pid = sys_fork();
    if pid < 0 {
        println(b"EXEC_RLIMIT_AS:FAIL fork");
        return;
    }
    if pid == 0 {
        let lim = RLimit {
            rlim_cur: 64 * 1024,
            rlim_max: 64 * 1024,
        };
        if sys_setrlimit(RLIMIT_AS, &lim) != 0 {
            sys_exit(2);
        }
        let argv = [c"boot_tester2"];
        let _ = sys_execve(c"/bin/boot_tester2", &argv, &[]);
        sys_exit(3);
    }
    let mut wstatus: i32 = 0;
    let wr = sys_wait4(pid, Some(&mut wstatus), 0, None);
    let sig = wstatus & 0x7f;
    if wr == pid && sig == SIGSEGV {
        pass(b"EXEC_RLIMIT_AS");
    } else {
        print(b"EXEC_RLIMIT_AS:FAIL wr=");
        print_num(wr);
        print(b" wstatus=");
        print_num(i64::from(wstatus));
        println(b"");
    }
}
