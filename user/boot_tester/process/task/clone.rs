//! clone flag dependencies and clone3 size validation

use crate::harness::pass;
use crate::helpers::{print, print_num, println};
use hk_syscall::{CLONE_SIGHAND, sys_clone, sys_exit, sys_wait4};
use hk_syscall::{SYS_CLONE3, syscall6};

pub fn run_tests() {
    test_clone3_big_struct();
    clone_flag_deps();
}

/// clone with `flags`: the child (if the kernel made one) exits at once
/// and is reaped; the result
fn clone_try(flags: u64) -> i64 {
    let r = sys_clone(flags, None, None);
    if r == 0 {
        sys_exit(0);
    }
    if r > 0 {
        let mut st = 0i32;
        sys_wait4(r, Some(&mut st), 0x4000_0000, None); // __WALL
    }
    r
}

/// CLONE_THREAD needs CLONE_SIGHAND, CLONE_SIGHAND needs CLONE_VM
fn clone_flag_deps() {
    const CLONE_THREAD: u64 = 0x0001_0000;
    const SIGCHLD: u64 = 17;
    const EINVAL: i64 = -22;
    let thread = clone_try(CLONE_THREAD);
    let sighand = clone_try(CLONE_SIGHAND | SIGCHLD);
    crate::harness::verdict(
        b"CLONE_FLAG_DEPS",
        thread == EINVAL && sighand == EINVAL,
        if thread != EINVAL { thread } else { sighand },
    );
}

/// clone3 with a struct larger than any the kernel knows (Linux
/// copy_struct_from_user): a zero tail is accepted, a nonzero byte in it
/// is E2BIG, and a size over a page is E2BIG
fn test_clone3_big_struct() {
    const SIGCHLD: u64 = 17;
    // 13 words: 104 bytes, past every clone_args version
    let mut a = [0u64; 13];
    a[4] = SIGCHLD; // exit_signal
    // SAFETY: a fork; the kernel reads 104 bytes of `a`, or refuses the size
    let clone3 =
        |a: &[u64; 13], size| unsafe { syscall6(SYS_CLONE3, a.as_ptr() as u64, size, 0, 0, 0, 0) };
    let pid = clone3(&a, 104);
    if pid == 0 {
        sys_exit(0);
    }
    let mut st = 0i32;
    let zero_tail_ok = pid > 0 && sys_wait4(pid, Some(&mut st), 0, None) == pid;
    a[12] = 1;
    let tail = clone3(&a, 104);
    if tail == 0 {
        sys_exit(0);
    }
    let big = clone3(&a, 4097);
    if big == 0 {
        sys_exit(0);
    }
    if zero_tail_ok && tail == -7 && big == -7 {
        pass(b"CLONE3_BIG_STRUCT");
    } else {
        print(b"CLONE3_BIG_STRUCT:FAIL: zero tail ");
        print_num(pid);
        print(b" nonzero tail ");
        print_num(tail);
        print(b" over a page ");
        print_num(big);
        println(b"");
    }
}
