//! clone3, personality, and syslog syscall tests
//!
//! Tests:
//! - Test: personality() - query and set execution domain
//! - Test: syslog() - kernel logging operations
//! - Test: clone3() - modern extensible clone (basic validation only)
//! - Test: clone3() - a struct larger than the kernel's: zero tail ok, else E2BIG
//! - CLONE_FLAG_DEPS: clone(CLONE_THREAD) without CLONE_SIGHAND and
//!   clone(CLONE_SIGHAND) without CLONE_VM are EINVAL (Linux
//!   copy_process: a thread group shares its handlers, handlers are
//!   shared only with the memory)

use crate::harness::pass;
use crate::helpers::{print, print_num, println};
use hk_syscall::{
    CLONE_SIGHAND, PER_LINUX, PERSONALITY_QUERY, SYSLOG_ACTION_CLOSE, SYSLOG_ACTION_CONSOLE_LEVEL,
    SYSLOG_ACTION_OPEN, SYSLOG_ACTION_SIZE_BUFFER, Span, sys_clone, sys_exit, sys_personality,
    sys_syslog, sys_wait4,
};
use hk_syscall::{SYS_CLONE3, syscall6};

/// Run all clone3/personality/syslog tests
pub fn run_tests() {
    test_personality_query();
    test_personality_set();
    test_syslog_open_close();
    test_syslog_size_buffer();
    test_syslog_console_level();
    test_syslog_invalid_type();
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

/// Test: personality() - query current personality
fn test_personality_query() {
    // Query without changing - should return current (default = 0 = PER_LINUX)
    let ret = sys_personality(PERSONALITY_QUERY);

    if ret >= 0 {
        pass(b"PERSONALITY_QUERY");
    } else {
        print(b"PERSONALITY_QUERY:FAIL: returned ");
        print_num(ret);
    }
}

/// Test: personality() - set and verify personality
fn test_personality_set() {
    // First query current
    let old = sys_personality(PERSONALITY_QUERY);
    if old < 0 {
        print(b"PERSONALITY_SET:FAIL: query returned ");
        print_num(old);
        return;
    }

    // Set to PER_LINUX (0) - should return old value
    let ret = sys_personality(PER_LINUX);
    if ret < 0 {
        print(b"PERSONALITY_SET:FAIL: set returned ");
        print_num(ret);
        return;
    }

    // Verify it's set
    let new = sys_personality(PERSONALITY_QUERY);
    if new == i64::from(PER_LINUX) {
        pass(b"PERSONALITY_SET");
    } else {
        print(b"PERSONALITY_SET:FAIL: new personality is ");
        print_num(new);
    }
}

/// Test: syslog() - open and close (no-ops, but should succeed)
fn test_syslog_open_close() {
    // Open
    let ret = sys_syslog(SYSLOG_ACTION_OPEN, None::<&mut [u8]>);
    if ret != 0 {
        print(b"SYSLOG_OPEN:FAIL: returned ");
        print_num(ret);
        return;
    }

    // Close
    let ret = sys_syslog(SYSLOG_ACTION_CLOSE, None::<&mut [u8]>);
    if ret != 0 {
        print(b"SYSLOG_CLOSE:FAIL: returned ");
        print_num(ret);
        return;
    }

    pass(b"SYSLOG_OPEN_CLOSE");
}

/// Test: syslog() - get log buffer size
fn test_syslog_size_buffer() {
    let ret = sys_syslog(SYSLOG_ACTION_SIZE_BUFFER, None::<&mut [u8]>);
    if ret >= 0 {
        pass(b"SYSLOG_SIZE_BUFFER");
    } else {
        print(b"SYSLOG_SIZE_BUFFER:FAIL: returned ");
        print_num(ret);
    }
}

/// Test: syslog() - set console log level
fn test_syslog_console_level() {
    // Set level to 4 (warning)
    // SAFETY: the length is the level; no buffer is used
    let ret = sys_syslog(SYSLOG_ACTION_CONSOLE_LEVEL, unsafe {
        Span::new(core::ptr::null_mut(), 4)
    });
    if ret >= 0 {
        pass(b"SYSLOG_CONSOLE_LEVEL");
    } else {
        print(b"SYSLOG_CONSOLE_LEVEL:FAIL: returned ");
        print_num(ret);
    }
}

/// Test: syslog() - invalid type returns EINVAL
fn test_syslog_invalid_type() {
    let ret = sys_syslog(99, None::<&mut [u8]>);
    if ret == -22 {
        // EINVAL
        pass(b"SYSLOG_EINVAL");
    } else {
        print(b"SYSLOG_EINVAL:FAIL: expected -22 (EINVAL), got ");
        print_num(ret);
    }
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
