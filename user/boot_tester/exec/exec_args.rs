//! execve's argument and environment limits (Linux
//! do_execveat_common, bprm_stack_limits, copy_strings): any number of
//! strings up to MAX_ARG_STRINGS, each at most MAX_ARG_STRLEN (32
//! pages, NUL included), all of them within a quarter of RLIMIT_STACK
//! (at most 6 MB, at least 32 pages) less the pointers; past that
//! E2BIG
//!
//! EXEC_ARGS_MANY: 2000 arguments all reach the program
//! EXEC_ARGS_100K: one 100 KiB argument reaches the program
//! EXEC_ARGS_STRLEN_MAX / _OVER: an argument of MAX_ARG_STRLEN - 1 bytes runs, one
//! byte more is E2BIG
//! EXEC_ARGS_RLIMIT_FITS / _OVER: with RLIMIT_STACK at 1 MiB (a 256 KiB limit), two
//! 100 KiB arguments run and three are E2BIG
//! EXEC_ARGC0_NULL / _EMPTY: argv NULL or {NULL} starts the program
//! with argc 1 and argv[0] "" (Linux 5.18+), not argc 0

use crate::harness::fail_num;
use crate::helpers::{print, println};
use core::ffi::{CStr, c_char};
use core::ptr;
use hk_syscall::{
    Anon, RLIMIT_STACK, RLimit, SYS_EXECVE, sys_exit, sys_fork, sys_setrlimit, sys_wait4, syscall6,
};

const E2BIG: i64 = 7;
const MAX_ARG_STRLEN: usize = 32 * 4096;
const BUSYBOX: &CStr = c"/bin/busybox";
const MANY: usize = 2000;

/// An argv of up to `MANY` strings
///
/// # Invariants
/// `ptrs[..n]` are strings that live as long as the program, the rest NULL.
struct Argv {
    ptrs: [*const c_char; MANY + 1],
    n: usize,
}

impl Argv {
    fn new() -> Self {
        Self {
            ptrs: [ptr::null(); MANY + 1],
            n: 0,
        }
    }

    fn push(&mut self, s: &'static CStr) {
        assert!(self.n < MANY);
        self.ptrs[self.n] = s.as_ptr();
        self.n += 1;
    }
}

pub fn run_tests() {
    argc0(b"EXEC_ARGC0_NULL", false);
    argc0(b"EXEC_ARGC0_EMPTY", true);
    // sh -c SCRIPT $0 ARGS...: $# counts ARGS
    case(b"EXEC_ARGS_MANY", 0, |argv| {
        for s in [c"sh", c"-c", c"[ $# -eq 1996 ]"] {
            argv.push(s);
        }
        for _ in 3..MANY {
            argv.push(c"x");
        }
    });
    case(b"EXEC_ARGS_100K", 0, |argv| {
        for s in [c"sh", c"-c", c"[ ${#1} -eq 102400 ]", c"sh"] {
            argv.push(s);
        }
        argv.push(big(100 * 1024));
    });
    case(b"EXEC_ARGS_STRLEN_MAX", 0, |argv| {
        argv.push(c"true");
        argv.push(big(MAX_ARG_STRLEN - 1));
    });
    case(b"EXEC_ARGS_STRLEN_OVER", E2BIG, |argv| {
        argv.push(c"true");
        argv.push(big(MAX_ARG_STRLEN));
    });
    let rl = || {
        let r = RLimit {
            rlim_cur: 1 << 20,
            rlim_max: u64::MAX,
        };
        sys_setrlimit(RLIMIT_STACK, &r);
    };
    case_rl(b"EXEC_ARGS_RLIMIT_FITS", 0, rl, |argv| hundreds(argv, 2));
    case_rl(b"EXEC_ARGS_RLIMIT_OVER", E2BIG, rl, |argv| {
        hundreds(argv, 3)
    });
}

/// `true` with `n` arguments of 100 KiB
fn hundreds(argv: &mut Argv, n: usize) {
    argv.push(c"true");
    let b = big(100 * 1024);
    for _ in 0..n {
        argv.push(b);
    }
}

/// A string of `len` bytes
fn big(len: usize) -> &'static CStr {
    let b = Anon::new(len + 1).expect("mmap").leak();
    b[..len].fill(b'a');
    CStr::from_bytes_with_nul(b).expect("one NUL")
}

/// execve with an empty environment and `argv` as it is: NULL, or more
/// strings than `sys_execve` takes
fn exec(path: &CStr, argv: Option<&Argv>) -> i64 {
    let envp = [ptr::null::<u8>()];
    let argv = argv.map_or(0, |a| a.ptrs.as_ptr() as u64);
    let (path, envp) = (path.as_ptr() as u64, envp.as_ptr() as u64);
    // SAFETY: execve reads its arguments only: a string and, NULL-terminated,
    // an `Argv` (or NULL) and an empty environment
    unsafe { syscall6(SYS_EXECVE, path, argv, envp, 0, 0, 0) }
}

/// Exec boot_tester2 with no arguments (a NULL `argv`, or an empty
/// array if `array`): it exits 123 when it got argc 1, 7 for argc 0
fn argc0(name: &[u8], array: bool) {
    let pid = sys_fork();
    if pid == 0 {
        let empty = Argv::new();
        let r = exec(c"/bin/boot_tester2", array.then_some(&empty));
        sys_exit((-r) as u64 & 0xff);
    }
    let mut st = 0i32;
    sys_wait4(pid, Some(&mut st), 0, None);
    print(name);
    if st & 0x7f == 0 && (st >> 8) & 0xff == 123 {
        println(b":OK");
    } else {
        fail_num(b":FAIL wstatus=", i64::from(st));
    }
}

fn case(name: &[u8], want: i64, build: fn(&mut Argv)) {
    case_rl(name, want, || {}, build);
}

/// In a child: `setup`, then exec busybox with the argv `build` makes;
/// the child's exit code must be `want` (0: the program's success, else
/// the errno execve returned)
fn case_rl(name: &[u8], want: i64, setup: fn(), build: fn(&mut Argv)) {
    let pid = sys_fork();
    if pid == 0 {
        setup();
        let mut argv = Argv::new();
        build(&mut argv);
        let r = exec(BUSYBOX, Some(&argv));
        sys_exit((-r) as u64 & 0xff);
    }
    let mut st = 0i32;
    sys_wait4(pid, Some(&mut st), 0, None);
    print(name);
    if st & 0x7f == 0 && i64::from((st >> 8) & 0xff) == want {
        println(b":OK");
    } else {
        fail_num(b":FAIL wstatus=", i64::from(st));
    }
}
