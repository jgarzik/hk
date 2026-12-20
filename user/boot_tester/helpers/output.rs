use core::panic::PanicInfo;
use core::sync::atomic::{AtomicU32, Ordering};

use hk_syscall::sys_write;

pub const STDOUT: u64 = 1;
static FAIL_COUNT: AtomicU32 = AtomicU32::new(0);
/// Number of printed chunks containing "FAIL" in this process
pub fn fail_count() -> u32 {
    FAIL_COUNT.load(Ordering::Relaxed)
}

/// Count failures reported by a child process
pub fn add_fails(n: u32) {
    FAIL_COUNT.store(FAIL_COUNT.load(Ordering::Relaxed) + n, Ordering::Relaxed);
}

/// Print a skip verdict: `NAME:SKIP (reason)`
pub fn skip(name: &[u8], reason: &[u8]) {
    print(name);
    print(b":SKIP (");
    print(reason);
    println(b")");
}

/// Print a byte slice to stdout
pub fn print(s: &[u8]) {
    if s.windows(4).any(|w| w == b"FAIL") {
        // load+store, not fetch_add: RMW atomics on aarch64 need libc's getauxval
        FAIL_COUNT.store(FAIL_COUNT.load(Ordering::Relaxed) + 1, Ordering::Relaxed);
    }
    sys_write(STDOUT, s);
}

/// Print a byte slice followed by newline
pub fn println(s: &[u8]) {
    print(s);
    print(b"\n");
}

/// Say where a panic was: as a failure, since the tests that would have
/// followed in the process print nothing
pub fn print_panic(info: &PanicInfo<'_>) {
    print(b"PANIC:FAIL at ");
    if let Some(l) = info.location() {
        print(l.file().as_bytes());
        print(b":");
        print_num(i64::from(l.line()));
    }
    println(b"");
}

/// Print a number in decimal
pub fn print_num(n: i64) {
    if n < 0 {
        print(b"-");
        print_num(-n);
        return;
    }
    if n >= 10 {
        print_num(n / 10);
    }
    let digit = b'0' + (n % 10) as u8;
    sys_write(STDOUT, &digit);
}

/// Print a NUL-terminated C string (stops at first NUL byte)
pub fn print_cstr(s: &[u8]) {
    let len = s.iter().position(|&b| b == 0).unwrap_or(s.len());
    sys_write(STDOUT, &s[..len]);
}
