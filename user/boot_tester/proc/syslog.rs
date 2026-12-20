//! Kernel log control

use crate::harness::pass;
use crate::helpers::{print, print_num};
use hk_syscall::{
    SYSLOG_ACTION_CLOSE, SYSLOG_ACTION_CONSOLE_LEVEL, SYSLOG_ACTION_OPEN,
    SYSLOG_ACTION_SIZE_BUFFER, Span, sys_syslog,
};

pub fn run_tests() {
    test_syslog_open_close();
    test_syslog_size_buffer();
    test_syslog_console_level();
    test_syslog_invalid_type();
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
