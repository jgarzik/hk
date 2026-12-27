//! Kernel log control

use crate::harness::{R, check, pass, report_r};
use crate::helpers::{print, print_num};
use hk_syscall::{
    MAP_ANONYMOUS, MAP_PRIVATE, O_WRONLY, PROT_READ, PROT_WRITE, SYSLOG_ACTION_CLOSE,
    SYSLOG_ACTION_CONSOLE_LEVEL, SYSLOG_ACTION_OPEN, SYSLOG_ACTION_READ, SYSLOG_ACTION_READ_ALL,
    SYSLOG_ACTION_READ_CLEAR, SYSLOG_ACTION_SIZE_BUFFER, Span, sys_close, sys_mmap, sys_munmap,
    sys_open, sys_syslog, sys_write,
};

const EFAULT: i64 = -14;
const EINVAL: i64 = -22;

pub fn run_tests() {
    test_syslog_open_close();
    test_syslog_size_buffer();
    test_syslog_console_level();
    test_syslog_invalid_type();
    report_r(b"SYSLOG_READ_LEN", syslog_read_len());
    report_r(b"SYSLOG_LEN_IGNORED", syslog_len_ignored());
    report_r(b"SYSLOG_READ_CLEAR_FAULT", syslog_read_clear_fault());
}

/// A READ_CLEAR whose copy to the caller faults clears no record it
/// did not copy (Linux syslog_print_all: clear_seq is the record the
/// copy stopped at): the log is still there for READ_ALL
fn syslog_read_clear_fault() -> R {
    use crate::helpers::PAGE;
    // A record to read, whatever was cleared before
    let line = b"<6>hk syslog read-clear fault 4711\n";
    let fd = sys_open(c"/dev/kmsg", O_WRONLY, 0);
    let w = sys_write(fd as u64, line);
    sys_close(fd as u64);
    check(b"write", w == line.len() as i64, w)?;
    // 16 writable bytes, then a hole: no record fits before it
    let prot = PROT_READ | PROT_WRITE;
    let map = sys_mmap(0, 2 * PAGE, prot, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    check(b"mmap", map > 0, map)?;
    let map = map as u64;
    // SAFETY: the second page of the mapping just made, which nothing
    // refers to
    let r = unsafe { sys_munmap(map + PAGE, PAGE) };
    check(b"munmap", r == 0, r)?;
    let buf = core::ptr::with_exposed_provenance_mut::<u8>((map + PAGE - 16) as usize);
    // SAFETY: the kernel writes at most the 16 mapped bytes at `buf`
    // and faults at the hole after them
    let r = sys_syslog(SYSLOG_ACTION_READ_CLEAR, unsafe { Span::new(buf, 1 << 20) });
    check(b"read-clear into a hole", r == EFAULT, r)?;
    let mut all = [0u8; 4096];
    let n = sys_syslog(SYSLOG_ACTION_READ_ALL, &mut all[..]);
    // SAFETY: the first page, used only through `buf` above
    unsafe { sys_munmap(map, PAGE) };
    check(b"still readable", n > 0, n)
}

/// syslog(type, buf, len) with a buffer the kernel must refuse or not
/// touch
fn raw(type_: i32, buf: *mut u8, len: i32) -> i64 {
    // SAFETY: an address the kernel refuses (NULL, its own), or
    // `scratch`'s bytes with a length the kernel reads nothing into
    // (0) or rejects (negative)
    sys_syslog(type_, unsafe { Span::new(buf, len as usize) })
}

/// The three read actions (Linux do_syslog): a NULL buffer or a
/// negative length is EINVAL, then a zero length reads nothing (0)
/// whatever the address, then a range outside user space is EFAULT
/// (access_ok, before any record is read)
fn syslog_read_len() -> R {
    let mut scratch = [0u8; 16];
    let buf = scratch.as_mut_ptr();
    let null = core::ptr::null_mut();
    // A kernel address on both architectures
    let kernel = core::ptr::without_provenance_mut::<u8>(usize::MAX - 0xffff);
    for t in [
        SYSLOG_ACTION_READ,
        SYSLOG_ACTION_READ_ALL,
        SYSLOG_ACTION_READ_CLEAR,
    ] {
        let r = raw(t, buf, 0);
        check(b"zero length", r == 0, r)?;
        let r = raw(t, null, 0);
        check(b"NULL, zero length", r == EINVAL, r)?;
        let r = raw(t, null, 16);
        check(b"NULL", r == EINVAL, r)?;
        let r = raw(t, buf, -1);
        check(b"negative length", r == EINVAL, r)?;
        let r = raw(t, kernel, 0);
        check(b"kernel address, zero length", r == 0, r)?;
        let r = raw(t, kernel, 16);
        check(b"kernel address", r == EFAULT, r)?;
    }
    Ok(())
}

/// Actions that take no buffer ignore the length, a negative one too
/// (Linux do_syslog checks it in the read and level actions only)
fn syslog_len_ignored() -> R {
    let null = core::ptr::null_mut();
    let r = raw(SYSLOG_ACTION_CLOSE, null, -1);
    check(b"close", r == 0, r)?;
    let r = raw(SYSLOG_ACTION_OPEN, null, -1);
    check(b"open", r == 0, r)?;
    let r = raw(SYSLOG_ACTION_SIZE_BUFFER, null, -1);
    check(b"size", r > 0, r)?;
    let r = raw(SYSLOG_ACTION_CONSOLE_LEVEL, null, -1);
    check(b"level", r == EINVAL, r)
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
