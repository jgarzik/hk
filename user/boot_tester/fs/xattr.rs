//! Extended attributes (xattr) tests
//!
//! Tests:
//! - Test setxattr and getxattr basic functionality
//! - Test getxattr on non-existent attr returns ENODATA
//! - Test setxattr with XATTR_CREATE flag
//! - Test setxattr with XATTR_REPLACE flag
//! - Test fsetxattr and fgetxattr (fd-based operations)
//! - Test fgetxattr with bad fd returns EBADF
//! - Test listxattr returns list of attributes
//! - Test listxattr with size=0 returns needed size
//! - Test removexattr removes attribute
//! - Test removexattr on non-existent attr returns ENODATA
//! - Test xattr on directories
//! - Test getxattr with buffer too small returns ERANGE
//! - XATTR_SPACE: user.* attributes draw on a per-file-system space
//!   (tmpfs: its inode limit times 1 KB) and are ENOSPC past it;
//!   removing them gives it back (Linux shmem_xattr_handler_set)
//! - XATTR_NAME_BYTES: a name that is not UTF-8 round-trips
//! - XATTR_NAME_RANGE: empty and 256-byte names are ERANGE, unterminated
//!   too; a shorter unterminated one running off the map is EFAULT
//! - XATTR_BUF_AFTER: getxattr/listxattr check the buffer last

use crate::harness::{fail_num, pass};
use crate::helpers::{print, print_num, println};
use hk_syscall::{
    O_CREAT, O_RDWR, XATTR_CREATE, XATTR_REPLACE, sys_close, sys_fgetxattr, sys_fsetxattr,
    sys_getxattr, sys_listxattr, sys_mkdir, sys_open, sys_removexattr, sys_setxattr,
};

// Error codes
const ENODATA: i64 = -61;
const EEXIST: i64 = -17;
const ERANGE: i64 = -34;
const EBADF: i64 = -9;

/// Run all xattr tests
pub fn run_tests() {
    // Create /tmp directory for test files (ignore error if exists)
    let _ = sys_mkdir(b"/tmp\0".as_ptr(), 0o755);

    test_setxattr_getxattr();
    test_getxattr_enodata();
    test_setxattr_create_flag();
    test_setxattr_replace_flag();
    test_fsetxattr_fgetxattr();
    test_fgetxattr_ebadf();
    test_listxattr();
    test_listxattr_size_query();
    test_removexattr();
    test_removexattr_enodata();
    test_xattr_on_directory();
    test_getxattr_erange();
    test_xattr_size_limits();
    test_xattr_space();
    test_xattr_name_bytes();
    test_xattr_name_range();
    test_xattr_buf_after();
}

/// getxattr/listxattr copy out after the file system's answer: a
/// missing name into a bad buffer is ENODATA, an empty list into one
/// is 0 (Linux do_getxattr, listxattr: no access_ok first)
fn test_xattr_buf_after() {
    let mut t = crate::harness::T::new(b"XATTR_BUF_AFTER");
    let path = b"/tmp/xattr_buf\0";
    let fd = sys_open(path.as_ptr(), O_RDWR | O_CREAT, 0o644);
    t.ok(b"open", fd >= 0, fd);
    let bad = (usize::MAX & !0xfff) as *mut u8;
    let r = sys_getxattr(path.as_ptr(), b"user.none\0".as_ptr(), bad, 64);
    t.eq(b"get", r, ENODATA);
    t.eq(b"list", sys_listxattr(path.as_ptr(), bad, 64), 0);
    if fd >= 0 {
        sys_close(fd as u64);
    }
    hk_syscall::sys_unlink(path.as_ptr());
    t.done();
}

/// A name with bytes that are not UTF-8 is a name like any other: set,
/// get, listed raw, removed (Linux import_xattr_name takes any bytes)
fn test_xattr_name_bytes() {
    let mut t = crate::harness::T::new(b"XATTR_NAME_BYTES");
    let path = b"/tmp/xattr_bytes\0";
    let name = b"user.\xff\xfe\x80\0";
    let fd = sys_open(path.as_ptr(), O_RDWR | O_CREAT, 0o644);
    t.ok(b"open", fd >= 0, fd);
    let r = sys_setxattr(path.as_ptr(), name.as_ptr(), b"v1".as_ptr(), 2, 0);
    t.eq(b"set", r, 0);
    let mut buf = [0u8; 64];
    let r = sys_getxattr(path.as_ptr(), name.as_ptr(), buf.as_mut_ptr(), buf.len());
    t.ok(b"get", r == 2 && &buf[..2] == b"v1", r);
    let r = sys_listxattr(path.as_ptr(), buf.as_mut_ptr(), buf.len());
    let listed = r > 0
        && buf[..r as usize]
            .split(|&c| c == 0)
            .any(|n| n == &name[..8]);
    t.ok(b"list", listed, r);
    t.eq(b"remove", sys_removexattr(path.as_ptr(), name.as_ptr()), 0);
    let r = sys_getxattr(path.as_ptr(), name.as_ptr(), buf.as_mut_ptr(), buf.len());
    t.eq(b"gone", r, ENODATA);
    if fd >= 0 {
        sys_close(fd as u64);
    }
    hk_syscall::sys_unlink(path.as_ptr());
    t.done();
}

/// Names of XATTR_NAME_MAX + 1 bytes (with or without a NUL after) and
/// empty names are ERANGE, even when unterminated at a page's end; a
/// shorter unterminated one that runs off mapped memory is EFAULT
/// (Linux import_xattr_name)
fn test_xattr_name_range() {
    const EFAULT: i64 = -14;
    let mut t = crate::harness::T::new(b"XATTR_NAME_RANGE");
    let path = b"/tmp/xattr_range\0";
    let fd = sys_open(path.as_ptr(), O_RDWR | O_CREAT, 0o644);
    t.ok(b"open", fd >= 0, fd);
    // Two pages, the second unmapped: names end at the first's end
    let m = hk_syscall::sys_mmap(0, 8192, 3, 0x22, -1, 0);
    t.ok(b"mmap", m > 0, m);
    if m > 0 {
        let base = m as usize;
        hk_syscall::sys_munmap(base as u64 + 4096, 4096);
        // SAFETY: the first page is mapped read-write and only this
        // function uses it
        let page = unsafe { core::slice::from_raw_parts_mut(base as *mut u8, 4096) };
        page.fill(b'a');
        page[..5].copy_from_slice(b"user.");
        let set = |p: *const u8| sys_setxattr(path.as_ptr(), p, b"v".as_ptr(), 1, 0);
        // 256 bytes and a NUL
        page[256] = 0;
        t.eq(b"256+nul", set(page.as_ptr()), ERANGE);
        // 255 bytes and a NUL: the longest name
        page[255] = 0;
        t.eq(b"255", set(page.as_ptr()), 0);
        t.eq(b"empty", set(b"\0".as_ptr()), ERANGE);
        // 256 unterminated bytes up to the unmapped page
        page[4096 - 256..4096 - 251].copy_from_slice(b"user.");
        t.eq(b"256 at end", set(page[4096 - 256..].as_ptr()), ERANGE);
        // 100 unterminated bytes up to the unmapped page
        page[4096 - 100..4096 - 95].copy_from_slice(b"user.");
        t.eq(b"100 at end", set(page[4096 - 100..].as_ptr()), EFAULT);
        hk_syscall::sys_munmap(base as u64, 4096);
    }
    if fd >= 0 {
        sys_close(fd as u64);
    }
    hk_syscall::sys_unlink(path.as_ptr());
    t.done();
}

fn test_xattr_space() {
    const ENOSPC: i64 = -28;
    const VAL: usize = 65536;
    // 64 * 64 KB is past the 1 MB of 1024 inodes
    const MAX: usize = 64;
    let dir = b"/tmp/xattr_fs\0";
    let path = b"/tmp/xattr_fs/space\0";
    // A mount of its own: the default limit grows with RAM
    sys_mkdir(dir.as_ptr(), 0o755);
    let mounted = hk_syscall::sys_mount(
        b"tmpfs\0".as_ptr(),
        dir.as_ptr(),
        b"tmpfs\0".as_ptr(),
        0,
        b"nr_inodes=1024\0".as_ptr() as u64,
    );
    let fd = sys_open(path.as_ptr(), O_RDWR | O_CREAT, 0o644) as i32;
    let val = hk_syscall::sys_mmap(0, VAL as u64, 3, 0x22, -1, 0);
    let set_name = |name: &mut [u8; 12], i: usize| {
        for (k, d) in [1000, 100, 10, 1].iter().enumerate() {
            name[7 + k] = b'0' + (i / d % 10) as u8;
        }
    };
    let mut name = *b"user.sp0000\0";
    let (mut made, mut last) = (0, 0);
    while made < MAX && mounted == 0 && fd >= 0 && val > 0 {
        set_name(&mut name, made);
        last = sys_fsetxattr(fd, name.as_ptr(), val as *const u8, VAL, 0);
        if last != 0 {
            break;
        }
        made += 1;
    }
    for i in 0..made {
        set_name(&mut name, i);
        hk_syscall::sys_fremovexattr(fd, name.as_ptr());
    }
    set_name(&mut name, 0);
    let again = sys_fsetxattr(fd, name.as_ptr(), val as *const u8, VAL, 0);
    hk_syscall::sys_fremovexattr(fd, name.as_ptr());
    if val > 0 {
        hk_syscall::sys_munmap(val as u64, VAL as u64);
    }
    sys_close(fd as u64);
    if mounted == 0 {
        hk_syscall::sys_umount2(dir.as_ptr(), 0);
    }
    hk_syscall::sys_rmdir(dir.as_ptr());
    crate::harness::verdict(
        b"XATTR_SPACE",
        made > 0 && last == ENOSPC && again == 0,
        last * 10_000 + made as i64,
    );
}

/// A getxattr buffer past XATTR_SIZE_MAX is clamped, not refused; a
/// setxattr value past it is E2BIG (Linux do_getxattr, setxattr_copy)
fn test_xattr_size_limits() {
    const E2BIG: i64 = -7;
    const BIG: usize = 100_000;
    let path = b"/tmp/xattr_size\0";
    let name = b"user.s\0";
    let fd = sys_open(path.as_ptr(), O_RDWR | O_CREAT, 0o644);
    let buf = hk_syscall::sys_mmap(0, BIG as u64, 3, 0x22, -1, 0);
    let step = if fd < 0 || buf < 0 {
        1
    } else if sys_setxattr(path.as_ptr(), name.as_ptr(), b"abcd".as_ptr(), 4, 0) != 0 {
        2
    } else if sys_getxattr(path.as_ptr(), name.as_ptr(), buf as *mut u8, BIG) != 4 {
        3
    } else if sys_setxattr(path.as_ptr(), name.as_ptr(), buf as *const u8, 70_000, 0) != E2BIG {
        4
    } else {
        0
    };
    if fd >= 0 {
        sys_close(fd as u64);
    }
    if buf >= 0 {
        hk_syscall::sys_munmap(buf as u64, BIG as u64);
    }
    print(b"XATTR_SIZE_LIMITS");
    if step == 0 {
        println(b":OK");
    } else {
        fail_num(b":FAIL step ", step);
    }
}

/// Test basic setxattr and getxattr
fn test_setxattr_getxattr() {
    let path = b"/tmp/xattr_test_file\0";
    let attr_name = b"user.test\0";
    let attr_value = b"hello world";

    // Create test file
    let fd = sys_open(path.as_ptr(), O_RDWR | O_CREAT, 0o644);
    if fd < 0 {
        print(b"SETXATTR_GETXATTR:FAIL: open returned ");
        print_num(fd);
        return;
    }
    sys_close(fd as u64);

    // Set attribute
    let ret = sys_setxattr(
        path.as_ptr(),
        attr_name.as_ptr(),
        attr_value.as_ptr(),
        attr_value.len(),
        0,
    );
    if ret != 0 {
        print(b"SETXATTR_GETXATTR:FAIL: setxattr returned ");
        print_num(ret);
        return;
    }

    // Get attribute
    let mut buf = [0u8; 64];
    let ret = sys_getxattr(
        path.as_ptr(),
        attr_name.as_ptr(),
        buf.as_mut_ptr(),
        buf.len(),
    );
    if ret < 0 {
        print(b"SETXATTR_GETXATTR:FAIL: getxattr returned ");
        print_num(ret);
        return;
    }

    // Verify value
    if ret as usize == attr_value.len() && &buf[..attr_value.len()] == attr_value {
        pass(b"SETXATTR_GETXATTR");
    } else {
        print(b"SETXATTR_GETXATTR:FAIL: value mismatch, got len ");
        print_num(ret);
    }
}

/// Test getxattr on non-existent attribute returns ENODATA
fn test_getxattr_enodata() {
    let path = b"/tmp/xattr_test_file\0";
    let attr_name = b"user.nonexistent\0";

    let mut buf = [0u8; 64];
    let ret = sys_getxattr(
        path.as_ptr(),
        attr_name.as_ptr(),
        buf.as_mut_ptr(),
        buf.len(),
    );

    if ret == ENODATA {
        pass(b"GETXATTR_ENODATA");
    } else {
        print(b"GETXATTR_ENODATA:FAIL: expected -61, got ");
        print_num(ret);
    }
}

/// Test setxattr with XATTR_CREATE flag (fails if attr exists)
fn test_setxattr_create_flag() {
    let path = b"/tmp/xattr_create_test\0";
    let attr_name = b"user.create_test\0";
    let attr_value = b"value1";

    // Create test file
    let fd = sys_open(path.as_ptr(), O_RDWR | O_CREAT, 0o644);
    if fd < 0 {
        print(b"SETXATTR_CREATE:FAIL: open returned ");
        print_num(fd);
        return;
    }
    sys_close(fd as u64);

    // First set should succeed with XATTR_CREATE
    let ret = sys_setxattr(
        path.as_ptr(),
        attr_name.as_ptr(),
        attr_value.as_ptr(),
        attr_value.len(),
        XATTR_CREATE,
    );
    if ret != 0 {
        print(b"SETXATTR_CREATE:FAIL: first set returned ");
        print_num(ret);
        return;
    }

    // Second set with XATTR_CREATE should fail with EEXIST
    let ret = sys_setxattr(
        path.as_ptr(),
        attr_name.as_ptr(),
        attr_value.as_ptr(),
        attr_value.len(),
        XATTR_CREATE,
    );
    if ret == EEXIST {
        pass(b"SETXATTR_CREATE");
    } else {
        print(b"SETXATTR_CREATE:FAIL: expected -17, got ");
        print_num(ret);
    }
}

/// Test setxattr with XATTR_REPLACE flag (fails if attr doesn't exist)
fn test_setxattr_replace_flag() {
    let path = b"/tmp/xattr_replace_test\0";
    let attr_name = b"user.replace_test\0";
    let attr_value = b"value1";

    // Create test file
    let fd = sys_open(path.as_ptr(), O_RDWR | O_CREAT, 0o644);
    if fd < 0 {
        print(b"SETXATTR_REPLACE:FAIL: open returned ");
        print_num(fd);
        return;
    }
    sys_close(fd as u64);

    // First set with XATTR_REPLACE should fail with ENODATA (attr doesn't exist)
    let ret = sys_setxattr(
        path.as_ptr(),
        attr_name.as_ptr(),
        attr_value.as_ptr(),
        attr_value.len(),
        XATTR_REPLACE,
    );
    if ret == ENODATA {
        pass(b"SETXATTR_REPLACE");
    } else {
        print(b"SETXATTR_REPLACE:FAIL: expected -61, got ");
        print_num(ret);
    }
}

/// Test fsetxattr and fgetxattr (fd-based operations)
fn test_fsetxattr_fgetxattr() {
    let path = b"/tmp/fxattr_test\0";
    let attr_name = b"user.ftest\0";
    let attr_value = b"fd-based value";

    // Open test file
    let fd = sys_open(path.as_ptr(), O_RDWR | O_CREAT, 0o644);
    if fd < 0 {
        print(b"FSETXATTR_FGETXATTR:FAIL: open returned ");
        print_num(fd);
        return;
    }

    // Set attribute via fd
    let ret = sys_fsetxattr(
        fd as i32,
        attr_name.as_ptr(),
        attr_value.as_ptr(),
        attr_value.len(),
        0,
    );
    if ret != 0 {
        print(b"FSETXATTR_FGETXATTR:FAIL: fsetxattr returned ");
        print_num(ret);
        sys_close(fd as u64);
        return;
    }

    // Get attribute via fd
    let mut buf = [0u8; 64];
    let ret = sys_fgetxattr(fd as i32, attr_name.as_ptr(), buf.as_mut_ptr(), buf.len());
    if ret < 0 {
        print(b"FSETXATTR_FGETXATTR:FAIL: fgetxattr returned ");
        print_num(ret);
        sys_close(fd as u64);
        return;
    }

    sys_close(fd as u64);

    // Verify value
    if ret as usize == attr_value.len() && &buf[..attr_value.len()] == attr_value {
        pass(b"FSETXATTR_FGETXATTR");
    } else {
        print(b"FSETXATTR_FGETXATTR:FAIL: value mismatch, got len ");
        print_num(ret);
    }
}

/// Test fgetxattr with bad fd returns EBADF
fn test_fgetxattr_ebadf() {
    let attr_name = b"user.test\0";
    let mut buf = [0u8; 64];

    let ret = sys_fgetxattr(9999, attr_name.as_ptr(), buf.as_mut_ptr(), buf.len());
    if ret == EBADF {
        pass(b"FGETXATTR_EBADF");
    } else {
        print(b"FGETXATTR_EBADF:FAIL: expected -9, got ");
        print_num(ret);
    }
}

/// Test listxattr returns list of attributes
fn test_listxattr() {
    let path = b"/tmp/listxattr_test\0";
    let attr1_name = b"user.attr1\0";
    let attr2_name = b"user.attr2\0";
    let attr_value = b"value";

    // Create test file
    let fd = sys_open(path.as_ptr(), O_RDWR | O_CREAT, 0o644);
    if fd < 0 {
        print(b"LISTXATTR:FAIL: open returned ");
        print_num(fd);
        return;
    }
    sys_close(fd as u64);

    // Set two attributes
    sys_setxattr(
        path.as_ptr(),
        attr1_name.as_ptr(),
        attr_value.as_ptr(),
        attr_value.len(),
        0,
    );
    sys_setxattr(
        path.as_ptr(),
        attr2_name.as_ptr(),
        attr_value.as_ptr(),
        attr_value.len(),
        0,
    );

    // List attributes
    let mut buf = [0u8; 256];
    let ret = sys_listxattr(path.as_ptr(), buf.as_mut_ptr(), buf.len());
    if ret < 0 {
        print(b"LISTXATTR:FAIL: listxattr returned ");
        print_num(ret);
        return;
    }

    // Should have at least 2 null-terminated strings totaling at least 22 bytes
    // "user.attr1\0user.attr2\0"
    if ret >= 22 {
        pass(b"LISTXATTR");
    } else {
        print(b"LISTXATTR:FAIL: expected >= 22, got ");
        print_num(ret);
    }
}

/// Test listxattr with size=0 returns needed size
fn test_listxattr_size_query() {
    let path = b"/tmp/listxattr_test\0";

    // Query size (size=0, null buffer)
    let ret = sys_listxattr(path.as_ptr(), core::ptr::null_mut(), 0);
    if ret < 0 {
        print(b"LISTXATTR_SIZE_QUERY:FAIL: listxattr returned ");
        print_num(ret);
        return;
    }

    // Should return positive size indicating the list length
    if ret >= 22 {
        pass(b"LISTXATTR_SIZE_QUERY");
    } else {
        print(b"LISTXATTR_SIZE_QUERY:FAIL: expected >= 22, got ");
        print_num(ret);
    }
}

/// Test removexattr removes attribute
fn test_removexattr() {
    let path = b"/tmp/removexattr_test\0";
    let attr_name = b"user.removeme\0";
    let attr_value = b"value";

    // Create test file
    let fd = sys_open(path.as_ptr(), O_RDWR | O_CREAT, 0o644);
    if fd < 0 {
        print(b"REMOVEXATTR:FAIL: open returned ");
        print_num(fd);
        return;
    }
    sys_close(fd as u64);

    // Set attribute
    sys_setxattr(
        path.as_ptr(),
        attr_name.as_ptr(),
        attr_value.as_ptr(),
        attr_value.len(),
        0,
    );

    // Remove attribute
    let ret = sys_removexattr(path.as_ptr(), attr_name.as_ptr());
    if ret != 0 {
        print(b"REMOVEXATTR:FAIL: removexattr returned ");
        print_num(ret);
        return;
    }

    // Verify it's gone (getxattr should return ENODATA)
    let mut buf = [0u8; 64];
    let ret = sys_getxattr(
        path.as_ptr(),
        attr_name.as_ptr(),
        buf.as_mut_ptr(),
        buf.len(),
    );
    if ret == ENODATA {
        pass(b"REMOVEXATTR");
    } else {
        print(b"REMOVEXATTR:FAIL: getxattr after remove returned ");
        print_num(ret);
    }
}

/// Test removexattr on non-existent attribute returns ENODATA
fn test_removexattr_enodata() {
    let path = b"/tmp/removexattr_test\0";
    let attr_name = b"user.nonexistent\0";

    let ret = sys_removexattr(path.as_ptr(), attr_name.as_ptr());
    if ret == ENODATA {
        pass(b"REMOVEXATTR_ENODATA");
    } else {
        print(b"REMOVEXATTR_ENODATA:FAIL: expected -61, got ");
        print_num(ret);
    }
}

/// Test xattr on directories
fn test_xattr_on_directory() {
    let path = b"/tmp/xattr_dir\0";
    let attr_name = b"user.dirattr\0";
    let attr_value = b"directory xattr";

    // Create test directory
    let ret = sys_mkdir(path.as_ptr(), 0o755);
    if ret != 0 && ret != -17 {
        // -17 = EEXIST, ok if already exists
        print(b"XATTR_DIR:FAIL: mkdir returned ");
        print_num(ret);
        return;
    }

    // Set attribute on directory
    let ret = sys_setxattr(
        path.as_ptr(),
        attr_name.as_ptr(),
        attr_value.as_ptr(),
        attr_value.len(),
        0,
    );
    if ret != 0 {
        print(b"XATTR_DIR:FAIL: setxattr returned ");
        print_num(ret);
        return;
    }

    // Get attribute from directory
    let mut buf = [0u8; 64];
    let ret = sys_getxattr(
        path.as_ptr(),
        attr_name.as_ptr(),
        buf.as_mut_ptr(),
        buf.len(),
    );
    if ret < 0 {
        print(b"XATTR_DIR:FAIL: getxattr returned ");
        print_num(ret);
        return;
    }

    if ret as usize == attr_value.len() && &buf[..attr_value.len()] == attr_value {
        pass(b"XATTR_DIR");
    } else {
        print(b"XATTR_DIR:FAIL: value mismatch, got len ");
        print_num(ret);
    }
}

/// Test getxattr with buffer too small returns ERANGE
fn test_getxattr_erange() {
    let path = b"/tmp/xattr_test_file\0";
    let attr_name = b"user.test\0";

    // Get attribute with tiny buffer (smaller than value "hello world")
    let mut buf = [0u8; 3]; // Too small
    let ret = sys_getxattr(
        path.as_ptr(),
        attr_name.as_ptr(),
        buf.as_mut_ptr(),
        buf.len(),
    );

    if ret == ERANGE {
        pass(b"GETXATTR_ERANGE");
    } else {
        print(b"GETXATTR_ERANGE:FAIL: expected -34, got ");
        print_num(ret);
    }
}
