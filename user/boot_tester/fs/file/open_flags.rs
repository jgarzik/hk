//! What an open file's flags say (Linux build_open_how,
//! build_open_flags, do_dentry_open, fcntl F_GETFL, fs/proc/fd.c):
//! unknown open flags are dropped, 64-bit opens add O_LARGEFILE,
//! __O_SYNC brings O_DSYNC, and O_CREAT, O_EXCL, O_NOCTTY, O_TRUNC and
//! O_CLOEXEC steer only the open (fdinfo adds O_CLOEXEC from the
//! descriptor)
//!
//! OPEN_TRUNC_AFTER_OPEN: O_TRUNC truncates once the open has succeeded
//! (do_open: vfs_open, then handle_truncate): an O_DIRECT open of a
//! ramfs file is EINVAL and leaves its data

use crate::harness::{R, check, report_r};
use crate::mount::mountinfo::{field, octal, slurp_pub};
use crate::path::Path;
use core::ffi::CStr;
use hk_syscall::{
    F_GETFL, O_CLOEXEC, O_CREAT, O_DIRECT, O_EXCL, O_LARGEFILE, O_RDWR, O_TRUNC, O_WRONLY, Stat,
    sys_close, sys_fcntl, sys_mkdir, sys_mount, sys_open, sys_rmdir, sys_stat, sys_umount2,
    sys_unlink, sys_write,
};

const O_NOCTTY: u32 = 0o400;
const O_DSYNC: u32 = 0o10000;
const __O_SYNC: u32 = 0o4000000;
/// A bit no arch gives a meaning
const O_UNKNOWN: u32 = 1 << 28;
const F: &CStr = c"/tmp/oflags";

pub fn run_tests() {
    report_r(b"OPEN_FLAGS_GETFL", getfl());
    report_r(b"OPEN_FLAGS_SYNC", sync());
    #[cfg(target_arch = "x86_64")]
    report_r(b"CREAT_SYSCALL", creat_syscall());
    report_r(b"OPEN_TRUNC_AFTER_OPEN", trunc_failed());
    sys_unlink(F);
}

fn trunc_failed() -> R {
    const EINVAL: i64 = -22;
    let (d, f) = (c"/tmp/otf", c"/tmp/otf/f");
    sys_mkdir(d, 0o755);
    let m = sys_mount(Some(c"none"), d, Some(c"ramfs"), 0, None);
    let r = (|| {
        check(b"mount", m == 0, m)?;
        let fd = sys_open(f, O_CREAT | O_WRONLY, 0o644);
        check(b"create", fd >= 0, fd)?;
        let w = sys_write(fd as u64, b"12345");
        sys_close(fd as u64);
        check(b"write", w == 5, w)?;
        let fd = sys_open(f, O_WRONLY | O_TRUNC | O_DIRECT, 0);
        if fd >= 0 {
            sys_close(fd as u64);
        }
        check(b"O_DIRECT open", fd == EINVAL, fd)?;
        let mut st = Stat::default();
        let s = sys_stat(f, &mut st);
        check(b"stat", s == 0, s)?;
        check(b"size kept", st.st_size == 5, st.st_size)?;
        // One that succeeds does truncate
        let fd = sys_open(f, O_WRONLY | O_TRUNC, 0);
        sys_close(fd as u64);
        sys_stat(f, &mut st);
        check(b"truncated", fd >= 0 && st.st_size == 0, st.st_size)
    })();
    sys_unlink(f);
    sys_umount2(d, 0);
    sys_rmdir(d);
    r
}

/// fdinfo's flags of descriptor `fd`
pub fn fdinfo_flags(fd: i64) -> Option<u64> {
    let path: Path = Path::new().with(b"/proc/self/fdinfo/").with(fd);
    let mut buf = [0u8; 512];
    let n = slurp_pub(&path, &mut buf);
    field(&buf[..n], b"flags").and_then(octal)
}

/// Every open-only flag and an unknown bit leave no trace in F_GETFL;
/// fdinfo shows the descriptor's O_CLOEXEC
fn getfl() -> R {
    sys_unlink(F);
    let fl = O_CREAT | O_EXCL | O_TRUNC | O_NOCTTY | O_CLOEXEC | O_RDWR | O_UNKNOWN;
    let fd = sys_open(F, fl, 0o644);
    check(b"open", fd >= 0, fd)?;
    let got = sys_fcntl(fd as i32, F_GETFL, 0);
    let info = fdinfo_flags(fd);
    sys_close(fd as u64);
    check(b"F_GETFL", got == i64::from(O_RDWR | O_LARGEFILE), got)?;
    let want = u64::from(O_RDWR | O_LARGEFILE | O_CLOEXEC);
    check(b"fdinfo", info == Some(want), info.map_or(-1, |v| v as i64))
}

/// __O_SYNC alone is O_SYNC: O_DSYNC is set with it
fn sync() -> R {
    let fd = sys_open(F, O_WRONLY | __O_SYNC, 0);
    check(b"open", fd >= 0, fd)?;
    let got = sys_fcntl(fd as i32, F_GETFL, 0);
    sys_close(fd as u64);
    let want = i64::from(O_WRONLY | O_LARGEFILE | __O_SYNC | O_DSYNC);
    check(b"F_GETFL", got == want, got)
}

/// Legacy x86-64 creat(2) creates/truncates a file write-only
#[cfg(target_arch = "x86_64")]
fn creat_syscall() -> R {
    sys_unlink(F);
    let fd = hk_syscall::sys_creat(F, 0o644);
    check(b"creat", fd >= 0, fd)?;
    let w = hk_syscall::sys_write(fd as u64, b"hello");
    sys_close(fd as u64);
    check(b"write", w == 5, w)?;
    let fd2 = hk_syscall::sys_creat(F, 0o644);
    check(b"creat trunc", fd2 >= 0, fd2)?;
    let mut st = hk_syscall::Stat::default();
    let sr = hk_syscall::sys_fstat(fd2 as i32, &mut st);
    sys_close(fd2 as u64);
    check(b"fstat", sr == 0 && st.st_size == 0, st.st_size)
}
