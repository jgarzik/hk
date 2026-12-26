//! Permission tests
//!
//! Tests:
//! - chmod() - change file permissions by path
//! - fchmod() - change file permissions by fd
//! - fchmod() on invalid fd
//! - chown() - change file ownership by path
//! - fchown() - change file ownership by fd
//! - fchown() on invalid fd
//! - lchown() - change symlink ownership
//! - chown() with -1 to keep existing value
//! - umask() - set file creation mask
//! - utimensat() - update file timestamps
//! - UTIMES_NULL_PATH: utimensat with no pathname (Linux do_utimes):
//!   with a descriptor it is futimens and takes no flag (EINVAL before
//!   the descriptor is looked at, EBADF for a bad or O_PATH one); with
//!   AT_FDCWD the NULL is a bad address (EFAULT), as for utimes and
//!   utime; a bad nanosecond count is found after the file (ENOENT and
//!   EBADF come first)
//! - fchmodat2() - change file permissions with flags
//! - fchmodat2() with invalid flags
//! - chroot() - change root directory

use crate::harness::pass;
use crate::helpers::{print, print_num, println};
use hk_syscall::{
    O_CREAT, O_RDWR, O_WRONLY, Stat, Timespec, UTIME_NOW, UTIME_OMIT, sys_chdir, sys_chmod,
    sys_chown, sys_chroot, sys_close, sys_exit, sys_fchmod, sys_fchmodat2, sys_fchown, sys_fork,
    sys_getcwd, sys_lchown, sys_lstat, sys_mkdir, sys_open, sys_stat, sys_symlink, sys_umask,
    sys_unlink, sys_utimensat, sys_wait4,
};

/// Run all permission tests
pub fn run_tests() {
    test_chmod();
    test_fchmod();
    test_fchmod_ebadf();
    test_chown();
    test_fchown();
    test_fchown_ebadf();
    test_lchown();
    test_chown_minus1();
    test_umask();
    test_utimensat();
    test_utimes_null();
    test_fchmodat2();
    test_fchmodat2_invalid_flags();
    test_chroot();
}

/// chmod() - change file permissions by path
fn test_chmod() {
    let chmod_test_file = c"/chmod_test_file";
    // Create file with 0644 permissions using O_CREAT
    let fd = sys_open(chmod_test_file, O_CREAT | O_RDWR, 0o644);
    if fd < 0 {
        print(b"chmod test setup failed: open returned ");
        print_num(fd);
    } else {
        sys_close(fd as u64);

        // Change permissions to 0755
        let ret = sys_chmod(chmod_test_file, 0o755);
        if ret != 0 {
            print(b"CHMOD:FAIL: chmod returned ");
            print_num(ret);
        } else {
            // Verify with stat
            let mut statbuf = Stat::default();
            let ret = sys_stat(chmod_test_file, &mut statbuf);
            if ret != 0 {
                print(b"CHMOD:FAIL: stat returned ");
                print_num(ret);
            } else {
                // Check permission bits (lower 12 bits of st_mode)
                let perm = statbuf.st_mode & 0o7777;
                if perm == 0o755 {
                    pass(b"CHMOD");
                } else {
                    print(b"CHMOD:FAIL: expected mode 0755, got ");
                    print_num(i64::from(perm));
                }
            }
        }
        sys_unlink(chmod_test_file);
    }
}

/// fchmod() - change file permissions by fd
fn test_fchmod() {
    let fchmod_test_file = c"/fchmod_test_file";
    // Create file with 0644 permissions
    let fd = sys_open(fchmod_test_file, O_CREAT | O_RDWR, 0o644);
    if fd < 0 {
        print(b"fchmod test setup failed: open returned ");
        print_num(fd);
    } else {
        // Change permissions to 0700 via fd
        let ret = sys_fchmod(fd as i32, 0o700);
        if ret != 0 {
            print(b"FCHMOD:FAIL: fchmod returned ");
            print_num(ret);
        } else {
            // Verify with stat
            let mut statbuf = Stat::default();
            let ret = sys_stat(fchmod_test_file, &mut statbuf);
            if ret != 0 {
                print(b"FCHMOD:FAIL: stat returned ");
                print_num(ret);
            } else {
                // Check permission bits
                let perm = statbuf.st_mode & 0o7777;
                if perm == 0o700 {
                    pass(b"FCHMOD");
                } else {
                    print(b"FCHMOD:FAIL: expected mode 0700, got ");
                    print_num(i64::from(perm));
                }
            }
        }
        sys_close(fd as u64);
        sys_unlink(fchmod_test_file);
    }
}

/// fchmod() on invalid fd should fail with EBADF
fn test_fchmod_ebadf() {
    let ret = sys_fchmod(999, 0o755);
    if ret == -9 {
        // EBADF
        pass(b"FCHMOD_EBADF");
    } else {
        print(b"FCHMOD_EBADF:FAIL: expected -9 (EBADF), got ");
        print_num(ret);
    }
}

/// chown() - change file ownership by path
fn test_chown() {
    let chown_test_file = c"/chown_test_file";
    // Create test file
    let fd = sys_open(chown_test_file, O_CREAT | O_WRONLY, 0o644);
    if fd >= 0 {
        sys_close(fd as u64);

        // Change ownership to uid=1000, gid=1000
        let ret = sys_chown(chown_test_file, 1000, 1000);
        if ret != 0 {
            print(b"CHOWN:FAIL: chown returned ");
            print_num(ret);
        } else {
            // Verify with stat
            let mut stat_buf = Stat::default();
            let ret = sys_stat(chown_test_file, &mut stat_buf);
            if ret != 0 {
                print(b"CHOWN:FAIL: stat returned ");
                print_num(ret);
            } else if stat_buf.st_uid == 1000 && stat_buf.st_gid == 1000 {
                pass(b"CHOWN");
            } else {
                print(b"CHOWN:FAIL: expected uid=1000 gid=1000, got uid=");
                print_num(i64::from(stat_buf.st_uid));
                print(b" gid=");
                print_num(i64::from(stat_buf.st_gid));
            }
        }
        sys_unlink(chown_test_file);
    }
}

/// fchown() - change file ownership by fd
fn test_fchown() {
    let fchown_test_file = c"/fchown_test_file";
    let fd = sys_open(fchown_test_file, O_CREAT | O_RDWR, 0o644);
    if fd >= 0 {
        // Change ownership to uid=2000, gid=2000
        let ret = sys_fchown(fd as i32, 2000, 2000);
        if ret != 0 {
            print(b"FCHOWN:FAIL: fchown returned ");
            print_num(ret);
        } else {
            // Verify with stat
            let mut stat_buf = Stat::default();
            let ret = sys_stat(fchown_test_file, &mut stat_buf);
            if ret != 0 {
                print(b"FCHOWN:FAIL: stat returned ");
                print_num(ret);
            } else if stat_buf.st_uid == 2000 && stat_buf.st_gid == 2000 {
                pass(b"FCHOWN");
            } else {
                print(b"FCHOWN:FAIL: expected uid=2000 gid=2000, got uid=");
                print_num(i64::from(stat_buf.st_uid));
                print(b" gid=");
                print_num(i64::from(stat_buf.st_gid));
            }
        }
        sys_close(fd as u64);
        sys_unlink(fchown_test_file);
    }
}

/// fchown() on invalid fd should fail with EBADF
fn test_fchown_ebadf() {
    let ret = sys_fchown(999, 1000, 1000);
    if ret == -9 {
        // EBADF
        pass(b"FCHOWN_EBADF");
    } else {
        print(b"FCHOWN_EBADF:FAIL: expected -9 (EBADF), got ");
        print_num(ret);
    }
}

/// lchown() - change symlink ownership (not target)
fn test_lchown() {
    let lchown_target = c"/lchown_target";
    let lchown_link = c"/lchown_link";

    // Create target file
    let fd = sys_open(lchown_target, O_CREAT | O_WRONLY, 0o644);
    if fd >= 0 {
        sys_close(fd as u64);

        // Create symlink to target
        let ret = sys_symlink(lchown_target, lchown_link);
        if ret == 0 {
            // Change symlink ownership (should change symlink, not target)
            let ret = sys_lchown(lchown_link, 3000, 3000);
            if ret != 0 {
                print(b"LCHOWN:FAIL: lchown returned ");
                print_num(ret);
            } else {
                // Use lstat to check symlink ownership
                let mut stat_buf = Stat::default();
                let ret = sys_lstat(lchown_link, &mut stat_buf);
                if ret != 0 {
                    print(b"LCHOWN:FAIL: lstat returned ");
                    print_num(ret);
                } else if stat_buf.st_uid == 3000 && stat_buf.st_gid == 3000 {
                    pass(b"LCHOWN");
                } else {
                    print(b"LCHOWN:FAIL: expected uid=3000 gid=3000, got uid=");
                    print_num(i64::from(stat_buf.st_uid));
                    print(b" gid=");
                    print_num(i64::from(stat_buf.st_gid));
                }
            }
            sys_unlink(lchown_link);
        }
        sys_unlink(lchown_target);
    }
}

/// chown() with -1 to keep existing value
fn test_chown_minus1() {
    let chown_minus1_file = c"/chown_minus1_test";
    let fd = sys_open(chown_minus1_file, O_CREAT | O_WRONLY, 0o644);
    if fd >= 0 {
        sys_close(fd as u64);

        // First set to known values
        sys_chown(chown_minus1_file, 100, 200);

        // Change only uid (gid = -1 means keep existing)
        let ret = sys_chown(chown_minus1_file, 150, 0xFFFFFFFF);
        if ret != 0 {
            print(b"CHOWN_MINUS1:FAIL: chown returned ");
            print_num(ret);
        } else {
            let mut stat_buf = Stat::default();
            let ret = sys_stat(chown_minus1_file, &mut stat_buf);
            if ret != 0 {
                print(b"CHOWN_MINUS1:FAIL: stat returned ");
                print_num(ret);
            } else if stat_buf.st_uid == 150 && stat_buf.st_gid == 200 {
                pass(b"CHOWN_MINUS1");
            } else {
                print(b"CHOWN_MINUS1:FAIL: expected uid=150 gid=200, got uid=");
                print_num(i64::from(stat_buf.st_uid));
                print(b" gid=");
                print_num(i64::from(stat_buf.st_gid));
            }
        }
        sys_unlink(chown_minus1_file);
    }
}

/// umask() - set file creation mask
fn test_umask() {
    // Get the current umask (default should be 0o022)
    let old_mask = sys_umask(0o077);
    if old_mask < 0 {
        print(b"UMASK:FAIL: first umask() returned ");
        print_num(old_mask);
    } else {
        // Set it back and verify we get 0o077 back
        let new_mask = sys_umask(old_mask as u32);
        if new_mask == 0o077 {
            pass(b"UMASK");
        } else {
            print(b"UMASK:FAIL: expected 0o077, got ");
            print_num(new_mask);
        }
    }
}

/// utimensat() - update file timestamps
fn test_utimensat() {
    // Create a test file
    let utimensat_file = c"/utimensat_test.txt";
    let fd = sys_open(utimensat_file, O_CREAT | O_WRONLY, 0o644);
    if fd < 0 {
        print(b"UTIMENSAT:FAIL: create file failed: ");
        print_num(fd);
    } else {
        sys_close(fd as u64);

        // Set specific timestamps
        let times: [Timespec; 2] = [
            Timespec {
                tv_sec: 1000,
                tv_nsec: 0,
            }, // atime
            Timespec {
                tv_sec: 2000,
                tv_nsec: 500000,
            }, // mtime
        ];
        let ret = sys_utimensat(-100, Some(utimensat_file), Some(&times), 0);
        if ret < 0 {
            print(b"UTIMENSAT:FAIL: set times failed: ");
            print_num(ret);
        } else {
            // Use UTIME_NOW for atime, UTIME_OMIT for mtime
            let times_now: [Timespec; 2] = [
                Timespec {
                    tv_sec: 0,
                    tv_nsec: UTIME_NOW,
                }, // atime = now
                Timespec {
                    tv_sec: 0,
                    tv_nsec: UTIME_OMIT,
                }, // mtime = unchanged
            ];
            let ret2 = sys_utimensat(-100, Some(utimensat_file), Some(&times_now), 0);
            if ret2 < 0 {
                print(b"UTIMENSAT:FAIL: UTIME_NOW failed: ");
                print_num(ret2);
            } else {
                // NULL times should set both to current time
                let ret3 = sys_utimensat(-100, Some(utimensat_file), None, 0);
                if ret3 < 0 {
                    print(b"UTIMENSAT:FAIL: NULL times failed: ");
                    print_num(ret3);
                } else {
                    pass(b"UTIMENSAT");
                }
            }
        }
        sys_unlink(utimensat_file);
    }
}

/// AT_FDCWD constant for *at syscalls
const AT_FDCWD: i32 = -100;

fn test_utimes_null() {
    const EFAULT: i64 = -14;
    const EINVAL: i64 = -22;
    const EBADF: i64 = -9;
    const ENOENT: i64 = -2;
    const NOFOLLOW: i32 = hk_syscall::AT_SYMLINK_NOFOLLOW;
    const EMPTY: i32 = hk_syscall::AT_EMPTY_PATH;
    let mut t = crate::harness::T::new(b"UTIMES_NULL_PATH");
    let p = c"/utimes_null.txt";
    let fd = sys_open(p, O_CREAT | O_RDWR, 0o644) as i32;
    t.ok(b"create", fd >= 0, i64::from(fd));
    let old = [Timespec {
        tv_sec: 1000,
        tv_nsec: 0,
    }; 2];
    let bad = [Timespec {
        tv_sec: 0,
        tv_nsec: 1_000_000_000,
    }; 2];

    // A descriptor and no path: futimens
    t.eq(b"fd", sys_utimensat(fd, None, Some(&old), 0), 0);
    let mut st = Stat::default();
    sys_stat(p, &mut st);
    t.eq(b"fd set mtime", st.st_mtime, 1000);
    t.eq(b"fd touch", sys_utimensat(fd, None, None, 0), 0);
    t.eq(
        b"fd nofollow",
        sys_utimensat(fd, None, None, NOFOLLOW),
        EINVAL,
    );
    t.eq(b"fd empty", sys_utimensat(fd, None, None, EMPTY), EINVAL);
    t.eq(
        b"fd bad flag",
        sys_utimensat(fd, None, None, 0x8000),
        EINVAL,
    );
    t.eq(b"bad fd", sys_utimensat(-1, None, None, 0), EBADF);
    t.eq(b"bad fd flag", sys_utimensat(-1, None, None, EMPTY), EINVAL);
    t.eq(
        b"bad fd nsec",
        sys_utimensat(-1, None, Some(&bad), 0),
        EBADF,
    );
    t.eq(b"fd nsec", sys_utimensat(fd, None, Some(&bad), 0), EINVAL);
    let op = sys_open(p, hk_syscall::O_PATH, 0) as i32;
    t.eq(b"O_PATH fd", sys_utimensat(op, None, None, 0), EBADF);
    // Named by the empty path it is the file all the same
    t.eq(
        b"O_PATH empty",
        sys_utimensat(op, Some(c""), None, EMPTY),
        0,
    );
    sys_close(op as u64);

    // AT_FDCWD and no path: the path is read, and is a bad address
    t.eq(b"cwd", sys_utimensat(AT_FDCWD, None, None, 0), EFAULT);
    t.eq(
        b"cwd empty",
        sys_utimensat(AT_FDCWD, None, None, EMPTY),
        EFAULT,
    );
    t.eq(
        b"cwd times",
        sys_utimensat(AT_FDCWD, None, Some(&old), 0),
        EFAULT,
    );
    t.eq(
        b"cwd bad flag",
        sys_utimensat(AT_FDCWD, None, None, 0x8000),
        EINVAL,
    );
    t.eq(b"utimes", hk_syscall::sys_utimes(None, None), EFAULT);
    t.eq(b"utime", hk_syscall::sys_utime(None, None), EFAULT);
    let cwd = hk_syscall::sys_futimesat(AT_FDCWD, None, None);
    t.eq(b"futimesat cwd", cwd, EFAULT);

    // futimesat without a path is the descriptor's file too
    let tv = [hk_syscall::Timeval {
        tv_sec: 2000,
        tv_usec: 0,
    }; 2];
    t.eq(
        b"futimesat fd",
        hk_syscall::sys_futimesat(fd, None, Some(&tv)),
        0,
    );
    sys_stat(p, &mut st);
    t.eq(b"futimesat fd mtime", st.st_mtime, 2000);
    // Microseconds outside a second are refused, also a count whose
    // nanoseconds would wrap into range (Linux do_futimesat)
    for usec in [1_000_000, -1, 18_446_744_073_709_552] {
        let tv = [hk_syscall::Timeval {
            tv_sec: 2000,
            tv_usec: usec,
        }; 2];
        t.eq(
            b"futimesat usec",
            hk_syscall::sys_futimesat(fd, None, Some(&tv)),
            EINVAL,
        );
    }
    t.eq(
        b"futimesat bad fd",
        hk_syscall::sys_futimesat(-1, None, None),
        EBADF,
    );
    let root = sys_open(c"/", hk_syscall::O_DIRECTORY, 0) as i32;
    let name = Some(c"utimes_null.txt");
    t.eq(
        b"futimesat dirfd",
        hk_syscall::sys_futimesat(root, name, None),
        0,
    );
    sys_close(root as u64);

    // The times are checked once the file is found
    let gone = c"/utimes_null.gone";
    t.eq(
        b"nsec, no file",
        sys_utimensat(AT_FDCWD, Some(gone), Some(&bad), 0),
        ENOENT,
    );
    t.eq(
        b"nsec",
        sys_utimensat(AT_FDCWD, Some(p), Some(&bad), 0),
        EINVAL,
    );
    sys_close(fd as u64);
    sys_unlink(p);
    t.done();
}

/// fchmodat2() - change file permissions with flags
fn test_fchmodat2() {
    let fchmodat2_file = c"/fchmodat2_test.txt";

    // Create file with 0644 permissions
    let fd = sys_open(fchmodat2_file, O_CREAT | O_RDWR, 0o644);
    if fd < 0 {
        print(b"FCHMODAT2:FAIL: create file failed: ");
        print_num(fd);
        return;
    }
    sys_close(fd as u64);

    // Change permissions to 0755 using fchmodat2 with no flags
    let ret = sys_fchmodat2(AT_FDCWD, fchmodat2_file, 0o755, 0);
    if ret != 0 {
        print(b"FCHMODAT2:FAIL: fchmodat2 returned ");
        print_num(ret);
        sys_unlink(fchmodat2_file);
        return;
    }

    // Verify with stat
    let mut statbuf = Stat::default();
    let ret = sys_stat(fchmodat2_file, &mut statbuf);
    if ret != 0 {
        print(b"FCHMODAT2:FAIL: stat returned ");
        print_num(ret);
    } else {
        let perm = statbuf.st_mode & 0o7777;
        if perm == 0o755 {
            pass(b"FCHMODAT2");
        } else {
            print(b"FCHMODAT2:FAIL: expected 0755, got ");
            print_num(i64::from(perm));
        }
    }
    sys_unlink(fchmodat2_file);
}

/// fchmodat2() with invalid flags should return EINVAL
fn test_fchmodat2_invalid_flags() {
    let fchmodat2_inv_file = c"/fchmodat2_inv_test.txt";

    // Create file
    let fd = sys_open(fchmodat2_inv_file, O_CREAT | O_RDWR, 0o644);
    if fd < 0 {
        print(b"FCHMODAT2_INV:FAIL: create file failed: ");
        print_num(fd);
        return;
    }
    sys_close(fd as u64);

    // Try fchmodat2 with invalid flags (0x12345678 is not valid)
    let ret = sys_fchmodat2(AT_FDCWD, fchmodat2_inv_file, 0o755, 0x12345678);
    if ret == -22 {
        // EINVAL = -22
        pass(b"FCHMODAT2_INV");
    } else {
        print(b"FCHMODAT2_INV:FAIL: expected -22 (EINVAL), got ");
        print_num(ret);
    }
    sys_unlink(fchmodat2_inv_file);
}

/// chroot() - change root directory
fn test_chroot() {
    // Note: chroot requires CAP_SYS_CHROOT (or root), which we have in boot_tester
    let chroot_dir = c"/chroot_test_dir";

    // Create a directory for chroot
    let ret = sys_mkdir(chroot_dir, 0o755);
    if ret != 0 && ret != -17 {
        // -17 = EEXIST, which is OK
        print(b"CHROOT:FAIL: mkdir returned ");
        print_num(ret);
        return;
    }

    // chroot is permanent for the caller, so do it in a forked child that
    // reports via exit status: 0 ok, 1 EPERM, 2 other error, 3 not
    // confined, 4 cwd outside the root not "(unreachable)", 5 "/.." left
    // the root, 6 getcwd at the root
    let pid = sys_fork();
    if pid == 0 {
        let ret = sys_chroot(chroot_dir);
        if ret == -1 {
            sys_exit(1);
        } else if ret != 0 {
            sys_exit(2);
        }
        // /proc is outside the new root
        if sys_open(c"/proc", 0, 0) != -2 {
            sys_exit(3);
        }
        // The cwd ("/" of the old root) is outside the new one
        let mut buf = [0u8; 64];
        let n = sys_getcwd(&mut buf);
        if n < 14 || buf[..13] != *b"(unreachable)" {
            sys_exit(4);
        }
        // ".." at the root stays there: a file made in the new root is
        // found through "/.."
        let fd = sys_open(c"/hk_in_root", O_CREAT | O_WRONLY, 0o644);
        sys_close(fd as u64);
        let found = sys_open(c"/../hk_in_root", 0, 0);
        sys_unlink(c"/hk_in_root");
        if fd < 0 || found < 0 {
            sys_exit(5);
        }
        sys_close(found as u64);
        sys_chdir(c"/");
        let n = sys_getcwd(&mut buf);
        if n != 2 || buf[..2] != *b"/\0" {
            sys_exit(6);
        }
        sys_exit(0);
    }
    let mut status: i32 = 0;
    sys_wait4(pid, Some(&mut status), 0, None);
    let code = (status >> 8) & 0xff;
    if pid > 0 && status & 0x7f == 0 && code == 0 {
        pass(b"CHROOT");
    } else {
        print(b"CHROOT:FAIL: child exit code ");
        print_num(i64::from(code));
        println(b" (1=EPERM 2=error 3=not confined 4=cwd 5=/.. 6=getcwd)");
    }
}
