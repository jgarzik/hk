//! mount(2) permission and per-mount flags (Linux path_mount):
//! CAP_SYS_ADMIN for mount/umount, MS_RDONLY (EROFS) and MS_REMOUNT,
//! MS_NOEXEC (execve EACCES), MS_NODEV (device open EACCES), statfs
//! f_flags

use crate::harness::pass;
use crate::helpers::{print, print_num, println};
use core::ffi::CStr;
use hk_syscall::{
    AT_FDCWD, LinuxStatFs, MAP_PRIVATE, O_CREAT, O_RDONLY, O_TRUNC, O_WRONLY, PROT_READ, sys_chmod,
    sys_chown, sys_close, sys_execve, sys_exit, sys_fork, sys_link, sys_mkdir, sys_mknod, sys_mmap,
    sys_mount, sys_mprotect, sys_munmap, sys_open, sys_read, sys_removexattr, sys_rename,
    sys_rmdir, sys_setresgid, sys_setresuid, sys_setxattr, sys_statfs, sys_symlink, sys_truncate,
    sys_umount2, sys_unlink, sys_utimensat, sys_wait4, sys_write,
};

const EPERM: i64 = -1;
const EACCES: i64 = -13;
const EROFS: i64 = -30;
const EBUSY: i64 = -16;
const PROT_EXEC: u32 = 4;

const MS_RDONLY: u64 = 1;
const MS_NODEV: u64 = 4;
const MS_NOEXEC: u64 = 8;
const MS_REMOUNT: u64 = 32;
const ST_RDONLY: i64 = 1;
const ST_NODEV: i64 = 4;
const ST_NOEXEC: i64 = 8;
const S_IFCHR: u32 = 0o020000;

pub fn run_tests() {
    sys_mkdir(c"/tmp", 0o1777);
    test_eperm();
    test_rdonly();
    test_noexec();
    test_nodev();
    test_sync_nosymfollow();
    test_ro_ops();
    test_remount_busy();
    test_noexec_mmap();
    test_mountpoint_busy();
    test_noexec_mayexec();
    test_noexec_fd_passed();
}

/// Every modifying syscall on a read-only mount is EROFS
fn test_ro_ops() {
    let n = b"MOUNT_RO_OPS";
    let mp = c"/tmp/mnt_rops";
    sys_mkdir(mp, 0o755);
    let mut f = chk(n, b"mount", ramfs(mp, 0), 0);
    let fd = sys_open(c"/tmp/mnt_rops/f", O_CREAT | O_WRONLY, 0o644);
    sys_close(fd as u64);
    sys_mkdir(c"/tmp/mnt_rops/d", 0o755);
    f += chk(n, b"remount ro", remount(mp, MS_RDONLY), 0);
    let ops: [(&[u8], i64); 15] = [
        (
            b"creat",
            sys_open(c"/tmp/mnt_rops/g", O_CREAT | O_WRONLY, 0o644),
        ),
        (
            b"rdonly trunc",
            sys_open(c"/tmp/mnt_rops/f", O_RDONLY | O_TRUNC, 0),
        ),
        (b"rdwr", sys_open(c"/tmp/mnt_rops/f", hk_syscall::O_RDWR, 0)),
        (b"mkdir", sys_mkdir(c"/tmp/mnt_rops/e", 0o755)),
        (b"mknod", sys_mknod(c"/tmp/mnt_rops/n", 0o100644, 0)),
        (b"symlink", sys_symlink(c"f", c"/tmp/mnt_rops/s")),
        (b"link", sys_link(c"/tmp/mnt_rops/f", c"/tmp/mnt_rops/h")),
        (b"unlink", sys_unlink(c"/tmp/mnt_rops/f")),
        (b"rmdir", sys_rmdir(c"/tmp/mnt_rops/d")),
        (
            b"rename",
            sys_rename(c"/tmp/mnt_rops/f", c"/tmp/mnt_rops/r"),
        ),
        (b"chmod", sys_chmod(c"/tmp/mnt_rops/f", 0o600)),
        (b"chown", sys_chown(c"/tmp/mnt_rops/f", 0, 0)),
        (
            b"utimens",
            sys_utimensat(AT_FDCWD, Some(c"/tmp/mnt_rops/f"), core::ptr::null(), 0),
        ),
        (
            b"setxattr",
            sys_setxattr(c"/tmp/mnt_rops/f", c"user.x", b"v".as_ptr(), 1, 0),
        ),
        (
            b"removexattr",
            sys_removexattr(c"/tmp/mnt_rops/f", c"user.x"),
        ),
    ];
    for (why, got) in ops {
        f += chk(n, why, got, EROFS);
    }
    f += chk(n, b"truncate", sys_truncate(c"/tmp/mnt_rops/f", 0), EROFS);
    remount(mp, 0);
    sys_unlink(c"/tmp/mnt_rops/f");
    sys_rmdir(c"/tmp/mnt_rops/d");
    sys_umount2(mp, 0);
    sys_rmdir(mp);
    done(n, f);
}

/// rw -> ro remount fails with EBUSY (nothing changed) while a file is
/// open for writing; succeeds after it is closed
fn test_remount_busy() {
    let n = b"MOUNT_REMOUNT_BUSY";
    let mp = c"/tmp/mnt_busy";
    sys_mkdir(mp, 0o755);
    let mut f = chk(n, b"mount", ramfs(mp, 0), 0);
    let fd = sys_open(c"/tmp/mnt_busy/f", O_CREAT | O_WRONLY, 0o644);
    f += chk(n, b"remount ro busy", remount(mp, MS_RDONLY), EBUSY);
    f += chk(n, b"still rw", st_flags(mp) & ST_RDONLY, 0);
    f += chk(n, b"write", sys_write(fd as u64, b"x".as_ptr(), 1), 1);
    sys_close(fd as u64);
    f += chk(n, b"remount ro", remount(mp, MS_RDONLY), 0);
    remount(mp, 0);
    sys_unlink(c"/tmp/mnt_busy/f");
    sys_umount2(mp, 0);
    sys_rmdir(mp);
    done(n, f);
}

/// A directory something is mounted on cannot be removed, renamed or
/// renamed over (Linux vfs_rmdir / vfs_rename is_local_mountpoint:
/// EBUSY); after the umount it can
fn test_mountpoint_busy() {
    let n = b"MOUNT_MOUNTPOINT_BUSY";
    let mp = c"/tmp/mnt_mp";
    let other = c"/tmp/mnt_mp_other";
    sys_mkdir(mp, 0o755);
    sys_mkdir(other, 0o755);
    let mut f = chk(n, b"mount", ramfs(mp, 0), 0);
    f += chk(n, b"rmdir", sys_rmdir(mp), EBUSY);
    f += chk(n, b"rename away", sys_rename(mp, c"/tmp/mnt_mp2"), EBUSY);
    f += chk(n, b"rename over", sys_rename(other, mp), EBUSY);
    f += chk(n, b"umount", sys_umount2(mp, 0), 0);
    f += chk(n, b"rename over after", sys_rename(other, mp), 0);
    f += chk(n, b"rmdir after", sys_rmdir(mp), 0);
    sys_rmdir(other);
    sys_rmdir(c"/tmp/mnt_mp2");
    // Still busy after a rename of its parent directory
    let pa = c"/tmp/mnt_pa";
    let pb = c"/tmp/mnt_pb";
    let m = c"/tmp/mnt_pb/m";
    sys_mkdir(pa, 0o755);
    sys_mkdir(c"/tmp/mnt_pa/m", 0o755);
    f += chk(n, b"mount in parent", ramfs(c"/tmp/mnt_pa/m", 0), 0);
    f += chk(n, b"rename parent", sys_rename(pa, pb), 0);
    f += chk(n, b"rmdir after parent rename", sys_rmdir(m), EBUSY);
    // The mount moved with its parent: unmounted at the new path
    f += chk(n, b"umount after parent rename", sys_umount2(m, 0), 0);
    f += chk(n, b"rmdir after umount", sys_rmdir(m), 0);
    sys_rmdir(pb);
    done(n, f);
}

/// PROT_EXEC of a file on a noexec mount: mmap EPERM, mprotect EACCES
fn test_noexec_mmap() {
    let n = b"MOUNT_NOEXEC_MMAP";
    let mp = c"/tmp/mnt_nxm";
    let file = c"/tmp/mnt_nxm/f";
    sys_mkdir(mp, 0o755);
    let mut f = chk(n, b"mount", ramfs(mp, MS_NOEXEC), 0);
    let fd = sys_open(file, O_CREAT | O_WRONLY, 0o755);
    let page = [0u8; 4096];
    sys_write(fd as u64, page.as_ptr(), 4096);
    sys_close(fd as u64);
    let fd = sys_open(file, O_RDONLY, 0);
    let r = sys_mmap(0, 4096, PROT_READ | PROT_EXEC, MAP_PRIVATE, fd as i32, 0);
    f += chk(n, b"mmap exec", r, EPERM);
    let a = sys_mmap(0, 4096, PROT_READ, MAP_PRIVATE, fd as i32, 0);
    f += chk(n, b"mmap read", (a > 0) as i64, 1);
    if a > 0 {
        f += chk(
            n,
            b"mprotect exec",
            sys_mprotect(a as u64, 4096, PROT_READ | PROT_EXEC),
            EACCES,
        );
        sys_munmap(a as u64, 4096);
    }
    sys_close(fd as u64);
    sys_unlink(file);
    sys_umount2(mp, 0);
    sys_rmdir(mp);
    done(n, f);
}

/// A file mapping made on a noexec mount never gets PROT_EXEC, even
/// after the mount is remounted exec (Linux do_mmap clears VM_MAYEXEC)
fn test_noexec_mayexec() {
    let n = b"MOUNT_NOEXEC_MAYEXEC";
    let mp = c"/tmp/mnt_may";
    let file = c"/tmp/mnt_may/f";
    sys_mkdir(mp, 0o755);
    let mut f = chk(n, b"mount", ramfs(mp, MS_NOEXEC), 0);
    let fd = sys_open(file, O_CREAT | O_WRONLY, 0o755);
    let page = [0u8; 4096];
    sys_write(fd as u64, page.as_ptr(), 4096);
    sys_close(fd as u64);
    let fd = sys_open(file, O_RDONLY, 0);
    let a = sys_mmap(0, 4096, PROT_READ, MAP_PRIVATE, fd as i32, 0);
    f += chk(n, b"remount exec", remount(mp, 0), 0);
    if a > 0 {
        f += chk(
            n,
            b"mprotect exec",
            sys_mprotect(a as u64, 4096, PROT_READ | PROT_EXEC),
            EACCES,
        );
        sys_munmap(a as u64, 4096);
    } else {
        f += chk(n, b"mmap read", a, 0);
    }
    sys_close(fd as u64);
    sys_unlink(file);
    sys_umount2(mp, 0);
    sys_rmdir(mp);
    done(n, f);
}

/// A file opened on a noexec mount in another mount namespace and
/// passed over SCM_RIGHTS keeps that mount's noexec: mmap PROT_EXEC of
/// it is EPERM here, where its directory is no mount at all (Linux
/// path_noexec on f_path.mnt)
fn test_noexec_fd_passed() {
    use crate::net::sk::recv_msg;
    use crate::net::unix::{got_fds, send_fds};
    const CLONE_NEWNS: u64 = 0x20000;
    let n = b"MOUNT_NOEXEC_FD_PASSED";
    let mp = c"/tmp/mnt_nxp";
    sys_mkdir(mp, 0o755);
    let mut sv = [-1i32; 2];
    hk_syscall::sys_socketpair(1, 1, 0, &mut sv);
    let pid = sys_fork();
    if pid == 0 {
        if hk_syscall::sys_unshare(CLONE_NEWNS) != 0 || ramfs(mp, MS_NOEXEC) != 0 {
            sys_exit(2);
        }
        let file = c"/tmp/mnt_nxp/f";
        let fd = sys_open(file, O_CREAT | O_WRONLY, 0o755);
        let page = [0u8; 4096];
        sys_write(fd as u64, page.as_ptr(), 4096);
        sys_close(fd as u64);
        let fd = sys_open(file, O_RDONLY, 0);
        send_fds(sv[1], b"f", &[fd as i32]);
        // Keep the namespace until the parent is done
        let mut c = [0u8; 1];
        sys_read(sv[1] as u64, c.as_mut_ptr(), 1);
        sys_exit(0);
    }
    let mut buf = [0u8; 8];
    let mut ctl = [0u8; 64];
    let (r, _, clen) = recv_msg(sv[0], &mut buf, &mut ctl, 0);
    let (fd, _) = got_fds(&ctl, clen);
    let mut f = chk(n, b"recv fd", (r == 1 && fd >= 0) as i64, 1);
    if fd >= 0 {
        let m = sys_mmap(0, 4096, PROT_READ | PROT_EXEC, MAP_PRIVATE, fd, 0);
        f += chk(n, b"mmap exec", m, EPERM);
        if m > 0 {
            sys_munmap(m as u64, 4096);
        }
        sys_close(fd as u64);
    }
    sys_write(sv[0] as u64, b"x".as_ptr(), 1);
    let mut st = 0i32;
    sys_wait4(pid, &mut st, 0, 0);
    f += chk(n, b"child", st as i64, 0);
    sys_close(sv[0] as u64);
    sys_close(sv[1] as u64);
    sys_rmdir(mp);
    done(n, f);
}

/// Child-side check: prints the mismatch, returns 1 on failure
fn chk(name: &[u8], why: &[u8], got: i64, want: i64) -> u32 {
    if got == want {
        return 0;
    }
    print(name);
    print(b":FAIL ");
    print(why);
    print(b" got ");
    print_num(got);
    print(b" want ");
    print_num(want);
    println(b"");
    1
}

fn done(name: &[u8], fails: u32) {
    if fails == 0 {
        print(name);
        println(b":OK");
    }
}

fn ramfs(target: &CStr, flags: u64) -> i64 {
    sys_mount(Some(c"none"), target, Some(c"ramfs"), flags, 0)
}

fn remount(target: &CStr, flags: u64) -> i64 {
    sys_mount(None, target, None, MS_REMOUNT | flags, 0)
}

fn st_flags(path: &CStr) -> i64 {
    let mut st = LinuxStatFs::default();
    if sys_statfs(path, &mut st) != 0 {
        return -1;
    }
    st.f_flags
}

/// mount/umount2 without CAP_SYS_ADMIN: EPERM (after the lookup)
fn test_eperm() {
    sys_mkdir(c"/tmp/mnt_perm", 0o755);
    let pid = sys_fork();
    if pid == 0 {
        if sys_setresgid(2000, 2000, 2000) != 0 || sys_setresuid(2000, 2000, 2000) != 0 {
            sys_exit(90);
        }
        let n = b"MOUNT_EPERM";
        let mut f = chk(n, b"mount", ramfs(c"/tmp/mnt_perm", 0), EPERM);
        f += chk(n, b"umount", sys_umount2(c"/proc", 0), EPERM);
        sys_exit(f as u64);
    }
    let mut st = 0;
    sys_wait4(pid, &mut st, 0, 0);
    sys_rmdir(c"/tmp/mnt_perm");
    if st == 0 {
        pass(b"MOUNT_EPERM");
    } else if st >> 8 == 90 {
        println(b"MOUNT_EPERM:FAIL setresuid");
    }
}

/// MS_RDONLY: every change is EROFS, reads work; MS_REMOUNT switches
fn test_rdonly() {
    let n = b"MOUNT_RDONLY";
    let mp = c"/tmp/mnt_ro";
    sys_mkdir(mp, 0o755);
    let mut f = chk(n, b"mount rw", ramfs(mp, 0), 0);
    let fd = sys_open(c"/tmp/mnt_ro/f", O_CREAT | O_WRONLY, 0o644);
    sys_write(fd as u64, b"data".as_ptr(), 4);
    sys_close(fd as u64);
    f += chk(n, b"remount ro", remount(mp, MS_RDONLY), 0);
    f += chk(n, b"statfs ro", st_flags(mp) & ST_RDONLY, ST_RDONLY);
    let c = sys_open(c"/tmp/mnt_ro/new", O_CREAT | O_WRONLY, 0o644);
    f += chk(n, b"create", c, EROFS);
    f += chk(n, b"mkdir", sys_mkdir(c"/tmp/mnt_ro/d", 0o755), EROFS);
    f += chk(
        n,
        b"open wr",
        sys_open(c"/tmp/mnt_ro/f", O_WRONLY, 0),
        EROFS,
    );
    f += chk(n, b"unlink", sys_unlink(c"/tmp/mnt_ro/f"), EROFS);
    f += chk(n, b"chmod", sys_chmod(c"/tmp/mnt_ro/f", 0o600), EROFS);
    f += chk(n, b"truncate", sys_truncate(c"/tmp/mnt_ro/f", 0), EROFS);
    let r = sys_open(c"/tmp/mnt_ro/f", O_RDONLY, 0);
    let mut buf = [0u8; 8];
    f += chk(n, b"read", sys_read(r as u64, buf.as_mut_ptr(), 8), 4);
    sys_close(r as u64);
    f += chk(n, b"remount rw", remount(mp, 0), 0);
    f += chk(n, b"statfs rw", st_flags(mp) & ST_RDONLY, 0);
    let c = sys_open(c"/tmp/mnt_ro/new", O_CREAT | O_WRONLY, 0o644);
    f += chk(n, b"create rw", (c >= 0) as i64, 1);
    sys_close(c as u64);
    sys_unlink(c"/tmp/mnt_ro/new");
    sys_unlink(c"/tmp/mnt_ro/f");
    f += chk(n, b"umount", sys_umount2(mp, 0), 0);
    sys_rmdir(mp);
    // A fresh read-only mount: creation fails from the start
    sys_mkdir(mp, 0o755);
    f += chk(n, b"mount ro", ramfs(mp, MS_RDONLY), 0);
    f += chk(n, b"mkdir ro", sys_mkdir(c"/tmp/mnt_ro/d", 0o755), EROFS);
    sys_umount2(mp, 0);
    sys_rmdir(mp);
    done(n, f);
}

/// Copy /bin/boot_tester2 to `dst` (mode 0755)
fn copy_exe(dst: &CStr) -> bool {
    let src = sys_open(c"/bin/boot_tester2", O_RDONLY, 0);
    let out = sys_open(dst, O_CREAT | O_WRONLY, 0o755);
    if src < 0 || out < 0 {
        return false;
    }
    let mut buf = [0u8; 512];
    loop {
        let r = sys_read(src as u64, buf.as_mut_ptr(), buf.len() as u64);
        if r <= 0 {
            break;
        }
        sys_write(out as u64, buf.as_ptr(), r as u64);
    }
    sys_close(src as u64);
    sys_close(out as u64);
    true
}

/// Exit status of a child that execs `path` (the exec errno if it fails)
fn exec_status(path: &CStr) -> i64 {
    let pid = sys_fork();
    if pid == 0 {
        let argv = [c"boot_tester2"];
        let r = sys_execve(path, &argv, &[]);
        sys_exit((-r) as u64);
    }
    let mut st = 0;
    sys_wait4(pid, &mut st, 0, 0);
    ((st >> 8) & 0xff) as i64
}

/// MS_NOEXEC: execve EACCES; after remount without it the binary runs
fn test_noexec() {
    let n = b"MOUNT_NOEXEC";
    let mp = c"/tmp/mnt_nx";
    let exe = c"/tmp/mnt_nx/prog";
    sys_mkdir(mp, 0o755);
    let mut f = chk(n, b"mount", ramfs(mp, 0), 0);
    f += chk(n, b"copy", copy_exe(exe) as i64, 1);
    f += chk(n, b"remount noexec", remount(mp, MS_NOEXEC), 0);
    f += chk(n, b"statfs", st_flags(mp) & ST_NOEXEC, ST_NOEXEC);
    f += chk(n, b"exec noexec", exec_status(exe), -EACCES);
    f += chk(n, b"remount exec", remount(mp, 0), 0);
    f += chk(n, b"exec", exec_status(exe), 123);
    sys_unlink(exe);
    sys_umount2(mp, 0);
    sys_rmdir(mp);
    done(n, f);
}

/// MS_NODEV: opening a device node is EACCES; without it, it works
fn test_nodev() {
    let n = b"MOUNT_NODEV";
    let mp = c"/tmp/mnt_nd";
    let dev = c"/tmp/mnt_nd/null";
    sys_mkdir(mp, 0o755);
    let mut f = chk(n, b"mount", ramfs(mp, MS_NODEV), 0);
    f += chk(n, b"statfs", st_flags(mp) & ST_NODEV, ST_NODEV);
    // /dev/null: major 1, minor 3
    f += chk(
        n,
        b"mknod",
        sys_mknod(dev, S_IFCHR | 0o666, (1 << 8) | 3),
        0,
    );
    f += chk(n, b"open nodev", sys_open(dev, O_WRONLY, 0), EACCES);
    f += chk(n, b"remount dev", remount(mp, 0), 0);
    let fd = sys_open(dev, O_WRONLY, 0);
    f += chk(n, b"open dev", (fd >= 0) as i64, 1);
    sys_close(fd as u64);
    sys_unlink(dev);
    sys_umount2(mp, 0);
    sys_rmdir(mp);
    done(n, f);
}

/// MOUNT_SYNC_NOSYMFOLLOW: MS_SYNCHRONOUS, MS_DIRSYNC and MS_NOSYMFOLLOW
/// mount (Linux SB_SYNCHRONOUS, SB_DIRSYNC, MNT_NOSYMFOLLOW) and show in
/// statfs (ST_SYNCHRONOUS, ST_NOSYMFOLLOW) and /proc/self/mounts; a
/// symlink on a nosymfollow mount is ELOOP to follow but still readable
fn test_sync_nosymfollow() {
    const MS_SYNCHRONOUS: u64 = 16;
    const MS_DIRSYNC: u64 = 128;
    const MS_NOSYMFOLLOW: u64 = 256;
    const ST_SYNCHRONOUS: i64 = 16;
    const ST_NOSYMFOLLOW: i64 = 0x2000;
    const ELOOP: i64 = -40;
    let n = b"MOUNT_SYNC_NOSYMFOLLOW";
    let mp = c"/tmp/mnt_uns";
    sys_mkdir(mp, 0o755);
    let mut f = chk(n, b"MS_SYNCHRONOUS", ramfs(mp, MS_SYNCHRONOUS), 0);
    f += chk(
        n,
        b"statfs sync",
        st_flags(mp) & ST_SYNCHRONOUS,
        ST_SYNCHRONOUS,
    );
    f += chk(n, b"mounts sync", mounts_opt(b"/tmp/mnt_uns", b",sync"), 1);
    sys_umount2(mp, 0);
    // A second mount of a superblock already mounted (sysfs) leaves its
    // flags alone (Linux applies them to a new superblock only)
    let r = sys_mount(Some(c"sysfs"), mp, Some(c"sysfs"), MS_SYNCHRONOUS, 0);
    f += chk(n, b"sysfs again", r, 0);
    f += chk(n, b"sysfs kept", st_flags(c"/sys") & ST_SYNCHRONOUS, 0);
    sys_umount2(mp, 0);
    f += chk(n, b"MS_DIRSYNC", ramfs(mp, MS_DIRSYNC), 0);
    f += chk(
        n,
        b"mounts dirsync",
        mounts_opt(b"/tmp/mnt_uns", b",dirsync"),
        1,
    );
    sys_umount2(mp, 0);
    f += chk(n, b"MS_NOSYMFOLLOW", ramfs(mp, MS_NOSYMFOLLOW), 0);
    f += chk(
        n,
        b"mounts nosymfollow",
        mounts_opt(b"/tmp/mnt_uns", b",nosymfollow"),
        1,
    );
    f += chk(
        n,
        b"statfs nosymfollow",
        st_flags(mp) & ST_NOSYMFOLLOW,
        ST_NOSYMFOLLOW,
    );
    let target = c"/tmp/mnt_uns/t";
    let fd = sys_open(target, O_CREAT | O_WRONLY, 0o644);
    sys_close(fd as u64);
    sys_symlink(target, c"/tmp/mnt_uns/l");
    let o = sys_open(c"/tmp/mnt_uns/l", O_RDONLY, 0);
    if o >= 0 {
        sys_close(o as u64);
    }
    f += chk(n, b"follow", o, ELOOP);
    // fs.protected_symlinks decides before nosymfollow (Linux pick_link):
    // another user's link in a sticky directory is EACCES, not ELOOP
    sys_chmod(mp, 0o1777);
    hk_syscall::sys_lchown(c"/tmp/mnt_uns/l", 3000, 3000);
    f += chk(n, b"protected before nosymfollow", protected_follow(), -13);
    hk_syscall::sys_lchown(c"/tmp/mnt_uns/l", 0, 0);
    let mut buf = [0u8; 64];
    let r = hk_syscall::sys_readlink(c"/tmp/mnt_uns/l", buf.as_mut_ptr(), 64);
    f += chk(n, b"readlink", r, target.count_bytes() as i64);
    // Remount without it: following works again
    f += chk(n, b"remount", remount(mp, 0), 0);
    let o = sys_open(c"/tmp/mnt_uns/l", O_RDONLY, 0);
    if o >= 0 {
        sys_close(o as u64);
    }
    f += chk(n, b"follow after remount", i64::from(o >= 0), 1);
    sys_umount2(mp, 0);
    sys_rmdir(mp);
    done(n, f);
}

/// 1 if the /proc/self/mounts line of mount point `mp` has `opt` in its
/// options, 0 if not, -1 if there is no such line
fn mounts_opt(mp: &[u8], opt: &[u8]) -> i64 {
    let mut b = [0u8; 8192];
    let len = crate::helpers::read_file(c"/proc/self/mounts", &mut b);
    let mut r = -1;
    for line in b[..len.max(0) as usize].split(|&c| c == b'\n') {
        let mut fields = line.split(|&c| c == b' ');
        if fields.nth(1) != Some(mp) {
            continue;
        }
        let opts = fields.nth(1).unwrap_or(&[]);
        r = i64::from(opts.windows(opt.len()).any(|w| w == opt));
    }
    r
}

/// With fs.protected_symlinks=1, uid 1000 follows /tmp/mnt_uns/l: the
/// errno
fn protected_follow() -> i64 {
    let knob = c"/proc/sys/fs/protected_symlinks";
    let set = |v: &[u8]| {
        let fd = sys_open(knob, O_WRONLY, 0);
        sys_write(fd as u64, v.as_ptr(), 1);
        sys_close(fd as u64);
    };
    set(b"1");
    let pid = sys_fork();
    if pid == 0 {
        sys_setresgid(1000, 1000, 1000);
        sys_setresuid(1000, 1000, 1000);
        let o = sys_open(c"/tmp/mnt_uns/l", O_RDONLY, 0);
        sys_exit(o.unsigned_abs() & 0xff);
    }
    let mut st = 0;
    sys_wait4(pid, &mut st, 0, 0);
    set(b"0");
    -i64::from((st >> 8) & 0xff)
}
