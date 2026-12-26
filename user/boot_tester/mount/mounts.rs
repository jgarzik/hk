//! Mount tree semantics (Linux fs/namespace.c): a walk lands on the
//! topmost mount stacked on a directory, mounts nest inside mounts, and
//! a namespace copy's umount leaves the original namespace alone. Test
//! mounts are ramfs on both kernels.

use crate::harness::{R, check, report_r};
use crate::path::Path;
use core::ffi::CStr;
use hk_syscall::{
    CLONE_NEWNS, O_CREAT, O_RDONLY, O_RDWR, O_WRONLY, Stat, sys_chdir, sys_chroot, sys_close,
    sys_exit, sys_faccessat, sys_fork, sys_getcwd, sys_link, sys_mkdir, sys_mount, sys_open,
    sys_pipe2, sys_pivot_root, sys_read, sys_readlink, sys_rename, sys_rmdir, sys_stat,
    sys_umount2, sys_unlink, sys_unshare, sys_wait4, sys_write,
};

const ENOENT: i64 = -2;
const EBUSY: i64 = -16;
const EXDEV: i64 = -18;
const ENOTDIR: i64 = -20;
const EINVAL: i64 = -22;
const EROFS: i64 = -30;
const MS_RDONLY: u64 = 1;
const MS_REMOUNT: u64 = 32;
const MS_BIND: u64 = 4096;
const MS_MOVE: u64 = 8192;
const MNT_FORCE: u64 = 1;
const MNT_DETACH: u64 = 2;
const MNT_EXPIRE: u64 = 4;
const EAGAIN: i64 = -11;
const ELOOP: i64 = -40;
const MS_REC: u64 = 1 << 14;
const MS_UNBINDABLE: u64 = 1 << 17;

pub fn run_tests() {
    sys_mkdir(c"/tmp", 0o1777); // hk boots without /tmp
    report_r(b"MOUNT_NESTED", nested());
    report_r(b"UNSHARE_UMOUNT_ISOLATED", unshare_umount());
    report_r(b"RENAME_PINNED_TRAP", pinned_trap());
    report_r(b"RENAME_ANCESTOR_MOUNT", ancestor_mount());
    report_r(b"DOTDOT_MOUNT", dotdot_mount());
    report_r(b"DOTDOT_ROOT_OVERMOUNT", dotdot_root_overmount());
    report_r(b"GETCWD_IN_MOUNT", getcwd_in_mount());
    report_r(b"MOUNT_NESTED_BUSY", nested_busy());
    report_r(b"MOUNT_SAME_SB_TWICE", same_sb_twice());
    report_r(b"EXDEV_SAME_SB", exdev_same_sb());
    report_r(b"BIND_VIEW", bind_view());
    report_r(b"RBIND", rbind());
    report_r(b"BIND_RO_REMOUNT", bind_ro());
    report_r(b"BIND_UNBINDABLE", bind_unbindable());
    report_r(b"MOVE_MOUNT", move_mount());
    report_r(b"LAZY_UMOUNT", lazy_umount());
    report_r(b"PIVOT_ROOT_REAL", pivot_real());
    report_r(b"PIVOT_ROOT_DOT_DOT", pivot_dot_dot());
    report_r(b"STATX_MOUNT_ROOT", statx_mount_root());
    report_r(b"RAMFS_MOUNT_MODE", ramfs_mode());
    report_r(b"UMOUNT_BUSY_CWD", busy_cwd());
    report_r(b"UMOUNT_EXPIRE_BUSY", expire_busy());
    report_r(b"UMOUNT_EXPIRE_SUBMOUNT", expire_submount());
    report_r(b"MOUNT_HARDLINK", hardlink());
    report_r(b"ANON_DEV_REUSE", anon_dev());
}

fn ramfs(target: &CStr) -> i64 {
    sys_mount(Some(c"none"), target, Some(c"ramfs"), 0, None)
}

/// st_dev of `p`, or the errno
fn dev(p: &CStr) -> Result<u64, i64> {
    let mut st = Stat::default();
    match sys_stat(p, &mut st) {
        0 => Ok(st.st_dev),
        e => Err(e),
    }
}

fn touch(p: &CStr) -> i64 {
    let fd = sys_open(p, O_CREAT | O_WRONLY, 0o644);
    if fd >= 0 {
        sys_close(fd as u64);
    }
    fd
}

fn nested() -> R {
    let mn = c"/tmp/mn";
    sys_mkdir(mn, 0o755);
    let r = nested_ops(mn);
    // Whatever is still mounted, innermost first
    sys_umount2(c"/tmp/mn/sub", 0);
    for _ in 0..2 {
        sys_umount2(mn, 0);
    }
    sys_rmdir(mn);
    r
}

fn nested_ops(mn: &CStr) -> R {
    let d0 = dev(c"/tmp").map_err(|e| (&b"stat /tmp"[..], e))?;
    check(b"mount 1", ramfs(mn) == 0, -1)?;
    let d1 = dev(mn).map_err(|e| (&b"stat 1"[..], e))?;
    check(b"dev 1", d1 != d0, d1 as i64)?;
    check(b"touch a", touch(c"/tmp/mn/a") >= 0, -1)?;
    // A second mount on the same directory covers the first
    check(b"mount 2", ramfs(mn) == 0, -1)?;
    let d2 = dev(mn).map_err(|e| (&b"stat 2"[..], e))?;
    check(b"dev 2", d2 != d1 && d2 != d0, d2 as i64)?;
    check(b"a hidden", dev(c"/tmp/mn/a") == Err(ENOENT), -1)?;
    // A mount inside the top one
    sys_mkdir(c"/tmp/mn/sub", 0o755);
    check(b"mount sub", ramfs(c"/tmp/mn/sub") == 0, -1)?;
    let d3 = dev(c"/tmp/mn/sub").map_err(|e| (&b"stat sub"[..], e))?;
    check(b"dev sub", d3 != d2, d3 as i64)?;
    check(b"umount sub", sys_umount2(c"/tmp/mn/sub", 0) == 0, -1)?;
    check(b"sub uncovered", dev(c"/tmp/mn/sub") == Ok(d2), -1)?;
    sys_rmdir(c"/tmp/mn/sub");
    // Unmounting the top one uncovers the first, with its file
    let r = sys_umount2(mn, 0);
    check(b"umount 2", r == 0, r)?;
    check(b"dev 1 again", dev(mn) == Ok(d1), -1)?;
    check(b"a back", dev(c"/tmp/mn/a") == Ok(d1), -1)?;
    let r = sys_umount2(mn, 0);
    check(b"umount 1", r == 0, r)?;
    check(b"dev 0 again", dev(mn) == Ok(d0), -1)
}

fn unshare_umount() -> R {
    let ui = c"/tmp/ui";
    sys_mkdir(ui, 0o755);
    if ramfs(ui) != 0 {
        sys_rmdir(ui);
        return Err((b"mount", -1));
    }
    let r = unshare_umount_ops(ui);
    sys_umount2(ui, 0);
    sys_rmdir(ui);
    r
}

fn unshare_umount_ops(ui: &CStr) -> R {
    check(b"touch", touch(c"/tmp/ui/f") >= 0, -1)?;
    let pid = sys_fork();
    if pid == 0 {
        // The copy's umount hides the file in this namespace only
        let code = if sys_unshare(CLONE_NEWNS) != 0 {
            1
        } else if sys_umount2(ui, 0) != 0 {
            2
        } else if dev(c"/tmp/ui/f") != Err(ENOENT) {
            3
        } else {
            0
        };
        sys_exit(code);
    }
    let mut ws = 0i32;
    sys_wait4(pid, Some(&mut ws), 0, None);
    check(b"child", ws == 0, i64::from(ws >> 8))?;
    check(b"still mounted here", dev(c"/tmp/ui/f").is_ok(), -1)
}

/// A rename moves the dentry a cwd holds (Linux d_move): from inside
/// t/a/b, after a -> c, moving c into "z" (its own subtree) is EINVAL,
/// and getcwd shows the new path
fn pinned_trap() -> R {
    for p in [c"/tmp/t", c"/tmp/t/a", c"/tmp/t/a/b"] {
        sys_mkdir(p, 0o755);
    }
    let r = pinned_trap_ops();
    sys_chdir(c"/");
    for p in [c"/tmp/t/c/b/z", c"/tmp/t/c/b", c"/tmp/t/c", c"/tmp/t/a/b"] {
        sys_rmdir(p);
    }
    sys_rmdir(c"/tmp/t/a");
    sys_rmdir(c"/tmp/t");
    r
}

fn pinned_trap_ops() -> R {
    let r = sys_chdir(c"/tmp/t/a/b");
    check(b"chdir", r == 0, r)?;
    let r = sys_rename(c"/tmp/t/a", c"/tmp/t/c");
    check(b"rename a c", r == 0, r)?;
    let r = sys_rename(c"/tmp/t/c", c"z");
    check(b"rename into own subtree", r == EINVAL, r)?;
    let mut buf = [0u8; 64];
    let n = sys_getcwd(&mut buf);
    let want = b"/tmp/t/c/b\0";
    check(
        b"getcwd",
        n == want.len() as i64 && buf[..want.len()] == *want,
        n,
    )
}

/// A mount below a renamed directory stays reachable at the new path
fn ancestor_mount() -> R {
    for p in [c"/tmp/ra", c"/tmp/ra/x", c"/tmp/ra/x/m"] {
        sys_mkdir(p, 0o755);
    }
    let r = ancestor_mount_ops();
    for p in [c"/tmp/ra/y/m", c"/tmp/ra/x/m"] {
        sys_unlink(c"/tmp/ra/y/m/f");
        sys_umount2(p, 0);
        sys_rmdir(p);
    }
    for p in [c"/tmp/ra/y", c"/tmp/ra/x", c"/tmp/ra"] {
        sys_rmdir(p);
    }
    r
}

fn ancestor_mount_ops() -> R {
    check(b"mount", ramfs(c"/tmp/ra/x/m") == 0, -1)?;
    let dm = dev(c"/tmp/ra/x/m").map_err(|e| (&b"stat m"[..], e))?;
    check(b"touch", touch(c"/tmp/ra/x/m/f") >= 0, -1)?;
    let r = sys_rename(c"/tmp/ra/x", c"/tmp/ra/y");
    check(b"rename x y", r == 0, r)?;
    check(b"m still mounted", dev(c"/tmp/ra/y/m") == Ok(dm), -1)?;
    check(b"file reachable", dev(c"/tmp/ra/y/m/f") == Ok(dm), -1)
}

/// st_dev and st_ino of `p`
fn id(p: &CStr) -> Result<(u64, u64), i64> {
    let mut st = Stat::default();
    match sys_stat(p, &mut st) {
        0 => Ok((st.st_dev, st.st_ino)),
        e => Err(e),
    }
}

/// `want` (NUL included) is what getcwd returns
fn cwd_is(want: &[u8]) -> bool {
    let mut buf = [0u8; 64];
    let n = sys_getcwd(&mut buf);
    n == want.len() as i64 && buf[..want.len()] == *want
}

/// ".." at a mount's root leaves the mount (Linux follow_dotdot): to
/// the directory holding the mountpoint, by stat, chdir and getcwd
fn dotdot_mount() -> R {
    let dm = c"/tmp/dm";
    sys_mkdir(dm, 0o755);
    let r = (|| {
        check(b"mount", ramfs(dm) == 0, -1)?;
        let tmp = id(c"/tmp").map_err(|e| (&b"stat /tmp"[..], e))?;
        check(b"stat dm/..", id(c"/tmp/dm/..") == Ok(tmp), -1)?;
        let root = id(c"/").map_err(|e| (&b"stat /"[..], e))?;
        check(b"stat /proc/..", id(c"/proc/..") == Ok(root), -1)?;
        check(b"chdir dm", sys_chdir(dm) == 0, -1)?;
        check(b"chdir ..", sys_chdir(c"..") == 0, -1)?;
        check(b"getcwd", cwd_is(b"/tmp\0"), -1)
    })();
    sys_chdir(c"/");
    sys_umount2(dm, 0);
    sys_rmdir(dm);
    r
}

/// ".." at a root that something was mounted on afterwards steps onto
/// that mount (Linux follow_dotdot's in_root, then step_into's
/// handle_mounts), and ".." at the root of that mount stays there
/// (choose_mountpoint stops at the root): in a chroot to /tmp/om with
/// a ramfs then mounted on "/", "/under" is the covered directory's
/// file, "/../under" and "/../../under" are looked up in the ramfs
fn dotdot_root_overmount() -> R {
    sys_mkdir(c"/tmp/om", 0o755);
    touch(c"/tmp/om/under");
    let pid = sys_fork();
    if pid == 0 {
        sys_exit(overmount_child() as u64);
    }
    let mut ws = 0i32;
    sys_wait4(pid, Some(&mut ws), 0, None);
    sys_unlink(c"/tmp/om/under");
    sys_rmdir(c"/tmp/om");
    check(b"child", ws == 0, i64::from(ws >> 8))
}

/// 0, or the step that failed
fn overmount_child() -> i32 {
    if sys_unshare(CLONE_NEWNS) != 0 {
        return 1;
    }
    if sys_chroot(c"/tmp/om") != 0 || sys_chdir(c"/") != 0 {
        return 2;
    }
    if ramfs(c"/") != 0 {
        return 3;
    }
    let mut st = Stat::default();
    if sys_stat(c"/under", &mut st) != 0 {
        return 4;
    }
    if sys_stat(c"/../under", &mut st) != ENOENT {
        return 5;
    }
    if sys_chdir(c"/..") != 0 || sys_stat(c"../under", &mut st) != ENOENT {
        return 6;
    }
    if sys_stat(c"under", &mut st) != ENOENT {
        return 7;
    }
    0
}

/// getcwd and /proc/self/fd links name files inside a mount by their
/// full path (Linux d_path climbs mounts); a removed file's link says
/// " (deleted)", a removed cwd is ENOENT
fn getcwd_in_mount() -> R {
    let gm = c"/tmp/gm";
    sys_mkdir(gm, 0o755);
    let r = (|| {
        check(b"mount", ramfs(gm) == 0, -1)?;
        sys_mkdir(c"/tmp/gm/sub", 0o755);
        check(b"chdir", sys_chdir(c"/tmp/gm/sub") == 0, -1)?;
        check(b"getcwd", cwd_is(b"/tmp/gm/sub\0"), -1)?;
        let fd = sys_open(c"f", O_CREAT | O_WRONLY, 0o644);
        check(b"create", fd >= 0, fd)?;
        let link: Path = Path::new().with(b"/proc/self/fd/").with(fd);
        let mut buf = [0u8; 64];
        let r = sys_readlink(&link, &mut buf);
        let want = b"/tmp/gm/sub/f";
        let ok = r == want.len() as i64 && buf[..want.len()] == *want;
        sys_unlink(c"f");
        let r2 = sys_readlink(&link, &mut buf);
        let del = b"/tmp/gm/sub/f (deleted)";
        let ok2 = r2 == del.len() as i64 && buf[..del.len()] == *del;
        sys_close(fd as u64);
        check(b"PROC_FD_LINK_MOUNT", ok, r)?;
        check(b"fd link deleted", ok2, r2)?;
        sys_rmdir(c"/tmp/gm/sub");
        let mut b2 = [0u8; 64];
        let r = sys_getcwd(&mut b2);
        check(b"getcwd removed", r == ENOENT, r)
    })();
    sys_chdir(c"/");
    sys_rmdir(c"/tmp/gm/sub");
    sys_umount2(gm, 0);
    sys_rmdir(gm);
    r
}

/// A mount with a mount inside it is busy (Linux may_umount_tree)
fn nested_busy() -> R {
    let nb = c"/tmp/nb";
    sys_mkdir(nb, 0o755);
    let r = (|| {
        check(b"mount", ramfs(nb) == 0, -1)?;
        sys_mkdir(c"/tmp/nb/in", 0o755);
        check(b"mount in", ramfs(c"/tmp/nb/in") == 0, -1)?;
        let r = sys_umount2(nb, 0);
        check(b"umount outer", r == EBUSY, r)?;
        let r = sys_umount2(c"/tmp/nb/in", 0);
        check(b"umount inner", r == 0, r)?;
        let r = sys_umount2(nb, 0);
        check(b"umount outer after", r == 0, r)
    })();
    sys_umount2(c"/tmp/nb/in", 0);
    sys_umount2(nb, 0);
    sys_rmdir(c"/tmp/nb/in");
    sys_rmdir(nb);
    r
}

/// A file system whose one superblock is already mounted on a point is
/// not mounted there again (Linux do_add_mount: EBUSY); another
/// superblock stacks
fn same_sb_twice() -> R {
    let d = c"/tmp/ssb";
    sys_mkdir(d, 0o755);
    let sysfs = || sys_mount(Some(c"sysfs"), d, Some(c"sysfs"), 0, None);
    let r = (|| {
        let r = sysfs();
        check(b"sysfs", r == 0, r)?;
        let r = sysfs();
        check(b"sysfs again", r == EBUSY, r)?;
        let r = ramfs(d);
        check(b"ramfs over it", r == 0, r)?;
        let r = ramfs(d);
        check(b"ramfs again", r == 0, r)?;
        // The sysfs mount is no longer the top one: its superblock stacks
        let r = sysfs();
        check(b"sysfs on ramfs", r == 0, r)
    })();
    while sys_umount2(d, 0) == 0 {}
    sys_rmdir(d);
    r
}

/// link and rename across two mounts of one superblock (devtmpfs, a
/// single instance on both kernels) are EXDEV (Linux compares mounts);
/// EXDEV comes before the source lookup, so nothing in /dev changes
fn exdev_same_sb() -> R {
    let (a, b) = (c"/tmp/x1", c"/tmp/x2");
    sys_mkdir(a, 0o755);
    sys_mkdir(b, 0o755);
    let dt = |t: &CStr| sys_mount(Some(c"devtmpfs"), t, Some(c"devtmpfs"), 0, None);
    let r = (|| {
        check(b"mount 1", dt(a) == 0, -1)?;
        check(b"mount 2", dt(b) == 0, -1)?;
        let r = sys_link(c"/tmp/x1/null", c"/tmp/x2/hk_exdev");
        check(b"link", r == EXDEV, r)?;
        let r = sys_rename(c"/tmp/x1/hk_none", c"/tmp/x2/hk_none2");
        check(b"rename", r == EXDEV, r)?;
        let r = sys_rename(c"/tmp/x1/hk_none", c"/tmp/x1/hk_none2");
        check(b"same mount", r == ENOENT, r)
    })();
    sys_umount2(a, 0);
    sys_umount2(b, 0);
    sys_rmdir(a);
    sys_rmdir(b);
    r
}

fn bind(src: &CStr, dst: &CStr, extra: u64) -> i64 {
    sys_mount(Some(src), dst, None, MS_BIND | extra, None)
}

/// A bind mount shows the source directory (or file) at the target:
/// same inodes both ways, the source's path as its mountinfo root, a
/// directory only on a directory (ENOTDIR), EXDEV between the two
fn bind_view() -> R {
    for p in [c"/tmp/bs", c"/tmp/bs/sub", c"/tmp/bt"] {
        sys_mkdir(p, 0o755);
    }
    touch(c"/tmp/bs/sub/f");
    touch(c"/tmp/bfile");
    touch(c"/tmp/btgt");
    let r = (|| {
        check(b"bind", bind(c"/tmp/bs/sub", c"/tmp/bt", 0) == 0, -1)?;
        let a = id(c"/tmp/bs/sub/f").map_err(|e| (&b"stat src"[..], e))?;
        check(b"same inode", id(c"/tmp/bt/f") == Ok(a), -1)?;
        check(b"create through", touch(c"/tmp/bt/g") >= 0, -1)?;
        check(b"seen at source", id(c"/tmp/bs/sub/g").is_ok(), -1)?;
        let r = sys_rename(c"/tmp/bt/g", c"/tmp/bs/sub/g2");
        check(b"rename across", r == EXDEV, r)?;
        let mut buf = [0u8; 8192];
        let n = crate::mount::mountinfo::slurp_pub(c"/proc/self/mountinfo", &mut buf);
        let root_ok = buf[..n]
            .split(|&c| c == b'\n')
            .find(|l| l.split(|&c| c == b' ').nth(4) == Some(b"/tmp/bt"))
            .is_some_and(|l| l.split(|&c| c == b' ').nth(3) == Some(b"/tmp/bs/sub"));
        check(b"mountinfo root", root_ok, n as i64)?;
        check(
            b"file on file",
            bind(c"/tmp/bfile", c"/tmp/btgt", 0) == 0,
            -1,
        )?;
        let r = bind(c"/tmp/bs", c"/tmp/bfile", 0);
        check(b"dir on file", r == ENOTDIR, r)
    })();
    sys_umount2(c"/tmp/btgt", 0);
    sys_umount2(c"/tmp/bt", 0);
    for p in [
        c"/tmp/bs/sub/f",
        c"/tmp/bs/sub/g",
        c"/tmp/bfile",
        c"/tmp/btgt",
    ] {
        sys_unlink(p);
    }
    for p in [c"/tmp/bs/sub", c"/tmp/bs", c"/tmp/bt"] {
        sys_rmdir(p);
    }
    r
}

/// MS_BIND copies one mount; MS_BIND|MS_REC the mounts below it too
fn rbind() -> R {
    for p in [c"/tmp/rb_s", c"/tmp/rb_s/m", c"/tmp/rb_t", c"/tmp/rb_u"] {
        sys_mkdir(p, 0o755);
    }
    let r = (|| {
        check(b"mount", ramfs(c"/tmp/rb_s/m") == 0, -1)?;
        check(b"touch", touch(c"/tmp/rb_s/m/x") >= 0, -1)?;
        check(b"bind", bind(c"/tmp/rb_s", c"/tmp/rb_t", 0) == 0, -1)?;
        check(b"bind: not below", dev(c"/tmp/rb_t/m/x") == Err(ENOENT), -1)?;
        check(b"rbind", bind(c"/tmp/rb_s", c"/tmp/rb_u", MS_REC) == 0, -1)?;
        check(b"rbind: below", dev(c"/tmp/rb_u/m/x").is_ok(), -1)
    })();
    for p in [c"/tmp/rb_u/m", c"/tmp/rb_u", c"/tmp/rb_t"] {
        sys_umount2(p, 0);
    }
    sys_unlink(c"/tmp/rb_s/m/x");
    sys_umount2(c"/tmp/rb_s/m", 0);
    for p in [c"/tmp/rb_s/m", c"/tmp/rb_s", c"/tmp/rb_t", c"/tmp/rb_u"] {
        sys_rmdir(p);
    }
    r
}

/// MS_REMOUNT|MS_BIND|MS_RDONLY makes one mount read-only, not its
/// filesystem; EBUSY while a file is open for writing through it
fn bind_ro() -> R {
    for p in [c"/tmp/ro_s", c"/tmp/ro_t"] {
        sys_mkdir(p, 0o755);
    }
    touch(c"/tmp/ro_s/f");
    let r = (|| {
        check(b"bind", bind(c"/tmp/ro_s", c"/tmp/ro_t", 0) == 0, -1)?;
        let fd = sys_open(c"/tmp/ro_t/f", O_WRONLY, 0);
        check(b"open w", fd >= 0, fd)?;
        let r = bind(c"none", c"/tmp/ro_t", MS_REMOUNT | MS_RDONLY);
        sys_close(fd as u64);
        check(b"busy", r == -16, r)?;
        let r = bind(c"none", c"/tmp/ro_t", MS_REMOUNT | MS_RDONLY);
        check(b"remount ro", r == 0, r)?;
        let r = touch(c"/tmp/ro_t/h");
        check(b"create via ro", r == EROFS, r)?;
        let r = sys_faccessat(-100, c"/tmp/ro_t/f", 2);
        check(b"access W_OK", r == EROFS, r)?;
        check(b"source still rw", touch(c"/tmp/ro_s/h") >= 0, -1)?;
        let r = bind(c"none", c"/tmp/ro_t", MS_REMOUNT);
        check(b"remount rw", r == 0, r)?;
        let r = touch(c"/tmp/ro_t/h2");
        check(b"create via rw", r >= 0, r)
    })();
    sys_umount2(c"/tmp/ro_t", 0);
    for p in [c"/tmp/ro_s/f", c"/tmp/ro_s/h", c"/tmp/ro_s/h2"] {
        sys_unlink(p);
    }
    for p in [c"/tmp/ro_s", c"/tmp/ro_t"] {
        sys_rmdir(p);
    }
    r
}

/// An unbindable mount cannot be bound (EINVAL) and is left out of an
/// rbind of a tree holding it
fn bind_unbindable() -> R {
    for p in [c"/tmp/ubp", c"/tmp/ubp/u", c"/tmp/ubq", c"/tmp/ub2"] {
        sys_mkdir(p, 0o755);
    }
    let r = (|| {
        check(b"mount", ramfs(c"/tmp/ubp/u") == 0, -1)?;
        let r = sys_mount(None, c"/tmp/ubp/u", None, MS_UNBINDABLE, None);
        check(b"make unbindable", r == 0, r)?;
        let r = bind(c"/tmp/ubp/u", c"/tmp/ub2", 0);
        check(b"bind it", r == EINVAL, r)?;
        check(
            b"rbind parent",
            bind(c"/tmp/ubp", c"/tmp/ubq", MS_REC) == 0,
            -1,
        )?;
        let top = dev(c"/tmp/ubq").map_err(|e| (&b"stat"[..], e))?;
        check(b"left out", dev(c"/tmp/ubq/u") == Ok(top), -1)
    })();
    sys_umount2(c"/tmp/ubq", 0);
    sys_umount2(c"/tmp/ub2", 0);
    sys_umount2(c"/tmp/ubp/u", 0);
    for p in [c"/tmp/ubp/u", c"/tmp/ubp", c"/tmp/ubq", c"/tmp/ub2"] {
        sys_rmdir(p);
    }
    r
}

fn mv(src: &CStr, dst: &CStr) -> i64 {
    sys_mount(Some(src), dst, None, MS_MOVE, None)
}

/// MS_MOVE takes a mount (with what is in it) to a new place; not into
/// its own subtree (ELOOP), only a mount's root moves, and a directory
/// only onto a directory (EINVAL, Linux do_move_mount)
fn move_mount() -> R {
    for p in [c"/tmp/mv_a", c"/tmp/mv_b"] {
        sys_mkdir(p, 0o755);
    }
    touch(c"/tmp/mv_file");
    let r = (|| {
        check(b"mount", ramfs(c"/tmp/mv_a") == 0, -1)?;
        check(b"touch", touch(c"/tmp/mv_a/f") >= 0, -1)?;
        let r = mv(c"/tmp/mv_a", c"/tmp/mv_b");
        check(b"move", r == 0, r)?;
        check(b"there", dev(c"/tmp/mv_b/f").is_ok(), -1)?;
        check(b"gone here", dev(c"/tmp/mv_a/f") == Err(ENOENT), -1)?;
        let r = mv(c"/tmp/mv_b", c"/tmp/mv_file");
        check(b"dir onto file", r == EINVAL, r)?;
        sys_mkdir(c"/tmp/mv_b/in", 0o755);
        let r = mv(c"/tmp/mv_b", c"/tmp/mv_b/in");
        check(b"into itself", r == ELOOP, r)?;
        let r = mv(c"/tmp/mv_b/in", c"/tmp/mv_a");
        check(b"not a mount root", r == EINVAL, r)
    })();
    sys_unlink(c"/tmp/mv_b/f");
    sys_unlink(c"/tmp/mv_file");
    sys_rmdir(c"/tmp/mv_b/in");
    sys_umount2(c"/tmp/mv_b", 0);
    sys_umount2(c"/tmp/mv_a", 0);
    for p in [c"/tmp/mv_a", c"/tmp/mv_b"] {
        sys_rmdir(p);
    }
    r
}

/// umount2: a busy tree is EBUSY, with MNT_FORCE too; MNT_DETACH takes
/// it all away at once while an open file keeps working; MNT_EXPIRE
/// marks first (EAGAIN), then unmounts, and is EINVAL with MNT_DETACH
fn lazy_umount() -> R {
    sys_mkdir(c"/tmp/lz", 0o755);
    sys_mkdir(c"/tmp/ex", 0o755);
    let r = (|| {
        check(b"mount", ramfs(c"/tmp/lz") == 0, -1)?;
        sys_mkdir(c"/tmp/lz/sub", 0o755);
        check(b"mount sub", ramfs(c"/tmp/lz/sub") == 0, -1)?;
        let fd = sys_open(c"/tmp/lz/sub/f", O_CREAT | O_RDWR, 0o644);
        check(b"open", fd >= 0, fd)?;
        let r = sys_umount2(c"/tmp/lz", 0);
        check(b"busy", r == EBUSY, r)?;
        let r = sys_umount2(c"/tmp/lz", MNT_FORCE);
        check(b"force busy", r == EBUSY, r)?;
        let r = sys_umount2(c"/tmp/lz", MNT_DETACH);
        check(b"detach", r == 0, r)?;
        check(b"tree gone", dev(c"/tmp/lz/sub") == Err(ENOENT), -1)?;
        let w = sys_write(fd as u64, b"x");
        sys_close(fd as u64);
        check(b"fd still works", w == 1, w)?;
        check(b"mount ex", ramfs(c"/tmp/ex") == 0, -1)?;
        let ex = c"/tmp/ex";
        let r = sys_umount2(ex, MNT_EXPIRE | MNT_DETACH);
        check(b"expire+detach", r == EINVAL, r)?;
        let r = sys_umount2(ex, MNT_EXPIRE);
        check(b"expire mark", r == EAGAIN, r)?;
        let r = sys_umount2(ex, MNT_EXPIRE);
        check(b"expire", r == 0, r)
    })();
    sys_umount2(c"/tmp/lz/sub", MNT_DETACH);
    sys_umount2(c"/tmp/lz", MNT_DETACH);
    sys_umount2(c"/tmp/ex", 0);
    sys_rmdir(c"/tmp/lz");
    sys_rmdir(c"/tmp/ex");
    r
}

/// pivot_root in a fresh namespace (Linux 6.8 refuses a root mount with
/// no parent, so the root is first a mount moved onto "/" and chrooted
/// into): the new root's mount becomes "/", the old one appears at
/// put_old, and the caller's root and cwd follow
fn pivot_real() -> R {
    let pid = sys_fork();
    if pid == 0 {
        sys_exit(pivot_child() as u64);
    }
    let mut ws = 0i32;
    sys_wait4(pid, Some(&mut ws), 0, None);
    check(b"child", ws == 0, i64::from(ws >> 8))
}

/// 0, or the step that failed
fn pivot_child() -> i32 {
    if sys_unshare(CLONE_NEWNS) != 0 {
        return 1;
    }
    sys_mkdir(c"/tmp/pr", 0o755);
    if ramfs(c"/tmp/pr") != 0 || sys_chdir(c"/tmp/pr") != 0 {
        return 2;
    }
    if mv(c".", c"/") != 0 || sys_chroot(c".") != 0 {
        return 3;
    }
    sys_mkdir(c"/new", 0o755);
    if ramfs(c"/new") != 0 {
        return 4;
    }
    sys_mkdir(c"/new/old", 0o755);
    touch(c"/new/marker");
    let old_dev = dev(c"/");
    if sys_pivot_root(c"/new", c"/new/old") != 0 {
        return 5;
    }
    if dev(c"/marker").is_err() {
        return 6;
    }
    // The old root, with its "new" directory now uncovered
    if dev(c"/old") != old_dev || dev(c"/old/new/marker") != Err(ENOENT) {
        return 7;
    }
    let mut buf = [0u8; 8];
    if sys_getcwd(&mut buf) != 2 || buf[0] != b'/' {
        return 8;
    }
    0
}

/// Linux/systemd pivot_root(".", ".") + umount2(".", MNT_DETACH) +
/// mount(NULL, "/", NULL, MS_REC|MS_SHARED, NULL): verifies LOOKUP_MOUNTPOINT
/// crosses the stacked old-root overmount at "." so umount2 detaches the old
/// root rather than the new root.
fn pivot_dot_dot() -> R {
    let pid = sys_fork();
    if pid == 0 {
        sys_exit(pivot_dot_dot_child() as u64);
    }
    let mut ws = 0i32;
    sys_wait4(pid, Some(&mut ws), 0, None);
    check(b"child", ws == 0, i64::from(ws >> 8))
}

fn pivot_dot_dot_child() -> i32 {
    const MS_REC: u64 = 1 << 14;
    const MS_SHARED: u64 = 1 << 20;
    if sys_unshare(CLONE_NEWNS) != 0 {
        return 1;
    }
    sys_mkdir(c"/tmp/pdd", 0o755);
    if ramfs(c"/tmp/pdd") != 0 || sys_chdir(c"/tmp/pdd") != 0 {
        return 2;
    }
    if mv(c".", c"/") != 0 || sys_chroot(c".") != 0 {
        return 3;
    }
    sys_mkdir(c"/new", 0o755);
    if ramfs(c"/new") != 0 {
        return 4;
    }
    touch(c"/new/pdd_marker");
    if sys_chdir(c"/new") != 0 {
        return 5;
    }
    if sys_pivot_root(c".", c".") != 0 {
        return 6;
    }
    if sys_umount2(c".", 2 /* MNT_DETACH */) != 0 {
        return 7;
    }
    // New root "/" must still be mounted (old root was detached, not new root)
    if sys_mount(None, c"/", None, MS_REC | MS_SHARED, None) != 0 {
        return 8;
    }
    if dev(c"/pdd_marker").is_err() {
        return 9;
    }
    0
}

/// statx(2) reports STATX_ATTR_MOUNT_ROOT in stx_attributes_mask and sets it
/// in stx_attributes only on mount roots (Linux vfs_statx).
fn statx_mount_root() -> R {
    use hk_syscall::{AT_FDCWD, Statx, sys_statx};
    const STATX_ATTR_MOUNT_ROOT: u64 = 0x2000;
    const STATX_BASIC_STATS: u32 = 0x07ff;
    let d = c"/tmp/stx_mr";
    let sub = c"/tmp/stx_mr/sub";
    sys_mkdir(d, 0o755);
    if ramfs(d) != 0 {
        sys_rmdir(d);
        return Err((b"mount", -1));
    }
    sys_mkdir(sub, 0o755);
    let mut s_root = Statx::default();
    let mut s_sub = Statx::default();
    let r1 = sys_statx(AT_FDCWD, d, 0, STATX_BASIC_STATS, &mut s_root);
    let r2 = sys_statx(AT_FDCWD, sub, 0, STATX_BASIC_STATS, &mut s_sub);
    sys_rmdir(sub);
    sys_umount2(d, 0);
    sys_rmdir(d);
    check(b"statx root", r1 == 0, r1)?;
    check(b"statx sub", r2 == 0, r2)?;
    check(
        b"root mask",
        s_root.stx_attributes_mask & STATX_ATTR_MOUNT_ROOT != 0,
        s_root.stx_attributes_mask as i64,
    )?;
    check(
        b"root attr",
        s_root.stx_attributes & STATX_ATTR_MOUNT_ROOT != 0,
        s_root.stx_attributes as i64,
    )?;
    check(
        b"sub mask",
        s_sub.stx_attributes_mask & STATX_ATTR_MOUNT_ROOT != 0,
        s_sub.stx_attributes_mask as i64,
    )?;
    check(
        b"sub attr clear",
        s_sub.stx_attributes & STATX_ATTR_MOUNT_ROOT == 0,
        s_sub.stx_attributes as i64,
    )
}

/// ramfs takes mode= for its root (Linux ramfs_parse_param) and
/// ignores options it does not know
fn ramfs_mode() -> R {
    let d = c"/tmp/rm";
    sys_mkdir(d, 0o755);
    let opts = c"mode=0710,whatever=1";
    let r = sys_mount(Some(c"none"), d, Some(c"ramfs"), 0, Some(opts));
    let mut st = Stat::default();
    let s = sys_stat(d, &mut st);
    sys_umount2(d, 0);
    sys_rmdir(d);
    check(b"mount", r == 0, r)?;
    check(
        b"mode",
        s == 0 && st.st_mode == 0o40710,
        i64::from(st.st_mode),
    )
}

/// A process standing in a mount (its cwd) makes it busy (Linux counts
/// every reference: the fs struct's path pins the mount)
fn busy_cwd() -> R {
    let d = c"/tmp/ubc";
    sys_mkdir(d, 0o755);
    if ramfs(d) != 0 {
        sys_rmdir(d);
        return Err((b"mount", -1));
    }
    let (mut go, mut ready) = ([0i32; 2], [0i32; 2]);
    sys_pipe2(&mut go, 0);
    sys_pipe2(&mut ready, 0);
    let pid = sys_fork();
    if pid == 0 {
        let mut b = [0u8; 1];
        sys_chdir(d);
        sys_write(ready[1] as u64, b"r");
        sys_read(go[0] as u64, &mut b);
        sys_exit(0);
    }
    let mut b = [0u8; 1];
    sys_read(ready[0] as u64, &mut b);
    let busy = sys_umount2(d, 0);
    sys_write(go[1] as u64, b"g");
    let mut ws = 0i32;
    sys_wait4(pid, Some(&mut ws), 0, None);
    for f in [go[0], go[1], ready[0], ready[1]] {
        sys_close(f as u64);
    }
    let after = sys_umount2(d, 0);
    sys_rmdir(d);
    check(b"busy", busy == EBUSY, busy)?;
    check(b"umount after", after == 0, after)
}

/// MNT_EXPIRE: a busy mount is EBUSY (not marked); use between the two
/// calls (an open, a lookup) clears the mark (Linux mntput), so the
/// next one marks again
fn expire_busy() -> R {
    let d = c"/tmp/exb";
    sys_mkdir(d, 0o755);
    if ramfs(d) != 0 {
        sys_rmdir(d);
        return Err((b"mount", -1));
    }
    let r = (|| {
        let fd = sys_open(c"/tmp/exb/f", O_CREAT | O_WRONLY, 0o644);
        let busy = sys_umount2(d, MNT_EXPIRE);
        sys_close(fd as u64);
        check(b"busy", busy == EBUSY, busy)?;
        let r = sys_umount2(d, MNT_EXPIRE);
        check(b"mark", r == EAGAIN, r)?;
        let fd = sys_open(c"/tmp/exb/f", O_RDONLY, 0);
        sys_close(fd as u64);
        let r = sys_umount2(d, MNT_EXPIRE);
        check(b"used: marked again", r == EAGAIN, r)?;
        // A path lookup is a use too (path_put), not only an open file
        let mut st = Stat::default();
        sys_stat(c"/tmp/exb/f", &mut st);
        let r = sys_umount2(d, MNT_EXPIRE);
        check(b"stat: marked again", r == EAGAIN, r)?;
        let r = sys_umount2(d, MNT_EXPIRE);
        check(b"expire", r == 0, r)
    })();
    sys_umount2(d, 0);
    sys_rmdir(d);
    r
}

/// MNT_EXPIRE on a mount with a submount is EBUSY, never a mark
/// (Linux do_umount: !list_empty(mnt_mounts)); with the submount gone
/// it marks (EAGAIN), then unmounts; with MNT_DETACH it is EINVAL
fn expire_submount() -> R {
    let d = c"/tmp/exs";
    let sub = c"/tmp/exs/sub";
    sys_mkdir(d, 0o755);
    if ramfs(d) != 0 {
        sys_rmdir(d);
        return Err((b"mount", -1));
    }
    let r = (|| {
        sys_mkdir(sub, 0o755);
        check(b"mount sub", ramfs(sub) == 0, -1)?;
        let r = sys_umount2(d, MNT_EXPIRE | MNT_DETACH);
        check(b"expire+detach", r == EINVAL, r)?;
        let r = sys_umount2(d, MNT_EXPIRE);
        check(b"submount busy", r == EBUSY, r)?;
        let r = sys_umount2(d, MNT_EXPIRE);
        check(b"still busy", r == EBUSY, r)?;
        let r = sys_umount2(sub, 0);
        check(b"umount sub", r == 0, r)?;
        let r = sys_umount2(d, MNT_EXPIRE);
        check(b"mark", r == EAGAIN, r)?;
        let r = sys_umount2(d, MNT_EXPIRE);
        check(b"expire", r == 0, r)
    })();
    sys_umount2(sub, MNT_DETACH);
    sys_umount2(d, MNT_DETACH);
    sys_rmdir(d);
    r
}

/// A filesystem without a device gets an anonymous device number
/// (Linux set_anon_super: major 0, the lowest free minor from 1), given
/// back at its shutdown (kill_anon_super), so the next one reuses it
fn anon_dev() -> R {
    let p = c"/tmp/anon_dev";
    sys_mkdir(p, 0o755);
    let major = |d: u64| ((d >> 8) & 0xfff) | ((d >> 32) & !0xfff);
    let minor = |d: u64| (d & 0xff) | ((d >> 12) & !0xff);
    let once = || -> Result<u64, i64> {
        let m = ramfs(p);
        if m != 0 {
            return Err(m);
        }
        let d = dev(p);
        sys_umount2(p, 0);
        d
    };
    let r = (|| {
        let a = once().map_err(|e| (&b"mount 1"[..], e))?;
        let b = once().map_err(|e| (&b"mount 2"[..], e))?;
        check(b"anonymous major", major(a) == 0, major(a) as i64)?;
        check(b"minor from 1", minor(a) >= 1, minor(a) as i64)?;
        check(b"reused", a == b, b as i64)
    })();
    sys_rmdir(p);
    r
}

/// Hard links are different mountpoints: a bind on one leaves the other
/// showing the file, and it can be unlinked
fn hardlink() -> R {
    touch(c"/tmp/hl_a");
    sys_link(c"/tmp/hl_a", c"/tmp/hl_b");
    let fd = sys_open(c"/tmp/hl_src", O_CREAT | O_WRONLY, 0o644);
    sys_write(fd as u64, b"S");
    sys_close(fd as u64);
    let r = (|| {
        check(b"bind", bind(c"/tmp/hl_src", c"/tmp/hl_a", 0) == 0, -1)?;
        let mut b = [0u8; 4];
        let fd = sys_open(c"/tmp/hl_b", O_RDONLY, 0);
        let n = sys_read(fd as u64, &mut b);
        sys_close(fd as u64);
        check(b"other link unbound", n == 0, n)?;
        let r = sys_unlink(c"/tmp/hl_b");
        check(b"unlink other", r == 0, r)
    })();
    sys_umount2(c"/tmp/hl_a", 0);
    for p in [c"/tmp/hl_a", c"/tmp/hl_b", c"/tmp/hl_src"] {
        sys_unlink(p);
    }
    r
}
