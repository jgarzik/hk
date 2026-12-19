//! Mount propagation (Linux fs/pnode.c, Documentation/filesystems/
//! sharedsubtree.rst): peers see each other's mounts and umounts, a
//! slave receives but does not send, private and unbindable mounts
//! take no part, an unshared namespace's copies stay peers; mountinfo
//! shows shared:N / master:N. Test mounts are ramfs on both kernels.

use crate::harness::{R, check, report_r};
use crate::path::Path;
use core::ffi::CStr;
use hk_syscall::{
    CLONE_NEWNS, CLONE_NEWUSER, O_CREAT, O_RDONLY, O_WRONLY, Stat, sys_chdir, sys_chroot,
    sys_close, sys_exit, sys_fork, sys_fstatat, sys_mkdir, sys_mount, sys_open, sys_pipe,
    sys_pivot_root, sys_read, sys_rmdir, sys_stat, sys_umount2, sys_unshare, sys_wait4, sys_write,
};

const ENOENT: i64 = -2;
const EINVAL: i64 = -22;
const MS_BIND: u64 = 4096;
const MS_REC: u64 = 1 << 14;
const MS_UNBINDABLE: u64 = 1 << 17;
const MS_PRIVATE: u64 = 1 << 18;
const MS_SLAVE: u64 = 1 << 19;
const MS_SHARED: u64 = 1 << 20;
const MNT_DETACH: u64 = 2;

pub fn run_tests() {
    sys_mkdir(c"/tmp", 0o1777); // hk boots without /tmp
    report_r(b"PROPAG_SHARED_BIND", shared_bind());
    report_r(b"PROPAG_SLAVE_ONEWAY", slave_oneway());
    report_r(b"PROPAG_PRIVATE", private());
    report_r(b"PROPAG_UNBINDABLE", unbindable());
    report_r(b"PROPAG_UNSHARE_PEER", unshare_peer());
    // Linux 6.17..7.2 lost it (406fea799925; fixed by 1ab8904ae61b)
    if crate::helpers::linux_at_least(7, 3) {
        report_r(b"PROPAG_UNSHARE_UNBINDABLE", unshare_unbindable());
    } else {
        crate::helpers::skip(b"PROPAG_UNSHARE_UNBINDABLE", b"Linux 7.3 fix");
    }
    report_r(b"PROPAG_SLAVE_GROUPS", slave_groups());
    report_r(b"PROPAG_UNBIND_THEN_SHARED", unbind_then_shared());
    report_r(b"PIVOT_ROOT_SHARED", pivot_shared());
    report_r(b"PROPAG_PROPAGATE_FROM", propagate_from());
    report_r(b"PROPAG_NEW_SKIPPED", new_skipped());
    report_r(b"PROPAG_TUCK", tuck());
    report_r(b"PROPAG_UMOUNT_REPARENT", umount_reparent());
    report_r(b"UMOUNT_LAZY_DISCONNECT", lazy_disconnect());
    report_r(b"PROPAG_UNSHARE_USERNS", unshare_userns());
}

/// A namespace copied for a new user namespace gets slaves of the
/// shared mounts (Linux copy_mnt_ns: CL_SLAVE): master:N of the
/// original's group, shared no more
fn unshare_userns() -> R {
    let dirs: [&CStr; 1] = [c"/tmp/uu_a"];
    mkdirs(&dirs);
    let r = (|| {
        check(b"mount", ramfs(c"/tmp/uu_a") == 0, -1)?;
        check(b"shared", set(c"/tmp/uu_a", MS_SHARED) == 0, -1)?;
        let g = opt(b"/tmp/uu_a", b"shared");
        check(b"group", g != 0, -1)?;
        let pid = sys_fork();
        if pid == 0 {
            let code = if sys_unshare(CLONE_NEWUSER | CLONE_NEWNS) != 0 {
                1
            } else if opt(b"/tmp/uu_a", b"shared") != 0 {
                2
            } else if opt(b"/tmp/uu_a", b"master") != g {
                3
            } else {
                0
            };
            sys_exit(code);
        }
        check(b"fork", pid > 0, pid)?;
        let mut st: i32 = 0;
        sys_wait4(pid, &mut st, 0, 0);
        let code = (st >> 8) & 0xff;
        check(b"slave copy", st & 0x7f == 0 && code == 0, code as i64)
    })();
    sys_umount2(c"/tmp/uu_a", MNT_DETACH);
    rmdirs(&dirs);
    r
}

/// An umount takes a propagated copy whose only submount sits on its
/// root, and that submount slides down to where the copy was (Linux
/// propagate_umount's reparent)
fn umount_reparent() -> R {
    let dirs: [&CStr; 2] = [c"/tmp/tr_a", c"/tmp/tr_b"];
    mkdirs(&dirs);
    let r = (|| {
        check(b"mount", ramfs(c"/tmp/tr_a") == 0, -1)?;
        check(b"shared", set(c"/tmp/tr_a", MS_SHARED) == 0, -1)?;
        sys_mkdir(c"/tmp/tr_a/x", 0o755);
        check(b"bind", bind(c"/tmp/tr_a", c"/tmp/tr_b") == 0, -1)?;
        check(b"slave", set(c"/tmp/tr_b", MS_SLAVE) == 0, -1)?;
        check(b"mount on slave", ramfs(c"/tmp/tr_b/x") == 0, -1)?;
        check(b"marker", touch(c"/tmp/tr_b/x/m"), -1)?;
        check(b"mount on master", ramfs(c"/tmp/tr_a/x") == 0, -1)?;
        let u = sys_umount2(c"/tmp/tr_a/x", 0);
        check(b"umount", u == 0, u)?;
        let n = lines(b"/tmp/tr_b/x");
        check(b"copy gone", n == 1, n as i64)?;
        check(b"slave's stays", dev(c"/tmp/tr_b/x/m").is_ok(), -1)
    })();
    sys_umount2(c"/tmp/tr_b", MNT_DETACH);
    sys_umount2(c"/tmp/tr_a", MNT_DETACH);
    rmdirs(&dirs);
    r
}

/// A lazy umount takes every mount of the tree off its parent (Linux
/// umount_tree): a directory open in the top one shows what was under
/// its submount
fn lazy_disconnect() -> R {
    let dirs: [&CStr; 1] = [c"/tmp/ld_a"];
    mkdirs(&dirs);
    let r = (|| {
        check(b"mount", ramfs(c"/tmp/ld_a") == 0, -1)?;
        sys_mkdir(c"/tmp/ld_a/b", 0o755);
        check(b"submount", ramfs(c"/tmp/ld_a/b") == 0, -1)?;
        check(b"marker", touch(c"/tmp/ld_a/b/m"), -1)?;
        let fd = sys_open(c"/tmp/ld_a", O_RDONLY, 0);
        check(b"open", fd >= 0, fd)?;
        let u = sys_umount2(c"/tmp/ld_a", MNT_DETACH);
        let mut st = Stat::default();
        let seen = sys_fstatat(fd as i32, c"b/m", &mut st, 0);
        sys_close(fd as u64);
        check(b"umount", u == 0, u)?;
        check(b"submount gone", seen == ENOENT, seen)
    })();
    sys_umount2(c"/tmp/ld_a/b", MNT_DETACH);
    sys_umount2(c"/tmp/ld_a", MNT_DETACH);
    rmdirs(&dirs);
    r
}

/// A propagated copy that lands where a mount already is goes under it
/// (Linux attach_recursive_mnt's tucking): the mount there moves onto
/// the copy's root and still shows at that place
fn tuck() -> R {
    let dirs: [&CStr; 2] = [c"/tmp/tk_a", c"/tmp/tk_b"];
    mkdirs(&dirs);
    let r = (|| {
        check(b"mount", ramfs(c"/tmp/tk_a") == 0, -1)?;
        check(b"shared", set(c"/tmp/tk_a", MS_SHARED) == 0, -1)?;
        sys_mkdir(c"/tmp/tk_a/x", 0o755);
        check(b"bind", bind(c"/tmp/tk_a", c"/tmp/tk_b") == 0, -1)?;
        check(b"slave", set(c"/tmp/tk_b", MS_SLAVE) == 0, -1)?;
        // Not propagated: a slave sends nothing
        check(b"mount on slave", ramfs(c"/tmp/tk_b/x") == 0, -1)?;
        check(b"marker", touch(c"/tmp/tk_b/x/m"), -1)?;
        check(b"mount on master", ramfs(c"/tmp/tk_a/x") == 0, -1)?;
        let n = lines(b"/tmp/tk_b/x");
        check(b"copy at slave", n == 2, n as i64)?;
        check(b"slave's on top", dev(c"/tmp/tk_b/x/m").is_ok(), -1)
    })();
    sys_umount2(c"/tmp/tk_b", MNT_DETACH);
    sys_umount2(c"/tmp/tk_a", MNT_DETACH);
    rmdirs(&dirs);
    r
}

/// Create the empty file `p`
fn touch(p: &CStr) -> bool {
    let fd = sys_open(p, O_CREAT | O_WRONLY, 0o644);
    if fd < 0 {
        return false;
    }
    sys_close(fd as u64);
    true
}

/// The lines of /proc/self/mountinfo whose mount point is `mp`
fn lines(mp: &[u8]) -> usize {
    let mut buf = [0u8; 8192];
    let n = read_info(c"/proc/self/mountinfo", &mut buf);
    buf[..n]
        .split(|&c| c == b'\n')
        .filter(|l| l.split(|&c| c == b' ').nth(4) == Some(mp))
        .count()
}

/// Read the mountinfo file `file` into `buf`: the bytes read
fn read_info(file: &CStr, buf: &mut [u8]) -> usize {
    let fd = sys_open(file, O_RDONLY, 0);
    let mut n = 0usize;
    while fd >= 0 && n < buf.len() {
        let r = sys_read(fd as u64, buf[n..].as_mut_ptr(), (buf.len() - n) as u64);
        if r <= 0 {
            break;
        }
        n += r as usize;
    }
    sys_close(fd as u64);
    n
}

/// `mp` has a line in /proc/self/mountinfo
fn listed(mp: &[u8]) -> bool {
    opt(mp, b"") != 0
}

/// A bind of a slave under its own master: the new mount is a slave of
/// the master too, but a copy made by the attach it is part of gets
/// none of that attach's propagation (Linux IS_MNT_NEW): the master's
/// other slave gets a copy, the new mount none on itself
fn new_skipped() -> R {
    let dirs: [&CStr; 2] = [c"/tmp/nw_a", c"/tmp/nw_b"];
    mkdirs(&dirs);
    let r = (|| {
        check(b"mount", ramfs(c"/tmp/nw_a") == 0, -1)?;
        check(b"shared", set(c"/tmp/nw_a", MS_SHARED) == 0, -1)?;
        check(b"bind b", bind(c"/tmp/nw_a", c"/tmp/nw_b") == 0, -1)?;
        check(b"b slave", set(c"/tmp/nw_b", MS_SLAVE) == 0, -1)?;
        sys_mkdir(c"/tmp/nw_a/x", 0o755);
        let r = bind(c"/tmp/nw_b", c"/tmp/nw_a/x");
        check(b"bind slave under master", r == 0, r)?;
        check(b"copy at b", listed(b"/tmp/nw_b/x"), -1)?;
        check(b"none on the new mount", !listed(b"/tmp/nw_a/x/x"), -1)
    })();
    for p in [c"/tmp/nw_a/x/x", c"/tmp/nw_b/x", c"/tmp/nw_a/x"] {
        sys_umount2(p, MNT_DETACH);
    }
    sys_rmdir(c"/tmp/nw_a/x");
    sys_umount2(c"/tmp/nw_b", MNT_DETACH);
    sys_umount2(c"/tmp/nw_a", MNT_DETACH);
    rmdirs(&dirs);
    r
}

fn ramfs(t: &CStr) -> i64 {
    sys_mount(Some(c"none"), t, Some(c"ramfs"), 0, 0)
}

fn bind(s: &CStr, t: &CStr) -> i64 {
    sys_mount(Some(s), t, None, MS_BIND, 0)
}

fn set(t: &CStr, flags: u64) -> i64 {
    sys_mount(None, t, None, flags, 0)
}

fn dev(p: &CStr) -> Result<u64, i64> {
    let mut st = Stat::default();
    match sys_stat(p, &mut st) {
        0 => Ok(st.st_dev),
        e => Err(e),
    }
}

/// `p` is a mountpoint: its st_dev differs from its parent directory's
fn mounted(p: &CStr, parent: &CStr) -> bool {
    matches!((dev(p), dev(parent)), (Ok(a), Ok(b)) if a != b)
}

fn mkdirs(ps: &[&CStr]) {
    for p in ps {
        sys_mkdir(p, 0o755);
    }
}

fn rmdirs(ps: &[&CStr]) {
    for p in ps.iter().rev() {
        sys_rmdir(p);
    }
}

/// The value of optional field `key` ("shared" or "master") on the
/// mountinfo line of mountpoint `mp`, 0 if absent
fn opt(mp: &[u8], key: &[u8]) -> u64 {
    opt_in(c"/proc/self/mountinfo", mp, key)
}

/// [`opt`] in the mountinfo file `file`
fn opt_in(file: &CStr, mp: &[u8], key: &[u8]) -> u64 {
    let mut buf = [0u8; 8192];
    let n = read_info(file, &mut buf);
    let Some(line) = buf[..n]
        .split(|&c| c == b'\n')
        .find(|l| l.split(|&c| c == b' ').nth(4) == Some(mp))
    else {
        return 0;
    };
    if key.is_empty() {
        return 1;
    }
    for f in line.split(|&c| c == b' ').skip(6) {
        if f == b"-" {
            break;
        }
        if f.len() > key.len() && f.starts_with(key) && f[key.len()] == b':' {
            let mut v = 0u64;
            for &c in &f[key.len() + 1..] {
                v = v * 10 + (c - b'0') as u64;
            }
            return v;
        }
    }
    0
}

/// Peers: a mount under one shows under the other (and back), an
/// umount goes to both (PROPAG_UMOUNT); mountinfo gives both the same
/// shared:N (MOUNTINFO_OPTIONAL)
fn shared_bind() -> R {
    let dirs: [&CStr; 2] = [c"/tmp/ps_a", c"/tmp/ps_b"];
    mkdirs(&dirs);
    let r = (|| {
        check(b"mount", ramfs(c"/tmp/ps_a") == 0, -1)?;
        check(b"make shared", set(c"/tmp/ps_a", MS_SHARED) == 0, -1)?;
        check(b"bind", bind(c"/tmp/ps_a", c"/tmp/ps_b") == 0, -1)?;
        let (ga, gb) = (opt(b"/tmp/ps_a", b"shared"), opt(b"/tmp/ps_b", b"shared"));
        check(b"same group", ga != 0 && ga == gb, (ga * 1000 + gb) as i64)?;
        mkdirs(&[c"/tmp/ps_a/x", c"/tmp/ps_a/y"]);
        check(b"mount x", ramfs(c"/tmp/ps_a/x") == 0, -1)?;
        check(b"x at b", mounted(c"/tmp/ps_b/x", c"/tmp/ps_b"), -1)?;
        check(b"mount y via b", ramfs(c"/tmp/ps_b/y") == 0, -1)?;
        check(b"y at a", mounted(c"/tmp/ps_a/y", c"/tmp/ps_a"), -1)?;
        // PROPAG_UMOUNT
        check(b"umount x", sys_umount2(c"/tmp/ps_a/x", 0) == 0, -1)?;
        check(b"x gone at b", !mounted(c"/tmp/ps_b/x", c"/tmp/ps_b"), -1)
    })();
    for p in [c"/tmp/ps_a/y", c"/tmp/ps_b/x", c"/tmp/ps_a/x"] {
        sys_umount2(p, MNT_DETACH);
    }
    rmdirs(&[c"/tmp/ps_a/x", c"/tmp/ps_a/y"]);
    sys_umount2(c"/tmp/ps_b", 0);
    sys_umount2(c"/tmp/ps_a", 0);
    rmdirs(&dirs);
    r
}

/// A slave receives its master's mounts, not the other way; mountinfo
/// says master:N with the master's shared:N
fn slave_oneway() -> R {
    let dirs: [&CStr; 2] = [c"/tmp/sl_a", c"/tmp/sl_b"];
    mkdirs(&dirs);
    let r = (|| {
        check(b"mount", ramfs(c"/tmp/sl_a") == 0, -1)?;
        check(b"make shared", set(c"/tmp/sl_a", MS_SHARED) == 0, -1)?;
        check(b"bind", bind(c"/tmp/sl_a", c"/tmp/sl_b") == 0, -1)?;
        check(b"make slave", set(c"/tmp/sl_b", MS_SLAVE) == 0, -1)?;
        let (ga, mb) = (opt(b"/tmp/sl_a", b"shared"), opt(b"/tmp/sl_b", b"master"));
        check(b"master:N", ga != 0 && mb == ga, mb as i64)?;
        check(b"slave not shared", opt(b"/tmp/sl_b", b"shared") == 0, -1)?;
        mkdirs(&[c"/tmp/sl_a/x", c"/tmp/sl_a/y"]);
        check(b"mount x", ramfs(c"/tmp/sl_a/x") == 0, -1)?;
        check(b"x at slave", mounted(c"/tmp/sl_b/x", c"/tmp/sl_b"), -1)?;
        check(b"mount y in slave", ramfs(c"/tmp/sl_b/y") == 0, -1)?;
        check(
            b"y not at master",
            !mounted(c"/tmp/sl_a/y", c"/tmp/sl_a"),
            -1,
        )
    })();
    for p in [c"/tmp/sl_b/y", c"/tmp/sl_a/x", c"/tmp/sl_b/x"] {
        sys_umount2(p, MNT_DETACH);
    }
    rmdirs(&[c"/tmp/sl_a/x", c"/tmp/sl_a/y"]);
    sys_umount2(c"/tmp/sl_b", 0);
    sys_umount2(c"/tmp/sl_a", 0);
    rmdirs(&dirs);
    r
}

/// A peer made private leaves the group: it gets nothing more
fn private() -> R {
    let dirs: [&CStr; 2] = [c"/tmp/pp_a", c"/tmp/pp_b"];
    mkdirs(&dirs);
    let r = (|| {
        check(b"mount", ramfs(c"/tmp/pp_a") == 0, -1)?;
        check(b"make shared", set(c"/tmp/pp_a", MS_SHARED) == 0, -1)?;
        check(b"bind", bind(c"/tmp/pp_a", c"/tmp/pp_b") == 0, -1)?;
        check(b"make private", set(c"/tmp/pp_b", MS_PRIVATE) == 0, -1)?;
        check(b"no group", opt(b"/tmp/pp_b", b"shared") == 0, -1)?;
        sys_mkdir(c"/tmp/pp_a/x", 0o755);
        check(b"mount x", ramfs(c"/tmp/pp_a/x") == 0, -1)?;
        check(b"not at b", !mounted(c"/tmp/pp_b/x", c"/tmp/pp_b"), -1)
    })();
    sys_umount2(c"/tmp/pp_a/x", 0);
    sys_rmdir(c"/tmp/pp_a/x");
    sys_umount2(c"/tmp/pp_b", 0);
    sys_umount2(c"/tmp/pp_a", 0);
    rmdirs(&dirs);
    r
}

/// Exactly one propagation type per call (EINVAL); a shared mount made
/// unbindable leaves its group and cannot be bound
fn unbindable() -> R {
    let dirs: [&CStr; 2] = [c"/tmp/pu_a", c"/tmp/pu_b"];
    mkdirs(&dirs);
    let r = (|| {
        check(b"mount", ramfs(c"/tmp/pu_a") == 0, -1)?;
        let r = set(c"/tmp/pu_a", MS_SHARED | MS_PRIVATE);
        check(b"two types", r == EINVAL, r)?;
        check(
            b"make shared",
            set(c"/tmp/pu_a", MS_SHARED | MS_REC) == 0,
            -1,
        )?;
        check(b"unbindable", set(c"/tmp/pu_a", MS_UNBINDABLE) == 0, -1)?;
        check(b"left group", opt(b"/tmp/pu_a", b"shared") == 0, -1)?;
        let r = bind(c"/tmp/pu_a", c"/tmp/pu_b");
        check(b"bind", r == EINVAL, r)
    })();
    sys_umount2(c"/tmp/pu_b", 0);
    sys_umount2(c"/tmp/pu_a", 0);
    rmdirs(&dirs);
    r
}

/// unshare(CLONE_NEWNS) copies an unbindable mount unbindable (Linux
/// 7.3+ clone_mnt keeps T_UNBINDABLE): binding it in the new namespace
/// is EINVAL
fn unshare_unbindable() -> R {
    let dirs: [&CStr; 2] = [c"/tmp/puu_a", c"/tmp/puu_b"];
    mkdirs(&dirs);
    let r = (|| {
        check(b"mount", ramfs(c"/tmp/puu_a") == 0, -1)?;
        check(b"unbindable", set(c"/tmp/puu_a", MS_UNBINDABLE) == 0, -1)?;
        let pid = sys_fork();
        if pid == 0 {
            let code = if sys_unshare(CLONE_NEWNS) != 0 {
                1
            } else if bind(c"/tmp/puu_a", c"/tmp/puu_b") != EINVAL {
                2
            } else {
                0
            };
            sys_exit(code);
        }
        let mut st = 0i32;
        sys_wait4(pid, &mut st, 0, 0);
        check(b"child", st == 0, (st >> 8) as i64)
    })();
    sys_umount2(c"/tmp/puu_b", 0);
    sys_umount2(c"/tmp/puu_a", 0);
    rmdirs(&dirs);
    r
}

/// unshare(CLONE_NEWNS) keeps peerage: a mount the child makes under
/// a shared mount shows in the parent's namespace too
fn unshare_peer() -> R {
    let d: &CStr = c"/tmp/pn";
    sys_mkdir(d, 0o755);
    let r = (|| {
        check(b"mount", ramfs(d) == 0, -1)?;
        check(b"make shared", set(d, MS_SHARED) == 0, -1)?;
        sys_mkdir(c"/tmp/pn/c", 0o755);
        let pid = sys_fork();
        if pid == 0 {
            let code = if sys_unshare(CLONE_NEWNS) != 0 {
                1
            } else if ramfs(c"/tmp/pn/c") != 0 {
                2
            } else {
                0
            };
            sys_exit(code);
        }
        let mut ws = 0i32;
        sys_wait4(pid, &mut ws, 0, 0);
        check(b"child", ws == 0, (ws >> 8) as i64)?;
        check(b"seen here", mounted(c"/tmp/pn/c", d), -1)?;
        check(b"umount", sys_umount2(c"/tmp/pn/c", 0) == 0, -1)?;
        check(b"gone", dev(c"/tmp/pn/c/x") == Err(ENOENT), -1)
    })();
    sys_umount2(c"/tmp/pn/c", MNT_DETACH);
    sys_rmdir(c"/tmp/pn/c");
    sys_umount2(d, 0);
    sys_rmdir(d);
    r
}

/// An rbind of a two-mount tree under a shared master reaches a group
/// of shared slaves as slaves that are peers of one another: each
/// source mount's copies form their own peer group
fn slave_groups() -> R {
    let dirs: [&CStr; 4] = [c"/tmp/pg_a", c"/tmp/pg_b", c"/tmp/pg_c", c"/tmp/pg_t"];
    mkdirs(&dirs);
    let r = (|| {
        check(b"mount a", ramfs(c"/tmp/pg_a") == 0, -1)?;
        check(b"a shared", set(c"/tmp/pg_a", MS_SHARED) == 0, -1)?;
        check(b"bind b", bind(c"/tmp/pg_a", c"/tmp/pg_b") == 0, -1)?;
        check(b"b slave", set(c"/tmp/pg_b", MS_SLAVE) == 0, -1)?;
        check(b"b shared", set(c"/tmp/pg_b", MS_SHARED) == 0, -1)?;
        check(b"bind c", bind(c"/tmp/pg_b", c"/tmp/pg_c") == 0, -1)?;
        check(b"mount t", ramfs(c"/tmp/pg_t") == 0, -1)?;
        sys_mkdir(c"/tmp/pg_t/s", 0o755);
        check(b"mount t/s", ramfs(c"/tmp/pg_t/s") == 0, -1)?;
        sys_mkdir(c"/tmp/pg_a/x", 0o755);
        let r = sys_mount(
            Some(c"/tmp/pg_t"),
            c"/tmp/pg_a/x",
            None,
            MS_BIND | MS_REC,
            0,
        );
        check(b"rbind", r == 0, r)?;
        let (p, q) = (
            opt(b"/tmp/pg_b/x", b"shared"),
            opt(b"/tmp/pg_b/x/s", b"shared"),
        );
        check(
            b"two groups",
            p != 0 && q != 0 && p != q,
            (p * 1000 + q) as i64,
        )?;
        check(b"peers in c", opt(b"/tmp/pg_c/x", b"shared") == p, -1)?;
        check(
            b"slaves",
            opt(b"/tmp/pg_b/x", b"master") == opt(b"/tmp/pg_a/x", b"shared"),
            -1,
        )
    })();
    for p in [
        c"/tmp/pg_c/x/s",
        c"/tmp/pg_c/x",
        c"/tmp/pg_b/x/s",
        c"/tmp/pg_b/x",
        c"/tmp/pg_a/x/s",
        c"/tmp/pg_a/x",
        c"/tmp/pg_c",
        c"/tmp/pg_b",
        c"/tmp/pg_t/s",
    ] {
        sys_umount2(p, MNT_DETACH);
    }
    sys_rmdir(c"/tmp/pg_a/x");
    sys_umount2(c"/tmp/pg_a", MNT_DETACH);
    sys_rmdir(c"/tmp/pg_t/s");
    sys_umount2(c"/tmp/pg_t", MNT_DETACH);
    rmdirs(&dirs);
    r
}

/// Making an unbindable mount shared ends unbindable (Linux
/// set_mnt_shared clears T_UNBINDABLE): it can then be bound
fn unbind_then_shared() -> R {
    let dirs: [&CStr; 2] = [c"/tmp/ub_s", c"/tmp/ub_t"];
    mkdirs(&dirs);
    let r = (|| {
        check(b"mount", ramfs(c"/tmp/ub_s") == 0, -1)?;
        check(b"unbindable", set(c"/tmp/ub_s", MS_UNBINDABLE) == 0, -1)?;
        check(b"shared", set(c"/tmp/ub_s", MS_SHARED) == 0, -1)?;
        let r = bind(c"/tmp/ub_s", c"/tmp/ub_t");
        check(b"bind", r == 0, r)
    })();
    sys_umount2(c"/tmp/ub_t", 0);
    sys_umount2(c"/tmp/ub_s", 0);
    rmdirs(&dirs);
    r
}

/// /proc/<pid>/mountinfo
fn mountinfo_of(pid: i64) -> Path {
    Path::new().add(b"/proc/").add(pid).add(b"/mountinfo")
}

/// A slave whose master group has no member under the reader's root
/// shows propagate_from:N, the nearest group up the master chain that
/// has one (Linux get_dominating_id); a reader that sees the master
/// gets none
fn propagate_from() -> R {
    let dirs: [&CStr; 5] = [
        c"/tmp/pf",
        c"/tmp/pf/vis",
        c"/tmp/pf/hid",
        c"/tmp/pf/vis/x",
        c"/tmp/pf/vis/z",
    ];
    sys_mkdir(dirs[0], 0o755);
    let r = (|| {
        check(b"mount", ramfs(c"/tmp/pf") == 0, -1)?;
        check(b"private", set(c"/tmp/pf", MS_PRIVATE) == 0, -1)?;
        mkdirs(&dirs[1..]);
        // x shared; hid a slave of x, then shared; z a slave of hid
        check(b"mount x", ramfs(c"/tmp/pf/vis/x") == 0, -1)?;
        check(b"x shared", set(c"/tmp/pf/vis/x", MS_SHARED) == 0, -1)?;
        check(b"bind hid", bind(c"/tmp/pf/vis/x", c"/tmp/pf/hid") == 0, -1)?;
        check(b"hid slave", set(c"/tmp/pf/hid", MS_SLAVE) == 0, -1)?;
        check(b"hid shared", set(c"/tmp/pf/hid", MS_SHARED) == 0, -1)?;
        check(b"bind z", bind(c"/tmp/pf/hid", c"/tmp/pf/vis/z") == 0, -1)?;
        check(b"z slave", set(c"/tmp/pf/vis/z", MS_SLAVE) == 0, -1)?;
        let (gx, gh) = (
            opt(b"/tmp/pf/vis/x", b"shared"),
            opt(b"/tmp/pf/hid", b"shared"),
        );
        check(
            b"groups",
            gx != 0 && gh != 0 && gx != gh,
            (gx * 1000 + gh) as i64,
        )?;
        check(b"z master", opt(b"/tmp/pf/vis/z", b"master") == gh, -1)?;
        check(
            b"no propagate_from when master seen",
            opt(b"/tmp/pf/vis/z", b"propagate_from") == 0,
            -1,
        )?;
        let (mut ready, mut go) = ([0i32; 2], [0i32; 2]);
        check(b"pipes", sys_pipe(ready.as_mut_ptr()) == 0, -1)?;
        check(b"pipes", sys_pipe(go.as_mut_ptr()) == 0, -1)?;
        let pid = sys_fork();
        if pid == 0 {
            let ok = sys_chroot(c"/tmp/pf/vis") == 0;
            sys_write(ready[1] as u64, [ok as u8].as_ptr(), 1);
            let mut b = [0u8; 1];
            sys_read(go[0] as u64, b.as_mut_ptr(), 1);
            sys_exit(0);
        }
        let mut b = [0u8; 1];
        sys_read(ready[0] as u64, b.as_mut_ptr(), 1);
        let file = mountinfo_of(pid);
        let (zm, zp, zs) = (
            opt_in(&file, b"/z", b"master"),
            opt_in(&file, b"/z", b"propagate_from"),
            opt_in(&file, b"/x", b"shared"),
        );
        sys_write(go[1] as u64, b"g".as_ptr(), 1);
        let mut ws = 0i32;
        sys_wait4(pid, &mut ws, 0, 0);
        for fd in [ready[0], ready[1], go[0], go[1]] {
            sys_close(fd as u64);
        }
        check(b"chroot", b[0] == 1, -1)?;
        check(b"x seen", zs == gx, zs as i64)?;
        check(b"z master in chroot", zm == gh, zm as i64)?;
        check(b"propagate_from", zp == gx, zp as i64)
    })();
    for p in [c"/tmp/pf/vis/z", c"/tmp/pf/hid", c"/tmp/pf/vis/x"] {
        sys_umount2(p, MNT_DETACH);
    }
    rmdirs(&dirs[1..]);
    sys_umount2(c"/tmp/pf", MNT_DETACH);
    sys_rmdir(dirs[0]);
    r
}

/// pivot_root with put_old on a shared mount is EINVAL (Linux: no
/// mount may move under a shared one without propagating)
fn pivot_shared() -> R {
    let pid = sys_fork();
    if pid == 0 {
        let code = if sys_unshare(CLONE_NEWNS) != 0 {
            1
        } else {
            sys_mkdir(c"/tmp/psh", 0o755);
            if ramfs(c"/tmp/psh") != 0 || sys_chdir(c"/tmp/psh") != 0 {
                2
            } else if sys_mount(Some(c"."), c"/", None, 8192, 0) != 0 || sys_chroot(c".") != 0 {
                3
            } else {
                sys_mkdir(c"/new", 0o755);
                if ramfs(c"/new") != 0 || set(c"/new", MS_SHARED) != 0 {
                    4
                } else {
                    sys_mkdir(c"/new/old", 0o755);
                    let r = sys_pivot_root(c"/new", c"/new/old");
                    if r == EINVAL { 0 } else { 5 }
                }
            }
        };
        sys_exit(code);
    }
    let mut ws = 0i32;
    sys_wait4(pid, &mut ws, 0, 0);
    check(b"child", ws == 0, (ws >> 8) as i64)
}
