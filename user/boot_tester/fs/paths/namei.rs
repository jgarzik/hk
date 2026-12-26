//! Path name rules shared by every path argument (Linux getname,
//! path_init, filename_parentat, filename_create): an empty name is
//! ENOENT unless AT_EMPTY_PATH, a name without a NUL in PATH_MAX bytes is
//! ENAMETOOLONG, a dirfd must be an open directory unless the path is
//! absolute, a trailing slash asks for a directory, a last name of
//! "/", "." or ".." gets each call's own errno, and ".." never leaves a
//! bind mount through a directory renamed out of it
//!
//! - CREATE_LONG_NAME: mkdir, mknod, symlink, link and a rename target
//!   with a name past NAME_MAX are ENAMETOOLONG (the file system's
//!   lookup, through lookup_one_qstr_excl), and nothing is made
//! - CREATE_IN_DEAD_DIR: in a removed working directory mkdir, mknod,
//!   symlink, link, an AF_UNIX bind and a rename target are ENOENT
//!   (lookup_one_qstr_excl: no child of a dead directory)
//! - TMPFILE_IN_DEAD_DIR: O_TMPFILE names nothing, so it still works in
//!   a removed tmpfs directory (vfs_tmpfile checks permission only)

use crate::harness::verdict_detail;
use crate::harness::{R, report_r};
use crate::path::Path;
use core::ffi::CStr;
use hk_syscall::{
    O_CREAT, O_DIRECTORY, O_EXCL, O_NOFOLLOW, O_RDONLY, O_WRONLY, Stat, sys_bind, sys_chdir,
    sys_close, sys_dup3, sys_execve, sys_fstatat, sys_getcwd, sys_getdents64, sys_link, sys_lstat,
    sys_mkdir, sys_mknod, sys_mount, sys_open, sys_openat, sys_openat2, sys_rename, sys_renameat2,
    sys_rmdir, sys_socket, sys_stat, sys_symlink, sys_umount2, sys_unlink,
};

const ENOENT: i64 = -2;
const EAGAIN: i64 = -11;
const EXDEV: i64 = -18;
const EBADF: i64 = -9;
const EBUSY: i64 = -16;
const EEXIST: i64 = -17;
const ENOTDIR: i64 = -20;
const EISDIR: i64 = -21;
const EINVAL: i64 = -22;
const ENAMETOOLONG: i64 = -36;
const ELOOP: i64 = -40;
const ENOTEMPTY: i64 = -39;
const AT_FDCWD: i32 = -100;
const AT_EMPTY_PATH: i32 = 0x1000;
const RENAME_NOREPLACE: u32 = 1;
const S_IFMT: u32 = 0o170000;
const S_IFDIR: u32 = 0o040000;

pub fn run_tests() {
    getcwd();
    sys_mkdir(c"/tmp", 0o1777); // hk boots without /tmp
    report_r(b"PATH_EMPTY", check_empty());
    report_r(b"PATH_TOOLONG", check_toolong());
    report_r(b"PATH_TRAILING_SLASH", trailing());
    report_r(b"DOTDOT_LAST_NAME", dots());
    report_r(b"CREAT_DANGLING_LINK", creat_dangling());
    report_r(b"CREAT_LAST_NAME", creat_last());
    report_r(b"CREAT_LINK_COUNT", creat_links());
    report_r(b"CREAT_RESOLVE_SCOPED", creat_scoped());
    report_r(b"NEG_DENTRY_CREATE", negative());
    report_r(b"DOTDOT_DISCONNECTED", disconnected());
    report_r(b"LINK_STACK_UNLAZY", link_stack());
    report_r(b"LINK_STACK_REF", link_stack_ref());
    report_r(b"CREATE_LONG_NAME", create_long());
    crate::harness::isolated(b"CREATE_IN_DEAD_DIR", || {
        report_r(b"CREATE_IN_DEAD_DIR", create_dead());
    });
    report_r(b"TMPFILE_IN_DEAD_DIR", tmpfile_dead());
}

fn tmpfile_dead() -> R {
    const O_TMPFILE: u32 = 0o20000000 | O_DIRECTORY;
    const O_RDWR: u32 = 2;
    let (m, d) = (c"/tmp/tdd", c"/tmp/tdd/d");
    sys_mkdir(m, 0o755);
    let r = sys_mount(Some(c"none"), m, Some(c"tmpfs"), 0, None);
    let res = (|| {
        want(b"mount", r, 0)?;
        want(b"mkdir", sys_mkdir(d, 0o755), 0)?;
        let dfd = sys_open(d, O_RDONLY | O_DIRECTORY, 0);
        let rm = sys_rmdir(d);
        let fd = sys_openat(dfd as i32, c".", O_TMPFILE | O_RDWR, 0o600);
        if fd >= 0 {
            sys_close(fd as u64);
        }
        sys_close(dfd as u64);
        want(b"rmdir", rm, 0)?;
        want(b"O_TMPFILE", fd.min(0), 0)
    })();
    sys_umount2(m, 0);
    sys_rmdir(m);
    res
}

/// Entries of the open directory `fd` besides "." and ".."
fn entries(fd: i64) -> i64 {
    let mut buf = [0u8; 1024];
    let mut n = 0;
    loop {
        let got = sys_getdents64(fd as u64, &mut buf);
        if got <= 0 {
            return if got < 0 { got } else { n - 2 };
        }
        let mut at = 0usize;
        while at < got as usize {
            at += usize::from(u16::from_ne_bytes([buf[at + 16], buf[at + 17]]));
            n += 1;
        }
    }
}

fn create_long() -> R {
    const S_IFIFO: u32 = 0o010000;
    let dir = c"/tmp/cln";
    sys_mkdir(dir, 0o755);
    let f = c"/tmp/cln_f";
    let fd = sys_open(f, O_CREAT | O_WRONLY, 0o644);
    sys_close(fd as u64);
    let long = &*(0..256).fold(Path::<270>::new().with(b"/tmp/cln/"), |c, _| c.with(b"b"));
    let r = (|| {
        want(b"mkdir", sys_mkdir(long, 0o755), ENAMETOOLONG)?;
        want(b"mknod", sys_mknod(long, S_IFIFO | 0o644, 0), ENAMETOOLONG)?;
        want(b"symlink", sys_symlink(c"x", long), ENAMETOOLONG)?;
        want(b"link", sys_link(f, long), ENAMETOOLONG)?;
        want(b"rename to", sys_rename(f, long), ENAMETOOLONG)?;
        want(b"rename from", sys_rename(long, f), ENAMETOOLONG)?;
        let d = sys_open(dir, O_RDONLY | O_DIRECTORY, 0);
        let n = entries(d);
        sys_close(d as u64);
        want(b"entries made", n, 0)
    })();
    sys_unlink(f);
    sys_rmdir(dir);
    r
}

/// Runs in a child: the working directory is removed under it
fn create_dead() -> R {
    const S_IFIFO: u32 = 0o010000;
    const AF_UNIX: i32 = 1;
    const SOCK_STREAM: i32 = 1;
    let (dir, f) = (c"/tmp/cdd", c"/tmp/cdd_f");
    sys_mkdir(dir, 0o755);
    let fd = sys_open(f, O_CREAT | O_WRONLY, 0o644);
    sys_close(fd as u64);
    want(b"chdir", sys_chdir(dir), 0)?;
    want(b"rmdir", sys_rmdir(dir), 0)?;
    let x = c"x";
    let s = sys_socket(AF_UNIX, SOCK_STREAM, 0);
    // sockaddr_un: the family, then the name and its NUL
    let mut sun = [0u8; 4];
    sun[..2].copy_from_slice(&(AF_UNIX as u16).to_ne_bytes());
    sun[2] = b'x';
    let r = (|| {
        want(b"mkdir", sys_mkdir(x, 0o755), ENOENT)?;
        want(b"mknod", sys_mknod(x, S_IFIFO | 0o644, 0), ENOENT)?;
        want(b"symlink", sys_symlink(c"t", x), ENOENT)?;
        want(b"link", sys_link(f, x), ENOENT)?;
        want(b"bind", sys_bind(s as i32, &sun[..]), ENOENT)?;
        want(b"rename to", sys_rename(f, x), ENOENT)?;
        want(b"rename from", sys_rename(x, f), ENOENT)?;
        want(b"open", sys_open(x, O_CREAT | O_WRONLY, 0o644), ENOENT)
    })();
    sys_close(s as u64);
    sys_unlink(f);
    r
}

/// `got` must be `want`
fn want(what: &'static [u8], got: i64, want: i64) -> R {
    if got == want {
        Ok(())
    } else {
        Err((what, got))
    }
}

fn check_empty() -> R {
    let e = c"";
    let mut st = Stat::default();
    want(b"stat", sys_stat(e, &mut st), ENOENT)?;
    want(b"chdir", sys_chdir(e), ENOENT)?;
    want(b"mkdir", sys_mkdir(e, 0o755), ENOENT)?;
    want(b"open", sys_open(e, O_RDONLY, 0), ENOENT)?;
    want(b"unlink", sys_unlink(e), ENOENT)?;
    want(b"symlink target", sys_symlink(e, c"/tmp/pe_l"), ENOENT)?;
    want(b"execve", sys_execve(e, &[], &[]), ENOENT)?;
    want(
        b"fstatat empty cwd",
        sys_fstatat(AT_FDCWD, e, &mut st, AT_EMPTY_PATH),
        0,
    )?;
    // dirfd: EBADF, ENOTDIR for a file, unused for an absolute path,
    // any fd with AT_EMPTY_PATH
    let fd = sys_open(c"/tmp/pe_f", O_CREAT | O_WRONLY, 0o644);
    if fd < 0 {
        return Err((b"create", fd));
    }
    let r = (|| {
        let x = c"x";
        want(b"bad dirfd", sys_fstatat(999, x, &mut st, 0), EBADF)?;
        want(
            b"file dirfd",
            sys_fstatat(fd as i32, x, &mut st, 0),
            ENOTDIR,
        )?;
        want(b"absolute bad dirfd", sys_fstatat(999, c"/", &mut st, 0), 0)?;
        want(
            b"file empty path",
            sys_fstatat(fd as i32, e, &mut st, AT_EMPTY_PATH),
            0,
        )
    })();
    sys_close(fd as u64);
    sys_unlink(c"/tmp/pe_f");
    r
}

fn check_toolong() -> R {
    // PATH_MAX bytes and no NUL among them; then one 256-byte component
    let p = &*(0..4096).fold(Path::<4097>::new(), |p, _| p.with(b"a"));
    let mut st = Stat::default();
    want(b"stat", sys_stat(p, &mut st), ENAMETOOLONG)?;
    want(
        b"open",
        sys_open(p, O_CREAT | O_WRONLY, 0o644),
        ENAMETOOLONG,
    )?;
    want(b"mkdir", sys_mkdir(p, 0o755), ENAMETOOLONG)?;
    want(b"unlink", sys_unlink(p), ENAMETOOLONG)?;
    want(b"rename", sys_rename(p, c"/tmp/x"), ENAMETOOLONG)?;
    want(b"chdir", sys_chdir(p), ENAMETOOLONG)?;
    let c = (0..256).fold(Path::<262>::new().with(b"/tmp/"), |c, _| c.with(b"b"));
    want(
        b"long name",
        sys_open(&c, O_CREAT | O_WRONLY, 0o644),
        ENAMETOOLONG,
    )
}

fn trailing() -> R {
    let f = c"/tmp/ts_f";
    let fd = sys_open(f, O_CREAT | O_WRONLY, 0o644);
    if fd < 0 {
        return Err((b"create", fd));
    }
    sys_close(fd as u64);
    sys_mkdir(c"/tmp/ts_d", 0o755);
    sys_symlink(c"ts_d", c"/tmp/ts_l");
    let r = trailing_ops();
    for p in [c"/tmp/ts_f", c"/tmp/ts_l", c"/tmp/ts_g"] {
        sys_unlink(p);
    }
    for p in [c"/tmp/ts_d", c"/tmp/ts_e", c"/tmp/ts_m"] {
        sys_rmdir(p);
    }
    r
}

fn trailing_ops() -> R {
    let fs = c"/tmp/ts_f/";
    let mut st = Stat::default();
    want(b"stat file/", sys_stat(fs, &mut st), ENOTDIR)?;
    want(b"open file/", sys_open(fs, O_RDONLY, 0), ENOTDIR)?;
    want(
        b"creat file/",
        sys_open(fs, O_CREAT | O_WRONLY, 0o644),
        EISDIR,
    )?;
    let new = c"/tmp/ts_n/";
    want(
        b"creat new/",
        sys_open(new, O_CREAT | O_WRONLY, 0o644),
        EISDIR,
    )?;
    want(b"mkdir new/", sys_mkdir(c"/tmp/ts_m/", 0o755), 0)?;
    want(b"symlink new/", sys_symlink(c"x", new), ENOENT)?;
    want(b"symlink file/", sys_symlink(c"x", fs), EEXIST)?;
    want(b"link to new/", sys_link(c"/tmp/ts_f", new), ENOENT)?;
    want(b"unlink file/", sys_unlink(fs), ENOTDIR)?;
    want(b"unlink dir/", sys_unlink(c"/tmp/ts_d/"), EISDIR)?;
    // lstat through a trailing slash follows the link to its directory
    want(b"lstat link/", sys_lstat(c"/tmp/ts_l/", &mut st), 0)?;
    want(
        b"lstat link/ type",
        i64::from(st.st_mode & S_IFMT),
        i64::from(S_IFDIR),
    )?;
    let g = c"/tmp/ts_g";
    want(b"rename file/", sys_rename(fs, g), ENOTDIR)?;
    want(
        b"rename to new/",
        sys_rename(c"/tmp/ts_f", c"/tmp/ts_g/"),
        ENOTDIR,
    )?;
    let (d, e) = (c"/tmp/ts_d/", c"/tmp/ts_e/");
    want(b"rename dir/ dir/", sys_rename(d, e), 0)?;
    want(b"rename back", sys_rename(e, d), 0)
}

fn dots() -> R {
    sys_mkdir(c"/tmp/dl", 0o755);
    let fd = sys_open(c"/tmp/dl_f", O_CREAT | O_WRONLY, 0o644);
    sys_close(fd as u64);
    let r = dots_ops();
    sys_unlink(c"/tmp/dl_f");
    sys_unlink(c"/tmp/dl/x");
    sys_rmdir(c"/tmp/dl");
    r
}

fn dots_ops() -> R {
    let (dot, dotdot, root) = (c"/tmp/dl/.", c"/tmp/dl/..", c"/");
    want(b"mkdir .", sys_mkdir(dot, 0o755), EEXIST)?;
    want(b"mkdir ..", sys_mkdir(dotdot, 0o755), EEXIST)?;
    want(b"mkdir /", sys_mkdir(root, 0o755), EEXIST)?;
    want(
        b"mkdir missing/..",
        sys_mkdir(c"/tmp/dl_none/..", 0o755),
        ENOENT,
    )?;
    want(b"rmdir .", sys_rmdir(dot), EINVAL)?;
    want(b"rmdir ..", sys_rmdir(dotdot), ENOTEMPTY)?;
    want(b"rmdir /", sys_rmdir(root), EBUSY)?;
    want(b"unlink .", sys_unlink(dot), EISDIR)?;
    want(b"unlink /", sys_unlink(root), EISDIR)?;
    want(b"symlink ..", sys_symlink(c"x", dotdot), EEXIST)?;
    want(b"creat .", sys_open(dot, O_CREAT | O_WRONLY, 0o644), EISDIR)?;
    let f = c"/tmp/dl_f";
    want(b"rename . src", sys_rename(dot, c"/tmp/dl/x"), EBUSY)?;
    want(b"rename .. dst", sys_rename(f, dotdot), EBUSY)?;
    let r = sys_renameat2(AT_FDCWD, f, AT_FDCWD, dotdot, RENAME_NOREPLACE);
    want(b"rename .. noreplace", r, EEXIST)
}

/// A failed lookup never hides what is made later: after ENOENT on a
/// name, a create, mkdir, symlink or rename to it is found; after an
/// unlink the name is ENOENT again (Linux negative dentries)
fn negative() -> R {
    let mut st = Stat::default();
    let p = c"/tmp/nd_x";
    let r = (|| {
        want(b"absent", sys_stat(p, &mut st), ENOENT)?;
        want(b"absent again", sys_stat(p, &mut st), ENOENT)?;
        let fd = sys_open(p, O_CREAT | O_WRONLY, 0o644);
        if fd < 0 {
            return Err((&b"create"[..], fd));
        }
        sys_close(fd as u64);
        want(b"created", sys_stat(p, &mut st), 0)?;
        want(b"unlink", sys_unlink(p), 0)?;
        want(b"unlinked", sys_stat(p, &mut st), ENOENT)?;
        want(b"mkdir", sys_mkdir(p, 0o755), 0)?;
        want(b"dir found", sys_stat(c"/tmp/nd_x/.", &mut st), 0)?;
        want(b"miss inside", sys_stat(c"/tmp/nd_x/y", &mut st), ENOENT)?;
        want(b"rmdir", sys_rmdir(p), 0)?;
        want(b"rmdir gone", sys_stat(p, &mut st), ENOENT)?;
        want(b"symlink", sys_symlink(c"tgt", p), 0)?;
        want(b"link found", sys_lstat(p, &mut st), 0)?;
        want(b"unlink link", sys_unlink(p), 0)?;
        let fd = sys_open(c"/tmp/nd_y", O_CREAT | O_WRONLY, 0o644);
        sys_close(fd as u64);
        want(b"rename in", sys_rename(c"/tmp/nd_y", p), 0)?;
        want(b"renamed found", sys_stat(p, &mut st), 0)?;
        want(b"source gone", sys_stat(c"/tmp/nd_y", &mut st), ENOENT)
    })();
    sys_unlink(p);
    sys_unlink(c"/tmp/nd_y");
    r
}

/// ".." from a directory a rename took out of the bind mount it was
/// reached through is ENOENT, not its new parent outside the mount's
/// root (Linux follow_dotdot: path_connected)
fn disconnected() -> R {
    const MS_BIND: u64 = 4096;
    for d in [
        c"/tmp/pc",
        c"/tmp/pc/a",
        c"/tmp/pc/a/b",
        c"/tmp/pc/a/b/c",
        c"/tmp/pc/m",
    ] {
        sys_mkdir(d, 0o755);
    }
    let null = None;
    let r = (|| {
        let m = sys_mount(Some(c"/tmp/pc/a/b"), c"/tmp/pc/m", null, MS_BIND, None);
        want(b"bind", m, 0)?;
        let fd = sys_open(c"/tmp/pc/m/c", O_RDONLY | O_DIRECTORY, 0);
        if fd < 0 {
            return Err((&b"open"[..], fd));
        }
        let up = sys_openat(fd as i32, c"..", O_RDONLY | O_DIRECTORY, 0);
        let r = (|| {
            want(b"dotdot inside", up.min(0), 0)?;
            want(
                b"rename out",
                sys_rename(c"/tmp/pc/a/b/c", c"/tmp/pc/a/c"),
                0,
            )?;
            let out = sys_openat(fd as i32, c"..", O_RDONLY | O_DIRECTORY, 0);
            if out >= 0 {
                sys_close(out as u64);
            }
            want(b"dotdot outside", out, ENOENT)
        })();
        if up >= 0 {
            sys_close(up as u64);
        }
        sys_close(fd as u64);
        r
    })();
    sys_umount2(c"/tmp/pc/m", 0);
    for d in [
        c"/tmp/pc/a/c",
        c"/tmp/pc/a/b/c",
        c"/tmp/pc/a/b",
        c"/tmp/pc/a",
        c"/tmp/pc/m",
        c"/tmp/pc",
    ] {
        sys_rmdir(d);
    }
    r
}

/// Symlinks nested three deep whose last body leads into procfs, which
/// computes its entries behind the dcache: the walk follows the links,
/// then must look a name up the slow way inside the innermost body
/// (Linux: try_to_unlazy with the link stack legitimized) and lands
/// where the plain path does
fn link_stack() -> R {
    let links: [(&CStr, &CStr); 6] = [
        (c"/proc/self/stat", c"/tmp/ls_a"),
        (c"/tmp/ls_a", c"/tmp/ls_b"),
        (c"/tmp/ls_b", c"/tmp/ls_c"),
        (c"/proc/self/fd", c"/tmp/ls_d"),
        (c"/tmp/ls_d/", c"/tmp/ls_e"),
        (c"/tmp/ls_e", c"/tmp/ls_f"),
    ];
    for (t, l) in links {
        sys_unlink(l);
        sys_symlink(t, l);
    }
    let (mut a, mut b) = (Stat::default(), Stat::default());
    let r1 = sys_stat(c"/tmp/ls_c", &mut a);
    let r2 = sys_stat(c"/proc/self/stat", &mut b);
    let same = a.st_ino == b.st_ino && a.st_dev == b.st_dev;
    let (mut c, mut d) = (Stat::default(), Stat::default());
    let r3 = sys_stat(c"/tmp/ls_f/0", &mut c);
    let r4 = sys_stat(c"/proc/self/fd/0", &mut d);
    let same2 = c.st_ino == d.st_ino && c.st_dev == d.st_dev;
    for (_, l) in links {
        sys_unlink(l);
    }
    want(b"stat link", r1, 0)?;
    want(b"stat path", r2, 0)?;
    want(b"same file", i64::from(same), 1)?;
    want(b"stat dir link", r3, 0)?;
    want(b"stat fd path", r4, 0)?;
    want(b"same fd", i64::from(same2), 1)
}

/// `pre` + two decimal digits of `i` + `post`
fn numbered(pre: &[u8], i: usize, post: &[u8]) -> Path {
    let digits = [b'0' + (i / 10 % 10) as u8, b'0' + (i % 10) as u8];
    Path::new().with(pre).with(&digits).with(post)
}

/// A chain of `n` relative links /tmp/lsr/`c`NN, each body the next
/// link with "/." after it (a body with a rest still to walk), the
/// last's "d/."
fn chain(c: u8, n: usize) {
    for i in 0..n {
        let l = numbered(
            &[b'/', b't', b'm', b'p', b'/', b'l', b's', b'r', b'/', c],
            i,
            b"",
        );
        let t = if i + 1 == n {
            Path::new().with(b"d/.")
        } else {
            numbered(&[c], i + 1, b"/.")
        };
        sys_unlink(&l);
        sys_symlink(&t, &l);
    }
}

fn unchain(c: u8, n: usize) {
    for i in 0..n {
        let l = numbered(
            &[b'/', b't', b'm', b'p', b'/', b'l', b's', b'r', b'/', c],
            i,
            b"",
        );
        sys_unlink(&l);
    }
}

/// Links followed in ref mode (a fresh link's atime update makes the
/// walk leave RCU mode at the first): 40 nested bodies, each with a
/// rest walked after its inner ones (Linux nd->stack, each link held
/// until its body is walked), resolve; 41 are ELOOP; a body whose last
/// component has a slash after it, onto a file, is ENOTDIR; a magic
/// link (/proc/self/fd/N) mid-path goes on from its object
fn link_stack_ref() -> R {
    sys_mkdir(c"/tmp/lsr", 0o755);
    sys_mkdir(c"/tmp/lsr/d", 0o755);
    let fd = sys_open(c"/tmp/lsr/d/f", O_CREAT | O_WRONLY, 0o644);
    if fd >= 0 {
        sys_close(fd as u64);
    }
    chain(b'n', 40);
    chain(b'm', 41);
    sys_symlink(c"d/f/", c"/tmp/lsr/tf");
    let (mut a, mut b) = (Stat::default(), Stat::default());
    let r1 = sys_stat(c"/tmp/lsr/n00/f", &mut a);
    let r2 = sys_stat(c"/tmp/lsr/d/f", &mut b);
    let same = a.st_ino == b.st_ino && a.st_dev == b.st_dev;
    let r3 = sys_stat(c"/tmp/lsr/m00/f", &mut a);
    let r4 = sys_stat(c"/tmp/lsr/tf", &mut a);
    // Descriptor 42, a two-digit name
    let fd = sys_open(c"/tmp/lsr/d", O_DIRECTORY | O_RDONLY, 0);
    let dfd = if fd >= 0 {
        sys_dup3(fd as i32, 42, 0)
    } else {
        fd
    };
    if fd >= 0 {
        sys_close(fd as u64);
    }
    let r5 = sys_stat(c"/proc/self/fd/42/f", &mut a);
    let same2 = a.st_ino == b.st_ino && a.st_dev == b.st_dev;
    if dfd >= 0 {
        sys_close(dfd as u64);
    }
    unchain(b'n', 40);
    unchain(b'm', 41);
    sys_unlink(c"/tmp/lsr/tf");
    sys_unlink(c"/tmp/lsr/d/f");
    sys_rmdir(c"/tmp/lsr/d");
    sys_rmdir(c"/tmp/lsr");
    want(b"40 links", r1, 0)?;
    want(b"plain path", r2, 0)?;
    want(b"same file", i64::from(same), 1)?;
    want(b"41 links", r3, ELOOP)?;
    want(b"slash after body", r4, ENOTDIR)?;
    want(b"dirfd", dfd, 42)?;
    want(b"magic link", r5, 0)?;
    want(b"magic same file", i64::from(same2), 1)
}

/// open(O_CREAT) through a dangling symlink creates its target (Linux
/// open_last_lookups follows the link); with O_EXCL it is EEXIST
fn creat_dangling() -> R {
    let link = c"/tmp/dangle";
    let target = c"/tmp/dangle_target";
    sys_unlink(target);
    sys_symlink(target, link);
    let ex = sys_open(link, O_CREAT | hk_syscall::O_EXCL | O_WRONLY, 0o644);
    let fd = sys_open(link, O_CREAT | O_WRONLY, 0o644);
    if fd >= 0 {
        sys_close(fd as u64);
    }
    let mut st = Stat::default();
    let made = sys_stat(target, &mut st);
    sys_unlink(link);
    sys_unlink(target);
    if ex != -17 {
        return Err((b"O_EXCL", ex));
    }
    if fd < 0 {
        return Err((b"O_CREAT", fd));
    }
    if made != 0 {
        return Err((b"target made", made));
    }
    Ok(())
}

/// `path` opened with `flags`: the errno, or 0 (the file closed)
fn open_err(path: &CStr, flags: u32) -> i64 {
    let fd = sys_open(path, flags, 0o644);
    if fd >= 0 {
        sys_close(fd as u64);
        return 0;
    }
    fd
}

/// open(O_CREAT)'s last name (Linux open_last_lookups, do_open): a
/// symlink is followed unless O_EXCL or O_NOFOLLOW (O_EXCL: EEXIST, a
/// dangling one too; O_NOFOLLOW: the link itself, ELOOP); a relative
/// dangling body is created where it points; a body or name with a
/// slash after its last component, ".", or a directory is EISDIR;
/// RESOLVE_CACHED is EAGAIN
fn creat_last() -> R {
    sys_mkdir(c"/tmp/cl", 0o755);
    sys_mkdir(c"/tmp/cl/d", 0o755);
    open_err(c"/tmp/cl/f", O_CREAT | O_WRONLY);
    let links: [(&CStr, &CStr); 6] = [
        (c"f", c"/tmp/cl/lf"),
        (c"d", c"/tmp/cl/ld"),
        (c"d/new", c"/tmp/cl/ln"),
        (c"d/x/", c"/tmp/cl/ls"),
        (c".", c"/tmp/cl/lo"),
        (c"d/nf", c"/tmp/cl/lx"),
    ];
    for (t, l) in links {
        sys_symlink(t, l);
    }
    let r = creat_last_ops();
    for (_, l) in links {
        sys_unlink(l);
    }
    for p in [c"/tmp/cl/f", c"/tmp/cl/d/new", c"/tmp/cl/d/nf"] {
        sys_unlink(p);
    }
    sys_rmdir(c"/tmp/cl/d");
    sys_rmdir(c"/tmp/cl");
    r
}

fn creat_last_ops() -> R {
    let (c, x, nf) = (O_CREAT | O_WRONLY, O_CREAT | O_EXCL | O_WRONLY, O_NOFOLLOW);
    let mut st = Stat::default();
    want(b"existing", open_err(c"/tmp/cl/f", c), 0)?;
    want(b"excl existing", open_err(c"/tmp/cl/f", x), EEXIST)?;
    want(b"via link", open_err(c"/tmp/cl/lf", c), 0)?;
    want(b"excl link", open_err(c"/tmp/cl/lf", x), EEXIST)?;
    want(b"excl dangling", open_err(c"/tmp/cl/ln", x), EEXIST)?;
    want(b"nofollow link", open_err(c"/tmp/cl/lf", c | nf), ELOOP)?;
    want(b"nofollow dangling", open_err(c"/tmp/cl/lx", c | nf), ELOOP)?;
    let r = sys_lstat(c"/tmp/cl/d/nf", &mut st);
    want(b"not made", r, ENOENT)?;
    want(b"dangling", open_err(c"/tmp/cl/ln", c), 0)?;
    want(b"made", sys_lstat(c"/tmp/cl/d/new", &mut st), 0)?;
    want(b"made again", open_err(c"/tmp/cl/ln", c), 0)?;
    want(b"dir", open_err(c"/tmp/cl/d", c), EISDIR)?;
    want(b"dir/", open_err(c"/tmp/cl/d/", c), EISDIR)?;
    want(b"link to dir", open_err(c"/tmp/cl/ld", c), EISDIR)?;
    want(b"body slash", open_err(c"/tmp/cl/ls", c), EISDIR)?;
    want(b"body dot", open_err(c"/tmp/cl/lo", c), EISDIR)?;
    want(b"root", open_err(c"/", c), EISDIR)?;
    // RESOLVE_CACHED never tries a create (Linux build_open_flags)
    let mut how = [0u8; 24];
    how[..8].copy_from_slice(&u64::from(c).to_ne_bytes());
    how[8..16].copy_from_slice(&0o644u64.to_ne_bytes());
    how[16..].copy_from_slice(&0x20u64.to_ne_bytes());
    let p = c"/tmp/cl/f";
    let r = sys_openat2(AT_FDCWD, p, &how);
    want(b"cached", r, EAGAIN)
}

/// A chain of `n` links /tmp/cc/tNN, each body "s/" and the next link
/// (s: a link to "."), the last's "s/new": 2n symlinks in all. An
/// O_CREAT open counts the trailing links and the ones on the way in one
/// lookup (Linux nd->total_link_count, MAXSYMLINKS): 40 make "new", 42
/// are ELOOP, as for an open without O_CREAT
fn creat_links() -> R {
    sys_mkdir(c"/tmp/cc", 0o755);
    sys_symlink(c".", c"/tmp/cc/s");
    let r = (|| {
        cc_chain(21);
        let c = O_CREAT | O_WRONLY;
        want(b"42 links", open_err(c"/tmp/cc/t00", c), ELOOP)?;
        let r = open_err(c"/tmp/cc/t00", O_RDONLY);
        want(b"42 links plain", r, ELOOP)?;
        cc_unchain(21);
        cc_chain(20);
        want(b"40 links", open_err(c"/tmp/cc/t00", c), 0)?;
        let mut st = Stat::default();
        want(b"made", sys_lstat(c"/tmp/cc/new", &mut st), 0)?;
        want(b"40 links plain", open_err(c"/tmp/cc/t00", O_RDONLY), 0)
    })();
    cc_unchain(21);
    sys_unlink(c"/tmp/cc/new");
    sys_unlink(c"/tmp/cc/s");
    sys_rmdir(c"/tmp/cc");
    r
}

fn cc_chain(n: usize) {
    for i in 0..n {
        let l = numbered(b"/tmp/cc/t", i, b"");
        let t = if i + 1 == n {
            Path::new().with(b"s/new")
        } else {
            numbered(b"s/t", i + 1, b"")
        };
        sys_unlink(&l);
        sys_symlink(&t, &l);
    }
}

fn cc_unchain(n: usize) {
    for i in 0..n {
        sys_unlink(&numbered(b"/tmp/cc/t", i, b""));
    }
}

/// openat2 of `p` from `dfd` with `flags` (mode 0644) and `resolve`:
/// the errno, or 0 (the file closed)
fn open2_err(dfd: i32, p: &CStr, flags: u32, resolve: u64) -> i64 {
    let mut how = [0u8; 24];
    how[..8].copy_from_slice(&u64::from(flags).to_ne_bytes());
    how[8..16].copy_from_slice(&0o644u64.to_ne_bytes());
    how[16..].copy_from_slice(&resolve.to_ne_bytes());
    let fd = sys_openat2(dfd, p, &how);
    if fd >= 0 {
        sys_close(fd as u64);
        return 0;
    }
    fd
}

/// An O_CREAT open scoped to its dirfd (Linux: the walk keeps the scope,
/// handle_dots and nd_jump_root under LOOKUP_IS_SCOPED; do_open skips
/// complete_walk for a made file): RESOLVE_BENEATH through "..", an
/// absolute symlink or a symlink with ".." in it is EXDEV and makes
/// nothing; RESOLVE_IN_ROOT makes the file inside the root
fn creat_scoped() -> R {
    const BENEATH: u64 = 0x08;
    const IN_ROOT: u64 = 0x10;
    sys_mkdir(c"/tmp/cs", 0o755);
    sys_mkdir(c"/tmp/cs/d", 0o755);
    let links: [(&CStr, &CStr); 3] = [
        (c"/tmp/cs/o2", c"/tmp/cs/d/abs"),
        (c"../o3", c"/tmp/cs/d/up"),
        (c"/n2", c"/tmp/cs/d/root"),
    ];
    for (t, l) in links {
        sys_symlink(t, l);
    }
    let dfd = sys_open(c"/tmp/cs/d", O_DIRECTORY | O_RDONLY, 0);
    let r = (|| {
        if dfd < 0 {
            return Err((&b"dirfd"[..], dfd));
        }
        let (d, c) = (dfd as i32, O_CREAT | O_WRONLY);
        let mut st = Stat::default();
        want(b"beneath ..", open2_err(d, c"../o1", c, BENEATH), EXDEV)?;
        want(b"beneath abs", open2_err(d, c"abs", c, BENEATH), EXDEV)?;
        want(b"beneath up", open2_err(d, c"up", c, BENEATH), EXDEV)?;
        for p in [c"/tmp/cs/o1", c"/tmp/cs/o2", c"/tmp/cs/o3"] {
            want(b"nothing made", sys_lstat(p, &mut st), ENOENT)?;
        }
        want(b"in root ..", open2_err(d, c"../n1", c, IN_ROOT), 0)?;
        want(b"in root abs", open2_err(d, c"root", c, IN_ROOT), 0)?;
        want(b"in root up", open2_err(d, c"up", c, IN_ROOT), 0)?;
        for p in [c"/tmp/cs/d/n1", c"/tmp/cs/d/n2", c"/tmp/cs/d/o3"] {
            want(b"made inside", sys_lstat(p, &mut st), 0)?;
        }
        let r = sys_lstat(c"/tmp/cs/o3", &mut st);
        want(b"none outside", r, ENOENT)
    })();
    if dfd >= 0 {
        sys_close(dfd as u64);
    }
    for (_, l) in links {
        sys_unlink(l);
    }
    for p in [
        c"/tmp/cs/o1",
        c"/tmp/cs/o2",
        c"/tmp/cs/o3",
        c"/tmp/cs/d/n1",
        c"/tmp/cs/d/n2",
        c"/tmp/cs/d/o3",
    ] {
        sys_unlink(p);
    }
    sys_rmdir(c"/tmp/cs/d");
    sys_rmdir(c"/tmp/cs");
    r
}

const ERANGE: i64 = -34;
fn getcwd() {
    let mut buf = [0u8; 64];
    let n = sys_getcwd(&mut buf);
    let ok = n == 2 && &buf[..2] == b"/\0";
    let small = sys_getcwd(&mut buf[..1]);
    verdict_detail(
        b"GEN_GETCWD",
        ok && small == ERANGE,
        if ok { small } else { n },
    );
}
