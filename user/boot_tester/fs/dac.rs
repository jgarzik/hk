//! Discretionary access control (Linux generic_permission, may_open,
//! may_create, may_delete, setattr_prepare, capability overrides)
//!
//! Root sets up a tree under /tmp/dac; most checks run in a forked child
//! that switched to uid/gid 2000 (setresuid drops every capability).
//!
//! DAC_PROTECTED_OFF / DAC_PROTECTED_ON: fs.protected_symlinks,
//! _hardlinks, _fifos and _regular at 0 allow, at 1 refuse: following
//! another user's symlink in a sticky world-writable directory
//! (EACCES), hard-linking a file one may not read and write (EPERM), an
//! O_CREAT open of another user's existing FIFO or regular file there
//! (EACCES); such a symlink crossed on the way to another name is
//! followed whatever the knob (Linux checks the trailing link only)

use crate::harness::fail_num;
use crate::helpers::{print, print_num, println};
use core::ffi::CStr;
use hk_syscall::{
    AT_FDCWD, O_CREAT, O_DIRECTORY, O_EXCL, O_RDONLY, O_RDWR, O_TRUNC, O_WRONLY, Stat, Timespec,
    UTIME_NOW, UTIME_OMIT, sys_chdir, sys_chmod, sys_chown, sys_close, sys_execve, sys_exit,
    sys_faccessat, sys_fchmod, sys_fchown, sys_fork, sys_fstat, sys_link, sys_mkdir, sys_mount,
    sys_open, sys_rename, sys_rmdir, sys_setfsuid, sys_setresgid, sys_setresuid, sys_setxattr,
    sys_stat, sys_symlink, sys_truncate, sys_umask, sys_umount2, sys_unlink, sys_utimensat,
    sys_wait4, sys_write,
};

const EPERM: i64 = -1;
const ENOENT: i64 = -2;
const ENOEXEC: i64 = -8;
const EACCES: i64 = -13;
const EEXIST: i64 = -17;
const EISDIR: i64 = -21;
const O_NOATIME: u32 = 0o1000000;
const MS_BIND: u64 = 4096;
const R_OK: i32 = 4;
const W_OK: i32 = 2;
const X_OK: i32 = 1;

/// Unprivileged test identity (not the initramfs owner)
const USER: u32 = 2000;

pub fn run_tests() {
    setup();
    run(b"DAC_OPEN", t_open);
    run(b"DAC_SEARCH", t_search);
    run(b"DAC_CREATE", t_create);
    run(b"DAC_STICKY", t_sticky);
    run(b"DAC_EXEC", t_exec);
    run(b"DAC_CHMOD", t_chmod);
    run(b"DAC_CHOWN", t_chown);
    run(b"DAC_UTIMES", t_utimes);
    run(b"DAC_TRUNCATE", t_truncate);
    run(b"DAC_RENAME_DIR", t_rename_dir);
    run(b"DAC_OWNER_NEW", t_owner_new);
    run(b"DAC_XATTR", t_xattr);
    run(b"DAC_SUID_WRITE", t_suid_write);
    run_root(b"DAC_ROOT_OVERRIDE", t_root);
    run_root(b"DAC_FSUID", t_fsuid);
    run_root(b"DAC_CHOWN_KILL_SUID", t_root_chown);
    creat_race();
    protected();
}

// ---------------------------------------------------------------------------
// Harness
// ---------------------------------------------------------------------------

/// Child-side check: prints `NAME:FAIL why got X` on mismatch
fn chk(name: &[u8], why: &[u8], got: i64, want: i64) -> u64 {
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

fn wait_ok(name: &[u8], pid: i64) {
    let mut st = 0;
    sys_wait4(pid, &mut st, 0, 0);
    print(name);
    if st == 0 {
        println(b":OK");
    } else {
        fail_num(b":FAIL child status ", st as i64);
    }
}

/// Run `f` in a child that dropped to uid/gid USER (no capabilities)
fn run(name: &'static [u8], f: fn(&[u8]) -> u64) {
    let pid = sys_fork();
    if pid == 0 {
        if sys_setresgid(USER, USER, USER) != 0 || sys_setresuid(USER, USER, USER) != 0 {
            sys_exit(90);
        }
        sys_exit(f(name));
    }
    wait_ok(name, pid);
}

/// Run `f` in a child that stays root
fn run_root(name: &'static [u8], f: fn(&[u8]) -> u64) {
    let pid = sys_fork();
    if pid == 0 {
        sys_exit(f(name));
    }
    wait_ok(name, pid);
}

/// Create (or truncate) `path` with `data`, then force `mode` and owner
fn mkfile(path: &CStr, data: &[u8], mode: u32, uid: u32) {
    let fd = sys_open(path, O_CREAT | O_WRONLY | O_TRUNC, 0o600);
    if fd >= 0 {
        sys_write(fd as u64, data.as_ptr(), data.len() as u64);
        sys_close(fd as u64);
    }
    sys_chown(path, uid, uid);
    sys_chmod(path, mode);
}

fn mkdirm(path: &CStr, mode: u32, uid: u32) {
    sys_mkdir(path, 0o700);
    sys_chown(path, uid, uid);
    sys_chmod(path, mode);
}

fn mode_of(path: &CStr) -> i64 {
    let mut st = Stat::default();
    if sys_stat(path, &mut st) != 0 {
        return -1;
    }
    (st.st_mode & 0o7777) as i64
}

fn owner_of(path: &CStr) -> (i64, i64) {
    let mut st = Stat::default();
    if sys_stat(path, &mut st) != 0 {
        return (-1, -1);
    }
    (st.st_uid as i64, st.st_gid as i64)
}

/// open + close; returns the open result (fd >= 0 mapped to 0)
fn try_open(path: &CStr, flags: u32) -> i64 {
    let fd = sys_open(path, flags, 0o666);
    if fd >= 0 {
        sys_close(fd as u64);
        return 0;
    }
    fd
}

fn exec(path: &CStr) -> i64 {
    let argv = [path];
    sys_execve(path, &argv, &[])
}

fn setup() {
    sys_mkdir(c"/tmp", 0o1777);
    mkdirm(c"/tmp/dac", 0o755, 0);
    mkfile(c"/tmp/dac/f600", b"secret", 0o600, 0);
    mkfile(c"/tmp/dac/f644", b"public", 0o644, 0);
    mkfile(c"/tmp/dac/f666", b"shared", 0o666, 0);
    mkfile(c"/tmp/dac/f000", b"locked", 0o000, 0);
    mkfile(c"/tmp/dac/x100", b"junk junk junk\n", 0o100, USER);
    mkfile(c"/tmp/dac/x755", b"junk junk junk\n", 0o755, 0);
    mkdirm(c"/tmp/dac/d700", 0o700, 0);
    mkfile(c"/tmp/dac/d700/in", b"x", 0o644, 0);
    mkdirm(c"/tmp/dac/sticky", 0o1777, 0);
    mkfile(c"/tmp/dac/sticky/rootf", b"r", 0o666, 0);
    mkdirm(c"/tmp/dac/sgid", 0o2777, 0);
    sys_chown(c"/tmp/dac/sgid", 0, 3000);
    sys_chmod(c"/tmp/dac/sgid", 0o2777);
    mkdirm(c"/tmp/dac/rn", 0o755, USER);
    mkdirm(c"/tmp/dac/rn/a", 0o755, USER);
    mkdirm(c"/tmp/dac/rn/b", 0o755, USER);
    mkdirm(c"/tmp/dac/rn/a/rootsub", 0o755, 0);
    mkfile(c"/tmp/dac/suid", b"0123456789", 0o6777, 0);
}

// ---------------------------------------------------------------------------
// Unprivileged child tests
// ---------------------------------------------------------------------------

/// open() access modes against the mode bits (may_open)
fn t_open(n: &[u8]) -> u64 {
    let mut f = 0;
    f += chk(
        n,
        b"0600 read",
        try_open(c"/tmp/dac/f600", O_RDONLY),
        EACCES,
    );
    f += chk(
        n,
        b"0600 write",
        try_open(c"/tmp/dac/f600", O_WRONLY),
        EACCES,
    );
    f += chk(n, b"0644 read", try_open(c"/tmp/dac/f644", O_RDONLY), 0);
    f += chk(
        n,
        b"0644 write",
        try_open(c"/tmp/dac/f644", O_WRONLY),
        EACCES,
    );
    f += chk(n, b"0644 rdwr", try_open(c"/tmp/dac/f644", O_RDWR), EACCES);
    f += chk(
        n,
        b"0644 trunc",
        try_open(c"/tmp/dac/f644", O_RDONLY | O_TRUNC),
        EACCES,
    );
    f += chk(n, b"0666 rdwr", try_open(c"/tmp/dac/f666", O_RDWR), 0);
    f += chk(n, b"dir write", try_open(c"/tmp/dac", O_WRONLY), EISDIR);
    f += chk(
        n,
        b"noatime",
        try_open(c"/tmp/dac/f644", O_RDONLY | O_NOATIME),
        EPERM,
    );
    f += chk(
        n,
        b"access r",
        sys_faccessat(AT_FDCWD, c"/tmp/dac/f600", R_OK),
        EACCES,
    );
    f += chk(
        n,
        b"access w",
        sys_faccessat(AT_FDCWD, c"/tmp/dac/f666", W_OK),
        0,
    );
    f
}

/// Path walk needs search (x) on every directory
fn t_search(n: &[u8]) -> u64 {
    let mut st = Stat::default();
    let mut f = 0;
    f += chk(n, b"stat", sys_stat(c"/tmp/dac/d700/in", &mut st), EACCES);
    f += chk(n, b"open", try_open(c"/tmp/dac/d700/in", O_RDONLY), EACCES);
    f += chk(
        n,
        b"missing",
        try_open(c"/tmp/dac/d700/none", O_RDONLY),
        EACCES,
    );
    f += chk(
        n,
        b"dotdot",
        try_open(c"/tmp/dac/d700/../f644", O_RDONLY),
        EACCES,
    );
    f += chk(
        n,
        b"opendir",
        try_open(c"/tmp/dac/d700", O_RDONLY | O_DIRECTORY),
        EACCES,
    );
    f += chk(n, b"stat dir", sys_stat(c"/tmp/dac/d700", &mut st), 0);
    f += chk(n, b"chdir", sys_chdir(c"/tmp/dac/d700"), EACCES);
    f
}

/// Creating or removing names needs write+search on the parent
fn t_create(n: &[u8]) -> u64 {
    let mut f = 0;
    f += chk(
        n,
        b"creat",
        try_open(c"/tmp/dac/new", O_CREAT | O_WRONLY),
        EACCES,
    );
    f += chk(n, b"mkdir", sys_mkdir(c"/tmp/dac/newd", 0o755), EACCES);
    f += chk(
        n,
        b"mkdir exist",
        sys_mkdir(c"/tmp/dac/d700", 0o755),
        EEXIST,
    );
    f += chk(n, b"symlink", sys_symlink(c"x", c"/tmp/dac/sl"), EACCES);
    // Own source file: protected_hardlinks (1 on Ubuntu, 0 upstream) allows it
    let r = sys_link(c"/tmp/dac/x100", c"/tmp/dac/ln");
    f += chk(n, b"link", r, EACCES);
    f += chk(n, b"unlink", sys_unlink(c"/tmp/dac/f644"), EACCES);
    f += chk(n, b"rmdir", sys_rmdir(c"/tmp/dac/d700"), EACCES);
    let r = sys_rename(c"/tmp/dac/f644", c"/tmp/dac/sticky/x");
    f += chk(n, b"rename", r, EACCES);
    f += chk(n, b"still", try_open(c"/tmp/dac/f644", O_RDONLY), 0);
    f
}

/// Sticky directory: only the file's or directory's owner may remove
fn t_sticky(n: &[u8]) -> u64 {
    let mut f = 0;
    let mine = c"/tmp/dac/sticky/mine";
    f += chk(n, b"create", try_open(mine, O_CREAT | O_WRONLY), 0);
    f += chk(
        n,
        b"unlink other",
        sys_unlink(c"/tmp/dac/sticky/rootf"),
        EPERM,
    );
    let r = sys_rename(c"/tmp/dac/sticky/rootf", c"/tmp/dac/sticky/y");
    f += chk(n, b"rename other", r, EPERM);
    let r = sys_rename(mine, c"/tmp/dac/sticky/rootf");
    f += chk(n, b"replace other", r, EPERM);
    f += chk(n, b"unlink own", sys_unlink(mine), 0);
    f
}

/// execve needs x permission on a regular file
fn t_exec(n: &[u8]) -> u64 {
    let mut f = 0;
    f += chk(n, b"0644", exec(c"/tmp/dac/f644"), EACCES);
    f += chk(n, b"dir", exec(c"/tmp/dac"), EACCES);
    f += chk(n, b"search", exec(c"/tmp/dac/d700/in"), EACCES);
    f += chk(n, b"x100 own", exec(c"/tmp/dac/x100"), ENOEXEC);
    f
}

/// chmod is owner-only (CAP_FOWNER); SGID dropped outside the group
fn t_chmod(n: &[u8]) -> u64 {
    let mut f = 0;
    f += chk(n, b"other", sys_chmod(c"/tmp/dac/f666", 0o777), EPERM);
    let p = c"/tmp/dac/sticky/cm";
    let fd = sys_open(p, O_CREAT | O_WRONLY, 0o644);
    f += chk(n, b"create", (fd >= 0) as i64, 1);
    f += chk(n, b"fchmod own", sys_fchmod(fd as i32, 0o2755), 0);
    f += chk(n, b"own mode", mode_of(p), 0o2755);
    sys_close(fd as u64);
    f += chk(n, b"fchown grp", sys_chown(p, u32::MAX, 0), EPERM);
    sys_unlink(p);
    f
}

/// chown needs CAP_CHOWN except an owner "changing" to its own ids
fn t_chown(n: &[u8]) -> u64 {
    let mut f = 0;
    f += chk(n, b"other", sys_chown(c"/tmp/dac/f666", USER, USER), EPERM);
    let p = c"/tmp/dac/sticky/co";
    let fd = sys_open(p, O_CREAT | O_WRONLY, 0o644);
    f += chk(n, b"give away", sys_fchown(fd as i32, 0, u32::MAX), EPERM);
    f += chk(n, b"to group 0", sys_fchown(fd as i32, u32::MAX, 0), EPERM);
    f += chk(n, b"to self", sys_fchown(fd as i32, USER, USER), 0);
    f += chk(n, b"noop", sys_fchown(fd as i32, u32::MAX, u32::MAX), 0);
    sys_close(fd as u64);
    sys_unlink(p);
    f
}

/// utimensat: explicit times need ownership, "now" needs write access
fn t_utimes(n: &[u8]) -> u64 {
    let set = [
        Timespec {
            tv_sec: 1,
            tv_nsec: 0,
        },
        Timespec {
            tv_sec: 2,
            tv_nsec: 0,
        },
    ];
    let now = [
        Timespec {
            tv_sec: 0,
            tv_nsec: UTIME_NOW,
        },
        Timespec {
            tv_sec: 0,
            tv_nsec: UTIME_NOW,
        },
    ];
    let omit = [
        Timespec {
            tv_sec: 0,
            tv_nsec: UTIME_OMIT,
        },
        Timespec {
            tv_sec: 0,
            tv_nsec: UTIME_OMIT,
        },
    ];
    let rw = c"/tmp/dac/f666";
    let ro = c"/tmp/dac/f644";
    let mut f = 0;
    f += chk(
        n,
        b"explicit",
        sys_utimensat(AT_FDCWD, Some(rw), set.as_ptr(), 0),
        EPERM,
    );
    f += chk(
        n,
        b"null rw",
        sys_utimensat(AT_FDCWD, Some(rw), core::ptr::null(), 0),
        0,
    );
    f += chk(
        n,
        b"now rw",
        sys_utimensat(AT_FDCWD, Some(rw), now.as_ptr(), 0),
        0,
    );
    f += chk(
        n,
        b"null ro",
        sys_utimensat(AT_FDCWD, Some(ro), core::ptr::null(), 0),
        EACCES,
    );
    f += chk(
        n,
        b"omit",
        sys_utimensat(AT_FDCWD, Some(ro), omit.as_ptr(), 0),
        0,
    );
    f
}

/// truncate needs write access
fn t_truncate(n: &[u8]) -> u64 {
    let mut f = 0;
    f += chk(n, b"0644", sys_truncate(c"/tmp/dac/f644", 0), EACCES);
    f += chk(n, b"0666", sys_truncate(c"/tmp/dac/f666", 6), 0);
    f += chk(n, b"dir", sys_truncate(c"/tmp/dac/sticky", 0), EISDIR);
    f
}

/// Moving a directory to another parent needs write on it (its "..")
fn t_rename_dir(n: &[u8]) -> u64 {
    let mut f = 0;
    let a = c"/tmp/dac/rn/a/rootsub";
    let r = sys_rename(a, c"/tmp/dac/rn/b/rootsub");
    f += chk(n, b"cross", r, EACCES);
    f += chk(n, b"same dir", sys_rename(a, c"/tmp/dac/rn/a/r2"), 0);
    f += chk(n, b"back", sys_rename(c"/tmp/dac/rn/a/r2", a), 0);
    f
}

/// New inodes: owner = fsuid, group = fsgid or SGID parent's, umask applied
fn t_owner_new(n: &[u8]) -> u64 {
    let mut f = 0;
    sys_umask(0o077);
    let p = c"/tmp/dac/sticky/own";
    f += chk(n, b"create", try_open(p, O_CREAT | O_WRONLY), 0);
    let (u, g) = owner_of(p);
    f += chk(n, b"uid", u, USER as i64);
    f += chk(n, b"gid", g, USER as i64);
    f += chk(n, b"umask", mode_of(p), 0o600);
    sys_unlink(p);
    let q = c"/tmp/dac/sgid/f";
    f += chk(n, b"sgid create", try_open(q, O_CREAT | O_WRONLY), 0);
    f += chk(n, b"sgid gid", owner_of(q).1, 3000);
    let d = c"/tmp/dac/sgid/d";
    f += chk(n, b"sgid mkdir", sys_mkdir(d, 0o777), 0);
    f += chk(n, b"sgid dir mode", mode_of(d), 0o2700);
    f += chk(n, b"sgid dir gid", owner_of(d).1, 3000);
    sys_unlink(q);
    sys_rmdir(d);
    f
}

/// user.* xattrs need write access, trusted.* CAP_SYS_ADMIN
fn t_xattr(n: &[u8]) -> u64 {
    let v = b"v";
    let mut f = 0;
    let r = sys_setxattr(c"/tmp/dac/f644", c"user.x", v.as_ptr(), 1, 0);
    f += chk(n, b"user ro", r, EACCES);
    let r = sys_setxattr(c"/tmp/dac/f666", c"trusted.x", v.as_ptr(), 1, 0);
    f += chk(n, b"trusted", r, EPERM);
    f
}

/// A write by an unprivileged process clears SUID and (group-exec) SGID
fn t_suid_write(n: &[u8]) -> u64 {
    let mut f = 0;
    let p = c"/tmp/dac/suid";
    let fd = sys_open(p, O_WRONLY, 0);
    f += chk(n, b"open", (fd >= 0) as i64, 1);
    f += chk(n, b"write", sys_write(fd as u64, b"x".as_ptr(), 1), 1);
    sys_close(fd as u64);
    f += chk(n, b"mode", mode_of(p), 0o777);
    f
}

// ---------------------------------------------------------------------------
// Root child tests
// ---------------------------------------------------------------------------

/// CAP_DAC_OVERRIDE: read/write anything, exec only with some x bit
fn t_root(n: &[u8]) -> u64 {
    let mut f = 0;
    f += chk(n, b"read 0000", try_open(c"/tmp/dac/f000", O_RDONLY), 0);
    f += chk(n, b"write 0000", try_open(c"/tmp/dac/f000", O_WRONLY), 0);
    f += chk(
        n,
        b"search 0700",
        try_open(c"/tmp/dac/d700/in", O_RDONLY),
        0,
    );
    f += chk(n, b"exec 0644", exec(c"/tmp/dac/f644"), EACCES);
    f += chk(n, b"exec 0100", exec(c"/tmp/dac/x100"), ENOEXEC);
    let x = sys_faccessat(AT_FDCWD, c"/tmp/dac/f644", X_OK);
    f += chk(n, b"access x 0644", x, EACCES);
    let x = sys_faccessat(AT_FDCWD, c"/tmp/dac/x755", X_OK);
    f += chk(n, b"access x 0755", x, 0);
    f += chk(n, b"dir write", try_open(c"/tmp/dac", O_RDWR), EISDIR);
    f += chk(n, b"missing", try_open(c"/tmp/dac/none", O_RDONLY), ENOENT);
    // Root keeps SUID on its own writes (CAP_FSETID)
    mkfile(c"/tmp/dac/rsuid", b"abc", 0o4755, USER);
    let fd = sys_open(c"/tmp/dac/rsuid", O_WRONLY, 0);
    sys_write(fd as u64, b"x".as_ptr(), 1);
    sys_close(fd as u64);
    f += chk(
        n,
        b"root write keeps suid",
        mode_of(c"/tmp/dac/rsuid"),
        0o4755,
    );
    f
}

/// setfsuid switches the identity used for checks (and the fs capabilities)
fn t_fsuid(n: &[u8]) -> u64 {
    let mut f = 0;
    sys_setfsuid(USER);
    f += chk(
        n,
        b"fsuid 0600",
        try_open(c"/tmp/dac/f600", O_RDONLY),
        EACCES,
    );
    f += chk(n, b"fsuid 0644", try_open(c"/tmp/dac/f644", O_RDONLY), 0);
    // access() checks with the real uid (0), not the fsuid
    let r = sys_faccessat(AT_FDCWD, c"/tmp/dac/f600", R_OK);
    f += chk(n, b"access real", r, 0);
    sys_setfsuid(0);
    f += chk(n, b"fsuid back", try_open(c"/tmp/dac/f600", O_RDONLY), 0);
    f
}

/// chown clears SUID even when root does it
fn t_root_chown(n: &[u8]) -> u64 {
    let p = c"/tmp/dac/csuid";
    mkfile(p, b"abc", 0o4755, USER);
    let mut f = 0;
    f += chk(n, b"chown", sys_chown(p, 0, 0), 0);
    f += chk(n, b"mode", mode_of(p), 0o755);
    f
}

/// O_CREAT racing another creator: root keeps creating and removing a
/// 0600 file under a name the unprivileged child opens with O_CREAT|O_RDWR;
/// the child may only ever get a file it created itself
fn creat_race() {
    const N: u32 = 2000;
    let p = c"/tmp/dac/sticky/race";
    let pid = sys_fork();
    if pid == 0 {
        if sys_setresgid(USER, USER, USER) != 0 || sys_setresuid(USER, USER, USER) != 0 {
            sys_exit(90);
        }
        for _ in 0..N {
            let fd = sys_open(p, O_CREAT | O_RDWR, 0o600);
            if fd < 0 {
                continue;
            }
            let mut st = Stat::default();
            sys_fstat(fd as i32, &mut st);
            sys_close(fd as u64);
            if st.st_uid != USER {
                sys_exit(1);
            }
            sys_unlink(p);
        }
        sys_exit(0);
    }
    for _ in 0..N {
        let fd = sys_open(p, O_CREAT | O_EXCL | O_WRONLY, 0o600);
        if fd >= 0 {
            sys_close(fd as u64);
            sys_unlink(p);
        }
    }
    wait_ok(b"DAC_CREAT_RACE", pid);
    sys_unlink(p);
}

// ---------------------------------------------------------------------------
// fs.protected_* (Linux may_follow_link, may_linkat, may_create_in_sticky)
// ---------------------------------------------------------------------------

/// The fs.protected_* values the child expects (0 or 1)
static PROTECTED: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

const PROT_KNOBS: [&CStr; 4] = [
    c"/proc/sys/fs/protected_symlinks",
    c"/proc/sys/fs/protected_hardlinks",
    c"/proc/sys/fs/protected_fifos",
    c"/proc/sys/fs/protected_regular",
];

fn set_protected(v: u8) -> bool {
    PROT_KNOBS.iter().all(|k| {
        let fd = sys_open(k, O_WRONLY, 0);
        let ok = fd >= 0 && sys_write(fd as u64, [b'0' + v].as_ptr(), 1) == 1;
        if fd >= 0 {
            sys_close(fd as u64);
        }
        ok
    })
}

fn protected() {
    // Root's sticky world-writable directory holding a third user's
    // symlink, file and FIFO (owned by neither the directory's owner nor
    // the caller: what the knobs guard), and a root file elsewhere to
    // hard-link
    const OTHER: u32 = 3000;
    mkdirm(c"/tmp/dac/prot", 0o1777, 0);
    mkfile(c"/tmp/dac/prot/f", b"x", 0o666, OTHER);
    hk_syscall::sys_mknod(c"/tmp/dac/prot/p", 0o010666, 0);
    sys_chmod(c"/tmp/dac/prot/p", 0o666);
    sys_chown(c"/tmp/dac/prot/p", OTHER, OTHER);
    sys_symlink(c"/tmp/dac/prot/f", c"/tmp/dac/prot/l");
    hk_syscall::sys_lchown(c"/tmp/dac/prot/l", OTHER, OTHER);
    // A third user's device node there (checked whatever the knobs), and
    // a link to the regular file from a plain directory (the file's own
    // directory decides)
    hk_syscall::sys_mknod(c"/tmp/dac/prot/c", 0o020666, (1 << 8) | 3);
    sys_chmod(c"/tmp/dac/prot/c", 0o666);
    sys_chown(c"/tmp/dac/prot/c", OTHER, OTHER);
    mkdirm(c"/tmp/dac/plain", 0o777, 0);
    sys_symlink(c"/tmp/dac/prot/f", c"/tmp/dac/plain/lnk");
    // A third user's link to a directory in the sticky one
    sys_symlink(c"/tmp/dac/plain", c"/tmp/dac/prot/ld");
    hk_syscall::sys_lchown(c"/tmp/dac/prot/ld", OTHER, OTHER);
    mkfile(c"/tmp/dac/hl_src", b"y", 0o600, 0);
    // A root file in the sticky directory with a third user's file from
    // the plain one bind-mounted on it: the directory the last name was
    // looked up in decides (Linux nd->dir_mode), not the mounted file's
    mkfile(c"/tmp/dac/prot/m", b"", 0o666, 0);
    mkfile(c"/tmp/dac/plain/o", b"o", 0o666, OTHER);
    let (src, dst) = (c"/tmp/dac/plain/o", c"/tmp/dac/prot/m");
    sys_mount(Some(src), dst, None, MS_BIND, 0);
    for (v, name) in [(0u8, &b"DAC_PROTECTED_OFF"[..]), (1, b"DAC_PROTECTED_ON")] {
        if !set_protected(v) {
            print(name);
            println(b":FAIL cannot set fs.protected_*");
            continue;
        }
        PROTECTED.store(u32::from(v), core::sync::atomic::Ordering::Relaxed);
        run(name, t_protected);
        // The child cannot unlink root's link in the sticky directory
        sys_unlink(c"/tmp/dac/prot/hl");
    }
    set_protected(0);
    sys_umount2(dst, 0);
}

fn t_protected(name: &[u8]) -> u64 {
    let on = PROTECTED.load(core::sync::atomic::Ordering::Relaxed) == 1;
    let closed = |r: i64| {
        if r >= 0 {
            sys_close(r as u64);
            0
        } else {
            r
        }
    };
    let mut bad = 0;
    let r = closed(sys_open(c"/tmp/dac/prot/l", O_RDONLY, 0));
    bad += chk(name, b"follow symlink", r, if on { EACCES } else { 0 });
    let r = sys_link(c"/tmp/dac/hl_src", c"/tmp/dac/prot/hl");
    bad += chk(name, b"hard link", r, if on { EPERM } else { 0 });
    let r = closed(sys_open(c"/tmp/dac/prot/f", O_CREAT | O_RDWR, 0o666));
    bad += chk(name, b"O_CREAT regular", r, if on { EACCES } else { 0 });
    let nb = hk_syscall::O_NONBLOCK;
    let r = closed(sys_open(c"/tmp/dac/prot/p", O_CREAT | O_RDONLY | nb, 0o666));
    bad += chk(name, b"O_CREAT fifo", r, if on { EACCES } else { 0 });
    let r = closed(sys_open(c"/tmp/dac/prot/c", O_CREAT | O_RDONLY, 0o666));
    bad += chk(name, b"O_CREAT device", r, EACCES);
    let r = closed(sys_open(c"/tmp/dac/plain/lnk", O_CREAT | O_RDWR, 0o666));
    bad += chk(name, b"O_CREAT via link", r, if on { EACCES } else { 0 });
    let r = closed(sys_open(c"/tmp/dac/prot/m", O_CREAT | O_RDWR, 0o666));
    bad += chk(name, b"O_CREAT mounted", r, if on { EACCES } else { 0 });
    // Only the trailing link is checked (Linux pick_link's WALK_TRAILING):
    // one crossed on the way is followed, the same one last is not
    let dir = O_RDONLY | O_DIRECTORY;
    let r = closed(sys_open(c"/tmp/dac/prot/ld/.", dir, 0));
    bad += chk(name, b"link crossed", r, 0);
    let r = closed(sys_open(c"/tmp/dac/prot/ld/", dir, 0));
    bad += chk(name, b"link last", r, if on { EACCES } else { 0 });
    bad
}
