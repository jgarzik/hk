//! vfat names match without case or trailing dots in the dcache too
//! (Linux vfat_ci_dentry_ops: d_hash vfat_hashi, d_compare vfat_cmpi),
//! so every spelling of a name reaches the one cached dentry.
//!
//! - VFAT_CI_DENTRY: on vda1's vfat, "dir" is made and looked up; then
//!   a chdir to "DIR." stands in that dentry, which getcwd names by its
//!   cached spelling, and a ramfs mounted on "dir" is crossed into
//!   through "Dir".
//! - VFAT_RESOLVE_CACHED: vfat revalidates every cached dentry and asks
//!   ref mode (Linux vfat_revalidate_ci: ECHILD under LOOKUP_RCU), so
//!   openat2 RESOLVE_CACHED through vfat is EAGAIN, for a cached name
//!   and for one that failed.
//! - VFAT_NEG_DENTRY: a failed lookup leaves a negative dentry (Linux
//!   vfat_lookup, kept while the directory's version stands), which a
//!   create or rename target in another case drops (vfat_revalidate_ci:
//!   LOOKUP_CREATE, LOOKUP_RENAME_TARGET), so the new entry is named
//!   as the caller spelled it; a name made in the directory is found
//!   after a failed lookup of it.
//! - VFAT_RENAME_OVER: a rename onto an existing name replaces it
//!   (Linux vfat_rename reuses the target's entry): a file over a file
//!   (the name then has the moved file's inode and contents, the
//!   replaced one stays readable through an open descriptor), a
//!   directory over an empty directory in another directory, ENOTEMPTY
//!   over a non-empty one, EISDIR for a file over a directory and
//!   ENOTDIR for the reverse; after a remount the names and contents are
//!   as left.

use crate::harness::T;
use crate::helpers::{find_blkdev, read_file};
use crate::path::Path;
use core::ffi::CStr;
use hk_syscall::{
    O_CREAT, O_PATH, O_RDONLY, O_TRUNC, O_WRONLY, Stat, sys_chdir, sys_close, sys_getcwd,
    sys_mkdir, sys_mount, sys_open, sys_openat2, sys_pread64, sys_readlink, sys_rename, sys_rmdir,
    sys_stat, sys_umount2, sys_unlink, sys_write,
};

const DIR: &CStr = c"/tmp/vci";

/// st_dev of `p`, or 0
fn dev(p: &CStr) -> u64 {
    let mut st = Stat::default();
    if sys_stat(p, &mut st) == 0 {
        st.st_dev
    } else {
        0
    }
}

pub fn run_tests() {
    let mut t = T::new(b"VFAT_CI_DENTRY");
    let Some(dev_) = find_blkdev(b"vd", 32768) else {
        t.ok(b"no vda1", false, 0);
        t.done();
        return;
    };
    sys_mkdir(c"/tmp", 0o1777);
    sys_mkdir(DIR, 0o755);
    let path = dev_.path();
    let r = sys_mount(
        Some(&path),
        DIR,
        Some(c"vfat"),
        0,
        b"iocharset=cp437\0".as_ptr() as u64,
    );
    if !t.eq(b"mount vfat", r, 0) {
        sys_rmdir(DIR);
        t.done();
        return;
    }
    sys_rmdir(c"/tmp/vci/dir");
    if t.eq(b"mkdir", sys_mkdir(c"/tmp/vci/dir", 0o755), 0) {
        check(&mut t);
        cached();
        negative();
        sys_chdir(c"/");
        sys_rmdir(c"/tmp/vci/dir");
    }
    rename_over(&path);
    sys_umount2(DIR, 0);
    sys_rmdir(DIR);
    t.done();
}

fn check(t: &mut T) {
    let vfat = dev(c"/tmp/vci/dir");
    t.ok(b"stat dir", vfat != 0, 0);
    t.eq(b"chdir DIR.", sys_chdir(c"/tmp/vci/DIR."), 0);
    let mut buf = [0u8; 64];
    let r = sys_getcwd(buf.as_mut_ptr(), buf.len());
    let want = b"/tmp/vci/dir\0";
    t.ok(
        b"getcwd",
        r == want.len() as i64 && buf[..want.len()] == want[..],
        r,
    );
    sys_chdir(c"/");
    let r = sys_mount(Some(c"none"), c"/tmp/vci/dir", Some(c"ramfs"), 0, 0);
    if t.eq(b"mount ramfs", r, 0) {
        let d = dev(c"/tmp/vci/Dir");
        t.ok(b"Dir crosses the mount", d != 0 && d != vfat, d as i64);
        sys_umount2(c"/tmp/vci/dir", 0);
    }
}

/// openat2(AT_FDCWD, `p`, O_PATH, RESOLVE_CACHED)
fn open_cached(p: &CStr) -> i64 {
    const RESOLVE_CACHED: u64 = 0x20;
    let mut how = [0u8; 24];
    how[..8].copy_from_slice(&u64::from(O_PATH).to_ne_bytes());
    how[16..].copy_from_slice(&RESOLVE_CACHED.to_ne_bytes());
    let r = sys_openat2(-100, p, how.as_ptr(), how.len());
    if r >= 0 {
        sys_close(r as u64);
    }
    r
}

/// readlink(/proc/self/fd/`fd`) is `want`
fn fd_is(fd: i64, want: &[u8]) -> bool {
    let p: Path = Path::new().add(b"/proc/self/fd/").add(fd);
    let mut buf = [0u8; 64];
    let r = sys_readlink(&p, buf.as_mut_ptr(), buf.len() as u64);
    r == want.len() as i64 && &buf[..want.len()] == want
}

fn negative() {
    const ENOENT: i64 = -2;
    let mut t = T::new(b"VFAT_NEG_DENTRY");
    let mut st = Stat::default();
    t.eq(b"miss", sys_stat(c"/tmp/vci/dir/foo", &mut st), ENOENT);
    t.eq(
        b"miss again",
        sys_stat(c"/tmp/vci/dir/fOo", &mut st),
        ENOENT,
    );
    let fd = sys_open(c"/tmp/vci/dir/FOO", O_CREAT | O_WRONLY, 0o644);
    if t.ok(b"create FOO", fd >= 0, fd) {
        t.ok(b"named FOO", fd_is(fd, b"/tmp/vci/dir/FOO"), 0);
        sys_close(fd as u64);
    }
    t.eq(b"found as foo", sys_stat(c"/tmp/vci/dir/foo", &mut st), 0);
    t.eq(b"unlink", sys_unlink(c"/tmp/vci/dir/foo"), 0);
    t.eq(b"gone", sys_stat(c"/tmp/vci/dir/Foo", &mut st), ENOENT);
    t.eq(b"miss bar", sys_stat(c"/tmp/vci/dir/bar", &mut st), ENOENT);
    t.eq(b"mkdir sub", sys_mkdir(c"/tmp/vci/dir/sub", 0o755), 0);
    let r = sys_rename(c"/tmp/vci/dir/sub", c"/tmp/vci/dir/BAR");
    t.eq(b"rename to BAR", r, 0);
    let fd = sys_open(c"/tmp/vci/dir/bar", O_PATH, 0);
    if t.ok(b"open bar", fd >= 0, fd) {
        t.ok(b"named BAR", fd_is(fd, b"/tmp/vci/dir/BAR"), 0);
        sys_close(fd as u64);
    }
    sys_rmdir(c"/tmp/vci/dir/bar");
    t.done();
}

fn cached() {
    const EAGAIN: i64 = -11;
    let mut t = T::new(b"VFAT_RESOLVE_CACHED");
    t.ok(b"stat dir", dev(c"/tmp/vci/dir") != 0, 0);
    t.eq(b"cached dir", open_cached(c"/tmp/vci/dir"), EAGAIN);
    t.ok(b"stat nosuch", dev(c"/tmp/vci/nosuch") == 0, 0);
    t.eq(b"failed name", open_cached(c"/tmp/vci/nosuch"), EAGAIN);
    t.done();
}

/// Make `path` hold `data`
fn put(path: &CStr, data: &[u8]) -> i64 {
    let fd = sys_open(path, O_CREAT | O_WRONLY | O_TRUNC, 0o644);
    if fd < 0 {
        return fd;
    }
    let r = sys_write(fd as u64, data.as_ptr(), data.len() as u64);
    sys_close(fd as u64);
    r
}

/// `path` holds exactly `want`
fn holds(path: &CStr, want: &[u8]) -> bool {
    let mut b = [0u8; 16];
    let n = read_file(path, &mut b);
    n == want.len() as i64 && &b[..want.len()] == want
}

/// st_ino of `p`, or 0
fn ino(p: &CStr) -> u64 {
    let mut st = Stat::default();
    if sys_stat(p, &mut st) == 0 {
        st.st_ino
    } else {
        0
    }
}

/// stat(`p`)'s result
fn stat_r(p: &CStr) -> i64 {
    sys_stat(p, &mut Stat::default())
}

const RO: &CStr = c"/tmp/vci/ro";
const P1: &CStr = c"/tmp/vci/ro/p1";
const P2: &CStr = c"/tmp/vci/ro/p2";
const RA: &CStr = c"/tmp/vci/ro/a";
const RB: &CStr = c"/tmp/vci/ro/b";
const SUB: &CStr = c"/tmp/vci/ro/p1/sub";
const SUB_F: &CStr = c"/tmp/vci/ro/p1/sub/f";
const TGT: &CStr = c"/tmp/vci/ro/p2/tgt";
const TGT_F: &CStr = c"/tmp/vci/ro/p2/tgt/f";
const FULL: &CStr = c"/tmp/vci/ro/p2/full";
const FULL_X: &CStr = c"/tmp/vci/ro/p2/full/x";

/// VFAT_RENAME_OVER on the vfat mounted at DIR from device `dev`
fn rename_over(dev: &CStr) {
    const ENOENT: i64 = -2;
    const ENOTEMPTY: i64 = -39;
    let mut t = T::new(b"VFAT_RENAME_OVER");
    for d in [RO, P1, P2] {
        sys_mkdir(d, 0o755);
    }
    t.eq(b"put a", put(RA, b"AAA"), 3);
    t.eq(b"put b", put(RB, b"BBBBB"), 5);
    let ia = ino(RA);
    let fd = sys_open(RB, O_RDONLY, 0);
    t.ok(b"open b", fd >= 0, fd);
    t.eq(b"rename a b", sys_rename(RA, RB), 0);
    t.eq(b"a gone", stat_r(RA), ENOENT);
    t.ok(b"b holds a's", holds(RB, b"AAA"), 0);
    t.ok(b"b is a's inode", ia != 0 && ino(RB) == ia, ino(RB) as i64);
    if fd >= 0 {
        let mut b = [0u8; 8];
        let n = sys_pread64(fd as i32, b.as_mut_ptr(), b.len() as u64, 0);
        t.ok(b"replaced readable", n == 5 && &b[..5] == b"BBBBB", n);
        sys_close(fd as u64);
    }
    t.eq(b"mkdir sub", sys_mkdir(SUB, 0o755), 0);
    t.eq(b"put sub/f", put(SUB_F, b"SUB"), 3);
    t.eq(b"mkdir tgt", sys_mkdir(TGT, 0o755), 0);
    t.eq(b"mkdir full", sys_mkdir(FULL, 0o755), 0);
    t.eq(b"put full/x", put(FULL_X, b"X"), 1);
    t.eq(b"rename sub tgt", sys_rename(SUB, TGT), 0);
    t.eq(b"sub gone", stat_r(SUB), ENOENT);
    t.ok(b"tgt/f", holds(TGT_F, b"SUB"), 0);
    let r = sys_rename(TGT, FULL);
    t.eq(b"over non-empty", r, ENOTEMPTY);
    // A type mismatch is the VFS's (may_delete), before vfat sees it
    t.eq(b"file over dir", sys_rename(RB, TGT), -21);
    t.eq(b"dir over file", sys_rename(TGT, RB), -20);
    // The disk as left, through a new superblock
    t.eq(b"umount", sys_umount2(DIR, 0), 0);
    let r = sys_mount(
        Some(dev),
        DIR,
        Some(c"vfat"),
        0,
        b"iocharset=cp437\0".as_ptr() as u64,
    );
    t.eq(b"remount", r, 0);
    t.ok(b"b after remount", holds(RB, b"AAA"), 0);
    t.eq(b"a still gone", stat_r(RA), ENOENT);
    t.ok(b"tgt/f after remount", holds(TGT_F, b"SUB"), 0);
    t.eq(b"sub still gone", stat_r(SUB), ENOENT);
    for f in [RB, TGT_F, FULL_X] {
        sys_unlink(f);
    }
    for d in [TGT, FULL, P1, P2, RO] {
        sys_rmdir(d);
    }
    t.done();
}
