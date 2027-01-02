//! linkat(2) flags (Linux do_linkat / filename_linkat), on a fresh
//! ramfs on both kernels: only AT_SYMLINK_FOLLOW and AT_EMPTY_PATH are
//! valid (EINVAL before the paths are read); a final symlink is linked
//! itself unless AT_SYMLINK_FOLLOW; AT_EMPTY_PATH links the descriptor's
//! file, needs the opener's creds or CAP_DAC_READ_SEARCH (ENOENT without;
//! before 6.10 always the capability) and never brings back an unlinked
//! file (ENOENT), even racing with unlinks

use crate::harness::verdict;
use crate::helpers::linux_at_least;
use core::ffi::CStr;
use hk_syscall::{
    _LINUX_CAPABILITY_VERSION_3, AT_FDCWD, CapUserData, CapUserHeader, O_CREAT, O_RDONLY, O_WRONLY,
    SYS_LINKAT, Stat, sys_capget, sys_capset, sys_close, sys_exit, sys_fork, sys_fstat, sys_linkat,
    sys_lstat, sys_mkdir, sys_mount, sys_open, sys_pread64, sys_pwrite64, sys_rmdir, sys_stat,
    sys_symlink, sys_umount2, sys_unlink, sys_wait4, syscall6,
};

const FOLLOW: i32 = 0x400;
const EMPTY: i32 = 0x1000;
const EINVAL: i64 = -22;
const ENOENT: i64 = -2;
const S_IFMT: u32 = 0o170000;
const S_IFLNK: u32 = 0o120000;
const S_IFREG: u32 = 0o100000;
const CAP_DAC_READ_SEARCH: u32 = 2;

const DIR: &CStr = c"/tmp/lk";
const F: &CStr = c"/tmp/lk/f";
const G: &CStr = c"/tmp/lk/g";
const S: &CStr = c"/tmp/lk/s";
const R: &CStr = c"/tmp/lk/r";
const E: &CStr = c"/tmp/lk/e";
const O_RDWR: u32 = 2;
const NAMES: [&CStr; 6] = [
    c"/tmp/lk/l1",
    c"/tmp/lk/l2",
    c"/tmp/lk/l3",
    c"/tmp/lk/l4",
    c"/tmp/lk/l5",
    c"/tmp/lk/l6",
];

pub fn run_tests() {
    sys_mkdir(DIR, 0o755);
    let r = sys_mount(Some(c"none"), DIR, Some(c"ramfs"), 0, None);
    if r != 0 {
        verdict(b"LINKAT_MOUNT", false, r);
        return;
    }
    touch(F);
    sys_symlink(F, S);
    bad_flags();
    symlinks();
    empty_path();
    empty_nocap();
    empty_fork_cred();
    empty_unlinked();
    race_unlink();
    for p in [F, G, S, R, E].iter().chain(NAMES.iter()) {
        sys_unlink(p);
    }
    sys_umount2(DIR, 0);
    sys_rmdir(DIR);
}

fn touch(p: &CStr) {
    let fd = sys_open(p, O_CREAT | O_WRONLY, 0o644);
    if fd >= 0 {
        sys_close(fd as u64);
    }
}

fn link(dirfd: i32, old: &CStr, new: &CStr, flags: i32) -> i64 {
    sys_linkat(dirfd, old, AT_FDCWD, new, flags)
}

/// (inode, file type) of `p` itself (`lstat`) or what it names
fn st(p: &CStr, nofollow: bool) -> (i64, u32) {
    let mut s = Stat::default();
    let r = if nofollow {
        sys_lstat(p, &mut s)
    } else {
        sys_stat(p, &mut s)
    };
    if r < 0 {
        (r, 0)
    } else {
        (s.st_ino as i64, s.st_mode & S_IFMT)
    }
}

/// Unknown flags (AT_SYMLINK_NOFOLLOW is not one of linkat's) are
/// EINVAL, even with a bad path pointer
fn bad_flags() {
    let a = link(AT_FDCWD, F, NAMES[0], 0x100);
    let b = link(AT_FDCWD, F, NAMES[0], 1);
    let cwd = AT_FDCWD as u64;
    // SAFETY: the paths are only read, and the kernel checks them
    let c = unsafe { syscall6(SYS_LINKAT, cwd, 1, cwd, 1, 0x2, 0) };
    let ok = a == EINVAL && b == EINVAL && c == EINVAL && st(NAMES[0], true).0 == ENOENT;
    verdict(
        b"LINKAT_EINVAL",
        ok,
        if a != EINVAL { a } else { b * 1000 + c },
    );
}

/// Without AT_SYMLINK_FOLLOW the new name is the symlink, with it the
/// file it points to
fn symlinks() {
    let r1 = link(AT_FDCWD, S, NAMES[0], 0);
    let l1 = st(NAMES[0], true);
    let r2 = link(AT_FDCWD, S, NAMES[1], FOLLOW);
    let l2 = st(NAMES[1], true);
    let ok1 = r1 == 0 && l1.1 == S_IFLNK && l1.0 == st(S, true).0;
    let ok2 = r2 == 0 && l2.1 == S_IFREG && l2.0 == st(F, true).0;
    verdict(b"LINKAT_SYMLINK_NOFOLLOW", ok1, r1);
    verdict(b"LINKAT_SYMLINK_FOLLOW", ok2, r2);
}

/// AT_EMPTY_PATH links an open file (root has CAP_DAC_READ_SEARCH); an
/// empty path without it is ENOENT
fn empty_path() {
    let fd = sys_open(F, O_RDONLY, 0) as i32;
    let r1 = link(fd, c"", NAMES[3], 0);
    let r2 = link(fd, c"", NAMES[2], EMPTY);
    sys_close(fd as u64);
    let ok = r1 == ENOENT && r2 == 0 && st(NAMES[2], true).0 == st(F, true).0;
    verdict(b"LINKAT_EMPTY_PATH", ok, r1 * 1000 + r2);
}

/// Drop CAP_DAC_READ_SEARCH from the effective set
fn drop_dac_read_search() -> bool {
    let mut h = CapUserHeader {
        version: _LINUX_CAPABILITY_VERSION_3,
        pid: 0,
    };
    let mut d = [CapUserData::default(); 2];
    if sys_capget(&mut h, Some(&mut d)) != 0 {
        return false;
    }
    d[0].effective &= !(1 << CAP_DAC_READ_SEARCH);
    sys_capset(&h, &d) == 0
}

/// Without CAP_DAC_READ_SEARCH, AT_EMPTY_PATH on a descriptor opened
/// with other creds is ENOENT. Since Linux 6.10 (path_init
/// LOOKUP_LINKAT_EMPTY) a descriptor the caller opened with its current
/// creds links, and a path not starting at the descriptor is an ordinary
/// link; before, the flag alone was ENOENT
fn empty_nocap() {
    let fd = sys_open(F, O_RDONLY, 0) as i32;
    let want = if linux_at_least(6, 10) { 0 } else { ENOENT };
    let pid = sys_fork();
    if pid == 0 {
        if !drop_dac_read_search() {
            sys_exit(2);
        }
        let r = link(fd, c"", NAMES[3], EMPTY);
        let named = link(AT_FDCWD, F, NAMES[3], EMPTY);
        sys_unlink(NAMES[3]);
        let own = sys_open(F, O_RDONLY, 0) as i32;
        let mine = link(own, c"", NAMES[3], EMPTY);
        sys_close(own as u64);
        sys_unlink(NAMES[3]);
        sys_exit(if r != ENOENT {
            1
        } else if named != want {
            3
        } else if mine != want {
            4
        } else {
            0
        });
    }
    let mut status = 0;
    sys_wait4(pid, Some(&mut status), 0, None);
    sys_close(fd as u64);
    let ok = status == 0 && st(NAMES[3], true).0 == ENOENT;
    verdict(b"LINKAT_EMPTY_PATH_NOCAP", ok, i64::from(status));
}

/// Without CAP_DAC_READ_SEARCH, a child that inherited an fd across fork()
/// has a distinct Cred object even with identical credential values, so
/// linkat(AT_EMPTY_PATH) must fail with ENOENT (Linux pointer identity).
fn empty_fork_cred() {
    let want_own = if linux_at_least(6, 10) { 0 } else { ENOENT };
    let pid = sys_fork();
    if pid == 0 {
        if !drop_dac_read_search() {
            sys_exit(2);
        }
        let own = sys_open(F, O_RDONLY, 0) as i32;
        if own < 0 {
            sys_exit(3);
        }
        let self_r = link(own, c"", NAMES[5], EMPTY);
        sys_unlink(NAMES[5]);
        if self_r != want_own {
            sys_close(own as u64);
            sys_exit(4);
        }
        let child = sys_fork();
        if child < 0 {
            sys_close(own as u64);
            sys_exit(5);
        }
        if child == 0 {
            // Same uid/gid/caps values as opener, but new Cred from fork().
            let r = link(own, c"", NAMES[5], EMPTY);
            sys_unlink(NAMES[5]);
            sys_exit(if r == ENOENT { 0 } else { 6 });
        }
        let mut cst = 0i32;
        sys_wait4(child, Some(&mut cst), 0, None);
        sys_close(own as u64);
        sys_exit(if cst == 0 { 0 } else { 7 });
    }
    let mut status = 0i32;
    sys_wait4(pid, Some(&mut status), 0, None);
    let ok = status == 0 && st(NAMES[5], true).0 == ENOENT;
    verdict(b"LINKAT_EMPTY_PATH_FORK_CRED", ok, i64::from(status));
}

/// An open but unlinked file stays unlinked
fn empty_unlinked() {
    touch(G);
    let fd = sys_open(G, O_RDONLY, 0) as i32;
    sys_unlink(G);
    let r = link(fd, c"", NAMES[4], EMPTY);
    sys_close(fd as u64);
    verdict(b"LINKAT_EMPTY_PATH_UNLINKED", r == ENOENT, r);
}

/// One child keeps unlinking and relinking (AT_EMPTY_PATH) one name,
/// another does the same with a second name, both through an O_RDWR fd
/// of one file: link counts must stay consistent with the names that
/// exist, and the data must survive (a link racing the last unlink must
/// never bring back a file its file system already let go)
fn race_unlink() {
    let mut h = CapUserHeader {
        version: _LINUX_CAPABILITY_VERSION_3,
        pid: 0,
    };
    let mut d = [CapUserData::default(); 2];
    if sys_capget(&mut h, Some(&mut d)) != 0 || d[0].effective & (1 << CAP_DAC_READ_SEARCH) == 0 {
        crate::helpers::skip(b"LINKAT_RACE_UNLINK", b"no CAP_DAC_READ_SEARCH");
        return;
    }
    touch(R);
    let fd = sys_open(R, O_RDWR, 0) as i32;
    let pat = [0x5au8; 512];
    sys_pwrite64(fd, &pat, 0);
    let ino = st(R, true).0;
    let mut pids = [0i64; 2];
    for (k, name) in [R, E].iter().enumerate() {
        let pid = sys_fork();
        if pid == 0 {
            for _ in 0..2000 {
                let r = link(fd, c"", name, EMPTY);
                if r != 0 && r != ENOENT && r != -17 {
                    sys_exit(1);
                }
                sys_unlink(name);
            }
            sys_exit(0);
        }
        pids[k] = pid;
    }
    let mut bad = 0;
    for pid in pids {
        let mut st = 0;
        sys_wait4(pid, Some(&mut st), 0, None);
        bad |= st;
    }
    // Leave at most the names that exist, then compare
    let names = [R, E].iter().filter(|n| st(n, true).0 == ino).count() as u64;
    let mut s = Stat::default();
    sys_fstat(fd, &mut s);
    let mut back = [0u8; 512];
    let n = sys_pread64(fd, &mut back, 0);
    sys_close(fd as u64);
    let ok = bad == 0 && s.nlink() == names && n == 512 && back == pat;
    verdict(
        b"LINKAT_RACE_UNLINK",
        ok,
        i64::from(bad) * 1000 + s.nlink() as i64 * 10 + names as i64,
    );
}
