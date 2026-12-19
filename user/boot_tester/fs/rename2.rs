//! renameat2(2) flags (Linux filename_renameat2, __start_renaming,
//! simple_rename), on a fresh ramfs on both kernels: unknown flags and
//! bad combinations are EINVAL before the paths are read; NOREPLACE is
//! EEXIST on an existing target; EXCHANGE swaps two names and is ENOENT
//! without a target; ramfs makes no whiteouts (EINVAL); no rename or
//! exchange may move a directory under itself (EINVAL, or ENOTEMPTY for
//! a plain rename onto an ancestor). A held directory renamed to long
//! names, exchanged and moved over another is where its holder's cwd
//! says (the dcache's names: Linux copy_name, swap_names). On arm64,
//! renameat (38) stays wired, as in Linux (arm64 keeps it).

use crate::harness::verdict;
use crate::path::Path;
use core::ffi::CStr;
use hk_syscall::{
    AT_FDCWD, O_CREAT, O_DIRECTORY, O_RDONLY, O_WRONLY, SYS_RENAMEAT2, Stat, sys_chdir, sys_close,
    sys_fchdir, sys_getcwd, sys_mkdir, sys_mount, sys_open, sys_renameat2, sys_rmdir, sys_stat,
    sys_umount2, sys_unlink, syscall6,
};

const NOREPLACE: u32 = 1 << 0;
const EXCHANGE: u32 = 1 << 1;
const WHITEOUT: u32 = 1 << 2;
const EINVAL: i64 = -22;
const EEXIST: i64 = -17;
const ENOENT: i64 = -2;
const ENOTEMPTY: i64 = -39;

const DIR: &CStr = c"/tmp/rn2";
const A: &CStr = c"/tmp/rn2/a";
const B: &CStr = c"/tmp/rn2/b";
const C: &CStr = c"/tmp/rn2/c";

pub fn run_tests() {
    sys_mkdir(DIR, 0o755);
    let r = sys_mount(Some(c"none"), DIR, Some(c"ramfs"), 0, 0);
    if r != 0 {
        verdict(b"RENAME2_MOUNT", false, r);
        return;
    }
    touch(A);
    touch(B);
    bad_flags();
    noreplace();
    exchange();
    whiteout();
    for p in [A, B, C] {
        sys_unlink(p);
    }
    trap();
    exchange_dirs();
    long_names();
    sys_umount2(DIR, 0);
    sys_rmdir(DIR);
}

fn touch(p: &CStr) {
    let fd = sys_open(p, O_CREAT | O_WRONLY, 0o644);
    if fd >= 0 {
        sys_close(fd as u64);
    }
}

fn rn(old: &CStr, new: &CStr, flags: u32) -> i64 {
    sys_renameat2(AT_FDCWD, old, AT_FDCWD, new, flags)
}

/// Inode number at `p`, or the errno
fn ino(p: &CStr) -> i64 {
    let mut st = Stat::default();
    let r = sys_stat(p, &mut st);
    if r < 0 { r } else { st.st_ino as i64 }
}

/// Unknown flags and EXCHANGE with NOREPLACE or WHITEOUT are EINVAL,
/// even with a bad path pointer
fn bad_flags() {
    let cases = [
        1u32 << 3,
        1 << 31,
        NOREPLACE | EXCHANGE,
        WHITEOUT | EXCHANGE,
    ];
    let mut bad = 0;
    for (i, &f) in cases.iter().enumerate() {
        if rn(A, B, f) != EINVAL {
            bad = i as i64 + 1;
        }
    }
    let cwd = AT_FDCWD as u64;
    // SAFETY: the paths are only read, and the kernel checks them
    let r = unsafe { syscall6(SYS_RENAMEAT2, cwd, 1, cwd, 1, 1 << 3, 0) };
    if r != EINVAL {
        bad = 10;
    }
    let intact = ino(A) > 0 && ino(B) > 0;
    verdict(b"RENAME2_EINVAL", bad == 0 && intact, bad);
}

/// NOREPLACE: EEXIST over b, a plain rename to the free name c
fn noreplace() {
    let a = ino(A);
    let r1 = rn(A, B, NOREPLACE);
    let r2 = rn(A, C, NOREPLACE);
    let ok = r1 == EEXIST && r2 == 0 && ino(A) == ENOENT && ino(C) == a;
    verdict(b"RENAME2_NOREPLACE", ok, r1 * 100 + r2);
}

/// EXCHANGE swaps b and c; with no target it is ENOENT
fn exchange() {
    let (b, c) = (ino(B), ino(C));
    let r1 = rn(B, C, EXCHANGE);
    let swapped = ino(B) == c && ino(C) == b;
    let r2 = rn(B, A, EXCHANGE);
    let ok = r1 == 0 && swapped && r2 == ENOENT && ino(B) == c;
    verdict(b"RENAME2_EXCHANGE", ok, r1 * 100 + r2);
}

/// ramfs has no whiteouts
fn whiteout() {
    let r = rn(B, A, WHITEOUT);
    let ok = r == EINVAL && ino(B) > 0 && ino(A) == ENOENT;
    verdict(b"RENAME2_WHITEOUT", ok, r);
}

const T: [&CStr; 4] = [
    c"/tmp/rn2/t",
    c"/tmp/rn2/t/a",
    c"/tmp/rn2/t/a/b",
    c"/tmp/rn2/t/a/b/c",
];

/// Exchanges and renames that would move a directory under itself are
/// refused and leave the tree as it was
fn trap() {
    for d in T {
        sys_mkdir(d, 0o755);
    }
    let before = T.map(ino);
    let (a, c) = (T[1], T[3]);
    let r = [
        rn(c, a, EXCHANGE),
        rn(a, c, EXCHANGE),
        rn(c, a, 0),
        rn(a, c, 0),
    ];
    let want = [EINVAL, EINVAL, ENOTEMPTY, EINVAL];
    let parent_ok =
        ino(c"/tmp/rn2/t/a/b/c/..") == before[2] && ino(c"/tmp/rn2/t/a/b/..") == before[1];
    let intact = T.map(ino) == before && parent_ok;
    let bad = (0..4).find(|&i| r[i] != want[i]);
    let got = bad.map_or(if intact { 0 } else { 99 }, |i| r[i] * 10 - i as i64);
    verdict(b"RENAME2_TRAP", bad.is_none() && intact, got);
    for d in T.iter().rev() {
        sys_rmdir(d);
    }
}

/// Two directories in different parents trade places; each one's ".."
/// is its new parent
fn exchange_dirs() {
    let dirs: [&CStr; 4] = [
        c"/tmp/rn2/p1",
        c"/tmp/rn2/p2",
        c"/tmp/rn2/p1/d",
        c"/tmp/rn2/p2/e",
    ];
    for d in dirs {
        sys_mkdir(d, 0o755);
    }
    let before = dirs.map(ino);
    let r = rn(dirs[2], dirs[3], EXCHANGE);
    let ok = r == 0
        && ino(dirs[2]) == before[3]
        && ino(dirs[3]) == before[2]
        && ino(c"/tmp/rn2/p1/d/..") == before[0]
        && ino(c"/tmp/rn2/p2/e/..") == before[1];
    verdict(b"RENAME2_EXCHANGE_DIRS", ok, r);
    for d in dirs.iter().rev() {
        sys_rmdir(d);
    }
}

/// `prefix` and `n` bytes `c`
fn named(prefix: &[u8], c: u8, n: usize) -> Path {
    (0..n).fold(Path::new().add(prefix), |p, _| p.add(&[c]))
}

/// The cwd is `want`
fn cwd_is(want: &CStr) -> bool {
    let mut b = [0u8; 128];
    let r = sys_getcwd(b.as_mut_ptr(), b.len());
    r > 0 && b.starts_with(want.to_bytes_with_nul())
}

/// A held directory follows a rename to a long name, an exchange with
/// a short one and a move over an empty directory with another long
/// name
fn long_names() {
    let s: &CStr = c"/tmp/rn2/s";
    let f: &CStr = c"/tmp/rn2/f";
    let l = named(b"/tmp/rn2/", b'x', 60);
    let m = named(b"/tmp/rn2/", b'y', 45);
    let mut home = [0u8; 256];
    let saved = sys_getcwd(home.as_mut_ptr(), home.len()) > 0;
    sys_mkdir(s, 0o755);
    sys_mkdir(&m, 0o755);
    touch(f);
    let fd = sys_open(s, O_RDONLY | O_DIRECTORY, 0);
    let mut bad = if !saved || fd < 0 || sys_fchdir(fd as i32) != 0 {
        1
    } else {
        0
    };
    if bad == 0 && (rn(s, &l, 0) != 0 || !cwd_is(&l)) {
        bad = 2;
    }
    if bad == 0 && (rn(&l, f, EXCHANGE) != 0 || !cwd_is(f) || ino(&l) <= 0) {
        bad = 3;
    }
    if bad == 0 && (rn(f, &m, 0) != 0 || !cwd_is(&m) || ino(f) != ENOENT) {
        bad = 4;
    }
    let home = CStr::from_bytes_until_nul(&home).unwrap_or_default();
    sys_chdir(if saved { home } else { c"/" });
    if fd >= 0 {
        sys_close(fd as u64);
    }
    verdict(b"RENAME2_LONG_NAMES", bad == 0, bad);
    sys_unlink(&l);
    for p in [s, f, &m] {
        sys_rmdir(p);
    }
}
