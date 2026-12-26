//! getdents64 position semantics (Linux iterate_dir): the directory
//! position lives in the open file, each call resumes after the last
//! returned entry and returns 0 at the end; d_off cookies work with
//! lseek (telldir/seekdir), lseek(0) rewinds, and a buffer too small for
//! one entry is EINVAL
//!
//! GETDENTS_COUNT_U32: count is an unsigned int, so 2^32 + 8 is a count
//! of 8 (too small: EINVAL) and 2^32 + 4096 one of 4096
//!
//! GETDENTS_DEAD_DIR: a removed directory still open reads ENOENT, not
//! "." and ".." (iterate_dir's IS_DEADDIR)

use crate::helpers::{print, println};
use crate::path::Path;
use core::ffi::CStr;
use hk_syscall::{
    O_CREAT, O_DIRECTORY, O_RDONLY, O_WRONLY, SEEK_SET, Span, Stat, sys_chdir, sys_close,
    sys_getcwd, sys_getdents64, sys_lseek, sys_mkdir, sys_open, sys_readlink, sys_rename,
    sys_rmdir, sys_stat, sys_symlink, sys_unlink,
};

const EINVAL: i64 = -22;
/// Bail out of a walk that never ends (getdents restarting at 0)
const MAX_ENTRIES: usize = 4000;

pub fn run_tests() {
    sys_mkdir(c"/tmp", 0o1777); // hk boots without /tmp
    check_dir(c"/tmp", b"GETDENTS_RAMFS", 300);
    check_utf8();
    check_nonutf8();
    check_proc();
    #[cfg(target_arch = "x86_64")]
    check_legacy();
    check_count_u32();
    check_dead();
}

fn check_dead() {
    const ENOENT: i64 = -2;
    let d = c"/tmp/gd_dead";
    sys_mkdir(d, 0o755);
    let fd = sys_open(d, O_RDONLY | O_DIRECTORY, 0);
    let rm = sys_rmdir(d);
    let mut buf = [0u8; 256];
    let r = sys_getdents64(fd as u64, &mut buf);
    sys_close(fd as u64);
    crate::harness::verdict(b"GETDENTS_DEAD_DIR", fd >= 0 && rm == 0 && r == ENOENT, r);
}

fn check_count_u32() {
    let fd = sys_open(c"/", O_RDONLY | O_DIRECTORY, 0);
    let mut buf = [0u8; 4096];
    let at = buf.as_mut_ptr();
    // SAFETY: the kernel takes the low 32 bits of the count, no more than
    // the buffer holds
    let count = |n| unsafe { Span::new(at, n) };
    let small = sys_getdents64(fd as u64, count((1 << 32) + 8));
    let ok = sys_getdents64(fd as u64, count((1 << 32) + 4096));
    sys_close(fd as u64);
    crate::harness::verdict(
        b"GETDENTS_COUNT_U32",
        small == EINVAL && ok > 0,
        small * 100_000 + ok,
    );
}

/// Legacy getdents (x86-64): struct linux_dirent records (d_ino, d_off,
/// d_reclen, d_name, d_type in the last byte), 8-byte aligned
#[cfg(target_arch = "x86_64")]
fn check_legacy() {
    const NAME: &[u8] = b"GETDENTS_LEGACY";
    const N: usize = 40;
    let dir = c"/tmp/gdl";
    if sys_mkdir(&join(dir, b""), 0o755) != 0 {
        return report_error(NAME, b"mkdir", -1);
    }
    for i in 0..N {
        let fd = sys_open(&join(dir, &fname(i)), O_CREAT | O_WRONLY, 0o644);
        sys_close(fd as u64);
    }
    let why = legacy_walk(dir, N);
    for i in 0..N {
        sys_unlink(&join(dir, &fname(i)));
    }
    sys_rmdir(&join(dir, b""));
    match why {
        Ok(()) => report_error(NAME, b"", 0),
        Err((w, got)) => report_error(NAME, w, got),
    }
}

#[cfg(target_arch = "x86_64")]
fn legacy_walk(dir: &CStr, n: usize) -> Result<(), (&'static [u8], i64)> {
    const DT_DIR: u8 = 4;
    const DT_REG: u8 = 8;
    let fd = sys_open(&join(dir, b""), O_RDONLY | O_DIRECTORY, 0);
    if fd < 0 {
        return Err((b"open", fd));
    }
    let mut seen = [0u8; 64];
    let (mut dots, mut bad) = (0i64, 0i64);
    let mut buf = [0u8; 200];
    let r = loop {
        let r = hk_syscall::sys_getdents(fd as u64, &mut buf);
        if r <= 0 {
            break r;
        }
        let mut off = 0usize;
        while off < r as usize {
            let reclen = u16::from_ne_bytes([buf[off + 16], buf[off + 17]]) as usize;
            if reclen < 24 || !reclen.is_multiple_of(8) || off + reclen > r as usize {
                sys_close(fd as u64);
                return Err((b"reclen", reclen as i64));
            }
            let rec = &buf[off..off + reclen];
            let name = &rec[18..reclen - 1];
            let name = &name[..name.iter().position(|&b| b == 0).unwrap_or(name.len())];
            let ty = rec[reclen - 1];
            match idx(name) {
                Some(i) if i < n && ty == DT_REG => seen[i] += 1,
                _ if (name == b"." || name == b"..") && ty == DT_DIR => dots += 1,
                _ => bad += 1,
            }
            off += reclen;
        }
    };
    sys_close(fd as u64);
    if r < 0 {
        return Err((b"getdents", r));
    }
    if let Some(i) = seen[..n].iter().position(|&c| c != 1) {
        return Err((b"entry count", i as i64));
    }
    if dots != 2 || bad != 0 {
        return Err((b"dots/bad", dots * 1000 + bad));
    }
    Ok(())
}

/// Names are bytes: a UTF-8 file name and symlink target come back
/// byte for byte (open, getdents64, readlink)
fn check_utf8() {
    const NAME: &[u8] = b"PATH_UTF8";
    // "été" and "ü→" in UTF-8
    let file: &CStr = c"/tmp/\xc3\xa9t\xc3\xa9";
    let link: &CStr = c"/tmp/u8link";
    let target = c"\xc3\xbc\xe2\x86\x92";
    let fd = sys_open(file, O_CREAT | O_WRONLY, 0o644);
    if fd < 0 {
        return report_error(NAME, b"open", fd);
    }
    sys_close(fd as u64);
    let why: &[u8] = if sys_symlink(target, link) != 0 {
        b"symlink"
    } else {
        let target = target.to_bytes();
        let mut buf = [0u8; 32];
        let n = sys_readlink(link, &mut buf);
        if n != target.len() as i64 || buf[..target.len()] != *target {
            b"readlink bytes" as &[u8]
        } else if !listed(c"/tmp", &file.to_bytes()[5..]) {
            b"getdents name"
        } else {
            b""
        }
    };
    sys_unlink(link);
    sys_unlink(file);
    report_error(NAME, why, 0);
}

/// Names are any bytes but '/' and NUL, valid UTF-8 or not (Linux
/// getname): a directory, a file renamed in it, a symlink target and
/// the cwd, all with invalid UTF-8, come back byte for byte
fn check_nonutf8() {
    const NAME: &[u8] = b"PATH_NONUTF8";
    let dir: &CStr = c"/tmp/n\xff";
    if sys_mkdir(dir, 0o755) != 0 {
        return report_error(NAME, b"mkdir", -1);
    }
    let why = nonutf8_ops();
    sys_chdir(c"/");
    sys_unlink(c"/tmp/n\xff/f\xfe");
    sys_unlink(c"/tmp/n\xff/g\x80");
    sys_unlink(c"/tmp/n\xff/l");
    sys_rmdir(dir);
    match why {
        Ok(()) => report_error(NAME, b"", 0),
        Err((w, got)) => report_error(NAME, w, got),
    }
}

fn nonutf8_ops() -> Result<(), (&'static [u8], i64)> {
    let f: &CStr = c"/tmp/n\xff/f\xfe";
    let g: &CStr = c"/tmp/n\xff/g\x80";
    let fd = sys_open(f, O_CREAT | O_WRONLY, 0o644);
    if fd < 0 {
        return Err((b"create", fd));
    }
    sys_close(fd as u64);
    let mut st = Stat::default();
    let r = sys_stat(f, &mut st);
    if r != 0 {
        return Err((b"stat", r));
    }
    let r = sys_rename(f, g);
    if r != 0 {
        return Err((b"rename", r));
    }
    if !listed(c"/tmp/n\xff", b"g\x80") || listed(c"/tmp/n\xff", b"f\xfe") {
        return Err((b"getdents after rename", 0));
    }
    let target: &[u8] = b"\xff\xfe/x";
    let r = sys_symlink(c"\xff\xfe/x", c"/tmp/n\xff/l");
    if r != 0 {
        return Err((b"symlink", r));
    }
    let mut buf = [0u8; 32];
    let n = sys_readlink(c"/tmp/n\xff/l", &mut buf);
    if n != target.len() as i64 || buf[..target.len()] != *target {
        return Err((b"readlink bytes", n));
    }
    let r = sys_chdir(c"/tmp/n\xff");
    if r != 0 {
        return Err((b"chdir", r));
    }
    let n = sys_getcwd(&mut buf);
    if n != 8 || buf[..8] != *b"/tmp/n\xff\0" {
        return Err((b"getcwd bytes", n));
    }
    // Relative to the cwd, the renamed file again
    let r = sys_stat(c"g\x80", &mut st);
    if r != 0 {
        return Err((b"relative stat", r));
    }
    Ok(())
}

/// `name` is an entry of directory `dir`, byte for byte
fn listed(dir: &CStr, name: &[u8]) -> bool {
    let fd = sys_open(dir, O_RDONLY | O_DIRECTORY, 0);
    if fd < 0 {
        return false;
    }
    let mut found = false;
    let _ = walk(fd, 512, &mut |n, _| found |= n == name);
    sys_close(fd as u64);
    found
}

use crate::harness::report_error;

/// Read all entries of `fd` with `bufsz`-byte calls, `f(name, d_off)`
/// per entry. Returns the number of entries, or the failing errno.
fn walk(fd: i64, bufsz: usize, f: &mut dyn FnMut(&[u8], i64)) -> i64 {
    let mut buf = [0u8; 512];
    let mut total = 0usize;
    loop {
        let n = sys_getdents64(fd as u64, &mut buf[..bufsz]);
        if n <= 0 {
            return if n < 0 { n } else { total as i64 };
        }
        let mut off = 0usize;
        while off < n as usize {
            let d_off = i64::from_ne_bytes(buf[off + 8..off + 16].try_into().unwrap());
            let reclen = u16::from_ne_bytes([buf[off + 16], buf[off + 17]]) as usize;
            if reclen < 20 || off + reclen > n as usize {
                return -1000;
            }
            let name = &buf[off + 19..off + reclen];
            let len = name.iter().position(|&b| b == 0).unwrap_or(name.len());
            f(&name[..len], d_off);
            total += 1;
            off += reclen;
        }
        if total > MAX_ENTRIES {
            return -1001;
        }
    }
}

/// Index of a "fNNN" name, if it is one
fn idx(name: &[u8]) -> Option<usize> {
    if name.len() != 4 || (name[0] != b'f' && name[0] != b'F') {
        return None;
    }
    let mut v = 0usize;
    for &c in &name[1..] {
        if !c.is_ascii_digit() {
            return None;
        }
        v = v * 10 + (c - b'0') as usize;
    }
    Some(v)
}

/// `dir/name`
fn join(dir: &CStr, name: &[u8]) -> Path {
    let sep: &[u8] = if name.is_empty() { b"" } else { b"/" };
    Path::new().with(dir).with(sep).with(name)
}

fn fname(i: usize) -> [u8; 4] {
    [
        b'f',
        b'0' + (i / 100) as u8,
        b'0' + (i / 10 % 10) as u8,
        b'0' + (i % 10) as u8,
    ]
}

/// One full pass: every fNNN (< n) once, "." and ".." once, nothing else
fn full_pass(fd: i64, n: usize, seen: &mut [u8; 512]) -> Result<(), (&'static [u8], i64)> {
    seen.fill(0);
    let mut dots = 0;
    let mut other = 0;
    let r = walk(fd, 128, &mut |name, _| match idx(name) {
        Some(i) if i < n => seen[i] += 1,
        _ if name == b"." || name == b".." => dots += 1,
        _ => other += 1,
    });
    if r < 0 {
        return Err((b"walk", r));
    }
    if let Some(i) = seen[..n].iter().position(|&c| c != 1) {
        return Err((b"entry count", i64::from(seen[i]) * 1000 + i as i64));
    }
    if dots != 2 || other != 0 {
        return Err((b"dots/other", dots * 1000 + other));
    }
    Ok(())
}

/// Create `n` files under `prefix/gdt`, then check iteration, rewind,
/// seekdir and unlink-while-iterating; `n` <= 512
pub fn check_dir(prefix: &CStr, name: &[u8], n: usize) {
    let dir = &*join(prefix, b"gdt");
    let r = sys_mkdir(&join(dir, b""), 0o755);
    if r != 0 {
        return report_error(name, b"mkdir", r);
    }
    for i in 0..n {
        let fd = sys_open(&join(dir, &fname(i)), O_CREAT | O_WRONLY, 0o644);
        if fd < 0 {
            return report_error(name, b"create", fd);
        }
        sys_close(fd as u64);
    }
    let why = check_open_dir(dir, n);
    // Remove whatever the checks left behind
    for i in 0..n {
        sys_unlink(&join(dir, &fname(i)));
    }
    sys_rmdir(&join(dir, b""));
    match why {
        Ok(()) => report_error(name, b"", 0),
        Err((w, got)) => report_error(name, w, got),
    }
}

fn check_open_dir(dir: &CStr, n: usize) -> Result<(), (&'static [u8], i64)> {
    let fd = sys_open(&join(dir, b""), O_RDONLY | O_DIRECTORY, 0);
    if fd < 0 {
        return Err((b"open", fd));
    }
    let r = check_fd(fd, dir, n);
    sys_close(fd as u64);
    r
}

fn check_fd(fd: i64, dir: &CStr, n: usize) -> Result<(), (&'static [u8], i64)> {
    let mut buf = [0u8; 64];
    let r = sys_getdents64(fd as u64, &mut buf[..8]);
    if r != EINVAL {
        return Err((b"tiny buffer", r));
    }
    let mut seen = [0u8; 512];
    full_pass(fd, n, &mut seen)?;
    // At the end: stays at the end
    let r = sys_getdents64(fd as u64, &mut buf);
    if r != 0 {
        return Err((b"after end", r));
    }

    // rewinddir, then a full pass again; remember the cookie of entry
    // 100 and the name that follows it
    let r = sys_lseek(fd as i32, 0, SEEK_SET);
    if r != 0 {
        return Err((b"rewind", r));
    }
    let mut k = 0usize;
    let mut cookie = -1i64;
    let mut next = [0u8; 8];
    let mut next_len = 0;
    let r = walk(fd, 128, &mut |name, d_off| {
        if k == n / 3 {
            cookie = d_off;
        }
        if k == n / 3 + 1 {
            next_len = name.len().min(8);
            next[..next_len].copy_from_slice(&name[..next_len]);
        }
        k += 1;
    });
    if r != (n + 2) as i64 {
        return Err((b"second pass", r));
    }

    // seekdir(telldir()) resumes right after that entry
    let r = sys_lseek(fd as i32, cookie, SEEK_SET);
    if r != cookie {
        return Err((b"seekdir", r));
    }
    let mut first = [0u8; 8];
    let mut first_len = 0;
    let mut got_one = false;
    let mut b2 = [0u8; 64];
    let r = sys_getdents64(fd as u64, &mut b2);
    if r > 0 {
        let reclen = u16::from_ne_bytes([b2[16], b2[17]]) as usize;
        let name = &b2[19..reclen];
        first_len = name
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(name.len())
            .min(8);
        first[..first_len].copy_from_slice(&name[..first_len]);
        got_one = true;
    }
    if !got_one || first[..first_len] != next[..next_len] {
        return Err((b"seekdir resume", r));
    }

    // rm -r pattern: unlink each entry as it is returned; every file is
    // still returned exactly once
    sys_lseek(fd as i32, 0, SEEK_SET);
    seen.fill(0);
    let r = walk(fd, 128, &mut |name, _| {
        if let Some(i) = idx(name).filter(|&i| i < n) {
            seen[i] += 1;
            sys_unlink(&join(dir, name));
        }
    });
    if r < 0 {
        return Err((b"unlink walk", r));
    }
    if let Some(i) = seen[..n].iter().position(|&c| c != 1) {
        return Err((b"unlink walk count", i64::from(seen[i]) * 1000 + i as i64));
    }
    Ok(())
}

/// /proc read in small chunks: no name twice, "self" and "1" present
fn check_proc() {
    let fd = sys_open(c"/proc", O_RDONLY | O_DIRECTORY, 0);
    if fd < 0 {
        return report_error(b"GETDENTS_PROC", b"open", fd);
    }
    let mut names = [[0u8; 16]; 256];
    let mut lens = [0usize; 256];
    let mut cnt = 0usize;
    let mut dup = 0i64;
    let r = walk(fd, 128, &mut |name, _| {
        let l = name.len().min(16);
        if (0..cnt).any(|j| lens[j] == l && names[j][..l] == name[..l]) {
            dup += 1;
        }
        if cnt < 256 {
            names[cnt][..l].copy_from_slice(&name[..l]);
            lens[cnt] = l;
            cnt += 1;
        }
    });
    sys_close(fd as u64);
    let has = |s: &[u8]| (0..cnt).any(|j| lens[j] == s.len() && names[j][..s.len()] == *s);
    if r < 0 {
        report_error(b"GETDENTS_PROC", b"walk", r);
    } else if dup != 0 {
        report_error(b"GETDENTS_PROC", b"duplicates", dup);
    } else if !has(b"self") || !has(b"1") {
        print(b"/proc:");
        for j in 0..cnt {
            print(b" ");
            print(&names[j][..lens[j]]);
        }
        println(b"");
        report_error(b"GETDENTS_PROC", b"missing self/1", cnt as i64);
    } else {
        report_error(b"GETDENTS_PROC", b"", 0);
    }
}
