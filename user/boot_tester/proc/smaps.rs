//! /proc/<pid>/smaps and smaps_rollup (Linux fs/proc/task_mmu.c)
//!
//! - PROC_SMAPS: two written pages of a four-page mapping are private
//!   dirty; while a forked child shares them they are shared dirty and
//!   count half, and the one the child writes is each one's own again.
//!   A written page of a shared mapping is dirty too. VmFlags tell the
//!   protection.
//! - PROC_SMAPS_FILE: a file's page one process maps is private whatever
//!   else holds it (a disk filesystem's buffer heads, a pipe it was
//!   spliced into), and shared while a forked child maps it too
//! - PROC_SMAPS_ROLLUP: one entry whose Rss is at least the pages just
//!   written

use crate::harness::{T, verdict_detail};
use crate::helpers::*;
use hk_syscall::*;

const PAGE: u64 = 4096;

/// kB on the line "`key`:  <n> kB" of `text`
fn kb(text: &[u8], key: &[u8]) -> i64 {
    text.split(|&c| c == b'\n')
        .find_map(|l| l.strip_prefix(key)?.strip_prefix(b":"))
        .and_then(|v| v.strip_suffix(b" kB"))
        .and_then(|v| core::str::from_utf8(v.trim_ascii()).ok()?.parse().ok())
        .unwrap_or(-1)
}

/// The entry of the mapping that starts at `start` in /proc/self/smaps,
/// from its maps line to its VmFlags line
fn entry(start: u64, buf: &mut [u8]) -> &[u8] {
    let n = read_file(b"/proc/self/smaps\0", buf).max(0) as usize;
    let mut want = [b'0'; 17];
    for (i, c) in want[..16].iter_mut().enumerate() {
        *c = b"0123456789abcdef"[(start >> (60 - 4 * i)) as usize & 15];
    }
    want[16] = b'-';
    let skip = want.iter().take_while(|&&c| c == b'0').count();
    let want = &want[skip..];
    let text = &buf[..n];
    let mut at = 0;
    let mut from = None;
    for l in text.split_inclusive(|&c| c == b'\n') {
        if from.is_none() && l.starts_with(want) {
            from = Some(at);
        }
        at += l.len();
        if let Some(f) = from
            && l.starts_with(b"VmFlags:")
        {
            return &text[f..at];
        }
    }
    b""
}

fn map(flags: u32) -> u64 {
    let rw = PROT_READ | PROT_WRITE;
    sys_mmap(0, 4 * PAGE, rw, flags | MAP_ANONYMOUS, -1, 0) as u64
}

fn poke(addr: u64) {
    // SAFETY: a page of a mapping this test made
    unsafe { (addr as *mut u32).write_volatile(1) };
}

/// The private mapping while a child shares it: the child wrote the
/// first page and waits for the pipe to close
fn shared_with_child(t: &mut T, p: u64, buf: &mut [u8]) {
    let (mut go, mut done) = ([0i32; 2], [0i32; 2]);
    t.eq(b"pipe", sys_pipe2(go.as_mut_ptr(), 0), 0);
    t.eq(b"pipe", sys_pipe2(done.as_mut_ptr(), 0), 0);
    let pid = sys_fork();
    if pid == 0 {
        sys_close(go[1] as u64);
        poke(p);
        sys_write(done[1] as u64, b"x".as_ptr(), 1);
        let mut b = 0u8;
        sys_read(go[0] as u64, &mut b, 1);
        sys_exit(0);
    }
    let mut b = 0u8;
    t.eq(b"child wrote", sys_read(done[0] as u64, &mut b, 1), 1);
    let e = entry(p, buf);
    t.eq(b"shared: Rss", kb(e, b"Rss"), 8);
    t.eq(b"shared: Shared_Dirty", kb(e, b"Shared_Dirty"), 4);
    t.eq(b"shared: Private_Dirty", kb(e, b"Private_Dirty"), 4);
    t.eq(b"shared: Pss", kb(e, b"Pss"), 6);
    for fd in [go[0], go[1], done[0], done[1]] {
        sys_close(fd as u64);
    }
    sys_wait4(pid, core::ptr::null_mut(), 0, 0);
}

fn test_smaps(buf: &mut [u8]) {
    let mut t = T::new(b"PROC_SMAPS");
    let p = map(MAP_PRIVATE);
    // Nothing next to it to merge with
    sys_mprotect(p + 3 * PAGE, PAGE, 0);
    poke(p);
    poke(p + PAGE);
    let e = entry(p, buf);
    t.eq(b"Size", kb(e, b"Size"), 12);
    t.eq(b"Rss", kb(e, b"Rss"), 8);
    t.eq(b"Pss", kb(e, b"Pss"), 8);
    t.eq(b"Private_Dirty", kb(e, b"Private_Dirty"), 8);
    t.eq(b"Shared_Dirty", kb(e, b"Shared_Dirty"), 0);
    t.eq(b"Anonymous", kb(e, b"Anonymous"), 8);
    t.eq(b"Swap", kb(e, b"Swap"), 0);
    let flags = e.split(|&c| c == b'\n').find(|l| l.starts_with(b"VmFlags"));
    let flags = flags.unwrap_or(b"");
    t.ok(
        b"VmFlags",
        flags.starts_with(b"VmFlags: rd wr mr mw me "),
        flags.len() as i64,
    );
    shared_with_child(&mut t, p, buf);
    sys_munmap(p, 4 * PAGE);

    let s = map(MAP_SHARED);
    sys_mprotect(s + 3 * PAGE, PAGE, 0);
    poke(s);
    let e = entry(s, buf);
    t.eq(b"shmem: Rss", kb(e, b"Rss"), 4);
    t.eq(b"shmem: Private_Dirty", kb(e, b"Private_Dirty"), 4);
    t.eq(b"shmem: Anonymous", kb(e, b"Anonymous"), 0);
    sys_munmap(s, 4 * PAGE);
    t.done();
}

/// Write a page to the new file `name`, map it and touch it: private
/// with a full Pss, also while a pipe holds the page, and shared with a
/// forked child
fn file_page(t: &mut T, name: &[u8], buf: &mut [u8]) {
    let fd = sys_open(name.as_ptr(), O_CREAT | O_TRUNC | O_RDWR, 0o600);
    if !t.ok(b"open", fd >= 0, fd) {
        return;
    }
    let data = [7u8; PAGE as usize];
    t.eq(
        b"write",
        sys_write(fd as u64, data.as_ptr(), PAGE),
        PAGE as i64,
    );
    let p = sys_mmap(0, PAGE, PROT_READ, MAP_SHARED, fd as i32, 0) as u64;
    // SAFETY: the mapping just made
    let first = unsafe { (p as *const u8).read_volatile() };
    t.eq(b"data", i64::from(first), 7);
    let private = |t: &mut T, buf: &mut [u8]| {
        let e = entry(p, buf);
        t.eq(b"Rss", kb(e, b"Rss"), 4);
        t.eq(b"Pss", kb(e, b"Pss"), 4);
        let (c, d) = (kb(e, b"Private_Clean"), kb(e, b"Private_Dirty"));
        t.eq(b"Private", c + d, 4);
    };
    private(t, buf);

    let mut pipe = [0i32; 2];
    sys_pipe2(pipe.as_mut_ptr(), 0);
    let mut off = 0i64;
    let null = core::ptr::null_mut();
    let n = sys_splice(fd as i32, &mut off, pipe[1], null, PAGE as usize, 0);
    t.eq(b"splice", n, PAGE as i64);
    private(t, buf);
    sys_close(pipe[0] as u64);
    sys_close(pipe[1] as u64);

    let (mut go, mut done) = ([0i32; 2], [0i32; 2]);
    sys_pipe2(go.as_mut_ptr(), 0);
    sys_pipe2(done.as_mut_ptr(), 0);
    let pid = sys_fork();
    if pid == 0 {
        sys_close(go[1] as u64);
        // SAFETY: the mapping fork gave the child
        unsafe { (p as *const u8).read_volatile() };
        sys_write(done[1] as u64, b"x".as_ptr(), 1);
        let mut b = 0u8;
        sys_read(go[0] as u64, &mut b, 1);
        sys_exit(0);
    }
    let mut b = 0u8;
    t.eq(b"child read", sys_read(done[0] as u64, &mut b, 1), 1);
    let e = entry(p, buf);
    let (c, d) = (kb(e, b"Shared_Clean"), kb(e, b"Shared_Dirty"));
    t.eq(b"Shared with child", c + d, 4);
    t.eq(b"Pss with child", kb(e, b"Pss"), 2);
    for fd in [go[0], go[1], done[0], done[1]] {
        sys_close(fd as u64);
    }
    sys_wait4(pid, core::ptr::null_mut(), 0, 0);
    // The child's mapping is gone
    private(t, buf);
    sys_munmap(p, PAGE);
    sys_close(fd as u64);
    sys_unlink(name.as_ptr());
}

fn test_file(buf: &mut [u8]) {
    const MNT: &[u8] = b"/tmp/smaps\0";
    let mut t = T::new(b"PROC_SMAPS_FILE");
    file_page(&mut t, b"/tmp/smaps_file\0", buf);
    // vda1's vfat, which keeps buffer heads on its pages
    let mut d = [0u8; 48];
    match find_blkdev(b"vd", 32768) {
        Some(p1) => {
            sys_mkdir(MNT.as_ptr(), 0o755);
            let dev = p1.path(&mut d);
            // A charset every Linux config has (its default may be absent)
            let opts = b"iocharset=cp437\0".as_ptr() as u64;
            let r = sys_mount(dev.as_ptr(), MNT.as_ptr(), b"vfat\0".as_ptr(), 0, opts);
            if t.eq(b"mount", r, 0) {
                file_page(&mut t, b"/tmp/smaps/SMAPS\0", buf);
                t.eq(b"umount", sys_umount2(MNT.as_ptr(), 0), 0);
            }
            sys_rmdir(MNT.as_ptr());
        }
        None => {
            t.ok(b"no vda1", false, 0);
        }
    }
    t.done();
}

fn test_rollup(buf: &mut [u8]) {
    let p = map(MAP_PRIVATE);
    (0..4).for_each(|i| poke(p + i * PAGE));
    let n = read_file(b"/proc/self/smaps_rollup\0", buf).max(0) as usize;
    let e = &buf[..n];
    let first = e.split(|&c| c == b'\n').next().unwrap_or(b"");
    let rss = kb(e, b"Rss");
    let ok = first.ends_with(b" [rollup]")
        && rss >= 16
        && kb(e, b"Private_Dirty") >= 16
        && kb(e, b"Pss") <= rss
        && kb(e, b"Pss_Anon") >= 16;
    sys_munmap(p, 4 * PAGE);
    verdict_detail(b"PROC_SMAPS_ROLLUP", ok, rss);
}

pub fn run_tests() {
    const LEN: usize = 128 * 1024;
    let rw = PROT_READ | PROT_WRITE;
    let b = sys_mmap(0, LEN as u64, rw, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if b < 0 {
        verdict_detail(b"PROC_SMAPS", false, b);
        return;
    }
    // SAFETY: the mapping just made, this test's alone until the munmap
    let buf = unsafe { core::slice::from_raw_parts_mut(b as *mut u8, LEN) };
    test_smaps(buf);
    test_file(buf);
    test_rollup(buf);
    sys_munmap(b as u64, LEN as u64);
}
