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
//! - MADV_COLD_YOUNG: a touched page counts as Referenced until
//!   MADV_COLD makes its entry old, and again once it is read after that
//!   (the entry is flushed from the TLB, so that the CPU marks it again)
//! - MADV_COLD_THP: the same for a 2MB page, which stays one, and its
//!   data is there
//! - FORK_CHILD_OLD: pages the parent touched do not count as Referenced
//!   in a forked child until it touches them
//! - PROC_SMAPS_ROLLUP: one entry whose Rss is at least the pages just
//!   written; opening a kernel thread's smaps_rollup returns ESRCH while
//!   its maps reads empty

use crate::harness::{T, verdict_detail};
use crate::helpers::*;
use crate::path::Path;
use core::ffi::CStr;
use hk_syscall::Anon;
use hk_syscall::Space;
use hk_syscall::*;

use crate::helpers::PAGE;
const ESRCH: i64 = 3;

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
    let n = read_file(c"/proc/self/smaps", buf).max(0) as usize;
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

fn map(vm: &mut Space, flags: u32) -> u64 {
    let rw = PROT_READ | PROT_WRITE;
    vm.mmap(0, 4 * PAGE, rw, flags | MAP_ANONYMOUS, -1, 0) as u64
}

fn poke(vm: &Space, addr: u64) {
    vm.put(addr, 1u32);
}

/// The private mapping while a child shares it: the child wrote the
/// first page and waits for the pipe to close
fn shared_with_child(vm: &Space, t: &mut T, p: u64, buf: &mut [u8]) {
    let (mut go, mut done) = ([0i32; 2], [0i32; 2]);
    t.eq(b"pipe", sys_pipe2(&mut go, 0), 0);
    t.eq(b"pipe", sys_pipe2(&mut done, 0), 0);
    let pid = sys_fork();
    if pid == 0 {
        sys_close(go[1] as u64);
        poke(vm, p);
        sys_write(done[1] as u64, b"x");
        let mut b = 0u8;
        sys_read(go[0] as u64, &mut b);
        sys_exit(0);
    }
    let mut b = 0u8;
    t.eq(b"child wrote", sys_read(done[0] as u64, &mut b), 1);
    let e = entry(p, buf);
    t.eq(b"shared: Rss", kb(e, b"Rss"), 8);
    t.eq(b"shared: Shared_Dirty", kb(e, b"Shared_Dirty"), 4);
    t.eq(b"shared: Private_Dirty", kb(e, b"Private_Dirty"), 4);
    t.eq(b"shared: Pss", kb(e, b"Pss"), 6);
    for fd in [go[0], go[1], done[0], done[1]] {
        sys_close(fd as u64);
    }
    sys_wait4(pid, None, 0, None);
}

/// Referenced kB of two touched pages, after MADV_COLD, and after one is
/// read again
fn cold_cycle(buf: &mut [u8]) -> [i64; 3] {
    let mut vm = Space::new();
    let p = map(&mut vm, MAP_PRIVATE);
    vm.mprotect(p + 3 * PAGE, PAGE, 0);
    poke(&vm, p);
    poke(&vm, p + PAGE);
    let touched = kb(entry(p, buf), b"Referenced");
    vm.madvise(p, 2 * PAGE, MADV_COLD);
    let cold = kb(entry(p, buf), b"Referenced");
    vm.get::<u32>(p);
    let again = kb(entry(p, buf), b"Referenced");
    vm.munmap(p, 4 * PAGE);
    [touched, cold, again]
}

/// Linux skips a page still in another CPU's batch of pages to add to
/// the LRU, which a task moved in between leaves there: tried again with
/// new pages
fn test_cold(buf: &mut [u8]) {
    const WANT: [i64; 3] = [8, 0, 4];
    let mut got = [0; 3];
    for _ in 0..5 {
        got = cold_cycle(buf);
        if got == WANT {
            break;
        }
    }
    let mut t = T::new(b"MADV_COLD_YOUNG");
    t.eq(b"touched", got[0], WANT[0]);
    t.eq(b"cold", got[1], WANT[1]);
    t.eq(b"read again", got[2], WANT[2]);
    t.done();
}

/// A 2MB page made cold as a whole, then read
fn test_cold_thp(buf: &mut [u8]) {
    const NAME: &[u8] = b"MADV_COLD_THP";
    const HUGE: u64 = 2 << 20;
    const MADV_HUGEPAGE: i32 = 14;
    let mut vm = Space::new();
    let rw = PROT_READ | PROT_WRITE;
    let p = vm.mmap(0, 2 * HUGE, rw, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0) as u64;
    let base = (p + HUGE - 1) & !(HUGE - 1);
    // A mapping of its own, by its advice
    vm.madvise(base, HUGE, MADV_HUGEPAGE);
    poke(&vm, base);
    let e = entry(base, buf);
    let (size, touched) = (kb(e, b"AnonHugePages"), kb(e, b"Referenced"));
    if size != 2048 && host_mode() {
        vm.munmap(p, 2 * HUGE);
        return skip(NAME, b"no free 2MB page, or a kernel without them");
    }
    let mut t = T::new(NAME);
    t.eq(b"AnonHugePages", size, 2048);
    t.eq(b"touched", touched, 2048);
    t.eq(b"madvise", vm.madvise(base, HUGE, MADV_COLD), 0);
    let e = entry(base, buf);
    t.eq(b"cold: AnonHugePages", kb(e, b"AnonHugePages"), 2048);
    t.eq(b"cold: Referenced", kb(e, b"Referenced"), 0);
    t.eq(b"data", i64::from(vm.get::<u32>(base)), 1);
    let again = kb(entry(base, buf), b"Referenced");
    t.eq(b"read again", again, 2048);
    vm.munmap(p, 2 * HUGE);
    t.done();
}

/// Referenced kB of two pages in a forked child, before and after it
/// reads one
fn test_fork_old(buf: &mut [u8]) {
    let mut vm = Space::new();
    let p = map(&mut vm, MAP_PRIVATE);
    vm.mprotect(p + 3 * PAGE, PAGE, 0);
    poke(&vm, p);
    poke(&vm, p + PAGE);
    let pid = sys_fork();
    if pid == 0 {
        let first = kb(entry(p, buf), b"Referenced");
        vm.get::<u32>(p);
        let then = kb(entry(p, buf), b"Referenced");
        sys_exit(match (first, then) {
            (0, 4) => 0,
            (0, _) => 1,
            _ => 2,
        });
    }
    let mut st = 0i32;
    sys_wait4(pid, Some(&mut st), 0, None);
    vm.munmap(p, 4 * PAGE);
    verdict_detail(b"FORK_CHILD_OLD", pid > 0 && st == 0, i64::from(st >> 8));
}

fn test_smaps(buf: &mut [u8]) {
    let mut vm = Space::new();
    let mut t = T::new(b"PROC_SMAPS");
    let p = map(&mut vm, MAP_PRIVATE);
    // Nothing next to it to merge with
    vm.mprotect(p + 3 * PAGE, PAGE, 0);
    poke(&vm, p);
    poke(&vm, p + PAGE);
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
    shared_with_child(&vm, &mut t, p, buf);
    vm.munmap(p, 4 * PAGE);

    let s = map(&mut vm, MAP_SHARED);
    vm.mprotect(s + 3 * PAGE, PAGE, 0);
    poke(&vm, s);
    let e = entry(s, buf);
    t.eq(b"shmem: Rss", kb(e, b"Rss"), 4);
    t.eq(b"shmem: Private_Dirty", kb(e, b"Private_Dirty"), 4);
    t.eq(b"shmem: Anonymous", kb(e, b"Anonymous"), 0);
    vm.munmap(s, 4 * PAGE);
    t.done();
}

/// Write a page to the new file `name`, map it and touch it: private
/// with a full Pss, also while a pipe holds the page, and shared with a
/// forked child
fn file_page(t: &mut T, name: &CStr, buf: &mut [u8]) {
    let mut vm = Space::new();
    let fd = sys_open(name, O_CREAT | O_TRUNC | O_RDWR, 0o600);
    if !t.ok(b"open", fd >= 0, fd) {
        return;
    }
    let data = [7u8; PAGE as usize];
    t.eq(
        b"write",
        sys_write(fd as u64, &data[..PAGE as usize]),
        PAGE as i64,
    );
    let p = vm.mmap(0, PAGE, PROT_READ, MAP_SHARED, fd as i32, 0) as u64;
    let first = vm.get::<u8>(p);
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
    sys_pipe2(&mut pipe, 0);
    let mut off = 0i64;
    let n = sys_splice(fd as i32, Some(&mut off), pipe[1], None, PAGE as usize, 0);
    t.eq(b"splice", n, PAGE as i64);
    private(t, buf);
    sys_close(pipe[0] as u64);
    sys_close(pipe[1] as u64);

    let (mut go, mut done) = ([0i32; 2], [0i32; 2]);
    sys_pipe2(&mut go, 0);
    sys_pipe2(&mut done, 0);
    let pid = sys_fork();
    if pid == 0 {
        sys_close(go[1] as u64);
        vm.get::<u8>(p);
        sys_write(done[1] as u64, b"x");
        let mut b = 0u8;
        sys_read(go[0] as u64, &mut b);
        sys_exit(0);
    }
    let mut b = 0u8;
    t.eq(b"child read", sys_read(done[0] as u64, &mut b), 1);
    let e = entry(p, buf);
    let (c, d) = (kb(e, b"Shared_Clean"), kb(e, b"Shared_Dirty"));
    t.eq(b"Shared with child", c + d, 4);
    t.eq(b"Pss with child", kb(e, b"Pss"), 2);
    for fd in [go[0], go[1], done[0], done[1]] {
        sys_close(fd as u64);
    }
    sys_wait4(pid, None, 0, None);
    // The child's mapping is gone
    private(t, buf);
    vm.munmap(p, PAGE);
    sys_close(fd as u64);
    sys_unlink(name);
}

fn test_file(buf: &mut [u8]) {
    const MNT: &CStr = c"/tmp/smaps";
    let mut t = T::new(b"PROC_SMAPS_FILE");
    file_page(&mut t, c"/tmp/smaps_file", buf);
    // vda1's vfat, which keeps buffer heads on its pages
    match find_blkdev(b"vd", 32768) {
        Some(p1) => {
            sys_mkdir(MNT, 0o755);
            let dev = p1.path();
            // A charset every Linux config has (its default may be absent)
            let opts = c"iocharset=cp437";
            let r = sys_mount(Some(&dev), MNT, Some(c"vfat"), 0, Some(opts));
            if t.eq(b"mount", r, 0) {
                file_page(&mut t, c"/tmp/smaps/SMAPS", buf);
                t.eq(b"umount", sys_umount2(MNT, 0), 0);
            }
            sys_rmdir(MNT);
        }
        None => {
            t.ok(b"no vda1", false, 0);
        }
    }
    t.done();
}

fn proc_path(pid: u32, what: &[u8]) -> Path {
    Path::new().with(b"/proc/").with(pid).with(b"/").with(what)
}

fn find_kthread() -> Option<u32> {
    const PF_KTHREAD: u64 = 0x0020_0000;
    let mut buf = [0u8; 512];
    (2..1000).find(|&pid| {
        let p = proc_path(pid, b"stat");
        let len = read_file(&p, &mut buf).max(0) as usize;
        let Some(end) = buf[..len].iter().rposition(|&c| c == b')') else {
            return false;
        };
        buf[end + 1..len]
            .split(|&c| c == b' ')
            .filter(|f| !f.is_empty())
            .nth(6)
            .and_then(|s| core::str::from_utf8(s).ok()?.parse::<u64>().ok())
            .is_some_and(|f| f & PF_KTHREAD != 0)
    })
}

fn test_rollup(buf: &mut [u8]) {
    let mut vm = Space::new();
    let p = map(&mut vm, MAP_PRIVATE);
    (0..4).for_each(|i| poke(&vm, p + i * PAGE));
    let n = read_file(c"/proc/self/smaps_rollup", buf).max(0) as usize;
    let e = &buf[..n];
    let first = e.split(|&c| c == b'\n').next().unwrap_or(b"");
    let rss = kb(e, b"Rss");
    let mut ok = first.ends_with(b" [rollup]")
        && rss >= 16
        && kb(e, b"Private_Dirty") >= 16
        && kb(e, b"Pss") <= rss
        && kb(e, b"Pss_Anon") >= 16;
    vm.munmap(p, 4 * PAGE);
    let mut detail = rss;
    if ok {
        if let Some(kpid) = find_kthread() {
            let rp = proc_path(kpid, b"smaps_rollup");
            let fd = sys_open(&rp, O_RDONLY, 0);
            if fd != -ESRCH {
                if fd >= 0 {
                    sys_close(fd as u64);
                }
                ok = false;
                detail = fd;
            } else {
                let mp = proc_path(kpid, b"maps");
                let m = read_file(&mp, buf);
                if m != 0 {
                    ok = false;
                    detail = m;
                }
            }
        } else {
            ok = false;
            detail = -1;
        }
    }
    verdict_detail(b"PROC_SMAPS_ROLLUP", ok, detail);
}

pub fn run_tests() {
    const LEN: usize = 128 * 1024;
    let mut mem = match Anon::new(LEN) {
        Ok(m) => m,
        Err(e) => return verdict_detail(b"PROC_SMAPS", false, e),
    };
    let buf = mem.bytes_mut(0, LEN);
    test_smaps(buf);
    test_cold(buf);
    test_cold_thp(buf);
    test_fork_old(buf);
    test_file(buf);
    test_rollup(buf);
}
