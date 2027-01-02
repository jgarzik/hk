//! Page protection and 2MB page splits (Linux mm/mprotect.c,
//! mm/huge_memory.c __split_huge_pmd)
//!
//! Tests:
//! - THP_SPLIT_MPROTECT: mprotect of one 4KB page inside a 2MB page
//!   (MADV_HUGEPAGE) splits it; every page keeps its data, before and
//!   after the protection is restored
//! - THP_SPLIT_MUNMAP: munmap of a few pages inside a 2MB page splits
//!   it; the rest keeps its data, the hole is unmapped (mincore ENOMEM)
//! - THP_MREMAP_MOVE: mremap moving two 2MB pages keeps every page's
//!   data at the new address; the old range is unmapped
//! - PROTNONE_PRESENT: mprotect(PROT_NONE) of a page already mapped
//!   (the middle of three): loads and stores fault with SIGSEGV
//!   SEGV_ACCERR at the address, the kernel cannot read or write it
//!   either (write()/read() through a pipe: EFAULT), its neighbours stay
//!   accessible, mincore still reports it resident; mprotect back to
//!   read-write: data intact
//! - PROTNONE_READONLY: PROT_READ on a written page: stores fault
//!   (SEGV_ACCERR), loads see the data
//! - PROTNONE_FORK: a child forked after PROT_NONE faults too; after
//!   its own mprotect it sees the data and its write stays private
//! - PROTNONE_WRITEONLY: PROT_WRITE alone on a page still shared
//!   copy-on-write with a child: loads see the data, a store copies it
//!   (write implies read; the entry never becomes protnone)
//! - PROTNONE_THP: PROT_NONE over a whole 2MB page and over one 4KB
//!   page of another: both fault, the rest stays accessible, all data
//!   intact once read-write again
//! - PROTNONE_MREMAP: a PROT_NONE range moved by mremap faults at its
//!   new address and keeps its data
//! - PROTNONE_REUSE: after munmap of a written PROT_NONE range its
//!   address faults (SEGV_MAPERR) and fresh memory filled afterwards
//!   (possibly its old frames) keeps its own data
//! - MAPS_MATCH_MPROTECT: after PROT_NONE and PROT_READ on two pages
//!   inside a read-write mapping, /proc/self/maps shows ---p, r--p and
//!   rw-p where loads and stores fault or work accordingly
//! - MAPS_MATCH_MREMAP: mremap shrinking or moving only the start of a
//!   mapping leaves the rest mapped with its data (maps and access
//!   agree), the moved pages answer at the new address only
//! - MREMAP_MOVE_SEVERAL: MREMAP_FIXED with equal lengths moves all
//!   mappings in the range (Linux 6.17), each with its protection and
//!   data; a gap between two stays one, and what is at the new address
//!   there is left alone; a range that starts in a gap is EFAULT
//! - MREMAP_EDGES: growing a range that does not end its VMA cannot stay
//!   in place (ENOMEM without MREMAP_MAYMOVE; with it the range moves
//!   and the rest stays); a length past user space fails; a
//!   MREMAP_DONTUNMAP target overlapping the old range is EINVAL;
//!   MREMAP_DONTUNMAP alone moves the pages and leaves the old range
//!   mapped and empty; a shrink may unmap a tail crossing VMAs

use crate::harness::report_code;
use crate::signal::delivery::fault_signals::{
    After, MAGIC1, MAGIC2, fault_seen, install, reset, run_fault,
};
use hk_syscall::Space;
use hk_syscall::{
    MAP_ANONYMOUS, MAP_PRIVATE, MREMAP_DONTUNMAP, MREMAP_FIXED, MREMAP_MAYMOVE, O_RDONLY,
    PROT_NONE, PROT_READ, PROT_WRITE, SIGSEGV, Span, sys_close, sys_exit, sys_fork, sys_mincore,
    sys_open, sys_pipe, sys_read, sys_wait4, sys_write,
};

use crate::helpers::{PAGE, linux_at_least};
const HUGE: u64 = 2 << 20;
const MADV_HUGEPAGE: i32 = 14;
const RW: u32 = PROT_READ | PROT_WRITE;
const ENOMEM: i64 = -12;
const EINVAL: i64 = -22;
const EFAULT: i64 = -14;
const SEGV_ACCERR: i32 = 2;
/// The word `store` writes
#[cfg(target_arch = "x86_64")]
const STORED: u64 = 0;
#[cfg(target_arch = "aarch64")]
const STORED: u64 = MAGIC1;

pub fn run_tests() {
    thp_split_mprotect();
    thp_split_munmap();
    thp_mremap_move();
    if !install(SIGSEGV) {
        return report_code(b"PROTNONE_SIGACTION", -1);
    }
    protnone_present();
    protnone_readonly();
    protnone_fork();
    protnone_writeonly();
    protnone_thp();
    protnone_mremap();
    protnone_reuse();
    maps_match_mprotect();
    maps_match_mremap();
    mremap_edges();
    mremap_move_several();
}

fn mremap_edges() {
    let mut vm = Space::new();
    const NAME: &[u8] = b"MREMAP_EDGES";
    let p = vm.mmap(0, 8 * PAGE, RW, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if p < 0 {
        return report_code(NAME, -1);
    }
    let p = p as u64;
    fill(&vm, p, 8 * PAGE);
    let dfix = MREMAP_MAYMOVE | MREMAP_FIXED | MREMAP_DONTUNMAP;
    let mut code = if vm.mremap(p, 2 * PAGE, 3 * PAGE, 0, 0) != ENOMEM {
        1
    } else if !matches!(
        vm.mremap(p, 2 * PAGE, 1 << 62, MREMAP_MAYMOVE, 0),
        EINVAL | ENOMEM
    ) {
        // EINVAL in mainline (check_mremap_params), ENOMEM before
        3
    } else if vm.mremap(p, 2 * PAGE, 2 * PAGE, dfix, p + PAGE) != EINVAL {
        4
    } else {
        0
    };
    if code == 0 {
        // Grow the first two pages: moved, the other six stay
        let q = vm.mremap(p, 2 * PAGE, 3 * PAGE, MREMAP_MAYMOVE, 0);
        if q < 0 || q as u64 == p {
            code = 5;
        } else if !moved_intact(&vm, q as u64, p, 2 * PAGE)
            || !intact(&vm, p + 2 * PAGE, 6 * PAGE, 0, 0)
        {
            code = 6;
        } else if maps_perm(p).is_some() {
            code = 7;
        }
        if q > 0 {
            vm.munmap(q as u64, 3 * PAGE);
        }
    }
    if code == 0 {
        // MREMAP_DONTUNMAP alone: the old range stays, empty
        let q = vm.mremap(
            p + 2 * PAGE,
            2 * PAGE,
            2 * PAGE,
            MREMAP_MAYMOVE | MREMAP_DONTUNMAP,
            0,
        );
        if q < 0 || q as u64 == p + 2 * PAGE {
            code = 8;
        } else if !moved_intact(&vm, q as u64, p + 2 * PAGE, 2 * PAGE)
            || get(&vm, p + 2 * PAGE) != 0
        {
            code = 9;
        }
        if q > 0 {
            vm.munmap(q as u64, 2 * PAGE);
        }
    }
    vm.munmap(p, 8 * PAGE);
    if code == 0 {
        code = mremap_shrink_across();
    }
    report_code(NAME, code);
}

/// Two mappings (the second read-only), a gap and a third, moved at once
fn mremap_move_several() {
    const NAME: &[u8] = b"MREMAP_MOVE_SEVERAL";
    let mut vm = Space::new();
    let p = vm.mmap(0, 8 * PAGE, RW, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if p < 0 {
        return report_code(NAME, -1);
    }
    let p = p as u64;
    let dst = p + 4 * PAGE;
    fill(&vm, p, 8 * PAGE);
    vm.mprotect(p + PAGE, PAGE, PROT_READ);
    vm.munmap(p + 2 * PAGE, PAGE);
    let code = move_several(&mut vm, p, dst);
    vm.munmap(p, 8 * PAGE);
    report_code(NAME, code);
}

fn move_several(vm: &mut Space, p: u64, dst: u64) -> i64 {
    let flags = MREMAP_MAYMOVE | MREMAP_FIXED;
    if vm.mremap(p + 2 * PAGE, 2 * PAGE, 2 * PAGE, flags, dst) != EFAULT {
        return 1;
    }
    let r = vm.mremap(p, 4 * PAGE, 4 * PAGE, flags, dst);
    if !linux_at_least(6, 17) {
        return i64::from(r != EFAULT) * 2;
    }
    if r != dst as i64 {
        return 3;
    }
    let page = |i: u64| moved_intact(vm, dst + i * PAGE, p + i * PAGE, PAGE);
    if !page(0) || !page(1) || !page(3) || !intact(vm, dst + 2 * PAGE, PAGE, 0, 0) {
        return 4;
    }
    if !agrees(dst, b"rw-p") || !agrees(dst + PAGE, b"r--p") || !agrees(dst + 3 * PAGE, b"rw-p") {
        return 5;
    }
    let left = (0..4).any(|i| maps_perm(p + i * PAGE).is_some());
    i64::from(left) * 6
}

/// Shrinking may unmap a tail that crosses VMAs: four pages, the third
/// made a VMA of its own, shrunk to one page
fn mremap_shrink_across() -> i64 {
    let mut vm = Space::new();
    let p = vm.mmap(0, 4 * PAGE, RW, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if p < 0 {
        return -2;
    }
    let p = p as u64;
    fill(&vm, p, 4 * PAGE);
    let code = if vm.mprotect(p + 2 * PAGE, PAGE, PROT_READ) != 0 {
        10
    } else if vm.mremap(p, 4 * PAGE, PAGE, 0, 0) != p as i64 {
        11
    } else if !intact(&vm, p, PAGE, 0, 0)
        || maps_perm(p + PAGE).is_some()
        || maps_perm(p + 3 * PAGE).is_some()
    {
        13
    } else {
        0
    };
    vm.munmap(p, 4 * PAGE);
    code
}

/// Parse a hex number at the start of `s`: (value, digits)
fn hex(s: &[u8]) -> (u64, usize) {
    let mut v = 0u64;
    let mut n = 0;
    while let Some(d) = s.get(n).and_then(|&c| (c as char).to_digit(16)) {
        v = v << 4 | u64::from(d);
        n += 1;
    }
    (v, n)
}

/// The permission field ("rw-p", ...) of the /proc/self/maps line
/// covering `addr`; None if unmapped there
fn maps_perm(addr: u64) -> Option<[u8; 4]> {
    let mut buf = [0u8; 16384];
    let fd = sys_open(c"/proc/self/maps", O_RDONLY, 0);
    if fd < 0 {
        return None;
    }
    let mut len = 0;
    while len < buf.len() {
        let n = sys_read(fd as u64, &mut buf[len..]);
        if n <= 0 {
            break;
        }
        len += n as usize;
    }
    sys_close(fd as u64);
    buf[..len].split(|&b| b == b'\n').find_map(|l| {
        let (start, n) = hex(l);
        let (end, m) = hex(l.get(n + 1..)?);
        let perm = l.get(n + 1 + m + 1..n + 1 + m + 5)?;
        (start <= addr && addr < end).then(|| [perm[0], perm[1], perm[2], perm[3]])
    })
}

/// /proc/self/maps says `perm` at `addr` and loads/stores there behave
/// that way (`fill` left the page's third word zero; a store writes the
/// fourth, which no check reads)
fn agrees(addr: u64, perm: &[u8; 4]) -> bool {
    if maps_perm(addr) != Some(*perm) {
        return false;
    }
    let (r, w) = (addr + 16, addr + 24);
    let read_ok = if perm[0] == b'r' {
        load(r) == Ok(0)
    } else {
        load(r) == Err((SEGV_ACCERR, r))
    };
    let write_ok = if perm[1] == b'w' {
        store(w).is_ok()
    } else {
        store(w) == Err((SEGV_ACCERR, w))
    };
    read_ok && write_ok
}

fn protnone_reuse() {
    let mut vm = Space::new();
    const NAME: &[u8] = b"PROTNONE_REUSE";
    const LEN: u64 = 64 * PAGE;
    let p = vm.mmap(0, LEN, RW, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if p < 0 {
        return report_code(NAME, -1);
    }
    let p = p as u64;
    fill(&vm, p, LEN);
    let mut code = if vm.mprotect(p, LEN, PROT_NONE) != 0 || vm.munmap(p, LEN) != 0 {
        1
    } else if load(p + 5 * PAGE) != Err((1, p + 5 * PAGE)) {
        2
    } else {
        0
    };
    if code == 0 {
        let q = vm.mmap(0, 4 * LEN, RW, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if q < 0 {
            code = 3;
        } else {
            let q = q as u64;
            for a in (q..q + 4 * LEN).step_by(PAGE as usize) {
                put(&vm, a, !pattern(a));
            }
            if !(q..q + 4 * LEN)
                .step_by(PAGE as usize)
                .all(|a| get(&vm, a) == !pattern(a))
            {
                code = 4;
            }
            vm.munmap(q, 4 * LEN);
        }
    }
    report_code(NAME, code);
}

fn maps_match_mprotect() {
    let mut vm = Space::new();
    const NAME: &[u8] = b"MAPS_MATCH_MPROTECT";
    let p = vm.mmap(0, 4 * PAGE, RW, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if p < 0 {
        return report_code(NAME, -1);
    }
    let p = p as u64;
    fill(&vm, p, 4 * PAGE);
    let code = if vm.mprotect(p + PAGE, PAGE, PROT_NONE) != 0
        || vm.mprotect(p + 2 * PAGE, PAGE, PROT_READ) != 0
    {
        1
    } else if !agrees(p, b"rw-p") || !agrees(p + 3 * PAGE, b"rw-p") {
        2
    } else if !agrees(p + PAGE, b"---p") {
        3
    } else if !agrees(p + 2 * PAGE, b"r--p") {
        4
    } else if vm.mprotect(p, 4 * PAGE, RW) != 0 || !intact(&vm, p, 4 * PAGE, 0, 0) {
        5
    } else {
        0
    };
    vm.munmap(p, 4 * PAGE);
    report_code(NAME, code);
}

fn maps_match_mremap() {
    let mut vm = Space::new();
    const NAME: &[u8] = b"MAPS_MATCH_MREMAP";
    let p = vm.mmap(0, 8 * PAGE, RW, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    let dst = free_range(&mut vm, 2 * PAGE);
    if p < 0 || dst == 0 {
        return report_code(NAME, -1);
    }
    let p = p as u64;
    fill(&vm, p, 8 * PAGE);
    let flags = MREMAP_MAYMOVE | MREMAP_FIXED;
    // Shrink [p, p + 2 pages) to one page; then move [p + 4, p + 6) away
    let code = if vm.mremap(p, 2 * PAGE, PAGE, 0, 0) != p as i64 {
        1
    } else if maps_perm(p + PAGE).is_some() || load(p + PAGE) != Err((1, p + PAGE)) {
        2
    } else if !agrees(p, b"rw-p") || !intact(&vm, p + 2 * PAGE, 6 * PAGE, 0, 0) {
        3
    } else if !agrees(p + 2 * PAGE, b"rw-p") {
        4
    } else if vm.mremap(p + 4 * PAGE, 2 * PAGE, 2 * PAGE, flags, dst) != dst as i64 {
        5
    } else if !moved_intact(&vm, dst, p + 4 * PAGE, 2 * PAGE) || !agrees(dst, b"rw-p") {
        6
    } else if maps_perm(p + 4 * PAGE).is_some() || load(p + 5 * PAGE) != Err((1, p + 5 * PAGE)) {
        7
    } else if !intact(&vm, p + 6 * PAGE, 2 * PAGE, 0, 0) || !agrees(p + 7 * PAGE, b"rw-p") {
        8
    } else {
        0
    };
    vm.munmap(dst, 2 * PAGE);
    vm.munmap(p, 8 * PAGE);
    report_code(NAME, code);
}

/// A free range of `len` bytes: mapped, then unmapped (0 if mmap fails)
fn free_range(vm: &mut Space, len: u64) -> u64 {
    let p = vm.mmap(0, len, RW, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if p < 0 {
        return 0;
    }
    vm.munmap(p as u64, len);
    p as u64
}

fn thp_mremap_move() {
    let mut vm = Space::new();
    const NAME: &[u8] = b"THP_MREMAP_MOVE";
    let Some(base) = huge_area(&mut vm, 2 * HUGE) else {
        return report_code(NAME, -1);
    };
    let dst = free_range(&mut vm, 2 * HUGE);
    let mut vec = [0u8; 1];
    let flags = MREMAP_MAYMOVE | MREMAP_FIXED;
    let code = if dst == 0 {
        -1
    } else if vm.mremap(base, 2 * HUGE, 2 * HUGE, flags, dst) != dst as i64 {
        1
    } else if !moved_intact(&vm, dst, base, 2 * HUGE) {
        2
    } else if sys_mincore(base, PAGE, &mut vec) != ENOMEM {
        3
    } else {
        0
    };
    vm.munmap(dst, 2 * HUGE);
    vm.munmap(base, 2 * HUGE);
    report_code(NAME, code);
}

/// Load the word at `addr`: its value, or the (si_code, si_addr) of the
/// SIGSEGV it raised
fn load(addr: u64) -> Result<u64, (i32, u64)> {
    reset();
    #[cfg(target_arch = "x86_64")]
    let a = run_fault!("mov rax, [rdi]", addr);
    #[cfg(target_arch = "aarch64")]
    let a = run_fault!("ldr x12, [x0]", addr);
    fault_seen().map_or(Ok(a.result), Err)
}

/// Store `STORED` at `addr`, or the (si_code, si_addr) of its SIGSEGV
fn store(addr: u64) -> Result<(), (i32, u64)> {
    reset();
    #[cfg(target_arch = "x86_64")]
    let _ = run_fault!("mov qword ptr [rdi], rdx", addr);
    #[cfg(target_arch = "aarch64")]
    let _ = run_fault!("str x10, [x0]", addr);
    fault_seen().map_or(Ok(()), Err)
}

/// Loads and stores at `addr` fault with SEGV_ACCERR at `addr`
fn denied(addr: u64) -> bool {
    load(addr) == Err((SEGV_ACCERR, addr)) && store(addr + 8) == Err((SEGV_ACCERR, addr + 8))
}

/// A kernel copy from or to `addr` fails with EFAULT: write() of it to a
/// pipe, and read() into it from the pipe (holding a word from `ok`)
fn kernel_denied(addr: u64, ok: u64) -> bool {
    let mut fds = [0i32; 2];
    if sys_pipe(&mut fds) != 0 {
        return false;
    }
    let (r, w) = (fds[0] as u64, fds[1] as u64);
    // SAFETY: words of the test's mappings, with no reference to them; the
    // kernel refuses what their protection denies
    let word = |at: u64| unsafe { Span::new(at as *mut u8, 8) };
    let denied = sys_write(w, word(addr)) == EFAULT
        && sys_write(w, word(ok)) == 8
        && sys_read(r, word(addr)) == EFAULT;
    sys_close(r);
    sys_close(w);
    denied
}

/// [a, a + len) holds the pattern written at [from, from + len)
fn moved_intact(vm: &Space, a: u64, from: u64, len: u64) -> bool {
    (0..len).step_by(PAGE as usize).all(|o| {
        get(vm, a + o) == pattern(from + o) && get(vm, a + o + PAGE - 8) == pattern(from + o)
    })
}

/// Three read-write pages, filled
fn three_pages(vm: &mut Space) -> Option<u64> {
    let p = vm.mmap(0, 3 * PAGE, RW, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if p < 0 {
        return None;
    }
    fill(vm, p as u64, 3 * PAGE);
    Some(p as u64)
}

fn protnone_present() {
    let mut vm = Space::new();
    const NAME: &[u8] = b"PROTNONE_PRESENT";
    let Some(p) = three_pages(&mut vm) else {
        return report_code(NAME, -1);
    };
    let mid = p + PAGE;
    let mut vec = [0u8; 1];
    let code = if vm.mprotect(mid, PAGE, PROT_NONE) != 0 {
        1
    } else if !denied(mid + 0x40) {
        2
    } else if !kernel_denied(mid, p) {
        8
    } else if load(p) != Ok(pattern(p)) || load(p + 2 * PAGE) != Ok(pattern(p + 2 * PAGE)) {
        3
    } else if sys_mincore(mid, PAGE, &mut vec) != 0 || vec[0] & 1 == 0 {
        4
    } else if vm.mprotect(mid, PAGE, RW) != 0 {
        5
    } else if !intact(&vm, p, 3 * PAGE, 0, 0) {
        6
    } else if store(mid) != Ok(()) || get(&vm, mid) != STORED {
        7
    } else {
        0
    };
    vm.munmap(p, 3 * PAGE);
    report_code(NAME, code);
}

fn protnone_readonly() {
    let mut vm = Space::new();
    const NAME: &[u8] = b"PROTNONE_READONLY";
    let Some(p) = three_pages(&mut vm) else {
        return report_code(NAME, -1);
    };
    let code = if vm.mprotect(p, 3 * PAGE, PROT_READ) != 0 {
        1
    } else if store(p + PAGE) != Err((SEGV_ACCERR, p + PAGE)) {
        2
    } else if load(p + PAGE) != Ok(pattern(p + PAGE)) || !intact(&vm, p, 3 * PAGE, 0, 0) {
        3
    } else if vm.mprotect(p, 3 * PAGE, RW) != 0 || store(p + PAGE) != Ok(()) {
        4
    } else {
        0
    };
    vm.munmap(p, 3 * PAGE);
    report_code(NAME, code);
}

/// The forked child of PROTNONE_FORK: exit status 0 if right
fn protnone_child(vm: &Space, p: u64) -> u64 {
    if !denied(p) {
        return 1;
    }
    if vm.mprotect(p, 3 * PAGE, RW) != 0 || !intact(vm, p, 3 * PAGE, 0, 0) {
        return 2;
    }
    put(vm, p, 0x0c0c);
    if get(vm, p) != 0x0c0c { 3 } else { 0 }
}

fn protnone_fork() {
    let mut vm = Space::new();
    const NAME: &[u8] = b"PROTNONE_FORK";
    let Some(p) = three_pages(&mut vm) else {
        return report_code(NAME, -1);
    };
    let mut code = 0;
    if vm.mprotect(p, 3 * PAGE, PROT_NONE) != 0 {
        code = 1;
    } else {
        let pid = sys_fork();
        if pid == 0 {
            sys_exit(protnone_child(&vm, p));
        }
        let mut st = 0i32;
        if pid < 0 || sys_wait4(pid, Some(&mut st), 0, None) != pid || st != 0 {
            code = 10 + i64::from((st >> 8) & 0xff);
        } else if !denied(p + PAGE) {
            code = 2;
        } else if vm.mprotect(p, 3 * PAGE, RW) != 0 || !intact(&vm, p, 3 * PAGE, 0, 0) {
            code = 3;
        }
    }
    vm.munmap(p, 3 * PAGE);
    report_code(NAME, code);
}

fn protnone_writeonly() {
    let mut vm = Space::new();
    const NAME: &[u8] = b"PROTNONE_WRITEONLY";
    let Some(p) = three_pages(&mut vm) else {
        return report_code(NAME, -1);
    };
    let mut fds = [0i32; 2];
    if sys_pipe(&mut fds) != 0 {
        return report_code(NAME, -2);
    }
    let (r, w) = (fds[0] as u64, fds[1] as u64);
    let pid = sys_fork();
    if pid == 0 {
        // Keeps the pages shared until the parent is done
        let mut b = [0u8; 1];
        sys_read(r, &mut b);
        sys_exit(if intact(&vm, p, 3 * PAGE, 0, 0) { 0 } else { 1 });
    }
    let code = if pid < 0 {
        -3
    } else if vm.mprotect(p, 3 * PAGE, PROT_WRITE) != 0 {
        1
    } else if load(p + PAGE) != Ok(pattern(p + PAGE)) {
        2
    } else if store(p + PAGE + 8) != Ok(()) || get(&vm, p + PAGE) != pattern(p + PAGE) {
        3
    } else {
        0
    };
    sys_write(w, b"x");
    let mut st = 0i32;
    let code = if pid > 0 && (sys_wait4(pid, Some(&mut st), 0, None) != pid || st != 0) && code == 0
    {
        4
    } else {
        code
    };
    sys_close(r);
    sys_close(w);
    vm.munmap(p, 3 * PAGE);
    report_code(NAME, code);
}

fn protnone_thp() {
    let mut vm = Space::new();
    const NAME: &[u8] = b"PROTNONE_THP";
    let Some(base) = huge_area(&mut vm, 2 * HUGE) else {
        return report_code(NAME, -1);
    };
    let one = base + HUGE + 3 * PAGE;
    let code = if vm.mprotect(base, HUGE, PROT_NONE) != 0 {
        1
    } else if vm.mprotect(one, PAGE, PROT_NONE) != 0 {
        2
    } else if !denied(base) || !denied(base + HUGE / 2) || !denied(one + 0x80) {
        3
    } else if load(base + HUGE) != Ok(pattern(base + HUGE))
        || load(one + PAGE) != Ok(pattern(one + PAGE))
    {
        4
    } else if vm.mprotect(base, 2 * HUGE, RW) != 0 {
        5
    } else if !intact(&vm, base, 2 * HUGE, 0, 0) {
        6
    } else {
        0
    };
    vm.munmap(base, 2 * HUGE);
    report_code(NAME, code);
}

fn protnone_mremap() {
    let mut vm = Space::new();
    const NAME: &[u8] = b"PROTNONE_MREMAP";
    const LEN: u64 = 8 * PAGE;
    let p = vm.mmap(0, LEN, RW, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    let dst = free_range(&mut vm, LEN);
    if p < 0 || dst == 0 {
        return report_code(NAME, -1);
    }
    let p = p as u64;
    fill(&vm, p, LEN);
    let flags = MREMAP_MAYMOVE | MREMAP_FIXED;
    let code = if vm.mprotect(p, LEN, PROT_NONE) != 0 {
        1
    } else if vm.mremap(p, LEN, LEN, flags, dst) != dst as i64 {
        2
    } else if !denied(dst + 3 * PAGE) {
        3
    } else if vm.mprotect(dst, LEN, RW) != 0 {
        4
    } else if !moved_intact(&vm, dst, p, LEN) {
        5
    } else {
        0
    };
    vm.munmap(dst, LEN);
    report_code(NAME, code);
}

fn get(vm: &Space, a: u64) -> u64 {
    vm.get::<u64>(a)
}

fn put(vm: &Space, a: u64, v: u64) {
    vm.put::<u64>(a, v)
}

/// Pattern word of the page at `a`
fn pattern(a: u64) -> u64 {
    a ^ 0x6b6b_0000_0000_6b6b
}

/// Write the pattern at the start and end of each page of [a, a + len)
fn fill(vm: &Space, a: u64, len: u64) {
    for p in (a..a + len).step_by(PAGE as usize) {
        put(vm, p, pattern(p));
        put(vm, p + PAGE - 8, pattern(p));
    }
}

/// [a, a + len) still holds the pattern, except the pages of [hole, hole_end)
fn intact(vm: &Space, a: u64, len: u64, hole: u64, hole_end: u64) -> bool {
    (a..a + len)
        .step_by(PAGE as usize)
        .filter(|&p| p < hole || p >= hole_end)
        .all(|p| get(vm, p) == pattern(p) && get(vm, p + PAGE - 8) == pattern(p))
}

/// A mapping of `n` huge-page-eligible bytes at a 2MB-aligned address
/// (the slack of a larger mapping unmapped), filled with the pattern;
/// None if mmap fails
fn huge_area(vm: &mut Space, n: u64) -> Option<u64> {
    let p = vm.mmap(0, n + HUGE, RW, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if p < 0 {
        return None;
    }
    let p = p as u64;
    let base = (p + HUGE - 1) & !(HUGE - 1);
    if base > p {
        vm.munmap(p, base - p);
    }
    if p + HUGE > base {
        vm.munmap(base + n, p + HUGE - base);
    }
    // EINVAL without THP support (Linux): the test still holds
    vm.madvise(base, n, MADV_HUGEPAGE);
    fill(vm, base, n);
    Some(base)
}

fn thp_split_mprotect() {
    let mut vm = Space::new();
    const NAME: &[u8] = b"THP_SPLIT_MPROTECT";
    let Some(base) = huge_area(&mut vm, 2 * HUGE) else {
        return report_code(NAME, -1);
    };
    let one = base + HUGE / 2;
    let mut code = 0;
    if vm.mprotect(one, PAGE, PROT_READ) != 0 {
        code = 1;
    } else if !intact(&vm, base, 2 * HUGE, 0, 0) {
        code = 2;
    } else if vm.mprotect(one, PAGE, RW) != 0 {
        code = 3;
    } else {
        fill(&vm, base, 2 * HUGE);
        if !intact(&vm, base, 2 * HUGE, 0, 0) {
            code = 4;
        }
    }
    vm.munmap(base, 2 * HUGE);
    report_code(NAME, code);
}

fn thp_split_munmap() {
    let mut vm = Space::new();
    const NAME: &[u8] = b"THP_SPLIT_MUNMAP";
    let Some(base) = huge_area(&mut vm, 2 * HUGE) else {
        return report_code(NAME, -1);
    };
    let hole = base + HUGE + 5 * PAGE;
    let hole_end = hole + 3 * PAGE;
    let mut vec = [0u8; 3];
    let mut code = 0;
    if vm.munmap(hole, hole_end - hole) != 0 {
        code = 1;
    } else if !intact(&vm, base, 2 * HUGE, hole, hole_end) {
        code = 2;
    } else if sys_mincore(hole, PAGE, &mut vec) != ENOMEM {
        code = 3;
    } else {
        // The pages around the hole are still writable
        fill(&vm, base + HUGE, 5 * PAGE);
        fill(&vm, hole_end, base + 2 * HUGE - hole_end);
        if !intact(&vm, base, 2 * HUGE, hole, hole_end) {
            code = 4;
        }
    }
    vm.munmap(base, 2 * HUGE);
    report_code(NAME, code);
}
