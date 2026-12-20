//! Swap-out and swap-in through vda2 (the 64 MiB mkswap partition of
//! the test disk, tools/mkdisk.sh): MADV_PAGEOUT writes anonymous pages
//! out (SwapFree and VmSwap drop, Linux reclaim_pages), faults read them
//! back intact, fork and mremap carry swapped pages, munmap gives the
//! slots back, swapoff reads everything in (Linux try_to_unuse). With
//! swap off, an I/O flusher still has clean page cache reclaimed.
//! Expectations from Linux 6.8; both kernels run it.

use crate::harness::verdict;
use crate::helpers::{
    find_blkdev, freeswap_within, host_mode, println, proc_kb, swap_off, swap_on,
};
use crate::proc::system::vmstat::majflt;
use crate::process::resources::preempt::ncpus_allowed;
use crate::thread::Thread;
use core::ffi::CStr;
use hk_syscall::Space;
use hk_syscall::{
    MADV_COLD, MADV_PAGEOUT, MAP_ANONYMOUS, MAP_PRIVATE, MAP_SHARED, MREMAP_FIXED, MREMAP_MAYMOVE,
    O_CREAT, O_RDONLY, O_RDWR, O_TRUNC, PR_SET_IO_FLUSHER, PROT_READ, PROT_WRITE, Span, sys_close,
    sys_exit, sys_fork, sys_ftruncate, sys_mkdir, sys_mount, sys_open, sys_prctl, sys_read,
    sys_rmdir, sys_umount2, sys_unlink, sys_wait4,
};

use core::sync::atomic::{AtomicI64, AtomicU64, Ordering};

const MIB: u64 = 1024 * 1024;
/// Pages out per test (16 MiB)
const LEN: u64 = 16 * MIB;
/// Slack in kB for SwapFree/VmSwap comparisons (a few pages)
const TOL: i64 = 256;

/// Linux's per-CPU swap slot caches in kB (mm/swap_slots.c, 64-slot
/// SWAP_SLOTS_CACHE_SIZE): `slots` holds allocated-but-unused slots,
/// already out of SwapFree (refill_swap_slots_cache takes 64 at a
/// time), and `slots_ret` holds up to 64 freed slots before
/// free_swap_slot hands them back. `caches` of them per CPU; hk keeps
/// none
fn slot_slack(caches: i64) -> i64 {
    if host_mode() {
        caches * 64 * 4 * i64::from(ncpus_allowed())
    } else {
        0
    }
}

/// Wait up to 10 s for /proc/meminfo Writeback to drain. MADV_PAGEOUT
/// only starts the writes: reclaim keeps a folio under writeback in
/// the swap cache (Linux shrink_folio_list, PAGE_SUCCESS: `goto keep`),
/// and while it stays there unmapping it cannot free its slot
/// (folio_free_swap refuses a folio under writeback; free_swap_cache
/// and free_swap_and_cache only try once). Nothing retries when the
/// write ends: the slot stays taken by an orphan swap-cache folio until
/// memory reclaim or swapoff. hk reports Writeback 0
fn writeback_settle() {
    let ts = hk_syscall::Timespec {
        tv_sec: 0,
        tv_nsec: 10_000_000,
    };
    for _ in 0..1000 {
        if proc_kb(c"/proc/meminfo", b"Writeback:") <= 0 {
            return;
        }
        hk_syscall::sys_nanosleep(&ts, None);
    }
}

/// The word stored at word `i` of a mapping filled with `seed`
fn word(seed: u64, i: u64) -> u64 {
    (i ^ seed).wrapping_mul(0x9e37_79b9_7f4a_7c15)
}

fn map(vm: &mut Space, len: u64) -> u64 {
    let p = vm.mmap(
        0,
        len,
        PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS,
        -1,
        0,
    );
    if p < 0 { 0 } else { p as u64 }
}

/// Fill [p, p + len) with the pattern of `seed`, one word per 512 bytes
fn fill(vm: &Space, p: u64, len: u64, seed: u64) {
    for i in (0..len / 8).step_by(64) {
        vm.put::<u64>(p + i * 8, word(seed, i));
    }
}

/// The first word index of [p, p + len) not holding the pattern
fn check(vm: &Space, p: u64, len: u64, seed: u64) -> Option<u64> {
    (0..len / 8)
        .step_by(64)
        .find(|&i| vm.get::<u64>(p + i * 8) != word(seed, i))
}

/// `check` of bytes [from, to) of a mapping filled at `p`
fn check_from(vm: &Space, p: u64, from: u64, to: u64, seed: u64) -> Option<u64> {
    (from / 8..to / 8)
        .step_by(64)
        .find(|&i| vm.get::<u64>(p + i * 8) != word(seed, i))
}

fn vmswap() -> i64 {
    proc_kb(c"/proc/self/status", b"VmSwap:")
}

fn swapfree() -> i64 {
    proc_kb(c"/proc/meminfo", b"SwapFree:")
}

pub fn run_tests() {
    let Some(p2) = find_blkdev(b"vd", 65536) else {
        println(b"SWAPOUT_FIND:FAIL no 64 MiB swap partition");
        return;
    };
    let path = p2.path();
    let on = swap_on(&path);
    // mkswap of 64 MiB: 16383 usable pages
    let total = proc_kb(c"/proc/meminfo", b"SwapTotal:");
    verdict(
        b"SWAPOUT_SWAPON",
        on == 0 && total == 65532,
        on * 1_000_000 + total,
    );
    if on != 0 {
        return;
    }
    proc_swaps_check();
    let base = swapfree();
    pageout_cycle(base);
    shmem_swapout(base);
    tmpfs_noswap(base);
    shmem_swapoff(&path);
    direct_reclaim();
    swapoff_swapped(&path);
    swapoff_race(&path);
    noio_reclaim(&path);
}

/// Shared anonymous (`MAP_SHARED | MAP_ANONYMOUS`) swap-out via `MADV_PAGEOUT`,
/// intact data on swap-in, and slot release on `munmap` (Linux `shmem_writeout`).
fn shmem_swapout(base: i64) {
    let mut vm = Space::new();
    let len = 8 * MIB;
    let p = vm.mmap(
        0,
        len,
        PROT_READ | PROT_WRITE,
        MAP_SHARED | MAP_ANONYMOUS,
        -1,
        0,
    );
    if p < 0 {
        verdict(b"SWAPOUT_SHMEM", false, p);
        return;
    }
    let p = p as u64;
    fill(&vm, p, len, 0x5A11);
    let r = vm.madvise(p, len, MADV_PAGEOUT);
    writeback_settle();
    let after = swapfree();
    let used_kb = base - after;
    let swapped = used_kb >= (len / 1024) as i64 - TOL;
    let intact = check(&vm, p, len, 0x5A11).is_none();
    vm.munmap(p, len);
    let back = freeswap_within(base, TOL + slot_slack(1)).is_ok();
    verdict(
        b"SWAPOUT_SHMEM",
        r == 0 && swapped && intact && back,
        used_kb,
    );
}

/// tmpfs mounted with `noswap` keeps its pages in RAM even under `MADV_PAGEOUT`.
fn tmpfs_noswap(_base: i64) {
    let mut vm = Space::new();
    let dir = c"/tmp/hk_noswap_test";
    let file = c"/tmp/hk_noswap_test/f";
    let _ = sys_umount2(dir, 0);
    let _ = sys_rmdir(dir);
    if sys_mkdir(dir, 0o755) != 0 {
        verdict(b"SWAPOUT_TMPFS_NOSWAP", false, -1);
        return;
    }
    let m = sys_mount(
        Some(c"tmpfs"),
        dir,
        Some(c"tmpfs"),
        0,
        Some(c"size=16M,noswap"),
    );
    if m != 0 {
        let _ = sys_rmdir(dir);
        verdict(b"SWAPOUT_TMPFS_NOSWAP", false, m);
        return;
    }
    let len = 4 * MIB;
    let fd = sys_open(file, O_RDWR | O_CREAT | O_TRUNC, 0o644);
    if fd < 0 || sys_ftruncate(fd as i32, len as i64) != 0 {
        if fd >= 0 {
            sys_close(fd as u64);
        }
        let _ = sys_umount2(dir, 0);
        let _ = sys_rmdir(dir);
        verdict(b"SWAPOUT_TMPFS_NOSWAP", false, -2);
        return;
    }
    let p = vm.mmap(0, len, PROT_READ | PROT_WRITE, MAP_SHARED, fd as i32, 0);
    sys_close(fd as u64);
    if p < 0 {
        let _ = sys_unlink(file);
        let _ = sys_umount2(dir, 0);
        let _ = sys_rmdir(dir);
        verdict(b"SWAPOUT_TMPFS_NOSWAP", false, p);
        return;
    }
    let p = p as u64;
    fill(&vm, p, len, 0x905A);
    let before = swapfree();
    let _ = vm.madvise(p, len, MADV_PAGEOUT);
    writeback_settle();
    let after = swapfree();
    let dropped_kb = before - after;
    let stayed = dropped_kb <= TOL + slot_slack(1);
    let intact = check(&vm, p, len, 0x905A).is_none();
    vm.munmap(p, len);
    let _ = sys_unlink(file);
    let _ = sys_umount2(dir, 0);
    let _ = sys_rmdir(dir);
    verdict(b"SWAPOUT_TMPFS_NOSWAP", stayed && intact, dropped_kb);
}

/// `swapoff` returns swapped tmpfs/shmem pages cleanly (Linux `shmem_unuse`).
fn shmem_swapoff(path: &CStr) {
    let mut vm = Space::new();
    let len = 4 * MIB;
    let p = vm.mmap(
        0,
        len,
        PROT_READ | PROT_WRITE,
        MAP_SHARED | MAP_ANONYMOUS,
        -1,
        0,
    );
    if p < 0 {
        verdict(b"SWAPOUT_SHMEM_SWAPOFF", false, p);
        return;
    }
    let p = p as u64;
    fill(&vm, p, len, 0x7711);
    let before = swapfree();
    let r = vm.madvise(p, len, MADV_PAGEOUT);
    writeback_settle();
    let swapped = (before - swapfree()) >= (len / 1024) as i64 - TOL;
    let off = swap_off(path);
    let intact = check(&vm, p, len, 0x7711).is_none();
    vm.munmap(p, len);
    // Re-enable swap for the remaining swapout tests
    let on = swap_on(path);
    verdict(
        b"SWAPOUT_SHMEM_SWAPOFF",
        r == 0 && swapped && off == 0 && intact && on == 0,
        off * 100 + on,
    );
}

/// /proc/swaps lists the live block swap partition with type "partition" and
/// without a spurious "(deleted)" tag (regression test for d_path's `reached`
/// bool being misread as `deleted`).
fn proc_swaps_check() {
    let fd = sys_open(c"/proc/swaps", O_RDONLY, 0);
    let mut b = [0u8; 512];
    let n = if fd >= 0 {
        let r = sys_read(fd as u64, &mut b);
        sys_close(fd as u64);
        r.max(0) as usize
    } else {
        0
    };
    let s = &b[..n];
    let has_part = s.windows(9).any(|w| w == b"partition");
    let has_del = s.windows(9).any(|w| w == b"(deleted)");
    verdict(b"SWAPOUT_PROC_SWAPS", has_part && !has_del, n as i64);
}

/// Read all of `path` through the page cache: the
/// descriptor, still open (the last close drops a block device's cache,
/// Linux kill_bdev), or -1
fn read_through(path: &CStr) -> i64 {
    let mut vm = Space::new();
    let fd = sys_open(path, O_RDONLY, 0);
    let buf = map(&mut vm, MIB);
    if fd < 0 || buf == 0 {
        return -1;
    }
    let mut total = 0;
    loop {
        // SAFETY: the test's own mapping, with no reference to it
        let n = sys_read(fd as u64, unsafe {
            Span::new(buf as *mut u8, MIB as usize)
        });
        if n <= 0 {
            break;
        }
        total += n as u64;
    }
    vm.munmap(buf, MIB);
    if total != 64 * MIB {
        sys_close(fd as u64);
        return -1;
    }
    fd
}

/// A task marked PR_SET_IO_FLUSHER (PF_MEMALLOC_NOIO) still gets clean
/// page cache reclaimed for it (Linux: NOIO only bars reclaim I/O): the
/// 64 MiB partition read into the cache (swap off), then more anonymous
/// memory than is free touched
fn noio_reclaim(path: &CStr) {
    let mut vm = Space::new();
    let fd = read_through(path);
    let pid = sys_fork();
    if pid == 0 {
        if sys_prctl(PR_SET_IO_FLUSHER, 1, 0, 0, 0) != 0 {
            sys_exit(2);
        }
        let free = proc_kb(c"/proc/meminfo", b"MemFree:");
        let len = ((free as u64 * 1024) + 16 * MIB) & !(MIB - 1);
        let p = map(&mut vm, len);
        if free <= 0 || p == 0 {
            sys_exit(3);
        }
        fill(&vm, p, len, 5);
        sys_exit(if check(&vm, p, len, 5).is_none() {
            0
        } else {
            1
        });
    }
    let st = wait_bounded(pid, 300);
    if fd >= 0 {
        sys_close(fd as u64);
    }
    verdict(b"SWAPOUT_NOIO_RECLAIM", fd >= 0 && st == 0, i64::from(st));
}

/// Page out 16 MiB, read it back through fork and mremap, then unmap
fn pageout_cycle(base: i64) {
    let mut vm = Space::new();
    let p = map(&mut vm, LEN);
    if p == 0 {
        println(b"SWAPOUT_MMAP:FAIL");
        return;
    }
    fill(&vm, p, LEN, 1);
    let cold = vm.madvise(p, LEN, MADV_COLD);
    let r = vm.madvise(p, LEN, MADV_PAGEOUT);
    let want = base - (LEN / 1024) as i64;
    // SwapFree drops when a slot is allocated, before any write. Linux
    // may hold up to 63 more per CPU in its slot caches, and skips a
    // page still in another CPU's lru_add batch (madvise_cold_or_pageout
    // _pte_range: !folio_test_lru; its lru_add_drain is local only)
    let free = freeswap_within(want, slot_slack(1) + TOL);
    verdict(
        b"SWAPOUT_PAGEOUT",
        cold == 0 && r == 0 && free.is_ok(),
        free.unwrap_or_else(|g| g) - want,
    );
    let vs = vmswap();
    verdict(
        b"SWAPOUT_VMSWAP",
        (vs - (LEN / 1024) as i64).abs() <= TOL,
        vs,
    );
    fork_reads(&vm, p);
    let q = moved(&mut vm, p);
    if q != 0 {
        let bad = check(&vm, q, LEN, 1);
        verdict(b"SWAPOUT_DATA", bad.is_none(), bad.map_or(0, |i| i as i64));
        // The first MADV_PAGEOUT's writes done: the pages faulted back
        // since are swap-cache pages that may still be under writeback
        writeback_settle();
        // Partly out again (swap PTEs and swap-cache pages), then gone:
        // every slot comes back
        vm.madvise(q, MIB, MADV_PAGEOUT);
        vm.munmap(q, LEN);
    }
    let free = freeswap_within(base, slot_slack(2) + TOL);
    verdict(
        b"SWAPOUT_MUNMAP_FREES",
        free.is_ok(),
        free.unwrap_or_else(|g| g) - base,
    );
}

/// A fork child sees the swapped-out data and its writes stay its own
fn fork_reads(vm: &Space, p: u64) {
    let pid = sys_fork();
    if pid == 0 {
        // Its first 4 MiB (each read is a swap I/O; slow under TCG)
        let ok = check(vm, p, 4 * MIB, 1).is_none();
        fill(vm, p, MIB, 2);
        sys_exit(if ok && check(vm, p, MIB, 2).is_none() {
            0
        } else {
            1
        });
    }
    let mut st = 0i32;
    sys_wait4(pid, Some(&mut st), 0, None);
    // The part the child wrote (the rest stays swapped out for mremap)
    let bad = check(vm, p, MIB, 1);
    verdict(b"SWAPOUT_FORK", st == 0 && bad.is_none(), i64::from(st));
}

/// mremap the swapped-out range elsewhere: its pages follow; the new
/// address (0 on failure)
fn moved(vm: &mut Space, p: u64) -> u64 {
    // A free range twice the size, the mapping moved to its upper half
    let r = map(vm, 2 * LEN);
    if r == 0 {
        return 0;
    }
    vm.munmap(r, 2 * LEN);
    // Mostly still out: the fork test read back only its first MiB
    let q = vm.mremap(p, LEN, LEN, MREMAP_MAYMOVE | MREMAP_FIXED, r + LEN);
    verdict(b"SWAPOUT_MREMAP", q == (r + LEN) as i64, q);
    if q < 0 { 0 } else { q as u64 }
}

/// More anonymous memory than is free: faults reclaim (swap out) the
/// oldest pages instead of failing, and every page reads back intact
fn direct_reclaim() {
    let mut vm = Space::new();
    let free = proc_kb(c"/proc/meminfo", b"MemFree:");
    let cached = proc_kb(c"/proc/meminfo", b"Cached:").max(0);
    // Size past MemFree + reclaimable caches so both file/shmem reclaim and
    // anon direct swap-out are exercised, but within the 64 MiB swap of what
    // user memory can have: on a large machine the reserves alone (free pages
    // MemAvailable leaves out) are most of that.
    let avail = proc_kb(c"/proc/meminfo", b"MemAvailable:");
    let kb = if host_mode() {
        free + 4 * 1024
    } else {
        (free + (cached + 8 * 1024).min(32 * 1024)).min(avail + 48 * 1024)
    };
    let len = ((kb as u64) * 1024) & !(MIB - 1);
    let swap_before = swapfree();
    let p = map(&mut vm, len);
    if free <= 0 || p == 0 {
        verdict(b"SWAPOUT_DIRECT_RECLAIM", false, free);
        return;
    }
    // Touched in a child: running out of memory kills it, not init
    let pid = sys_fork();
    if pid == 0 {
        fill(&vm, p, len, 4);
        // hk had to swap (either anon VmSwap or shmem/tmpfs swap); Linux may
        // have found the room in its caches
        let swapped = host_mode() || vmswap() > 0 || (swap_before - swapfree()) > 0;
        // The oldest pages went out; read them back (all of it would
        // cycle every page through swap, oldest first)
        let head = 8 * MIB;
        let tail = check_from(&vm, p, len - MIB, len, 4);
        let code = if !swapped {
            2
        } else if check(&vm, p, head, 4).is_some() {
            3
        } else if tail.is_some() {
            4
        } else {
            0
        };
        sys_exit(code);
    }
    let st = wait_bounded(pid, 300);
    vm.munmap(p, len);
    verdict(b"SWAPOUT_DIRECT_RECLAIM", st == 0, i64::from(st));
}

/// wait4 for `pid`, SIGKILLing it after `secs` seconds (a stuck test
/// must not hang the boot): its status, -1 after a kill
fn wait_bounded(pid: i64, secs: u64) -> i32 {
    let ts = hk_syscall::Timespec {
        tv_sec: 0,
        tv_nsec: 100_000_000,
    };
    let mut st = 0i32;
    for _ in 0..secs * 10 {
        if sys_wait4(pid, Some(&mut st), 1, None) == pid {
            return st;
        }
        hk_syscall::sys_nanosleep(&ts, None);
    }
    hk_syscall::sys_kill(pid, hk_syscall::SIGKILL);
    sys_wait4(pid, Some(&mut st), 0, None);
    -1
}

/// After swapoff: a read of PROT_NONE `q` is SIGSEGV; made readable
/// again it holds its data
fn protnone_after_swapoff(vm: &mut Space, q: u64) {
    let pid = sys_fork();
    if pid == 0 {
        let v = vm.get::<u64>(q);
        sys_exit(if v == 0 { 3 } else { 4 });
    }
    let mut st = 0i32;
    sys_wait4(pid, Some(&mut st), 0, None);
    vm.mprotect(q, MIB, PROT_READ);
    let bad = check(vm, q, MIB, 4);
    vm.munmap(q, MIB);
    verdict(
        b"SWAPOUT_SWAPOFF_PROTNONE",
        st & 0x7f == 11 && bad.is_none(),
        i64::from(st),
    );
}

/// swapoff with pages out reads them all back
fn swapoff_swapped(path: &CStr) {
    let mut vm = Space::new();
    let len = 4 * MIB;
    let p = map(&mut vm, len);
    if p == 0 {
        swap_off(path);
        return;
    }
    fill(&vm, p, len, 3);
    // A PROT_NONE range swapped out stays inaccessible after swapoff
    // reads it back (Linux unuse_pte: vma->vm_page_prot)
    let q = map(&mut vm, MIB);
    if q != 0 {
        fill(&vm, q, MIB, 4);
        vm.madvise(q, MIB, MADV_PAGEOUT);
        vm.mprotect(q, MIB, 0);
    }
    vm.madvise(p, len, MADV_PAGEOUT);
    let out = vmswap();
    let major = majflt();
    let off = swap_off(path);
    // Its reads are no faults (Linux unuse_pte)
    let major = majflt() - major;
    verdict(b"SWAPOFF_MAJFLT", major == 0, major);
    if q != 0 {
        protnone_after_swapoff(&mut vm, q);
    }
    let total = proc_kb(c"/proc/meminfo", b"SwapTotal:");
    let bad = check(&vm, p, len, 3);
    let ok = out >= (len / 1024) as i64 - TOL
        && off == 0
        && total == 0
        && bad.is_none()
        && vmswap() == 0;
    verdict(b"SWAPOUT_SWAPOFF", ok, off * 1000 + out);
    vm.munmap(p, len);
}

/// Pages written while swapoff runs, per round
const RACE_PAGES: u64 = 32;

static RACE_THREAD: Thread = Thread::new();
/// The swap path, and what swapoff returned (i64::MIN: not yet)
static RACE_PATH: AtomicU64 = AtomicU64::new(0);
static RACE_RC: AtomicI64 = AtomicI64::new(i64::MIN);

/// Thread: swapoff the area at the path in RACE_PATH
extern "C" fn swapoff_thread(_: u64) -> ! {
    let path = RACE_PATH.load(Ordering::Acquire) as *const core::ffi::c_char;
    // SAFETY: `swapoff_race` stored its `&CStr` there, and joins this
    // thread before it returns
    let path = unsafe { CStr::from_ptr(path) };
    RACE_RC.store(hk_syscall::sys_swapoff(path), Ordering::Release);
    sys_exit(0)
}

/// swapoff in one thread while another writes pages read back from
/// swap: each write fault frees its slot (reuse of the swap-cache
/// page) as swapoff drains the device. Every swapoff succeeds and the
/// data stays; the device is torn down only after its last user (hk:
/// SwapInfo's release asserts a sleepable context)
fn swapoff_race(path: &CStr) {
    let mut vm = Space::new();
    let len = RACE_PAGES * 4096;
    RACE_PATH.store(path.as_ptr() as u64, Ordering::Release);
    let mut code = 0i64;
    for round in 0..16u64 {
        if swap_on(path) != 0 {
            code = 1;
            break;
        }
        let p = map(&mut vm, len);
        if p == 0 {
            swap_off(path);
            code = 2;
            break;
        }
        fill(&vm, p, len, 10 + round);
        vm.madvise(p, len, MADV_PAGEOUT);
        // Read back: swap-cache pages, mapped read-only
        let read = check(&vm, p, len, 10 + round).is_none();
        RACE_RC.store(i64::MIN, Ordering::Relaxed);
        if RACE_THREAD.start(swapoff_thread, 0) <= 0 {
            swap_off(path);
            vm.munmap(p, len);
            code = 3;
            break;
        }
        fill(&vm, p, len, 100 + round);
        let joined = RACE_THREAD.join();
        let rc = RACE_RC.load(Ordering::Acquire);
        let total = proc_kb(c"/proc/meminfo", b"SwapTotal:");
        let data = check(&vm, p, len, 100 + round).is_none();
        vm.munmap(p, len);
        if !(read && joined && rc == 0 && total == 0 && data) {
            code = 100 + round as i64 * 10 + if rc != 0 { 1 } else { 0 };
            break;
        }
    }
    verdict(b"SWAPOUT_SWAPOFF_RACE", code == 0, code);
}
