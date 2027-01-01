//! A store through a shared file mapping is never lost to writeback, also
//! while the mapping goes away or turns read-only. Writeback cleans a page
//! and write-protects it, so that the next store dirties it again; that
//! holds only if no CPU can store through an older translation meanwhile.
//!
//! Each round, in a child: one thread stores to the first page of a large
//! shared mapping of vda3, one writes that page back again and again, and
//! the whole mapping is made read-only (BLK_CLEAN_MPROTECT) or unmapped
//! (BLK_CLEAN_MUNMAP), which ends the child by SIGSEGV. The value in the
//! page cache then must outlive dropping the cache's clean pages.

use core::sync::atomic::{AtomicU32, Ordering};

use hk_syscall::{
    MAP_SHARED, O_RDWR, PROT_READ, PROT_WRITE, Space, sys_close, sys_exit, sys_fadvise64, sys_fork,
    sys_munmap, sys_open, sys_pread64, sys_pwrite64, sys_sync_file_range, sys_wait4,
};

use crate::harness::{R, check, report_r};
use crate::helpers::{PAGE, find_blkdev, sleep_ms};
use crate::thread::{Slot, Thread};

const ROUNDS: u32 = 100;
/// All of vda3: many entries to change after the first page's
const LEN: u64 = 16 << 20;
const SIGSEGV: i32 = 11;
/// SYNC_FILE_RANGE_WAIT_BEFORE | WRITE | WAIT_AFTER
const SYNC_RANGE: u32 = 7;
const POSIX_FADV_DONTNEED: i32 = 4;

static STORER: Thread = Thread::new();
static CLEANER: Thread = Thread::new();
/// The child's mapping, its address and the device
static MAP: Slot<(Space, u64, i32)> = Slot::new();
/// Stores made, for the start of a round
static STORES: AtomicU32 = AtomicU32::new(0);

pub fn run_tests() {
    let Some(p3) = find_blkdev(b"vd", 16384) else {
        report_r(b"BLK_CLEAN_RACE", check(b"no vda3", false, 0));
        return;
    };
    let fd = sys_open(&p3.path(), O_RDWR, 0) as i32;
    let mut first = [0u8; 4];
    let n = sys_pread64(fd, &mut first, 0);
    report_r(b"BLK_CLEAN_MPROTECT", rounds(fd, n, protect));
    report_r(b"BLK_CLEAN_MUNMAP", rounds(fd, n, unmap));
    if n == 4 {
        sys_pwrite64(fd, &first, 0);
    }
    sys_close(fd as u64);
}

fn protect(vm: &Space, a: u64) -> i64 {
    vm.mprotect(a, LEN, PROT_READ)
}

fn unmap(_: &Space, a: u64) -> i64 {
    // SAFETY: the child's own mapping; the thread still storing to it
    // gets the SIGSEGV this test waits for
    unsafe { sys_munmap(a, LEN) }
}

fn rounds(fd: i32, n: i64, take_away: fn(&Space, u64) -> i64) -> R {
    check(b"read", n == 4, n)?;
    for round in 1..=ROUNDS {
        let pid = sys_fork();
        if pid == 0 {
            sys_exit(child(fd, round, take_away));
        }
        let mut st = 0;
        let w = sys_wait4(pid, Some(&mut st), 0, None);
        check(b"fork", pid > 0 && w == pid, pid)?;
        check(b"child", st & 0x7f == SIGSEGV, i64::from(st))?;
        let cached = first_word(fd);
        // Writes a dirty page back, or drops a clean one
        sys_fadvise64(fd, 0, PAGE as i64, POSIX_FADV_DONTNEED);
        check(
            b"store lost in round",
            first_word(fd) == cached,
            i64::from(round),
        )?;
    }
    Ok(())
}

fn first_word(fd: i32) -> u32 {
    let mut b = [0u8; 4];
    sys_pread64(fd, &mut b, 0);
    u32::from_le_bytes(b)
}

/// One round: it does not return if the mapping goes as it should
fn child(fd: i32, round: u32, take_away: fn(&Space, u64) -> i64) -> u64 {
    let mut vm = Space::new();
    let a = vm.mmap(0, LEN, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if a < 0 {
        return 1;
    }
    let a = a as u64;
    for off in (0..LEN).step_by(PAGE as usize) {
        vm.get::<u8>(a + off);
    }
    let (vm, ..) = MAP.set((vm, a, fd));
    if STORER.start(store, 0) < 0 || CLEANER.start(clean, 0) < 0 {
        return 2;
    }
    while STORES.load(Ordering::Acquire) == 0 {
        core::hint::spin_loop();
    }
    // Some other moment of the writeback each time
    for _ in 0..u64::from(round) * 997 {
        core::hint::spin_loop();
    }
    if take_away(vm, a) != 0 {
        return 3;
    }
    sleep_ms(5_000);
    4
}

extern "C" fn store(_: u64) -> ! {
    let (vm, a, _) = MAP.get();
    let w = vm.word(*a);
    let mut v = w.load(Ordering::Relaxed);
    loop {
        v = v.wrapping_add(1);
        w.store(v, Ordering::Relaxed);
        STORES.store(1, Ordering::Release);
    }
}

extern "C" fn clean(_: u64) -> ! {
    let fd = MAP.get().2;
    loop {
        sys_sync_file_range(fd, 0, PAGE as i64, SYNC_RANGE);
    }
}
