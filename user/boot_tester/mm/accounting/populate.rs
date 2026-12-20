//! Faulting in a range for mlock / MAP_POPULATE (Linux mm/gup.c
//! __get_user_pages, __mm_populate; mm/mlock.c
//! __mlock_posix_error_return)
//!
//! Tests:
//! - MLOCK_BEYOND_EOF: mlock of a shared file mapping that runs past
//!   the file's end stops at the first page that cannot be faulted in
//!   (SIGBUS): ENOMEM. MAP_POPULATE of the same mapping still succeeds
//!   (mmap ignores populate errors).
//! - MLOCK_KILLABLE: SIGKILL ends a process in the middle of mlock of a
//!   large range: it dies long before the mlock would have finished
//!   (timed against a full mlock of the same size; skipped when that
//!   takes under 100 ms)

use crate::harness::verdict;
use crate::helpers::{print, print_num, println, skip};
use crate::mm::reclaim::lifetime::meminfo;
use crate::net::sk::now_ms;
use hk_syscall::Space;
use hk_syscall::{
    MAP_ANONYMOUS, MAP_PRIVATE, MAP_SHARED, O_CREAT, O_RDWR, PROT_READ, PROT_WRITE, Timespec,
    sys_close, sys_exit, sys_fork, sys_ftruncate, sys_kill, sys_mlock, sys_munlock, sys_nanosleep,
    sys_open, sys_pipe2, sys_read, sys_unlink, sys_wait4, sys_write,
};

const PAGE: u64 = 4096;
const MAP_POPULATE: u32 = 0x8000;
const MAP_NORESERVE: u32 = 0x4000;
const ENOMEM: i64 = -12;
const SIGKILL: u32 = 9;

pub fn run_tests() {
    beyond_eof();
    killable();
}

fn beyond_eof() {
    let mut vm = Space::new();
    let path = c"/mlock_eof";
    let fd = sys_open(path, O_CREAT | O_RDWR, 0o600);
    if fd < 0 || sys_ftruncate(fd as i32, PAGE as i64) != 0 {
        sys_close(fd as u64);
        return verdict(b"MLOCK_BEYOND_EOF", false, -1);
    }
    let len = 16 * PAGE;
    let p = vm.mmap(0, len, PROT_READ, MAP_SHARED, fd as i32, 0);
    let lock = if p >= 0 { sys_mlock(p as u64, len) } else { p };
    if p >= 0 {
        sys_munlock(p as u64, len);
        vm.munmap(p as u64, len);
    }
    let q = vm.mmap(0, len, PROT_READ, MAP_SHARED | MAP_POPULATE, fd as i32, 0);
    if q >= 0 {
        vm.munmap(q as u64, len);
    }
    sys_close(fd as u64);
    sys_unlink(path);
    verdict(
        b"MLOCK_BEYOND_EOF",
        lock == ENOMEM && q >= 0,
        if lock != ENOMEM { lock } else { 1000 + q },
    );
}

/// Child: map and mlock `len` bytes; reports the ms it took on `fd`
fn mlock_child(vm: &mut Space, len: u64, fd: i32) -> ! {
    let flags = MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE;
    let p = vm.mmap(0, len, PROT_READ | PROT_WRITE, flags, -1, 0);
    if p < 0 {
        sys_exit(2);
    }
    let t0 = now_ms();
    let r = sys_mlock(p as u64, len);
    let ms = [(now_ms() - t0) as i64];
    sys_write(fd as u64, &ms);
    sys_exit(if r == 0 { 0 } else { 3 })
}

fn killable() {
    let mut vm = Space::new();
    let name = b"MLOCK_KILLABLE";
    let free_kb = meminfo(b"MemFree:");
    if free_kb <= 0 {
        return verdict(name, false, -1);
    }
    let len = ((free_kb as u64 * 1024 / 2).min(1 << 30)) & !(PAGE - 1);
    let mut p = [0i32; 2];
    sys_pipe2(&mut p, 0);
    // Calibrate: a full mlock of `len`
    let pid = sys_fork();
    if pid == 0 {
        mlock_child(&mut vm, len, p[1]);
    }
    let mut ms = [0i64; 1];
    let n = sys_read(p[0] as u64, &mut ms);
    let mut st = 0i32;
    sys_wait4(pid, Some(&mut st), 0, None);
    let full = ms[0];
    if n != 8 || st != 0 {
        sys_close(p[0] as u64);
        sys_close(p[1] as u64);
        return verdict(name, false, -2 - i64::from(st));
    }
    if full < 100 {
        sys_close(p[0] as u64);
        sys_close(p[1] as u64);
        return skip(name, b"a full mlock takes under 100 ms here");
    }
    // Again, killed a tenth of the way in
    let pid = sys_fork();
    if pid == 0 {
        mlock_child(&mut vm, len, p[1]);
    }
    let wait = full / 10;
    let ts = Timespec {
        tv_sec: wait / 1000,
        tv_nsec: (wait % 1000) * 1_000_000,
    };
    sys_nanosleep(&ts, None);
    let t0 = now_ms();
    sys_kill(pid, SIGKILL);
    sys_wait4(pid, Some(&mut st), 0, None);
    let took = (now_ms() - t0) as i64;
    sys_close(p[0] as u64);
    sys_close(p[1] as u64);
    if st & 0x7f != SIGKILL as i32 || took >= full / 2 {
        print(b"MLOCK_KILLABLE: full mlock ms ");
        print_num(full);
        print(b", kill to reap ms ");
        print_num(took);
        println(b"");
        return verdict(name, false, i64::from(st));
    }
    verdict(name, true, 0)
}
