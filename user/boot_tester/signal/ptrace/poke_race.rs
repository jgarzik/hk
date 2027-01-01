//! A tracer's write racing the fault that brings the page in (run on hk
//! and real Linux)
//!
//! - PTRACE_POKE_FILE_RACE: POKEDATA into a read-only private file
//!   mapping no one has touched, while another thread's read faults the
//!   file's page in: the word lands in the mapping's own copy, never in
//!   the file (Linux can_follow_write_pte, after CVE-2016-5195)

use core::sync::atomic::{AtomicU64, Ordering};

use crate::harness::{R, check, report_r};
use crate::net::sk::now_ms;
use crate::thread::Thread;
use hk_syscall::{
    CLONE_VM, MAP_ANONYMOUS, MAP_FIXED, MAP_PRIVATE, O_CREAT, O_RDWR, O_TRUNC, PROT_READ,
    PTRACE_TRACEME, Space, load, sys_close, sys_exit, sys_getpid, sys_kill, sys_open, sys_pread64,
    sys_ptrace, sys_ptrace_raw, sys_sched_yield, sys_unlink, sys_wait4, sys_write,
};

const PTRACE_POKEDATA: i64 = 5;
const SIGCHLD: u64 = 17;
const SIGKILL: u32 = 9;
const SIGSTOP: u32 = 19;
const PAGE: u64 = 4096;
const HUGE: u64 = 2 << 20;
const FILE: &core::ffi::CStr = c"/tmp/poke_race";
const IN_FILE: u64 = 0x1111_2222_3333_4444;
const POKED: u64 = 0x5a5a_5a5a_5a5a_5a5a;
/// How long the race is tried
const RUN_MS: u64 = 1000;
/// Longest head start the tracer gets, in spins: about one page fault
const MAX_DELAY: u64 = 1024;

/// The address the reader loads next: 0 once it has, `STOP` to end it
static READ_AT: AtomicU64 = AtomicU64::new(0);
/// Spins the reader waits before its load
static DELAY: AtomicU64 = AtomicU64::new(0);
const STOP: u64 = 1;

static READER: Thread = Thread::new();
static TRACEE: Thread = Thread::new();

pub fn run_tests() {
    report_r(b"PTRACE_POKE_FILE_RACE", file_race());
}

extern "C" fn reader(_: u64) -> ! {
    loop {
        match READ_AT.load(Ordering::Acquire) {
            0 => relax(),
            STOP => sys_exit(0),
            addr => {
                for _ in 0..DELAY.load(Ordering::Relaxed) {
                    core::hint::spin_loop();
                }
                load(addr);
                READ_AT.store(0, Ordering::Release);
            }
        }
    }
}

/// Stopped for its whole life: a handle on the memory it shares
extern "C" fn tracee(_: u64) -> ! {
    sys_ptrace(PTRACE_TRACEME, 0, 0, 0);
    sys_kill(sys_getpid(), SIGSTOP);
    sys_exit(0)
}

/// Spin a while, then let another task run (there may be one CPU)
fn relax() {
    for _ in 0..1000 {
        core::hint::spin_loop();
    }
    sys_sched_yield();
}

fn file_race() -> R {
    let fd = sys_open(FILE, O_CREAT | O_RDWR | O_TRUNC, 0o600);
    check(b"open", fd >= 0, fd)?;
    let n = sys_write(fd as u64, &IN_FILE.to_ne_bytes());
    let r = check(b"write", n == 8, n).and_then(|()| with_tasks(fd as i32));
    sys_close(fd as u64);
    sys_unlink(FILE);
    r
}

/// Run the rounds with a reader thread and a stopped tracee
fn with_tasks(fd: i32) -> R {
    let tid = READER.start(reader, 0);
    check(b"reader", tid > 0, tid)?;
    let pid = TRACEE.start_with(CLONE_VM | SIGCHLD, tracee, 0, None);
    let mut st = 0i32;
    let stopped = pid > 0
        && sys_wait4(pid, Some(&mut st), 0, None) == pid
        && st == (SIGSTOP as i32) << 8 | 0x7f;
    let r = check(b"tracee", stopped, i64::from(st)).and_then(|()| rounds(fd, pid));
    READ_AT.store(STOP, Ordering::Release);
    READER.join();
    if pid > 0 {
        sys_kill(pid, SIGKILL);
        sys_wait4(pid, Some(&mut st), 0, None);
    }
    r
}

fn rounds(fd: i32, pid: i64) -> R {
    let mut vm = Space::new();
    // A 2MB region with nothing else in it: unmapping the page frees its
    // page table, so each round starts without one
    let room = vm.mmap(0, 2 * HUGE, 0, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    check(b"mmap room", room > 0, room)?;
    vm.munmap(room as u64, 2 * HUGE);
    let at = (room as u64).next_multiple_of(HUGE);
    let t0 = now_ms();
    let mut i = 0;
    while now_ms() - t0 < RUN_MS {
        DELAY.store(i % MAX_DELAY, Ordering::Relaxed);
        round(&mut vm, fd, pid, at)?;
        i += 1;
    }
    Ok(())
}

/// Map the file's page at `at`, then read and poke it at once
fn round(vm: &mut Space, fd: i32, pid: i64, at: u64) -> R {
    let r = vm.mmap(at, PAGE, PROT_READ, MAP_PRIVATE | MAP_FIXED, fd, 0);
    check(b"mmap", r == at as i64, r)?;
    READ_AT.store(at, Ordering::Release);
    // SAFETY: the word is in a mapping of this test's own, read only by copy
    let poke = unsafe { sys_ptrace_raw(PTRACE_POKEDATA, pid, at, POKED) };
    while READ_AT.load(Ordering::Acquire) != 0 {
        core::hint::spin_loop();
    }
    let mapped = load(at);
    vm.munmap(at, PAGE);
    let mut word = [0u8; 8];
    let n = sys_pread64(fd, &mut word, 0);
    let in_file = u64::from_ne_bytes(word);
    check(b"poke", poke == 0, poke)?;
    check(b"pread", n == 8, n)?;
    check(b"the file changed", in_file == IN_FILE, in_file as i64)?;
    check(b"the mapping's copy", mapped == POKED, mapped as i64)
}
