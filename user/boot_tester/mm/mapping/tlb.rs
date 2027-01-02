//! TLB maintenance seen from user space: a mapping removed or made
//! read-only must fault at once (no stale TLB entry), copy-on-write
//! pages stay private under fork churn, and code the kernel copied
//! into a page (a file mapping, a CoW copy, mprotect to executable)
//! runs as written (instruction caches synced, arm64). Each case runs
//! in a child whose fate is checked.

use crate::arch::fpu::{cpus, pin};
use crate::harness::fail_num;
use crate::helpers::{print, println, skip, yield_for_us};
use crate::thread::Thread;
use core::ffi::CStr;
use core::sync::atomic::{AtomicU64, Ordering};
use hk_syscall::Space;
use hk_syscall::load;
use hk_syscall::{
    MADV_DONTNEED, MAP_ANONYMOUS, MAP_PRIVATE, O_CREAT, O_RDWR, O_TRUNC, PROT_EXEC, PROT_READ,
    PROT_WRITE, sys_close, sys_exit, sys_fork, sys_kill, sys_open, sys_pipe2, sys_read,
    sys_sched_yield, sys_unlink, sys_wait4, sys_write,
};

use crate::helpers::PAGE;
const RW: u32 = PROT_READ | PROT_WRITE;
const SIGSEGV: i64 = 11;
const SIGKILL: u32 = 9;

/// `return 42` (x86-64: mov eax, 42; ret)
#[cfg(target_arch = "x86_64")]
const CODE: [u8; 8] = [0xb8, 42, 0, 0, 0, 0xc3, 0x90, 0x90];
/// `return 42` (arm64: movz w0, #42; ret)
#[cfg(target_arch = "aarch64")]
const CODE: [u8; 8] = [0x40, 0x05, 0x80, 0x52, 0xc0, 0x03, 0x5f, 0xd6];

pub fn run_tests() {
    expect(b"TLB_MUNMAP_SEGV", munmap_access, SIGSEGV);
    expect(b"TLB_MUNMAP_LARGE_SEGV", munmap_large, SIGSEGV);
    expect(b"TLB_MPROTECT_RO_SEGV", mprotect_ro_write, SIGSEGV);
    expect(b"TLB_COW_CHURN", cow_churn, 0);
    replaced(b"TLB_REPLACED_WHILE_IDLE", || replaced_while_away(false));
    replaced(b"TLB_REPLACED_WHILE_BUSY", || replaced_while_away(true));
    expect(b"TLB_EXEC_MPROTECT", exec_mprotect, 42);
    expect(b"TLB_EXEC_FILE", exec_file, 42);
    expect(b"TLB_EXEC_COW", exec_cow, 42);
    expect(b"TLB_EXEC_MUNMAP_SEGV", exec_munmap, SIGSEGV);
    expect(b"TLB_EXEC_HUGE_REWRITE", exec_huge_rewrite, 0);
    #[cfg(target_arch = "aarch64")]
    expect(b"TLB_EL0_DC_ZVA", dc_zva, 0);
}

/// Run `f` in a child: it must exit with `want`, or die of signal
/// SIGSEGV when `want` is SIGSEGV
fn expect(name: &[u8], f: fn() -> i64, want: i64) {
    let pid = sys_fork();
    if pid == 0 {
        sys_exit(f() as u64 & 0xff);
    }
    let mut st = 0i32;
    let ok = pid > 0 && sys_wait4(pid, Some(&mut st), 0, None) == pid && {
        let sig = i64::from(st & 0x7f);
        if want == SIGSEGV {
            sig == SIGSEGV
        } else {
            sig == 0 && i64::from((st >> 8) & 0xff) == want
        }
    };
    print(name);
    if ok {
        println(b":OK");
    } else {
        fail_num(b":FAIL wstatus=", i64::from(st));
    }
}

fn map(vm: &mut Space, len: u64, prot: u32) -> u64 {
    let p = vm.mmap(0, len, prot, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if p < 0 {
        sys_exit(100);
    }
    p as u64
}

fn get(vm: &Space, a: u64) -> u64 {
    vm.get::<u64>(a)
}

fn put(vm: &Space, a: u64, v: u64) {
    vm.put::<u64>(a, v)
}

/// Write then read every page of [a, a + n pages): their translations
/// are in the TLB
fn touch(vm: &Space, a: u64, n: u64) {
    for i in 0..n {
        put(vm, a + i * PAGE, i);
    }
    for i in 0..n {
        if get(vm, a + i * PAGE) != i {
            sys_exit(101);
        }
    }
}

/// Unmap a page just used, then read it: SIGSEGV
fn munmap_access() -> i64 {
    let mut vm = Space::new();
    let a = map(&mut vm, 4 * PAGE, RW);
    touch(&vm, a, 4);
    vm.munmap(a + PAGE, PAGE);
    load(a + PAGE) as i64
}

/// Unmap more pages than one ranged flush covers (a full flush), then
/// read one in the middle: SIGSEGV
fn munmap_large() -> i64 {
    let mut vm = Space::new();
    let n = 64;
    let a = map(&mut vm, n * PAGE, RW);
    touch(&vm, a, n);
    vm.munmap(a, n * PAGE);
    load(a + 40 * PAGE) as i64
}

/// Write a page, make it read-only, write it again: SIGSEGV
fn mprotect_ro_write() -> i64 {
    let mut vm = Space::new();
    let a = map(&mut vm, 2 * PAGE, RW);
    touch(&vm, a, 2);
    vm.mprotect(a, PAGE, PROT_READ);
    if get(&vm, a) != 0 {
        return 102;
    }
    put(&vm, a, 7);
    0
}

/// Rounds of fork: the parent writes its pages right after each fork
/// (copy-on-write break while the child reads), the child must still
/// see the values from before the fork and its own writes stay its own
fn cow_churn() -> i64 {
    let mut vm = Space::new();
    let n = 16;
    let a = map(&mut vm, n * PAGE, RW);
    for round in 1..=12u64 {
        for i in 0..n {
            put(&vm, a + i * PAGE, round * 1000 + i);
        }
        let pid = sys_fork();
        if pid == 0 {
            for _ in 0..50 {
                for i in 0..n {
                    if get(&vm, a + i * PAGE) != round * 1000 + i {
                        sys_exit(1);
                    }
                }
            }
            for i in 0..n {
                put(&vm, a + i * PAGE, 7);
            }
            sys_exit(0);
        }
        for i in 0..n {
            put(&vm, a + i * PAGE, round);
        }
        let mut st = 0i32;
        if sys_wait4(pid, Some(&mut st), 0, None) != pid || st != 0 {
            return 2;
        }
        for i in 0..n {
            if get(&vm, a + i * PAGE) != round {
                return 3;
            }
        }
    }
    0
}

/// Call the code at `a`
///
/// # Safety
/// The bytes there are such a function, or the page is not executable.
unsafe fn call(a: u64) -> i64 {
    let p = core::ptr::with_exposed_provenance::<()>(a as usize);
    // SAFETY: the caller's contract; a page that is not executable faults
    let f: extern "C" fn() -> i32 = unsafe { core::mem::transmute(p) };
    i64::from(f())
}

/// The reader thread's page and pipe ends
static PAGE_READ: AtomicU64 = AtomicU64::new(0);
static ASK: AtomicU64 = AtomicU64::new(0);
static ANSWER: AtomicU64 = AtomicU64::new(0);

/// Answer each byte of `ASK` with the word at `PAGE_READ`; exit at its end
extern "C" fn page_reader(cpu: u64) -> ! {
    pin(cpu);
    let mut c = [0u8; 1];
    while sys_read(ASK.load(Ordering::Relaxed), &mut c) == 1 {
        let v = load(PAGE_READ.load(Ordering::Relaxed));
        sys_write(ANSWER.load(Ordering::Relaxed), &v.to_ne_bytes());
    }
    sys_exit(0)
}

/// A process that keeps a CPU busy until this is dropped
struct Rival(i64);

impl Rival {
    fn start(cpu: u64) -> Option<Self> {
        let pid = sys_fork();
        if pid == 0 {
            pin(cpu);
            loop {
                sys_sched_yield();
            }
        }
        (pid > 0).then_some(Self(pid))
    }
}

impl Drop for Rival {
    fn drop(&mut self) {
        sys_kill(self.0, SIGKILL);
        sys_wait4(self.0, None, 0, None);
    }
}

/// Run `f`, a case of `replaced_while_away`, if there are two CPUs
fn replaced(name: &[u8], f: fn() -> i64) {
    let all = cpus();
    if all.isolate_lowest_one() == all.isolate_highest_one() {
        return skip(name, b"needs two CPUs");
    }
    expect(name, f, 0);
}

/// A page that a thread on another CPU read gets another frame while that
/// thread sleeps, and its CPU idles or runs another process (`busy`): a
/// flush need not reach the CPU then, but the thread must see the new one
/// when it runs again
fn replaced_while_away(busy: bool) -> i64 {
    static READER: Thread = Thread::new();
    let all = cpus();
    let (here, there) = (all.isolate_lowest_one(), all.isolate_highest_one());
    pin(here);
    let rival = if busy { Rival::start(there) } else { None };
    if busy && rival.is_none() {
        return 102;
    }
    let mut vm = Space::new();
    let p = map(&mut vm, 2 * PAGE, RW);
    let (mut ask, mut answer) = ([0i32; 2], [0i32; 2]);
    sys_pipe2(&mut ask, 0);
    sys_pipe2(&mut answer, 0);
    PAGE_READ.store(p, Ordering::Relaxed);
    ASK.store(ask[0] as u64, Ordering::Relaxed);
    ANSWER.store(answer[1] as u64, Ordering::Relaxed);
    if READER.start(page_reader, there) <= 0 {
        return 103;
    }
    let read_there = || {
        let mut v = [0u8; 8];
        sys_write(ask[1] as u64, b"?");
        sys_read(answer[0] as u64, &mut v);
        u64::from_ne_bytes(v)
    };
    let mut stale = 0;
    for i in 1..=100 {
        put(&vm, p, 2 * i);
        stale += i64::from(read_there() != 2 * i);
        // Time to fall asleep, but not for the CPU to sleep so deep that it
        // loses its TLB
        yield_for_us(i);
        // The frame goes to the second page, and the first gets another
        vm.madvise(p + PAGE, PAGE, MADV_DONTNEED);
        vm.madvise(p, PAGE, MADV_DONTNEED);
        put(&vm, p + PAGE, 0);
        put(&vm, p, 2 * i + 1);
        stale += i64::from(read_there() != 2 * i + 1);
    }
    // The reader ends
    sys_close(ask[1] as u64);
    stale.min(100)
}

fn copy_code(vm: &Space, a: u64) {
    for (i, b) in CODE.iter().enumerate() {
        vm.put::<u8>(a + i as u64, *b);
    }
}

/// Code written to a fresh page, then mprotect'ed executable: the
/// kernel syncs the instruction caches when the page becomes executable
fn exec_mprotect() -> i64 {
    let mut vm = Space::new();
    let a = map(&mut vm, PAGE, RW);
    copy_code(&vm, a);
    if vm.mprotect(a, PAGE, PROT_READ | PROT_EXEC) != 0 {
        return 103;
    }
    // SAFETY: the code written there
    unsafe { call(a) }
}

const FILE: &CStr = c"/tlb_code";

/// Code in a file, mapped private and executable: the fault copies it
/// into the page and must sync the instruction caches
fn exec_file() -> i64 {
    let mut vm = Space::new();
    let Some(fd) = code_file() else {
        return 104;
    };
    let p = vm.mmap(0, PAGE, PROT_READ | PROT_EXEC, MAP_PRIVATE, fd as i32, 0);
    sys_close(fd);
    sys_unlink(FILE);
    if p < 0 {
        return 105;
    }
    // SAFETY: the code written there
    unsafe { call(p as u64) }
}

/// The code file (one page)
fn code_file() -> Option<u64> {
    let fd = sys_open(FILE, O_RDWR | O_CREAT | O_TRUNC, 0o755);
    if fd < 0 {
        return None;
    }
    let mut page = [0u8; PAGE as usize];
    page[..CODE.len()].copy_from_slice(&CODE);
    (sys_write(fd as u64, &page[..PAGE as usize]) == PAGE as i64).then_some(fd as u64)
}

/// A private writable executable file mapping, copied on write after
/// fork: the copy the child runs was made by the kernel
fn exec_cow() -> i64 {
    let mut vm = Space::new();
    let Some(fd) = code_file() else {
        return 106;
    };
    let p = vm.mmap(0, PAGE, RW | PROT_EXEC, MAP_PRIVATE, fd as i32, 0);
    sys_close(fd);
    sys_unlink(FILE);
    if p < 0 {
        return 107;
    }
    let a = p as u64;
    // SAFETY: the code written there
    if unsafe { call(a) } != 42 {
        return 108;
    }
    let pid = sys_fork();
    if pid == 0 {
        // Break the copy-on-write share (past the code), then run it
        put(&vm, a + 64, 1);
        // SAFETY: the code written there
        sys_exit(unsafe { call(a) } as u64);
    }
    let mut st = 0i32;
    sys_wait4(pid, Some(&mut st), 0, None);
    if st & 0x7f != 0 {
        return 109;
    }
    i64::from((st >> 8) & 0xff)
}

/// Run code, unmap it, run it again: SIGSEGV
fn exec_munmap() -> i64 {
    let mut vm = Space::new();
    let a = map(&mut vm, PAGE, RW);
    copy_code(&vm, a);
    vm.mprotect(a, PAGE, PROT_READ | PROT_EXEC);
    // SAFETY: the code written there
    if unsafe { call(a) } != 42 {
        return 110;
    }
    vm.munmap(a, PAGE);
    // SAFETY: nothing is mapped there: the call faults
    unsafe { call(a) }
}

/// `return v` at `a`
#[cfg(target_arch = "x86_64")]
fn put_ret(vm: &Space, a: u64, v: u8) {
    let code = [0xb8, v, 0, 0, 0, 0xc3];
    for (i, b) in code.iter().enumerate() {
        vm.put::<u8>(a + i as u64, *b);
    }
}

/// `return v` at `a` (movz w0, #v; ret)
#[cfg(target_arch = "aarch64")]
fn put_ret(vm: &Space, a: u64, v: u8) {
    let movz = 0x5280_0000u32 | (u32::from(v) << 5);
    for (i, w) in [movz, 0xd65f_03c0].iter().enumerate() {
        vm.put::<u32>(a + 4 * i as u64, *w);
    }
    clear_cache(a, 8);
}

/// Make code this process wrote visible to instruction fetch, as a JIT
/// must (__clear_cache): Linux only syncs pages the kernel fills, so on
/// real hardware a user rewrite of code needs this on both kernels
#[cfg(target_arch = "aarch64")]
fn clear_cache(a: u64, len: u64) {
    let ctr: u64;
    // SAFETY: reads a register
    unsafe { core::arch::asm!("mrs {}, ctr_el0", out(reg) ctr, options(nomem, nostack)) };
    let (dline, iline) = (4u64 << ((ctr >> 16) & 0xf), 4u64 << (ctr & 0xf));
    for va in ((a & !(dline - 1))..a + len).step_by(dline as usize) {
        // SAFETY: cache maintenance of mapped memory changes no byte
        unsafe { core::arch::asm!("dc cvau, {}", in(reg) va, options(nostack)) };
    }
    // SAFETY: a barrier
    unsafe { core::arch::asm!("dsb ish", options(nostack)) };
    for va in ((a & !(iline - 1))..a + len).step_by(iline as usize) {
        // SAFETY: as above
        unsafe { core::arch::asm!("ic ivau, {}", in(reg) va, options(nostack)) };
    }
    // SAFETY: a barrier
    unsafe { core::arch::asm!("dsb ish", "isb", options(nostack)) };
}

/// DC ZVA from EL0 zeroes one block (glibc memset uses it; Linux sets
/// SCTLR_EL1.DZE): 0 if it did, or if DCZID_EL0 forbids it
#[cfg(target_arch = "aarch64")]
fn dc_zva() -> i64 {
    let mut vm = Space::new();
    let id: u64;
    // SAFETY: reads a register
    unsafe { core::arch::asm!("mrs {}, dczid_el0", out(reg) id, options(nomem, nostack)) };
    if id & 0x10 != 0 {
        return 0;
    }
    let bs = 4u64 << (id & 0xf);
    let a = map(&mut vm, 4096, RW);
    for off in (0..4096).step_by(8) {
        put(&vm, a + off, u64::MAX);
    }
    // SAFETY: zeroes a block of at most the page `vm` mapped
    unsafe { core::arch::asm!("dc zva, {}", in(reg) a, options(nostack)) };
    let zeroed = (0..bs).step_by(8).all(|off| get(&vm, a + off) == 0);
    if zeroed && get(&vm, a + bs) == u64::MAX {
        0
    } else {
        1
    }
}

/// Code written at the start, middle and end of a 2MB-aligned region
/// (a 2MB page on hk with MADV_HUGEPAGE) while it is not executable,
/// then mprotect'ed executable and run; rewritten with other values
/// (writable again), made executable again, run again: every function
/// returns what it was last written to return (protection changes and
/// TLB flushes cover all 2MB; user writes are synced by `clear_cache`)
fn exec_huge_rewrite() -> i64 {
    let mut vm = Space::new();
    const HUGE: u64 = 2 << 20;
    const MADV_HUGEPAGE: i32 = 14;
    let raw = map(&mut vm, 2 * HUGE, RW);
    let a = (raw + HUGE - 1) & !(HUGE - 1);
    vm.madvise(a, HUGE, MADV_HUGEPAGE);
    let offs = [0, HUGE / 2 + 0x340, HUGE - 16];
    for round in 0..2u8 {
        if vm.mprotect(a, HUGE, RW) != 0 {
            return 111;
        }
        for (i, &o) in offs.iter().enumerate() {
            put_ret(&vm, a + o, 10 * (round + 1) + i as u8);
        }
        if vm.mprotect(a, HUGE, PROT_READ | PROT_EXEC) != 0 {
            return 112;
        }
        for (i, &o) in offs.iter().enumerate() {
            // SAFETY: the code written there
            if unsafe { call(a + o) } != i64::from(10 * (round + 1) + i as u8) {
                return 113 + i64::from(round);
            }
        }
    }
    0
}
