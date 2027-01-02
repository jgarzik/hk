//! Address-space concurrency and interrupts during syscalls (P3: the
//! mmap_lock, page-table locks, IRQs-on syscalls): threads faulting
//! while another changes protections, a shootdown while a thread
//! blocks in read(), timer ticks counted through a long syscall, SIGKILL
//! of threads hammering the mmap_lock, remote writes racing
//! MADV_DONTNEED on a private file mapping, and user registers kept
//! across syscalls, signals and context switches. Each passes on Linux
//! too.

use core::ffi::CStr;
use core::sync::atomic::{AtomicU64, Ordering};
use hk_syscall::SigAction;

use crate::harness::verdict;
use crate::helpers::sleep_ms;
use crate::thread::Slot;
use crate::thread::Thread;
use hk_syscall::Space;
use hk_syscall::load;
use hk_syscall::{
    CLOCK_MONOTONIC, IoIn, MADV_DONTNEED, MAP_ANONYMOUS, MAP_PRIVATE, O_CREAT, O_RDONLY, O_RDWR,
    O_TRUNC, PROT_EXEC, PROT_READ, PROT_WRITE, Remote, SA_RESTART, Timespec, sys_clock_gettime,
    sys_close, sys_exit, sys_fork, sys_getpid, sys_kill, sys_open, sys_pipe2, sys_pread64,
    sys_process_vm_writev, sys_pwrite64, sys_read, sys_rt_sigaction, sys_sched_yield, sys_tgkill,
    sys_times, sys_unlink, sys_wait4, sys_write,
};

use crate::helpers::PAGE;
const RW: u32 = PROT_READ | PROT_WRITE;
const SIGKILL: u32 = 9;
const SIGSEGV: i32 = 11;
const SIGUSR1: u32 = 10;
const WNOHANG: i32 = 1;
const SIG_UNBLOCK: i32 = 1;

pub fn run_tests() {
    test_ticks_long_syscall();
    test_fault_storm();
    test_shootdown_blocked_reader();
    test_kill_mmap_storm();
    test_proc_pid_mem();
    test_remote_cow_race();
    test_regs_survive();
    test_thp_zap_split();
}

fn map(vm: &mut Space, len: u64, prot: u32) -> u64 {
    let p = vm.mmap(0, len, prot, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if p < 0 { 0 } else { p as u64 }
}

fn get(vm: &Space, a: u64) -> u64 {
    vm.get::<u64>(a)
}

fn put(vm: &Space, a: u64, v: u64) {
    vm.put::<u64>(a, v)
}

/// Add `n` to an error/event counter shared by threads (load + store:
/// RMW atomics on aarch64 need libc's getauxval on Linux; a racing
/// bump may be lost, but the count never returns to zero)
fn bump(c: &AtomicU64, n: u64) {
    c.store(c.load(Ordering::Relaxed) + n, Ordering::Relaxed);
}

fn mono_ms() -> i64 {
    let mut ts = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    sys_clock_gettime(CLOCK_MONOTONIC, &mut ts);
    ts.tv_sec * 1000 + ts.tv_nsec / 1_000_000
}

const THREADS: usize = 4;
static WORKERS: [Thread; THREADS] = [const { Thread::new() }; THREADS];

/// Start `f(arg)` on stack `i`; the tid, or -errno
fn start(i: usize, f: extern "C" fn(u64) -> !, arg: u64) -> i64 {
    WORKERS[i].start(f, arg)
}

fn wait_thread(i: usize) -> bool {
    WORKERS[i].join()
}

/// Timer ticks keep coming while a syscall runs long without sleeping
/// (it reads /dev/zero into a large buffer): the tick count (times())
/// follows CLOCK_MONOTONIC. With interrupts off in syscalls the ticks
/// that fell inside one would be lost.
fn test_ticks_long_syscall() {
    let mut vm = Space::new();
    const LEN: u64 = 32 << 20;
    let buf = map(&mut vm, LEN, RW);
    let fd = sys_open(c"/dev/zero", O_RDONLY, 0);
    if buf == 0 || fd < 0 {
        verdict(b"IRQ_TICKS_LONG_SYSCALL", false, fd);
        return;
    }
    for i in (0..LEN).step_by(PAGE as usize) {
        put(&vm, buf + i, 1);
    }
    let t0 = sys_times(None);
    let m0 = mono_ms();
    let mut n = 0;
    while n < 4 || mono_ms() - m0 < 200 {
        sys_read(fd as u64, vm.span(buf, LEN as usize));
        n += 1;
        if n > 1000 {
            break;
        }
    }
    let ticks_ms = (sys_times(None) - t0) * 10;
    let mono = mono_ms() - m0;
    sys_close(fd as u64);
    vm.munmap(buf, LEN);
    // Each end may be a tick (10 ms) off, and an emulator's timer may
    // drift from its TSC; lost ticks would leave about one per syscall
    let ok = ticks_ms * 2 + 30 >= mono;
    verdict(b"IRQ_TICKS_LONG_SYSCALL", ok, ticks_ms - mono);
}

// ---------------------------------------------------------------------
// Fault storm with concurrent mprotect
// ---------------------------------------------------------------------

const STORM_PAGES: u64 = 64;
const FAULTERS: u64 = 3;
/// The mapping the threads of a test share, and its address
struct Shared {
    vm: Space,
    base: u64,
}

static STORM: Slot<Shared> = Slot::new();
static STORM_STOP: AtomicU64 = AtomicU64::new(0);
static STORM_BAD: AtomicU64 = AtomicU64::new(0);

/// Faulter `idx`: write, check, drop (MADV_DONTNEED) and refault its
/// pages (every FAULTERS-th one) round after round
extern "C" fn faulter(idx: u64) -> ! {
    let Shared { vm, base } = STORM.get();
    for round in 1..=150u64 {
        let mut pg = idx;
        while pg < STORM_PAGES {
            let a = base + pg * PAGE + idx * 8;
            put(vm, a, round << 8 | idx);
            if get(vm, a) != round << 8 | idx {
                bump(&STORM_BAD, 1);
            }
            if round % 3 == 0 {
                vm.madvise(base + pg * PAGE, PAGE, MADV_DONTNEED);
                if get(vm, a) != 0 {
                    bump(&STORM_BAD, 1);
                }
            }
            pg += FAULTERS;
        }
        sys_sched_yield();
    }
    sys_exit(0)
}

/// Toggle the protection of sliding sub-ranges between RW and RWX:
/// VMAs split and merge, PTEs change, while the faulters run
extern "C" fn protector(_: u64) -> ! {
    let Shared { vm, base } = STORM.get();
    let mut i = 0u64;
    while STORM_STOP.load(Ordering::Relaxed) == 0 {
        let start = (i * 7) % (STORM_PAGES - 8);
        let len = 1 + (i % 8);
        let prot = if i.is_multiple_of(2) {
            RW | PROT_EXEC
        } else {
            RW
        };
        if vm.mprotect(base + start * PAGE, len * PAGE, prot) != 0 {
            bump(&STORM_BAD, 1000);
        }
        i += 1;
        sys_sched_yield();
    }
    vm.mprotect(*base, STORM_PAGES * PAGE, RW);
    sys_exit(0)
}

/// Three threads fault, drop and refault pages while a fourth changes
/// protections over them (no permission is ever taken away): every
/// value written reads back, every dropped page reads zero
fn test_fault_storm() {
    let mut vm = Space::new();
    let base = map(&mut vm, STORM_PAGES * PAGE, RW);
    STORM.set(Shared { vm, base });
    STORM_STOP.store(0, Ordering::Relaxed);
    STORM_BAD.store(0, Ordering::Relaxed);
    let mut ok = base != 0 && start(3, protector, 0) > 0;
    for i in 0..FAULTERS as usize {
        ok &= start(i, faulter, i as u64) > 0;
    }
    for i in 0..FAULTERS as usize {
        ok &= wait_thread(i);
    }
    STORM_STOP.store(1, Ordering::Relaxed);
    ok &= wait_thread(3);
    let bad = STORM_BAD.load(Ordering::Relaxed);
    // Unmapped only once every thread is done with it (one still running
    // would fault on the hole and kill the group)
    if ok {
        // SAFETY: the threads are over
        drop(unsafe { STORM.take() });
    }
    verdict(b"MM_FAULT_STORM", ok && bad == 0, bad as i64);
}

// ---------------------------------------------------------------------
// Shootdown while a thread blocks in read()
// ---------------------------------------------------------------------

static PIPE_RD: AtomicU64 = AtomicU64::new(0);

extern "C" fn blocked_reader(_: u64) -> ! {
    let mut c = [0u8; 1];
    sys_read(PIPE_RD.load(Ordering::Relaxed), &mut c);
    sys_exit(0)
}

/// A thread of the process blocks in read() on a pipe while another
/// unmaps a page it used: the unmap (and its TLB shootdown) completes
/// and the next access faults (SIGSEGV)
fn test_shootdown_blocked_reader() {
    let mut vm = Space::new();
    let mut p = [0i32; 2];
    sys_pipe2(&mut p, 0);
    let pid = sys_fork();
    if pid == 0 {
        sys_close(p[1] as u64);
        PIPE_RD.store(p[0] as u64, Ordering::Relaxed);
        let a = map(&mut vm, 4 * PAGE, RW);
        for i in 0..4 {
            put(&vm, a + i * PAGE, i);
        }
        if start(0, blocked_reader, 0) <= 0 {
            sys_exit(1);
        }
        for _ in 0..20 {
            sys_sched_yield();
        }
        vm.munmap(a, 4 * PAGE);
        load(a + PAGE); // SIGSEGV
        sys_exit(2);
    }
    sys_close(p[0] as u64);
    let mut st = 0i32;
    sys_wait4(pid, Some(&mut st), 0, None);
    // The reader died with the process (SIGSEGV kills the group)
    sys_close(p[1] as u64);
    verdict(
        b"TLB_SHOOTDOWN_BLOCKED_READER",
        st & 0x7f == SIGSEGV,
        i64::from(st),
    );
}

// ---------------------------------------------------------------------
// SIGKILL while threads hammer the mmap_lock
// ---------------------------------------------------------------------

static CHURN: Slot<Shared> = Slot::new();

/// mmap, touch and munmap 4MB regions forever (the mmap_lock taken for
/// writing again and again, held across each zap)
extern "C" fn map_churn(_: u64) -> ! {
    let mut vm = Space::new();
    loop {
        let len = 4 << 20;
        let a = map(&mut vm, len, RW);
        if a != 0 {
            let mut i = 0;
            while i < len {
                put(&vm, a + i, i);
                i += PAGE;
            }
            vm.munmap(a, len);
        }
        // hk does not preempt user mode: let the killer run
        sys_sched_yield();
    }
}

/// Fault pages of a region in and drop them forever (read holds)
extern "C" fn fault_churn(_: u64) -> ! {
    let Shared { vm, base } = CHURN.get();
    let mut i = 0u64;
    loop {
        put(vm, base + (i % 256) * PAGE, i);
        if i.is_multiple_of(64) {
            vm.madvise(*base, 256 * PAGE, MADV_DONTNEED);
            sys_sched_yield();
        }
        i += 1;
    }
}

/// SIGKILL reaches a process whose threads wait for its mmap_lock (as
/// readers and writers): it dies promptly
fn test_kill_mmap_storm() {
    let mut vm = Space::new();
    let mut p = [0i32; 2];
    sys_pipe2(&mut p, 0);
    let pid = sys_fork();
    if pid == 0 {
        let base = map(&mut vm, 256 * PAGE, RW);
        CHURN.set(Shared { vm, base });
        let tids = [
            start(0, map_churn, 0),
            start(1, map_churn, 0),
            start(2, fault_churn, 0),
        ];
        sys_write(p[1] as u64, &tids);
        fault_churn(0);
    }
    let mut tids = [0i64; 3];
    sys_read(p[0] as u64, &mut tids);
    let started = tids.iter().all(|&t| t > 0);
    sys_close(p[0] as u64);
    sys_close(p[1] as u64);
    sleep_ms(100);
    // Every thread dies (Linux zap_other_threads), wait4 only reaps the
    // process once all are gone
    sys_kill(pid, SIGKILL);
    let t0 = mono_ms();
    let mut st = 0i32;
    let mut r = 0;
    // Under TCG, 4 threads churning 4 MiB mmap/munmap + fault storms can take
    // slightly over 5 s for zap_other_threads + exit_mmap teardown.
    while mono_ms() - t0 < 15_000 {
        r = sys_wait4(pid, Some(&mut st), WNOHANG, None);
        if r != 0 {
            break;
        }
        sleep_ms(10);
    }
    if r == 0 {
        // Still alive: reap it anyway so the suite goes on
        sys_wait4(pid, Some(&mut st), 0, None);
    }
    verdict(
        b"MMLOCK_KILL",
        started && r == pid && st & 0x7f == SIGKILL as i32,
        i64::from(st),
    );
}

// ---------------------------------------------------------------------
// Remote writes racing MADV_DONTNEED on a private file mapping
// ---------------------------------------------------------------------

const COW_FILE: &CStr = c"/tmp/mmlock_cow";
static COW: Slot<Shared> = Slot::new();
static COW_STOP: AtomicU64 = AtomicU64::new(0);

/// Drop the private copy again and again: the next access maps the
/// file data afresh
extern "C" fn cow_dropper(_: u64) -> ! {
    let Shared { vm, base } = COW.get();
    while COW_STOP.load(Ordering::Relaxed) == 0 {
        vm.madvise(*base, PAGE, MADV_DONTNEED);
        sys_sched_yield();
    }
    sys_exit(0)
}

/// `/proc/self/mem` read/write: `pread64`/`pwrite64` on RW and RO private
/// mappings (`FOLL_FORCE`), and `-EIO` on unmapped addresses.
fn test_proc_pid_mem() {
    const EIO: i64 = -5;
    let fd = sys_open(c"/proc/self/mem", O_RDWR, 0);
    if fd < 0 {
        verdict(b"PROC_PID_MEM", false, fd);
        return;
    }
    let mut vm = Space::new();
    let rw = vm.mmap(0, PAGE, RW, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    let ro = vm.mmap(0, PAGE, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if rw < 0 || ro < 0 {
        sys_close(fd as u64);
        verdict(b"PROC_PID_MEM", false, -100);
        return;
    }
    let rw = rw as u64;
    let ro = ro as u64;
    vm.put::<u64>(rw, 0x1122_3344_5566_7788);

    let mut back = [0u8; 8];
    let r1 = sys_pread64(fd as i32, &mut back, rw as i64);
    let ok_read = r1 == 8 && u64::from_le_bytes(back) == 0x1122_3344_5566_7788;

    let pat = 0xdead_beef_cafe_babeu64.to_le_bytes();
    let w1 = sys_pwrite64(fd as i32, &pat, rw as i64);
    let ok_write = w1 == 8 && vm.get::<u64>(rw) == 0xdead_beef_cafe_babe;

    // Forced write into a PROT_READ private anonymous mapping (FOLL_FORCE)
    let pat2 = 0x0123_4567_89ab_cdefu64.to_le_bytes();
    let w2 = sys_pwrite64(fd as i32, &pat2, ro as i64);
    let ok_ro = w2 == 8 && vm.get::<u64>(ro) == 0x0123_4567_89ab_cdef;

    // Unmapped address returns -EIO (Linux mem_rw)
    let r_unmapped = sys_pread64(fd as i32, &mut back, 0x1000);
    let ok_eio = r_unmapped == EIO;

    sys_close(fd as u64);
    let step = if !ok_read {
        1
    } else if !ok_write {
        2
    } else if !ok_ro {
        3
    } else if !ok_eio {
        4
    } else {
        0
    };
    verdict(b"PROC_PID_MEM", step == 0, step);
}

/// A file the process may only read, mapped private and writable:
/// remote writes (process_vm_writev to itself, and pwrite to
/// /proc/self/mem) racing MADV_DONTNEED of the page must only ever
/// reach a private copy (CVE-2016-5195): the file stays unchanged
fn test_remote_cow_race() {
    let fd = sys_open(COW_FILE, O_CREAT | O_RDWR | O_TRUNC, 0o644);
    if fd < 0 {
        verdict(b"MM_REMOTE_COW_RACE", false, fd);
        return;
    }
    let data = [b'A'; PAGE as usize];
    sys_write(fd as u64, &data[..PAGE as usize]);
    sys_close(fd as u64);
    let pid = sys_fork();
    if pid == 0 {
        sys_exit(cow_race_child());
    }
    let mut st = 0i32;
    sys_wait4(pid, Some(&mut st), 0, None);
    let mut back = [0u8; PAGE as usize];
    let fd = sys_open(COW_FILE, O_RDONLY, 0);
    let n = sys_pread64(fd as i32, &mut back[..PAGE as usize], 0);
    sys_close(fd as u64);
    sys_unlink(COW_FILE);
    let same = n == PAGE as i64 && back.iter().all(|&c| c == b'A');
    verdict(b"MM_REMOTE_COW_RACE", st == 0 && same, i64::from(st >> 8));
}

fn cow_race_child() -> u64 {
    let mut vm = Space::new();
    let fd = sys_open(COW_FILE, O_RDONLY, 0);
    if fd < 0 {
        return 1;
    }
    let a = vm.mmap(0, PAGE, RW, MAP_PRIVATE, fd as i32, 0);
    if a < 0 {
        return 2;
    }
    let a = a as u64;
    COW.set(Shared { vm, base: a });
    COW_STOP.store(0, Ordering::Relaxed);
    if start(0, cow_dropper, 0) <= 0 {
        return 3;
    }
    let me = sys_getpid() as i32;
    let mem = sys_open(c"/proc/self/mem", O_RDWR, 0);
    if mem < 0 {
        COW_STOP.store(1, Ordering::Relaxed);
        let _ = wait_thread(0);
        return 5;
    }
    let b = [b'B'; 8];
    for i in 0..2000u64 {
        let off = (i * 8) % PAGE;
        let local = [IoIn::new(&b)];
        let remote = [Remote {
            addr: a + off,
            len: 8,
        }];
        // SAFETY: the mapping at `a`, with no reference to it
        unsafe { sys_process_vm_writev(me, &local, &remote, 0) };
        sys_pwrite64(mem as i32, &b, (a + off) as i64);
        if i % 8 == 0 {
            sys_sched_yield();
        }
    }
    sys_close(mem as u64);
    COW_STOP.store(1, Ordering::Relaxed);
    if !wait_thread(0) {
        return 4;
    }
    0
}

// ---------------------------------------------------------------------
// User registers survive syscalls, signals and switches
// ---------------------------------------------------------------------

static REG_BAD: AtomicU64 = AtomicU64::new(0);
static REG_TIDS: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];
static REG_READY: AtomicU64 = AtomicU64::new(0);
static REG_STOP: AtomicU64 = AtomicU64::new(0);
static SIGNALS: AtomicU64 = AtomicU64::new(0);

extern "C" fn count_signal(_: i32) {
    bump(&SIGNALS, 1);
}

/// Fill the registers the syscall ABI keeps (all but the return value
/// and, on x86, RCX/R11) with a pattern from `pat`, make `n`
/// sched_yield calls, then check them and the stack pointer: 0 if all
/// survived
#[cfg(target_arch = "x86_64")]
fn regs_loop(pat: u64, n: u64) -> u64 {
    let r: u64;
    // SAFETY: pops what it pushes, and puts back or names every register
    // it changes
    unsafe {
        core::arch::asm!(
            "push rbx",
            "push rbp",
            // [rsp + 16] pattern, [rsp + 8] the stack pointer then,
            // [rsp] the loop count
            "push {p}",
            "push rsp",
            "push {n}",
            "mov rbx, {p}",
            "lea rbp, [rbx + 1]",
            "lea r12, [rbx + 2]",
            "lea r13, [rbx + 3]",
            "lea r14, [rbx + 4]",
            "lea r15, [rbx + 5]",
            "lea rdi, [rbx + 6]",
            "lea rsi, [rbx + 7]",
            "lea r8, [rbx + 8]",
            "lea r9, [rbx + 9]",
            "lea r10, [rbx + 10]",
            "lea rdx, [rbx + 11]",
            "2:",
            "mov eax, 24", // sched_yield
            "syscall",
            "dec qword ptr [rsp]",
            "jnz 2b",
            "mov eax, 1",
            "lea rcx, [rsp + 16]",
            "cmp rcx, [rsp + 8]",
            "jne 3f",
            "cmp rbx, [rsp + 16]",
            "jne 3f",
            "lea rcx, [rbx + 1]",
            "cmp rcx, rbp",
            "jne 3f",
            "lea rcx, [rbx + 2]",
            "cmp rcx, r12",
            "jne 3f",
            "lea rcx, [rbx + 3]",
            "cmp rcx, r13",
            "jne 3f",
            "lea rcx, [rbx + 4]",
            "cmp rcx, r14",
            "jne 3f",
            "lea rcx, [rbx + 5]",
            "cmp rcx, r15",
            "jne 3f",
            "lea rcx, [rbx + 6]",
            "cmp rcx, rdi",
            "jne 3f",
            "lea rcx, [rbx + 7]",
            "cmp rcx, rsi",
            "jne 3f",
            "lea rcx, [rbx + 8]",
            "cmp rcx, r8",
            "jne 3f",
            "lea rcx, [rbx + 9]",
            "cmp rcx, r9",
            "jne 3f",
            "lea rcx, [rbx + 10]",
            "cmp rcx, r10",
            "jne 3f",
            "lea rcx, [rbx + 11]",
            "cmp rcx, rdx",
            "jne 3f",
            "xor eax, eax",
            "3:",
            "add rsp, 24",
            "pop rbp",
            "pop rbx",
            p = in(reg) pat,
            n = in(reg) n,
            lateout("rax") r,
            lateout("rcx") _,
            lateout("rdx") _,
            lateout("rdi") _,
            lateout("rsi") _,
            lateout("r8") _,
            lateout("r9") _,
            lateout("r10") _,
            lateout("r11") _,
            lateout("r12") _,
            lateout("r13") _,
            lateout("r14") _,
            lateout("r15") _,
        );
    }
    r
}

#[cfg(target_arch = "aarch64")]
fn regs_loop(pat: u64, n: u64) -> u64 {
    let r: u64;
    // SAFETY: works in its own stack frame, which it frees, and puts back
    // or names every register it changes
    unsafe {
        core::arch::asm!(
            // [sp, #88] loop count, #96 pattern, #104 the stack pointer
            "sub sp, sp, #112",
            "str {n}, [sp, #88]",
            "str {p}, [sp, #96]",
            "stp x19, x20, [sp, #0]",
            "stp x21, x22, [sp, #16]",
            "stp x23, x24, [sp, #32]",
            "stp x25, x26, [sp, #48]",
            "stp x27, x28, [sp, #64]",
            "str x29, [sp, #80]",
            "mov x19, {p}",
            "mov x9, sp",
            "str x9, [sp, #104]",
            "add x20, x19, #1",
            "add x21, x19, #2",
            "add x22, x19, #3",
            "add x23, x19, #4",
            "add x24, x19, #5",
            "add x25, x19, #6",
            "add x26, x19, #7",
            "add x27, x19, #8",
            "add x28, x19, #9",
            "add x29, x19, #10",
            "add x1, x19, #11",
            "add x2, x19, #12",
            "add x3, x19, #13",
            "add x4, x19, #14",
            "add x5, x19, #15",
            "add x6, x19, #16",
            "add x7, x19, #17",
            "2:",
            "mov x8, #124", // sched_yield
            "svc 0",
            "ldr x9, [sp, #88]",
            "subs x9, x9, #1",
            "str x9, [sp, #88]",
            "b.ne 2b",
            "mov x0, #1",
            "mov x9, sp",
            "ldr x10, [sp, #104]",
            "cmp x9, x10",
            "b.ne 3f",
            "ldr x10, [sp, #96]",
            "cmp x10, x19",
            "b.ne 3f",
            "add x10, x19, #1",
            "cmp x10, x20",
            "b.ne 3f",
            "add x10, x19, #2",
            "cmp x10, x21",
            "b.ne 3f",
            "add x10, x19, #3",
            "cmp x10, x22",
            "b.ne 3f",
            "add x10, x19, #4",
            "cmp x10, x23",
            "b.ne 3f",
            "add x10, x19, #5",
            "cmp x10, x24",
            "b.ne 3f",
            "add x10, x19, #6",
            "cmp x10, x25",
            "b.ne 3f",
            "add x10, x19, #7",
            "cmp x10, x26",
            "b.ne 3f",
            "add x10, x19, #8",
            "cmp x10, x27",
            "b.ne 3f",
            "add x10, x19, #9",
            "cmp x10, x28",
            "b.ne 3f",
            "add x10, x19, #10",
            "cmp x10, x29",
            "b.ne 3f",
            "add x10, x19, #11",
            "cmp x10, x1",
            "b.ne 3f",
            "add x10, x19, #12",
            "cmp x10, x2",
            "b.ne 3f",
            "add x10, x19, #13",
            "cmp x10, x3",
            "b.ne 3f",
            "add x10, x19, #14",
            "cmp x10, x4",
            "b.ne 3f",
            "add x10, x19, #15",
            "cmp x10, x5",
            "b.ne 3f",
            "add x10, x19, #16",
            "cmp x10, x6",
            "b.ne 3f",
            "add x10, x19, #17",
            "cmp x10, x7",
            "b.ne 3f",
            "mov x0, #0",
            "3:",
            "ldp x19, x20, [sp, #0]",
            "ldp x21, x22, [sp, #16]",
            "ldp x23, x24, [sp, #32]",
            "ldp x25, x26, [sp, #48]",
            "ldp x27, x28, [sp, #64]",
            "ldr x29, [sp, #80]",
            "add sp, sp, #112",
            p = in(reg) pat,
            n = in(reg) n,
            lateout("x0") r,
            lateout("x1") _,
            lateout("x2") _,
            lateout("x3") _,
            lateout("x4") _,
            lateout("x5") _,
            lateout("x6") _,
            lateout("x7") _,
            lateout("x8") _,
            lateout("x9") _,
            lateout("x10") _,
        );
    }
    r
}

/// A pattern thread: rounds of `regs_loop`
extern "C" fn reg_worker(idx: u64) -> ! {
    // The boot tester may run with SIGUSR1 blocked
    let set = 1u64 << (SIGUSR1 - 1);
    hk_syscall::sys_rt_sigprocmask(SIG_UNBLOCK, Some(&set), None);
    REG_TIDS[idx as usize].store(hk_syscall::sys_gettid() as u64, Ordering::Release);
    // Wait until the disturber thread has actually entered its loop so fast
    // sched_yield() loops on another CPU cannot finish before any signal fires.
    let start_ms = mono_ms();
    while REG_READY.load(Ordering::Acquire) == 0 && mono_ms() - start_ms < 5000 {
        sleep_ms(1);
    }
    let pat = 0x5a5a_0000_0000_0000 | (idx + 1) << 32;
    // At least 40 rounds, and on until signals have arrived (wall-clock bound
    // so TCG scheduling jitter cannot exhaust a pure round counter early)
    let t0 = mono_ms();
    let mut round = 0u64;
    while round < 40 || (SIGNALS.load(Ordering::Relaxed) < 4 && mono_ms() - t0 < 5000) {
        if regs_loop(pat | (round & 0xff) << 8, 50) != 0 {
            bump(&REG_BAD, 1);
        }
        round += 1;
        if round >= 40 && SIGNALS.load(Ordering::Relaxed) < 4 && round.is_multiple_of(64) {
            sleep_ms(1);
        }
    }
    sys_exit(0)
}

/// Signal the pattern threads and unmap touched memory (TLB
/// shootdowns) until stopped
extern "C" fn reg_disturber(_: u64) -> ! {
    let mut vm = Space::new();
    let pid = sys_getpid();
    REG_READY.store(1, Ordering::Release);
    while REG_STOP.load(Ordering::Relaxed) == 0 {
        for t in &REG_TIDS {
            let tid = t.load(Ordering::Acquire);
            if tid != 0 {
                sys_tgkill(pid, tid as i64, SIGUSR1);
            }
        }
        let a = map(&mut vm, 8 * PAGE, RW);
        if a != 0 {
            for i in 0..8 {
                put(&vm, a + i * PAGE, i);
            }
            vm.munmap(a, 8 * PAGE);
        }
        sys_sched_yield();
    }
    sys_exit(0)
}

/// Two threads keep patterns in every register the syscall ABI
/// preserves (and their stack pointer) through sched_yield loops while
/// a third signals them and unmaps memory: no register changes
fn test_regs_survive() {
    let act = SigAction::new(count_signal, SA_RESTART);
    let mut old = SigAction::DFL;
    sys_rt_sigaction(SIGUSR1, Some(&act), Some(&mut old));
    REG_BAD.store(0, Ordering::Relaxed);
    REG_READY.store(0, Ordering::Relaxed);
    REG_STOP.store(0, Ordering::Relaxed);
    SIGNALS.store(0, Ordering::Relaxed);
    for t in &REG_TIDS {
        t.store(0, Ordering::Relaxed);
    }
    let mut ok = start(2, reg_disturber, 0) > 0;
    ok &= start(0, reg_worker, 0) > 0;
    ok &= start(1, reg_worker, 1) > 0;
    ok &= wait_thread(0) && wait_thread(1);
    REG_STOP.store(1, Ordering::Relaxed);
    ok &= wait_thread(2);
    sys_rt_sigaction(SIGUSR1, Some(&old), None);
    let bad = REG_BAD.load(Ordering::Relaxed);
    let sigs = SIGNALS.load(Ordering::Relaxed);
    verdict(
        b"REGS_SURVIVE_SYSCALLS",
        ok && bad == 0 && sigs > 0,
        (bad * 100 + sigs.min(99)) as i64 * if ok { 1 } else { -1 },
    );
}

// ---------------------------------------------------------------------
// MADV_DONTNEED of a 2MB page racing its split
// ---------------------------------------------------------------------

const MADV_HUGEPAGE: i32 = 14;
const HUGE: u64 = 2 << 20;
static THP: Slot<Shared> = Slot::new();
static THP_GO: AtomicU64 = AtomicU64::new(0);
/// The last round the splitter is done with
static THP_DONE: AtomicU64 = AtomicU64::new(0);
static THP_STOP: AtomicU64 = AtomicU64::new(0);

/// On each go, drop one 4KB page of the 2MB region (a split of its
/// huge page) while the main thread drops the whole region
extern "C" fn thp_splitter(_: u64) -> ! {
    let mut seen = 0;
    while THP_STOP.load(Ordering::Relaxed) == 0 {
        let go = THP_GO.load(Ordering::Acquire);
        if go == seen {
            // hk does not preempt user mode (and keeps a process on one
            // CPU until P7): let the main thread run
            sys_sched_yield();
            continue;
        }
        seen = go;
        let Shared { vm, base } = THP.get();
        vm.madvise(base + (go % 511 + 1) * PAGE, PAGE, MADV_DONTNEED);
        THP_DONE.store(go, Ordering::Release);
    }
    sys_exit(0)
}

/// One round: a 2MB-aligned THP region filled, then dropped whole
/// while the splitter drops one page of it: every page reads zero
/// after (a zap that lost the race to a split must still clear the
/// 4KB entries). The number of nonzero pages.
fn thp_round(round: u64) -> u64 {
    let mut vm = Space::new();
    let raw = map(&mut vm, 2 * HUGE, RW);
    if raw == 0 {
        return 1;
    }
    let base = (raw + HUGE - 1) & !(HUGE - 1);
    vm.madvise(base, HUGE, MADV_HUGEPAGE);
    for i in 0..HUGE / PAGE {
        put(&vm, base + i * PAGE, round | 1);
    }
    let Shared { vm, .. } = THP.set(Shared { vm, base });
    THP_GO.store(round, Ordering::Release);
    vm.madvise(base, HUGE, MADV_DONTNEED);
    let bad = (0..HUGE / PAGE)
        .filter(|i| get(vm, base + i * PAGE) != 0)
        .count() as u64;
    while THP_DONE.load(Ordering::Acquire) != round {
        sys_sched_yield();
    }
    // SAFETY: the splitter is done with this round's mapping
    drop(unsafe { THP.take() });
    bad
}

/// MADV_DONTNEED of a whole 2MB page racing its split by another
/// thread's MADV_DONTNEED of one 4KB page of it (Linux zap_pmd_range:
/// a pmd split under it falls back to the PTE level). The threads only
/// overlap with SMP user scheduling (P7); until then it checks the
/// sequential cases.
fn test_thp_zap_split() {
    THP_STOP.store(0, Ordering::Relaxed);
    THP_GO.store(0, Ordering::Relaxed);
    THP_DONE.store(0, Ordering::Relaxed);
    let mut ok = start(0, thp_splitter, 0) > 0;
    let mut bad = 0;
    let t0 = mono_ms();
    let mut round = 1;
    while ok && round <= 400 && mono_ms() - t0 < 8000 {
        bad += thp_round(round);
        round += 1;
    }
    THP_STOP.store(1, Ordering::Relaxed);
    ok &= wait_thread(0);
    verdict(b"MM_THP_ZAP_SPLIT", ok && bad == 0, bad as i64);
}
