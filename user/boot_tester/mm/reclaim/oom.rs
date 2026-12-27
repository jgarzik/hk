//! Running out of memory (Linux VM_FAULT_OOM / pagefault_out_of_memory,
//! RLIMIT_AS)
//!
//! Tests:
//! - OOM_RLIMIT_AS: past RLIMIT_AS, mmap and mremap fail with ENOMEM and
//!   brk leaves the break where it was; mremap(MREMAP_DONTUNMAP), which
//!   keeps the old range, is charged the whole new one
//! - OOM_RLIMIT_AS_FIXED: a MAP_FIXED mapping that would grow past
//!   RLIMIT_AS fails with ENOMEM and leaves the mapping it would have
//!   replaced (Linux mmap_region checks before unmapping)
//! - OOM_RLIMIT_AS_SHM_REMAP: at the limit, shmat(SHM_REMAP) over a
//!   mapping of the segment's size adds nothing and succeeds
//! - OOM_RLIMIT_MEMLOCK: an unprivileged process cannot grow an mlocked
//!   mapping with mremap past RLIMIT_MEMLOCK (EAGAIN)
//! - OOM_FAULT_KILL (hk only: on Linux the OOM killer's victim choice
//!   depends on the host): a process faulting in more anonymous memory
//!   than the machine has is killed by SIGKILL; the kernel and the test
//!   runner survive, its memory comes back and the next fork works
//! - OOM_SHARED_KILL (hk only): the same with shared anonymous memory
//! - OOM_SPARSE_KILL (hk only): the same touching one page per 2MB, so
//!   every touch also costs a page table page (the mapping is sized so
//!   twice RAM's worth of touches fit): those stop at the same
//!   watermark as user pages, the kernel keeps its reserve (MemFree at
//!   least vm.min_free_kbytes afterwards) and the next fork works
//! - OOM_PIPE_KILL (hk only): kernel objects driven by a user, pipes
//!   full of data (enough pipes, and fds for them, to hold twice RAM):
//!   the write that finds no memory does not come up short, the page
//!   allocator runs the OOM killer (Linux __alloc_pages_may_oom) and
//!   the process, which made itself the first choice (oom_score_adj
//!   1000: pipe pages are in nobody's badness), dies by SIGKILL; pipe
//!   pages stop at the low watermark, nothing panics, and it all comes
//!   back
//! - OOM_NSINIT_KILL (hk only): the hog is the init of a new PID
//!   namespace; it is killed like any other process (Linux exempts
//!   only the global init, oom_unkillable_task, and the kernel's
//!   SIGKILL is forced on a namespace's init)
//! - OOM_VFORK_SCORE: the child of a vfork, still on its parent's
//!   address space, is not the OOM killer's to choose (Linux
//!   oom_badness: in_vfork): its oom_score reads 0, its parent's does
//!   not
//! - OOM_MLOCK_KILL (hk only): mlock of more memory than there is does
//!   not return: the process is killed, and the memory comes back
//! - OOM_REAP_STUCK (hk only): the victim cannot die, because it
//!   sleeps for the inode lock of a file that the allocating process
//!   holds across its write; the write neither fails nor hangs: the
//!   OOM reaper (Linux oom_reaper) takes the victim's memory away,
//!   the write goes on, and the victim dies once the lock is free
//!
//! The OOM_*_KILL tests fill all of RAM, sized from MemTotal; above 4GB
//! they are skipped (mm_life::exhaust_ok)

use crate::harness::verdict_detail;
use crate::helpers::{host_mode, print, print_num, println, skip};
use crate::mm::reclaim::lifetime::{exhaust_ok, meminfo};
use core::ffi::CStr;
use hk_syscall::Heap;
use hk_syscall::Space;
use hk_syscall::{IPC_CREAT, IPC_PRIVATE, MAP_FIXED, shm, sys_shmctl, sys_shmget};
use hk_syscall::{
    MAP_ANONYMOUS, MAP_PRIVATE, MAP_SHARED, MREMAP_DONTUNMAP, MREMAP_MAYMOVE, O_NONBLOCK, O_RDONLY,
    O_WRONLY, PROT_READ, PROT_WRITE, RLIMIT_AS, RLIMIT_MEMLOCK, RLIMIT_NOFILE, RLimit, Timespec,
    sys_close, sys_exit, sys_fork, sys_kill, sys_memfd_create, sys_mlock, sys_nanosleep, sys_open,
    sys_pipe2, sys_pwrite64, sys_read, sys_setresuid, sys_setrlimit, sys_wait4, sys_write,
};

const MAP_NORESERVE: u32 = 0x4000;
const ENOMEM: i64 = -12;
const EAGAIN: i64 = -11;
const SIGKILL: i32 = 9;
const WNOHANG: i32 = 1;
use crate::helpers::PAGE;
const MB: u64 = 1 << 20;

pub fn run_tests() {
    rlimit_as();
    let r = in_child(rlimit_as_fixed_child);
    verdict_detail(b"OOM_RLIMIT_AS_FIXED", r == 0, r);
    let r = in_child(rlimit_as_shm_child);
    verdict_detail(b"OOM_RLIMIT_AS_SHM_REMAP", r == 0, r);
    rlimit_memlock();
    let r = in_child(vfork_score_child);
    verdict_detail(b"OOM_VFORK_SCORE", r == 0, r);
    fault_kill(b"OOM_FAULT_KILL", hog);
    ns_init_kill();
    fault_kill(b"OOM_SHARED_KILL", hog_shared);
    fault_kill(b"OOM_SPARSE_KILL", hog_sparse);
    fault_kill(b"OOM_PIPE_KILL", pipe_hog);
    fault_kill(b"OOM_MLOCK_KILL", mlock_hog);
    reap_stuck();
}

fn reap_stuck() {
    let name = b"OOM_REAP_STUCK";
    if host_mode() {
        skip(name, b"Linux OOM killer victim choice depends on the host");
        return;
    }
    if !exhaust_ok(name) {
        return;
    }
    settle();
    let r = in_child(reap_stuck_child);
    verdict_detail(name, r == 0, r);
}

/// Write `v` to this process's oom_score_adj
fn set_oom_adj(v: &[u8]) -> bool {
    let adj = sys_open(c"/proc/self/oom_score_adj", O_WRONLY, 0);
    let ok = adj >= 0 && sys_write(adj as u64, v) == v.len() as i64;
    sys_close(adj as u64);
    ok
}

/// The victim of OOM_REAP_STUCK: the first choice (oom_score_adj 1000),
/// holding `len` bytes of anonymous memory, it says so on `ready` and
/// then writes a byte of `fd` over and over, each write taking the
/// file's inode lock, for which it sleeps while the writer has it
fn reap_victim(fd: i32, ready: i32, len: u64) -> ! {
    if !set_oom_adj(b"1000") {
        sys_exit(7);
    }
    let mut vm = Space::new();
    let flags = MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE;
    let p = vm.mmap(0, len, PROT_READ | PROT_WRITE, flags, -1, 0);
    if p < 0 {
        sys_exit(2);
    }
    let mut a = p as u64;
    while a < p as u64 + len {
        vm.put::<u8>(a, 1);
        a += PAGE;
    }
    sys_write(ready as u64, b"r");
    loop {
        sys_pwrite64(fd, &PIPE_DATA[..1], 0);
    }
}

/// Child: the writer of OOM_REAP_STUCK, which cannot be killed
/// (oom_score_adj -1000). With the victim holding 60% of free memory
/// it writes another 60% into a memory file, 64KB a write. The write
/// that finds no memory has the inode lock, the victim waits for it:
/// every write must still be whole, and the victim dead by SIGKILL at
/// the end.
fn reap_stuck_child() -> u64 {
    let len = (meminfo(b"MemFree:").max(0) as u64 * 1024 * 6 / 10) & !(PAGE - 1);
    let fd = sys_memfd_create(c"oom_reap", 0);
    let mut ready = [0i32; 2];
    if len == 0 || fd < 0 || sys_pipe2(&mut ready, 0) < 0 {
        return 2;
    }
    let victim = sys_fork();
    if victim == 0 {
        reap_victim(fd as i32, ready[1], len);
    }
    let mut b = [0u8; 1];
    if victim < 0 || sys_read(ready[0] as u64, &mut b[..]) != 1 || !set_oom_adj(b"-1000") {
        sys_kill(victim, SIGKILL as u32);
        return 3;
    }
    let mut short = false;
    let mut done = 0;
    while done < len && !short {
        short = sys_write(fd as u64, &PIPE_DATA[..]) != PIPE_DATA.len() as i64;
        done += PIPE_DATA.len() as u64;
    }
    sys_close(fd as u64);
    // Dying takes the victim a moment once the lock is free; alive
    // after that, memory never ran out and the test met nothing
    let mut st = 0i32;
    let mut gone = false;
    for _ in 0..100 {
        gone = sys_wait4(victim, Some(&mut st), WNOHANG, None) == victim;
        if gone {
            break;
        }
        settle();
    }
    if !gone {
        sys_kill(victim, SIGKILL as u32);
        sys_wait4(victim, Some(&mut st), 0, None);
        return 5;
    }
    if short {
        return 6;
    }
    if st & 0x7f != SIGKILL {
        return 4;
    }
    0
}

/// Child: mlock more than the machine has; it must not return
fn mlock_hog() -> u64 {
    let mut vm = Space::new();
    let len = (ram() * 2) & !(PAGE - 1);
    let flags = MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE;
    let p = vm.mmap(0, len, PROT_READ | PROT_WRITE, flags, -1, 0);
    if p < 0 {
        return 2;
    }
    if sys_mlock(p as u64, len) == EAGAIN {
        6
    } else {
        3
    }
}

/// A process's oom_score, then that of its vfork child while the
/// child still runs on its address space
fn vfork_score_child() -> u64 {
    use core::sync::atomic::{AtomicI64, Ordering::Relaxed};
    /// What the vfork child read (it shares this memory)
    static CHILD: AtomicI64 = AtomicI64::new(-2);
    let path = c"/proc/self/oom_score";
    let own = read_int(path);
    // SAFETY: the child only makes calls and exits
    let c = unsafe { hk_syscall::sys_vfork() };
    if c == 0 {
        CHILD.store(read_int(path), Relaxed);
        sys_exit(0);
    }
    let mut st = 0i32;
    if c < 0 || sys_wait4(c, Some(&mut st), 0, None) != c || st != 0 {
        return 1;
    }
    if own <= 0 {
        return 2;
    }
    match CHILD.load(Relaxed) {
        0 => 0,
        _ => 3,
    }
}

/// Run `f` in a child; its exit status (or 0x100 + signal if killed)
fn in_child(f: fn() -> u64) -> i64 {
    let pid = sys_fork();
    if pid == 0 {
        sys_exit(f());
    }
    let mut st = 0i32;
    if pid < 0 || sys_wait4(pid, Some(&mut st), 0, None) != pid {
        return -1;
    }
    if st & 0x7f != 0 {
        return 0x100 + i64::from(st & 0x7f);
    }
    i64::from((st >> 8) & 0xff)
}

/// Parse a hex number at the start of `s`; (value, bytes used)
fn hex(s: &[u8]) -> (u64, usize) {
    let mut v = 0u64;
    let mut n = 0;
    for &b in s {
        let d = match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            _ => break,
        };
        v = v * 16 + u64::from(d);
        n += 1;
    }
    (v, n)
}

/// Bytes mapped in user space, from /proc/self/maps
fn mapped_bytes() -> u64 {
    let mut buf = [0u8; 16384];
    let fd = sys_open(c"/proc/self/maps", O_RDONLY, 0);
    if fd < 0 {
        return 0;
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
    let mut total = 0;
    for l in buf[..len].split(|&b| b == b'\n') {
        let (start, n) = hex(l);
        if n == 0 || l.get(n) != Some(&b'-') {
            continue;
        }
        let (end, _) = hex(&l[n + 1..]);
        // [vsyscall] is not part of the address space (total_vm)
        if end > start && end <= 1 << 48 && start < 0xffff_0000_0000_0000 {
            total += end - start;
        }
    }
    total
}

/// Child: limit the address space to what is mapped plus 16MB, then
/// grow past the limit three ways. Exit code: 0, or the failed step.
fn rlimit_as_child() -> u64 {
    let mut vm = Space::new();
    let anon = MAP_PRIVATE | MAP_ANONYMOUS;
    let q = vm.mmap(0, 32 * MB, PROT_READ | PROT_WRITE, anon, -1, 0);
    if q < 0 {
        return 7;
    }
    let used = mapped_bytes();
    if used == 0 {
        return 1;
    }
    let lim = RLimit {
        rlim_cur: used + 16 * MB,
        rlim_max: used + 16 * MB,
    };
    if sys_setrlimit(RLIMIT_AS, &lim) != 0 {
        return 2;
    }
    let dontunmap = MREMAP_MAYMOVE | MREMAP_DONTUNMAP;
    if vm.mremap(q as u64, 32 * MB, 32 * MB, dontunmap, 0) != ENOMEM {
        return 8;
    }
    if vm.mmap(0, 64 * MB, PROT_READ | PROT_WRITE, anon, -1, 0) != ENOMEM {
        return 3;
    }
    let p = vm.mmap(0, 4 * MB, PROT_READ | PROT_WRITE, anon, -1, 0);
    if p < 0 {
        return 4;
    }
    if vm.mremap(p as u64, 4 * MB, 64 * MB, MREMAP_MAYMOVE, 0) != ENOMEM {
        return 5;
    }
    vm.munmap(p as u64, 4 * MB);
    // SAFETY: this program has no allocator
    let mut heap = unsafe { Heap::take() };
    let brk = Heap::end();
    if brk <= 0 || heap.brk(brk as u64 + 64 * MB) != brk {
        return 6;
    }
    0
}

/// RLIMIT_AS at what is mapped plus `room`
fn limit_as(room: u64) -> bool {
    let used = mapped_bytes();
    let lim = RLimit {
        rlim_cur: used + room,
        rlim_max: used + room,
    };
    used != 0 && sys_setrlimit(RLIMIT_AS, &lim) == 0
}

/// Child: one page mapped and written, a page of room; a 3-page
/// MAP_FIXED over it is ENOMEM and the page still reads back
fn rlimit_as_fixed_child() -> u64 {
    let mut vm = Space::new();
    let anon = MAP_PRIVATE | MAP_ANONYMOUS;
    let m = vm.mmap(0, 3 * PAGE, PROT_READ | PROT_WRITE, anon, -1, 0);
    if m < 0 {
        return 1;
    }
    let m = m as u64;
    vm.munmap(m + PAGE, 2 * PAGE);
    vm.put::<u8>(m, 0xab);
    if !limit_as(PAGE) {
        return 2;
    }
    let r = vm.mmap(m, 3 * PAGE, PROT_READ | PROT_WRITE, anon | MAP_FIXED, -1, 0);
    if r != ENOMEM {
        return 3;
    }
    if vm.get::<u8>(m) != 0xab {
        return 4;
    }
    0
}

/// Child: a page-sized segment attached with SHM_REMAP over a mapped
/// page while the address space is at its limit
fn rlimit_as_shm_child() -> u64 {
    let mut vm = Space::new();
    const SHM_REMAP: i32 = 0o40000;
    let id = sys_shmget(IPC_PRIVATE, PAGE as usize, IPC_CREAT | 0o600);
    if id < 0 {
        return 1;
    }
    let a = vm.mmap(
        0,
        PAGE,
        PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS,
        -1,
        0,
    );
    let ok = a > 0 && limit_as(0);
    let r = if ok {
        vm.shmat(id as i32, a as u64, SHM_REMAP)
    } else {
        -1
    };
    if r > 0 {
        vm.shmdt(r as u64);
    }
    sys_shmctl(id as i32, shm::IPC_RMID, 0);
    match () {
        () if !ok => 2,
        () if r != a => 3,
        () => 0,
    }
}

/// Child: RLIMIT_MEMLOCK 64KB, no privileges, 16KB mlocked; growing
/// the locked mapping to 128KB is EAGAIN, moved or in place
fn rlimit_memlock_child() -> u64 {
    let mut vm = Space::new();
    let lim = RLimit {
        rlim_cur: 64 * 1024,
        rlim_max: 64 * 1024,
    };
    if sys_setrlimit(RLIMIT_MEMLOCK, &lim) != 0 || sys_setresuid(65534, 65534, 65534) != 0 {
        return 1;
    }
    let p = vm.mmap(
        0,
        4 * PAGE,
        PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS,
        -1,
        0,
    );
    if p < 0 || sys_mlock(p as u64, 4 * PAGE) != 0 {
        return 2;
    }
    if vm.mremap(p as u64, 4 * PAGE, 32 * PAGE, MREMAP_MAYMOVE, 0) != EAGAIN {
        return 3;
    }
    if vm.mremap(p as u64, 4 * PAGE, 32 * PAGE, 0, 0) != EAGAIN {
        return 4;
    }
    0
}

fn rlimit_memlock() {
    let r = in_child(rlimit_memlock_child);
    verdict_detail(b"OOM_RLIMIT_MEMLOCK", r == 0, r);
}

fn rlimit_as() {
    let r = in_child(rlimit_as_child);
    verdict_detail(b"OOM_RLIMIT_AS", r == 0, r);
}

/// Child: fault in twice the machine's memory, one write per page; the
/// fault that finds no memory must kill it
fn hog() -> u64 {
    touch_all(MAP_PRIVATE)
}

/// Child: run `hog` as the init of a new PID namespace and report
/// how it ended: 100 + the signal that killed it, else its exit
/// status. This process is out of the OOM killer's reach
/// (oom_score_adj -1000, which the hog raises to 0 for itself), so the
/// hog is the one process to kill.
fn ns_init_hog() -> u64 {
    if !set_oom_adj(b"-1000") {
        return 7;
    }
    let flags = hk_syscall::CLONE_NEWPID | u64::from(hk_syscall::SIGCHLD);
    let pid = hk_syscall::sys_clone(flags, None, None);
    if pid == 0 {
        if !set_oom_adj(b"0") {
            sys_exit(8);
        }
        sys_exit(hog());
    }
    let mut st = 0i32;
    if pid < 0 || sys_wait4(pid, Some(&mut st), 0, None) != pid {
        return 3;
    }
    if st & 0x7f != 0 {
        return 100 + (st & 0x7f) as u64;
    }
    ((st >> 8) & 0xff) as u64
}

fn ns_init_kill() {
    let name = b"OOM_NSINIT_KILL";
    if host_mode() {
        skip(name, b"Linux OOM killer victim choice depends on the host");
        return;
    }
    if !exhaust_ok(name) {
        return;
    }
    settle();
    let r = in_child(ns_init_hog);
    verdict_detail(name, r == 100 + i64::from(SIGKILL), r);
}

/// Child: the same with shared anonymous memory
fn hog_shared() -> u64 {
    touch_all(MAP_SHARED)
}

/// All RAM in bytes
fn ram() -> u64 {
    meminfo(b"MemTotal:").max(0) as u64 * 1024
}

/// Child: one page per 2MB of a mapping with room for twice RAM's worth
/// of touches (each costs a data page and a page table page)
fn hog_sparse() -> u64 {
    let mut vm = Space::new();
    const STEP: u64 = 2 * MB;
    let len = ram() / (2 * PAGE) * 2 * STEP;
    let flags = MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE;
    let p = vm.mmap(0, len, PROT_READ | PROT_WRITE, flags, -1, 0);
    if p < 0 {
        return 2;
    }
    let mut a = p as u64;
    while a < p as u64 + len {
        vm.put::<u8>(a, 1);
        a += STEP;
    }
    3
}

static PIPE_DATA: [u8; 65536] = [0x5a; 65536];

/// Child: fill pipes (64KB each, enough for twice RAM); it is killed
/// before a write comes up short (exit 6 if one does). Pipe pages
/// count for nobody's badness, so it names itself the victim
/// (oom_score_adj 1000) to be chosen before the test runner.
fn pipe_hog() -> u64 {
    let adj = sys_open(c"/proc/self/oom_score_adj", O_WRONLY, 0);
    if adj < 0 || sys_write(adj as u64, b"1000") != 4 {
        return 7;
    }
    sys_close(adj as u64);
    let pipes = 2 * ram() / PIPE_DATA.len() as u64;
    // Two fds per pipe
    let fds = 2 * pipes + 64;
    let lim = RLimit {
        rlim_cur: fds,
        rlim_max: fds,
    };
    if sys_setrlimit(RLIMIT_NOFILE, &lim) != 0 {
        return 2;
    }
    let mut full = false;
    for _ in 0..pipes {
        let mut fds = [0i32; 2];
        if sys_pipe2(&mut fds, O_NONBLOCK) < 0 {
            full = true;
            break;
        }
        let n = PIPE_DATA.len() as u64;
        if sys_write(fds[1] as u64, &PIPE_DATA[..n as usize]) < n as i64 {
            full = true;
            break;
        }
    }
    if full { 6 } else { 4 }
}

/// An integer file such as /proc/sys/vm/min_free_kbytes (-1 if none)
fn read_int(path: &CStr) -> i64 {
    let mut buf = [0u8; 32];
    let fd = sys_open(path, O_RDONLY, 0);
    if fd < 0 {
        return -1;
    }
    let n = sys_read(fd as u64, &mut buf);
    sys_close(fd as u64);
    let mut v = -1i64;
    for &b in &buf[..n.max(0) as usize] {
        if !b.is_ascii_digit() {
            break;
        }
        v = v.max(0) * 10 + i64::from(b - b'0');
    }
    v
}

fn touch_all(share: u32) -> u64 {
    let mut vm = Space::new();
    let len = (ram() * 2) & !(PAGE - 1);
    let flags = share | MAP_ANONYMOUS | MAP_NORESERVE;
    let p = vm.mmap(0, len, PROT_READ | PROT_WRITE, flags, -1, 0);
    if p < 0 {
        return 2;
    }
    let mut a = p as u64;
    while a < p as u64 + len {
        vm.put::<u8>(a, 1);
        a += PAGE;
    }
    3
}

fn settle() {
    let ts = Timespec {
        tv_sec: 0,
        tv_nsec: 20_000_000,
    };
    sys_nanosleep(&ts, None);
}

fn fault_kill(name: &[u8], f: fn() -> u64) {
    if host_mode() {
        skip(name, b"Linux OOM killer victim choice depends on the host");
        return;
    }
    if !exhaust_ok(name) {
        return;
    }
    settle();
    let before = meminfo(b"MemFree:");
    let r = in_child(f);
    if r != 0x100 + i64::from(SIGKILL) {
        verdict_detail(name, false, r);
        return;
    }
    // Exact accounting on hk: everything comes back (a few pages may
    // wait for the exited task's CPU to switch away)
    let mut after = 0;
    for _ in 0..50 {
        settle();
        after = meminfo(b"MemFree:");
        if before - after <= 512 {
            break;
        }
    }
    if before <= 0 || before - after > 512 {
        print(name);
        print(b": MemFree before ");
        print_num(before);
        print(b" kB, after ");
        print_num(after);
        println(b" kB");
        verdict_detail(name, false, -2);
        return;
    }
    // The kernel kept its reserve
    let min = read_int(c"/proc/sys/vm/min_free_kbytes");
    if min <= 0 || after < min {
        print(name);
        print(b": MemFree ");
        print_num(after);
        print(b" kB, min_free_kbytes ");
        print_num(min);
        println(b"");
        verdict_detail(name, false, -4);
        return;
    }
    let again = in_child(|| 0);
    verdict_detail(name, again == 0, -3);
}
