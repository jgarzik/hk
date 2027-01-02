//! ptrace stops (run on hk and real Linux)
//!
//! - PTRACE_SYSCALL_STOP: a PTRACE_TRACEME child's SIGSTOP is a
//!   signal-delivery stop its parent's wait4 reports; under
//!   PTRACE_SYSCALL with PTRACE_O_TRACESYSGOOD each syscall stops at
//!   entry and exit with SIGTRAP | 0x80; on x86-64 the tracer changes
//!   the syscall number at the entry stop (getppid becomes getpid)
//! - PTRACE_STOP_KILL: SIGKILL ends a ptrace stop; wait4 reports the
//!   kill
//! - PTRACE_PEEK_DUMPABLE: an unprivileged tracer's PEEKDATA stores the
//!   word at `data` (the raw syscall returns 0); once the tracee made
//!   itself non-dumpable it fails with EIO (Linux ptrace_access_vm)
//! - PTRACE_POKE_TEXT: a tracer's POKETEXT into the tracee's program
//!   text (read-only, private) succeeds with a copy only the tracee
//!   sees, still read-only to it (its own write faults); without force,
//!   process_vm_writev there is EFAULT, and process_vm_readv of a page
//!   never touched reads zeros (both fault pages in: Linux GUP)
//! - PTRACE_FORCE_PROTNONE: PEEKTEXT and POKETEXT reach PROT_NONE
//!   pages nobody has touched (Linux FOLL_FORCE: check_vma_flags,
//!   faultin_page), in a 4KB mapping and in a 2MB-aligned one with
//!   MADV_HUGEPAGE; the pages they bring in stay PROT_NONE to the
//!   tracee, whose own read of each is SIGSEGV
//! - PTRACE_UNKNOWN_EIO: an unknown request is ESRCH for a process the
//!   caller does not trace, EIO for its stopped tracee
//! - PTRACE_RESUME_SIG_EIO: a resume or detach with a signal past _NSIG
//!   is EIO (the whole word for a resume, Linux ptrace_resume; its low
//!   32 bits for a detach, ptrace_detach) and leaves the tracee stopped
//! - PTRACE_SINGLESTEP_TRACE: from its SIGSTOP stop, each
//!   PTRACE_SINGLESTEP runs one instruction of a tight loop and stops
//!   with SIGTRAP, si_code TRAP_TRACE, si_addr the next instruction
//!   (x86-64 TF, arm64 MDSCR_EL1.SS / SPSR.SS)
//! - PTRACE_TRACER_SIPID: a signal a tracer thread (not its process's
//!   leader) gives with PTRACE_CONT arrives as SI_USER from that
//!   thread's tid (Linux ptrace_signal: task_pid_vnr(current->parent))

use crate::harness::T;
use crate::thread::Thread;
use hk_syscall::SigAction;
use hk_syscall::Space;
use hk_syscall::load;
use hk_syscall::{
    Int, IoIn, IoOut, PR_SET_DUMPABLE, PTRACE_ATTACH, PTRACE_CONT, PTRACE_DETACH,
    PTRACE_GETSIGINFO, PTRACE_PEEKDATA, PTRACE_PEEKTEXT, PTRACE_SETOPTIONS, PTRACE_SINGLESTEP,
    PTRACE_SYSCALL, PTRACE_TRACEME, Ptrace, Remote, SigInfo, Zeroable, sys_exit, sys_fork,
    sys_getpid, sys_getppid, sys_kill, sys_prctl, sys_ptrace, sys_ptrace_raw, sys_setresgid,
    sys_setresuid, sys_wait4,
};
#[cfg(target_arch = "x86_64")]
use hk_syscall::{PTRACE_GETREGS, PTRACE_SETREGS};

const PTRACE_O_TRACESYSGOOD: u64 = 1;
const SIGKILL: u32 = 9;
const SIGSTOP: u32 = 19;
const SYSGOOD_TRAP: i32 = 0x80 | 5;

pub fn run_tests() {
    test_syscall_stop();
    test_syscall_info();
    test_fpregs();
    test_stop_kill();
    test_peek_dumpable();
    test_force_protnone();
    test_poke_text();
    test_unknown_request();
    test_resume_sig_eio();
    test_singlestep();
    test_tracer_sipid();
}

/// A traced child that stops itself with SIGSTOP, its kill's syscall
/// instruction followed at once by a loop of three nops and a branch
fn step_child() -> ! {
    sys_ptrace(PTRACE_TRACEME, 0, 0, 0);
    let pid = sys_getpid();
    // SAFETY: kill(pid, SIGSTOP), then a loop that touches no memory
    #[cfg(target_arch = "x86_64")]
    unsafe {
        core::arch::asm!(
            "syscall", "2:", "nop", "nop", "nop", "jmp 2b",
            in("rax") 62, in("rdi") pid, in("rsi") SIGSTOP,
            options(noreturn)
        )
    }
    // SAFETY: kill(pid, SIGSTOP), then a loop that touches no memory
    #[cfg(target_arch = "aarch64")]
    unsafe {
        core::arch::asm!(
            "svc #0", "2:", "nop", "nop", "nop", "b 2b",
            in("x8") 129, in("x0") pid, in("x1") SIGSTOP,
            options(noreturn)
        )
    }
}

fn test_singlestep() {
    const SIGTRAP: i64 = 5;
    const TRAP_TRACE: i64 = 2;
    let mut t = T::new(b"PTRACE_SINGLESTEP_TRACE");
    let pid = sys_fork();
    if pid == 0 {
        step_child();
    }
    t.eq(
        b"sigstop stop",
        i64::from(stop_sig(pid)),
        i64::from(SIGSTOP),
    );
    let mut addrs = [0u64; 8];
    for a in addrs.iter_mut() {
        if !t.eq(b"step", sys_ptrace(PTRACE_SINGLESTEP, pid, 0, 0), 0)
            || !t.eq(b"trap stop", i64::from(stop_sig_within(pid)), SIGTRAP)
        {
            break;
        }
        let mut si = SigInfo::zeroed();
        sys_ptrace(PTRACE_GETSIGINFO, pid, 0, &mut si);
        t.eq(b"si_signo", i64::from(si.si_signo), SIGTRAP);
        t.eq(b"si_code", i64::from(si.si_code), TRAP_TRACE);
        *a = si.si_addr();
    }
    // Each step moved within the loop (nops and the branch back)
    let lo = addrs.iter().copied().min().unwrap_or(0);
    let hi = addrs.iter().copied().max().unwrap_or(0);
    t.ok(
        b"si_addr in the loop",
        lo != 0 && hi - lo <= 16,
        (hi - lo) as i64,
    );
    let moved = addrs.windows(2).all(|w| w[0] != w[1]);
    t.ok(b"each step moves", moved, 0);
    sys_kill(pid, SIGKILL);
    let mut st = 0i32;
    sys_wait4(pid, Some(&mut st), 0, None);
    t.done();
}

/// Never called: the text word POKETEXT writes
#[inline(never)]
extern "C" fn poke_target() -> u64 {
    core::hint::black_box(0x1234)
}

const POISON: u64 = 0x5a5a_5a5a_5a5a_5a5a;

fn text_word() -> u64 {
    load(poke_target as extern "C" fn() -> u64 as usize as u64)
}

fn test_poke_text() {
    let mut vm = Space::new();
    const PTRACE_POKETEXT: i64 = 4;
    const EFAULT: i64 = -14;
    const SIGSEGV: i32 = 11;
    let mut t = T::new(b"PTRACE_POKE_TEXT");
    let addr = poke_target as *const u64 as u64;
    let orig = text_word();
    // An anonymous page no one touches
    let fresh = vm.mmap(0, 4096, 3, 0x22, -1, 0);
    // A written page made PROT_NONE: still reachable by a forced access
    let none = vm.mmap(0, 4096, 3, 0x22, -1, 0);
    if none > 0 {
        vm.put::<u64>(none as u64, 0x1111);
        vm.mprotect(none as u64, 4096, 0);
    }
    let pid = sys_fork();
    if pid == 0 {
        sys_ptrace(PTRACE_TRACEME, 0, 0, 0);
        sys_kill(sys_getpid(), SIGSTOP);
        if text_word() != POISON {
            sys_exit(3);
        }
        // Still read-only to the tracee: this faults
        // SAFETY: read-only text (expected SIGSEGV), which this child does not
        // run any more
        unsafe { core::ptr::with_exposed_provenance_mut::<u64>(addr as usize).write_volatile(0) };
        sys_exit(4);
    }
    let step = (|| {
        if fresh < 0 || stop_sig(pid) != SIGSTOP as i32 {
            return 1;
        }
        // SAFETY: the child has its own copy of the page
        if unsafe { sys_ptrace_raw(PTRACE_POKETEXT, pid, addr, POISON) } != 0 {
            return 2;
        }
        let mut w = 0u64;
        if sys_ptrace(PTRACE_PEEKTEXT, pid, addr, &mut w) != 0 || w != POISON {
            return 3;
        }
        if text_word() != orig {
            return 4; // the tracer's own text changed: no copy was made
        }
        let local = [0u8; 8];
        let liov = [IoIn::new(&local)];
        let riov = [Remote { addr, len: 8 }];
        // SAFETY: the memory of the tracee, not shared with it
        if unsafe { hk_syscall::sys_process_vm_writev(pid as i32, &liov, &riov, 0) } != EFAULT {
            return 5;
        }
        let mut got = [0xffu8; 8];
        let mut liov = [IoOut::new(&mut got)];
        let riov = [Remote {
            addr: fresh as u64,
            len: 8,
        }];
        if hk_syscall::sys_process_vm_readv(pid as i32, &mut liov, &riov, 0) != 8 || got != [0; 8] {
            return 6;
        }
        // PROT_NONE: a forced read and write reach it (Linux FOLL_FORCE)
        let mut w = 0u64;
        if none < 0 || sys_ptrace(PTRACE_PEEKTEXT, pid, none as u64, &mut w) != 0 || w != 0x1111 {
            return 9;
        }
        // SAFETY: the child has its own copy of the page
        if unsafe { sys_ptrace_raw(PTRACE_POKETEXT, pid, none as u64, 0x2222) } != 0 {
            return 10;
        }
        if sys_ptrace(PTRACE_PEEKTEXT, pid, none as u64, &mut w) != 0 || w != 0x2222 {
            return 11;
        }
        sys_ptrace(PTRACE_CONT, pid, 0, 0);
        // The tracee's write to its text: a SIGSEGV stop, then death
        if stop_sig(pid) != SIGSEGV {
            return 7;
        }
        sys_ptrace(PTRACE_CONT, pid, 0, SIGSEGV as u64);
        let mut st = 0i32;
        sys_wait4(pid, Some(&mut st), 0, None);
        if st & 0x7f != SIGSEGV {
            return 8;
        }
        0
    })();
    if step != 0 {
        sys_kill(pid, SIGKILL);
        let mut st = 0i32;
        sys_wait4(pid, Some(&mut st), 0, None);
    }
    t.eq(b"step", step, 0);
    t.done();
}

/// A TRACEME child stops, then reads the word at `addr` (PROT_NONE, never
/// touched) and exits 5 if it could. The tracer peeks `addr` (zero),
/// pokes and peeks back the page after it, then lets the child run: its
/// read must be a SIGSEGV stop. 0, or the step that failed.
fn force_protnone(addr: u64) -> i64 {
    const PTRACE_POKETEXT: i64 = 4;
    const SIGSEGV: i32 = 11;
    let pid = sys_fork();
    if pid == 0 {
        sys_ptrace(PTRACE_TRACEME, 0, 0, 0);
        sys_kill(sys_getpid(), SIGSTOP);
        // SAFETY: a mapped PROT_NONE page (expected SIGSEGV)
        let w = unsafe { core::ptr::with_exposed_provenance::<u64>(addr as usize).read_volatile() };
        sys_exit(5 + (w & 1));
    }
    let step = (|| {
        if stop_sig(pid) != SIGSTOP as i32 {
            return 1;
        }
        let mut w = 0x5555u64;
        if sys_ptrace(PTRACE_PEEKTEXT, pid, addr, &mut w) != 0 || w != 0 {
            return 2;
        }
        // SAFETY: the child has its own copy of the page
        if unsafe { sys_ptrace_raw(PTRACE_POKETEXT, pid, addr + 4096, 0x3333) } != 0 {
            return 3;
        }
        if sys_ptrace(PTRACE_PEEKTEXT, pid, addr + 4096, &mut w) != 0 || w != 0x3333 {
            return 4;
        }
        sys_ptrace(PTRACE_CONT, pid, 0, 0);
        // What the tracer brought in is still PROT_NONE to the tracee
        if stop_sig(pid) != SIGSEGV {
            return 5;
        }
        0
    })();
    sys_kill(pid, SIGKILL);
    let mut st = 0i32;
    sys_wait4(pid, Some(&mut st), 0, None);
    step
}

fn test_force_protnone() {
    const MADV_HUGEPAGE: i32 = 14;
    const HUGE: u64 = 2 << 20;
    let mut t = T::new(b"PTRACE_FORCE_PROTNONE");
    let mut vm = Space::new();
    // Private anonymous PROT_NONE memory: two pages, and 4MB with its
    // 2MB-aligned part asking for huge pages
    let small = vm.mmap(0, 8192, 0, 0x22, -1, 0);
    let big = vm.mmap(0, 2 * HUGE, 0, 0x22, -1, 0);
    if !t.ok(b"mmap", small > 0 && big > 0, small.min(big)) {
        return t.done();
    }
    let aligned = (big as u64 + HUGE - 1) & !(HUGE - 1);
    t.eq(
        b"MADV_HUGEPAGE",
        vm.madvise(aligned, HUGE, MADV_HUGEPAGE),
        0,
    );
    t.eq(b"4KB", force_protnone(small as u64), 0);
    t.eq(b"2MB", force_protnone(aligned + 3 * 4096), 0);
    vm.munmap(small as u64, 8192);
    vm.munmap(big as u64, 2 * HUGE);
    t.done();
}

/// [`stop_sig`] within 2 s (-2000: still running), so a step that
/// never traps fails instead of hanging
fn stop_sig_within(pid: i64) -> i32 {
    const WNOHANG: i32 = 1;
    let mut st = 0i32;
    for _ in 0..200 {
        match sys_wait4(pid, Some(&mut st), WNOHANG, None) {
            0 => crate::helpers::sleep_ms(10),
            r if r == pid && st & 0xff == 0x7f => return (st >> 8) & 0xff,
            r if r == pid => return -st,
            _ => return -1000,
        }
    }
    -2000
}

/// A child that stops for its tracer, then makes one getppid: exit 7 if
/// it returned its own pid (changed to getpid), else 8
fn traced_child() -> ! {
    sys_ptrace(PTRACE_TRACEME, 0, 0, 0);
    sys_kill(sys_getpid(), SIGSTOP);
    let r = sys_getppid();
    sys_exit(if r == sys_getpid() { 7 } else { 8 });
}

/// wait4 for `pid`: the stop signal of a stop, else -(status)
fn stop_sig(pid: i64) -> i32 {
    let mut st = 0i32;
    if sys_wait4(pid, Some(&mut st), 0, None) != pid {
        return -1000;
    }
    if st & 0xff == 0x7f {
        (st >> 8) & 0xff
    } else {
        -st
    }
}

fn test_syscall_stop() {
    let mut t = T::new(b"PTRACE_SYSCALL_STOP");
    let pid = sys_fork();
    if pid == 0 {
        traced_child();
    }
    t.eq(
        b"sigstop stop",
        i64::from(stop_sig(pid)),
        i64::from(SIGSTOP),
    );
    let opt = sys_ptrace(PTRACE_SETOPTIONS, pid, 0, PTRACE_O_TRACESYSGOOD);
    t.eq(b"setoptions", opt, 0);
    // getppid entry: the tracer turns it into getpid (x86-64)
    t.eq(b"resume", sys_ptrace(PTRACE_SYSCALL, pid, 0, 0), 0);
    t.eq(
        b"entry stop",
        i64::from(stop_sig(pid)),
        i64::from(SYSGOOD_TRAP),
    );
    let want = change_syscall(&mut t, pid);
    sys_ptrace(PTRACE_SYSCALL, pid, 0, 0);
    t.eq(
        b"exit stop",
        i64::from(stop_sig(pid)),
        i64::from(SYSGOOD_TRAP),
    );
    // exit's entry stop, then it runs
    sys_ptrace(PTRACE_SYSCALL, pid, 0, 0);
    t.eq(
        b"exit entry stop",
        i64::from(stop_sig(pid)),
        i64::from(SYSGOOD_TRAP),
    );
    sys_ptrace(PTRACE_CONT, pid, 0, 0);
    let mut st = 0i32;
    sys_wait4(pid, Some(&mut st), 0, None);
    t.eq(b"exit status", i64::from((st >> 8) & 0xff), want);
    t.done();
}

/// What strace reads at each stop (Linux ptrace_get_syscall_info): no
/// syscall at a signal's, the number and arguments at entry, the result
/// at exit, each with the PC and SP that PTRACE_GETREGSET's NT_PRSTATUS
/// has; a short buffer gets its part, and the size stays the whole. A
/// register set is cut to the iovec, its length told, and refused if it
/// is unknown or no whole number of words
fn test_syscall_info() {
    const GET_SYSCALL_INFO: i64 = 0x420e;
    const GETREGSET: i64 = 0x4204;
    const SETREGSET: i64 = 0x4205;
    const NT_PRSTATUS: u64 = 1;
    const EINVAL: i64 = -22;
    #[cfg(target_arch = "x86_64")]
    const ARCH: (u64, i64, usize, usize, usize) = (0xc000_003e, 110, 27, 16, 19);
    #[cfg(target_arch = "aarch64")]
    const ARCH: (u64, i64, usize, usize, usize) = (0xc000_00b7, 173, 34, 32, 31);
    let (arch, getppid, words, pc, sp) = ARCH;
    let mut t = T::new(b"PTRACE_SYSCALL_INFO");
    let pid = sys_fork();
    if pid == 0 {
        traced_child();
    }
    let mut b = [0u64; 11];
    let mut info = |size: u64| {
        b = [u64::MAX; 11];
        assert!(size as usize <= size_of_val(&b));
        // SAFETY: the kernel writes at most `size` bytes
        let n = unsafe { sys_ptrace_raw(GET_SYSCALL_INFO, pid, size, b.as_mut_ptr() as u64) };
        (n, b)
    };
    t.eq(
        b"sigstop stop",
        i64::from(stop_sig(pid)),
        i64::from(SIGSTOP),
    );
    sys_ptrace(PTRACE_SETOPTIONS, pid, 0, PTRACE_O_TRACESYSGOOD);
    let (n, v) = info(88);
    t.eq(b"signal stop's size", n, 24);
    t.eq(
        b"signal stop: arch, no syscall",
        v[0] as i64,
        (arch << 32) as i64,
    );

    sys_ptrace(PTRACE_SYSCALL, pid, 0, 0);
    t.eq(
        b"entry stop",
        i64::from(stop_sig(pid)),
        i64::from(SYSGOOD_TRAP),
    );
    let (n, v) = info(88);
    t.eq(b"entry size", n, 80);
    t.eq(b"entry kind", (v[0] & 0xff) as i64, 1);
    t.eq(b"entry number", v[3] as i64, getppid);
    let mut regs = [0u64; 40];
    let mut iov = [regs.as_mut_ptr() as u64, 320];
    let mut set = |req: i64, kind: u64, len: u64| {
        assert!(len <= 320);
        iov[1] = len;
        // SAFETY: `iov` covers no more than `regs`, unreferenced here
        let r = unsafe { sys_ptrace_raw(req, pid, kind, iov.as_mut_ptr() as u64) };
        (r, iov[1])
    };
    let full = words as u64 * 8;
    t.eq(b"getregset", set(GETREGSET, NT_PRSTATUS, 320).0, 0);
    t.eq(
        b"set's length",
        set(GETREGSET, NT_PRSTATUS, 320).1 as i64,
        full as i64,
    );
    t.eq(
        b"short set's length",
        set(GETREGSET, NT_PRSTATUS, 16).1 as i64,
        16,
    );
    t.eq(b"setregset", set(SETREGSET, NT_PRSTATUS, full).0, 0);
    t.eq(b"partial word", set(GETREGSET, NT_PRSTATUS, 12).0, EINVAL);
    t.eq(b"unknown set", set(GETREGSET, 0x7777, 320).0, EINVAL);
    t.ok(b"pc", regs[pc] == v[1] && v[1] != 0, v[1] as i64);
    t.ok(b"sp", regs[sp] == v[2] && v[2] != 0, v[2] as i64);

    sys_ptrace(PTRACE_SYSCALL, pid, 0, 0);
    t.eq(
        b"exit stop",
        i64::from(stop_sig(pid)),
        i64::from(SYSGOOD_TRAP),
    );
    let (n, v) = info(88);
    t.eq(b"exit size", n, 33);
    t.eq(b"exit kind", (v[0] & 0xff) as i64, 2);
    t.eq(b"exit result", v[3] as i64, sys_getpid());
    t.eq(b"no error", (v[4] & 0xff) as i64, 0);
    let (n, v) = info(8);
    t.eq(b"short buffer's size", n, 33);
    t.ok(
        b"short buffer",
        v[0] != u64::MAX && v[1] == u64::MAX,
        v[1] as i64,
    );

    sys_kill(pid, SIGKILL);
    sys_wait4(pid, None, 0, None);
    t.done();
}

/// At getppid's entry stop make it getpid (x86-64: orig_rax); the child's
/// expected exit status
#[cfg(target_arch = "x86_64")]
fn change_syscall(t: &mut T, pid: i64) -> i64 {
    const ORIG_RAX: usize = 15;
    let mut regs = [0u64; 27];
    t.eq(b"getregs", sys_ptrace(PTRACE_GETREGS, pid, 0, &mut regs), 0);
    t.eq(b"orig_rax", regs[ORIG_RAX] as i64, 110);
    regs[ORIG_RAX] = 39;
    t.eq(b"setregs", sys_ptrace(PTRACE_SETREGS, pid, 0, &regs), 0);
    7
}

#[cfg(target_arch = "aarch64")]
fn change_syscall(t: &mut T, pid: i64) -> i64 {
    const GETREGSET: i64 = 0x4204;
    const SETREGSET: i64 = 0x4205;
    const NT_ARM_SYSTEM_CALL: u64 = 0x404;
    let mut nr = 0i32;
    let mut iov = [(&raw mut nr) as u64, 4u64];
    // SAFETY: `iov` points to 4 writable bytes (`nr`) on this stack.
    let r = unsafe { sys_ptrace_raw(GETREGSET, pid, NT_ARM_SYSTEM_CALL, iov.as_mut_ptr() as u64) };
    t.eq(b"arm get syscall", r, 0);
    t.eq(b"arm syscall len", iov[1] as i64, 4);
    t.eq(b"arm syscall getppid", i64::from(nr), 173);
    let new_nr = 172i32; // __NR_getpid
    let mut set_iov = [(&raw const new_nr) as u64, 4u64];
    // SAFETY: `set_iov` points to 4 readable bytes (`new_nr`) on this stack.
    let r = unsafe {
        sys_ptrace_raw(
            SETREGSET,
            pid,
            NT_ARM_SYSTEM_CALL,
            set_iov.as_mut_ptr() as u64,
        )
    };
    t.eq(b"arm set syscall", r, 0);
    7
}

/// Child for `test_fpregs`: loads `init` into xmm0 (x86-64) or v0 (aarch64),
/// stops itself with SIGSTOP via raw syscall so the compiler cannot clobber
/// the vector register, then stores the register back and exits 0 iff the
/// tracer replaced it with `want`.
fn fpregs_child(init: &[u64; 2], want: &[u64; 2]) -> ! {
    sys_ptrace(PTRACE_TRACEME, 0, 0, 0);
    let pid = sys_getpid();
    let mut got = [0u64; 2];
    // SAFETY: loads 16 bytes from `init`, stops via kill(pid, SIGSTOP), and
    // stores 16 bytes to `got`.
    #[cfg(target_arch = "x86_64")]
    unsafe {
        core::arch::asm!(
            "movdqu xmm0, [{src}]",
            "syscall",
            "movdqu [{dst}], xmm0",
            src = in(reg) init.as_ptr(),
            dst = in(reg) got.as_mut_ptr(),
            in("rax") 62u64,
            in("rdi") pid,
            in("rsi") SIGSTOP,
            lateout("rax") _,
            lateout("rcx") _,
            lateout("r11") _,
            out("xmm0") _,
        );
    }
    // SAFETY: loads 16 bytes from `init`, stops via kill(pid, SIGSTOP), and
    // stores 16 bytes to `got`.
    #[cfg(target_arch = "aarch64")]
    unsafe {
        core::arch::asm!(
            "ldr q0, [{src}]",
            "svc #0",
            "str q0, [{dst}]",
            src = in(reg) init.as_ptr(),
            dst = in(reg) got.as_mut_ptr(),
            in("x8") 129u64,
            in("x0") pid,
            in("x1") SIGSTOP,
            lateout("x0") _,
            out("v0") _,
        );
    }
    sys_exit(u64::from(got != *want))
}

/// PTRACE_GETREGSET/SETREGSET (`NT_PRFPREG`) and legacy `PTRACE_GETFPREGS`/
/// `SETFPREGS` (x86-64 only; `-EIO` on aarch64).
fn test_fpregs() {
    const GETFPREGS: i64 = 14;
    #[cfg(target_arch = "x86_64")]
    const SETFPREGS: i64 = 15;
    const GETREGSET: i64 = 0x4204;
    const SETREGSET: i64 = 0x4205;
    const NT_PRFPREG: u64 = 2;
    #[cfg(target_arch = "aarch64")]
    const EIO: i64 = -5;
    #[cfg(target_arch = "x86_64")]
    const REG_LEN: usize = 512;
    #[cfg(target_arch = "x86_64")]
    const VEC0_OFF: usize = 160; // FXSAVE xmm0 offset
    #[cfg(target_arch = "aarch64")]
    const REG_LEN: usize = 528;
    #[cfg(target_arch = "aarch64")]
    const VEC0_OFF: usize = 0; // user_fpsimd_state vregs[0] offset

    let init = [0x1122_3344_5566_7788u64, 0x99aa_bbcc_ddee_ff00u64];
    let want = [0xdead_beef_cafe_babeu64, 0x0123_4567_89ab_cdefu64];

    let mut t = T::new(b"PTRACE_FPREGS");
    let pid = sys_fork();
    if pid == 0 {
        fpregs_child(&init, &want);
    }
    t.eq(b"stop", i64::from(stop_sig(pid)), i64::from(SIGSTOP));

    let mut buf = [0u8; 544];
    let mut iov = [buf.as_mut_ptr() as u64, buf.len() as u64];
    // SAFETY: `iov` covers `buf` on this stack.
    let r = unsafe { sys_ptrace_raw(GETREGSET, pid, NT_PRFPREG, iov.as_mut_ptr() as u64) };
    t.eq(b"getregset fp", r, 0);
    t.eq(b"fp len", iov[1] as i64, REG_LEN as i64);

    let lo = u64::from_le_bytes(buf[VEC0_OFF..VEC0_OFF + 8].try_into().unwrap());
    let hi = u64::from_le_bytes(buf[VEC0_OFF + 8..VEC0_OFF + 16].try_into().unwrap());
    t.ok(b"init vec0", lo == init[0] && hi == init[1], lo as i64);

    buf[VEC0_OFF..VEC0_OFF + 8].copy_from_slice(&want[0].to_le_bytes());
    buf[VEC0_OFF + 8..VEC0_OFF + 16].copy_from_slice(&want[1].to_le_bytes());

    #[cfg(target_arch = "x86_64")]
    {
        const EINVAL: i64 = -22;
        const MXCSR_OFF: usize = 24;

        // Linux x86-64 NT_PRFPREG enforces 8-byte word alignment, requires the
        // full 512-byte FXSAVE image on SETREGSET, and rejects reserved MXCSR
        // bits with EINVAL (in both SETFPREGS and SETREGSET).
        let mut bad_iov = [buf.as_mut_ptr() as u64, 516];
        // SAFETY: `bad_iov` covers 516 bytes of `buf` on this stack.
        t.eq(
            b"getregset align einval",
            unsafe { sys_ptrace_raw(GETREGSET, pid, NT_PRFPREG, bad_iov.as_mut_ptr() as u64) },
            EINVAL,
        );
        // SAFETY: `bad_iov` covers 516 bytes of `buf` on this stack.
        t.eq(
            b"setregset align einval",
            unsafe { sys_ptrace_raw(SETREGSET, pid, NT_PRFPREG, bad_iov.as_mut_ptr() as u64) },
            EINVAL,
        );
        bad_iov[1] = 504;
        // SAFETY: `bad_iov` covers 504 bytes of `buf` on this stack.
        t.eq(
            b"setregset short einval",
            unsafe { sys_ptrace_raw(SETREGSET, pid, NT_PRFPREG, bad_iov.as_mut_ptr() as u64) },
            EINVAL,
        );

        // Legacy GETFPREGS / SETFPREGS on x86-64
        let mut leg = [0u8; 512];
        // SAFETY: `leg` is 512 writable bytes (`struct user_fpregs_struct`).
        t.eq(
            b"getfpregs",
            unsafe { sys_ptrace_raw(GETFPREGS, pid, 0, leg.as_mut_ptr() as u64) },
            0,
        );
        let l0 = u64::from_le_bytes(leg[VEC0_OFF..VEC0_OFF + 8].try_into().unwrap());
        t.eq(b"legacy init", l0 as i64, init[0] as i64);

        let mut bad_mxcsr = leg;
        let orig_mxcsr = u32::from_le_bytes(leg[MXCSR_OFF..MXCSR_OFF + 4].try_into().unwrap());
        bad_mxcsr[MXCSR_OFF..MXCSR_OFF + 4]
            .copy_from_slice(&(orig_mxcsr | (1 << 31)).to_le_bytes());
        // SAFETY: `bad_mxcsr` is 512 readable bytes with a reserved MXCSR bit.
        t.eq(
            b"setfpregs bad mxcsr",
            unsafe { sys_ptrace_raw(SETFPREGS, pid, 0, bad_mxcsr.as_ptr() as u64) },
            EINVAL,
        );
        let mut bad_mxcsr_iov = [bad_mxcsr.as_mut_ptr() as u64, REG_LEN as u64];
        // SAFETY: `bad_mxcsr_iov` covers `bad_mxcsr` on this stack.
        t.eq(
            b"setregset bad mxcsr",
            unsafe {
                sys_ptrace_raw(
                    SETREGSET,
                    pid,
                    NT_PRFPREG,
                    bad_mxcsr_iov.as_mut_ptr() as u64,
                )
            },
            EINVAL,
        );

        leg[VEC0_OFF..VEC0_OFF + 8].copy_from_slice(&want[0].to_le_bytes());
        leg[VEC0_OFF + 8..VEC0_OFF + 16].copy_from_slice(&want[1].to_le_bytes());
        // SAFETY: `leg` is 512 readable bytes (`struct user_fpregs_struct`).
        t.eq(
            b"setfpregs",
            unsafe { sys_ptrace_raw(SETFPREGS, pid, 0, leg.as_ptr() as u64) },
            0,
        );
    }

    #[cfg(target_arch = "aarch64")]
    {
        // Linux arm64 returns -EIO for legacy GETFPREGS / SETFPREGS.
        let mut leg = [0u8; 528];
        // SAFETY: `leg` is a valid buffer; kernel returns -EIO.
        t.eq(
            b"arm getfpregs eio",
            unsafe { sys_ptrace_raw(GETFPREGS, pid, 0, leg.as_mut_ptr() as u64) },
            EIO,
        );
    }

    iov[1] = REG_LEN as u64;
    // SAFETY: `iov` covers `buf[..REG_LEN]`.
    t.eq(
        b"setregset fp",
        unsafe { sys_ptrace_raw(SETREGSET, pid, NT_PRFPREG, iov.as_mut_ptr() as u64) },
        0,
    );

    sys_ptrace(PTRACE_CONT, pid, 0, 0);
    let mut st = 0i32;
    t.eq(b"wait", sys_wait4(pid, Some(&mut st), 0, None), pid);
    t.eq(b"child saw new fp", i64::from((st >> 8) & 0xff), 0);
    t.done();
}

fn test_stop_kill() {
    let mut t = T::new(b"PTRACE_STOP_KILL");
    let pid = sys_fork();
    if pid == 0 {
        traced_child();
    }
    t.eq(b"stop", i64::from(stop_sig(pid)), i64::from(SIGSTOP));
    sys_kill(pid, SIGKILL);
    let mut st = 0i32;
    t.eq(b"wait", sys_wait4(pid, Some(&mut st), 0, None), pid);
    t.eq(b"killed", i64::from(st & 0x7f), i64::from(SIGKILL));
    t.done();
}

/// The SIGUSR1 handler's si_pid in the tracee (0 until it runs)
static SIPID: core::sync::atomic::AtomicI64 = core::sync::atomic::AtomicI64::new(0);

static TRACER_THREAD: Thread = Thread::new();

extern "C" fn on_usr1_info(_sig: i32, info: &SigInfo, _ctx: *mut u8) {
    SIPID.store(
        i64::from(info.si_pid.cast_unsigned()) | 1 << 32,
        core::sync::atomic::Ordering::SeqCst,
    );
}

/// The tracee: a SA_SIGINFO SIGUSR1 handler, a byte on `ready`, then
/// sleep until the handler ran; its si_pid goes out on `ready` too
fn sipid_tracee(ready: i32) -> ! {
    let act = SigAction::info(on_usr1_info, 0);
    hk_syscall::sys_rt_sigaction(10, Some(&act), None);
    // Unblocked (an earlier test may leave it blocked)
    let usr1 = 1u64 << 9;
    hk_syscall::sys_rt_sigprocmask(1, Some(&usr1), None);
    let b = 1u8;
    hk_syscall::sys_write(ready as u64, &b);
    // Not pause(): a signal taken between the check and it would be lost
    while SIPID.load(core::sync::atomic::Ordering::SeqCst) == 0 {
        crate::helpers::sleep_ms(1);
    }
    let pid = SIPID.load(core::sync::atomic::Ordering::SeqCst) as u32 as i32;
    hk_syscall::sys_write(ready as u64, &pid);
    sys_exit(0);
}

/// The tracer thread (arg: tracee pid << 32 | pipe read end): attach,
/// see the SIGSTOP stop, continue with SIGUSR1, then stay attached
/// until the tracee reports the si_pid it got (the tracee reads its
/// tracer as it takes the signal); its exit code is the check
extern "C" fn sipid_tracer(arg: u64) -> ! {
    const WALL: i32 = 0x4000_0000;
    let (pid, rd) = ((arg >> 32) as i64, (arg & 0xffff_ffff));
    let mut st = 0i32;
    let mut code = 0u64;
    if sys_ptrace(PTRACE_ATTACH, pid, 0, 0) != 0 {
        code = 1;
    } else if sys_wait4(pid, Some(&mut st), WALL, None) != pid || st & 0xff != 0x7f {
        code = 2;
    } else if sys_ptrace(PTRACE_CONT, pid, 0, 10) != 0 {
        code = 3;
    } else {
        let mut got = 0i32;
        let n = hk_syscall::sys_read(rd, &mut got);
        if n != 4 {
            code = 4;
        } else if i64::from(got) != hk_syscall::sys_gettid() {
            code = match i64::from(got) {
                0 => 7,
                p if p == sys_getpid() => 5,
                _ => 6,
            };
        }
    }
    SIPID.store(code as i64, core::sync::atomic::Ordering::SeqCst);
    sys_exit(0);
}

/// In a forked process: the tracee child, then the tracer thread; the
/// process's exit status is the tracer's check code (0: si_pid was the
/// tracer thread's tid; 5: it was the process's pid)
fn sipid_process() -> ! {
    let mut p = [0i32; 2];
    if hk_syscall::sys_pipe2(&mut p, 0) != 0 {
        sys_exit(10);
    }
    let c = sys_fork();
    if c == 0 {
        sipid_tracee(p[1]);
    }
    let mut b = 0u8;
    if hk_syscall::sys_read(p[0] as u64, &mut b) != 1 {
        sys_exit(11);
    }
    let arg = ((c as u64) << 32) | p[0] as u64;
    let tid = TRACER_THREAD.start(sipid_tracer, arg);
    if tid <= 0 || !TRACER_THREAD.join() {
        sys_exit(12);
    }
    let code = SIPID.load(core::sync::atomic::Ordering::SeqCst);
    let mut st = 0i32;
    sys_wait4(c, Some(&mut st), 0, None);
    sys_exit(code as u64);
}

fn test_tracer_sipid() {
    let mut t = T::new(b"PTRACE_TRACER_SIPID");
    let pid = sys_fork();
    if pid == 0 {
        sipid_process();
    }
    let mut st = 0i32;
    t.eq(b"wait", sys_wait4(pid, Some(&mut st), 0, None), pid);
    t.eq(b"status", i64::from(st), 0);
    t.done();
}

/// A word for PEEKDATA to find
static MAGIC: u64 = 0x1234_5678_9abc_def0;

/// In a uid-1000 tracer: PEEKDATA of a dumpable then a non-dumpable
/// TRACEME child; exit status: bit 0 dumpable peek wrong, bit 1
/// non-dumpable peek not EIO
fn peek_tracer() -> ! {
    sys_setresgid(1000, 1000, 1000);
    sys_setresuid(1000, 1000, 1000);
    let mut bad = 0;
    for dumpable in [1u64, 0] {
        let pid = sys_fork();
        if pid == 0 {
            sys_ptrace(PTRACE_TRACEME, 0, 0, 0);
            sys_prctl(PR_SET_DUMPABLE, dumpable, 0, 0, 0);
            sys_kill(sys_getpid(), SIGSTOP);
            sys_exit(0);
        }
        stop_sig(pid);
        let mut word = 0u64;
        let r = sys_ptrace(PTRACE_PEEKDATA, pid, &raw const MAGIC as u64, &mut word);
        if dumpable == 1 && (r != 0 || word != MAGIC) {
            bad |= 1;
        }
        if dumpable == 0 && r != -5 {
            bad |= 2;
        }
        sys_kill(pid, SIGKILL);
        let mut st = 0i32;
        sys_wait4(pid, Some(&mut st), 0, None);
    }
    sys_exit(bad);
}

fn test_peek_dumpable() {
    let mut t = T::new(b"PTRACE_PEEK_DUMPABLE");
    let pid = sys_fork();
    if pid == 0 {
        peek_tracer();
    }
    let mut st = 0i32;
    sys_wait4(pid, Some(&mut st), 0, None);
    t.eq(b"tracer status", i64::from(st), 0);
    t.done();
}

/// PTRACE_UNKNOWN_EIO: a request ptrace does not know is ESRCH for a
/// process the caller does not trace, EIO for its stopped tracee
/// (Linux sys_ptrace: ptrace_check_attach, then ptrace_request's
/// default)
fn test_unknown_request() {
    // SAFETY: Linux has no such request
    const UNKNOWN: Ptrace<Int> = unsafe { Ptrace::new(0x7777) };
    const ESRCH: i64 = -3;
    const EIO: i64 = -5;
    let mut t = T::new(b"PTRACE_UNKNOWN_EIO");
    let pid = sys_fork();
    if pid == 0 {
        sys_ptrace(PTRACE_TRACEME, 0, 0, 0);
        sys_kill(sys_getpid(), SIGSTOP);
        sys_exit(0);
    }
    let mut st = 0i32;
    sys_wait4(pid, Some(&mut st), 0, None);
    t.ok(b"stopped", st & 0xff == 0x7f, i64::from(st));
    t.eq(b"untraced", sys_ptrace(UNKNOWN, 1, 0, 0), ESRCH);
    t.eq(b"stopped tracee", sys_ptrace(UNKNOWN, pid, 0, 0), EIO);
    sys_kill(pid, SIGKILL);
    sys_wait4(pid, Some(&mut st), 0, None);
    t.done();
}

fn test_resume_sig_eio() {
    const EIO: i64 = -5;
    let mut t = T::new(b"PTRACE_RESUME_SIG_EIO");
    let pid = sys_fork();
    if pid == 0 {
        sys_ptrace(PTRACE_TRACEME, 0, 0, 0);
        sys_kill(sys_getpid(), SIGSTOP);
        sys_exit(0);
    }
    t.eq(b"stop", i64::from(stop_sig(pid)), i64::from(SIGSTOP));
    t.eq(b"cont 99", sys_ptrace(PTRACE_CONT, pid, 0, 99), EIO);
    t.eq(b"cont 1<<32", sys_ptrace(PTRACE_CONT, pid, 0, 1 << 32), EIO);
    t.eq(b"syscall 65", sys_ptrace(PTRACE_SYSCALL, pid, 0, 65), EIO);
    t.eq(b"detach 99", sys_ptrace(PTRACE_DETACH, pid, 0, 99), EIO);
    // Still stopped: this resume takes it
    t.eq(b"cont 0", sys_ptrace(PTRACE_CONT, pid, 0, 0), 0);
    let mut st = 0i32;
    t.eq(b"wait", sys_wait4(pid, Some(&mut st), 0, None), pid);
    t.eq(b"exit 0", i64::from(st), 0);
    t.done();
}
