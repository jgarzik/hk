//! Synchronous fault signals (Linux force_sig_fault semantics)
//!
//! Tests (each runs in a forked child so a broken kernel cannot take down
//! the test runner with a stray SIGSEGV):
//! - FAULT_SEGV_MAPERR: load from an unmapped page -> SIGSEGV handler with
//!   si_code SEGV_MAPERR, si_addr = fault address, ucontext PC = faulting
//!   instruction; the handler moves the PC past it and edits a register, and
//!   every other register (x86: including RCX/R11) survives rt_sigreturn
//! - FAULT_SEGV_ACCERR: store to a read-only page -> SEGV_ACCERR
//! - FAULT_PROT_NONE: load from a never-touched PROT_NONE page ->
//!   SEGV_ACCERR (the fault must not map a page there)
//! - FAULT_SIGILL: ud2 / udf -> SIGILL (ILL_ILLOPN on x86, ILL_ILLOPC on arm64)
//! - FAULT_SIGFPE: x86 integer divide by zero -> SIGFPE FPE_INTDIV
//! - FAULT_SIGBUS_ALIGN (x86): a misaligned load with RFLAGS.AC set ->
//!   SIGBUS BUS_ADRALN, no address (CR0.AM is on)
//! - FAULT_SIGTRAP: int3 / brk -> SIGTRAP
//! - FAULT_BLOCKED_KILL: fault with SIGSEGV blocked (handler installed) kills
//!   the task with SIGSEGV
//! - FAULT_IGNORED_KILL: fault with SIGSEGV ignored kills the task
//! - DF_ENTRY (x86): a breakpoint trap taken with DF set (`std`) delivers
//!   an intact signal frame (the kernel's string copies must run forward:
//!   entries clear DF) and sigreturn gives DF back
//! - FAULT_LAST_TRAP: a later SIGUSR1's sigcontext still shows the last
//!   fault (Linux thread.trap_nr/error_code/cr2; arm64 fault_address
//!   and an esr_context record)
//! - FAULT_KERNEL_ADDR: a load from a kernel address reports no kernel
//!   page-table detail: x86 err has PROT (and USER) set, arm64's ESR is
//!   a level 0 translation fault (Linux sanitize_error_code,
//!   set_thread_esr)
//! - BAD_IRET (x86): rt_sigreturn to a non-canonical RIP (Linux takes
//!   it; the return's IRET faults in kernel mode with the user GS base
//!   live) kills the task with SIGSEGV, the kernel survives

use crate::harness::{fail_num, pass};
#[cfg(target_arch = "x86_64")]
use crate::helpers::skip;
use crate::helpers::{print, print_num, println};
use crate::thread::Words;
use hk_syscall::Space;
use hk_syscall::load;
use hk_syscall::{
    MAP_ANONYMOUS, MAP_PRIVATE, PROT_NONE, PROT_READ, PTRACE_CONT, PTRACE_TRACEME, SIG_BLOCK,
    SIGILL, SIGSEGV, SIGTRAP, sys_exit, sys_fork, sys_rt_sigaction, sys_rt_sigprocmask, sys_wait4,
};
use hk_syscall::{SigAction, SigInfo};

const SEGV_MAPERR: i32 = 1;
const SEGV_ACCERR: i32 = 2;
#[cfg(target_arch = "x86_64")]
const ILL_ILLOPN: i32 = 2;
#[cfg(target_arch = "aarch64")]
const ILL_ILLOPC: i32 = 1;
#[cfg(target_arch = "x86_64")]
const FPE_INTDIV: i32 = 1;
#[cfg(target_arch = "x86_64")]
const BUS_ADRALN: i32 = 1;
#[cfg(target_arch = "x86_64")]
const SI_KERNEL: i32 = 0x80;
#[cfg(target_arch = "aarch64")]
const TRAP_BRKPT: i32 = 1;

/// Value the handler stores in the result register
const HANDLER_MARK: u64 = 0x5a5a_1234;
pub(crate) const MAGIC1: u64 = 0x1122_3344_5566_7788;
pub(crate) const MAGIC2: u64 = 0x0246_8ace_1357_9bdf;

/// What the handler saw
#[derive(Clone, Copy)]
struct Seen {
    count: u64,
    signo: i32,
    code: i32,
    addr: u64,
    pc: u64,
}

static SEEN: Words<5> = Words::new();

fn seen() -> Seen {
    let [count, signo, code, addr, pc] = SEEN.get();
    Seen {
        count,
        signo: signo as i32,
        code: code as i32,
        addr,
        pc,
    }
}

// ucontext offsets (Linux): x86-64 uc_mcontext at 40; arm64 at 176
#[cfg(target_arch = "x86_64")]
mod uc {
    pub const R12: usize = 40 + 4 * 8;
    pub const RAX: usize = 40 + 13 * 8;
    pub const RIP: usize = 40 + 16 * 8;
}
#[cfg(target_arch = "aarch64")]
mod uc {
    pub const fn x(n: usize) -> usize {
        176 + 8 + n * 8
    }
    pub const PC: usize = 176 + 8 + 31 * 8 + 8;
}

/// What the test sees of the handler's frame
///
/// # Safety
/// The kernel runs it as an `InfoHandler`.
unsafe extern "C" fn fault_handler(signo: i32, info: &SigInfo, ucp: *mut u8) {
    #[cfg(target_arch = "x86_64")]
    let (pc, result) = (uc::RIP, uc::RAX);
    #[cfg(target_arch = "aarch64")]
    let (pc, result) = (uc::PC, uc::x(12));
    // Where the test left the address to resume at
    #[cfg(target_arch = "x86_64")]
    let resume = uc::R12;
    #[cfg(target_arch = "aarch64")]
    let resume = uc::x(9);
    // SAFETY: offsets in the ucontext of this handler
    let reg = |at: usize| unsafe { ucp.add(at) }.cast::<u64>();
    // SAFETY: as above
    let (at, to) = unsafe { (reg(pc).read(), reg(resume).read()) };
    let w = |v: i32| v.cast_unsigned().into();
    SEEN.set([
        seen().count + 1,
        w(signo),
        w(info.si_code),
        info.si_addr(),
        at,
    ]);
    // SAFETY: as above; the instruction after the faulting one, whose
    // `run_fault!` expects the mark
    unsafe { reg(pc).write(to) };
    // SAFETY: as above
    unsafe { reg(result).write(HANDLER_MARK) };
}

/// Registers observed after the faulting instruction was skipped
pub(crate) struct After {
    /// Result register (x86 RAX / arm64 x12): must be HANDLER_MARK
    pub(crate) result: u64,
    /// Preserved registers (x86 RCX, R11 / arm64 x10, x11)
    pub(crate) keep1: u64,
    pub(crate) keep2: u64,
    /// Address of the faulting instruction
    pub(crate) fault_pc: u64,
    /// Address after it (where the handler resumes)
    pub(crate) resume_pc: u64,
}

/// Execute `$insn` (with the operand register x86 RDI / arm64 x0 = `$arg`
/// and x86 RSI = 0) after loading the preserved registers; return `After`.
#[cfg(target_arch = "x86_64")]
macro_rules! run_fault {
    ($insn:literal, $arg:expr) => {{
        let (result, keep1, keep2, fault_pc, resume_pc): (u64, u64, u64, u64, u64);
        // SAFETY: the instruction faults, and the handler goes on at label 4;
        // every register used is named
        unsafe {
            core::arch::asm!(
                "lea r12, [rip + 4f]",
                "lea r13, [rip + 3f]",
                "movabs rcx, {m1}",
                "movabs r11, {m2}",
                "xor eax, eax",
                "xor edx, edx",
                "3:",
                $insn,
                "4:",
                m1 = const MAGIC1,
                m2 = const MAGIC2,
                in("rdi") $arg,
                in("rsi") 0u64,
                out("rax") result,
                out("rcx") keep1,
                out("r11") keep2,
                out("rdx") _,
                out("r12") resume_pc,
                out("r13") fault_pc,
            );
        }
        After { result, keep1, keep2, fault_pc, resume_pc }
    }};
}

#[cfg(target_arch = "aarch64")]
macro_rules! run_fault {
    ($insn:literal, $arg:expr) => {{
        let (result, keep1, keep2, fault_pc, resume_pc): (u64, u64, u64, u64, u64);
        // SAFETY: the instruction faults, and the handler goes on at label 4;
        // every register used is named
        unsafe {
            core::arch::asm!(
                "adr x9, 4f",
                "adr x13, 3f",
                "mov x10, {m1}",
                "mov x11, {m2}",
                "mov x12, #0",
                "3:",
                $insn,
                "4:",
                m1 = in(reg) MAGIC1,
                m2 = in(reg) MAGIC2,
                in("x0") $arg,
                out("x9") resume_pc,
                out("x10") keep1,
                out("x11") keep2,
                out("x12") result,
                out("x13") fault_pc,
            );
        }
        After { result, keep1, keep2, fault_pc, resume_pc }
    }};
}

pub(crate) use run_fault;

/// The SIGSEGV of the last `run_fault!` since `reset`, if it faulted:
/// (si_code, si_addr)
pub(crate) fn fault_seen() -> Option<(i32, u64)> {
    let s = seen();
    (s.count > 0).then_some((s.code, s.addr))
}

/// Forget the faults seen so far
pub(crate) fn reset() {
    SEEN.set([0; 5]);
}

pub(crate) fn install(sig: u32) -> bool {
    install_with(sig, 0)
}

pub(crate) fn install_with(sig: u32, flags: u64) -> bool {
    let action = SigAction::info(fault_handler, flags);
    sys_rt_sigaction(sig, Some(&action), None) == 0
}

/// Check what the handler saw and the state after resuming. Prints the
/// result line; returns the child exit code.
fn verify(name: &[u8], after: &After, signo: u32, code: i32, addr: u64, pc: u64) -> u64 {
    let s = seen();
    let mut err: i64 = 0;
    if s.count != 1 {
        err = 1;
    } else if s.signo != signo as i32 {
        err = 2;
    } else if s.code != code {
        err = 3;
    } else if s.addr != addr {
        err = 4;
    } else if s.pc != pc {
        err = 5;
    } else if after.result != HANDLER_MARK {
        err = 6;
    } else if after.keep1 != MAGIC1 || after.keep2 != MAGIC2 {
        err = 7;
    } else if after.resume_pc <= after.fault_pc {
        err = 8;
    }
    print(name);
    if err == 0 {
        println(b":OK");
        return 0;
    }
    print(b":FAIL: check ");
    print_num(err);
    print(b" count=");
    print_num(s.count as i64);
    print(b" signo=");
    print_num(i64::from(s.signo));
    print(b" code=");
    print_num(i64::from(s.code));
    print(b" addr=");
    print_num(s.addr as i64);
    print(b" want ");
    print_num(addr as i64);
    print(b" pc=");
    print_num(s.pc as i64);
    print(b" want ");
    print_num(pc as i64);
    println(b"");
    1
}

/// Run `f` in a forked child; FAIL if the child did not exit normally
fn in_child(name: &[u8], f: fn() -> u64) {
    let pid = sys_fork();
    if pid == 0 {
        sys_exit(f());
    }
    if pid < 0 {
        print(name);
        println(b":FAIL: fork");
        return;
    }
    let mut status: i32 = 0;
    sys_wait4(pid, Some(&mut status), 0, None);
    if status & 0x7f != 0 {
        print(name);
        fail_num(b":FAIL: child killed by signal ", i64::from(status & 0x7f));
    } else if (status >> 8) & 0xff == 9 {
        print(name);
        println(b":FAIL: sigaction");
    }
}

/// As `in_child`, the child traced by its parent: the parent passes on
/// each signal-delivery stop's signal (a fault's SIGSEGV), so the
/// child's handler still gets the fault's details (Linux keeps the
/// siginfo across the ptrace stop)
fn in_traced_child(name: &[u8], f: fn() -> u64) {
    let pid = sys_fork();
    if pid == 0 {
        hk_syscall::sys_ptrace(PTRACE_TRACEME, 0, 0, 0);
        hk_syscall::sys_kill(hk_syscall::sys_getpid(), 19); // SIGSTOP
        sys_exit(f());
    }
    if pid < 0 {
        print(name);
        println(b":FAIL: fork");
        return;
    }
    let mut status: i32 = 0;
    loop {
        sys_wait4(pid, Some(&mut status), 0, None);
        if status & 0xff != 0x7f {
            break;
        }
        // A stop: SIGSTOP is swallowed, anything else passed on
        let sig = (status >> 8) & 0xff;
        let pass = if sig == 19 { 0 } else { sig as u64 };
        hk_syscall::sys_ptrace(PTRACE_CONT, pid, 0, pass);
    }
    if status & 0x7f != 0 {
        print(name);
        fail_num(b":FAIL: child killed by signal ", i64::from(status & 0x7f));
    }
}

/// segv_maperr under a tracer
fn segv_traced() -> u64 {
    if !install(SIGSEGV) {
        return 9;
    }
    let addr = unmapped_page() + 0x30;
    #[cfg(target_arch = "x86_64")]
    let a = run_fault!("mov rax, [rdi]", addr);
    #[cfg(target_arch = "aarch64")]
    let a = run_fault!("ldr x12, [x0]", addr);
    verify(
        b"FAULT_SEGV_TRACED",
        &a,
        SIGSEGV,
        SEGV_MAPERR,
        addr,
        a.fault_pc,
    )
}

fn unmapped_page() -> u64 {
    let mut vm = Space::new();
    let a = vm.mmap(0, 4096, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    vm.munmap(a as u64, 4096);
    a as u64
}

fn segv_maperr() -> u64 {
    if !install(SIGSEGV) {
        return 9;
    }
    let addr = unmapped_page() + 0x28;
    #[cfg(target_arch = "x86_64")]
    let a = run_fault!("mov rax, [rdi]", addr);
    #[cfg(target_arch = "aarch64")]
    let a = run_fault!("ldr x12, [x0]", addr);
    verify(
        b"FAULT_SEGV_MAPERR",
        &a,
        SIGSEGV,
        SEGV_MAPERR,
        addr,
        a.fault_pc,
    )
}

fn segv_accerr() -> u64 {
    let mut vm = Space::new();
    if !install(SIGSEGV) {
        return 9;
    }
    let page = vm.mmap(0, 4096, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0) as u64;
    let addr = page + 0x100;
    // Populate it first: the store then hits a present read-only page
    vm.get::<u64>(addr);
    #[cfg(target_arch = "x86_64")]
    let a = run_fault!("mov qword ptr [rdi], rdx", addr);
    #[cfg(target_arch = "aarch64")]
    let a = run_fault!("str x10, [x0]", addr);
    vm.munmap(page, 4096);
    verify(
        b"FAULT_SEGV_ACCERR",
        &a,
        SIGSEGV,
        SEGV_ACCERR,
        addr,
        a.fault_pc,
    )
}

fn segv_prot_none() -> u64 {
    let mut vm = Space::new();
    if !install(SIGSEGV) {
        return 9;
    }
    let page = vm.mmap(0, 4096, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0) as u64;
    let addr = page + 0x40;
    #[cfg(target_arch = "x86_64")]
    let a = run_fault!("mov rax, [rdi]", addr);
    #[cfg(target_arch = "aarch64")]
    let a = run_fault!("ldr x12, [x0]", addr);
    vm.munmap(page, 4096);
    verify(
        b"FAULT_PROT_NONE",
        &a,
        SIGSEGV,
        SEGV_ACCERR,
        addr,
        a.fault_pc,
    )
}

fn sigill() -> u64 {
    if !install(SIGILL) {
        return 9;
    }
    #[cfg(target_arch = "x86_64")]
    {
        let a = run_fault!("ud2", 0u64);
        verify(
            b"FAULT_SIGILL",
            &a,
            SIGILL,
            ILL_ILLOPN,
            a.fault_pc,
            a.fault_pc,
        )
    }
    #[cfg(target_arch = "aarch64")]
    {
        let a = run_fault!("udf #0", 0u64);
        verify(
            b"FAULT_SIGILL",
            &a,
            SIGILL,
            ILL_ILLOPC,
            a.fault_pc,
            a.fault_pc,
        )
    }
}

#[cfg(target_arch = "x86_64")]
fn sigfpe() -> u64 {
    if !install(hk_syscall::SIGFPE) {
        return 9;
    }
    // RDX:RAX = 0, divisor RSI = 0
    let a = run_fault!("div rsi", 0u64);
    verify(
        b"FAULT_SIGFPE",
        &a,
        hk_syscall::SIGFPE,
        FPE_INTDIV,
        a.fault_pc,
        a.fault_pc,
    )
}

/// RFLAGS.AC
#[cfg(target_arch = "x86_64")]
const FLAG_AC: u64 = 1 << 18;

/// Turn alignment checking on or off for this thread
#[cfg(target_arch = "x86_64")]
#[inline(always)]
fn align_check(on: bool) {
    let set = if on { FLAG_AC } else { 0 };
    // SAFETY: changes RFLAGS.AC only, on this thread's own stack
    unsafe {
        core::arch::asm!(
            "pushfq",
            "and qword ptr [rsp], {clear}",
            "or [rsp], {set}",
            "popfq",
            clear = const !(FLAG_AC as i64),
            set = in(reg) set,
        );
    }
}

/// `fault_handler` without alignment checking, here and after it: the
/// compiler's own accesses need not be aligned
///
/// # Safety
/// The kernel runs it as an `InfoHandler`.
#[cfg(target_arch = "x86_64")]
unsafe extern "C" fn align_handler(signo: i32, info: &SigInfo, ucp: *mut u8) {
    align_check(false);
    // SAFETY: the kernel's ucontext for this handler
    unsafe {
        let eflags = ucp.add(UC_EFL).cast::<u64>();
        eflags.write(eflags.read() & !FLAG_AC);
        fault_handler(signo, info, ucp);
    }
}

#[cfg(target_arch = "x86_64")]
fn sigbus_align() -> u64 {
    let action = SigAction::info(align_handler, 0);
    if sys_rt_sigaction(hk_syscall::SIGBUS, Some(&action), None) != 0 {
        return 9;
    }
    let words = [0u64; 2];
    let odd = words.as_ptr() as u64 + 1;
    align_check(true);
    let a = run_fault!("mov eax, [rdi]", odd);
    align_check(false);
    verify(
        b"FAULT_SIGBUS_ALIGN",
        &a,
        hk_syscall::SIGBUS,
        BUS_ADRALN,
        0,
        a.fault_pc,
    )
}

/// Whether the CPU is QEMU's TCG (its CPUID signature, "TCGTCGTCGTCG")
#[cfg(target_arch = "x86_64")]
fn tcg() -> bool {
    core::arch::x86_64::__cpuid(0x4000_0000).ebx == u32::from_le_bytes(*b"TCGT")
}

fn sigtrap() -> u64 {
    if !install(SIGTRAP) {
        return 9;
    }
    #[cfg(target_arch = "x86_64")]
    {
        // int3 is a trap: the PC already points past it; no fault address
        let a = run_fault!("int3", 0u64);
        verify(b"FAULT_SIGTRAP", &a, SIGTRAP, SI_KERNEL, 0, a.resume_pc)
    }
    #[cfg(target_arch = "aarch64")]
    {
        let a = run_fault!("brk #0", 0u64);
        verify(
            b"FAULT_SIGTRAP",
            &a,
            SIGTRAP,
            TRAP_BRKPT,
            a.fault_pc,
            a.fault_pc,
        )
    }
}

/// Fault in a child set up by `prep`; the child must die by SIGSEGV
fn expect_killed(name: &[u8], prep: fn() -> bool) {
    let pid = sys_fork();
    if pid == 0 {
        if !prep() {
            sys_exit(9);
        }
        let addr = unmapped_page();
        load(addr);
        sys_exit(0);
    }
    if pid < 0 {
        print(name);
        println(b":FAIL: fork");
        return;
    }
    let mut status: i32 = 0;
    sys_wait4(pid, Some(&mut status), 0, None);
    print(name);
    if status & 0x7f == SIGSEGV as i32 {
        println(b":OK");
    } else {
        fail_num(b":FAIL: wait status ", i64::from(status));
    }
}

fn prep_blocked() -> bool {
    let set: u64 = 1 << (SIGSEGV - 1);
    install(SIGSEGV) && sys_rt_sigprocmask(SIG_BLOCK, Some(&set), None) == 0
}

fn prep_ignored() -> bool {
    let action = SigAction::IGN;
    sys_rt_sigaction(SIGSEGV, Some(&action), None) == 0
}

/// Run all fault-signal tests
pub fn run_tests() {
    in_child(b"FAULT_SEGV_MAPERR", segv_maperr);
    in_traced_child(b"FAULT_SEGV_TRACED", segv_traced);
    in_child(b"FAULT_SEGV_ACCERR", segv_accerr);
    in_child(b"FAULT_PROT_NONE", segv_prot_none);
    in_child(b"FAULT_SIGILL", sigill);
    #[cfg(target_arch = "x86_64")]
    in_child(b"FAULT_SIGFPE", sigfpe);
    #[cfg(target_arch = "x86_64")]
    if tcg() {
        skip(b"FAULT_SIGBUS_ALIGN", b"QEMU TCG has no alignment check");
    } else {
        in_child(b"FAULT_SIGBUS_ALIGN", sigbus_align);
    }
    in_child(b"FAULT_SIGTRAP", sigtrap);
    in_child(b"FAULT_LAST_TRAP", last_trap);
    in_child(b"FAULT_KERNEL_ADDR", kernel_addr);
    expect_killed(b"FAULT_BLOCKED_KILL", prep_blocked);
    expect_killed(b"FAULT_IGNORED_KILL", prep_ignored);
    #[cfg(target_arch = "x86_64")]
    df_entry();
    #[cfg(target_arch = "x86_64")]
    bad_iret();
    #[cfg(target_arch = "x86_64")]
    mov_ss_db();
}

/// x86 ucontext: uc_mcontext.{r11, rcx, rip, eflags} (uc_flags, uc_link,
/// uc_stack = 40 bytes, then gregs r8..eflags)
#[cfg(target_arch = "x86_64")]
const UC_R11: usize = 40 + 3 * 8;
#[cfg(target_arch = "x86_64")]
const UC_RCX: usize = 40 + 14 * 8;
#[cfg(target_arch = "x86_64")]
const UC_RIP: usize = 40 + 16 * 8;
#[cfg(target_arch = "x86_64")]
const UC_EFL: usize = 40 + 17 * 8;

/// SIGUSR1 handler: return to a non-canonical RIP with RCX == RIP and
/// R11 == EFLAGS so `sysret_ok` must reject the return via its canonical
/// RIP check rather than falling back to IRET for a register mismatch.
///
/// # Safety
/// The kernel runs it as an `InfoHandler`.
#[cfg(target_arch = "x86_64")]
unsafe extern "C" fn bad_rip_handler(_sig: i32, _info: &SigInfo, uc: *mut u8) {
    const NON_CANONICAL: u64 = 0x8000_0000_0000_0000;
    // SAFETY: the kernel's ucontext for this handler
    unsafe {
        let efl = uc.add(UC_EFL).cast::<u64>().read_volatile();
        uc.add(UC_RIP).cast::<u64>().write_volatile(NON_CANONICAL);
        uc.add(UC_RCX).cast::<u64>().write_volatile(NON_CANONICAL);
        uc.add(UC_R11).cast::<u64>().write_volatile(efl);
    }
}

/// BAD_IRET: a sigreturn to a non-canonical RIP dies of SIGSEGV
#[cfg(target_arch = "x86_64")]
fn bad_iret() {
    use hk_syscall::{SIGUSR1, sys_getpid, sys_kill};
    let pid = sys_fork();
    if pid == 0 {
        let action = SigAction::info(bad_rip_handler, 0);
        if sys_rt_sigaction(SIGUSR1, Some(&action), None) != 0 {
            sys_exit(100);
        }
        sys_kill(sys_getpid(), SIGUSR1);
        sys_exit(1); // not reached: the sigreturn goes to the bad RIP
    }
    let mut status: i32 = 0;
    let r = sys_wait4(pid, Some(&mut status), 0, None);
    if r == pid && status & 0x7f == SIGSEGV as i32 {
        pass(b"BAD_IRET");
    } else {
        fail_num(b"BAD_IRET:FAIL status ", i64::from(status));
    }
}

/// MOV_SS_DB (CVE-2018-8897): `popfq` (TF=1) -> `mov ss` -> `syscall`
/// delivers a deferred `#DB` at `syscall_entry` while CPL == 0, RSP sits
/// 8 bytes above an unmapped guard page, and user GS is still live. With
/// `IST_DB` + paranoid GS handling, the kernel switches off user RSP onto
/// `IST_DB`, absorbs the entry `#DB`, completes `getpid`, and returns to
/// Ring 3 where the child dies of `SIGTRAP`.
#[cfg(target_arch = "x86_64")]
fn mov_ss_db() {
    use hk_syscall::{
        MAP_ANONYMOUS, MAP_PRIVATE, PROT_NONE, PROT_READ, PROT_WRITE, sys_mmap, sys_mprotect,
    };

    let pid = sys_fork();
    if pid == 0 {
        let base = sys_mmap(
            0,
            8192,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS,
            -1,
            0,
        );
        // SAFETY: `base` was just returned by `sys_mmap` and is not referenced
        // anywhere in the child; protecting the first page creates a guard page
        // directly below `stack_lo`.
        if base < 0 || unsafe { sys_mprotect(base as u64, 4096, PROT_NONE) } != 0 {
            sys_exit(101);
        }
        let stack_lo = (base as u64) + 4096;
        let cur_flags: u64;
        // SAFETY: reading RFLAGS into a local variable has no side effects.
        unsafe {
            core::arch::asm!("pushfq; pop {}", out(reg) cur_flags);
        }
        // SAFETY: `stack_lo` is the first qword of the mapped RW page right
        // above the PROT_NONE guard page.
        unsafe {
            (stack_lo as *mut u64).write_volatile(cur_flags | 0x100);
        }
        let mut r: u64;
        // SAFETY: `stack_lo` holds valid flags for `popfq` (leaving RSP at
        // `stack_lo + 8`), `mov ss` reloads the current valid user SS, and
        // `syscall` invokes read-only SYS_getpid (39).
        unsafe {
            core::arch::asm!(
                "mov {ss_reg:x}, ss",
                "mov eax, 39",
                "mov rsp, {stack_lo}",
                "popfq",
                "mov ss, {ss_reg:x}",
                "syscall",
                "nop",
                stack_lo = in(reg) stack_lo,
                ss_reg = out(reg) _,
                out("rax") r,
                out("rcx") _,
                out("r11") _,
            );
        }
        sys_exit(r & 0x7f);
    }
    let mut status: i32 = 0;
    let r = sys_wait4(pid, Some(&mut status), 0, None);
    if r == pid && status & 0x7f == SIGTRAP as i32 {
        pass(b"MOV_SS_DB");
    } else {
        fail_num(b"MOV_SS_DB:FAIL status ", i64::from(status));
    }
}

#[cfg(target_arch = "x86_64")]
extern "C" fn trap_handler(_sig: i32) {}

/// DF_ENTRY: `std; int3` in a child with a SIGTRAP handler; the child
/// gets past the trap with its registers and DF intact
#[cfg(target_arch = "x86_64")]
fn df_entry() {
    let pid = sys_fork();
    if pid == 0 {
        let action = SigAction::new(trap_handler, 0);
        if sys_rt_sigaction(SIGTRAP, Some(&action), None) != 0 {
            sys_exit(100);
        }
        let (flags, kept): (u64, u64);
        // SAFETY: DF set only around the trap
        unsafe {
            core::arch::asm!(
                "mov {k}, 0x1234",
                "std",
                "int3",
                "pushfq",
                "pop {f}",
                "cld",
                f = out(reg) flags,
                k = out(reg) kept,
            );
        }
        let ok = flags & 0x400 != 0 && kept == 0x1234;
        sys_exit(if ok { 0 } else { 1 });
    }
    let mut status: i32 = 0;
    let r = sys_wait4(pid, Some(&mut status), 0, None);
    if r == pid && status == 0 {
        pass(b"DF_ENTRY");
    } else {
        fail_num(b"DF_ENTRY:FAIL status ", i64::from(status));
    }
}

/// The SIGUSR1 handler's view of its sigcontext: (trapno or 0, error /
/// ESR, cr2 / fault_address)
static LAST: Words<3> = Words::new();

/// What the test sees of the handler's frame
///
/// # Safety
/// The kernel runs it as an `InfoHandler`.
unsafe extern "C" fn last_handler(_sig: i32, _info: &SigInfo, uc: *mut u8) {
    // SAFETY: the kernel's ucontext for this handler (Linux layouts)
    unsafe {
        #[cfg(target_arch = "x86_64")]
        let seen = {
            let r = |at: usize| core::ptr::read_unaligned(uc.add(40 + at) as *const u64);
            // sigcontext err 152, trapno 160, cr2 176
            [r(160), r(152), r(176)]
        };
        #[cfg(target_arch = "aarch64")]
        let seen = {
            let r = |at: usize| core::ptr::read_unaligned(uc.add(at) as *const u64);
            // __reserved records from uc + 176 + 288: the esr_context's
            let mut at = 176 + 288;
            let mut esr = 0;
            loop {
                let head = r(at);
                let (magic, size) = (head as u32, (head >> 32) as usize);
                if magic == 0 || size == 0 {
                    break;
                }
                if magic == 0x4553_5201 {
                    esr = r(at + 8);
                }
                at += size;
            }
            [0, esr, r(176)]
        };
        LAST.set(seen);
    }
}

/// Fault on a load from `addr`, then read the last-fault details a
/// SIGUSR1 frame reports: (trapno, err / ESR, cr2 / fault_address)
fn fault_details(addr: u64) -> [u64; 3] {
    #[cfg(target_arch = "x86_64")]
    let _ = run_fault!("mov rax, [rdi]", addr);
    #[cfg(target_arch = "aarch64")]
    let _ = run_fault!("ldr x12, [x0]", addr);
    let act = SigAction::info(last_handler, 0);
    sys_rt_sigaction(10, Some(&act), None);
    hk_syscall::sys_kill(hk_syscall::sys_getpid(), 10);
    LAST.get()
}

fn kernel_addr() -> u64 {
    if !install(SIGSEGV) {
        return 9;
    }
    #[cfg(target_arch = "x86_64")]
    let addr = 0xffff_c900_dead_0000u64;
    #[cfg(target_arch = "aarch64")]
    let addr = 0xffff_0000_dead_0000u64;
    let [trapno, err, fault] = fault_details(addr);
    // x86: PROT | USER, page fault; arm64: data abort, FSC 0x04
    #[cfg(target_arch = "x86_64")]
    let ok = trapno == 14 && err & 5 == 5 && fault == addr;
    #[cfg(target_arch = "aarch64")]
    let ok = trapno == 0 && err >> 26 == 0x24 && err & 0x3f == 4 && fault == addr;
    if ok {
        pass(b"FAULT_KERNEL_ADDR");
        0
    } else {
        print(b"FAULT_KERNEL_ADDR:FAIL trapno=");
        print_num(trapno as i64);
        print(b" err=");
        print_num(err as i64);
        print(b" fault=");
        print_num(fault as i64);
        println(b"");
        1
    }
}

fn last_trap() -> u64 {
    if !install(SIGSEGV) {
        return 9;
    }
    let addr = unmapped_page() + 0x18;
    let [trapno, err, fault] = fault_details(addr);
    #[cfg(target_arch = "x86_64")]
    let ok = trapno == 14 && err & 4 != 0 && fault == addr;
    #[cfg(target_arch = "aarch64")]
    let ok = trapno == 0 && err != 0 && fault == addr;
    if ok {
        pass(b"FAULT_LAST_TRAP");
        0
    } else {
        print(b"FAULT_LAST_TRAP:FAIL trapno=");
        print_num(trapno as i64);
        print(b" err=");
        print_num(err as i64);
        print(b" fault=");
        print_num(fault as i64);
        println(b"");
        1
    }
}
