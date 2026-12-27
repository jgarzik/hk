//! Alternate signal stack (Linux kernel/signal.c do_sigaltstack,
//! signal_delivered, restore_altstack; arch get_sigframe)
//!
//! Tests (run as an isolated group: a broken kernel kills a child, not init):
//! - SIGALTSTACK_MODE_ONSTACK: ss_flags SS_ONSTACK enables the stack like
//!   0; a query off the stack reports 0
//! - SIGALTSTACK_MINSIZE: ENOMEM below the arch MINSIGSTKSZ, OK at it
//! - SIGALTSTACK_DELIVER: an SA_ONSTACK handler runs on the alt stack, one
//!   without SA_ONSTACK on the interrupted stack
//! - SIGALTSTACK_FRESH: a handler frame on alt stack pages never touched
//!   before, its FP image across a page boundary (x86: the XSAVE straight
//!   to the frame faults and is retried, Linux copy_fpstate_to_sigframe),
//!   is delivered and returns
//! - SIGALTSTACK_UCSTACK: the handler's uc_stack is the stack as set
//!   (Linux __save_altstack: the stored flags, no SS_ONSTACK)
//! - SIGALTSTACK_ONSTACK_EPERM: on the stack, a change is EPERM and a
//!   query reports SS_ONSTACK
//! - SIGALTSTACK_AUTODISARM: with SS_AUTODISARM the handler finds it
//!   disabled; rt_sigreturn puts it back
//! - SIGALTSTACK_FORK: fork and vfork children inherit it; a CLONE_VM
//!   thread starts without one
//! - SIGALTSTACK_OVERFLOW: the SIGSEGV of a stack overflow into a guard
//!   page is caught by an SA_ONSTACK handler

use crate::harness::{R, check, report_r};
use crate::thread::Slot;
use crate::thread::Thread;
use crate::thread::Words;
use hk_syscall::Space;
use hk_syscall::{
    MAP_ANONYMOUS, MAP_PRIVATE, PROT_NONE, PROT_READ, PROT_WRITE, SA_ONSTACK, SIGCHLD, SIGSEGV,
    SIGUSR1, sys_exit, sys_exit_group, sys_fork, sys_getpid, sys_gettid, sys_rt_sigaction,
    sys_sigaltstack, sys_tgkill, sys_wait4,
};
use hk_syscall::{Map, SigAction, SigInfo, SigStack, sys_sigaltstack_get};

const SS_ONSTACK: i32 = 1;
const SS_DISABLE: i32 = 2;
const SS_AUTODISARM: i32 = 1 << 31;
const EPERM: i64 = -1;
const ENOMEM: i64 = -12;
#[cfg(target_arch = "x86_64")]
const MINSIGSTKSZ: u64 = 2048;
#[cfg(target_arch = "aarch64")]
const MINSIGSTKSZ: u64 = 5120;

const ALT_SIZE: u64 = 65536;
use crate::helpers::PAGE;

/// The alternate stack, only ever used by handlers
static ALT: Slot<Map> = Slot::new();
static THREAD: Thread<{ ALT_SIZE as usize }> = Thread::new();

/// What the SIGUSR1 handler saw
struct Seen {
    count: u64,
    /// Its own stack pointer
    sp: u64,
    /// ucontext uc_stack
    uc: SigStack,
    /// sigaltstack(NULL, &oss) inside it
    query: SigStack,
    /// sigaltstack(&WANT, NULL) inside it
    set_ret: i64,
}

static SEEN: Words<9> = Words::new();
fn words(ss: SigStack) -> [u64; 3] {
    [ss.ss_sp, u64::from(ss.ss_flags.cast_unsigned()), ss.ss_size]
}

fn stack([sp, flags, size]: [u64; 3]) -> SigStack {
    SigStack::new(sp, flags as i32, size)
}

fn seen() -> Seen {
    let [count, sp, u0, u1, u2, q0, q1, q2, r] = SEEN.get();
    Seen {
        count,
        sp,
        uc: stack([u0, u1, u2]),
        query: stack([q0, q1, q2]),
        set_ret: r.cast_signed(),
    }
}

/// The stack the test installed (the handler tries to install it again)
static WANT: Words<3> = Words::new();

pub fn run_tests() {
    let (prot, flags) = (PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS);
    ALT.set(Map::new(ALT_SIZE, prot, flags, -1, 0).expect("mmap"));
    test_mode_onstack();
    test_minsize();
    test_deliver();
    test_fresh();
    test_ucstack();
    test_onstack_eperm();
    test_autodisarm();
    test_fork();
    test_overflow();
    disable();
}

fn alt() -> u64 {
    ALT.get().addr()
}

/// `sp` lies on the alt stack (Linux __on_sig_stack: it grows down)
fn in_alt(sp: u64) -> bool {
    sp > alt() && sp - alt() <= ALT_SIZE
}

#[inline(always)]
fn cur_sp() -> u64 {
    let sp: u64;
    // SAFETY: reads the stack pointer
    #[cfg(target_arch = "x86_64")]
    unsafe {
        core::arch::asm!("mov {}, rsp", out(reg) sp)
    };
    // SAFETY: reads the stack pointer
    #[cfg(target_arch = "aarch64")]
    unsafe {
        core::arch::asm!("mov {}, sp", out(reg) sp)
    };
    sp
}

fn set(ss: SigStack) -> i64 {
    // SAFETY: no stack, or (part of) ALT, which nothing else uses
    unsafe { sys_sigaltstack(&ss) }
}

/// Install `ss` as the stack the test wants (the handler's retry too)
fn want(ss: SigStack) -> i64 {
    WANT.set(words(ss));
    set(ss)
}

fn get() -> SigStack {
    let mut oss = SigStack::new(0, -1, 0);
    let r = sys_sigaltstack_get(&mut oss);
    if r != 0 {
        oss.ss_flags = r as i32;
    }
    oss
}

fn disable() {
    set(SigStack::new(0, SS_DISABLE, 0));
}

/// What the test sees of the handler's frame
///
/// # Safety
/// The kernel runs it as an `InfoHandler`.
unsafe extern "C" fn usr1(_sig: i32, _info: &SigInfo, ucp: *mut u8) {
    let sp = cur_sp();
    // uc_stack follows uc_flags and uc_link on both arches
    // SAFETY: the ucontext of this handler
    let uc = unsafe { ucp.add(16).cast::<SigStack>().read_unaligned() };
    let query = get();
    let set_ret = set(stack(WANT.get()));
    let ([u0, u1, u2], [q0, q1, q2]) = (words(uc), words(query));
    let (count, r) = (seen().count + 1, set_ret.cast_unsigned());
    SEEN.set([count, sp, u0, u1, u2, q0, q1, q2, r]);
}

/// Raise SIGUSR1 with the handler's sa_flags `flags`; what it saw
fn raise(flags: u64) -> Seen {
    let act = SigAction::info(usr1, flags);
    sys_rt_sigaction(SIGUSR1, Some(&act), None);
    SEEN.set([0; 9]);
    sys_tgkill(sys_getpid(), sys_gettid(), SIGUSR1);
    seen()
}

fn test_mode_onstack() {
    report_r(b"SIGALTSTACK_MODE_ONSTACK", mode_onstack());
    disable();
}

fn mode_onstack() -> R {
    let r = set(SigStack::new(alt(), SS_ONSTACK, ALT_SIZE));
    check(b"set SS_ONSTACK", r == 0, r)?;
    let q = get();
    check(b"sp", q.ss_sp == alt(), q.ss_sp as i64)?;
    check(b"size", q.ss_size == ALT_SIZE, q.ss_size as i64)?;
    check(
        b"flags off the stack",
        q.ss_flags == 0,
        i64::from(q.ss_flags),
    )
}

fn test_minsize() {
    report_r(b"SIGALTSTACK_MINSIZE", minsize());
    disable();
}

fn minsize() -> R {
    let r = set(SigStack::new(alt(), 0, MINSIGSTKSZ - 1));
    check(b"below MINSIGSTKSZ", r == ENOMEM, r)?;
    let r = set(SigStack::new(alt(), 0, MINSIGSTKSZ));
    check(b"at MINSIGSTKSZ", r == 0, r)
}

fn test_deliver() {
    report_r(b"SIGALTSTACK_DELIVER", deliver());
    disable();
}

fn deliver() -> R {
    let r = want(SigStack::new(alt(), 0, ALT_SIZE));
    check(b"set", r == 0, r)?;
    let s = raise(SA_ONSTACK);
    check(b"SA_ONSTACK ran", s.count == 1, s.count as i64)?;
    check(b"SA_ONSTACK sp on alt", in_alt(s.sp), s.sp as i64)?;
    let s = raise(0);
    check(b"plain ran", s.count == 1, s.count as i64)?;
    check(b"plain sp off alt", !in_alt(s.sp), s.sp as i64)
}

fn test_fresh() {
    report_r(b"SIGALTSTACK_FRESH", fresh());
    disable();
}

fn fresh() -> R {
    let mut vm = Space::new();
    let len = 4 * PAGE;
    let base = vm.mmap(
        0,
        len,
        PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS,
        -1,
        0,
    );
    check(b"mmap", base >= 0, base)?;
    let base = base as u64;
    // The top 580 bytes past a page boundary: an x86 FP image (836
    // bytes with AVX, 64-byte aligned below the top) starts in the
    // page below, which nothing touched
    let size = 3 * PAGE + 580;
    let r = want(SigStack::new(base, 0, size));
    let s = raise(SA_ONSTACK);
    disable();
    vm.munmap(base, len);
    check(b"set", r == 0, r)?;
    check(b"ran", s.count == 1, s.count as i64)?;
    check(b"sp on it", s.sp > base && s.sp - base <= size, s.sp as i64)
}

fn test_ucstack() {
    report_r(b"SIGALTSTACK_UCSTACK", ucstack());
    disable();
}

fn ucstack() -> R {
    let ss = SigStack::new(alt(), 0, ALT_SIZE);
    let r = want(ss);
    check(b"set", r == 0, r)?;
    let s = raise(SA_ONSTACK);
    check(b"ran", s.count == 1, s.count as i64)?;
    check(b"uc_stack.ss_sp", s.uc.ss_sp == alt(), s.uc.ss_sp as i64)?;
    check(
        b"uc_stack.ss_size",
        s.uc.ss_size == ALT_SIZE,
        s.uc.ss_size as i64,
    )?;
    check(
        b"uc_stack.ss_flags",
        s.uc.ss_flags == 0,
        i64::from(s.uc.ss_flags),
    )?;
    // A stack set with SS_ONSTACK keeps that mode word
    let r = want(SigStack::new(alt(), SS_ONSTACK, ALT_SIZE));
    check(b"set SS_ONSTACK", r == 0, r)?;
    let s = raise(SA_ONSTACK);
    check(
        b"uc_stack mode",
        s.uc.ss_flags == SS_ONSTACK,
        i64::from(s.uc.ss_flags),
    )
}

fn test_onstack_eperm() {
    report_r(b"SIGALTSTACK_ONSTACK_EPERM", onstack_eperm());
    disable();
}

fn onstack_eperm() -> R {
    let r = want(SigStack::new(alt(), 0, ALT_SIZE));
    check(b"set", r == 0, r)?;
    let s = raise(SA_ONSTACK);
    check(b"ran", s.count == 1, s.count as i64)?;
    check(b"change on it", s.set_ret == EPERM, s.set_ret)?;
    check(
        b"query flags",
        s.query.ss_flags == SS_ONSTACK,
        i64::from(s.query.ss_flags),
    )?;
    check(b"query sp", s.query.ss_sp == alt(), s.query.ss_sp as i64)?;
    let q = get();
    check(b"after: flags", q.ss_flags == 0, i64::from(q.ss_flags))
}

fn test_autodisarm() {
    report_r(b"SIGALTSTACK_AUTODISARM", autodisarm());
    disable();
}

fn autodisarm() -> R {
    let ss = SigStack::new(alt(), SS_AUTODISARM, ALT_SIZE);
    let r = want(ss);
    check(b"set", r == 0, r)?;
    let q = get();
    check(
        b"query flags",
        q.ss_flags == SS_AUTODISARM,
        i64::from(q.ss_flags),
    )?;
    // The handler re-installing it would hide the restore: it tries an
    // invalid mode instead
    WANT.set(words(SigStack::new(0, 7, 0)));
    let s = raise(SA_ONSTACK);
    check(b"ran", s.count == 1, s.count as i64)?;
    check(b"sp on alt", in_alt(s.sp), s.sp as i64)?;
    check(
        b"inside: flags",
        s.query.ss_flags == SS_DISABLE,
        i64::from(s.query.ss_flags),
    )?;
    check(
        b"inside: size",
        s.query.ss_size == 0,
        s.query.ss_size as i64,
    )?;
    check(
        b"uc_stack flags",
        s.uc.ss_flags == SS_AUTODISARM,
        i64::from(s.uc.ss_flags),
    )?;
    let q = get();
    check(b"after: sp", q.ss_sp == alt(), q.ss_sp as i64)?;
    check(b"after: size", q.ss_size == ALT_SIZE, q.ss_size as i64)?;
    check(
        b"after: flags",
        q.ss_flags == SS_AUTODISARM,
        i64::from(q.ss_flags),
    )
}

fn test_fork() {
    report_r(b"SIGALTSTACK_FORK", fork());
    disable();
}

/// What a vfork child or a thread found
static CHILD_SAW: Words<3> = Words::new();

fn fork() -> R {
    let ss = SigStack::new(alt(), 0, ALT_SIZE);
    let r = set(ss);
    check(b"set", r == 0, r)?;
    let pid = sys_fork();
    if pid == 0 {
        sys_exit(u64::from(get() != ss));
    }
    check(b"fork", pid > 0, pid)?;
    let mut st = -1i32;
    sys_wait4(pid, Some(&mut st), 0, None);
    check(b"fork child inherits", st == 0, i64::from(st))?;
    vfork_child();
    let saw = stack(CHILD_SAW.get());
    check(b"vfork child inherits", saw == ss, i64::from(saw.ss_flags))?;
    let saw = thread_saw();
    check(
        b"thread flags",
        saw.ss_flags == SS_DISABLE,
        i64::from(saw.ss_flags),
    )?;
    check(b"thread size", saw.ss_size == 0, saw.ss_size as i64)
}

/// A CLONE_VM|CLONE_VFORK child records its stack in CHILD_SAW: it runs
/// on the parent's stack, so it only makes raw syscalls
fn vfork_child() {
    const CLONE_VM: u64 = 0x100;
    const CLONE_VFORK: u64 = 0x4000;
    CHILD_SAW.set([0; 3]);
    let mut oss = SigStack::default();
    let flags = CLONE_VM | CLONE_VFORK | u64::from(SIGCHLD);
    // SAFETY: the caller sleeps until this child, which only makes calls
    // and leaves `oss` filled, exits
    let c = unsafe { hk_syscall::clone_raw(flags, 0, 0, 0, 0) };
    if c == 0 {
        sys_sigaltstack_get(&mut oss);
        CHILD_SAW.set(words(oss));
        sys_exit(0);
    }
    if c > 0 {
        let mut st = 0i32;
        sys_wait4(c, Some(&mut st), 0, None);
    }
}

extern "C" fn thread(_arg: u64) -> ! {
    let mut oss = SigStack::new(0, -1, 0);
    sys_sigaltstack_get(&mut oss);
    CHILD_SAW.set(words(oss));
    sys_exit(0)
}

/// What a new CLONE_VM thread finds
fn thread_saw() -> SigStack {
    CHILD_SAW.set(words(SigStack::new(0, -1, 0)));
    // Cleared by the thread's exit (CLONE_CHILD_CLEARTID)
    let tid = THREAD.start(thread, 0);
    if tid <= 0 || !THREAD.join() {
        return SigStack::new(0, -100, 0);
    }
    stack(CHILD_SAW.get())
}

/// The guard page below the overflowing stack
static GUARD: Words<1> = Words::new();

/// SIGSEGV on the alt stack: exit 0 if it is there and the fault is the
/// guard page's
extern "C" fn segv(_sig: i32, info: &SigInfo, _ucp: *mut u8) {
    let sp = cur_sp();
    let addr = info.si_addr();
    let [guard] = GUARD.get();
    let code = if !in_alt(sp) {
        2
    } else if !(guard..guard + PAGE).contains(&addr) {
        3
    } else {
        0
    };
    sys_exit_group(code)
}

fn test_overflow() {
    report_r(b"SIGALTSTACK_OVERFLOW", overflow());
}

fn overflow() -> R {
    let pid = sys_fork();
    if pid == 0 {
        overflow_child();
    }
    check(b"fork", pid > 0, pid)?;
    let mut st = -1i32;
    sys_wait4(pid, Some(&mut st), 0, None);
    check(b"not killed", st & 0x7f == 0, i64::from(st & 0x7f))?;
    check(b"exit code", st == 0, i64::from((st >> 8) & 0xff))
}

/// Run off the bottom of a 64 KiB stack into its guard page
fn overflow_child() -> ! {
    let mut vm = Space::new();
    let len = ALT_SIZE + PAGE;
    let base = vm.mmap(
        0,
        len,
        PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS,
        -1,
        0,
    );
    if base < 0 || vm.mprotect(base as u64, PAGE, PROT_NONE) != 0 {
        sys_exit_group(10);
    }
    GUARD.set([base as u64]);
    if set(SigStack::new(alt(), 0, ALT_SIZE)) != 0 {
        sys_exit_group(11);
    }
    let act = SigAction::info(segv, SA_ONSTACK);
    if sys_rt_sigaction(SIGSEGV, Some(&act), None) != 0 {
        sys_exit_group(12);
    }
    let top = base as u64 + len;
    // SAFETY: never returns; writes down the mapping until the fault ends
    // the process
    #[cfg(target_arch = "x86_64")]
    unsafe {
        core::arch::asm!(
            "mov rsp, {top}",
            "2:",
            "sub rsp, 4096",
            "mov qword ptr [rsp], 0",
            "jmp 2b",
            top = in(reg) top,
            options(noreturn),
        )
    }
    // SAFETY: never returns; writes down the mapping until the fault ends
    // the process
    #[cfg(target_arch = "aarch64")]
    unsafe {
        core::arch::asm!(
            "mov sp, {top}",
            "2:",
            "sub sp, sp, #4096",
            "str xzr, [sp]",
            "b 2b",
            top = in(reg) top,
            options(noreturn),
        )
    }
}
