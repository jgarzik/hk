//! Seccomp actions (Linux kernel/seccomp.c __seccomp_filter,
//! __secure_computing_strict, seccomp_sync_threads)
//!
//! Each case runs in a child that sets no_new_privs and installs a
//! cBPF filter returning one action for getppid (ALLOW otherwise):
//! - SECCOMP_ERRNO: SECCOMP_RET_ERRNO|5 makes getppid return -5
//! - SECCOMP_KILL_PROCESS: the process dies by SIGSYS
//! - SECCOMP_KILL_THREAD: a lone thread dies by SIGSYS; a thread with
//!   siblings exits alone and the process goes on
//! - SECCOMP_TRAP: a SIGSYS handler runs; with SIGSYS ignored the
//!   (forced) signal kills the process
//! - SECCOMP_TRAP_INFO: the SA_SIGINFO handler's siginfo is SYS_SECCOMP
//!   with the filter's data in si_errno, si_syscall, si_arch and a user
//!   si_call_addr; on x86-64 the syscall returns its number (Linux
//!   syscall_rollback: RAX = orig_ax)
//! - SECCOMP_TRACE: with no tracer, ENOSYS
//! - SECCOMP_UNKNOWN: an action Linux does not know kills the process
//! - SECCOMP_STRICT: in strict mode getppid kills by SIGKILL
//! - SECCOMP_TSYNC: TSYNC puts the filter on the other thread too
//! - SECCOMP_TSYNC_ZOMBIE: a leader that installed its own filter and
//!   exited alone (a zombie) does not stop a sibling's TSYNC (Linux
//!   skips exiting threads)
//! - SECCOMP_IP: the filter sees the syscall's user instruction pointer
//! - SECCOMP_ARCH_PROLOGUE: the AUDIT_ARCH check every libseccomp and
//!   systemd filter starts with (a constant >= 2^31) matches, and a
//!   jump with jt = jf = 0 falls through
//! - SECCOMP_SCRATCH: scratch memory M[] stores and loads
//! - SECCOMP_REJECTS: what Linux refuses is EINVAL (16/8-bit and
//!   unaligned or out-of-range loads, MOD, division by a zero constant,
//!   RET X, a load of an unstored M[] slot, a jump past the end)
//! - SECCOMP_PATH_ENOMEM: 4096-instruction filters stack 7 deep; the
//!   8th passes MAX_INSNS_PER_PATH and is ENOMEM
//! - SECCOMP_ACTION_AVAIL: GET_ACTION_AVAIL reads a u32 through its
//!   pointer; STRICT with args is EINVAL
//! - SECCOMP_FLAGS: TSYNC blocked by a thread with its own filter
//!   returns that thread's tid, ESRCH with TSYNC_ESRCH; SPEC_ALLOW is
//!   accepted; TSYNC with NEW_LISTENER but no TSYNC_ESRCH, and
//!   WAIT_KILLABLE_RECV without NEW_LISTENER, are EINVAL;
//!   GET_NOTIF_SIZES gives 80, 24 and 64 and takes no flags

use crate::harness::fail_num;
use crate::helpers::{print, println};
use crate::thread::Thread;
use core::sync::atomic::{AtomicI64, AtomicU32, Ordering};
use hk_syscall::{
    PR_SET_NO_NEW_PRIVS, SA_RESTORER, SECCOMP_GET_ACTION_AVAIL, SECCOMP_GET_NOTIF_SIZES,
    SECCOMP_SET_MODE_STRICT, SYS_GETPPID, SYS_SECCOMP, SockFilter, sys_exit, sys_fork, sys_getppid,
    sys_prctl, sys_rt_sigaction, sys_seccomp, sys_seccomp_filter, sys_wait4, syscall6,
};
use hk_syscall::{SigAction, SigInfo};
const SECCOMP_FILTER_FLAG_TSYNC: u32 = 1;
const RET_KILL_PROCESS: u32 = 0x8000_0000;
const RET_KILL_THREAD: u32 = 0;
const RET_TRAP: u32 = 0x0003_0000;
const RET_ERRNO: u32 = 0x0005_0000;
const RET_TRACE: u32 = 0x7ff0_0000;
const RET_ALLOW: u32 = 0x7fff_0000;
const SIGKILL: i32 = 9;
const SIGSYS: u32 = 31;

const fn ins(code: u16, jt: u8, jf: u8, k: u32) -> SockFilter {
    SockFilter { code, jt, jf, k }
}

/// BPF_LD|BPF_W|BPF_ABS, BPF_JMP|BPF_JEQ|BPF_K, BPF_RET|BPF_K
const LD_W_ABS: u16 = 0x20;
const JEQ_K: u16 = 0x15;
const RET_K: u16 = 0x06;
/// BPF_LD|BPF_IMM, BPF_ST, BPF_LD|BPF_MEM
const LD_IMM: u16 = 0x00;
const ST: u16 = 0x02;
const LD_MEM: u16 = 0x60;
const EINVAL: i64 = -22;
const ENOMEM: i64 = -12;

#[cfg(target_arch = "x86_64")]
const AUDIT_ARCH: u32 = 0xc000_003e;
#[cfg(target_arch = "aarch64")]
const AUDIT_ARCH: u32 = 0xc000_00b7;

/// Install "getppid -> `action`, else ALLOW" with `flags`
pub(crate) fn install(action: u32, flags: u32) -> i64 {
    let prog = [
        ins(LD_W_ABS, 0, 0, 0),
        ins(JEQ_K, 0, 1, SYS_GETPPID as u32),
        ins(RET_K, 0, 0, action),
        ins(RET_K, 0, 0, RET_ALLOW),
    ];
    load(&prog, flags)
}

fn load(prog: &[SockFilter], flags: u32) -> i64 {
    sys_seccomp_filter(flags, prog)
}

/// Run `f` in a child with no_new_privs set: its wait status
fn child(f: fn() -> u64) -> i32 {
    let pid = sys_fork();
    if pid == 0 {
        if sys_prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
            sys_exit(100);
        }
        sys_exit(f());
    }
    let mut st = 0i32;
    sys_wait4(pid, Some(&mut st), 0, None);
    st
}

fn report(name: &[u8], ok: bool, st: i32) {
    print(name);
    if ok {
        println(b":OK");
    } else {
        fail_num(b":FAIL status ", i64::from(st));
    }
}

pub fn run_tests() {
    errno();
    kill_process();
    kill_thread();
    trap();
    trap_info();
    trace();
    unknown();
    strict();
    tsync();
    tsync_zombie();
    ip();
    arch_prologue();
    scratch();
    rejects();
    copy_first();
    path_enomem();
    action_avail();
    flags();
    neg_syscall_nr();
    harden();
}

static READY: AtomicU32 = AtomicU32::new(0);

/// A thread with a filter of its own (no ancestor of the main one's),
/// until GO
extern "C" fn own_filter(_: u64) -> ! {
    let prog = [ins(RET_K, 0, 0, RET_ALLOW)];
    let r = load(&prog, 0);
    READY.store(if r == 0 { 1 } else { 2 }, Ordering::Release);
    while GO.load(Ordering::Acquire) == 0 {
        core::hint::spin_loop();
    }
    sys_exit(0)
}

fn flags() {
    const SPEC_ALLOW: u32 = 1 << 2;
    const NEW_LISTENER: u32 = 1 << 3;
    const TSYNC_ESRCH: u32 = 1 << 4;
    const WAIT_KILLABLE_RECV: u32 = 1 << 5;
    const ESRCH: i64 = -3;
    let mut t = crate::harness::T::new(b"SECCOMP_FLAGS");
    let mut sizes = [0u16; 3];
    let r = sys_seccomp(SECCOMP_GET_NOTIF_SIZES, 0, &mut sizes);
    t.eq(b"notif sizes", r, 0);
    t.ok(b"sizes", sizes == [80, 24, 64], i64::from(sizes[0]));
    t.eq(
        b"sizes flags",
        sys_seccomp(SECCOMP_GET_NOTIF_SIZES, 1, &mut sizes),
        EINVAL,
    );
    let st = child(|| {
        let allow = [ins(RET_K, 0, 0, RET_ALLOW)];
        if THREAD.start(own_filter, 0) <= 0 {
            return 1;
        }
        while READY.load(Ordering::Acquire) == 0 {
            core::hint::spin_loop();
        }
        if READY.load(Ordering::Acquire) != 1 {
            return 2;
        }
        let tid = load(&allow, SECCOMP_FILTER_FLAG_TSYNC);
        let esrch = load(&allow, SECCOMP_FILTER_FLAG_TSYNC | TSYNC_ESRCH);
        let pair = load(&allow, SECCOMP_FILTER_FLAG_TSYNC | NEW_LISTENER);
        let killable = load(&allow, WAIT_KILLABLE_RECV);
        let spec = load(&allow, SPEC_ALLOW);
        GO.store(1, Ordering::Release);
        THREAD.join();
        match () {
            () if tid <= 0 => 3,
            () if esrch != ESRCH => 4,
            () if pair != EINVAL => 5,
            () if killable != EINVAL => 6,
            () if spec != 0 => 7,
            () => 0,
        }
    });
    t.eq(b"thread flags", i64::from((st >> 8) & 0xff), 0);
    t.done();
}

/// SECCOMP_GET_ACTION_AVAIL reads the action from the user pointer
/// (EFAULT), knows the actions Linux knows (EOPNOTSUPP else) and takes
/// no flags; SECCOMP_SET_MODE_STRICT takes no args (Linux do_seccomp)
fn action_avail() {
    const EINVAL: i64 = -22;
    const EFAULT: i64 = -14;
    const EOPNOTSUPP: i64 = -95;
    let mut t = crate::harness::T::new(b"SECCOMP_ACTION_AVAIL");
    let avail = |a: &u32, flags: u32| sys_seccomp(SECCOMP_GET_ACTION_AVAIL, flags, a);
    for a in [
        RET_KILL_PROCESS,
        RET_KILL_THREAD,
        RET_TRAP,
        RET_ERRNO,
        RET_TRACE,
        RET_ALLOW,
    ] {
        t.eq(b"known", avail(&a, 0), 0);
    }
    t.eq(b"log", avail(&0x7ffc_0000, 0), 0);
    t.eq(b"user notif", avail(&0x7fc0_0000, 0), 0);
    t.eq(b"unknown", avail(&0x1234_5678, 0), EOPNOTSUPP);
    t.eq(b"flags", avail(&RET_ALLOW, 1), EINVAL);
    let bad = usize::MAX & !0xfff;
    t.eq(
        b"fault",
        // SAFETY: only reads, and the address is the kernel's, so refused
        unsafe {
            syscall6(
                SYS_SECCOMP,
                SECCOMP_GET_ACTION_AVAIL.nr(),
                0,
                bad as u64,
                0,
                0,
                0,
            )
        },
        EFAULT,
    );
    let st = child(|| {
        if sys_seccomp(SECCOMP_SET_MODE_STRICT, 0, 8) == EINVAL {
            0
        } else {
            1
        }
    });
    t.eq(b"strict args", i64::from(st), 0);
    t.done();
}

fn errno() {
    let st = child(|| {
        if install(RET_ERRNO | 5, 0) != 0 {
            return 1;
        }
        if sys_getppid() != -5 {
            return 2;
        }
        // ERESTARTSYS (512) and ERESTART_RESTARTBLOCK (516) returned by a
        // seccomp filter must reach userspace verbatim without triggering
        // syscall restart on either x86-64 or aarch64.
        if install(RET_ERRNO | 512, 0) != 0 {
            return 3;
        }
        if sys_getppid() != -512 {
            return 4;
        }
        if install(RET_ERRNO | 516, 0) != 0 {
            return 5;
        }
        if sys_getppid() != -516 { 6 } else { 0 }
    });
    report(b"SECCOMP_ERRNO", st == 0, st);
}

fn kill_process() {
    let st = child(|| {
        if install(RET_KILL_PROCESS, 0) != 0 {
            return 1;
        }
        sys_getppid();
        2
    });
    report(b"SECCOMP_KILL_PROCESS", st & 0x7f == SIGSYS as i32, st);
}

static THREAD: Thread = Thread::new();
static THREAD_RET: AtomicI64 = AtomicI64::new(0);
static GO: AtomicU32 = AtomicU32::new(0);

extern "C" fn call_getppid(_: u64) -> ! {
    while GO.load(Ordering::Acquire) == 0 {
        core::hint::spin_loop();
    }
    THREAD_RET.store(sys_getppid(), Ordering::Release);
    sys_exit(0)
}

/// Start the getppid thread (it waits for GO)
fn start_thread() -> bool {
    THREAD.start(call_getppid, 0) > 0
}

fn kill_thread() {
    // Alone: the process dies by SIGSYS
    let lone = child(|| {
        if install(RET_KILL_THREAD, 0) != 0 {
            return 1;
        }
        sys_getppid();
        2
    });
    // With a sibling: only that thread goes
    let sib = child(|| {
        if install(RET_KILL_THREAD, 0) != 0 || !start_thread() {
            return 1;
        }
        THREAD_RET.store(12345, Ordering::Release);
        GO.store(1, Ordering::Release);
        if !THREAD.join() {
            return 3;
        }
        // It never returned from getppid
        if THREAD_RET.load(Ordering::Acquire) == 12345 {
            0
        } else {
            4
        }
    });
    report(
        b"SECCOMP_KILL_THREAD",
        lone & 0x7f == SIGSYS as i32 && sib == 0,
        if sib != 0 { 1000 + sib } else { lone },
    );
}

static TRAPPED: AtomicU32 = AtomicU32::new(0);

extern "C" fn on_sigsys(_: i32) {
    // load+store: RMW atomics on aarch64 need libc's getauxval.
    let n = TRAPPED.load(Ordering::Relaxed);
    TRAPPED.store(n + 1, Ordering::Release);
}

fn trap() {
    let handled = child(|| {
        TRAPPED.store(0, Ordering::Release);
        sys_rt_sigaction(SIGSYS, Some(&SigAction::new(on_sigsys, 0)), None);
        if install(RET_TRAP, 0) != 0 {
            return 1;
        }
        sys_getppid();
        // Passing arg0 = -512 (-ERESTARTSYS) on arm64 rolls x0 back to -512;
        // SIGSYS delivery must not interpret it as a restartable syscall.
        // Note: Linux 6.8 arm64 does not forget_syscall() on RET_TRAP, so its
        // do_signal converts rolled-back -ERESTARTSYS into -EINTR (-4) when
        // SA_RESTART is unset; hk preserves -512 cleanly.
        // SAFETY: getppid ignores arg0 and is intercepted by RET_TRAP.
        let r = unsafe { syscall6(SYS_GETPPID, (-512i64) as u64, 0, 0, 0, 0, 0) };
        #[cfg(target_arch = "aarch64")]
        if r != -512 && !(crate::helpers::host_mode() && r == -4) {
            return 3;
        }
        let _ = r;
        if TRAPPED.load(Ordering::Acquire) == 2 {
            0
        } else {
            2
        }
    });
    let ignored = child(|| {
        let ign = SigAction::IGN.with(SA_RESTORER);
        sys_rt_sigaction(SIGSYS, Some(&ign), None);
        if install(RET_TRAP, 0) != 0 {
            return 1;
        }
        sys_getppid();
        2
    });
    report(
        b"SECCOMP_TRAP",
        handled == 0 && ignored & 0x7f == SIGSYS as i32,
        if handled != 0 {
            1000 + handled
        } else {
            ignored
        },
    );
}

/// What the SA_SIGINFO SIGSYS handler saw: si_code, si_errno,
/// si_syscall, si_arch, si_call_addr != 0
static SEEN: [AtomicU32; 5] = [const { AtomicU32::new(0) }; 5];

extern "C" fn on_sigsys_info(_: i32, info: &SigInfo, _: *mut u8) {
    // si_call_addr is where si_addr is, si_syscall and si_arch follow it
    let arch = [info._pad[0], info._pad[1], info._pad[2], info._pad[3]];
    let vals = [
        info.si_code.cast_unsigned(),
        info.si_errno.cast_unsigned(),
        info.si_status.cast_unsigned(),
        u32::from_ne_bytes(arch),
        u32::from(info.si_addr() != 0),
    ];
    for (s, v) in SEEN.iter().zip(vals) {
        s.store(v, Ordering::Release);
    }
}

fn trap_info() {
    let st = child(|| {
        let a = SigAction::info(on_sigsys_info, 0);
        sys_rt_sigaction(SIGSYS, Some(&a), None);
        if install(RET_TRAP | 0x42, 0) != 0 {
            return 1;
        }
        let r = sys_getppid();
        let seen: [u32; 5] = core::array::from_fn(|i| SEEN[i].load(Ordering::Acquire));
        if seen != [1, 0x42, SYS_GETPPID as u32, AUDIT_ARCH, 1] {
            return 2;
        }
        #[cfg(target_arch = "x86_64")]
        if r != SYS_GETPPID as i64 {
            return 3;
        }
        let _ = r;
        0
    });
    report(b"SECCOMP_TRAP_INFO", st == 0, st);
}

fn trace() {
    let st = child(|| {
        if install(RET_TRACE, 0) != 0 {
            return 1;
        }
        if sys_getppid() == -38 { 0 } else { 2 }
    });
    report(b"SECCOMP_TRACE", st == 0, st);
}

fn unknown() {
    let st = child(|| {
        if install(0x7f00_0000, 0) != 0 {
            return 1;
        }
        sys_getppid();
        2
    });
    report(b"SECCOMP_UNKNOWN", st & 0x7f == SIGSYS as i32, st);
}

fn strict() {
    let st = child(|| {
        if sys_seccomp(SECCOMP_SET_MODE_STRICT, 0, 0) != 0 {
            return 1;
        }
        sys_getppid();
        2
    });
    // Linux mode1_syscalls allows only read, write, _exit, rt_sigreturn:
    // exit_group must kill with SIGKILL.
    let st_eg = child(|| {
        if sys_seccomp(SECCOMP_SET_MODE_STRICT, 0, 0) != 0 {
            return 1;
        }
        hk_syscall::sys_exit_group(0);
    });
    report(
        b"SECCOMP_STRICT",
        st & 0x7f == SIGKILL && st_eg & 0x7f == SIGKILL,
        if st & 0x7f != SIGKILL {
            st
        } else {
            1000 + st_eg
        },
    );
}

fn tsync() {
    let st = child(|| {
        if !start_thread() {
            return 1;
        }
        if install(RET_ERRNO | 6, SECCOMP_FILTER_FLAG_TSYNC) != 0 {
            return 2;
        }
        GO.store(1, Ordering::Release);
        if !THREAD.join() {
            return 3;
        }
        if THREAD_RET.load(Ordering::Acquire) == -6 {
            0
        } else {
            4
        }
    });
    report(b"SECCOMP_TSYNC", st == 0, st);
}

fn ip() {
    let st = child(|| {
        // seccomp_data: nr at 0, arch at 4, instruction_pointer at 8
        let prog = [
            ins(LD_W_ABS, 0, 0, 0),
            ins(JEQ_K, 0, 3, SYS_GETPPID as u32),
            ins(LD_W_ABS, 0, 0, 8),
            ins(JEQ_K, 0, 1, 0),
            ins(RET_K, 0, 0, RET_ERRNO | 7),
            ins(RET_K, 0, 0, RET_ALLOW),
        ];
        if load(&prog, 0) != 0 {
            return 1;
        }
        if sys_getppid() > 0 { 0 } else { 2 }
    });
    report(b"SECCOMP_IP", st == 0, st);
}

static ZOMBIE_RESULT: AtomicI64 = AtomicI64::new(1);

/// The sibling: once the leader has gone, TSYNC an allow-all filter;
/// the whole process exits with the result
extern "C" fn tsync_after_leader(_: u64) -> ! {
    while GO.load(Ordering::Acquire) == 0 {
        core::hint::spin_loop();
    }
    let ts = hk_syscall::Timespec {
        tv_sec: 0,
        tv_nsec: 50_000_000,
    };
    hk_syscall::sys_nanosleep(&ts, None);
    let prog = [ins(RET_K, 0, 0, RET_ALLOW)];
    let r = load(&prog, SECCOMP_FILTER_FLAG_TSYNC);
    ZOMBIE_RESULT.store(r, Ordering::Release);
    hk_syscall::sys_exit_group(if r == 0 { 0 } else { 1 })
}

fn tsync_zombie() {
    let st = child(|| {
        if THREAD.start(tsync_after_leader, 0) <= 0 {
            return 1;
        }
        // The leader's own filter, then it exits alone
        let prog = [ins(RET_K, 0, 0, RET_ALLOW)];
        if load(&prog, 0) != 0 {
            return 2;
        }
        GO.store(1, Ordering::Release);
        sys_exit(0)
    });
    report(b"SECCOMP_TSYNC_ZOMBIE", st == 0, st);
}

fn arch_prologue() {
    let st = child(|| {
        let prog = [
            ins(LD_W_ABS, 0, 0, 4),
            ins(JEQ_K, 0, 0, 0),
            ins(JEQ_K, 1, 0, AUDIT_ARCH),
            ins(RET_K, 0, 0, RET_KILL_PROCESS),
            ins(LD_W_ABS, 0, 0, 0),
            ins(JEQ_K, 0, 1, SYS_GETPPID as u32),
            ins(RET_K, 0, 0, RET_ERRNO | 5),
            ins(RET_K, 0, 0, RET_ALLOW),
        ];
        if load(&prog, 0) != 0 {
            return 1;
        }
        if sys_getppid() == -5 { 0 } else { 2 }
    });
    report(b"SECCOMP_ARCH_PROLOGUE", st == 0, st);
}

fn scratch() {
    let st = child(|| {
        let prog = [
            ins(LD_W_ABS, 0, 0, 0),
            ins(ST, 0, 0, 15),
            ins(LD_IMM, 0, 0, 0),
            ins(ST, 0, 0, 0),
            ins(LD_MEM, 0, 0, 15),
            ins(JEQ_K, 0, 1, SYS_GETPPID as u32),
            ins(RET_K, 0, 0, RET_ERRNO | 7),
            ins(RET_K, 0, 0, RET_ALLOW),
        ];
        if load(&prog, 0) != 0 {
            return 1;
        }
        if sys_getppid() == -7 { 0 } else { 2 }
    });
    report(b"SECCOMP_SCRATCH", st == 0, st);
}

fn rejects() {
    let st = child(|| {
        let ret = ins(RET_K, 0, 0, RET_ALLOW);
        let bad: [[SockFilter; 2]; 9] = [
            [ins(0x28, 0, 0, 0), ret],                  // ld [0] halfword
            [ins(0x30, 0, 0, 0), ret],                  // ld [0] byte
            [ins(LD_W_ABS, 0, 0, 2), ret],              // unaligned
            [ins(LD_W_ABS, 0, 0, 64), ret],             // past seccomp_data
            [ins(0x94, 0, 0, 3), ret],                  // mod #3
            [ins(0x34, 0, 0, 0), ret],                  // div #0
            [ins(LD_MEM, 0, 0, 2), ret],                // M[2] never stored
            [ins(0x05, 0, 0, 1), ret],                  // ja past the end
            [ins(LD_IMM, 0, 0, 0), ins(0x0e, 0, 0, 0)], // ret x
        ];
        for (i, p) in bad.iter().enumerate() {
            if load(p, 0) != EINVAL {
                return 10 + i as u64;
            }
        }
        // Nothing installed: getppid still works
        if sys_getppid() <= 0 { 2 } else { 0 }
    });
    report(b"SECCOMP_REJECTS", st == 0, st);
}

/// The program is copied in before anything is checked (Linux
/// seccomp_prepare_user_filter, then seccomp_prepare_filter): a NULL
/// sock_fprog is EFAULT (how systemd probes for filter support), an
/// empty program EINVAL, and only then is a caller with neither
/// no_new_privs nor CAP_SYS_ADMIN refused (EACCES)
fn copy_first() {
    const EFAULT: i64 = -14;
    const EACCES: i64 = -13;
    const SET_MODE_FILTER: u64 = 1;
    const PR_SET_SECCOMP: u64 = 22;
    const MODE_FILTER: u64 = 2;
    let pid = sys_fork();
    if pid == 0 {
        // No capability, and no_new_privs not set
        if hk_syscall::sys_setresuid(1000, 1000, 1000) != 0 {
            sys_exit(100);
        }
        // SAFETY: a null program pointer, which the kernel faults on
        let null = unsafe { syscall6(SYS_SECCOMP, SET_MODE_FILTER, 0, 0, 0, 0, 0) };
        // SAFETY: the same through prctl
        let prctl = unsafe {
            syscall6(
                hk_syscall::SYS_PRCTL,
                PR_SET_SECCOMP,
                MODE_FILTER,
                0,
                0,
                0,
                0,
            )
        };
        let st = if null != EFAULT {
            1
        } else if prctl != EFAULT {
            2
        } else if load(&[], 0) != EINVAL {
            3
        } else if load(&[ins(RET_K, 0, 0, RET_ALLOW)], 0) != EACCES {
            4
        } else {
            0
        };
        sys_exit(st);
    }
    let mut st = 0i32;
    sys_wait4(pid, Some(&mut st), 0, None);
    report(b"SECCOMP_COPY_FIRST", st == 0, st);
}

/// 4095 loads and a RET: the longest program
static BIG: [SockFilter; 4096] = {
    let mut p = [ins(LD_IMM, 0, 0, 0); 4096];
    p[4095] = ins(RET_K, 0, 0, RET_ALLOW);
    p
};

fn path_enomem() {
    let st = child(|| {
        for n in 0..7 {
            if load(&BIG, 0) != 0 {
                return 10 + n;
            }
        }
        if load(&BIG, 0) != ENOMEM { 2 } else { 0 }
    });
    report(b"SECCOMP_PATH_ENOMEM", st == 0, st);
}

/// Invoking syscall(-1) (`u64::MAX`) returns -ENOSYS without seccomp,
/// hits a cBPF filter matching nr == -1, and is killed by SIGKILL under
/// SECCOMP_MODE_STRICT (must never bypass seccomp or leak x0 on arm64).
fn neg_syscall_nr() {
    const ENOSYS: i64 = -38;
    // SAFETY: invalid syscall number -1 has no memory side effects; arg0=123
    // catches architectures that accidentally leave the first argument in ret.
    let raw = unsafe { syscall6(u64::MAX, 123, 0, 0, 0, 0, 0) };
    let st_filter = child(|| {
        let prog = [
            ins(LD_W_ABS, 0, 0, 0),
            ins(JEQ_K, 0, 1, u32::MAX),
            ins(RET_K, 0, 0, RET_ERRNO | 5),
            ins(RET_K, 0, 0, RET_ALLOW),
        ];
        if load(&prog, 0) != 0 {
            return 1;
        }
        // SAFETY: syscall -1 is intercepted by the seccomp filter above.
        let r = unsafe { syscall6(u64::MAX, 123, 0, 0, 0, 0, 0) };
        if r == -5 { 0 } else { 2 }
    });
    let st_strict = child(|| {
        if sys_seccomp(SECCOMP_SET_MODE_STRICT, 0, 0) != 0 {
            return 1;
        }
        // SAFETY: syscall -1 must kill this thread in strict seccomp mode.
        let _ = unsafe { syscall6(u64::MAX, 123, 0, 0, 0, 0, 0) };
        2
    });
    let ok = raw == ENOSYS && st_filter == 0 && (st_strict & 0x7f) == SIGKILL;
    let detail = if raw != ENOSYS {
        raw as i32
    } else if st_filter != 0 {
        1000 + st_filter
    } else {
        2000 + st_strict
    };
    report(b"SECCOMP_NEG_NR", ok, detail);
}

/// Ring 2 seccomp hardening: full 64-bit prctl mode check (no u8 truncation),
/// SECCOMP_RET_LOG + SECCOMP_FILTER_FLAG_LOG + seccomp sysctls, real
/// `/proc/self/status` `Seccomp_filters:` count, and rejection of unprivileged
/// `PTRACE_O_SUSPEND_SECCOMP`.
fn harden() {
    const PR_SET_SECCOMP: u64 = 22;
    const SECCOMP_FILTER_FLAG_LOG: u32 = 1 << 1;
    const RET_LOG: u32 = 0x7ffc_0000;
    const PTRACE_O_SUSPEND_SECCOMP: u64 = 1 << 21;
    let mut t = crate::harness::T::new(b"SECCOMP_HARDEN");

    // 1. prctl(PR_SET_SECCOMP) must reject high bits (no u8 truncation).
    let st_prctl = child(|| {
        // SAFETY: invalid modes with high bits set; kernel must return EINVAL.
        let r1 = unsafe { syscall6(hk_syscall::SYS_PRCTL, PR_SET_SECCOMP, 0x101, 0, 0, 0, 0) };
        // SAFETY: invalid mode with high bits set; kernel must return EINVAL.
        let r2 = unsafe { syscall6(hk_syscall::SYS_PRCTL, PR_SET_SECCOMP, 0x102, 0, 0, 0, 0) };
        if r1 != EINVAL {
            1
        } else if r2 != EINVAL {
            2
        } else {
            0
        }
    });
    t.eq(b"prctl high bits", i64::from(st_prctl), 0);

    // 2. /proc/sys/kernel/seccomp/{actions_avail,actions_logged} readable.
    let mut buf = [0u8; 256];
    let n_avail = crate::helpers::read_file(c"/proc/sys/kernel/seccomp/actions_avail", &mut buf);
    t.ok(b"actions_avail", n_avail > 0, n_avail);
    let n_logged = crate::helpers::read_file(c"/proc/sys/kernel/seccomp/actions_logged", &mut buf);
    t.ok(b"actions_logged", n_logged > 0, n_logged);

    // 3. RET_LOG + FLAG_LOG work and /proc/self/status reports Seccomp_filters: 2.
    let st_log = child(|| {
        if install(RET_LOG, 0) != 0 {
            return 1;
        }
        if sys_getppid() <= 0 {
            return 2;
        }
        if install(RET_ERRNO | 5, SECCOMP_FILTER_FLAG_LOG) != 0 {
            return 3;
        }
        if sys_getppid() != -5 {
            return 4;
        }
        let mut sbuf = [0u8; 4096];
        let n = crate::helpers::read_file(c"/proc/self/status", &mut sbuf);
        if n <= 0 {
            return 5;
        }
        let text = &sbuf[..n as usize];
        let needle = b"Seccomp_filters:\t2\n";
        if text.windows(needle.len()).any(|w| w == needle) {
            0
        } else {
            6
        }
    });
    t.eq(b"log and filters count", i64::from(st_log), 0);

    // 4. Unprivileged PTRACE_SEIZE with PTRACE_O_SUSPEND_SECCOMP must fail.
    let st_ptrace = child(|| {
        if hk_syscall::sys_setresuid(1000, 1000, 1000) != 0 {
            return 1;
        }
        let c = sys_fork();
        if c == 0 {
            let ts = hk_syscall::Timespec {
                tv_sec: 1,
                tv_nsec: 0,
            };
            hk_syscall::sys_nanosleep(&ts, None);
            sys_exit(0);
        }
        let r = hk_syscall::sys_ptrace(hk_syscall::PTRACE_SEIZE, c, 0, PTRACE_O_SUSPEND_SECCOMP);
        let _ = hk_syscall::sys_kill(c, SIGKILL as u32);
        let mut wst = 0i32;
        sys_wait4(c, Some(&mut wst), 0, None);
        // PTRACE_SEIZE returns EIO (-5) for unknown options (EINVAL on
        // PTRACE_SETOPTIONS, or EPERM (-1) when CONFIG_CHECKPOINT_RESTORE is on).
        if r == -5 || r == EINVAL || r == -1 {
            0
        } else {
            2
        }
    });
    t.eq(b"unpriv suspend seccomp", i64::from(st_ptrace), 0);

    t.done();
}
