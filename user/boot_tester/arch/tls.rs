//! User TLS base range checks: x86-64 refuses an FS (or GS) base at or
//! above TASK_SIZE_MAX (Linux do_arch_prctl_64: EPERM, also for
//! CLONE_SETTLS through set_new_tls; ptrace putreg: EIO); arm64 takes
//! any TPIDR_EL0 value.

use crate::harness::verdict;
#[cfg(target_arch = "x86_64")]
use crate::helpers::{host_mode, print_num};
use hk_syscall::clone_raw;
#[cfg(target_arch = "x86_64")]
use hk_syscall::{PTRACE_GETREGS, PTRACE_SETREGS, PTRACE_TRACEME};
use hk_syscall::{sys_exit, sys_wait4};

const SIGCHLD: u64 = 17;
const CLONE_SETTLS: u64 = 0x0008_0000;
/// Non-canonical, a kernel address, and TASK_SIZE_MAX itself (hk's,
/// 4-level paging; Linux with LA57 takes it)
#[cfg(target_arch = "x86_64")]
const BAD: [u64; 3] = [
    0x8000_0000_0000_0000,
    0xffff_8000_0000_0000,
    0x7fff_ffff_f000,
];

/// The bad bases this kernel must refuse
#[cfg(target_arch = "x86_64")]
fn bad_bases() -> &'static [u64] {
    if host_mode() { &BAD[..2] } else { &BAD }
}

pub fn run_tests() {
    #[cfg(target_arch = "x86_64")]
    {
        test_set_fs();
        test_ptrace_regs();
    }
    test_clone_settls();
}

/// ARCH_SET_FS of a bad base: EPERM, the old base kept
#[cfg(target_arch = "x86_64")]
fn test_set_fs() {
    use hk_syscall::{ARCH_GET_FS, ARCH_SET_FS, sys_arch_prctl, sys_arch_prctl_base};
    let mut old = 0u64;
    sys_arch_prctl(ARCH_GET_FS, &mut old);
    let mut bad = 0;
    for &v in bad_bases() {
        // SAFETY: nothing here keeps data behind fs
        let r = unsafe { sys_arch_prctl_base(ARCH_SET_FS, v) };
        if r != -1 {
            print_num(r);
            bad += 1;
        }
    }
    let mut now = 0u64;
    sys_arch_prctl(ARCH_GET_FS, &mut now);
    verdict(b"TLS_SET_FS_RANGE", bad == 0 && now == old, bad);
}

/// SETREGS with a bad fs_base or gs_base: EIO; a valid one is taken
#[cfg(target_arch = "x86_64")]
fn test_ptrace_regs() {
    use hk_syscall::{sys_fork, sys_getpid, sys_kill, sys_ptrace};
    const FS_BASE: usize = 21;
    const GS_BASE: usize = 22;
    let pid = sys_fork();
    if pid == 0 {
        sys_ptrace(PTRACE_TRACEME, 0, 0, 0);
        sys_kill(sys_getpid(), 19); // SIGSTOP
        sys_exit(0);
    }
    let mut st = 0i32;
    sys_wait4(pid, Some(&mut st), 0, None);
    let mut regs = [0u64; 27];
    let mut r = sys_ptrace(PTRACE_GETREGS, pid, 0, &mut regs);
    let mut bad = i64::from(r != 0);
    let good = regs;
    for idx in [FS_BASE, GS_BASE] {
        for &v in bad_bases() {
            regs = good;
            regs[idx] = v;
            r = sys_ptrace(PTRACE_SETREGS, pid, 0, &regs);
            if r != -5 {
                bad += 1;
            }
        }
    }
    regs = good;
    regs[FS_BASE] = 0x1000;
    if sys_ptrace(PTRACE_SETREGS, pid, 0, &regs) != 0 {
        bad += 100;
    }
    regs = [0; 27];
    sys_ptrace(PTRACE_GETREGS, pid, 0, &mut regs);
    if regs[FS_BASE] != 0x1000 {
        bad += 1000;
    }
    sys_kill(pid, 9);
    sys_wait4(pid, Some(&mut st), 0, None);
    verdict(b"TLS_PTRACE_RANGE", bad == 0 && st & 0x7f == 9, bad);
}

/// CLONE_SETTLS of a bad base: EPERM (x86-64); arm64 takes any value
fn test_clone_settls() {
    #[cfg(target_arch = "x86_64")]
    {
        let mut bad = 0;
        for &v in bad_bases() {
            // SAFETY: its own memory; the base is refused
            let pid = unsafe { clone_raw(SIGCHLD | CLONE_SETTLS, 0, 0, 0, v) };
            if pid == 0 {
                sys_exit(1);
            }
            if pid > 0 {
                let mut st = 0i32;
                sys_wait4(pid, Some(&mut st), 0, None);
            }
            if pid != -1 {
                bad += 1;
            }
        }
        verdict(b"TLS_CLONE_RANGE", bad == 0, bad);
    }
    #[cfg(target_arch = "aarch64")]
    {
        const V: u64 = 0x8000_0000_0000_0000;
        // SAFETY: its own memory; nothing here uses the TLS register
        let pid = unsafe { clone_raw(SIGCHLD | CLONE_SETTLS, 0, 0, 0, V) };
        if pid == 0 {
            let t: u64;
            // SAFETY: reads the TLS register
            unsafe { core::arch::asm!("mrs {}, tpidr_el0", out(reg) t) };
            sys_exit(u64::from(t != V));
        }
        let mut st = 0i32;
        sys_wait4(pid, Some(&mut st), 0, None);
        verdict(b"TLS_CLONE_RANGE", pid > 0 && st == 0, i64::from(st));
    }
}
