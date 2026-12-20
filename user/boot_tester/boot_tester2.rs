//! boot_tester2 - Minimal execve validation program
//!
//! This program is executed by boot_tester via execve() to verify
//! that exec works correctly. It prints some diagnostic info and
//! exits with status 123, which the parent process validates.
//!
//! `boot_tester2 fdcheck`: exit 0 if fd 10 is closed (it was
//! close-on-exec) and fd 11 is open, else a nonzero code.
//! `boot_tester2 auxv`: exit 0 if the initial stack and auxiliary
//! vector are what the Linux ELF loader provides, else the failed check.
//! `boot_tester2 exe`: exit 0 if /proc/self/exe names this program.
//! `boot_tester2 stackvma`: exit 0 if the stack VMA is within
//! RLIMIT_STACK.
//! `boot_tester2 comm`: exit 0 if the task name (PR_GET_NAME) is
//! "boot_tester2"; `boot_tester2 dumpable`: exit with PR_GET_DUMPABLE.
//! `boot_tester2 sleep`: write a byte to fd 3, then sleep until killed.
//! `boot_tester2 fpzero`: exit 0 if the FP/SIMD registers started in
//! their initial state.
//! `boot_tester2 idroot`/`idboth`/`idgroup`/`idplain`: exit 0 if the
//! res ids, AT_SECURE and dumpability are the set-id outcome named
//! (EXEC_SETID), else a small code for the failed group.
//! Started with argc 0, it exits 7.

#![no_std]
#![no_main]

mod mem;

use core::cell::UnsafeCell;
use core::panic::PanicInfo;
use core::{ptr, slice};
use hk_syscall::{SigAction, Timespec, load};

use hk_syscall::{
    _LINUX_CAPABILITY_VERSION_3, CapUserData, CapUserHeader, F_GETFD, PR_CAP_AMBIENT,
    PR_CAPBSET_READ, PR_GET_DUMPABLE, PR_GET_KEEPCAPS, PR_GET_NAME, PR_GET_PDEATHSIG, RLimit,
    sys_capget, sys_exit, sys_fcntl, sys_getegid, sys_geteuid, sys_getgid, sys_getpid, sys_getppid,
    sys_getresgid, sys_getresuid, sys_getrlimit, sys_getuid, sys_pause, sys_personality, sys_prctl,
    sys_readlink, sys_write,
};

/// Print a string to stdout
fn print(s: &[u8]) {
    sys_write(1, s);
}

/// Print a string followed by newline
fn println(s: &[u8]) {
    print(s);
    print(b"\n");
}

/// Print a number in decimal
fn print_num(n: i64) {
    if n < 0 {
        print(b"-");
        print_num(-n);
        return;
    }
    if n >= 10 {
        print_num(n / 10);
    }
    let digit = b'0' + (n % 10) as u8;
    sys_write(1, &digit);
}

/// The program's entry point
///
/// # Safety
/// Only the kernel starts it, with the initial stack.
#[cfg(target_arch = "x86_64")]
#[unsafe(naked)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _start() -> ! {
    core::arch::naked_asm!(
        // The FP state the program starts with, for `fpzero`
        "fxsave [rip + {snap}]",
        "xor ebp, ebp",
        "mov rdi, rsp",
        "and rsp, -16",
        "call {main}",
        "ud2",
        snap = sym FP_SNAP,
        main = sym rust_start,
    )
}

/// The program's entry point
///
/// # Safety
/// Only the kernel starts it, with the initial stack.
#[cfg(target_arch = "aarch64")]
#[unsafe(naked)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _start() -> ! {
    core::arch::naked_asm!(
        // The FP state the program starts with, for `fpzero`
        "adrp x9, {snap}",
        "add x9, x9, :lo12:{snap}",
        "stp q0, q1, [x9, #0]",
        "stp q2, q3, [x9, #32]",
        "stp q4, q5, [x9, #64]",
        "stp q6, q7, [x9, #96]",
        "stp q8, q9, [x9, #128]",
        "stp q10, q11, [x9, #160]",
        "stp q12, q13, [x9, #192]",
        "stp q14, q15, [x9, #224]",
        "stp q16, q17, [x9, #256]",
        "stp q18, q19, [x9, #288]",
        "stp q20, q21, [x9, #320]",
        "stp q22, q23, [x9, #352]",
        "stp q24, q25, [x9, #384]",
        "stp q26, q27, [x9, #416]",
        "stp q28, q29, [x9, #448]",
        "stp q30, q31, [x9, #480]",
        "mrs x10, fpcr",
        "str x10, [x9, #512]",
        "mrs x10, fpsr",
        "str x10, [x9, #520]",
        "mov x29, xzr",
        "mov x30, xzr",
        "mov x0, sp",
        "bl {main}",
        "brk 0",
        snap = sym FP_SNAP,
        main = sym rust_start,
    )
}

/// The vectors the kernel put on the initial stack (Linux
/// create_elf_tables): argc, argv and NULL, envp and NULL, auxv
#[derive(Clone, Copy)]
struct Start {
    /// The initial stack pointer
    sp: u64,
    argv: &'static [u64],
    /// Keys and values, without the final AT_NULL
    auxv: &'static [[u64; 2]],
}

impl Start {
    /// # Safety
    /// `sp` is the stack pointer this program was started with, and nothing
    /// has written what is above it.
    unsafe fn new(sp: *const u64) -> Self {
        // SAFETY: the caller's: argc is there
        let argc = unsafe { sp.read() } as usize;
        // SAFETY: as above: `argc` pointers follow
        let argv = unsafe { slice::from_raw_parts(sp.add(1), argc) };
        let mut p = sp.wrapping_add(1 + argc + 1);
        // SAFETY: envp, whose NULL has not been passed yet
        while unsafe { p.read() } != 0 {
            p = p.wrapping_add(1);
        }
        let aux = p.wrapping_add(1).cast::<[u64; 2]>();
        let mut n = 0;
        // SAFETY: auxv, whose AT_NULL has not been passed yet
        while unsafe { aux.add(n).read() }[0] != 0 {
            n += 1;
        }
        // SAFETY: the entries just read
        let auxv = unsafe { slice::from_raw_parts(aux, n) };
        Self {
            sp: sp as u64,
            argv,
            auxv,
        }
    }

    /// argv[1], if present
    fn arg1(&self) -> &'static [u8] {
        let Some(&p) = self.argv.get(1) else {
            return b"";
        };
        let n = (0..64).find(|&i| byte(p + i) == 0).unwrap_or(64);
        // SAFETY: `n` bytes of the string were just read; nothing writes it
        unsafe { slice::from_raw_parts(ptr::with_exposed_provenance(p as usize), n as usize) }
    }

    /// Value of auxv entry `key`, if present
    fn aux(&self, key: u64) -> Option<u64> {
        self.auxv.iter().find(|e| e[0] == key).map(|e| e[1])
    }
}

/// The byte at `p`; a signal if it cannot be read
fn byte(p: u64) -> u8 {
    let off = p % 8;
    (load(p - off) >> (8 * off)) as u8
}

/// fdcheck mode: fd 10 must be gone after exec, fd 11 must remain
fn fdcheck() -> ! {
    const EBADF: i64 = -9;
    if sys_fcntl(10, F_GETFD, 0) != EBADF {
        sys_exit(1);
    }
    if sys_fcntl(11, F_GETFD, 0) != 0 {
        sys_exit(2);
    }
    sys_exit(0);
}

/// NUL-terminated string at `p` equals `want`
fn cstr_is(p: u64, want: &[u8]) -> bool {
    p != 0
        && (p..)
            .zip(want.iter().chain(&[0]))
            .all(|(p, &c)| byte(p) == c)
}

/// auxv mode: check the initial process stack (Linux create_elf_tables)
fn auxv_check(start: &Start) -> ! {
    const AT_PHDR: u64 = 3;
    const AT_PHENT: u64 = 4;
    const AT_PHNUM: u64 = 5;
    const AT_PAGESZ: u64 = 6;
    const AT_ENTRY: u64 = 9;
    const AT_UID: u64 = 11;
    const AT_EUID: u64 = 12;
    const AT_GID: u64 = 13;
    const AT_EGID: u64 = 14;
    const AT_PLATFORM: u64 = 15;
    const AT_HWCAP: u64 = 16;
    const AT_SECURE: u64 = 23;
    const AT_RANDOM: u64 = 25;
    const AT_EXECFN: u64 = 31;
    const AT_HWCAP2: u64 = 26;
    const AT_MINSIGSTKSZ: u64 = 51;
    const PT_LOAD: u32 = 1;
    #[cfg(target_arch = "x86_64")]
    const PLATFORM: &[u8] = b"x86_64";
    #[cfg(target_arch = "aarch64")]
    const PLATFORM: &[u8] = b"aarch64";

    // The ABI's initial stack pointer is 16-byte aligned
    if !start.sp.is_multiple_of(16) {
        sys_exit(10);
    }
    let get = |k| auxv_value(start, k);
    if get(AT_PAGESZ) != 4096 {
        sys_exit(11);
    }
    if get(AT_ENTRY) != _start as *const () as u64 {
        sys_exit(12);
    }
    if get(AT_PHENT) != 56 || get(AT_PHNUM) == 0 || get(AT_PHNUM) > 64 {
        sys_exit(13);
    }
    // AT_PHDR points at this program's headers: one of them is PT_LOAD
    let phdr = get(AT_PHDR);
    let has_load =
        phdr != u64::MAX && (0..get(AT_PHNUM)).any(|i| load(phdr + i * 56) as u32 == PT_LOAD);
    if !has_load {
        sys_exit(14);
    }
    let r = get(AT_RANDOM);
    if r == u64::MAX || load(r) | load(r + 8) == 0 {
        sys_exit(15);
    }
    let ids = [
        (AT_UID, sys_getuid()),
        (AT_EUID, sys_geteuid()),
        (AT_GID, sys_getgid()),
        (AT_EGID, sys_getegid()),
    ];
    if ids.iter().any(|&(k, v)| get(k) != v as u64) || get(AT_SECURE) != 0 {
        sys_exit(16);
    }
    if !cstr_is(get(AT_EXECFN), b"/bin/boot_tester2") {
        sys_exit(17);
    }
    if !cstr_is(get(AT_PLATFORM), PLATFORM) {
        sys_exit(18);
    }
    if start.aux(AT_HWCAP).is_none() {
        sys_exit(19);
    }
    // Both arches report AT_HWCAP2 (possibly 0) and the minimum signal
    // stack: frame plus FPU state (varies with the XSAVE features the
    // kernel enables: about 1.7KB with AVX), at most 64KB
    if start.aux(AT_HWCAP2).is_none() {
        sys_exit(20);
    }
    if !(1024..=65536).contains(&get(AT_MINSIGSTKSZ)) {
        sys_exit(21);
    }
    sys_exit(0);
}

/// Value of auxv `key` on the initial stack (see `auxv_check`)
fn auxv_value(start: &Start, key: u64) -> u64 {
    start.aux(key).unwrap_or(u64::MAX)
}

/// set-id modes: check res ids, auxv (AT_UID/AT_EUID/AT_GID/AT_EGID,
/// AT_SECURE), dumpability and capabilities; exit 0, else 1..=7 for the
/// failed group
fn id_check(
    start: &Start,
    want_u: [u32; 3],
    want_g: [u32; 3],
    secure: u64,
    want_dumpable: i64,
    want_caps: bool,
) -> ! {
    const AT_UID: u64 = 11;
    const AT_EUID: u64 = 12;
    const AT_GID: u64 = 13;
    const AT_EGID: u64 = 14;
    const AT_SECURE: u64 = 23;
    let mut u = [0u32; 3];
    let mut g = [0u32; 3];
    let ([ur, ue, us], [gr, ge, gs]) = (&mut u, &mut g);
    if sys_getresuid(ur, ue, us) != 0 || sys_getresgid(gr, ge, gs) != 0 {
        sys_exit(5);
    }
    if u != want_u {
        sys_exit(1);
    }
    if g != want_g {
        sys_exit(2);
    }
    if auxv_value(start, AT_SECURE) != secure
        || auxv_value(start, AT_UID) != u64::from(want_u[0])
        || auxv_value(start, AT_EUID) != u64::from(want_u[1])
        || auxv_value(start, AT_GID) != u64::from(want_g[0])
        || auxv_value(start, AT_EGID) != u64::from(want_g[1])
    {
        sys_exit(3);
    }
    if sys_prctl(PR_GET_DUMPABLE, 0, 0, 0, 0) != want_dumpable {
        sys_exit(4);
    }
    let mut hdr = CapUserHeader {
        version: _LINUX_CAPABILITY_VERSION_3,
        pid: 0,
    };
    let mut data = [CapUserData::default(); 2];
    if sys_capget(&mut hdr, Some(&mut data)) != 0 {
        sys_exit(6);
    }
    let has_eff = data[0].effective != 0 || data[1].effective != 0;
    let has_perm = data[0].permitted != 0 || data[1].permitted != 0;
    if has_eff != want_caps || has_perm != want_caps {
        sys_exit(7);
    }
    sys_exit(0);
}

/// Setuid-root exec hardening check: personality PER_CLEAR_ON_SETID
/// cleared, RLIMIT_STACK clamped to 8 MiB, pdeath_signal cleared,
/// PR_GET_KEEPCAPS cleared, plus standard idroot invariants
fn id_hardened_check(start: &Start) -> ! {
    const RLIMIT_STACK: u32 = 3;
    const STK_LIM: u64 = 8 << 20;
    const PER_CLEAR_ON_SETID: u32 = 0x0040_0000 | 0x0004_0000 | 0x0020_0000 | 0x0010_0000;

    let pers = sys_personality(0xffff_ffff);
    if pers < 0 || (pers as u32) & PER_CLEAR_ON_SETID != 0 {
        sys_exit(10);
    }
    let mut rl = RLimit::new(0, 0);
    if sys_getrlimit(RLIMIT_STACK, &mut rl) != 0 || rl.rlim_cur > STK_LIM {
        sys_exit(11);
    }
    let mut pdeath: i32 = -1;
    if sys_prctl(PR_GET_PDEATHSIG, &mut pdeath, 0, 0, 0) != 0 || pdeath != 0 {
        sys_exit(12);
    }
    if sys_prctl(PR_GET_KEEPCAPS, 0, 0, 0, 0) != 0 {
        sys_exit(13);
    }
    id_check(start, [1000, 0, 0], [1000, 1000, 1000], 1, 0, true);
}

/// Plain exec with no_new_privs as root after dropping CAP_SYS_ADMIN:
/// must NOT regain CAP_SYS_ADMIN
fn id_root_nnp_check() -> ! {
    const CAP_SYS_ADMIN_BIT: u32 = 1 << 21;
    let mut hdr = CapUserHeader {
        version: _LINUX_CAPABILITY_VERSION_3,
        pid: 0,
    };
    let mut data = [CapUserData::default(); 2];
    if sys_capget(&mut hdr, Some(&mut data)) != 0 {
        sys_exit(6);
    }
    if data[0].permitted & CAP_SYS_ADMIN_BIT != 0 || data[0].effective & CAP_SYS_ADMIN_BIT != 0 {
        sys_exit(8);
    }
    sys_exit(0);
}

/// Plain exec verifying PR_GET_KEEPCAPS was cleared
fn id_keepcaps_check(start: &Start) -> ! {
    if sys_prctl(PR_GET_KEEPCAPS, 0, 0, 0, 0) != 0 {
        sys_exit(13);
    }
    id_check(start, [1000, 1000, 1000], [1000, 1000, 1000], 0, 1, false);
}

/// Ambient capability exec check: non-root uid 1000 with CAP_NET_RAW
/// (bit 13) preserved in effective, permitted, inheritable and ambient
fn cap_amb_check(start: &Start) -> ! {
    const AT_SECURE: u64 = 23;
    const PR_CAP_AMBIENT_IS_SET: u64 = 1;
    const CAP_NET_RAW: u64 = 13;
    const MASK: u32 = 1 << 13;
    if auxv_value(start, AT_SECURE) != 0 {
        sys_exit(1);
    }
    let mut hdr = CapUserHeader {
        version: _LINUX_CAPABILITY_VERSION_3,
        pid: 0,
    };
    let mut data = [CapUserData::default(); 2];
    if sys_capget(&mut hdr, Some(&mut data)) != 0 {
        sys_exit(2);
    }
    if data[0].effective != MASK
        || data[1].effective != 0
        || data[0].permitted != MASK
        || data[1].permitted != 0
        || data[0].inheritable != MASK
        || data[1].inheritable != 0
    {
        sys_exit(3);
    }
    if sys_prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_IS_SET, CAP_NET_RAW, 0, 0) != 1 {
        sys_exit(4);
    }
    sys_exit(0);
}

/// SECBIT_NOROOT exec check: root uid/euid 0 gets empty effective and
/// permitted sets
fn cap_noroot_check() -> ! {
    let mut hdr = CapUserHeader {
        version: _LINUX_CAPABILITY_VERSION_3,
        pid: 0,
    };
    let mut data = [CapUserData::default(); 2];
    if sys_capget(&mut hdr, Some(&mut data)) != 0 {
        sys_exit(2);
    }
    if data[0].effective != 0
        || data[1].effective != 0
        || data[0].permitted != 0
        || data[1].permitted != 0
    {
        sys_exit(3);
    }
    sys_exit(0);
}

/// File-capability exec check: checks uid/euid, AT_SECURE=1, dumpable=0,
/// and exact effective/permitted low capability masks
fn fcap_check(start: &Start, want_euid: u32, want_eff: u32, want_perm: u32) -> ! {
    const AT_SECURE: u64 = 23;
    let mut u = [0u32; 3];
    let [ur, ue, us] = &mut u;
    if sys_getresuid(ur, ue, us) != 0 {
        sys_exit(1);
    }
    if u != [1000, want_euid, want_euid] {
        sys_exit(2);
    }
    if auxv_value(start, AT_SECURE) != 1 {
        sys_exit(3);
    }
    if sys_prctl(PR_GET_DUMPABLE, 0, 0, 0, 0) != 0 {
        sys_exit(4);
    }
    let mut hdr = CapUserHeader {
        version: _LINUX_CAPABILITY_VERSION_3,
        pid: 0,
    };
    let mut data = [CapUserData::default(); 2];
    if sys_capget(&mut hdr, Some(&mut data)) != 0 {
        sys_exit(5);
    }
    if data[0].effective != want_eff
        || data[1].effective != 0
        || data[0].permitted != want_perm
        || data[1].permitted != 0
    {
        sys_exit(6);
    }
    sys_exit(0);
}

/// PR_CAPBSET_DROP across setuid-root exec: CAP_NET_RAW (13) stays
/// absent from bounding, permitted and effective while CAP_SYS_ADMIN
/// (21) is granted
fn cap_bsetdrop_check() -> ! {
    const CAP_NET_RAW: u64 = 13;
    const CAP_NET_RAW_BIT: u32 = 1 << 13;
    const CAP_SYS_ADMIN_BIT: u32 = 1 << 21;
    if sys_prctl(PR_CAPBSET_READ, CAP_NET_RAW, 0, 0, 0) != 0 {
        sys_exit(1);
    }
    let mut hdr = CapUserHeader {
        version: _LINUX_CAPABILITY_VERSION_3,
        pid: 0,
    };
    let mut data = [CapUserData::default(); 2];
    if sys_capget(&mut hdr, Some(&mut data)) != 0 {
        sys_exit(2);
    }
    if data[0].effective & CAP_NET_RAW_BIT != 0 || data[0].permitted & CAP_NET_RAW_BIT != 0 {
        sys_exit(3);
    }
    if data[0].effective & CAP_SYS_ADMIN_BIT == 0 || data[0].permitted & CAP_SYS_ADMIN_BIT == 0 {
        sys_exit(4);
    }
    sys_exit(0);
}

/// stack mode: exec maps only the stack pages holding the arguments
/// (Linux setup_arg_pages): a page 64KB below the initial stack pointer
/// (inside Linux's 128KB stack_expand) is not resident until touched;
/// touching 2MB below it grows the stack
fn stack_check(start: &Start) -> ! {
    let probe = (start.sp & !4095) - 64 * 1024;
    let mut vec = [0u8; 1];
    if hk_syscall::sys_mincore(probe, 4096, &mut vec) != 0 {
        sys_exit(1);
    }
    if vec[0] & 1 != 0 {
        sys_exit(2);
    }
    let mut a = start.sp & !4095;
    let low = a - 2 * 1024 * 1024;
    while a > low {
        a -= 4096;
        let p = ptr::with_exposed_provenance_mut::<u8>(a as usize);
        // SAFETY: the stack grows down to it, and it is more than a page
        // below what this function and its callers have on the stack
        unsafe { p.write_volatile(1) };
    }
    if hk_syscall::sys_mincore(probe, 4096, &mut vec) != 0 || vec[0] & 1 == 0 {
        sys_exit(3);
    }
    sys_exit(0);
}

/// stackvma mode: the [stack] VMA in /proc/self/maps is no larger than
/// RLIMIT_STACK (exit 0), 1-3 if it cannot be read or found, 4 if larger
fn stackvma_check() -> ! {
    let mut mem = hk_syscall::Anon::new(16384).expect("mmap");
    let buf = mem.bytes_mut(0, 16384);
    let fd = hk_syscall::sys_open(c"/proc/self/maps", 0, 0);
    if fd < 0 {
        sys_exit(1);
    }
    let mut n = 0usize;
    loop {
        let r = hk_syscall::sys_read(fd as u64, &mut buf[n..]);
        if r <= 0 {
            break;
        }
        n += r as usize;
    }
    let mut rl = hk_syscall::RLimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    if hk_syscall::sys_getrlimit(hk_syscall::RLIMIT_STACK, &mut rl) != 0 {
        sys_exit(2);
    }
    for line in buf[..n].split(|&c| c == b'\n') {
        if !line.ends_with(b"[stack]") {
            continue;
        }
        let mut v = [0u64; 2];
        let mut i = 0;
        for &c in line.iter().take_while(|&&c| c != b' ') {
            match c {
                b'-' => i = 1,
                b'0'..=b'9' => v[i] = v[i] * 16 + u64::from(c - b'0'),
                b'a'..=b'f' => v[i] = v[i] * 16 + u64::from(c - b'a' + 10),
                _ => {}
            }
        }
        sys_exit(if v[1] - v[0] <= rl.rlim_cur { 0 } else { 4 });
    }
    sys_exit(3)
}

/// exe mode: /proc/self/exe is the executed file
fn exe_check() -> ! {
    let mut buf = [0u8; 64];
    let n = sys_readlink(c"/proc/self/exe", &mut buf);
    let want = b"/bin/boot_tester2";
    let ok = n == want.len() as i64 && buf.starts_with(want);
    sys_exit(if ok { 0 } else { 1 });
}

/// comm mode: exec named the task after the file
fn comm_check() -> ! {
    let mut name = [0u8; 16];
    sys_prctl(PR_GET_NAME, &mut name, 0, 0, 0);
    sys_exit(if cstr_is(name.as_ptr() as u64, b"boot_tester2") {
        0
    } else {
        1
    });
}

/// sigexec mode: what the exec kept and reset of the caller's signals
/// (set up by SIGQUEUE_EXEC): exit 0, else a bit per difference
fn sigexec() -> ! {
    const SIGUSR1: u64 = 10;
    const SIGUSR2: u64 = 12;
    const SS_DISABLE: i32 = 2;
    const SS_AUTODISARM: i32 = 1 << 31;
    let mut bad = 0u64;
    let mut act = SigAction::DFL;
    // A caught signal is SIG_DFL now, an ignored one still SIG_IGN
    hk_syscall::sys_rt_sigaction(SIGUSR1 as u32, None, Some(&mut act));
    if act.handler() != 0 {
        bad |= 1;
    }
    hk_syscall::sys_rt_sigaction(SIGUSR2 as u32, None, Some(&mut act));
    if act.handler() != 1 {
        bad |= 2;
    }
    // No alternate stack, its SS_AUTODISARM kept (Linux begin_new_exec
    // zeroes sas_ss_sp and sas_ss_size only): setting that state again
    // is no change, so no ENOMEM for its size
    let mut ss = hk_syscall::SigStack::default();
    hk_syscall::sys_sigaltstack_get(&mut ss);
    if ss.ss_sp != 0 || ss.ss_size != 0 || ss.ss_flags != SS_DISABLE | SS_AUTODISARM {
        bad |= 4;
    }
    let same = hk_syscall::SigStack::new(0, SS_AUTODISARM, 0);
    // SAFETY: no stack
    if unsafe { hk_syscall::sys_sigaltstack(&same) } != 0 {
        bad |= 128;
    }
    // The blocked mask stays (SIGRT 40 and 41 blocked)
    let mut old = 0u64;
    hk_syscall::sys_rt_sigprocmask(0, None, Some(&mut old));
    if old & (3 << 39) != 3 << 39 {
        bad |= 8;
    }
    // The timer and its pending signal (41) are gone, kill()'s SIGRT
    // (40) is still pending
    let mut pend = 0u64;
    hk_syscall::sys_rt_sigpending(&mut pend);
    if pend & (1 << 40) != 0 || pend & (1 << 39) == 0 {
        bad |= 16;
    }
    if hk_syscall::sys_timer_delete(0) != -22 {
        bad |= 32;
    }
    // ITIMER_REAL stays
    let mut it = hk_syscall::ITimerVal::default();
    hk_syscall::sys_getitimer(0, &mut it);
    if it.it_value.tv_sec == 0 {
        bad |= 64;
    }
    sys_exit(bad)
}

/// chldsig mode: SIGCHLD and SIGUSR1 blocked across the exec, the
/// signal a child made before the exec sends at its exit; exit with it
fn chldsig() -> ! {
    let mask: u64 = (1 << (17 - 1)) | (1 << (10 - 1));
    let ts = Timespec {
        tv_sec: 10,
        tv_nsec: 0,
    };
    let r = hk_syscall::sys_rt_sigtimedwait(&mask, None, Some(&ts));
    let mut st = 0i32;
    // __WALL: a non-SIGCHLD child too
    hk_syscall::sys_wait4(-1, Some(&mut st), 0x4000_0000, None);
    sys_exit(r.max(0) as u64)
}

/// The FP/SIMD registers at `_start`: x86 an FXSAVE image, arm64
/// v0-v31 then FPCR and FPSR
#[repr(C, align(16))]
struct FpSnap(UnsafeCell<[u64; 66]>);

// SAFETY: written by `_start` alone, before anything can read it
unsafe impl Sync for FpSnap {}

static FP_SNAP: FpSnap = FpSnap(UnsafeCell::new([0; 66]));

/// fpzero mode: exit 0 if the program started with the initial FP state
/// (Linux fpsimd_flush_thread: all zero on arm64; x86 fpstate_init: zero
/// XMM registers, FCW 0x37f, MXCSR 0x1f80), else 1 + the first bad word
fn fpzero() -> ! {
    // SAFETY: written once by _start, before any Rust code
    let s = unsafe { &*FP_SNAP.0.get() };
    #[cfg(target_arch = "aarch64")]
    let bad = (0..66).find(|&i| s[i] != 0);
    #[cfg(target_arch = "x86_64")]
    let bad = if s[0] & 0xffff != 0x37f {
        Some(0)
    } else if s[3] & 0xffff_ffff != 0x1f80 {
        Some(3)
    } else {
        // XMM0-15 at byte 160
        (20..52).find(|&i| s[i] != 0)
    };
    sys_exit(bad.map_or(0, |i| 1 + i as u64))
}

extern "C" fn rust_start(sp: *const u64) -> ! {
    // An exec with no arguments still passes argv[0] "" (Linux
    // do_execveat_common)
    // SAFETY: `_start` passes the initial stack pointer, and this is the
    // first use of it
    let start = &unsafe { Start::new(sp) };
    if start.argv.is_empty() {
        sys_exit(7);
    }
    match start.arg1() {
        b"fdcheck" => fdcheck(),
        b"auxv" => auxv_check(start),
        b"stack" => stack_check(start),
        b"stackvma" => stackvma_check(),
        b"exe" => exe_check(),
        b"comm" => comm_check(),
        b"dumpable" => sys_exit(sys_prctl(PR_GET_DUMPABLE, 0, 0, 0, 0) as u64),
        b"idroot" => id_check(start, [1000, 0, 0], [1000, 1000, 1000], 1, 0, true),
        b"idboth" => id_check(start, [1000, 0, 0], [1000, 1234, 1234], 1, 0, true),
        b"idgroup" => id_check(start, [1000, 1000, 1000], [1000, 1234, 1234], 1, 0, false),
        b"idplain" => id_check(start, [1000, 1000, 1000], [1000, 1000, 1000], 0, 1, false),
        b"idnonroot" => id_check(start, [1000, 2000, 2000], [1000, 1000, 1000], 1, 0, false),
        b"iddowngraded" => id_check(start, [1000, 1000, 1000], [1000, 1000, 1000], 1, 1, false),
        b"idhardened" => id_hardened_check(start),
        b"idrootnnp" => id_root_nnp_check(),
        b"idkeepcaps" => id_keepcaps_check(start),
        b"capamb" => cap_amb_check(start),
        b"capnoroot" => cap_noroot_check(),
        b"capbsetdrop" => cap_bsetdrop_check(),
        b"fcap_eff" => fcap_check(start, 1000, 1 << 13, 1 << 13),
        b"fcap_perm" => fcap_check(start, 1000, 0, 1 << 13),
        b"fcap_suid_mix" => fcap_check(start, 0, 1 << 13, 1 << 13),
        b"ids" => {
            // getpid and gettid, to fd 3 (exec from a thread: both are
            // the old leader's pid)
            let ids = [sys_getpid(), hk_syscall::sys_gettid()];
            sys_write(3, &ids);
            sys_exit(0);
        }
        b"fpzero" => fpzero(),
        b"chldsig" => chldsig(),
        b"sigexec" => sigexec(),
        b"sleep" => {
            sys_write(3, b"r");
            loop {
                sys_pause();
            }
        }
        _ => {}
    }

    // Print marker that we're running in boot_tester2
    println(b"EXEC_CHILD: Hello from boot_tester2!");

    // Print our PID
    let pid = sys_getpid();
    print(b"EXEC_CHILD: My PID is ");
    print_num(pid);
    println(b"");

    // Print our parent PID
    let ppid = sys_getppid();
    print(b"EXEC_CHILD: My parent PID is ");
    print_num(ppid);
    println(b"");

    // Exit with magic exit code 123 so parent can verify
    println(b"EXEC_CHILD: Exiting with status 123");
    sys_exit(123);
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    println(b"PANIC in boot_tester2!");
    sys_exit(1);
}
