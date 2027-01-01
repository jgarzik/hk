//! arm64 faults: user addresses with a tag in the top byte, which the
//! CPU ignores (TCR_EL1.TBI0; Linux Documentation/arch/arm64/
//! tagged-pointers.rst), and cache maintenance
//!
//! Tests:
//! - TAGGED_ACCESS: loads and stores through a tagged address, also
//!   those that fault a page in or copy one after fork, reach the page
//!   of the plain address
//! - TAGGED_SYSCALL: a tagged pointer is EFAULT for a syscall, as
//!   PR_SET_TAGGED_ADDR_CTRL has not allowed it
//! - TAGGED_SI_ADDR: the si_addr of a fault has the tag only with
//!   SA_EXPOSE_TAGBITS
//! - CACHE_OP_RDONLY: `dc cvau` on a read-only page not yet there is a
//!   read of it, not a write (Linux is_write_abort); QEMU's TCG never
//!   faults there

use crate::harness::{R, check, report_r};
use crate::signal::delivery::fault_signals::{After, MAGIC1, MAGIC2};
use crate::signal::delivery::fault_signals::{fault_seen, install_with, reset, run_fault};
use crate::signal::jobctl::{kill_reap, wait_within};
use hk_syscall::{
    MAP_ANONYMOUS, MAP_PRIVATE, PROT_NONE, PROT_READ, PROT_WRITE, SA_EXPOSE_TAGBITS, SIGSEGV,
    SYS_GETRANDOM, Space, load, sys_exit, sys_fork, sys_wait4, syscall6,
};

const PAGE: u64 = 4096;
const TAG: u64 = 0xa5 << 56;
const EFAULT: i64 = -14;
const SEGV_ACCERR: i32 = 2;

/// Store `v` at `addr`, whatever its tag
///
/// # Safety
/// `addr` without its tag is a word of a mapping that nothing refers to.
unsafe fn store(addr: u64, v: u64) {
    // SAFETY: the caller's
    unsafe { core::arch::asm!("str {}, [{}]", in(reg) v, in(reg) addr, options(nostack)) };
}

fn map(vm: &mut Space, len: u64, prot: u32) -> Result<u64, (&'static [u8], i64)> {
    let p = vm.mmap(0, len, prot, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    check(b"mmap", p > 0, p)?;
    Ok(p.cast_unsigned())
}

/// A child's load at `addr` ends: a kernel that maps the page, but for
/// a CPU that does not ignore the tag, has it fault for ever
fn load_ends(addr: u64) -> R {
    let pid = sys_fork();
    if pid == 0 {
        sys_exit(load(addr));
    }
    let mut st = 0i32;
    let r = wait_within(pid, &mut st, 0);
    if r == 0 {
        kill_reap(pid);
    }
    check(b"tagged load ends", r == pid && st == 0, st.into())
}

fn access() -> R {
    let mut vm = Space::new();
    let p = map(&mut vm, 2 * PAGE, PROT_READ | PROT_WRITE)?;
    load_ends(p | TAG)?;
    // The first page comes in by a load, the second by a store
    check(b"fresh page", load(p | TAG) == 0, 0)?;
    // SAFETY: words of the mapping above
    unsafe {
        store(p | TAG, 11);
        store((p + PAGE) | TAG, 22);
    }
    check(b"first page", load(p) == 11, load(p).cast_signed())?;
    let second = load(p + PAGE);
    check(b"second page", second == 22, second.cast_signed())?;

    let pid = sys_fork();
    if pid == 0 {
        // SAFETY: as above, in the child's copy
        unsafe { store(p | TAG, 33) };
        sys_exit(load(p));
    }
    let mut st = 0i32;
    sys_wait4(pid, Some(&mut st), 0, None);
    check(b"child's copy", st == 33 << 8, st.into())?;
    check(b"parent's page", load(p) == 11, load(p).cast_signed())
}

fn syscall() -> R {
    let word = 0u64;
    let at = &raw const word as u64;
    // SAFETY: the kernel refuses to write at the address
    let r = unsafe { syscall6(SYS_GETRANDOM, at | TAG, 8, 0, 0, 0, 0) };
    check(b"getrandom", r == EFAULT, r)
}

/// The SIGSEGV of a load at `addr`, the handler installed with `flags`
fn segv(addr: u64, flags: u64) -> Result<(i32, u64), (&'static [u8], i64)> {
    check(b"sigaction", install_with(SIGSEGV, flags), 0)?;
    reset();
    let _: After = run_fault!("ldr x12, [x0]", addr);
    fault_seen().ok_or((b"no fault", 0))
}

fn si_addr() -> R {
    let mut vm = Space::new();
    let p = map(&mut vm, PAGE, PROT_NONE)?;
    let hidden = segv(p | TAG, 0)?;
    check(b"hidden code", hidden.0 == SEGV_ACCERR, hidden.0.into())?;
    check(b"hidden", hidden.1 == p, hidden.1.cast_signed())?;
    let shown = segv(p | TAG, SA_EXPOSE_TAGBITS)?;
    check(b"shown", shown.1 == p | TAG, shown.1.cast_signed())
}

fn cache_op() -> R {
    check(b"sigaction", install_with(SIGSEGV, 0), 0)?;
    let mut vm = Space::new();
    let p = map(&mut vm, PAGE, PROT_READ)?;
    reset();
    let _: After = run_fault!("dc cvau, x0", p);
    match fault_seen() {
        None => Ok(()),
        Some((code, _)) => Err((b"SIGSEGV", code.into())),
    }
}

pub(super) fn run_tests() {
    report_r(b"CACHE_OP_RDONLY", cache_op());
    report_r(b"TAGGED_ACCESS", access());
    report_r(b"TAGGED_SYSCALL", syscall());
    report_r(b"TAGGED_SI_ADDR", si_addr());
}
