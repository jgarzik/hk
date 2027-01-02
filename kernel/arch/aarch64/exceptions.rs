//! AArch64 Exception Handling
//!
//! This module contains exception handlers for synchronous exceptions and IRQs.

use crate::printkln;
use core::arch::asm;

use super::Aarch64TrapFrame;
use crate::arch::{Uaccess, UserFrame};
use crate::mm::vma::fault::{Access, VmFault};
use crate::signal::{Signal, Trap, TrapSet, si_code};
use crate::uaccess::UaccessArch;

// Exception classes (ESR_EL1[31:26])
const EC_UNKNOWN: u64 = 0x00;
const EC_SVC64: u64 = 0x15; // SVC from AArch64
const EC_IABORT_LOWER: u64 = 0x20; // Instruction abort from lower EL
const EC_IABORT_SAME: u64 = 0x21; // Instruction abort from same EL
const EC_PC_ALIGN: u64 = 0x22; // PC alignment fault
const EC_DABORT_LOWER: u64 = 0x24; // Data abort from lower EL
const EC_DABORT_SAME: u64 = 0x25; // Data abort from same EL
const EC_SP_ALIGN: u64 = 0x26; // SP alignment fault
const EC_SOFTSTP_LOWER: u64 = 0x32; // Software step from lower EL
const EC_BRK: u64 = 0x3C; // BRK instruction

// Exception vector table symbol (defined in vectors.S)
unsafe extern "C" {
    static exception_vectors: u8;
}

/// Initialize exception handling
///
/// Installs the exception vector table by writing its address to VBAR_EL1.
pub fn init() {
    // SAFETY: `exception_vectors` is the 2 KiB-aligned EL1 vector table in
    // `vectors.S`; writing `vbar_el1` followed by `isb` activates it.
    unsafe {
        let vbar = &raw const exception_vectors as u64;
        asm!(
            "msr vbar_el1, {0}",
            "isb",
            in(reg) vbar,
            options(nostack, preserves_flags)
        );
    }
    printkln!(
        "Exception vectors installed at {:#x}",
        &raw const exception_vectors as u64
    );
}

/// Handle synchronous exception from EL1 (kernel mode)
#[unsafe(no_mangle)]
extern "C" fn handle_el1_sync(frame: &mut Aarch64TrapFrame, esr: u64) {
    let ec = (esr >> 26) & 0x3F; // Exception class

    match ec {
        EC_DABORT_SAME => {
            // Data abort in kernel - read FAR_EL1 for fault address
            let far: u64;
            // SAFETY: reading `far_el1` in a data abort handler returns the
            // faulting virtual address without side effects.
            unsafe {
                asm!("mrs {}, far_el1", out(reg) far, options(nostack, nomem));
            }

            // Kernel access to a user address (copy_to_user etc.): only
            // legitimate inside an extable-registered uaccess routine with
            // PSTATE.PAN cleared (SPSR bit 22 == 0). Allowing faults outside
            // uaccess or with PAN set would either demand-page on a wild
            // kernel pointer or livelock infinitely on a present user page.
            const PSR_PAN_BIT: u64 = 1 << 22;
            let addr = Uaccess::untagged_addr(far);
            if addr < super::paging::TASK_SIZE
                && frame.spsr & PSR_PAN_BIT == 0
                && let Some(fixup) = super::uaccess::uaccess_fixup(frame.elr)
            {
                // FAR is read: IRQs back on if the faulting context had
                // them (SPSR.I clear; Linux el1_abort), so a fault that
                // sleeps does not hold them off
                if frame.spsr & (1 << 7) == 0 {
                    super::cpu::enable_interrupts();
                }
                let resolve = !crate::uaccess::pagefault_disabled();
                if resolve && fault_access(esr).is_some_and(|a| mm_fault(addr, a).is_ok()) {
                    return;
                }
                // Unresolvable fault inside a user-copy routine: resume at its
                // fixup, which reports the uncopied bytes (-> EFAULT)
                frame.elr = fixup;
                return;
            }

            die("data abort", frame, esr, Some(far));
        }
        EC_IABORT_SAME => {
            let far: u64;
            // SAFETY: reading `far_el1` in an instruction abort handler
            // returns the faulting virtual address without side effects.
            unsafe {
                asm!("mrs {}, far_el1", out(reg) far, options(nostack, nomem));
            }
            die("instruction abort", frame, esr, Some(far));
        }
        EC_SP_ALIGN | EC_PC_ALIGN => die("alignment fault", frame, esr, None),
        EC_BRK => die("BRK instruction", frame, esr, None),
        EC_UNKNOWN => die("undefined instruction", frame, esr, None),
        _ => die("unhandled exception", frame, esr, None),
    }
}

/// Handle SError, FIQ, EL1t (SP_EL0), or unsupported EL0-32 exceptions
/// (Linux `do_serror` / `__panic_unhandled`): dump registers and panic.
#[unsafe(no_mangle)]
extern "C" fn handle_unhandled_exception(frame: &Aarch64TrapFrame, esr: u64, kind: u64) -> ! {
    let far: u64;
    // SAFETY: reading `far_el1` has no side effects.
    unsafe {
        asm!("mrs {}, far_el1", out(reg) far, options(nostack, nomem));
    }
    let what = match kind {
        0 => "EL1t synchronous exception",
        1 => "EL1t IRQ",
        2 => "EL1t FIQ",
        3 => "EL1t SError",
        4 => "EL1h FIQ",
        5 => "EL1h SError",
        6 => "EL0 FIQ",
        7 => "EL0 SError",
        8 => "EL0 32-bit exception",
        _ => "unhandled exception",
    };
    die(what, frame, esr, Some(far));
}

/// A fatal kernel-mode exception (Linux die_kernel_fault, __show_regs):
/// the faulting context and, for a fault address, its translation go to
/// the consoles, then the panic, whose message alone names the place,
/// the address and the task
#[cold]
fn die(what: &str, frame: &Aarch64TrapFrame, esr: u64, far: Option<u64>) -> ! {
    use core::sync::atomic::{AtomicBool, Ordering};
    /// A fault in here must not come back here
    static DYING: AtomicBool = AtomicBool::new(false);

    super::cpu::disable_interrupts();
    crate::printk::set_oops_in_progress();
    let (tid, comm_buf) =
        if <super::Aarch64Arch as crate::arch::PerCpuOps>::current_task_ptr().is_null() {
            (0, *b"<early>\0\0\0\0\0\0\0\0\0")
        } else {
            let me = crate::task::current::current();
            (me.tid(), me.comm())
        };
    let comm = comm_buf.split(|b| *b == 0).next().unwrap_or_default();
    let comm = core::str::from_utf8(comm).unwrap_or("?");
    if !DYING.swap(true, Ordering::Relaxed) {
        show_regs(frame);
        if let Some(far) = far {
            show_pte(far);
        }
    }
    panic!(
        "Kernel {what}: ESR={esr:#x} ELR={:#x} FAR={:#x} SPSR={:#x} LR={:#x} SP={:#x} tid {} ({comm})",
        frame.elr,
        far.unwrap_or(0),
        frame.spsr,
        frame.x[30],
        frame.sp,
        tid,
    );
}

/// x0 to x29 (Linux __show_regs); the panic message has LR (x30)
fn show_regs(frame: &Aarch64TrapFrame) {
    for (i, [a, b, c]) in frame.x.as_chunks().0.iter().enumerate() {
        let i = i * 3;
        printkln!(
            "x{:<2}: {a:016x} x{:<2}: {b:016x} x{:<2}: {c:016x}",
            i,
            i + 1,
            i + 2
        );
    }
}

/// The page-table entries that translate `addr`, down to the one that
/// ends the walk (Linux show_pte): the user table for a low address, the
/// kernel's for a high one
fn show_pte(addr: u64) {
    let (name, ttbr): (_, u64) = if addr >> 55 & 1 == 0 {
        let ttbr;
        // SAFETY: a register read
        unsafe { asm!("mrs {}, ttbr0_el1", out(reg) ttbr, options(nostack, nomem)) };
        ("user", ttbr)
    } else {
        ("kernel", crate::mm::pgtable::swapper::swapper_phys())
    };
    // TTBR0 holds the ASID in its top bits
    let mut table = ttbr & 0x0000_ffff_ffff_f000;
    printkln!("[{addr:016x}] {name} table {table:#x} (TTBR {ttbr:#x})");
    for (level, shift) in [39, 30, 21, 12].into_iter().enumerate() {
        // A damaged entry must not lead the walk out of RAM
        if !crate::mm::alloc::sparse::pfn_valid(crate::mm::PhysAddr::new(table).pfn()) {
            printkln!("  L{level}: table {table:#x} is not RAM");
            return;
        }
        let i = crate::mm::pgtable::swapper::idx(addr, shift);
        let t = super::paging::phys_to_virt_table(table);
        // SAFETY: an aligned entry of a table in RAM, which the linear
        // map covers; it may change or be freed meanwhile, so the value
        // is only shown and followed within RAM
        let e = unsafe { crate::mm::pgtable::swapper::ent(t, i).read_volatile() };
        printkln!("  L{level}[{i}]={e:016x}");
        let e = super::paging::PageTableEntry(e);
        if !e.is_table() {
            return;
        }
        table = e.addr();
    }
}

/// A kernel stack overflowed (vectors.S `el1_stack_overflow`, on this
/// CPU's overflow stack): `sp` is where the exception frame would have
/// gone (Linux handle_bad_stack)
#[unsafe(no_mangle)]
extern "C" fn handle_stack_overflow(sp: u64, elr: u64, far: u64) -> ! {
    panic!(
        "kernel stack overflow ({}): SP={:#x} ELR={:#x} FAR={:#x} (tid {})",
        crate::irq_stack::overflowed(sp),
        sp,
        elr,
        far,
        crate::task::current::current_tid()
    );
}

/// Handle IRQ from EL1 (kernel mode)
#[unsafe(no_mangle)]
extern "C" fn handle_el1_irq(_frame: *mut Aarch64TrapFrame) {
    irq_body(false);
}

/// An interrupt, from EL0 (`user`) or EL1
fn irq_body(user: bool) {
    // Single irq_enter/irq_exit for every hardware interrupt and SGI
    // (Linux irq_enter_rcu / set_irq_regs)
    let old = crate::irq::irq_enter(user);
    // On this CPU's IRQ stack, from either level (Linux
    // do_interrupt_handler)
    crate::irq_stack::run(irq_dispatch);
    crate::irq::irq_exit(old);
}

/// Acknowledge, handle and end one interrupt
fn irq_dispatch() {
    // Read interrupt ID from GIC
    let intid = super::gic::acknowledge_interrupt();

    match intid {
        0..=15 => {
            // SGI (Software Generated Interrupt): IPIs
            super::ipi::handle_sgi(intid);
        }
        16..=31 => {
            // PPI (Private Peripheral Interrupt) - per-CPU interrupts
            if intid == 30 {
                // Physical timer interrupt (PPI 30)
                super::timer::handle_timer_irq();
            }
        }
        32..=1019 => {
            // SPI (Shared Peripheral Interrupt) - dispatch to registered handlers
            // One nobody claims is counted there (Linux note_interrupt)
            crate::irq::handle_irq(intid);
        }
        1020..=1023 => {
            // Spurious interrupt - ignore
        }
        8192.. => {
            // LPI (Locality-specific Peripheral Interrupt) from GICv3 ITS
            if let Some(virq) = super::gic_its::lpi_to_irq(intid) {
                // It may have been taken before its handler went: the line
                // is masked, nothing else (Linux handle_fasteoi_irq)
                crate::irq::handle_irq(virq);
            } else {
                printkln!("Unknown LPI: {}", intid);
            }
        }
        _ => {
            printkln!("Invalid interrupt ID: {}", intid);
        }
    }

    // Signal end of interrupt (valid for SGIs, PPIs, SPIs < 1020 and LPIs >= 8192)
    if !(1020..8192).contains(&intid) {
        super::gic::end_interrupt(intid);
    }
}

/// Handle synchronous exception from EL0 (user mode)
#[unsafe(no_mangle)]
extern "C" fn handle_el0_sync(frame: &UserFrame, esr: u64) {
    super::ptrace::enter_from_user();
    let ec = (esr >> 26) & 0x3F;
    let iss = esr & 0x1FFFFFF;
    // Not a syscall frame unless it is one (Linux el0t_64_sync)
    // SAFETY: a field store
    unsafe { frame.with(|f| f.syscallno = super::NO_SYSCALL) };

    match ec {
        EC_SVC64 => {
            // System call: its number and first argument, for the
            // restart (Linux el0_svc_common). Pre-seed x0 = -ENOSYS when
            // syscallno is negative so a ptrace/seccomp skip never leaks
            // arg0 as the return value.
            // SAFETY: field loads and stores
            unsafe {
                frame.with(|f| {
                    f.orig_x0 = f.x[0];
                    f.syscallno = f.x[8];
                    if f.syscallno.cast_signed() < 0 {
                        f.x[0] = crate::util::error::KernelError::NotImplemented.sysret() as u64;
                    }
                })
            };
            // The user state is saved: run the syscall with IRQs
            // unmasked (Linux el0_svc). The kernel is not preemptive, so
            // an interrupt never switches tasks here (doc/LOCKING.md 7)
            super::cpu::enable_interrupts();
            // A PTRACE_SYSCALL entry stop or seccomp may skip or rewrite the syscall
            let exit = if let crate::entry::SyscallAction::Run(nr) =
                crate::entry::syscall_enter_from_user_mode(frame)
            {
                // Syscall number in x8, arguments in x0-x5, return value
                // in x0
                // The arguments seccomp checked: a tracer's change at the
                // entry stop is in orig_x0 too (sync_syscall_args)
                let [a0, a1, a2, a3, a4, a5] = frame.syscall_args();
                let ret = super::syscall::aarch64_syscall_dispatch(nr, a0, a1, a2, a3, a4, a5);
                frame.set_ret(ret);
                crate::entry::SyscallExit::Ran
            } else {
                crate::entry::SyscallExit::Skipped
            };
            // Signals, -ERESTART* rules, rescheduling before returning to
            // user space (they may redirect the frame to a handler or
            // back up over the svc; rt_sigreturn restored a whole user
            // context and forgot the syscall); IRQs masked after
            crate::entry::syscall_exit_to_user_mode(frame, exit);
            return;
        }
        EC_DABORT_LOWER | EC_IABORT_LOWER => el0_abort(frame, esr),
        EC_SOFTSTP_LOWER => {
            super::cpu::enable_interrupts();
            super::ptrace::el0_softstep(frame);
        }
        EC_BRK => {
            // brk #imm: PC still points at it
            let sig = crate::signal::SIGTRAP;
            user_fault(frame, sig, si_code::TRAP_BRKPT, frame.ip(), TrapSet::Keep);
        }
        EC_PC_ALIGN | EC_SP_ALIGN => {
            let addr = if ec == EC_SP_ALIGN {
                frame.sp()
            } else {
                frame.ip()
            };
            let sig = crate::signal::SIGBUS;
            user_fault(frame, sig, si_code::BUS_ADRALN, addr, notify_die(esr));
        }
        _ => {
            // Undefined instruction (EC 0, e.g. udf) or any other
            // unhandled exception from userland: SIGILL at the PC
            printkln!(
                "Unhandled EL0 sync exception: EC={:#x}, ISS={:#x}, ELR={:#x}",
                ec,
                iss,
                frame.ip()
            );
            // Linux do_el0_undef (no syndrome) / bad_el0_sync (its ESR)
            let die = notify_die(if ec == 0 { 0 } else { esr });
            let sig = crate::signal::SIGILL;
            user_fault(frame, sig, si_code::ILL_ILLOPC, frame.ip(), die);
        }
    }
    // Back to user mode: its pending work first (Linux
    // exit_to_user_mode); the syscall returned above
    super::cpu::disable_interrupts();
    crate::entry::exit_to_user_mode(frame);
}

/// A data or instruction abort from EL0 (Linux el0_da, el0_ia)
fn el0_abort(frame: &UserFrame, esr: u64) {
    let far: u64;
    // SAFETY: reading `far_el1` in an EL0 abort handler returns the
    // faulting virtual address without side effects.
    unsafe {
        asm!("mrs {}, far_el1", out(reg) far, options(nostack, nomem));
    }
    // FAR is read: IRQs on for the fault
    super::cpu::enable_interrupts();

    let addr = Uaccess::untagged_addr(far);
    // A kernel (TTBR1) address is never resolved: its table indices
    // would alias a user address in TTBR0
    let res = match fault_access(esr) {
        Some(a) if addr < super::paging::TASK_SIZE => mm_fault(addr, a),
        _ => Err(VmFault::Segv),
    };
    if res.is_err() {
        user_abort(frame, esr, far, res);
    }
}

/// The access of a data or instruction abort that the mm may resolve
/// (Linux do_translation_fault, do_page_fault): a translation, access
/// flag or permission fault. Whether the access is allowed is for the
/// VMA to say: the CPU may have used a translation that mprotect has
/// replaced. A cache maintenance instruction reads, although its abort
/// has WnR set (Linux is_write_abort). None for any other abort
/// (alignment, external, ...).
fn fault_access(esr: u64) -> Option<Access> {
    let insn = matches!(esr >> 26 & 0x3F, EC_IABORT_LOWER | EC_IABORT_SAME);
    let write = esr & (ESR_WNR | ESR_CM) == ESR_WNR;
    let access = match (insn, write) {
        (true, _) => Access::Exec,
        (false, true) => Access::Write,
        (false, false) => Access::Read,
    };
    match esr & 0x3F {
        0x04..=0x07 | 0x09..=0x0B | 0x0C..=0x0F => Some(access),
        _ => None,
    }
}

/// Resolve a fault on the user address `addr` in the current address space
fn mm_fault(addr: u64, access: Access) -> Result<(), VmFault> {
    let mm = crate::mm::current_mm().ok_or(VmFault::Segv)?;
    crate::mm::vma::fault::handle_mm_fault(&mm, addr, access)
}

/// Unresolvable data/instruction abort from EL0 at `far`: SIGSEGV for
/// translation, access-flag and permission faults, SIGBUS for a mapping
/// without a page there (Linux do_page_fault), else as `abort_signal`;
/// out of memory kills the process. The siginfo gets `far` with its tag
/// (Linux hides it at delivery).
fn user_abort(frame: &UserFrame, esr: u64, far: u64, res: Result<(), VmFault>) {
    use crate::signal::{SIGBUS, SIGSEGV};

    if res == Err(VmFault::Oom) {
        super::cpu::enable_interrupts();
        crate::mm::vma::fault::pagefault_out_of_memory();
        return;
    }
    // An external abort's address may be unknown, its tag always is
    // (Linux do_sea)
    let far = match is_external_abort(esr) {
        true if esr & ESR_FNV != 0 => 0,
        true => Uaccess::untagged_addr(far),
        false => far,
    };
    let addr = Uaccess::untagged_addr(far);
    let (sig, code) = match abort_signal(esr) {
        _ if res == Err(VmFault::Bus) => (SIGBUS, si_code::BUS_ADRERR),
        Some(fixed) => fixed,
        None => (SIGSEGV, crate::signal::segv_code(addr)),
    };
    printkln!(
        "User abort at ELR={:#x}, FAR={:#x}, ESR={:#x} -> signal {}",
        frame.ip(),
        far,
        esr,
        sig.nr()
    );
    let trap = TrapSet::All(Trap {
        trapno: 0,
        error: abort_signal_esr(addr, esr),
        addr,
    });
    user_fault(frame, sig, code, far, trap);
}

/// ESR fields (Linux ESR_ELx_EC_MASK, IL, CM, WNR, FSC_FAULT)
const ESR_EC_MASK: u64 = 0x3F << 26;
const ESR_IL: u64 = 1 << 25;
const ESR_FNV: u64 = 1 << 10;
const ESR_CM: u64 = 1 << 8;
const ESR_WNR: u64 = 1 << 6;
const ESR_FSC_FAULT: u64 = 0x04;

/// An external abort or parity error, of the access or of the table
/// walk for it (Linux do_sea)
fn is_external_abort(esr: u64) -> bool {
    matches!(esr & 0x3F, 0x10 | 0x13..=0x18 | 0x1B..=0x1F)
}

/// The signal and si_code of a user abort that no mapping can resolve
/// (Linux fault_info); None for a translation, access flag or
/// permission fault, whose code the address space decides. What only
/// broken page tables or hardware raise (an address size fault, a TLB
/// conflict, an external abort of a table walk) kills: a handler would
/// run on the same tables.
fn abort_signal(esr: u64) -> Option<(crate::signal::Signal, i32)> {
    use crate::signal::{SIGBUS, SIGKILL};
    Some(match esr & 0x3F {
        0x04..=0x0F | 0x2B => return None,
        // The access itself: external, parity, granule protection,
        // unsupported exclusive
        0x10 | 0x18 | 0x28 | 0x35 => (SIGBUS, si_code::BUS_OBJERR),
        0x21 => (SIGBUS, si_code::BUS_ADRALN),
        _ => (SIGKILL, si_code::SI_KERNEL),
    })
}

/// The ESR a user abort at `far` reports in its esr_context (Linux
/// set_thread_esr): for a kernel (TTBR1) address, a level 0
/// translation fault keeping only what the instruction shows (data:
/// EC, IL, CM, WnR; instruction: EC, IL), so kernel mappings do not show
fn abort_signal_esr(far: u64, esr: u64) -> u64 {
    if far < super::paging::TASK_SIZE {
        return esr;
    }
    match esr >> 26 {
        EC_DABORT_LOWER => esr & (ESR_EC_MASK | ESR_IL | ESR_CM | ESR_WNR) | ESR_FSC_FAULT,
        EC_IABORT_LOWER => esr & (ESR_EC_MASK | ESR_IL) | ESR_FSC_FAULT,
        // Not an abort from EL0: no esr_context (Linux warns)
        _ => 0,
    }
}

/// Linux arm64_notify_die: no fault address, syndrome `esr`
fn notify_die(esr: u64) -> TrapSet {
    TrapSet::All(Trap {
        trapno: 0,
        error: esr,
        addr: 0,
    })
}

/// Deliver a synchronous fault signal (force_sig_fault) for the user
/// context in `frame`, the task's pt_regs: a handler runs when this
/// exception returns
fn user_fault(frame: &UserFrame, sig: Signal, code: i32, addr: u64, trap: TrapSet) {
    super::cpu::enable_interrupts();
    crate::signal::force_sig_fault(sig, code, addr, trap, frame);
}

/// Handle IRQ from EL0 (user mode)
#[unsafe(no_mangle)]
extern "C" fn handle_el0_irq(frame: &UserFrame) {
    super::ptrace::enter_from_user();
    // SAFETY: a field store
    unsafe { frame.with(|f| f.syscallno = super::NO_SYSCALL) };
    irq_body(true);
    // Back to user mode: its pending work first (Linux
    // irqentry_exit_to_user_mode)
    crate::entry::exit_to_user_mode(frame);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn esr(ec: u64, iss: u64) -> u64 {
        ec << 26 | ESR_IL | iss
    }

    #[test]
    fn untagged_addr_drops_a_user_tag() {
        let user = 0x0000_7fff_1234_5678;
        assert_eq!(Uaccess::untagged_addr(user), user);
        assert_eq!(Uaccess::untagged_addr(user | 0xab << 56), user);
        // Bits below the tag are not ignored by the CPU
        let odd = user | 1 << 50;
        assert_eq!(Uaccess::untagged_addr(odd | 0xff << 56), odd);
        let kernel = 0xffff_8000_0000_1000;
        assert_eq!(Uaccess::untagged_addr(kernel), kernel);
    }

    #[test]
    fn fault_access_leaves_permissions_to_the_vma() {
        for fsc in [0x04, 0x07, 0x09, 0x0b, 0x0d, 0x0f] {
            let da = |iss| fault_access(esr(EC_DABORT_LOWER, iss | fsc));
            assert_eq!(da(0), Some(Access::Read), "fsc {fsc:#x}");
            assert_eq!(da(ESR_WNR), Some(Access::Write), "fsc {fsc:#x}");
            let cm = da(ESR_WNR | ESR_CM);
            assert_eq!(cm, Some(Access::Read), "fsc {fsc:#x}");
            let ia = fault_access(esr(EC_IABORT_LOWER, fsc));
            assert_eq!(ia, Some(Access::Exec), "fsc {fsc:#x}");
        }
        // External abort, alignment, TLB conflict
        for fsc in [0x10, 0x21, 0x30] {
            assert_eq!(fault_access(esr(EC_DABORT_LOWER, fsc)), None);
        }
    }

    /// Linux fault_info, one of each kind
    #[test]
    fn signals_of_aborts() {
        use crate::signal::{SIGBUS, SIGKILL};
        let of = |fsc| abort_signal(esr(EC_DABORT_LOWER, fsc));
        let kill = Some((SIGKILL, si_code::SI_KERNEL));
        // Address size, external on a walk, TLB conflict, unknown
        for fsc in [0x00, 0x03, 0x14, 0x17, 0x1c, 0x29, 0x30, 0x3f] {
            assert_eq!(of(fsc), kill, "fsc {fsc:#x}");
        }
        assert_eq!(of(0x10), Some((SIGBUS, si_code::BUS_OBJERR)));
        assert_eq!(of(0x21), Some((SIGBUS, si_code::BUS_ADRALN)));
        for fsc in [0x04, 0x07, 0x09, 0x0f] {
            assert_eq!(of(fsc), None, "fsc {fsc:#x}");
        }
    }
}
