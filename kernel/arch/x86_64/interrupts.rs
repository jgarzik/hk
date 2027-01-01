//! Interrupt Descriptor Table (IDT) and interrupt handling
//!
//! Sets up the IDT with exception handlers and IRQ handlers.

use ::core::mem::size_of;
use ::core::sync::atomic::{AtomicU64, Ordering};

use super::PtRegs;
use super::apic::lapic;
use super::cpu::KERNEL_CODE_SELECTOR;
use super::entry;
use super::pic;
use crate::arch::UserFrame;
use crate::mm::vma::fault::{Access, VmFault};
use crate::signal::{Signal, Trap, TrapSet, si_code};
use crate::uaccess::pagefault_disabled;
use crate::{printk, printkln};

/// LAPIC timer interrupt vector
pub const LAPIC_TIMER_VECTOR: u8 = 0x40;

/// Number of IDT entries (256 interrupt vectors)
const IDT_ENTRIES: usize = 256;

/// IDT gate types: every vector is an interrupt gate (interrupts off on
/// entry, Linux idt.c), so nothing interrupts an entry stub before its
/// `swapgs`; the handlers turn them back on where they may
const GATE_INTERRUPT: u8 = 0x8E; // Present, DPL=0, 64-bit interrupt gate
/// Present, DPL=3, 64-bit interrupt gate: reachable by `int3`/`into` from
/// user mode (Linux: X86_TRAP_BP and X86_TRAP_OF are system gates)
const GATE_INT_USER: u8 = 0xEE;

/// IDT entry (16 bytes in 64-bit mode)
#[derive(Clone, Copy)]
#[repr(C, packed)]
struct IdtEntry {
    offset_low: u16,
    selector: u16,
    ist: u8,       // Interrupt Stack Table index (bits 0-2), rest reserved
    type_attr: u8, // Gate type and attributes
    offset_mid: u16,
    offset_high: u32,
    reserved: u32,
}

impl IdtEntry {
    const fn missing() -> Self {
        Self {
            offset_low: 0,
            selector: 0,
            ist: 0,
            type_attr: 0,
            offset_mid: 0,
            offset_high: 0,
            reserved: 0,
        }
    }

    fn set_handler(&mut self, handler: u64, gate_type: u8) {
        self.set_handler_with_ist(handler, gate_type, 0);
    }

    fn set_handler_with_ist(&mut self, handler: u64, gate_type: u8, ist: u8) {
        self.offset_low = handler as u16;
        self.selector = KERNEL_CODE_SELECTOR;
        self.ist = ist & 0x7; // IST index in bits 0-2
        self.type_attr = gate_type;
        self.offset_mid = (handler >> 16) as u16;
        self.offset_high = (handler >> 32) as u32;
        self.reserved = 0;
    }
}

/// IDT pointer for LIDT instruction
#[repr(C, packed)]
struct IdtPointer {
    limit: u16,
    base: u64,
}

/// The Interrupt Descriptor Table: populated in place once (`init_idt`),
/// avoiding an 8.2 KiB stack copy of `[IdtEntry; 256]`, then read-only for
/// every CPU's `lidt`.
struct IdtTable(core::cell::UnsafeCell<[IdtEntry; IDT_ENTRIES]>);
// SAFETY: written once inside `IDT_READY.call_once(...)` before any CPU
// observes `IDT_READY`; immutable thereafter.
unsafe impl Sync for IdtTable {}

static IDT_TABLE: IdtTable = IdtTable(core::cell::UnsafeCell::new(
    [IdtEntry::missing(); IDT_ENTRIES],
));
static IDT_READY: spin::Once<()> = spin::Once::new();

/// Exception names for debugging
const EXCEPTION_NAMES: [&str; 32] = [
    "Division Error",
    "Debug",
    "Non-Maskable Interrupt",
    "Breakpoint",
    "Overflow",
    "Bound Range Exceeded",
    "Invalid Opcode",
    "Device Not Available",
    "Double Fault",
    "Coprocessor Segment Overrun",
    "Invalid TSS",
    "Segment Not Present",
    "Stack-Segment Fault",
    "General Protection Fault",
    "Page Fault",
    "Reserved",
    "x87 FPU Error",
    "Alignment Check",
    "Machine Check",
    "SIMD Floating-Point",
    "Virtualization",
    "Control Protection",
    "Reserved",
    "Reserved",
    "Reserved",
    "Reserved",
    "Reserved",
    "Reserved",
    "Hypervisor Injection",
    "VMM Communication",
    "Security Exception",
    "Reserved",
];

/// Initialize the IDT
pub fn init_idt() {
    IDT_READY.call_once(|| {
        // SAFETY: serialized by `IDT_READY.call_once`; no CPU reads `IDT_TABLE`
        // until `IDT_READY` completes.
        populate_idt(unsafe { &mut *IDT_TABLE.0.get() });
    });
    load_idt();
}

/// Populate every vector's gate directly in `idt`.
fn populate_idt(idt: &mut [IdtEntry; IDT_ENTRIES]) {
    {
        // Set up exception handlers (vectors 0-31)
        idt[0].set_handler(
            entry::exception_handler_0 as *const () as u64,
            GATE_INTERRUPT,
        );
        // #DB uses IST_DB to defend against CVE-2018-8897 (mov ss; syscall)
        idt[1].set_handler_with_ist(
            entry::exception_handler_1 as *const () as u64,
            GATE_INTERRUPT,
            super::cpu::IST_DB,
        );
        // NMI uses IST2 for safety
        idt[2].set_handler_with_ist(
            entry::exception_handler_2 as *const () as u64,
            GATE_INTERRUPT,
            super::cpu::IST_NMI,
        );
        idt[3].set_handler(
            entry::exception_handler_3 as *const () as u64,
            GATE_INT_USER,
        );
        idt[4].set_handler(
            entry::exception_handler_4 as *const () as u64,
            GATE_INT_USER,
        );
        idt[5].set_handler(
            entry::exception_handler_5 as *const () as u64,
            GATE_INTERRUPT,
        );
        idt[6].set_handler(
            entry::exception_handler_6 as *const () as u64,
            GATE_INTERRUPT,
        );
        idt[7].set_handler(
            entry::exception_handler_7 as *const () as u64,
            GATE_INTERRUPT,
        );
        // Double fault uses IST1 to avoid stack issues
        idt[8].set_handler_with_ist(
            entry::exception_handler_8 as *const () as u64,
            GATE_INTERRUPT,
            super::cpu::IST_DOUBLE_FAULT,
        );
        idt[9].set_handler(
            entry::exception_handler_9 as *const () as u64,
            GATE_INTERRUPT,
        );
        idt[10].set_handler(
            entry::exception_handler_10 as *const () as u64,
            GATE_INTERRUPT,
        );
        idt[11].set_handler(
            entry::exception_handler_11 as *const () as u64,
            GATE_INTERRUPT,
        );
        idt[12].set_handler(
            entry::exception_handler_12 as *const () as u64,
            GATE_INTERRUPT,
        );
        idt[13].set_handler(
            entry::exception_handler_13 as *const () as u64,
            GATE_INTERRUPT,
        );
        idt[14].set_handler(
            entry::exception_handler_14 as *const () as u64,
            GATE_INTERRUPT,
        );
        // 15 is reserved
        idt[16].set_handler(
            entry::exception_handler_16 as *const () as u64,
            GATE_INTERRUPT,
        );
        idt[17].set_handler(
            entry::exception_handler_17 as *const () as u64,
            GATE_INTERRUPT,
        );
        // Machine check: its own IST stack too
        idt[18].set_handler_with_ist(
            entry::exception_handler_18 as *const () as u64,
            GATE_INTERRUPT,
            super::cpu::IST_MCE,
        );
        idt[19].set_handler(
            entry::exception_handler_19 as *const () as u64,
            GATE_INTERRUPT,
        );
        idt[20].set_handler(
            entry::exception_handler_20 as *const () as u64,
            GATE_INTERRUPT,
        );
        idt[21].set_handler(
            entry::exception_handler_21 as *const () as u64,
            GATE_INTERRUPT,
        );

        // Set up IRQ handlers (vectors 32-47, after PIC remapping)
        // Master PIC: IRQs 0-7 -> vectors 32-39
        idt[32].set_handler(entry::irq_handler_0 as *const () as u64, GATE_INTERRUPT); // Timer
        idt[33].set_handler(entry::irq_handler_1 as *const () as u64, GATE_INTERRUPT); // Keyboard
        idt[34].set_handler(entry::irq_handler_2 as *const () as u64, GATE_INTERRUPT); // Cascade
        idt[35].set_handler(entry::irq_handler_3 as *const () as u64, GATE_INTERRUPT); // COM2
        idt[36].set_handler(entry::irq_handler_4 as *const () as u64, GATE_INTERRUPT); // COM1
        idt[37].set_handler(entry::irq_handler_5 as *const () as u64, GATE_INTERRUPT); // LPT2
        idt[38].set_handler(entry::irq_handler_6 as *const () as u64, GATE_INTERRUPT); // Floppy
        idt[39].set_handler(entry::irq_handler_7 as *const () as u64, GATE_INTERRUPT); // LPT1/Spurious
        // Slave PIC: IRQs 8-15 -> vectors 40-47
        idt[40].set_handler(entry::irq_handler_8 as *const () as u64, GATE_INTERRUPT); // RTC
        idt[41].set_handler(entry::irq_handler_9 as *const () as u64, GATE_INTERRUPT); // ACPI/PCI
        idt[42].set_handler(entry::irq_handler_10 as *const () as u64, GATE_INTERRUPT); // PCI
        idt[43].set_handler(entry::irq_handler_11 as *const () as u64, GATE_INTERRUPT); // PCI
        idt[44].set_handler(entry::irq_handler_12 as *const () as u64, GATE_INTERRUPT); // PS/2 Mouse
        idt[45].set_handler(entry::irq_handler_13 as *const () as u64, GATE_INTERRUPT); // FPU
        idt[46].set_handler(entry::irq_handler_14 as *const () as u64, GATE_INTERRUPT); // Primary ATA
        idt[47].set_handler(entry::irq_handler_15 as *const () as u64, GATE_INTERRUPT); // Secondary ATA

        // LAPIC timer interrupt (vector 0x40)
        idt[LAPIC_TIMER_VECTOR as usize].set_handler(
            entry::lapic_timer_handler as *const () as u64,
            GATE_INTERRUPT,
        );

        // IPIs (mm::pgtable::tlb shootdown, smp calls, remote wakeups, irq_work)
        idt[IRQ_WORK_VECTOR as usize]
            .set_handler(entry::irq_work_ipi as *const () as u64, GATE_INTERRUPT);
        idt[CALL_FUNCTION_VECTOR as usize]
            .set_handler(entry::call_function_ipi as *const () as u64, GATE_INTERRUPT);
        idt[RESCHEDULE_VECTOR as usize]
            .set_handler(entry::reschedule_ipi as *const () as u64, GATE_INTERRUPT);

        // Every other vector gets a catch-all stub (Linux idt_setup_apic_
        // and_irq_gates: spurious_entries_start), so a stray interrupt (the
        // LAPIC spurious vector, APIC errors, a vector left programmed by
        // firmware) is reported instead of raising #NP. Not #VC/#SX
        // (29, 30): they push an error code and hk never enables them.
        for (v, gate) in idt.iter_mut().enumerate() {
            if gate.type_attr == 0 && !matches!(v, 29 | 30) {
                gate.set_handler(entry::vector_stub(v as u8), GATE_INTERRUPT);
            }
        }
    }
}

/// Load the IDT (shared by every CPU) on this CPU
pub fn load_idt() {
    assert!(IDT_READY.is_completed(), "load_idt before init_idt");
    let idt_ptr = IdtPointer {
        limit: (size_of::<[IdtEntry; IDT_ENTRIES]>() - 1) as u16,
        base: IDT_TABLE.0.get() as u64,
    };
    // SAFETY: a static table of valid gates (`build_idt`), never freed
    // or changed
    unsafe {
        ::core::arch::asm!(
            "lidt [{}]",
            in(reg) &raw const idt_ptr,
            options(nostack)
        );
    }
}

/// Verify via `sidt` that the live hardware IDT on this CPU binds #DB, NMI,
/// #DF, and #MC to their dedicated IST stacks (`IST_DB` defends CVE-2018-8897).
pub fn verify_ist_gates() -> Result<(), (&'static str, u64)> {
    let mut idtr = IdtPointer { limit: 0, base: 0 };
    // SAFETY: `sidt` writes the 10-byte `IdtPointer` into our local struct.
    unsafe {
        ::core::arch::asm!("sidt [{}]", in(reg) &raw mut idtr, options(nostack));
    }
    let expected_base = IDT_TABLE.0.get() as u64;
    let base = idtr.base;
    if base != expected_base {
        return Err(("ist_gates", 1));
    }
    // SAFETY: `IDT_TABLE` is initialized once at boot and immutable thereafter.
    let idt = unsafe { &*IDT_TABLE.0.get() };
    let checks: [(usize, u8, u64); 4] = [
        (
            1,
            super::cpu::IST_DB,
            entry::exception_handler_1 as *const () as u64,
        ),
        (
            2,
            super::cpu::IST_NMI,
            entry::exception_handler_2 as *const () as u64,
        ),
        (
            8,
            super::cpu::IST_DOUBLE_FAULT,
            entry::exception_handler_8 as *const () as u64,
        ),
        (
            18,
            super::cpu::IST_MCE,
            entry::exception_handler_18 as *const () as u64,
        ),
    ];
    for (vec, want_ist, want_handler) in checks {
        let e = idt[vec];
        let got_ist = e.ist & 0x7;
        let got_handler = u64::from(e.offset_low)
            | (u64::from(e.offset_mid) << 16)
            | (u64::from(e.offset_high) << 32);
        if got_ist != want_ist || got_handler != want_handler {
            return Err(("ist_gates", ((vec as u64) << 8) | u64::from(got_ist)));
        }
    }
    Ok(())
}

/// Enable interrupts
#[inline]
pub fn enable() {
    // SAFETY: `sti` enables maskable interrupts in ring 0; omitting `nomem`
    // acts as a compiler barrier.
    unsafe {
        ::core::arch::asm!("sti", options(nostack));
    }
}

/// Exceptions whose entry carries an error code from the CPU (in
/// orig_ax): #DF, #TS, #NP, #SS, #GP, #PF, #AC, #CP
fn has_error_code(vector: u64) -> bool {
    matches!(vector, 8 | 10..=14 | 17 | 21)
}

/// Every IDT vector lands here from `entry::idt_common` (or
/// `paranoid_common`), with the frame at `regs` (Linux idtentry
/// handlers, sysvec_*, common_interrupt)
pub extern "C" fn idt_dispatch(regs: &UserFrame, vector: u64) {
    // SAFETY: a field load
    let user = unsafe { regs.with(|r| r.cs) } & 3 == 3;
    match vector {
        // Exceptions stay on the stack they hit
        0..=31 => handle_exception(regs, vector),
        v => {
            // Single irq_enter/irq_exit for every hardware interrupt and IPI
            // (Linux irq_enter_rcu / set_irq_regs)
            let old = crate::irq::irq_enter(user);
            // From user mode the task stack is empty: interrupts run
            // there (Linux run_irq_on_irqstack_cond,
            // run_sysvec_on_irqstack_cond)
            if user {
                handle_interrupt(v);
            } else {
                crate::irq_stack::run(|| handle_interrupt(v));
            }
            crate::irq::irq_exit(old);
        }
    }
    // Back to user mode: its pending work first (Linux
    // irqentry_exit_to_user_mode); not for NMI, #DF, #MC (paranoid)
    if user && !matches!(vector, 2 | 8 | 18) {
        // SAFETY: interrupts off for the exit work's checks
        unsafe { ::core::arch::asm!("cli", options(nostack)) };
        crate::entry::exit_to_user_mode(regs);
    }
}

/// An interrupt's handlers (vectors 32-255; Linux common_interrupt,
/// sysvec_*)
fn handle_interrupt(vector: u64) {
    match vector {
        32..=47 => handle_irq(vector - 32),
        v if v == u64::from(LAPIC_TIMER_VECTOR) => handle_lapic_timer(),
        v if v == u64::from(IRQ_WORK_VECTOR) => handle_irq_work(),
        v if v == u64::from(CALL_FUNCTION_VECTOR) => handle_call_function(),
        v if v == u64::from(RESCHEDULE_VECTOR) => handle_reschedule(),
        v if v == u64::from(lapic::ERROR_APIC_VECTOR) => handle_apic_error(),
        v if v >= u64::from(super::apic::ioapic::FIRST_IOAPIC_VECTOR)
            && v < u64::from(super::irq::FIRST_DEV_VECTOR) =>
        {
            handle_ioapic_irq((v - u64::from(super::apic::ioapic::FIRST_IOAPIC_VECTOR)) as u32);
        }
        // Vectors are below 256: `as u8` keeps them
        v => match super::irq::vector_irq(v as u8) {
            Some(irq) => handle_msi(irq),
            None => handle_spurious(v as u8),
        },
    }
}

/// An I/O APIC GSI interrupt (Linux `handle_fasteoi_irq`): run handlers first
/// so level-triggered PCI INTx sources clear their interrupt line before LAPIC
/// broadcasts EOI to the I/O APIC.
fn handle_ioapic_irq(irq: u32) {
    crate::irq::handle_irq(irq);
    lapic::eoi();
}

/// An MSI line's interrupt (Linux common_interrupt, handle_edge_irq):
/// edge-triggered, so acknowledged first; one raised while the handlers
/// run comes again.
fn handle_msi(irq: u32) {
    lapic::eoi();
    crate::irq::handle_irq(irq);
}

/// si_code for a user x87 (#MF) or SIMD (#XM) floating-point exception
/// (Linux fpu__exception_code): the first unmasked pending exception
fn math_error_code(vector: u64) -> i32 {
    let err: u32 = if vector == 19 {
        let mut mxcsr: u32 = 0;
        // SAFETY: `stmxcsr` stores the MXCSR register into the aligned local
        // `mxcsr` variable (SSE is enabled in `fpu::init_cpu`).
        unsafe {
            ::core::arch::asm!("stmxcsr [{}]", in(reg) &raw mut mxcsr, options(nostack));
        }
        (mxcsr & 0x3f) & !((mxcsr >> 7) & 0x3f)
    } else {
        let (mut cwd, mut swd): (u16, u16) = (0, 0);
        // SAFETY: `fnstcw`/`fnstsw` store x87 control/status words into valid
        // local variables without raising pending exceptions.
        unsafe {
            ::core::arch::asm!(
                "fnstcw [{}]",
                "fnstsw [{}]",
                in(reg) &raw mut cwd,
                in(reg) &raw mut swd,
                options(nostack)
            );
        }
        u32::from(swd & !cwd)
    };
    if err & 0x001 != 0 {
        si_code::FPE_FLTINV
    } else if err & 0x004 != 0 {
        si_code::FPE_FLTDIV
    } else if err & 0x008 != 0 {
        si_code::FPE_FLTOVF
    } else if err & 0x012 != 0 {
        si_code::FPE_FLTUND
    } else if err & 0x020 != 0 {
        si_code::FPE_FLTRES
    } else {
        0
    }
}

/// Page-fault error code bits (Linux X86_PF_PROT, X86_PF_USER)
const PF_PROT: u64 = 1;
const PF_USER: u64 = 4;

/// The error code a user page fault at `addr` reports in sigcontext
/// (Linux sanitize_error_code, set_signal_archinfo): a kernel address is
/// always a protection fault, so the kernel's page tables do not show
fn pf_signal_error(addr: u64, error: u64) -> u64 {
    let prot = if addr >= super::paging::TASK_SIZE {
        PF_PROT
    } else {
        0
    };
    error | prot | PF_USER
}

/// Deliver a synchronous fault signal (force_sig_fault) for the user
/// context in `frame`: the task's pt_regs (an entry from user mode), so
/// a handler's frame is set up there and IRETQ enters it
fn user_fault(frame: &UserFrame, sig: Signal, code: i32, addr: u64, trap: TrapSet) {
    crate::signal::force_sig_fault(sig, code, addr, trap, frame);
}

/// Rust exception handler (interrupts off: interrupt gates); it returns
/// when execution can resume, else halts
fn handle_exception(uframe: &UserFrame, vector: u64) {
    // The error code leaves orig_ax, which says "no syscall" from now on
    // (Linux idtentry)
    // SAFETY: a field load and store
    let orig = unsafe { uframe.with(|r| core::mem::replace(&mut r.orig_rax, u64::MAX)) };
    let error_code = if has_error_code(vector) { orig } else { 0 };
    // The registers it needs, as the exception left them (handling may
    // sleep, so never a borrow of the frame itself)
    // SAFETY: field loads
    let (rip, rflags, cs, rsp) = unsafe { uframe.with(|r| (r.rip, r.rflags, r.cs, r.rsp)) };

    // Read CR2 for page faults
    let cr2: u64;
    // SAFETY: reading CR2 in ring 0 returns the faulting linear address with
    // no side effects.
    unsafe {
        ::core::arch::asm!("mov {}, cr2", out(reg) cr2, options(nomem, nostack, preserves_flags));
    }

    // Page faults: demand paging, copy-on-write, swap-in (mm/vma/fault.rs)
    if vector == 14 {
        let user = error_code & 4 != 0;
        // Kernel SMEP (instruction fetch) or SMAP (user-address access with
        // RFLAGS.AC == 0) violation must die immediately; calling
        // handle_mm_fault on a present user page would return Ok(()) and
        // cause an infinite #PF hard lockup.
        let smep_violation = !user && (error_code & 0x10 != 0);
        let smap_violation = !user
            && cr2 < super::paging::TASK_SIZE
            && super::uaccess::SMAP_ON.is_enabled()
            && (rflags & (1 << 18) == 0);
        if !smep_violation && !smap_violation {
            // CR2 is read: interrupts back on if the faulting context had
            // them (Linux do_user_addr_fault), so a fault that sleeps (the
            // mmap_lock, file I/O) does not hold them off
            if rflags & 0x200 != 0 {
                enable();
            }
            let Err(err) = handle_page_fault(error_code, cr2) else {
                return; // resolved: retry the access
            };
            // Error code bit 2: user mode access
            if user {
                // Error code bit 3: reserved bit violation
                let bus = error_code & 8 != 0 || err == VmFault::Bus;
                enable();
                if err == VmFault::Oom {
                    crate::mm::vma::fault::pagefault_out_of_memory();
                    return;
                }
                let (sig, code) = if bus {
                    (crate::signal::SIGBUS, si_code::BUS_ADRERR)
                } else {
                    (crate::signal::SIGSEGV, crate::signal::segv_code(cr2))
                };
                let trap = TrapSet::All(Trap {
                    trapno: 14,
                    error: pf_signal_error(cr2, error_code),
                    addr: cr2,
                });
                user_fault(uframe, sig, code, cr2, trap);
                return;
            }
            // Kernel-mode fault inside a user-copy routine (out of memory
            // included, Linux kernelmode_fixup_or_oops): resume at its
            // fixup, which reports the uncopied bytes (-> EFAULT)
            if let Some(fixup) = super::uaccess::uaccess_fixup(rip) {
                // SAFETY: a field store
                unsafe { uframe.with(|r| r.rip = fixup) };
                return;
            }
            // Disable interrupts again before falling through to fatal handler
            <super::X86_64Arch as crate::arch::CpuOps>::disable_interrupts();
        }
        // Kernel mode fault - fall through to fatal handler
    }

    // Kernel-mode #DB on IST_DB (Linux exc_debug_kernel): clear DR6, and
    // absorb a deferred single-step trap from `mov ss; syscall` landing at
    // `syscall_entry` (CVE-2018-8897).
    if vector == 1 && cs & 3 == 0 {
        const DR6_RESERVED: u64 = 0xffff_0ff0;
        // SAFETY: resetting DR6 in the #DB handler clears sticky status bits.
        unsafe {
            ::core::arch::asm!("mov dr6, {}", in(reg) DR6_RESERVED, options(nomem, nostack, preserves_flags));
        }
        if rip == super::entry::syscall_entry as *const () as u64 {
            // SAFETY: clearing TF in the saved frame prevents re-trapping.
            unsafe { uframe.with(|r| r.rflags &= !(1 << 8)) };
            return;
        }
    }

    // An NMI in user mode is not the task's doing: nothing to deliver
    // (hk has no NMI sources it handles; Linux exc_nmi)
    if vector == 2 {
        return;
    }

    // Any other exception raised by user code (#DE, #UD, #GP, ...) is the
    // task's fault, not the kernel's: signal it instead of halting. #DF
    // and #MC are never a task's: they halt below (paranoid, IST stack)
    if cs & 3 == 3 && !matches!(vector, 8 | 14 | 18) {
        use crate::signal::{SIGBUS, SIGFPE, SIGILL, SIGSEGV, SIGTRAP};
        // Linux arch/x86/kernel/traps.c: signal, si_code, si_addr
        let (sig, code, addr) = match vector {
            0 => (SIGFPE, si_code::FPE_INTDIV, rip), // #DE
            1 => {
                const DR6_RESERVED: u64 = 0xffff_0ff0;
                // SAFETY: clearing sticky DR6 status bits on user #DB.
                unsafe {
                    ::core::arch::asm!(
                        "mov dr6, {}",
                        in(reg) DR6_RESERVED,
                        options(nomem, nostack, preserves_flags)
                    );
                }
                (SIGTRAP, si_code::TRAP_TRACE, rip)
            } // #DB
            3 => (SIGTRAP, si_code::SI_KERNEL, 0),   // #BP (int3)
            6 => (SIGILL, si_code::ILL_ILLOPN, rip), // #UD
            11 | 12 => (SIGBUS, si_code::SI_KERNEL, 0), // #NP, #SS
            16 | 19 => {
                // #MF, #XM: code from the unmasked exception flags
                let code = math_error_code(vector);
                if code == 0 {
                    return; // spurious (Linux: no signal)
                }
                (SIGFPE, code, rip)
            }
            17 => (SIGBUS, si_code::BUS_ADRALN, 0), // #AC
            _ => (SIGSEGV, si_code::SI_KERNEL, 0),  // #GP, #TS, ...
        };
        enable();
        // Linux do_trap: CR2 stays the last page fault's
        let trap = TrapSet::Code {
            trapno: vector,
            error: error_code,
        };
        user_fault(uframe, sig, code, addr, trap);
        return;
    }

    // A kernel-mode trap on an FP restore from a user frame (a page
    // fault not resolved above, a #GP for a malformed image): resume at
    // its fixup, which returns the trap number (Linux
    // EX_TYPE_FAULT_MCE_SAFE, ex_handler_fault)
    if cs & 3 == 0
        && let Some(fixup) = super::uaccess::fprestore_fixup(rip)
    {
        // SAFETY: field stores
        unsafe {
            uframe.with(|r| {
                r.rip = fixup;
                r.rax = vector;
            })
        };
        return;
    }

    // A kernel stack overflow: a fault in the guard gap below a stack.
    // With RSP itself there the page fault could not push its frame
    // either, so it became a double fault, running on its IST stack
    // (Linux exc_double_fault, handle_stack_overflow)
    let guard = |a| crate::mm::alloc::vmstack::in_guard(a);
    if matches!(vector, 8 | 14) && (guard(cr2) || guard(rsp)) {
        let bad = if guard(rsp) { rsp } else { cr2 };
        panic!(
            "kernel stack overflow ({}): RIP={:#x} RSP={:#x} CR2={:#x} (tid {})",
            crate::irq_stack::overflowed(bad),
            rip,
            rsp,
            cr2,
            crate::task::current::current_tid()
        );
    }

    die(&uframe.get(), vector as u8, error_code, cr2)
}

/// A fatal kernel-mode exception (Linux die + "Fatal exception"
/// panic): dump the faulting context through printk, so it reaches
/// every console (VGA on machines without a serial port), then panic
fn die(frame: &PtRegs, vector: u8, error_code: u64, cr2: u64) -> ! {
    crate::printk::set_oops_in_progress();
    let name = EXCEPTION_NAMES.get(vector as usize).copied().unwrap_or("?");
    let cpu = crate::cpu::this_id();
    printkln!(
        "Oops: {} (#{}) error {:#x} CPU {} tid {}",
        name,
        vector,
        error_code,
        cpu,
        crate::task::current::current_tid()
    );
    printkln!(
        "RIP: {:#018x} CS: {:#x} RFLAGS: {:#x}",
        frame.rip,
        frame.cs,
        frame.rflags
    );
    printkln!(
        "RSP: {:#018x} SS: {:#x} CR2: {:#018x}",
        frame.rsp,
        frame.ss,
        cr2
    );
    printkln!(
        "RAX: {:#018x} RBX: {:#018x} RCX: {:#018x}",
        frame.rax,
        frame.rbx,
        frame.rcx
    );
    printkln!(
        "RDX: {:#018x} RSI: {:#018x} RDI: {:#018x}",
        frame.rdx,
        frame.rsi,
        frame.rdi
    );
    printkln!(
        "RBP: {:#018x} R08: {:#018x} R09: {:#018x}",
        frame.rbp,
        frame.r8,
        frame.r9
    );
    printkln!(
        "R10: {:#018x} R11: {:#018x} R12: {:#018x}",
        frame.r10,
        frame.r11,
        frame.r12
    );
    printkln!(
        "R13: {:#018x} R14: {:#018x} R15: {:#018x}",
        frame.r13,
        frame.r14,
        frame.r15
    );
    if vector == 14 {
        printkln!(
            "#PF: {} {} {}{}{}",
            if error_code & 1 == 0 {
                "not-present"
            } else {
                "protection"
            },
            if error_code & 2 != 0 { "write" } else { "read" },
            if error_code & 4 != 0 {
                "user"
            } else {
                "kernel"
            },
            if error_code & 8 != 0 {
                " reserved-bit"
            } else {
                ""
            },
            if error_code & 16 != 0 { " ifetch" } else { "" }
        );
    }
    oops_backtrace(frame);
    panic!("Fatal exception: {} at RIP={:#x}", name, frame.rip);
}

/// Frame-pointer backtrace of the faulting kernel stack
fn oops_backtrace(frame: &PtRegs) {
    // Only follow frame pointers on the faulting kernel stack: RBP may
    // hold a user value (no frame pointers, or a user-mode fault), and
    // dereferencing it here would fault again under SMAP
    if frame.cs & 3 == 0 {
        backtrace(frame.rsp, frame.rbp);
    }
}

/// Frames a backtrace prints at most
const BACKTRACE_DEPTH: usize = 16;

/// Print the return addresses of the frame-pointer chain from `fp`, on
/// the kernel stack `sp` is on, and from this CPU's IRQ stack on over to
/// the stack it was entered from (Linux show_trace_log_lvl with
/// get_stack_info: "<IRQ>" .. "</IRQ>"). Best effort: the kernel may
/// omit frame pointers.
pub fn backtrace(sp: u64, mut fp: u64) {
    let mut stack = stack_of(sp);
    let mut crossed = false;
    if irq_stack_next(&stack).is_some() {
        printkln!("  <IRQ>");
    }
    for depth in 0..BACKTRACE_DEPTH {
        if !frame_in(&stack, fp) {
            match irq_stack_next(&stack) {
                Some(next) if !crossed && frame_in(&next, fp) => {
                    printkln!("  </IRQ>");
                    stack = next;
                    crossed = true;
                }
                _ => break,
            }
        }
        let rec = crate::util::addr::kstack::<[u64; 2]>(fp);
        // SAFETY: a frame record within a kernel stack and aligned
        // (checked above), mapped memory; the panic path's best effort
        let [prev, ret] = unsafe { rec.read() };
        if ret == 0 {
            break;
        }
        printkln!("  #{}: {:#018x}", depth, ret);
        // Up the stack only, unless the chain leaves it
        if stack.contains(&prev) && prev <= fp {
            break;
        }
        fp = prev;
    }
}

/// `fp` can be read as a frame record: its 16 bytes lie on `stack`,
/// at an address aligned for them. RBP is a frame pointer only if the
/// code that set it kept one: any other value ends the walk (arm64's
/// unwinder refuses an unaligned one the same way).
fn frame_in(stack: &core::ops::Range<u64>, fp: u64) -> bool {
    fp != 0
        && fp.is_multiple_of(core::mem::align_of::<u64>() as u64)
        && stack.start <= fp
        && fp.saturating_add(16) <= stack.end
}

/// The kernel stack `sp` is on: a `vmstack` stack's bounds, else (a
/// boot stack) the 64 KiB above `sp`
fn stack_of(sp: u64) -> core::ops::Range<u64> {
    crate::mm::alloc::vmstack::bounds(sp).unwrap_or(sp..sp.saturating_add(0x10000))
}

/// If `stack` is this CPU's IRQ stack: the stack it was entered from,
/// by the RSP `irq_stack::call_on_stack` left in its top word
fn irq_stack_next(stack: &core::ops::Range<u64>) -> Option<core::ops::Range<u64>> {
    let top = crate::irq_stack::top();
    if top == 0 || stack.end != top {
        return None;
    }
    // SAFETY: the top word of this CPU's IRQ stack, mapped for good
    let sp = unsafe { crate::util::addr::kstack::<u64>(top - 8).read() };
    Some(stack_of(sp))
}

/// Resolve a page fault at `addr` (Linux do_user_addr_fault). Only
/// user addresses are demand-paged or copy-on-write; a kernel access to
/// one (copy_to_user etc.) is resolved like a user access, unless page
/// faults are disabled (a spinlock is held: the copy's fixup reports
/// EFAULT). Kernel-half addresses are never resolved.
fn handle_page_fault(ec: u64, addr: u64) -> Result<(), VmFault> {
    if ec & 8 != 0 {
        // Reserved-bit violation (PF_RSVD): never treat as spurious demand fault
        return Err(VmFault::Bus);
    }
    let user = ec & 4 != 0;
    if addr >= crate::arch::x86_64::paging::TASK_SIZE || (!user && pagefault_disabled()) {
        return Err(VmFault::Segv);
    }
    // A present user page is always readable: a read fault on one (or
    // a reserved-bit fault) has nothing to resolve
    let access = match ec {
        _ if ec & 0x10 != 0 => Access::Exec,
        _ if ec & 2 != 0 => Access::Write,
        _ if ec & 1 != 0 => return Err(VmFault::Segv),
        _ => Access::Read,
    };
    let mm = crate::mm::current_mm().ok_or(VmFault::Segv)?;
    crate::mm::vma::fault::handle_mm_fault(&mm, addr, access)
}

/// Self-IPI vector for deferred `irq_work` callbacks (Linux `IRQ_WORK_VECTOR`)
pub const IRQ_WORK_VECTOR: u8 = 0xfb;
/// Call-function IPI vector (Linux CALL_FUNCTION_VECTOR)
pub const CALL_FUNCTION_VECTOR: u8 = 0xfc;
/// Reschedule IPI vector (Linux RESCHEDULE_VECTOR)
pub const RESCHEDULE_VECTOR: u8 = 0xfd;

/// Self-IPI for `irq_work` (Linux `sysvec_irq_work`): EOI first so work
/// queued while this pass runs raises the vector again.
fn handle_irq_work() {
    lapic::eoi();
    crate::irq_work::run();
}

/// Call-function IPI (Linux sysvec_call_function): EOI first, so a call
/// queued while this one runs raises the vector again
fn handle_call_function() {
    lapic::eoi();
    crate::smp::call_function_interrupt();
}

/// Reschedule IPI (Linux sysvec_reschedule_ipi)
fn handle_reschedule() {
    lapic::eoi();
    crate::smp::reschedule_interrupt();
}

/// Spurious interrupts so far (Linux IRQ_COUNT_SPURIOUS)
static SPURIOUS_COUNT: AtomicU64 = AtomicU64::new(0);

/// Report the first few of a kind, then only count (printk from
/// interrupt context is slow; an interrupt storm would flood it)
fn report_irq(count: &AtomicU64) -> bool {
    count.fetch_add(1, Ordering::Relaxed) < 10
}

/// An interrupt on a vector with no handler (Linux spurious_interrupt,
/// handle_spurious_interrupt): the LAPIC's spurious vector is never
/// acknowledged (SDM vol 3); any other is acknowledged if in service
fn handle_spurious(vector: u8) {
    let cpu = crate::cpu::this_id();
    let report = report_irq(&SPURIOUS_COUNT);
    if vector == lapic::SPURIOUS_APIC_VECTOR {
        if report {
            printkln!("Spurious APIC interrupt (vector 0xFF) on CPU#{}", cpu);
        }
        return;
    }
    let acked = lapic::in_service(vector);
    if acked {
        lapic::eoi();
    }
    if report {
        printkln!(
            "Spurious interrupt (vector {:#04x}) on CPU#{}. {}",
            vector,
            cpu,
            if acked { "Acked" } else { "Not pending!" }
        );
    }
}

/// APIC errors so far (Linux IRQ_COUNT_PIC_APIC_ERROR)
static APIC_ERROR_COUNT: AtomicU64 = AtomicU64::new(0);

/// LVT Error interrupt (Linux sysvec_error_interrupt): latch the ESR,
/// acknowledge, report the error bits
fn handle_apic_error() {
    const REASONS: [&str; 8] = [
        "Send CS error",
        "Receive CS error",
        "Send accept error",
        "Receive accept error",
        "Redirectable IPI",
        "Send illegal vector",
        "Received illegal vector",
        "Illegal register address",
    ];
    let esr = lapic::read_esr();
    lapic::eoi();
    if !report_irq(&APIC_ERROR_COUNT) {
        return;
    }
    let cpu = crate::cpu::this_id();
    printk!("APIC error on CPU{}: {:02x}", cpu, esr & 0xff);
    for (i, why) in REASONS.iter().enumerate() {
        if esr & (1 << i) != 0 {
            printk!(" : {}", why);
        }
    }
    printkln!("");
}

/// LAPIC timer interrupt
fn handle_lapic_timer() {
    // Due timers (the scheduler tick updates TIMEKEEPER on CPU 0 at 100 Hz)
    crate::time::hrtimer::interrupt();

    // Send EOI to LAPIC (must be done before any potential context switch)
    lapic::eoi();
}

/// Legacy PIC interrupt `irq` (0-15)
fn handle_irq(irq: u64) {
    let irq = irq as u8;
    crate::irq::handle_irq(u32::from(irq));

    // Send End of Interrupt
    pic::send_eoi(irq);
}

#[cfg(test)]
mod tests {
    use super::frame_in;

    #[test]
    fn unaligned_frame_pointer_ends_the_walk() {
        let stack = 0x1000..0x2000;
        assert!(frame_in(&stack, 0x1000));
        assert!(frame_in(&stack, 0x1ff0));
        // Not a frame pointer: a register the code used for data
        for fp in [0x1001, 0x1004, 0x1ff7] {
            assert!(!frame_in(&stack, fp), "{fp:#x}");
        }
        assert!(!frame_in(&stack, 0));
        assert!(!frame_in(&stack, 0x1ff8));
        assert!(!frame_in(&stack, 0x2000));
    }
}
