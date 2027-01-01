/*
 * AArch64 Exception Vector Table
 *
 * The vector table must be 2KB (0x800) aligned.
 * Each entry is 128 bytes (0x80), with 16 entries total.
 *
 * Layout:
 *   +0x000: EL1t Synchronous (EL1, SP_EL0)
 *   +0x080: EL1t IRQ
 *   +0x100: EL1t FIQ
 *   +0x180: EL1t SError
 *   +0x200: EL1h Synchronous (EL1, SP_EL1) - kernel exceptions
 *   +0x280: EL1h IRQ - kernel IRQ
 *   +0x300: EL1h FIQ
 *   +0x380: EL1h SError
 *   +0x400: EL0 64-bit Synchronous - syscalls
 *   +0x480: EL0 64-bit IRQ
 *   +0x500: EL0 64-bit FIQ
 *   +0x580: EL0 64-bit SError
 *   +0x600: EL0 32-bit Synchronous (unused)
 *   +0x680: EL0 32-bit IRQ (unused)
 *   +0x700: EL0 32-bit FIQ (unused)
 *   +0x780: EL0 32-bit SError (unused)
 */

.section .text.vectors
.balign 0x800

/*
 * Entry from EL1: allocate the trap frame and check that SP is still on
 * the kernel stack (Linux kernel_ventry with VMAP_STACK). Every EL1
 * stack is at most 32KB at a 64KB-aligned base (mm::vmstack slots, the
 * BSP boot stack), so SP has bit 15 clear while on it; an overflow into
 * the guard gap below sets it. Without a free register, x0 is kept as
 * SP+x0-SP (Linux's trick); on overflow the handler gets the bad SP.
 */
.macro KERNEL_ENTRY handler
    sub     sp, sp, #TRAP_FRAME_SIZE
    add     sp, sp, x0              // sp' = sp + x0
    sub     x0, sp, x0              // x0' = sp' - x0 = sp
    tbnz    x0, #15, el1_stack_overflow
    sub     x0, sp, x0              // x0'' = sp' - x0' = x0
    sub     sp, sp, x0              // sp'' = sp' - x0 = sp
    b       \handler
.endm

.global exception_vectors
exception_vectors:

// EL1t: Exception from EL1 while using SP_EL0 (unexpected; panic with regs)
.balign 0x80
el1t_sync:
    b       el1t_sync_handler

.balign 0x80
el1t_irq:
    b       el1t_irq_handler

.balign 0x80
el1t_fiq:
    b       el1t_fiq_handler

.balign 0x80
el1t_serror:
    b       el1t_serror_handler

// EL1h: Exception from EL1 while using SP_EL1 (normal kernel exceptions)
.balign 0x80
el1h_sync:
    KERNEL_ENTRY el1_sync_handler

.balign 0x80
el1h_irq:
    KERNEL_ENTRY el1_irq_handler

.balign 0x80
el1h_fiq:
    KERNEL_ENTRY el1h_fiq_handler

.balign 0x80
el1h_serror:
    KERNEL_ENTRY el1h_serror_handler

// EL0 64-bit: Exception from user mode (syscalls, IRQs)
.balign 0x80
el0_64_sync:
    b       el0_sync_handler

.balign 0x80
el0_64_irq:
    b       el0_irq_handler

.balign 0x80
el0_64_fiq:
    b       el0_64_fiq_handler

.balign 0x80
el0_64_serror:
    b       el0_64_serror_handler

// EL0 32-bit: Not supported - panic with full diagnostics
.balign 0x80
el0_32_sync:
    b       el0_32_handler

.balign 0x80
el0_32_irq:
    b       el0_32_handler

.balign 0x80
el0_32_fiq:
    b       el0_32_handler

.balign 0x80
el0_32_serror:
    b       el0_32_handler


// Exception Handlers

/*
 * Size of an Aarch64TrapFrame: x0-x30, sp, elr, spsr (0x110 bytes), then
 * orig_x0 and syscallno (0x110, 0x118: written by the Rust handlers).
 *
 * The kernel is built general-regs-only and never touches the FP/SIMD
 * registers, so no exception saves them (Linux kernel_entry): the user's
 * stay live in the registers until a switch or a reader of the task's FP
 * state saves them (fpsimd.rs), and are reloaded on the way out if they
 * were (exit_to_user_mode).
 */
.set TRAP_FRAME_SIZE, 0x120

/*
 * Macro to save all general-purpose registers to the stack.
 * Creates an Aarch64TrapFrame on the stack.
 *
 * Stack layout (grows down):
 *   sp+0x118: syscallno
 *   sp+0x110: orig_x0
 *   sp+0x108: spsr
 *   sp+0x100: elr
 *   sp+0x0F8: sp (saved SP)
 *   sp+0x0F0: x30
 *   sp+0x0E8: x29
 *   ...
 *   sp+0x008: x1
 *   sp+0x000: x0
 *
 * Parameter: use_sp_el0 - if 1, save SP_EL0 (user stack), else save SP_EL1 (kernel stack)
 */
.macro SAVE_CONTEXT use_sp_el0=0
    // Allocate space for the trap frame (KERNEL_ENTRY did for EL1)
.if \use_sp_el0
    sub     sp, sp, #TRAP_FRAME_SIZE
.endif

    // Save x0-x29 (30 registers)
    stp     x0, x1, [sp, #0x00]
    stp     x2, x3, [sp, #0x10]
    stp     x4, x5, [sp, #0x20]
    stp     x6, x7, [sp, #0x30]
    stp     x8, x9, [sp, #0x40]
    stp     x10, x11, [sp, #0x50]
    stp     x12, x13, [sp, #0x60]
    stp     x14, x15, [sp, #0x70]
    stp     x16, x17, [sp, #0x80]
    stp     x18, x19, [sp, #0x90]
    stp     x20, x21, [sp, #0xa0]
    stp     x22, x23, [sp, #0xb0]
    stp     x24, x25, [sp, #0xc0]
    stp     x26, x27, [sp, #0xd0]
    stp     x28, x29, [sp, #0xe0]

    // Save x30 (LR)
    str     x30, [sp, #0xf0]

    // Save SP - either SP_EL0 (user) or SP_EL1 (kernel) depending on exception source
.if \use_sp_el0
    mrs     x0, sp_el0
.else
    add     x0, sp, #TRAP_FRAME_SIZE
.endif
    str     x0, [sp, #0xf8]

    // Save ELR_EL1 (return address)
    mrs     x0, elr_el1
    str     x0, [sp, #0x100]

    // Save SPSR_EL1 (saved program status)
    mrs     x0, spsr_el1
    str     x0, [sp, #0x108]
.endm

/*
 * Macro to restore all general-purpose registers from the stack.
 *
 * Parameter: use_sp_el0 - if 1, restore SP_EL0 from trap frame (for return to user mode)
 */
.macro RESTORE_CONTEXT use_sp_el0=0
    // Restore SPSR_EL1
    ldr     x0, [sp, #0x108]
    msr     spsr_el1, x0

    // Restore ELR_EL1
    ldr     x0, [sp, #0x100]
    msr     elr_el1, x0

    // Restore SP_EL0 from trap frame if returning to user mode
.if \use_sp_el0
    ldr     x0, [sp, #0xf8]
    msr     sp_el0, x0
.endif

    // Restore x30
    ldr     x30, [sp, #0xf0]

    // Restore x0-x29
    ldp     x28, x29, [sp, #0xe0]
    ldp     x26, x27, [sp, #0xd0]
    ldp     x24, x25, [sp, #0xc0]
    ldp     x22, x23, [sp, #0xb0]
    ldp     x20, x21, [sp, #0xa0]
    ldp     x18, x19, [sp, #0x90]
    ldp     x16, x17, [sp, #0x80]
    ldp     x14, x15, [sp, #0x70]
    ldp     x12, x13, [sp, #0x60]
    ldp     x10, x11, [sp, #0x50]
    ldp     x8, x9, [sp, #0x40]
    ldp     x6, x7, [sp, #0x30]
    ldp     x4, x5, [sp, #0x20]
    ldp     x2, x3, [sp, #0x10]
    ldp     x0, x1, [sp, #0x00]

    // Deallocate frame
    add     sp, sp, #TRAP_FRAME_SIZE
.endm


/*
 * EL1 Synchronous exception handler (kernel mode)
 * Called for data aborts, instruction aborts, etc. while in kernel.
 */
el1_sync_handler:
    SAVE_CONTEXT

    // x0 = pointer to trap frame
    mov     x0, sp
    // x1 = ESR_EL1 (exception syndrome)
    mrs     x1, esr_el1

    // Call Rust handler: handle_el1_sync(frame: *mut TrapFrame, esr: u64)
    bl      handle_el1_sync
    // The handler may have unmasked IRQs (a fault): mask all DAIF before
    // restoring ELR_EL1/SPSR_EL1 (matching ret_to_user)
    msr     daifset, #0xf

    RESTORE_CONTEXT
    eret

/*
 * EL1 IRQ handler (kernel mode)
 */
el1_irq_handler:
    SAVE_CONTEXT

    // x0 = pointer to trap frame
    mov     x0, sp

    // Call Rust handler: handle_el1_irq(frame: *mut TrapFrame)
    bl      handle_el1_irq

    RESTORE_CONTEXT
    eret

/*
 * EL0 Synchronous exception handler (user mode - syscalls)
 */
el0_sync_handler:
    SAVE_CONTEXT 1      // use_sp_el0=1: save user stack pointer

    // Memory barrier to ensure all user memory accesses are visible
    // This is critical for correct user memory access during syscalls
    // DSB ISH: ensure all prior memory accesses complete
    // ISB: ensure pipeline is flushed and subsequent instructions see
    //      the effects of any page table updates
    dsb     ish
    isb

    // x0 = pointer to trap frame
    mov     x0, sp
    // x1 = ESR_EL1 (exception syndrome)
    mrs     x1, esr_el1

    // Call Rust handler: handle_el0_sync(frame: *mut TrapFrame, esr: u64)
    // (syscalls and faults run with IRQs unmasked)
    bl      handle_el0_sync
    b       ret_to_user

/*
 * EL0 IRQ handler (user mode)
 */
el0_irq_handler:
    SAVE_CONTEXT 1      // use_sp_el0=1: save user stack pointer

    // x0 = pointer to trap frame
    mov     x0, sp

    // Call Rust handler: handle_el0_irq(frame: *mut TrapFrame)
    bl      handle_el0_irq
    b       ret_to_user

/*
 * Return to EL0 through the trap frame at sp, the task's pt_regs at the
 * top of its kernel stack (Linux ret_to_user): every exception from EL0,
 * a fork child's first return and a new program image (jump_to_user)
 * leave here. All of DAIF is masked before ELR/SPSR_EL1 are restored
 * (an exception taken in between would overwrite them); ERET restores
 * DAIF from SPSR.
 */
.global ret_to_user
ret_to_user:
    msr     daifset, #0xf

    // Memory barrier before returning to user mode to ensure all
    // kernel memory updates are visible.
    // This is critical for ARM memory ordering correctness.
    dsb     ish

    // TLB invalidate for address 0 to act as a stronger barrier.
    // Linux does this for ARM64_WORKAROUND_SPECULATIVE_UNPRIV_LOAD.
    // This ensures any speculative loads from user space see correct data.
    tlbi    vale1, xzr
    dsb     nsh
    isb

    RESTORE_CONTEXT 1   // use_sp_el0=1: restore user stack pointer
    eret

/*
 * Kernel stack overflow (KERNEL_ENTRY): x0 holds the SP that left the
 * stack. Continue on this CPU's overflow stack (per-CPU data offset 8,
 * percpu::ArchPerCpu::overflow_stack) and panic; with no per-CPU data or
 * overflow stack yet, hang. TPIDRRO_EL0 is scratch (the system dies).
 */
el1_stack_overflow:
    msr     tpidrro_el0, x0
    mrs     x0, tpidr_el1
    cbz     x0, unhandled_exception
    ldr     x0, [x0, #8]
    cbz     x0, unhandled_exception
    mov     sp, x0
    mrs     x0, tpidrro_el0
    mrs     x1, elr_el1
    mrs     x2, far_el1
    bl      handle_stack_overflow
    b       unhandled_exception

/*
 * Unhandled EL1t / FIQ / SError / EL0-32 exception handlers: save trap
 * frame and invoke Rust `handle_unhandled_exception(frame, esr, kind)`
 * so hardware SErrors and unexpected vectors panic with full ESR/ELR/FAR
 * diagnostics instead of hanging silently (Linux do_serror / __panic_unhandled).
 */
.macro EL1T_UNHANDLED kind
    // SP is SP_EL0 (potentially invalid); switch to this CPU's overflow stack
    // if available, else fall back to __stack_top before saving the frame.
    msr     tpidrro_el0, x0
    mrs     x0, tpidr_el1
    cbz     x0, 1f
    ldr     x0, [x0, #8]
    cbnz    x0, 2f
1:  ldr     x0, =__stack_top
2:  mov     sp, x0
    mrs     x0, tpidrro_el0
    sub     sp, sp, #TRAP_FRAME_SIZE
    SAVE_CONTEXT
    mov     x0, sp
    mrs     x1, esr_el1
    mov     x2, #\kind
    bl      handle_unhandled_exception
    b       unhandled_exception
.endm

el1t_sync_handler:
    EL1T_UNHANDLED 0
el1t_irq_handler:
    EL1T_UNHANDLED 1
el1t_fiq_handler:
    EL1T_UNHANDLED 2
el1t_serror_handler:
    EL1T_UNHANDLED 3

el1h_fiq_handler:
    SAVE_CONTEXT
    mov     x0, sp
    mrs     x1, esr_el1
    mov     x2, #4
    bl      handle_unhandled_exception
    b       unhandled_exception

el1h_serror_handler:
    SAVE_CONTEXT
    mov     x0, sp
    mrs     x1, esr_el1
    mov     x2, #5
    bl      handle_unhandled_exception
    b       unhandled_exception

el0_64_fiq_handler:
    SAVE_CONTEXT 1
    mov     x0, sp
    mrs     x1, esr_el1
    mov     x2, #6
    bl      handle_unhandled_exception
    b       unhandled_exception

el0_64_serror_handler:
    SAVE_CONTEXT 1
    mov     x0, sp
    mrs     x1, esr_el1
    mov     x2, #7
    bl      handle_unhandled_exception
    b       unhandled_exception

el0_32_handler:
    SAVE_CONTEXT 1
    mov     x0, sp
    mrs     x1, esr_el1
    mov     x2, #8
    bl      handle_unhandled_exception
    b       unhandled_exception

/*
 * Unhandled exception fallback - mask DAIF and halt
 */
unhandled_exception:
    msr     daifset, #0xf
    wfi
    b       unhandled_exception
