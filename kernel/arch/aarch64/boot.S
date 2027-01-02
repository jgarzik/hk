/*
 * AArch64 boot entry point
 *
 * When loaded by QEMU with -kernel flag (or real firmware at EL2/EL1), we
 * receive:
 *   x0 = DTB pointer (physical address of device tree blob)
 *   PC = entry point (_start, physical)
 *
 * CPU state: EL2 or EL1, MMU off, interrupts masked. Only the boot CPU comes
 * here, whatever its MPIDR (Linux booting.rst: the others stay in the
 * firmware until PSCI CPU_ON sends them to ap_entry_point).
 *
 * The image is linked in the TTBR1 half (kernel.ld) but entered at its
 * physical address: everything up to the MMU switch is position
 * independent (adr/adrp). The early boot tables map ONLY:
 *   TTBR0: identity map of the kernel image's 2MB blocks (this code)
 *   TTBR1: the kernel image's 2MB blocks (KIMAGE_OFFSET + phys), the
 *          DTB's 2MB block(s) (PAGE_OFFSET + dtb), and the device window
 *          (IO_BASE: phys 0-1GB, Device-nGnRnE)
 * so /reserved-memory `no-map` carve-outs are never mapped before kmap::init
 * builds the exact linear map. Linux: arch/arm64/kernel/head.S.
 */

/* Block/table descriptors (valid at L1 1GB and L2 2MB):
 *   normal_x  = AF | inner shareable | AttrIdx 0 | UXN
 *   normal_nx = AF | inner shareable | AttrIdx 0 | PXN | UXN
 *   device    = AF | AttrIdx 1 | PXN | UXN */
.equ BLOCK_NORMAL_X,  0x0040000000000701
.equ BLOCK_NORMAL_NX, 0x0060000000000701
.equ BLOCK_DEVICE,    0x0060000000000405
.equ DESC_TABLE, 0x3
.equ SZ_2M, 0x200000
/* L1 index in the 0xffff8000... L0 slot (256) for the device window */
.equ L1_IO, 8
/* MAIR (Attr<n> in bits [8n+7:8n]): Attr0 normal WB (0xff), Attr1
 * device-nGnRnE (0x00), Attr2 normal non-cacheable (0x44, MT_NORMAL_NC) */
.equ MAIR_VALUE, 0x004400ff
/* TCR base (without IPS bits [34:32], filled from ID_AA64MMFR0_EL1.PARange):
 * T0SZ=T1SZ=16 (48-bit), 4KB granules, inner-shareable WB walks;
 * TBI0 (37): the top byte of a user address is the program's own */
.equ TCR_BASE, 0x20B5103510
/* Clean SCTLR_EL1 values (Linux INIT_SCTLR_EL1_MMU_{OFF,ON}):
 * RES1 bits [29:28,23:22,20,11] = 0x30D00800; clears A, WXN, EE, E0E */
.equ SCTLR_EL1_RES1, 0x30D00800
/* RES1 (incl. EOS bit 11) | M (0) | C (2) | SA (3) | SA0 (4) | I (12) | DZE (14) | UCT (15) | UCI (26) */
.equ SCTLR_EL1_ON,   0x34D0D81D

.section .text.boot
.global _start

/*
 * ARM64 Image header (64 bytes)
 * This makes QEMU use Linux boot protocol and pass DTB in x0
 */
_start:
    /* code0: Branch to real entry point (skip header) */
    b       real_start

    /* code1: Reserved */
    .word   0

    /* text_offset: Offset from start of RAM to load image (2MB alignment) */
    .quad   0x100000    /* Load at RAM + 1MB */

    /* image_size: Effective size of kernel image (including BSS) */
    .quad   __kernel_size

    /* flags: Kernel flags */
    .quad   0           /* LE kernel, 4K pages, anywhere placement */

    /* res2, res3, res4: Reserved */
    .quad   0
    .quad   0
    .quad   0

    /* magic: ARM64 magic number "ARM\x64" */
    .ascii  "ARM\x64"

    /* res5: PE header offset (0 for non-EFI) */
    .word   0

/*
 * Drop from EL2 to EL1h if entered at EL2 (real hardware, U-Boot, or
 * QEMU `-machine virt,virtualization=on`; Linux head.S init_kernel_el).
 * Clobbers x0, x1; preserves x19 (DTB / ApBootData).
 */
init_el:
    mrs     x0, CurrentEL
    and     x0, x0, #0xc
    cmp     x0, #0x8                /* EL2? */
    b.ne    .Lalready_el1

    /* EL1 uses AArch64 (HCR_EL2.RW = bit 31); disable stage-2 / EL2 traps */
    mov     x0, #(1 << 31)
    msr     hcr_el2, x0

    /* Allow EL1/EL0 physical counter and EL1 physical timer access */
    mrs     x0, cnthctl_el2
    orr     x0, x0, #3              /* EL1PCTEN | EL1PCEN */
    msr     cnthctl_el2, x0
    msr     cntvoff_el2, xzr

    /* Do not trap FP/SIMD or system accesses to EL2 */
    mov     x0, #0x33ff             /* CPTR_EL2 RES1 bits */
    msr     cptr_el2, x0
    msr     hstr_el2, xzr

    /* If GICv3 system registers exist (ID_AA64PFR0_EL1.GIC != 0), enable
     * SRE and EL1 access in ICC_SRE_EL2 so EL1 does not trap on ICC_* */
    mrs     x0, id_aa64pfr0_el1
    ubfx    x0, x0, #24, #4
    cbz     x0, .Lno_gicv3_el2
    mrs     x0, s3_4_c12_c9_5       /* ICC_SRE_EL2 */
    orr     x0, x0, #(1 << 0)       /* SRE (bit 0) */
    orr     x0, x0, #(1 << 3)       /* Enable (bit 3) */
    msr     s3_4_c12_c9_5, x0
    isb
.Lno_gicv3_el2:

    /* Clean EL1 SCTLR (MMU off, little-endian) before eret to EL1h */
    ldr     x0, =SCTLR_EL1_RES1
    msr     sctlr_el1, x0

    mov     x0, #0x3c5              /* DAIF masked | EL1h */
    msr     spsr_el2, x0
    msr     elr_el2, lr
    eret

.Lalready_el1:
    ret

real_start:
    /* Save DTB pointer FIRST - before anything else */
    mov     x19, x0

    /* Drop from EL2 to EL1 if entered at EL2 */
    bl      init_el

    /* Clear BSS (physical addresses: PC-relative) */
    adrp    x0, __bss_start
    add     x0, x0, :lo12:__bss_start
    adrp    x1, __bss_end
    add     x1, x1, :lo12:__bss_end
.Lclear_bss:
    cmp     x0, x1
    b.ge    .Lbss_done
    str     xzr, [x0], #8
    b       .Lclear_bss
.Lbss_done:

    bl      create_boot_tables
    bl      inval_bss
    adrp    x0, boot_l0
    bl      enable_mmu

    /* Continue at the linked (high) address */
    ldr     x0, =.Lhigh
    br      x0
.Lhigh:
    ldr     x0, =__stack_top
    mov     sp, x0
    mov     x0, x19
    bl      _start_rust

.Lhalt:
    wfi
    b       .Lhalt

/*
 * Fill the (zeroed) early boot tables; MMU off, so adrp yields physical
 * addresses. Maps ONLY the kernel image (2MB blocks in TTBR0 idmap and
 * TTBR1 KIMAGE), the DTB (up to two 2MB blocks in TTBR1 linear map), and
 * the 1GB Device-nGnRnE IO window -- never arbitrary RAM / no-map ranges.
 * Uses x19 (DTB PA); clobbers x0-x9.
 */
create_boot_tables:
    /* Kernel image physical range [x6, x7), rounded down to 2MB */
    adrp    x6, __kernel_start
    add     x6, x6, :lo12:__kernel_start
    and     x6, x6, #~(SZ_2M - 1)
    adrp    x7, __kernel_end
    add     x7, x7, :lo12:__kernel_end

    /* L0/L1 indices for kernel image PA */
    ubfx    x8, x6, #39, #9             /* L0 index */
    ubfx    x9, x6, #30, #9             /* L1 index */

    /* TTBR0 identity: boot_idmap_l0[L0] -> boot_idmap_l1[L1] -> boot_idmap_l2 */
    adrp    x0, boot_idmap_l0
    adrp    x1, boot_idmap_l1
    orr     x2, x1, #DESC_TABLE
    str     x2, [x0, x8, lsl #3]
    adrp    x3, boot_idmap_l2
    orr     x2, x3, #DESC_TABLE
    str     x2, [x1, x9, lsl #3]

    /* TTBR1 kernel image + device window: boot_l0[256] -> boot_k_l1 */
    adrp    x0, boot_l0
    adrp    x1, boot_k_l1
    orr     x2, x1, #DESC_TABLE
    str     x2, [x0, #256 * 8]
    adrp    x4, boot_k_l2
    orr     x2, x4, #DESC_TABLE
    str     x2, [x1, x9, lsl #3]
    ldr     x2, =BLOCK_DEVICE
    str     x2, [x1, #L1_IO * 8]

    /* Map each 2MB block covering [__kernel_start, __kernel_end) in:
     *   - boot_idmap_l2 (x3, TTBR0 identity)
     *   - boot_k_l2     (x4, TTBR1 KIMAGE_OFFSET)
     *   - boot_lin_l2   (x11, TTBR1 PAGE_OFFSET, so swapper's phys_to_virt_table
     *                    can access static POOL pages inside BSS during kmap::init) */
    adrp    x0, boot_l0
    adrp    x1, boot_lin_l1
    orr     x2, x1, #DESC_TABLE
    str     x2, [x0, x8, lsl #3]
    adrp    x11, boot_lin_l2
    orr     x2, x11, #DESC_TABLE
    str     x2, [x1, x9, lsl #3]

    mov     x10, x9                     /* save image L1 index */
    ldr     x5, =BLOCK_NORMAL_X
    ldr     x12, =BLOCK_NORMAL_NX
.Lmap_img:
    cmp     x6, x7
    b.hs    .Lmap_img_done
    ubfx    x2, x6, #21, #9             /* L2 index */
    orr     x13, x6, x5
    str     x13, [x3, x2, lsl #3]
    str     x13, [x4, x2, lsl #3]
    orr     x13, x6, x12
    str     x13, [x11, x2, lsl #3]
    add     x6, x6, #SZ_2M
    b       .Lmap_img
.Lmap_img_done:

    /* TTBR1 linear map of the DTB (x19): map two consecutive 2MB blocks
     * (4MB) starting at (x19 & ~0x1fffff) so a DTB up to 2MB crossing a
     * 2MB or 1GB boundary is readable before kmap::init. Share boot_lin_l2
     * if the DTB falls in the same 1GB slot as the kernel image. */
    cbz     x19, .Lmap_dtb_done
    and     x6, x19, #~(SZ_2M - 1)
    ubfx    x8, x6, #39, #9             /* L0 index */
    ubfx    x9, x6, #30, #9             /* L1 index */
    ubfx    x2, x6, #21, #9             /* L2 index */

    adrp    x0, boot_l0
    adrp    x1, boot_lin_l1
    orr     x3, x1, #DESC_TABLE
    str     x3, [x0, x8, lsl #3]
    cmp     x9, x10
    b.eq    .Ldtb_use_img_l2
    adrp    x4, boot_dtb_l2
    orr     x3, x4, #DESC_TABLE
    str     x3, [x1, x9, lsl #3]
    b       .Ldtb_have_l2
.Ldtb_use_img_l2:
    mov     x4, x11
.Ldtb_have_l2:

    ldr     x5, =BLOCK_NORMAL_NX
    orr     x3, x6, x5
    str     x3, [x4, x2, lsl #3]

    /* Second 2MB block for DTBs straddling a 2MB boundary */
    add     x6, x6, #SZ_2M
    orr     x3, x6, x5
    cmp     x2, #511
    b.lo    .Ldtb_same_l2
    /* Crossed a 1GB boundary: place block 0 in boot_dtb_l2_hi (or boot_lin_l2) */
    add     x9, x9, #1
    cmp     x9, #512
    b.hs    .Lmap_dtb_done
    cmp     x9, x10
    b.eq    .Ldtb_hi_img_l2
    adrp    x4, boot_dtb_l2_hi
    orr     x2, x4, #DESC_TABLE
    str     x2, [x1, x9, lsl #3]
    str     x3, [x4]
    b       .Lmap_dtb_done
.Ldtb_hi_img_l2:
    str     x3, [x11]
    b       .Lmap_dtb_done
.Ldtb_same_l2:
    add     x2, x2, #1
    str     x3, [x4, x2, lsl #3]
.Lmap_dtb_done:
    dsb     sy
    ret

/*
 * Invalidate the data cache over the BSS, the boot tables in it, to the
 * point of coherency. They were just written with the MMU off, straight
 * to memory: a line the firmware left, or one the CPU fetched on its own
 * since, would hide that once the MMU is on (Linux head.S
 * primary_entry, dcache_inval_poc). Whole pages (kernel.ld), so nothing
 * else shares a line. Clobbers x0-x3.
 */
inval_bss:
    dmb     sy
    mrs     x2, ctr_el0
    ubfx    x2, x2, #16, #4         /* DminLine: log2 of the words */
    mov     x3, #4
    lsl     x2, x3, x2
    adrp    x0, __bss_start
    add     x0, x0, :lo12:__bss_start
    adrp    x1, __bss_end
    add     x1, x1, :lo12:__bss_end
.Linval_line:
    dc      ivac, x0
    add     x0, x0, x2
    cmp     x0, x1
    b.lo    .Linval_line
    dsb     sy
    ret

/*
 * Enable the MMU: TTBR1 = x0 (physical), TTBR0 = boot identity map.
 * Called with the MMU off (BSP and APs); clobbers x1, x2.
 */
enable_mmu:
    /* Clear EL0-readable TPIDRRO_EL0 so reset/firmware values never leak */
    msr     tpidrro_el0, xzr

    /* FP/SIMD untrapped at EL0 and EL1 (Linux __cpu_setup) */
    mrs     x1, cpacr_el1
    orr     x1, x1, #(3 << 20)
    msr     cpacr_el1, x1

    ldr     x1, =MAIR_VALUE
    msr     mair_el1, x1

    /* Derive TCR_EL1.IPS from ID_AA64MMFR0_EL1.PARange (capped at 5 = 48-bit) */
    mrs     x2, id_aa64mmfr0_el1
    and     x2, x2, #0xf
    cmp     x2, #5
    b.ls    .Lips_ok
    mov     x2, #5
.Lips_ok:
    ldr     x1, =TCR_BASE
    orr     x1, x1, x2, lsl #32
    /* HA (39) where the CPU has it (ID_AA64MMFR1_EL1.HAFDBS): it marks an
     * old page accessed itself, rather than fault (Linux __cpu_setup) */
    mrs     x2, id_aa64mmfr1_el1
    tst     x2, #0xf
    b.eq    .Lno_hw_af
    orr     x1, x1, #(1 << 39)
.Lno_hw_af:
    msr     tcr_el1, x1

    msr     ttbr1_el1, x0
    adrp    x1, boot_idmap_l0
    msr     ttbr0_el1, x1
    isb
    tlbi    vmalle1
    dsb     nsh
    isb

    /* Write a known-clean SCTLR_EL1 (never preserving unknown firmware A/WXN/EE) */
    ldr     x1, =SCTLR_EL1_ON
    msr     sctlr_el1, x1
    isb
    ret

/*
 * __replace_ttbr1(ttbr1: u64, reserved: u64): switch TTBR1 tables.
 * Called through its identity-mapped (physical) address, so no TTBR1
 * translation is in use while TTBR1 goes through the empty table
 * (Linux: idmap_cpu_replace_ttbr1). Touches no memory.
 */
.global __replace_ttbr1
__replace_ttbr1:
    msr     ttbr1_el1, x1
    isb
    tlbi    vmalle1
    dsb     nsh
    isb
    msr     ttbr1_el1, x0
    isb
    tlbi    vmalle1
    dsb     nsh
    isb
    ret

/*
 * AP (Application Processor) entry point
 *
 * Called by PSCI CPU_ON (physical address) with:
 *   x0 = context_id (physical pointer to ApBootData), MMU off, EL2 or EL1
 *
 * ApBootData layout:
 *   +0x00: stack_top (u64, virtual)
 *   +0x08: ttbr1 (u64, kernel table, physical)
 *   +0x10: entry_point (u64, virtual)
 *   +0x18: mpidr (u64)
 *   +0x20: cpu_id (u32)
 */
.global ap_entry_point
.balign 4
ap_entry_point:
    mov     x19, x0
    bl      init_el
    ldr     x0, [x19, #8]
    bl      enable_mmu
    ldr     x0, =.Lap_high
    br      x0
.Lap_high:
    /* x19 is still the physical pointer: valid through the identity map */
    ldr     x1, [x19, #0]
    mov     sp, x1
    ldr     x1, [x19, #16]
    mov     x0, x19
    br      x1

.ltorg

/*
 * Boot page tables and BSP stack (zeroed with BSS)
 */
.section .bss
.balign 4096
boot_idmap_l0:
    .skip 4096
boot_idmap_l1:
    .skip 4096
boot_idmap_l2:
    .skip 4096
boot_l0:
    .skip 4096
boot_lin_l1:
    .skip 4096
boot_lin_l2:
    .skip 4096
boot_dtb_l2:
    .skip 4096
boot_dtb_l2_hi:
    .skip 4096
boot_k_l1:
    .skip 4096
boot_k_l2:
    .skip 4096

/* 64KB-aligned like every EL1 stack (vectors.S KERNEL_ENTRY: SP has
 * bit 15 clear while on a stack); .align N is 2^N on arm */
.balign 65536
__stack_bottom:
    .skip 32768                 /* 32KB stack for BSP */
.global __stack_top
__stack_top:
