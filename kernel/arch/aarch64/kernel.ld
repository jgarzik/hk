/*
 * Kernel linker script for AArch64
 *
 * QEMU virt loads the ELF at its physical addresses (AT) and enters at
 * the physical entry point with the MMU off; the DTB sits at the start
 * of RAM (0x40000000), so the image is loaded at 0x40100000. The image
 * is linked in the TTBR1 half at KIMAGE_OFFSET + physical; boot.S runs
 * position-independent until the MMU is on. Linux: arch/arm64/kernel/vmlinux.lds.S
 */

OUTPUT_FORMAT("elf64-littleaarch64")
OUTPUT_ARCH(aarch64)

KIMAGE_OFFSET = 0xffff800000000000;
KERNEL_PHYS = 0x40100000;

/* QEMU enters the ELF entry point as a physical address */
_start_phys = _start - KIMAGE_OFFSET;
ENTRY(_start_phys)

SECTIONS
{
    . = KERNEL_PHYS + KIMAGE_OFFSET;
    __kernel_start = .;

    /* Boot code must be first; code is read-only and executable */
    .text.boot ALIGN(4K) : AT(ADDR(.text.boot) - KIMAGE_OFFSET) {
        _text = .;
        KEEP(*(.text.boot))
    }

    .text ALIGN(4K) : AT(ADDR(.text) - KIMAGE_OFFSET) {
        *(.text .text.*)
    }
    . = ALIGN(4K);
    _etext = .;

    /* Read-only data (read-only, no-execute) */
    .rodata ALIGN(4K) : AT(ADDR(.rodata) - KIMAGE_OFFSET) {
        *(.rodata .rodata.*)
        *(.got .got.*)
    }
    /* Exported kernel symbol table for loadable .ko modules (Linux __ksymtab);
     * lives inside the read-only, non-executable image range before __end_rodata
     * and as its own ELF section so build-time DWARF CRC patching locates it. */
    .__ksymtab ALIGN(8) : AT(ADDR(.__ksymtab) - KIMAGE_OFFSET) {
        __start___ksymtab = .;
        KEEP(*(__ksymtab))
        __stop___ksymtab = .;
    }
    . = ALIGN(4K);
    __end_rodata = .;

    /* Per-CPU variables' template (Linux .data..percpu, __per_cpu_load):
     * the pristine image each CPU's area is copied from; ahead of .data,
     * whose .data.* would take it */
    .data..percpu ALIGN(4K) : AT(ADDR(.data..percpu) - KIMAGE_OFFSET) {
        __per_cpu_start = .;
        KEEP(*(.data..percpu .data..percpu.*))
        . = ALIGN(64);
        __per_cpu_end = .;
    }

    /* Read-write data (no-execute) */
    .data ALIGN(4K) : AT(ADDR(.data) - KIMAGE_OFFSET) {
        _sdata = .;
        *(.data .data.*)
    }

    /* 64KB: the BSP boot stack in it is aligned like every EL1 stack */
    .bss ALIGN(64K) : AT(ADDR(.bss) - KIMAGE_OFFSET) {
        __bss_start = .;
        *(.bss .bss.*)
        *(COMMON)
        /* The boot CPU's per-CPU area (cpu::setup_boot_area) */
        . = ALIGN(4K);
        __per_cpu_area0 = .;
        . += __per_cpu_end - __per_cpu_start;
        /* Whole pages: boot.S invalidates it from the data cache */
        . = ALIGN(4K);
        __bss_end = .;
    }

    __kernel_end = .;
    __kernel_size = __kernel_end - __kernel_start;

    /DISCARD/ : {
        *(.comment)
        *(.note*)
        *(.eh_frame*)
    }
}
