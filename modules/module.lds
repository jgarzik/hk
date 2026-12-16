/* Relocatable linker script for hk .ko modules (mirrors Linux scripts/module.lds.S).
 * Merges per-function/per-data sections into clean .text/.rodata/.data/.bss
 * while preserving .modinfo, __ksymtab, __versions, and .gnu.linkonce.this_module. */

SECTIONS {
    .text 0 : { *(.text .text.*) }
    .rodata 0 : { *(.rodata .rodata.*) }
    .data 0 : { *(.data .data.*) }
    .bss 0 : { *(.bss .bss.* COMMON) }
    .modinfo 0 : { KEEP(*(.modinfo)) }
    __ksymtab 0 : { KEEP(*(__ksymtab)) }
    __ksymtab_strings 0 : { KEEP(*(__ksymtab_strings)) }
    __versions 0 : { KEEP(*(__versions)) }
    __versions_ext_crc 0 : { KEEP(*(__versions_ext_crc)) }
    __versions_ext_name 0 : { KEEP(*(__versions_ext_name)) }
    .gnu.linkonce.this_module 0 : { KEEP(*(.gnu.linkonce.this_module)) }
    /DISCARD/ : {
        *(.comment)
        *(.note*)
        *(.eh_frame*)
        *(.llvmbc*)
        *(.llvmcmd*)
    }
}
