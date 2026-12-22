/* Strict W^X lower-half x86_64 ELF64 isolated CPL3 input driver linker script (`\EFI\OS\INPUTDRV.ELF`). */

OUTPUT_FORMAT(elf64-x86-64)
OUTPUT_ARCH(i386:x86-64)
ENTRY(_start)

INPUTDRV_VMA = 0x0000008000C00000;

PHDRS
{
    text   PT_LOAD FLAGS(5); /* PF_R | PF_X (strictly non-writable) */
    rodata PT_LOAD FLAGS(4); /* PF_R        (strictly non-writable, non-executable) */
    data   PT_LOAD FLAGS(6); /* PF_R | PF_W (strictly non-executable) */
}

SECTIONS
{
    . = INPUTDRV_VMA;

    .text ALIGN(4096) :
    {
        *(.text._start)
        *(.text .text.*)
        . = ALIGN(4096);
    } :text

    .rodata ALIGN(4096) :
    {
        *(.rodata .rodata.*)
        *(.data.rel.ro .data.rel.ro.*)
        *(.got .got.*)
        . = ALIGN(4096);
    } :rodata

    .data ALIGN(4096) :
    {
        *(.data .data.*)
        . = ALIGN(4096);
    } :data

    .bss ALIGN(4096) :
    {
        *(.bss .bss.*)
        *(COMMON)
        . = ALIGN(4096);
    } :data

    /DISCARD/ :
    {
        *(.eh_frame*)
        *(.note*)
        *(.comment*)
    }
}
