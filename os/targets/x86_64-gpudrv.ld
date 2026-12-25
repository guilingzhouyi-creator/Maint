/* Strict W^X lower-half x86_64 ELF64 isolated CPL3 GPU/Accel driver linker script (`\EFI\OS\GPUDRV.ELF`). */

OUTPUT_FORMAT(elf64-x86-64)
OUTPUT_ARCH(i386:x86-64)
ENTRY(_start)

GPUDRV_VMA = 0x0000008000E00000;

PHDRS
{
    rodata PT_LOAD FLAGS(4) FILEHDR PHDRS; /* PF_R        (strictly non-writable, non-executable) */
    text   PT_LOAD FLAGS(5);               /* PF_R | PF_X (strictly non-writable) */
    data   PT_LOAD FLAGS(6);               /* PF_R | PF_W (strictly non-executable) */
}

SECTIONS
{
    . = GPUDRV_VMA;
    . = GPUDRV_VMA + SIZEOF_HEADERS;

    .rodata :
    {
        *(.rodata .rodata.*)
        *(.data.rel.ro .data.rel.ro.*)
        *(.got .got.*)
    } :rodata
    . = ALIGN(4096);

    .text ALIGN(4096) :
    {
        *(.text._start)
        *(.text .text.*)
    } :text
    . = ALIGN(4096);

    .data ALIGN(4096) :
    {
        *(.data .data.*)
    } :data
    . = ALIGN(4096);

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
