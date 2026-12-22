/* Strict W^X higher-half x86_64 ELF64 kernel linker script (4 KiB page-separated PHDRs). */

OUTPUT_FORMAT(elf64-x86-64)
OUTPUT_ARCH(i386:x86-64)
ENTRY(_start)

KERNEL_VMA = 0xFFFFFFFF80000000;

PHDRS
{
    rodata PT_LOAD FLAGS(4) FILEHDR PHDRS; /* PF_R        (strictly non-writable, non-executable) */
    text   PT_LOAD FLAGS(5);               /* PF_R | PF_X (strictly non-writable) */
    data   PT_LOAD FLAGS(6);               /* PF_R | PF_W (strictly non-executable) */
}

SECTIONS
{
    . = KERNEL_VMA;
    __kernel_start = .;
    __rodata_start = .;
    . = KERNEL_VMA + SIZEOF_HEADERS;

    .rodata : AT(ADDR(.rodata) - KERNEL_VMA)
    {
        *(.rodata .rodata.*)
        *(.data.rel.ro .data.rel.ro.*)
        *(.got .got.*)
    } :rodata
    . = ALIGN(4096);
    __rodata_end = .;

    .text ALIGN(4096) : AT(ADDR(.text) - KERNEL_VMA)
    {
        __text_start = .;
        *(.text._start)
        *(.text .text.*)
    } :text
    . = ALIGN(4096);
    __text_end = .;

    __data_start = .;
    .data ALIGN(4096) : AT(ADDR(.data) - KERNEL_VMA)
    {
        *(.data .data.*)
    } :data
    __data_end = .;

    .bss ALIGN(4096) : AT(ADDR(.bss) - KERNEL_VMA)
    {
        __bss_start = .;
        *(.bss .bss.*)
        *(COMMON)
        . = ALIGN(4096);
        __bss_end = .;
    } :data

    __kernel_end = .;

    /DISCARD/ :
    {
        *(.eh_frame*)
        *(.note*)
        *(.comment*)
    }
}
