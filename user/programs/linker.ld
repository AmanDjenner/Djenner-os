/* Programele utilizator: încărcate la 4 MiB, secțiuni aliniate la pagină (W^X). */
ENTRY(_start)
SECTIONS
{
    . = 0x400000;
    .text   : ALIGN(4096) { *(.text .text.*) }
    .rodata : ALIGN(4096) { *(.rodata .rodata.*) }
    .data   : ALIGN(4096) { *(.data .data.*) }
    .bss    : ALIGN(4096) { *(.bss .bss.*) *(COMMON) }
    /DISCARD/ : { *(.eh_frame*) *(.note*) *(.comment*) }
}
