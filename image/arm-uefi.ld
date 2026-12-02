ENTRY(efi_main)
SECTIONS
{
    . = 0x50001000;
    .text : { *(.text*) *(.rodata*) }
    . = ALIGN(4096);
    .ifs : { *(.ifs) }
    . = ALIGN(4096);
    .data : { *(.data*) }
    /DISCARD/ : { *(.comment*) *(.note*) *(.eh_frame*) }
}
