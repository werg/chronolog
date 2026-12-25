ENTRY(_start)

PHDRS {
  rodata PT_LOAD FLAGS(4); /* PF_R */
  data   PT_LOAD FLAGS(6); /* PF_R | PF_W */
  text   PT_LOAD FLAGS(5); /* PF_R | PF_X — placed LAST so Mode B stamper appends AOT quantum RV64IM code contiguously */
}

SECTIONS {
  . = 0x78000000;

  .rodata : ALIGN(16) {
    *(.rodata.chronolog_bundle)
    *(.rodata .rodata.*)
    *(.srodata .srodata.*)
  } :rodata

  . = ALIGN(4096);
  .data : ALIGN(16) {
    *(.data .data.*)
    *(.sdata .sdata.*)
  } :data

  .bss (NOLOAD) : ALIGN(16) {
    __bss_start = .;
    *(.sbss .sbss.*)
    *(.bss .bss.*)
    *(COMMON)
    . = ALIGN(16);
    __bss_end = .;
  } :data

  . = ALIGN(4096);
  .text : ALIGN(4) {
    KEEP(*(.text.entry))
    *(.text .text.*)
  } :text

  /DISCARD/ : {
    *(.eh_frame*)
    *(.comment*)
    *(.note*)
    *(.riscv.attributes)
  }
}
