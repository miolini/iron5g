OUTPUT_ARCH(riscv)
ENTRY(_start)
/* Modem VM: 16 MiB RAM at 0x8000_0000 (docs/modem-fw.md). */
MEMORY { RAM (rwx) : ORIGIN = 0x80000000, LENGTH = 16M }
SECTIONS {
  .text : { KEEP(*(.text.entry)) *(.text .text.*) } > RAM
  .rodata : ALIGN(16) { *(.rodata .rodata.*) *(.srodata .srodata.*) } > RAM
  .data : ALIGN(16) { *(.data .data.*) *(.sdata .sdata.*) } > RAM
  .bss : ALIGN(16) { __bss_start = .; *(.bss .bss.*) *(.sbss .sbss.*) *(COMMON) __bss_end = .; } > RAM
  . = ALIGN(4096);
  __stack_bottom = .;
  . = . + 0x20000;
  __stack_top = .;
  __heap_start = .;
  __heap_end = ORIGIN(RAM) + LENGTH(RAM);
  /DISCARD/ : { *(.eh_frame) *(.eh_frame_hdr) }
}
