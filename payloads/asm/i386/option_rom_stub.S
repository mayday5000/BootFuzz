/*
 * i386/option_rom_stub.S
 *
 * Minimal PCI Option ROM header + entry stub for rule-scanner and
 * boundary-parsing tests (no raw hardcoded byte arrays in Python).
 *
 * Layout:
 *   0x00..0x01 : Option ROM signature 0xAA55
 *   0x02       : Declared size in 512-byte blocks (oversized marker 0xFF)
 *   0x03..0x0B : ASCII marker ("OPTIONROM")
 *   0x0C..     : NOP slide followed by far return (retf)
 */
.intel_syntax noprefix
.code16
.text

option_rom_start:
    .word 0xAA55        /* Legacy Option ROM signature (55 AA on disk) */
    .byte 0xFF          /* Oversized 512-byte block count marker */
    .byte 0xFF          /* Reserved/padding marker */
    .ascii "OPTIONROM"
    .rept 16
        nop
    .endr
    retf                /* Far return back to BIOS POST */
