/*
 * i386/mbr_sector.S
 *
 * 16-bit real-mode 512-byte Master Boot Record (MBR) analysis fixture for
 * testing sector signature and rule-scanner detection.
 *
 * Layout:
 *   0x000..0x002 : short jump over OEM/BPB header + NOP
 *   0x003..0x00A : 8-byte OEM identifier ("BOOTKIT ")
 *   0x03E..      : halt loop
 *   0x1FE..0x1FF : BIOS boot signature 0xAA55
 */
.intel_syntax noprefix
.code16
.text

mbr_start:
    jmp short mbr_code
    nop
    .ascii "BOOTKIT "

    .org 0x3E
mbr_code:
    cli
    hlt
    jmp short mbr_code

    .org 510
    .word 0xAA55
