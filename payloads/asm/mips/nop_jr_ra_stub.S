/*
 * mips/nop_jr_ra_stub.S
 *
 * Minimal MIPS32 (big-endian) return fixture with explicit branch delay slot.
 * Uses `.set noreorder` so both GNU `as` and Keystone emit exact 8-byte code
 * without inserting a duplicate automatic delay-slot NOP.
 *
 * @verified-bytes: 03e0000800000000
 */
.text
.set noreorder
.globl mips_stub_entry

mips_stub_entry:
    jr $ra              /* Jump to return address register (0x03E00008) */
    nop                 /* Architectural branch delay slot (0x00000000) */
