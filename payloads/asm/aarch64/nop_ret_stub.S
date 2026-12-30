/*
 * aarch64/nop_ret_stub.S
 *
 * Minimal AArch64 (ARMv8-A, little-endian) NOP + RET lab fixture.
 *
 * @verified-bytes: 1f2003d5c0035fd6
 */
.text
.globl aarch64_stub_entry

aarch64_stub_entry:
    nop                 /* Architectural no-op (0xD503201F) */
    ret                 /* Branch to link register X30 (0xD65F03C0) */
