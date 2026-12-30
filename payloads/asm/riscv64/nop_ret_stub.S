/*
 * riscv64/nop_ret_stub.S
 *
 * Minimal RISC-V 64-bit (RV64I, little-endian) NOP + RET lab fixture.
 *
 * @verified-bytes: 1300000067800000
 */
.text
.globl riscv64_stub_entry

riscv64_stub_entry:
    addi x0, x0, 0      /* Canonical RV64I NOP (0x00000013) */
    jalr x0, 0(x1)      /* Canonical RET via ra/x1 (0x00008067) */
