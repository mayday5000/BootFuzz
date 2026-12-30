/*
 * x86_64/rop_stub.S
 *
 * Minimal x86-64 frame-epilogue disassembly/analysis fixture.
 * Replaces the former hardcoded hex string in generate_payload.py.
 *
 * @verified-bytes: 4889e55dc3
 */
.intel_syntax noprefix
.text
.globl rop_stub_entry

rop_stub_entry:
    mov rbp, rsp        /* Save current stack pointer into frame pointer */
    pop rbp             /* Restore frame pointer from stack */
    ret                 /* Return to caller / next frame address */
