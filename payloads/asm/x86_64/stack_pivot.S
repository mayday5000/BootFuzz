/*
 * x86_64/stack_pivot.S
 *
 * Minimal x86-64 stack-pointer exchange fixture for gadget/disassembly testing.
 * Fixes the v74 mismatch where the docstring described `xchg rsp, rax` while
 * raw hex bytes encoded `mov rsp, rax`.
 *
 * @verified-bytes: 4894c3
 */
.intel_syntax noprefix
.text
.globl stack_pivot_entry

stack_pivot_entry:
    xchg rsp, rax       /* Swap stack pointer with RAX */
    ret                 /* Return using the new stack frame */
