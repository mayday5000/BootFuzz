/*
 * x86_64/vmmcall_probe.S
 *
 * Minimal AMD-V hypercall instruction sequence for rule-scanner and
 * Capstone disassembly verification.
 *
 * @verified-bytes: 0f01d9c3
 */
.intel_syntax noprefix
.text
.globl vmmcall_probe_entry

vmmcall_probe_entry:
    vmmcall             /* AMD SVM hypercall instruction (0F 01 D9) */
    ret                 /* Return to caller */
