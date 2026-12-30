# BootFuzz Structured Assembly Fixtures (`payloads/asm/`)
#
# Instead of embedding raw machine-code byte arrays inside Python/C code,
# BootFuzz stores architecture-specific lab fixtures as commented Assembly
# source files and assembles them on demand using `scripts/assemble_payload.py`
# (Keystone or GNU `as` + `objcopy`).
#
# Directory structure:
#   x86_64/rop_stub.S         - Standard frame epilogue (`mov rbp, rsp; pop rbp; ret`)
#   x86_64/stack_pivot.S      - Stack pointer exchange fixture (`xchg rsp, rax; ret`)
#   x86_64/vmmcall_probe.S    - Hypervisor instruction probe (`vmmcall; ret`)
#   i386/mbr_sector.S         - 16-bit real-mode 512-byte boot-sector test fixture
#   i386/option_rom_stub.S    - PCI Option ROM 16-bit header + far return fixture
#   aarch64/nop_ret_stub.S    - ARM64 `nop; ret` fixture
#   riscv64/nop_ret_stub.S    - RISC-V 64-bit `nop; ret` fixture
#   mips/nop_jr_ra_stub.S     - MIPS32 `jr $ra; nop` (branch delay slot) fixture
#
# Assemble any file with:
#   python3 scripts/assemble_payload.py --arch x86_64 -i payloads/asm/x86_64/rop_stub.S -o stub.bin
