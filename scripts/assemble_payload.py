#!/usr/bin/env python3
"""
Keystone-based payload assembler for BootFuzz.

Takes textual assembly and an architecture, emits a binary payload that can be
fed to generate_exploit.py, the fuzzer, or the QEMU lab.

Keystone is the assembler counterpart to Capstone. Use it when you have a
short shellcode-style sequence or a hand-written stub and need the machine
code for a specific architecture.
"""

import argparse
import sys
from pathlib import Path

try:
    from keystone import (
        Ks,
        KS_ARCH_X86, KS_MODE_64, KS_MODE_32,
        KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN,
        KS_ARCH_ARM, KS_MODE_ARM, KS_MODE_THUMB,
        KS_ARCH_MIPS, KS_MODE_MIPS32, KS_MODE_MIPS64, KS_MODE_BIG_ENDIAN,
        KS_ARCH_PPC, KS_MODE_PPC32, KS_MODE_PPC64,
        KS_ARCH_SPARC,
    )
    try:
        from keystone import KS_ARCH_RISCV, KS_MODE_RISCV64, KS_MODE_RISCV32
        _HAS_RISCV = True
    except ImportError:
        _HAS_RISCV = False
except ImportError:
    print("error: keystone-engine is required. Install with: pip install keystone-engine", file=sys.stderr)
    sys.exit(1)


ARCH_MAP = {
    "x86_64": (KS_ARCH_X86, KS_MODE_64),
    "i386": (KS_ARCH_X86, KS_MODE_32),
    "aarch64": (KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN),
    "arm": (KS_ARCH_ARM, KS_MODE_ARM | KS_MODE_LITTLE_ENDIAN),
    "thumb": (KS_ARCH_ARM, KS_MODE_THUMB | KS_MODE_LITTLE_ENDIAN),
    "mips": (KS_ARCH_MIPS, KS_MODE_MIPS32 | KS_MODE_BIG_ENDIAN),
    "mipsel": (KS_ARCH_MIPS, KS_MODE_MIPS32 | KS_MODE_LITTLE_ENDIAN),
    "mips64": (KS_ARCH_MIPS, KS_MODE_MIPS64 | KS_MODE_BIG_ENDIAN),
    "mips64el": (KS_ARCH_MIPS, KS_MODE_MIPS64 | KS_MODE_LITTLE_ENDIAN),
    "ppc": (KS_ARCH_PPC, KS_MODE_PPC32 | KS_MODE_BIG_ENDIAN),
    "ppc64": (KS_ARCH_PPC, KS_MODE_PPC64 | KS_MODE_BIG_ENDIAN),
    "sparc": (KS_ARCH_SPARC, KS_MODE_BIG_ENDIAN),
}
if _HAS_RISCV:
    ARCH_MAP["riscv64"] = (KS_ARCH_RISCV, KS_MODE_RISCV64 | KS_MODE_LITTLE_ENDIAN)
    ARCH_MAP["riscv32"] = (KS_ARCH_RISCV, KS_MODE_RISCV32 | KS_MODE_LITTLE_ENDIAN)


def assemble(source: str, arch: str) -> bytes:
    if arch not in ARCH_MAP:
        raise ValueError(f"unsupported arch: {arch}")
    ks_arch, ks_mode = ARCH_MAP[arch]
    ks = Ks(ks_arch, ks_mode)
    encoding, _count = ks.asm(source)
    return bytes(encoding)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Assemble textual assembly into a binary payload with Keystone",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # ARM64 stub
  python3 scripts/assemble_payload.py --arch aarch64 -o payload.bin <<'ASM'
  mov x0, #1
  mov x1, #2
  add x2, x0, x1
  ret
  ASM

  # x86_64 NOP sled + ret
  python3 scripts/assemble_payload.py --arch x86_64 --input stub.s -o payload.bin

  # RISC-V
  python3 scripts/assemble_payload.py --arch riscv64 --input stub.s -o payload.bin
"""
    )
    parser.add_argument("--arch", choices=sorted(ARCH_MAP.keys()), default="x86_64", help="Target architecture")
    parser.add_argument("--input", type=Path, help="File containing assembly (default: stdin)")
    parser.add_argument("-o", "--output", type=Path, default=Path("payload.bin"), help="Output binary")
    args = parser.parse_args()

    if args.input:
        source = args.input.read_text()
    else:
        source = sys.stdin.read()

    if not source.strip():
        parser.error("no assembly source provided")

    data = assemble(source, args.arch)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_bytes(data)
    print(f"[+] Assembled {len(data)} bytes for {args.arch} -> {args.output}")


if __name__ == "__main__":
    main()
