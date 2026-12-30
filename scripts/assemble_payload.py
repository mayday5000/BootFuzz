#!/usr/bin/env python3
"""
Payload assembler for BootFuzz (Keystone + GNU `as`/`objcopy` backends).

Takes structured textual Assembly (from `-i/--input` or stdin) and emits raw
machine code for the target architecture. Safely handles comments-only inputs
and cleanly reports syntax or backend errors.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from bootfuzz.arch import ARCH_SPECS  # noqa: E402
from bootfuzz.asm_loader import assemble_source  # noqa: E402

SUPPORTED_ARCHES = sorted(name for name in ARCH_SPECS if name != "sh4")


def assemble(source: str, arch: str, backend: str = "auto") -> bytes:
    """Assemble textual assembly source into machine code bytes."""
    if arch not in ARCH_SPECS:
        raise ValueError(f"unsupported arch: {arch}")
    return assemble_source(source, arch, backend=backend)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Assemble textual assembly into a binary payload (Keystone / GNU as)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Assemble a structured stub from payloads/asm/
  python3 scripts/assemble_payload.py --arch x86_64 -i payloads/asm/x86_64/rop_stub.S -o stub.bin

  # Assemble from stdin
  python3 scripts/assemble_payload.py --arch x86_64 -o payload.bin <<'ASM'
  nop
  ret
  ASM
""",
    )
    parser.add_argument("--arch", choices=SUPPORTED_ARCHES, default="x86_64",
                        help="Target architecture")
    parser.add_argument("-i", "--input", type=Path,
                        help="File containing assembly source (default: stdin)")
    parser.add_argument("-o", "--output", type=Path, default=Path("payload.bin"),
                        help="Output binary path")
    parser.add_argument("--backend", choices=["auto", "keystone", "gas"], default="auto",
                        help="Assembler backend (default: auto)")
    args = parser.parse_args()

    if args.input:
        if not args.input.is_file():
            parser.error(f"input file not found: {args.input}")
        source = args.input.read_text(encoding="utf-8")
    else:
        source = sys.stdin.read()

    if not source.strip():
        parser.error("no assembly source provided")

    try:
        data = assemble(source, args.arch, backend=args.backend)
    except (ValueError, RuntimeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        sys.exit(1)

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_bytes(data)
    print(f"[+] Assembled {len(data)} bytes for {args.arch} -> {args.output}")


if __name__ == "__main__":
    main()
