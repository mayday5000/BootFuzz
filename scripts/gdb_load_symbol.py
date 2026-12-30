#!/usr/bin/env python3
"""
gdb_load_symbol.py

Print a properly quoted GDB `add-symbol-file` command for a module at a known
base address. For PE/COFF UEFI images, also computes the `.text` section RVA
so symbols align cleanly with the in-memory image.
"""

from __future__ import annotations

import argparse
import struct
import sys
from pathlib import Path
from typing import Optional

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from bootfuzz.byte_reader import ByteReader  # noqa: E402
from bootfuzz.constants import (  # noqa: E402
    COFF_HEADER_LEN,
    DOS_HEADER_MIN_LEN,
    DOS_LFANEW_OFFSET,
    MZ_MAGIC,
    PE_SIGNATURE,
)

SECTION_HDR_LEN = 40


def _find_pe_text_rva(path: Path) -> Optional[int]:
    """Return VirtualAddress of `.text` in a PE/COFF image, or None."""
    try:
        with ByteReader.open_file(path) as reader:
            if len(reader) < DOS_HEADER_MIN_LEN or reader.slice(0, 2) != MZ_MAGIC:
                return None
            pe_off = reader.u32_le_at(DOS_LFANEW_OFFSET)
            if pe_off + COFF_HEADER_LEN > len(reader) or reader.slice(pe_off, 4) != PE_SIGNATURE:
                return None
            num_sections = reader.u16_le_at(pe_off + 6)
            opt_size = reader.u16_le_at(pe_off + 20)
            sec_off = pe_off + COFF_HEADER_LEN + opt_size
            for i in range(min(num_sections, 64)):
                off = sec_off + i * SECTION_HDR_LEN
                if off + SECTION_HDR_LEN > len(reader):
                    break
                name = reader.slice(off, 8).rstrip(b"\x00")
                if name == b".text":
                    return reader.u32_le_at(off + 12)
    except (OSError, ValueError, struct.error):
        return None
    return None


def _gdb_quote(path: Path) -> str:
    raw = str(path)
    if any(c.isspace() or c in ('"', "'") for c in raw):
        escaped = raw.replace("\\", "\\\\").replace('"', '\\"')
        return f'"{escaped}"'
    return raw


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Emit a GDB add-symbol-file command for a module at a known base."
    )
    parser.add_argument("symbol_file", type=Path, help="ELF / EFI with symbols")
    parser.add_argument("--base", type=lambda x: int(x, 0), required=True, help="Load address")
    args = parser.parse_args()

    if not args.symbol_file.is_file():
        parser.error(f"symbol file not found: {args.symbol_file}")
    if args.base < 0:
        parser.error("--base must be >= 0")

    quoted = _gdb_quote(args.symbol_file)
    text_rva = _find_pe_text_rva(args.symbol_file)
    load_addr = args.base + text_rva if text_rva is not None else args.base

    print(f"add-symbol-file {quoted} {load_addr:#x}")
    if text_rva is not None:
        print(f"# PE .text RVA {text_rva:#x} added to image base {args.base:#x}")
    print("# paste the line above into GDB after `target remote`")


if __name__ == "__main__":
    main()
