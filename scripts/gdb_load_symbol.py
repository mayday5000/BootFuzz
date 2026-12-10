#!/usr/bin/env python3
"""
gdb_load_symbol.py

Print a GDB command that loads a symbol file at a base address.
Useful in the QEMU lab after you know the load address of a module.

This is an original helper. It does not implement GDB's Python API;
it emits the `add-symbol-file` line you paste into GDB.

Usage:
  python3 scripts/gdb_load_symbol.py BmpDecoderDxe.efi --base 0x10000000
"""

import argparse
from pathlib import Path


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Emit a GDB add-symbol-file command for a module at a known base."
    )
    parser.add_argument("symbol_file", type=Path, help="ELF / EFI with symbols")
    parser.add_argument("--base", type=lambda x: int(x, 0), required=True, help="Load address")
    args = parser.parse_args()

    if not args.symbol_file.is_file():
        parser.error(f"symbol file not found: {args.symbol_file}")

    print(f"add-symbol-file {args.symbol_file} {args.base:#x}")
    print(f"# paste the line above into GDB after `target remote`")


if __name__ == "__main__":
    main()
