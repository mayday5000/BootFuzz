#!/usr/bin/env python3
"""
afl_harness.py

Python fallback target for AFL++. Reads one input file (the @@ argument) and
walks it as a UEFI Firmware Volume image.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

_SCRIPTS_DIR = Path(__file__).resolve().parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from ffs_fv_scanner import walk  # noqa: E402


def main() -> None:
    parser = argparse.ArgumentParser(
        description="AFL++ Python fallback harness: walk a firmware image's FV/FFS/section tree."
    )
    parser.add_argument("input", type=Path, help="Input firmware blob (AFL @@ path)")
    args = parser.parse_args()

    if not args.input.is_file():
        parser.error(f"input not found: {args.input}")

    data = args.input.read_bytes()
    walk(data, with_sections=True, keep_payloads=False)


if __name__ == "__main__":
    main()
