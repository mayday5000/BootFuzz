#!/usr/bin/env python3
"""
afl_harness.py

Target for AFL++. Reads one input file (the @@ argument) and walks it as a
firmware image. A crash or sanitizer abort is what AFL records.

Usage (normally launched by simple_fuzzer.py --afl):
  python3 scripts/afl_harness.py input.bin
"""

from __future__ import annotations

import sys
from pathlib import Path

from ffs_fv_scanner import walk


def main() -> None:
    if len(sys.argv) != 2:
        print("usage: afl_harness.py INPUT", file=sys.stderr)
        sys.exit(2)
    data = Path(sys.argv[1]).read_bytes()
    # Walk volumes and sections. Bounds checks return empty results;
    # an unexpected exception is a crash for the fuzzer.
    walk(data, with_sections=True)


if __name__ == "__main__":
    main()
