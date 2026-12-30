#!/usr/bin/env python3
"""
ByteReader – bounds-checked sequential and random-access reader for BootFuzz.

Re-exports `bootfuzz.byte_reader.ByteReader` and provides a hex-dump CLI.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from bootfuzz.byte_reader import ByteReader  # noqa: E402

__all__ = ["ByteReader"]


def main() -> None:
    parser = argparse.ArgumentParser(description="ByteReader smoke test / hex dump helper")
    parser.add_argument("input", type=Path)
    parser.add_argument("--offset", type=lambda x: int(x, 0), default=0)
    parser.add_argument("--length", type=int, default=16)
    args = parser.parse_args()

    if not args.input.is_file():
        parser.error(f"input not found: {args.input}")

    try:
        with ByteReader.open_file(args.input) as reader:
            chunk = reader.slice(args.offset, args.length)
            print(f"[+] {args.input.name}: {len(reader)} bytes")
            print(f"[+] slice @ 0x{args.offset:x} ({args.length} bytes): {chunk.hex()}")
    except ValueError as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
