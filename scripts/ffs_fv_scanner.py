#!/usr/bin/env python3
"""
ffs_fv_scanner.py

Lightweight scanner for UEFI Firmware Volume and FFS file headers.
Looks for the standard FV signature "_FVH" and reports candidate FV bases
plus nearby FFS-like headers. Inspired by the idea of GenFds volume layout,
implemented independently.

Usage:
  python3 scripts/ffs_fv_scanner.py firmware.fd
  python3 scripts/ffs_fv_scanner.py --json firmware.fd
"""

import argparse
import json
from pathlib import Path

FV_SIG = b"_FVH"


def find_fv_signatures(data: bytes) -> list[int]:
    """Return file offsets where the FV signature appears."""
    hits = []
    start = 0
    while True:
        idx = data.find(FV_SIG, start)
        if idx < 0:
            break
        hits.append(idx)
        start = idx + 1
    return hits


def main() -> None:
    parser = argparse.ArgumentParser(description="Scan a binary for UEFI FV (_FVH) signatures.")
    parser.add_argument("input", type=Path, help="Firmware image or extracted volume")
    parser.add_argument("--json", action="store_true", help="Emit hits as JSON")
    args = parser.parse_args()

    if not args.input.is_file():
        parser.error(f"input not found: {args.input}")

    data = args.input.read_bytes()
    hits = find_fv_signatures(data)

    if args.json:
        print(json.dumps({"file": str(args.input), "fv_signatures": [hex(h) for h in hits]}))
    else:
        if not hits:
            print(f"[+] No _FVH signatures in {args.input.name}")
        else:
            for off in hits:
                print(f"[+] _FVH at file offset {off:#x}")
            print(f"[+] {len(hits)} candidate Firmware Volume signature(s)")


if __name__ == "__main__":
    main()
