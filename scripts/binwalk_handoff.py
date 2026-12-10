#!/usr/bin/env python3
"""
binwalk_handoff.py

Optional first pass for mixed or unknown blobs (router dumps, SPI images
that are not a clean UEFI volume).

Runs binwalk when it is on PATH and prints the signature hits. With
--extract it also asks binwalk to carve (-e). BootFuzz does not ship
binwalk and does not reimplement its signature database.

Usage:
  python3 scripts/binwalk_handoff.py router.bin
  python3 scripts/binwalk_handoff.py --extract router.bin -o ./router_carved
"""

from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
from pathlib import Path


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Hand an unknown blob to binwalk when it is installed."
    )
    parser.add_argument("input", type=Path, help="Firmware or flash dump")
    parser.add_argument("--extract", action="store_true", help="Also carve (-e)")
    parser.add_argument("-o", "--output", type=Path, default=None,
                        help="Working directory (default: <image>_binwalk)")
    args = parser.parse_args()

    if not args.input.is_file():
        parser.error(f"input not found: {args.input}")

    tool = shutil.which("binwalk")
    if tool is None:
        print("[!] binwalk is not on PATH.")
        print("[!] Install binwalk and retry, or use ffs_fv_scanner.py if the image is UEFI.")
        sys.exit(2)

    out = args.output or args.input.with_name(args.input.stem + "_binwalk")
    out.mkdir(parents=True, exist_ok=True)
    cmd = [tool, str(args.input)]
    if args.extract:
        cmd[1:1] = ["-e", "-C", str(out)]
    print("[+] " + " ".join(cmd))
    r = subprocess.run(cmd, cwd=str(out))
    if r.returncode != 0:
        sys.exit(r.returncode)
    print(f"[+] Results under {out}")
    print("[+] If a hit looks like UEFI, pass that piece to ffs_fv_scanner.py")


if __name__ == "__main__":
    main()
