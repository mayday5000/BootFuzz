#!/usr/bin/env python3
"""
uefi_extract.py

Optional hand-off to UEFIExtract (from UEFITool).

UEFIExtract decompresses GUID-defined sections and writes PE32/TE modules
to disk. This wrapper only invokes it when the binary is on PATH. BootFuzz
does not ship UEFIExtract and does not reimplement it.

Usage:
  python3 scripts/uefi_extract.py firmware.fd
  python3 scripts/uefi_extract.py firmware.fd -o ./firmware_uefi
"""

from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
from pathlib import Path


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Hand a firmware image to UEFIExtract when it is installed."
    )
    parser.add_argument("input", type=Path, help="Firmware image")
    parser.add_argument("-o", "--output", type=Path, default=None,
                        help="Directory for the UEFIExtract dump (default: <image>_uefi)")
    args = parser.parse_args()

    if not args.input.is_file():
        parser.error(f"input not found: {args.input}")

    tool = shutil.which("UEFIExtract")
    if tool is None:
        print("[!] UEFIExtract is not on PATH.")
        print("[!] Install UEFITool (https://github.com/LongSoft/UEFITool) and retry.")
        print("[!] Until then, use: python3 scripts/ffs_fv_scanner.py --interactive", args.input)
        sys.exit(2)

    out = args.output or args.input.with_name(args.input.stem + "_uefi")
    out.mkdir(parents=True, exist_ok=True)
    # UEFIExtract writes <input>.dump next to the input; we run it with the
    # image copied into the output dir so the dump lands there.
    local = out / args.input.name
    if local.resolve() != args.input.resolve():
        local.write_bytes(args.input.read_bytes())

    print(f"[+] Running {tool} on {local.name}")
    r = subprocess.run([tool, str(local)], cwd=str(out))
    if r.returncode != 0:
        print(f"[!] UEFIExtract exited {r.returncode}")
        sys.exit(r.returncode)
    print(f"[+] Dump directory: {out}")
    print("[+] Next: python3 scripts/rule_scanner.py --rules rules/ --dir", out)


if __name__ == "__main__":
    main()
