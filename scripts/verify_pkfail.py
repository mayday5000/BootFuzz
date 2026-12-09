#!/usr/bin/env python3
"""
verify_pkfail.py

Local verification of Platform Key (PK) for PKfail / Binarly BRLY-2024-005.

Looks for the well-known AMI test Platform Key subject strings
("DO NOT TRUST", "DO NOT SHIP", "AMI Test PK") inside a firmware binary
or an extracted PK variable dump.

Optionally attempts an online check against Binarly's pk.fail service
when network is available (requires curl or requests).

Usage:
  python3 scripts/verify_pkfail.py firmware.fd
  python3 scripts/verify_pkfail.py --online firmware.fd
  python3 scripts/verify_pkfail.py --keys keys/ samples/pkfail_test_key.bin
"""

import argparse
import os
import sys
import subprocess
from pathlib import Path

PATTERNS = [
    b"DO NOT TRUST",
    b"DO NOT SHIP",
    b"AMI Test PK",
    b"DO NOT TRUST - AMI Test PK",
]

def scan_file(path: Path) -> list[str]:
    data = path.read_bytes()
    hits = []
    for pat in PATTERNS:
        if pat in data:
            hits.append(pat.decode("ascii", errors="replace"))
    return hits

def online_check(path: Path) -> None:
    print("[*] Attempting online check via https://pk.fail/ (Binarly)")
    # Simple curl upload if available; service expects multipart form.
    # This is best-effort; the service UI may change.
    try:
        result = subprocess.run(
            ["curl", "-sS", "-F", f"file=@{path}", "https://pk.fail/"],
            capture_output=True,
            text=True,
            timeout=60,
        )
        if result.returncode == 0 and result.stdout:
            print("[*] Online response (truncated):")
            print(result.stdout[:500])
        else:
            print("[!] Online check failed or returned empty. Use the web UI at https://pk.fail/")
    except Exception as exc:
        print(f"[!] Online check unavailable: {exc}")
        print("    Manual: upload the binary at https://pk.fail/")

def main() -> int:
    parser = argparse.ArgumentParser(description="Verify PK for PKfail patterns")
    parser.add_argument("target", help="Firmware image or PK variable dump")
    parser.add_argument("--online", action="store_true", help="Also try Binarly pk.fail online checker")
    parser.add_argument("--keys", default="keys", help="Directory containing AmiTestPk*.p7 for reference")
    args = parser.parse_args()

    target = Path(args.target)
    if not target.is_file():
        print(f"error: not a file: {target}", file=sys.stderr)
        return 1

    hits = scan_file(target)
    if hits:
        print(f"[!] PKfail indicators found in {target.name}:")
        for h in hits:
            print(f"    - {h}")
        print("[!] This image likely contains an untrusted AMI test Platform Key.")
        print("    See https://www.binarly.io/pkfail and CVE-2024-8105 / VU#455367.")
    else:
        print(f"[+] No known PKfail subject strings found in {target.name}")

    keys_dir = Path(args.keys)
    if keys_dir.is_dir():
        print(f"[*] Reference test keys present in {keys_dir}:")
        for p in sorted(keys_dir.glob("AmiTestPk*.p7")):
            print(f"    - {p.name}")

    if args.online:
        online_check(target)

    return 0 if not hits else 2

if __name__ == "__main__":
    sys.exit(main())
