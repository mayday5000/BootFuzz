#!/usr/bin/env python3
"""
Ghidra loader helper for BootFuzz.

Auto-detects architecture (ELF big/little-endian, PE/COFF Machine, TE, or
AArch64 prologue), writes a Ghidra processor config with full Language ID,
and optionally invokes Ghidra `analyzeHeadless` (Linux/macOS/Windows) when
GHIDRA_HOME is set.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from bootfuzz.arch import ARCH_SPECS, detect_arch, ghidra_spec_dict  # noqa: E402
from bootfuzz.byte_reader import ByteReader  # noqa: E402

ARCH_TO_GHIDRA = {name: ghidra_spec_dict(name) for name in ARCH_SPECS}


def write_config(cfg: dict, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")


def _find_analyze_headless(ghidra_home: str) -> Path:
    support = Path(ghidra_home) / "support"
    if os.name == "nt":
        bat = support / "analyzeHeadless.bat"
        if bat.is_file():
            return bat
    return support / "analyzeHeadless"


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Generate a Ghidra processor config and optionally load a binary",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python3 scripts/ghidra_loader.py firmware.fd -o ./ghidra_cfg.json
  python3 scripts/ghidra_loader.py --arch aarch64 BmpDecoderDxe.efi -o ./ghidra_cfg.json
  GHIDRA_HOME=/opt/ghidra python3 scripts/ghidra_loader.py --arch aarch64 firmware.fd --project ./ghidra_proj
""",
    )
    parser.add_argument("binary", type=Path, help="Boot image, firmware module, or payload")
    parser.add_argument("--arch", choices=sorted(ARCH_TO_GHIDRA.keys()),
                        help="Force architecture (default: auto-detect)")
    parser.add_argument("-o", "--output", type=Path, default=Path("ghidra_config.json"),
                        help="Config file path")
    parser.add_argument("--project", type=Path,
                        help="Optional Ghidra project directory (triggers headless load if GHIDRA_HOME is set)")
    args = parser.parse_args()

    if not args.binary.is_file():
        parser.error(f"binary not found: {args.binary}")

    with ByteReader.open_file(args.binary) as reader:
        probe = reader.slice(0, min(len(reader), 4096))

    arch = args.arch or detect_arch(probe)
    ghidra_spec = ARCH_TO_GHIDRA[arch]

    cfg = {
        "binary": str(args.binary.resolve()),
        "detected_or_forced_arch": arch,
        "auto_detected": args.arch is None,
        "ghidra": ghidra_spec,
        "notes": "Pass language_id to Ghidra analyzeHeadless -processor.",
    }
    write_config(cfg, args.output)
    print(f"[+] Architecture: {arch} ({'forced' if args.arch else 'auto-detected'})")
    print(f"[+] Ghidra Language ID: {ghidra_spec['language_id']}")
    print(f"[+] Ghidra config written to {args.output}")

    if args.project:
        ghidra_home = os.environ.get("GHIDRA_HOME")
        if not ghidra_home:
            print("[!] GHIDRA_HOME not set; config written but headless load skipped")
            print("    Set GHIDRA_HOME and re-run with --project to load into Ghidra")
            return
        analyze_headless = _find_analyze_headless(ghidra_home)
        if not analyze_headless.is_file():
            print(f"[!] analyzeHeadless not found under {ghidra_home}")
            return
        args.project.mkdir(parents=True, exist_ok=True)
        cmd = [
            str(analyze_headless),
            str(args.project),
            "BootFuzz",
            "-import", str(args.binary.resolve()),
            "-processor", ghidra_spec["language_id"],
            "-cspec", ghidra_spec.get("compiler", "default"),
        ]
        print("[*] Invoking Ghidra headless:", " ".join(cmd))
        r = subprocess.run(cmd, check=False)
        if r.returncode != 0:
            sys.exit(r.returncode)


if __name__ == "__main__":
    main()
