#!/usr/bin/env python3
"""
Ghidra loader helper for BootFuzz.

Primary use: load a boot image, firmware volume, or extracted module (DXE, PEI,
bootloader, option ROM) into Ghidra with the correct processor so you can
reverse the code that parses untrusted input.

Secondary use: load a small crafted payload or Keystone-assembled stub when you
need to inspect the bytes that will be fed to a parser.

The tool auto-detects architecture (or accepts --arch), writes a processor
config, and can invoke Ghidra headless when GHIDRA_HOME is set.
"""

import argparse
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path


# Simple magic / heuristic detection
def detect_arch(data: bytes) -> str:
    if data.startswith(b"\x7fELF"):
        ei_class = data[4] if len(data) > 4 else 0
        ei_data = data[5] if len(data) > 5 else 0
        e_machine = int.from_bytes(data[18:20], "little") if len(data) >= 20 else 0
        if e_machine == 0x3E:
            return "x86_64"
        if e_machine == 0x03:
            return "i386"
        if e_machine == 0xB7:
            return "aarch64"
        if e_machine == 0x28:
            return "arm"
        if e_machine == 0xF3:
            return "riscv64" if ei_class == 2 else "riscv32"
        if e_machine == 0x08:
            return "mips64" if ei_class == 2 else "mips"
        if e_machine == 0x14:
            return "ppc64" if ei_class == 2 else "ppc"
        if e_machine == 0x02:
            return "sparc"
        if e_machine == 0x2A:
            return "sh4"
    if data.startswith(b"MZ"):
        return "x86_64"
    # ARM64 common prologue patterns (stp x29, x30 / mov x0)
    if len(data) >= 4 and data[:4] in (b"\xfd\x7b\xbf\xa9", b"\x20\x00\x80\xd2"):
        return "aarch64"
    # RISC-V compressed / auipc patterns are harder; fall back
    return "x86_64"


ARCH_TO_GHIDRA = {
    "x86_64": {"processor": "x86", "variant": "default", "size": 64, "endian": "little", "compiler": "gcc"},
    "i386": {"processor": "x86", "variant": "default", "size": 32, "endian": "little", "compiler": "gcc"},
    "aarch64": {"processor": "AARCH64", "variant": "v8A", "size": 64, "endian": "little", "compiler": "default"},
    "arm": {"processor": "ARM", "variant": "v7", "size": 32, "endian": "little", "compiler": "default"},
    "thumb": {"processor": "ARM", "variant": "v7", "size": 16, "endian": "little", "compiler": "default"},
    "riscv64": {"processor": "RISCV", "variant": "RV64GC", "size": 64, "endian": "little", "compiler": "default"},
    "riscv32": {"processor": "RISCV", "variant": "RV32GC", "size": 32, "endian": "little", "compiler": "default"},
    "mips": {"processor": "MIPS", "variant": "default", "size": 32, "endian": "big", "compiler": "default"},
    "mipsel": {"processor": "MIPS", "variant": "default", "size": 32, "endian": "little", "compiler": "default"},
    "mips64": {"processor": "MIPS", "variant": "default", "size": 64, "endian": "big", "compiler": "default"},
    "mips64el": {"processor": "MIPS", "variant": "default", "size": 64, "endian": "little", "compiler": "default"},
    "ppc": {"processor": "PowerPC", "variant": "default", "size": 32, "endian": "big", "compiler": "default"},
    "ppc64": {"processor": "PowerPC", "variant": "default", "size": 64, "endian": "big", "compiler": "default"},
    "sparc": {"processor": "Sparc", "variant": "default", "size": 32, "endian": "big", "compiler": "default"},
    "sh4": {"processor": "SuperH", "variant": "sh4", "size": 32, "endian": "little", "compiler": "default"},
}


def write_config(cfg: dict, path: Path) -> None:
    path.write_text(json.dumps(cfg, indent=2) + "\n")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Generate a Ghidra processor config and optionally load a binary",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Preferred: analyze a boot image or extracted module
  python3 scripts/ghidra_loader.py firmware.fd -o ./ghidra_cfg.json
  python3 scripts/ghidra_loader.py --arch aarch64 BmpDecoderDxe.efi -o ./ghidra_cfg.json

  # Optional: inspect a small crafted payload
  python3 scripts/ghidra_loader.py --arch mips payload.bin -o ./ghidra_cfg.json

  # Headless import when GHIDRA_HOME is set
  GHIDRA_HOME=/opt/ghidra python3 scripts/ghidra_loader.py --arch aarch64 firmware.fd --project ./ghidra_proj
"""
    )
    parser.add_argument("binary", type=Path, help="Boot image, firmware module, or (optionally) a payload")
    parser.add_argument("--arch", choices=sorted(ARCH_TO_GHIDRA.keys()), help="Force architecture (default: auto-detect)")
    parser.add_argument("-o", "--output", type=Path, default=Path("ghidra_config.json"), help="Config file path")
    parser.add_argument("--project", type=Path, help="Optional Ghidra project directory (triggers headless load if GHIDRA_HOME is set)")
    args = parser.parse_args()

    if not args.binary.is_file():
        parser.error(f"binary not found: {args.binary}")

    data = args.binary.read_bytes()
    arch = args.arch or detect_arch(data)
    ghidra_spec = ARCH_TO_GHIDRA[arch]

    cfg = {
        "binary": str(args.binary.resolve()),
        "detected_or_forced_arch": arch,
        "auto_detected": args.arch is None,
        "ghidra": ghidra_spec,
        "notes": "Pass this file to a Ghidra post-script or use the generated headless command.",
    }
    write_config(cfg, args.output)
    print(f"[+] Architecture: {arch} ({'forced' if args.arch else 'auto-detected'})")
    print(f"[+] Ghidra config written to {args.output}")

    if args.project:
        ghidra_home = os.environ.get("GHIDRA_HOME")
        if not ghidra_home:
            print("[!] GHIDRA_HOME not set; config written but headless load skipped")
            print("    Set GHIDRA_HOME and re-run with --project to load into Ghidra")
            return
        analyze_headless = Path(ghidra_home) / "support" / "analyzeHeadless"
        if not analyze_headless.is_file():
            print(f"[!] analyzeHeadless not found under {ghidra_home}")
            return
        args.project.mkdir(parents=True, exist_ok=True)
        cmd = [
            str(analyze_headless),
            str(args.project),
            "BootFuzz",
            "-import", str(args.binary),
            "-processor", ghidra_spec["processor"],
            "-cspec", ghidra_spec.get("compiler", "default"),
        ]
        print("[*] Invoking Ghidra headless:", " ".join(cmd))
        subprocess.run(cmd, check=False)


if __name__ == "__main__":
    main()
