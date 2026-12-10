#!/usr/bin/env python3
"""
BootFuzz Capstone crash analyzer and report generator.

Disassembles a window around a fault offset inside a UEFI boot image or
extracted module and emits a structured Markdown + JSON report.
"""

import argparse
import json
import sys
from pathlib import Path
from typing import Optional

try:
    from capstone import (
        Cs,
        CS_ARCH_X86, CS_MODE_64, CS_MODE_32,
        CS_ARCH_ARM64, CS_MODE_ARM,
        CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_THUMB,
        CS_ARCH_RISCV, CS_MODE_RISCV64, CS_MODE_RISCV32,
        CS_ARCH_MIPS, CS_MODE_MIPS32, CS_MODE_MIPS64, CS_MODE_BIG_ENDIAN, CS_MODE_LITTLE_ENDIAN,
        CS_ARCH_PPC,
        CS_ARCH_SPARC,
        CS_ARCH_SH,
    )
except ImportError:
    print("error: Capstone is required. Install with: pip install capstone", file=sys.stderr)
    sys.exit(1)



def detect_arch(data: bytes) -> str:
    """Best-effort architecture detection from magic and common patterns."""
    if data.startswith(b"\x7fELF") and len(data) >= 20:
        e_machine = int.from_bytes(data[18:20], "little")
        ei_class = data[4]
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
        if e_machine == 0x08:  # EM_MIPS
            return "mips64" if ei_class == 2 else "mips"
        if e_machine == 0x14:  # EM_PPC
            return "ppc64" if ei_class == 2 else "ppc"
        if e_machine == 0x02:  # EM_SPARC
            return "sparc"
        if e_machine == 0x2A:  # EM_SH
            return "sh4"
    if data.startswith(b"MZ"):
        return "x86_64"
    if len(data) >= 4 and data[:4] in (b"\xfd\x7b\xbf\xa9", b"\x20\x00\x80\xd2"):
        return "aarch64"
    return "x86_64"


ARCH_MAP = {
    "x86_64": (CS_ARCH_X86, CS_MODE_64, "x86_64"),
    "i386": (CS_ARCH_X86, CS_MODE_32, "i386"),
    "aarch64": (CS_ARCH_ARM64, CS_MODE_ARM, "aarch64"),
    "arm": (CS_ARCH_ARM, CS_MODE_ARM, "arm"),
    "thumb": (CS_ARCH_ARM, CS_MODE_THUMB, "thumb"),
    "riscv64": (CS_ARCH_RISCV, CS_MODE_RISCV64, "riscv64"),
    "riscv32": (CS_ARCH_RISCV, CS_MODE_RISCV32, "riscv32"),
    "mips": (CS_ARCH_MIPS, CS_MODE_MIPS32 | CS_MODE_BIG_ENDIAN, "mips"),
    "mipsel": (CS_ARCH_MIPS, CS_MODE_MIPS32 | CS_MODE_LITTLE_ENDIAN, "mipsel"),
    "mips64": (CS_ARCH_MIPS, CS_MODE_MIPS64 | CS_MODE_BIG_ENDIAN, "mips64"),
    "mips64el": (CS_ARCH_MIPS, CS_MODE_MIPS64 | CS_MODE_LITTLE_ENDIAN, "mips64el"),
    "ppc": (CS_ARCH_PPC, CS_MODE_32 | CS_MODE_BIG_ENDIAN, "ppc"),
    "ppc64": (CS_ARCH_PPC, CS_MODE_64 | CS_MODE_BIG_ENDIAN, "ppc64"),
    "sparc": (CS_ARCH_SPARC, CS_MODE_BIG_ENDIAN, "sparc"),
    "sh4": (CS_ARCH_SH, CS_MODE_LITTLE_ENDIAN, "sh4"),
}


class CapstoneAnalyzer:
    """Thin wrapper around a Capstone disassembler handle."""

    def __init__(self, arch_name: str = "x86_64"):
        if arch_name not in ARCH_MAP:
            raise ValueError(f"unsupported arch: {arch_name}")
        arch, mode, _ = ARCH_MAP[arch_name]
        self._arch_name = arch_name
        self._md = Cs(arch, mode)
        self._md.detail = True

    @property
    def arch_name(self) -> str:
        return self._arch_name

    def disassemble(self, code: bytes, base_addr: int = 0, count: int = 20) -> list[dict]:
        instructions = []
        for insn in self._md.disasm(code, base_addr):
            instructions.append({
                "address": insn.address,
                "mnemonic": insn.mnemonic,
                "op_str": insn.op_str,
                "bytes": insn.bytes.hex(),
                "size": insn.size,
            })
            if len(instructions) >= count:
                break
        return instructions


def analyze_buffer(data: bytes, fault_offset: Optional[int] = None, window_before: int = 16, window_after: int = 64, arch: str = "x86_64") -> dict:
    """Return analysis dict for the given buffer and optional fault offset."""
    analyzer = CapstoneAnalyzer(arch)
    if fault_offset is None:
        fault_offset = 0

    start = max(0, fault_offset - window_before)
    end = min(len(data), fault_offset + window_after)
    window = data[start:end]
    disasm = analyzer.disassemble(window, base_addr=start)

    return {
        "module": "unknown",
        "arch": arch,
        "fault_offset": fault_offset,
        "disassembly": disasm,
        "input_size": len(data),
        "window_start": start,
        "window_end": end,
    }


def generate_report(analysis: dict, output_path: Path) -> None:
    """Write a human-readable Markdown report."""
    lines = [
        "# BootFuzz Crash Report",
        "",
        f"- **Module**: `{analysis.get('module', 'unknown')}`",
        f"- **Fault Offset**: `0x{analysis.get('fault_offset', 0):x}`",
        f"- **Input Size**: {analysis.get('input_size', 0)} bytes",
        f"- **Disassembly Window**: 0x{analysis.get('window_start', 0):x} – 0x{analysis.get('window_end', 0):x}",
        "",
        f"## Disassembly (Capstone, {analysis.get('arch', 'x86_64')})",
        "",
        "```asm",
    ]
    for insn in analysis.get("disassembly", []):
        lines.append(f"0x{insn['address']:08x}:  {insn['mnemonic']:<8} {insn['op_str']}")
    lines.append("```")
    lines.append("")
    lines.append("## Next Steps")
    lines.append("")
    lines.append("1. Feed the crashing input to `scripts/prepare_qemu_repro.sh` to obtain a ready-to-run QEMU directory.")
    lines.append("2. Optionally run `src/rule_scanner.py` against the same module for known-CVE pattern matching.")

    output_path.write_text("\n".join(lines) + "\n")
    print(f"[+] Markdown report written to {output_path}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="analyze_crash.py",
        description=(
            "BootFuzz Capstone crash analyzer.\n"
            "Disassembles a window around a fault offset and produces Markdown + JSON reports."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Exploratory disassembly of a raw image (no known offset)
  python3 scripts/analyze_crash.py firmware.bin --report ./reports/explore.md

  # Disassemble around a fault offset discovered by a fuzzer
  python3 scripts/analyze_crash.py firmware.bin --offset 0x1a4c --report ./reports/crash.md

Input:
  Any binary file (UEFI module, firmware volume, or extracted boot image).

Output:
  - <report>.md   human-readable Markdown with disassembly
  - <report>.json machine-readable JSON
"""
    )
    parser.add_argument("input", nargs="?", type=Path, help="Path to the binary boot image or extracted module")
    parser.add_argument(
        "--arch",
        choices=sorted(ARCH_MAP.keys()),
        default=None,
        help="Target architecture for disassembly (default: auto-detect)",
    )
    parser.add_argument(
        "--ghidra-config",
        type=Path,
        metavar="FILE",
        help="Also write a Ghidra processor config file for the detected/forced arch",
    )
    parser.add_argument(
        "--offset",
        type=lambda x: int(x, 0),
        default=0,
        metavar="OFFSET",
        help="Fault offset inside the binary (hex 0x.. or decimal). Default: 0",
    )
    parser.add_argument(
        "--report",
        type=Path,
        default=Path("crash_report.md"),
        metavar="FILE",
        help="Output Markdown report path (JSON is written alongside with .json suffix). Default: crash_report.md",
    )
    parser.add_argument(
        "--window-before",
        type=int,
        default=16,
        metavar="N",
        help="Bytes to include before the fault offset. Default: 16",
    )
    parser.add_argument(
        "--window-after",
        type=int,
        default=64,
        metavar="N",
        help="Bytes to include after the fault offset. Default: 64",
    )
    parser.add_argument(
        "--dir",
        type=Path,
        default=None,
        help="Analyze every file in this directory (after an extract). Writes one report per file.",
    )
    return parser


def _analyze_one(path: Path, args, report: Path) -> None:
    data = path.read_bytes()
    arch = args.arch or detect_arch(data)
    analysis = analyze_buffer(
        data,
        fault_offset=args.offset,
        window_before=args.window_before,
        window_after=args.window_after,
        arch=arch,
    )
    analysis["module"] = path.name
    generate_report(analysis, report)
    report.with_suffix(".json").write_text(json.dumps(analysis, indent=2) + "\n")
    print(f"[+] Report written to {report}")


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()

    if args.input is None and args.dir is None:
        parser.error("input or --dir is required")

    if args.dir is not None:
        if not args.dir.is_dir():
            parser.error(f"not a directory: {args.dir}")
        files = sorted(p for p in args.dir.iterdir() if p.is_file() and p.name != "INDEX.txt")
        if not files:
            parser.error(f"no files in {args.dir}")
        out_root = args.report.parent if args.report.parent != Path("") else Path(".")
        out_root.mkdir(parents=True, exist_ok=True)
        for f in files:
            _analyze_one(f, args, out_root / f"{f.stem}.md")
        return

    if not args.input.is_file():
        parser.error(f"input file not found: {args.input}")

    _analyze_one(args.input, args, args.report)
    if args.ghidra_config:
        cfg = {
            "binary": str(args.input.resolve()),
            "arch": args.arch or "auto",
            "auto_detected": args.arch is None,
        }
        args.ghidra_config.write_text(json.dumps(cfg, indent=2) + "\n")
        print(f"[+] Ghidra config written to {args.ghidra_config}")


if __name__ == "__main__":
    main()
