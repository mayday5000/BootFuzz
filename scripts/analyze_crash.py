#!/usr/bin/env python3
"""
BootFuzz Capstone crash analyzer and report generator.

Disassembles a window around a fault offset inside a UEFI boot image or
extracted module and emits structured Markdown + JSON reports.
Compatible with Python 3.8+ and Capstone 3.x / 4.x / 5.x.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Dict, List, Optional

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from bootfuzz.arch import (  # noqa: E402
    ARCH_SPECS,
    detect_arch,
    get_capstone_handle,
    ghidra_spec_dict,
)
from bootfuzz.byte_reader import ByteReader  # noqa: E402

ARCH_MAP = {name: (spec.cs_arch_attr, spec.cs_mode_attrs, name) for name, spec in ARCH_SPECS.items()}


class CapstoneAnalyzer:
    """Thin wrapper around a Capstone disassembler handle."""

    def __init__(self, arch_name: str = "x86_64"):
        if arch_name not in ARCH_SPECS:
            raise ValueError(f"unsupported arch: {arch_name}")
        self._arch_name = arch_name
        self._md = get_capstone_handle(arch_name, detail=True)

    @property
    def arch_name(self) -> str:
        return self._arch_name

    def disassemble(self, code: bytes, base_addr: int = 0, count: int = 20) -> List[Dict]:
        instructions: List[Dict] = []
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


def analyze_buffer(
    data: bytes,
    fault_offset: Optional[int] = None,
    window_before: int = 16,
    window_after: int = 64,
    arch: str = "x86_64",
) -> Dict:
    """Return analysis dict for the given buffer and optional fault offset."""
    if fault_offset is None:
        fault_offset = 0
    if fault_offset < 0:
        raise ValueError("fault_offset must be >= 0")
    if window_before < 0 or window_after < 0:
        raise ValueError("window sizes must be >= 0")

    analyzer = CapstoneAnalyzer(arch)
    start = max(0, min(len(data), fault_offset - window_before))
    end = max(start, min(len(data), fault_offset + window_after))
    window = data[start:end]
    disasm = analyzer.disassemble(window, base_addr=start)

    result: Dict = {
        "module": "unknown",
        "arch": arch,
        "fault_offset": fault_offset,
        "disassembly": disasm,
        "input_size": len(data),
        "window_start": start,
        "window_end": end,
    }
    if len(data) > 0 and fault_offset >= len(data):
        result["warning"] = "offset_out_of_range"
    return result


def generate_report(analysis: Dict, output_path: Path) -> None:
    """Write a human-readable Markdown report, creating parent directories if needed."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    lines = [
        "# BootFuzz Crash Report",
        "",
        f"- **Module**: `{analysis.get('module', 'unknown')}`",
        f"- **Architecture**: `{analysis.get('arch', 'x86_64')}`",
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
    lines.append("2. Optionally run `scripts/rule_scanner.py --rules rules/` against the same module for known-pattern matching.")

    output_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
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
""",
    )
    parser.add_argument("input", nargs="?", type=Path, help="Path to the binary boot image or extracted module")
    parser.add_argument(
        "--arch",
        choices=sorted(ARCH_SPECS.keys()),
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


def _analyze_one(path: Path, args: argparse.Namespace, report: Path) -> str:
    with ByteReader.open_file(path) as reader:
        size = len(reader)
        header_probe = reader.slice(0, min(size, 4096))
        arch = args.arch or detect_arch(header_probe)
        start = max(0, min(size, args.offset - args.window_before))
        end = max(start, min(size, args.offset + args.window_after))
        window = reader.slice(start, end - start)

    if size > 0 and args.offset >= size:
        print(
            f"[!] Warning: --offset {args.offset:#x} is at or beyond input size "
            f"({size:#x}); disassembly window may be empty",
            file=sys.stderr,
        )

    analyzer = CapstoneAnalyzer(arch)
    disasm = analyzer.disassemble(window, base_addr=start)
    analysis: Dict = {
        "module": path.name,
        "arch": arch,
        "fault_offset": args.offset,
        "disassembly": disasm,
        "input_size": size,
        "window_start": start,
        "window_end": end,
    }
    if size > 0 and args.offset >= size:
        analysis["warning"] = "offset_out_of_range"
    generate_report(analysis, report)
    json_path = report.with_suffix(".json")
    json_path.write_text(json.dumps(analysis, indent=2) + "\n", encoding="utf-8")
    print(f"[+] JSON report written to {json_path}")
    return arch


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()

    if args.input is None and args.dir is None:
        parser.error("input or --dir is required")
    if args.offset < 0:
        parser.error("--offset must be >= 0")
    if args.window_before < 0 or args.window_after < 0:
        parser.error("--window-before and --window-after must be >= 0")

    try:
        if args.dir is not None:
            if not args.dir.is_dir():
                parser.error(f"not a directory: {args.dir}")
            files = sorted(p for p in args.dir.iterdir() if p.is_file() and p.name != "INDEX.txt")
            if not files:
                parser.error(f"no files in {args.dir}")
            out_root = args.report.parent if args.report.parent != Path("") else Path(".")
            out_root.mkdir(parents=True, exist_ok=True)
            # Detect duplicate stems so foo.bin and foo.efi never overwrite each other.
            stem_counts: Dict[str, int] = {}
            for f in files:
                stem_counts[f.stem] = stem_counts.get(f.stem, 0) + 1
            for f in files:
                out_name = f"{f.name}.md" if stem_counts[f.stem] > 1 else f"{f.stem}.md"
                _analyze_one(f, args, out_root / out_name)
            return

        if not args.input.is_file():
            parser.error(f"input file not found: {args.input}")

        resolved_arch = _analyze_one(args.input, args, args.report)
        if args.ghidra_config:
            args.ghidra_config.parent.mkdir(parents=True, exist_ok=True)
            cfg = {
                "binary": str(args.input.resolve()),
                "arch": resolved_arch,
                "auto_detected": args.arch is None,
                "ghidra": ghidra_spec_dict(resolved_arch),
            }
            args.ghidra_config.write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
            print(f"[+] Ghidra config written to {args.ghidra_config}")
    except RuntimeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
