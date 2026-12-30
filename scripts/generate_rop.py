#!/usr/bin/env python3
"""
Gadget discovery helper for BootFuzz.

Searches a boot image or module for return-terminated instruction sequences
and emits a Markdown/text report (`gadgets.txt`) plus an editable placeholder
template (`chain_stub.py`).

Fixes over v74:
  - Python 3.8+ compatible (`from __future__ import annotations`)
  - Lazy Capstone import compatible with Capstone 3.x / 4.x / 5.x (never crashes
    at import time on missing CS_ARCH_RISCV / CS_ARCH_SH, never calls sys.exit
    when imported as a module)
  - Steps by ISA alignment stride (`4` for fixed-width RISC, `2` for Thumb/RV/SH4,
    `1` for x86) and recognizes multi-arch return mnemonics (`ret`, `bx lr`,
    `pop {..., pc}`, `jr $ra`, `blr`, `retl`, `rts`, `c.jr`, `jalr`)
  - Caps scan windows cleanly so 26+ MiB firmware dumps complete quickly
"""

from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
from pathlib import Path
from typing import List, Optional, Tuple

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from bootfuzz.arch import ARCH_SPECS, get_arch_spec, get_capstone_handle  # noqa: E402
from bootfuzz.byte_reader import ByteReader  # noqa: E402

ARCH_CS = sorted(ARCH_SPECS.keys())
DEFAULT_WINDOW_BYTES = 16
DEFAULT_MAX_SCAN_BYTES = 4 * 1024 * 1024  # Cap exhaustive byte scan to 4 MiB per run


def _is_return_insn(arch: str, mnemonic: str, op_str: str) -> bool:
    """Return True if an instruction terminates a gadget on `arch`."""
    spec = get_arch_spec(arch)
    mnem = mnemonic.lower()
    ops = op_str.lower()
    if mnem not in spec.ret_mnemonics:
        return False
    if arch in ("arm", "thumb"):
        if mnem == "bx":
            return "lr" in ops
        if mnem in ("pop", "ldm", "ldmia"):
            return "pc" in ops
    if arch.startswith("mips"):
        return "$ra" in ops or "$31" in ops
    if arch.startswith("riscv") and mnem in ("jr", "jalr", "c.jr", "c.jalr"):
        return "ra" in ops or "x1" in ops
    return True


def find_gadgets_capstone(
    data: bytes,
    arch: str,
    limit: int = 20,
    max_scan_bytes: int = DEFAULT_MAX_SCAN_BYTES,
) -> List[Tuple[int, str]]:
    """
    Bounded, alignment-aware Capstone scan for return-terminated sequences.
    Returns empty list (instead of exiting) if Capstone or the requested ISA
    is unavailable on this host.
    """
    if arch not in ARCH_SPECS or limit <= 0:
        return []
    try:
        md = get_capstone_handle(arch, detail=False)
    except RuntimeError:
        return []

    spec = get_arch_spec(arch)
    stride = spec.insn_align
    scan_end = min(len(data), max_scan_bytes)
    gadgets: List[Tuple[int, str]] = []
    seen_end_addrs = set()

    if scan_end < stride:
        return []

    # Fast x86 optimization: only disassemble windows ending at `0xC3` (ret).
    if arch in ("x86_64", "i386"):
        pos = 0
        while pos < scan_end and len(gadgets) < limit:
            ret_off = data.find(b"\xc3", pos, scan_end)
            if ret_off < 0:
                break
            pos = ret_off + 1
            for back in range(1, min(DEFAULT_WINDOW_BYTES, ret_off + 1)):
                start = ret_off - back
                window = data[start : ret_off + 1]
                insns = list(md.disasm(window, start))
                if len(insns) >= 2 and insns[-1].address == ret_off and insns[-1].mnemonic in ("ret", "retq"):
                    seq = insns[-3:]
                    g_addr = seq[0].address
                    text = "; ".join(f"{i.mnemonic} {i.op_str}".strip() for i in seq)
                    if (g_addr, text) not in seen_end_addrs:
                        seen_end_addrs.add((g_addr, text))
                        gadgets.append((g_addr, text))
                        break
        return gadgets

    # Alignment-aware scan for fixed/compressed RISC architectures:
    # inspect every return instruction inside each aligned window (not just insns[-1]).
    seen_offsets = set()
    off = 0
    while off < scan_end and len(gadgets) < limit:
        window = data[off : min(scan_end, off + DEFAULT_WINDOW_BYTES)]
        insns = list(md.disasm(window, off))
        for idx, insn in enumerate(insns):
            if idx >= 1 and _is_return_insn(arch, insn.mnemonic, insn.op_str):
                seq = insns[max(0, idx - 2) : idx + 1]
                g_addr = seq[0].address
                if g_addr not in seen_offsets:
                    seen_offsets.add(g_addr)
                    text = "; ".join(f"{i.mnemonic} {i.op_str}".strip() for i in seq)
                    gadgets.append((g_addr, text))
                    if len(gadgets) >= limit:
                        break
        off += stride
    return gadgets


def run_tool(cmd: List[str], timeout: int = 90) -> Optional[str]:
    """Run an external command and return truncated output, or error text."""
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        out = (r.stdout or "") + (r.stderr or "")
        return out[:6000] if r.returncode == 0 else out[:2000]
    except (OSError, subprocess.SubprocessError) as exc:
        return f"(failed: {exc})"


def call_ropgadget(binary: Path) -> Optional[str]:
    exe = shutil.which("ROPgadget")
    if not exe:
        return None
    return run_tool([exe, "--binary", str(binary), "--depth", "5"])


def call_ropper(binary: Path) -> Optional[str]:
    exe = shutil.which("ropper")
    if not exe:
        return None
    return run_tool([exe, "--file", str(binary), "--search", "ret"])


def call_pwntools(binary: Path, arch: str) -> Optional[str]:
    """Use pwntools ROP summary when available (x86/x64 ELF)."""
    if arch not in ("x86_64", "i386"):
        return None
    try:
        from pwn import ELF, ROP, context
        context.arch = "amd64" if arch == "x86_64" else "i386"
        context.log_level = "error"
        elf = ELF(str(binary), checksec=False)
        rop = ROP(elf)
        return str(rop.dump())[:4000] if hasattr(rop, "dump") else "(pwntools ROP loaded; no dump)"
    except Exception as exc:
        return f"(pwntools not usable: {exc})"


def call_exrop(binary: Path, arch: str, abi: str = "uefi") -> Optional[str]:
    """Query exrop if installed (uses UEFI MS x64 rcx/rdx or SysV rdi/rsi)."""
    if arch != "x86_64":
        return None
    try:
        from Exrop import Exrop
        rop = Exrop(str(binary))
        rop.find_gadgets(cache=False)
        regs = {"rcx": 0x41414141, "rdx": 0x42424242} if abi == "uefi" else {"rdi": 0x41414141, "rsi": 0x42424242}
        chain = rop.set_regs(regs)
        return str(chain)[:4000]
    except Exception as exc:
        return f"(exrop not usable: {exc})"


def write_rop_report(
    binary: Path,
    arch: str,
    output_dir: Path,
    limit: int = 15,
    data: Optional[bytes] = None,
    gadgets: Optional[List[Tuple[int, str]]] = None,
    abi: str = "uefi",
) -> Tuple[Path, Path, List[Tuple[int, str]]]:
    """Generate `gadgets.txt` and `chain_stub.py` in-process (avoids duplicate reads/scans)."""
    output_dir.mkdir(parents=True, exist_ok=True)
    if data is None:
        with ByteReader.open_file(binary) as reader:
            data = reader.slice(0, len(reader))

    sections = [f"# Gadgets for {binary.name} ({arch})", ""]

    for name, fn in (
        ("ROPgadget", lambda: call_ropgadget(binary)),
        ("ropper", lambda: call_ropper(binary)),
        ("pwntools", lambda: call_pwntools(binary, arch)),
        ("exrop", lambda: call_exrop(binary, arch, abi=abi)),
    ):
        result = fn()
        sections.append(f"## {name}")
        sections.append("(not installed)" if result is None else result)
        sections.append("")
        unavailable = (
            result is None
            or result.startswith(("(not", "(failed", "(pwntools not", "(exrop not"))
        )
        print(f"[*] {name}: {'unavailable' if unavailable else 'called'}")

    if gadgets is None:
        gadgets = find_gadgets_capstone(data, arch, limit)

    sections.append("## Capstone scan (architecture-aware return sequences)")
    if gadgets:
        for addr, text in gadgets:
            sections.append(f"0x{addr:08x}: {text}")
    else:
        sections.append("(none found or Capstone unavailable for this architecture)")
    sections.append("")

    report = output_dir / "gadgets.txt"
    report.write_text("\n".join(sections) + "\n", encoding="utf-8")

    stub = output_dir / "chain_stub.py"
    stub.write_text(
        f'''#!/usr/bin/env python3
"""Placeholder gadget-analysis template generated by BootFuzz.
Fill in verified virtual addresses from gadgets.txt and your target symbol map."""
# Architecture: {arch}
# ABI: {abi}
# Source: {binary.name}

print("Edit this template with verified virtual addresses from gadgets.txt")
print("External tools checked: ROPgadget, ropper, pwntools, exrop (see gadgets.txt)")
''',
        encoding="utf-8",
    )
    stub.chmod(0o755)
    return report, stub, gadgets


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Find gadget candidates (external tools + Capstone fallback) and emit a report",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("binary", type=Path, help="Boot image or module to scan")
    parser.add_argument("--arch", choices=ARCH_CS, default="x86_64")
    parser.add_argument("--abi", choices=["uefi", "sysv"], default="uefi",
                        help="Calling convention hint for symbolic tools (default: uefi)")
    parser.add_argument("-o", "--output", type=Path, default=Path("./rop"))
    parser.add_argument("--limit", type=int, default=15, help="Max Capstone gadgets to report")
    args = parser.parse_args()

    if not args.binary.is_file():
        parser.error(f"binary not found: {args.binary}")
    if args.limit < 0:
        parser.error("--limit must be >= 0")

    report, stub, _ = write_rop_report(
        args.binary, args.arch, args.output, limit=args.limit, abi=args.abi
    )
    print(f"[+] Gadgets written to {report}")
    print(f"[+] Chain stub written to {stub}")


if __name__ == "__main__":
    main()

