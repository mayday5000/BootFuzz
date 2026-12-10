#!/usr/bin/env python3
"""
ROP helper for BootFuzz.

Searches a boot image or module for gadgets and can emit a lab chain stub.
When external tools are installed it invokes them:

- ROPgadget  (pip install ROPgadget)   multi-arch gadget search + --ropchain
- ropper     (pip install ropper)      Capstone-based, x86/ARM/MIPS/PPC/SPARC
- pwntools   (pip install pwntools)    ROP class for x86/x64
- exrop      (pip install git+https://github.com/d4em0n/exrop.git)  symbolic x86-64

A small Capstone scan is always performed as a fallback.
"""

import argparse
import shutil
import subprocess
import sys
from pathlib import Path

try:
    from capstone import Cs
    from capstone import CS_ARCH_X86, CS_MODE_64, CS_MODE_32
    from capstone import CS_ARCH_ARM64, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_THUMB
    from capstone import CS_ARCH_MIPS, CS_MODE_MIPS32, CS_MODE_MIPS64
    from capstone import CS_MODE_BIG_ENDIAN, CS_MODE_LITTLE_ENDIAN
    from capstone import CS_ARCH_PPC
    from capstone import CS_ARCH_RISCV, CS_MODE_RISCV64, CS_MODE_RISCV32
    from capstone import CS_ARCH_SPARC
    from capstone import CS_ARCH_SH, CS_MODE_SH4
except ImportError:
    print("error: Capstone is required", file=sys.stderr)
    sys.exit(1)


ARCH_CS = {
    "x86_64": (CS_ARCH_X86, CS_MODE_64),
    "i386": (CS_ARCH_X86, CS_MODE_32),
    "aarch64": (CS_ARCH_ARM64, CS_MODE_ARM),
    "arm": (CS_ARCH_ARM, CS_MODE_ARM),
    "thumb": (CS_ARCH_ARM, CS_MODE_THUMB),
    "mips": (CS_ARCH_MIPS, CS_MODE_MIPS32 + CS_MODE_BIG_ENDIAN),
    "mipsel": (CS_ARCH_MIPS, CS_MODE_MIPS32 + CS_MODE_LITTLE_ENDIAN),
    "mips64": (CS_ARCH_MIPS, CS_MODE_MIPS64 + CS_MODE_BIG_ENDIAN),
    "mips64el": (CS_ARCH_MIPS, CS_MODE_MIPS64 + CS_MODE_LITTLE_ENDIAN),
    "ppc": (CS_ARCH_PPC, CS_MODE_32 + CS_MODE_BIG_ENDIAN),
    "ppc64": (CS_ARCH_PPC, CS_MODE_64 + CS_MODE_BIG_ENDIAN),
    "riscv32": (CS_ARCH_RISCV, CS_MODE_RISCV32),
    "riscv64": (CS_ARCH_RISCV, CS_MODE_RISCV64),
    "sparc": (CS_ARCH_SPARC, CS_MODE_BIG_ENDIAN),
    "sh4": (CS_ARCH_SH, CS_MODE_SH4),
}


def find_gadgets_capstone(data: bytes, arch: str, limit: int = 20) -> list[tuple[int, str]]:
    """Small Capstone scan for ret / pop-ret style sequences."""
    if arch not in ARCH_CS:
        return []
    cs_arch, cs_mode = ARCH_CS[arch]
    md = Cs(cs_arch, cs_mode)
    gadgets = []
    for off in range(0, max(0, len(data) - 16)):
        window = data[off:off + 16]
        insns = list(md.disasm(window, off))
        if not insns:
            continue
        last = insns[-1]
        if last.mnemonic in ("ret", "retq") and len(insns) >= 2:
            text = "; ".join(f"{i.mnemonic} {i.op_str}".strip() for i in insns[-3:])
            gadgets.append((off, text))
            if len(gadgets) >= limit:
                break
    return gadgets


def run_tool(cmd: list[str], timeout: int = 90) -> str | None:
    """Run an external command and return truncated stdout, or None on failure."""
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        out = (r.stdout or "") + (r.stderr or "")
        return out[:6000] if r.returncode == 0 else out[:2000]
    except Exception as exc:
        return f"(failed: {exc})"


def call_ropgadget(binary: Path) -> str | None:
    exe = shutil.which("ROPgadget")
    if not exe:
        return None
    return run_tool([exe, "--binary", str(binary), "--depth", "5"])


def call_ropper(binary: Path) -> str | None:
    exe = shutil.which("ropper")
    if not exe:
        return None
    return run_tool([exe, "--file", str(binary), "--search", "ret"])


def call_pwntools(binary: Path, arch: str) -> str | None:
    """Use pwntools ROP class when available (x86/x64)."""
    if arch not in ("x86_64", "i386"):
        return None
    try:
        from pwn import context, ELF, ROP
        context.arch = "amd64" if arch == "x86_64" else "i386"
        context.log_level = "error"
        elf = ELF(str(binary), checksec=False)
        rop = ROP(elf)
        return str(rop.dump())[:4000] if hasattr(rop, "dump") else "(pwntools ROP loaded; no dump)"
    except Exception as exc:
        return f"(pwntools not usable: {exc})"


def call_exrop(binary: Path, arch: str) -> str | None:
    """Attempt a short exrop register-set chain when the module is importable."""
    if arch != "x86_64":
        return None
    try:
        from Exrop import Exrop
        rop = Exrop(str(binary))
        rop.find_gadgets(cache=False)
        chain = rop.set_regs({"rdi": 0x41414141, "rsi": 0x42424242})
        return str(chain)[:4000]
    except Exception as exc:
        return f"(exrop not usable: {exc})"


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Find ROP gadgets (external tools + Capstone fallback) and emit a lab chain stub",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
External tools (install for fuller results):
  pip install ROPgadget
  pip install ropper
  pip install pwntools
  pip install git+https://github.com/d4em0n/exrop.git

Examples:
  python3 scripts/generate_rop.py --arch x86_64 samples/good_ovmf_like.bin -o ./rop
  python3 scripts/generate_rop.py --arch aarch64 firmware.bin -o ./rop_arm
"""
    )
    parser.add_argument("binary", type=Path, help="Boot image or module to scan")
    parser.add_argument("--arch", choices=sorted(ARCH_CS.keys()), default="x86_64")
    parser.add_argument("-o", "--output", type=Path, default=Path("./rop"))
    parser.add_argument("--limit", type=int, default=15, help="Max Capstone gadgets to report")
    args = parser.parse_args()

    if not args.binary.is_file():
        parser.error(f"binary not found: {args.binary}")

    args.output.mkdir(parents=True, exist_ok=True)
    data = args.binary.read_bytes()

    sections = [f"# Gadgets for {args.binary.name} ({args.arch})", ""]

    # External tools
    for name, fn in (
        ("ROPgadget", lambda: call_ropgadget(args.binary)),
        ("ropper", lambda: call_ropper(args.binary)),
        ("pwntools", lambda: call_pwntools(args.binary, args.arch)),
        ("exrop", lambda: call_exrop(args.binary, args.arch)),
    ):
        result = fn()
        sections.append(f"## {name}")
        if result is None:
            sections.append(f"(not installed)")
        else:
            sections.append(result)
        sections.append("")
        status = "called" if result and not result.startswith("(not") and not result.startswith("(failed") and not result.startswith("(pwntools not") and not result.startswith("(exrop not") else "unavailable"
        print(f"[*] {name}: {status}")

    # Capstone fallback
    gadgets = find_gadgets_capstone(data, args.arch, args.limit)
    sections.append("## Capstone scan (ret / pop-ret style)")
    if gadgets:
        for addr, text in gadgets:
            sections.append(f"0x{addr:08x}: {text}")
    else:
        sections.append("(none found in this small scan)")
    sections.append("")

    report = args.output / "gadgets.txt"
    report.write_text("\n".join(sections) + "\n")

    stub = args.output / "chain_stub.py"
    stub.write_text(f'''#!/usr/bin/env python3
"""Lab ROP chain stub generated by BootFuzz. Fill in real gadget addresses from gadgets.txt."""
# Architecture: {args.arch}
# Source: {args.binary.name}

# Example skeleton (x86_64 style). Replace addresses from gadgets.txt.
# pop_rdi = 0x........
# pop_rsi = 0x........
# ret     = 0x........
# chain = [
#     pop_rdi,
#     0x4141414141414141,
#     pop_rsi,
#     0x4242424242424242,
#     ret,
# ]

print("Edit this file with addresses from gadgets.txt")
print("External tools: ROPgadget, ropper, pwntools, exrop (see gadgets.txt for which were called)")
''')
    stub.chmod(0o755)

    print(f"[+] Gadgets written to {report}")
    print(f"[+] Chain stub written to {stub}")


if __name__ == "__main__":
    main()
