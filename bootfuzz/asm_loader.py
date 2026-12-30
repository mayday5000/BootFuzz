"""
Assembly source loader and assembler backend for BootFuzz.

Assembles structured, commented Assembly (.S / .asm) sources into raw machine
code using Keystone, GNU `as` + `objcopy`, or an explicit backend selection.
Also provides a shared BMP builder so image headers are never duplicated.
"""

from __future__ import annotations

import shutil
import struct
import subprocess
import tempfile
from pathlib import Path
from typing import Optional

from .arch import get_keystone_handle
from .constants import (
    BMP_DEFAULT_BPP,
    BMP_DEFAULT_HEIGHT,
    BMP_DEFAULT_WIDTH,
    BMP_DIB_HEADER_LEN,
    BMP_MAGIC,
    BMP_TOTAL_HEADER_LEN,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
ASM_DIR = REPO_ROOT / "payloads" / "asm"

# Mapping from arch name to (assembler_candidates, extra_as_flags, objcopy_candidates)
_GAS_TOOLCHAINS = {
    "x86_64": (["as", "x86_64-linux-gnu-as"], ["--64"], ["objcopy", "x86_64-linux-gnu-objcopy"]),
    "i386": (["as", "x86_64-linux-gnu-as", "i686-linux-gnu-as"], ["--32"], ["objcopy", "x86_64-linux-gnu-objcopy"]),
    "aarch64": (["aarch64-linux-gnu-as"], [], ["aarch64-linux-gnu-objcopy", "objcopy"]),
    "arm": (["arm-linux-gnueabihf-as", "arm-none-eabi-as"], [], ["arm-linux-gnueabihf-objcopy", "arm-none-eabi-objcopy"]),
    "riscv64": (["riscv64-linux-gnu-as", "riscv64-unknown-elf-as"], ["-march=rv64gc"], ["riscv64-linux-gnu-objcopy", "riscv64-unknown-elf-objcopy"]),
    "riscv32": (["riscv64-linux-gnu-as", "riscv32-unknown-elf-as"], ["-march=rv32gc"], ["riscv64-linux-gnu-objcopy", "riscv32-unknown-elf-objcopy"]),
    "mips": (["mips-linux-gnu-as"], ["-EB"], ["mips-linux-gnu-objcopy"]),
    "mipsel": (["mipsel-linux-gnu-as"], ["-EL"], ["mipsel-linux-gnu-objcopy"]),
}


def _find_first(candidates: list[str]) -> Optional[str]:
    for name in candidates:
        found = shutil.which(name)
        if found:
            return found
    return None


def _strip_gas_directives_for_keystone(source: str) -> str:
    """Strip GNU assembler section/syntax directives when feeding Intel-syntax asm to Keystone."""
    out = []
    for line in source.splitlines():
        stripped = line.strip()
        if stripped.startswith((".intel_syntax", ".text", ".globl", ".global", ".code64", ".code32", ".code16")):
            continue
        out.append(line)
    return "\n".join(out)


def assemble_with_keystone(source: str, arch: str) -> bytes:
    """Assemble textual assembly with Keystone, handling empty/comment-only input safely."""
    ks = get_keystone_handle(arch)
    cleaned = _strip_gas_directives_for_keystone(source)
    try:
        encoding, _count = ks.asm(cleaned)
    except Exception as exc:
        raise ValueError(f"Keystone assembly failed for {arch}: {exc}") from exc
    if encoding is None:
        return b""
    return bytes(encoding)


def assemble_with_gas(source: str, arch: str) -> bytes:
    """Assemble textual GNU assembly (.S) into raw .text bytes using `as` + `objcopy`."""
    spec = _GAS_TOOLCHAINS.get(arch)
    if spec is None:
        raise RuntimeError(f"No GNU assembler toolchain mapping for '{arch}'")
    as_cands, flags, oc_cands = spec
    as_bin = _find_first(as_cands)
    oc_bin = _find_first(oc_cands)
    if not as_bin or not oc_bin:
        raise RuntimeError(
            f"GNU assembler/objcopy not found for '{arch}' (tried {as_cands})"
        )

    # Ensure Intel syntax matches our x86_64/i386 sources if not already specified.
    if arch in ("x86_64", "i386") and ".intel_syntax" not in source and ".att_syntax" not in source:
        source = ".intel_syntax noprefix\n" + source

    with tempfile.TemporaryDirectory() as td:
        td_path = Path(td)
        src_path = td_path / "stub.s"
        obj_path = td_path / "stub.o"
        bin_path = td_path / "stub.bin"
        src_path.write_text(source, encoding="utf-8")

        r_as = subprocess.run(
            [as_bin, *flags, "-o", str(obj_path), str(src_path)],
            capture_output=True, text=True, timeout=30,
        )
        if r_as.returncode != 0:
            raise ValueError(f"GNU as failed ({arch}): {r_as.stderr.strip()}")

        r_oc = subprocess.run(
            [oc_bin, "-O", "binary", "-j", ".text", str(obj_path), str(bin_path)],
            capture_output=True, text=True, timeout=30,
        )
        if r_oc.returncode != 0:
            raise ValueError(f"objcopy failed ({arch}): {r_oc.stderr.strip()}")

        return bin_path.read_bytes() if bin_path.is_file() else b""


def assemble_source(source: str, arch: str, backend: str = "auto") -> bytes:
    """
    Assemble textual assembly source into raw machine bytes.

    backend:
      - 'keystone': use Keystone only
      - 'gas':      use GNU `as` + `objcopy` only
      - 'auto':     prefer GNU `as` if source uses directives (.org/.word/.byte/.ascii/.code16),
                    otherwise try Keystone then GNU `as`.
    """
    if backend not in ("auto", "keystone", "gas"):
        raise ValueError(f"unsupported backend: {backend}")

    if backend == "keystone":
        return assemble_with_keystone(source, arch)
    if backend == "gas":
        return assemble_with_gas(source, arch)

    uses_gas_directives = any(
        tok in source for tok in (".code16", ".org", ".ascii", ".asciz", ".word", ".fill")
    )
    order = (assemble_with_gas, assemble_with_keystone) if uses_gas_directives else (
        assemble_with_keystone, assemble_with_gas
    )
    errors = []
    for fn in order:
        try:
            return fn(source, arch)
        except RuntimeError as exc:
            errors.append(str(exc))
    raise RuntimeError(
        f"No assembler backend available for '{arch}': " + "; ".join(errors)
    )


def _extract_verified_bytes_comment(source: str) -> Optional[bytes]:
    """
    Parse optional `@verified-bytes:` comment lines from an `.S` file.

    Used ONLY when neither Keystone nor GNU `as` is installed on the host
    (for example, a minimal Windows Python environment without binutils).
    CI and `Makefile` verify that assembling the `.S` source produces the
    exact same bytes so source and fallback can never drift.
    """
    hex_parts = []
    for line in source.splitlines():
        marker = "@verified-bytes:"
        if marker in line:
            part = line.split(marker, 1)[1].strip()
            hex_parts.append(part.replace(" ", ""))
    if not hex_parts:
        return None
    return bytes.fromhex("".join(hex_parts))


def load_asm_stub(rel_path: str, arch: str, allow_verified_fallback: bool = True) -> bytes:
    """
    Assemble a structured `.S` stub under `payloads/asm/<rel_path>`.
    Always tries a real assembler (Keystone / GNU `as`) first.
    """
    path = ASM_DIR / rel_path
    if not path.is_file():
        raise FileNotFoundError(f"Assembly source not found: {path}")
    source = path.read_text(encoding="utf-8")
    try:
        return assemble_source(source, arch, backend="auto")
    except RuntimeError:
        if allow_verified_fallback:
            fallback = _extract_verified_bytes_comment(source)
            if fallback is not None:
                return fallback
        raise


def build_bmp(
    pixel_data: bytes,
    width: int = BMP_DEFAULT_WIDTH,
    height: int = BMP_DEFAULT_HEIGHT,
    bpp: int = BMP_DEFAULT_BPP,
) -> bytes:
    """Build a structurally valid BMP (BITMAPFILEHEADER + BITMAPINFOHEADER + pixels)."""
    if width <= 0 or width > 0x7FFFFFFF:
        raise ValueError(f"invalid BMP width: {width} (must be 1..2147483647)")
    if height == 0 or height < -0x80000000 or height > 0x7FFFFFFF:
        raise ValueError(f"invalid BMP height: {height} (must be non-zero 32-bit signed int)")
    if bpp not in (1, 4, 8, 16, 24, 32):
        raise ValueError(f"invalid BMP bits-per-pixel: {bpp} (expected 1, 4, 8, 16, 24, or 32)")
    file_size = BMP_TOTAL_HEADER_LEN + len(pixel_data)
    if file_size > 0xFFFFFFFF:
        raise ValueError("BMP file size exceeds 32-bit header limit")
    file_hdr = struct.pack(
        "<2sIHHI",
        BMP_MAGIC,
        file_size,
        0,
        0,
        BMP_TOTAL_HEADER_LEN,
    )
    dib_hdr = struct.pack(
        "<IiiHHIIiiII",
        BMP_DIB_HEADER_LEN,
        width,
        height,
        1,              # biPlanes
        bpp,            # biBitCount
        0,              # biCompression (BI_RGB)
        len(pixel_data),  # biSizeImage
        0,              # biXPelsPerMeter
        0,              # biYPelsPerMeter
        0,              # biClrUsed
        0,              # biClrImportant
    )
    return file_hdr + dib_hdr + pixel_data
