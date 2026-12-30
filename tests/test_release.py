#!/usr/bin/env python3
"""
Release-bundle and README structure integrity tests for BootFuzz v77.

Verifies:
  - README.md follows the v77 structure (Scope Note, Core Capabilities,
    Tooling & Script Mapping table, Target Architectures before Directory Layout,
    concise Releases section before License, no legacy Technologies used list)
  - `release/` exists inside the project with platform-separated binaries
    (`bin/linux-x86_64/afl_fv_harness`, `bin/windows-x86_64/afl_fv_harness.exe`),
    all 8 assembled payload binaries under `payloads_bin/`, `RELEASE_NOTES.md`,
    and `SHA256SUMS.txt`
  - No `.tar.gz` or `.zip` archives are stored inside `release/`
  - Every entry in `release/SHA256SUMS.txt` matches its actual SHA-256 digest
"""

from __future__ import annotations

import hashlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RELEASE_DIR = ROOT / "release"
README = ROOT / "README.md"

EXPECTED_PAYLOAD_BINS = (
    "aarch64_nop_ret_stub.bin",
    "i386_mbr_sector.bin",
    "i386_option_rom_stub.bin",
    "mips_nop_jr_ra_stub.bin",
    "riscv64_nop_ret_stub.bin",
    "x86_64_rop_stub.bin",
    "x86_64_stack_pivot.bin",
    "x86_64_vmmcall_probe.bin",
)


def test_readme_v77_structure_and_releases_section():
    text = README.read_text(encoding="utf-8")

    # Core v77 restructuring checks
    assert "## Core Capabilities" in text
    assert "## Tooling & Script Mapping" in text
    assert "Technologies used:" not in text
    assert "External tools that improve results (optional):" not in text
    assert "Use code with caution." not in text

    # Target Architectures appears directly before Directory Layout
    idx_arch = text.index("## Target Architectures")
    idx_layout = text.index("## Directory Layout")
    assert idx_arch < idx_layout, "## Target Architectures must precede ## Directory Layout"

    # Releases section appears before License and stays concise (no compiler-flag dump)
    idx_releases = text.index("## Releases")
    idx_license = text.index("## License")
    assert idx_releases < idx_license, "## Releases must appear before ## License"
    releases_body = text[idx_releases:idx_license]
    assert "release/bin/linux-x86_64/" in releases_body
    assert "release/bin/windows-x86_64/" in releases_body
    assert "afl_fv_harness.exe" in releases_body
    assert "SHA256SUMS.txt" in releases_body
    assert "-fstack-protector-strong" not in releases_body


def test_release_folder_layout_binaries_and_checksums():
    assert RELEASE_DIR.is_dir(), "release/ directory missing"

    # No nested .tar.gz or .zip archives inside release/
    archives = list(RELEASE_DIR.rglob("*.tar.gz")) + list(RELEASE_DIR.rglob("*.zip"))
    assert archives == [], f"release/ must not contain packaged archives: {archives}"

    linux_bin = RELEASE_DIR / "bin" / "linux-x86_64" / "afl_fv_harness"
    win_bin = RELEASE_DIR / "bin" / "windows-x86_64" / "afl_fv_harness.exe"
    notes = RELEASE_DIR / "RELEASE_NOTES.md"
    sums_file = RELEASE_DIR / "SHA256SUMS.txt"

    assert linux_bin.is_file(), "missing Linux x86-64 release binary"
    assert linux_bin.read_bytes()[:4] == b"\x7fELF", "Linux binary is not an ELF executable"

    assert win_bin.is_file(), "missing Windows x86-64 release binary"
    assert win_bin.read_bytes()[:2] == b"MZ", "Windows binary is not a PE executable"

    assert notes.is_file(), "release/RELEASE_NOTES.md missing"
    assert "v77" in notes.read_text(encoding="utf-8")
    assert sums_file.is_file(), "release/SHA256SUMS.txt missing"

    for fname in EXPECTED_PAYLOAD_BINS:
        p = RELEASE_DIR / "payloads_bin" / fname
        assert p.is_file() and p.stat().st_size > 0, f"missing payload binary: {fname}"

    lines = [ln.strip() for ln in sums_file.read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert len(lines) == 11, f"expected 11 checksummed artifacts (notes + 2 bins + 8 payloads), got {len(lines)}"

    checksummed = set()
    for line in lines:
        expected_hex, rel_path = line.split(None, 1)
        rel_path = rel_path.lstrip("*")
        checksummed.add(rel_path)
        target = RELEASE_DIR / rel_path
        assert target.is_file(), f"missing checksummed release artifact: {rel_path}"
        actual_hex = hashlib.sha256(target.read_bytes()).hexdigest()
        assert actual_hex == expected_hex, f"SHA-256 mismatch for {rel_path}"

    assert "bin/linux-x86_64/afl_fv_harness" in checksummed
    assert "bin/windows-x86_64/afl_fv_harness.exe" in checksummed
    assert "RELEASE_NOTES.md" in checksummed
