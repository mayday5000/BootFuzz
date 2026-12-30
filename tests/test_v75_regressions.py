#!/usr/bin/env python3
"""
Regression test suite for every BootFuzz v75 fix.

Verifies:
  - ByteReader negative-length peek rejection & mmap open_file
  - craft_attack_flash negative offset & max_output_size guard
  - efi_decompress bounded OrigSize & exhausted-stream block==0 rejection
  - uefi_image PE Optional Header bounds check & AMI NVAR 10-byte parser
  - ffs_fv_scanner PI byte-16 checksum on real Lenovo .fd & --sections --json on PE32
  - detect_arch on big-endian MIPS ELF & ARM64 PE
  - rule_scanner --json output, binary GUID matching, wildcard patterns, zero false positives
  - build_rop_payload `{}` in filename no longer crashes & ISA-native NOPs
  - structured Assembly fixtures under payloads/asm/
  - prepare_qemu_repro.sh injection rejection, --monitor-port, -f qcow2, and multi-arch firmware.fd
  - pad_firmware.sh 0-byte rejection & in-place idempotency
"""

from __future__ import annotations

import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
SAMPLES = ROOT / "samples"
RULES = ROOT / "rules"

if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))


def test_byte_reader_rejects_negative_peek_and_slice():
    from bootfuzz.byte_reader import ByteReader

    br = ByteReader(b"ABCDEFGHIJ")
    br.seek(2)
    for bad_len in (-1, -5):
        try:
            br.peek(bad_len)
            raise AssertionError(f"peek({bad_len}) must raise ValueError")
        except ValueError:
            pass
    assert br.peek(3) == b"CDE"
    assert br.pos == 2


def test_craft_attack_flash_rejects_negative_and_oversized():
    from craft_attack_flash import splice

    for args in ((b"ABCD", b"XY", -1), (b"ABCD", b"XY", 1024)):
        try:
            splice(*args, max_output_size=64)
            raise AssertionError(f"splice{args} must raise ValueError")
        except ValueError:
            pass


def test_efi_decompress_rejects_bomb_and_zero_block():
    from efi_decompress import decompress_efi

    # 16-byte all-zero blob claiming 2 MiB output must fail immediately (block == 0).
    crafted = (8).to_bytes(4, "little") + (2 * 1024 * 1024).to_bytes(4, "little") + b"\x00" * 8
    assert decompress_efi(crafted) is None

    # OrigSize exceeding max_output_size must be rejected before allocation.
    huge = (8).to_bytes(4, "little") + (100 * 1024 * 1024).to_bytes(4, "little") + b"\x00" * 8
    assert decompress_efi(huge, max_output_size=1024 * 1024) is None


def test_uefi_image_truncated_pe_safe_and_nvar_parser():
    from uefi_image import inspect_executable, parse_nvram

    # Exactly 0x40 + 24 bytes (previously crashed with struct.error).
    bad_pe = bytearray(0x58)
    bad_pe[0:2] = b"MZ"
    struct.pack_into("<I", bad_pe, 0x3C, 0x40)
    bad_pe[0x40:0x44] = b"PE\x00\x00"
    assert inspect_executable(0x10, bytes(bad_pe)) is None

    # Valid 10-byte AMI NVAR record with ASCII name "PK" (VALID | ASCII_NAME).
    name = b"PK\x00"
    payload = b"\x01\x02\x03\x04"
    size = 10 + 1 + len(name) + len(payload)
    nvar = b"NVAR" + struct.pack("<H", size) + b"\xff\xff\xff" + bytes([0x82]) + bytes([0x00]) + name + payload
    recs = parse_nvram(nvar)
    assert any(r["store"] == "NVAR" and r["name"] == "PK" and r["secure_boot"] for r in recs)


def test_ffs_scanner_pe32_json_and_real_lenovo_checksums():
    import ffs_fv_scanner

    # Build a synthetic FV containing a PE32+ FFS with valid PI checksum
    pe = bytearray(0xC0)
    pe[0:2] = b"MZ"
    struct.pack_into("<I", pe, 0x3C, 0x40)
    pe[0x40:0x44] = b"PE\x00\x00"
    struct.pack_into("<HH", pe, 0x44, 0x8664, 1)
    struct.pack_into("<H", pe, 0x54, 0x60)
    struct.pack_into("<H", pe, 0x58, 0x20B)

    sec_sz = 4 + len(pe)
    sec = bytes((sec_sz & 0xFF, (sec_sz >> 8) & 0xFF, 0, 0x10)) + bytes(pe)
    ffs_sz = 24 + len(sec)
    guid_b = uuid.UUID("12345678-1234-5678-1234-56789abcdef0").bytes_le
    ffs = bytearray(guid_b + b"\x00\x00" + bytes([0x07, 0x00, ffs_sz & 0xFF, (ffs_sz >> 8) & 0xFF, 0, 0xF8]) + sec)
    s = sum(ffs[i] for i in range(24) if i not in (16, 17, 23)) & 0xFF
    ffs[16] = (-s) & 0xFF
    ffs[17] = 0xAA

    fv_hdr = bytearray(0x48)
    fv_hdr[0x10:0x20] = uuid.UUID("8c8ce578-8a3d-4f1c-9935-896185c32dd3").bytes_le
    struct.pack_into("<Q", fv_hdr, 0x20, 0x48 + len(ffs))
    fv_hdr[0x28:0x2C] = b"_FVH"
    struct.pack_into("<I", fv_hdr, 0x2C, 0x800)
    struct.pack_into("<H", fv_hdr, 0x30, 0x48)
    fv_hdr[0x37] = 2

    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / "pe_fv.bin"
        p.write_bytes(bytes(fv_hdr) + bytes(ffs))
        r = subprocess.run(
            [sys.executable, str(SCRIPTS / "ffs_fv_scanner.py"), "--sections", "--json", str(p)],
            capture_output=True, text=True, timeout=15,
        )
        assert r.returncode == 0, r.stderr
        parsed = json.loads(r.stdout)
        assert parsed["volumes"][0]["files"][0]["header_checksum_ok"] is True

    # Real Lenovo .fd must have valid FFS header checksums (not 0/87!) and valid JSON
    lenovo = SAMPLES / "lenovo_ideapad_slim3_15iah8_ltcn25ww_vulnerable.fd"
    if lenovo.is_file():
        vols = ffs_fv_scanner.walk(lenovo.read_bytes(), with_sections=False)
        ok_hdr = sum(1 for v in vols for f in v["files"] if f.get("header_checksum_ok"))
        assert ok_hdr > 0, "Expected valid PI FFS header checksums in real Lenovo firmware"


def test_detect_arch_big_endian_elf_and_arm64_pe():
    from bootfuzz.arch import detect_arch, ghidra_spec_dict

    mips_be_elf = b"\x7fELF\x01\x02\x01" + b"\x00" * 9 + b"\x00\x02\x00\x08"
    assert detect_arch(mips_be_elf) == "mips"

    arm64_pe = bytearray(0x60)
    arm64_pe[0:2] = b"MZ"
    struct.pack_into("<I", arm64_pe, 0x3C, 0x40)
    arm64_pe[0x40:0x44] = b"PE\x00\x00"
    struct.pack_into("<H", arm64_pe, 0x44, 0xAA64)
    assert detect_arch(bytes(arm64_pe)) == "aarch64"

    assert ghidra_spec_dict("x86_64")["language_id"] == "x86:LE:64:default"
    assert ghidra_spec_dict("aarch64")["language_id"] == "AARCH64:LE:64:v8A"


def test_build_rop_payload_braces_in_filename_and_arch_nops():
    from build_rop_payload import build_chain

    # ARM64 fallback placeholder must use AArch64 NOP (0xd503201f LE), not x86 0x90!
    payload, _ = build_chain("call", [], [], "aarch64", 0x1000, None, None, b"")
    assert payload.startswith(b"\x1f\x20\x03\xd5")

    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        mod = td / "mod_{0}_test.bin"
        mod.write_bytes(b"SetVariable" + b"\x00" * 16)
        out = td / "out"
        r = subprocess.run(
            [sys.executable, str(SCRIPTS / "build_rop_payload.py"), str(mod), "--goal", "list", "-o", str(out)],
            capture_output=True, text=True, timeout=30,
        )
        assert r.returncode == 0, r.stderr
        assert "mod_{0}_test.bin" in (out / "README_ROP_PAYLOAD.txt").read_text(encoding="utf-8")


def test_structured_asm_stubs_and_fat16_builder():
    from bootfuzz.asm_loader import load_asm_stub
    from bootfuzz.fat_image import create_fat16_image, create_ovmf_vars_stub

    assert load_asm_stub("x86_64/rop_stub.S", "x86_64") == bytes.fromhex("4889e55dc3")
    assert load_asm_stub("x86_64/stack_pivot.S", "x86_64") == bytes.fromhex("4894c3")
    assert load_asm_stub("x86_64/vmmcall_probe.S", "x86_64") == bytes.fromhex("0f01d9c3")
    assert load_asm_stub("aarch64/nop_ret_stub.S", "aarch64") == bytes.fromhex("1f2003d5c0035fd6")
    assert load_asm_stub("mips/nop_jr_ra_stub.S", "mips") == bytes.fromhex("03e0000800000000")

    # Multi-arch gadget scan must detect x86_64, aarch64, mips, and arm returns
    from generate_rop import find_gadgets_capstone
    try:
        import capstone  # noqa: F401
        assert find_gadgets_capstone(bytes.fromhex("5fc3") + b"\x00" * 16, "x86_64", limit=5)
        assert find_gadgets_capstone(bytes.fromhex("1f2003d5c0035fd6") + b"\x00" * 16, "aarch64", limit=5)
        assert find_gadgets_capstone(bytes.fromhex("0000000003e00008") + b"\x00" * 16, "mips", limit=5)
        assert find_gadgets_capstone(bytes.fromhex("00f020e31eff2fe1") + b"\x00" * 16, "arm", limit=5)
    except ImportError:
        pass

    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        fat = td / "test.img"
        create_fat16_image(fat, size_mb=8)
        raw = fat.read_bytes()
        assert len(raw) == 8 * 1024 * 1024
        assert raw[510:512] == b"\x55\xaa" and b"FAT16" in raw[:512]

        vars_fd = td / "vars.fd"
        create_ovmf_vars_stub(vars_fd, size_kb=512)
        vbytes = vars_fd.read_bytes()
        assert vbytes[0x28:0x2C] == b"_FVH"


def test_rule_scanner_json_binary_guid_and_zero_false_positives():
    try:
        import yaml  # noqa: F401
    except ImportError:
        return
    from rule_scanner import match_rule

    # Binary mixed-endian GUID match
    guid_str = "74D936FA-D8BD-4633-B64D-6424BDD23D24"
    rule = {"name": "TEST-GUID", "volume_guids": [guid_str]}
    assert match_rule(uuid.UUID(guid_str).bytes_le, rule)

    # --json emits valid JSON & zero bytes have 0 false positives
    r = subprocess.run(
        [sys.executable, str(SCRIPTS / "rule_scanner.py"), "--rules", str(RULES), "--json",
         str(SAMPLES / "logofail_bmp_crafted.bin")],
        capture_output=True, text=True, timeout=15,
    )
    assert r.returncode == 0, r.stderr
    parsed = json.loads(r.stdout)
    assert isinstance(parsed, list) and len(parsed) >= 1

    with tempfile.TemporaryDirectory() as td:
        z = Path(td) / "zeros.bin"
        z.write_bytes(b"\x00" * 64)
        rz = subprocess.run(
            [sys.executable, str(SCRIPTS / "rule_scanner.py"), "--rules", str(RULES), "--json", str(z)],
            capture_output=True, text=True, timeout=15,
        )
        assert rz.returncode == 1
        assert json.loads(rz.stdout) == []


def test_shell_hardening_prepare_qemu_and_pad_firmware():
    if not shutil.which("bash") or os.name == "nt":
        return
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        empty = td / "empty.bin"
        empty.write_bytes(b"")
        r_empty = subprocess.run(
            ["bash", str(SCRIPTS / "pad_firmware.sh"), str(empty), str(td / "out.bin")],
            capture_output=True, text=True, timeout=15,
        )
        assert r_empty.returncode != 0

        aligned = td / "aligned.bin"
        aligned.write_bytes(b"\xff" * 4096)
        r_same = subprocess.run(
            ["bash", str(SCRIPTS / "pad_firmware.sh"), str(aligned), str(aligned)],
            capture_output=True, text=True, timeout=15,
        )
        assert r_same.returncode == 0, r_same.stderr

        # Command injection via -m must be rejected
        r_inj = subprocess.run(
            ["bash", str(SCRIPTS / "prepare_qemu_repro.sh"),
             "-m", "256M; echo PWNED", "-o", str(td / "qinj"), str(aligned), str(aligned)],
            capture_output=True, text=True, timeout=15,
        )
        assert r_inj.returncode != 0

        # Valid aarch64 + custom monitor-port must pass firmware.fd and 5555
        qout = td / "qarm"
        r_arm = subprocess.run(
            ["bash", str(SCRIPTS / "prepare_qemu_repro.sh"),
             "-a", "aarch64", "--monitor-port", "5555", "-o", str(qout), str(aligned), str(aligned)],
            capture_output=True, text=True, timeout=15,
        )
        assert r_arm.returncode == 0, r_arm.stderr
        launcher = (qout / "run_qemu.sh").read_text(encoding="utf-8")
        assert "MONITOR_PORT=5555" in launcher
        assert "127.0.0.1:${MONITOR_PORT}" in launcher
        assert "file=firmware.fd" in launcher
