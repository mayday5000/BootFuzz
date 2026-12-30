#!/usr/bin/env python3
"""
Regression and edge-case test suite for BootFuzz v77.

Covers:
  - Dynamic FAT16 cluster geometry across 4..2048 MiB (valid FAT16 cluster range)
  - ByteReader directory rejection, memoryview normalization, and CLI bounds errors
  - build_bmp dimension & bpp validation (including valid top-down negative height)
  - ffs_fv_scanner GUID_CRC32, GUID_LZMA_F86 BCJ decode, nested FV PE extraction,
    false-positive _FVH recovery, and strict --extract token validation
  - uefi_image authenticated EDK2 variable store (60-byte header) parsing
  - verify_pkfail detection inside an LZMA-compressed UEFI FV section
  - assemble_payload comment-only source handling
  - rule_scanner and/or lists, wildcards, and odd-length hex/wildcard rejection
  - analyze_crash out-of-range offset warning
  - generate_rop x86 gadget address alignment on >3-insn windows
  - build_rop_payload invalid --arch rejection & generate_exploit missing --module error
  - simple_fuzzer streaming chunked AFL marker scan crossing 64 KiB boundary
  - Native execution of platform release harness binary (Windows .exe / Linux ELF)
"""

from __future__ import annotations

import array
import json
import lzma
import os
import platform
import struct
import subprocess
import sys
import tempfile
import uuid
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
SAMPLES = ROOT / "samples"
RELEASE = ROOT / "release"

if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))


def _make_ffs_with_section(sec_bytes: bytes, ffs_type: int = 0x07) -> bytes:
    """Build a valid PI FFS file with correct header checksum and fixed 0xAA file checksum."""
    ffs_sz = 24 + len(sec_bytes)
    guid_b = uuid.UUID("11223344-5566-7788-99aa-bbccddeeff00").bytes_le
    ffs = bytearray(
        guid_b
        + b"\x00\x00"
        + bytes([ffs_type, 0x00, ffs_sz & 0xFF, (ffs_sz >> 8) & 0xFF, (ffs_sz >> 16) & 0xFF, 0xF8])
        + sec_bytes
    )
    hdr_sum = sum(ffs[i] for i in range(24) if i not in (16, 17, 23)) & 0xFF
    ffs[16] = (-hdr_sum) & 0xFF
    ffs[17] = 0xAA
    return bytes(ffs)


def _make_fv(ffs_blob: bytes) -> bytes:
    """Wrap FFS payload bytes inside a valid PI Firmware Volume with 16-bit header checksum."""
    fv_len = 0x48 + len(ffs_blob)
    fv_hdr = bytearray(0x48)
    fv_hdr[0x10:0x20] = uuid.UUID("8c8ce578-8a3d-4f1c-9935-896185c32dd3").bytes_le
    struct.pack_into("<Q", fv_hdr, 0x20, fv_len)
    fv_hdr[0x28:0x2C] = b"_FVH"
    struct.pack_into("<I", fv_hdr, 0x2C, 0x00000800)
    struct.pack_into("<H", fv_hdr, 0x30, 0x48)
    fv_hdr[0x37] = 2
    struct.pack_into("<II", fv_hdr, 0x38, 1, fv_len)
    word_sum = sum(struct.unpack_from("<H", fv_hdr, i)[0] for i in range(0, 0x48, 2))
    struct.pack_into("<H", fv_hdr, 0x32, (-word_sum) & 0xFFFF)
    return bytes(fv_hdr) + ffs_blob


def _make_minimal_pe32plus() -> bytes:
    pe = bytearray(0xC0)
    pe[0:2] = b"MZ"
    struct.pack_into("<I", pe, 0x3C, 0x40)
    pe[0x40:0x44] = b"PE\x00\x00"
    struct.pack_into("<HH", pe, 0x44, 0x8664, 1)
    struct.pack_into("<H", pe, 0x54, 0x60)
    struct.pack_into("<H", pe, 0x58, 0x20B)
    return bytes(pe)


def _sec(stype: int, payload: bytes) -> bytes:
    total = 4 + len(payload)
    return bytes((total & 0xFF, (total >> 8) & 0xFF, (total >> 16) & 0xFF, stype)) + payload


def test_fat16_cluster_geometry_across_all_supported_sizes():
    from bootfuzz.fat_image import (
        FAT16_MAX_CLUSTERS,
        FAT16_MIN_CLUSTERS,
        NUM_FATS,
        RESERVED_SECTORS,
        ROOT_ENTRIES,
        SECTOR_SIZE,
        _select_fat16_geometry,
        create_fat16_image,
    )

    root_secs = (ROOT_ENTRIES * 32 + SECTOR_SIZE - 1) // SECTOR_SIZE
    for size_mb in (4, 8, 16, 32, 64, 128, 256, 512, 1024, 2048):
        total_secs = (size_mb * 1024 * 1024) // SECTOR_SIZE
        spc, spf = _select_fat16_geometry(total_secs, root_secs)
        data_secs = total_secs - RESERVED_SECTORS - NUM_FATS * spf - root_secs
        clusters = data_secs // spc
        assert FAT16_MIN_CLUSTERS <= clusters <= FAT16_MAX_CLUSTERS, (
            f"size_mb={size_mb}: invalid FAT16 cluster count {clusters}"
        )
        assert spf * SECTOR_SIZE >= (clusters + 2) * 2

    # 16 MiB keeps default 4 sectors/cluster; 4 MiB scales down to 1 sector/cluster
    with tempfile.TemporaryDirectory() as td:
        for size_mb, expected_spc in ((4, 1), (16, 4), (128, 4)):
            img = Path(td) / f"fat_{size_mb}.img"
            create_fat16_image(img, size_mb=size_mb)
            assert img.stat().st_size == size_mb * 1024 * 1024
            with img.open("rb") as fh:
                bpb = fh.read(512)
                assert bpb[13] == expected_spc
                assert bpb[54:62] == b"FAT16   "
                assert bpb[510:512] == b"\x55\xaa"
                spf = struct.unpack_from("<H", bpb, 22)[0]
                fh.seek(RESERVED_SECTORS * SECTOR_SIZE)
                fat1 = fh.read(4)
                fh.seek((RESERVED_SECTORS + spf) * SECTOR_SIZE)
                fat2 = fh.read(4)
                assert fat1 == b"\xf8\xff\xff\xff" == fat2

        for bad_mb in (0, 3, 2049):
            try:
                create_fat16_image(Path(td) / "bad.img", size_mb=bad_mb)
                raise AssertionError(f"size_mb={bad_mb} must raise ValueError")
            except ValueError:
                pass


def test_byte_reader_directory_memoryview_and_cli_bounds():
    from bootfuzz.byte_reader import ByteReader

    with tempfile.TemporaryDirectory() as td:
        try:
            with ByteReader.open_file(Path(td)):
                pass
            raise AssertionError("open_file(directory) must raise FileNotFoundError")
        except FileNotFoundError:
            pass

    arr = array.array("I", [0x04030201, 0x08070605])
    br = ByteReader(memoryview(arr))
    assert len(br) == 8
    assert br.read_u32_le() == 0x04030201

    r = subprocess.run(
        [sys.executable, str(SCRIPTS / "byte_reader.py"),
         str(SAMPLES / "good_ovmf_like.bin"), "--offset", "99999999", "--length", "16"],
        capture_output=True, text=True, timeout=15,
    )
    assert r.returncode == 2
    assert "Traceback" not in r.stderr


def test_build_bmp_validates_dimensions_and_bpp():
    from bootfuzz.asm_loader import build_bmp

    # Top-down negative height is valid per BMP spec
    top_down = build_bmp(b"\x00" * 16, width=4, height=-4, bpp=8)
    assert top_down[:2] == b"BM"

    for kwargs in (
        {"width": 0},
        {"width": -1},
        {"height": 0},
        {"bpp": 12},
        {"bpp": 0},
    ):
        try:
            build_bmp(b"\x00" * 16, **kwargs)
            raise AssertionError(f"build_bmp({kwargs}) must raise ValueError")
        except ValueError:
            pass


def test_ffs_crc32_lzma_f86_nested_fv_and_false_fvh_recovery():
    import ffs_fv_scanner
    from bootfuzz.constants import GUID_CRC32, GUID_LZMA_F86, SectionType

    # 1. GUID_CRC32 valid and tampered CRC
    inner_ui = _sec(SectionType.USER_INTERFACE, "TestDxe\x00".encode("utf-16le"))
    crc = zlib.crc32(inner_ui) & 0xFFFFFFFF
    gd_hdr_valid = uuid.UUID(GUID_CRC32).bytes_le + struct.pack("<HHI", 4 + 24, 0, crc)
    sec_crc_ok = _sec(SectionType.GUID_DEFINED, gd_hdr_valid + inner_ui)

    gd_hdr_bad = uuid.UUID(GUID_CRC32).bytes_le + struct.pack("<HHI", 4 + 24, 0, crc ^ 0xDEADBEEF)
    sec_crc_bad = _sec(SectionType.GUID_DEFINED, gd_hdr_bad + inner_ui)

    vols_ok = ffs_fv_scanner.walk(_make_fv(_make_ffs_with_section(sec_crc_ok)), with_sections=True)
    s_ok = vols_ok[0]["files"][0]["sections"][0]
    assert s_ok["processing"] == "CRC32"
    assert s_ok["crc32_ok"] is True
    assert s_ok["nested"][0]["ui_name"] == "TestDxe"

    vols_bad = ffs_fv_scanner.walk(_make_fv(_make_ffs_with_section(sec_crc_bad)), with_sections=True)
    assert vols_bad[0]["files"][0]["sections"][0]["crc32_ok"] is False

    # 2. GUID_LZMA_F86 reverses x86 BCJ CALL (0xE8) target
    # At pos=0, BCJ-encoded absolute target 0x00000105 -> relative (0x105 - 5) = 0x100
    bcj_encoded = b"\xe8\x05\x01\x00\x00\x90\x90\x90"
    lzma_blob = lzma.compress(bcj_encoded, format=lzma.FORMAT_ALONE)
    gd_f86 = uuid.UUID(GUID_LZMA_F86).bytes_le + struct.pack("<HH", 4 + 20, 0) + lzma_blob
    sec_f86 = _sec(SectionType.GUID_DEFINED, gd_f86)
    vols_f86 = ffs_fv_scanner.walk(
        _make_fv(_make_ffs_with_section(sec_f86)), with_sections=True, keep_payloads=True
    )
    plain_f86 = vols_f86[0]["files"][0]["sections"][0]["_plain"]
    assert plain_f86[:5] == b"\xe8\x00\x01\x00\x00"

    # 3. Nested FIRMWARE_VOLUME_IMAGE (0x17) PE32+ extraction
    pe_bytes = _make_minimal_pe32plus()
    inner_fv = _make_fv(_make_ffs_with_section(_sec(SectionType.PE32, pe_bytes)))
    outer_fv = _make_fv(_make_ffs_with_section(_sec(SectionType.FIRMWARE_VOLUME_IMAGE, inner_fv)))
    vols_nested = ffs_fv_scanner.walk(outer_fv, with_sections=True, keep_payloads=True)
    with tempfile.TemporaryDirectory() as td:
        written = ffs_fv_scanner.extract_files(outer_fv, vols_nested, [1], Path(td))
        assert any(p.name.endswith("_PE32_.bin") for p in written), f"nested PE not extracted: {written}"

    # 4. Bogus unverified _FVH claiming huge length must NOT swallow a real subsequent FV
    bogus = bytearray(0x60)
    struct.pack_into("<Q", bogus, 0x20, 0x100000)  # Huge bogus fv_length
    bogus[0x28:0x2C] = b"_FVH"
    struct.pack_into("<H", bogus, 0x30, 0x48)
    struct.pack_into("<H", bogus, 0x32, 0x1234)  # Bad checksum
    combined = bytes(bogus) + inner_fv
    vols_rec = ffs_fv_scanner.walk(combined, with_sections=False)
    assert any(v["header_checksum_ok"] and len(v["files"]) == 1 for v in vols_rec)

    # 5. CLI --extract rejects non-integer tokens cleanly
    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / "fv.bin"
        p.write_bytes(inner_fv)
        r = subprocess.run(
            [sys.executable, str(SCRIPTS / "ffs_fv_scanner.py"), "--extract", "1,abc", str(p)],
            capture_output=True, text=True, timeout=15,
        )
        assert r.returncode == 2
        assert "invalid --extract" in r.stderr


def test_uefi_image_authenticated_nvram_varstore():
    from bootfuzz.constants import EFI_AUTH_VARIABLE_STORE_GUID_BYTES, EFI_GLOBAL_VARIABLE_GUID
    from uefi_image import parse_nvram

    name_bytes = "PK\x00".encode("utf-16le")
    val_bytes = b"CERT_PAYLOAD"
    # 60-byte AUTHENTICATED_VARIABLE_HEADER
    rec = bytearray(60)
    struct.pack_into("<H", rec, 0, 0x55AA)
    rec[2] = 0x3F  # VAR_ADDED
    struct.pack_into("<I", rec, 4, 0x27)
    struct.pack_into("<I", rec, 36, len(name_bytes))
    struct.pack_into("<I", rec, 40, len(val_bytes))
    rec[44:60] = uuid.UUID(EFI_GLOBAL_VARIABLE_GUID).bytes_le
    entry = bytes(rec) + name_bytes + val_bytes

    store_size = 28 + len(entry) + 16
    vs_hdr = EFI_AUTH_VARIABLE_STORE_GUID_BYTES + struct.pack("<IBB", store_size, 0x5A, 0xFE) + b"\x00" * 6
    blob = vs_hdr + entry + b"\xff" * 16

    recs = parse_nvram(blob)
    assert len(recs) == 1
    assert recs[0]["store"] == "VSS_AUTH"
    assert recs[0]["name"] == "PK"
    assert recs[0]["secure_boot"] is True
    assert recs[0]["data_size"] == len(val_bytes)


def test_verify_pkfail_detects_compressed_fv_indicator():
    from bootfuzz.constants import GUID_LZMA, SectionType
    from verify_pkfail import scan_file

    secret_inner = _sec(SectionType.RAW, b"header\x00DO NOT TRUST - AMI Test PK\x00")
    lzma_blob = lzma.compress(secret_inner, format=lzma.FORMAT_ALONE)
    gd_hdr = uuid.UUID(GUID_LZMA).bytes_le + struct.pack("<HH", 4 + 20, 0)
    fv_blob = _make_fv(_make_ffs_with_section(_sec(SectionType.GUID_DEFINED, gd_hdr + lzma_blob)))
    assert b"DO NOT TRUST" not in fv_blob  # Must be hidden in LZMA stream

    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / "compressed_pkfail.fd"
        p.write_bytes(fv_blob)
        hits = scan_file(p)
        assert any("DO NOT TRUST" in h and "section:LZMA" in h for h in hits), f"unexpected hits: {hits}"


def test_assemble_payload_comment_only_returns_empty_bytes():
    from assemble_payload import assemble

    try:
        out = assemble("# comment only\n", "x86_64")
    except RuntimeError:
        return  # Neither Keystone nor GNU as installed on host
    assert out == b""


def test_rule_scanner_and_or_wildcards_and_odd_length_rejection():
    from rule_scanner import _compile_hex_pattern, match_rule

    assert _compile_hex_pattern("abc") is None
    assert _compile_hex_pattern("aa ? bb") is None
    assert _compile_hex_pattern("aa ?? bb") is not None
    assert _compile_hex_pattern("aa .. bb") is not None

    rule = {
        "name": "TEST-COMPOUND",
        "hex_strings": [
            {"and": ["de ad", "be ef"]},
            {"or": ["11 22", "ca ?? fe"]},
        ],
    }
    hits = match_rule(b"\xde\xad\x00\xbe\xef\xca\x99\xfe", rule)
    assert any("hex_and:2_terms" in h for h in hits)
    assert any("hex_pattern:ca??fe" in h for h in hits)

    partial = match_rule(b"\xde\xad\x00\x00", rule)
    assert partial == []


def test_analyze_crash_offset_out_of_range_and_rop_alignment():
    try:
        import capstone  # noqa: F401
    except ImportError:
        return
    from analyze_crash import analyze_buffer
    from generate_rop import find_gadgets_capstone

    res = analyze_buffer(b"\x90\x90\xc3", fault_offset=0x1000, arch="x86_64")
    assert res.get("warning") == "offset_out_of_range"
    assert res["disassembly"] == []

    # 5-byte window: 4x nop (0x90) + ret (0xC3) at offset 4.
    # Gadget reported with last 3 insns (`nop; nop; ret`) MUST report offset 2, NOT offset 0!
    code = b"\x90\x90\x90\x90\xc3"
    gadgets = find_gadgets_capstone(code, "x86_64", limit=5)
    assert gadgets, "expected x86_64 gadget"
    for addr, text in gadgets:
        insns = text.split("; ")
        # Every reported offset must disassemble to the exact first instruction in `text`
        assert 0 <= addr < len(code)
        assert len(insns) <= 3
        if insns == ["nop", "nop", "ret"]:
            assert addr == 2, f"expected offset 2 for 3-byte `nop; nop; ret`, got {addr}"


def test_cli_validation_build_rop_and_generate_exploit():
    r_arch = subprocess.run(
        [sys.executable, str(SCRIPTS / "build_rop_payload.py"),
         str(SAMPLES / "good_ovmf_like.bin"), "--arch", "bogus_isa"],
        capture_output=True, text=True, timeout=15,
    )
    assert r_arch.returncode == 2

    with tempfile.TemporaryDirectory() as td:
        r_mod = subprocess.run(
            [sys.executable, str(SCRIPTS / "generate_exploit.py"),
             str(SAMPLES / "good_ovmf_like.bin"), "--type", "rop",
             "--module", str(Path(td) / "does_not_exist.bin"), "-o", str(Path(td) / "out")],
            capture_output=True, text=True, timeout=15,
        )
        assert r_mod.returncode == 2
        assert "module not found" in r_mod.stderr


def test_simple_fuzzer_streaming_afl_marker_across_chunk_boundary():
    from bootfuzz.constants import STREAM_CHUNK_BYTES
    from simple_fuzzer import is_afl_instrumented

    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        assert is_afl_instrumented(td_p) is False

        plain = td_p / "plain.bin"
        plain.write_bytes(b"\x00" * (STREAM_CHUNK_BYTES + 128))
        assert is_afl_instrumented(plain) is False

        # Place __afl_area_ptr straddling the exact 64 KiB read boundary
        marker = b"__afl_area_ptr"
        split = STREAM_CHUNK_BYTES - 5
        crossing = td_p / "crossing.bin"
        crossing.write_bytes(b"\x00" * split + marker + b"\x00" * 64)
        assert is_afl_instrumented(crossing) is True


def test_native_release_harness_binary_execution():
    if os.name == "nt":
        harness = RELEASE / "bin" / "windows-x86_64" / "afl_fv_harness.exe"
    elif platform.system() == "Linux" and platform.machine() in ("x86_64", "AMD64"):
        harness = RELEASE / "bin" / "linux-x86_64" / "afl_fv_harness"
    else:
        return

    assert harness.is_file(), f"missing platform harness: {harness}"

    # Valid OVMF-like sample
    r_good = subprocess.run([str(harness), str(SAMPLES / "good_ovmf_like.bin")], capture_output=True, timeout=15)
    assert r_good.returncode == 0, r_good.stderr

    # Real 26 MiB Lenovo firmware
    lenovo = SAMPLES / "lenovo_ideapad_slim3_15iah8_ltcn25ww_vulnerable.fd"
    if lenovo.is_file():
        r_len = subprocess.run([str(harness), str(lenovo)], capture_output=True, timeout=30)
        assert r_len.returncode == 0, r_len.stderr

    # Empty file succeeds cleanly; directory rejected with exit 2
    with tempfile.TemporaryDirectory() as td:
        empty = Path(td) / "empty.bin"
        empty.write_bytes(b"")
        r_emp = subprocess.run([str(harness), str(empty)], capture_output=True, timeout=15)
        assert r_emp.returncode == 0
        r_dir = subprocess.run([str(harness), td], capture_output=True, timeout=15)
        assert r_dir.returncode == 2
