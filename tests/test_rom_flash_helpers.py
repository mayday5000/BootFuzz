#!/usr/bin/env python3
"""Tests for craft_attack_flash, ffs_fv_scanner, and gdb_load_symbol."""
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"


def test_craft_attack_flash_splices():
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        tmpl = td / "t.bin"
        pay = td / "p.bin"
        out = td / "out.bin"
        tmpl.write_bytes(b"A" * 32)
        pay.write_bytes(b"XYZ")
        r = subprocess.run(
            [sys.executable, str(SCRIPTS / "craft_attack_flash.py"),
             str(tmpl), str(pay), "-o", str(out), "--offset", "0x10"],
            capture_output=True, text=True,
        )
        assert r.returncode == 0, r.stderr
        data = out.read_bytes()
        assert data[0x10:0x13] == b"XYZ"
        assert data[:0x10] == b"A" * 16


def test_ffs_scanner_walks_volume():
    import struct
    import uuid
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        name = uuid.UUID("12345678-1234-5678-1234-56789abcdef0").bytes_le
        section = bytes((8, 0, 0, 0x19)) + b"DATA"
        ffs_size = 24 + len(section)
        ffs = name + struct.pack("<H", 0) + bytes([0x01, 0x00]) + bytes((ffs_size, 0, 0)) + bytes([0xF8]) + section
        header_len = 0x48
        fv_len = header_len + len(ffs)
        header = bytearray(header_len)
        header[0x10:0x20] = uuid.UUID("8c8ce578-8a3d-4f1c-9935-896185c32dd3").bytes_le
        struct.pack_into("<Q", header, 0x20, fv_len)
        header[0x28:0x2C] = b"_FVH"
        header[0x2C:0x30] = (0x800).to_bytes(4, "little")
        struct.pack_into("<H", header, 0x30, header_len)
        header[0x37] = 2
        struct.pack_into("<II", header, 0x40, 0, 0)
        blob = td / "fw.bin"
        blob.write_bytes(bytes(header) + ffs)
        r = subprocess.run(
            [sys.executable, str(SCRIPTS / "ffs_fv_scanner.py"), "--sections", "--json", str(blob)],
            capture_output=True, text=True,
        )
        assert r.returncode == 0, r.stderr
        assert "12345678-1234-5678-1234-56789abcdef0" in r.stdout
        assert "RAW" in r.stdout


def test_gdb_load_symbol_emits_command():
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        sym = td / "mod.efi"
        sym.write_bytes(b"MZ")
        r = subprocess.run(
            [sys.executable, str(SCRIPTS / "gdb_load_symbol.py"),
             str(sym), "--base", "0x10000000"],
            capture_output=True, text=True,
        )
        assert r.returncode == 0
        assert "add-symbol-file" in r.stdout
        assert "0x10000000" in r.stdout


def test_craft_extends_past_end():
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        tmpl = td / "t.bin"
        pay = td / "p.bin"
        out = td / "out.bin"
        tmpl.write_bytes(b"AB")
        pay.write_bytes(b"XYZ")
        r = subprocess.run(
            [sys.executable, str(SCRIPTS / "craft_attack_flash.py"),
             str(tmpl), str(pay), "-o", str(out), "--offset", "4"],
            capture_output=True, text=True,
        )
        assert r.returncode == 0, r.stderr
        data = out.read_bytes()
        assert data[:2] == b"AB"
        assert data[2:4] == b"\x00\x00"
        assert data[4:7] == b"XYZ"


def test_craft_rejects_missing_template():
    r = subprocess.run(
        [sys.executable, str(SCRIPTS / "craft_attack_flash.py"),
         "/no/such/template.bin", "/no/such/payload.bin"],
        capture_output=True, text=True,
    )
    assert r.returncode != 0


def test_ffs_json_and_no_hits():
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        empty = td / "empty.bin"
        empty.write_bytes(b"\x00" * 32)
        r = subprocess.run(
            [sys.executable, str(SCRIPTS / "ffs_fv_scanner.py"), "--json", str(empty)],
            capture_output=True, text=True,
        )
        assert r.returncode == 0
        assert "volumes" in r.stdout
        assert "[]" in r.stdout


def test_gdb_rejects_missing_file():
    r = subprocess.run(
        [sys.executable, str(SCRIPTS / "gdb_load_symbol.py"),
         "/no/such/mod.efi", "--base", "0x1000"],
        capture_output=True, text=True,
    )
    assert r.returncode != 0


def test_firmware_key_rule_hits_pem():
    sys.path.insert(0, str(SCRIPTS))
    from rule_scanner import load_rules, match_rule
    data = b"-----BEGIN CERTIFICATE-----\nMIIB"
    hits = []
    for rule in load_rules(ROOT / "rules"):
        hits.extend(match_rule(data, rule))
    assert any("FIRMWARE-KEY" in h.upper() or "BEGIN" in h.upper() for h in hits)


def test_extract_writes_module():
    import struct
    import uuid
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        name = uuid.UUID("12345678-1234-5678-1234-56789abcdef0").bytes_le
        section = bytes((8, 0, 0, 0x19)) + b"DATA"
        ffs_size = 24 + len(section)
        ffs = name + struct.pack("<H", 0) + bytes([0x01, 0x00]) + bytes((ffs_size, 0, 0)) + bytes([0xF8]) + section
        header = bytearray(0x48)
        header[0x10:0x20] = uuid.UUID("8c8ce578-8a3d-4f1c-9935-896185c32dd3").bytes_le
        struct.pack_into("<Q", header, 0x20, 0x48 + len(ffs))
        header[0x28:0x2C] = b"_FVH"
        header[0x2C:0x30] = (0x800).to_bytes(4, "little")
        struct.pack_into("<H", header, 0x30, 0x48)
        header[0x37] = 2
        blob = td / "fw.bin"
        blob.write_bytes(bytes(header) + ffs)
        out = td / "mods"
        r = subprocess.run(
            [sys.executable, str(SCRIPTS / "ffs_fv_scanner.py"),
             "--extract", "1", "-o", str(out), str(blob)],
            capture_output=True, text=True,
        )
        assert r.returncode == 0, r.stderr
        files = list(out.glob("*.bin"))
        assert len(files) == 1
        assert (out / "INDEX.txt").is_file()


def test_optional_tools_missing():
    r = subprocess.run(
        [sys.executable, str(SCRIPTS / "uefi_extract.py"), "/no/such.bin"],
        capture_output=True, text=True,
    )
    assert r.returncode != 0
    r2 = subprocess.run(
        [sys.executable, str(SCRIPTS / "binwalk_handoff.py"), "/no/such.bin"],
        capture_output=True, text=True,
    )
    assert r2.returncode != 0


def test_analyze_dir():
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        (td / "mod.bin").write_bytes(b"\x90" * 16)
        r = subprocess.run(
            [sys.executable, str(SCRIPTS / "analyze_crash.py"),
             "--dir", str(td), "--arch", "x86_64", "--report", str(td / "out.md")],
            capture_output=True, text=True,
        )
        assert r.returncode == 0, r.stderr
        assert (td / "mod.md").is_file()


def test_rule_scanner_dir():
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        (td / "hit.bin").write_bytes(b"-----BEGIN CERTIFICATE-----\n")
        (td / "INDEX.txt").write_text("skip\n")
        r = subprocess.run(
            [sys.executable, str(SCRIPTS / "rule_scanner.py"),
             "--rules", str(ROOT / "rules"), "--dir", str(td), "--quiet"],
            capture_output=True, text=True,
        )
        assert "hit.bin" in r.stdout


def test_uefi_extract_missing_tool_exit():
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        blob = td / "fw.bin"
        blob.write_bytes(b"x")
        r = subprocess.run(
            [sys.executable, str(SCRIPTS / "uefi_extract.py"), str(blob)],
            capture_output=True, text=True,
            env={**dict(**__import__("os").environ), "PATH": "/usr/bin:/bin"},
        )
        # exit 2 when UEFIExtract is absent; any non-zero is acceptable if PATH still finds it
        assert r.returncode != 0 or "UEFIExtract" in r.stdout


def test_ffs_rejects_truncated_header():
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        blob = td / "bad.bin"
        blob.write_bytes(b"\x00" * 0x28 + b"_FVH" + b"\x00" * 4)
        r = subprocess.run(
            [sys.executable, str(SCRIPTS / "ffs_fv_scanner.py"), "--json", str(blob)],
            capture_output=True, text=True,
        )
        assert r.returncode == 0
        assert '"volumes": []' in r.stdout


def test_guid_defined_lzma_extract():
    import lzma
    import struct
    import uuid
    plain = b"HELLO-FV-MODULE" * 4
    comp = lzma.compress(plain, format=lzma.FORMAT_ALONE)
    guid = uuid.UUID("EE4E5898-3914-4259-9D6E-DC7BD79403CF").bytes_le
    data_off = 4 + 16 + 2 + 2
    payload = guid + struct.pack("<HH", data_off, 0) + comp
    total = 4 + len(payload)
    section = bytes((total & 0xFF, (total >> 8) & 0xFF, 0, 0x02)) + payload
    name = uuid.UUID("12345678-1234-5678-1234-56789abcdef0").bytes_le
    ffs_size = 24 + len(section)
    ffs = name + struct.pack("<H", 0) + bytes([0x07, 0x00]) + bytes((ffs_size & 0xFF, (ffs_size >> 8) & 0xFF, 0)) + bytes([0xF8]) + section
    header = bytearray(0x48)
    header[0x10:0x20] = uuid.UUID("8c8ce578-8a3d-4f1c-9935-896185c32dd3").bytes_le
    struct.pack_into("<Q", header, 0x20, 0x48 + len(ffs))
    header[0x28:0x2C] = b"_FVH"
    header[0x2C:0x30] = (0x800).to_bytes(4, "little")
    struct.pack_into("<H", header, 0x30, 0x48)
    header[0x37] = 2
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        blob = td / "fw.bin"
        blob.write_bytes(bytes(header) + ffs)
        out = td / "mods"
        r = subprocess.run(
            [sys.executable, str(SCRIPTS / "ffs_fv_scanner.py"),
             "--extract", "1", "-o", str(out), str(blob)],
            capture_output=True, text=True,
        )
        assert r.returncode == 0, r.stderr
        body = next(out.glob("*.bin")).read_bytes()
        assert body == plain


def test_efi_and_tiano_uniform():
    sys.path.insert(0, str(SCRIPTS))
    from efi_decompress import decompress_efi, decompress_tiano

    def build(text, pbit):
        bits = []
        def put(val, n):
            for i in range(n - 1, -1, -1):
                bits.append((val >> i) & 1)
        put(len(text), 16)
        put(0, 5); put(0, 5)
        put(0, 9); put(text[0], 9)
        put(0, pbit); put(0, pbit)
        while len(bits) % 8:
            bits.append(0)
        body = bytearray()
        for i in range(0, len(bits), 8):
            b = 0
            for j in range(8):
                b = (b << 1) | bits[i + j]
            body.append(b)
        return len(body).to_bytes(4, "little") + len(text).to_bytes(4, "little") + bytes(body)

    plain = b"Z" * 8
    assert decompress_efi(build(plain, 4)) == plain
    assert decompress_tiano(build(plain, 5)) == plain


def test_brotli_guid_section():
    import brotli
    import struct
    import uuid
    plain = b"BROTLI-MODULE-BYTES"
    comp = brotli.compress(plain)
    guid = uuid.UUID("3D532050-5CDA-4FD0-879E-0F7F630D5AFB").bytes_le
    data_off = 4 + 16 + 2 + 2
    payload = guid + struct.pack("<HH", data_off, 0) + comp
    total = 4 + len(payload)
    section = bytes((total & 0xFF, (total >> 8) & 0xFF, 0, 0x02)) + payload
    name = uuid.UUID("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee").bytes_le
    ffs_size = 24 + len(section)
    ffs = name + struct.pack("<H", 0) + bytes([0x07, 0x00]) + bytes((ffs_size & 0xFF, (ffs_size >> 8) & 0xFF, 0)) + bytes([0xF8]) + section
    header = bytearray(0x48)
    header[0x10:0x20] = uuid.UUID("8c8ce578-8a3d-4f1c-9935-896185c32dd3").bytes_le
    struct.pack_into("<Q", header, 0x20, 0x48 + len(ffs))
    header[0x28:0x2C] = b"_FVH"
    header[0x2C:0x30] = (0x800).to_bytes(4, "little")
    struct.pack_into("<H", header, 0x30, 0x48)
    header[0x37] = 2
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        blob = td / "fw.bin"
        blob.write_bytes(bytes(header) + ffs)
        out = td / "mods"
        r = subprocess.run(
            [sys.executable, str(SCRIPTS / "ffs_fv_scanner.py"),
             "--extract", "1", "-o", str(out), str(blob)],
            capture_output=True, text=True,
        )
        assert r.returncode == 0, r.stderr
        assert next(out.glob("*.bin")).read_bytes() == plain


def test_ifd_and_nvram_and_pe():
    sys.path.insert(0, str(SCRIPTS))
    from uefi_image import inspect_executable, parse_ifd, parse_nvram, ui_name

    # IFD at 0x10
    rom = bytearray(0x3000)
    rom[0x10:0x14] = b"\x5A\xA5\xF0\x0F"
    rom[0x14:0x18] = (2 << 16).to_bytes(4, "little")  # FRBA = 2 -> 0x20
    rom[0x20:0x24] = (0).to_bytes(4, "little")
    rom[0x24:0x28] = (0x0000 | (0x0001 << 16)).to_bytes(4, "little")  # base 0 limit 1
    regs = parse_ifd(bytes(rom))
    assert regs, regs

    # UI name
    assert ui_name("Hi\x00".encode("utf-16le")) == "Hi"

    # PE32 minimal (with valid SizeOfOptionalHeader)
    pe = bytearray(0xC0)
    pe[0:2] = b"MZ"
    pe[0x3C:0x40] = (0x40).to_bytes(4, "little")
    pe[0x40:0x44] = b"PE\x00\x00"
    pe[0x44:0x46] = (0x8664).to_bytes(2, "little")
    pe[0x54:0x56] = (0x60).to_bytes(2, "little")  # SizeOfOptionalHeader
    pe[0x58:0x5A] = (0x20B).to_bytes(2, "little")  # PE32+
    info = inspect_executable(0x10, bytes(pe))
    assert info and info["arch"] == "x64" and info["format"] == "PE32+"

    # Real EDK2 standard VARIABLE_STORE_HEADER (28B) + VARIABLE_HEADER (32B) with PK
    import uuid
    var_store_guid = uuid.UUID("ddcf3616-3275-4164-98b6-fe85707ffe7d").bytes_le
    name = "PK".encode("utf-16le") + b"\x00\x00"
    var_data = b"\x30\x82\x00\x04"
    rec = bytearray(32 + len(name) + len(var_data))
    rec[0:2] = (0x55AA).to_bytes(2, "little")       # StartId
    rec[2] = 0x3F                                    # VAR_ADDED
    rec[4:8] = (0x07).to_bytes(4, "little")          # Attributes
    rec[8:12] = len(name).to_bytes(4, "little")      # NameSize
    rec[12:16] = len(var_data).to_bytes(4, "little") # DataSize
    rec[16:32] = uuid.UUID("8be4df61-93ca-11d2-aa0d-00e098032b8c").bytes_le
    rec[32 : 32 + len(name)] = name
    rec[32 + len(name) :] = var_data

    store = bytearray(28 + len(rec))
    store[0:16] = var_store_guid
    store[16:20] = len(store).to_bytes(4, "little")
    store[20] = 0x5A  # FORMATTED
    store[21] = 0xFE  # HEALTHY
    store[28:] = rec
    recs = parse_nvram(bytes(store))
    assert any(r.get("name") == "PK" and r.get("secure_boot") for r in recs)


def test_fv_header_checksum():
    sys.path.insert(0, str(SCRIPTS))
    from ffs_fv_scanner import fv_header_checksum_ok
    # A zeroed header of even length sums to 0.
    hdr = bytearray(0x48)
    assert fv_header_checksum_ok(bytes(hdr), 0, 0x48)
    hdr[0] = 1
    assert not fv_header_checksum_ok(bytes(hdr), 0, 0x48)


def test_ffs_checksum_fixed():
    sys.path.insert(0, str(SCRIPTS))
    from ffs_fv_scanner import ffs_checksums
    # PI Spec: header checksum includes byte 16 and excludes bytes 17 and 23.
    blob = bytearray(32)
    blob[0] = 0x12
    blob[18] = 0x07  # DRIVER
    blob[20] = 32
    s = sum(blob[i] for i in range(24) if i not in (16, 17, 23)) & 0xFF
    blob[16] = (-s) & 0xFF
    blob[17] = 0xAA  # FFS_FIXED_CHECKSUM for polarity 1
    hdr_ok, data_ok = ffs_checksums(bytes(blob), 24, 0, True)
    assert hdr_ok and data_ok
    # Flipping byte 16 must fail header checksum verification!
    blob[16] ^= 0x01
    hdr_ok2, _ = ffs_checksums(bytes(blob), 24, 0, True)
    assert not hdr_ok2


def test_nested_lzma_walk():
    import lzma
    import struct
    import uuid
    # Inner UI section, then LZMA-wrap it as a GUID-defined section.
    ui = "Mod".encode("utf-16le") + b"\x00\x00"
    ui_sec = bytes((4 + len(ui), 0, 0, 0x15)) + ui
    comp = lzma.compress(ui_sec, format=lzma.FORMAT_ALONE)
    guid = uuid.UUID("EE4E5898-3914-4259-9D6E-DC7BD79403CF").bytes_le
    data_off = 4 + 16 + 2 + 2
    payload = guid + struct.pack("<HH", data_off, 0) + comp
    total = 4 + len(payload)
    section = bytes((total & 0xFF, (total >> 8) & 0xFF, 0, 0x02)) + payload
    name = uuid.UUID("12345678-1234-5678-1234-56789abcdef0").bytes_le
    ffs_size = 24 + len(section)
    ffs = name + struct.pack("<H", 0) + bytes([0x07, 0x00]) + bytes((ffs_size & 0xFF, (ffs_size >> 8) & 0xFF, 0)) + bytes([0xF8]) + section
    header = bytearray(0x48)
    header[0x10:0x20] = uuid.UUID("8c8ce578-8a3d-4f1c-9935-896185c32dd3").bytes_le
    struct.pack_into("<Q", header, 0x20, 0x48 + len(ffs))
    header[0x28:0x2C] = b"_FVH"
    header[0x2C:0x30] = (0x800).to_bytes(4, "little")
    struct.pack_into("<H", header, 0x30, 0x48)
    header[0x37] = 2
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        blob = td / "fw.bin"
        blob.write_bytes(bytes(header) + ffs)
        r = subprocess.run(
            [sys.executable, str(SCRIPTS / "ffs_fv_scanner.py"), "--sections", str(blob)],
            capture_output=True, text=True,
        )
        assert r.returncode == 0, r.stderr
        assert "nested=" in r.stdout


def test_afl_harness_and_fallback():
    sample = ROOT / "samples" / "good_ovmf_like.bin"
    r = subprocess.run(
        [sys.executable, str(SCRIPTS / "afl_harness.py"), str(sample)],
        capture_output=True, text=True,
    )
    assert r.returncode == 0
    with tempfile.TemporaryDirectory() as td:
        r2 = subprocess.run(
            [sys.executable, str(SCRIPTS / "simple_fuzzer.py"),
             str(sample), "-n", "1", "--afl", "--afl-seconds", "1", "-o", td],
            capture_output=True, text=True,
        )
        assert r2.returncode == 0
        assert "AFL++" in r2.stdout
        assert (Path(td) / "afl_in" / "seed.bin").is_file()


def test_afl_mode_selection():
    sys.path.insert(0, str(SCRIPTS))
    import simple_fuzzer
    mode, target = simple_fuzzer.select_afl_mode(Path("/no/such/harness"), "instrumented")
    assert mode in ("dumb", "qemu", "instrumented")
    assert target
    # Explicit qemu request without afl-qemu-trace falls back to dumb.
    mode_q, _ = simple_fuzzer.select_afl_mode(Path("/no/such/harness"), "qemu")
    assert mode_q in ("qemu", "dumb")
    mode_d, _ = simple_fuzzer.select_afl_mode(Path("/no/such/harness"), "dumb")
    assert mode_d == "dumb"


def test_c_harness_runs():
    import os
    binary = SCRIPTS / "afl_fv_harness"
    if not binary.is_file() or os.name == "nt":
        return
    sample = ROOT / "samples" / "good_ovmf_like.bin"
    with tempfile.TemporaryDirectory() as td:
        dest = Path(td) / "afl_fv_harness"
        dest.write_bytes(binary.read_bytes())
        dest.chmod(0o755)
        r = subprocess.run([str(dest), str(sample)], capture_output=True, text=True)
        assert r.returncode == 0, r.stderr
