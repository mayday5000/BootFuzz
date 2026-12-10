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


def test_ffs_scanner_finds_fvh():
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        blob = td / "fw.bin"
        blob.write_bytes(b"\x00" * 16 + b"_FVH" + b"\x00" * 8)
        r = subprocess.run(
            [sys.executable, str(SCRIPTS / "ffs_fv_scanner.py"), str(blob)],
            capture_output=True, text=True,
        )
        assert r.returncode == 0
        assert "_FVH" in r.stdout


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
        assert "fv_signatures" in r.stdout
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
