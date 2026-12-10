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
