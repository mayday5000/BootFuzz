#!/usr/bin/env python3
"""Tests for uefi_key_tool.py"""

from __future__ import annotations

import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"


def test_placeholder_pk():
    with tempfile.TemporaryDirectory() as td:
        out = Path(td) / "pk.bin"
        r = subprocess.run(
            [sys.executable, str(SCRIPTS / "uefi_key_tool.py"),
             "--var", "PK", "--placeholder", "-o", str(out)],
            capture_output=True, text=True,
        )
        assert r.returncode == 0, r.stderr
        assert out.is_file()
        data = out.read_bytes()
        assert b"BOOTFUZZ-TEST-PK" in data
        assert len(data) > 16


def test_wrap_input_file():
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        src = td / "cert.der"
        src.write_bytes(b"\x30\x82" + b"FAKECERT" * 4)
        out = td / "db.bin"
        r = subprocess.run(
            [sys.executable, str(SCRIPTS / "uefi_key_tool.py"),
             "--var", "db", "--input", str(src), "-o", str(out)],
            capture_output=True, text=True,
        )
        assert r.returncode == 0, r.stderr
        assert out.stat().st_size > src.stat().st_size


def test_ami_test_pk_copy():
    with tempfile.TemporaryDirectory() as td:
        out = Path(td) / "ami.p7"
        r = subprocess.run(
            [sys.executable, str(SCRIPTS / "uefi_key_tool.py"),
             "--var", "PK", "--use-ami-test-pk", "-o", str(out)],
            capture_output=True, text=True,
        )
        # succeeds only when keys/ is present
        if r.returncode == 0:
            assert out.is_file()
            assert b"DO NOT TRUST" in out.read_bytes() or out.stat().st_size > 100
