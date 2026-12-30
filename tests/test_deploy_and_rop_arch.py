#!/usr/bin/env python3
"""
Tests for:
- generate_rop.py multi-arch choices (including mips)
- deploy.sh macOS (Darwin) branch using a fake brew on Linux
- assemble_payload.py still accepts --arch
- uefi_key_tool / build_rop_payload flags still parse
"""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
DEPLOY = ROOT / "deploy.sh"


def test_generate_rop_accepts_mips():
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        blob = td / "mod.bin"
        blob.write_bytes(b"\x00" * 64)
        out = td / "rop"
        r = subprocess.run(
            [sys.executable, str(SCRIPTS / "generate_rop.py"),
             "--arch", "mips", str(blob), "-o", str(out)],
            capture_output=True, text=True, timeout=60,
        )
        assert r.returncode == 0, r.stderr
        assert (out / "gadgets.txt").is_file()
        assert (out / "chain_stub.py").is_file()


def test_generate_rop_rejects_unknown_arch():
    with tempfile.TemporaryDirectory() as td:
        blob = Path(td) / "mod.bin"
        blob.write_bytes(b"\x00" * 16)
        r = subprocess.run(
            [sys.executable, str(SCRIPTS / "generate_rop.py"),
             "--arch", "not-an-arch", str(blob)],
            capture_output=True, text=True,
        )
        assert r.returncode != 0


def test_deploy_sh_macos_branch_with_fake_brew():
    """Simulate Darwin + Homebrew on this host and ensure deploy.sh exits 0."""
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        bindir = td / "bin"
        bindir.mkdir()
        # fake uname -s -> Darwin
        uname = bindir / "uname"
        uname.write_text("#!/bin/sh\n[ \"$1\" = \"-s\" ] && echo Darwin || echo Darwin\n")
        uname.chmod(0o755)
        # fake brew: list succeeds (already installed), install is a no-op
        brew = bindir / "brew"
        brew.write_text(
            "#!/bin/sh\n"
            "echo \"[fake-brew] $*\" >&2\n"
            "exit 0\n"
        )
        brew.chmod(0o755)
        # fake python3 so deploy.sh does not attempt live network pip installs during unit tests
        py = bindir / "python3"
        py.write_text("#!/bin/sh\nexit 0\n")
        py.chmod(0o755)
        # fake ROP/harness binaries so the test stays fast, offline, and read-only
        for fake_cmd in ("ROPgadget", "ropper"):
            p = bindir / fake_cmd
            p.write_text("#!/bin/sh\nexit 0\n")
            p.chmod(0o755)
        env = os.environ.copy()
        env["PATH"] = f"{bindir}:{env.get('PATH', '')}"
        env["BOOTFUZZ_SKIP_HARNESS_BUILD"] = "1"
        r = subprocess.run(
            ["bash", str(DEPLOY)],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=60,
            env=env,
        )
        assert r.returncode == 0, r.stderr
        assert "Detected macOS" in r.stdout
        assert "macOS environment ready" in r.stdout


def test_deploy_sh_macos_without_brew_fails():
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        bindir = td / "bin"
        bindir.mkdir()
        uname = bindir / "uname"
        uname.write_text("#!/bin/sh\necho Darwin\n")
        uname.chmod(0o755)
        # no brew on PATH
        env = os.environ.copy()
        env["PATH"] = f"{bindir}:/usr/bin:/bin"  # fake uname, no brew
        r = subprocess.run(
            ["bash", str(DEPLOY)],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=30,
            env=env,
        )
        assert r.returncode != 0
        assert "Homebrew not found" in r.stdout


def test_assemble_payload_help():
    r = subprocess.run(
        [sys.executable, str(SCRIPTS / "assemble_payload.py"), "--help"],
        capture_output=True, text=True,
    )
    assert r.returncode == 0
    assert "--arch" in r.stdout


def test_build_rop_payload_write_mem_flags():
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        mod = td / "mod.bin"
        mod.write_bytes(b"\xc3" * 32 + b"SetVariable")
        out = td / "out"
        r = subprocess.run(
            [sys.executable, str(SCRIPTS / "build_rop_payload.py"),
             str(mod), "--goal", "write_mem",
             "--write-addr", "0x1000", "--write-value", "0x41",
             "-o", str(out)],
            capture_output=True, text=True, timeout=60,
        )
        assert r.returncode == 0, r.stderr
        assert (out / "final_payload.bin").is_file()
