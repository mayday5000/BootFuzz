#!/usr/bin/env python3
"""
Unit tests for the ready-made QEMU disk scripts.

- generate_qemu_disks.sh creates the expected images
- check_qemu_disks.sh detects missing images and invokes the generator
- both scripts are idempotent

qcow2 generation requires qemu-img; tests skip those checks when it is absent.
"""

import os
import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
GEN = SCRIPTS / "generate_qemu_disks.sh"
CHECK = SCRIPTS / "check_qemu_disks.sh"

EXPECTED_RAW = [
    "fat_payload_x64.img",
    "fat_payload_aarch64.img",
    "fat_payload_riscv64.img",
    "ovmf_vars_x64.fd",
]
EXPECTED_QCOW2 = [
    "fat_payload_x64.qcow2",
    "fat_payload_aarch64.qcow2",
    "fat_payload_riscv64.qcow2",
]

HAS_QEMU_IMG = shutil.which("qemu-img") is not None
EXPECTED = EXPECTED_RAW + (EXPECTED_QCOW2 if HAS_QEMU_IMG else [])


@pytest.fixture
def isolated_tree():
    """Copy the two scripts into a temp tree so they write under samples/qemu_disks."""
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        scripts = td / "scripts"
        scripts.mkdir()
        samples = td / "samples" / "qemu_disks"
        samples.mkdir(parents=True)
        shutil.copy(GEN, scripts / "generate_qemu_disks.sh")
        shutil.copy(CHECK, scripts / "check_qemu_disks.sh")
        # make them executable
        os.chmod(scripts / "generate_qemu_disks.sh", 0o755)
        os.chmod(scripts / "check_qemu_disks.sh", 0o755)
        yield td, samples


def test_generate_creates_expected_images(isolated_tree):
    td, samples = isolated_tree
    r = subprocess.run(
        ["bash", str(td / "scripts" / "generate_qemu_disks.sh")],
        cwd=td,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert r.returncode == 0, r.stderr
    for name in EXPECTED:
        path = samples / name
        assert path.is_file(), f"missing {name}"
        assert path.stat().st_size > 0
    if not HAS_QEMU_IMG:
        # Confirm the script warned about missing qemu-img
        assert "qemu-img not found" in r.stderr


def test_generate_is_idempotent(isolated_tree):
    td, samples = isolated_tree
    subprocess.run(["bash", str(td / "scripts" / "generate_qemu_disks.sh")],
                   cwd=td, check=True, timeout=60)
    first = {n: (samples / n).stat().st_size for n in EXPECTED}
    subprocess.run(["bash", str(td / "scripts" / "generate_qemu_disks.sh")],
                   cwd=td, check=True, timeout=60)
    second = {n: (samples / n).stat().st_size for n in EXPECTED}
    assert first == second


def test_check_invokes_generator_when_missing(isolated_tree):
    td, samples = isolated_tree
    # disks absent
    r = subprocess.run(
        ["bash", str(td / "scripts" / "check_qemu_disks.sh")],
        cwd=td,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert r.returncode == 0, r.stderr
    for name in EXPECTED:
        assert (samples / name).is_file()


def test_check_noop_when_present(isolated_tree):
    td, samples = isolated_tree
    subprocess.run(["bash", str(td / "scripts" / "generate_qemu_disks.sh")],
                   cwd=td, check=True, timeout=60)
    # touch a marker so we can see the check does not rewrite unnecessarily
    marker = samples / "fat_payload_x64.img"
    mtime = marker.stat().st_mtime
    r = subprocess.run(
        ["bash", str(td / "scripts" / "check_qemu_disks.sh")],
        cwd=td,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert r.returncode == 0
    assert marker.is_file()
    assert marker.stat().st_mtime == mtime
    # Verify FAT16 boot signature 0x55AA is present in generated raw disk
    sector0 = marker.read_bytes()[:512]
    assert sector0[510:512] == b"\x55\xaa"
    assert b"FAT16" in sector0


def test_help_flags():
    for script in ("generate_qemu_disks.sh", "check_qemu_disks.sh"):
        r = subprocess.run(["bash", str(SCRIPTS / script), "-h"], capture_output=True, text=True)
        assert r.returncode == 0, r.stderr
        assert "format" in r.stdout.lower()


@pytest.mark.skipif(not HAS_QEMU_IMG, reason="qemu-img not installed; qcow2 generation skipped")
def test_generate_qcow2_only(isolated_tree):
    td, samples = isolated_tree
    r = subprocess.run(
        ["bash", str(td / "scripts" / "generate_qemu_disks.sh"), "-f", "qcow2"],
        cwd=td, capture_output=True, text=True, timeout=60,
    )
    assert r.returncode == 0, r.stderr
    for name in EXPECTED_QCOW2:
        path = samples / name
        assert path.is_file(), f"missing {name}"
        # qcow2 magic
        assert path.read_bytes()[:4] == b"QFI\xfb"
