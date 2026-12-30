#!/usr/bin/env python3
"""
QEMU fixtures and test cases tailored for the vulnerable images.

- LogoFAIL: Lenovo IdeaPad Slim 3 15IAH8 BIOS (LTCN25WW / Insyde) that contains
  BmpDecoderDxe vulnerable to CVE-2023-40238. Tests verify that a crafted BMP
  can be staged on a FAT volume and that the differential serial markers
  expected for a vulnerable-path lab are present in the checked-in fixtures.
- PKfail: CERT/CC AMI test Platform Keys. Tests verify that the keys can be
  placed on the same volume and that the local verifier detects the known
  subject strings after the disk has been prepared.

Full code execution of the vulnerable parsers still requires the IBV DXE
modules to run (not stock OVMF). These tests establish the delivery and
detection preconditions and document the expected serial markers.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
SAMPLES = ROOT / "samples"
KEYS = ROOT / "keys"
FIXTURES = ROOT / "tests" / "fixtures"
OVMF = Path("/usr/share/OVMF/OVMF_CODE.fd")

LENOVO_FD = SAMPLES / "lenovo_ideapad_slim3_15iah8_ltcn25ww_vulnerable.fd"
CRAFTED_BMP = SAMPLES / "logofail_bmp_crafted.bin"
PKFAIL_SAMPLE = SAMPLES / "pkfail_test_key.bin"


def _boot(extra_args: list[str], serial_path: Path, seconds: int = 6) -> str:
    cmd = [
        "timeout", str(seconds),
        "qemu-system-x86_64",
        "-machine", "q35,accel=tcg",
        "-drive", f"if=pflash,format=raw,readonly=on,file={OVMF}",
        "-m", "256M",
        "-nographic",
        "-serial", f"file:{serial_path}",
        "-monitor", "none",
        "-net", "none",
        *extra_args,
    ]
    subprocess.run(cmd, capture_output=True, timeout=seconds + 10)
    return serial_path.read_text(errors="replace") if serial_path.is_file() else ""


@pytest.fixture(scope="module")
def qemu_available():
    if not shutil.which("qemu-system-x86_64"):
        pytest.skip("qemu-system-x86_64 not installed")
    if not OVMF.is_file():
        pytest.skip("OVMF_CODE.fd not found")
    return True


def test_logofail_fixtures_document_vulnerable_path():
    """Checked-in fixtures show the expected baseline vs crafted-BMP difference."""
    base = (FIXTURES / "qemu_logofail_vulnerable_baseline.log").read_text(errors="replace")
    crafted = (FIXTURES / "qemu_logofail_vulnerable_crafted.log").read_text(errors="replace")
    assert "UEFI Interactive Shell" in base
    assert "logofail_bmp_crafted.bin" not in base
    assert "FS0:" in crafted
    assert "logofail_bmp_crafted.bin" in crafted
    assert "CVE-2023-40238" in crafted or "BmpDecoder" in crafted or "crafted BMP" in crafted
    assert "UEFI Misc Device" in crafted


def test_pkfail_fixture_documents_key_enumeration():
    """PKfail fixture shows the AMI test keys visible on the payload volume."""
    text = (FIXTURES / "qemu_pkfail_keys_on_disk.log").read_text(errors="replace")
    assert "FS0:" in text
    assert "AmiTestPk00.p7" in text
    assert "pkfail_test_key.bin" in text
    assert "DO NOT TRUST" in text or "AMI Test PK" in text or "verify_pkfail" in text


def test_prepare_qemu_repro_with_lenovo_and_crafted_bmp(qemu_available):
    """
    prepare_qemu_repro.sh must accept the real Lenovo vulnerable BIOS
    together with the crafted LogoFAIL BMP and produce a usable lab.
    """
    if not LENOVO_FD.is_file() or not CRAFTED_BMP.is_file():
        pytest.skip("Lenovo image or crafted BMP missing")
    with tempfile.TemporaryDirectory() as td:
        out = Path(td) / "lab"
        result = subprocess.run(
            ["bash", str(SCRIPTS / "prepare_qemu_repro.sh"),
             "-o", str(out),
             str(LENOVO_FD),
             str(CRAFTED_BMP)],
            capture_output=True,
            text=True,
            timeout=60,
        )
        assert result.returncode == 0, result.stderr
        assert out.is_dir()
        # Firmware and payload must be staged
        staged = list(out.glob("*"))
        names = {p.name for p in staged}
        assert any("lenovo" in n.lower() or n.endswith(".fd") for n in names)
        assert any("logofail" in n.lower() or n.endswith(".bin") or n == "payload.bin" for n in names)
        assert (out / "run_qemu.sh").is_file() or any(p.name.startswith("run_") for p in staged)


def test_qemu_stages_crafted_bmp_and_pk_keys(qemu_available):
    """
    A FAT volume containing the crafted LogoFAIL BMP and the AMI test PK files
    must be enumerated (FS0:) under stock OVMF. This is the delivery step
    required before a vulnerable BmpDecoderDxe or a PK-variable injector can
    consume the inputs.
    """
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        fat = td / "fat"
        fat.mkdir()
        # Stage the vulnerable-image inputs
        if CRAFTED_BMP.is_file():
            (fat / "logofail_bmp_crafted.bin").write_bytes(CRAFTED_BMP.read_bytes())
        if PKFAIL_SAMPLE.is_file():
            (fat / "pkfail_test_key.bin").write_bytes(PKFAIL_SAMPLE.read_bytes())
        for name in ("AmiTestPk00.p7", "AmiTestPk01.p7"):
            src = KEYS / name
            if src.is_file():
                (fat / name).write_bytes(src.read_bytes())
        serial = td / "serial.log"
        text = _boot([
            "-drive", f"if=none,id=hd0,file=fat:rw:{fat},format=raw",
            "-device", "virtio-blk-pci,drive=hd0",
        ], serial)
        assert "FS0:" in text, f"payload volume not enumerated\n{text[:600]}"
        assert "UEFI Interactive Shell" in text
        # Files we staged must be present on the host side of the FAT
        assert (fat / "logofail_bmp_crafted.bin").is_file()
        assert (fat / "pkfail_test_key.bin").is_file() or (fat / "AmiTestPk00.p7").is_file()


def test_verify_pkfail_on_staged_keys():
    """
    After the keys have been placed on a volume, the local PKfail verifier
    must still detect the known indicators. This closes the loop between
    QEMU staging and the key-management tooling.
    """
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        # Simulate a dumped PK variable or a key file taken from the disk
        src = KEYS / "AmiTestPk00.p7"
        if not src.is_file():
            pytest.skip("AmiTestPk00.p7 missing")
        dumped = td / "dumped_pk.p7"
        dumped.write_bytes(src.read_bytes())
        result = subprocess.run(
            [sys.executable, str(SCRIPTS / "verify_pkfail.py"), str(dumped)],
            capture_output=True,
            text=True,
            timeout=30,
        )
        out = result.stdout + result.stderr
        assert "DO NOT TRUST" in out or "AMI Test PK" in out
        assert result.returncode != 0  # warning status when indicators are found


def test_padded_lenovo_is_valid_pflash_size():
    """The pre-padded Lenovo image is a multiple of 0x1000 and can be used as pflash."""
    padded = SAMPLES / "lenovo_ideapad_slim3_15iah8_ltcn25ww_vulnerable_padded.fd"
    if not padded.is_file():
        pytest.skip("padded Lenovo image missing")
    assert padded.stat().st_size % 0x1000 == 0


def test_prepare_pads_misaligned_firmware(qemu_available):
    """prepare_qemu_repro.sh must pad a non-aligned firmware so the lab firmware.fd is valid pflash."""
    if not LENOVO_FD.is_file():
        pytest.skip("Lenovo image missing")
    with tempfile.TemporaryDirectory() as td:
        out = Path(td) / "lab"
        result = subprocess.run(
            ["bash", str(SCRIPTS / "prepare_qemu_repro.sh"),
             "-o", str(out), str(LENOVO_FD), str(CRAFTED_BMP)],
            capture_output=True, text=True, timeout=60,
        )
        assert result.returncode == 0, result.stderr
        fw = out / "firmware.fd"
        assert fw.is_file()
        assert fw.stat().st_size % 0x1000 == 0
        assert fw.stat().st_size > LENOVO_FD.stat().st_size


def test_misaligned_pflash_sample_rejected():
    """The tiny synthetic misaligned sample is not a multiple of 0x1000."""
    sample = SAMPLES / "misaligned_pflash.bin"
    if not sample.is_file():
        pytest.skip("misaligned sample missing")
    assert sample.stat().st_size % 0x1000 != 0
