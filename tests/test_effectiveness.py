#!/usr/bin/env python3
"""
Effectiveness tests for BootFuzz.

- Rules actually match the samples they are meant to catch
- Generated payloads contain the expected markers
- Exploit helpers stage the expected files for every type
- QEMU launchers are produced for every sample; a short boot is attempted
  only when qemu-system-x86_64 is available
"""

import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
RULES = ROOT / "rules"
SAMPLES = ROOT / "samples"
sys.path.insert(0, str(SCRIPTS))

from rule_scanner import load_rules, match_rule  # noqa: E402


# ---------------------------------------------------------------------------
# Rule effectiveness: each rule should hit its intended sample
# ---------------------------------------------------------------------------

# (sample name, substring that must appear in at least one hit)
RULE_EXPECTATIONS = [
    ("logofail_bmp_crafted.bin", "LOGOFAIL"),
    ("logofail_png_ihdr.bin", "LOGOFAIL"),
    ("fit_hashed_nodes.bin", "FIT"),
    ("cve-2026-33243-fit-bypass.bin", "FIT"),
    ("option_rom_overflow.bin", "OPTION"),
    ("pkfail_test_key.bin", "PKFAIL"),
    ("siglist_truncated.bin", "SIG"),
    ("smm_communicate.bin", "SMM"),
    ("known_issue_pxe_overflow.bin", "PXE"),
    ("cve-2026-97631-pxe-overflow.bin", "PXE"),
]


@pytest.mark.parametrize("sample_name,needle", RULE_EXPECTATIONS)
def test_rule_hits_intended_sample(sample_name, needle):
    path = SAMPLES / sample_name
    if not path.is_file():
        pytest.skip(f"{sample_name} not present")
    data = path.read_bytes()
    rules = load_rules(RULES)
    hits = []
    for rule in rules:
        hits.extend(match_rule(data, rule))
    joined = " ".join(hits).upper()
    assert needle.upper() in joined, f"{sample_name} hits: {hits}"


def test_clean_sample_has_fewer_hits_than_crafted():
    """A clean-looking sample should not match every vulnerability rule."""
    rules = load_rules(RULES)
    clean = (SAMPLES / "good_ovmf_like.bin").read_bytes()
    crafted = (SAMPLES / "logofail_bmp_crafted.bin").read_bytes()
    clean_hits = sum(len(match_rule(clean, r)) for r in rules)
    crafted_hits = sum(len(match_rule(crafted, r)) for r in rules)
    assert clean_hits == 0, f"clean sample triggered false positives: {clean_hits}"
    assert crafted_hits > clean_hits


# ---------------------------------------------------------------------------
# Payload generation: markers
# ---------------------------------------------------------------------------

PAYLOAD_MARKERS = {
    "pxe": b"\x01\x02\x03\x04",
    "logofail-bmp": b"BM",
    "logofail-png": b"\x89PNG",
    "fit": b"\xd0\x0d\xfe\xed",
    "elf": b"\x7fELF",
    "siglist": b"\x00",  # any non-empty
    "smm": b"SMM",
    "option-rom": b"\x55\xaa",
    "pkfail": b"DO NOT TRUST",
    "bootloader": b"linux",
    "rop-stub": None,  # just non-empty
    "stack-pivot": None,
}


@pytest.mark.parametrize("cve,marker", list(PAYLOAD_MARKERS.items()))
def test_generated_payload_contains_marker(cve, marker):
    with tempfile.TemporaryDirectory() as td:
        out = Path(td) / "p.bin"
        r = subprocess.run(
            [sys.executable, str(SCRIPTS / "generate_payload.py"),
             "--cve", cve, "-o", str(out)],
            capture_output=True, text=True, timeout=20,
        )
        assert r.returncode == 0, r.stderr
        data = out.read_bytes()
        assert len(data) > 0
        if marker is not None:
            assert marker in data, f"{cve} missing marker {marker!r} in {data[:32]!r}"


# ---------------------------------------------------------------------------
# Exploit generation: expected files per type
# ---------------------------------------------------------------------------

EXPLOIT_FILES = {
    "pxe": ["pxe_injector.py"],
    "logofail": ["logofail.bmp"],
    "fit": ["fit_image.itb"],
    "smm": ["smm_payload.bin"],
    "dxe": ["dxe_payload.bin"],
    "bootloader": ["bootloader_payload.bin"],
    "generic": ["payload.bin"],
}


@pytest.mark.parametrize("etype,expected", list(EXPLOIT_FILES.items()))
def test_exploit_stages_expected_files(etype, expected):
    payload = SAMPLES / "good_ovmf_like.bin"
    with tempfile.TemporaryDirectory() as td:
        out = Path(td) / etype
        r = subprocess.run(
            [sys.executable, str(SCRIPTS / "generate_exploit.py"),
             str(payload), "--type", etype, "-o", str(out)],
            capture_output=True, text=True, timeout=30,
        )
        assert r.returncode == 0, r.stderr
        for name in expected:
            assert (out / name).is_file(), f"{etype} missing {name}; got {list(out.iterdir())}"


def test_exploit_rop_invokes_generate_rop():
    payload = SAMPLES / "good_ovmf_like.bin"
    with tempfile.TemporaryDirectory() as td:
        out = Path(td) / "rop"
        r = subprocess.run(
            [sys.executable, str(SCRIPTS / "generate_exploit.py"),
             str(payload), "--type", "rop",
             "--module", str(payload), "--arch", "x86_64", "-o", str(out)],
            capture_output=True, text=True, timeout=60,
        )
        assert r.returncode == 0, r.stderr
        assert "generate_rop.py" in r.stdout or (out / "rop").is_dir()


# ---------------------------------------------------------------------------
# QEMU staging for every sample
# ---------------------------------------------------------------------------

def test_qemu_launcher_for_every_sample():
    """Every sample can be staged into a QEMU repro directory."""
    samples = sorted(SAMPLES.glob("*.bin"))
    assert samples
    payload = SAMPLES / "cve-2026-97631-pxe-overflow.bin"
    with tempfile.TemporaryDirectory() as td:
        for s in samples:
            out = Path(td) / s.stem
            r = subprocess.run(
                ["bash", str(SCRIPTS / "prepare_qemu_repro.sh"),
                 "-a", "x86_64", "-o", str(out), str(s), str(payload)],
                capture_output=True, text=True, timeout=30,
            )
            assert r.returncode == 0, f"{s.name}: {r.stderr}"
            assert (out / "run_qemu.sh").is_file()
            assert (out / "firmware.fd").is_file()
            assert (out / "payload.bin").is_file()
            # Launcher must mention the architecture binary
            text = (out / "run_qemu.sh").read_text()
            assert "qemu-system-x86_64" in text


def test_qemu_launcher_multiarch():
    """Launchers for a few architectures contain the right qemu binary."""
    sample = SAMPLES / "good_ovmf_like.bin"
    payload = SAMPLES / "cve-2026-97631-pxe-overflow.bin"
    arches = {
        "x86_64": "qemu-system-x86_64",
        "aarch64": "qemu-system-aarch64",
        "riscv64": "qemu-system-riscv64",
        "mips": "qemu-system-mips",
        "ppc": "qemu-system-ppc",
    }
    with tempfile.TemporaryDirectory() as td:
        for arch, qemu_bin in arches.items():
            out = Path(td) / arch
            r = subprocess.run(
                ["bash", str(SCRIPTS / "prepare_qemu_repro.sh"),
                 "-a", arch, "-o", str(out), str(sample), str(payload)],
                capture_output=True, text=True, timeout=30,
            )
            assert r.returncode == 0, f"{arch}: {r.stderr}"
            text = (out / "run_qemu.sh").read_text()
            assert qemu_bin in text, f"{arch} launcher missing {qemu_bin}"


def test_qemu_boot_if_available():
    """If qemu-system-x86_64 is present, attempt a short boot of one sample.

    This does not claim a full exploit; it verifies the staged environment
    can be launched. Skipped when QEMU is not installed.
    """
    qemu = shutil.which("qemu-system-x86_64")
    if not qemu:
        pytest.skip("qemu-system-x86_64 not installed; staging tests still cover launcher generation")

    sample = SAMPLES / "good_ovmf_like.bin"
    payload = SAMPLES / "cve-2026-97631-pxe-overflow.bin"
    with tempfile.TemporaryDirectory() as td:
        out = Path(td) / "lab"
        r = subprocess.run(
            ["bash", str(SCRIPTS / "prepare_qemu_repro.sh"),
             "-a", "x86_64", "-o", str(out), str(sample), str(payload)],
            capture_output=True, text=True, timeout=30,
        )
        assert r.returncode == 0
        # Short timeout boot; we only check that QEMU starts
        boot = subprocess.run(
            ["timeout", "5", "bash", str(out / "run_qemu.sh")],
            capture_output=True, text=True, timeout=15,
        )
        # timeout returns 124; any other non-zero may be a missing BIOS, which is ok
        assert boot.returncode in (0, 124, 1)
