#!/usr/bin/env python3
"""
Unit tests for key management, PKfail verification, and LogoFAIL / PKfail samples.

Covers:
- Presence and basic integrity of CERT/CC AMI test Platform Keys under keys/
- verify_pkfail.py local detection of known indicators on test keys and samples
- Rule scanner hits for LogoFAIL and PKfail patterns on synthetic samples
  and on the real Lenovo IdeaPad Slim 3 BIOS image (CVE-2023-40238)
- Non-crashing behavior of verify_pkfail.py on a clean sample
"""

import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
RULES = ROOT / "rules"
SAMPLES = ROOT / "samples"
KEYS = ROOT / "keys"
sys.path.insert(0, str(SCRIPTS))

from rule_scanner import load_rules, match_rule  # noqa: E402


EXPECTED_KEY_FILES = [
    "AmiTestPk00.p7",
    "AmiTestPk01.p7",
    "AmiTestPk02.p7",
    "AmiTestPk03.p7",
    "Ami-windowspk_content.bin",
    "CERTCC_README.md",
]


def test_keys_directory_contains_expected_files():
    """keys/ must contain the CERT/CC AMI test Platform Key material."""
    assert KEYS.is_dir(), "keys/ directory missing"
    for name in EXPECTED_KEY_FILES:
        path = KEYS / name
        assert path.is_file(), f"missing {name}"
        assert path.stat().st_size > 0, f"{name} is empty"


def test_verify_pkfail_detects_indicators_on_test_keys():
    """verify_pkfail.py must report DO NOT TRUST / AMI Test PK on AmiTestPk*.p7."""
    for name in ("AmiTestPk00.p7", "AmiTestPk01.p7", "AmiTestPk02.p7", "AmiTestPk03.p7"):
        path = KEYS / name
        result = subprocess.run(
            [sys.executable, str(SCRIPTS / "verify_pkfail.py"), str(path)],
            capture_output=True,
            text=True,
            timeout=30,
        )
        # Script returns non-zero when indicators are found (warning status)
        assert result.returncode != 0, f"expected non-zero for {name}"
        out = result.stdout + result.stderr
        assert "DO NOT TRUST" in out or "AMI Test PK" in out, f"no indicator in {name}: {out}"
        assert "PKfail" in out or "untrusted" in out.lower()


def test_verify_pkfail_detects_on_synthetic_sample():
    """Synthetic pkfail_test_key.bin must trigger the local checker."""
    path = SAMPLES / "pkfail_test_key.bin"
    assert path.is_file()
    result = subprocess.run(
        [sys.executable, str(SCRIPTS / "verify_pkfail.py"), str(path)],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode != 0
    out = result.stdout + result.stderr
    assert "DO NOT TRUST" in out
    assert "AMI Test PK" in out


def test_verify_pkfail_clean_sample_has_no_strong_indicators():
    """A clean-looking sample should not be reported as containing the AMI test PK."""
    path = SAMPLES / "good_ovmf_like.bin"
    assert path.is_file()
    result = subprocess.run(
        [sys.executable, str(SCRIPTS / "verify_pkfail.py"), str(path)],
        capture_output=True,
        text=True,
        timeout=30,
    )
    out = result.stdout + result.stderr
    # Clean sample must not claim the full AMI test PK subject
    assert "DO NOT TRUST - AMI Test PK" not in out
    assert "AMI Test PK" not in out


def test_logofail_and_pkfail_rules_hit_synthetic_samples():
    """LogoFAIL and PKfail rules must match their intended synthetic samples."""
    rules = load_rules(RULES)
    cases = [
        ("logofail_bmp_crafted.bin", "LOGOFAIL"),
        ("logofail_png_ihdr.bin", "LOGOFAIL"),
        ("pkfail_test_key.bin", "PKFAIL"),
    ]
    for sample_name, needle in cases:
        data = (SAMPLES / sample_name).read_bytes()
        hits = []
        for rule in rules:
            hits.extend(match_rule(data, rule))
        joined = " ".join(hits).upper()
        assert needle.upper() in joined, f"{sample_name} hits: {hits}"


def test_lenovo_ideapad_image_hits_logofail_and_pk_related_rules():
    """
    The real Lenovo IdeaPad Slim 3 BIOS (LTCN25WW) is known to contain
    BmpDecoderDxe vulnerable to LogoFAIL (CVE-2023-40238).
    The scanner must report LogoFAIL and related Secure Boot / PK patterns.
    """
    path = SAMPLES / "lenovo_ideapad_slim3_15iah8_ltcn25ww_vulnerable.fd"
    if not path.is_file():
        pytest.skip("Lenovo vulnerable BIOS image not present")
    data = path.read_bytes()
    rules = load_rules(RULES)
    hits = []
    for rule in rules:
        hits.extend(match_rule(data, rule))
    joined = " ".join(hits).upper()
    assert "LOGOFAIL" in joined, f"expected LogoFAIL hit, got: {hits}"
    # The image also contains common Secure Boot / PK related strings
    assert "PK" in joined or "SECUREBOOT" in joined or "PKFAIL" in joined


def test_verify_pkfail_help_and_missing_file():
    """Script must respond to --help and reject a missing target cleanly."""
    result = subprocess.run(
        [sys.executable, str(SCRIPTS / "verify_pkfail.py"), "--help"],
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert result.returncode == 0
    assert "pk.fail" in result.stdout.lower() or "PKfail" in result.stdout

    missing = SCRIPTS / "does_not_exist.fd"
    result = subprocess.run(
        [sys.executable, str(SCRIPTS / "verify_pkfail.py"), str(missing)],
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert result.returncode != 0
    assert "not a file" in result.stderr.lower() or "error" in result.stderr.lower()
