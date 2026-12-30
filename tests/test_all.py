#!/usr/bin/env python3
"""
Unit tests for BootFuzz rules, samples, and scripts.

Covers:
- Every YAML rule loads and can be scanned
- Every sample exists and is processable
- Every Python script responds to --help and produces expected output on a sample
- Shell script prepare_qemu_repro.sh accepts -h and can stage a directory
"""

import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
RULES = ROOT / "rules"
SAMPLES = ROOT / "samples"

# Ensure scripts are importable
sys.path.insert(0, str(SCRIPTS))


# ---------------------------------------------------------------------------
# Rules
# ---------------------------------------------------------------------------

def test_all_rules_load():
    """Every YAML rule file loads without error."""
    import yaml
    rule_files = sorted(RULES.glob("*.yml"))
    assert rule_files, "no rules found"
    for rf in rule_files:
        data = yaml.safe_load(rf.read_text())
        assert data is not None, f"{rf.name} is empty"
        assert isinstance(data, dict), f"{rf.name} is not a mapping"


def test_rule_scanner_loads_all():
    """rule_scanner.load_rules returns one entry per file."""
    from rule_scanner import load_rules
    rules = load_rules(RULES)
    assert len(rules) >= 10, f"expected at least 10 rules, got {len(rules)}"
    for r in rules:
        assert "name" in r or "meta" in r


def test_rule_scanner_on_samples():
    """Scanning every sample against all rules does not raise."""
    from rule_scanner import load_rules, match_rule
    rules = load_rules(RULES)
    samples = sorted(SAMPLES.glob("*.bin"))
    assert samples
    for s in samples:
        data = s.read_bytes()
        for rule in rules:
            hits = match_rule(data, rule)
            assert isinstance(hits, list)


def test_known_samples_match_expected_rules():
    """A few known samples should produce at least one hit."""
    from rule_scanner import load_rules, match_rule
    rules = load_rules(RULES)
    expectations = {
        "logofail_bmp_crafted.bin": True,
        "pkfail_test_key.bin": True,
        "fit_hashed_nodes.bin": True,
        "option_rom_overflow.bin": True,
        "siglist_truncated.bin": True,
        "smm_communicate.bin": True,
    }
    for name, should_hit in expectations.items():
        path = SAMPLES / name
        if not path.is_file():
            continue
        data = path.read_bytes()
        total = sum(len(match_rule(data, r)) for r in rules)
        if should_hit:
            assert total > 0, f"{name} matched no rules"


# ---------------------------------------------------------------------------
# Samples
# ---------------------------------------------------------------------------

def test_all_samples_exist_and_nonempty():
    samples = sorted(SAMPLES.glob("*.bin"))
    assert len(samples) >= 10
    for s in samples:
        assert s.stat().st_size > 0, f"{s.name} is empty"


def test_samples_are_readable():
    for s in sorted(SAMPLES.glob("*.bin")):
        data = s.read_bytes()
        assert isinstance(data, bytes)


# ---------------------------------------------------------------------------
# Scripts: --help
# ---------------------------------------------------------------------------

PY_SCRIPTS = [
    "afl_harness.py",
    "analyze_crash.py",
    "assemble_payload.py",
    "binwalk_handoff.py",
    "build_rop_payload.py",
    "byte_reader.py",
    "craft_attack_flash.py",
    "ffs_fv_scanner.py",
    "gdb_load_symbol.py",
    "generate_exploit.py",
    "generate_payload.py",
    "generate_rop.py",
    "ghidra_loader.py",
    "rule_scanner.py",
    "simple_fuzzer.py",
    "uefi_extract.py",
    "uefi_key_tool.py",
    "verify_pkfail.py",
]


@pytest.mark.parametrize("name", PY_SCRIPTS)
def test_script_help(name):
    r = subprocess.run(
        [sys.executable, str(SCRIPTS / name), "--help"],
        capture_output=True, text=True, timeout=30,
    )
    assert r.returncode == 0, f"{name} --help failed: {r.stderr}"
    assert "usage" in r.stdout.lower()


def test_prepare_qemu_help():
    r = subprocess.run(
        ["bash", str(SCRIPTS / "prepare_qemu_repro.sh"), "-h"],
        capture_output=True, text=True, timeout=15,
    )
    assert r.returncode == 0
    assert "Usage" in r.stdout or "usage" in r.stdout.lower()


# ---------------------------------------------------------------------------
# Scripts: functional
# ---------------------------------------------------------------------------

def test_analyze_crash_on_sample():
    sample = SAMPLES / "good_ovmf_like.bin"
    with tempfile.TemporaryDirectory() as td:
        report = Path(td) / "r.md"
        r = subprocess.run(
            [sys.executable, str(SCRIPTS / "analyze_crash.py"),
             str(sample), "--report", str(report)],
            capture_output=True, text=True, timeout=30,
        )
        assert r.returncode == 0, r.stderr
        assert report.is_file()
        assert (Path(td) / "r.json").is_file() or report.with_suffix(".json").is_file()


def test_analyze_crash_ghidra_config():
    sample = SAMPLES / "good_ovmf_like.bin"
    with tempfile.TemporaryDirectory() as td:
        cfg = Path(td) / "cfg.json"
        r = subprocess.run(
            [sys.executable, str(SCRIPTS / "analyze_crash.py"),
             "--arch", "x86_64", "--ghidra-config", str(cfg),
             str(sample), "--report", str(Path(td) / "r.md")],
            capture_output=True, text=True, timeout=30,
        )
        assert r.returncode == 0, r.stderr
        assert cfg.is_file()


def test_simple_fuzzer():
    sample = SAMPLES / "good_ovmf_like.bin"
    with tempfile.TemporaryDirectory() as td:
        r = subprocess.run(
            [sys.executable, str(SCRIPTS / "simple_fuzzer.py"),
             str(sample), "-n", "3", "-o", td],
            capture_output=True, text=True, timeout=30,
        )
        assert r.returncode == 0, r.stderr
        mutants = list(Path(td).glob("mutant_*.bin"))
        assert len(mutants) == 3


def test_simple_fuzzer_afl_flags():
    sample = SAMPLES / "good_ovmf_like.bin"
    with tempfile.TemporaryDirectory() as td:
        r = subprocess.run(
            [sys.executable, str(SCRIPTS / "simple_fuzzer.py"),
             str(sample), "-n", "1", "--afl", "--libafl", "-o", td],
            capture_output=True, text=True, timeout=30,
        )
        assert r.returncode == 0
        assert "AFL++" in r.stdout or "libAFL" in r.stdout


def test_generate_payload_all_cves():
    cves = [
        "pxe", "logofail-bmp", "logofail-png", "fit", "elf",
        "siglist", "smm", "option-rom", "pkfail", "bootloader",
        "rop-stub", "stack-pivot",
    ]
    with tempfile.TemporaryDirectory() as td:
        for cve in cves:
            out = Path(td) / f"{cve}.bin"
            r = subprocess.run(
                [sys.executable, str(SCRIPTS / "generate_payload.py"),
                 "--cve", cve, "-o", str(out)],
                capture_output=True, text=True, timeout=20,
            )
            assert r.returncode == 0, f"{cve}: {r.stderr}"
            assert out.is_file() and out.stat().st_size > 0


def test_generate_exploit_types():
    payload = SAMPLES / "good_ovmf_like.bin"
    types = ["pxe", "logofail", "fit", "smm", "dxe", "bootloader", "generic"]
    with tempfile.TemporaryDirectory() as td:
        for t in types:
            out = Path(td) / t
            r = subprocess.run(
                [sys.executable, str(SCRIPTS / "generate_exploit.py"),
                 str(payload), "--type", t, "-o", str(out)],
                capture_output=True, text=True, timeout=30,
            )
            assert r.returncode == 0, f"{t}: {r.stderr}"
            assert out.is_dir()


def test_generate_exploit_rop_calls_generate_rop():
    payload = SAMPLES / "good_ovmf_like.bin"
    with tempfile.TemporaryDirectory() as td:
        out = Path(td) / "rop"
        r = subprocess.run(
            [sys.executable, str(SCRIPTS / "generate_exploit.py"),
             str(payload), "--type", "rop",
             "--module", str(payload), "--arch", "x86_64",
             "-o", str(out)],
            capture_output=True, text=True, timeout=60,
        )
        assert r.returncode == 0, r.stderr
        assert (out / "rop" / "gadgets.txt").is_file() or (out / "rop_payload.bin").is_file()


def test_generate_rop():
    sample = SAMPLES / "good_ovmf_like.bin"
    with tempfile.TemporaryDirectory() as td:
        r = subprocess.run(
            [sys.executable, str(SCRIPTS / "generate_rop.py"),
             "--arch", "x86_64", str(sample), "-o", td],
            capture_output=True, text=True, timeout=60,
        )
        assert r.returncode == 0, r.stderr
        assert (Path(td) / "gadgets.txt").is_file()
        assert (Path(td) / "chain_stub.py").is_file()


def test_ghidra_loader():
    sample = SAMPLES / "good_ovmf_like.bin"
    with tempfile.TemporaryDirectory() as td:
        cfg = Path(td) / "cfg.json"
        r = subprocess.run(
            [sys.executable, str(SCRIPTS / "ghidra_loader.py"),
             "--arch", "x86_64", str(sample), "-o", str(cfg)],
            capture_output=True, text=True, timeout=30,
        )
        assert r.returncode == 0, r.stderr
        assert cfg.is_file()
        import json
        data = json.loads(cfg.read_text())
        assert "processor" in data or "arch" in data or len(data) > 0


def test_assemble_payload():
    with tempfile.TemporaryDirectory() as td:
        out = Path(td) / "p.bin"
        r = subprocess.run(
            [sys.executable, str(SCRIPTS / "assemble_payload.py"),
             "--arch", "x86_64", "-o", str(out)],
            input="nop\nret\n",
            capture_output=True, text=True, timeout=20,
        )
        assert r.returncode == 0, r.stderr
        assert out.is_file() and out.stat().st_size > 0


def test_prepare_qemu_stages_directory():
    sample = SAMPLES / "good_ovmf_like.bin"
    payload = SAMPLES / "cve-2026-97631-pxe-overflow.bin"
    with tempfile.TemporaryDirectory() as td:
        r = subprocess.run(
            ["bash", str(SCRIPTS / "prepare_qemu_repro.sh"),
             "-a", "x86_64", "-o", td, str(sample), str(payload)],
            capture_output=True, text=True, timeout=30,
        )
        assert r.returncode == 0, r.stderr
        assert (Path(td) / "run_qemu.sh").is_file() or (Path(td) / "README_REPRO.md").is_file()


def test_rule_scanner_cli():
    sample = SAMPLES / "logofail_bmp_crafted.bin"
    r = subprocess.run(
        [sys.executable, str(SCRIPTS / "rule_scanner.py"),
         "--rules", str(RULES), str(sample)],
        capture_output=True, text=True, timeout=30,
    )
    assert r.returncode == 0, r.stderr
    assert "match" in r.stdout.lower() or "Scanned" in r.stdout


def test_byte_reader_import():
    from byte_reader import ByteReader
    br = ByteReader(b"\x01\x02\x03\x04")
    assert br.read_u8() == 1
    assert br.read_u16_le() == 0x0302
