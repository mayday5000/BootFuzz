#!/usr/bin/env python3
"""Tests for rules added from public boot / BYOVD / hypervisor research."""
import sys
from pathlib import Path
import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from rule_scanner import load_rules, match_rule

RULES = ROOT / "rules"
SAMPLES = ROOT / "samples"

@pytest.mark.parametrize("sample,needle", [
    ("byovd_monitor_marker.bin", "BYOVD"),
    ("mbr_bootkit_sector.bin", "BOOTKIT"),
    ("hypervisor_svm_vmx.bin", "HYPERVISOR"),
    ("measured_boot_tpm.bin", "MEASURED"),
])
def test_new_rule_hits_sample(sample, needle):
    data = (SAMPLES / sample).read_bytes()
    hits = []
    for rule in load_rules(RULES):
        hits.extend(match_rule(data, rule))
    joined = " ".join(hits).upper()
    assert needle in joined, hits

def test_real_siv_driver_hits_byovd():
    path = SAMPLES / "byovd" / "SIVX64.sys"
    if not path.is_file():
        pytest.skip("SIVX64.sys not present")
    data = path.read_bytes()
    hits = []
    for rule in load_rules(RULES):
        hits.extend(match_rule(data, rule))
    assert any("BYOVD" in h.upper() for h in hits)


def test_generate_payload_new_classes():
    import subprocess, sys, tempfile
    from pathlib import Path
    scripts = Path(__file__).resolve().parents[1] / "scripts"
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        for cls in ("byovd", "mbr-bootkit", "hypervisor", "measured-boot"):
            out = td / f"{cls}.bin"
            r = subprocess.run(
                [sys.executable, str(scripts / "generate_payload.py"), "--cve", cls, "-o", str(out)],
                capture_output=True, text=True,
            )
            assert r.returncode == 0, r.stderr
            assert out.is_file() and out.stat().st_size > 0
