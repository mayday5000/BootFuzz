#!/usr/bin/env python3
"""
Unit tests for build_rop_payload.py

Covers:
- interesting-function scanner (ASCII + UTF-16LE)
- chain construction for each goal
- CLI list mode and missing-file handling
- presence of generated files
"""

from __future__ import annotations

import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
sys.path.insert(0, str(SCRIPTS))

from build_rop_payload import (  # noqa: E402
    find_interesting_functions,
    build_chain,
    pick_pop_ret,
)


def test_find_interesting_ascii_and_utf16():
    data = b"prefix SetVariable middle" + "GetVariable".encode("utf-16le") + b"tail"
    hits = find_interesting_functions(data)
    names = [n.split()[0] for n, _ in hits]
    assert "SetVariable" in names
    assert "GetVariable" in names


def test_find_interesting_empty():
    assert find_interesting_functions(b"\x00" * 64) == []


def test_pick_pop_ret_prefers_pop():
    gadgets = [(0x10, "ret"), (0x20, "pop rdi; ret"), (0x30, "nop")]
    off, text = pick_pop_ret(gadgets)
    assert off == 0x20
    assert "pop" in text


def test_build_chain_list_returns_empty():
    payload, expl = build_chain("list", [], [], "x86_64", None, None, None, b"")
    assert payload == b""
    assert "list-only" in expl


def test_build_chain_call_with_gadget():
    gadgets = [(0x1000, "pop rdi; ret")]
    payload, expl = build_chain("call", gadgets, [], "x86_64", 0x2000, None, None, b"")
    assert len(payload) > 0
    assert "0x1000" in expl or "0x2000" in expl


def test_build_chain_shellcode_appends():
    gadgets = [(0x1000, "ret")]
    sc = b"\x90\x90\xcc"
    payload, _ = build_chain("shellcode", gadgets, [], "x86_64", None, None, None, sc)
    assert payload.endswith(sc)


def test_build_chain_no_gadget_placeholder():
    payload, expl = build_chain("call", [], [], "x86_64", 0x1, None, None, b"")
    assert len(payload) >= 16
    assert "placeholder" in expl.lower() or "No usable" in expl


def test_cli_list_mode_and_missing_file():
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        # missing file
        r = subprocess.run(
            [sys.executable, str(SCRIPTS / "build_rop_payload.py"), str(td / "nope.bin")],
            capture_output=True, text=True,
        )
        assert r.returncode != 0

        # tiny module with a known string
        mod = td / "mod.bin"
        mod.write_bytes(b"MZ" + b"\x00" * 32 + b"SetVariable" + b"\xc3" * 16)
        out = td / "out"
        r = subprocess.run(
            [sys.executable, str(SCRIPTS / "build_rop_payload.py"),
             str(mod), "--arch", "x86_64", "--goal", "list", "-o", str(out)],
            capture_output=True, text=True, timeout=60,
        )
        assert r.returncode == 0, r.stderr
        assert (out / "interesting_functions.txt").is_file()
        text = (out / "interesting_functions.txt").read_text()
        assert "SetVariable" in text
        assert (out / "README_ROP_PAYLOAD.txt").is_file()


def test_cli_call_goal_emits_bin():
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        mod = td / "mod.bin"
        # include a simple ret so Capstone may see something; even if not, builder falls back
        mod.write_bytes(b"\x90" * 64 + b"\xc3" + b"AllocatePool")
        out = td / "out"
        r = subprocess.run(
            [sys.executable, str(SCRIPTS / "build_rop_payload.py"),
             str(mod), "--goal", "call", "--call-target", "0x1000", "-o", str(out)],
            capture_output=True, text=True, timeout=60,
        )
        assert r.returncode == 0, r.stderr
        assert (out / "final_payload.bin").is_file()
        assert (out / "final_payload.bin").stat().st_size > 0


def test_interactive_helpers_importable():
    from build_rop_payload import (
        interactive_setvariable,
        interactive_smm,
        interactive_call,
        COMMON_VARIABLES,
    )
    assert len(COMMON_VARIABLES) >= 5
    # interactive_call with empty list
    assert interactive_call([]) is None


def test_cli_smm_goal_noninteractive():
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        mod = td / "mod.bin"
        mod.write_bytes(b"SmmCommunicate" + b"\xc3" * 8)
        out = td / "out"
        r = subprocess.run(
            [sys.executable, str(SCRIPTS / "build_rop_payload.py"),
             str(mod), "--goal", "smm", "-o", str(out)],
            capture_output=True, text=True, timeout=60,
        )
        assert r.returncode == 0, r.stderr
        assert (out / "final_payload.bin").is_file()
