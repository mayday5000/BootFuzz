#!/usr/bin/env python3
"""Smoke tests for ByteReader."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
from byte_reader import ByteReader

def test_basic():
    r = ByteReader(b"\x01\x02\x03\x04\x05")
    assert r.read_u8() == 1
    assert r.read_u16_le() == 0x0302
    assert r.remaining == 2
    print("[+] basic read OK")

def test_truncated():
    r = ByteReader(b"\x01\x02")
    try:
        r.read(4)
        raise SystemExit("expected truncation error")
    except ValueError:
        print("[+] truncation detected OK")

if __name__ == "__main__":
    test_basic()
    test_truncated()
    print("[+] all ByteReader tests passed")
