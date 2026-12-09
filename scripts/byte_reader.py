#!/usr/bin/env python3
"""
ByteReader – bounds-checked sequential reader for BootFuzz.

Python equivalent of the earlier C++ helper. Used by analysis tools and tests
when they need safe, offset-aware reads from untrusted boot images.
"""

from pathlib import Path
from typing import Optional


class ByteReader:
    """Owns a byte buffer and provides bounds-checked reads."""

    def __init__(self, data: bytes | Path | str):
        if isinstance(data, (Path, str)):
            self._data = Path(data).read_bytes()
        else:
            self._data = bytes(data)
        self._pos = 0

    def __len__(self) -> int:
        return len(self._data)

    @property
    def remaining(self) -> int:
        return len(self._data) - self._pos

    def seek(self, offset: int) -> None:
        if offset < 0 or offset > len(self._data):
            raise ValueError(f"seek out of range: {offset}")
        self._pos = offset

    def read(self, length: int) -> bytes:
        """Read exactly `length` bytes from the current position or raise."""
        if length < 0:
            raise ValueError("negative length")
        if self._pos + length > len(self._data):
            raise ValueError(
                f"truncated read: need {length} bytes at offset {self._pos}, "
                f"only {self.remaining} remaining"
            )
        chunk = self._data[self._pos : self._pos + length]
        self._pos += length
        return chunk

    def read_u8(self) -> int:
        return self.read(1)[0]

    def read_u16_le(self) -> int:
        return int.from_bytes(self.read(2), "little")

    def read_u32_le(self) -> int:
        return int.from_bytes(self.read(4), "little")

    def read_u64_le(self) -> int:
        return int.from_bytes(self.read(8), "little")

    def peek(self, length: int, offset: Optional[int] = None) -> bytes:
        """Read without advancing the position."""
        pos = self._pos if offset is None else offset
        if pos < 0 or pos + length > len(self._data):
            raise ValueError("peek out of range")
        return self._data[pos : pos + length]

    def slice(self, start: int, length: int) -> bytes:
        """Absolute bounds-checked slice."""
        if start < 0 or length < 0 or start + length > len(self._data):
            raise ValueError("slice out of range")
        return self._data[start : start + length]


def main() -> None:
    import argparse
    parser = argparse.ArgumentParser(description="ByteReader smoke test / hex dump helper")
    parser.add_argument("input", type=Path)
    parser.add_argument("--offset", type=lambda x: int(x, 0), default=0)
    parser.add_argument("--length", type=int, default=16)
    args = parser.parse_args()

    reader = ByteReader(args.input)
    chunk = reader.slice(args.offset, args.length)
    print(f"[+] {args.input.name}: {len(reader)} bytes")
    print(f"[+] slice @ 0x{args.offset:x} ({args.length} bytes): {chunk.hex()}")


if __name__ == "__main__":
    main()
