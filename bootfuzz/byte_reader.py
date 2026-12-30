"""
ByteReader – bounds-checked, zero-copy-capable sequential binary reader.

Supports bytes, bytearray, memoryview, and mmap-backed file reading for
memory-efficient parsing of untrusted firmware and SPI flash dumps.
"""

from __future__ import annotations

import mmap
import struct
import uuid
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator, Optional, Union

BufferLike = Union[bytes, bytearray, memoryview]


class ByteReader:
    """Bounds-checked sequential and random-access reader over a binary buffer."""

    def __init__(self, data: Union[BufferLike, Path, str]):
        if isinstance(data, (Path, str)):
            self._view = memoryview(Path(data).read_bytes())
        elif isinstance(data, memoryview):
            self._view = data if (data.format == "B" and data.ndim == 1) else data.cast("B")
        else:
            self._view = memoryview(bytes(data))
        self._pos: int = 0

    def close(self) -> None:
        """Release the underlying memoryview (required before closing an mmap)."""
        self._view.release()

    @classmethod
    @contextmanager
    def open_file(cls, path: Union[Path, str]) -> Iterator["ByteReader"]:
        """Open a file using read-only mmap (falls back cleanly for empty files)."""
        p = Path(path)
        if not p.is_file():
            raise FileNotFoundError(f"not a regular file: {p}")
        size = p.stat().st_size
        if size == 0:
            yield cls(b"")
            return
        with p.open("rb") as fh:
            mm = mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ)
            try:
                mv = memoryview(mm)
                reader = cls(mv)
                try:
                    yield reader
                finally:
                    reader.close()
                    mv.release()
            finally:
                mm.close()

    def __len__(self) -> int:
        return len(self._view)

    @property
    def pos(self) -> int:
        return self._pos

    @property
    def remaining(self) -> int:
        return len(self._view) - self._pos

    def seek(self, offset: int) -> None:
        if offset < 0 or offset > len(self._view):
            raise ValueError(f"seek out of range: {offset} (size={len(self._view)})")
        self._pos = offset

    def _validate_range(self, start: int, length: int, op: str) -> None:
        if start < 0:
            raise ValueError(f"{op}: negative offset {start}")
        if length < 0:
            raise ValueError(f"{op}: negative length {length}")
        if start > len(self._view) or length > len(self._view) - start:
            raise ValueError(
                f"{op} out of range: need {length} byte(s) at offset {start}, "
                f"buffer size is {len(self._view)}"
            )

    def read(self, length: int) -> bytes:
        """Read exactly `length` bytes from the current position or raise ValueError."""
        self._validate_range(self._pos, length, "read")
        chunk = self._view[self._pos : self._pos + length].tobytes()
        self._pos += length
        return chunk

    def read_u8(self) -> int:
        return self.read(1)[0]

    def read_u16_le(self) -> int:
        return struct.unpack("<H", self.read(2))[0]

    def read_u16_be(self) -> int:
        return struct.unpack(">H", self.read(2))[0]

    def read_u24_le(self) -> int:
        raw = self.read(3)
        return raw[0] | (raw[1] << 8) | (raw[2] << 16)

    def read_u32_le(self) -> int:
        return struct.unpack("<I", self.read(4))[0]

    def read_u32_be(self) -> int:
        return struct.unpack(">I", self.read(4))[0]

    def read_u64_le(self) -> int:
        return struct.unpack("<Q", self.read(8))[0]

    def read_guid_le(self) -> str:
        return str(uuid.UUID(bytes_le=self.read(16)))

    def peek(self, length: int, offset: Optional[int] = None) -> bytes:
        """Read `length` bytes without advancing position."""
        pos = self._pos if offset is None else offset
        self._validate_range(pos, length, "peek")
        return self._view[pos : pos + length].tobytes()

    def slice(self, start: int, length: int) -> bytes:
        """Absolute bounds-checked slice."""
        self._validate_range(start, length, "slice")
        return self._view[start : start + length].tobytes()

    def u16_le_at(self, offset: int) -> int:
        self._validate_range(offset, 2, "u16_le_at")
        return struct.unpack_from("<H", self._view, offset)[0]

    def u24_le_at(self, offset: int) -> int:
        raw = self.slice(offset, 3)
        return raw[0] | (raw[1] << 8) | (raw[2] << 16)

    def u32_le_at(self, offset: int) -> int:
        self._validate_range(offset, 4, "u32_le_at")
        return struct.unpack_from("<I", self._view, offset)[0]

    def u64_le_at(self, offset: int) -> int:
        self._validate_range(offset, 8, "u64_le_at")
        return struct.unpack_from("<Q", self._view, offset)[0]

    def guid_le_at(self, offset: int) -> str:
        return str(uuid.UUID(bytes_le=self.slice(offset, 16)))
