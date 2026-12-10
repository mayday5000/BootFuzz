#!/usr/bin/env python3
"""
uefi_image.py

Helpers for SPI flash and UEFI image inspection:

  - Intel Flash Descriptor region map
  - PE32 / TE header summary
  - UTF-16LE UI section names
  - NVRAM variable stores (VSS and NVAR) for Secure Boot keys
  - A small built-in GUID name table, plus an optional CSV

Used by ffs_fv_scanner.py. Bad or truncated structures return empty results.
"""

from __future__ import annotations

import struct
import uuid
from pathlib import Path

IFD_SIG = b"\x5A\xA5\xF0\x0F"

IFD_REGIONS = {
    0: "Flash Descriptor",
    1: "BIOS",
    2: "Intel ME",
    3: "GbE",
    4: "Platform Data",
    5: "Device Expansion 1",
    6: "Device Expansion 2",
    7: "Device Expansion 3",
    8: "Embedded Controller",
}

MACHINES = {0x014C: "x86", 0x8664: "x64", 0x0EBC: "EBC", 0xAA64: "ARM64"}
SUBSYSTEMS = {10: "EFI_APP", 11: "EFI_BOOT_DRIVER", 12: "EFI_RUNTIME_DRIVER", 13: "EFI_ROM"}

# A short built-in map. An optional CSV extends it.
KNOWN_GUIDS = {
    "1ba0062e-c779-4582-8566-336ae8f78f09": "VolumeTopFile",
    "cef5b9a3-476d-497f-9fdc-e98143e0422c": "NVRAM_VariableStore",
    "fff12b8d-7696-4c8b-a985-2747075b4f50": "SystemNvDataFvGuid",
    "8c8ce578-8a3d-4f1c-9935-896185c32dd3": "FFSv2",
    "5473c07a-3dcb-4dca-bd6f-1e9689e7349a": "FFSv3",
    "fc510ee7-ffdc-11d4-bd41-0080c73c8881": "PciBusDxe",
}

SECURE_BOOT_NAMES = {"PK", "KEK", "db", "dbx", "dbt", "dbr", "SecureBoot", "SetupMode"}


def load_guid_names(csv_path: Path | None) -> dict[str, str]:
    names = dict(KNOWN_GUIDS)
    if csv_path is None or not csv_path.is_file():
        return names
    for line in csv_path.read_text(encoding="utf-8", errors="ignore").splitlines():
        parts = line.strip().split(",", 1)
        if len(parts) != 2:
            continue
        try:
            names[str(uuid.UUID(parts[0].strip())).lower()] = parts[1].strip()
        except ValueError:
            continue
    return names


def guid_name(guid: str, names: dict[str, str]) -> str | None:
    return names.get(guid.lower())


def parse_ifd(data: bytes) -> list[dict]:
    """Return Intel Flash Descriptor regions, or [] if no descriptor is present."""
    if len(data) < 0x14:
        return []
    if data[0x10:0x14] == IFD_SIG:
        base = 0x10
    elif data[0:4] == IFD_SIG:
        base = 0
    else:
        return []
    if base + 8 > len(data):
        return []
    flmap0 = struct.unpack_from("<I", data, base + 4)[0]
    frba = ((flmap0 >> 16) & 0xFF) << 4
    nr = (flmap0 >> 24) & 0x07
    count = 16 if nr == 0 else nr + 1
    regions = []
    for idx in range(count):
        off = frba + idx * 4
        if off + 4 > len(data):
            break
        flreg = struct.unpack_from("<I", data, off)[0]
        start = (flreg & 0x7FFF) << 12
        limit = (((flreg >> 16) & 0x7FFF) << 12) | 0xFFF
        if start > limit or start >= len(data):
            continue
        end = min(limit, len(data) - 1)
        regions.append({
            "index": idx,
            "name": IFD_REGIONS.get(idx, f"Region_{idx}"),
            "base": start,
            "limit": end,
            "size": end - start + 1,
        })
    return regions


def file_status(state: int, polarity_ff: bool) -> str:
    """Map an FFS state byte to ACTIVE / DELETED / MARKED_FOR_UPDATE / INCOMPLETE."""
    norm = (state ^ 0xFF) & 0xFF if polarity_ff else state
    if norm & 0x10:
        return "DELETED"
    if norm & 0x08:
        return "MARKED_FOR_UPDATE"
    if not (norm & 0x04):
        return "INCOMPLETE"
    return "ACTIVE"


def ui_name(payload: bytes) -> str | None:
    """Decode a UI section payload (UTF-16LE, NUL terminated)."""
    if len(payload) < 2:
        return None
    text = payload.decode("utf-16le", errors="ignore").rstrip("\x00").strip()
    return text or None


def inspect_executable(sec_type: int, payload: bytes) -> dict | None:
    """Summarise a PE32/PE32+ or TE section. Returns None if the header is not valid."""
    if sec_type == 0x10 and payload[:2] == b"MZ" and len(payload) >= 0x40:
        pe_off = struct.unpack_from("<I", payload, 0x3C)[0]
        if pe_off + 24 > len(payload) or payload[pe_off:pe_off + 4] != b"PE\x00\x00":
            return None
        machine, nsec = struct.unpack_from("<HH", payload, pe_off + 4)
        magic = struct.unpack_from("<H", payload, pe_off + 24)[0]
        entry = struct.unpack_from("<I", payload, pe_off + 40)[0]
        subsys = struct.unpack_from("<H", payload, pe_off + 92)[0] if pe_off + 94 <= len(payload) else 0
        return {
            "format": "PE32+" if magic == 0x20B else "PE32",
            "arch": MACHINES.get(machine, f"0x{machine:04x}"),
            "subsystem": SUBSYSTEMS.get(subsys, f"0x{subsys:02x}"),
            "entry": entry,
            "sections": nsec,
        }
    if sec_type == 0x12 and payload[:2] == b"VZ" and len(payload) >= 40:
        machine, _nsec, subsys, stripped, entry, _base_low, image_base = struct.unpack_from(
            "<HBBHIIQ", payload, 2
        )
        return {
            "format": "TE",
            "arch": MACHINES.get(machine, f"0x{machine:04x}"),
            "subsystem": SUBSYSTEMS.get(subsys, f"0x{subsys:02x}"),
            "entry": entry,
            "stripped_size": stripped,
            "image_base": image_base,
        }
    return None


def parse_nvram(data: bytes) -> list[dict]:
    """Find VSS and NVAR stores and return variable records (name, guid, size)."""
    found = []
    # Authenticated / standard variable store: signature "VSS" or "VSS2".
    for sig in (b"VSS2", b"VSS\x00"):
        start = 0
        while True:
            idx = data.find(sig, start)
            if idx < 0:
                break
            start = idx + 1
            found.extend(_walk_vss(data, idx))
    # AMI NVAR store.
    start = 0
    while True:
        idx = data.find(b"NVAR", start)
        if idx < 0:
            break
        start = idx + 4
        rec = _parse_nvar(data, idx)
        if rec:
            found.append(rec)
    return found


def _walk_vss(data: bytes, offset: int) -> list[dict]:
    """Walk a variable store that starts with a VSS header."""
    records = []
    if offset + 28 > len(data):
        return records
    # Header: sig(4) size(4) format(1) state(1) reserved(2) reserved1(4)
    size = struct.unpack_from("<I", data, offset + 4)[0]
    if size < 28 or offset + size > len(data):
        size = len(data) - offset
    pos = offset + 28  # past the store header; variable headers follow
    end = min(offset + size, len(data))
    for _ in range(4096):
        if pos + 20 > end:
            break
        start_id = struct.unpack_from("<H", data, pos)[0]
        if start_id == 0xFFFF or start_id == 0x0000:
            break
        state = data[pos + 2]
        attributes = struct.unpack_from("<I", data, pos + 4)[0]
        name_size = struct.unpack_from("<I", data, pos + 12)[0]
        data_size = struct.unpack_from("<I", data, pos + 16)[0]
        vendor = data[pos + 20:pos + 36]
        if len(vendor) < 16 or name_size > 1024 or data_size > 1_048_576:
            break
        name_off = pos + 36
        if name_off + name_size > end:
            break
        try:
            name = data[name_off:name_off + name_size].decode("utf-16le", errors="ignore").rstrip("\x00")
        except Exception:
            name = ""
        rec_size = 36 + name_size + data_size
        # Align to 4.
        rec_size = (rec_size + 3) & ~3
        records.append({
            "store": "VSS",
            "offset": pos,
            "name": name,
            "guid": str(uuid.UUID(bytes_le=vendor)),
            "attributes": attributes,
            "state": state,
            "data_size": data_size,
            "secure_boot": name in SECURE_BOOT_NAMES,
        })
        pos += rec_size
    return records


def _parse_nvar(data: bytes, offset: int) -> dict | None:
    """Parse one AMI NVAR record."""
    if offset + 8 > len(data) or data[offset:offset + 4] != b"NVAR":
        return None
    size = struct.unpack_from("<H", data, offset + 4)[0]
    if size < 8 or offset + size > len(data):
        return None
    # Name is a NUL-terminated ASCII string after the fixed header when the
    # GUID bit is clear. Layout varies; take a best-effort ASCII name.
    body = data[offset + 6:offset + size]
    name = ""
    if body:
        end = body.find(b"\x00")
        raw = body[:end] if end >= 0 else body[:32]
        try:
            name = raw.decode("ascii")
        except UnicodeDecodeError:
            name = ""
    return {
        "store": "NVAR",
        "offset": offset,
        "name": name,
        "size": size,
        "secure_boot": name in SECURE_BOOT_NAMES,
    }
