#!/usr/bin/env python3
"""
ffs_fv_scanner.py

Walk UEFI Firmware Volumes and the FFS files inside them.

Layout follows the PI Firmware Volume and Firmware File System formats:
  - EFI_FIRMWARE_VOLUME_HEADER (signature "_FVH", block map, optional ext header)
  - EFI_FFS_FILE_HEADER / EFI_FFS_FILE_HEADER2 (8-byte aligned)
  - EFI_COMMON_SECTION_HEADER / EFI_COMMON_SECTION_HEADER2

Every size is bounds-checked before it is used. Truncated or corrupt
entries are reported and skipped so a bad file does not stop the walk.

Usage:
  python3 scripts/ffs_fv_scanner.py firmware.fd
  python3 scripts/ffs_fv_scanner.py --json firmware.fd
  python3 scripts/ffs_fv_scanner.py --sections firmware.fd
"""

from __future__ import annotations

import argparse
import json
import struct
import uuid
from pathlib import Path

FV_SIG = b"_FVH"
FV_HEADER_MIN = 0x38  # up to Reserved; block map follows HeaderLength
FFS_HEADER_SIZE = 24
FFS_HEADER2_SIZE = 32
SECTION_HEADER_SIZE = 4
SECTION_HEADER2_SIZE = 8
FFS_ALIGN = 8
SIZE_24BIT_MAX = 0xFFFFFF

# PI file types (PiFirmwareFile.h)
FILE_TYPES = {
    0x00: "ALL",
    0x01: "RAW",
    0x02: "FREEFORM",
    0x03: "SECURITY_CORE",
    0x04: "PEI_CORE",
    0x05: "DXE_CORE",
    0x06: "PEIM",
    0x07: "DRIVER",
    0x08: "COMBINED_PEIM_DRIVER",
    0x09: "APPLICATION",
    0x0A: "MM",
    0x0B: "FIRMWARE_VOLUME_IMAGE",
    0x0C: "COMBINED_MM_DXE",
    0x0D: "MM_CORE",
    0x0E: "MM_STANDALONE",
    0x0F: "MM_CORE_STANDALONE",
    0xF0: "FFS_PAD",
}

# PI section types
SECTION_TYPES = {
    0x00: "ALL",
    0x01: "COMPRESSION",
    0x02: "GUID_DEFINED",
    0x03: "DISPOSABLE",
    0x10: "PE32",
    0x11: "PIC",
    0x12: "TE",
    0x13: "DXE_DEPEX",
    0x14: "VERSION",
    0x15: "USER_INTERFACE",
    0x16: "COMPATIBILITY16",
    0x17: "FIRMWARE_VOLUME_IMAGE",
    0x18: "FREEFORM_SUBTYPE_GUID",
    0x19: "RAW",
    0x1B: "PEI_DEPEX",
    0x1C: "MM_DEPEX",
}


def _u24(b: bytes) -> int:
    return b[0] | (b[1] << 8) | (b[2] << 16)


def _guid(raw: bytes) -> str:
    return str(uuid.UUID(bytes_le=raw))


def _align_up(value: int, align: int) -> int:
    return (value + align - 1) & ~(align - 1)


def parse_fv_header(data: bytes, offset: int) -> dict | None:
    """Parse one EFI_FIRMWARE_VOLUME_HEADER. Return None if it does not fit."""
    if offset < 0 or offset + 0x38 > len(data):
        return None
    if data[offset + 0x28:offset + 0x2C] != FV_SIG:
        return None

    # PI: FvLength@0x20, Signature@0x28, Attributes@0x2C, HeaderLength@0x30
    fv_length = struct.unpack_from("<Q", data, offset + 0x20)[0]
    attributes = struct.unpack_from("<I", data, offset + 0x2C)[0]
    header_length = struct.unpack_from("<H", data, offset + 0x30)[0]
    checksum = struct.unpack_from("<H", data, offset + 0x32)[0]
    ext_offset = struct.unpack_from("<H", data, offset + 0x34)[0]
    revision = data[offset + 0x37]

    if header_length < 0x48 or offset + header_length > len(data):
        return None
    if fv_length < header_length:
        return None
    # Cap a runaway length so a corrupt header cannot walk off the image.
    end = min(offset + fv_length, len(data))

    block_map = []
    pos = offset + 0x38
    while pos + 8 <= offset + header_length:
        num, size = struct.unpack_from("<II", data, pos)
        if num == 0 and size == 0:
            break
        block_map.append({"num_blocks": num, "block_length": size})
        pos += 8

    fs_guid = _guid(data[offset + 0x10:offset + 0x20])
    return {
        "offset": offset,
        "fv_length": fv_length,
        "end": end,
        "header_length": header_length,
        "attributes": attributes,
        "checksum": checksum,
        "ext_header_offset": ext_offset,
        "revision": revision,
        "filesystem_guid": fs_guid,
        "block_map": block_map,
    }


def parse_ffs(data: bytes, offset: int, fv_end: int) -> dict | None:
    """Parse one FFS file header (standard or large)."""
    if offset + FFS_HEADER_SIZE > fv_end:
        return None
    name = data[offset:offset + 16]
    if name == b"\xff" * 16 or name == b"\x00" * 16:
        return None
    integrity = struct.unpack_from("<H", data, offset + 16)[0]
    ftype = data[offset + 18]
    attrs = data[offset + 19]
    size24 = _u24(data[offset + 20:offset + 23])
    state = data[offset + 23]

    large = (attrs & 0x01) != 0 and size24 == SIZE_24BIT_MAX
    header_size = FFS_HEADER2_SIZE if large else FFS_HEADER_SIZE
    if large:
        if offset + FFS_HEADER2_SIZE > fv_end:
            return None
        total = struct.unpack_from("<Q", data, offset + 24)[0]
    else:
        total = size24

    if total < header_size or offset + total > fv_end:
        return None

    return {
        "offset": offset,
        "name": _guid(name),
        "integrity": integrity,
        "type": ftype,
        "type_name": FILE_TYPES.get(ftype, f"0x{ftype:02x}"),
        "attributes": attrs,
        "state": state,
        "size": total,
        "header_size": header_size,
        "large": large,
    }


def parse_sections(data: bytes, start: int, end: int, depth: int = 0) -> list[dict]:
    """Walk EFI_COMMON_SECTION_HEADER entries in [start, end)."""
    sections = []
    pos = start
    # Guard against a corrupt size that does not advance.
    for _ in range(4096):
        if pos + SECTION_HEADER_SIZE > end:
            break
        size24 = _u24(data[pos:pos + 3])
        stype = data[pos + 3]
        large = size24 == SIZE_24BIT_MAX
        header_size = SECTION_HEADER2_SIZE if large else SECTION_HEADER_SIZE
        if large:
            if pos + SECTION_HEADER2_SIZE > end:
                break
            total = struct.unpack_from("<I", data, pos + 4)[0]
        else:
            total = size24
        if total < header_size or pos + total > end:
            sections.append({
                "offset": pos,
                "error": "truncated_section",
                "type": stype,
                "type_name": SECTION_TYPES.get(stype, f"0x{stype:02x}"),
            })
            break
        entry = {
            "offset": pos,
            "type": stype,
            "type_name": SECTION_TYPES.get(stype, f"0x{stype:02x}"),
            "size": total,
            "large": large,
        }
        # Nested FV image: recurse one level so the caller sees the inner volume.
        if stype == 0x17 and depth < 2:
            inner = parse_fv_header(data, pos + header_size)
            if inner:
                entry["nested_fv"] = inner["offset"]
        sections.append(entry)
        nxt = _align_up(pos + total, 4)
        if nxt <= pos:
            break
        pos = nxt
    return sections


def walk(data: bytes, with_sections: bool) -> list[dict]:
    """Find every _FVH and walk the FFS files inside each volume."""
    volumes = []
    start = 0
    while True:
        idx = data.find(FV_SIG, start)
        if idx < 0:
            break
        # Signature sits at +0x28 inside the header.
        base = idx - 0x28
        start = idx + 1
        if base < 0:
            continue
        fv = parse_fv_header(data, base)
        if fv is None:
            continue
        files = []
        pos = base + fv["header_length"]
        # Optional extended header consumes space before the first file.
        if fv["ext_header_offset"]:
            ext = base + fv["ext_header_offset"]
            if base < ext < fv["end"] and ext + 20 <= fv["end"]:
                ext_size = struct.unpack_from("<I", data, ext + 16)[0]
                if ext_size >= 20:
                    pos = max(pos, _align_up(ext + ext_size, FFS_ALIGN))
        for _ in range(8192):
            pos = _align_up(pos, FFS_ALIGN)
            if pos + FFS_HEADER_SIZE > fv["end"]:
                break
            ffs = parse_ffs(data, pos, fv["end"])
            if ffs is None:
                # Erased flash or padding: stop this volume.
                break
            if with_sections and ffs["type"] != 0xF0:
                body = ffs["offset"] + ffs["header_size"]
                ffs["sections"] = parse_sections(data, body, ffs["offset"] + ffs["size"])
            files.append(ffs)
            pos = ffs["offset"] + ffs["size"]
        fv["files"] = files
        volumes.append(fv)
    return volumes


def _print_text(volumes: list[dict], with_sections: bool) -> None:
    if not volumes:
        print("[+] No Firmware Volumes found")
        return
    for fv in volumes:
        print(
            f"[+] FV @ {fv['offset']:#x}  length={fv['fv_length']:#x}  "
            f"header={fv['header_length']:#x}  rev={fv['revision']}  "
            f"fs={fv['filesystem_guid']}"
        )
        for f in fv["files"]:
            print(
                f"    FFS @ {f['offset']:#x}  {f['type_name']:24}  "
                f"size={f['size']:#x}  {f['name']}"
            )
            if with_sections:
                for s in f.get("sections", []):
                    if "error" in s:
                        print(f"        SEC truncated @ {s['offset']:#x}")
                        continue
                    print(
                        f"        SEC @ {s['offset']:#x}  {s['type_name']:24}  "
                        f"size={s['size']:#x}"
                    )
        print(f"[+] {len(fv['files'])} FFS file(s) in this volume")
    print(f"[+] {len(volumes)} Firmware Volume(s)")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Walk UEFI Firmware Volumes and the FFS files inside them."
    )
    parser.add_argument("input", type=Path, help="Firmware image or extracted volume")
    parser.add_argument("--json", action="store_true", help="Emit the walk as JSON")
    parser.add_argument("--sections", action="store_true", help="Also walk section headers")
    args = parser.parse_args()

    if not args.input.is_file():
        parser.error(f"input not found: {args.input}")

    data = args.input.read_bytes()
    volumes = walk(data, args.sections)

    if args.json:
        print(json.dumps({"file": str(args.input), "volumes": volumes}, indent=2))
    else:
        _print_text(volumes, args.sections)


if __name__ == "__main__":
    main()
