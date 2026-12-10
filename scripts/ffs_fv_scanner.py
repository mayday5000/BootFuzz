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
  python3 scripts/ffs_fv_scanner.py --json --sections firmware.fd
  python3 scripts/ffs_fv_scanner.py --interactive firmware.fd
  python3 scripts/ffs_fv_scanner.py --extract-all -o ./firmware_modules firmware.fd
"""

from __future__ import annotations

import argparse
import lzma
try:
    import brotli
except ImportError:
    brotli = None
import json
import struct
import uuid
from pathlib import Path

from efi_decompress import decompress_efi, decompress_tiano
from uefi_image import (
    file_status, guid_name, inspect_executable, load_guid_names,
    parse_ifd, parse_nvram, ui_name,
)

FV_SIG = b"_FVH"
FV_HEADER_MIN = 0x38  # up to Reserved; block map follows HeaderLength
FFS_HEADER_SIZE = 24
FFS_HEADER2_SIZE = 32
SECTION_HEADER_SIZE = 4
SECTION_HEADER2_SIZE = 8
FFS_ALIGN = 8
SIZE_24BIT_MAX = 0xFFFFFF

# GUID-defined section processors (PI / common firmware practice)
GUID_LZMA = "ee4e5898-3914-4259-9d6e-dc7bd79403cf"
GUID_LZMA_F86 = "d42ae6bd-1352-4bfb-909a-ca72a6eae889"
GUID_TIANO = "a31280ad-481e-41b6-95e8-127f4c984779"
GUID_CRC32 = "fc1bcdb0-7d31-49aa-936a-a4600d9dd083"
GUID_BROTLI = "3d532050-5cda-4fd0-879e-0f7f630d5afb"

GUID_NAMES = {
    GUID_LZMA: "LZMA",
    GUID_LZMA_F86: "LZMA_F86",
    GUID_TIANO: "TIANO",
    GUID_CRC32: "CRC32",
    GUID_BROTLI: "BROTLI",
}


def _try_lzma(payload: bytes) -> bytes | None:
    """Decompress an LZMA stream. Tries the alone format, then an 8-byte size prefix."""
    if len(payload) < 13:
        return None
    for blob in (payload, payload[8:] if len(payload) > 21 else b""):
        if not blob:
            continue
        try:
            return lzma.decompress(blob, format=lzma.FORMAT_ALONE)
        except Exception:
            continue
    return None


def _guid_defined(data: bytes, pos: int, header_size: int, total: int) -> dict:
    """Parse an EFI_GUID_DEFINED_SECTION and attempt decompression."""
    info = {"processing": "unknown", "decompressed": None}
    # GUID sits right after the common header.
    if pos + header_size + 20 > len(data):
        return info
    guid = _guid(data[pos + header_size:pos + header_size + 16])
    data_off = struct.unpack_from("<H", data, pos + header_size + 16)[0]
    info["guid"] = guid
    info["processing"] = GUID_NAMES.get(guid, guid)
    info["data_offset"] = data_off
    if data_off < header_size or pos + data_off > pos + total:
        return info
    payload = data[pos + data_off:pos + total]
    plain = None
    if guid in (GUID_LZMA, GUID_LZMA_F86):
        plain = _try_lzma(payload)
        if plain is None:
            info["error"] = "lzma_failed"
    elif guid == GUID_TIANO:
        plain = decompress_tiano(payload)
        if plain is None:
            info["error"] = "tiano_failed"
    elif guid == GUID_BROTLI:
        plain = _try_brotli(payload)
        if plain is None:
            info["error"] = "brotli_failed"
    elif guid == GUID_CRC32:
        info["note"] = "checksum only, payload is clear"
    if plain is not None:
        info["decompressed_size"] = len(plain)
        info["decompressed"] = plain
    return info


def _try_brotli(payload: bytes) -> bytes | None:
    """Decompress a Brotli GUID-defined payload. Tries raw, then a size prefix."""
    if brotli is None or len(payload) < 2:
        return None
    candidates = [payload]
    if len(payload) > 4:
        candidates.append(payload[4:])
    if len(payload) > 8:
        candidates.append(payload[8:])
    for blob in candidates:
        try:
            return brotli.decompress(blob)
        except Exception:
            continue
    return None


def _compression_section(data: bytes, pos: int, header_size: int, total: int) -> dict:
    """EFI_SECTION_COMPRESSION: type 0 is stored, type 1 is EFI standard."""
    info = {}
    base = pos + header_size
    if base + 5 > pos + total:
        return info
    orig = struct.unpack_from("<I", data, base)[0]
    ctype = data[base + 4]
    payload = data[base + 5:pos + total]
    info["compression_type"] = ctype
    if ctype == 0:
        info["decompressed"] = payload[:orig] if orig <= len(payload) else payload
        info["decompressed_size"] = len(info["decompressed"])
        info["processing"] = "STORED"
    elif ctype == 1:
        # The EFI standard payload carries its own CompSize/OrigSize header.
        plain = decompress_efi(payload)
        if plain is None and len(payload) >= 8:
            plain = decompress_efi(payload)
        if plain is not None:
            info["decompressed"] = plain
            info["decompressed_size"] = len(plain)
            info["processing"] = "EFI"
        else:
            info["error"] = "efi_failed"
            info["processing"] = "EFI"
    return info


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



def fv_header_checksum_ok(data: bytes, offset: int, header_length: int) -> bool:
    """PI FV header checksum: sum of UINT16 words over HeaderLength is 0."""
    if header_length < 2 or header_length % 2 or offset + header_length > len(data):
        return False
    total = 0
    for i in range(0, header_length, 2):
        total = (total + struct.unpack_from("<H", data, offset + i)[0]) & 0xFFFF
    return total == 0


def ffs_checksums(blob: bytes, header_size: int, attributes: int, polarity_ff: bool) -> tuple[bool, bool]:
    """Header checksum (State and IntegrityCheck.File excluded) and data checksum."""
    if len(blob) < header_size:
        return False, False
    hdr = 0
    for i, b in enumerate(blob[:header_size]):
        if i in (16, 17, 23):  # IntegrityCheck and State
            continue
        hdr = (hdr + b) & 0xFF
    header_ok = hdr == 0
    file_cksum = blob[17] if len(blob) > 17 else 0
    if attributes & 0x40:
        data_sum = file_cksum
        for b in blob[header_size:]:
            data_sum = (data_sum + b) & 0xFF
        data_ok = data_sum == 0
    else:
        expected = 0xAA if polarity_ff else 0x55
        data_ok = file_cksum == expected
    return header_ok, data_ok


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
        "header_checksum_ok": fv_header_checksum_ok(data, offset, header_length),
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
        "status": file_status(state, False),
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
        payload = data[pos + header_size:pos + total]
        if stype == 0x15:
            name = ui_name(payload)
            if name:
                entry["ui_name"] = name
        if stype in (0x10, 0x12):
            exe = inspect_executable(stype, payload)
            if exe:
                entry["executable"] = exe
                entry["_pe"] = payload
        if stype == 0x17 and depth < 2:
            inner = parse_fv_header(data, pos + header_size)
            if inner:
                entry["nested_fv"] = inner["offset"]
        if stype == 0x01:
            cs = _compression_section(data, pos, header_size, total)
            if cs.get("processing"):
                entry["processing"] = cs["processing"]
            if "decompressed_size" in cs:
                entry["decompressed_size"] = cs["decompressed_size"]
                entry["_plain"] = cs.get("decompressed")
                if depth < 2 and cs.get("decompressed"):
                    plain = cs["decompressed"]
                    entry["nested"] = parse_sections(plain, 0, len(plain), depth + 1)
            if "error" in cs:
                entry["error"] = cs["error"]
        if stype == 0x02:
            gd = _guid_defined(data, pos, header_size, total)
            entry["processing"] = gd.get("processing")
            if "guid" in gd:
                entry["guid"] = gd["guid"]
            if "decompressed_size" in gd:
                entry["decompressed_size"] = gd["decompressed_size"]
                entry["_plain"] = gd["decompressed"]
                if depth < 2 and gd.get("decompressed"):
                    plain = gd["decompressed"]
                    entry["nested"] = parse_sections(plain, 0, len(plain), depth + 1)
                    inner = parse_fv_header(plain, 0)
                    if inner:
                        entry["nested_fv"] = 0
            if "error" in gd:
                entry["error"] = gd["error"]
            if "note" in gd:
                entry["note"] = gd["note"]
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
            polarity_ff = bool(fv["attributes"] & 0x800)
            ffs["status"] = file_status(ffs["state"], polarity_ff)
            blob = data[ffs["offset"]:ffs["offset"] + ffs["size"]]
            hdr_ok, data_ok = ffs_checksums(blob, ffs["header_size"], ffs["attributes"], polarity_ff)
            ffs["header_checksum_ok"] = hdr_ok
            ffs["data_checksum_ok"] = data_ok
            if ffs["status"] != "ACTIVE" and not with_sections:
                pass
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
            f"hdr_cksum={'ok' if fv.get('header_checksum_ok') else 'bad'}  "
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



def _flat_files(volumes: list[dict]) -> list[tuple[dict, dict]]:
    """Return (volume, file) pairs in display order."""
    return [(fv, f) for fv in volumes for f in fv["files"]]


def _print_numbered(volumes: list[dict], with_sections: bool) -> None:
    pairs = _flat_files(volumes)
    if not pairs:
        print("[+] No FFS files found")
        return
    n = 1
    for fv, f in pairs:
        extra = ""
        if f.get("status") and f["status"] != "ACTIVE":
            extra = f"  <{f['status']}>"
        if f.get("header_checksum_ok") is False or f.get("data_checksum_ok") is False:
            extra += "  [BAD_CKSUM]"
        ui = ""
        for s in f.get("sections", []):
            if s.get("ui_name"):
                ui = f"  {s['ui_name']}"
                break
            if s.get("executable") and not ui:
                exe = s["executable"]
                ui = f"  {exe['format']} {exe['arch']}"
        print(
            f"  {n:3d}. {f['type_name']:22}  {f['size']:#8x}  "
            f"@ {f['offset']:#x}  {f['name']}{ui}{extra}"
        )
        if with_sections:
            for s in f.get("sections", []):
                if "error" in s and "decompressed_size" not in s:
                    continue
                extra = ""
                if s.get("processing"):
                    extra = f"  {s['processing']}"
                if s.get("decompressed_size"):
                    extra += f"  plain={s['decompressed_size']:#x}"
                if s.get("nested"):
                    extra += f"  nested={len(s['nested'])}"
                print(f"        SEC {s['type_name']:22}  {s['size']:#8x}{extra}")
        n += 1
    print(f"[+] {len(pairs)} FFS file(s) across {len(volumes)} volume(s)")


def _safe_name(guid: str, index: int, type_name: str) -> str:
    short = guid.split("-")[0]
    return f"{index:03d}_{type_name}_{short}.bin"


def extract_files(data: bytes, volumes: list[dict], indices: list[int], out_dir: Path) -> list[Path]:
    """Write selected FFS bodies (header stripped) into out_dir."""
    out_dir.mkdir(parents=True, exist_ok=True)
    pairs = _flat_files(volumes)
    written = []
    index_lines = []
    for i in indices:
        if i < 1 or i > len(pairs):
            print(f"[!] Skipping out-of-range index {i}")
            continue
        _, f = pairs[i - 1]
        body_off = f["offset"] + f["header_size"]
        body_end = f["offset"] + f["size"]
        body = data[body_off:body_end]
        # Prefer a decompressed GUID-defined payload when one was recovered.
        plain = None
        for s in f.get("sections", []):
            if s.get("_plain"):
                plain = s["_plain"]
                break
        name = _safe_name(f["name"], i, f["type_name"])
        path = out_dir / name
        written_bytes = plain if plain is not None else body
        path.write_bytes(written_bytes)
        if plain is not None:
            print(f"[+] Decompressed {len(plain)} bytes from {f['name']}")
        written.append(path)
        # Also write a PE32/TE section when one was recovered.
        for s in f.get("sections", []):
            pe = s.get("_pe")
            if not pe:
                continue
            exe = s.get("executable", {})
            pe_name = path.with_name(path.stem + f"_{exe.get('format', 'PE')}.bin")
            pe_name.write_bytes(pe)
            written.append(pe_name)
            print(f"[+] Wrote {pe_name} ({exe.get('format')} {exe.get('arch')})")
            break
        index_lines.append(f"{i}\t{f['type_name']}\t{f['name']}\t{name}\n")
        print(f"[+] Wrote {path} ({len(written_bytes)} bytes)")
    (out_dir / "INDEX.txt").write_text("".join(index_lines))
    return written


def _interactive(data: bytes, volumes: list[dict], out_dir: Path) -> None:
    _print_numbered(volumes, with_sections=True)
    print()
    print("Actions:")
    print("  1. Extract one file (type its number)")
    print("  2. Extract all files")
    print("  3. Quit")
    choice = input("Select action: ").strip()
    pairs = _flat_files(volumes)
    if choice == "1":
        raw = input(f"File number (1-{len(pairs)}): ").strip()
        if not raw.isdigit():
            print("[!] Not a number")
            return
        extract_files(data, volumes, [int(raw)], out_dir)
    elif choice == "2":
        extract_files(data, volumes, list(range(1, len(pairs) + 1)), out_dir)
    else:
        print("[+] Done")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Walk UEFI Firmware Volumes and the FFS files inside them."
    )
    parser.add_argument("input", type=Path, help="Firmware image or extracted volume")
    parser.add_argument("--json", action="store_true", help="Emit the walk as JSON")
    parser.add_argument("--sections", action="store_true", help="Also walk section headers")
    parser.add_argument("--interactive", action="store_true",
                        help="List files by number and extract on request")
    parser.add_argument("--extract", type=str, default=None,
                        help="Extract file numbers (e.g. 1,3,5) without prompting")
    parser.add_argument("--extract-all", action="store_true", help="Extract every FFS body")
    parser.add_argument("-o", "--output", type=Path, default=None,
                        help="Module directory (default: <image>_modules)")
    parser.add_argument("--include-deleted", action="store_true",
                        help="List FFS files marked deleted or incomplete")
    parser.add_argument("--guids", type=Path, default=None,
                        help="Optional GUID,name CSV")
    parser.add_argument("--nvram", action="store_true",
                        help="Scan for VSS/NVAR stores and print Secure Boot variables")
    parser.add_argument("--ifd", action="store_true",
                        help="Parse an Intel Flash Descriptor and list regions")
    args = parser.parse_args()

    if not args.input.is_file():
        parser.error(f"input not found: {args.input}")

    data = args.input.read_bytes()
    names = load_guid_names(args.guids)
    if args.ifd:
        regions = parse_ifd(data)
        if not regions:
            print("[+] No Intel Flash Descriptor")
        for reg in regions:
            print(f"[+] IFD {reg['name']:22} @ {reg['base']:#x}  size={reg['size']:#x}")
    if args.nvram:
        recs = parse_nvram(data)
        sb = [r for r in recs if r.get("secure_boot")]
        print(f"[+] NVRAM records: {len(recs)}  Secure Boot: {len(sb)}")
        for r in sb:
            print(f"    {r['store']:4} {r.get('name',''):16} @ {r['offset']:#x}")
    # Interactive and extract always need section info for the listing.
    volumes = walk(data, args.sections or args.interactive or args.extract_all or bool(args.extract))
    # Attach GUID names and drop deleted files unless requested.
    for fv in volumes:
        kept = []
        for f in fv["files"]:
            named = guid_name(f["name"], names)
            if named:
                f["guid_name"] = named
            if f.get("status") == "ACTIVE" or args.include_deleted:
                kept.append(f)
        fv["files"] = kept
    out_dir = args.output or args.input.with_name(args.input.stem + "_modules")

    if args.interactive:
        _interactive(data, volumes, out_dir)
        return
    if args.extract_all or args.extract:
        pairs = _flat_files(volumes)
        if args.extract_all:
            indices = list(range(1, len(pairs) + 1))
        else:
            indices = [int(x) for x in args.extract.split(",") if x.strip().isdigit()]
        extract_files(data, volumes, indices, out_dir)
        return
    if args.json:
        def _strip(obj):
            if isinstance(obj, dict):
                return {k: _strip(v) for k, v in obj.items() if k != "_plain"}
            if isinstance(obj, list):
                return [_strip(v) for v in obj]
            return obj
        print(json.dumps(_strip({"file": str(args.input), "volumes": volumes}), indent=2))
    else:
        _print_numbered(volumes, args.sections)


if __name__ == "__main__":
    main()
