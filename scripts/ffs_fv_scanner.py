#!/usr/bin/env python3
"""
ffs_fv_scanner.py

Walk UEFI PI Firmware Volumes, FFS files, and sections (including nested
Firmware Volumes and compressed GUID-defined sections).

Fixes over v74:
  - PI-compliant FFS header checksum (includes byte 16 IntegrityCheck.Header)
  - Strips all internal `_`-prefixed keys before JSON serialization (no TypeError)
  - Lazy payload retention (`keep_payloads=False` for listing/JSON to save RAM)
  - FV-relative (8-byte) and section-relative (4-byte) alignment
  - Bounded LZMA, Brotli, EFI, and Tiano decompression (decompression-bomb safe)
  - x86 BCJ reverse filter for GUID_LZMA_F86 sections
  - CRC32 verification and inner-section walking for GUID_CRC32 sections
  - Recursive nested Firmware Volume walking (`0x17` and decompressed inner FVs)
  - mmap-backed input reading for large SPI flash images
"""

from __future__ import annotations

import argparse
import json
import lzma
import struct
import sys
import uuid
import zlib
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

try:
    import brotli
except ImportError:
    brotli = None

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))
_SCRIPTS_DIR = Path(__file__).resolve().parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from bootfuzz.byte_reader import ByteReader  # noqa: E402
from bootfuzz.constants import (  # noqa: E402
    CompressionType,
    DEFAULT_MAX_DECOMPRESSED_BYTES,
    EFI_SYSTEM_NV_DATA_FV_GUID_STR,
    FFS_ALIGN,
    FFS_ATTR_OFFSET,
    FFS_EXT_SIZE_OFFSET,
    FFS_FILE_CKSUM_OFFSET,
    FFS_FIXED_CHECKSUM_POLARITY_0,
    FFS_FIXED_CHECKSUM_POLARITY_1,
    FFS_GUID_LEN,
    FFS_HEADER_V1_LEN,
    FFS_HEADER_V2_LEN,
    FFS_INTEGRITY_OFFSET,
    FFS_SIZE_24BIT_MAX,
    FFS_SIZE_OFFSET,
    FFS_STATE_OFFSET,
    FFS_TYPE_OFFSET,
    FV_ATTRIBUTES_OFFSET,
    FV_BLOCK_MAP_ENTRY_LEN,
    FV_BLOCK_MAP_OFFSET,
    FV_CHECKSUM_OFFSET,
    FV_ERASE_POLARITY_MASK,
    FV_EXT_HDR_MIN_LEN,
    FV_EXT_HDR_OFFSET_FIELD,
    FV_EXT_HDR_SIZE_OFFSET,
    FV_FS_GUID_OFFSET,
    FV_HEADER_LEN_OFFSET,
    FV_HEADER_MIN_LEN,
    FV_LENGTH_OFFSET,
    FV_REVISION_OFFSET,
    FV_SIGNATURE,
    FV_SIG_OFFSET,
    FfsAttrib,
    FfsFileType,
    GUID_BROTLI,
    GUID_CRC32,
    GUID_LZMA,
    GUID_LZMA_F86,
    GUID_TIANO,
    MAX_FFS_SECTIONS,
    MAX_FV_FILES,
    MAX_NESTED_DEPTH,
    SECTION_ALIGN,
    SECTION_COMPRESSION_HEADER_LEN,
    SECTION_GUID_DEFINED_FIXED_LEN,
    SECTION_HEADER_V1_LEN,
    SECTION_HEADER_V2_LEN,
    SectionType,
    STREAM_CHUNK_BYTES,
)
from efi_decompress import decompress_efi, decompress_tiano  # noqa: E402
from uefi_image import (  # noqa: E402
    file_status,
    guid_name,
    inspect_executable,
    load_guid_names,
    parse_ifd,
    parse_nvram,
    ui_name,
)

FV_SIG = FV_SIGNATURE
FV_HEADER_MIN = FV_BLOCK_MAP_OFFSET
FFS_HEADER_SIZE = FFS_HEADER_V1_LEN
FFS_HEADER2_SIZE = FFS_HEADER_V2_LEN
SECTION_HEADER_SIZE = SECTION_HEADER_V1_LEN
SECTION_HEADER2_SIZE = SECTION_HEADER_V2_LEN
SIZE_24BIT_MAX = FFS_SIZE_24BIT_MAX

GUID_NAMES: Dict[str, str] = {
    GUID_LZMA: "LZMA",
    GUID_LZMA_F86: "LZMA_F86",
    GUID_TIANO: "TIANO",
    GUID_CRC32: "CRC32",
    GUID_BROTLI: "BROTLI",
}

FILE_TYPES: Dict[int, str] = {member.value: member.name for member in FfsFileType}
SECTION_TYPES: Dict[int, str] = {member.value: member.name for member in SectionType}


def _u24(b: bytes) -> int:
    return b[0] | (b[1] << 8) | (b[2] << 16)


def _guid(raw: bytes) -> str:
    return str(uuid.UUID(bytes_le=raw))


def _align_up(value: int, align: int) -> int:
    return (value + align - 1) & ~(align - 1)


def _bcj_x86_decode(data: bytes) -> bytes:
    """
    Reverse the LZMA SDK x86 BCJ (Branch/Call/Jump) filter used in UEFI
    `EFI_GUID_DEFINED_SECTION` with `GUID_LZMA_F86`.
    Converts absolute CALL (0xE8) / JMP (0xE9) targets back to relative offsets.
    """
    if len(data) < 5:
        return data
    buf = bytearray(data)
    size = len(buf)
    pos = 0
    prev_pos = -5
    mask = 0
    mask_to_allowed = (True, True, True, False, True, False, False, False)
    mask_to_bit_num = (0, 1, 2, 2, 3, 3, 3, 3)

    while pos + 5 <= size:
        b = buf[pos]
        if (b & 0xFE) != 0xE8:
            pos += 1
            continue
        delta = pos - prev_pos
        if delta > 3:
            mask = 0
        else:
            mask = (mask << (delta - 1)) & 0x7
            if mask != 0 and (
                not mask_to_allowed[mask]
                or (buf[pos + 4 - mask_to_bit_num[mask]] in (0x00, 0xFF))
            ):
                prev_pos = pos
                mask = ((mask << 1) | 1) & 0x7
                pos += 1
                continue

        prev_pos = pos
        if buf[pos + 4] in (0x00, 0xFF):
            src = (
                buf[pos + 1]
                | (buf[pos + 2] << 8)
                | (buf[pos + 3] << 16)
                | (buf[pos + 4] << 24)
            )
            while True:
                dest = (src - (pos + 5)) & 0xFFFFFFFF
                if mask == 0:
                    break
                shift = mask_to_bit_num[mask] * 8
                test_byte = (dest >> (24 - shift)) & 0xFF
                if test_byte not in (0x00, 0xFF):
                    break
                src = dest ^ (((1 << (32 - shift)) - 1) & 0xFFFFFFFF)
            dest &= 0x01FFFFFF
            if dest & 0x01000000:
                dest |= 0xFF000000
            buf[pos + 1] = dest & 0xFF
            buf[pos + 2] = (dest >> 8) & 0xFF
            buf[pos + 3] = (dest >> 16) & 0xFF
            buf[pos + 4] = (dest >> 24) & 0xFF
            pos += 5
            mask = 0
        else:
            mask = ((mask << 1) | 1) & 0x7
            pos += 1
    return bytes(buf)


def _try_lzma(
    payload: bytes,
    max_output_size: int = DEFAULT_MAX_DECOMPRESSED_BYTES,
) -> Optional[bytes]:
    """Bounded LZMA-alone decompression (decompression-bomb safe)."""
    if len(payload) < 13:
        return None
    candidates = [payload]
    if len(payload) > 21:
        candidates.append(payload[8:])
    for blob in candidates:
        try:
            decomp = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE)
            out = decomp.decompress(blob, max_length=max_output_size + 1)
            if len(out) > max_output_size:
                return None
            if decomp.eof or out:
                return out
        except (lzma.LZMAError, EOFError, ValueError):
            continue
    return None


def _try_brotli(
    payload: bytes,
    max_output_size: int = DEFAULT_MAX_DECOMPRESSED_BYTES,
) -> Optional[bytes]:
    """Bounded Brotli decompression using streaming Decompressor."""
    if brotli is None or len(payload) < 2:
        return None
    candidates = [payload]
    if len(payload) > 4:
        candidates.append(payload[4:])
    if len(payload) > 8:
        candidates.append(payload[8:])
    brotli_err = getattr(brotli, "error", ValueError)
    for blob in candidates:
        try:
            decomp = brotli.Decompressor()
            out = bytearray()
            for off in range(0, len(blob), STREAM_CHUNK_BYTES):
                chunk = decomp.process(blob[off : off + STREAM_CHUNK_BYTES])
                if len(out) + len(chunk) > max_output_size:
                    return None
                out.extend(chunk)
            if decomp.is_finished():
                return bytes(out)
        except (brotli_err, ValueError):
            continue
    return None


def _guid_defined(
    data: bytes,
    pos: int,
    header_size: int,
    total: int,
    max_output_size: int = DEFAULT_MAX_DECOMPRESSED_BYTES,
) -> dict:
    """Parse an EFI_GUID_DEFINED_SECTION and verify/decompress its payload."""
    info: Dict[str, Any] = {"processing": "unknown", "decompressed": None}
    if pos + header_size + SECTION_GUID_DEFINED_FIXED_LEN > len(data):
        return info

    guid = _guid(data[pos + header_size : pos + header_size + FFS_GUID_LEN])
    data_off = struct.unpack_from("<H", data, pos + header_size + FFS_GUID_LEN)[0]
    info["guid"] = guid
    info["processing"] = GUID_NAMES.get(guid, guid)
    info["data_offset"] = data_off
    if data_off < header_size + SECTION_GUID_DEFINED_FIXED_LEN or pos + data_off > pos + total:
        return info

    payload = data[pos + data_off : pos + total]
    plain: Optional[bytes] = None

    if guid == GUID_LZMA:
        plain = _try_lzma(payload, max_output_size=max_output_size)
        if plain is None:
            info["error"] = "lzma_failed"
    elif guid == GUID_LZMA_F86:
        raw_plain = _try_lzma(payload, max_output_size=max_output_size)
        if raw_plain is None:
            info["error"] = "lzma_f86_failed"
        else:
            plain = _bcj_x86_decode(raw_plain)
    elif guid == GUID_TIANO:
        plain = decompress_tiano(payload, max_output_size=max_output_size)
        if plain is None:
            info["error"] = "tiano_failed"
    elif guid == GUID_BROTLI:
        plain = _try_brotli(payload, max_output_size=max_output_size)
        if plain is None:
            info["error"] = "brotli_failed"
    elif guid == GUID_CRC32:
        # EFI_CRC32_GUIDED_SECTION_EXTRACTION_PROTOCOL stores UINT32 CRC32 right
        # after the 20-byte GUID_DEFINED fields (i.e., when data_off >= header_size + 24).
        crc_off = pos + header_size + SECTION_GUID_DEFINED_FIXED_LEN
        if data_off >= header_size + SECTION_GUID_DEFINED_FIXED_LEN + 4:
            expected_crc = struct.unpack_from("<I", data, crc_off)[0]
            actual_crc = zlib.crc32(payload) & 0xFFFFFFFF
            info["crc32_ok"] = actual_crc == expected_crc
        info["note"] = "crc32 guided section (payload clear)"
        plain = payload

    if plain is not None:
        info["decompressed_size"] = len(plain)
        info["decompressed"] = plain
    return info


def _compression_section(
    data: bytes,
    pos: int,
    header_size: int,
    total: int,
    max_output_size: int = DEFAULT_MAX_DECOMPRESSED_BYTES,
) -> dict:
    """EFI_SECTION_COMPRESSION: type 0 is stored, type 1 is EFI standard."""
    info: Dict[str, Any] = {}
    base = pos + header_size
    if base + SECTION_COMPRESSION_HEADER_LEN > pos + total:
        return info

    orig = struct.unpack_from("<I", data, base)[0]
    ctype = data[base + 4]
    payload = data[base + SECTION_COMPRESSION_HEADER_LEN : pos + total]
    info["compression_type"] = ctype

    if ctype == CompressionType.NOT_COMPRESSED:
        capped = min(orig, len(payload), max_output_size)
        plain = payload[:capped]
        info["decompressed"] = plain
        info["decompressed_size"] = len(plain)
        info["processing"] = "STORED"
    elif ctype == CompressionType.STANDARD_EFI:
        plain = decompress_efi(payload, max_output_size=max_output_size)
        info["processing"] = "EFI"
        if plain is not None:
            info["decompressed"] = plain
            info["decompressed_size"] = len(plain)
        else:
            info["error"] = "efi_failed"
    return info


def fv_header_checksum_ok(data: bytes, offset: int, header_length: int) -> bool:
    """PI FV header checksum: modulo-2^16 sum of UINT16 words over HeaderLength is 0."""
    if header_length < 2 or (header_length % 2) != 0 or offset + header_length > len(data):
        return False
    total = 0
    for i in range(0, header_length, 2):
        total = (total + struct.unpack_from("<H", data, offset + i)[0]) & 0xFFFF
    return total == 0


def ffs_checksums(blob: bytes, header_size: int, attributes: int, polarity_ff: bool) -> Tuple[bool, bool]:
    """
    UEFI PI FFS checksum verification:
      - Header checksum: sum of all header bytes EXCEPT byte 17 (File checksum)
        and byte 23 (State) MUST equal 0 mod 256. Byte 16 (Header checksum) IS included.
      - Data checksum: if FFS_ATTRIB_CHECKSUM is set, byte 17 + sum(body) == 0 mod 256;
        otherwise byte 17 must equal 0xAA (polarity 1) or 0x55 (polarity 0).
    """
    if len(blob) < header_size or header_size < FFS_HEADER_V1_LEN:
        return False, False

    hdr_sum = 0
    for i in range(header_size):
        if i in (FFS_FILE_CKSUM_OFFSET, FFS_STATE_OFFSET):
            continue
        hdr_sum = (hdr_sum + blob[i]) & 0xFF
    header_ok = hdr_sum == 0

    file_cksum = blob[FFS_FILE_CKSUM_OFFSET]
    if attributes & FfsAttrib.CHECKSUM:
        data_sum = (file_cksum + sum(blob[header_size:])) & 0xFF
        data_ok = data_sum == 0
    else:
        expected = FFS_FIXED_CHECKSUM_POLARITY_1 if polarity_ff else FFS_FIXED_CHECKSUM_POLARITY_0
        data_ok = file_cksum == expected
    return header_ok, data_ok


def parse_fv_header(data: bytes, offset: int) -> Optional[dict]:
    """Parse one EFI_FIRMWARE_VOLUME_HEADER. Return None if truncated or invalid."""
    if offset < 0 or offset + FV_HEADER_MIN_LEN > len(data):
        return None
    if data[offset + FV_SIG_OFFSET : offset + FV_SIG_OFFSET + 4] != FV_SIGNATURE:
        return None

    fv_length = struct.unpack_from("<Q", data, offset + FV_LENGTH_OFFSET)[0]
    attributes = struct.unpack_from("<I", data, offset + FV_ATTRIBUTES_OFFSET)[0]
    header_length = struct.unpack_from("<H", data, offset + FV_HEADER_LEN_OFFSET)[0]
    checksum = struct.unpack_from("<H", data, offset + FV_CHECKSUM_OFFSET)[0]
    ext_offset = struct.unpack_from("<H", data, offset + FV_EXT_HDR_OFFSET_FIELD)[0]
    revision = data[offset + FV_REVISION_OFFSET]

    if header_length < FV_HEADER_MIN_LEN or offset + header_length > len(data):
        return None
    if fv_length < header_length:
        return None

    end = min(offset + fv_length, len(data))
    block_map = []
    pos = offset + FV_BLOCK_MAP_OFFSET
    while pos + FV_BLOCK_MAP_ENTRY_LEN <= offset + header_length:
        num, size = struct.unpack_from("<II", data, pos)
        if num == 0 and size == 0:
            break
        block_map.append({"num_blocks": num, "block_length": size})
        pos += FV_BLOCK_MAP_ENTRY_LEN

    fs_guid = _guid(data[offset + FV_FS_GUID_OFFSET : offset + FV_FS_GUID_OFFSET + FFS_GUID_LEN])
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


def parse_ffs(data: bytes, offset: int, fv_end: int, polarity_ff: bool = True) -> Optional[dict]:
    """Parse one FFS file header (standard or large)."""
    if offset + FFS_HEADER_V1_LEN > fv_end:
        return None
    name = data[offset : offset + FFS_GUID_LEN]
    erased_pattern = (b"\xff" * FFS_GUID_LEN) if polarity_ff else (b"\x00" * FFS_GUID_LEN)
    if name == erased_pattern or name == b"\xff" * FFS_GUID_LEN or name == b"\x00" * FFS_GUID_LEN:
        return None

    integrity = struct.unpack_from("<H", data, offset + FFS_INTEGRITY_OFFSET)[0]
    ftype = data[offset + FFS_TYPE_OFFSET]
    attrs = data[offset + FFS_ATTR_OFFSET]
    size24 = _u24(data[offset + FFS_SIZE_OFFSET : offset + FFS_SIZE_OFFSET + 3])
    state = data[offset + FFS_STATE_OFFSET]

    large = bool(attrs & FfsAttrib.LARGE_FILE) and size24 == FFS_SIZE_24BIT_MAX
    header_size = FFS_HEADER_V2_LEN if large else FFS_HEADER_V1_LEN
    if large:
        if offset + FFS_HEADER_V2_LEN > fv_end:
            return None
        total = struct.unpack_from("<Q", data, offset + FFS_EXT_SIZE_OFFSET)[0]
    else:
        total = size24

    if total < header_size or total > fv_end - offset:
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
        "status": file_status(state, polarity_ff),
    }


def parse_sections(
    data: bytes,
    start: int,
    end: int,
    depth: int = 0,
    keep_payloads: bool = False,
    max_output_size: int = DEFAULT_MAX_DECOMPRESSED_BYTES,
) -> List[dict]:
    """Walk EFI_COMMON_SECTION_HEADER entries in [start, end) with relative 4-byte alignment."""
    sections: List[dict] = []
    rel = 0
    body_len = max(0, end - start)

    for _ in range(MAX_FFS_SECTIONS):
        if rel + SECTION_HEADER_V1_LEN > body_len:
            break
        pos = start + rel
        size24 = _u24(data[pos : pos + 3])
        stype = data[pos + 3]
        large = size24 == FFS_SIZE_24BIT_MAX
        header_size = SECTION_HEADER_V2_LEN if large else SECTION_HEADER_V1_LEN
        if large:
            if rel + SECTION_HEADER_V2_LEN > body_len:
                break
            total = struct.unpack_from("<I", data, pos + 4)[0]
        else:
            total = size24

        if total < header_size or total > body_len - rel:
            sections.append({
                "offset": pos,
                "error": "truncated_section",
                "type": stype,
                "type_name": SECTION_TYPES.get(stype, f"0x{stype:02x}"),
            })
            break

        entry: Dict[str, Any] = {
            "offset": pos,
            "type": stype,
            "type_name": SECTION_TYPES.get(stype, f"0x{stype:02x}"),
            "size": total,
            "large": large,
        }
        payload = data[pos + header_size : pos + total]

        if stype == SectionType.USER_INTERFACE:
            name = ui_name(payload)
            if name:
                entry["ui_name"] = name
        elif stype in (SectionType.PE32, SectionType.TE):
            exe = inspect_executable(stype, payload)
            if exe:
                entry["executable"] = exe
                if keep_payloads:
                    entry["_pe"] = payload
        elif stype == SectionType.FIRMWARE_VOLUME_IMAGE and depth < MAX_NESTED_DEPTH:
            inner_vols = walk(
                payload,
                with_sections=True,
                keep_payloads=keep_payloads,
                depth=depth + 1,
                max_output_size=max_output_size,
            )
            if inner_vols:
                entry["nested_fv"] = pos + header_size
                entry["nested_volumes"] = inner_vols
        elif stype == SectionType.COMPRESSION:
            cs = _compression_section(data, pos, header_size, total, max_output_size=max_output_size)
            if cs.get("processing"):
                entry["processing"] = cs["processing"]
            if "decompressed_size" in cs:
                plain = cs.get("decompressed")
                entry["decompressed_size"] = cs["decompressed_size"]
                if keep_payloads and plain is not None:
                    entry["_plain"] = plain
                if depth < MAX_NESTED_DEPTH and plain:
                    _attach_decompressed_children(entry, plain, depth, keep_payloads, max_output_size)
            if "error" in cs:
                entry["error"] = cs["error"]
        elif stype == SectionType.GUID_DEFINED:
            gd = _guid_defined(data, pos, header_size, total, max_output_size=max_output_size)
            entry["processing"] = gd.get("processing")
            if "guid" in gd:
                entry["guid"] = gd["guid"]
            if "crc32_ok" in gd:
                entry["crc32_ok"] = gd["crc32_ok"]
            if "decompressed_size" in gd:
                plain = gd.get("decompressed")
                entry["decompressed_size"] = gd["decompressed_size"]
                if keep_payloads and plain is not None:
                    entry["_plain"] = plain
                if depth < MAX_NESTED_DEPTH and plain:
                    _attach_decompressed_children(entry, plain, depth, keep_payloads, max_output_size)
            if "error" in gd:
                entry["error"] = gd["error"]
            if "note" in gd:
                entry["note"] = gd["note"]

        sections.append(entry)
        nxt_rel = _align_up(rel + total, SECTION_ALIGN)
        if nxt_rel <= rel:
            break
        rel = nxt_rel
    return sections


def _attach_decompressed_children(
    entry: dict,
    plain: bytes,
    depth: int,
    keep_payloads: bool,
    max_output_size: int,
) -> None:
    """Walk decompressed bytes as either a nested FV or a stream of PI sections."""
    if parse_fv_header(plain, 0) is not None:
        entry["nested_fv"] = 0
        entry["nested_volumes"] = walk(
            plain,
            with_sections=True,
            keep_payloads=keep_payloads,
            depth=depth + 1,
            max_output_size=max_output_size,
        )
    else:
        entry["nested"] = parse_sections(
            plain,
            0,
            len(plain),
            depth=depth + 1,
            keep_payloads=keep_payloads,
            max_output_size=max_output_size,
        )


def walk(
    data: bytes,
    with_sections: bool = False,
    keep_payloads: bool = False,
    depth: int = 0,
    max_output_size: int = DEFAULT_MAX_DECOMPRESSED_BYTES,
) -> List[dict]:
    """Find every top-level _FVH volume and walk the FFS files inside each volume."""
    volumes: List[dict] = []
    start = 0
    while True:
        idx = data.find(FV_SIGNATURE, start)
        if idx < 0:
            break
        base = idx - FV_SIG_OFFSET
        if base < 0:
            start = idx + 1
            continue
        fv = parse_fv_header(data, base)
        if fv is None:
            start = idx + 1
            continue

        polarity_ff = bool(fv["attributes"] & FV_ERASE_POLARITY_MASK)
        if fv["filesystem_guid"].lower() == EFI_SYSTEM_NV_DATA_FV_GUID_STR:
            # NVRAM variable store volume (parsed by parse_nvram, not FFS files).
            fv["is_nvram"] = True
            fv["files"] = []
            volumes.append(fv)
            start = max(idx + 4, fv["end"])
            continue

        vol_len = fv["end"] - base
        rel = fv["header_length"]
        if fv["ext_header_offset"]:
            ext_rel = fv["ext_header_offset"]
            if 0 < ext_rel < vol_len and ext_rel + FV_EXT_HDR_MIN_LEN <= vol_len:
                ext_size = struct.unpack_from("<I", data, base + ext_rel + FV_EXT_HDR_SIZE_OFFSET)[0]
                if ext_size >= FV_EXT_HDR_MIN_LEN and ext_rel + ext_size <= vol_len:
                    rel = max(rel, _align_up(ext_rel + ext_size, FFS_ALIGN))

        files: List[dict] = []
        for _ in range(MAX_FV_FILES):
            rel = _align_up(rel, FFS_ALIGN)
            if rel + FFS_HEADER_V1_LEN > vol_len:
                break
            pos = base + rel
            ffs = parse_ffs(data, pos, fv["end"], polarity_ff=polarity_ff)
            if ffs is None:
                break
            if with_sections and ffs["type"] != FfsFileType.FFS_PAD:
                body = ffs["offset"] + ffs["header_size"]
                ffs["sections"] = parse_sections(
                    data,
                    body,
                    ffs["offset"] + ffs["size"],
                    depth=depth,
                    keep_payloads=keep_payloads,
                    max_output_size=max_output_size,
                )
            blob = data[ffs["offset"] : ffs["offset"] + ffs["size"]]
            hdr_ok, data_ok = ffs_checksums(blob, ffs["header_size"], ffs["attributes"], polarity_ff)
            ffs["header_checksum_ok"] = hdr_ok
            ffs["data_checksum_ok"] = data_ok
            files.append(ffs)
            rel += ffs["size"]

        fv["files"] = files
        volumes.append(fv)
        # Advance past verified or populated FVs to guarantee O(N) runtime;
        # on an empty unverified false-positive `_FVH` match, advance only 4 bytes
        # so real subsequent volumes are never skipped.
        if fv.get("header_checksum_ok") or files:
            start = max(idx + 4, fv["end"])
        else:
            start = idx + 4
    return volumes


def _flat_files(volumes: List[dict]) -> List[Tuple[dict, dict]]:
    return [(fv, f) for fv in volumes for f in fv["files"]]


def _find_first_pe_recursive(sections: List[dict]) -> Optional[Tuple[bytes, dict]]:
    for s in sections:
        if s.get("_pe"):
            return s["_pe"], s.get("executable", {})
        if s.get("nested"):
            hit = _find_first_pe_recursive(s["nested"])
            if hit:
                return hit
        for nv in s.get("nested_volumes", []):
            for nf in nv.get("files", []):
                hit = _find_first_pe_recursive(nf.get("sections", []))
                if hit:
                    return hit
    return None


def _print_numbered(volumes: List[dict], with_sections: bool) -> None:
    pairs = _flat_files(volumes)
    if not pairs:
        print("[+] No FFS files found")
        return
    for n, (_fv, f) in enumerate(pairs, 1):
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
                sec_extra = ""
                if s.get("processing"):
                    sec_extra = f"  {s['processing']}"
                if s.get("decompressed_size"):
                    sec_extra += f"  plain={s['decompressed_size']:#x}"
                if s.get("nested"):
                    sec_extra += f"  nested={len(s['nested'])}"
                if s.get("nested_volumes"):
                    sec_extra += f"  nested_fvs={len(s['nested_volumes'])}"
                print(f"        SEC {s['type_name']:22}  {s['size']:#8x}{sec_extra}")
    print(f"[+] {len(pairs)} FFS file(s) across {len(volumes)} volume(s)")


def _safe_name(guid: str, index: int, type_name: str) -> str:
    short = guid.split("-")[0]
    safe_type = "".join(c if c.isalnum() or c == "_" else "_" for c in type_name)
    return f"{index:03d}_{safe_type}_{short}.bin"


def extract_files(data: bytes, volumes: List[dict], indices: List[int], out_dir: Path) -> List[Path]:
    """Write selected FFS bodies (or decompressed/nested PE payloads) into out_dir."""
    out_dir.mkdir(parents=True, exist_ok=True)
    pairs = _flat_files(volumes)
    written: List[Path] = []
    index_lines: List[str] = []

    for i in indices:
        if i < 1 or i > len(pairs):
            print(f"[!] Skipping out-of-range index {i}")
            continue
        _, f = pairs[i - 1]
        body_off = f["offset"] + f["header_size"]
        body_end = f["offset"] + f["size"]
        body = data[body_off:body_end]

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

        pe_hit = _find_first_pe_recursive(f.get("sections", []))
        if pe_hit:
            pe_bytes, exe = pe_hit
            fmt = "".join(c if c.isalnum() else "_" for c in exe.get("format", "PE"))
            pe_name = path.with_name(f"{path.stem}_{fmt}.bin")
            pe_name.write_bytes(pe_bytes)
            written.append(pe_name)
            print(f"[+] Wrote {pe_name} ({exe.get('format')} {exe.get('arch')})")

        index_lines.append(f"{i}\t{f['type_name']}\t{f['name']}\t{name}\n")
        print(f"[+] Wrote {path} ({len(written_bytes)} bytes)")

    (out_dir / "INDEX.txt").write_text("".join(index_lines), encoding="utf-8")
    return written


def _strip_private_keys(obj: Any) -> Any:
    """Recursively remove internal `_`-prefixed keys (such as raw byte buffers) before JSON output."""
    if isinstance(obj, dict):
        return {k: _strip_private_keys(v) for k, v in obj.items() if not k.startswith("_")}
    if isinstance(obj, list):
        return [_strip_private_keys(v) for v in obj]
    return obj


def _interactive(data: bytes, volumes: List[dict], out_dir: Path) -> None:
    _print_numbered(volumes, with_sections=True)
    print("\nActions:")
    print("  1. Extract one file (type its number)")
    print("  2. Extract all files")
    print("  3. Quit")
    try:
        choice = input("Select action: ").strip()
    except EOFError:
        return
    pairs = _flat_files(volumes)
    if choice == "1":
        try:
            raw = input(f"File number (1-{len(pairs)}): ").strip()
        except EOFError:
            return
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
    parser.add_argument("--guids", type=Path, default=None, help="Optional GUID,name CSV")
    parser.add_argument("--nvram", action="store_true",
                        help="Scan for EDK2/VSS/NVAR stores and print Secure Boot variables")
    parser.add_argument("--ifd", action="store_true",
                        help="Parse an Intel Flash Descriptor and list regions")
    parser.add_argument("--max-decompressed-mb", type=int, default=64,
                        help="Maximum decompressed section size in MiB (default: 64)")
    args = parser.parse_args()

    if not args.input.is_file():
        parser.error(f"input not found: {args.input}")
    if args.max_decompressed_mb <= 0:
        parser.error("--max-decompressed-mb must be > 0")

    max_out = args.max_decompressed_mb * 1024 * 1024
    need_extract = args.interactive or args.extract_all or bool(args.extract)
    need_sections = args.sections or need_extract

    with ByteReader.open_file(args.input) as reader:
        data = reader.slice(0, len(reader))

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
            print(f"    {r['store']:8} {r.get('name', ''):16} @ {r['offset']:#x}")

    volumes = walk(
        data,
        with_sections=need_sections,
        keep_payloads=need_extract,
        max_output_size=max_out,
    )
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
            indices = []
            for raw_tok in args.extract.split(","):
                tok = raw_tok.strip()
                if not tok:
                    continue
                if not tok.isdigit() or int(tok) <= 0:
                    parser.error(f"invalid --extract index: {tok!r} (expected positive integers)")
                indices.append(int(tok))
            if not indices:
                parser.error("--extract requires at least one file number (e.g. 1,3,5)")
        extract_files(data, volumes, indices, out_dir)
        return
    if args.json:
        print(json.dumps(_strip_private_keys({"file": str(args.input), "volumes": volumes}), indent=2))
    else:
        _print_numbered(volumes, args.sections)


if __name__ == "__main__":
    main()
