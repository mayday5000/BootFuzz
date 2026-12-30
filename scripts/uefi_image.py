#!/usr/bin/env python3
"""
uefi_image.py

Bounds-checked SPI flash and UEFI image helpers:
  - Intel Flash Descriptor (IFD) region map
  - PE32 / PE32+ / TE executable header summary
  - UTF-16LE UI section names
  - EDK2 Standard & Authenticated Variable Stores, $VSS, and 10-byte AMI NVAR
  - Built-in + optional CSV GUID name lookup
"""

from __future__ import annotations

import struct
import sys
import uuid
from pathlib import Path
from typing import Dict, List, Optional

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from bootfuzz.byte_reader import ByteReader  # noqa: E402
from bootfuzz.constants import (  # noqa: E402
    COFF_HEADER_LEN,
    DOS_HEADER_MIN_LEN,
    DOS_LFANEW_OFFSET,
    EDK2_VAR_HEADER_AUTH_LEN,
    EDK2_VAR_HEADER_STD_LEN,
    EDK2_VAR_STORE_HEADER_LEN,
    EFI_AUTH_VARIABLE_STORE_GUID_BYTES,
    EFI_FIRMWARE_FILE_SYSTEM2_GUID_STR,
    EFI_FIRMWARE_FILE_SYSTEM3_GUID_STR,
    EFI_SYSTEM_NV_DATA_FV_GUID_STR,
    EFI_VARIABLE_STORE_GUID_BYTES,
    FfsStateBit,
    IFD_BASE_LIMIT_MASK,
    IFD_MAX_REGIONS,
    IFD_MIN_LEN,
    IFD_PAGE_MASK,
    IFD_PAGE_SHIFT,
    IFD_PREAMBLE_OFFSET,
    IFD_SIGNATURE,
    MAX_NVRAM_DATA_BYTES,
    MAX_NVRAM_NAME_BYTES,
    MAX_NVRAM_RECORDS,
    MZ_MAGIC,
    NVAR_HEADER_LEN,
    NVAR_SIGNATURE,
    NvarAttrib,
    PE_OPT_ENTRY_OFFSET,
    PE_OPT_MAGIC_PE32PLUS,
    PE_OPT_SUBSYSTEM_OFFSET,
    PE_SIGNATURE,
    PeMachine,
    SectionType,
    TE_HEADER_MIN_LEN,
    TE_MAGIC,
    VAR_ERASED_00,
    VAR_ERASED_FF,
    VAR_HEADER_ALIGN,
    VAR_START_ID,
    VSS_HEADER_LEN,
    VSS_SIGNATURE,
)

IFD_SIG = IFD_SIGNATURE

IFD_REGIONS: Dict[int, str] = {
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

MACHINES: Dict[int, str] = {
    PeMachine.I386: "x86",
    PeMachine.ARM: "ARM",
    PeMachine.THUMB: "Thumb",
    PeMachine.ARMNT: "ARMNT",
    PeMachine.EBC: "EBC",
    PeMachine.RISCV32: "RISCV32",
    PeMachine.RISCV64: "RISCV64",
    PeMachine.AMD64: "x64",
    PeMachine.ARM64: "ARM64",
}

SUBSYSTEMS: Dict[int, str] = {
    10: "EFI_APP",
    11: "EFI_BOOT_DRIVER",
    12: "EFI_RUNTIME_DRIVER",
    13: "EFI_ROM",
}

KNOWN_GUIDS: Dict[str, str] = {
    "1ba0062e-c779-4582-8566-336ae8f78f09": "VolumeTopFile",
    "cef5b9a3-476d-497f-9fdc-e98143e0422c": "NVRAM_VariableStore",
    EFI_SYSTEM_NV_DATA_FV_GUID_STR: "SystemNvDataFvGuid",
    EFI_FIRMWARE_FILE_SYSTEM2_GUID_STR: "FFSv2",
    EFI_FIRMWARE_FILE_SYSTEM3_GUID_STR: "FFSv3",
    "fc510ee7-ffdc-11d4-bd41-0080c73c8881": "PciBusDxe",
}

SECURE_BOOT_NAMES = frozenset({"PK", "PKDefault", "KEK", "KEKDefault", "db", "dbDefault", "dbx", "dbxDefault", "dbt", "dbr", "SecureBoot", "SetupMode"})


def load_guid_names(csv_path: Optional[Path]) -> Dict[str, str]:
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


def guid_name(guid: str, names: Dict[str, str]) -> Optional[str]:
    return names.get(guid.lower())


def parse_ifd(data: bytes) -> List[dict]:
    """Return Intel Flash Descriptor regions, or [] if no descriptor is present."""
    if len(data) < IFD_MIN_LEN:
        return []
    reader = ByteReader(data)
    if reader.slice(IFD_PREAMBLE_OFFSET, 4) == IFD_SIGNATURE:
        base = IFD_PREAMBLE_OFFSET
    elif reader.slice(0, 4) == IFD_SIGNATURE:
        base = 0
    else:
        return []
    if base + 8 > len(reader):
        return []

    flmap0 = reader.u32_le_at(base + 4)
    frba = ((flmap0 >> 16) & 0xFF) << 4
    nr = (flmap0 >> 24) & 0x07
    count = IFD_MAX_REGIONS if nr == 0 else nr + 1

    regions: List[dict] = []
    for idx in range(count):
        off = frba + idx * 4
        if off + 4 > len(reader):
            break
        flreg = reader.u32_le_at(off)
        start = (flreg & IFD_BASE_LIMIT_MASK) << IFD_PAGE_SHIFT
        limit = (((flreg >> 16) & IFD_BASE_LIMIT_MASK) << IFD_PAGE_SHIFT) | IFD_PAGE_MASK
        if start > limit or start >= len(reader):
            continue
        end = min(limit, len(reader) - 1)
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
    if norm & FfsStateBit.DELETED:
        return "DELETED"
    if norm & FfsStateBit.MARKED_FOR_UPDATE:
        return "MARKED_FOR_UPDATE"
    if not (norm & FfsStateBit.DATA_VALID):
        return "INCOMPLETE"
    return "ACTIVE"


def ui_name(payload: bytes) -> Optional[str]:
    """Decode a UTF-16LE NUL-terminated UI section payload."""
    if len(payload) < 2:
        return None
    even_len = len(payload) & ~1
    text = payload[:even_len].decode("utf-16le", errors="ignore").rstrip("\x00").strip()
    return text or None


def inspect_executable(sec_type: int, payload: bytes) -> Optional[dict]:
    """
    Summarize a PE32/PE32+ or TE executable section.
    Strictly bounds-checked; returns None for truncated or invalid headers.
    """
    reader = ByteReader(payload)

    if sec_type == SectionType.PE32 and len(reader) >= DOS_HEADER_MIN_LEN and reader.slice(0, 2) == MZ_MAGIC:
        pe_off = reader.u32_le_at(DOS_LFANEW_OFFSET)
        if pe_off > len(reader) or len(reader) - pe_off < COFF_HEADER_LEN:
            return None
        if reader.slice(pe_off, 4) != PE_SIGNATURE:
            return None

        machine = reader.u16_le_at(pe_off + 4)
        nsec = reader.u16_le_at(pe_off + 6)
        opt_size = reader.u16_le_at(pe_off + 20)
        opt_off = pe_off + COFF_HEADER_LEN

        if opt_size < 2 or opt_off > len(reader) or len(reader) - opt_off < 2:
            return None
        magic = reader.u16_le_at(opt_off)

        entry = 0
        if opt_size >= PE_OPT_ENTRY_OFFSET + 4 and len(reader) - opt_off >= PE_OPT_ENTRY_OFFSET + 4:
            entry = reader.u32_le_at(opt_off + PE_OPT_ENTRY_OFFSET)

        subsys = 0
        if opt_size >= PE_OPT_SUBSYSTEM_OFFSET + 2 and len(reader) - opt_off >= PE_OPT_SUBSYSTEM_OFFSET + 2:
            subsys = reader.u16_le_at(opt_off + PE_OPT_SUBSYSTEM_OFFSET)

        return {
            "format": "PE32+" if magic == PE_OPT_MAGIC_PE32PLUS else "PE32",
            "arch": MACHINES.get(machine, f"0x{machine:04x}"),
            "subsystem": SUBSYSTEMS.get(subsys, f"0x{subsys:02x}"),
            "entry": entry,
            "sections": nsec,
        }

    if sec_type == SectionType.TE and len(reader) >= TE_HEADER_MIN_LEN and reader.slice(0, 2) == TE_MAGIC:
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


def _align4(val: int) -> int:
    return (val + VAR_HEADER_ALIGN - 1) & ~(VAR_HEADER_ALIGN - 1)


def _walk_edk2_varstore(data: bytes, offset: int, authenticated: bool, header_len: int) -> List[dict]:
    """
    Walk EDK2 standard (`VARIABLE_HEADER`, 32 B) or authenticated
    (`AUTHENTICATED_VARIABLE_HEADER`, 60 B) variable records.
    """
    records: List[dict] = []
    if offset + header_len > len(data):
        return records

    size_off = 16 if header_len == EDK2_VAR_STORE_HEADER_LEN else 4
    store_size = struct.unpack_from("<I", data, offset + size_off)[0]
    if store_size < header_len or store_size > len(data) - offset:
        store_size = len(data) - offset

    pos = offset + header_len
    end = offset + store_size
    rec_hdr_len = EDK2_VAR_HEADER_AUTH_LEN if authenticated else EDK2_VAR_HEADER_STD_LEN
    store_label = "VSS_AUTH" if authenticated else "VSS"

    for _ in range(MAX_NVRAM_RECORDS):
        if pos + rec_hdr_len > end:
            break
        start_id = struct.unpack_from("<H", data, pos)[0]
        if start_id != VAR_START_ID:
            break

        state = data[pos + 2]
        attributes = struct.unpack_from("<I", data, pos + 4)[0]
        if authenticated:
            # StartId(2) State(1) Rsv(1) Attr(4) MonoCount(8) TimeStamp(16) PubKeyIdx(4)
            # NameSize(4)@+36 DataSize(4)@+40 VendorGuid(16)@+44
            name_size = struct.unpack_from("<I", data, pos + 36)[0]
            data_size = struct.unpack_from("<I", data, pos + 40)[0]
            vendor = data[pos + 44 : pos + 60]
        else:
            # StartId(2) State(1) Rsv(1) Attr(4) NameSize(4)@+8 DataSize(4)@+12 VendorGuid(16)@+16
            name_size = struct.unpack_from("<I", data, pos + 8)[0]
            data_size = struct.unpack_from("<I", data, pos + 12)[0]
            vendor = data[pos + 16 : pos + 32]

        if (
            len(vendor) < 16
            or name_size == 0
            or name_size > MAX_NVRAM_NAME_BYTES
            or data_size > MAX_NVRAM_DATA_BYTES
        ):
            break

        name_off = pos + rec_hdr_len
        data_off = name_off + name_size
        if data_off + data_size > end:
            break

        even_name = name_size & ~1
        name = data[name_off : name_off + even_name].decode("utf-16le", errors="ignore").rstrip("\x00")
        records.append({
            "store": store_label,
            "offset": pos,
            "name": name,
            "guid": str(uuid.UUID(bytes_le=vendor)),
            "attributes": attributes,
            "state": state,
            "data_offset": data_off,
            "data_size": data_size,
            "secure_boot": name in SECURE_BOOT_NAMES,
        })

        step = _align4(rec_hdr_len + name_size + data_size)
        if step <= 0:
            break
        pos += step
    return records


def _parse_nvar(data: bytes, offset: int) -> Optional[dict]:
    """
    Parse one AMI 10-byte NVAR record:
      Signature(4)='NVAR', Size(2), Next(3), Attributes(1),
      followed by [GuidIndex(1) | LocalGuid(16)] + [ASCII | UTF-16LE Name] + Data.
    """
    if offset + NVAR_HEADER_LEN > len(data) or data[offset : offset + 4] != NVAR_SIGNATURE:
        return None
    size = struct.unpack_from("<H", data, offset + 4)[0]
    if size < NVAR_HEADER_LEN or offset + size > len(data):
        return None

    attrs = data[offset + 9]
    if not (attrs & NvarAttrib.VALID):
        return None

    pos = offset + NVAR_HEADER_LEN
    end = offset + size

    if attrs & NvarAttrib.DATA_ONLY:
        return None

    guid_str = ""
    if attrs & NvarAttrib.LOCAL_GUID:
        if pos + 16 > end:
            return None
        guid_str = str(uuid.UUID(bytes_le=data[pos : pos + 16]))
        pos += 16
    else:
        if pos + 1 > end:
            return None
        pos += 1  # 1-byte index into GUID table at end of NVRAM store

    name = ""
    body = data[pos:end]
    if attrs & NvarAttrib.ASCII_NAME:
        nul = body.find(b"\x00")
        if nul > 0 and nul <= MAX_NVRAM_NAME_BYTES:
            try:
                name = body[:nul].decode("ascii")
            except UnicodeDecodeError:
                name = ""
            pos += nul + 1
    else:
        # UTF-16LE NUL-terminated string
        nul_idx = -1
        for i in range(0, min(len(body) - 1, MAX_NVRAM_NAME_BYTES), 2):
            if body[i] == 0 and body[i + 1] == 0:
                nul_idx = i
                break
        if nul_idx > 0:
            name = body[:nul_idx].decode("utf-16le", errors="ignore")
            pos += nul_idx + 2

    if not name:
        return None

    return {
        "store": "NVAR",
        "offset": offset,
        "name": name,
        "guid": guid_str,
        "attributes": attrs,
        "size": size,
        "data_offset": pos,
        "data_size": max(0, end - pos),
        "secure_boot": name in SECURE_BOOT_NAMES,
    }


def parse_nvram(data: bytes) -> List[dict]:
    """
    Scan for EDK2 Standard/Authenticated Variable Stores, Intel/Insyde $VSS
    stores, and 10-byte AMI NVAR records.
    """
    found: List[dict] = []
    seen_offsets = set()

    # 1. EDK2 GUID-headed variable stores (standard and authenticated)
    for sig_guid, is_auth in (
        (EFI_AUTH_VARIABLE_STORE_GUID_BYTES, True),
        (EFI_VARIABLE_STORE_GUID_BYTES, False),
    ):
        start = 0
        while True:
            idx = data.find(sig_guid, start)
            if idx < 0:
                break
            start = idx + 16
            for rec in _walk_edk2_varstore(data, idx, is_auth, EDK2_VAR_STORE_HEADER_LEN):
                if rec["offset"] not in seen_offsets:
                    seen_offsets.add(rec["offset"])
                    found.append(rec)

    # 2. Intel/Insyde/Apple $VSS 16-byte header stores
    start = 0
    while True:
        idx = data.find(VSS_SIGNATURE, start)
        if idx < 0:
            break
        start = idx + 4
        # Try authenticated first, then standard
        recs = _walk_edk2_varstore(data, idx, True, VSS_HEADER_LEN)
        if not recs:
            recs = _walk_edk2_varstore(data, idx, False, VSS_HEADER_LEN)
        for rec in recs:
            if rec["offset"] not in seen_offsets:
                seen_offsets.add(rec["offset"])
                found.append(rec)

    # 3. AMI 10-byte NVAR entries
    start = 0
    while True:
        idx = data.find(NVAR_SIGNATURE, start)
        if idx < 0:
            break
        rec = _parse_nvar(data, idx)
        if rec and rec["offset"] not in seen_offsets:
            seen_offsets.add(rec["offset"])
            found.append(rec)
            start = idx + rec["size"]
        else:
            start = idx + 4

    return found
