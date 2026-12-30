#!/usr/bin/env python3
"""
uefi_key_tool.py

Prepares UEFI Secure Boot variable material (PK, KEK, db, dbx) as a minimal
EFI_SIGNATURE_LIST or raw CERT/CC AMI test Platform Key copy for lab use.
"""

from __future__ import annotations

import argparse
import struct
import sys
import uuid
from pathlib import Path
from typing import Dict, Optional

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from bootfuzz.constants import (  # noqa: E402
    EFI_CERT_X509_GUID_BYTES,
    EFI_GLOBAL_VARIABLE_GUID,
    EFI_IMAGE_SECURITY_DATABASE_GUID,
    EFI_SIG_LIST_HEADER_LEN,
    FFS_GUID_LEN,
)

GUIDS: Dict[str, str] = {
    "PK": EFI_GLOBAL_VARIABLE_GUID,
    "KEK": EFI_GLOBAL_VARIABLE_GUID,
    "db": EFI_IMAGE_SECURITY_DATABASE_GUID,
    "dbx": EFI_IMAGE_SECURITY_DATABASE_GUID,
}

X509_GUID: bytes = EFI_CERT_X509_GUID_BYTES


def guid_to_bytes(guid_str: str) -> bytes:
    """Convert a canonical GUID string to its 16-byte UEFI mixed-endian representation."""
    try:
        return uuid.UUID(guid_str).bytes_le
    except ValueError as exc:
        raise ValueError(f"bad GUID: {guid_str}") from exc


def build_sig_list(cert_or_data: bytes, owner_guid: Optional[bytes] = None) -> bytes:
    """
    Build a minimal EFI_SIGNATURE_LIST containing one EFI_SIGNATURE_DATA entry:
      SignatureType (16) + SignatureListSize (4) + SignatureHeaderSize (4)
      + SignatureSize (4) + SignatureHeader (0) + SignatureOwner (16) + Data
    """
    if owner_guid is None:
        owner_guid = b"\x00" * FFS_GUID_LEN
    if len(owner_guid) != FFS_GUID_LEN:
        raise ValueError(f"owner_guid must be {FFS_GUID_LEN} bytes, got {len(owner_guid)}")

    sig_data = owner_guid + cert_or_data
    sig_size = len(sig_data)
    list_size = EFI_SIG_LIST_HEADER_LEN + sig_size
    if list_size > 0xFFFFFFFF:
        raise ValueError("EFI_SIGNATURE_LIST exceeds 32-bit size field")

    return (
        X509_GUID
        + struct.pack("<III", list_size, 0, sig_size)
        + sig_data
    )


def make_placeholder(var_name: str) -> bytes:
    """Recognizable lab placeholder blob when no real certificate is supplied."""
    return f"BOOTFUZZ-TEST-{var_name}".encode("ascii") + b"\x00" * FFS_GUID_LEN


def main() -> int:
    parser = argparse.ArgumentParser(description="Prepare UEFI PK/KEK/db/dbx material")
    parser.add_argument("--var", required=True, choices=["PK", "KEK", "db", "dbx", "custom"],
                        help="Which variable this material is for")
    parser.add_argument("--input", type=Path, help="Existing cert, .p7, .der, .db or raw key file")
    parser.add_argument("--owner-guid", type=str, default=None,
                        help="Optional SignatureOwner GUID (default: all-zeros)")
    parser.add_argument("--placeholder", action="store_true",
                        help="Emit a recognizable test blob instead of wrapping a real file")
    parser.add_argument("--use-ami-test-pk", action="store_true",
                        help="Copy a built-in CERT/CC AMI test Platform Key (PK only)")
    parser.add_argument("-o", "--output", type=Path, required=True, help="Output file")
    args = parser.parse_args()

    owner_bytes: Optional[bytes] = None
    if args.owner_guid:
        try:
            owner_bytes = guid_to_bytes(args.owner_guid)
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1

    args.output.parent.mkdir(parents=True, exist_ok=True)

    if args.use_ami_test_pk:
        if args.var != "PK":
            print("error: --use-ami-test-pk is only valid for PK", file=sys.stderr)
            return 1
        src = _REPO_ROOT / "keys" / "AmiTestPk00.p7"
        if not src.is_file():
            print(f"error: built-in key not found: {src}", file=sys.stderr)
            return 1
        args.output.write_bytes(src.read_bytes())
        print(f"[+] Copied AMI test PK -> {args.output}")
        return 0

    if args.placeholder or args.input is None:
        blob = make_placeholder(args.var)
        print(f"[+] Using placeholder blob for {args.var}")
    else:
        if not args.input.is_file():
            print(f"error: input not found: {args.input}", file=sys.stderr)
            return 1
        blob = args.input.read_bytes()
        print(f"[+] Wrapping {args.input.name} ({len(blob)} bytes)")

    siglist = build_sig_list(blob, owner_guid=owner_bytes)
    args.output.write_bytes(siglist)
    print(f"[+] EFI_SIGNATURE_LIST written to {args.output} ({len(siglist)} bytes)")
    print(f"    Suggested GUID for {args.var}: {GUIDS.get(args.var, 'custom')}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
