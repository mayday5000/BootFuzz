#!/usr/bin/env python3
"""
uefi_key_tool.py

Dedicated helper that prepares UEFI Secure Boot variable material
(PK, KEK, db, dbx) for use with the ROP payload builder.

Output is a minimal EFI_SIGNATURE_LIST or a raw test-cert copy.
It is not a valid UEFI authenticated variable.

It can:
- Wrap an existing certificate or key file into a minimal EFI_SIGNATURE_LIST
- Emit a placeholder "test" blob when you have no real key
- Copy a built-in CERT/CC AMI test Platform Key as a ready-made PK
- Write a raw variable-data file that build_rop_payload.py can reference

This is lab material only. It does not produce a correctly signed
authenticated variable (that still needs the platform key and the
UEFI authenticated-variable format). It gives you a file you can
point the interactive builder at.
"""

import argparse
import shutil
import struct
import sys
from pathlib import Path

# Well-known GUIDs
GUIDS = {
    "PK":  "8be4df61-93ca-11d2-aa0d-00e098032b8c",
    "KEK": "8be4df61-93ca-11d2-aa0d-00e098032b8c",
    "db":  "d719b2cb-3d3a-4596-a3bc-dad00e67656f",
    "dbx": "d719b2cb-3d3a-4596-a3bc-dad00e67656f",
}

# EFI_CERT_X509_GUID
X509_GUID = bytes.fromhex("a159c0a5e494a74a87b5ab155c2bf072")


def guid_to_bytes(guid_str: str) -> bytes:
    """Convert a standard GUID string to the 16-byte UEFI mixed-endian form."""
    g = guid_str.replace("-", "")
    if len(g) != 32:
        raise ValueError(f"bad GUID: {guid_str}")
    # time_low, time_mid, time_hi, then the rest as-is
    return (
        bytes.fromhex(g[0:8])[::-1]
        + bytes.fromhex(g[8:12])[::-1]
        + bytes.fromhex(g[12:16])[::-1]
        + bytes.fromhex(g[16:32])
    )


def build_sig_list(cert_or_data: bytes, owner_guid: bytes | None = None) -> bytes:
    """
    Build a minimal EFI_SIGNATURE_LIST containing one signature.
    Layout (simplified):
      SignatureType (16) + SignatureListSize (4) + SignatureHeaderSize (4)
      + SignatureSize (4) + SignatureHeader (0) + EFI_SIGNATURE_DATA
    """
    if owner_guid is None:
        owner_guid = b"\x00" * 16
    sig_data = owner_guid + cert_or_data
    sig_size = len(sig_data)
    # header size 0
    list_size = 16 + 4 + 4 + 4 + sig_size
    return (
        X509_GUID
        + struct.pack("<III", list_size, 0, sig_size)
        + sig_data
    )


def make_placeholder(var_name: str) -> bytes:
    """Tiny recognizable placeholder when the user has no real key."""
    return f"BOOTFUZZ-TEST-{var_name}".encode("ascii") + b"\x00" * 16


def main() -> int:
    parser = argparse.ArgumentParser(description="Prepare UEFI PK/KEK/db/dbx material")
    parser.add_argument("--var", required=True, choices=["PK", "KEK", "db", "dbx", "custom"],
                        help="Which variable this material is for")
    parser.add_argument("--input", type=Path, help="Existing cert, .p7, .der, .db or raw key file")
    parser.add_argument("--placeholder", action="store_true",
                        help="Emit a recognizable test blob instead of wrapping a real file")
    parser.add_argument("--use-ami-test-pk", action="store_true",
                        help="Copy a built-in CERT/CC AMI test Platform Key (PK only)")
    parser.add_argument("-o", "--output", type=Path, required=True, help="Output file")
    args = parser.parse_args()

    args.output.parent.mkdir(parents=True, exist_ok=True)

    if args.use_ami_test_pk:
        if args.var != "PK":
            print("error: --use-ami-test-pk is only valid for PK", file=sys.stderr)
            return 1
        src = Path(__file__).resolve().parents[1] / "keys" / "AmiTestPk00.p7"
        if not src.is_file():
            print(f"error: built-in key not found: {src}", file=sys.stderr)
            return 1
        data = src.read_bytes()
        args.output.write_bytes(data)
        print(f"[+] Copied AMI test PK → {args.output}")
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

    siglist = build_sig_list(blob)
    args.output.write_bytes(siglist)
    print(f"[+] EFI_SIGNATURE_LIST written to {args.output} ({len(siglist)} bytes)")
    print(f"    Suggested GUID for {args.var}: {GUIDS.get(args.var, 'custom')}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
