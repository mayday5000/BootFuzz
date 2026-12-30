#!/usr/bin/env python3
"""
verify_pkfail.py

Local verification of Platform Key (PK) material for PKfail
(Binarly BRLY-2024-005 / CVE-2024-8105 / VU#455367).

Upgrades over v74:
  - Scans raw bytes, UTF-16LE strings, decompressed UEFI FV sections, and NVRAM
  - Hashes and compares reference test keys from `--keys` (`AmiTestPk*.p7`)
    against the target image / extracted blobs (SHA-256 & DER/content matching)
  - Replaces unsafe `curl -F` shell command with stdlib `urllib.request`
    guarded behind explicit `--confirm-upload`
"""

from __future__ import annotations

import argparse
import hashlib
import sys
import urllib.error
import urllib.request
import uuid
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))
_SCRIPTS_DIR = Path(__file__).resolve().parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from bootfuzz.byte_reader import ByteReader  # noqa: E402
from ffs_fv_scanner import walk as walk_fv  # noqa: E402
from uefi_image import parse_nvram  # noqa: E402

ASCII_PATTERNS: Tuple[bytes, ...] = (
    b"DO NOT TRUST",
    b"DO NOT SHIP",
    b"AMI Test PK",
    b"DO NOT TRUST - AMI Test PK",
)

UTF16_PATTERNS: Tuple[Tuple[str, bytes], ...] = tuple(
    (p.decode("ascii"), p.decode("ascii").encode("utf-16le")) for p in ASCII_PATTERNS
)


def load_reference_keys(keys_dir: Path) -> Dict[str, Tuple[str, bytes]]:
    """Return {filename: (sha256_hex, raw_bytes)} for reference AMI test PK files."""
    refs: Dict[str, Tuple[str, bytes]] = {}
    if not keys_dir.is_dir():
        return refs
    for p in sorted(keys_dir.glob("AmiTestPk*.p7")):
        raw = p.read_bytes()
        refs[p.name] = (hashlib.sha256(raw).hexdigest(), raw)
    return refs


def _collect_decompressed_blobs(sections: List[dict], out: List[Tuple[str, bytes]]) -> None:
    for s in sections:
        plain = s.get("_plain")
        if isinstance(plain, bytes) and plain:
            out.append((f"section:{s.get('processing', s.get('type_name', 'sec'))}", plain))
        if s.get("nested"):
            _collect_decompressed_blobs(s["nested"], out)
        for nv in s.get("nested_volumes", []):
            for nf in nv.get("files", []):
                _collect_decompressed_blobs(nf.get("sections", []), out)


def _scan_buffer(
    buf: bytes,
    source_label: str,
    ref_keys: Dict[str, Tuple[str, bytes]],
    seen: Set[str],
) -> List[str]:
    hits: List[str] = []
    for pat in ASCII_PATTERNS:
        if pat in buf:
            text = pat.decode("ascii")
            key = f"{source_label}:{text}"
            if key not in seen:
                seen.add(key)
                hits.append(f"{text} ({source_label})")
    for label, pat16 in UTF16_PATTERNS:
        if pat16 in buf:
            key = f"{source_label}:utf16:{label}"
            if key not in seen:
                seen.add(key)
                hits.append(f"{label} [UTF-16LE] ({source_label})")

    buf_sha = hashlib.sha256(buf).hexdigest()
    for fname, (ref_sha, ref_raw) in ref_keys.items():
        if buf_sha == ref_sha or (len(ref_raw) >= 64 and ref_raw in buf):
            key = f"refkey:{fname}"
            if key not in seen:
                seen.add(key)
                hits.append(f"Matched reference key {fname} (sha256={ref_sha[:16]}...)")
    return hits


def scan_file(path: Path, keys_dir: Optional[Path] = None) -> List[str]:
    """Scan raw image, decompressed UEFI FV sections, and NVRAM PK entries."""
    with ByteReader.open_file(path) as reader:
        data = reader.slice(0, len(reader))

    ref_keys = load_reference_keys(keys_dir) if keys_dir else {}
    seen: Set[str] = set()
    hits = _scan_buffer(data, "raw", ref_keys, seen)

    # Scan NVRAM PK/PKDefault values if present
    for rec in parse_nvram(data):
        if rec.get("name") in ("PK", "PKDefault") and rec.get("data_size", 0) > 0:
            off = rec["data_offset"]
            sz = rec["data_size"]
            hits.extend(_scan_buffer(data[off : off + sz], f"nvram:{rec['name']}", ref_keys, seen))

    # Scan decompressed FV sections (catches PKDefault embedded in compressed FVs)
    if b"_FVH" in data:
        volumes = walk_fv(data, with_sections=True, keep_payloads=True)
        blobs: List[Tuple[str, bytes]] = []
        for fv in volumes:
            for f in fv.get("files", []):
                _collect_decompressed_blobs(f.get("sections", []), blobs)
        for label, blob in blobs:
            hits.extend(_scan_buffer(blob, label, ref_keys, seen))

    return hits


def online_check(path: Path, confirm_upload: bool = False) -> None:
    """Optional multipart upload to https://pk.fail/ using stdlib urllib (no shell curl)."""
    if not confirm_upload:
        print("[!] Refusing to upload binary to https://pk.fail/ without --confirm-upload.")
        print("    Pass --online --confirm-upload if you explicitly consent to uploading this file.")
        return

    print("[*] Uploading target to https://pk.fail/ (Binarly)")
    boundary = f"----BootFuzzBoundary{uuid.uuid4().hex}"
    safe_name = "".join(c if c.isalnum() or c in "._-" else "_" for c in path.name)
    body = (
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="file"; filename="{safe_name}"\r\n'
        f"Content-Type: application/octet-stream\r\n\r\n"
    ).encode("utf-8") + path.read_bytes() + f"\r\n--{boundary}--\r\n".encode("utf-8")

    req = urllib.request.Request(
        "https://pk.fail/",
        data=body,
        headers={
            "Content-Type": f"multipart/form-data; boundary={boundary}",
            "User-Agent": "BootFuzz/0.77",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            text = resp.read(2048).decode("utf-8", errors="replace")
            print("[*] Online response (truncated):")
            print(text[:500])
    except (urllib.error.URLError, OSError, TimeoutError) as exc:
        print(f"[!] Online check unavailable: {exc}")
        print("    Manual: upload the binary at https://pk.fail/")


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify PK for PKfail patterns and reference key hashes")
    parser.add_argument("target", type=Path, help="Firmware image or PK variable dump")
    parser.add_argument("--online", action="store_true",
                        help="Also upload to Binarly pk.fail online checker (requires --confirm-upload)")
    parser.add_argument("--confirm-upload", action="store_true",
                        help="Explicitly confirm uploading target binary to external pk.fail service")
    parser.add_argument("--keys", type=Path, default=_REPO_ROOT / "keys",
                        help="Directory containing AmiTestPk*.p7 reference keys")
    args = parser.parse_args()

    if not args.target.is_file():
        print(f"error: not a file: {args.target}", file=sys.stderr)
        return 1

    hits = scan_file(args.target, keys_dir=args.keys)
    if hits:
        print(f"[!] PKfail indicators found in {args.target.name}:")
        for h in hits:
            print(f"    - {h}")
        print("[!] This image likely contains an untrusted AMI test Platform Key.")
        print("    See https://www.binarly.io/pkfail and CVE-2024-8105 / VU#455367.")
    else:
        print(f"[+] No known PKfail indicators found in {args.target.name}")

    refs = load_reference_keys(args.keys)
    if refs:
        print(f"[*] Checked against {len(refs)} reference test key(s) in {args.keys}:")
        for fname, (sha, _) in refs.items():
            print(f"    - {fname} (sha256={sha[:16]}...)")

    if args.online:
        online_check(args.target, confirm_upload=args.confirm_upload)

    return 0 if not hits else 2


if __name__ == "__main__":
    raise SystemExit(main())
