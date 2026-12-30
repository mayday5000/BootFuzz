#!/usr/bin/env python3
"""
craft_attack_flash.py

Build a lab flash image by splicing a payload into a template at a chosen offset.
Hardened with non-negative offset validation and configurable max output size.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from bootfuzz.constants import DEFAULT_MAX_SPLICE_BYTES  # noqa: E402


def splice(
    template: bytes,
    payload: bytes,
    offset: int,
    max_output_size: int = DEFAULT_MAX_SPLICE_BYTES,
) -> bytes:
    """
    Return a copy of `template` with `payload` written at `offset`.
    Extends the image with zeros if the payload runs past the template end.
    Raises ValueError on negative offset or sizes exceeding `max_output_size`.
    """
    if offset < 0:
        raise ValueError(f"offset must be >= 0, got {offset}")
    end = offset + len(payload)
    out_len = max(len(template), end)
    if out_len > max_output_size:
        raise ValueError(
            f"resulting image size ({out_len} bytes) exceeds max_output_size ({max_output_size} bytes)"
        )
    out = bytearray(out_len)
    out[: len(template)] = template
    out[offset:end] = payload
    return bytes(out)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Splice a payload into a flash/ROM template at a given offset."
    )
    parser.add_argument("template", type=Path, help="Flash or ROM template")
    parser.add_argument("payload", type=Path, help="Bytes to splice in")
    parser.add_argument("-o", "--output", type=Path, default=Path("attack_flash.bin"))
    parser.add_argument("--offset", type=lambda x: int(x, 0), default=0,
                        help="Hex or decimal offset")
    parser.add_argument("--max-size", type=int, default=DEFAULT_MAX_SPLICE_BYTES,
                        help="Maximum allowed output image size in bytes (default: 256 MiB)")
    args = parser.parse_args()

    if not args.template.is_file():
        parser.error(f"template not found: {args.template}")
    if not args.payload.is_file():
        parser.error(f"payload not found: {args.payload}")
    if args.offset < 0:
        parser.error("offset must be >= 0")

    template = args.template.read_bytes()
    payload = args.payload.read_bytes()

    try:
        result = splice(template, payload, args.offset, max_output_size=args.max_size)
    except ValueError as exc:
        parser.error(str(exc))

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_bytes(result)
    print(f"[+] Wrote {len(result)}-byte image to {args.output}")
    print(f"[+] Spliced {len(payload)} bytes at offset {args.offset:#x}")


if __name__ == "__main__":
    main()
