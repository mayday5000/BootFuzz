#!/usr/bin/env python3
"""
craft_attack_flash.py

Build a lab flash image by splicing a payload into a template at a chosen offset.
This is an original helper inspired by the idea of "attack flash" builders used
in boot-chain labs. It does not reproduce any third-party script.

Typical use:
  python3 scripts/craft_attack_flash.py template.bin payload.bin -o attack.bin --offset 0x1000
"""

import argparse
from pathlib import Path


def splice(template: bytes, payload: bytes, offset: int) -> bytes:
    """Return a copy of template with payload written at offset.

    Extends the image with zeros if the payload would run past the end.
    """
    end = offset + len(payload)
    if end > len(template):
        out = bytearray(end)
        out[: len(template)] = template
    else:
        out = bytearray(template)
    out[offset:end] = payload
    return bytes(out)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Splice a payload into a flash/ROM template at a given offset."
    )
    parser.add_argument("template", type=Path, help="Flash or ROM template")
    parser.add_argument("payload", type=Path, help="Bytes to splice in")
    parser.add_argument("-o", "--output", type=Path, default=Path("attack_flash.bin"))
    parser.add_argument("--offset", type=lambda x: int(x, 0), default=0, help="Hex or decimal offset")
    args = parser.parse_args()

    if not args.template.is_file():
        parser.error(f"template not found: {args.template}")
    if not args.payload.is_file():
        parser.error(f"payload not found: {args.payload}")

    template = args.template.read_bytes()
    payload = args.payload.read_bytes()
    if args.offset < 0:
        parser.error("offset must be >= 0")

    result = splice(template, payload, args.offset)
    args.output.write_bytes(result)
    print(f"[+] Wrote {len(result)}-byte image to {args.output}")
    print(f"[+] Spliced {len(payload)} bytes at offset {args.offset:#x}")


if __name__ == "__main__":
    main()
