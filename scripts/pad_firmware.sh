#!/usr/bin/env bash
# pad_firmware.sh
# Pad a firmware image to a multiple of 0x1000 (4096 bytes) with 0xFF so QEMU
# accepts it as pflash. Portable across Linux, macOS, and WSL/Git Bash;
# idempotent (handles IN == OUT cleanly); streams in 64 KiB chunks.

set -euo pipefail

if [[ $# -lt 2 ]]; then
    echo "usage: $0 INPUT OUTPUT" >&2
    exit 1
fi

IN="$1"
OUT="$2"

if [[ ! -f "$IN" ]]; then
    echo "error: not a file: $IN" >&2
    exit 1
fi

python3 - "$IN" "$OUT" <<'PY'
import os
import shutil
import sys
from pathlib import Path

ALIGN = 0x1000
CHUNK = 65536

src = Path(sys.argv[1])
dst = Path(sys.argv[2])
size = src.stat().st_size

if size == 0:
    print(f"error: input firmware is empty (0 bytes): {src}", file=sys.stderr)
    sys.exit(1)

dst.parent.mkdir(parents=True, exist_ok=True)
same = dst.exists() and os.path.samefile(src, dst)
remainder = size % ALIGN

if remainder == 0:
    if not same:
        shutil.copy2(src, dst)
    print(f"[+] already aligned ({size} bytes): {dst}")
    sys.exit(0)

pad = ALIGN - remainder
if same:
    with dst.open("ab") as fh:
        fh.write(b"\xff" * pad)
else:
    with src.open("rb") as fin, dst.open("wb") as fout:
        shutil.copyfileobj(fin, fout, length=CHUNK)
        fout.write(b"\xff" * pad)

print(f"[+] padded {size} -> {size + pad} bytes (+{pad} 0xFF bytes): {dst}")
PY
