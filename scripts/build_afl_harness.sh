#!/usr/bin/env bash
# Build the instrumented FV harness when afl-clang-fast is present.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SRC="$ROOT/scripts/afl_fv_harness.c"
OUT="$ROOT/scripts/afl_fv_harness"
if command -v afl-clang-fast >/dev/null 2>&1; then
    echo "[+] Building instrumented harness with afl-clang-fast"
    afl-clang-fast -O2 -o "$OUT" "$SRC"
elif command -v gcc >/dev/null 2>&1; then
    echo "[*] afl-clang-fast not found; building uninstrumented fallback with gcc"
    gcc -O2 -o "$OUT" "$SRC"
else
    echo "[!] No C compiler; skip harness build"
    exit 0
fi
echo "[+] Wrote $OUT"
