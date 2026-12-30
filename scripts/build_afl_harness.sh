#!/usr/bin/env bash
# Build scripts/afl_fv_harness from scripts/afl_fv_harness.c with strict warnings.
# Prefers afl-clang-fast (for AFL++ edge coverage), falls back to clang/gcc.
# Pass --sanitizers to enable AddressSanitizer + UndefinedBehaviorSanitizer.

set -euo pipefail

SANITIZERS=0
while [[ $# -gt 0 ]]; do
    case "$1" in
        --sanitizers) SANITIZERS=1; shift ;;
        -h|--help)
            echo "Usage: $0 [--sanitizers]"
            exit 0
            ;;
        *)
            echo "error: unknown option: $1" >&2
            exit 1
            ;;
    esac
done

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SRC="$ROOT/scripts/afl_fv_harness.c"
OUT="$ROOT/scripts/afl_fv_harness"
CFLAGS=(-std=c11 -O2 -Wall -Wextra -Werror -Wpedantic -Wconversion)

if [[ "$SANITIZERS" -eq 1 ]]; then
    CFLAGS+=("-fsanitize=address,undefined" -fno-omit-frame-pointer -g)
fi

if command -v afl-clang-fast >/dev/null 2>&1; then
    echo "[+] Building AFL++-instrumented harness with afl-clang-fast"
    afl-clang-fast "${CFLAGS[@]}" -o "$OUT" "$SRC"
elif command -v clang >/dev/null 2>&1; then
    echo "[*] afl-clang-fast not found; building uninstrumented fallback with clang"
    clang "${CFLAGS[@]}" -o "$OUT" "$SRC"
elif command -v gcc >/dev/null 2>&1; then
    echo "[*] afl-clang-fast not found; building uninstrumented fallback with gcc"
    gcc "${CFLAGS[@]}" -o "$OUT" "$SRC"
else
    echo "[!] No C compiler found; skipping harness build"
    exit 0
fi

echo "[+] Wrote $OUT"
