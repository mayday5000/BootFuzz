#!/usr/bin/env bash
# build_release.sh
# Build reproducible release artifacts inside <repo>/release/:
#   - release/bin/linux-x86_64/afl_fv_harness     (hardened PIE C11 binary)
#   - release/bin/windows-x86_64/afl_fv_harness.exe (preserved from Windows MSVC
#                                                    build, or cross-compiled via MinGW)
#   - release/payloads_bin/*.bin                  (assembled structured .S fixtures)
#   - release/RELEASE_NOTES.md
#   - release/SHA256SUMS.txt                      (verified via sha256sum -c)
#
# Optional: pass `--package-zip /path/to/BootFuzz_v77.zip` to generate an
# external GitHub-ready archive (never placed inside release/).

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REL="$ROOT/release"
VER_TAG="v77"
PACKAGE_ZIP=""

while [[ $# -gt 0 ]]; do
    case "$1" in
        --package-zip)
            [[ $# -ge 2 ]] || { echo "error: --package-zip requires a path" >&2; exit 1; }
            PACKAGE_ZIP="$2"; shift 2 ;;
        -h|--help)
            echo "Usage: $0 [VERSION_TAG] [--package-zip DEST.zip]"
            exit 0
            ;;
        -*)
            echo "error: unknown option: $1" >&2
            exit 1
            ;;
        *)
            VER_TAG="$1"; shift ;;
    esac
done

export PYTHONDONTWRITEBYTECODE=1

echo "=== Building BootFuzz ${VER_TAG} release inside ${REL} ==="

# 1. Normalize Unix LF on shell scripts & Makefile
python3 - "$ROOT" <<'PY'
import sys
from pathlib import Path
root = Path(sys.argv[1])
targets = [root / "deploy.sh", root / "Makefile", *sorted((root / "scripts").glob("*.sh"))]
for p in targets:
    if p.is_file():
        raw = p.read_bytes()
        norm = raw.replace(b"\r\n", b"\n")
        if norm != raw:
            p.write_bytes(norm)
PY

# 2. Clean caches and remove any legacy archives from release/
find "$ROOT" -maxdepth 3 -type d \( -name "__pycache__" -o -name ".pytest_cache" -o -name ".ruff_cache" \) -exec rm -rf {} + 2>/dev/null || true
find "$ROOT" -maxdepth 3 -type f -name "*.pyc" -delete 2>/dev/null || true
rm -f "$ROOT/scripts/afl_fv_harness" "$ROOT/scripts/afl_fv_harness.exe"
rm -f "$REL"/BootFuzz_*.tar.gz "$REL"/BootFuzz_*.zip

mkdir -p "$REL/bin/linux-x86_64" "$REL/bin/windows-x86_64" "$REL/payloads_bin"

# 3. Compile hardened Linux x86-64 C harness
if command -v gcc >/dev/null 2>&1; then
    gcc -std=c11 -O2 -Wall -Wextra -Werror -Wpedantic -Wconversion \
        -Wshadow -Wstrict-prototypes -Wmissing-prototypes -Wformat=2 -Wundef \
        -fstack-protector-strong -D_FORTIFY_SOURCE=2 -fPIE -pie \
        -o "$REL/bin/linux-x86_64/afl_fv_harness" \
        "$ROOT/scripts/afl_fv_harness.c"
    chmod 0755 "$REL/bin/linux-x86_64/afl_fv_harness"
    "$REL/bin/linux-x86_64/afl_fv_harness" "$ROOT/samples/good_ovmf_like.bin"
    if [[ -f "$ROOT/samples/lenovo_ideapad_slim3_15iah8_ltcn25ww_vulnerable.fd" ]]; then
        "$REL/bin/linux-x86_64/afl_fv_harness" "$ROOT/samples/lenovo_ideapad_slim3_15iah8_ltcn25ww_vulnerable.fd"
    fi
    echo "[+] Built & verified $REL/bin/linux-x86_64/afl_fv_harness"
else
    echo "[!] gcc not found; skipping Linux harness compilation" >&2
fi

# 4. Windows x86-64 C harness: cross-compile with MinGW if present, else preserve native MSVC build
WIN_OUT="$REL/bin/windows-x86_64/afl_fv_harness.exe"
if command -v x86_64-w64-mingw32-gcc >/dev/null 2>&1 && [[ ! -f "$WIN_OUT" ]]; then
    x86_64-w64-mingw32-gcc -std=c11 -O2 -Wall -Wextra -Werror -Wpedantic -Wconversion \
        -Wshadow -Wstrict-prototypes -Wmissing-prototypes -Wformat=2 -Wundef \
        -fstack-protector-strong -o "$WIN_OUT" "$ROOT/scripts/afl_fv_harness.c"
    echo "[+] Cross-compiled $WIN_OUT via MinGW-w64"
elif [[ -f "$WIN_OUT" ]]; then
    echo "[+] Preserving native Windows binary: $WIN_OUT"
else
    echo "[*] Windows binary not found ($WIN_OUT); build on Windows via scripts/build_windows_harness.ps1" >&2
fi

# 5. Assemble structured Assembly fixtures into release/payloads_bin/
python3 - "$ROOT" "$REL/payloads_bin" <<'PY'
import sys
from pathlib import Path
src_root = Path(sys.argv[1])
out_dir = Path(sys.argv[2])
sys.path.insert(0, str(src_root))
from bootfuzz.asm_loader import load_asm_stub

cases = [
    ("x86_64/rop_stub.S",        "x86_64",  "x86_64_rop_stub.bin"),
    ("x86_64/stack_pivot.S",     "x86_64",  "x86_64_stack_pivot.bin"),
    ("x86_64/vmmcall_probe.S",   "x86_64",  "x86_64_vmmcall_probe.bin"),
    ("i386/mbr_sector.S",        "i386",    "i386_mbr_sector.bin"),
    ("i386/option_rom_stub.S",   "i386",    "i386_option_rom_stub.bin"),
    ("aarch64/nop_ret_stub.S",   "aarch64", "aarch64_nop_ret_stub.bin"),
    ("mips/nop_jr_ra_stub.S",    "mips",    "mips_nop_jr_ra_stub.bin"),
    ("riscv64/nop_ret_stub.S",   "riscv64", "riscv64_nop_ret_stub.bin"),
]
for rel, arch, fname in cases:
    data = load_asm_stub(rel, arch)
    (out_dir / fname).write_bytes(data)
    print(f"[+] Assembled {fname} ({len(data)} bytes)")
PY

# 6. Generate and verify SHA256SUMS.txt over platform-separated binaries, payloads, and release notes
(
    cd "$REL"
    FILES=(
        "RELEASE_NOTES.md"
        "bin/linux-x86_64/afl_fv_harness"
        "bin/windows-x86_64/afl_fv_harness.exe"
        payloads_bin/*.bin
    )
    EXISTING=()
    for f in "${FILES[@]}"; do
        [[ -f "$f" ]] && EXISTING+=("$f")
    done
    sha256sum "${EXISTING[@]}" > SHA256SUMS.txt
    sha256sum -c SHA256SUMS.txt
)

# 7. Optional external GitHub-ready ZIP package (never written inside release/)
if [[ -n "$PACKAGE_ZIP" ]]; then
    ARCHIVE_BASE="BootFuzz_${VER_TAG}"
    STAGE="$(mktemp -d /tmp/bootfuzz_pkg_XXXXXX)"
    trap 'rm -rf "$STAGE"' EXIT
    mkdir -p "$STAGE/${ARCHIVE_BASE}"
    (
        cd "$ROOT"
        tar --exclude='__pycache__' --exclude='.pytest_cache' \
            --exclude='.ruff_cache' --exclude='*.pyc' \
            --exclude='./scripts/afl_fv_harness' --exclude='./scripts/afl_fv_harness.exe' \
            -cf - .
    ) | (cd "$STAGE/${ARCHIVE_BASE}" && tar -xf -)

    chmod 0755 "$STAGE/${ARCHIVE_BASE}/deploy.sh" \
               "$STAGE/${ARCHIVE_BASE}"/scripts/*.sh \
               "$STAGE/${ARCHIVE_BASE}"/scripts/*.py
    if [[ -f "$STAGE/${ARCHIVE_BASE}/release/bin/linux-x86_64/afl_fv_harness" ]]; then
        chmod 0755 "$STAGE/${ARCHIVE_BASE}/release/bin/linux-x86_64/afl_fv_harness"
    fi

    rm -f "$PACKAGE_ZIP"
    (cd "$STAGE" && zip -qr "$PACKAGE_ZIP" "${ARCHIVE_BASE}")
    echo "[+] Packaged external GitHub archive: ${PACKAGE_ZIP}"
fi

echo "[+] Release ${VER_TAG} complete in ${REL}"
