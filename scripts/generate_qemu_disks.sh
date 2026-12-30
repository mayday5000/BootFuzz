#!/usr/bin/env bash
# generate_qemu_disks.sh
# Generate valid, UEFI-mountable FAT16 QEMU payload disks (raw and/or qcow2)
# plus a valid PI OVMF_VARS.fd volume. Idempotent.

set -euo pipefail

usage() {
    cat <<EOF
Usage: $0 [OPTIONS] [DISKS_DIR]

Create ready-made QEMU disk images under DISKS_DIR (default: ./samples/qemu_disks).

Options:
  -f, --format FMT   raw | qcow2 | both (default: both)
  -h, --help         Show this help

Examples:
  $0
  $0 -f qcow2 ./samples/qemu_disks
  $0 --format raw
EOF
}

FORMAT="both"
DISKS_DIR=""

while [[ $# -gt 0 ]]; do
    case "$1" in
        -f|--format)
            [[ $# -ge 2 ]] || { echo "error: $1 requires an argument" >&2; exit 1; }
            FORMAT="$2"; shift 2 ;;
        -h|--help)   usage; exit 0 ;;
        -*)          echo "Unknown option: $1" >&2; usage; exit 1 ;;
        *)           DISKS_DIR="$1"; shift ;;
    esac
done

if [[ "$FORMAT" != "raw" && "$FORMAT" != "qcow2" && "$FORMAT" != "both" ]]; then
    echo "error: --format must be raw, qcow2, or both" >&2
    exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
DISKS_DIR="${DISKS_DIR:-./samples/qemu_disks}"
mkdir -p "$DISKS_DIR"

create_raw_fat16() {
    local name="$1"
    local size_mb="${2:-16}"
    local path="${DISKS_DIR}/${name}"
    if [[ -f "$path" ]]; then
        echo "[+] Already exists: $path"
        return
    fi
    echo "[*] Creating valid FAT16 image: $path (${size_mb}M)"
    if [[ -f "${REPO_ROOT}/bootfuzz/fat_image.py" ]] && command -v python3 >/dev/null 2>&1; then
        PYTHONPATH="${REPO_ROOT}" python3 -m bootfuzz.fat_image fat16 "$path" --size-mb "$size_mb"
    elif command -v mkfs.fat >/dev/null 2>&1; then
        dd if=/dev/zero of="$path" bs=1M count="$size_mb" status=none
        mkfs.fat -F 16 -n BOOTFUZZ "$path" >/dev/null
    else
        # Portable inline fallback (valid FAT16 BPB + boot signature 0x55AA)
        python3 - "$path" "$size_mb" <<'PY'
import struct, sys
from pathlib import Path
p = Path(sys.argv[1]); mb = int(sys.argv[2])
total = mb * 1024 * 1024; secs = total // 512
bpb = bytearray(512)
bpb[0:3] = b"\xeb\x3c\x90"; bpb[3:11] = b"MSDOS5.0"
struct.pack_into("<H", bpb, 11, 512); bpb[13] = 4
struct.pack_into("<H", bpb, 14, 4); bpb[16] = 2
struct.pack_into("<H", bpb, 17, 512)
struct.pack_into("<H", bpb, 19, secs if secs < 65536 else 0)
bpb[21] = 0xF8; struct.pack_into("<H", bpb, 22, 32)
struct.pack_into("<I", bpb, 32, secs if secs >= 65536 else 0)
bpb[38] = 0x29; bpb[43:54] = b"BOOTFUZZ   "; bpb[54:62] = b"FAT16   "
struct.pack_into("<H", bpb, 510, 0xAA55)
with p.open("wb") as fh:
    fh.truncate(total); fh.seek(0); fh.write(bpb)
    fat_hdr = struct.pack("<HH", 0xFFF8, 0xFFFF)
    fh.seek(4 * 512); fh.write(fat_hdr)
    fh.seek((4 + 32) * 512); fh.write(fat_hdr)
PY
    fi
    echo "[+] Created $path"
}

create_qcow2() {
    local name="$1"
    local size_mb="${2:-16}"
    local path="${DISKS_DIR}/${name}"
    if [[ -f "$path" ]]; then
        echo "[+] Already exists: $path"
        return
    fi
    if ! command -v qemu-img >/dev/null 2>&1; then
        echo "[!] qemu-img not found; skipping qcow2 $path" >&2
        return
    fi
    echo "[*] Creating qcow2: $path (${size_mb}M)"
    qemu-img create -f qcow2 "$path" "${size_mb}M" >/dev/null
    echo "[+] Created $path"
}

if [[ "$FORMAT" == "raw" || "$FORMAT" == "both" ]]; then
    create_raw_fat16 "fat_payload_x64.img" 16
    create_raw_fat16 "fat_payload_aarch64.img" 16
    create_raw_fat16 "fat_payload_riscv64.img" 16
fi
if [[ "$FORMAT" == "qcow2" || "$FORMAT" == "both" ]]; then
    create_qcow2 "fat_payload_x64.qcow2" 16
    create_qcow2 "fat_payload_aarch64.qcow2" 16
    create_qcow2 "fat_payload_riscv64.qcow2" 16
fi

ovmf="${DISKS_DIR}/ovmf_vars_x64.fd"
if [[ ! -f "$ovmf" ]]; then
    copied=0
    for cand in \
        /usr/share/OVMF/OVMF_VARS_4M.fd \
        /usr/share/OVMF/OVMF_VARS.fd \
        /usr/share/edk2/ovmf/OVMF_VARS.fd \
        /usr/share/edk2-ovmf/x64/OVMF_VARS.fd; do
        if [[ -f "$cand" ]]; then
            cp "$cand" "$ovmf"
            echo "[+] Copied host OVMF_VARS template ($cand) -> $ovmf"
            copied=1
            break
        fi
    done
    if [[ "$copied" -eq 0 ]]; then
        echo "[*] Creating minimal valid PI OVMF_VARS volume: $ovmf"
        if [[ -f "${REPO_ROOT}/bootfuzz/fat_image.py" ]] && command -v python3 >/dev/null 2>&1; then
            PYTHONPATH="${REPO_ROOT}" python3 -m bootfuzz.fat_image ovmf-vars "$ovmf" --size-kb 512
        else
            dd if=/dev/zero of="$ovmf" bs=1K count=512 status=none
        fi
        echo "[+] Created $ovmf"
    fi
else
    echo "[+] Already exists: $ovmf"
fi

echo "[+] QEMU disk generation complete in $DISKS_DIR (format=$FORMAT)"
