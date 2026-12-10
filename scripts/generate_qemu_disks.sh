#!/usr/bin/env bash
# generate_qemu_disks.sh
# Generate ready-made QEMU disks (payload volumes and a placeholder OVMF_VARS).
# Supports raw and qcow2. Idempotent.
# Raw images are minimal placeholders (OEM string only), not full FAT filesystems.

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
        -f|--format) FORMAT="$2"; shift 2 ;;
        -h|--help)   usage; exit 0 ;;
        -*)          echo "Unknown option: $1" >&2; usage; exit 1 ;;
        *)           DISKS_DIR="$1"; shift ;;
    esac
done

if [[ "$FORMAT" != "raw" && "$FORMAT" != "qcow2" && "$FORMAT" != "both" ]]; then
    echo "error: --format must be raw, qcow2, or both" >&2
    exit 1
fi

DISKS_DIR="${DISKS_DIR:-./samples/qemu_disks}"
mkdir -p "$DISKS_DIR"

create_raw() {
    local name="$1"
    local size_mb="${2:-16}"
    local path="${DISKS_DIR}/${name}"
    if [[ -f "$path" ]]; then
        echo "[+] Already exists: $path"
        return
    fi
    echo "[*] Creating raw placeholder: $path (${size_mb}M)"
    if command -v qemu-img >/dev/null 2>&1; then
        qemu-img create -f raw "$path" "${size_mb}M"
    else
        dd if=/dev/zero of="$path" bs=1M count="$size_mb" status=none
    fi
    printf 'MSDOS5.0' | dd of="$path" bs=1 seek=3 conv=notrunc status=none 2>/dev/null || true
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
    qemu-img create -f qcow2 "$path" "${size_mb}M"
    echo "[+] Created $path"
}

if [[ "$FORMAT" == "raw" || "$FORMAT" == "both" ]]; then
    create_raw "fat_payload_x64.img" 16
    create_raw "fat_payload_aarch64.img" 16
    create_raw "fat_payload_riscv64.img" 16
fi
if [[ "$FORMAT" == "qcow2" || "$FORMAT" == "both" ]]; then
    create_qcow2 "fat_payload_x64.qcow2" 16
    create_qcow2 "fat_payload_aarch64.qcow2" 16
    create_qcow2 "fat_payload_riscv64.qcow2" 16
fi

ovmf="${DISKS_DIR}/ovmf_vars_x64.fd"
if [[ ! -f "$ovmf" ]]; then
    echo "[*] Creating placeholder OVMF_VARS: $ovmf"
    dd if=/dev/zero of="$ovmf" bs=1M count=4 status=none
    echo "[+] Created $ovmf"
else
    echo "[+] Already exists: $ovmf"
fi

echo "[+] QEMU disk generation complete in $DISKS_DIR (format=$FORMAT)"
