#!/usr/bin/env bash
# check_qemu_disks.sh
# Check for ready-made QEMU disk images. If missing, invoke the generator.
# Idempotent. Called from prepare_qemu_repro.sh; safe to run directly.

set -euo pipefail

usage() {
    cat <<EOF
Usage: $0 [OPTIONS] [DISKS_DIR]

Verify ready-made images exist; generate any that are missing.

Options:
  -f, --format FMT   raw | qcow2 | both (default: both)
  -h, --help         Show this help

Examples:
  $0
  $0 -f qcow2 ./samples/qemu_disks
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
DISKS_DIR="${DISKS_DIR:-${SCRIPT_DIR}/../samples/qemu_disks}"
GENERATOR="${SCRIPT_DIR}/generate_qemu_disks.sh"
mkdir -p "$DISKS_DIR"

NEEDED=( "ovmf_vars_x64.fd" )
if [[ "$FORMAT" == "raw" || "$FORMAT" == "both" ]]; then
    NEEDED+=( "fat_payload_x64.img" "fat_payload_aarch64.img" "fat_payload_riscv64.img" )
fi
if [[ "$FORMAT" == "qcow2" || "$FORMAT" == "both" ]]; then
    NEEDED+=( "fat_payload_x64.qcow2" "fat_payload_aarch64.qcow2" "fat_payload_riscv64.qcow2" )
fi

MISSING=0
for img in "${NEEDED[@]}"; do
    if [[ ! -f "${DISKS_DIR}/${img}" ]]; then
        echo "[*] Missing ready-made disk: ${img}"
        MISSING=1
    fi
done

if [[ "$MISSING" -eq 1 ]]; then
    echo "[*] Generating missing QEMU disks (format=$FORMAT)..."
    if [[ -f "$GENERATOR" ]]; then
        bash "$GENERATOR" -f "$FORMAT" "$DISKS_DIR"
    else
        echo "error: generator not found: $GENERATOR" >&2
        exit 1
    fi
else
    echo "[+] All ready-made QEMU disks present in $DISKS_DIR (format=$FORMAT)"
fi
