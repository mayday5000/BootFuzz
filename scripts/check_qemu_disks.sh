#!/usr/bin/env bash
# check_qemu_disks.sh
# Check for ready-made QEMU disk images. If missing, invoke the generator.
# Idempotent. Intended to be called from prepare_qemu_repro.sh or deploy.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DISKS_DIR="${1:-${SCRIPT_DIR}/../samples/qemu_disks}"
GENERATOR="${SCRIPT_DIR}/generate_qemu_disks.sh"

mkdir -p "$DISKS_DIR"

NEEDED=(
  "ovmf_vars_x64.fd"
  "fat_payload_x64.img"
  "fat_payload_aarch64.img"
  "fat_payload_riscv64.img"
)

MISSING=0
for img in "${NEEDED[@]}"; do
  if [[ ! -f "${DISKS_DIR}/${img}" ]]; then
    echo "[*] Missing ready-made disk: ${img}"
    MISSING=1
  fi
done

if [[ "$MISSING" -eq 1 ]]; then
  echo "[*] Generating missing QEMU disks..."
  if [[ -f "$GENERATOR" ]]; then
    bash "$GENERATOR" "$DISKS_DIR"
  else
    echo "error: generator not found or not executable: $GENERATOR" >&2
    exit 1
  fi
else
  echo "[+] All ready-made QEMU disks present in $DISKS_DIR"
fi
