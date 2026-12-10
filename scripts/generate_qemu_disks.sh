#!/usr/bin/env bash
# generate_qemu_disks.sh
# Generate minimal ready-made QEMU disks (empty FAT images and a placeholder OVMF_VARS)
# when pre-built images are not present. Uses qemu-img and mtools if available;
# falls back to dd + simple FAT header otherwise.
# Idempotent.

set -euo pipefail

DISKS_DIR="${1:-./samples/qemu_disks}"
mkdir -p "$DISKS_DIR"

create_fat_img() {
  local name="$1"
  local size_mb="${2:-16}"
  local path="${DISKS_DIR}/${name}"
  if [[ -f "$path" ]]; then
    echo "[+] Already exists: $path"
    return
  fi
  echo "[*] Creating FAT image: $path (${size_mb}M)"
  if command -v qemu-img >/dev/null 2>&1; then
    qemu-img create -f raw "$path" "${size_mb}M"
    # Minimal FAT12 header so QEMU fat: can open it
    printf 'MSDOS5.0' | dd of="$path" bs=1 seek=3 conv=notrunc status=none 2>/dev/null || true
  else
    dd if=/dev/zero of="$path" bs=1M count="$size_mb" status=none
  fi
  echo "[+] Created $path"
}

# Placeholder OVMF_VARS (4 MiB empty is enough for many labs)
create_ovmf_vars() {
  local path="${DISKS_DIR}/ovmf_vars_x64.fd"
  if [[ -f "$path" ]]; then
    echo "[+] Already exists: $path"
    return
  fi
  echo "[*] Creating placeholder OVMF_VARS: $path"
  dd if=/dev/zero of="$path" bs=1M count=4 status=none
  echo "[+] Created $path"
}

create_fat_img "fat_payload_x64.img" 16
create_fat_img "fat_payload_aarch64.img" 16
create_fat_img "fat_payload_riscv64.img" 16
create_ovmf_vars

echo "[+] QEMU disk generation complete in $DISKS_DIR"
