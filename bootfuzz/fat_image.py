"""
Pure-Python valid FAT16 disk image and minimal PI OVMF_VARS image builder.

Ensures `scripts/generate_qemu_disks.sh` creates real, UEFI/OVMF-mountable
FAT16 filesystems (with BPB, FAT1/FAT2, root directory, and 0x55AA boot
signature) even on systems without `mkfs.fat` or `mtools`.
"""

from __future__ import annotations

import argparse
import struct
import uuid
from pathlib import Path
from typing import Tuple

from .constants import (
    EFI_SYSTEM_NV_DATA_FV_GUID_STR,
    EFI_VARIABLE_STORE_GUID_BYTES,
    FV_ERASE_POLARITY_MASK,
    FV_HEADER_MIN_LEN,
    FV_SIGNATURE,
)

SECTOR_SIZE: int = 512
SECTORS_PER_CLUSTER: int = 4  # Preferred default (used for 16 MiB images)
RESERVED_SECTORS: int = 4
NUM_FATS: int = 2
ROOT_ENTRIES: int = 512
MEDIA_DESCRIPTOR: int = 0xF8
BOOT_SIGNATURE: int = 0xAA55
FAT16_MEDIA_WORD: int = 0xFFF8
FAT16_EOC_WORD: int = 0xFFFF
FAT16_MIN_CLUSTERS: int = 4085
FAT16_MAX_CLUSTERS: int = 65524


def _select_fat16_geometry(total_sectors: int, root_dir_sectors: int) -> Tuple[int, int]:
    """
    Choose (sectors_per_cluster, sectors_per_fat) so the cluster count satisfies
    the FAT16 specification (4085 <= clusters <= 65524) across 4..2048 MiB.
    Prefers 4 sectors/cluster (2 KiB) when valid (e.g. default 16 MiB images).
    """
    for spc in (SECTORS_PER_CLUSTER, 2, 1, 8, 16, 32, 64, 128):
        spf = 1
        clusters = 0
        for _ in range(4):
            data_sectors = total_sectors - RESERVED_SECTORS - NUM_FATS * spf - root_dir_sectors
            if data_sectors <= 0:
                clusters = 0
                break
            clusters = data_sectors // spc
            new_spf = ((clusters + 2) * 2 + SECTOR_SIZE - 1) // SECTOR_SIZE
            if new_spf == spf:
                break
            spf = new_spf
        if FAT16_MIN_CLUSTERS <= clusters <= FAT16_MAX_CLUSTERS:
            return spc, spf
    raise ValueError(f"cannot compute valid FAT16 cluster geometry for {total_sectors} sectors")


def create_fat16_image(path: Path, size_mb: int = 16, volume_label: str = "BOOTFUZZ   ") -> None:
    """Create a valid, mountable FAT16 raw disk image at `path`."""
    if size_mb < 4 or size_mb > 2048:
        raise ValueError(f"size_mb out of range for FAT16 (4..2048): {size_mb}")

    total_bytes = size_mb * 1024 * 1024
    total_sectors = total_bytes // SECTOR_SIZE
    root_dir_sectors = (ROOT_ENTRIES * 32 + SECTOR_SIZE - 1) // SECTOR_SIZE
    sectors_per_cluster, sectors_per_fat = _select_fat16_geometry(total_sectors, root_dir_sectors)

    label_bytes = volume_label.encode("ascii", errors="ignore")[:11].ljust(11, b" ")
    bpb = bytearray(SECTOR_SIZE)
    bpb[0:3] = b"\xeb\x3c\x90"
    bpb[3:11] = b"MSDOS5.0"
    struct.pack_into("<H", bpb, 11, SECTOR_SIZE)
    bpb[13] = sectors_per_cluster
    struct.pack_into("<H", bpb, 14, RESERVED_SECTORS)
    bpb[16] = NUM_FATS
    struct.pack_into("<H", bpb, 17, ROOT_ENTRIES)
    struct.pack_into("<H", bpb, 19, total_sectors if total_sectors < 0x10000 else 0)
    bpb[21] = MEDIA_DESCRIPTOR
    struct.pack_into("<H", bpb, 22, sectors_per_fat)
    struct.pack_into("<H", bpb, 24, 63)        # Sectors per track
    struct.pack_into("<H", bpb, 26, 255)       # Heads
    struct.pack_into("<I", bpb, 28, 0)         # Hidden sectors
    struct.pack_into("<I", bpb, 32, total_sectors if total_sectors >= 0x10000 else 0)
    bpb[36] = 0x80                              # Drive number
    bpb[38] = 0x29                              # Extended boot signature
    struct.pack_into("<I", bpb, 39, 0xB007F022)  # Volume serial
    bpb[43:54] = label_bytes
    bpb[54:62] = b"FAT16   "
    struct.pack_into("<H", bpb, 510, BOOT_SIGNATURE)

    fat_first_sector = bytearray(SECTOR_SIZE)
    struct.pack_into("<HH", fat_first_sector, 0, FAT16_MEDIA_WORD, FAT16_EOC_WORD)

    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("wb") as fh:
        fh.truncate(total_bytes)
        fh.seek(0)
        fh.write(bpb)
        for fat_idx in range(NUM_FATS):
            fat_off = (RESERVED_SECTORS + fat_idx * sectors_per_fat) * SECTOR_SIZE
            fh.seek(fat_off)
            fh.write(fat_first_sector)


def create_ovmf_vars_stub(path: Path, size_kb: int = 512) -> None:
    """
    Create a minimal structurally valid PI NVRAM Firmware Volume (`_FVH` +
    valid 16-bit header checksum + EDK2 `VARIABLE_STORE_HEADER`) when no host
    OVMF_VARS.fd template is available.
    """
    if size_kb < 64 or size_kb % 64 != 0:
        raise ValueError("size_kb must be a multiple of 64 KiB (>= 64)")
    total_bytes = size_kb * 1024
    block_size = 0x10000
    num_blocks = total_bytes // block_size

    fv_hdr = bytearray(FV_HEADER_MIN_LEN)
    fv_hdr[0x10:0x20] = uuid.UUID(EFI_SYSTEM_NV_DATA_FV_GUID_STR).bytes_le
    struct.pack_into("<Q", fv_hdr, 0x20, total_bytes)
    fv_hdr[0x28:0x2C] = FV_SIGNATURE
    struct.pack_into("<I", fv_hdr, 0x2C, FV_ERASE_POLARITY_MASK | 0x0004FEFF)
    struct.pack_into("<H", fv_hdr, 0x30, FV_HEADER_MIN_LEN)
    fv_hdr[0x37] = 2  # Revision 2
    struct.pack_into("<II", fv_hdr, 0x38, num_blocks, block_size)
    struct.pack_into("<II", fv_hdr, 0x40, 0, 0)  # Block-map terminator
    # Compute 16-bit header checksum so sum of UINT16 words == 0
    total_sum = sum(struct.unpack_from("<H", fv_hdr, i)[0] for i in range(0, FV_HEADER_MIN_LEN, 2))
    struct.pack_into("<H", fv_hdr, 0x32, (-total_sum) & 0xFFFF)

    # EDK2 VARIABLE_STORE_HEADER right after FV header (28 bytes)
    var_store_size = total_bytes - FV_HEADER_MIN_LEN
    vs_hdr = bytearray(28)
    vs_hdr[0:16] = EFI_VARIABLE_STORE_GUID_BYTES
    struct.pack_into("<I", vs_hdr, 16, var_store_size)
    vs_hdr[20] = 0x5A  # VARIABLE_STORE_FORMATTED
    vs_hdr[21] = 0xFE  # VARIABLE_STORE_HEALTHY

    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("wb") as fh:
        fh.write(fv_hdr)
        fh.write(vs_hdr)
        remaining = total_bytes - len(fv_hdr) - len(vs_hdr)
        chunk = b"\xff" * 65536
        while remaining > 0:
            n = min(remaining, len(chunk))
            fh.write(chunk[:n])
            remaining -= n


def main() -> None:
    parser = argparse.ArgumentParser(description="Create valid FAT16 or OVMF_VARS images")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_fat = sub.add_parser("fat16", help="Create a valid FAT16 disk image")
    p_fat.add_argument("output", type=Path)
    p_fat.add_argument("--size-mb", type=int, default=16)
    p_fat.add_argument("--label", default="BOOTFUZZ")

    p_vars = sub.add_parser("ovmf-vars", help="Create a minimal valid PI OVMF_VARS FV")
    p_vars.add_argument("output", type=Path)
    p_vars.add_argument("--size-kb", type=int, default=512)

    args = parser.parse_args()
    if args.cmd == "fat16":
        create_fat16_image(args.output, size_mb=args.size_mb, volume_label=args.label)
    else:
        create_ovmf_vars_stub(args.output, size_kb=args.size_kb)


if __name__ == "__main__":
    main()
