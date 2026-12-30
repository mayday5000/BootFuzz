#!/usr/bin/env python3
"""
CVE-class lab payload generator for BootFuzz.

Upgrades over v74:
  - Assembles machine-code fixtures (`rop-stub`, `stack-pivot`, `hypervisor`,
    `mbr-bootkit`, `option-rom`) from structured, commented Assembly sources
    under `payloads/asm/` rather than embedding raw hex byte arrays in Python.
  - Builds structurally valid BMP headers via shared `bootfuzz.asm_loader.build_bmp`.
  - Uses named constants from `bootfuzz.constants`.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from bootfuzz.asm_loader import build_bmp, load_asm_stub  # noqa: E402
from bootfuzz.constants import (  # noqa: E402
    DEFAULT_SMM_COMM_BUFFER_SIZE,
    EFI_CERT_X509_GUID_BYTES,
    ELF_MAGIC,
    FDT_MAGIC,
    MBR_BOOT_SIGNATURE,
    MBR_SECTOR_BYTES,
    MZ_MAGIC,
)


def build_pxe_overflow() -> bytes:
    """Synthetic PXE-style buffer that exceeds a typical 504-byte ICMP error area."""
    return b"\x01\x02\x03\x04" + b"\xff" * 512


def build_logofail_bmp() -> bytes:
    """Structurally valid BMP with a lab marker for DXE image-parser testing."""
    return build_bmp(b"BRLY" * 32)


def build_logofail_png() -> bytes:
    """PNG header with an oversized IHDR width (integer-overflow class marker)."""
    png_sig = b"\x89PNG\r\n\x1a\n"
    ihdr_len_and_tag = (13).to_bytes(4, "big") + b"IHDR"
    width = (0x80000040).to_bytes(4, "big")
    height = (0x100).to_bytes(4, "big")
    ihdr_tail = bytes([8, 2, 0, 0, 0])  # 8-bit RGB, deflate, default filter, non-interlaced
    return png_sig + ihdr_len_and_tag + width + height + ihdr_tail


def build_fit_bypass() -> bytes:
    """FIT-like blob with a hashed-nodes marker."""
    return FDT_MAGIC + b"hashed-nodes" + b"\x00" * 16 + b"unsigned"


def build_elf_header() -> bytes:
    """Truncated ELF header marker."""
    return ELF_MAGIC + b"\x00" * 20


def build_siglist_truncated() -> bytes:
    """Truncated EFI_SIGNATURE_LIST buffer (X.509 cert GUID + undersized ListSize)."""
    return EFI_CERT_X509_GUID_BYTES + (0x10).to_bytes(4, "little") + b"\xff" * 16


def build_smm_communicate() -> bytes:
    """SMM communicate-buffer style marker."""
    return b"SMM\x00" + (DEFAULT_SMM_COMM_BUFFER_SIZE * 16).to_bytes(4, "little") + b"Communicate" + b"\x41" * 64


def build_option_rom() -> bytes:
    """Assemble PCI Option ROM header + stub from `payloads/asm/i386/option_rom_stub.S`."""
    try:
        return load_asm_stub("i386/option_rom_stub.S", "i386")
    except RuntimeError:
        # Only used if neither GNU `as` nor Keystone is installed on host.
        return MBR_BOOT_SIGNATURE + (0xFFFF).to_bytes(2, "little") + b"OPTIONROM" + b"\x90" * 16 + b"\xcb"


def build_pkfail() -> bytes:
    """Default / test Platform Key marker."""
    return b"DO NOT TRUST" + b"\x00" * 4 + b"AMI Test PK" + b"\x00" * 8 + b"Platform Key"


def build_bootloader() -> bytes:
    """Short GRUB-style configuration fragment."""
    return b"set root=(hd0,1)\nlinux /boot/vmlinuz\ninitrd /boot/initrd\nboot\n"


def build_rop_stub() -> bytes:
    """Assemble x86_64 frame-epilogue fixture from `payloads/asm/x86_64/rop_stub.S`."""
    return load_asm_stub("x86_64/rop_stub.S", "x86_64")


def build_stack_pivot() -> bytes:
    """Assemble x86_64 `xchg rsp, rax; ret` fixture from `payloads/asm/x86_64/stack_pivot.S`."""
    return load_asm_stub("x86_64/stack_pivot.S", "x86_64")


def build_byovd_marker() -> bytes:
    """Strings matching the BYOVD monitor-driver detection rule."""
    return MZ_MAGIC + b"\x00" * 16 + b"SIVX64" + b"ASTRA64" + b"ArgusMonitor"


def build_mbr_bootkit() -> bytes:
    """Assemble 512-byte 16-bit real-mode MBR fixture from `payloads/asm/i386/mbr_sector.S`."""
    try:
        return load_asm_stub("i386/mbr_sector.S", "i386")
    except RuntimeError:
        # Host lacks both GNU `as` and Keystone; build matching 512-byte sector layout.
        mbr = bytearray(MBR_SECTOR_BYTES)
        mbr[0:3] = b"\xeb\x3c\x90"
        mbr[3:11] = b"BOOTKIT "
        mbr[0x3E:0x42] = b"\xfa\xf4\xeb\xfc"  # cli; hlt; jmp -4
        mbr[510:512] = MBR_BOOT_SIGNATURE
        return bytes(mbr)


def build_hypervisor_marker() -> bytes:
    """VMRUN / VMXON strings + assembled `vmmcall` stub from `payloads/asm/x86_64/vmmcall_probe.S`."""
    probe = load_asm_stub("x86_64/vmmcall_probe.S", "x86_64")
    return b"VMRUN\x00VMXON\x00" + probe


def build_measured_boot() -> bytes:
    """TCG event-log style strings for the measured-boot rule."""
    return b"TCG EVENT LOG\x00EV_EFI_BOOT_SERVICES_APPLICATION"


BUILDERS = {
    "pxe": build_pxe_overflow,
    "logofail-bmp": build_logofail_bmp,
    "logofail-png": build_logofail_png,
    "fit": build_fit_bypass,
    "elf": build_elf_header,
    "siglist": build_siglist_truncated,
    "smm": build_smm_communicate,
    "option-rom": build_option_rom,
    "pkfail": build_pkfail,
    "bootloader": build_bootloader,
    "rop-stub": build_rop_stub,
    "stack-pivot": build_stack_pivot,
    "byovd": build_byovd_marker,
    "mbr-bootkit": build_mbr_bootkit,
    "hypervisor": build_hypervisor_marker,
    "measured-boot": build_measured_boot,
}


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Generate a CVE-class payload.bin for BootFuzz lab use",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python3 scripts/generate_payload.py --cve pxe -o ./payload.bin
  python3 scripts/generate_payload.py --cve logofail-bmp -o ./logo_payload.bin
  python3 scripts/generate_payload.py --cve stack-pivot -o ./pivot.bin
""",
    )
    parser.add_argument(
        "--cve",
        choices=sorted(BUILDERS.keys()),
        required=True,
        help="Vulnerability or fixture class to synthesize",
    )
    parser.add_argument(
        "-o", "--output",
        type=Path,
        default=Path("payload.bin"),
        help="Output path (default: payload.bin)",
    )
    args = parser.parse_args()

    data = BUILDERS[args.cve]()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_bytes(data)
    print(f"[+] Wrote {len(data)}-byte {args.cve} payload to {args.output}")
    print("[+] Next: python3 scripts/generate_exploit.py", args.output, "--type ... -o ./exploit")


if __name__ == "__main__":
    main()
