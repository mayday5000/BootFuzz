#!/usr/bin/env python3
"""
CVE-tailored payload generator for BootFuzz.

Produces a payload.bin that can be fed to generate_exploit.py or used as a
seed for the mutational fuzzer. Use this when you do not yet have a crashing
mutant from simple_fuzzer.py and want a lab-ready input that matches a known
vulnerability class (including lab helpers rop-stub and stack-pivot).

The fuzzer (scripts/simple_fuzzer.py) is the normal source of payload.bin:
it emits mutant_NNNN.bin files; you select the one that crashed the target
and pass it to generate_exploit.py. This generator fills the gap for
reproducible CVE-class inputs before a real crash is found.
"""

import argparse
from pathlib import Path


def build_pxe_overflow() -> bytes:
    """Synthetic PXE-style buffer that exceeds a typical 504-byte ICMP error area."""
    return b"\x01\x02\x03\x04" + b"\xff" * 512


def build_logofail_bmp() -> bytes:
    """Minimal BMP with a marker that image parsers may process during DXE."""
    header = bytes.fromhex(
        "424D36000000000000003600000028000000100000001000000001001800"
        "0000000000000000000000000000000000000000"
    )
    return header + b"BRLY" * 32


def build_logofail_png() -> bytes:
    """PNG header with an oversized IHDR width (integer-overflow style marker)."""
    return (
        bytes.fromhex("89504E470D0A1A0A0000000D49484452")
        + (0x80000040).to_bytes(4, "big")
        + (0x100).to_bytes(4, "big")
        + bytes.fromhex("0802000000")
    )


def build_fit_bypass() -> bytes:
    """FIT-like blob with a hashed-nodes style marker."""
    return bytes.fromhex("d00dfeed") + b"hashed-nodes" + b"\x00" * 16 + b"unsigned"


def build_elf_header() -> bytes:
    """Truncated ELF header marker."""
    return bytes.fromhex("7f454c46") + b"\x00" * 20


def build_siglist_truncated() -> bytes:
    """Short EFI_SIGNATURE_LIST-style buffer."""
    return b"\x00" * 16 + (0x10).to_bytes(4, "little") + b"\xff" * 16


def build_smm_communicate() -> bytes:
    """SMM communicate-buffer style marker."""
    return b"SMM\x00" + (0x1000).to_bytes(4, "little") + b"Communicate" + b"\x41" * 64


def build_option_rom() -> bytes:
    """Option ROM signature with an oversized size field."""
    return bytes.fromhex("55AA") + (0xFFFF).to_bytes(2, "little") + b"OPTIONROM" + b"\x90" * 32


def build_pkfail() -> bytes:
    """Default / test Platform Key marker."""
    return b"DO NOT TRUST" + b"\x00" * 4 + b"AMI Test PK" + b"\x00" * 8 + b"Platform Key"


def build_bootloader() -> bytes:
    """Short GRUB-style fragment."""
    return b"set root=(hd0,1)\nlinux /boot/vmlinuz\ninitrd /boot/initrd\nboot\n"



def build_rop_stub() -> bytes:
    """Short x86_64-style marker that ends with a ret (lab use)."""
    return bytes.fromhex("4889e5" "5dc3")  # mov rbp, rsp; pop rbp; ret


def build_stack_pivot() -> bytes:
    """Marker suggesting a stack pivot (xchg rsp, rax style placeholder)."""
    return bytes.fromhex("4889c4" "c3")  # mov rsp, rax; ret


def build_byovd_marker() -> bytes:
    """Strings that match the BYOVD monitor-driver rule."""
    return b"MZ" + b"\x00" * 16 + b"SIVX64" + b"ASTRA64" + b"ArgusMonitor"


def build_mbr_bootkit() -> bytes:
    """512-byte MBR-like sector with boot signature and BOOTKIT OEM."""
    mbr = bytearray(512)
    mbr[0:3] = b"\xeb\x3c\x90"
    mbr[3:11] = b"BOOTKIT "
    mbr[510:512] = b"\x55\xaa"
    return bytes(mbr)


def build_hypervisor_marker() -> bytes:
    """VMRUN / VMXON / VMMCALL markers for the hypervisor rule."""
    return b"VMRUN\x00VMXON\x00" + bytes.fromhex("0f01d9")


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
        description="Generate a CVE-tailored payload.bin for BootFuzz lab use",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # PXE-style overflow marker
  python3 scripts/generate_payload.py --cve pxe -o ./payload.bin

  # LogoFAIL BMP marker
  python3 scripts/generate_payload.py --cve logofail-bmp -o ./logo_payload.bin

  # Then feed it to the exploit helper
  python3 scripts/generate_exploit.py ./payload.bin --type pxe -o ./exploit_pxe

The normal pipeline is:
  1. simple_fuzzer.py produces mutant_NNNN.bin from a seed.
  2. You select the mutant that crashed the target and treat it as payload.bin.
  3. generate_exploit.py consumes that file.
This tool is the alternative when you want a reproducible CVE-class input
before a real crash exists.
"""
    )
    parser.add_argument(
        "--cve",
        choices=sorted(BUILDERS.keys()),
        required=True,
        help="Vulnerability class to synthesize"
    )
    parser.add_argument(
        "-o", "--output",
        type=Path,
        default=Path("payload.bin"),
        help="Output path (default: payload.bin)"
    )
    args = parser.parse_args()

    data = BUILDERS[args.cve]()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_bytes(data)
    print(f"[+] Wrote {len(data)}-byte {args.cve} payload to {args.output}")
    print("[+] Next: python3 scripts/generate_exploit.py", args.output, "--type ... -o ./exploit")


if __name__ == "__main__":
    main()
