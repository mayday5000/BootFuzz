"""
Centralized multi-architecture metadata, binary detection, Capstone/Keystone
lazy resolution (compatible with Capstone 3/4/5 and Keystone 0.9+), and
Ghidra Language ID mapping.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Dict, Optional, Tuple

from .constants import (
    COFF_HEADER_LEN,
    DOS_HEADER_MIN_LEN,
    DOS_LFANEW_OFFSET,
    ELF_CLASS_64,
    ELF_CLASS_OFFSET,
    ELF_DATA_BE,
    ELF_DATA_OFFSET,
    ELF_HEADER_MIN_LEN,
    ELF_MACHINE_OFFSET,
    ELF_MAGIC,
    ElfMachine,
    MZ_MAGIC,
    PE_SIGNATURE,
    PeMachine,
    TE_HEADER_MIN_LEN,
    TE_MAGIC,
)

# Recognized AArch64 prologue patterns:
#   stp x29, x30, [sp, #-16]! -> fd 7b bf a9
#   mov x0, #1                -> 20 00 80 d2
AARCH64_PROLOGUE_STP_FP_LR: bytes = b"\xfd\x7b\xbf\xa9"
AARCH64_PROLOGUE_MOV_X0_1: bytes = b"\x20\x00\x80\xd2"


@dataclass(frozen=True)
class ArchSpec:
    name: str
    ptr_size: int
    endian: str                   # "<" or ">"
    insn_align: int               # Minimum instruction alignment in bytes
    nop_bytes: bytes              # Native NOP instruction encoding
    ret_mnemonics: Tuple[str, ...]
    pop_like_mnemonics: Tuple[str, ...]
    ghidra_language_id: str       # Full Ghidra -processor Language ID
    ghidra_processor: str
    ghidra_variant: str
    ghidra_compiler: str
    cs_arch_attr: str
    cs_mode_attrs: Tuple[str, ...]
    ks_arch_attr: Optional[str]
    ks_mode_attrs: Tuple[str, ...]


ARCH_SPECS: Dict[str, ArchSpec] = {
    "x86_64": ArchSpec(
        name="x86_64", ptr_size=8, endian="<", insn_align=1,
        nop_bytes=b"\x90",
        ret_mnemonics=("ret", "retq"),
        pop_like_mnemonics=("pop",),
        ghidra_language_id="x86:LE:64:default",
        ghidra_processor="x86", ghidra_variant="default", ghidra_compiler="gcc",
        cs_arch_attr="CS_ARCH_X86", cs_mode_attrs=("CS_MODE_64",),
        ks_arch_attr="KS_ARCH_X86", ks_mode_attrs=("KS_MODE_64",),
    ),
    "i386": ArchSpec(
        name="i386", ptr_size=4, endian="<", insn_align=1,
        nop_bytes=b"\x90",
        ret_mnemonics=("ret", "retl"),
        pop_like_mnemonics=("pop",),
        ghidra_language_id="x86:LE:32:default",
        ghidra_processor="x86", ghidra_variant="default", ghidra_compiler="gcc",
        cs_arch_attr="CS_ARCH_X86", cs_mode_attrs=("CS_MODE_32",),
        ks_arch_attr="KS_ARCH_X86", ks_mode_attrs=("KS_MODE_32",),
    ),
    "aarch64": ArchSpec(
        name="aarch64", ptr_size=8, endian="<", insn_align=4,
        nop_bytes=b"\x1f\x20\x03\xd5",  # nop (0xd503201f LE)
        ret_mnemonics=("ret", "br", "blr"),
        pop_like_mnemonics=("ldp", "ldr"),
        ghidra_language_id="AARCH64:LE:64:v8A",
        ghidra_processor="AARCH64", ghidra_variant="v8A", ghidra_compiler="default",
        cs_arch_attr="CS_ARCH_ARM64", cs_mode_attrs=("CS_MODE_ARM",),
        ks_arch_attr="KS_ARCH_ARM64", ks_mode_attrs=("KS_MODE_LITTLE_ENDIAN",),
    ),
    "arm": ArchSpec(
        name="arm", ptr_size=4, endian="<", insn_align=4,
        nop_bytes=b"\x00\xf0\x20\xe3",  # nop (0xe320f000 LE)
        ret_mnemonics=("bx", "pop", "ldm", "ldmia"),
        pop_like_mnemonics=("pop", "ldr", "ldm"),
        ghidra_language_id="ARM:LE:32:v7",
        ghidra_processor="ARM", ghidra_variant="v7", ghidra_compiler="default",
        cs_arch_attr="CS_ARCH_ARM", cs_mode_attrs=("CS_MODE_ARM",),
        ks_arch_attr="KS_ARCH_ARM", ks_mode_attrs=("KS_MODE_ARM", "KS_MODE_LITTLE_ENDIAN"),
    ),
    "thumb": ArchSpec(
        name="thumb", ptr_size=4, endian="<", insn_align=2,
        nop_bytes=b"\x00\xbf",  # nop.n (0xbf00 LE)
        ret_mnemonics=("bx", "pop"),
        pop_like_mnemonics=("pop", "ldr"),
        ghidra_language_id="ARM:LE:32:v7",
        ghidra_processor="ARM", ghidra_variant="v7", ghidra_compiler="default",
        cs_arch_attr="CS_ARCH_ARM", cs_mode_attrs=("CS_MODE_THUMB",),
        ks_arch_attr="KS_ARCH_ARM", ks_mode_attrs=("KS_MODE_THUMB", "KS_MODE_LITTLE_ENDIAN"),
    ),
    "riscv64": ArchSpec(
        name="riscv64", ptr_size=8, endian="<", insn_align=2,
        nop_bytes=b"\x13\x00\x00\x00",  # addi x0, x0, 0
        ret_mnemonics=("ret", "jr", "jalr", "c.jr", "c.jalr"),
        pop_like_mnemonics=("ld", "lw", "c.ldsp"),
        ghidra_language_id="RISCV:LE:64:RV64GC",
        ghidra_processor="RISCV", ghidra_variant="RV64GC", ghidra_compiler="default",
        cs_arch_attr="CS_ARCH_RISCV", cs_mode_attrs=("CS_MODE_RISCV64",),
        ks_arch_attr="KS_ARCH_RISCV", ks_mode_attrs=("KS_MODE_RISCV64", "KS_MODE_LITTLE_ENDIAN"),
    ),
    "riscv32": ArchSpec(
        name="riscv32", ptr_size=4, endian="<", insn_align=2,
        nop_bytes=b"\x13\x00\x00\x00",
        ret_mnemonics=("ret", "jr", "jalr", "c.jr", "c.jalr"),
        pop_like_mnemonics=("lw", "c.lwsp"),
        ghidra_language_id="RISCV:LE:32:RV32GC",
        ghidra_processor="RISCV", ghidra_variant="RV32GC", ghidra_compiler="default",
        cs_arch_attr="CS_ARCH_RISCV", cs_mode_attrs=("CS_MODE_RISCV32",),
        ks_arch_attr="KS_ARCH_RISCV", ks_mode_attrs=("KS_MODE_RISCV32", "KS_MODE_LITTLE_ENDIAN"),
    ),
    "mips": ArchSpec(
        name="mips", ptr_size=4, endian=">", insn_align=4,
        nop_bytes=b"\x00\x00\x00\x00",
        ret_mnemonics=("jr", "jalr"),
        pop_like_mnemonics=("lw",),
        ghidra_language_id="MIPS:BE:32:default",
        ghidra_processor="MIPS", ghidra_variant="default", ghidra_compiler="default",
        cs_arch_attr="CS_ARCH_MIPS", cs_mode_attrs=("CS_MODE_MIPS32", "CS_MODE_BIG_ENDIAN"),
        ks_arch_attr="KS_ARCH_MIPS", ks_mode_attrs=("KS_MODE_MIPS32", "KS_MODE_BIG_ENDIAN"),
    ),
    "mipsel": ArchSpec(
        name="mipsel", ptr_size=4, endian="<", insn_align=4,
        nop_bytes=b"\x00\x00\x00\x00",
        ret_mnemonics=("jr", "jalr"),
        pop_like_mnemonics=("lw",),
        ghidra_language_id="MIPS:LE:32:default",
        ghidra_processor="MIPS", ghidra_variant="default", ghidra_compiler="default",
        cs_arch_attr="CS_ARCH_MIPS", cs_mode_attrs=("CS_MODE_MIPS32", "CS_MODE_LITTLE_ENDIAN"),
        ks_arch_attr="KS_ARCH_MIPS", ks_mode_attrs=("KS_MODE_MIPS32", "KS_MODE_LITTLE_ENDIAN"),
    ),
    "mips64": ArchSpec(
        name="mips64", ptr_size=8, endian=">", insn_align=4,
        nop_bytes=b"\x00\x00\x00\x00",
        ret_mnemonics=("jr", "jalr"),
        pop_like_mnemonics=("ld", "lw"),
        ghidra_language_id="MIPS:BE:64:default",
        ghidra_processor="MIPS", ghidra_variant="default", ghidra_compiler="default",
        cs_arch_attr="CS_ARCH_MIPS", cs_mode_attrs=("CS_MODE_MIPS64", "CS_MODE_BIG_ENDIAN"),
        ks_arch_attr="KS_ARCH_MIPS", ks_mode_attrs=("KS_MODE_MIPS64", "KS_MODE_BIG_ENDIAN"),
    ),
    "mips64el": ArchSpec(
        name="mips64el", ptr_size=8, endian="<", insn_align=4,
        nop_bytes=b"\x00\x00\x00\x00",
        ret_mnemonics=("jr", "jalr"),
        pop_like_mnemonics=("ld", "lw"),
        ghidra_language_id="MIPS:LE:64:default",
        ghidra_processor="MIPS", ghidra_variant="default", ghidra_compiler="default",
        cs_arch_attr="CS_ARCH_MIPS", cs_mode_attrs=("CS_MODE_MIPS64", "CS_MODE_LITTLE_ENDIAN"),
        ks_arch_attr="KS_ARCH_MIPS", ks_mode_attrs=("KS_MODE_MIPS64", "KS_MODE_LITTLE_ENDIAN"),
    ),
    "ppc": ArchSpec(
        name="ppc", ptr_size=4, endian=">", insn_align=4,
        nop_bytes=b"\x60\x00\x00\x00",  # ori 0, 0, 0
        ret_mnemonics=("blr", "bctr"),
        pop_like_mnemonics=("lwz", "mtlr"),
        ghidra_language_id="PowerPC:BE:32:default",
        ghidra_processor="PowerPC", ghidra_variant="default", ghidra_compiler="default",
        cs_arch_attr="CS_ARCH_PPC", cs_mode_attrs=("CS_MODE_32", "CS_MODE_BIG_ENDIAN"),
        ks_arch_attr="KS_ARCH_PPC", ks_mode_attrs=("KS_MODE_PPC32", "KS_MODE_BIG_ENDIAN"),
    ),
    "ppc64": ArchSpec(
        name="ppc64", ptr_size=8, endian=">", insn_align=4,
        nop_bytes=b"\x60\x00\x00\x00",
        ret_mnemonics=("blr", "bctr"),
        pop_like_mnemonics=("ld", "lwz", "mtlr"),
        ghidra_language_id="PowerPC:BE:64:default",
        ghidra_processor="PowerPC", ghidra_variant="default", ghidra_compiler="default",
        cs_arch_attr="CS_ARCH_PPC", cs_mode_attrs=("CS_MODE_64", "CS_MODE_BIG_ENDIAN"),
        ks_arch_attr="KS_ARCH_PPC", ks_mode_attrs=("KS_MODE_PPC64", "KS_MODE_BIG_ENDIAN"),
    ),
    "sparc": ArchSpec(
        name="sparc", ptr_size=4, endian=">", insn_align=4,
        nop_bytes=b"\x01\x00\x00\x00",  # sethi 0, %g0
        ret_mnemonics=("ret", "retl", "jmp"),
        pop_like_mnemonics=("restore", "ld"),
        ghidra_language_id="sparc:BE:32:default",
        ghidra_processor="Sparc", ghidra_variant="default", ghidra_compiler="default",
        cs_arch_attr="CS_ARCH_SPARC", cs_mode_attrs=("CS_MODE_BIG_ENDIAN",),
        ks_arch_attr="KS_ARCH_SPARC", ks_mode_attrs=("KS_MODE_BIG_ENDIAN",),
    ),
    "sh4": ArchSpec(
        name="sh4", ptr_size=4, endian="<", insn_align=2,
        nop_bytes=b"\x09\x00",  # nop (0x0009 LE)
        ret_mnemonics=("rts",),
        pop_like_mnemonics=("mov.l", "lds.l"),
        ghidra_language_id="SuperH4:LE:32:default",
        ghidra_processor="SuperH4", ghidra_variant="default", ghidra_compiler="default",
        cs_arch_attr="CS_ARCH_SH", cs_mode_attrs=("CS_MODE_SH4", "CS_MODE_LITTLE_ENDIAN"),
        ks_arch_attr=None, ks_mode_attrs=(),
    ),
}


def get_arch_spec(arch: str) -> ArchSpec:
    if arch not in ARCH_SPECS:
        raise ValueError(f"unsupported architecture: {arch}")
    return ARCH_SPECS[arch]


def get_capstone_handle(arch: str, detail: bool = False):
    """Create a Capstone Cs handle for `arch`, compatible with Capstone 3/4/5."""
    try:
        import capstone
    except ImportError as exc:
        raise RuntimeError(
            "Capstone is required. Install with: pip install capstone"
        ) from exc

    spec = get_arch_spec(arch)
    cs_arch = getattr(capstone, spec.cs_arch_attr, None)
    if cs_arch is None:
        raise RuntimeError(
            f"Installed Capstone {getattr(capstone, '__version__', '?')} does not support "
            f"architecture '{arch}' (missing {spec.cs_arch_attr}). Upgrade capstone>=5.0."
        )

    cs_mode = 0
    for mode_attr in spec.cs_mode_attrs:
        val = getattr(capstone, mode_attr, None)
        if val is None:
            raise RuntimeError(
                f"Installed Capstone {getattr(capstone, '__version__', '?')} does not support "
                f"mode {mode_attr} for '{arch}'. Upgrade capstone>=5.0."
            )
        cs_mode |= val

    md = capstone.Cs(cs_arch, cs_mode)
    md.detail = detail
    return md


def get_keystone_handle(arch: str):
    """Create a Keystone Ks handle for `arch`, raising RuntimeError if unavailable."""
    try:
        import keystone
    except ImportError as exc:
        raise RuntimeError(
            "keystone-engine is required. Install with: pip install keystone-engine"
        ) from exc

    spec = get_arch_spec(arch)
    if not spec.ks_arch_attr:
        raise RuntimeError(f"Keystone does not support architecture '{arch}'")

    ks_arch = getattr(keystone, spec.ks_arch_attr, None)
    if ks_arch is None:
        raise RuntimeError(
            f"Installed keystone-engine does not support '{arch}' (missing {spec.ks_arch_attr})"
        )

    ks_mode = 0
    for mode_attr in spec.ks_mode_attrs:
        val = getattr(keystone, mode_attr, None)
        if val is None:
            raise RuntimeError(
                f"Installed keystone-engine does not support mode {mode_attr} for '{arch}'"
            )
        ks_mode |= val

    return keystone.Ks(ks_arch, ks_mode)


def _pe_machine_to_arch(machine: int) -> Optional[str]:
    return {
        PeMachine.AMD64: "x86_64",
        PeMachine.I386: "i386",
        PeMachine.ARM64: "aarch64",
        PeMachine.ARM: "arm",
        PeMachine.ARMNT: "thumb",
        PeMachine.THUMB: "thumb",
        PeMachine.RISCV64: "riscv64",
        PeMachine.RISCV32: "riscv32",
    }.get(machine)


def detect_arch(data: bytes) -> str:
    """
    Detect CPU architecture from ELF (respecting EI_DATA endianness),
    PE/COFF Machine header, TE header, or common prologue signatures.
    Falls back to 'x86_64' if unrecognized.
    """
    # 1. ELF (respect both little-endian and big-endian EI_DATA)
    if len(data) >= ELF_HEADER_MIN_LEN and data[:4] == ELF_MAGIC:
        ei_class = data[ELF_CLASS_OFFSET]
        ei_data = data[ELF_DATA_OFFSET]
        byteorder = "big" if ei_data == ELF_DATA_BE else "little"
        e_machine = int.from_bytes(
            data[ELF_MACHINE_OFFSET : ELF_MACHINE_OFFSET + 2], byteorder
        )
        is_64 = ei_class == ELF_CLASS_64
        if e_machine == ElfMachine.X86_64:
            return "x86_64"
        if e_machine == ElfMachine.I386:
            return "i386"
        if e_machine == ElfMachine.AARCH64:
            return "aarch64"
        if e_machine == ElfMachine.ARM:
            return "arm"
        if e_machine == ElfMachine.RISCV:
            return "riscv64" if is_64 else "riscv32"
        if e_machine == ElfMachine.MIPS:
            if byteorder == "big":
                return "mips64" if is_64 else "mips"
            return "mips64el" if is_64 else "mipsel"
        if e_machine == ElfMachine.PPC64:
            return "ppc64"
        if e_machine == ElfMachine.PPC:
            return "ppc64" if is_64 else "ppc"
        if e_machine == ElfMachine.SPARC:
            return "sparc"
        if e_machine == ElfMachine.SH:
            return "sh4"

    # 2. PE / COFF (inspect actual COFF Machine field, not just 'MZ')
    if len(data) >= DOS_HEADER_MIN_LEN and data[:2] == MZ_MAGIC:
        pe_off = struct.unpack_from("<I", data, DOS_LFANEW_OFFSET)[0]
        if pe_off + COFF_HEADER_LEN <= len(data) and data[pe_off : pe_off + 4] == PE_SIGNATURE:
            machine = struct.unpack_from("<H", data, pe_off + 4)[0]
            detected = _pe_machine_to_arch(machine)
            if detected:
                return detected
        return "x86_64"

    # 3. UEFI Terse Executable (TE)
    if len(data) >= TE_HEADER_MIN_LEN and data[:2] == TE_MAGIC:
        machine = struct.unpack_from("<H", data, 2)[0]
        detected = _pe_machine_to_arch(machine)
        if detected:
            return detected

    # 4. Raw AArch64 prologue heuristic
    if len(data) >= 4 and data[:4] in (AARCH64_PROLOGUE_STP_FP_LR, AARCH64_PROLOGUE_MOV_X0_1):
        return "aarch64"

    return "x86_64"


def ghidra_spec_dict(arch: str) -> dict:
    """Return a Ghidra processor metadata dict including full Language ID."""
    spec = get_arch_spec(arch)
    return {
        "language_id": spec.ghidra_language_id,
        "processor": spec.ghidra_processor,
        "variant": spec.ghidra_variant,
        "size": spec.ptr_size * 8,
        "endian": "little" if spec.endian == "<" else "big",
        "compiler": spec.ghidra_compiler,
    }


def make_nop_sled(arch: str, count: int = 4) -> bytes:
    """Return `count` native NOP instructions for `arch`."""
    if count < 0:
        raise ValueError("count must be >= 0")
    spec = get_arch_spec(arch)
    return spec.nop_bytes * count
