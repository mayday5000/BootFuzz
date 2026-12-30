"""
Single source of truth for UEFI PI, PE/COFF, ELF, IFD, NVRAM, BMP, FDT,
and safety-limit constants used across BootFuzz.
"""

from __future__ import annotations

import uuid
from enum import IntEnum, IntFlag

# ---------------------------------------------------------------------------
# Safety / resource limits (memory safety & decompression-bomb defense)
# ---------------------------------------------------------------------------

DEFAULT_MAX_INPUT_BYTES: int = 64 * 1024 * 1024        # 64 MiB
DEFAULT_MAX_DECOMPRESSED_BYTES: int = 64 * 1024 * 1024  # 64 MiB
DEFAULT_MAX_SPLICE_BYTES: int = 256 * 1024 * 1024       # 256 MiB
MAX_FV_FILES: int = 8192
MAX_FFS_SECTIONS: int = 4096
MAX_NESTED_DEPTH: int = 4
MAX_NVRAM_RECORDS: int = 4096
MAX_NVRAM_NAME_BYTES: int = 1024
MAX_NVRAM_DATA_BYTES: int = 1 * 1024 * 1024             # 1 MiB
MAX_UDP_PAYLOAD_BYTES: int = 65507
STREAM_CHUNK_BYTES: int = 64 * 1024

# ---------------------------------------------------------------------------
# UEFI PI Firmware Volume (FV) & FFS constants
# ---------------------------------------------------------------------------

FV_SIGNATURE: bytes = b"_FVH"
FV_FS_GUID_OFFSET: int = 0x10
FV_LENGTH_OFFSET: int = 0x20
FV_SIG_OFFSET: int = 0x28
FV_ATTRIBUTES_OFFSET: int = 0x2C
FV_HEADER_LEN_OFFSET: int = 0x30
FV_CHECKSUM_OFFSET: int = 0x32
FV_EXT_HDR_OFFSET_FIELD: int = 0x34
FV_REVISION_OFFSET: int = 0x37
FV_BLOCK_MAP_OFFSET: int = 0x38
FV_HEADER_MIN_LEN: int = 0x48
FV_EXT_HDR_MIN_LEN: int = 20
FV_EXT_HDR_SIZE_OFFSET: int = 16
FV_BLOCK_MAP_ENTRY_LEN: int = 8
FV_ERASE_POLARITY_MASK: int = 0x00000800

FFS_GUID_LEN: int = 16
FFS_HEADER_V1_LEN: int = 24
FFS_HEADER_V2_LEN: int = 32
FFS_INTEGRITY_OFFSET: int = 16
FFS_HEADER_CKSUM_OFFSET: int = 16
FFS_FILE_CKSUM_OFFSET: int = 17
FFS_TYPE_OFFSET: int = 18
FFS_ATTR_OFFSET: int = 19
FFS_SIZE_OFFSET: int = 20
FFS_STATE_OFFSET: int = 23
FFS_EXT_SIZE_OFFSET: int = 24
FFS_ALIGN: int = 8
FFS_SIZE_24BIT_MAX: int = 0xFFFFFF
FFS_FIXED_CHECKSUM_POLARITY_1: int = 0xAA
FFS_FIXED_CHECKSUM_POLARITY_0: int = 0x55

SECTION_HEADER_V1_LEN: int = 4
SECTION_HEADER_V2_LEN: int = 8
SECTION_ALIGN: int = 4
SECTION_GUID_DEFINED_FIXED_LEN: int = 20  # GUID(16) + DataOffset(2) + Attributes(2)
SECTION_COMPRESSION_HEADER_LEN: int = 5   # UncompressedLength(4) + CompressionType(1)


class FfsAttrib(IntFlag):
    LARGE_FILE = 0x01
    FIXED = 0x04
    DATA_ALIGNMENT = 0x38
    CHECKSUM = 0x40


class FfsStateBit(IntFlag):
    HEADER_CONSTRUCTION = 0x01
    HEADER_VALID = 0x02
    DATA_VALID = 0x04
    MARKED_FOR_UPDATE = 0x08
    DELETED = 0x10
    HEADER_INVALID = 0x20


class FfsFileType(IntEnum):
    ALL = 0x00
    RAW = 0x01
    FREEFORM = 0x02
    SECURITY_CORE = 0x03
    PEI_CORE = 0x04
    DXE_CORE = 0x05
    PEIM = 0x06
    DRIVER = 0x07
    COMBINED_PEIM_DRIVER = 0x08
    APPLICATION = 0x09
    MM = 0x0A
    FIRMWARE_VOLUME_IMAGE = 0x0B
    COMBINED_MM_DXE = 0x0C
    MM_CORE = 0x0D
    MM_STANDALONE = 0x0E
    MM_CORE_STANDALONE = 0x0F
    FFS_PAD = 0xF0


class SectionType(IntEnum):
    ALL = 0x00
    COMPRESSION = 0x01
    GUID_DEFINED = 0x02
    DISPOSABLE = 0x03
    PE32 = 0x10
    PIC = 0x11
    TE = 0x12
    DXE_DEPEX = 0x13
    VERSION = 0x14
    USER_INTERFACE = 0x15
    COMPATIBILITY16 = 0x16
    FIRMWARE_VOLUME_IMAGE = 0x17
    FREEFORM_SUBTYPE_GUID = 0x18
    RAW = 0x19
    PEI_DEPEX = 0x1B
    MM_DEPEX = 0x1C


class CompressionType(IntEnum):
    NOT_COMPRESSED = 0
    STANDARD_EFI = 1


# Well-known UEFI GUIDs
GUID_LZMA: str = "ee4e5898-3914-4259-9d6e-dc7bd79403cf"
GUID_LZMA_F86: str = "d42ae6bd-1352-4bfb-909a-ca72a6eae889"
GUID_TIANO: str = "a31280ad-481e-41b6-95e8-127f4c984779"
GUID_CRC32: str = "fc1bcdb0-7d31-49aa-936a-a4600d9dd083"
GUID_BROTLI: str = "3d532050-5cda-4fd0-879e-0f7f630d5afb"

EFI_GLOBAL_VARIABLE_GUID: str = "8be4df61-93ca-11d2-aa0d-00e098032b8c"
EFI_IMAGE_SECURITY_DATABASE_GUID: str = "d719b2cb-3d3a-4596-a3bc-dad00e67656f"
EFI_CERT_X509_GUID_STR: str = "a5c059a1-94e4-4aa7-87b5-ab155c2bf072"
EFI_CERT_X509_GUID_BYTES: bytes = uuid.UUID(EFI_CERT_X509_GUID_STR).bytes_le
EFI_CERT_SHA256_GUID_STR: str = "c1c41626-504c-4092-aca9-41f936934328"

EFI_VARIABLE_STORE_GUID_STR: str = "ddcf3616-3275-4164-98b6-fe85707ffe7d"
EFI_AUTH_VARIABLE_STORE_GUID_STR: str = "aaf32c78-947b-439a-a180-2e144ec37792"
EFI_VARIABLE_STORE_GUID_BYTES: bytes = uuid.UUID(EFI_VARIABLE_STORE_GUID_STR).bytes_le
EFI_AUTH_VARIABLE_STORE_GUID_BYTES: bytes = uuid.UUID(EFI_AUTH_VARIABLE_STORE_GUID_STR).bytes_le

EFI_SYSTEM_NV_DATA_FV_GUID_STR: str = "fff12b8d-7696-4c8b-a985-2747075b4f50"
EFI_FIRMWARE_FILE_SYSTEM2_GUID_STR: str = "8c8ce578-8a3d-4f1c-9935-896185c32dd3"
EFI_FIRMWARE_FILE_SYSTEM3_GUID_STR: str = "5473c07a-3dcb-4dca-bd6f-1e9689e7349a"

# ---------------------------------------------------------------------------
# Intel Flash Descriptor (IFD) & NVRAM constants
# ---------------------------------------------------------------------------

IFD_SIGNATURE: bytes = b"\x5A\xA5\xF0\x0F"
IFD_PREAMBLE_OFFSET: int = 0x10
IFD_MIN_LEN: int = 0x14
IFD_PAGE_SHIFT: int = 12
IFD_BASE_LIMIT_MASK: int = 0x7FFF
IFD_PAGE_MASK: int = 0xFFF
IFD_MAX_REGIONS: int = 16

VSS_SIGNATURE: bytes = b"$VSS"
VSS_HEADER_LEN: int = 16
EDK2_VAR_STORE_HEADER_LEN: int = 28
EDK2_VAR_HEADER_STD_LEN: int = 32
EDK2_VAR_HEADER_AUTH_LEN: int = 60
VAR_START_ID: int = 0x55AA
VAR_ERASED_FF: int = 0xFFFF
VAR_ERASED_00: int = 0x0000
VAR_HEADER_ALIGN: int = 4

NVAR_SIGNATURE: bytes = b"NVAR"
NVAR_HEADER_LEN: int = 10  # Signature(4) + Size(2) + Next(3) + Attributes(1)


class NvarAttrib(IntFlag):
    RUNTIME = 0x01
    ASCII_NAME = 0x02
    LOCAL_GUID = 0x04
    DATA_ONLY = 0x08
    EXT_HEADER = 0x10
    HW_ERROR_RECORD = 0x20
    AUTH_WRITE = 0x40
    VALID = 0x80


# ---------------------------------------------------------------------------
# PE/COFF, TE, ELF constants
# ---------------------------------------------------------------------------

MZ_MAGIC: bytes = b"MZ"
PE_SIGNATURE: bytes = b"PE\x00\x00"
TE_MAGIC: bytes = b"VZ"
ELF_MAGIC: bytes = b"\x7fELF"

DOS_HEADER_MIN_LEN: int = 0x40
DOS_LFANEW_OFFSET: int = 0x3C
COFF_HEADER_LEN: int = 24  # PE\0\0(4) + IMAGE_FILE_HEADER(20)
PE_OPT_MAGIC_PE32: int = 0x010B
PE_OPT_MAGIC_PE32PLUS: int = 0x020B
PE_OPT_ENTRY_OFFSET: int = 16        # Relative to OptionalHeader start
PE_OPT_SUBSYSTEM_OFFSET: int = 68    # Relative to OptionalHeader start (same for PE32 & PE32+)
TE_HEADER_MIN_LEN: int = 40

ELF_HEADER_MIN_LEN: int = 20
ELF_CLASS_OFFSET: int = 4
ELF_DATA_OFFSET: int = 5
ELF_MACHINE_OFFSET: int = 18
ELF_CLASS_32: int = 1
ELF_CLASS_64: int = 2
ELF_DATA_LE: int = 1
ELF_DATA_BE: int = 2


class ElfMachine(IntEnum):
    SPARC = 0x02
    I386 = 0x03
    MIPS = 0x08
    PPC = 0x14
    PPC64 = 0x15
    ARM = 0x28
    SH = 0x2A
    X86_64 = 0x3E
    AARCH64 = 0xB7
    RISCV = 0xF3


class PeMachine(IntEnum):
    I386 = 0x014C
    ARM = 0x01C0
    THUMB = 0x01C2
    ARMNT = 0x01C4
    EBC = 0x0EBC
    RISCV32 = 0x5032
    RISCV64 = 0x5064
    AMD64 = 0x8664
    ARM64 = 0xAA64


# ---------------------------------------------------------------------------
# EFI / Tiano LZ77 + Huffman Decompressor constants (UEFI PI Spec)
# ---------------------------------------------------------------------------

EFI_DECOMP_HEADER_LEN: int = 8  # UINT32 CompSize + UINT32 OrigSize
EFI_DECOMP_NC: int = 0xFF + 256 + 2 - 3  # 510
EFI_DECOMP_CBIT: int = 9
EFI_DECOMP_NT: int = 16 + 3              # 19
EFI_DECOMP_MAX_NP: int = (1 << 5) - 1    # 31
EFI_DECOMP_NPT: int = max(EFI_DECOMP_NT, EFI_DECOMP_MAX_NP)
EFI_DECOMP_THRESHOLD: int = 3
EFI_DECOMP_EFI_PBIT: int = 4
EFI_DECOMP_TIANO_PBIT: int = 5
EFI_DECOMP_PT_TABLE_BITS: int = 8
EFI_DECOMP_C_TABLE_BITS: int = 12
EFI_DECOMP_MAX_CODE_LEN: int = 16

# ---------------------------------------------------------------------------
# BMP / FDT / EFI Signature List / Misc Lab constants
# ---------------------------------------------------------------------------

BMP_MAGIC: bytes = b"BM"
BMP_FILE_HEADER_LEN: int = 14
BMP_DIB_HEADER_LEN: int = 40
BMP_TOTAL_HEADER_LEN: int = BMP_FILE_HEADER_LEN + BMP_DIB_HEADER_LEN
BMP_DEFAULT_WIDTH: int = 16
BMP_DEFAULT_HEIGHT: int = 16
BMP_DEFAULT_BPP: int = 24

FDT_MAGIC: bytes = b"\xd0\x0d\xfe\xed"
FDT_STUB_PADDING_LEN: int = 12

EFI_SIG_LIST_HEADER_LEN: int = 28  # SignatureType(16) + ListSize(4) + HeaderSize(4) + SigSize(4)
PFLASH_ALIGN_BYTES: int = 0x1000
MBR_SECTOR_BYTES: int = 512
MBR_BOOT_SIGNATURE: bytes = b"\x55\xaa"

DEFAULT_PXE_HOST: str = "127.0.0.1"
DEFAULT_PXE_PORT: int = 4011
DEFAULT_QEMU_GDB_PORT: int = 1234
DEFAULT_QEMU_MONITOR_PORT: int = 4444
DEFAULT_QEMU_MEMORY: str = "512M"
DEFAULT_AFL_TIMEOUT_MS: int = 1000
DEFAULT_SMM_COMM_BUFFER_SIZE: int = 0x100
