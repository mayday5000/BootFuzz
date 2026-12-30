#!/usr/bin/env python3
"""
efi_decompress.py

Memory-safe, bounded EFI standard and Tiano decompressors (UEFI PI layout:
UINT32 CompSize, UINT32 OrigSize, followed by Huffman/LZ77 bitstream).

Hardened against decompression bombs (enforces `max_output_size`),
exhausted-stream `block == 0` underflow loops, cyclic Huffman trees, and
out-of-range symbol codes. Returns None on any malformed stream.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import List, Optional, Tuple

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from bootfuzz.constants import (  # noqa: E402
    DEFAULT_MAX_DECOMPRESSED_BYTES,
    EFI_DECOMP_CBIT,
    EFI_DECOMP_C_TABLE_BITS,
    EFI_DECOMP_EFI_PBIT,
    EFI_DECOMP_HEADER_LEN,
    EFI_DECOMP_MAX_CODE_LEN,
    EFI_DECOMP_MAX_NP,
    EFI_DECOMP_NC,
    EFI_DECOMP_NPT,
    EFI_DECOMP_NT,
    EFI_DECOMP_PT_TABLE_BITS,
    EFI_DECOMP_THRESHOLD,
    EFI_DECOMP_TIANO_PBIT,
)

NC = EFI_DECOMP_NC
CBIT = EFI_DECOMP_CBIT
NT = EFI_DECOMP_NT
MAXNP = EFI_DECOMP_MAX_NP
NPT = EFI_DECOMP_NPT
THRESHOLD = EFI_DECOMP_THRESHOLD
EFIPBIT = EFI_DECOMP_EFI_PBIT
TIANOPBIT = EFI_DECOMP_TIANO_PBIT

_BITBUF_BITS = 32
_BITBUF_MASK = 0xFFFFFFFF
_U16_MASK = 0xFFFF
_RUN_LEN_EXTRA_4 = 4
_RUN_LEN_BASE_1 = 3
_RUN_LEN_BASE_2 = 20


class _DecodeError(ValueError):
    """Internal error raised on malformed compressed streams."""


class _Bits:
    """MSB-first 32-bit sliding bit buffer."""

    def __init__(self, src: bytes):
        self.src = src
        self.pos = 0
        self.bitbuf = 0
        self.sub = 0
        self.bitcount = 0
        self.left = len(src)
        self.overread_bits = 0
        self.fill(_BITBUF_BITS)

    def fill(self, n: int) -> None:
        if n <= 0:
            return
        if n > _BITBUF_BITS:
            raise _DecodeError(f"invalid bit fill width: {n}")
        self.bitbuf = (self.bitbuf << n) & _BITBUF_MASK
        while n > self.bitcount:
            n -= self.bitcount
            self.bitbuf |= (self.sub << n) & _BITBUF_MASK
            if self.left > 0:
                self.left -= 1
                self.sub = self.src[self.pos]
                self.pos += 1
                self.bitcount = 8
            else:
                self.sub = 0
                self.bitcount = 8
                self.overread_bits += 8
        self.bitcount -= n
        self.bitbuf = (self.bitbuf | (self.sub >> self.bitcount)) & _BITBUF_MASK

    def get(self, n: int) -> int:
        if n <= 0:
            return 0
        if n > _BITBUF_BITS:
            raise _DecodeError(f"invalid bit get width: {n}")
        out = (self.bitbuf >> (_BITBUF_BITS - n)) & ((1 << n) - 1)
        self.fill(n)
        return out


def _make_table(
    bitlen: List[int],
    num: int,
    table_bits: int,
) -> Optional[Tuple[List[int], List[int], List[int]]]:
    count = [0] * (EFI_DECOMP_MAX_CODE_LEN + 1)
    for length in bitlen[:num]:
        if length < 0 or length > EFI_DECOMP_MAX_CODE_LEN:
            return None
        count[length] += 1

    start = [0] * (EFI_DECOMP_MAX_CODE_LEN + 2)
    for i in range(1, EFI_DECOMP_MAX_CODE_LEN + 1):
        start[i + 1] = (start[i] + (count[i] << (EFI_DECOMP_MAX_CODE_LEN - i))) & _U16_MASK
    if start[EFI_DECOMP_MAX_CODE_LEN + 1] != 0:
        return None

    ju = EFI_DECOMP_MAX_CODE_LEN - table_bits
    weight = [0] * (EFI_DECOMP_MAX_CODE_LEN + 1)
    for i in range(1, table_bits + 1):
        start[i] >>= ju
        weight[i] = 1 << (table_bits - i)
    for i in range(table_bits + 1, EFI_DECOMP_MAX_CODE_LEN + 1):
        weight[i] = 1 << (EFI_DECOMP_MAX_CODE_LEN - i)

    size = 1 << table_bits
    table = [0] * size
    tree_cap = 2 * max(num, NPT) + 8
    left = [0] * tree_cap
    right = [0] * tree_cap
    avail = num
    mask = 1 << (EFI_DECOMP_MAX_CODE_LEN - 1 - table_bits)

    for ch in range(num):
        length = bitlen[ch]
        if length == 0:
            continue
        nxt = start[length] + weight[length]
        if length <= table_bits:
            if nxt > size:
                return None
            for i in range(start[length], nxt):
                table[i] = ch
        else:
            index3 = start[length]
            slot = index3 >> ju
            if slot >= size:
                return None
            parent_table = True
            parent = slot
            remain = length - table_bits
            while remain:
                if parent_table:
                    node = table[parent]
                    if node == 0:
                        if avail >= tree_cap:
                            return None
                        left[avail] = right[avail] = 0
                        table[parent] = avail
                        node = avail
                        avail += 1
                else:
                    node = parent
                if node >= tree_cap:
                    return None
                go_right = bool(index3 & mask)
                child = right[node] if go_right else left[node]
                remain -= 1
                if remain == 0:
                    if go_right:
                        right[node] = ch
                    else:
                        left[node] = ch
                    break
                if child == 0:
                    if avail >= tree_cap:
                        return None
                    left[avail] = right[avail] = 0
                    child = avail
                    avail += 1
                    if go_right:
                        right[node] = child
                    else:
                        left[node] = child
                parent_table = False
                parent = child
                index3 = (index3 << 1) & _U16_MASK
        start[length] = nxt
    return table, left, right


def _walk_huffman(
    idx: int,
    limit: int,
    bitbuf: int,
    table_bits: int,
    left: List[int],
    right: List[int],
) -> int:
    mask = 1 << (_BITBUF_BITS - 1 - table_bits)
    while idx >= limit:
        if mask == 0 or idx >= len(left):
            raise _DecodeError("corrupt Huffman tree traversal")
        idx = right[idx] if (bitbuf & mask) else left[idx]
        mask >>= 1
    return idx


def _decode(src: bytes, orig: int, pbit: int, max_output_size: int) -> Optional[bytes]:
    if orig <= 0 or orig > max_output_size:
        return None

    bits = _Bits(src)
    out = bytearray(orig)
    out_pos = 0
    block = 0

    c_table = [0] * (1 << EFI_DECOMP_C_TABLE_BITS)
    c_len = [0] * NC
    left = [0] * (2 * NC)
    right = [0] * (2 * NC)

    pt_table = [0] * (1 << EFI_DECOMP_PT_TABLE_BITS)
    pt_len = [0] * NPT
    pt_left = [0] * (2 * NPT)
    pt_right = [0] * (2 * NPT)

    def read_pt(nn: int, nbit: int, special: int) -> bool:
        nonlocal pt_table, pt_left, pt_right
        number = bits.get(nbit)
        if number > nn or number > NPT:
            return False
        if number == 0:
            ch = bits.get(nbit)
            if ch >= nn:
                return False
            pt_table = [ch] * (1 << EFI_DECOMP_PT_TABLE_BITS)
            for i in range(nn):
                pt_len[i] = 0
            return True
        index = 0
        while index < number:
            ch = bits.bitbuf >> (_BITBUF_BITS - 3)
            if ch == 7:
                mask = 1 << (_BITBUF_BITS - 1 - 3)
                while mask and (mask & bits.bitbuf):
                    mask >>= 1
                    ch += 1
                    if ch > EFI_DECOMP_MAX_CODE_LEN:
                        return False
            bits.fill(3 if ch < 7 else ch - 3)
            pt_len[index] = ch
            index += 1
            if index == special:
                extra = bits.get(2)
                for _ in range(extra):
                    if index >= NPT:
                        return False
                    pt_len[index] = 0
                    index += 1
        while index < nn:
            pt_len[index] = 0
            index += 1
        built = _make_table(pt_len, nn, EFI_DECOMP_PT_TABLE_BITS)
        if built is None:
            return False
        pt_table, pt_left, pt_right = built
        return True

    def read_clen() -> bool:
        nonlocal c_table, c_len, left, right
        number = bits.get(CBIT)
        if number > NC:
            return False
        if number == 0:
            ch = bits.get(CBIT)
            if ch >= NC:
                return False
            c_table = [ch] * (1 << EFI_DECOMP_C_TABLE_BITS)
            c_len = [0] * NC
            return True
        index = 0
        while index < number:
            ch = pt_table[bits.bitbuf >> (_BITBUF_BITS - EFI_DECOMP_PT_TABLE_BITS)]
            if ch >= NT:
                ch = _walk_huffman(ch, NT, bits.bitbuf, EFI_DECOMP_PT_TABLE_BITS, pt_left, pt_right)
            bits.fill(pt_len[ch])
            if ch <= 2:
                if ch == 0:
                    run = 1
                elif ch == 1:
                    run = bits.get(_RUN_LEN_EXTRA_4) + _RUN_LEN_BASE_1
                else:
                    run = bits.get(CBIT) + _RUN_LEN_BASE_2
                if index + run > NC:
                    return False
                for _ in range(run):
                    c_len[index] = 0
                    index += 1
            else:
                if index >= NC:
                    return False
                c_len[index] = ch - 2
                index += 1
        while index < NC:
            c_len[index] = 0
            index += 1
        built = _make_table(c_len, NC, EFI_DECOMP_C_TABLE_BITS)
        if built is None:
            return False
        c_table, left, right = built
        return True

    def decode_c() -> Optional[int]:
        nonlocal block
        if block == 0:
            block = bits.get(16)
            if block == 0:
                return None
            if not read_pt(NT, 5, 3):
                return None
            if not read_clen():
                return None
            if not read_pt(MAXNP, pbit, -1):
                return None
        block -= 1
        idx = c_table[bits.bitbuf >> (_BITBUF_BITS - EFI_DECOMP_C_TABLE_BITS)]
        if idx >= NC:
            idx = _walk_huffman(idx, NC, bits.bitbuf, EFI_DECOMP_C_TABLE_BITS, left, right)
        bits.fill(c_len[idx])
        return idx

    def decode_p() -> int:
        val = pt_table[bits.bitbuf >> (_BITBUF_BITS - EFI_DECOMP_PT_TABLE_BITS)]
        if val >= MAXNP:
            val = _walk_huffman(val, MAXNP, bits.bitbuf, EFI_DECOMP_PT_TABLE_BITS, pt_left, pt_right)
        bits.fill(pt_len[val])
        if val > 1:
            return (1 << (val - 1)) + bits.get(val - 1)
        return val

    try:
        while out_pos < orig:
            if bits.overread_bits > 64:
                return None
            ch = decode_c()
            if ch is None:
                return None
            if ch < 256:
                out[out_pos] = ch
                out_pos += 1
            else:
                length = ch - (0xFF + 1 - THRESHOLD)
                dist = decode_p()
                src_i = out_pos - dist - 1
                if src_i < 0 or out_pos + length > orig:
                    return None
                for _ in range(length):
                    out[out_pos] = out[src_i]
                    out_pos += 1
                    src_i += 1
    except (_DecodeError, IndexError, ValueError):
        return None

    if out_pos != orig:
        return None
    return bytes(out)


def _decompress_pi(blob: bytes, pbit: int, max_output_size: int) -> Optional[bytes]:
    if len(blob) < EFI_DECOMP_HEADER_LEN:
        return None
    comp = int.from_bytes(blob[0:4], "little")
    orig = int.from_bytes(blob[4:8], "little")
    if comp == 0 or orig == 0 or orig > max_output_size:
        return None
    if EFI_DECOMP_HEADER_LEN + comp > len(blob):
        return None
    return _decode(blob[EFI_DECOMP_HEADER_LEN : EFI_DECOMP_HEADER_LEN + comp], orig, pbit, max_output_size)


def decompress_efi(
    blob: bytes,
    max_output_size: int = DEFAULT_MAX_DECOMPRESSED_BYTES,
) -> Optional[bytes]:
    """EFI standard compression (4-bit position set)."""
    return _decompress_pi(blob, EFIPBIT, max_output_size)


def decompress_tiano(
    blob: bytes,
    max_output_size: int = DEFAULT_MAX_DECOMPRESSED_BYTES,
) -> Optional[bytes]:
    """Tiano custom compression (5-bit position set)."""
    return _decompress_pi(blob, TIANOPBIT, max_output_size)
