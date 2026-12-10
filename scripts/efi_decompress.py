#!/usr/bin/env python3
"""
efi_decompress.py

EFI and Tiano decompressors.

The compressed block is the PI layout: UINT32 CompSize, UINT32 OrigSize,
then the Huffman/LZ77 bitstream. EFI uses a 4-bit position set; Tiano uses 5.
Brotli is handled separately by the volume walker.

This module does not shell out. A bad stream returns None.
"""

from __future__ import annotations

NC = 0xFF + 256 + 2 - 3
CBIT = 9
NT = 16 + 3
MAXNP = (1 << 5) - 1
NPT = max(NT, MAXNP)
THRESHOLD = 3
EFIPBIT = 4
TIANOPBIT = 5


class _Bits:
    def __init__(self, src: bytes):
        self.src = src
        self.pos = 0
        self.bitbuf = 0
        self.sub = 0
        self.bitcount = 0
        self.left = len(src)
        self.fill(32)

    def fill(self, n: int) -> None:
        self.bitbuf = (self.bitbuf << n) & 0xFFFFFFFF
        while n > self.bitcount:
            n -= self.bitcount
            self.bitbuf |= (self.sub << n) & 0xFFFFFFFF
            if self.left > 0:
                self.left -= 1
                self.sub = self.src[self.pos]
                self.pos += 1
                self.bitcount = 8
            else:
                self.sub = 0
                self.bitcount = 8
        self.bitcount -= n
        self.bitbuf = (self.bitbuf | (self.sub >> self.bitcount)) & 0xFFFFFFFF

    def get(self, n: int) -> int:
        if n <= 0:
            return 0
        out = (self.bitbuf >> (32 - n)) & ((1 << n) - 1)
        self.fill(n)
        return out


def _make_table(bitlen: list[int], num: int, table_bits: int):
    count = [0] * 17
    for length in bitlen[:num]:
        if length > 16:
            return None
        count[length] += 1
    start = [0] * 18
    for i in range(1, 17):
        start[i + 1] = (start[i] + (count[i] << (16 - i))) & 0xFFFF
    if start[17] != 0:
        return None
    ju = 16 - table_bits
    weight = [0] * 17
    for i in range(1, table_bits + 1):
        start[i] >>= ju
        weight[i] = 1 << (table_bits - i)
    for i in range(table_bits + 1, 17):
        weight[i] = 1 << (16 - i)
    size = 1 << table_bits
    table = [0] * size
    left = [0] * (2 * max(num, NPT) + 8)
    right = [0] * (2 * max(num, NPT) + 8)
    avail = num
    mask = 1 << (15 - table_bits)
    for ch in range(num):
        length = bitlen[ch]
        if length == 0 or length >= 17:
            continue
        nxt = start[length] + weight[length]
        if length <= table_bits:
            for i in range(start[length], nxt):
                if i >= size:
                    return None
                table[i] = ch
        else:
            index3 = start[length]
            slot = index3 >> ju
            parent_table = True
            parent = slot
            remain = length - table_bits
            while remain:
                if parent_table:
                    node = table[parent]
                    if node == 0:
                        left[avail] = right[avail] = 0
                        table[parent] = avail
                        node = avail
                        avail += 1
                else:
                    node = parent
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
                    left[avail] = right[avail] = 0
                    child = avail
                    avail += 1
                    if go_right:
                        right[node] = child
                    else:
                        left[node] = child
                parent_table = False
                parent = child
                index3 = (index3 << 1) & 0xFFFF
        start[length] = nxt
    return table, left, right


def _decode(src: bytes, orig: int, pbit: int) -> bytes | None:
    bits = _Bits(src)
    out = bytearray()
    block = 0
    c_table = [0] * 4096
    c_len = [0] * NC
    left = [0] * (2 * NC)
    right = [0] * (2 * NC)
    pt_table = [0] * 256
    pt_len = [0] * NPT
    pt_left = [0] * (2 * NPT)
    pt_right = [0] * (2 * NPT)

    def read_pt(nn: int, nbit: int, special: int) -> bool:
        nonlocal pt_table, pt_left, pt_right
        number = bits.get(nbit)
        if number == 0:
            ch = bits.get(nbit)
            pt_table = [ch] * 256
            for i in range(nn):
                pt_len[i] = 0
            return True
        index = 0
        while index < number and index < NPT:
            ch = bits.bitbuf >> (32 - 3)
            if ch == 7:
                mask = 1 << (32 - 1 - 3)
                while mask & bits.bitbuf:
                    mask >>= 1
                    ch += 1
            bits.fill(3 if ch < 7 else ch - 3)
            pt_len[index] = ch
            index += 1
            if index == special:
                extra = bits.get(2)
                extra -= 1
                while extra >= 0 and index < NPT:
                    pt_len[index] = 0
                    index += 1
                    extra -= 1
        while index < nn and index < NPT:
            pt_len[index] = 0
            index += 1
        built = _make_table(pt_len, nn, 8)
        if built is None:
            return False
        pt_table, pt_left, pt_right = built
        return True

    def read_clen() -> bool:
        nonlocal c_table, c_len, left, right
        number = bits.get(CBIT)
        if number == 0:
            ch = bits.get(CBIT)
            c_table = [ch] * 4096
            c_len = [0] * NC
            return True
        index = 0
        while index < number:
            ch = pt_table[bits.bitbuf >> (32 - 8)]
            if ch >= NT:
                mask = 1 << (32 - 1 - 8)
                while ch >= NT:
                    ch = pt_right[ch] if (bits.bitbuf & mask) else pt_left[ch]
                    mask >>= 1
            bits.fill(pt_len[ch])
            if ch <= 2:
                if ch == 0:
                    run = 1
                elif ch == 1:
                    run = bits.get(4) + 3
                else:
                    run = bits.get(CBIT) + 20
                run -= 1
                while run >= 0:
                    if index >= NC:
                        return False
                    c_len[index] = 0
                    index += 1
                    run -= 1
            else:
                if index >= NC:
                    return False
                c_len[index] = ch - 2
                index += 1
        while index < NC:
            c_len[index] = 0
            index += 1
        built = _make_table(c_len, NC, 12)
        if built is None:
            return False
        c_table, left, right = built
        return True

    def decode_c() -> int | None:
        nonlocal block
        if block == 0:
            block = bits.get(16)
            if not read_pt(NT, 5, 3):
                return None
            if not read_clen():
                return None
            if not read_pt(MAXNP, pbit, -1):
                return None
        block -= 1
        idx = c_table[bits.bitbuf >> (32 - 12)]
        if idx >= NC:
            mask = 1 << (32 - 1 - 12)
            while idx >= NC:
                idx = right[idx] if (bits.bitbuf & mask) else left[idx]
                mask >>= 1
        bits.fill(c_len[idx])
        return idx

    def decode_p() -> int:
        val = pt_table[bits.bitbuf >> (32 - 8)]
        if val >= MAXNP:
            mask = 1 << (32 - 1 - 8)
            while val >= MAXNP:
                val = pt_right[val] if (bits.bitbuf & mask) else pt_left[val]
                mask >>= 1
        bits.fill(pt_len[val])
        if val > 1:
            return (1 << (val - 1)) + bits.get(val - 1)
        return val

    try:
        while len(out) < orig:
            ch = decode_c()
            if ch is None:
                return None
            if ch < 256:
                out.append(ch)
            else:
                length = ch - (0xFF + 1 - THRESHOLD)
                dist = decode_p()
                src_i = len(out) - dist - 1
                for _ in range(length):
                    if src_i < 0 or src_i >= len(out) or len(out) >= orig:
                        return None
                    out.append(out[src_i])
                    src_i += 1
    except Exception:
        return None
    if len(out) != orig:
        return None
    return bytes(out)


def decompress_efi(blob: bytes) -> bytes | None:
    """EFI standard compression (position set is 4 bits)."""
    if len(blob) < 8:
        return None
    comp = int.from_bytes(blob[0:4], "little")
    orig = int.from_bytes(blob[4:8], "little")
    if comp == 0 or orig == 0 or 8 + comp > len(blob):
        return None
    return _decode(blob[8:8 + comp], orig, EFIPBIT)


def decompress_tiano(blob: bytes) -> bytes | None:
    """Tiano custom compression (position set is 5 bits)."""
    if len(blob) < 8:
        return None
    comp = int.from_bytes(blob[0:4], "little")
    orig = int.from_bytes(blob[4:8], "little")
    if comp == 0 or orig == 0 or 8 + comp > len(blob):
        return None
    return _decode(blob[8:8 + comp], orig, TIANOPBIT)
