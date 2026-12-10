"""Pure-stdlib ISO/IEC 18004 Byte-mode QR Code matrix generator (Versions 1-8, ECC-M).

Produces scannable QR matrices with zero external dependencies (`qrcode`, `PIL`,
etc. are not required) so pairing URIs can be rendered crisply inside PySide6.
"""

from __future__ import annotations

_GF_EXP = [0] * 512
_GF_LOG = [0] * 256
_x = 1
for _i in range(255):
    _GF_EXP[_i] = _x
    _GF_LOG[_x] = _i
    _x <<= 1
    if _x & 0x100:
        _x ^= 0x11D
for _i in range(255, 512):
    _GF_EXP[_i] = _GF_EXP[_i - 255]


def _gf_mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return _GF_EXP[_GF_LOG[a] + _GF_LOG[b]]


def _rs_gen_poly(degree: int) -> list[int]:
    poly = [1]
    for i in range(degree):
        nxt = [0] * (len(poly) + 1)
        g = _GF_EXP[i]
        for j, coeff in enumerate(poly):
            nxt[j] ^= coeff
            nxt[j + 1] ^= _gf_mul(coeff, g)
        poly = nxt
    return poly


def _rs_remainder(data: list[int], ec_len: int) -> list[int]:
    gen = _rs_gen_poly(ec_len)
    rem = list(data) + [0] * ec_len
    for i in range(len(data)):
        factor = rem[i]
        if factor != 0:
            for j in range(1, len(gen)):
                rem[i + j] ^= _gf_mul(gen[j], factor)
    return rem[len(data) :]


# Version specs for Error Correction Level M (ISO 18004 Table 7/9, Versions 1..8)
# (version, total_codewords, ec_per_block, g1_blocks, g1_data_cw, g2_blocks, g2_data_cw, align_centers)
_VERSION_SPECS_M: tuple[tuple[int, int, int, int, int, int, int, tuple[int, ...]], ...] = (
    (1, 26, 10, 1, 16, 0, 0, ()),
    (2, 44, 16, 1, 28, 0, 0, (6, 18)),
    (3, 70, 26, 1, 44, 0, 0, (6, 22)),
    (4, 100, 18, 2, 32, 0, 0, (6, 26)),
    (5, 134, 24, 2, 43, 0, 0, (6, 30)),
    (6, 172, 16, 4, 27, 0, 0, (6, 34)),
    (7, 196, 18, 4, 31, 0, 0, (6, 22, 38)),
    (8, 242, 22, 2, 38, 2, 39, (6, 24, 42)),
)


def encode_qr_matrix(text: str) -> list[list[bool]]:
    """Encode UTF-8 `text` as a boolean QR matrix (True = dark module)."""
    payload = text.encode("utf-8")
    spec = None
    for s in _VERSION_SPECS_M:
        cap_cw = s[3] * s[4] + s[5] * s[6]
        # Byte mode takes 4b mode + 8b char count (v1..9) + 8*N payload bits + 4b terminator
        if 4 + 8 + len(payload) * 8 <= cap_cw * 8:
            spec = s
            break
    if spec is None:
        raise ValueError("Payload too long for compact QR encoder (Versions 1-8)")

    ver, _tot_cw, ec_cw, g1_b, g1_d, g2_b, g2_d, align = spec
    data_cw = g1_b * g1_d + g2_b * g2_d
    bits: list[int] = []

    def _push_bits(val: int, width: int) -> None:
        for shift in range(width - 1, -1, -1):
            bits.append((val >> shift) & 1)

    _push_bits(0b0100, 4)  # Byte mode
    _push_bits(len(payload), 8)
    for b in payload:
        _push_bits(b, 8)
    term = min(4, data_cw * 8 - len(bits))
    _push_bits(0, term)
    while len(bits) % 8 != 0:
        bits.append(0)
    codewords = [0] * (len(bits) // 8)
    for idx, bit in enumerate(bits):
        if bit:
            codewords[idx >> 3] |= 1 << (7 - (idx & 7))
    pad_bytes = (0xEC, 0x11)
    pidx = 0
    while len(codewords) < data_cw:
        codewords.append(pad_bytes[pidx & 1])
        pidx += 1

    # Split blocks & compute interleaved RS ECC codewords
    blocks_d: list[list[int]] = []
    blocks_e: list[list[int]] = []
    pos = 0
    for _ in range(g1_b):
        blk = codewords[pos : pos + g1_d]
        pos += g1_d
        blocks_d.append(blk)
        blocks_e.append(_rs_remainder(blk, ec_cw))
    for _ in range(g2_b):
        blk = codewords[pos : pos + g2_d]
        pos += g2_d
        blocks_d.append(blk)
        blocks_e.append(_rs_remainder(blk, ec_cw))

    stream_cw: list[int] = []
    max_d = max(g1_d, g2_d)
    for i in range(max_d):
        for b in blocks_d:
            if i < len(b):
                stream_cw.append(b[i])
    for i in range(ec_cw):
        for e in blocks_e:
            stream_cw.append(e[i])

    stream_bits: list[int] = []
    for cw in stream_cw:
        for shift in range(7, -1, -1):
            stream_bits.append((cw >> shift) & 1)

    size = ver * 4 + 17
    modules = [[False] * size for _ in range(size)]
    is_func = [[False] * size for _ in range(size)]

    def _set_func(r: int, c: int, dark: bool) -> None:
        modules[r][c] = dark
        is_func[r][c] = True

    def _draw_finder(r0: int, c0: int) -> None:
        for dr in range(-1, 8):
            for dc in range(-1, 8):
                r, c = r0 + dr, c0 + dc
                if 0 <= r < size and 0 <= c < size:
                    dark = (
                        0 <= dr <= 6
                        and 0 <= dc <= 6
                        and (dr in (0, 6) or dc in (0, 6) or (2 <= dr <= 4 and 2 <= dc <= 4))
                    )
                    _set_func(r, c, dark)

    _draw_finder(0, 0)
    _draw_finder(0, size - 7)
    _draw_finder(size - 7, 0)

    # Alignment patterns
    for ar in align:
        for ac in align:
            if is_func[ar][ac]:
                continue
            for dr in range(-2, 3):
                for dc in range(-2, 3):
                    dark = max(abs(dr), abs(dc)) != 1
                    _set_func(ar + dr, ac + dc, dark)

    # Timing & dark module + reserved format/version slots
    for i in range(8, size - 8):
        if not is_func[6][i]:
            _set_func(6, i, (i & 1) == 0)
        if not is_func[i][6]:
            _set_func(i, 6, (i & 1) == 0)
    _set_func(size - 8, 8, True)
    for i in range(9):
        if i != 6:
            is_func[8][i] = True
            is_func[i][8] = True
    for i in range(8):
        is_func[8][size - 1 - i] = True
        if i < 7:
            is_func[size - 1 - i][8] = True
    if ver >= 7:
        for i in range(6):
            for j in range(3):
                is_func[size - 11 + j][i] = True
                is_func[i][size - 11 + j] = True

    # Data bit placement (upward/downward 2-col zigzag)
    bit_i = 0
    up = True
    col = size - 1
    while col > 0:
        if col == 6:
            col -= 1
        rows = range(size - 1, -1, -1) if up else range(size)
        for row in rows:
            for dc in (0, -1):
                c = col + dc
                if not is_func[row][c]:
                    val = bool(stream_bits[bit_i]) if bit_i < len(stream_bits) else False
                    bit_i += 1
                    # Fixed mask 0: (row + col) % 2 == 0
                    modules[row][c] = val ^ (((row + c) & 1) == 0)
        up = not up
        col -= 2

    # Format bits: ECC M (00) + mask 0 (000) -> 5-bit 00000 -> BCH(15,5) ^ 0x5412 = 0x5412
    fmt_bits = 0b00000 << 10
    rem = fmt_bits
    for i in range(14, 9, -1):
        if (rem >> i) & 1:
            rem ^= 0b10100110111 << (i - 10)
    fmt = (fmt_bits | rem) ^ 0x5412

    def _fbit(idx: int) -> bool:
        return bool((fmt >> idx) & 1)

    for i in range(6):
        modules[i][8] = _fbit(i)
    modules[7][8] = _fbit(6)
    modules[8][8] = _fbit(7)
    modules[8][7] = _fbit(8)
    for i in range(9, 15):
        modules[8][14 - i] = _fbit(i)
    for i in range(8):
        modules[8][size - 1 - i] = _fbit(i)
    for i in range(8, 15):
        modules[size - 15 + i][8] = _fbit(i)

    # Version info block for Ver >= 7 (ECC BCH(18,6))
    if ver >= 7:
        vrem = ver << 12
        for i in range(17, 11, -1):
            if (vrem >> i) & 1:
                vrem ^= 0b1111100100101 << (i - 12)
        vbits = (ver << 12) | vrem
        for i in range(18):
            bit = bool((vbits >> i) & 1)
            r = i // 3
            c = size - 11 + (i % 3)
            modules[r][c] = bit
            modules[c][r] = bit

    return modules
