#!/usr/bin/env python3
"""Pure Python 3 stdlib ISO/IEC 18004 QR Code encoder & Unicode terminal renderer.

Supports Byte mode, Error Correction Level L, Versions 1–10 (up to 271 UTF-8 bytes).
Zero external dependencies.
"""

from __future__ import annotations

import argparse
import sys

# ISO/IEC 18004 Table 9 — ECC Level L block structure for Versions 1–10:
# (ec_codewords_per_block, group1_blocks, group1_data_cw, group2_blocks, group2_data_cw)
_ECC_L_SPEC: dict[int, tuple[int, int, int, int, int]] = {
    1: (7, 1, 19, 0, 0),
    2: (10, 1, 34, 0, 0),
    3: (15, 1, 55, 0, 0),
    4: (20, 1, 80, 0, 0),
    5: (26, 1, 108, 0, 0),
    6: (18, 2, 68, 0, 0),
    7: (20, 2, 78, 0, 0),
    8: (24, 2, 97, 0, 0),
    9: (30, 2, 116, 0, 0),
    10: (18, 2, 68, 2, 69),
}

# ISO/IEC 18004 Annex E — Alignment pattern center coordinates for Versions 1–10.
_ALIGNMENT_CENTERS: dict[int, tuple[int, ...]] = {
    1: (),
    2: (6, 18),
    3: (6, 22),
    4: (6, 26),
    5: (6, 30),
    6: (6, 34),
    7: (6, 22, 38),
    8: (6, 24, 42),
    9: (6, 26, 46),
    10: (6, 28, 50),
}

# GF(256) with primitive polynomial 0x11D (285).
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


def _rs_generator_poly(degree: int) -> list[int]:
    poly = [1]
    for i in range(degree):
        next_poly = [0] * (len(poly) + 1)
        factor = _GF_EXP[i]
        for j, coef in enumerate(poly):
            next_poly[j] ^= coef
            next_poly[j + 1] ^= _gf_mul(coef, factor)
        poly = next_poly
    return poly


def _rs_remainder(data: list[int], ec_len: int) -> list[int]:
    gen = _rs_generator_poly(ec_len)
    rem = list(data) + [0] * ec_len
    for i in range(len(data)):
        coef = rem[i]
        if coef != 0:
            for j in range(1, len(gen)):
                rem[i + j] ^= _gf_mul(gen[j], coef)
    return rem[len(data) :]


def _total_data_codewords(version: int) -> int:
    _ec, g1_blocks, g1_data, g2_blocks, g2_data = _ECC_L_SPEC[version]
    return g1_blocks * g1_data + g2_blocks * g2_data


def _select_version(payload_len: int) -> int:
    for version in range(1, 11):
        count_bits = 8 if version <= 9 else 16
        # Byte mode indicator (4 bits) + count indicator + payload bytes.
        needed_bits = 4 + count_bits + payload_len * 8
        capacity_bits = _total_data_codewords(version) * 8
        if needed_bits <= capacity_bits:
            return version
    raise ValueError(
        f"Payload too long ({payload_len} bytes) for QR Versions 1-10 (ECC-L Byte mode)"
    )


def _encode_data_codewords(payload: bytes, version: int) -> list[int]:
    capacity_cw = _total_data_codewords(version)
    capacity_bits = capacity_cw * 8
    count_bits = 8 if version <= 9 else 16

    bits: list[int] = []

    def _append_bits(value: int, width: int) -> None:
        for shift in range(width - 1, -1, -1):
            bits.append((value >> shift) & 1)

    _append_bits(0b0100, 4)  # Byte mode indicator
    _append_bits(len(payload), count_bits)
    for byte in payload:
        _append_bits(byte, 8)

    # Terminator (up to 4 zero bits).
    term_len = min(4, capacity_bits - len(bits))
    _append_bits(0, term_len)

    # Pad to byte boundary.
    while len(bits) % 8 != 0:
        bits.append(0)

    codewords = [
        int("".join(str(b) for b in bits[i : i + 8]), 2) for i in range(0, len(bits), 8)
    ]

    pad_bytes = (0xEC, 0x11)
    pad_idx = 0
    while len(codewords) < capacity_cw:
        codewords.append(pad_bytes[pad_idx & 1])
        pad_idx += 1

    return codewords


def _build_interleaved_codewords(data_cw: list[int], version: int) -> list[int]:
    ec_len, g1_blocks, g1_data, g2_blocks, g2_data = _ECC_L_SPEC[version]
    data_blocks: list[list[int]] = []
    ec_blocks: list[list[int]] = []
    offset = 0

    for _ in range(g1_blocks):
        block = data_cw[offset : offset + g1_data]
        offset += g1_data
        data_blocks.append(block)
        ec_blocks.append(_rs_remainder(block, ec_len))

    for _ in range(g2_blocks):
        block = data_cw[offset : offset + g2_data]
        offset += g2_data
        data_blocks.append(block)
        ec_blocks.append(_rs_remainder(block, ec_len))

    interleaved: list[int] = []
    max_data_len = max(len(b) for b in data_blocks)
    for i in range(max_data_len):
        for block in data_blocks:
            if i < len(block):
                interleaved.append(block[i])
    for i in range(ec_len):
        for block in ec_blocks:
            interleaved.append(block[i])
    return interleaved


def _format_info_bits(mask_id: int) -> int:
    # ECC Level L format indicator = 0b01
    data = (0b01 << 3) | (mask_id & 0b111)
    rem = data << 10
    for i in range(4, -1, -1):
        if rem & (1 << (i + 10)):
            rem ^= 0x537 << i
    return ((data << 10) | rem) ^ 0x5412


def _version_info_bits(version: int) -> int:
    rem = version << 12
    for i in range(5, -1, -1):
        if rem & (1 << (i + 12)):
            rem ^= 0x1F25 << i
    return (version << 12) | rem


def _mask_condition(mask_id: int, r: int, c: int) -> bool:
    if mask_id == 0:
        return (r + c) % 2 == 0
    if mask_id == 1:
        return r % 2 == 0
    if mask_id == 2:
        return c % 3 == 0
    if mask_id == 3:
        return (r + c) % 3 == 0
    if mask_id == 4:
        return ((r // 2) + (c // 3)) % 2 == 0
    if mask_id == 5:
        return ((r * c) % 2) + ((r * c) % 3) == 0
    if mask_id == 6:
        return (((r * c) % 2) + ((r * c) % 3)) % 2 == 0
    if mask_id == 7:
        return (((r + c) % 2) + ((r * c) % 3)) % 2 == 0
    raise ValueError(f"Invalid QR mask id: {mask_id}")


def _make_base_matrix(version: int) -> tuple[list[list[bool]], list[list[bool]]]:
    size = 17 + 4 * version
    modules = [[False] * size for _ in range(size)]
    is_func = [[False] * size for _ in range(size)]

    def _set_func(r: int, c: int, val: bool) -> None:
        modules[r][c] = val
        is_func[r][c] = True

    def _place_finder(top: int, left: int) -> None:
        for dr in range(-1, 8):
            for dc in range(-1, 8):
                r, c = top + dr, left + dc
                if not (0 <= r < size and 0 <= c < size):
                    continue
                if 0 <= dr <= 6 and 0 <= dc <= 6:
                    dark = (
                        dr in (0, 6)
                        or dc in (0, 6)
                        or (2 <= dr <= 4 and 2 <= dc <= 4)
                    )
                else:
                    dark = False
                _set_func(r, c, dark)

    _place_finder(0, 0)
    _place_finder(0, size - 7)
    _place_finder(size - 7, 0)

    # Timing patterns.
    for i in range(8, size - 8):
        dark = (i % 2) == 0
        _set_func(6, i, dark)
        _set_func(i, 6, dark)

    # Alignment patterns.
    centers = _ALIGNMENT_CENTERS[version]
    for cy in centers:
        for cx in centers:
            if (cy == 6 and cx == 6) or (cy == 6 and cx == centers[-1]) or (
                cy == centers[-1] and cx == 6
            ):
                continue
            for dr in range(-2, 3):
                for dc in range(-2, 3):
                    dark = max(abs(dr), abs(dc)) in (0, 2)
                    _set_func(cy + dr, cx + dc, dark)

    # Reserve format info modules.
    for i in range(9):
        if i != 6:
            is_func[8][i] = True
            is_func[i][8] = True
    for i in range(8):
        is_func[8][size - 1 - i] = True
    for i in range(7):
        is_func[size - 1 - i][8] = True

    # Dark module.
    _set_func(4 * version + 9, 8, True)

    # Version info (Versions 7–10).
    if version >= 7:
        vinfo = _version_info_bits(version)
        for i in range(18):
            bit = bool((vinfo >> i) & 1)
            r = i // 3
            c = size - 11 + (i % 3)
            _set_func(r, c, bit)
            _set_func(c, r, bit)

    return modules, is_func


def _write_format_info(modules: list[list[bool]], mask_id: int) -> None:
    size = len(modules)
    finfo = _format_info_bits(mask_id)
    # ISO/IEC 18004 Figure 25: bit 14 (MSB) at (8,0) .. bit 0 (LSB) at (0,8),
    # skipping timing row/column 6.
    for i in range(6):
        modules[8][i] = bool((finfo >> (14 - i)) & 1)
    modules[8][7] = bool((finfo >> 8) & 1)
    modules[8][8] = bool((finfo >> 7) & 1)
    modules[7][8] = bool((finfo >> 6) & 1)
    for i in range(6):
        modules[i][8] = bool((finfo >> i) & 1)

    # Split copy: bottom-left vertical (bits 14..8) & top-right horizontal (bits 7..0).
    for i in range(7):
        modules[size - 1 - i][8] = bool((finfo >> (14 - i)) & 1)
    for i in range(8):
        modules[8][size - 8 + i] = bool((finfo >> (7 - i)) & 1)


def _penalty_score(modules: list[list[bool]]) -> int:
    size = len(modules)
    penalty = 0

    # Rule 1: 5+ consecutive same-color modules in row or column.
    for is_row in (True, False):
        for i in range(size):
            run_color = modules[i][0] if is_row else modules[0][i]
            run_len = 1
            for j in range(1, size):
                val = modules[i][j] if is_row else modules[j][i]
                if val == run_color:
                    run_len += 1
                    if run_len == 5:
                        penalty += 3
                    elif run_len > 5:
                        penalty += 1
                else:
                    run_color = val
                    run_len = 1

    # Rule 2: 2x2 blocks of the same color.
    for r in range(size - 1):
        for c in range(size - 1):
            v = modules[r][c]
            if v == modules[r][c + 1] == modules[r + 1][c] == modules[r + 1][c + 1]:
                penalty += 3

    # Rule 3: finder-like 1:1:3:1:1 patterns with 4-module light quiet on either side.
    p1 = (True, False, True, True, True, False, True, False, False, False, False)
    p2 = (False, False, False, False, True, False, True, True, True, False, True)
    for r in range(size):
        row = modules[r]
        for c in range(size - 10):
            seg = tuple(row[c : c + 11])
            if seg in (p1, p2):
                penalty += 40
    for c in range(size):
        col = [modules[r][c] for r in range(size)]
        for r in range(size - 10):
            seg = tuple(col[r : r + 11])
            if seg in (p1, p2):
                penalty += 40

    # Rule 4: deviation from 50% dark modules.
    dark_count = sum(1 for row in modules for val in row if val)
    total = size * size
    pct_diff = abs(dark_count * 100 - total * 50)
    k = pct_diff // (total * 5)
    penalty += k * 10

    return penalty


def encode_qr_matrix(text: str) -> list[list[bool]]:
    """Encode ``text`` (UTF-8) into a QR Code boolean matrix (``True`` = dark)."""
    payload = text.encode("utf-8")
    version = _select_version(len(payload))
    data_cw = _encode_data_codewords(payload, version)
    stream = _build_interleaved_codewords(data_cw, version)

    total_bits: list[int] = []
    for cw in stream:
        for shift in range(7, -1, -1):
            total_bits.append((cw >> shift) & 1)

    base_modules, is_func = _make_base_matrix(version)
    size = len(base_modules)

    # Zig-zag data placement.
    bit_idx = 0
    upward = True
    col = size - 1
    while col > 0:
        if col == 6:
            col -= 1
        row_range = range(size - 1, -1, -1) if upward else range(size)
        for row in row_range:
            for dc in (0, -1):
                c = col + dc
                if not is_func[row][c] and bit_idx < len(total_bits):
                    base_modules[row][c] = bool(total_bits[bit_idx])
                    bit_idx += 1
        upward = not upward
        col -= 2

    best_mask = 0
    best_score: int | None = None
    best_matrix: list[list[bool]] = base_modules

    for mask_id in range(8):
        cand = [row[:] for row in base_modules]
        for r in range(size):
            for c in range(size):
                if not is_func[r][c] and _mask_condition(mask_id, r, c):
                    cand[r][c] = not cand[r][c]
        _write_format_info(cand, mask_id)
        score = _penalty_score(cand)
        if best_score is None or score < best_score:
            best_score = score
            best_mask = mask_id
            best_matrix = cand

    _ = best_mask
    return best_matrix


def render_qr_unicode(text: str, *, quiet_zone: int = 4) -> str:
    """Render ``text`` as a compact Unicode half-block QR Code string."""
    if quiet_zone < 0:
        raise ValueError("quiet_zone must be >= 0")
    matrix = encode_qr_matrix(text)
    size = len(matrix)
    padded_size = size + 2 * quiet_zone

    padded = [[False] * padded_size for _ in range(padded_size)]
    for r in range(size):
        for c in range(size):
            padded[r + quiet_zone][c + quiet_zone] = matrix[r][c]

    lines: list[str] = []
    # White background (light = False -> space), black foreground (dark = True -> block).
    for r in range(0, padded_size, 2):
        chars: list[str] = []
        for c in range(padded_size):
            top = padded[r][c]
            bottom = padded[r + 1][c] if (r + 1) < padded_size else False
            if top and bottom:
                chars.append("\u2588")  # █
            elif top and not bottom:
                chars.append("\u2580")  # ▀
            elif not top and bottom:
                chars.append("\u2584")  # ▄
            else:
                chars.append(" ")
        lines.append("".join(chars))
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Render a UTF-8 string as a terminal Unicode QR code (ISO/IEC 18004, ECC-L)"
    )
    parser.add_argument("text", help="Text or URI to encode into a QR code")
    parser.add_argument(
        "--quiet-zone",
        type=int,
        default=4,
        help="Quiet zone width in modules (default: 4)",
    )
    args = parser.parse_args(argv)
    try:
        sys.stdout.write(render_qr_unicode(args.text, quiet_zone=args.quiet_zone) + "\n")
    except ValueError as exc:
        sys.stderr.write(f"Error: {exc}\n")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
