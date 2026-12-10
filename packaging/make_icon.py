"""Generate `packaging/assets/uclip.ico` using Python stdlib only (no Pillow needed)."""

from __future__ import annotations

from pathlib import Path
import struct
import zlib


def _encode_png(width: int, height: int, rgba: bytearray) -> bytes:
    raw = bytearray()
    stride = width * 4
    for y in range(height):
        raw.append(0)  # filter type 0
        raw.extend(rgba[y * stride : (y + 1) * stride])

    def chunk(tag: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    idat = zlib.compress(bytes(raw), level=9)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", idat) + chunk(b"IEND", b"")


def _blend_pixel(buf: bytearray, size: int, x: int, y: int, r: int, g: int, b: int, a: int) -> None:
    if x < 0 or y < 0 or x >= size or y >= size or a <= 0:
        return
    idx = (y * size + x) * 4
    if a == 255 or buf[idx + 3] == 0:
        buf[idx : idx + 4] = bytes((r, g, b, a))
        return
    af = a / 255.0
    ab = buf[idx + 3] / 255.0
    out_a = af + ab * (1.0 - af)
    if out_a <= 0:
        return
    buf[idx] = int((r * af + buf[idx] * ab * (1.0 - af)) / out_a)
    buf[idx + 1] = int((g * af + buf[idx + 1] * ab * (1.0 - af)) / out_a)
    buf[idx + 2] = int((b * af + buf[idx + 2] * ab * (1.0 - af)) / out_a)
    buf[idx + 3] = int(out_a * 255)


def _fill_rounded_rect(
    buf: bytearray,
    size: int,
    x0: float,
    y0: float,
    x1: float,
    y1: float,
    radius: float,
    color: tuple[int, int, int, int],
) -> None:
    r, g, b, a = color
    for y in range(max(0, int(y0) - 1), min(size, int(y1) + 2)):
        for x in range(max(0, int(x0) - 1), min(size, int(x1) + 2)):
            px, py = x + 0.5, y + 0.5
            cx = max(x0 + radius, min(px, x1 - radius))
            cy = max(y0 + radius, min(py, y1 - radius))
            if (x0 + radius <= px <= x1 - radius) and (y0 <= py <= y1):
                inside = True
            elif (y0 + radius <= py <= y1 - radius) and (x0 <= px <= x1):
                inside = True
            else:
                inside = ((px - cx) ** 2 + (py - cy) ** 2) <= (radius**2)
            if inside:
                _blend_pixel(buf, size, x, y, r, g, b, a)


def _render_icon_png(size: int) -> bytes:
    buf = bytearray(size * size * 4)
    s = size / 64.0
    # Rounded blue app tile
    _fill_rounded_rect(buf, size, 4 * s, 4 * s, 60 * s, 60 * s, 12 * s, (37, 99, 235, 255))
    # Back clipboard outline (sync twin hint)
    _fill_rounded_rect(buf, size, 23 * s, 14 * s, 47 * s, 47 * s, 4 * s, (191, 219, 254, 210))
    # Front white clipboard sheet
    _fill_rounded_rect(buf, size, 16 * s, 18 * s, 42 * s, 52 * s, 4 * s, (255, 255, 255, 255))
    # Slate clip clasp at top
    _fill_rounded_rect(buf, size, 23 * s, 14 * s, 35 * s, 21 * s, 2.5 * s, (15, 23, 42, 255))
    # Text lines inside clipboard
    _fill_rounded_rect(buf, size, 21 * s, 27 * s, 37 * s, 30 * s, 1.2 * s, (59, 130, 246, 255))
    _fill_rounded_rect(buf, size, 21 * s, 34 * s, 34 * s, 37 * s, 1.2 * s, (100, 116, 139, 255))
    _fill_rounded_rect(buf, size, 21 * s, 41 * s, 32 * s, 44 * s, 1.2 * s, (100, 116, 139, 255))
    # Emerald encryption/sync badge dot at bottom right
    _fill_rounded_rect(buf, size, 39 * s, 39 * s, 53 * s, 53 * s, 7 * s, (22, 163, 74, 255))
    return _encode_png(size, size, buf)


def build_ico(output_path: Path) -> None:
    sizes = [16, 32, 48, 256]
    images = [(sz, _render_icon_png(sz)) for sz in sizes]
    header = struct.pack("<HHH", 0, 1, len(images))
    offset = 6 + 16 * len(images)
    entries = bytearray()
    payload = bytearray()
    for sz, png in images:
        w = 0 if sz >= 256 else sz
        h = 0 if sz >= 256 else sz
        entries.extend(struct.pack("<BBBBHHII", w, h, 0, 0, 1, 32, len(png), offset))
        payload.extend(png)
        offset += len(png)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_bytes(header + bytes(entries) + bytes(payload))


if __name__ == "__main__":
    target = Path(__file__).resolve().parent / "assets" / "uclip.ico"
    build_ico(target)
    print(f"Generated {target} ({target.stat().st_size} bytes)")
