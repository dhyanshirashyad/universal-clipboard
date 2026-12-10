"""Pure-stdlib lossless PNG <-> Win32 DIB (`CF_DIB` / `CF_DIBV5`) codec.

Supports:
- PNG inspection with CRC verification, header dimension caps, and bounded
  `zlib` decompression (`max_length`) to defeat decompression/pixel-allocation bombs.
- Conversion of Win32 `BITMAPINFOHEADER` (40B), `BITMAPV4HEADER` (108B), and
  `BITMAPV5HEADER` (124B) `BI_RGB` / `BI_BITFIELDS` 24-bpp, 32-bpp, 16-bpp, and
  indexed 8/4/1-bpp bitmaps into lossless PNGs (preserving alpha transparency when present).
- Decoding of lossless PNGs (RGB, RGBA, grayscale, gray+alpha, palette indexed + `tRNS`,
  all 5 PNG scanline filters) back into Win32 `CF_DIBV5` (32-bpp BGRA) and `CF_DIB`.
"""

from __future__ import annotations

from dataclasses import dataclass
import struct
import zlib

_PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
MAX_IMAGE_DIMENSION = 16_384
MAX_IMAGE_PIXELS = 36_000_000  # ~144 MiB uncompressed RGBA ceiling


class ImageCodecError(ValueError):
    """Raised on corrupt, malformed, unsupported, or bomb-sized images."""


@dataclass(frozen=True, slots=True)
class PngInfo:
    width: int
    height: int
    bit_depth: int
    color_type: int
    has_alpha: bool
    interlace: int


def _paeth(a: int, b: int, c: int) -> int:
    p = a + b - c
    pa = abs(p - a)
    pb = abs(p - b)
    pc = abs(p - c)
    if pa <= pb and pa <= pc:
        return a
    if pb <= pc:
        return b
    return c


def _encode_png_from_scanlines(
    width: int,
    height: int,
    color_type: int,
    stride: int,
    pixel_rows_top_down: bytes,
) -> bytes:
    """Encode packed top-down pixel rows (RGB or RGBA) into valid PNG bytes."""
    raw = bytearray((stride + 1) * height)
    mv_src = memoryview(pixel_rows_top_down)
    out_step = stride + 1
    for y in range(height):
        raw[y * out_step] = 0  # Filter 0 (None)
        raw[y * out_step + 1 : (y + 1) * out_step] = mv_src[y * stride : (y + 1) * stride]

    def chunk(tag: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, color_type, 0, 0, 0)
    idat = zlib.compress(bytes(raw), level=6)
    return _PNG_SIGNATURE + chunk(b"IHDR", ihdr) + chunk(b"IDAT", idat) + chunk(b"IEND", b"")


def _iter_png_chunks(png_bytes: bytes, *, max_bytes: int | None = None) -> tuple[list[tuple[bytes, bytes]], PngInfo]:
    if not isinstance(png_bytes, (bytes, bytearray)) or len(png_bytes) < 33:
        raise ImageCodecError("PNG payload too small")
    if max_bytes is not None and len(png_bytes) > max_bytes:
        raise ImageCodecError(f"PNG size {len(png_bytes)} exceeds cap {max_bytes}")
    if png_bytes[:8] != _PNG_SIGNATURE:
        raise ImageCodecError("Missing PNG file signature")

    pos = 8
    chunks: list[tuple[bytes, bytes]] = []
    info: PngInfo | None = None
    saw_iend = False
    has_trns = False

    while pos < len(png_bytes):
        if pos + 12 > len(png_bytes):
            raise ImageCodecError("Truncated PNG chunk header")
        (length,) = struct.unpack_from(">I", png_bytes, pos)
        tag = bytes(png_bytes[pos + 4 : pos + 8])
        data_start = pos + 8
        data_end = data_start + length
        if data_end + 4 > len(png_bytes):
            raise ImageCodecError(f"Truncated PNG chunk {tag!r}")
        data = bytes(png_bytes[data_start:data_end])
        (declared_crc,) = struct.unpack_from(">I", png_bytes, data_end)
        actual_crc = zlib.crc32(tag + data) & 0xFFFFFFFF
        if declared_crc != actual_crc:
            raise ImageCodecError(f"PNG CRC mismatch in chunk {tag!r}")
        pos = data_end + 4
        chunks.append((tag, data))

        if tag == b"IHDR":
            if info is not None or len(data) != 13:
                raise ImageCodecError("Invalid PNG IHDR chunk")
            width, height, bit_depth, color_type, comp, filt, interlace = struct.unpack(">IIBBBBB", data)
            if width <= 0 or height <= 0 or width > MAX_IMAGE_DIMENSION or height > MAX_IMAGE_DIMENSION:
                raise ImageCodecError(f"PNG dimensions out of range: {width}x{height}")
            if width * height > MAX_IMAGE_PIXELS:
                raise ImageCodecError(f"PNG pixel count {width * height} exceeds {MAX_IMAGE_PIXELS}")
            if comp != 0 or filt != 0 or interlace not in (0, 1):
                raise ImageCodecError("Unsupported PNG compression/filter/interlace method")
            if color_type not in (0, 2, 3, 4, 6) or bit_depth not in (1, 2, 4, 8):
                raise ImageCodecError(f"Unsupported PNG format bit_depth={bit_depth} color_type={color_type}")
            info = PngInfo(
                width=width,
                height=height,
                bit_depth=bit_depth,
                color_type=color_type,
                has_alpha=color_type in (4, 6),
                interlace=interlace,
            )
        elif tag == b"tRNS":
            has_trns = True
        elif tag == b"IEND":
            saw_iend = True
            break

    if info is None or not saw_iend:
        raise ImageCodecError("PNG missing IHDR or IEND chunk")
    if has_trns and not info.has_alpha:
        info = PngInfo(
            width=info.width,
            height=info.height,
            bit_depth=info.bit_depth,
            color_type=info.color_type,
            has_alpha=True,
            interlace=info.interlace,
        )
    return chunks, info


def inspect_png(png_bytes: bytes, *, max_bytes: int | None = None) -> PngInfo:
    """Validate PNG header, CRCs, and dimensions without allocating full uncompressed bitmaps."""
    chunks, info = _iter_png_chunks(png_bytes, max_bytes=max_bytes)
    if not any(tag == b"IDAT" for tag, _ in chunks):
        raise ImageCodecError("PNG missing IDAT image data")
    return info


def _unfilter_scanlines(raw_stream: bytes, width: int, height: int, channels: int, bit_depth: int) -> bytes:
    """Invert PNG per-row scanline filters cleanly for a fixed-size pass."""
    bits_per_pixel = channels * bit_depth
    bpp = max(1, (bits_per_pixel + 7) // 8)
    row_bytes = (width * bits_per_pixel + 7) // 8
    expected_len = height * (row_bytes + 1)
    if len(raw_stream) < expected_len:
        raise ImageCodecError("Decompressed PNG IDAT shorter than expected scanlines")

    out = bytearray(height * row_bytes)
    mv_in = memoryview(raw_stream)
    prev_row = bytes(row_bytes)

    in_off = 0
    out_off = 0
    for _y in range(height):
        ftype = mv_in[in_off]
        in_off += 1
        row_in = mv_in[in_off : in_off + row_bytes]
        in_off += row_bytes
        cur = bytearray(row_bytes)
        if ftype == 0:
            cur[:] = row_in
        elif ftype == 1:
            for i in range(row_bytes):
                left = cur[i - bpp] if i >= bpp else 0
                cur[i] = (row_in[i] + left) & 0xFF
        elif ftype == 2:
            for i in range(row_bytes):
                cur[i] = (row_in[i] + prev_row[i]) & 0xFF
        elif ftype == 3:
            for i in range(row_bytes):
                left = cur[i - bpp] if i >= bpp else 0
                cur[i] = (row_in[i] + ((left + prev_row[i]) >> 1)) & 0xFF
        elif ftype == 4:
            for i in range(row_bytes):
                a = cur[i - bpp] if i >= bpp else 0
                b = prev_row[i]
                c = prev_row[i - bpp] if i >= bpp else 0
                cur[i] = (row_in[i] + _paeth(a, b, c)) & 0xFF
        else:
            raise ImageCodecError(f"Unknown PNG filter byte {ftype}")

        out[out_off : out_off + row_bytes] = cur
        prev_row = cur
        out_off += row_bytes
    return bytes(out)


def _decode_pass_to_rgba(
    raw_rows: bytes,
    width: int,
    height: int,
    info: PngInfo,
    palette: bytes | None,
    trns: bytes | None,
) -> bytearray:
    out = bytearray(width * height * 4)
    ct = info.color_type
    bd = info.bit_depth

    if ct == 6 and bd == 8:
        out[:] = raw_rows[: width * height * 4]
        return out

    if ct == 2 and bd == 8:
        out[0::4] = raw_rows[0::3]
        out[1::4] = raw_rows[1::3]
        out[2::4] = raw_rows[2::3]
        out[3::4] = b"\xff" * (width * height)
        if trns and len(trns) >= 6:
            tk = struct.unpack(">HHH", trns[:6])
            r_t, g_t, b_t = tk[0] & 0xFF, tk[1] & 0xFF, tk[2] & 0xFF
            for i in range(0, len(out), 4):
                if out[i] == r_t and out[i + 1] == g_t and out[i + 2] == b_t:
                    out[i + 3] = 0
        return out

    if ct == 4 and bd == 8:
        out[0::4] = raw_rows[0::2]
        out[1::4] = raw_rows[0::2]
        out[2::4] = raw_rows[0::2]
        out[3::4] = raw_rows[1::2]
        return out

    if ct == 0 and bd == 8:
        out[0::4] = raw_rows[0 : width * height]
        out[1::4] = raw_rows[0 : width * height]
        out[2::4] = raw_rows[0 : width * height]
        out[3::4] = b"\xff" * (width * height)
        if trns and len(trns) >= 2:
            g_t = trns[1]
            for i in range(0, len(out), 4):
                if out[i] == g_t:
                    out[i + 3] = 0
        return out

    # Sub-byte bit depths or palette-indexed PNGs
    if ct == 3 and palette is None:
        raise ImageCodecError("Indexed PNG missing PLTE palette")

    row_bytes = (width * bd + 7) // 8
    mask = (1 << bd) - 1
    scale = 255 // mask if bd < 8 else 1
    trns_len = len(trns) if trns else 0
    plte_count = len(palette) // 3 if palette else 0
    dst = 0
    for y in range(height):
        row = raw_rows[y * row_bytes : (y + 1) * row_bytes]
        for x in range(width):
            bit_idx = x * bd
            byte_val = row[bit_idx >> 3]
            shift = 8 - bd - (bit_idx & 7)
            idx_val = (byte_val >> shift) & mask
            if ct == 3:
                assert palette is not None
                if idx_val >= plte_count:
                    raise ImageCodecError("PNG palette index out of range")
                po = idx_val * 3
                out[dst] = palette[po]
                out[dst + 1] = palette[po + 1]
                out[dst + 2] = palette[po + 2]
                out[dst + 3] = trns[idx_val] if (trns is not None and idx_val < trns_len) else 255
            else:
                gray = idx_val * scale
                out[dst] = gray
                out[dst + 1] = gray
                out[dst + 2] = gray
                out[dst + 3] = 255
            dst += 4
    return out


def decode_png_rgba(png_bytes: bytes, *, max_bytes: int | None = None) -> tuple[PngInfo, bytearray]:
    """Safely decompress and decode PNG bytes to top-down packed RGBA bytes."""
    chunks, info = _iter_png_chunks(png_bytes, max_bytes=max_bytes)
    idat_parts: list[bytes] = []
    palette: bytes | None = None
    trns: bytes | None = None
    for tag, data in chunks:
        if tag == b"PLTE":
            palette = data
        elif tag == b"tRNS":
            trns = data
        elif tag == b"IDAT":
            idat_parts.append(data)
    if not idat_parts:
        raise ImageCodecError("PNG contains no IDAT chunks")

    channels = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}[info.color_type]
    bits_per_pixel = channels * info.bit_depth
    max_raw_bytes = info.height * (((info.width * bits_per_pixel + 7) // 8) + 1) + 4096

    decomp = zlib.decompressobj()
    try:
        raw_stream = decomp.decompress(b"".join(idat_parts), max_length=max_raw_bytes + 1)
        if len(raw_stream) > max_raw_bytes or decomp.unconsumed_tail:
            raise ImageCodecError("PNG IDAT exceeds safe uncompressed bound (potential decompression bomb)")
        raw_stream += decomp.flush()
    except zlib.error as exc:
        raise ImageCodecError(f"Corrupt PNG zlib stream: {exc}") from exc

    if info.interlace == 0:
        unfiltered = _unfilter_scanlines(raw_stream, info.width, info.height, channels, info.bit_depth)
        rgba = _decode_pass_to_rgba(unfiltered, info.width, info.height, info, palette, trns)
        return info, rgba

    # Adam7 interlaced decode cleanly into full RGBA canvas
    passes = [
        (0, 0, 8, 8),
        (4, 0, 8, 8),
        (0, 4, 4, 8),
        (2, 0, 4, 4),
        (0, 2, 2, 4),
        (1, 0, 2, 2),
        (0, 1, 1, 2),
    ]
    full_rgba = bytearray(info.width * info.height * 4)
    stream_pos = 0
    for x0, y0, dx, dy in passes:
        pw = (info.width - x0 + dx - 1) // dx
        ph = (info.height - y0 + dy - 1) // dy
        if pw <= 0 or ph <= 0:
            continue
        pass_row_bytes = (pw * bits_per_pixel + 7) // 8
        pass_raw_len = ph * (pass_row_bytes + 1)
        if stream_pos + pass_raw_len > len(raw_stream):
            raise ImageCodecError("Truncated interlaced PNG stream")
        pass_unfiltered = _unfilter_scanlines(raw_stream[stream_pos : stream_pos + pass_raw_len], pw, ph, channels, info.bit_depth)
        stream_pos += pass_raw_len
        pass_rgba = _decode_pass_to_rgba(pass_unfiltered, pw, ph, info, palette, trns)
        for py in range(ph):
            fy = y0 + py * dy
            for px in range(pw):
                fx = x0 + px * dx
                src_off = (py * pw + px) * 4
                dst_off = (fy * info.width + fx) * 4
                full_rgba[dst_off : dst_off + 4] = pass_rgba[src_off : src_off + 4]
    return info, full_rgba


def png_to_win32_dibs(png_bytes: bytes, *, max_bytes: int | None = None) -> tuple[PngInfo, bytes, bytes]:
    """Decode lossless PNG into `(PngInfo, cf_dibv5_bytes, cf_dib_bytes)` for Windows apps."""
    info, rgba = decode_png_rgba(png_bytes, max_bytes=max_bytes)
    w, h = info.width, info.height

    # Convert top-down RGBA -> bottom-up 32-bpp BGRA for CF_DIBV5
    row_bytes_32 = w * 4
    bgra_bottom_up = bytearray(row_bytes_32 * h)
    # Build top-down BGRA via fast slices, then copy rows bottom-up
    bgra_top = bytearray(row_bytes_32 * h)
    bgra_top[0::4] = rgba[2::4]
    bgra_top[1::4] = rgba[1::4]
    bgra_top[2::4] = rgba[0::4]
    bgra_top[3::4] = rgba[3::4]
    mv_top = memoryview(bgra_top)
    for y in range(h):
        src_y = h - 1 - y
        bgra_bottom_up[y * row_bytes_32 : (y + 1) * row_bytes_32] = mv_top[
            src_y * row_bytes_32 : (src_y + 1) * row_bytes_32
        ]

    # BITMAPV5HEADER (124 bytes), BI_BITFIELDS = 3
    v5_hdr = bytearray(124)
    struct.pack_into(
        "<IiiHHIIIIII",
        v5_hdr,
        0,
        124,           # bV5Size
        w,             # bV5Width
        h,             # bV5Height (>0 = bottom-up)
        1,             # bV5Planes
        32,            # bV5BitCount
        3,             # bV5Compression = BI_BITFIELDS
        len(bgra_bottom_up),
        3780,          # ~96 DPI X
        3780,          # ~96 DPI Y
        0,
        0,
    )
    struct.pack_into(
        "<IIII",
        v5_hdr,
        40,
        0x00FF0000,    # Red mask
        0x0000FF00,    # Green mask
        0x000000FF,    # Blue mask
        0xFF000000,    # Alpha mask
    )
    struct.pack_into("<I", v5_hdr, 56, 0x73524742)  # LCS_sRGB 'sRGB'
    struct.pack_into("<I", v5_hdr, 108, 4)          # LCS_GM_IMAGES

    cf_dibv5 = bytes(v5_hdr) + bytes(bgra_bottom_up)

    # Also build universal 24-bpp BI_RGB BITMAPINFOHEADER CF_DIB (Paint/Office universal compatibility).
    # Composite alpha onto white if semi-transparent so Paint/GDI renders cleanly without black edges.
    row_stride_24 = (w * 3 + 3) & ~3
    bgr_bottom_up = bytearray(row_stride_24 * h)
    has_real_alpha = any(a < 255 for a in rgba[3::4])
    if not has_real_alpha:
        for y in range(h):
            src_row_start = (h - 1 - y) * row_bytes_32
            dst_off = y * row_stride_24
            bgr_bottom_up[dst_off : dst_off + w * 3 : 3] = mv_top[src_row_start : src_row_start + row_bytes_32 : 4]
            bgr_bottom_up[dst_off + 1 : dst_off + w * 3 : 3] = mv_top[src_row_start + 1 : src_row_start + row_bytes_32 : 4]
            bgr_bottom_up[dst_off + 2 : dst_off + w * 3 : 3] = mv_top[src_row_start + 2 : src_row_start + row_bytes_32 : 4]
    else:
        for y in range(h):
            src_y = h - 1 - y
            src_off = src_y * w * 4
            dst_off = y * row_stride_24
            for x in range(w):
                r = rgba[src_off]
                g = rgba[src_off + 1]
                b = rgba[src_off + 2]
                a = rgba[src_off + 3]
                if a == 255:
                    bgr_bottom_up[dst_off] = b
                    bgr_bottom_up[dst_off + 1] = g
                    bgr_bottom_up[dst_off + 2] = r
                elif a == 0:
                    bgr_bottom_up[dst_off] = 255
                    bgr_bottom_up[dst_off + 1] = 255
                    bgr_bottom_up[dst_off + 2] = 255
                else:
                    inv = 255 - a
                    bgr_bottom_up[dst_off] = (b * a + 255 * inv) // 255
                    bgr_bottom_up[dst_off + 1] = (g * a + 255 * inv) // 255
                    bgr_bottom_up[dst_off + 2] = (r * a + 255 * inv) // 255
                src_off += 4
                dst_off += 3

    dib_hdr = struct.pack(
        "<IiiHHIIIIII",
        40,
        w,
        h,
        1,
        24,
        0,  # BI_RGB
        len(bgr_bottom_up),
        3780,
        3780,
        0,
        0,
    )
    cf_dib = dib_hdr + bytes(bgr_bottom_up)
    return info, cf_dibv5, cf_dib


def _mask_shift_and_scale(mask: int) -> tuple[int, int]:
    if mask == 0:
        return 0, 0
    shift = (mask & -mask).bit_length() - 1
    bits = (mask >> shift).bit_length()
    return shift, (1 << bits) - 1


def dib_to_png(dib_bytes: bytes) -> bytes:
    """Convert Win32 `CF_DIB` or `CF_DIBV5` bytes losslessly into PNG bytes."""
    if not isinstance(dib_bytes, (bytes, bytearray)) or len(dib_bytes) < 40:
        raise ImageCodecError("DIB payload smaller than 40-byte BITMAPINFOHEADER")

    (bi_size,) = struct.unpack_from("<I", dib_bytes, 0)
    if bi_size < 40 or bi_size > len(dib_bytes):
        raise ImageCodecError(f"Unsupported or truncated DIB header size {bi_size}")

    w, raw_h, planes, bpp, compression, _sz_img, _xpels, _ypels, clr_used, _clr_imp = struct.unpack_from(
        "<iiHHIIIIII",
        dib_bytes,
        4,
    )
    h = abs(raw_h)
    top_down = raw_h < 0
    if w <= 0 or h <= 0 or w > MAX_IMAGE_DIMENSION or h > MAX_IMAGE_DIMENSION:
        raise ImageCodecError(f"Invalid DIB dimensions {w}x{h}")
    if w * h > MAX_IMAGE_PIXELS:
        raise ImageCodecError(f"DIB pixel count {w * h} exceeds limit")
    if planes != 1 or compression not in (0, 3):  # BI_RGB (0) | BI_BITFIELDS (3)
        raise ImageCodecError(f"Unsupported DIB compression={compression} planes={planes}")

    # Default masks for 32-bpp / 16-bpp
    r_mask, g_mask, b_mask, a_mask = 0x00FF0000, 0x0000FF00, 0x000000FF, 0x00000000
    extra_masks_bytes = 0
    if compression == 3:
        if bi_size == 40:
            if len(dib_bytes) < 52:
                raise ImageCodecError("Truncated BI_BITFIELDS DIB masks")
            r_mask, g_mask, b_mask = struct.unpack_from("<III", dib_bytes, 40)
            extra_masks_bytes = 12
        elif bi_size >= 52:
            r_mask, g_mask, b_mask = struct.unpack_from("<III", dib_bytes, 40)
            if bi_size >= 56:
                (a_mask,) = struct.unpack_from("<I", dib_bytes, 52)
    elif bpp == 32 and bi_size >= 108:
        (a_mask,) = struct.unpack_from("<I", dib_bytes, 52)

    palette_entries = clr_used if clr_used > 0 else ((1 << bpp) if bpp <= 8 else 0)
    pixel_offset = bi_size + extra_masks_bytes + palette_entries * 4
    if pixel_offset >= len(dib_bytes):
        raise ImageCodecError("DIB pixel data missing or truncated")

    row_stride = ((w * bpp + 31) // 32) * 4
    needed = row_stride * h
    if pixel_offset + needed > len(dib_bytes):
        raise ImageCodecError("DIB pixel buffer shorter than declared dimensions")

    mv_pix = memoryview(dib_bytes)[pixel_offset : pixel_offset + needed]

    if bpp == 24:
        rgb_top = bytearray(w * h * 3)
        for y in range(h):
            src_y = y if top_down else (h - 1 - y)
            row = mv_pix[src_y * row_stride : src_y * row_stride + w * 3]
            dst_off = y * w * 3
            rgb_top[dst_off : dst_off + w * 3 : 3] = row[2::3]
            rgb_top[dst_off + 1 : dst_off + w * 3 : 3] = row[1::3]
            rgb_top[dst_off + 2 : dst_off + w * 3 : 3] = row[0::3]
        return _encode_png_from_scanlines(w, h, 2, w * 3, bytes(rgb_top))

    if bpp == 32 and r_mask == 0x00FF0000 and g_mask == 0x0000FF00 and b_mask == 0x000000FF:
        rgba_top = bytearray(w * h * 4)
        for y in range(h):
            src_y = y if top_down else (h - 1 - y)
            row = mv_pix[src_y * row_stride : src_y * row_stride + w * 4]
            dst_off = y * w * 4
            rgba_top[dst_off : dst_off + w * 4 : 4] = row[2::4]
            rgba_top[dst_off + 1 : dst_off + w * 4 : 4] = row[1::4]
            rgba_top[dst_off + 2 : dst_off + w * 4 : 4] = row[0::4]
            rgba_top[dst_off + 3 : dst_off + w * 4 : 4] = row[3::4]

        # Win32 GDI BI_RGB 32-bpp screenshots leave alpha=0 everywhere when opaque.
        has_nonzero_alpha = any(a != 0 for a in rgba_top[3::4])
        if has_nonzero_alpha or a_mask != 0:
            if not has_nonzero_alpha and compression == 0:
                # Opaque screenshot without real alpha mask -> emit RGB24 cleanly
                pass
            else:
                return _encode_png_from_scanlines(w, h, 6, w * 4, bytes(rgba_top))

        rgb_top = bytearray(w * h * 3)
        rgb_top[0::3] = rgba_top[0::4]
        rgb_top[1::3] = rgba_top[1::4]
        rgb_top[2::3] = rgba_top[2::4]
        return _encode_png_from_scanlines(w, h, 2, w * 3, bytes(rgb_top))

    if bpp in (1, 4, 8):
        palette_bytes = dib_bytes[bi_size + extra_masks_bytes : bi_size + extra_masks_bytes + palette_entries * 4]
        rgb_top = bytearray(w * h * 3)
        mask = (1 << bpp) - 1
        for y in range(h):
            src_y = y if top_down else (h - 1 - y)
            row = mv_pix[src_y * row_stride : (src_y + 1) * row_stride]
            dst_off = y * w * 3
            for x in range(w):
                bit_pos = x * bpp
                shift = 8 - bpp - (bit_pos & 7)
                idx_val = (row[bit_pos >> 3] >> shift) & mask
                if idx_val >= palette_entries:
                    raise ImageCodecError("DIB palette index out of range")
                po = idx_val * 4
                rgb_top[dst_off] = palette_bytes[po + 2]
                rgb_top[dst_off + 1] = palette_bytes[po + 1]
                rgb_top[dst_off + 2] = palette_bytes[po]
                dst_off += 3
        return _encode_png_from_scanlines(w, h, 2, w * 3, bytes(rgb_top))

    if bpp in (16, 32):
        # General arbitrary bitfields (e.g., 16-bpp 5-6-5 / 5-5-5 or custom 32-bpp masks)
        if bpp == 16 and compression == 0:
            r_mask, g_mask, b_mask, a_mask = 0x7C00, 0x03E0, 0x001F, 0x0000
        rs, rm = _mask_shift_and_scale(r_mask)
        gs, gm = _mask_shift_and_scale(g_mask)
        bs, bm = _mask_shift_and_scale(b_mask)
        has_alpha = a_mask != 0
        as_, am = _mask_shift_and_scale(a_mask)
        channels = 4 if has_alpha else 3
        out = bytearray(w * h * channels)
        step = 2 if bpp == 16 else 4
        fmt = "<H" if bpp == 16 else "<I"
        for y in range(h):
            src_y = y if top_down else (h - 1 - y)
            row_off = src_y * row_stride
            dst_off = y * w * channels
            for x in range(w):
                (val,) = struct.unpack_from(fmt, mv_pix, row_off + x * step)
                out[dst_off] = (((val & r_mask) >> rs) * 255) // max(1, rm)
                out[dst_off + 1] = (((val & g_mask) >> gs) * 255) // max(1, gm)
                out[dst_off + 2] = (((val & b_mask) >> bs) * 255) // max(1, bm)
                if has_alpha:
                    out[dst_off + 3] = (((val & a_mask) >> as_) * 255) // max(1, am)
                dst_off += channels
        return _encode_png_from_scanlines(w, h, 6 if has_alpha else 2, w * channels, bytes(out))

    raise ImageCodecError(f"Unsupported DIB bit depth {bpp}")
