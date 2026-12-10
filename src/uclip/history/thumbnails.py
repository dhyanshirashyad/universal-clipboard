"""Pure-stdlib PNG thumbnail generator built on top of `uclip.clipboard.image_codec`."""

from __future__ import annotations

from uclip.clipboard.image_codec import (
    ImageCodecError,
    _encode_png_from_scanlines,
    decode_png_rgba,
)


def make_png_thumbnail(
    png_bytes: bytes,
    *,
    max_width: int = 192,
    max_height: int = 192,
    max_input_bytes: int = 16_777_216,
) -> tuple[bytes, int, int]:
    """Return `(thumb_png_bytes, orig_width, orig_height)` safely without Pillow.

    Downsamples large images with nearest-neighbor area sampling so thumbnails stay
    fast (~2-8 ms) and tiny (~4-25 KiB encrypted on disk) while preserving alpha.
    """
    info, rgba = decode_png_rgba(png_bytes, max_bytes=max_input_bytes)
    ow, oh = info.width, info.height
    if ow <= max_width and oh <= max_height:
        return _encode_png_from_scanlines(ow, oh, 6, ow * 4, bytes(rgba)), ow, oh

    scale = min(max_width / float(ow), max_height / float(oh))
    nw = max(1, int(round(ow * scale)))
    nh = max(1, int(round(oh * scale)))

    dst = bytearray(nw * nh * 4)
    mv = memoryview(rgba)
    for ty in range(nh):
        sy = min(oh - 1, (ty * oh) // nh)
        row_off = sy * ow * 4
        out_row = ty * nw * 4
        for tx in range(nw):
            sx = min(ow - 1, (tx * ow) // nw)
            so = row_off + sx * 4
            do = out_row + tx * 4
            dst[do : do + 4] = mv[so : so + 4]

    thumb_png = _encode_png_from_scanlines(nw, nh, 6, nw * 4, bytes(dst))
    return thumb_png, ow, oh
