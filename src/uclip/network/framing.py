"""Length-prefixed JSON wire framing with strict payload size bounds."""

from __future__ import annotations

import asyncio
import json
import struct
from typing import Any

_HEADER_STRUCT = struct.Struct(">I")


class FrameError(RuntimeError):
    """Raised on malformed frames, invalid JSON, or frames exceeding max_frame_bytes."""


async def write_frame(
    writer: asyncio.StreamWriter,
    payload: dict[str, Any],
    *,
    max_frame_bytes: int,
) -> None:
    """Serialize `payload` to UTF-8 JSON and send a 4-byte length-prefixed frame."""
    encoded = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if len(encoded) == 0 or len(encoded) > max_frame_bytes:
        raise FrameError(f"Outgoing frame size {len(encoded)} out of bounds (max {max_frame_bytes})")
    header = _HEADER_STRUCT.pack(len(encoded))
    writer.write(header + encoded)
    await writer.drain()


async def read_frame(
    reader: asyncio.StreamReader,
    *,
    max_frame_bytes: int,
    timeout: float | None = None,
) -> dict[str, Any]:
    """Read and validate one length-prefixed JSON frame."""
    try:
        coro_hdr = reader.readexactly(_HEADER_STRUCT.size)
        header_bytes = await (asyncio.wait_for(coro_hdr, timeout=timeout) if timeout else coro_hdr)
    except asyncio.IncompleteReadError as exc:
        if len(exc.partial) == 0:
            raise EOFError("Peer closed connection cleanly") from exc
        raise FrameError("Truncated frame length header") from exc

    (length,) = _HEADER_STRUCT.unpack(header_bytes)
    if length == 0:
        raise FrameError("Zero-length frame is not permitted")
    if length > max_frame_bytes:
        raise FrameError(f"Incoming frame length {length} exceeds limit {max_frame_bytes}")

    try:
        coro_body = reader.readexactly(length)
        body = await (asyncio.wait_for(coro_body, timeout=timeout) if timeout else coro_body)
    except asyncio.IncompleteReadError as exc:
        raise FrameError("Truncated frame body") from exc

    try:
        decoded = json.loads(body.decode("utf-8"))
    except Exception as exc:
        raise FrameError("Malformed UTF-8 JSON payload") from exc

    if not isinstance(decoded, dict) or not isinstance(decoded.get("type"), str):
        raise FrameError("Frame JSON must be an object with a string 'type' field")
    return decoded
