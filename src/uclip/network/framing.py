"""Length-prefixed JSON wire framing with strict payload size bounds."""

from __future__ import annotations

import asyncio
import json
import struct
from typing import Any

_HEADER_STRUCT = struct.Struct(">I")
BINARY_FRAME_MAGIC = 0x02

BINARY_MSG_CODE_TO_TYPE: dict[int, str] = {
    1: "ft_chunk",
    2: "ft_batch",
    3: "clipboard_event_chunk",
    4: "clipboard_event",
}
BINARY_TYPE_TO_MSG_CODE: dict[str, int] = {v: k for k, v in BINARY_MSG_CODE_TO_TYPE.items()}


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
    n = len(encoded)
    if n == 0 or n > max_frame_bytes:
        raise FrameError(f"Outgoing frame size {n} out of bounds (max {max_frame_bytes})")
    writer.write(_HEADER_STRUCT.pack(n) + encoded)
    await writer.drain()


async def write_binary_frame(
    writer: asyncio.StreamWriter,
    raw_body: bytes,
    *,
    max_frame_bytes: int,
) -> None:
    """Send a pre-built binary AEAD frame without JSON/base64 copies."""
    n = len(raw_body)
    if n < 2 or raw_body[0] != BINARY_FRAME_MAGIC or n > max_frame_bytes:
        raise FrameError(f"Outgoing binary frame invalid or out of bounds ({n}, max {max_frame_bytes})")
    writer.writelines((_HEADER_STRUCT.pack(n), raw_body))
    await writer.drain()


async def read_frame(
    reader: asyncio.StreamReader,
    *,
    max_frame_bytes: int,
    timeout: float | None = None,
) -> dict[str, Any]:
    """Read and validate one length-prefixed JSON or binary AEAD frame."""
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

    if body[0] == BINARY_FRAME_MAGIC:
        if length < 47:
            raise FrameError("Truncated binary AEAD frame")
        mtype = BINARY_MSG_CODE_TO_TYPE.get(body[1])
        if mtype is None:
            raise FrameError(f"Unsupported binary frame code: {body[1]}")
        return {"type": mtype, "_raw_binary": body}

    try:
        decoded = json.loads(body.decode("utf-8"))
    except Exception as exc:
        raise FrameError("Malformed UTF-8 JSON payload") from exc

    if not isinstance(decoded, dict) or not isinstance(decoded.get("type"), str):
        raise FrameError("Frame JSON must be an object with a string 'type' field")
    return decoded
