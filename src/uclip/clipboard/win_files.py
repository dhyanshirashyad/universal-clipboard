"""Win32 CF_HDROP (DROPFILES) and Preferred DropEffect binary serialization helpers."""

from __future__ import annotations

import hashlib
import struct

DROPEFFECT_NONE = 0
DROPEFFECT_COPY = 1
DROPEFFECT_MOVE = 2
DROPEFFECT_LINK = 4

_DROPFILES_STRUCT = struct.Struct("<IiiII")  # pFiles, pt.x, pt.y, fNC, fWide
MAX_CF_HDROP_PATHS = 10_000


class DropFilesError(ValueError):
    """Raised when CF_HDROP binary data is malformed or exceeds bounds."""


def compute_file_selection_sha256(paths: tuple[str, ...]) -> str:
    """Deterministic digest over ordered selected filesystem paths (not file contents)."""
    h = hashlib.sha256()
    for p in paths:
        h.update(p.encode("utf-8", errors="replace"))
        h.update(b"\x00")
    return h.hexdigest()


def parse_cf_hdrop(raw: bytes, *, max_paths: int = MAX_CF_HDROP_PATHS) -> tuple[str, ...]:
    """Decode Win32 DROPFILES structure bytes into filesystem paths."""
    if len(raw) < _DROPFILES_STRUCT.size:
        raise DropFilesError("CF_HDROP buffer shorter than DROPFILES header")
    p_files, _pt_x, _pt_y, _f_nc, f_wide = _DROPFILES_STRUCT.unpack_from(raw, 0)
    if p_files < _DROPFILES_STRUCT.size or p_files > len(raw):
        raise DropFilesError(f"Invalid DROPFILES.pFiles offset: {p_files}")

    payload = raw[p_files:]
    paths: list[str] = []
    if f_wide != 0:
        if len(payload) % 2 == 1:
            payload = payload[:-1]
        text = payload.decode("utf-16-le", errors="replace")
        for part in text.split("\x00"):
            if part == "":
                break
            paths.append(part)
            if len(paths) > max_paths:
                raise DropFilesError(f"CF_HDROP selection exceeds max {max_paths} paths")
    else:
        text = payload.decode("mbcs", errors="replace")
        for part in text.split("\x00"):
            if part == "":
                break
            paths.append(part)
            if len(paths) > max_paths:
                raise DropFilesError(f"CF_HDROP selection exceeds max {max_paths} paths")
    return tuple(paths)


def build_cf_hdrop(paths: tuple[str, ...] | list[str]) -> bytes:
    """Encode filesystem paths into a Win32 wide-char DROPFILES structure."""
    cleaned = [p.replace("\x00", "") for p in paths if p and not p.startswith("\x00")]
    if not cleaned:
        raise DropFilesError("Cannot build CF_HDROP from empty path list")
    if len(cleaned) > MAX_CF_HDROP_PATHS:
        raise DropFilesError(f"Too many paths ({len(cleaned)}) for CF_HDROP")
    header = _DROPFILES_STRUCT.pack(_DROPFILES_STRUCT.size, 0, 0, 0, 1)
    body = ("\x00".join(cleaned) + "\x00\x00").encode("utf-16-le")
    return header + body


def parse_preferred_drop_effect(raw: bytes | None) -> int:
    """Decode optional 4-byte Preferred DropEffect DWORD (defaults to COPY)."""
    if raw is None or len(raw) < 4:
        return DROPEFFECT_COPY
    return int.from_bytes(raw[:4], "little", signed=False)


def build_preferred_drop_effect(effect: int = DROPEFFECT_COPY) -> bytes:
    """Encode 4-byte Preferred DropEffect DWORD (always COPY=1 for non-destructive remote paste)."""
    return int(effect).to_bytes(4, "little", signed=False)
