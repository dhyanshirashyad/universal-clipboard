"""Filesystem, path-traversal, symlink/reparse-point, disk-space, and manifest security guards."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
import re
import shutil
import stat
import time
from typing import Any, Sequence
import uuid

from uclip.files.models import (
    FileEntrySpec,
    FileSecurityError,
    TransferLimitError,
    TransferManifest,
    compute_manifest_sha256,
)

_WINDOWS_RESERVED_STEMS = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10)),
    }
)
_WINDOWS_INVALID_CHARS_RE = re.compile(r'[<>:"|?*\x00-\x1f]')
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_EMPTY_FILE_SHA256 = hashlib.sha256(b"").hexdigest()
_FILE_ATTRIBUTE_REPARSE_POINT = 0x400


def is_reparse_point_or_symlink(path: Path) -> bool:
    """Return True if `path` is a symlink, Windows junction, or reparse point."""
    try:
        st = os.lstat(path)
    except OSError:
        return False
    if stat.S_ISLNK(st.st_mode):
        return True
    attrs = getattr(st, "st_file_attributes", 0)
    if attrs & _FILE_ATTRIBUTE_REPARSE_POINT:
        return True
    return False


def validate_filename_component(name: str) -> str:
    """Validate a single filename or directory component safely for Windows & POSIX."""
    if not isinstance(name, str) or not name:
        raise FileSecurityError("Empty path component")
    if name in (".", ".."):
        raise FileSecurityError(f"Relative traversal segment rejected: {name!r}")
    if "/" in name or "\\" in name:
        raise FileSecurityError(f"Path separator inside single component: {name!r}")
    if _WINDOWS_INVALID_CHARS_RE.search(name):
        raise FileSecurityError(f"Forbidden control/Win32 character in path component: {name!r}")
    if name.endswith(" ") or name.endswith("."):
        raise FileSecurityError(f"Trailing dot or space rejected: {name!r}")
    stem = name.split(".", 1)[0].upper()
    if stem in _WINDOWS_RESERVED_STEMS:
        raise FileSecurityError(f"Windows reserved device name rejected: {name!r}")
    return name


def validate_relative_path(
    rel_path: str,
    *,
    max_depth: int = 64,
    max_chars: int = 240,
) -> tuple[str, ...]:
    """Validate and split a normalized POSIX relative path into verified components."""
    if not isinstance(rel_path, str) or not rel_path:
        raise FileSecurityError("Empty relative path")
    if len(rel_path) > max_chars:
        raise FileSecurityError(f"Relative path exceeds {max_chars} character limit")
    if rel_path.startswith("/") or rel_path.startswith("\\") or "\\" in rel_path:
        raise FileSecurityError(f"Absolute or backslash path rejected: {rel_path!r}")
    if len(rel_path) >= 2 and rel_path[1] == ":" and rel_path[0].isalpha():
        raise FileSecurityError(f"Drive-prefixed path rejected: {rel_path!r}")

    parts = rel_path.split("/")
    if len(parts) > max_depth:
        raise FileSecurityError(f"Path nesting exceeds {max_depth} levels")
    clean: list[str] = []
    for comp in parts:
        clean.append(validate_filename_component(comp))
    return tuple(clean)


def safe_resolve_within(base_dir: Path, rel_path: str) -> Path:
    """Resolve `rel_path` strictly inside `base_dir`, blocking symlinks/junctions along the chain."""
    parts = validate_relative_path(rel_path)
    base_resolved = base_dir.resolve()
    cur = base_resolved
    for comp in parts:
        cur = cur / comp
        if os.path.lexists(cur) and is_reparse_point_or_symlink(cur):
            raise FileSecurityError(f"Symlink/junction detected inside destination path: {comp!r}")
    final_resolved = cur.resolve(strict=False)
    if not final_resolved.is_relative_to(base_resolved) or final_resolved == base_resolved:
        raise FileSecurityError(f"Resolved path escapes base directory: {rel_path!r}")
    return cur


def _non_colliding_root_name(used: set[str], raw_name: str) -> str:
    clean = validate_filename_component(raw_name)
    if clean.lower() not in used:
        used.add(clean.lower())
        return clean
    p = Path(clean)
    stem, suffix = (p.stem, p.suffix) if p.suffix else (clean, "")
    idx = 2
    while True:
        cand = f"{stem} ({idx}){suffix}"
        if cand.lower() not in used:
            used.add(cand.lower())
            return cand
        idx += 1


def _hash_file_streaming(path: Path, chunk_bytes: int = 131_072) -> tuple[int, str, int]:
    """Stream-compute `(size, sha256_hex, mtime_ns)` in bounded RAM (`O(chunk_bytes)`)."""
    h = hashlib.sha256()
    total = 0
    with path.open("rb") as fh:
        while True:
            buf = fh.read(chunk_bytes)
            if not buf:
                break
            total += len(buf)
            h.update(buf)
    st = os.lstat(path)
    return int(total), h.hexdigest(), int(getattr(st, "st_mtime_ns", 0))


def check_available_disk_space(
    target_dir: Path,
    required_bytes: int,
    *,
    reserve_bytes: int = 67_108_864,
) -> int:
    """Ensure target volume has `required_bytes + reserve_bytes` free before staging."""
    probe = target_dir
    while not probe.exists() and probe.parent != probe:
        probe = probe.parent
    usage = shutil.disk_usage(probe)
    needed = max(0, int(required_bytes)) + max(0, int(reserve_bytes))
    if usage.free < needed:
        raise TransferLimitError(
            f"Insufficient disk space: {usage.free} bytes free, need {needed} bytes (including reserve)"
        )
    return int(usage.free)


def walk_source_selection(
    source_paths: Sequence[str],
    *,
    origin_device_id: str,
    origin_device_name: str,
    max_bytes: int,
    max_files: int,
    io_chunk_bytes: int = 131_072,
    transfer_id: str | None = None,
) -> tuple[TransferManifest, dict[str, Path]]:
    """Walk selected files/folders, reject symlinks/junctions, and stream-hash sources safely."""
    if not source_paths:
        raise FileSecurityError("No source files selected")

    used_roots: set[str] = set()
    root_items: list[str] = []
    entries: list[FileEntrySpec] = []
    source_map: dict[str, Path] = {}
    total_bytes = 0
    file_count = 0
    dir_count = 0

    def _add_file(rel: str, src: Path) -> None:
        nonlocal total_bytes, file_count
        file_count += 1
        if file_count + dir_count > max_files:
            raise TransferLimitError(f"Selection exceeds max_files_per_transfer ({max_files})")
        try:
            size, sha_hex, mtime_ns = _hash_file_streaming(src, chunk_bytes=io_chunk_bytes)
        except OSError as exc:
            raise FileSecurityError(f"Cannot read source file {src.name!r}: {exc}") from exc
        total_bytes += size
        if total_bytes > max_bytes:
            raise TransferLimitError(
                f"Selection total size ({total_bytes} B) exceeds limit ({max_bytes} B)"
            )
        entries.append(
            FileEntrySpec(
                rel_path=rel,
                is_dir=False,
                size=size,
                sha256=sha_hex,
                mtime_ns=mtime_ns,
            )
        )
        source_map[rel] = src

    def _walk_dir(rel_dir: str, src_dir: Path) -> None:
        nonlocal dir_count
        dir_count += 1
        if file_count + dir_count > max_files:
            raise TransferLimitError(f"Selection exceeds max_files_per_transfer ({max_files})")
        st = os.lstat(src_dir)
        entries.append(
            FileEntrySpec(
                rel_path=rel_dir,
                is_dir=True,
                size=0,
                sha256="",
                mtime_ns=int(getattr(st, "st_mtime_ns", 0)),
            )
        )
        try:
            children = sorted(src_dir.iterdir(), key=lambda p: p.name.lower())
        except OSError as exc:
            raise FileSecurityError(f"Cannot list source folder {src_dir.name!r}: {exc}") from exc

        for child in children:
            if is_reparse_point_or_symlink(child):
                raise FileSecurityError(
                    f"Symbolic links and junctions are blocked for security: {child.name!r}"
                )
            comp = validate_filename_component(child.name)
            child_rel = f"{rel_dir}/{comp}"
            validate_relative_path(child_rel)
            if child.is_dir():
                _walk_dir(child_rel, child)
            elif child.is_file():
                _add_file(child_rel, child)
            else:
                raise FileSecurityError(f"Unsupported special filesystem entry: {child.name!r}")

    for raw in source_paths:
        src = Path(raw)
        if not os.path.lexists(src):
            raise FileSecurityError(f"Selected path does not exist: {src.name!r}")
        if is_reparse_point_or_symlink(src):
            raise FileSecurityError(
                f"Symbolic links and junctions are blocked for security: {src.name!r}"
            )
        root_name = _non_colliding_root_name(used_roots, src.name)
        validate_relative_path(root_name)
        root_items.append(root_name)
        if src.is_dir():
            _walk_dir(root_name, src)
        elif src.is_file():
            _add_file(root_name, src)
        else:
            raise FileSecurityError(f"Unsupported filesystem item: {src.name!r}")

    tid = transfer_id or uuid.uuid4().hex
    root_tuple = tuple(root_items)
    entry_tuple = tuple(entries)
    manifest_sha = compute_manifest_sha256(
        root_items=root_tuple,
        entries=entry_tuple,
        total_bytes=total_bytes,
    )
    manifest = TransferManifest(
        transfer_id=tid,
        origin_device_id=origin_device_id,
        origin_device_name=origin_device_name,
        root_items=root_tuple,
        entries=entry_tuple,
        total_bytes=total_bytes,
        file_count=file_count,
        dir_count=dir_count,
        created_at_ms=int(time.time() * 1000),
        manifest_sha256=manifest_sha,
    )
    return manifest, source_map


def validate_manifest_dict(
    raw: dict[str, Any],
    *,
    expected_origin_device_id: str,
    max_bytes: int,
    max_files: int,
) -> TransferManifest:
    """Strictly parse and authenticate an untrusted incoming file-transfer manifest."""
    if not isinstance(raw, dict):
        raise FileSecurityError("Manifest payload must be a dict")
    transfer_id = raw.get("transfer_id")
    origin_id = raw.get("origin_device_id")
    origin_name = raw.get("origin_device_name")
    root_items_raw = raw.get("root_items")
    entries_raw = raw.get("entries")
    total_bytes = raw.get("total_bytes")
    file_count = raw.get("file_count")
    dir_count = raw.get("dir_count")
    created_at_ms = raw.get("created_at_ms")
    manifest_sha256 = raw.get("manifest_sha256")

    if not isinstance(transfer_id, str) or not re.fullmatch(r"[0-9a-fA-F-]{8,64}", transfer_id):
        raise FileSecurityError("Invalid transfer_id in manifest")
    if origin_id != expected_origin_device_id:
        raise FileSecurityError("Manifest origin_device_id mismatch")
    if not isinstance(origin_name, str) or not origin_name or len(origin_name) > 128:
        raise FileSecurityError("Invalid origin_device_name in manifest")
    if not isinstance(root_items_raw, list) or not root_items_raw or len(root_items_raw) > max_files:
        raise FileSecurityError("Invalid root_items list in manifest")
    if not isinstance(entries_raw, list) or not entries_raw or len(entries_raw) > max_files:
        raise FileSecurityError("Invalid entries list in manifest")
    for int_field, val in (
        ("total_bytes", total_bytes),
        ("file_count", file_count),
        ("dir_count", dir_count),
        ("created_at_ms", created_at_ms),
    ):
        if not isinstance(val, int) or isinstance(val, bool) or val < 0:
            raise FileSecurityError(f"Invalid {int_field} in manifest")
    if total_bytes > max_bytes:
        raise TransferLimitError(f"Incoming transfer size ({total_bytes} B) exceeds limit ({max_bytes} B)")
    if not isinstance(manifest_sha256, str) or not _SHA256_HEX_RE.match(manifest_sha256):
        raise FileSecurityError("Invalid manifest_sha256")

    roots_clean: list[str] = []
    seen_roots: set[str] = set()
    for item in root_items_raw:
        if not isinstance(item, str):
            raise FileSecurityError("Non-string root_item")
        parts = validate_relative_path(item)
        if len(parts) != 1:
            raise FileSecurityError(f"root_item must be top-level basename: {item!r}")
        if item.lower() in seen_roots:
            raise FileSecurityError(f"Duplicate root_item in manifest: {item!r}")
        seen_roots.add(item.lower())
        roots_clean.append(item)

    entries_clean: list[FileEntrySpec] = []
    seen_entries: set[str] = set()
    sum_bytes = 0
    actual_files = 0
    actual_dirs = 0
    known_dirs: set[str] = set()

    for raw_entry in entries_raw:
        if not isinstance(raw_entry, dict):
            raise FileSecurityError("Manifest entry must be an object")
        rel_path = raw_entry.get("rel_path")
        is_dir = raw_entry.get("is_dir")
        size = raw_entry.get("size", 0)
        sha256 = raw_entry.get("sha256", "")
        mtime_ns = raw_entry.get("mtime_ns", 0)

        if not isinstance(rel_path, str):
            raise FileSecurityError("Invalid rel_path type")
        parts = validate_relative_path(rel_path)
        if parts[0].lower() not in seen_roots:
            raise FileSecurityError(f"Entry {rel_path!r} is outside declared root_items")
        if rel_path.lower() in seen_entries:
            raise FileSecurityError(f"Duplicate manifest entry: {rel_path!r}")
        seen_entries.add(rel_path.lower())
        if not isinstance(is_dir, bool):
            raise FileSecurityError("Entry is_dir must be boolean")
        if not isinstance(size, int) or isinstance(size, bool) or size < 0:
            raise FileSecurityError("Entry size must be non-negative int")
        if not isinstance(mtime_ns, int) or isinstance(mtime_ns, bool):
            raise FileSecurityError("Entry mtime_ns must be int")

        if is_dir:
            if size != 0 or sha256 != "":
                raise FileSecurityError("Directory entry must have size=0 and empty sha256")
            known_dirs.add(rel_path.lower())
            actual_dirs += 1
        else:
            if not isinstance(sha256, str) or not _SHA256_HEX_RE.match(sha256):
                raise FileSecurityError(f"Invalid file sha256 for {rel_path!r}")
            if size == 0 and sha256 != _EMPTY_FILE_SHA256:
                raise FileSecurityError(f"Zero-byte file sha256 mismatch for {rel_path!r}")
            sum_bytes += size
            actual_files += 1
            if sum_bytes > max_bytes:
                raise TransferLimitError("Cumulative manifest bytes exceed max_file_transfer_bytes")

        entries_clean.append(
            FileEntrySpec(
                rel_path=rel_path,
                is_dir=is_dir,
                size=size,
                sha256=sha256,
                mtime_ns=mtime_ns,
            )
        )

    represented_roots = {e.rel_path.split("/", 1)[0].lower() for e in entries_clean}
    if represented_roots != seen_roots:
        raise FileSecurityError("Manifest root_items contains orphan entries absent from entries list")

    if sum_bytes != total_bytes or actual_files != file_count or actual_dirs != dir_count:
        raise FileSecurityError("Manifest summary counters disagree with entry list")

    root_tuple = tuple(roots_clean)
    entry_tuple = tuple(entries_clean)
    expected_sha = compute_manifest_sha256(
        root_items=root_tuple,
        entries=entry_tuple,
        total_bytes=total_bytes,
    )
    if expected_sha != manifest_sha256:
        raise FileSecurityError("Manifest commitment SHA-256 verification failed")

    return TransferManifest(
        transfer_id=transfer_id,
        origin_device_id=origin_id,
        origin_device_name=origin_name,
        root_items=root_tuple,
        entries=entry_tuple,
        total_bytes=total_bytes,
        file_count=file_count,
        dir_count=dir_count,
        created_at_ms=created_at_ms,
        manifest_sha256=manifest_sha256,
    )
