"""Dedicated streaming file & folder transfer models, manifests, and progress states."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
import hashlib
import json
import time


class FileSecurityError(ValueError):
    """Raised when a path, symlink/junction, filename, or manifest fails security validation."""


class TransferLimitError(ValueError):
    """Raised when file count, transfer size, or disk space limits are exceeded."""


class TransferDirection(str, Enum):
    OUTGOING = "outgoing"
    INCOMING = "incoming"


class TransferState(str, Enum):
    QUEUED = "queued"
    OFFERING = "offering"
    AWAITING_APPROVAL = "awaiting_approval"
    TRANSFERRING = "transferring"
    FINALIZING = "finalizing"
    COMPLETED = "completed"
    CANCELLED = "cancelled"
    FAILED = "failed"
    REJECTED = "rejected"


@dataclass(frozen=True, slots=True)
class FileEntrySpec:
    """One validated relative directory or regular file inside a transfer manifest."""

    rel_path: str
    is_dir: bool
    size: int = 0
    sha256: str = ""
    mtime_ns: int = 0

    def to_dict(self) -> dict[str, object]:
        return {
            "rel_path": self.rel_path,
            "is_dir": self.is_dir,
            "size": self.size,
            "sha256": self.sha256,
            "mtime_ns": self.mtime_ns,
        }


def compute_manifest_sha256(
    *,
    root_items: tuple[str, ...],
    entries: tuple[FileEntrySpec, ...],
    total_bytes: int,
) -> str:
    """Canonical SHA-256 commitment over a transfer manifest."""
    obj = {
        "root_items": list(root_items),
        "total_bytes": total_bytes,
        "entries": [e.to_dict() for e in entries],
    }
    raw = json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


@dataclass(frozen=True, slots=True)
class TransferManifest:
    """Complete immutable manifest describing a file/folder clipboard transfer."""

    transfer_id: str
    origin_device_id: str
    origin_device_name: str
    root_items: tuple[str, ...]
    entries: tuple[FileEntrySpec, ...]
    total_bytes: int
    file_count: int
    dir_count: int
    created_at_ms: int
    manifest_sha256: str

    def display_label(self) -> str:
        """Short safe label (basenames only; never leaks source directory paths)."""
        if len(self.root_items) == 1 and self.file_count <= 1 and self.dir_count == 0:
            return self.root_items[0]
        parts: list[str] = []
        if self.file_count:
            parts.append(f"{self.file_count} file" + ("s" if self.file_count != 1 else ""))
        if self.dir_count:
            parts.append(f"{self.dir_count} folder" + ("s" if self.dir_count != 1 else ""))
        lead = self.root_items[0] if self.root_items else "Files"
        summary = ", ".join(parts) if parts else "empty"
        if len(self.root_items) > 1:
            return f"{lead} +{len(self.root_items) - 1} ({summary})"
        return f"{lead} ({summary})"

    def to_payload_dict(self) -> dict[str, object]:
        return {
            "transfer_id": self.transfer_id,
            "origin_device_id": self.origin_device_id,
            "origin_device_name": self.origin_device_name,
            "root_items": list(self.root_items),
            "entries": [e.to_dict() for e in self.entries],
            "total_bytes": self.total_bytes,
            "file_count": self.file_count,
            "dir_count": self.dir_count,
            "created_at_ms": self.created_at_ms,
            "manifest_sha256": self.manifest_sha256,
        }


@dataclass(slots=True)
class TransferProgress:
    """Mutable observable progress snapshot for UI, Developer Mode, and tests."""

    transfer_id: str
    peer_device_id: str
    peer_device_name: str
    direction: TransferDirection
    state: TransferState
    label: str
    file_count: int
    dir_count: int
    total_bytes: int
    bytes_transferred: int = 0
    files_completed: int = 0
    speed_bps: float = 0.0
    eta_seconds: float | None = None
    error: str = ""
    staged_paths: tuple[str, ...] = ()
    created_monotonic: float = field(default_factory=time.monotonic)
    started_monotonic: float | None = None
    updated_monotonic: float = field(default_factory=time.monotonic)
    stage_dir: str = ""

    @property
    def is_terminal(self) -> bool:
        return self.state in (
            TransferState.COMPLETED,
            TransferState.CANCELLED,
            TransferState.FAILED,
            TransferState.REJECTED,
        )

    @property
    def fraction(self) -> float:
        if self.total_bytes <= 0:
            return 1.0 if self.state == TransferState.COMPLETED else 0.0
        return min(1.0, max(0.0, self.bytes_transferred / self.total_bytes))
