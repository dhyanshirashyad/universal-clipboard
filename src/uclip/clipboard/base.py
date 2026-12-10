"""Clipboard adapter abstractions, explicit read/write status types, and capability metadata."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from enum import Enum
import hashlib
from typing import Callable


class ClipboardFormatKind(str, Enum):
    """Canonical cross-platform representation identifiers."""

    PLAIN_TEXT = "text/plain"
    HTML = "text/html"
    RTF = "application/rtf"
    IMAGE_PNG = "image/png"
    FILE_DROP = "application/x-uclip-files"


class ClipboardReadStatus(str, Enum):
    """Explicit outcome states distinguishing missing, empty, locked, and excluded clips."""

    OK = "ok"
    EMPTY = "empty"
    UNSUPPORTED_FORMAT = "unsupported_format"
    SENSITIVE_EXCLUDED = "sensitive_excluded"
    BUSY_LOCKED = "busy_locked"
    PERMISSION_DENIED = "permission_denied"
    ERROR = "error"


@dataclass(frozen=True, slots=True)
class ClipboardRepresentation:
    """One encoded representation captured from or written to the OS clipboard."""

    format_id: str
    data: bytes
    width: int = 0
    height: int = 0
    has_alpha: bool = False


def compute_bundle_sha256(representations: tuple[ClipboardRepresentation, ...]) -> str:
    """Deterministic SHA-256 over ordered representations (matches plain UTF-8 sha256 for plain-only)."""
    if len(representations) == 1 and representations[0].format_id == ClipboardFormatKind.PLAIN_TEXT.value:
        return hashlib.sha256(representations[0].data).hexdigest()
    h = hashlib.sha256()
    for rep in sorted(representations, key=lambda r: r.format_id):
        rep_hash = hashlib.sha256(rep.data).hexdigest().encode("ascii")
        h.update(f"{rep.format_id}:{len(rep.data)}:".encode("utf-8"))
        h.update(rep_hash)
        h.update(b"\n")
    return h.hexdigest()


@dataclass(frozen=True, slots=True)
class ClipboardReadResult:
    """Result of inspecting plain text on the local OS (or virtual) clipboard."""

    status: ClipboardReadStatus
    sequence_number: int
    text: str | None = None
    detail: str = ""

    @property
    def ok(self) -> bool:
        return self.status == ClipboardReadStatus.OK and self.text is not None


@dataclass(frozen=True, slots=True)
class ClipboardBundleReadResult:
    """Result of capturing all supported representations from one OS clipboard snapshot."""

    status: ClipboardReadStatus
    sequence_number: int
    representations: tuple[ClipboardRepresentation, ...] = ()
    available_format_names: tuple[str, ...] = ()
    detail: str = ""

    @property
    def ok(self) -> bool:
        return self.status == ClipboardReadStatus.OK and len(self.representations) > 0

    @property
    def plain_text(self) -> str | None:
        for rep in self.representations:
            if rep.format_id == ClipboardFormatKind.PLAIN_TEXT.value:
                return rep.data.decode("utf-8", errors="replace")
        return None

    @property
    def bundle_sha256(self) -> str:
        if not self.representations:
            return hashlib.sha256(b"").hexdigest()
        return compute_bundle_sha256(self.representations)


@dataclass(frozen=True, slots=True)
class ClipboardFileSelection:
    """Snapshot of filesystem paths (`CF_HDROP`) selected on the OS clipboard."""

    status: ClipboardReadStatus
    sequence_number: int
    paths: tuple[str, ...] = ()
    preferred_drop_effect: int = 1
    selection_sha256: str = ""
    detail: str = ""

    @property
    def ok(self) -> bool:
        return self.status == ClipboardReadStatus.OK and len(self.paths) > 0


@dataclass(frozen=True, slots=True)
class ClipboardWriteResult:
    """Result of writing content to the local OS (or virtual) clipboard."""

    success: bool
    sequence_number: int
    detail: str = ""


@dataclass(frozen=True, slots=True)
class AdapterCapabilities:
    """Honest declaration of an adapter's mechanism and verification status."""

    backend_name: str
    platform_family: str
    change_detection: str  # "event_listener" | "polling" | "in_memory"
    supports_privacy_markers: bool
    verified_in_current_env: bool
    notes: str = ""
    supported_formats: tuple[str, ...] = (ClipboardFormatKind.PLAIN_TEXT.value,)
    supports_files: bool = False


ClipboardChangeCallback = Callable[[int], None]


class ClipboardAdapter(ABC):
    """Platform adapter boundary separating OS clipboard APIs from sync logic."""

    @abstractmethod
    def capabilities(self) -> AdapterCapabilities:
        """Describe how this adapter observes and writes the clipboard."""

    @abstractmethod
    def start(self, on_change: ClipboardChangeCallback) -> None:
        """Start monitoring clipboard changes and invoke `on_change(sequence_number)`."""

    @abstractmethod
    def stop(self) -> None:
        """Stop monitoring and release OS window/thread resources."""

    @abstractmethod
    def get_sequence_number(self) -> int:
        """Return the current OS clipboard generation counter (or hash/seq proxy)."""

    @abstractmethod
    def read_text(self) -> ClipboardReadResult:
        """Read current plain text representation if permitted and available."""

    @abstractmethod
    def write_text(self, text: str) -> ClipboardWriteResult:
        """Write UTF-8/Unicode plain text to the clipboard and return new sequence_number."""

    def read_bundle(self) -> ClipboardBundleReadResult:
        """Capture all supported formats; default delegates to `read_text()` for plain adapters."""
        res = self.read_text()
        if not res.ok or res.text is None:
            return ClipboardBundleReadResult(
                status=res.status,
                sequence_number=res.sequence_number,
                detail=res.detail,
            )
        return ClipboardBundleReadResult(
            status=ClipboardReadStatus.OK,
            sequence_number=res.sequence_number,
            representations=(
                ClipboardRepresentation(
                    format_id=ClipboardFormatKind.PLAIN_TEXT.value,
                    data=res.text.encode("utf-8"),
                ),
            ),
            available_format_names=("CF_UNICODETEXT",),
        )

    def write_bundle(self, representations: tuple[ClipboardRepresentation, ...]) -> ClipboardWriteResult:
        """Write multi-format representations; default falls back cleanly to plain text."""
        for rep in representations:
            if rep.format_id == ClipboardFormatKind.PLAIN_TEXT.value:
                return self.write_text(rep.data.decode("utf-8", errors="replace"))
        return ClipboardWriteResult(
            success=False,
            sequence_number=self.get_sequence_number(),
            detail="Adapter supports plain text only and payload contains no plain text fallback",
        )

    def read_file_selection(self) -> ClipboardFileSelection:
        """Inspect clipboard for local file/folder paths (`CF_HDROP`); unsupported by default."""
        return ClipboardFileSelection(
            status=ClipboardReadStatus.UNSUPPORTED_FORMAT,
            sequence_number=self.get_sequence_number(),
            detail="File selection capture not implemented on this adapter",
        )

    def write_file_selection(self, paths: tuple[str, ...]) -> ClipboardWriteResult:
        """Publish staged local file/folder paths (`CF_HDROP`) to clipboard for native paste."""
        return ClipboardWriteResult(
            success=False,
            sequence_number=self.get_sequence_number(),
            detail="File selection publishing not implemented on this adapter",
        )

    def write_private_text(self, text: str) -> ClipboardWriteResult:
        return self.write_text(text)

    def get_source_app_name(self, *, verified_only: bool = False) -> str | None:
        """Safely return executable basename (e.g. 'notepad.exe') if available, else None."""
        return None
