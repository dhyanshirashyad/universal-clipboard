"""Clipboard adapter abstractions, explicit read/write status types, and capability metadata."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from enum import Enum
from typing import Callable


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
class ClipboardReadResult:
    """Result of inspecting the local OS (or virtual) clipboard."""

    status: ClipboardReadStatus
    sequence_number: int
    text: str | None = None
    detail: str = ""

    @property
    def ok(self) -> bool:
        return self.status == ClipboardReadStatus.OK and self.text is not None


@dataclass(frozen=True, slots=True)
class ClipboardWriteResult:
    """Result of writing text to the local OS (or virtual) clipboard."""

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
