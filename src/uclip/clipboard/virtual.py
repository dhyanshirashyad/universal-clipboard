"""Isolated in-memory clipboard adapter for single-PC multi-instance demos and testing.

Also supports deterministic fault injection (simulated clipboard lock contention
and OS-level sensitive-exclusion markers) so unit/integration tests can verify
all Three Gates without touching the user's real OS clipboard.
"""

from __future__ import annotations

import threading

from uclip.clipboard.base import (
    AdapterCapabilities,
    ClipboardAdapter,
    ClipboardChangeCallback,
    ClipboardReadResult,
    ClipboardReadStatus,
    ClipboardWriteResult,
)


class VirtualClipboardAdapter(ClipboardAdapter):
    """Thread-safe isolated clipboard simulating an independent device clipboard."""

    def __init__(self, label: str = "virtual") -> None:
        self._label = label
        self._lock = threading.Lock()
        self._seq = 0
        self._text: str | None = None
        self._sensitive_excluded = False
        self._unsupported_only = False
        self._busy_failures_remaining = 0
        self._on_change: ClipboardChangeCallback | None = None
        self._running = False

    def capabilities(self) -> AdapterCapabilities:
        return AdapterCapabilities(
            backend_name=f"virtual({self._label})",
            platform_family="virtual",
            change_detection="in_memory",
            supports_privacy_markers=True,
            verified_in_current_env=True,
            notes="Isolated in-memory clipboard for multi-instance local demos and automated tests",
        )

    def start(self, on_change: ClipboardChangeCallback) -> None:
        with self._lock:
            self._on_change = on_change
            self._running = True

    def stop(self) -> None:
        with self._lock:
            self._running = False
            self._on_change = None

    def get_sequence_number(self) -> int:
        with self._lock:
            return self._seq

    def inject_busy_once(self, count: int = 1) -> None:
        """Simulate OS clipboard contention (`OpenClipboard` busy) for testing."""
        with self._lock:
            self._busy_failures_remaining = max(0, count)

    def set_non_text_item(self) -> int:
        """Simulate copying an unsupported format (e.g., bitmap/file list)."""
        with self._lock:
            self._seq += 1
            self._text = None
            self._unsupported_only = True
            self._sensitive_excluded = False
            seq = self._seq
            cb = self._on_change if self._running else None
        if cb is not None:
            cb(seq)
        return seq

    def set_local_text(self, text: str, *, sensitive_excluded: bool = False) -> int:
        """Simulate a user pressing Ctrl+C inside this isolated peer."""
        with self._lock:
            self._seq += 1
            self._text = text
            self._sensitive_excluded = sensitive_excluded
            self._unsupported_only = False
            seq = self._seq
            cb = self._on_change if self._running else None
        if cb is not None:
            cb(seq)
        return seq

    def read_text(self) -> ClipboardReadResult:
        with self._lock:
            seq = self._seq
            if self._busy_failures_remaining > 0:
                self._busy_failures_remaining -= 1
                return ClipboardReadResult(
                    status=ClipboardReadStatus.BUSY_LOCKED,
                    sequence_number=seq,
                    detail="Simulated clipboard contention",
                )
            if self._sensitive_excluded:
                return ClipboardReadResult(
                    status=ClipboardReadStatus.SENSITIVE_EXCLUDED,
                    sequence_number=seq,
                    detail="Simulated OS sensitive marker",
                )
            if self._unsupported_only:
                return ClipboardReadResult(
                    status=ClipboardReadStatus.UNSUPPORTED_FORMAT,
                    sequence_number=seq,
                    detail="Simulated non-text clipboard format",
                )
            if self._text is None:
                return ClipboardReadResult(
                    status=ClipboardReadStatus.EMPTY,
                    sequence_number=seq,
                    detail="Virtual clipboard is empty",
                )
            return ClipboardReadResult(
                status=ClipboardReadStatus.OK,
                sequence_number=seq,
                text=self._text,
            )

    def write_text(self, text: str) -> ClipboardWriteResult:
        with self._lock:
            if self._busy_failures_remaining > 0:
                self._busy_failures_remaining -= 1
                return ClipboardWriteResult(
                    success=False,
                    sequence_number=self._seq,
                    detail="Simulated busy clipboard during write",
                )
            self._seq += 1
            self._text = text
            self._sensitive_excluded = False
            self._unsupported_only = False
            seq = self._seq
            cb = self._on_change if self._running else None
        if cb is not None:
            cb(seq)
        return ClipboardWriteResult(success=True, sequence_number=seq)
